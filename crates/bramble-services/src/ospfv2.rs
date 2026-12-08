//! Pure-Rust OSPFv2 (RFC 2328) link-state routing daemon.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::routing_proto::{
    DynamicRoutingStatus, OspfNeighborStatus, addressable_interfaces, mask_to_prefix_len,
    parse_v4_addrs, parse_v4_cidr, prefix_len_to_mask, runtime_interface_addrs, v4_in_cidr,
    v4_network,
};
use crate::syslog::LogRingBuffer;

pub const OSPF_PROTO: i32 = 89;
pub const OSPF_ALL_SPF: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const OSPF_ALL_DR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_HELLO_INTERVAL: u64 = 10;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_DEAD_INTERVAL: u64 = 40;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_MAX_AGE: u16 = 3600;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_INITIAL_SEQ: u32 = 0x8000_0001;
/// How often the daemon re-reads interface addresses and reconsiders which to run on.
///
/// An interface's address is not fixed at boot: a DHCP lease can arrive after the daemon has
/// started, and the routing daemons come up alongside the DHCP client rather than after it. One
/// evaluation at startup therefore loses a race it has no way to detect, and the interface stays
/// out until something restarts the daemon. Well under the dead interval so a late interface
/// joins before a peer would have given up on it.
const OSPF_IFACE_RESCAN_SECS: u64 = 15;

fn rfc1071_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += u32::from(word);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 2328 Annex B / RFC 905 Fletcher-16 checksum over an LSA (excluding `ls_age` bytes `0..2`,
/// with checksum bytes `16..18` treated as zero). Returns the 2-byte checksum field `[c1, c2]`.
pub fn ospf_fletcher16(lsa: &[u8]) -> [u8; 2] {
    if lsa.len() < 20 {
        return [0, 0];
    }
    let mut c0: i32 = 0;
    let mut c1: i32 = 0;
    for (idx, &b) in lsa.iter().enumerate().skip(2) {
        let byte = if idx == 16 || idx == 17 { 0 } else { i32::from(b) };
        c0 = (c0 + byte) % 255;
        c1 = (c1 + c0) % 255;
    }
    // Checksum bytes sit at offset 16..17 (14..15 relative to the checksummed slice `[2..]`).
    let n = lsa.len() as i32;
    let x = ((n - 17) * c0 - c1).rem_euclid(255);
    let y = (255 - ((c0 + x) % 255)).rem_euclid(255);
    let b16 = if x == 0 { 255 } else { x } as u8;
    let b17 = if y == 0 { 255 } else { y } as u8;
    [b16, b17]
}

fn finalize_ospf_header(
    pkt_type: u8,
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    body: &[u8],
) -> Vec<u8> {
    let len = (24 + body.len()) as u16;
    let mut pkt = Vec::with_capacity(len as usize);
    pkt.push(2); // Version 2
    pkt.push(pkt_type);
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&router_id.octets());
    pkt.extend_from_slice(&area_id.octets());
    pkt.extend_from_slice(&[0u8; 2]); // checksum placeholder
    pkt.extend_from_slice(&0u16.to_be_bytes()); // AuType = 0
    pkt.extend_from_slice(&[0u8; 8]); // Auth
    pkt.extend_from_slice(body);
    let csum = rfc1071_checksum(&pkt);
    pkt[12..14].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Validate an OSPFv2 packet header (RFC 2328 §8.2): version 2, length, checksum, and area.
/// Returns `(pkt_type, router_id, area_id, body)` on success.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn validate_ospf_packet(pkt: &[u8], expected_area: Ipv4Addr) -> Option<(u8, Ipv4Addr, Ipv4Addr, &[u8])> {
    if pkt.len() < 24 || pkt[0] != 2 {
        return None;
    }
    let declared_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if declared_len < 24 || declared_len > pkt.len() {
        return None;
    }
    let slice = &pkt[..declared_len];
    let au_type = u16::from_be_bytes([slice[14], slice[15]]);
    if au_type == 0 && rfc1071_checksum(slice) != 0 {
        return None;
    }
    let rid = Ipv4Addr::new(slice[4], slice[5], slice[6], slice[7]);
    let aid = Ipv4Addr::new(slice[8], slice[9], slice[10], slice[11]);
    if aid != expected_area {
        return None;
    }
    Some((slice[1], rid, aid, &slice[24..]))
}

/// Encode an OSPFv2 Hello packet with DR and BDR (RFC 2328 Section A.3.2).
#[allow(clippy::too_many_arguments)]
pub fn encode_ospf_hello_full(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    dead_interval: u32,
    priority: u8,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
    neighbors: &[Ipv4Addr],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(20 + neighbors.len() * 4);
    body.extend_from_slice(&netmask.octets());
    body.extend_from_slice(&hello_interval.to_be_bytes());
    body.push(0x02); // Options: E-bit
    body.push(priority);
    body.extend_from_slice(&dead_interval.to_be_bytes());
    body.extend_from_slice(&dr.octets());
    body.extend_from_slice(&bdr.octets());
    for n in neighbors {
        body.extend_from_slice(&n.octets());
    }
    finalize_ospf_header(1, router_id, area_id, &body)
}

/// Encode an OSPFv2 Hello packet (RFC 2328 Section A.3.2).
pub fn encode_ospf_hello(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    dead_interval: u32,
    neighbors: &[Ipv4Addr],
) -> Vec<u8> {
    encode_ospf_hello_full(
        router_id,
        area_id,
        netmask,
        hello_interval,
        dead_interval,
        1,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        neighbors,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OspfHelloParsed {
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    priority: u8,
    dead_interval: u32,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
    neighbors: Vec<Ipv4Addr>,
}

fn decode_ospf_hello_full(pkt: &[u8]) -> Option<OspfHelloParsed> {
    if pkt.len() < 44 || pkt[0] != 2 || pkt[1] != 1 {
        return None;
    }
    let router_id = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let area_id = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    let body = &pkt[24..];
    if body.len() < 20 {
        return None;
    }
    Some(OspfHelloParsed {
        router_id,
        area_id,
        netmask: Ipv4Addr::new(body[0], body[1], body[2], body[3]),
        hello_interval: u16::from_be_bytes([body[4], body[5]]),
        priority: body[7],
        dead_interval: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
        dr: Ipv4Addr::new(body[12], body[13], body[14], body[15]),
        bdr: Ipv4Addr::new(body[16], body[17], body[18], body[19]),
        neighbors: body[20..]
            .chunks_exact(4)
            .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
            .collect(),
    })
}

/// Decode an OSPFv2 header + Hello router_id & area_id.
pub fn decode_ospf_hello(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let h = decode_ospf_hello_full(pkt)?;
    Some((h.router_id, h.area_id))
}

/// Parse the trailing list of active-neighbor Router IDs out of an OSPFv2 Hello (RFC 2328 A.3.2).
pub fn decode_ospf_hello_neighbors(pkt: &[u8]) -> Vec<Ipv4Addr> {
    decode_ospf_hello_full(pkt)
        .map(|h| h.neighbors)
        .unwrap_or_default()
}

/// RFC 2328 §A.4.1 20-byte LSA header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfLsaHeader {
    pub ls_age: u16,
    pub options: u8,
    pub ls_type: u8,
    pub ls_id: Ipv4Addr,
    pub adv_router: Ipv4Addr,
    pub ls_seq: u32,
    pub ls_checksum: [u8; 2],
    pub length: u16,
}

impl OspfLsaHeader {
    pub fn key(&self) -> (u8, Ipv4Addr, Ipv4Addr) {
        (self.ls_type, self.ls_id, self.adv_router)
    }

    pub fn encode(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[0..2].copy_from_slice(&self.ls_age.to_be_bytes());
        out[2] = self.options;
        out[3] = self.ls_type;
        out[4..8].copy_from_slice(&self.ls_id.octets());
        out[8..12].copy_from_slice(&self.adv_router.octets());
        out[12..16].copy_from_slice(&self.ls_seq.to_be_bytes());
        out[16..18].copy_from_slice(&self.ls_checksum);
        out[18..20].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 {
            return None;
        }
        Some(Self {
            ls_age: u16::from_be_bytes([raw[0], raw[1]]),
            options: raw[2],
            ls_type: raw[3],
            ls_id: Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]),
            adv_router: Ipv4Addr::new(raw[8], raw[9], raw[10], raw[11]),
            ls_seq: u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ls_checksum: [raw[16], raw[17]],
            length: u16::from_be_bytes([raw[18], raw[19]]),
        })
    }
}

/// RFC 2328 §A.4.2 Router-LSA link entry (`link_type`: 1=P2P, 2=Transit(DR), 3=Stub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfRouterLink {
    pub link_id: Ipv4Addr,
    pub link_data: Ipv4Addr,
    pub link_type: u8,
    pub metric: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfLsaBody {
    Router {
        flags: u8,
        links: Vec<OspfRouterLink>,
    },
    Network {
        netmask: Ipv4Addr,
        attached_routers: Vec<Ipv4Addr>,
    },
    AsExternal {
        netmask: Ipv4Addr,
        e_bit: bool,
        metric: u32,
        forwarding_addr: Ipv4Addr,
        external_tag: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfLsa {
    pub header: OspfLsaHeader,
    pub body: OspfLsaBody,
}

impl OspfLsa {
    pub fn build(
        ls_id: Ipv4Addr,
        adv_router: Ipv4Addr,
        ls_seq: u32,
        body: OspfLsaBody,
    ) -> Self {
        let ls_type = match &body {
            OspfLsaBody::Router { .. } => 1,
            OspfLsaBody::Network { .. } => 2,
            OspfLsaBody::AsExternal { .. } => 5,
        };
        let mut lsa = Self {
            header: OspfLsaHeader {
                ls_age: 0,
                options: 0x02,
                ls_type,
                ls_id,
                adv_router,
                ls_seq,
                ls_checksum: [0, 0],
                length: 0,
            },
            body,
        };
        let raw = lsa.encode();
        lsa.header.length = raw.len() as u16;
        lsa.header.ls_checksum = [raw[16], raw[17]];
        lsa
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body_bytes = Vec::new();
        match &self.body {
            OspfLsaBody::Router { flags, links } => {
                body_bytes.push(*flags);
                body_bytes.push(0);
                body_bytes.extend_from_slice(&(links.len() as u16).to_be_bytes());
                for l in links {
                    body_bytes.extend_from_slice(&l.link_id.octets());
                    body_bytes.extend_from_slice(&l.link_data.octets());
                    body_bytes.push(l.link_type);
                    body_bytes.push(0); // # TOS
                    body_bytes.extend_from_slice(&l.metric.to_be_bytes());
                }
            }
            OspfLsaBody::Network {
                netmask,
                attached_routers,
            } => {
                body_bytes.extend_from_slice(&netmask.octets());
                for r in attached_routers {
                    body_bytes.extend_from_slice(&r.octets());
                }
            }
            OspfLsaBody::AsExternal {
                netmask,
                e_bit,
                metric,
                forwarding_addr,
                external_tag,
            } => {
                body_bytes.extend_from_slice(&netmask.octets());
                let m = (*metric & 0x00ff_ffff) | if *e_bit { 0x8000_0000 } else { 0 };
                body_bytes.extend_from_slice(&m.to_be_bytes());
                body_bytes.extend_from_slice(&forwarding_addr.octets());
                body_bytes.extend_from_slice(&external_tag.to_be_bytes());
            }
        }
        let mut hdr = self.header.clone();
        hdr.length = (20 + body_bytes.len()) as u16;
        hdr.ls_checksum = [0, 0];
        let mut raw = Vec::with_capacity(hdr.length as usize);
        raw.extend_from_slice(&hdr.encode());
        raw.extend_from_slice(&body_bytes);
        let csum = ospf_fletcher16(&raw);
        raw[16..18].copy_from_slice(&csum);
        raw
    }

    pub fn decode(raw: &[u8]) -> Option<(Self, usize)> {
        let hdr = OspfLsaHeader::decode(raw)?;
        let len = usize::from(hdr.length);
        if len < 20 || len > raw.len() {
            return None;
        }
        let body_raw = &raw[20..len];
        let body = match hdr.ls_type {
            1 if body_raw.len() >= 4 => {
                let flags = body_raw[0];
                let count = usize::from(u16::from_be_bytes([body_raw[2], body_raw[3]]));
                let mut links = Vec::new();
                let mut cur = &body_raw[4..];
                for _ in 0..count {
                    if cur.len() < 12 {
                        break;
                    }
                    let link_id = Ipv4Addr::new(cur[0], cur[1], cur[2], cur[3]);
                    let link_data = Ipv4Addr::new(cur[4], cur[5], cur[6], cur[7]);
                    let link_type = cur[8];
                    let tos_cnt = usize::from(cur[9]);
                    let metric = u16::from_be_bytes([cur[10], cur[11]]);
                    links.push(OspfRouterLink {
                        link_id,
                        link_data,
                        link_type,
                        metric,
                    });
                    let skip = 12 + tos_cnt * 4;
                    if skip > cur.len() {
                        break;
                    }
                    cur = &cur[skip..];
                }
                OspfLsaBody::Router { flags, links }
            }
            2 if body_raw.len() >= 4 => {
                let netmask = Ipv4Addr::new(body_raw[0], body_raw[1], body_raw[2], body_raw[3]);
                let attached_routers = body_raw[4..]
                    .chunks_exact(4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                    .collect();
                OspfLsaBody::Network {
                    netmask,
                    attached_routers,
                }
            }
            5 if body_raw.len() >= 16 => {
                let netmask = Ipv4Addr::new(body_raw[0], body_raw[1], body_raw[2], body_raw[3]);
                let m = u32::from_be_bytes([body_raw[4], body_raw[5], body_raw[6], body_raw[7]]);
                let e_bit = (m & 0x8000_0000) != 0;
                let metric = m & 0x00ff_ffff;
                let forwarding_addr =
                    Ipv4Addr::new(body_raw[8], body_raw[9], body_raw[10], body_raw[11]);
                let external_tag =
                    u32::from_be_bytes([body_raw[12], body_raw[13], body_raw[14], body_raw[15]]);
                OspfLsaBody::AsExternal {
                    netmask,
                    e_bit,
                    metric,
                    forwarding_addr,
                    external_tag,
                }
            }
            _ => return None,
        };
        Some((Self { header: hdr, body }, len))
    }
}

/// Encode an OSPFv2 Database Description packet (Type 2, RFC 2328 §A.3.3).
pub fn encode_ospf_dd(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    mtu: u16,
    flags: u8,
    seq: u32,
    headers: &[OspfLsaHeader],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + headers.len() * 20);
    body.extend_from_slice(&mtu.to_be_bytes());
    body.push(0x02); // Options: E-bit
    body.push(flags); // I=0x04 | M=0x02 | MS=0x01
    body.extend_from_slice(&seq.to_be_bytes());
    for h in headers {
        body.extend_from_slice(&h.encode());
    }
    finalize_ospf_header(2, router_id, area_id, &body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfDdParsed {
    flags: u8,
    seq: u32,
    headers: Vec<OspfLsaHeader>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn decode_ospf_dd_body(body: &[u8]) -> Option<OspfDdParsed> {
    if body.len() < 8 {
        return None;
    }
    let flags = body[3];
    let seq = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let headers = body[8..]
        .chunks_exact(20)
        .filter_map(OspfLsaHeader::decode)
        .collect();
    Some(OspfDdParsed {
        flags,
        seq,
        headers,
    })
}

/// Encode an OSPFv2 Link State Request packet (Type 3, RFC 2328 §A.3.4).
pub fn encode_ospf_lsr(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    requests: &[(u8, Ipv4Addr, Ipv4Addr)],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(requests.len() * 12);
    for &(ls_type, ls_id, adv_router) in requests {
        body.extend_from_slice(&u32::from(ls_type).to_be_bytes());
        body.extend_from_slice(&ls_id.octets());
        body.extend_from_slice(&adv_router.octets());
    }
    finalize_ospf_header(3, router_id, area_id, &body)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn decode_ospf_lsr_body(body: &[u8]) -> Vec<(u8, Ipv4Addr, Ipv4Addr)> {
    body.chunks_exact(12)
        .map(|c| {
            let ls_type = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u8;
            let ls_id = Ipv4Addr::new(c[4], c[5], c[6], c[7]);
            let adv = Ipv4Addr::new(c[8], c[9], c[10], c[11]);
            (ls_type, ls_id, adv)
        })
        .collect()
}

/// Encode an OSPFv2 Link State Update packet (Type 4, RFC 2328 §A.3.5).
pub fn encode_ospf_lsu_lsas(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    lsas: &[OspfLsa],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
    for lsa in lsas {
        body.extend_from_slice(&lsa.encode());
    }
    finalize_ospf_header(4, router_id, area_id, &body)
}

/// Decode an RFC 2328 Type 4 Link State Update packet.
pub fn decode_ospf_lsu_lsas(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, Vec<OspfLsa>)> {
    if pkt.len() < 28 || pkt[0] != 2 || pkt[1] != 4 {
        return None;
    }
    let rid = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let aid = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    let count = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]) as usize;
    let mut cur = &pkt[28..];
    let mut lsas = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let Some((lsa, used)) = OspfLsa::decode(cur) else {
            break;
        };
        lsas.push(lsa);
        cur = &cur[used..];
    }
    Some((rid, aid, lsas))
}

/// Encode an OSPFv2 Link State Acknowledgment packet (Type 5, RFC 2328 §A.3.6).
pub fn encode_ospf_lsack(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    headers: &[OspfLsaHeader],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(headers.len() * 20);
    for h in headers {
        body.extend_from_slice(&h.encode());
    }
    finalize_ospf_header(5, router_id, area_id, &body)
}

/// RFC 2328 §9.4 DR / BDR election on a broadcast segment (full two-pass algorithm).
/// `candidates` holds `(iface_ip, router_id, priority, claimed_dr, claimed_bdr)` with self at
/// index 0. Returns `(dr_ip, bdr_ip)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn elect_dr_bdr(candidates: &[(Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)]) -> (Ipv4Addr, Ipv4Addr) {
    let mut table: Vec<(Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)> = candidates
        .iter()
        .copied()
        .filter(|c| c.2 > 0)
        .collect();
    if table.is_empty() {
        return (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
    }

    let self_id = candidates.first().map(|c| c.0).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_self_dr = candidates.first().map(|c| c.3).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_self_bdr = candidates.first().map(|c| c.4).unwrap_or(Ipv4Addr::UNSPECIFIED);

    let run_pass = |rows: &[(Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)]| -> (Ipv4Addr, Ipv4Addr) {
        // Step 2: Elect BDR among eligible routers NOT declaring themselves DR.
        // Prefer those declaring themselves BDR; break ties by highest (priority, router_id).
        let non_dr: Vec<_> = rows.iter().copied().filter(|c| c.3 != c.0).collect();
        let bdr = non_dr
            .iter()
            .copied()
            .filter(|c| c.4 == c.0)
            .max_by_key(|c| (c.2, c.1))
            .or_else(|| non_dr.iter().copied().max_by_key(|c| (c.2, c.1)))
            .map_or(Ipv4Addr::UNSPECIFIED, |c| c.0);

        // Step 3: Elect DR among eligible routers declaring themselves DR; otherwise promote BDR.
        let dr = rows
            .iter()
            .copied()
            .filter(|c| c.3 == c.0)
            .max_by_key(|c| (c.2, c.1))
            .map_or(bdr, |c| c.0);

        (dr, bdr)
    };

    let (dr1, bdr1) = run_pass(&table);

    // Step 4: If DR was promoted from BDR (so dr1 == bdr1) OR self newly became / ceased to be
    // DR or BDR, update the table with the pass-1 outcome and repeat steps 2 & 3 so BDR is
    // re-elected excluding the newly elected DR.
    let promoted = !dr1.is_unspecified() && dr1 == bdr1;
    let self_role_changed = (orig_self_dr == self_id) != (dr1 == self_id)
        || (orig_self_bdr == self_id) != (bdr1 == self_id);

    if promoted || self_role_changed {
        for row in &mut table {
            if row.0 == dr1 {
                row.3 = dr1;
                if row.4 == dr1 {
                    row.4 = Ipv4Addr::UNSPECIFIED;
                }
            } else if row.0 == self_id {
                row.3 = dr1;
                row.4 = bdr1;
            }
        }
        run_pass(&table)
    } else {
        (dr1, bdr1)
    }
}

/// RFC 2328 §10.4 adjacency eligibility on a multi-access broadcast segment:
/// an adjacency (`ExStart` -> `Full`) is formed iff either router is DR or BDR.
/// Two `DROther` routers remain in `2-Way`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn should_form_ospf_adjacency(
    self_id: Ipv4Addr,
    nbr_id: Ipv4Addr,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
) -> bool {
    !dr.is_unspecified() && (self_id == dr || self_id == bdr || nbr_id == dr || nbr_id == bdr)
}

/// RFC 2328 §13.1 LSA recency comparison: returns `true` if `candidate` is strictly newer than
/// `existing`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lsa_is_newer(candidate: &OspfLsaHeader, existing: &OspfLsaHeader) -> bool {
    let c_seq = candidate.ls_seq as i32;
    let e_seq = existing.ls_seq as i32;
    if c_seq != e_seq {
        return c_seq > e_seq;
    }
    if candidate.ls_checksum != existing.ls_checksum {
        return candidate.ls_checksum > existing.ls_checksum;
    }
    if candidate.ls_age == OSPF_MAX_AGE && existing.ls_age != OSPF_MAX_AGE {
        return true;
    }
    false
}

/// Area Link State Database + RFC 2328 §16.1 Dijkstra SPF calculator.
#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfLsdb {
    lsas: HashMap<(u8, Ipv4Addr, Ipv4Addr), OspfLsa>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl OspfLsdb {
    fn install(&mut self, lsa: OspfLsa) -> bool {
        let key = lsa.header.key();
        if let Some(existing) = self.lsas.get(&key)
            && !lsa_is_newer(&lsa.header, &existing.header)
        {
            return false;
        }
        self.lsas.insert(key, lsa);
        true
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn headers(&self) -> Vec<OspfLsaHeader> {
        self.lsas.values().map(|l| l.header.clone()).collect()
    }

    /// Run Dijkstra SPF (RFC 2328 §16.1) rooted at `self_rid`.
    /// `direct_nbrs` maps neighbor `router_id -> neighbor_iface_ip` for directly attached
    /// segments, and `local_subnets` lists `(net, len)` directly connected to this router so we
    /// never install an OSPF route over a local connected subnet.
    /// Returns `(network, prefix_len, next_hop_ip)` for all reachable remote prefixes.
    fn compute_spf(
        &self,
        self_rid: Ipv4Addr,
        direct_nbrs: &HashMap<Ipv4Addr, Ipv4Addr>,
        local_subnets: &[(Ipv4Addr, u8)],
    ) -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        enum Vertex {
            Router(Ipv4Addr),
            Network(Ipv4Addr), // DR IP
        }

        let mut dist: HashMap<Vertex, u32> = HashMap::new();
        let mut first_hop: HashMap<Vertex, Ipv4Addr> = HashMap::new();
        let mut pq: BinaryHeap<(Reverse<u32>, Vertex)> = BinaryHeap::new();

        let root = Vertex::Router(self_rid);
        dist.insert(root, 0);
        pq.push((Reverse(0), root));

        while let Some((Reverse(cost), v)) = pq.pop() {
            if cost > dist.get(&v).copied().unwrap_or(u32::MAX) {
                continue;
            }
            match v {
                Vertex::Router(rid) => {
                    let Some(lsa) = self.lsas.get(&(1, rid, rid)) else {
                        continue;
                    };
                    let OspfLsaBody::Router { links, .. } = &lsa.body else {
                        continue;
                    };
                    for link in links {
                        let next_v = match link.link_type {
                            1 => Vertex::Router(link.link_id),
                            2 => Vertex::Network(link.link_id),
                            _ => continue,
                        };
                        let next_cost = cost.saturating_add(u32::from(link.metric));
                        if next_cost < dist.get(&next_v).copied().unwrap_or(u32::MAX) {
                            let hop = if v == root {
                                match next_v {
                                    Vertex::Router(nbr_rid) => direct_nbrs.get(&nbr_rid).copied(),
                                    Vertex::Network(_) => None,
                                }
                            } else {
                                first_hop.get(&v).copied()
                            };
                            dist.insert(next_v, next_cost);
                            if let Some(h) = hop {
                                first_hop.insert(next_v, h);
                            }
                            pq.push((Reverse(next_cost), next_v));
                        }
                    }
                }
                Vertex::Network(dr_ip) => {
                    // Find Network-LSA with ls_id == dr_ip.
                    let net_lsa = self
                        .lsas
                        .values()
                        .find(|l| l.header.ls_type == 2 && l.header.ls_id == dr_ip);
                    let Some(net_lsa) = net_lsa else {
                        continue;
                    };
                    let OspfLsaBody::Network {
                        attached_routers, ..
                    } = &net_lsa.body
                    else {
                        continue;
                    };
                    for &nbr_rid in attached_routers {
                        if nbr_rid == self_rid {
                            continue;
                        }
                        let next_v = Vertex::Router(nbr_rid);
                        if cost < dist.get(&next_v).copied().unwrap_or(u32::MAX) {
                            let hop = first_hop
                                .get(&v)
                                .copied()
                                .or_else(|| direct_nbrs.get(&nbr_rid).copied());
                            if let Some(h) = hop {
                                dist.insert(next_v, cost);
                                first_hop.insert(next_v, h);
                                pq.push((Reverse(cost), next_v));
                            }
                        }
                    }
                }
            }
        }

        // Extract reachable stub networks from every Router-LSA in the SPF tree, plus any
        // Type 5 AS-External LSAs (e.g. default-information originate).
        let mut best_routes: HashMap<(Ipv4Addr, u8), (u32, Ipv4Addr)> = HashMap::new();
        for (&v, &v_cost) in &dist {
            let Vertex::Router(rid) = v else {
                continue;
            };
            if rid == self_rid {
                continue;
            }
            let Some(hop) = first_hop.get(&v).copied() else {
                continue;
            };
            let Some(lsa) = self.lsas.get(&(1, rid, rid)) else {
                continue;
            };
            let OspfLsaBody::Router { links, .. } = &lsa.body else {
                continue;
            };
            for link in links {
                if link.link_type == 3 {
                    let pfx_len = mask_to_prefix_len(link.link_data);
                    let net = v4_network(link.link_id, pfx_len);
                    if local_subnets.contains(&(net, pfx_len)) {
                        continue;
                    }
                    let total = v_cost.saturating_add(u32::from(link.metric));
                    best_routes
                        .entry((net, pfx_len))
                        .and_modify(|cur| {
                            if total < cur.0 {
                                *cur = (total, hop);
                            }
                        })
                        .or_insert((total, hop));
                }
            }
        }

        for lsa in self.lsas.values() {
            if lsa.header.ls_type != 5 || lsa.header.adv_router == self_rid {
                continue;
            }
            let OspfLsaBody::AsExternal {
                netmask, metric, ..
            } = &lsa.body
            else {
                continue;
            };
            let Some(&asbr_cost) = dist.get(&Vertex::Router(lsa.header.adv_router)) else {
                continue;
            };
            let Some(hop) = first_hop.get(&Vertex::Router(lsa.header.adv_router)).copied() else {
                continue;
            };
            let pfx_len = mask_to_prefix_len(*netmask);
            let net = v4_network(lsa.header.ls_id, pfx_len);
            if local_subnets.contains(&(net, pfx_len)) {
                continue;
            }
            let total = asbr_cost.saturating_add(*metric);
            best_routes
                .entry((net, pfx_len))
                .and_modify(|cur| {
                    if total < cur.0 {
                        *cur = (total, hop);
                    }
                })
                .or_insert((total, hop));
        }

        let mut out: Vec<_> = best_routes
            .into_iter()
            .map(|((net, len), (_, hop))| (net, len, hop))
            .collect();
        out.sort();
        out
    }
}

/// A local interface enabled for OSPF by an `area <id> network <cidr>` statement matching one of
/// its configured addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OspfIface {
    ifname: String,
    local_ip: Ipv4Addr,
    prefix_len: u8,
    area_id: Ipv4Addr,
}

/// Decide which interfaces OSPF runs on.
///
/// `runtime` maps interface name to the addresses the kernel currently holds, as
/// `query_interfaces` reports them; it is empty when that lookup is unavailable (non-Linux, or a
/// failed query), in which case this falls back to the configured addresses alone.
///
/// Both sources are consulted because neither is sufficient on its own. The configuration is the
/// only place a not-yet-created interface appears, but an interface configured `address dhcp`
/// has no address there at all — its lease is held by the kernel and never written back to the
/// config, so matching on configuration alone made a DHCP interface permanently invisible to
/// OSPF no matter which `network` statement was written.
fn ospf_enabled_interfaces(
    config: &Config,
    runtime: &HashMap<String, Vec<String>>,
) -> Vec<OspfIface> {
    let mut out: Vec<OspfIface> = Vec::new();
    let ifaces = addressable_interfaces(config);

    for (aid_s, area_cfg) in &config.routing.ospf.area {
        let area_id = aid_s.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
        for net_s in &area_cfg.network {
            let Some((net_ip, net_len)) = parse_v4_cidr(net_s) else {
                continue;
            };
            for (ifname, cfg_addrs) in &ifaces {
                let mut candidates = parse_v4_addrs(*cfg_addrs);
                if let Some(live) = runtime.get(ifname) {
                    candidates.extend(parse_v4_addrs(live));
                }
                for (ip, pfx) in candidates {
                    if !v4_in_cidr(ip, net_ip, net_len) {
                        continue;
                    }
                    // Two `network` statements can cover the same address, and a static address
                    // also shows up in the kernel's list. Either would otherwise open a second
                    // socket on the interface and double every hello.
                    if out
                        .iter()
                        .any(|o| &o.ifname == ifname && o.local_ip == ip && o.area_id == area_id)
                    {
                        continue;
                    }
                    out.push(OspfIface {
                        ifname: ifname.clone(),
                        local_ip: ip,
                        prefix_len: pfx,
                        area_id,
                    });
                }
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum OspfNbrState {
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl OspfNbrState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Init => "Init",
            Self::TwoWay => "2-Way",
            Self::ExStart => "ExStart",
            Self::Exchange => "Exchange",
            Self::Loading => "Loading",
            Self::Full => "Full",
        }
    }
}

#[derive(Debug, Clone)]
struct OspfNeighborEntry {
    router_id: Ipv4Addr,
    area: Ipv4Addr,
    state: OspfNbrState,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    last_seen: Instant,
}

#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfNbrRfcState {
    priority: u8,
    claimed_dr: Ipv4Addr,
    claimed_bdr: Ipv4Addr,
    dd_seq: u32,
    is_master: bool,
}

impl Default for OspfNbrRfcState {
    fn default() -> Self {
        Self {
            priority: 1,
            claimed_dr: Ipv4Addr::UNSPECIFIED,
            claimed_bdr: Ipv4Addr::UNSPECIFIED,
            dd_seq: 0,
            is_master: false,
        }
    }
}

type OspfNeighborMap = Arc<Mutex<HashMap<(String, Ipv4Addr), OspfNeighborEntry>>>;
type OspfLearnedRoutes = Arc<Mutex<HashMap<(String, Ipv4Addr), Vec<(Ipv4Addr, u8)>>>>;

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfDdStepOutcome {
    need_lsr: Vec<(u8, Ipv4Addr, Ipv4Addr)>,
    send_dd_ack: Option<(u8, u32, Vec<OspfLsaHeader>)>,
    reached_full: bool,
}

/// Advance the OSPFv2 Database Description state machine for one received DD packet (RFC 2328 §10.6).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn step_ospf_dd(
    router_id: Ipv4Addr,
    nbr_rid: Ipv4Addr,
    dd: &OspfDdParsed,
    db: &OspfLsdb,
    rfc_st: &mut OspfNbrRfcState,
    state: &mut OspfNbrState,
) -> OspfDdStepOutcome {
    let mut need_lsr: Vec<(u8, Ipv4Addr, Ipv4Addr)> = Vec::new();
    let mut send_dd_ack: Option<(u8, u32, Vec<OspfLsaHeader>)> = None;
    let mut reached_full = false;

    if (dd.flags & 0x04) != 0 && (dd.flags & 0x01) != 0 {
        // ExStart negotiation (I=1, MS=1).
        if nbr_rid > router_id {
            rfc_st.is_master = false;
            rfc_st.dd_seq = dd.seq;
            *state = OspfNbrState::Exchange;
            send_dd_ack = Some((0x00, dd.seq, db.headers()));
        } else {
            rfc_st.is_master = true;
            if rfc_st.dd_seq == 0 {
                rfc_st.dd_seq = 1;
            }
            if *state == OspfNbrState::TwoWay {
                *state = OspfNbrState::ExStart;
            }
            send_dd_ack = Some((0x07, rfc_st.dd_seq, Vec::new()));
        }
    } else {
        let was_exstart = matches!(*state, OspfNbrState::TwoWay | OspfNbrState::ExStart);
        if was_exstart && router_id > nbr_rid {
            rfc_st.is_master = true;
        }
        for h in &dd.headers {
            let need = db
                .lsas
                .get(&h.key())
                .is_none_or(|cur| lsa_is_newer(h, &cur.header));
            if need {
                need_lsr.push(h.key());
            }
        }
        let was_full = *state == OspfNbrState::Full;
        if !was_exstart && (dd.flags & 0x02) == 0 && need_lsr.is_empty() {
            *state = OspfNbrState::Full;
            reached_full = !was_full;
        } else if !need_lsr.is_empty() {
            *state = OspfNbrState::Loading;
        } else {
            *state = OspfNbrState::Exchange;
        }

        if !rfc_st.is_master {
            // Per RFC 2328 §10.6, a Slave must acknowledge every Master DD packet
            // (including the final packet with M=0) by echoing dd.seq with I=0, M=0, MS=0.
            rfc_st.dd_seq = dd.seq;
            send_dd_ack = Some((0x00, dd.seq, Vec::new()));
        } else if was_exstart {
            // Per RFC 2328 §10.6, Master has just completed ExStart negotiation and must
            // send its own DD summary (I=0, M=0, MS=1) with dd_seq + 1.
            rfc_st.dd_seq = rfc_st.dd_seq.wrapping_add(1);
            send_dd_ack = Some((0x01, rfc_st.dd_seq, db.headers()));
        } else if (dd.flags & 0x02) != 0 {
            rfc_st.dd_seq = rfc_st.dd_seq.wrapping_add(1);
            send_dd_ack = Some((0x01, rfc_st.dd_seq, Vec::new()));
        }
    }

    OspfDdStepOutcome {
        need_lsr,
        send_dd_ack,
        reached_full,
    }
}

/// Forget every neighbour on `ifname` and withdraw the routes they taught us.
///
/// Called when an interface stops being OSPF-enabled — its address was removed, or a DHCP lease
/// expired into a different subnet. Without this the neighbours would sit in `show ospf` with a
/// dead timer nobody is running, and their routes would stay in the kernel forever: the
/// dead-interval aging that normally withdraws them lives in the per-interface task, which is
/// precisely what has just been stopped.
async fn drop_interface_state(
    ifname: &str,
    neighbors: &OspfNeighborMap,
    learned: &OspfLearnedRoutes,
    status: &DynamicRoutingStatus,
    logger: &LogRingBuffer,
) {
    let gone: Vec<Ipv4Addr> = {
        let mut guard = neighbors.lock().expect("ospf neighbor lock");
        let mut gone = Vec::new();
        guard.retain(|(n, nbr_ip), _| {
            if n == ifname {
                gone.push(*nbr_ip);
                false
            } else {
                true
            }
        });
        gone
    };

    for nbr_ip in &gone {
        let routes = learned
            .lock()
            .expect("ospf learned-routes lock")
            .remove(&(ifname.to_owned(), *nbr_ip));
        for (net, len) in routes.unwrap_or_default() {
            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                &format!("{net}/{len}"),
                IpAddr::V4(*nbr_ip),
                bramble_dataplane::RTPROT_OSPF,
            )
            .await;
        }
        logger.log(
            SyslogLevel::Warning,
            "ospf",
            format!("neighbor {nbr_ip} on `{ifname}` Down (interface left OSPF)"),
        );
    }

    if !gone.is_empty() {
        rebuild_ospf_status(neighbors, status);
    }
}

fn rebuild_ospf_status(neighbors: &OspfNeighborMap, status: &DynamicRoutingStatus) {
    let guard = neighbors.lock().expect("ospf neighbor lock");
    let snap: Vec<OspfNeighborStatus> = guard
        .iter()
        .map(|((_ifname, nbr_ip), entry)| OspfNeighborStatus {
            router_id: entry.router_id.to_string(),
            neighbor_ip: nbr_ip.to_string(),
            area: entry.area.to_string(),
            state: entry.state.as_str().to_string(),
        })
        .collect();
    drop(guard);
    status.set_ospf(snap);
}

/// Run the background OSPFv2 Hello daemon: real Hello exchange (RFC 2328 Section 10) over a raw
/// `IPPROTO_OSPF` socket joined to `224.0.0.5` on every interface an `area network` statement
/// matches, plus the simplified stub-network flood described on [`encode_ospf_lsu`].
pub async fn run_ospf_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let ospf = &config.routing.ospf;
    if ospf.area.is_empty() && ospf.router_id.is_none() {
        return;
    }
    let router_id = ospf
        .router_id
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
    let passive = ospf.passive_interface.clone();

    let neighbors: OspfNeighborMap = Arc::new(Mutex::new(HashMap::new()));
    let learned: OspfLearnedRoutes = Arc::new(Mutex::new(HashMap::new()));
    let lsdb: Arc<Mutex<OspfLsdb>> = Arc::new(Mutex::new(OspfLsdb::default()));
    let installed_spf: Arc<tokio::sync::Mutex<HashMap<(Ipv4Addr, u8), Ipv4Addr>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let default_orig = ospf.default_information_originate;

    let mut running: Vec<OspfIface> = Vec::new();
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut warned_empty = false;
    let mut first_pass = true;

    loop {
        let runtime = runtime_interface_addrs(&logger).await;
        let enabled = ospf_enabled_interfaces(&config, &runtime);

        // `first_pass` forces one trip through here even when nothing is enabled, so a
        // configuration that matches no interface still says so once; after that only a real
        // change does anything.
        if first_pass || enabled != running {
            // Respawn the whole set rather than diffing it. `flood_networks` is derived from
            // every enabled interface, so an interface appearing changes what the others should
            // advertise; patching the set in place would leave the existing tasks flooding a
            // stale list. The set changes rarely — a lease arriving, an address removed — and an
            // adjacency re-forms within a hello interval, so the churn is cheap and the result
            // is always self-consistent.
            for h in handles.drain(..) {
                h.abort();
            }
            for old in &running {
                if !enabled.iter().any(|n| n.ifname == old.ifname) {
                    drop_interface_state(&old.ifname, &neighbors, &learned, &status, &logger).await;
                }
            }

            if enabled.is_empty() {
                // Only once per transition: this loop runs every few seconds and the condition
                // is usually a standing misconfiguration, not news.
                if !warned_empty {
                    logger.log(
                        SyslogLevel::Warning,
                        "ospf",
                        "OSPF configured but no local interface address matches any area network \
                         statement"
                            .to_string(),
                    );
                    warned_empty = true;
                }
            } else {
                warned_empty = false;
                // Name the interfaces, not just the count. Which interface OSPF chose is the
                // first thing worth knowing when no neighbour appears, and a count of 1 on a
                // two-NIC box says nothing about whether it picked the one that reaches a peer.
                let desc = enabled
                    .iter()
                    .map(|i| format!("{}({}/{})", i.ifname, i.local_ip, i.prefix_len))
                    .collect::<Vec<_>>()
                    .join(", ");
                logger.log(
                    SyslogLevel::Info,
                    "ospf",
                    if first_pass {
                        format!("OSPFv2 daemon started (router-id {router_id}) on {desc}")
                    } else {
                        format!("OSPFv2 interfaces changed (router-id {router_id}), now on {desc}")
                    },
                );

                let local_networks: Vec<(Ipv4Addr, u8)> = enabled
                    .iter()
                    .map(|i| (v4_network(i.local_ip, i.prefix_len), i.prefix_len))
                    .collect();

                for iface in enabled.iter().cloned() {
                    let is_passive = passive.iter().any(|p| p == &iface.ifname);
                    let iface_net = v4_network(iface.local_ip, iface.prefix_len);
                    let flood_networks: Vec<(Ipv4Addr, u8)> = local_networks
                        .iter()
                        .copied()
                        .filter(|&(n, l)| !(n == iface_net && l == iface.prefix_len))
                        .collect();
                    let nb = neighbors.clone();
                    let lr = learned.clone();
                    let st = status.clone();
                    let log = logger.clone();
                    let db = lsdb.clone();
                    let spf_fib = installed_spf.clone();
                    let local_nets_c = local_networks.clone();
                    #[cfg(target_os = "linux")]
                    handles.push(tokio::spawn(run_ospf_interface_linux(
                        iface,
                        router_id,
                        is_passive,
                        default_orig,
                        flood_networks,
                        local_nets_c,
                        nb,
                        lr,
                        db,
                        spf_fib,
                        st,
                        log,
                    )));
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (
                            iface,
                            is_passive,
                            default_orig,
                            flood_networks,
                            local_nets_c,
                            nb,
                            lr,
                            db,
                            spf_fib,
                            st,
                            log,
                        );
                    }
                }
            }

            running = enabled;
            first_pass = false;
        }

        tokio::time::sleep(Duration::from_secs(OSPF_IFACE_RESCAN_SECS)).await;
    }
}

    #[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_ospf_interface_linux(
    iface: OspfIface,
    router_id: Ipv4Addr,
    passive: bool,
    default_originate: bool,
    _flood_networks: Vec<(Ipv4Addr, u8)>,
    local_networks: Vec<(Ipv4Addr, u8)>,
    neighbors: OspfNeighborMap,
    _learned: OspfLearnedRoutes,
    lsdb: Arc<Mutex<OspfLsdb>>,
    installed_spf: Arc<tokio::sync::Mutex<HashMap<(Ipv4Addr, u8), Ipv4Addr>>>,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    use std::os::unix::io::RawFd;

    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, OSPF_PROTO) };
    if sock < 0 {
        logger.log(
            SyslogLevel::Error,
            "ospf",
            format!(
                "`{}`: failed to open raw OSPF socket (need CAP_NET_RAW)",
                iface.ifname
            ),
        );
        return;
    }

    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = FdGuard(sock);

    unsafe {
        let c_if = std::ffi::CString::new(iface.ifname.as_str()).unwrap_or_default();
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            (iface.ifname.len() + 1) as libc::socklen_t,
        );
        let ttl: libc::c_int = 1;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_TTL,
            &ttl as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let loop_flag: libc::c_int = 0;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_LOOP,
            &loop_flag as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Join and transmit on *this* interface. `imr_interface` was INADDR_ANY, which leaves
        // the choice to the route for 224.0.0.5, so on a box with more than one OSPF interface
        // every join landed on whichever one that route picked.
        let local = libc::in_addr {
            s_addr: u32::from_ne_bytes(iface.local_ip.octets()),
        };
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &local as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
        );
        let mreq = libc::ip_mreq {
            imr_multiaddr: libc::in_addr {
                s_addr: u32::from_ne_bytes(OSPF_ALL_SPF.octets()),
            },
            imr_interface: local,
        };
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ip_mreq>() as libc::socklen_t,
        );
        let flags = libc::fcntl(sock, libc::F_GETFL, 0);
        libc::fcntl(sock, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    let netmask = prefix_len_to_mask(iface.prefix_len);
    let _dst = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(OSPF_ALL_SPF.octets()),
        },
        sin_zero: [0; 8],
    };

    let mut last_hello = Instant::now() - Duration::from_secs(OSPF_HELLO_INTERVAL);
    let mut last_lsa_refresh = Instant::now() - Duration::from_secs(OSPF_HELLO_INTERVAL * 3);
    let wait_started = Instant::now();
    let mut waiting = true;
    let mut joined_all_dr = false;
    let mut lsa_seq = OSPF_INITIAL_SEQ;
    let mut dr_ip = Ipv4Addr::UNSPECIFIED;
    let mut bdr_ip = Ipv4Addr::UNSPECIFIED;
    let mut nbr_rfc: HashMap<Ipv4Addr, OspfNbrRfcState> = HashMap::new();
    let mut buf = [0u8; 2048];
    let local_mcast_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(iface.local_ip.octets()),
    };

    let sync_all_dr_group = |want: bool, joined: &mut bool| {
        if want == *joined {
            return;
        }
        let mreq_dr = libc::ip_mreq {
            imr_multiaddr: libc::in_addr {
                s_addr: u32::from_ne_bytes(OSPF_ALL_DR.octets()),
            },
            imr_interface: local_mcast_addr,
        };
        let opt = if want {
            libc::IP_ADD_MEMBERSHIP
        } else {
            libc::IP_DROP_MEMBERSHIP
        };
        unsafe {
            libc::setsockopt(
                sock,
                libc::IPPROTO_IP,
                opt,
                &mreq_dr as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::ip_mreq>() as libc::socklen_t,
            );
        }
        *joined = want;
    };

    let send_pkt = |pkt: &[u8], dest_ip: Ipv4Addr| {
        let to = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(dest_ip.octets()),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            libc::sendto(
                sock,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &to as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
    };

    let sync_spf_fib = || async {
        let direct_nbrs: HashMap<Ipv4Addr, Ipv4Addr> = {
            let guard = neighbors.lock().expect("ospf neighbor lock");
            guard
                .iter()
                .filter(|(_, e)| e.state == OspfNbrState::Full)
                .map(|((_, nip), e)| (e.router_id, *nip))
                .collect()
        };
        let desired_vec = {
            let db = lsdb.lock().expect("ospf lsdb lock");
            db.compute_spf(router_id, &direct_nbrs, &local_networks)
        };
        let desired: HashMap<(Ipv4Addr, u8), Ipv4Addr> = desired_vec
            .into_iter()
            .map(|(n, l, gw)| ((n, l), gw))
            .collect();
        let mut fib = installed_spf.lock().await;
        let to_withdraw: Vec<_> = fib
            .iter()
            .filter(|(k, gw)| desired.get(k) != Some(*gw))
            .map(|(k, gw)| (*k, *gw))
            .collect();
        for ((net, len), gw) in to_withdraw {
            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                &format!("{net}/{len}"),
                IpAddr::V4(gw),
                bramble_dataplane::RTPROT_OSPF,
            )
            .await;
            fib.remove(&(net, len));
        }
        for ((net, len), gw) in &desired {
            if fib.get(&(*net, *len)) != Some(gw) {
                if let Err(e) = bramble_dataplane::install_dynamic_route_async(
                    &format!("{net}/{len}"),
                    IpAddr::V4(*gw),
                    bramble_dataplane::RTPROT_OSPF,
                )
                .await
                {
                    logger.log(
                        SyslogLevel::Warning,
                        "ospf",
                        format!("SPF route {net}/{len} via {gw}: {e}"),
                    );
                } else {
                    fib.insert((*net, *len), *gw);
                }
            }
        }
    };

    let originate_self_lsas = |seq: &mut u32, cur_dr: Ipv4Addr| -> Vec<OspfLsa> {
        let mut links = Vec::new();
        for &(net, len) in &local_networks {
            links.push(OspfRouterLink {
                link_id: net,
                link_data: prefix_len_to_mask(len),
                link_type: 3, // Stub network
                metric: 10,
            });
        }
        let has_full_on_dr = !cur_dr.is_unspecified() && {
            let guard = neighbors.lock().expect("ospf neighbor lock");
            guard
                .iter()
                .any(|((ifn, _), e)| ifn == &iface.ifname && e.state == OspfNbrState::Full)
        };
        if has_full_on_dr {
            links.push(OspfRouterLink {
                link_id: cur_dr,
                link_data: iface.local_ip,
                link_type: 2, // Transit link to DR
                metric: 10,
            });
        }
        let mut out = vec![OspfLsa::build(
            router_id,
            router_id,
            *seq,
            OspfLsaBody::Router { flags: 0, links },
        )];
        if cur_dr == iface.local_ip {
            let mut attached = vec![router_id];
            {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                for ((ifn, _), e) in guard.iter() {
                    if ifn == &iface.ifname
                        && e.state == OspfNbrState::Full
                        && !attached.contains(&e.router_id)
                    {
                        attached.push(e.router_id);
                    }
                }
            }
            out.push(OspfLsa::build(
                iface.local_ip,
                router_id,
                *seq,
                OspfLsaBody::Network {
                    netmask,
                    attached_routers: attached,
                },
            ));
        }
        if default_originate {
            out.push(OspfLsa::build(
                Ipv4Addr::UNSPECIFIED,
                router_id,
                *seq,
                OspfLsaBody::AsExternal {
                    netmask: Ipv4Addr::UNSPECIFIED,
                    e_bit: true,
                    metric: 1,
                    forwarding_addr: Ipv4Addr::UNSPECIFIED,
                    external_tag: 0,
                },
            ));
        }
        *seq = seq.wrapping_add(1);
        let mut db = lsdb.lock().expect("ospf lsdb lock");
        for lsa in &out {
            db.install(lsa.clone());
        }
        out
    };

    let _ = originate_self_lsas(&mut lsa_seq, dr_ip);

    loop {
        let mut dead: Vec<Ipv4Addr> = Vec::new();
        {
            let mut guard = neighbors.lock().expect("ospf neighbor lock");
            guard.retain(|(ifname, nbr_ip), entry| {
                if ifname != &iface.ifname {
                    return true;
                }
                let alive = entry.last_seen.elapsed() < Duration::from_secs(OSPF_DEAD_INTERVAL);
                if !alive {
                    dead.push(*nbr_ip);
                }
                alive
            });
        }
        for nbr_ip in &dead {
            nbr_rfc.remove(nbr_ip);
            logger.log(
                SyslogLevel::Warning,
                "ospf",
                format!(
                    "neighbor {nbr_ip} on `{}` Down (dead timer expired)",
                    iface.ifname
                ),
            );
        }
        if !dead.is_empty() {
            if !waiting {
                let mut candidates = vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
                {
                    let guard = neighbors.lock().expect("ospf neighbor lock");
                    for ((ifn, nip), entry) in guard.iter() {
                        if ifn != &iface.ifname {
                            continue;
                        }
                        if matches!(
                            entry.state,
                            OspfNbrState::TwoWay
                                | OspfNbrState::ExStart
                                | OspfNbrState::Exchange
                                | OspfNbrState::Loading
                                | OspfNbrState::Full
                        ) {
                            let st = nbr_rfc.get(nip).cloned().unwrap_or_default();
                            candidates.push((
                                *nip,
                                entry.router_id,
                                st.priority,
                                st.claimed_dr,
                                st.claimed_bdr,
                            ));
                        }
                    }
                }
                let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
                if (new_dr, new_bdr) != (dr_ip, bdr_ip) {
                    dr_ip = new_dr;
                    bdr_ip = new_bdr;
                    sync_all_dr_group(
                        dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                        &mut joined_all_dr,
                    );
                    logger.log(
                        SyslogLevel::Notice,
                        "ospf",
                        format!(
                            "DR/BDR re-elected on `{}` after neighbor loss: DR={dr_ip}, BDR={bdr_ip}",
                            iface.ifname
                        ),
                    );
                    let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
                    {
                        let mut guard = neighbors.lock().expect("ospf neighbor lock");
                        for ((ifn, nip), entry) in guard.iter_mut() {
                            if ifn != &iface.ifname {
                                continue;
                            }
                            let want_adj =
                                should_form_ospf_adjacency(iface.local_ip, *nip, dr_ip, bdr_ip);
                            if entry.state == OspfNbrState::TwoWay && want_adj {
                                entry.state = OspfNbrState::ExStart;
                                let st = nbr_rfc.entry(*nip).or_default();
                                if st.dd_seq == 0 {
                                    st.dd_seq = 1;
                                }
                                to_exstart.push((*nip, st.dd_seq));
                            } else if !want_adj
                                && matches!(
                                    entry.state,
                                    OspfNbrState::ExStart
                                        | OspfNbrState::Exchange
                                        | OspfNbrState::Loading
                                        | OspfNbrState::Full
                                )
                            {
                                entry.state = OspfNbrState::TwoWay;
                            }
                        }
                    }
                    if !passive {
                        for (nip, seq) in to_exstart {
                            let dd = encode_ospf_dd(router_id, iface.area_id, 1500, 0x07, seq, &[]);
                            send_pkt(&dd, nip);
                        }
                        let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                        let lsu_dst = if dr_ip == iface.local_ip || bdr_ip == iface.local_ip {
                            OSPF_ALL_SPF
                        } else {
                            OSPF_ALL_DR
                        };
                        let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                        send_pkt(&pkt, lsu_dst);
                    }
                }
            }
            rebuild_ospf_status(&neighbors, &status);
            sync_spf_fib().await;
        }

        // RFC 2328 §9.3 WaitTimer expiry exits Waiting state and runs initial DR/BDR election.
        if waiting && wait_started.elapsed() >= Duration::from_secs(OSPF_DEAD_INTERVAL) {
            waiting = false;
            let mut candidates = vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
            {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                for ((ifn, nip), entry) in guard.iter() {
                    if ifn != &iface.ifname {
                        continue;
                    }
                    if matches!(
                        entry.state,
                        OspfNbrState::TwoWay
                            | OspfNbrState::ExStart
                            | OspfNbrState::Exchange
                            | OspfNbrState::Loading
                            | OspfNbrState::Full
                    ) {
                        let st = nbr_rfc.get(nip).cloned().unwrap_or_default();
                        candidates.push((
                            *nip,
                            entry.router_id,
                            st.priority,
                            st.claimed_dr,
                            st.claimed_bdr,
                        ));
                    }
                }
            }
            let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
            dr_ip = new_dr;
            bdr_ip = new_bdr;
            sync_all_dr_group(
                dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                &mut joined_all_dr,
            );
            logger.log(
                SyslogLevel::Notice,
                "ospf",
                format!(
                    "WaitTimer expired on `{}`: elected DR={dr_ip}, BDR={bdr_ip}",
                    iface.ifname
                ),
            );
            let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
            {
                let mut guard = neighbors.lock().expect("ospf neighbor lock");
                for ((ifn, nip), entry) in guard.iter_mut() {
                    if ifn != &iface.ifname {
                        continue;
                    }
                    if entry.state == OspfNbrState::TwoWay
                        && should_form_ospf_adjacency(iface.local_ip, *nip, dr_ip, bdr_ip)
                    {
                        entry.state = OspfNbrState::ExStart;
                        let st = nbr_rfc.entry(*nip).or_default();
                        if st.dd_seq == 0 {
                            st.dd_seq = 1;
                        }
                        to_exstart.push((*nip, st.dd_seq));
                    }
                }
            }
            if !passive {
                for (nip, seq) in to_exstart {
                    let dd = encode_ospf_dd(router_id, iface.area_id, 1500, 0x07, seq, &[]);
                    send_pkt(&dd, nip);
                }
            }
            rebuild_ospf_status(&neighbors, &status);
        }

        if !passive && last_hello.elapsed() >= Duration::from_secs(OSPF_HELLO_INTERVAL) {
            let mut candidates = vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
            let known: Vec<Ipv4Addr> = {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                guard
                    .iter()
                    .filter(|(key, _)| key.0 == iface.ifname)
                    .map(|((_, nip), entry)| {
                        let st = nbr_rfc.get(nip).cloned().unwrap_or_default();
                        if matches!(
                            entry.state,
                            OspfNbrState::TwoWay
                                | OspfNbrState::ExStart
                                | OspfNbrState::Exchange
                                | OspfNbrState::Loading
                                | OspfNbrState::Full
                        ) {
                            candidates.push((
                                *nip,
                                entry.router_id,
                                st.priority,
                                st.claimed_dr,
                                st.claimed_bdr,
                            ));
                        }
                        entry.router_id
                    })
                    .collect()
            };
            if !waiting {
                let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
                if (new_dr, new_bdr) != (dr_ip, bdr_ip) {
                    dr_ip = new_dr;
                    bdr_ip = new_bdr;
                    sync_all_dr_group(
                        dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                        &mut joined_all_dr,
                    );
                    let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
                    {
                        let mut guard = neighbors.lock().expect("ospf neighbor lock");
                        for ((ifn, nip), entry) in guard.iter_mut() {
                            if ifn != &iface.ifname {
                                continue;
                            }
                            let want_adj =
                                should_form_ospf_adjacency(iface.local_ip, *nip, dr_ip, bdr_ip);
                            if entry.state == OspfNbrState::TwoWay && want_adj {
                                entry.state = OspfNbrState::ExStart;
                                let st = nbr_rfc.entry(*nip).or_default();
                                if st.dd_seq == 0 {
                                    st.dd_seq = 1;
                                }
                                to_exstart.push((*nip, st.dd_seq));
                            } else if !want_adj
                                && matches!(
                                    entry.state,
                                    OspfNbrState::ExStart
                                        | OspfNbrState::Exchange
                                        | OspfNbrState::Loading
                                        | OspfNbrState::Full
                                )
                            {
                                entry.state = OspfNbrState::TwoWay;
                            }
                        }
                    }
                    for (nip, seq) in to_exstart {
                        let dd = encode_ospf_dd(router_id, iface.area_id, 1500, 0x07, seq, &[]);
                        send_pkt(&dd, nip);
                    }
                    rebuild_ospf_status(&neighbors, &status);
                }
            }
            let pkt = encode_ospf_hello_full(
                router_id,
                iface.area_id,
                netmask,
                OSPF_HELLO_INTERVAL as u16,
                OSPF_DEAD_INTERVAL as u32,
                1,
                dr_ip,
                bdr_ip,
                &known,
            );
            send_pkt(&pkt, OSPF_ALL_SPF);
            last_hello = Instant::now();
        }

        if !passive && last_lsa_refresh.elapsed() >= Duration::from_secs(OSPF_HELLO_INTERVAL * 3) {
            let has_full = {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                guard
                    .iter()
                    .any(|(key, entry)| key.0 == iface.ifname && entry.state == OspfNbrState::Full)
            };
            if has_full {
                let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                let lsu_dst = if dr_ip == iface.local_ip || bdr_ip == iface.local_ip {
                    OSPF_ALL_SPF
                } else {
                    OSPF_ALL_DR
                };
                let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                send_pkt(&pkt, lsu_dst);
            }
            last_lsa_refresh = Instant::now();
        }

        let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut slen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                sock,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut src as *mut _ as *mut libc::sockaddr,
                &mut slen,
            )
        };
        if n > 20 {
            let ihl = usize::from(buf[0] & 0x0F) * 4;
            if (n as usize) > ihl {
                let payload = &buf[ihl..n as usize];
                let src_ip = Ipv4Addr::from(src.sin_addr.s_addr.to_ne_bytes());
                if src_ip != iface.local_ip
                    && let Some((ptype, rid, aid, body)) =
                        validate_ospf_packet(payload, iface.area_id)
                {
                    let key = (iface.ifname.clone(), src_ip);
                    match ptype {
                        1 => {
                            if let Some(h) = decode_ospf_hello_full(payload)
                                && h.netmask == netmask
                                && h.hello_interval == OSPF_HELLO_INTERVAL as u16
                                && h.dead_interval == OSPF_DEAD_INTERVAL as u32
                            {
                                let saw_us = h.neighbors.contains(&router_id);
                                let (prev_claimed_dr, prev_claimed_bdr, dd_seq_for_nbr) = {
                                    let rfc_st = nbr_rfc.entry(src_ip).or_default();
                                    let prev_dr = rfc_st.claimed_dr;
                                    let prev_bdr = rfc_st.claimed_bdr;
                                    rfc_st.priority = h.priority;
                                    rfc_st.claimed_dr = h.dr;
                                    rfc_st.claimed_bdr = h.bdr;
                                    if rfc_st.dd_seq == 0 {
                                        rfc_st.dd_seq = 1;
                                    }
                                    (prev_dr, prev_bdr, rfc_st.dd_seq)
                                };

                                // RFC 2328 §9.3 BackupSeen triggers immediate DR/BDR election
                                // out of Waiting state when a neighbor already claims BDR, or
                                // claims DR with no BDR.
                                let backup_seen = waiting
                                    && saw_us
                                    && (h.bdr == src_ip
                                        || (h.dr == src_ip && h.bdr.is_unspecified()));
                                let nbr_dr_changed =
                                    prev_claimed_dr != h.dr || prev_claimed_bdr != h.bdr;

                                let mut start_exstart = false;
                                let prev_state = {
                                    let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                    let prev = guard.get(&key).map(|e| e.state);
                                    let want_adj = !waiting
                                        && should_form_ospf_adjacency(
                                            iface.local_ip,
                                            src_ip,
                                            dr_ip,
                                            bdr_ip,
                                        );
                                    let new_state = match (saw_us, prev) {
                                        (false, _) => OspfNbrState::Init,
                                        (
                                            true,
                                            None | Some(OspfNbrState::Init) | Some(OspfNbrState::TwoWay),
                                        ) if want_adj => {
                                            start_exstart = true;
                                            OspfNbrState::ExStart
                                        }
                                        (true, None | Some(OspfNbrState::Init)) => {
                                            OspfNbrState::TwoWay
                                        }
                                        (true, Some(s)) => s,
                                    };
                                    guard.insert(
                                        key.clone(),
                                        OspfNeighborEntry {
                                            router_id: rid,
                                            area: aid,
                                            state: new_state,
                                            last_seen: Instant::now(),
                                        },
                                    );
                                    (prev, new_state)
                                };
                                if prev_state.0 != Some(prev_state.1) {
                                    logger.log(
                                        SyslogLevel::Notice,
                                        "ospf",
                                        format!(
                                            "neighbor {rid} ({src_ip}) on `{}` -> {}",
                                            iface.ifname,
                                            prev_state.1.as_str()
                                        ),
                                    );
                                    rebuild_ospf_status(&neighbors, &status);
                                }
                                if backup_seen || (!waiting && saw_us && nbr_dr_changed) {
                                    if backup_seen {
                                        waiting = false;
                                    }
                                    let mut candidates =
                                        vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
                                    {
                                        let guard = neighbors.lock().expect("ospf neighbor lock");
                                        for ((ifn, nip), entry) in guard.iter() {
                                            if ifn != &iface.ifname {
                                                continue;
                                            }
                                            if matches!(
                                                entry.state,
                                                OspfNbrState::TwoWay
                                                    | OspfNbrState::ExStart
                                                    | OspfNbrState::Exchange
                                                    | OspfNbrState::Loading
                                                    | OspfNbrState::Full
                                            ) {
                                                let st =
                                                    nbr_rfc.get(nip).cloned().unwrap_or_default();
                                                candidates.push((
                                                    *nip,
                                                    entry.router_id,
                                                    st.priority,
                                                    st.claimed_dr,
                                                    st.claimed_bdr,
                                                ));
                                            }
                                        }
                                    }
                                    let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
                                    if (new_dr, new_bdr) != (dr_ip, bdr_ip) {
                                        dr_ip = new_dr;
                                        bdr_ip = new_bdr;
                                        sync_all_dr_group(
                                            dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                                            &mut joined_all_dr,
                                        );
                                        logger.log(
                                            SyslogLevel::Notice,
                                            "ospf",
                                            format!(
                                                "DR/BDR elected on `{}`: DR={dr_ip}, BDR={bdr_ip}",
                                                iface.ifname
                                            ),
                                        );
                                        let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
                                        {
                                            let mut guard =
                                                neighbors.lock().expect("ospf neighbor lock");
                                            for ((ifn, nip), entry) in guard.iter_mut() {
                                                if ifn != &iface.ifname {
                                                    continue;
                                                }
                                                let want_adj = should_form_ospf_adjacency(
                                                    iface.local_ip,
                                                    *nip,
                                                    dr_ip,
                                                    bdr_ip,
                                                );
                                                if entry.state == OspfNbrState::TwoWay && want_adj {
                                                    entry.state = OspfNbrState::ExStart;
                                                    let st = nbr_rfc.entry(*nip).or_default();
                                                    if st.dd_seq == 0 {
                                                        st.dd_seq = 1;
                                                    }
                                                    to_exstart.push((*nip, st.dd_seq));
                                                } else if !want_adj
                                                    && matches!(
                                                        entry.state,
                                                        OspfNbrState::ExStart
                                                            | OspfNbrState::Exchange
                                                            | OspfNbrState::Loading
                                                            | OspfNbrState::Full
                                                    )
                                                {
                                                    entry.state = OspfNbrState::TwoWay;
                                                }
                                            }
                                        }
                                        if !passive {
                                            for (nip, seq) in to_exstart {
                                                let dd = encode_ospf_dd(
                                                    router_id,
                                                    iface.area_id,
                                                    1500,
                                                    0x07,
                                                    seq,
                                                    &[],
                                                );
                                                send_pkt(&dd, nip);
                                            }
                                        }
                                        rebuild_ospf_status(&neighbors, &status);
                                    }
                                }
                                if start_exstart && !passive {
                                    let dd = encode_ospf_dd(
                                        router_id,
                                        iface.area_id,
                                        1500,
                                        0x07,
                                        dd_seq_for_nbr,
                                        &[],
                                    );
                                    send_pkt(&dd, src_ip);
                                }
                            }
                        }
                        2 => {
                            if let Some(dd) = decode_ospf_dd_body(body) {
                                let mut outcome = OspfDdStepOutcome {
                                    need_lsr: Vec::new(),
                                    send_dd_ack: None,
                                    reached_full: false,
                                };
                                {
                                    let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                    if let Some(entry) = guard.get_mut(&key) {
                                        entry.last_seen = Instant::now();
                                        let rfc_st = nbr_rfc.entry(src_ip).or_default();
                                        let db = lsdb.lock().expect("ospf lsdb lock");
                                        outcome = step_ospf_dd(
                                            router_id,
                                            rid,
                                            &dd,
                                            &db,
                                            rfc_st,
                                            &mut entry.state,
                                        );
                                    }
                                }
                                let OspfDdStepOutcome {
                                    need_lsr,
                                    send_dd_ack,
                                    reached_full,
                                } = outcome;
                                if !passive {
                                    if let Some((flags, seq, hdrs)) = send_dd_ack {
                                        let pkt = encode_ospf_dd(
                                            router_id,
                                            iface.area_id,
                                            1500,
                                            flags,
                                            seq,
                                            &hdrs,
                                        );
                                        send_pkt(&pkt, src_ip);
                                    }
                                    if !need_lsr.is_empty() {
                                        let pkt = encode_ospf_lsr(router_id, iface.area_id, &need_lsr);
                                        send_pkt(&pkt, src_ip);
                                    }
                                }
                                if reached_full {
                                    logger.log(
                                        SyslogLevel::Notice,
                                        "ospf",
                                        format!("neighbor {rid} ({src_ip}) on `{}` -> Full", iface.ifname),
                                    );
                                    rebuild_ospf_status(&neighbors, &status);
                                    let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                                    if !passive {
                                        let lsu_dst = if dr_ip == iface.local_ip
                                            || bdr_ip == iface.local_ip
                                        {
                                            OSPF_ALL_SPF
                                        } else {
                                            OSPF_ALL_DR
                                        };
                                        let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                                        send_pkt(&pkt, lsu_dst);
                                    }
                                    sync_spf_fib().await;
                                }
                            }
                        }
                        3 => {
                            let reqs = decode_ospf_lsr_body(body);
                            let lsas: Vec<OspfLsa> = {
                                let db = lsdb.lock().expect("ospf lsdb lock");
                                reqs.into_iter()
                                    .filter_map(|k| db.lsas.get(&k).cloned())
                                    .collect()
                            };
                            if !lsas.is_empty() && !passive {
                                let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                                send_pkt(&pkt, src_ip);
                            }
                        }
                        4 => {
                            if let Some((_, _, lsas)) = decode_ospf_lsu_lsas(payload) {
                                let mut ack_hdrs = Vec::new();
                                let mut any_new = false;
                                {
                                    let mut db = lsdb.lock().expect("ospf lsdb lock");
                                    for lsa in lsas {
                                        ack_hdrs.push(lsa.header.clone());
                                        if db.install(lsa) {
                                            any_new = true;
                                        }
                                    }
                                }
                                if !ack_hdrs.is_empty() && !passive {
                                    let ack_dst = if dr_ip == iface.local_ip
                                        || bdr_ip == iface.local_ip
                                    {
                                        OSPF_ALL_SPF
                                    } else {
                                        OSPF_ALL_DR
                                    };
                                    let ack = encode_ospf_lsack(router_id, iface.area_id, &ack_hdrs);
                                    send_pkt(&ack, ack_dst);
                                }
                                let mut reached_full = false;
                                {
                                    let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                    if let Some(e) = guard.get_mut(&key) {
                                        e.last_seen = Instant::now();
                                        if should_form_ospf_adjacency(
                                            iface.local_ip,
                                            src_ip,
                                            dr_ip,
                                            bdr_ip,
                                        ) && matches!(
                                            e.state,
                                            OspfNbrState::ExStart
                                                | OspfNbrState::Exchange
                                                | OspfNbrState::Loading
                                        ) {
                                            e.state = OspfNbrState::Full;
                                            reached_full = true;
                                        }
                                    }
                                }
                                if reached_full {
                                    logger.log(
                                        SyslogLevel::Notice,
                                        "ospf",
                                        format!("neighbor {rid} ({src_ip}) on `{}` -> Full", iface.ifname),
                                    );
                                    rebuild_ospf_status(&neighbors, &status);
                                    let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                                    if !passive {
                                        let lsu_dst = if dr_ip == iface.local_ip
                                            || bdr_ip == iface.local_ip
                                        {
                                            OSPF_ALL_SPF
                                        } else {
                                            OSPF_ALL_DR
                                        };
                                        let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                                        send_pkt(&pkt, lsu_dst);
                                    }
                                }
                                if any_new || reached_full {
                                    sync_spf_fib().await;
                                }
                            }
                        }
                        5 => {
                            let mut guard = neighbors.lock().expect("ospf neighbor lock");
                            if let Some(e) = guard.get_mut(&key) {
                                e.last_seen = Instant::now();
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

pub fn format_ospf_neighbors(config: &Config, status: &DynamicRoutingStatus) -> String {
    if config.routing.ospf.area.is_empty() && config.routing.ospf.router_id.is_none() {
        return "OSPF is not configured.\n".into();
    }
    let nbrs = status.snapshot().ospf_neighbors;
    if nbrs.is_empty() {
        return "No OSPF neighbors discovered.\n".into();
    }
    let mut out = String::new();
    writeln!(
        out,
        "{:<16} {:<16} {:<16} {}",
        "Router ID", "Address", "Area", "State"
    )
    .ok();
    for n in nbrs {
        writeln!(
            out,
            "{:<16} {:<16} {:<16} {}",
            n.router_id, n.neighbor_ip, n.area, n.state
        )
        .ok();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ospf_hello_roundtrip() {
        let hello = encode_ospf_hello(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 0),
            10,
            40,
            &[Ipv4Addr::new(2, 2, 2, 2)],
        );
        assert_eq!(rfc1071_checksum(&hello), 0);
        assert_eq!(
            decode_ospf_hello(&hello),
            Some((Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(0, 0, 0, 0)))
        );
        assert_eq!(
            decode_ospf_hello_neighbors(&hello),
            vec![Ipv4Addr::new(2, 2, 2, 2)]
        );
    }

    #[test]
    fn ospf_lsu_roundtrip() {
        let lsa = OspfLsa::build(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::new(10, 10, 1, 1),
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(10, 10, 1, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: 3,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(172, 30, 19, 2),
                        link_data: Ipv4Addr::new(172, 30, 19, 1),
                        link_type: 2,
                        metric: 10,
                    },
                ],
            },
        );
        let pkt = encode_ospf_lsu_lsas(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            &[lsa.clone()],
        );
        assert_eq!(rfc1071_checksum(&pkt), 0);
        let (rid, aid, decoded) = decode_ospf_lsu_lsas(&pkt).unwrap();
        assert_eq!(rid, Ipv4Addr::new(10, 10, 1, 1));
        assert_eq!(aid, Ipv4Addr::UNSPECIFIED);
        assert_eq!(decoded, vec![lsa]);

        // A Hello packet must never be mistaken for an LSU.
        let hello = encode_ospf_hello(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(255, 255, 255, 0),
            10,
            40,
            &[],
        );
        assert_eq!(decode_ospf_lsu_lsas(&hello), None);
    }

    #[test]
    fn ospf_rfc2328_dr_election_dd_lsr_and_spf() {
        // DR/BDR election: highest priority/router-id wins.
        let (dr, bdr) = elect_dr_bdr(&[
            (
                Ipv4Addr::new(172, 30, 19, 1),
                Ipv4Addr::new(10, 10, 1, 1),
                1,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
            ),
            (
                Ipv4Addr::new(172, 30, 19, 2),
                Ipv4Addr::new(10, 10, 2, 1),
                1,
                Ipv4Addr::new(172, 30, 19, 2),
                Ipv4Addr::UNSPECIFIED,
            ),
        ]);
        assert_eq!(dr, Ipv4Addr::new(172, 30, 19, 2));
        assert_eq!(bdr, Ipv4Addr::new(172, 30, 19, 1));

        // 3-router cold-start broadcast segment (none claiming DR/BDR yet):
        // RFC 2328 §9.4 step 4 second pass MUST produce distinct DR and BDR!
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);
        let r3 = Ipv4Addr::new(10, 0, 0, 3);
        let (dr3, bdr3) = elect_dr_bdr(&[
            (r1, r1, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r2, r2, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r3, r3, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        ]);
        assert_eq!(dr3, r3);
        assert_eq!(bdr3, r2);
        // Two DROther routers (e.g. r1 and a 4th router r0) must stay 2-Way; DR/BDR form Full.
        let r0 = Ipv4Addr::new(10, 0, 0, 0);
        assert!(!should_form_ospf_adjacency(r1, r0, dr3, bdr3));
        assert!(should_form_ospf_adjacency(r1, dr3, dr3, bdr3));
        assert!(should_form_ospf_adjacency(r1, bdr3, dr3, bdr3));
        assert!(should_form_ospf_adjacency(dr3, bdr3, dr3, bdr3));
        assert!(!should_form_ospf_adjacency(
            r1,
            r2,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED
        ));

        // Lone router on a broadcast segment becomes DR with BDR = 0.0.0.0 (not self).
        let (dr_lone, bdr_lone) =
            elect_dr_bdr(&[(r1, r1, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)]);
        assert_eq!(dr_lone, r1);
        assert_eq!(bdr_lone, Ipv4Addr::UNSPECIFIED);

        // Priority-0 router is ineligible (always DROther).
        let (dr_p0, bdr_p0) = elect_dr_bdr(&[
            (r1, r1, 0, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r2, r2, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        ]);
        assert_eq!(dr_p0, r2);
        assert_eq!(bdr_p0, Ipv4Addr::UNSPECIFIED);

        // Non-preemption: higher-priority r3 joining an existing segment with r1=DR, r2=BDR.
        let (dr_np, bdr_np) = elect_dr_bdr(&[
            (r3, r3, 100, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r1, r1, 1, r1, r2),
            (r2, r2, 1, r1, r2),
        ]);
        assert_eq!(dr_np, r1);
        assert_eq!(bdr_np, r2);

        // DR failover: r1 (DR) disappears; r2 (claiming BDR) promotes to DR and r3 becomes BDR.
        let (dr_fail, bdr_fail) = elect_dr_bdr(&[
            (r2, r2, 1, r1, r2),
            (r3, r3, 100, r1, r2),
        ]);
        assert_eq!(dr_fail, r2);
        assert_eq!(bdr_fail, r3);

        // DD and LSR roundtrips
        let hdr = OspfLsaHeader {
            ls_age: 1,
            options: 0x02,
            ls_type: 1,
            ls_id: Ipv4Addr::new(10, 10, 1, 1),
            adv_router: Ipv4Addr::new(10, 10, 1, 1),
            ls_seq: OSPF_INITIAL_SEQ,
            ls_checksum: [0x12, 0x34],
            length: 36,
        };
        let dd = encode_ospf_dd(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            1500,
            0x07,
            42,
            &[hdr.clone()],
        );
        let (_, _, _, dd_body) = validate_ospf_packet(&dd, Ipv4Addr::UNSPECIFIED).unwrap();
        let parsed_dd = decode_ospf_dd_body(dd_body).unwrap();
        assert_eq!(parsed_dd.seq, 42);
        assert_eq!(parsed_dd.headers, vec![hdr]);

        // Multi-hop SPF over Transit Network-LSA + R1 -> R2 -> R3:
        // R1 (10.10.1.1) <-> Transit DR (172.30.19.2, R2=10.10.2.1) <-> P2P R3 (10.10.3.1, stub 10.10.3.0/24)
        let mut db = OspfLsdb::default();
        let r1 = Ipv4Addr::new(10, 10, 1, 1);
        let r2 = Ipv4Addr::new(10, 10, 2, 1);
        let r3 = Ipv4Addr::new(10, 10, 3, 1);
        let dr_ip = Ipv4Addr::new(172, 30, 19, 2);

        db.install(OspfLsa::build(
            r1,
            r1,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![
                    OspfRouterLink {
                        link_id: dr_ip,
                        link_data: Ipv4Addr::new(172, 30, 19, 1),
                        link_type: 2,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(10, 10, 1, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: 3,
                        metric: 10,
                    },
                ],
            },
        ));
        db.install(OspfLsa::build(
            dr_ip,
            r2,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Network {
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                attached_routers: vec![r1, r2],
            },
        ));
        db.install(OspfLsa::build(
            r2,
            r2,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![
                    OspfRouterLink {
                        link_id: dr_ip,
                        link_data: dr_ip,
                        link_type: 2,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: r3,
                        link_data: Ipv4Addr::new(10, 99, 0, 1),
                        link_type: 1,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(10, 10, 2, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: 3,
                        metric: 10,
                    },
                ],
            },
        ));
        db.install(OspfLsa::build(
            r3,
            r3,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![OspfRouterLink {
                    link_id: Ipv4Addr::new(10, 10, 3, 0),
                    link_data: Ipv4Addr::new(255, 255, 255, 0),
                    link_type: 3,
                    metric: 10,
                }],
            },
        ));

        let direct = HashMap::from([(r2, dr_ip)]);
        let local = vec![
            (Ipv4Addr::new(172, 30, 19, 0), 24),
            (Ipv4Addr::new(10, 10, 1, 0), 24),
        ];
        let routes = db.compute_spf(r1, &direct, &local);
        assert_eq!(
            routes,
            vec![
                (Ipv4Addr::new(10, 10, 2, 0), 24, dr_ip),
                (Ipv4Addr::new(10, 10, 3, 0), 24, dr_ip),
            ]
        );
    }

    #[test]
    fn ospf_cidr_helpers() {
        assert_eq!(
            v4_network(Ipv4Addr::new(10, 10, 1, 1), 24),
            Ipv4Addr::new(10, 10, 1, 0)
        );
        assert!(v4_in_cidr(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::new(10, 10, 1, 0),
            24
        ));
        assert!(!v4_in_cidr(
            Ipv4Addr::new(10, 10, 2, 1),
            Ipv4Addr::new(10, 10, 1, 0),
            24
        ));
        assert_eq!(
            v4_network(Ipv4Addr::new(172, 30, 19, 5), 0),
            Ipv4Addr::new(0, 0, 0, 0)
        );
    }

    #[test]
    fn ospf_slave_acks_final_master_dd_with_m_clear() {
        let our_rid = Ipv4Addr::new(10, 10, 1, 1);
        let master_rid = Ipv4Addr::new(10, 10, 3, 1);
        let db = OspfLsdb::default();
        let mut rfc_st = OspfNbrRfcState::default();
        let mut state = OspfNbrState::ExStart;

        // 1. Master sends ExStart (I=1, M=1, MS=1) with seq=100.
        let exstart = OspfDdParsed {
            flags: 0x07,
            seq: 100,
            headers: Vec::new(),
        };
        let out1 = step_ospf_dd(our_rid, master_rid, &exstart, &db, &mut rfc_st, &mut state);
        assert!(!rfc_st.is_master);
        assert_eq!(state, OspfNbrState::Exchange);
        assert_eq!(out1.send_dd_ack, Some((0x00, 100, Vec::new())));
        assert!(!out1.reached_full);

        // 2. Master sends final DD (I=0, M=0, MS=1) with seq=101.
        // Slave must still reply with DD ACK (flags=0x00, seq=101) so Master exits Exchange.
        let final_dd = OspfDdParsed {
            flags: 0x01,
            seq: 101,
            headers: Vec::new(),
        };
        let out2 = step_ospf_dd(our_rid, master_rid, &final_dd, &db, &mut rfc_st, &mut state);
        assert_eq!(state, OspfNbrState::Full);
        assert!(out2.reached_full);
        assert_eq!(rfc_st.dd_seq, 101);
        assert_eq!(out2.send_dd_ack, Some((0x00, 101, Vec::new())));

        // 3. Duplicate final DD retransmit still gets ACKed without re-triggering reached_full.
        let out3 = step_ospf_dd(our_rid, master_rid, &final_dd, &db, &mut rfc_st, &mut state);
        assert!(!out3.reached_full);
        assert_eq!(out3.send_dd_ack, Some((0x00, 101, Vec::new())));
    }

    #[test]
    fn dd_master_slave_both_reach_full() {
        let r1_rid = Ipv4Addr::new(1, 1, 1, 1);
        let r2_rid = Ipv4Addr::new(2, 2, 2, 2);
        let db1 = OspfLsdb::default();
        let db2 = OspfLsdb::default();
        let mut st1 = OspfNbrRfcState {
            dd_seq: 1,
            ..Default::default()
        };
        let mut st2 = OspfNbrRfcState {
            dd_seq: 10,
            ..Default::default()
        };
        let mut state1 = OspfNbrState::ExStart;
        let mut state2 = OspfNbrState::ExStart;

        // 1. R2 (higher RID) sends ExStart (I=1, M=1, MS=1, seq=10) to R1.
        let r2_exstart = OspfDdParsed {
            flags: 0x07,
            seq: 10,
            headers: Vec::new(),
        };
        let out1 = step_ospf_dd(r1_rid, r2_rid, &r2_exstart, &db1, &mut st1, &mut state1);
        assert!(!st1.is_master);
        assert_eq!(state1, OspfNbrState::Exchange);
        let (f1, s1, h1) = out1.send_dd_ack.expect("slave must reply to ExStart");
        assert_eq!((f1, s1), (0x00, 10));

        // 2. R2 (Master) receives R1's ExStart reply and must send its own DD (I=0, M=0, MS=1, seq=11).
        let r1_reply = OspfDdParsed {
            flags: f1,
            seq: s1,
            headers: h1,
        };
        let out2 = step_ospf_dd(r2_rid, r1_rid, &r1_reply, &db2, &mut st2, &mut state2);
        assert!(st2.is_master);
        assert_eq!(state2, OspfNbrState::Exchange);
        let (f2, s2, h2) = out2.send_dd_ack.expect("master must send Exchange DD");
        assert_eq!((f2, s2), (0x01, 11));

        // 3. R1 (Slave) receives R2's DD, transitions to Full, and ACKs seq=11.
        let r2_dd = OspfDdParsed {
            flags: f2,
            seq: s2,
            headers: h2,
        };
        let out3 = step_ospf_dd(r1_rid, r2_rid, &r2_dd, &db1, &mut st1, &mut state1);
        assert_eq!(state1, OspfNbrState::Full);
        assert!(out3.reached_full);
        let (f3, s3, h3) = out3.send_dd_ack.expect("slave must ACK final Master DD");
        assert_eq!((f3, s3), (0x00, 11));

        // 4. R2 (Master) receives R1's final ACK, transitions to Full, and sends nothing more.
        let r1_ack = OspfDdParsed {
            flags: f3,
            seq: s3,
            headers: h3,
        };
        let out4 = step_ospf_dd(r2_rid, r1_rid, &r1_ack, &db2, &mut st2, &mut state2);
        assert_eq!(state2, OspfNbrState::Full);
        assert!(out4.reached_full);
        assert!(out4.send_dd_ack.is_none());
    }

    #[test]
    fn dd_master_in_twoway_receives_slave_exstart_reaches_full() {
        // Reproduces staggered WaitTimer: R1 (1.1.1.1) enters ExStart first and sends 0x07
        // while R2 (2.2.2.2) is still in TwoWay.
        let r1_rid = Ipv4Addr::new(1, 1, 1, 1);
        let r2_rid = Ipv4Addr::new(2, 2, 2, 2);
        let db1 = OspfLsdb::default();
        let db2 = OspfLsdb::default();
        let mut st1 = OspfNbrRfcState {
            dd_seq: 1,
            ..Default::default()
        };
        let mut st2 = OspfNbrRfcState::default();
        let mut state1 = OspfNbrState::ExStart;
        let mut state2 = OspfNbrState::TwoWay;

        let r1_exstart = OspfDdParsed { flags: 0x07, seq: 1, headers: Vec::new() };
        let o_r2_1 = step_ospf_dd(r2_rid, r1_rid, &r1_exstart, &db2, &mut st2, &mut state2);
        assert!(st2.is_master);
        assert_eq!(state2, OspfNbrState::ExStart);
        let (f, s, h) = o_r2_1.send_dd_ack.expect("R2 must send Master ExStart");
        assert_eq!(f, 0x07);

        let o_r1_1 = step_ospf_dd(r1_rid, r2_rid, &OspfDdParsed { flags: f, seq: s, headers: h }, &db1, &mut st1, &mut state1);
        assert_eq!(state1, OspfNbrState::Exchange);
        let (f, s, h) = o_r1_1.send_dd_ack.expect("R1 must reply as Slave");

        let o_r2_2 = step_ospf_dd(r2_rid, r1_rid, &OspfDdParsed { flags: f, seq: s, headers: h }, &db2, &mut st2, &mut state2);
        let (f, s, h) = o_r2_2.send_dd_ack.expect("R2 must send Master Exchange DD");
        assert_eq!(f, 0x01);

        let o_r1_2 = step_ospf_dd(r1_rid, r2_rid, &OspfDdParsed { flags: f, seq: s, headers: h }, &db1, &mut st1, &mut state1);
        assert_eq!(state1, OspfNbrState::Full);
        let (f, s, h) = o_r1_2.send_dd_ack.expect("R1 must ACK final Master DD");

        let o_r2_3 = step_ospf_dd(r2_rid, r1_rid, &OspfDdParsed { flags: f, seq: s, headers: h }, &db2, &mut st2, &mut state2);
        assert_eq!(state2, OspfNbrState::Full);
        assert!(o_r2_3.send_dd_ack.is_none());
    }

    /// Build a config with one OSPF area covering `network`, and the given interface addresses.
    fn ospf_config(network: &str, eth: &[(&str, &[&str])]) -> Config {
        let mut cfg = Config::default();
        cfg.routing.ospf.router_id = Some("10.0.0.1".into());
        cfg.routing
            .ospf
            .area
            .entry("0.0.0.0".into())
            .or_default()
            .network
            .push(network.to_owned());
        for (name, addrs) in eth {
            let e = cfg
                .interfaces
                .ethernet
                .entry((*name).to_owned())
                .or_default();
            e.address = addrs.iter().map(|a| (*a).to_owned()).collect();
        }
        cfg
    }

    fn names(ifaces: &[OspfIface]) -> Vec<String> {
        ifaces.iter().map(|i| i.ifname.clone()).collect()
    }

    #[test]
    fn a_static_address_inside_the_area_network_enables_the_interface() {
        let cfg = ospf_config("10.10.0.0/24", &[("eth1", &["10.10.0.4/24"])]);
        let got = ospf_enabled_interfaces(&cfg, &HashMap::new());
        assert_eq!(names(&got), vec!["eth1"]);
        assert_eq!(got[0].local_ip, Ipv4Addr::new(10, 10, 0, 4));
        assert_eq!(got[0].prefix_len, 24);
    }

    /// A `dhcp` interface has no address in the configuration at all -- its lease lives in the
    /// kernel and is never written back -- so matching on configuration alone left it
    /// permanently out of OSPF whatever `network` statement was written.
    #[test]
    fn a_dhcp_interface_is_enabled_from_its_runtime_address() {
        let cfg = ospf_config("192.0.2.0/24", &[("eth0", &["dhcp"])]);

        assert!(
            ospf_enabled_interfaces(&cfg, &HashMap::new()).is_empty(),
            "with no runtime addresses there is nothing to match"
        );

        let runtime = HashMap::from([("eth0".to_owned(), vec!["192.0.2.37/24".to_owned()])]);
        let got = ospf_enabled_interfaces(&cfg, &runtime);
        assert_eq!(names(&got), vec!["eth0"]);
        assert_eq!(got[0].local_ip, Ipv4Addr::new(192, 0, 2, 37));
    }

    #[test]
    fn a_runtime_address_outside_the_area_network_does_not_enable_the_interface() {
        let cfg = ospf_config("10.10.0.0/24", &[("eth0", &["dhcp"])]);
        let runtime = HashMap::from([("eth0".to_owned(), vec!["192.0.2.37/24".to_owned()])]);
        assert!(ospf_enabled_interfaces(&cfg, &runtime).is_empty());
    }

    #[test]
    fn vlan_bonding_and_bridge_interfaces_are_eligible() {
        let mut cfg = ospf_config("10.10.0.0/24", &[("eth0", &["10.10.0.1/24"])]);
        cfg.interfaces
            .ethernet
            .get_mut("eth0")
            .unwrap()
            .vif
            .entry(201)
            .or_default()
            .address = vec!["10.10.0.2/24".into()];
        cfg.interfaces
            .bonding
            .entry("bond0".into())
            .or_default()
            .address = vec!["10.10.0.3/24".into()];
        cfg.interfaces
            .bonding
            .get_mut("bond0")
            .unwrap()
            .vif
            .entry(10)
            .or_default()
            .address = vec!["10.10.0.4/24".into()];
        cfg.interfaces
            .bridge
            .entry("br0".into())
            .or_default()
            .address = vec!["10.10.0.5/24".into()];

        let got = names(&ospf_enabled_interfaces(&cfg, &HashMap::new()));
        for want in ["eth0", "eth0.201", "bond0", "bond0.10", "br0"] {
            assert!(got.contains(&want.to_owned()), "{want} missing from {got:?}");
        }
    }

    #[test]
    fn a_disabled_interface_or_vif_is_skipped() {
        let mut cfg = ospf_config("10.10.0.0/24", &[("eth0", &["10.10.0.1/24"])]);
        cfg.interfaces
            .ethernet
            .get_mut("eth0")
            .unwrap()
            .vif
            .entry(201)
            .or_default()
            .address = vec!["10.10.0.2/24".into()];
        cfg.interfaces
            .ethernet
            .get_mut("eth0")
            .unwrap()
            .vif
            .get_mut(&201)
            .unwrap()
            .disable = true;
        assert_eq!(
            names(&ospf_enabled_interfaces(&cfg, &HashMap::new())),
            vec!["eth0"]
        );

        cfg.interfaces.ethernet.get_mut("eth0").unwrap().disable = true;
        assert!(ospf_enabled_interfaces(&cfg, &HashMap::new()).is_empty());
    }

    /// A static address also appears in the kernel's list, and two `network` statements can
    /// cover the same address. Either would otherwise open a second socket and double the hellos.
    #[test]
    fn an_interface_is_enabled_once_even_when_matched_twice() {
        let mut cfg = ospf_config("10.10.0.0/24", &[("eth1", &["10.10.0.4/24"])]);
        cfg.routing
            .ospf
            .area
            .get_mut("0.0.0.0")
            .unwrap()
            .network
            .push("10.10.0.0/16".into());
        let runtime = HashMap::from([("eth1".to_owned(), vec!["10.10.0.4/24".to_owned()])]);
        assert_eq!(names(&ospf_enabled_interfaces(&cfg, &runtime)), vec!["eth1"]);
    }

    /// The daemon re-evaluates on a timer and acts only when the answer changes, so the
    /// comparison it makes has to notice a late DHCP lease and ignore a steady state.
    #[test]
    fn the_enabled_set_changes_only_when_an_address_appears_or_moves() {
        let cfg = ospf_config("192.0.2.0/24", &[("eth0", &["dhcp"])]);
        let none = HashMap::new();
        let leased = HashMap::from([("eth0".to_owned(), vec!["192.0.2.37/24".to_owned()])]);
        let renumbered = HashMap::from([("eth0".to_owned(), vec!["192.0.2.38/24".to_owned()])]);

        let before = ospf_enabled_interfaces(&cfg, &none);
        let after = ospf_enabled_interfaces(&cfg, &leased);
        assert_ne!(before, after, "a lease arriving must be seen as a change");
        assert_eq!(
            after,
            ospf_enabled_interfaces(&cfg, &leased),
            "a steady state must not look like a change, or the daemon respawns every tick"
        );
        assert_ne!(
            after,
            ospf_enabled_interfaces(&cfg, &renumbered),
            "the same interface on a new address must be seen as a change"
        );
    }

    #[tokio::test]
    async fn dropping_an_interface_forgets_its_neighbours_and_their_routes() {
        let neighbors: OspfNeighborMap = Arc::new(Mutex::new(HashMap::new()));
        let learned: OspfLearnedRoutes = Arc::new(Mutex::new(HashMap::new()));
        let status = DynamicRoutingStatus::default();
        let logger = LogRingBuffer::new(16);

        let gone_nbr = Ipv4Addr::new(192, 0, 2, 9);
        let kept_nbr = Ipv4Addr::new(10, 10, 0, 2);
        {
            let mut g = neighbors.lock().unwrap();
            for (ifname, ip) in [("eth0", gone_nbr), ("eth1", kept_nbr)] {
                g.insert(
                    (ifname.to_owned(), ip),
                    OspfNeighborEntry {
                        router_id: ip,
                        area: Ipv4Addr::UNSPECIFIED,
                        state: OspfNbrState::Full,
                        last_seen: Instant::now(),
                    },
                );
            }
            let mut l = learned.lock().unwrap();
            l.insert(
                ("eth0".to_owned(), gone_nbr),
                vec![(Ipv4Addr::new(10, 10, 9, 0), 24)],
            );
            l.insert(
                ("eth1".to_owned(), kept_nbr),
                vec![(Ipv4Addr::new(10, 10, 2, 0), 24)],
            );
        }

        drop_interface_state("eth0", &neighbors, &learned, &status, &logger).await;

        let n = neighbors.lock().unwrap();
        assert!(!n.contains_key(&("eth0".to_owned(), gone_nbr)));
        assert!(
            n.contains_key(&("eth1".to_owned(), kept_nbr)),
            "an unrelated interface must be left alone"
        );
        let l = learned.lock().unwrap();
        assert!(!l.contains_key(&("eth0".to_owned(), gone_nbr)));
        assert!(l.contains_key(&("eth1".to_owned(), kept_nbr)));
        assert_eq!(status.snapshot().ospf_neighbors.len(), 1);
    }

    /// WireGuard carries no multicast, so an OSPF socket there could never hear a hello.
    #[test]
    fn wireguard_interfaces_are_not_eligible() {
        let mut cfg = ospf_config("10.20.0.0/24", &[]);
        cfg.interfaces
            .wireguard
            .entry("wg0".into())
            .or_default()
            .address = vec!["10.20.0.1/24".into()];
        assert!(ospf_enabled_interfaces(&cfg, &HashMap::new()).is_empty());
    }
}
