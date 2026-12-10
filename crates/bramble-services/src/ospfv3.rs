//! Pure-Rust OSPFv3 (RFC 5340) IPv6 dynamic routing protocol codec, LSDB/SPF, and daemon.

use std::collections::{BTreeMap, BinaryHeap};
use std::cmp::Reverse;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use bramble_config::Config;
use serde::Serialize;

use crate::syslog::LogRingBuffer;

pub const OSPFV3_VERSION: u8 = 3;
pub const IPPROTO_OSPF: i32 = 89;
pub const ALL_SPF_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5);
pub const ALL_DR_ROUTERS_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6);

pub const LSA_ROUTER: u16 = 0x2001;
pub const LSA_NETWORK: u16 = 0x2002;
pub const LSA_LINK: u16 = 0x0008;
pub const LSA_INTRA_AREA_PREFIX: u16 = 0x2009;
pub const LSA_AS_EXTERNAL: u16 = 0x4005;
/// RFC 2328 sec 3.3 MaxAge, carried into OSPFv3 unchanged: an LSA at this age is a withdrawal.
pub const MAX_LSA_AGE: u16 = 3600;
/// Cost advertised with an originated default route. Matches the OSPFv2 path, which also
/// originates the default with metric 1.
pub const DEFAULT_ORIGINATE_METRIC: u32 = 1;

#[cfg(target_os = "linux")]
static OSPFV3_LSA_SEQ: std::sync::atomic::AtomicU32 =
    std::sync::atomic::AtomicU32::new(0x8000_0001);

#[cfg(target_os = "linux")]
fn local_link_local_for_ifidx(target_ifidx: u32) -> Option<Ipv6Addr> {
    let text = std::fs::read_to_string("/proc/net/if_inet6").ok()?;
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let hex_addr = parts.next()?;
        let hex_idx = parts.next()?;
        if u32::from_str_radix(hex_idx, 16).ok() != Some(target_ifidx) {
            continue;
        }
        if hex_addr.len() != 32 {
            continue;
        }
        let mut octets = [0u8; 16];
        let mut ok = true;
        for (i, slot) in octets.iter_mut().enumerate() {
            if let Ok(b) = u8::from_str_radix(&hex_addr[i * 2..i * 2 + 2], 16) {
                *slot = b;
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        let ip = Ipv6Addr::from(octets);
        if (ip.segments()[0] & 0xffc0) == 0xfe80 {
            return Some(ip);
        }
    }
    None
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Ospfv3PktType {
    Hello = 1,
    Dd = 2,
    Lsr = 3,
    Lsu = 4,
    LsAck = 5,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3Header {
    pub pkt_type: u8,
    pub router_id: Ipv4Addr,
    pub area_id: u32,
    pub instance_id: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3Hello {
    pub interface_id: u32,
    pub rtr_priority: u8,
    pub options: [u8; 3],
    pub hello_interval: u16,
    pub dead_interval: u16,
    pub dr: Ipv4Addr,
    pub bdr: Ipv4Addr,
    pub neighbors: Vec<Ipv4Addr>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3LsaHeader {
    pub ls_age: u16,
    pub ls_type: u16,
    pub link_state_id: u32,
    pub adv_router: Ipv4Addr,
    pub ls_seq: u32,
    pub checksum: u16,
    pub length: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3Prefix {
    pub prefix_len: u8,
    pub options: u8,
    pub metric: u16,
    pub addr: Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3RouterLink {
    pub link_type: u8, // 1 = P2P, 2 = Transit
    pub metric: u16,
    pub interface_id: u32,
    pub neighbor_interface_id: u32,
    pub neighbor_router_id: Ipv4Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3RouterLsa {
    pub header: Ospfv3LsaHeader,
    pub flags: u8,
    pub options: [u8; 3],
    pub links: Vec<Ospfv3RouterLink>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3IntraPrefixLsa {
    pub header: Ospfv3LsaHeader,
    pub ref_ls_type: u16,
    pub ref_ls_id: u32,
    pub ref_adv_router: Ipv4Addr,
    pub prefixes: Vec<Ospfv3Prefix>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3LinkLsa {
    pub header: Ospfv3LsaHeader,
    pub rtr_priority: u8,
    pub options: [u8; 3],
    pub link_local: Ipv6Addr,
    pub prefixes: Vec<Ospfv3Prefix>,
}

/// RFC 5340 §A.4.4 Network-LSA (`0x2002`), originated by the DR on a broadcast/NBMA link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3NetworkLsa {
    pub header: Ospfv3LsaHeader,
    pub options: [u8; 3],
    pub attached_routers: Vec<Ipv4Addr>,
}

/// RFC 2328 §9.4 / RFC 5340 two-pass DR / BDR election for OSPFv3 (identified by Router ID).
/// `candidates` holds `(router_id, priority, claimed_dr, claimed_bdr)` with self at index 0.
/// Returns `(dr_router_id, bdr_router_id)`.
pub fn elect_dr_bdr_v3(
    candidates: &[(Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)],
) -> (Ipv4Addr, Ipv4Addr) {
    let mut table: Vec<(Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)> = candidates
        .iter()
        .copied()
        .filter(|c| c.1 > 0)
        .collect();
    if table.is_empty() {
        return (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
    }

    let self_rid = candidates.first().map(|c| c.0).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_self_dr = candidates.first().map(|c| c.2).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_self_bdr = candidates.first().map(|c| c.3).unwrap_or(Ipv4Addr::UNSPECIFIED);

    let run_pass = |rows: &[(Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)]| -> (Ipv4Addr, Ipv4Addr) {
        let non_dr: Vec<_> = rows.iter().copied().filter(|c| c.2 != c.0).collect();
        let bdr = non_dr
            .iter()
            .copied()
            .filter(|c| c.3 == c.0)
            .max_by_key(|c| (c.1, c.0))
            .or_else(|| non_dr.iter().copied().max_by_key(|c| (c.1, c.0)))
            .map_or(Ipv4Addr::UNSPECIFIED, |c| c.0);

        let dr = rows
            .iter()
            .copied()
            .filter(|c| c.2 == c.0)
            .max_by_key(|c| (c.1, c.0))
            .map_or(bdr, |c| c.0);

        (dr, bdr)
    };

    let (dr1, bdr1) = run_pass(&table);
    let promoted = !dr1.is_unspecified() && dr1 == bdr1;
    let self_role_changed = (orig_self_dr == self_rid) != (dr1 == self_rid)
        || (orig_self_bdr == self_rid) != (bdr1 == self_rid);

    if promoted || self_role_changed {
        for row in &mut table {
            if row.0 == dr1 {
                row.2 = dr1;
                if row.3 == dr1 {
                    row.3 = Ipv4Addr::UNSPECIFIED;
                }
            } else if row.0 == self_rid {
                row.2 = dr1;
                row.3 = bdr1;
            }
        }
        run_pass(&table)
    } else {
        (dr1, bdr1)
    }
}

/// RFC 2328 §10.4 / RFC 5340 adjacency eligibility on a broadcast link:
/// form an adjacency iff either router is DR or BDR; two `DROther` routers stay in `2-Way`.
pub fn should_form_adjacency_v3(
    self_rid: Ipv4Addr,
    nbr_rid: Ipv4Addr,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
) -> bool {
    !dr.is_unspecified()
        && (self_rid == dr || self_rid == bdr || nbr_rid == dr || nbr_rid == bdr)
}

/// IPv6 pseudo-header internet checksum (RFC 5340 §A.3.1 / RFC 8200 §8.1).
pub fn ipv6_ospf_checksum(src: Ipv6Addr, dst: Ipv6Addr, pkt: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for seg in src.segments() {
        sum += u32::from(seg);
    }
    for seg in dst.segments() {
        sum += u32::from(seg);
    }
    let len = pkt.len() as u32;
    sum += (len >> 16) + (len & 0xffff);
    sum += IPPROTO_OSPF as u32;

    let mut i = 0;
    while i + 1 < pkt.len() {
        // Zero out checksum field at bytes 12..14 of OSPFv3 header
        let word = if i == 12 {
            0
        } else {
            u16::from_be_bytes([pkt[i], pkt[i + 1]])
        };
        sum += u32::from(word);
        i += 2;
    }
    if i < pkt.len() {
        sum += u32::from(pkt[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    if csum == 0 { 0xffff } else { csum }
}

/// RFC 2328 / RFC 5340 Fletcher-16 LSA checksum over LSA bytes (excluding `ls_age` bytes 0..2).
pub fn fletcher16_ospf(lsa: &[u8]) -> u16 {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for (idx, &b) in lsa.iter().enumerate().skip(2) {
        let byte = if idx == 16 || idx == 17 { 0 } else { u32::from(b) };
        c0 = (c0 + byte) % 255;
        c1 = (c1 + c0) % 255;
    }
    let len = lsa.len() as i32;
    let x = ((len - 17) * c0 as i32 - c1 as i32).rem_euclid(255) as u16;
    let y = (255 - ((c0 as i32 + x as i32).rem_euclid(255))) as u16;
    let y = if y == 0 { 255 } else { y };
    let x = if x == 0 { 255 } else { x };
    (x << 8) | y
}

pub fn encode_ospfv3_packet(
    hdr: &Ospfv3Header,
    body: &[u8],
    src: Ipv6Addr,
    dst: Ipv6Addr,
) -> Vec<u8> {
    let total_len = 16 + body.len();
    let mut pkt = Vec::with_capacity(total_len);
    pkt.push(OSPFV3_VERSION);
    pkt.push(hdr.pkt_type);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&hdr.router_id.octets());
    pkt.extend_from_slice(&hdr.area_id.to_be_bytes());
    pkt.extend_from_slice(&[0, 0]); // checksum placeholder
    pkt.push(hdr.instance_id);
    pkt.push(0); // reserved
    pkt.extend_from_slice(body);
    let csum = ipv6_ospf_checksum(src, dst, &pkt);
    pkt[12..14].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn decode_ospfv3_header(pkt: &[u8]) -> Option<(Ospfv3Header, &[u8])> {
    if pkt.len() < 16 || pkt[0] != OSPFV3_VERSION {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if len < 16 || len > pkt.len() {
        return None;
    }
    let hdr = Ospfv3Header {
        pkt_type: pkt[1],
        router_id: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        area_id: u32::from_be_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]),
        instance_id: pkt[14],
    };
    Some((hdr, &pkt[16..len]))
}

pub fn encode_ospfv3_hello(h: &Ospfv3Hello) -> Vec<u8> {
    let mut out = Vec::with_capacity(20 + h.neighbors.len() * 4);
    out.extend_from_slice(&h.interface_id.to_be_bytes());
    out.push(h.rtr_priority);
    out.extend_from_slice(&h.options);
    out.extend_from_slice(&h.hello_interval.to_be_bytes());
    out.extend_from_slice(&h.dead_interval.to_be_bytes());
    out.extend_from_slice(&h.dr.octets());
    out.extend_from_slice(&h.bdr.octets());
    for n in &h.neighbors {
        out.extend_from_slice(&n.octets());
    }
    out
}

pub fn decode_ospfv3_hello(body: &[u8]) -> Option<Ospfv3Hello> {
    if body.len() < 20 {
        return None;
    }
    let mut neighbors = Vec::new();
    for c in body[20..].chunks_exact(4) {
        neighbors.push(Ipv4Addr::new(c[0], c[1], c[2], c[3]));
    }
    Some(Ospfv3Hello {
        interface_id: u32::from_be_bytes([body[0], body[1], body[2], body[3]]),
        rtr_priority: body[4],
        options: [body[5], body[6], body[7]],
        hello_interval: u16::from_be_bytes([body[8], body[9]]),
        dead_interval: u16::from_be_bytes([body[10], body[11]]),
        dr: Ipv4Addr::new(body[12], body[13], body[14], body[15]),
        bdr: Ipv4Addr::new(body[16], body[17], body[18], body[19]),
        neighbors,
    })
}

pub fn encode_prefix_v6(p: &Ospfv3Prefix) -> Vec<u8> {
    let words = usize::from(p.prefix_len).div_ceil(32);
    let mut out = Vec::with_capacity(4 + words * 4);
    out.push(p.prefix_len);
    out.push(p.options);
    out.extend_from_slice(&p.metric.to_be_bytes());
    let octs = p.addr.octets();
    out.extend_from_slice(&octs[..words * 4]);
    out
}

pub fn decode_prefix_v6(buf: &[u8]) -> Option<(Ospfv3Prefix, usize)> {
    if buf.len() < 4 {
        return None;
    }
    let prefix_len = buf[0];
    let options = buf[1];
    let metric = u16::from_be_bytes([buf[2], buf[3]]);
    let words = usize::from(prefix_len).div_ceil(32);
    let byte_len = words * 4;
    if 4 + byte_len > buf.len() || byte_len > 16 {
        return None;
    }
    let mut octs = [0u8; 16];
    octs[..byte_len].copy_from_slice(&buf[4..4 + byte_len]);
    Some((
        Ospfv3Prefix {
            prefix_len,
            options,
            metric,
            addr: Ipv6Addr::from(octs),
        },
        4 + byte_len,
    ))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3Dd {
    pub options: [u8; 3],
    pub iface_mtu: u16,
    pub flags: u8, // I=0x04, M=0x02, MS=0x01
    pub dd_seq: u32,
    pub headers: Vec<Ospfv3LsaHeader>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3LsrReq {
    pub ls_type: u16,
    pub link_state_id: u32,
    pub adv_router: Ipv4Addr,
}

pub fn encode_lsa_header(h: &Ospfv3LsaHeader) -> [u8; 20] {
    let mut b = [0u8; 20];
    b[0..2].copy_from_slice(&h.ls_age.to_be_bytes());
    b[2..4].copy_from_slice(&h.ls_type.to_be_bytes());
    b[4..8].copy_from_slice(&h.link_state_id.to_be_bytes());
    b[8..12].copy_from_slice(&h.adv_router.octets());
    b[12..16].copy_from_slice(&h.ls_seq.to_be_bytes());
    b[16..18].copy_from_slice(&h.checksum.to_be_bytes());
    b[18..20].copy_from_slice(&h.length.to_be_bytes());
    b
}

pub fn decode_lsa_header(b: &[u8]) -> Option<Ospfv3LsaHeader> {
    if b.len() < 20 {
        return None;
    }
    Some(Ospfv3LsaHeader {
        ls_age: u16::from_be_bytes([b[0], b[1]]),
        ls_type: u16::from_be_bytes([b[2], b[3]]),
        link_state_id: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
        adv_router: Ipv4Addr::new(b[8], b[9], b[10], b[11]),
        ls_seq: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        checksum: u16::from_be_bytes([b[16], b[17]]),
        length: u16::from_be_bytes([b[18], b[19]]),
    })
}

fn stamp_lsa_len_and_checksum(lsa: &mut [u8]) {
    let len = (lsa.len() as u16).to_be_bytes();
    lsa[18..20].copy_from_slice(&len);
    let csum = fletcher16_ospf(lsa).to_be_bytes();
    lsa[16..18].copy_from_slice(&csum);
}

pub fn encode_router_lsa(lsa: &Ospfv3RouterLsa) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + lsa.links.len() * 16);
    out.extend_from_slice(&encode_lsa_header(&lsa.header));
    out.push(lsa.flags);
    out.extend_from_slice(&lsa.options);
    for l in &lsa.links {
        out.push(l.link_type);
        out.push(0);
        out.extend_from_slice(&l.metric.to_be_bytes());
        out.extend_from_slice(&l.interface_id.to_be_bytes());
        out.extend_from_slice(&l.neighbor_interface_id.to_be_bytes());
        out.extend_from_slice(&l.neighbor_router_id.octets());
    }
    stamp_lsa_len_and_checksum(&mut out);
    out
}

pub fn decode_router_lsa(raw: &[u8]) -> Option<Ospfv3RouterLsa> {
    let header = decode_lsa_header(raw)?;
    if raw.len() < 24 || header.ls_type != LSA_ROUTER {
        return None;
    }
    let flags = raw[20];
    let options = [raw[21], raw[22], raw[23]];
    let mut links = Vec::new();
    for c in raw[24..].chunks_exact(16) {
        links.push(Ospfv3RouterLink {
            link_type: c[0],
            metric: u16::from_be_bytes([c[2], c[3]]),
            interface_id: u32::from_be_bytes([c[4], c[5], c[6], c[7]]),
            neighbor_interface_id: u32::from_be_bytes([c[8], c[9], c[10], c[11]]),
            neighbor_router_id: Ipv4Addr::new(c[12], c[13], c[14], c[15]),
        });
    }
    Some(Ospfv3RouterLsa {
        header,
        flags,
        options,
        links,
    })
}

pub fn encode_link_lsa(lsa: &Ospfv3LinkLsa) -> Vec<u8> {
    let mut out = Vec::with_capacity(44 + lsa.prefixes.len() * 20);
    out.extend_from_slice(&encode_lsa_header(&lsa.header));
    out.push(lsa.rtr_priority);
    out.extend_from_slice(&lsa.options);
    out.extend_from_slice(&lsa.link_local.octets());
    out.extend_from_slice(&(lsa.prefixes.len() as u32).to_be_bytes());
    for p in &lsa.prefixes {
        out.extend_from_slice(&encode_prefix_v6(p));
    }
    stamp_lsa_len_and_checksum(&mut out);
    out
}

pub fn decode_link_lsa(raw: &[u8]) -> Option<Ospfv3LinkLsa> {
    let header = decode_lsa_header(raw)?;
    if raw.len() < 44 || header.ls_type != LSA_LINK {
        return None;
    }
    let rtr_priority = raw[20];
    let options = [raw[21], raw[22], raw[23]];
    let mut ll = [0u8; 16];
    ll.copy_from_slice(&raw[24..40]);
    let count = u32::from_be_bytes([raw[40], raw[41], raw[42], raw[43]]) as usize;
    let mut off = 44;
    let mut prefixes = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (p, used) = decode_prefix_v6(&raw[off..])?;
        prefixes.push(p);
        off += used;
    }
    Some(Ospfv3LinkLsa {
        header,
        rtr_priority,
        options,
        link_local: Ipv6Addr::from(ll),
        prefixes,
    })
}

pub fn encode_intra_prefix_lsa(lsa: &Ospfv3IntraPrefixLsa) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + lsa.prefixes.len() * 20);
    out.extend_from_slice(&encode_lsa_header(&lsa.header));
    out.extend_from_slice(&(lsa.prefixes.len() as u16).to_be_bytes());
    out.extend_from_slice(&lsa.ref_ls_type.to_be_bytes());
    out.extend_from_slice(&lsa.ref_ls_id.to_be_bytes());
    out.extend_from_slice(&lsa.ref_adv_router.octets());
    for p in &lsa.prefixes {
        out.extend_from_slice(&encode_prefix_v6(p));
    }
    stamp_lsa_len_and_checksum(&mut out);
    out
}

pub fn decode_intra_prefix_lsa(raw: &[u8]) -> Option<Ospfv3IntraPrefixLsa> {
    let header = decode_lsa_header(raw)?;
    if raw.len() < 32 || header.ls_type != LSA_INTRA_AREA_PREFIX {
        return None;
    }
    let count = usize::from(u16::from_be_bytes([raw[20], raw[21]]));
    let ref_ls_type = u16::from_be_bytes([raw[22], raw[23]]);
    let ref_ls_id = u32::from_be_bytes([raw[24], raw[25], raw[26], raw[27]]);
    let ref_adv_router = Ipv4Addr::new(raw[28], raw[29], raw[30], raw[31]);
    let mut off = 32;
    let mut prefixes = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let (p, used) = decode_prefix_v6(&raw[off..])?;
        prefixes.push(p);
        off += used;
    }
    Some(Ospfv3IntraPrefixLsa {
        header,
        ref_ls_type,
        ref_ls_id,
        ref_adv_router,
        prefixes,
    })
}

/// AS-External-LSA (RFC 5340 sec A.4.7). Bramble originates exactly one, for the default
/// route, when `routing ospfv3 default-information originate` is set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ospfv3AsExternalLsa {
    pub header: Ospfv3LsaHeader,
    /// E bit (bit 6 of the flags octet): set means a type-2 metric, comparable across ASes.
    pub e_bit: bool,
    /// 24-bit metric.
    pub metric: u32,
    pub prefix_len: u8,
    pub prefix_options: u8,
    pub referenced_ls_type: u16,
    pub addr: Ipv6Addr,
}

pub fn encode_as_external_lsa(lsa: &Ospfv3AsExternalLsa) -> Vec<u8> {
    let words = usize::from(lsa.prefix_len).div_ceil(32);
    let mut out = Vec::with_capacity(28 + words * 4);
    out.extend_from_slice(&encode_lsa_header(&lsa.header));
    // Flags octet then a 24-bit metric. F and T are left clear: no forwarding address and no
    // external route tag follow, which is what a plain default origination needs.
    out.push(if lsa.e_bit { 0x40 } else { 0x00 });
    let m = lsa.metric & 0x00ff_ffff;
    out.extend_from_slice(&[(m >> 16) as u8, (m >> 8) as u8, m as u8]);
    out.push(lsa.prefix_len);
    out.push(lsa.prefix_options);
    out.extend_from_slice(&lsa.referenced_ls_type.to_be_bytes());
    out.extend_from_slice(&lsa.addr.octets()[..words * 4]);
    stamp_lsa_len_and_checksum(&mut out);
    out
}

pub fn decode_as_external_lsa(raw: &[u8]) -> Option<Ospfv3AsExternalLsa> {
    let header = decode_lsa_header(raw)?;
    if raw.len() < 28 || header.ls_type != LSA_AS_EXTERNAL {
        return None;
    }
    let e_bit = raw[20] & 0x40 != 0;
    let metric = u32::from_be_bytes([0, raw[21], raw[22], raw[23]]);
    let prefix_len = raw[24];
    let prefix_options = raw[25];
    let referenced_ls_type = u16::from_be_bytes([raw[26], raw[27]]);
    let words = usize::from(prefix_len).div_ceil(32);
    let byte_len = words * 4;
    if byte_len > 16 || 28 + byte_len > raw.len() {
        return None;
    }
    let mut octs = [0u8; 16];
    octs[..byte_len].copy_from_slice(&raw[28..28 + byte_len]);
    Some(Ospfv3AsExternalLsa {
        header,
        e_bit,
        metric,
        prefix_len,
        prefix_options,
        referenced_ls_type,
        addr: Ipv6Addr::from(octs),
    })
}

/// The one AS-External-LSA Bramble originates: a type-2 default route.
pub fn default_origination_lsa(rid: Ipv4Addr, metric: u32) -> Ospfv3AsExternalLsa {
    Ospfv3AsExternalLsa {
        header: Ospfv3LsaHeader {
            ls_age: 1,
            ls_type: LSA_AS_EXTERNAL,
            link_state_id: 0,
            adv_router: rid,
            ls_seq: 0x8000_0001,
            checksum: 0,
            length: 0,
        },
        e_bit: true,
        metric,
        prefix_len: 0,
        prefix_options: 0,
        referenced_ls_type: 0,
        addr: Ipv6Addr::UNSPECIFIED,
    }
}

pub fn encode_ospfv3_dd(dd: &Ospfv3Dd) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + dd.headers.len() * 20);
    out.push(0);
    out.extend_from_slice(&dd.options);
    out.extend_from_slice(&dd.iface_mtu.to_be_bytes());
    out.push(0);
    out.push(dd.flags);
    out.extend_from_slice(&dd.dd_seq.to_be_bytes());
    for h in &dd.headers {
        out.extend_from_slice(&encode_lsa_header(h));
    }
    out
}

pub fn decode_ospfv3_dd(body: &[u8]) -> Option<Ospfv3Dd> {
    if body.len() < 12 {
        return None;
    }
    let mut headers = Vec::new();
    for c in body[12..].chunks_exact(20) {
        if let Some(h) = decode_lsa_header(c) {
            headers.push(h);
        }
    }
    Some(Ospfv3Dd {
        options: [body[1], body[2], body[3]],
        iface_mtu: u16::from_be_bytes([body[4], body[5]]),
        flags: body[7],
        dd_seq: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
        headers,
    })
}

pub fn encode_ospfv3_lsr(reqs: &[Ospfv3LsrReq]) -> Vec<u8> {
    let mut out = Vec::with_capacity(reqs.len() * 12);
    for r in reqs {
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&r.ls_type.to_be_bytes());
        out.extend_from_slice(&r.link_state_id.to_be_bytes());
        out.extend_from_slice(&r.adv_router.octets());
    }
    out
}

pub fn decode_ospfv3_lsr(body: &[u8]) -> Vec<Ospfv3LsrReq> {
    body.chunks_exact(12)
        .map(|c| Ospfv3LsrReq {
            ls_type: u16::from_be_bytes([c[2], c[3]]),
            link_state_id: u32::from_be_bytes([c[4], c[5], c[6], c[7]]),
            adv_router: Ipv4Addr::new(c[8], c[9], c[10], c[11]),
        })
        .collect()
}

pub fn encode_ospfv3_lsu(lsas: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
    for lsa in lsas {
        out.extend_from_slice(lsa);
    }
    out
}

pub fn decode_ospfv3_lsu(body: &[u8]) -> Vec<Vec<u8>> {
    if body.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let mut out = Vec::with_capacity(count.min(256));
    let mut off = 4;
    for _ in 0..count {
        let Some(hdr) = decode_lsa_header(&body[off..]) else {
            break;
        };
        let len = usize::from(hdr.length);
        if len < 20 || off + len > body.len() {
            break;
        }
        out.push(body[off..off + len].to_vec());
        off += len;
    }
    out
}

pub fn encode_ospfv3_lsack(headers: &[Ospfv3LsaHeader]) -> Vec<u8> {
    let mut out = Vec::with_capacity(headers.len() * 20);
    for h in headers {
        out.extend_from_slice(&encode_lsa_header(h));
    }
    out
}

pub fn decode_ospfv3_lsack(body: &[u8]) -> Vec<Ospfv3LsaHeader> {
    body.chunks_exact(20)
        .filter_map(decode_lsa_header)
        .collect()
}

/// Encode an OSPFv3 Network-LSA (RFC 5340 §A.4.4, `ls_type = 0x2002`).
pub fn encode_network_lsa(lsa: &Ospfv3NetworkLsa) -> Vec<u8> {
    let mut out = Vec::with_capacity(24 + lsa.attached_routers.len() * 4);
    out.extend_from_slice(&encode_lsa_header(&lsa.header));
    out.push(0); // reserved
    out.extend_from_slice(&lsa.options);
    for r in &lsa.attached_routers {
        out.extend_from_slice(&r.octets());
    }
    stamp_lsa_len_and_checksum(&mut out);
    out
}

/// Decode an OSPFv3 Network-LSA (RFC 5340 §A.4.4).
pub fn decode_network_lsa(raw: &[u8]) -> Option<Ospfv3NetworkLsa> {
    if raw.len() < 24 {
        return None;
    }
    let header = decode_lsa_header(raw)?;
    if header.ls_type != LSA_NETWORK {
        return None;
    }
    let options = [raw[21], raw[22], raw[23]];
    let mut attached_routers = Vec::new();
    for c in raw[24..].chunks_exact(4) {
        attached_routers.push(Ipv4Addr::new(c[0], c[1], c[2], c[3]));
    }
    Some(Ospfv3NetworkLsa {
        header,
        options,
        attached_routers,
    })
}

/// Pure-Rust OSPFv3 LSDB & Dijkstra SPF calculator for IPv6 unicast routes.
#[derive(Debug, Default)]
pub struct Ospfv3Lsdb {
    pub router_lsas: BTreeMap<(u32, Ipv4Addr), Ospfv3RouterLsa>,
    /// Keyed by `(area_id, dr_router_id, dr_interface_id)`.
    pub network_lsas: BTreeMap<(u32, Ipv4Addr, u32), Ospfv3NetworkLsa>,
    pub intra_prefixes: BTreeMap<(u32, Ipv4Addr), Vec<Ospfv3Prefix>>,
    pub link_locals: BTreeMap<(u32, Ipv4Addr), Ipv6Addr>,
    pub externals: BTreeMap<(Ipv6Addr, u8), (Ipv4Addr, u16)>,
}

impl Ospfv3Lsdb {
    /// Compute shortest-path IPv6 routes `(prefix, prefix_len) -> next_hop_link_local` from `root_rid`.
    pub fn compute_spf(&self, area_id: u32, root_rid: Ipv4Addr) -> BTreeMap<(Ipv6Addr, u8), Ipv6Addr> {
        let mut dist: BTreeMap<Ipv4Addr, u32> = BTreeMap::new();
        let mut first_hop: BTreeMap<Ipv4Addr, Ipv4Addr> = BTreeMap::new();
        let mut pq: BinaryHeap<Reverse<(u32, Ipv4Addr)>> = BinaryHeap::new();

        dist.insert(root_rid, 0);
        pq.push(Reverse((0, root_rid)));

        while let Some(Reverse((d, u))) = pq.pop() {
            if d > *dist.get(&u).unwrap_or(&u32::MAX) {
                continue;
            }
            if let Some(rlsa) = self.router_lsas.get(&(area_id, u)) {
                for link in &rlsa.links {
                    let nd = d.saturating_add(u32::from(link.metric));
                    if link.link_type == 2 {
                        // RFC 5340 §3.8.1 Transit link: traverse the DR's Network-LSA (0x2002)
                        // with zero cost from the pseudonode to every attached router.
                        if let Some(nlsa) = self.network_lsas.get(&(
                            area_id,
                            link.neighbor_router_id,
                            link.neighbor_interface_id,
                        )) {
                            for &v in &nlsa.attached_routers {
                                if v == u {
                                    continue;
                                }
                                if nd < *dist.get(&v).unwrap_or(&u32::MAX) {
                                    dist.insert(v, nd);
                                    let nh = if u == root_rid {
                                        v
                                    } else {
                                        *first_hop.get(&u).unwrap_or(&v)
                                    };
                                    first_hop.insert(v, nh);
                                    pq.push(Reverse((nd, v)));
                                }
                            }
                        }
                    } else {
                        let v = link.neighbor_router_id;
                        if nd < *dist.get(&v).unwrap_or(&u32::MAX) {
                            dist.insert(v, nd);
                            let nh = if u == root_rid {
                                v
                            } else {
                                *first_hop.get(&u).unwrap_or(&v)
                            };
                            first_hop.insert(v, nh);
                            pq.push(Reverse((nd, v)));
                        }
                    }
                }
            }
        }

        let mut routes: BTreeMap<(Ipv6Addr, u8), Ipv6Addr> = BTreeMap::new();
        for (adv_rid, _) in &dist {
            if *adv_rid == root_rid {
                continue;
            }
            let Some(&nh_rid) = first_hop.get(adv_rid) else {
                continue;
            };
            let Some(&nh_v6) = self.link_locals.get(&(area_id, nh_rid)) else {
                continue;
            };
            if let Some(pfxs) = self.intra_prefixes.get(&(area_id, *adv_rid)) {
                for p in pfxs {
                    routes.insert((p.addr, p.prefix_len), nh_v6);
                }
            }
        }
        for (&(pfx, plen), &(adv_rid, _metric)) in &self.externals {
            if adv_rid == root_rid {
                continue;
            }
            if let Some(&nh_rid) = first_hop.get(&adv_rid)
                && let Some(&nh_v6) = self.link_locals.get(&(area_id, nh_rid))
            {
                routes.entry((pfx, plen)).or_insert(nh_v6);
            }
        }
        routes
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Ospfv3NeighborSummary {
    pub router_id: String,
    pub area: String,
    pub iface: String,
    pub link_local: String,
    pub state: String,
}

#[derive(Debug, Default)]
struct Ospfv3StatusInner {
    enabled: bool,
    router_id: String,
    areas: Vec<String>,
    neighbors: Vec<Ospfv3NeighborSummary>,
    installed_routes: usize,
}

#[derive(Clone, Default)]
pub struct Ospfv3Status {
    inner: Arc<RwLock<Ospfv3StatusInner>>,
}

impl Ospfv3Status {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &Config) {
        let mut g = self.inner.write().expect("ospfv3 status lock");
        let o3 = &cfg.routing.ospfv3;
        g.enabled = !o3.area.is_empty() || o3.router_id.is_some();
        g.router_id = o3.router_id.clone().unwrap_or_else(|| "0.0.0.1".into());
        g.areas = o3.area.keys().cloned().collect();
        if !g.enabled {
            g.neighbors.clear();
            g.installed_routes = 0;
        }
    }

    pub fn format_status(&self) -> String {
        let g = self.inner.read().expect("ospfv3 status lock");
        if !g.enabled {
            return "OSPFv3 (RFC 5340) is not configured.\n".into();
        }
        let mut out = format!(
            "OSPFv3 Router-ID: {}  Areas: {}  Installed IPv6 Routes: {}\n",
            g.router_id,
            if g.areas.is_empty() {
                "-".into()
            } else {
                g.areas.join(", ")
            },
            g.installed_routes
        );
        if g.neighbors.is_empty() {
            out.push_str("  No OSPFv3 neighbors.\n");
        } else {
            for n in &g.neighbors {
                out.push_str(&format!(
                    "  {}  Area {}  If {}  State {}  LinkLocal {}\n",
                    n.router_id, n.area, n.iface, n.state, n.link_local
                ));
            }
        }
        out
    }
}

pub fn parse_area_id(s: &str) -> u32 {
    if let Ok(ip) = s.parse::<Ipv4Addr>() {
        u32::from(ip)
    } else {
        s.parse::<u32>().unwrap_or(0)
    }
}

/// Run the OSPFv3 (RFC 5340) protocol supervisor.
pub async fn run_ospfv3_daemon(config: Config, status: Ospfv3Status, logger: LogRingBuffer) {
    status.configure(&config);
    let o3 = &config.routing.ospfv3;
    if o3.area.is_empty() && o3.router_id.is_none() {
        return;
    }
    let rid: Ipv4Addr = o3
        .router_id
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(Ipv4Addr::new(0, 0, 0, 1));
    logger.info(
        "ospfv3",
        format!(
            "OSPFv3 (RFC 5340) started: router-id {rid}, areas={:?}",
            o3.area.keys().collect::<Vec<_>>()
        ),
    );

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (status, Duration::from_secs(10), Instant::now());
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        use std::os::unix::io::AsRawFd;

        let sock = match Socket::new(
            Domain::IPV6,
            Type::from(libc::SOCK_RAW),
            Some(Protocol::from(IPPROTO_OSPF)),
        ) {
            Ok(s) => s,
            Err(e) => {
                logger.warn("ospfv3", format!("raw IPv6 OSPF socket open failed: {e}"));
                return;
            }
        };
        let _ = sock.set_nonblocking(true);
        let _ = sock.set_multicast_hops_v6(1);
        let _ = sock.set_multicast_loop_v6(false);
        // RFC 5340 §A.3.1: instruct the kernel to compute & verify the IPv6 pseudo-header
        // checksum at byte offset 12 using the real outgoing link-local source address.
        let csum_offset: libc::c_int = 12;
        unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_CHECKSUM,
                &csum_offset as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }

        // Joining ff02::5 once at start would bind only the interfaces that already existed.
        // A PPPoE link coming up, a DHCP lease arriving, or a VLAN created after boot would
        // never be joined, so its neighbour's hellos would never reach us. Re-check on every
        // hello tick instead, and re-join when an interface appears or its index changes.
        let mut joined: BTreeMap<String, u32> = BTreeMap::new();
        let if_index = |ifname: &str| -> u32 {
            std::ffi::CString::new(ifname)
                .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                .unwrap_or(0)
        };

        let mut last_hello = Instant::now() - Duration::from_secs(15);
        let mut buf = [0u8; 4096];
        let mut lsdb = Ospfv3Lsdb::default();
        let mut installed_v6: BTreeMap<(Ipv6Addr, u8), Ipv6Addr> = BTreeMap::new();
        // Per-interface DR/BDR & neighbor state keyed by kernel ifindex.
        struct Ospfv3NbrInfo {
            area_id: u32,
            interface_id: u32,
            priority: u8,
            claimed_dr: Ipv4Addr,
            claimed_bdr: Ipv4Addr,
            link_local: Ipv6Addr,
            state: &'static str,
            last_seen: Instant,
        }
        struct Ospfv3IfaceState {
            dr: Ipv4Addr,
            bdr: Ipv4Addr,
            waiting: bool,
            wait_started: Instant,
            joined_all_dr: bool,
            neighbors: BTreeMap<Ipv4Addr, Ospfv3NbrInfo>,
        }
        let mut ifaces: BTreeMap<u32, Ospfv3IfaceState> = BTreeMap::new();
        // Routers advertising a default route in an AS-External-LSA, with the metric. Keyed by
        // (area, advertising router) so a withdrawal by one of them does not drop the others.
        let mut ext_defaults: BTreeMap<(u32, Ipv4Addr), u32> = BTreeMap::new();
        let mut dd_seq_counter = 100u32;
        let run_seq = OSPFV3_LSA_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);

        let send_v6 = |pkt: &[u8], dst_v6: Ipv6Addr, scope_id: u32| {
            let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            addr.sin6_addr.s6_addr = dst_v6.octets();
            addr.sin6_scope_id = scope_id;
            unsafe {
                libc::sendto(
                    sock.as_raw_fd(),
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &addr as *const libc::sockaddr_in6 as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
            }
        };

        let sync_status_neighbors = |ifaces: &BTreeMap<u32, Ospfv3IfaceState>, status: &Ospfv3Status| {
            let mut list = Vec::new();
            for (&ifidx, ist) in ifaces {
                for (&n_rid, info) in &ist.neighbors {
                    let role = if n_rid == ist.dr {
                        "DR"
                    } else if n_rid == ist.bdr {
                        "BDR"
                    } else {
                        "DROther"
                    };
                    list.push(Ospfv3NeighborSummary {
                        router_id: n_rid.to_string(),
                        area: Ipv4Addr::from(info.area_id).to_string(),
                        iface: ifidx.to_string(),
                        link_local: info.link_local.to_string(),
                        state: format!("{}/{role}", info.state),
                    });
                }
            }
            status.inner.write().expect("ospfv3 status lock").neighbors = list;
        };

        loop {
            // 1. Dead-timer expiry (40s) + WaitTimer expiry per interface.
            let mut any_state_change = false;
            for (&ifidx, ist) in &mut ifaces {
                let before = ist.neighbors.len();
                ist.neighbors
                    .retain(|_, info| info.last_seen.elapsed() < Duration::from_secs(40));
                let lost_nbr = ist.neighbors.len() != before;
                let wait_expired =
                    ist.waiting && ist.wait_started.elapsed() >= Duration::from_secs(40);
                if wait_expired {
                    ist.waiting = false;
                }
                if lost_nbr || wait_expired {
                    any_state_change = true;
                    if !ist.waiting {
                        let mut cands = vec![(rid, 1u8, ist.dr, ist.bdr)];
                        for (&n_rid, info) in &ist.neighbors {
                            if info.state != "Init" {
                                cands.push((
                                    n_rid,
                                    info.priority,
                                    info.claimed_dr,
                                    info.claimed_bdr,
                                ));
                            }
                        }
                        let (new_dr, new_bdr) = elect_dr_bdr_v3(&cands);
                        if (new_dr, new_bdr) != (ist.dr, ist.bdr) || wait_expired {
                            ist.dr = new_dr;
                            ist.bdr = new_bdr;
                            let want_dr = ist.dr == rid || ist.bdr == rid;
                            if want_dr && !ist.joined_all_dr {
                                if sock.join_multicast_v6(&ALL_DR_ROUTERS_V6, ifidx).is_ok() {
                                    ist.joined_all_dr = true;
                                }
                            } else if !want_dr && ist.joined_all_dr {
                                let _ = sock.leave_multicast_v6(&ALL_DR_ROUTERS_V6, ifidx);
                                ist.joined_all_dr = false;
                            }
                            logger.info(
                                "ospfv3",
                                format!(
                                    "DR/BDR on ifindex {ifidx}: DR={}, BDR={}",
                                    ist.dr, ist.bdr
                                ),
                            );
                            for (&n_rid, info) in &mut ist.neighbors {
                                let want_adj =
                                    should_form_adjacency_v3(rid, n_rid, ist.dr, ist.bdr);
                                if info.state == "2-Way" && want_adj {
                                    info.state = "ExStart";
                                    dd_seq_counter = dd_seq_counter.wrapping_add(1);
                                    let dd = Ospfv3Dd {
                                        options: [0x00, 0x00, 0x13],
                                        iface_mtu: 1500,
                                        flags: 0x07,
                                        dd_seq: dd_seq_counter,
                                        headers: Vec::new(),
                                    };
                                    let dd_hdr = Ospfv3Header {
                                        pkt_type: Ospfv3PktType::Dd as u8,
                                        router_id: rid,
                                        area_id: info.area_id,
                                        instance_id: 0,
                                    };
                                    let dd_pkt = encode_ospfv3_packet(
                                        &dd_hdr,
                                        &encode_ospfv3_dd(&dd),
                                        Ipv6Addr::UNSPECIFIED,
                                        info.link_local,
                                    );
                                    send_v6(&dd_pkt, info.link_local, ifidx);
                                } else if !want_adj && info.state != "Init" {
                                    info.state = "2-Way";
                                }
                            }
                        }
                    }
                }
            }
            if any_state_change {
                sync_status_neighbors(&ifaces, &status);
            }

            if last_hello.elapsed() >= Duration::from_secs(10) {
                for (aid_str, area_cfg) in &o3.area {
                    let aid = parse_area_id(aid_str);
                    for ifname in &area_cfg.interface {
                        let idx = if_index(ifname.as_str());
                        if idx == 0 {
                            joined.remove(ifname);
                            continue;
                        }
                        if joined.get(ifname) != Some(&idx) {
                            match sock.join_multicast_v6(&ALL_SPF_ROUTERS_V6, idx) {
                                Ok(()) => {
                                    joined.insert(ifname.clone(), idx);
                                    logger.info(
                                        "ospfv3",
                                        format!("joined ff02::5 on {ifname} (ifindex {idx})"),
                                    );
                                }
                                Err(e) => {
                                    logger.warn(
                                        "ospfv3",
                                        format!("ff02::5 join failed on {ifname}: {e}"),
                                    );
                                }
                            }
                        }
                        let ist = ifaces.entry(idx).or_insert_with(|| Ospfv3IfaceState {
                            dr: Ipv4Addr::UNSPECIFIED,
                            bdr: Ipv4Addr::UNSPECIFIED,
                            waiting: true,
                            wait_started: Instant::now(),
                            joined_all_dr: false,
                            neighbors: BTreeMap::new(),
                        });
                        if o3.passive_interface.contains(ifname) {
                            continue;
                        }
                        if !ist.waiting {
                            let mut cands = vec![(rid, 1u8, ist.dr, ist.bdr)];
                            for (&n_rid, info) in &ist.neighbors {
                                if info.state != "Init" {
                                    cands.push((
                                        n_rid,
                                        info.priority,
                                        info.claimed_dr,
                                        info.claimed_bdr,
                                    ));
                                }
                            }
                            let (new_dr, new_bdr) = elect_dr_bdr_v3(&cands);
                            if (new_dr, new_bdr) != (ist.dr, ist.bdr) {
                                ist.dr = new_dr;
                                ist.bdr = new_bdr;
                                let want_dr = ist.dr == rid || ist.bdr == rid;
                                if want_dr && !ist.joined_all_dr {
                                    if sock.join_multicast_v6(&ALL_DR_ROUTERS_V6, idx).is_ok() {
                                        ist.joined_all_dr = true;
                                    }
                                } else if !want_dr && ist.joined_all_dr {
                                    let _ = sock.leave_multicast_v6(&ALL_DR_ROUTERS_V6, idx);
                                    ist.joined_all_dr = false;
                                }
                            }
                        }
                        let nbr_ids: Vec<Ipv4Addr> = ist.neighbors.keys().copied().collect();
                        let hello = Ospfv3Hello {
                            // RFC 5340 sec A.3.2: the Interface ID must be unique among this
                            // router's interfaces. The kernel ifindex already is, and it is
                            // what the Router-LSA and Link-LSA advertise, so the three agree.
                            interface_id: idx,
                            rtr_priority: 1,
                            options: [0x00, 0x00, 0x13], // V6 | E | R
                            hello_interval: 10,
                            dead_interval: 40,
                            dr: ist.dr,
                            bdr: ist.bdr,
                            neighbors: nbr_ids,
                        };
                        let hdr = Ospfv3Header {
                            pkt_type: Ospfv3PktType::Hello as u8,
                            router_id: rid,
                            area_id: aid,
                            instance_id: 0,
                        };
                        let pkt = encode_ospfv3_packet(
                            &hdr,
                            &encode_ospfv3_hello(&hello),
                            Ipv6Addr::UNSPECIFIED,
                            ALL_SPF_ROUTERS_V6,
                        );
                        send_v6(&pkt, ALL_SPF_ROUTERS_V6, idx);
                    }
                }
                last_hello = Instant::now();
            }

            let mut src_addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            let mut src_len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    sock.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut src_addr as *mut libc::sockaddr_in6 as *mut libc::sockaddr,
                    &mut src_len,
                )
            };
            if n > 0
                && let Some((hdr, body)) = decode_ospfv3_header(&buf[..n as usize])
                && hdr.router_id != rid
            {
                let src_v6 = Ipv6Addr::from(src_addr.sin6_addr.s6_addr);
                let scope_id = src_addr.sin6_scope_id;
                lsdb.link_locals.insert((hdr.area_id, hdr.router_id), src_v6);
                let ist = ifaces.entry(scope_id).or_insert_with(|| Ospfv3IfaceState {
                    dr: Ipv4Addr::UNSPECIFIED,
                    bdr: Ipv4Addr::UNSPECIFIED,
                    waiting: true,
                    wait_started: Instant::now(),
                    joined_all_dr: false,
                    neighbors: BTreeMap::new(),
                });

                match hdr.pkt_type {
                    1 => {
                        if let Some(hello) = decode_ospfv3_hello(body) {
                            let seen_us = hello.neighbors.contains(&rid);
                            let prev_dr_claim = ist
                                .neighbors
                                .get(&hdr.router_id)
                                .map(|n| (n.claimed_dr, n.claimed_bdr));
                            let backup_seen = ist.waiting
                                && seen_us
                                && (hello.bdr == hdr.router_id
                                    || (hello.dr == hdr.router_id && hello.bdr.is_unspecified()));
                            let dr_claim_changed = prev_dr_claim
                                .map(|(d, b)| d != hello.dr || b != hello.bdr)
                                .unwrap_or(true);

                            let cur_state = ist
                                .neighbors
                                .get(&hdr.router_id)
                                .map(|n| n.state)
                                .unwrap_or("Init");
                            let want_adj_now = !ist.waiting
                                && should_form_adjacency_v3(rid, hdr.router_id, ist.dr, ist.bdr);
                            let mut send_dd_now = false;
                            let next_state = if !seen_us {
                                "Init"
                            } else if cur_state == "Full" && want_adj_now {
                                "Full"
                            } else if want_adj_now {
                                if cur_state == "Init" || cur_state == "2-Way" {
                                    send_dd_now = true;
                                }
                                "ExStart"
                            } else {
                                "2-Way"
                            };

                            ist.neighbors.insert(
                                hdr.router_id,
                                Ospfv3NbrInfo {
                                    area_id: hdr.area_id,
                                    interface_id: hello.interface_id,
                                    priority: hello.rtr_priority,
                                    claimed_dr: hello.dr,
                                    claimed_bdr: hello.bdr,
                                    link_local: src_v6,
                                    state: next_state,
                                    last_seen: Instant::now(),
                                },
                            );

                            if backup_seen || (!ist.waiting && seen_us && dr_claim_changed) {
                                if backup_seen {
                                    ist.waiting = false;
                                }
                                let mut cands = vec![(rid, 1u8, ist.dr, ist.bdr)];
                                for (&n_rid, info) in &ist.neighbors {
                                    if info.state != "Init" {
                                        cands.push((
                                            n_rid,
                                            info.priority,
                                            info.claimed_dr,
                                            info.claimed_bdr,
                                        ));
                                    }
                                }
                                let (new_dr, new_bdr) = elect_dr_bdr_v3(&cands);
                                if (new_dr, new_bdr) != (ist.dr, ist.bdr) || backup_seen {
                                    ist.dr = new_dr;
                                    ist.bdr = new_bdr;
                                    let want_dr = ist.dr == rid || ist.bdr == rid;
                                    if want_dr && !ist.joined_all_dr {
                                        if sock
                                            .join_multicast_v6(&ALL_DR_ROUTERS_V6, scope_id)
                                            .is_ok()
                                        {
                                            ist.joined_all_dr = true;
                                        }
                                    } else if !want_dr && ist.joined_all_dr {
                                        let _ = sock.leave_multicast_v6(&ALL_DR_ROUTERS_V6, scope_id);
                                        ist.joined_all_dr = false;
                                    }
                                    logger.info(
                                        "ospfv3",
                                        format!(
                                            "DR/BDR elected on ifindex {scope_id}: DR={}, BDR={}",
                                            ist.dr, ist.bdr
                                        ),
                                    );
                                    for (&n_rid, info) in &mut ist.neighbors {
                                        let want_adj = should_form_adjacency_v3(
                                            rid, n_rid, ist.dr, ist.bdr,
                                        );
                                        if info.state == "2-Way" && want_adj {
                                            info.state = "ExStart";
                                            dd_seq_counter = dd_seq_counter.wrapping_add(1);
                                            let dd = Ospfv3Dd {
                                                options: [0x00, 0x00, 0x13],
                                                iface_mtu: 1500,
                                                flags: 0x07,
                                                dd_seq: dd_seq_counter,
                                                headers: Vec::new(),
                                            };
                                            let dd_hdr = Ospfv3Header {
                                                pkt_type: Ospfv3PktType::Dd as u8,
                                                router_id: rid,
                                                area_id: hdr.area_id,
                                                instance_id: 0,
                                            };
                                            let dd_pkt = encode_ospfv3_packet(
                                                &dd_hdr,
                                                &encode_ospfv3_dd(&dd),
                                                Ipv6Addr::UNSPECIFIED,
                                                info.link_local,
                                            );
                                            send_v6(&dd_pkt, info.link_local, scope_id);
                                        } else if !want_adj && info.state != "Init" {
                                            info.state = "2-Way";
                                        }
                                    }
                                }
                            } else if send_dd_now {
                                dd_seq_counter = dd_seq_counter.wrapping_add(1);
                                let dd = Ospfv3Dd {
                                    options: [0x00, 0x00, 0x13],
                                    iface_mtu: 1500,
                                    flags: 0x07, // I | M | MS
                                    dd_seq: dd_seq_counter,
                                    headers: Vec::new(),
                                };
                                let dd_hdr = Ospfv3Header {
                                    pkt_type: Ospfv3PktType::Dd as u8,
                                    router_id: rid,
                                    area_id: hdr.area_id,
                                    instance_id: 0,
                                };
                                let dd_pkt = encode_ospfv3_packet(
                                    &dd_hdr,
                                    &encode_ospfv3_dd(&dd),
                                    Ipv6Addr::UNSPECIFIED,
                                    src_v6,
                                );
                                send_v6(&dd_pkt, src_v6, scope_id);
                            }
                            sync_status_neighbors(&ifaces, &status);
                        }
                    }
                    2 => {
                        if let Some(dd) = decode_ospfv3_dd(body) {
                            let reqs: Vec<Ospfv3LsrReq> = dd
                                .headers
                                .iter()
                                .map(|h| Ospfv3LsrReq {
                                    ls_type: h.ls_type,
                                    link_state_id: h.link_state_id,
                                    adv_router: h.adv_router,
                                })
                                .collect();
                            if !reqs.is_empty() {
                                let lsr_hdr = Ospfv3Header {
                                    pkt_type: Ospfv3PktType::Lsr as u8,
                                    router_id: rid,
                                    area_id: hdr.area_id,
                                    instance_id: 0,
                                };
                                let lsr_pkt = encode_ospfv3_packet(
                                    &lsr_hdr,
                                    &encode_ospfv3_lsr(&reqs),
                                    Ipv6Addr::UNSPECIFIED,
                                    src_v6,
                                );
                                send_v6(&lsr_pkt, src_v6, scope_id);
                            }
                            let build_my_dd_headers = || -> Vec<Ospfv3LsaHeader> {
                                let mut hdrs = Vec::new();
                                let self_rlsa = Ospfv3RouterLsa {
                                    header: Ospfv3LsaHeader {
                                        ls_age: 1,
                                        ls_type: LSA_ROUTER,
                                        link_state_id: 0,
                                        adv_router: rid,
                                        ls_seq: run_seq,
                                        checksum: 0,
                                        length: 0,
                                    },
                                    flags: if o3.default_information_originate { 0x02 } else { 0 },
                                    options: [0x00, 0x00, 0x13],
                                    links: Vec::new(),
                                };
                                if let Some(h) = decode_lsa_header(&encode_router_lsa(&self_rlsa)) {
                                    hdrs.push(h);
                                }
                                if let Some(my_ll) = local_link_local_for_ifidx(scope_id) {
                                    let link_lsa = Ospfv3LinkLsa {
                                        header: Ospfv3LsaHeader {
                                            ls_age: 1,
                                            ls_type: LSA_LINK,
                                            link_state_id: scope_id,
                                            adv_router: rid,
                                            ls_seq: run_seq,
                                            checksum: 0,
                                            length: 0,
                                        },
                                        rtr_priority: 1,
                                        options: [0x00, 0x00, 0x13],
                                        link_local: my_ll,
                                        prefixes: Vec::new(),
                                    };
                                    if let Some(h) = decode_lsa_header(&encode_link_lsa(&link_lsa))
                                    {
                                        hdrs.push(h);
                                    }
                                }
                                if o3.default_information_originate {
                                    let mut ext_lsa =
                                        default_origination_lsa(rid, DEFAULT_ORIGINATE_METRIC);
                                    ext_lsa.header.ls_seq = run_seq;
                                    let ext = encode_as_external_lsa(&ext_lsa);
                                    if let Some(h) = decode_lsa_header(&ext) {
                                        hdrs.push(h);
                                    }
                                }
                                hdrs
                            };
                            let i_bit = (dd.flags & 0x04) != 0;
                            let m_bit = (dd.flags & 0x02) != 0;
                            let ms_bit = (dd.flags & 0x01) != 0;
                            let want_adj = should_form_adjacency_v3(rid, hdr.router_id, ist.dr, ist.bdr);
                            let cur_state = ist
                                .neighbors
                                .get(&hdr.router_id)
                                .map(|n| n.state)
                                .unwrap_or("ExStart");

                            let mut reply: Option<Ospfv3Dd> = None;
                            if rid > hdr.router_id {
                                // We are Master (RFC 5340 §4.2.2.2)
                                if i_bit {
                                    dd_seq_counter = dd_seq_counter.wrapping_add(1);
                                    reply = Some(Ospfv3Dd {
                                        options: [0x00, 0x00, 0x13],
                                        iface_mtu: 1500,
                                        flags: 0x07, // I | M | MS
                                        dd_seq: dd_seq_counter,
                                        headers: Vec::new(),
                                    });
                                } else if !ms_bit {
                                    if cur_state == "ExStart" {
                                        if let Some(info) = ist.neighbors.get_mut(&hdr.router_id) {
                                            info.state = "Exchange";
                                        }
                                        reply = Some(Ospfv3Dd {
                                            options: [0x00, 0x00, 0x13],
                                            iface_mtu: 1500,
                                            flags: 0x01, // MS=1, M=0
                                            dd_seq: dd.dd_seq.wrapping_add(1),
                                            headers: build_my_dd_headers(),
                                        });
                                    } else if m_bit {
                                        reply = Some(Ospfv3Dd {
                                            options: [0x00, 0x00, 0x13],
                                            iface_mtu: 1500,
                                            flags: 0x01, // MS=1, M=0
                                            dd_seq: dd.dd_seq.wrapping_add(1),
                                            headers: Vec::new(),
                                        });
                                    } else if want_adj {
                                        if let Some(info) = ist.neighbors.get_mut(&hdr.router_id) {
                                            info.state = "Full";
                                        }
                                    }
                                }
                            } else {
                                // We are Slave (RFC 5340 §4.2.2.2)
                                if ms_bit {
                                    let send_hdrs = i_bit || cur_state == "ExStart";
                                    reply = Some(Ospfv3Dd {
                                        options: [0x00, 0x00, 0x13],
                                        iface_mtu: 1500,
                                        flags: 0x00, // I=0, M=0, MS=0
                                        dd_seq: dd.dd_seq,
                                        headers: if send_hdrs {
                                            build_my_dd_headers()
                                        } else {
                                            Vec::new()
                                        },
                                    });
                                    if let Some(info) = ist.neighbors.get_mut(&hdr.router_id) {
                                        if !i_bit && !m_bit && want_adj {
                                            info.state = "Full";
                                        } else if info.state == "ExStart" {
                                            info.state = "Exchange";
                                        }
                                    }
                                }
                            }
                            if let Some(reply_dd) = reply {
                                let dd_hdr = Ospfv3Header {
                                    pkt_type: Ospfv3PktType::Dd as u8,
                                    router_id: rid,
                                    area_id: hdr.area_id,
                                    instance_id: 0,
                                };
                                let dd_pkt = encode_ospfv3_packet(
                                    &dd_hdr,
                                    &encode_ospfv3_dd(&reply_dd),
                                    Ipv6Addr::UNSPECIFIED,
                                    src_v6,
                                );
                                send_v6(&dd_pkt, src_v6, scope_id);
                            }
                            sync_status_neighbors(&ifaces, &status);
                        }
                    }
                    3 => {
                        // LSR: reply with our Router-LSA (using Transit link_type=2 when DR is
                        // elected on a broadcast interface) plus Network-LSA (0x2002) if we are DR.
                        let _reqs = decode_ospfv3_lsr(body);
                        let mut links: Vec<Ospfv3RouterLink> = Vec::new();
                        let mut lsas: Vec<Vec<u8>> = Vec::new();
                        for (&ifidx, ifst) in &ifaces {
                            let has_adj = ifst.neighbors.values().any(|n| {
                                matches!(n.state, "Exchange" | "Loading" | "Full")
                            });
                            if !ifst.dr.is_unspecified() && has_adj {
                                let dr_if_id = if ifst.dr == rid {
                                    ifidx
                                } else {
                                    ifst.neighbors
                                        .get(&ifst.dr)
                                        .map(|n| n.interface_id)
                                        .unwrap_or(ifidx)
                                };
                                links.push(Ospfv3RouterLink {
                                    link_type: 2, // Transit network via DR
                                    metric: 10,
                                    interface_id: ifidx,
                                    neighbor_interface_id: dr_if_id,
                                    neighbor_router_id: ifst.dr,
                                });
                                if ifst.dr == rid {
                                    let mut attached = vec![rid];
                                    for (&n_rid, n_info) in &ifst.neighbors {
                                        if matches!(
                                            n_info.state,
                                            "Exchange" | "Loading" | "Full"
                                        ) && !attached.contains(&n_rid)
                                        {
                                            attached.push(n_rid);
                                        }
                                    }
                                    let nlsa = Ospfv3NetworkLsa {
                                        header: Ospfv3LsaHeader {
                                            ls_age: 1,
                                            ls_type: LSA_NETWORK,
                                            link_state_id: ifidx,
                                            adv_router: rid,
                                            ls_seq: run_seq,
                                            checksum: 0,
                                            length: 0,
                                        },
                                        options: [0x00, 0x00, 0x13],
                                        attached_routers: attached,
                                    };
                                    lsdb.network_lsas.insert((hdr.area_id, rid, ifidx), nlsa.clone());
                                    lsas.push(encode_network_lsa(&nlsa));
                                }
                            } else {
                                for (&n_rid, n_info) in &ifst.neighbors {
                                    links.push(Ospfv3RouterLink {
                                        link_type: 1,
                                        metric: 10,
                                        interface_id: ifidx,
                                        neighbor_interface_id: n_info.interface_id,
                                        neighbor_router_id: n_rid,
                                    });
                                }
                            }
                        }
                        let rlsa = encode_router_lsa(&Ospfv3RouterLsa {
                            header: Ospfv3LsaHeader {
                                ls_age: 1,
                                ls_type: LSA_ROUTER,
                                link_state_id: 0,
                                adv_router: rid,
                                ls_seq: run_seq,
                                checksum: 0,
                                length: 0,
                            },
                            flags: if o3.default_information_originate { 0x02 } else { 0 },
                            options: [0x00, 0x00, 0x13],
                            links,
                        });
                        lsas.insert(0, rlsa);
                        if let Some(my_ll) = local_link_local_for_ifidx(scope_id) {
                            lsas.push(encode_link_lsa(&Ospfv3LinkLsa {
                                header: Ospfv3LsaHeader {
                                    ls_age: 1,
                                    ls_type: LSA_LINK,
                                    link_state_id: scope_id,
                                    adv_router: rid,
                                    ls_seq: run_seq,
                                    checksum: 0,
                                    length: 0,
                                },
                                rtr_priority: 1,
                                options: [0x00, 0x00, 0x13],
                                link_local: my_ll,
                                prefixes: Vec::new(),
                            }));
                        }
                        // `routing ospfv3 default-information originate` was accepted,
                        // rendered and tab-completed while nothing ever read it. Flood the
                        // default alongside the Router-LSA that the request asked for.
                        if o3.default_information_originate {
                            let mut ext = default_origination_lsa(rid, DEFAULT_ORIGINATE_METRIC);
                            ext.header.ls_seq = run_seq;
                            lsas.push(encode_as_external_lsa(&ext));
                        }
                        let lsu_hdr = Ospfv3Header {
                            pkt_type: Ospfv3PktType::Lsu as u8,
                            router_id: rid,
                            area_id: hdr.area_id,
                            instance_id: 0,
                        };
                        let lsu_pkt = encode_ospfv3_packet(
                            &lsu_hdr,
                            &encode_ospfv3_lsu(&lsas),
                            Ipv6Addr::UNSPECIFIED,
                            src_v6,
                        );
                        send_v6(&lsu_pkt, src_v6, scope_id);
                    }
                    4 => {
                        let lsas = decode_ospfv3_lsu(body);
                        let mut ack_hdrs = Vec::new();
                        for raw in lsas {
                            if let Some(lh) = decode_lsa_header(&raw) {
                                ack_hdrs.push(lh.clone());
                                match lh.ls_type {
                                    LSA_ROUTER => {
                                        if let Some(r) = decode_router_lsa(&raw) {
                                            lsdb.router_lsas.insert((hdr.area_id, lh.adv_router), r);
                                        }
                                    }
                                    LSA_NETWORK => {
                                        if let Some(nlsa) = decode_network_lsa(&raw) {
                                            lsdb.network_lsas.insert(
                                                (hdr.area_id, lh.adv_router, lh.link_state_id),
                                                nlsa,
                                            );
                                        }
                                    }
                                    LSA_LINK => {
                                        if let Some(l) = decode_link_lsa(&raw) {
                                            lsdb.link_locals.insert((hdr.area_id, lh.adv_router), l.link_local);
                                        }
                                    }
                                    LSA_INTRA_AREA_PREFIX => {
                                        if let Some(ipfx) = decode_intra_prefix_lsa(&raw) {
                                            lsdb.intra_prefixes.insert((hdr.area_id, ipfx.ref_adv_router), ipfx.prefixes);
                                        }
                                    }
                                    LSA_AS_EXTERNAL => {
                                        if let Some(ext) = decode_as_external_lsa(&raw) {
                                            // Only a default origination is honoured; Bramble
                                            // does not redistribute arbitrary externals.
                                            let key = (hdr.area_id, lh.adv_router);
                                            if ext.prefix_len == 0 {
                                                if lh.ls_age >= MAX_LSA_AGE {
                                                    ext_defaults.remove(&key);
                                                } else {
                                                    ext_defaults.insert(key, ext.metric);
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                        if !ack_hdrs.is_empty() {
                            let ack_dst = if ist.dr == rid || ist.bdr == rid {
                                ALL_SPF_ROUTERS_V6
                            } else {
                                ALL_DR_ROUTERS_V6
                            };
                            let ack_hdr = Ospfv3Header {
                                pkt_type: Ospfv3PktType::LsAck as u8,
                                router_id: rid,
                                area_id: hdr.area_id,
                                instance_id: 0,
                            };
                            let ack_pkt = encode_ospfv3_packet(
                                &ack_hdr,
                                &encode_ospfv3_lsack(&ack_hdrs),
                                Ipv6Addr::UNSPECIFIED,
                                ack_dst,
                            );
                            send_v6(&ack_pkt, ack_dst, scope_id);
                        }
                        if let Some(info) = ist.neighbors.get_mut(&hdr.router_id)
                            && should_form_adjacency_v3(rid, hdr.router_id, ist.dr, ist.bdr)
                            && info.state != "Init"
                        {
                            info.state = "Full";
                        }
                        sync_status_neighbors(&ifaces, &status);
                        let mut desired = lsdb.compute_spf(hdr.area_id, rid);
                        // Install ::/0 toward whichever default originator in this area has
                        // the lowest metric and a link-local address we have actually learned.
                        // Router ID breaks ties, so every router in the area picks the same one.
                        let mut best: Option<(u32, Ipv4Addr)> = None;
                        for (&(area, adv), &metric) in &ext_defaults {
                            if area != hdr.area_id {
                                continue;
                            }
                            match best {
                                Some((bm, badv)) if (bm, badv) <= (metric, adv) => {}
                                _ => best = Some((metric, adv)),
                            }
                        }
                        if let Some((_, adv)) = best
                            && let Some(&gw) = lsdb.link_locals.get(&(hdr.area_id, adv))
                        {
                            desired.insert((Ipv6Addr::UNSPECIFIED, 0), gw);
                        }
                        for (pfx, gw) in &installed_v6 {
                            if desired.get(pfx) != Some(gw) {
                                let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                    &format!("{}/{}", pfx.0, pfx.1),
                                    std::net::IpAddr::V6(*gw),
                                    188,
                                )
                                .await;
                            }
                        }
                        for (pfx, gw) in &desired {
                            if installed_v6.get(pfx) != Some(gw) {
                                let _ = bramble_dataplane::install_dynamic_route_on_iface_async(
                                    &format!("{}/{}", pfx.0, pfx.1),
                                    std::net::IpAddr::V6(*gw),
                                    188,
                                    Some(scope_id),
                                )
                                .await;
                            }
                        }
                        installed_v6 = desired;
                        status.inner.write().expect("ospfv3 status lock").installed_routes = installed_v6.len();
                    }
                    _ => {}
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ospfv3_hello_codec_and_ipv6_pseudo_checksum() {
        let src = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let hdr = Ospfv3Header {
            pkt_type: Ospfv3PktType::Hello as u8,
            router_id: Ipv4Addr::new(1, 1, 1, 1),
            area_id: 0,
            instance_id: 0,
        };
        let hello = Ospfv3Hello {
            interface_id: 4,
            rtr_priority: 1,
            options: [0x00, 0x00, 0x13],
            hello_interval: 10,
            dead_interval: 40,
            dr: Ipv4Addr::new(1, 1, 1, 1),
            bdr: Ipv4Addr::UNSPECIFIED,
            neighbors: vec![Ipv4Addr::new(2, 2, 2, 2)],
        };
        let pkt = encode_ospfv3_packet(&hdr, &encode_ospfv3_hello(&hello), src, ALL_SPF_ROUTERS_V6);
        assert_eq!(pkt.len(), 16 + 24);
        let (dec_hdr, dec_body) = decode_ospfv3_header(&pkt).unwrap();
        assert_eq!(dec_hdr, hdr);
        let dec_hello = decode_ospfv3_hello(dec_body).unwrap();
        assert_eq!(dec_hello, hello);
        assert_ne!(u16::from_be_bytes([pkt[12], pkt[13]]), 0);
    }

    #[test]
    fn ospfv3_intra_area_prefix_and_spf_computes_v6_routes() {
        let mut lsdb = Ospfv3Lsdb::default();
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let dummy_hdr = Ospfv3LsaHeader {
            ls_age: 1,
            ls_type: LSA_ROUTER,
            link_state_id: 0,
            adv_router: r1,
            ls_seq: 0x8000_0001,
            checksum: 0,
            length: 20,
        };
        lsdb.router_lsas.insert(
            (0, r1),
            Ospfv3RouterLsa {
                header: dummy_hdr.clone(),
                flags: 0,
                options: [0, 0, 0x13],
                links: vec![Ospfv3RouterLink {
                    link_type: 1,
                    metric: 10,
                    interface_id: 1,
                    neighbor_interface_id: 1,
                    neighbor_router_id: r2,
                }],
            },
        );
        lsdb.router_lsas.insert(
            (0, r2),
            Ospfv3RouterLsa {
                header: dummy_hdr,
                flags: 0,
                options: [0, 0, 0x13],
                links: vec![Ospfv3RouterLink {
                    link_type: 1,
                    metric: 10,
                    interface_id: 1,
                    neighbor_interface_id: 1,
                    neighbor_router_id: r1,
                }],
            },
        );
        let r2_ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        lsdb.link_locals.insert((0, r2), r2_ll);
        let pfx = Ospfv3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 10,
            addr: Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0),
        };
        lsdb.intra_prefixes.insert((0, r2), vec![pfx.clone()]);

        let enc = encode_prefix_v6(&pfx);
        let (dec, used) = decode_prefix_v6(&enc).unwrap();
        assert_eq!(dec, pfx);
        assert_eq!(used, enc.len());

        let routes = lsdb.compute_spf(0, r1);
        assert_eq!(routes.get(&(pfx.addr, 64)), Some(&r2_ll));
    }

    #[test]
    fn ospfv3_dd_lsr_lsu_lsack_and_lsa_codecs() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let rlsa = encode_router_lsa(&Ospfv3RouterLsa {
            header: Ospfv3LsaHeader {
                ls_age: 1,
                ls_type: LSA_ROUTER,
                link_state_id: 0,
                adv_router: r1,
                ls_seq: 0x8000_0001,
                checksum: 0,
                length: 0,
            },
            flags: 0,
            options: [0, 0, 0x13],
            links: vec![Ospfv3RouterLink {
                link_type: 1,
                metric: 10,
                interface_id: 2,
                neighbor_interface_id: 3,
                neighbor_router_id: r2,
            }],
        });
        let dec_r = decode_router_lsa(&rlsa).unwrap();
        assert_eq!(dec_r.links.len(), 1);
        assert_eq!(dec_r.links[0].neighbor_router_id, r2);

        let pfx = Ospfv3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 10,
            addr: Ipv6Addr::new(0x2001, 0xdb8, 5, 0, 0, 0, 0, 0),
        };
        let ipfx = encode_intra_prefix_lsa(&Ospfv3IntraPrefixLsa {
            header: Ospfv3LsaHeader {
                ls_age: 1,
                ls_type: LSA_INTRA_AREA_PREFIX,
                link_state_id: 1,
                adv_router: r1,
                ls_seq: 0x8000_0001,
                checksum: 0,
                length: 0,
            },
            ref_ls_type: LSA_ROUTER,
            ref_ls_id: 0,
            ref_adv_router: r1,
            prefixes: vec![pfx.clone()],
        });
        let dec_ipfx = decode_intra_prefix_lsa(&ipfx).unwrap();
        assert_eq!(dec_ipfx.prefixes, vec![pfx]);

        let lsu = encode_ospfv3_lsu(&[rlsa.clone(), ipfx.clone()]);
        let dec_lsas = decode_ospfv3_lsu(&lsu);
        assert_eq!(dec_lsas.len(), 2);

        let dd = Ospfv3Dd {
            options: [0, 0, 0x13],
            iface_mtu: 1500,
            flags: 0x07,
            dd_seq: 42,
            headers: vec![dec_r.header.clone()],
        };
        assert_eq!(decode_ospfv3_dd(&encode_ospfv3_dd(&dd)), Some(dd));

        let lsr = vec![Ospfv3LsrReq {
            ls_type: LSA_ROUTER,
            link_state_id: 0,
            adv_router: r1,
        }];
        assert_eq!(decode_ospfv3_lsr(&encode_ospfv3_lsr(&lsr)), lsr);
        assert_eq!(
            decode_ospfv3_lsack(&encode_ospfv3_lsack(&[dec_r.header])),
            vec![decode_lsa_header(&rlsa).unwrap()]
        );
    }

    #[test]
    fn ospfv3_rfc5340_dr_bdr_election_and_transit_network_lsa_spf() {
        let r1 = Ipv4Addr::new(1, 1, 1, 1);
        let r2 = Ipv4Addr::new(2, 2, 2, 2);
        let r3 = Ipv4Addr::new(3, 3, 3, 3);

        // Cold-start 3-router broadcast segment -> r3 DR, r2 BDR, r1 DROther.
        let (dr, bdr) = elect_dr_bdr_v3(&[
            (r1, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r2, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r3, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        ]);
        assert_eq!(dr, r3);
        assert_eq!(bdr, r2);
        assert!(should_form_adjacency_v3(r1, r3, dr, bdr));
        assert!(should_form_adjacency_v3(r1, r2, dr, bdr));
        assert!(!should_form_adjacency_v3(r1, Ipv4Addr::new(0, 0, 0, 9), dr, bdr));

        // Non-preemption & DR failover.
        let (dr_np, bdr_np) = elect_dr_bdr_v3(&[
            (r3, 200, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r1, 1, r1, r2),
            (r2, 1, r1, r2),
        ]);
        assert_eq!(dr_np, r1);
        assert_eq!(bdr_np, r2);

        let (dr_fail, bdr_fail) = elect_dr_bdr_v3(&[
            (r2, 1, r1, r2),
            (r3, 200, r1, r2),
        ]);
        assert_eq!(dr_fail, r2);
        assert_eq!(bdr_fail, r3);

        // Network-LSA (0x2002) codec + Transit link SPF across 3 routers on a shared broadcast link.
        let nlsa = Ospfv3NetworkLsa {
            header: Ospfv3LsaHeader {
                ls_age: 1,
                ls_type: LSA_NETWORK,
                link_state_id: 7,
                adv_router: r3,
                ls_seq: 0x8000_0001,
                checksum: 0,
                length: 0,
            },
            options: [0, 0, 0x13],
            attached_routers: vec![r1, r2, r3],
        };
        let raw_nlsa = encode_network_lsa(&nlsa);
        let dec_nlsa = decode_network_lsa(&raw_nlsa).unwrap();
        assert_eq!(dec_nlsa.attached_routers, vec![r1, r2, r3]);

        let mut lsdb = Ospfv3Lsdb::default();
        for &r in &[r1, r2, r3] {
            lsdb.router_lsas.insert(
                (0, r),
                Ospfv3RouterLsa {
                    header: Ospfv3LsaHeader {
                        ls_age: 1,
                        ls_type: LSA_ROUTER,
                        link_state_id: 0,
                        adv_router: r,
                        ls_seq: 0x8000_0001,
                        checksum: 0,
                        length: 20,
                    },
                    flags: 0,
                    options: [0, 0, 0x13],
                    links: vec![Ospfv3RouterLink {
                        link_type: 2, // Transit link to DR r3 (ifindex 7)
                        metric: 10,
                        interface_id: 2,
                        neighbor_interface_id: 7,
                        neighbor_router_id: r3,
                    }],
                },
            );
        }
        lsdb.network_lsas.insert((0, r3, 7), dec_nlsa);
        let r2_ll = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        lsdb.link_locals.insert((0, r2), r2_ll);
        let r2_pfx = Ospfv3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 10,
            addr: Ipv6Addr::new(0x2001, 0xdb8, 0x42, 0, 0, 0, 0, 0),
        };
        lsdb.intra_prefixes.insert((0, r2), vec![r2_pfx.clone()]);

        let routes = lsdb.compute_spf(0, r1);
        assert_eq!(routes.get(&(r2_pfx.addr, 64)), Some(&r2_ll));
    }
}
