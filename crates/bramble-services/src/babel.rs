//! Pure-Rust Babel (RFC 8966, UDP/6696, `ff02::1:6`) routing daemon with
//! RFC 8967 HMAC-SHA256 authentication and RFC 9229 IPv4-over-IPv6 next-hops.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, SocketAddrV6};
use std::time::{Duration, Instant};

use bramble_config::Config;
#[cfg(target_os = "linux")]
use bramble_config::schema::SyslogLevel;
use hmac::{Hmac, Mac};
use sha2::Sha256;

#[cfg(target_os = "linux")]
use crate::ripng::{parse_v6_cidr, v6_network};
use crate::routing_proto::{
    BabelNeighborStatus, BabelRouteStatus, DynamicRoutingStatus,
};
#[cfg(target_os = "linux")]
use crate::routing_proto::{addressable_interfaces, parse_v4_cidr, runtime_interface_addrs, v4_network};
use crate::syslog::LogRingBuffer;

type HmacSha256 = Hmac<Sha256>;

pub const BABEL_PORT: u16 = 6696;
pub const BABEL_MCAST_ADDR: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 6);
pub const BABEL_MAGIC: u8 = 42;
pub const BABEL_VERSION: u8 = 2;
pub const BABEL_INFINITY: u16 = 0xffff;

pub const AE_WILDCARD: u8 = 0;
pub const AE_IPV4: u8 = 1;
pub const AE_IPV6: u8 = 2;
pub const AE_IPV6_LL: u8 = 3;
/// RFC 9229: IPv4 prefix routed via an IPv6 next-hop.
pub const AE_IPV4_VIA_IPV6: u8 = 4;

pub const TLV_PAD1: u8 = 0;
pub const TLV_PADN: u8 = 1;
pub const TLV_ACK_REQ: u8 = 2;
pub const TLV_ACK: u8 = 3;
pub const TLV_HELLO: u8 = 4;
pub const TLV_IHU: u8 = 5;
pub const TLV_ROUTER_ID: u8 = 6;
pub const TLV_NEXT_HOP: u8 = 7;
pub const TLV_UPDATE: u8 = 8;
pub const TLV_ROUTE_REQUEST: u8 = 9;
pub const TLV_SEQNO_REQUEST: u8 = 10;
pub const TLV_MAC: u8 = 16;
pub const TLV_PC: u8 = 17;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BabelTlv {
    Hello {
        unicast: bool,
        seqno: u16,
        interval_cs: u16,
    },
    Ihu {
        ae: u8,
        rxcost: u16,
        interval_cs: u16,
        addr: Vec<u8>,
    },
    RouterId([u8; 8]),
    NextHop {
        ae: u8,
        addr: Vec<u8>,
    },
    Update {
        ae: u8,
        flags: u8,
        plen: u8,
        omitted: u8,
        interval_cs: u16,
        seqno: u16,
        metric: u16,
        prefix: Vec<u8>,
    },
    RouteRequest {
        ae: u8,
        plen: u8,
        prefix: Vec<u8>,
    },
    SeqnoRequest {
        ae: u8,
        plen: u8,
        seqno: u16,
        hop_count: u8,
        router_id: [u8; 8],
        prefix: Vec<u8>,
    },
    /// RFC 8967 §4.2 Packet Counter (PC) TLV in packet body.
    Pc {
        pc: u32,
        index: Vec<u8>,
    },
    /// RFC 8967 §4.1 MAC TLV in packet trailer (HMAC-SHA256 digest).
    Mac(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabelPacket {
    pub body: Vec<BabelTlv>,
    pub trailer: Vec<BabelTlv>,
}

fn encode_tlv(tlv: &BabelTlv, out: &mut Vec<u8>) {
    match tlv {
        BabelTlv::Hello {
            unicast,
            seqno,
            interval_cs,
        } => {
            out.push(TLV_HELLO);
            out.push(6);
            let flags: u16 = if *unicast { 0x8000 } else { 0 };
            out.extend_from_slice(&flags.to_be_bytes());
            out.extend_from_slice(&seqno.to_be_bytes());
            out.extend_from_slice(&interval_cs.to_be_bytes());
        }
        BabelTlv::Ihu {
            ae,
            rxcost,
            interval_cs,
            addr,
        } => {
            out.push(TLV_IHU);
            out.push((6 + addr.len()) as u8);
            out.push(*ae);
            out.push(0);
            out.extend_from_slice(&rxcost.to_be_bytes());
            out.extend_from_slice(&interval_cs.to_be_bytes());
            out.extend_from_slice(addr);
        }
        BabelTlv::RouterId(rid) => {
            out.push(TLV_ROUTER_ID);
            out.push(10);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(rid);
        }
        BabelTlv::NextHop { ae, addr } => {
            out.push(TLV_NEXT_HOP);
            out.push((2 + addr.len()) as u8);
            out.push(*ae);
            out.push(0);
            out.extend_from_slice(addr);
        }
        BabelTlv::Update {
            ae,
            flags,
            plen,
            omitted,
            interval_cs,
            seqno,
            metric,
            prefix,
        } => {
            out.push(TLV_UPDATE);
            out.push((10 + prefix.len()) as u8);
            out.push(*ae);
            out.push(*flags);
            out.push(*plen);
            out.push(*omitted);
            out.extend_from_slice(&interval_cs.to_be_bytes());
            out.extend_from_slice(&seqno.to_be_bytes());
            out.extend_from_slice(&metric.to_be_bytes());
            out.extend_from_slice(prefix);
        }
        BabelTlv::RouteRequest { ae, plen, prefix } => {
            out.push(TLV_ROUTE_REQUEST);
            out.push((2 + prefix.len()) as u8);
            out.push(*ae);
            out.push(*plen);
            out.extend_from_slice(prefix);
        }
        BabelTlv::SeqnoRequest {
            ae,
            plen,
            seqno,
            hop_count,
            router_id,
            prefix,
        } => {
            out.push(TLV_SEQNO_REQUEST);
            out.push((14 + prefix.len()) as u8);
            out.push(*ae);
            out.push(*plen);
            out.extend_from_slice(&seqno.to_be_bytes());
            out.push(*hop_count);
            out.push(0);
            out.extend_from_slice(router_id);
            out.extend_from_slice(prefix);
        }
        BabelTlv::Pc { pc, index } => {
            out.push(TLV_PC);
            out.push((4 + index.len()) as u8);
            out.extend_from_slice(&pc.to_be_bytes());
            out.extend_from_slice(index);
        }
        BabelTlv::Mac(digest) => {
            out.push(TLV_MAC);
            out.push(digest.len() as u8);
            out.extend_from_slice(digest);
        }
    }
}

fn decode_tlvs(mut raw: &[u8]) -> Vec<BabelTlv> {
    let mut out = Vec::new();
    while !raw.is_empty() {
        let t = raw[0];
        if t == TLV_PAD1 {
            raw = &raw[1..];
            continue;
        }
        if raw.len() < 2 {
            break;
        }
        let len = usize::from(raw[1]);
        if raw.len() < 2 + len {
            break;
        }
        let val = &raw[2..2 + len];
        raw = &raw[2 + len..];
        match t {
            TLV_PADN | TLV_ACK_REQ | TLV_ACK => {}
            TLV_HELLO if val.len() >= 6 => {
                let flags = u16::from_be_bytes([val[0], val[1]]);
                let seqno = u16::from_be_bytes([val[2], val[3]]);
                let interval_cs = u16::from_be_bytes([val[4], val[5]]);
                out.push(BabelTlv::Hello {
                    unicast: (flags & 0x8000) != 0,
                    seqno,
                    interval_cs,
                });
            }
            TLV_IHU if val.len() >= 6 => {
                out.push(BabelTlv::Ihu {
                    ae: val[0],
                    rxcost: u16::from_be_bytes([val[2], val[3]]),
                    interval_cs: u16::from_be_bytes([val[4], val[5]]),
                    addr: val[6..].to_vec(),
                });
            }
            TLV_ROUTER_ID if val.len() >= 10 => {
                let mut rid = [0u8; 8];
                rid.copy_from_slice(&val[2..10]);
                out.push(BabelTlv::RouterId(rid));
            }
            TLV_NEXT_HOP if val.len() >= 2 => {
                out.push(BabelTlv::NextHop {
                    ae: val[0],
                    addr: val[2..].to_vec(),
                });
            }
            TLV_UPDATE if val.len() >= 10 => {
                out.push(BabelTlv::Update {
                    ae: val[0],
                    flags: val[1],
                    plen: val[2],
                    omitted: val[3],
                    interval_cs: u16::from_be_bytes([val[4], val[5]]),
                    seqno: u16::from_be_bytes([val[6], val[7]]),
                    metric: u16::from_be_bytes([val[8], val[9]]),
                    prefix: val[10..].to_vec(),
                });
            }
            TLV_ROUTE_REQUEST if val.len() >= 2 => {
                out.push(BabelTlv::RouteRequest {
                    ae: val[0],
                    plen: val[1],
                    prefix: val[2..].to_vec(),
                });
            }
            TLV_SEQNO_REQUEST if val.len() >= 14 => {
                let mut rid = [0u8; 8];
                rid.copy_from_slice(&val[6..14]);
                out.push(BabelTlv::SeqnoRequest {
                    ae: val[0],
                    plen: val[1],
                    seqno: u16::from_be_bytes([val[2], val[3]]),
                    hop_count: val[4],
                    router_id: rid,
                    prefix: val[14..].to_vec(),
                });
            }
            TLV_PC if val.len() >= 4 => {
                out.push(BabelTlv::Pc {
                    pc: u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
                    index: val[4..].to_vec(),
                });
            }
            TLV_MAC => {
                out.push(BabelTlv::Mac(val.to_vec()));
            }
            _ => {}
        }
    }
    out
}

pub fn encode_babel_packet(pkt: &BabelPacket) -> Vec<u8> {
    let mut body_bytes = Vec::new();
    for tlv in &pkt.body {
        encode_tlv(tlv, &mut body_bytes);
    }
    let mut out = Vec::with_capacity(4 + body_bytes.len() + 36);
    out.push(BABEL_MAGIC);
    out.push(BABEL_VERSION);
    out.extend_from_slice(&(body_bytes.len() as u16).to_be_bytes());
    out.extend_from_slice(&body_bytes);
    for tlv in &pkt.trailer {
        encode_tlv(tlv, &mut out);
    }
    out
}

pub fn decode_babel_packet(raw: &[u8]) -> Option<BabelPacket> {
    if raw.len() < 4 || raw[0] != BABEL_MAGIC || raw[1] != BABEL_VERSION {
        return None;
    }
    let body_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if 4 + body_len > raw.len() {
        return None;
    }
    let body = decode_tlvs(&raw[4..4 + body_len]);
    let trailer = decode_tlvs(&raw[4 + body_len..]);
    Some(BabelPacket { body, trailer })
}

/// RFC 8967 §4.1 HMAC-SHA256 over pseudo-header (`src_ip || src_port || dst_ip || dst_port`)
/// followed by the Babel header + body bytes (excluding the trailer).
pub fn compute_babel_hmac(
    key: &[u8],
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
    header_and_body: &[u8],
) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&src_ip.octets());
    mac.update(&src_port.to_be_bytes());
    mac.update(&dst_ip.octets());
    mac.update(&dst_port.to_be_bytes());
    mac.update(header_and_body);
    mac.finalize().into_bytes().to_vec()
}

/// Sign a Babel packet with RFC 8967 PC (body) and HMAC-SHA256 MAC (trailer) TLVs.
pub fn sign_babel_packet(
    body: &[BabelTlv],
    key: &[u8],
    pc: u32,
    index: &[u8],
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> Vec<u8> {
    let mut full_body = body.to_vec();
    full_body.push(BabelTlv::Pc {
        pc,
        index: index.to_vec(),
    });
    let unsigned = encode_babel_packet(&BabelPacket {
        body: full_body.clone(),
        trailer: Vec::new(),
    });
    let digest = compute_babel_hmac(key, src_ip, src_port, dst_ip, dst_port, &unsigned);
    let mut signed = unsigned;
    encode_tlv(&BabelTlv::Mac(digest), &mut signed);
    signed
}

/// Verify an RFC 8967 HMAC-SHA256 MAC trailer in constant time.
pub fn verify_babel_packet(
    raw: &[u8],
    key: &[u8],
    src_ip: Ipv6Addr,
    src_port: u16,
    dst_ip: Ipv6Addr,
    dst_port: u16,
) -> bool {
    if raw.len() < 4 || raw[0] != BABEL_MAGIC || raw[1] != BABEL_VERSION {
        return false;
    }
    let body_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if 4 + body_len >= raw.len() {
        return false;
    }
    let header_and_body = &raw[..4 + body_len];
    let trailer = decode_tlvs(&raw[4 + body_len..]);
    for tlv in trailer {
        if let BabelTlv::Mac(tag) = tlv {
            let mut mac = HmacSha256::new_from_slice(key).expect("HMAC key");
            mac.update(&src_ip.octets());
            mac.update(&src_port.to_be_bytes());
            mac.update(&dst_ip.octets());
            mac.update(&dst_port.to_be_bytes());
            mac.update(header_and_body);
            if mac.verify_slice(&tag).is_ok() {
                return true;
            }
        }
    }
    false
}

/// Modular 16-bit RFC 1982 sequence number comparison (`a > b`).
pub fn seqno_gt(a: u16, b: u16) -> bool {
    a != b && a.wrapping_sub(b) < 0x8000
}

fn decode_prefix(ae: u8, plen: u8, prefix_bytes: &[u8]) -> Option<String> {
    match ae {
        AE_IPV4 | AE_IPV4_VIA_IPV6 => {
            if plen > 32 {
                return None;
            }
            let mut octets = [0u8; 4];
            let take = prefix_bytes.len().min(4);
            octets[..take].copy_from_slice(&prefix_bytes[..take]);
            Some(format!("{}/{plen}", Ipv4Addr::from(octets)))
        }
        AE_IPV6 => {
            if plen > 128 {
                return None;
            }
            let mut octets = [0u8; 16];
            let take = prefix_bytes.len().min(16);
            octets[..take].copy_from_slice(&prefix_bytes[..take]);
            Some(format!("{}/{plen}", Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

pub fn encode_prefix_bytes(ae: u8, prefix_ip: IpAddr, plen: u8) -> Vec<u8> {
    let nbytes = usize::from(plen).div_ceil(8);
    match (ae, prefix_ip) {
        (AE_IPV4 | AE_IPV4_VIA_IPV6, IpAddr::V4(v4)) => v4.octets()[..nbytes.min(4)].to_vec(),
        (AE_IPV6, IpAddr::V6(v6)) => v6.octets()[..nbytes.min(16)].to_vec(),
        _ => Vec::new(),
    }
}

pub fn derive_babel_router_id(configured: Option<&str>, hostname: &str) -> [u8; 8] {
    if let Some(s) = configured {
        let hex: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
        if hex.len() == 16 {
            let mut out = [0u8; 8];
            let mut ok = true;
            for i in 0..8 {
                if let Ok(b) = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16) {
                    out[i] = b;
                } else {
                    ok = false;
                }
            }
            if ok {
                return out;
            }
        }
        if let Ok(v4) = s.parse::<Ipv4Addr>() {
            let o = v4.octets();
            return [0, 0, 0, 0, o[0], o[1], o[2], o[3]];
        }
    }
    use sha2::Digest;
    let hash = Sha256::digest(hostname.as_bytes());
    let mut out = [0u8; 8];
    out.copy_from_slice(&hash[..8]);
    out
}

#[derive(Debug, Clone)]
pub struct BabelNeighbor {
    pub address: Ipv6Addr,
    pub iface: String,
    pub scope_id: u32,
    pub rxcost: u16,
    pub txcost: u16,
    pub last_hello_seqno: Option<u16>,
    pub last_seen: Instant,
}

#[derive(Debug, Clone)]
pub struct BabelRoute {
    pub prefix: String,
    pub ae: u8,
    pub router_id: [u8; 8],
    pub seqno: u16,
    pub refmetric: u16,
    pub metric: u16,
    pub next_hop: IpAddr,
    pub scope_id: u32,
    pub neighbor: Ipv6Addr,
    pub last_updated: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BabelAction {
    Install {
        prefix: String,
        next_hop: IpAddr,
        scope_id: u32,
    },
    Withdraw {
        prefix: String,
    },
    SendSeqnoRequest {
        ae: u8,
        prefix: String,
        seqno: u16,
        router_id: [u8; 8],
        to: Ipv6Addr,
        scope_id: u32,
    },
}

/// Pure-Rust Babel RFC 8966 loop-avoiding route engine (feasibility distance, RFC 9229 v4-via-v6).
#[derive(Debug)]
pub struct BabelEngine {
    pub local_router_id: [u8; 8],
    pub local_seqno: u16,
    pub allow_v4_via_v6: bool,
    pub neighbors: HashMap<(Ipv6Addr, u32), BabelNeighbor>,
    /// Feasibility distances keyed by `(prefix, router_id)` -> `(seqno, metric)`.
    pub feasibility: HashMap<(String, [u8; 8]), (u16, u16)>,
    /// Best selected route per prefix.
    pub routes: HashMap<String, BabelRoute>,
}

impl BabelEngine {
    pub fn new(local_router_id: [u8; 8], allow_v4_via_v6: bool) -> Self {
        Self {
            local_router_id,
            local_seqno: 1,
            allow_v4_via_v6,
            neighbors: HashMap::new(),
            feasibility: HashMap::new(),
            routes: HashMap::new(),
        }
    }

    pub fn is_feasible(&self, prefix: &str, router_id: [u8; 8], seqno: u16, metric: u16) -> bool {
        if metric == BABEL_INFINITY {
            return true;
        }
        match self.feasibility.get(&(prefix.to_owned(), router_id)) {
            None => true,
            Some(&(fd_seq, fd_metric)) => {
                seqno_gt(seqno, fd_seq) || (seqno == fd_seq && metric < fd_metric)
            }
        }
    }

    fn update_feasibility(&mut self, prefix: &str, router_id: [u8; 8], seqno: u16, metric: u16) {
        if metric == BABEL_INFINITY {
            return;
        }
        let key = (prefix.to_owned(), router_id);
        match self.feasibility.get_mut(&key) {
            None => {
                self.feasibility.insert(key, (seqno, metric));
            }
            Some((fd_seq, fd_metric)) => {
                if seqno_gt(seqno, *fd_seq) {
                    *fd_seq = seqno;
                    *fd_metric = metric;
                } else if seqno == *fd_seq && metric < *fd_metric {
                    *fd_metric = metric;
                }
            }
        }
    }

    /// Process a decoded Babel packet from `(src_ip, scope_id, iface_name)`.
    pub fn process_packet(
        &mut self,
        pkt: &BabelPacket,
        src_ip: Ipv6Addr,
        scope_id: u32,
        iface: &str,
        base_rxcost: u16,
        now: Instant,
    ) -> Vec<BabelAction> {
        let mut actions = Vec::new();
        let mut cur_rid: Option<[u8; 8]> = None;
        let mut cur_nh_v4: Option<Ipv4Addr> = None;
        let mut cur_nh_v6: Ipv6Addr = src_ip;

        let nbr = self
            .neighbors
            .entry((src_ip, scope_id))
            .or_insert_with(|| BabelNeighbor {
                address: src_ip,
                iface: iface.to_owned(),
                scope_id,
                rxcost: base_rxcost,
                txcost: base_rxcost,
                last_hello_seqno: None,
                last_seen: now,
            });
        nbr.last_seen = now;
        nbr.iface = iface.to_owned();
        nbr.rxcost = base_rxcost;

        for tlv in &pkt.body {
            match tlv {
                BabelTlv::Hello { seqno, .. } => {
                    if let Some(n) = self.neighbors.get_mut(&(src_ip, scope_id)) {
                        n.last_hello_seqno = Some(*seqno);
                        n.last_seen = now;
                    }
                }
                BabelTlv::Ihu { rxcost, .. } => {
                    if let Some(n) = self.neighbors.get_mut(&(src_ip, scope_id)) {
                        n.txcost = *rxcost;
                        n.last_seen = now;
                    }
                }
                BabelTlv::RouterId(rid) => {
                    cur_rid = Some(*rid);
                }
                BabelTlv::NextHop { ae, addr } => match *ae {
                    AE_IPV4 if addr.len() == 4 => {
                        cur_nh_v4 = Some(Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]));
                    }
                    AE_IPV6 if addr.len() == 16 => {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(addr);
                        cur_nh_v6 = Ipv6Addr::from(o);
                    }
                    AE_IPV6_LL if addr.len() == 8 => {
                        let mut o = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                        o[8..16].copy_from_slice(addr);
                        cur_nh_v6 = Ipv6Addr::from(o);
                    }
                    _ => {}
                },
                BabelTlv::Update {
                    ae,
                    plen,
                    seqno,
                    metric,
                    prefix,
                    ..
                } => {
                    if *ae == AE_IPV4_VIA_IPV6 && !self.allow_v4_via_v6 {
                        continue;
                    }
                    let Some(pfx_str) = decode_prefix(*ae, *plen, prefix) else {
                        continue;
                    };
                    let rid = cur_rid.unwrap_or([0u8; 8]);
                    if rid == self.local_router_id {
                        continue;
                    }
                    let link_cost = self
                        .neighbors
                        .get(&(src_ip, scope_id))
                        .map(|n| n.rxcost.max(n.txcost))
                        .unwrap_or(base_rxcost);
                    let total_metric = if *metric == BABEL_INFINITY {
                        BABEL_INFINITY
                    } else {
                        metric.saturating_add(link_cost).min(BABEL_INFINITY)
                    };

                    let next_hop = match *ae {
                        AE_IPV4 => match cur_nh_v4 {
                            Some(v4) => IpAddr::V4(v4),
                            None if self.allow_v4_via_v6 => IpAddr::V6(cur_nh_v6),
                            None => continue,
                        },
                        AE_IPV6 | AE_IPV4_VIA_IPV6 => IpAddr::V6(cur_nh_v6),
                        _ => continue,
                    };

                    if total_metric == BABEL_INFINITY {
                        if let Some(cur) = self.routes.get(&pfx_str)
                            && cur.neighbor == src_ip
                            && cur.scope_id == scope_id
                        {
                            self.routes.remove(&pfx_str);
                            actions.push(BabelAction::Withdraw { prefix: pfx_str });
                        }
                        continue;
                    }

                    if !self.is_feasible(&pfx_str, rid, *seqno, *metric) {
                        // RFC 8966 §3.8.2.1: infeasible better update -> request seqno bump.
                        let cur_better = self
                            .routes
                            .get(&pfx_str)
                            .is_none_or(|cur| total_metric < cur.metric);
                        if cur_better {
                            let req_seq = self
                                .feasibility
                                .get(&(pfx_str.clone(), rid))
                                .map(|(s, _)| s.wrapping_add(1))
                                .unwrap_or(seqno.wrapping_add(1));
                            actions.push(BabelAction::SendSeqnoRequest {
                                ae: *ae,
                                prefix: pfx_str,
                                seqno: req_seq,
                                router_id: rid,
                                to: src_ip,
                                scope_id,
                            });
                        }
                        continue;
                    }

                    let should_install = match self.routes.get(&pfx_str) {
                        None => true,
                        Some(cur) if cur.neighbor == src_ip && cur.scope_id == scope_id => {
                            cur.metric != total_metric || cur.next_hop != next_hop
                        }
                        Some(cur) => total_metric < cur.metric,
                    };

                    self.update_feasibility(&pfx_str, rid, *seqno, *metric);
                    let route = BabelRoute {
                        prefix: pfx_str.clone(),
                        ae: *ae,
                        router_id: rid,
                        seqno: *seqno,
                        refmetric: *metric,
                        metric: total_metric,
                        next_hop,
                        scope_id,
                        neighbor: src_ip,
                        last_updated: now,
                    };
                    if should_install || self.routes.get(&pfx_str).is_some_and(|c| c.neighbor == src_ip) {
                        self.routes.insert(pfx_str.clone(), route);
                    }
                    if should_install {
                        actions.push(BabelAction::Install {
                            prefix: pfx_str,
                            next_hop,
                            scope_id,
                        });
                    }
                }
                BabelTlv::SeqnoRequest {
                    seqno,
                    router_id,
                    ..
                } => {
                    if *router_id == self.local_router_id && seqno_gt(*seqno, self.local_seqno) {
                        self.local_seqno = *seqno;
                    }
                }
                _ => {}
            }
        }
        actions
    }

    pub fn expire_stale(&mut self, now: Instant, hold: Duration) -> Vec<String> {
        self.neighbors
            .retain(|_, n| now.duration_since(n.last_seen) < hold);
        let mut withdrawn = Vec::new();
        self.routes.retain(|pfx, r| {
            let keep = now.duration_since(r.last_updated) < hold
                && self.neighbors.contains_key(&(r.neighbor, r.scope_id));
            if !keep {
                withdrawn.push(pfx.clone());
            }
            keep
        });
        withdrawn
    }

    pub fn status_snapshots(&self) -> (Vec<BabelNeighborStatus>, Vec<BabelRouteStatus>) {
        let mut nbrs: Vec<BabelNeighborStatus> = self
            .neighbors
            .values()
            .map(|n| BabelNeighborStatus {
                address: n.address.to_string(),
                interface: n.iface.clone(),
                rxcost: n.rxcost,
                txcost: n.txcost,
            })
            .collect();
        nbrs.sort_by(|a, b| a.address.cmp(&b.address));

        let mut rts: Vec<BabelRouteStatus> = self
            .routes
            .values()
            .map(|r| BabelRouteStatus {
                prefix: r.prefix.clone(),
                next_hop: r.next_hop.to_string(),
                metric: r.metric,
                via_ipv6: r.ae == AE_IPV4_VIA_IPV6,
            })
            .collect();
        rts.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        (nbrs, rts)
    }
}

/// Run the background Babel (RFC 8966 / RFC 8967 / RFC 9229) daemon on UDP/6696 (`ff02::1:6`).
pub async fn run_babel_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let babel = &config.routing.babel;
    if !babel.enable || babel.interface.is_empty() {
        return;
    }

    let rid = derive_babel_router_id(babel.router_id.as_deref(), &config.system.host_name);
    let allow_v4_via_v6 = babel.ipv4_via_ipv6;
    let hmac_key = babel.hmac_key.clone();
    let hmac_key_id = babel
        .hmac_key_id
        .clone()
        .unwrap_or_else(|| config.system.host_name.clone());
    let redist_conn = babel.redistribute_connected;
    let redist_static = babel.redistribute_static;
    let min_hello_ms = babel
        .interface
        .values()
        .map(|ic| {
            let _ = (ic.wired, ic.update_interval_ms, ic.rxcost, ic.split_horizon);
            ic.hello_interval_ms
        })
        .min()
        .unwrap_or(4000)
        .max(100);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            rid,
            allow_v4_via_v6,
            hmac_key,
            hmac_key_id,
            redist_conn,
            redist_static,
            min_hello_ms,
            status,
            logger,
        );
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        let sock = match socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) {
            Ok(s) => {
                let _ = s.set_reuse_address(true);
                let _ = s.set_only_v6(true);
                let _ = s.set_multicast_hops_v6(1);
                let _ = s.set_multicast_loop_v6(false);
                let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, BABEL_PORT, 0, 0);
                if let Err(e) = s.bind(&bind_addr.into()) {
                    logger.log(SyslogLevel::Warning, "babel", format!("failed to bind UDP/6696: {e}"));
                    return;
                }
                if let Err(e) = s.set_nonblocking(true) {
                    logger.log(SyslogLevel::Warning, "babel", format!("set_nonblocking failed: {e}"));
                    return;
                }
                match tokio::net::UdpSocket::from_std(s.into()) {
                    Ok(u) => u,
                    Err(e) => {
                        logger.log(SyslogLevel::Warning, "babel", format!("tokio UdpSocket failed: {e}"));
                        return;
                    }
                }
            }
            Err(e) => {
                logger.log(SyslogLevel::Warning, "babel", format!("socket open failed: {e}"));
                return;
            }
        };

        let mut iface_by_idx: HashMap<u32, String> = HashMap::new();
        let mut joined: HashSet<u32> = HashSet::new();
        for ifn in babel.interface.keys() {
            if let Ok(c) = std::ffi::CString::new(ifn.as_str()) {
                let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
                if idx != 0 {
                    iface_by_idx.insert(idx, ifn.clone());
                    if sock.join_multicast_v6(&BABEL_MCAST_ADDR, idx).is_ok() {
                        joined.insert(idx);
                    }
                }
            }
        }

        logger.log(
            SyslogLevel::Info,
            "babel",
            format!(
                "Babel (RFC 8966) started on [::]:6696 (ifaces={}, hmac={}, v4_via_v6={}, redist_conn={}, redist_static={})",
                joined.len(),
                hmac_key.is_some(),
                allow_v4_via_v6,
                redist_conn,
                redist_static,
            ),
        );

        let mut engine = BabelEngine::new(rid, allow_v4_via_v6);
        let mut installed: HashMap<String, (IpAddr, u32)> = HashMap::new();
        let mut local_subnets: HashSet<String> = HashSet::new();
        let mut hello_seqno = 1u16;
        let mut pc = 1u32;
        let mut buf = [0u8; 2048];
        let mut hello_tick = tokio::time::interval(Duration::from_millis(u64::from(min_hello_ms)));
        let mut ticks = 0u64;

        loop {
            tokio::select! {
                _ = hello_tick.tick() => {
                    let now = Instant::now();
                    ticks = ticks.wrapping_add(1);
                    let withdrawn = engine.expire_stale(now, Duration::from_secs(60));
                    for pfx in withdrawn {
                        if let Some((gw, _)) = installed.remove(&pfx) {
                            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                &pfx,
                                gw,
                                bramble_dataplane::RTPROT_BABEL,
                            )
                            .await;
                        }
                    }

                    // Collect redistributed prefixes (connected + static) and per-interface link-local IPs.
                    let mut local_prefixes: Vec<(u8, IpAddr, u8)> = Vec::new();
                    let runtime = runtime_interface_addrs(&logger).await;
                    let mut iface_ll_v6: HashMap<String, Ipv6Addr> = HashMap::new();
                    local_subnets.clear();
                    for (ifn, cfg_addrs) in addressable_interfaces(&config) {
                        for raw in cfg_addrs.iter().chain(runtime.get(&ifn).into_iter().flatten()) {
                            if let Some((v4, plen)) = parse_v4_cidr(raw) {
                                local_subnets.insert(format!("{}/{plen}", v4_network(v4, plen)));
                            } else if let Some((v6, plen)) = parse_v6_cidr(raw) {
                                if (v6.segments()[0] & 0xffc0) == 0xfe80 {
                                    iface_ll_v6.entry(ifn.clone()).or_insert(v6);
                                } else if !v6.is_loopback() {
                                    local_subnets.insert(format!("{}/{plen}", v6_network(v6, plen)));
                                }
                            }
                        }
                    }
                    if redist_conn {
                        for (ifn, cfg_addrs) in addressable_interfaces(&config) {
                            for raw in cfg_addrs.iter().chain(runtime.get(&ifn).into_iter().flatten()) {
                                if let Some((v4, plen)) = parse_v4_cidr(raw) {
                                    let ae = if allow_v4_via_v6 { AE_IPV4_VIA_IPV6 } else { AE_IPV4 };
                                    local_prefixes.push((ae, IpAddr::V4(v4_network(v4, plen)), plen));
                                } else if let Some((v6, plen)) = parse_v6_cidr(raw)
                                    && !v6.is_loopback()
                                    && (v6.segments()[0] & 0xffc0) != 0xfe80
                                {
                                    local_prefixes.push((AE_IPV6, IpAddr::V6(v6_network(v6, plen)), plen));
                                }
                            }
                        }
                    }
                    if redist_static {
                        for pfx in config.routing.r#static.keys() {
                            if let Some((v4, plen)) = parse_v4_cidr(pfx) {
                                let ae = if allow_v4_via_v6 { AE_IPV4_VIA_IPV6 } else { AE_IPV4 };
                                local_prefixes.push((ae, IpAddr::V4(v4_network(v4, plen)), plen));
                            } else if let Some((v6, plen)) = parse_v6_cidr(pfx) {
                                local_prefixes.push((AE_IPV6, IpAddr::V6(v6_network(v6, plen)), plen));
                            }
                        }
                    }

                    for (ifn, icfg) in &babel.interface {
                        let Some(idx) = std::ffi::CString::new(ifn.as_str())
                            .ok()
                            .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                            .filter(|&i| i != 0)
                        else {
                            continue;
                        };
                        iface_by_idx.insert(idx, ifn.clone());
                        if !joined.contains(&idx) && sock.join_multicast_v6(&BABEL_MCAST_ADDR, idx).is_ok() {
                            joined.insert(idx);
                        }

                        let mut tlvs = Vec::new();
                        tlvs.push(BabelTlv::Hello {
                            unicast: false,
                            seqno: hello_seqno,
                            interval_cs: (icfg.hello_interval_ms / 10).max(1),
                        });
                        let rxcost = if icfg.wired { icfg.rxcost } else { icfg.rxcost.max(256) };
                        for ((naddr, nscope), _) in &engine.neighbors {
                            if *nscope == idx {
                                tlvs.push(BabelTlv::Ihu {
                                    ae: AE_IPV6_LL,
                                    rxcost,
                                    interval_cs: ((icfg.hello_interval_ms / 10) * 3).max(1),
                                    addr: naddr.octets()[8..16].to_vec(),
                                });
                            }
                        }
                        if ticks % 4 == 1 {
                            tlvs.push(BabelTlv::RouterId(engine.local_router_id));
                            let upd_cs = (icfg.update_interval_ms / 10).max(1);
                            for &(ae, ip, plen) in &local_prefixes {
                                tlvs.push(BabelTlv::Update {
                                    ae,
                                    flags: 0,
                                    plen,
                                    omitted: 0,
                                    interval_cs: upd_cs,
                                    seqno: engine.local_seqno,
                                    metric: 0,
                                    prefix: encode_prefix_bytes(ae, ip, plen),
                                });
                            }
                            for r in engine.routes.values() {
                                if icfg.split_horizon && r.scope_id == idx {
                                    continue;
                                }
                                let (ip, plen) = if let Some((v4, p)) = parse_v4_cidr(&r.prefix) {
                                    (IpAddr::V4(v4), p)
                                } else if let Some((v6, p)) = parse_v6_cidr(&r.prefix) {
                                    (IpAddr::V6(v6), p)
                                } else {
                                    continue;
                                };
                                tlvs.push(BabelTlv::RouterId(r.router_id));
                                tlvs.push(BabelTlv::Update {
                                    ae: r.ae,
                                    flags: 0,
                                    plen,
                                    omitted: 0,
                                    interval_cs: upd_cs,
                                    seqno: r.seqno,
                                    metric: r.metric,
                                    prefix: encode_prefix_bytes(r.ae, ip, plen),
                                });
                            }
                        }

                        let bytes = if let Some(key) = &hmac_key {
                            pc = pc.wrapping_add(1);
                            let src_ll = iface_ll_v6
                                .get(ifn)
                                .copied()
                                .unwrap_or(Ipv6Addr::UNSPECIFIED);
                            sign_babel_packet(
                                &tlvs,
                                key.as_bytes(),
                                pc,
                                hmac_key_id.as_bytes(),
                                src_ll,
                                BABEL_PORT,
                                BABEL_MCAST_ADDR,
                                BABEL_PORT,
                            )
                        } else {
                            encode_babel_packet(&BabelPacket {
                                body: tlvs,
                                trailer: Vec::new(),
                            })
                        };
                        let dst = SocketAddrV6::new(BABEL_MCAST_ADDR, BABEL_PORT, 0, idx);
                        let _ = sock.send_to(&bytes, SocketAddr::V6(dst)).await;
                    }
                    hello_seqno = hello_seqno.wrapping_add(1);
                    let (nbrs, rts) = engine.status_snapshots();
                    status.set_babel(nbrs, rts);
                }
                recv = sock.recv_from(&mut buf) => {
                    let Ok((n, SocketAddr::V6(src))) = recv else { continue; };
                    let raw = &buf[..n];
                    let src_ip = *src.ip();
                    let scope_id = src.scope_id();
                    if let Some(key) = &hmac_key
                        && !verify_babel_packet(
                            raw,
                            key.as_bytes(),
                            src_ip,
                            src.port(),
                            BABEL_MCAST_ADDR,
                            BABEL_PORT,
                        )
                    {
                        continue;
                    }
                    let Some(pkt) = decode_babel_packet(raw) else { continue; };
                    let ifn = iface_by_idx
                        .get(&scope_id)
                        .cloned()
                        .unwrap_or_else(|| format!("if{scope_id}"));
                    let base_cost = babel
                        .interface
                        .get(&ifn)
                        .map(|i| i.rxcost)
                        .unwrap_or(96);
                    let actions = engine.process_packet(&pkt, src_ip, scope_id, &ifn, base_cost, Instant::now());
                    for act in actions {
                        match act {
                            BabelAction::Install { prefix, next_hop, scope_id } => {
                                if local_subnets.contains(&prefix) {
                                    // Never overwrite directly connected kernel interface routes.
                                    continue;
                                }
                                if installed.get(&prefix) != Some(&(next_hop, scope_id)) {
                                    if let Some((old_gw, _)) = installed.remove(&prefix) {
                                        let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                            &prefix,
                                            old_gw,
                                            bramble_dataplane::RTPROT_BABEL,
                                        )
                                        .await;
                                    }
                                    if bramble_dataplane::install_dynamic_route_on_iface_async(
                                        &prefix,
                                        next_hop,
                                        bramble_dataplane::RTPROT_BABEL,
                                        (scope_id != 0).then_some(scope_id),
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        installed.insert(prefix, (next_hop, scope_id));
                                    }
                                }
                            }
                            BabelAction::Withdraw { prefix } => {
                                if let Some((gw, _)) = installed.remove(&prefix) {
                                    let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                        &prefix,
                                        gw,
                                        bramble_dataplane::RTPROT_BABEL,
                                    )
                                    .await;
                                }
                            }
                            BabelAction::SendSeqnoRequest { ae, prefix, seqno, router_id, to, scope_id } => {
                                let (ip, plen) = if let Some((v4, p)) = parse_v4_cidr(&prefix) {
                                    (IpAddr::V4(v4), p)
                                } else if let Some((v6, p)) = parse_v6_cidr(&prefix) {
                                    (IpAddr::V6(v6), p)
                                } else {
                                    continue;
                                };
                                let req = BabelTlv::SeqnoRequest {
                                    ae,
                                    plen,
                                    seqno,
                                    hop_count: 127,
                                    router_id,
                                    prefix: encode_prefix_bytes(ae, ip, plen),
                                };
                                let bytes = encode_babel_packet(&BabelPacket {
                                    body: vec![req],
                                    trailer: Vec::new(),
                                });
                                let dst = SocketAddrV6::new(to, BABEL_PORT, 0, scope_id);
                                let _ = sock.send_to(&bytes, SocketAddr::V6(dst)).await;
                            }
                        }
                    }
                    let (nbrs, rts) = engine.status_snapshots();
                    status.set_babel(nbrs, rts);
                }
            }
        }
    }
}

pub fn format_babel_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    let mut out = String::new();
    if snap.babel_neighbors.is_empty() && snap.babel_routes.is_empty() {
        return "No Babel neighbors or learned routes.\n".into();
    }
    let _ = writeln!(out, "Babel Neighbors ({}):", snap.babel_neighbors.len());
    for n in &snap.babel_neighbors {
        let _ = writeln!(
            out,
            "  {:<30} if={:<10} rxcost={:<6} txcost={}",
            n.address, n.interface, n.rxcost, n.txcost
        );
    }
    let _ = writeln!(out, "Babel Routes ({}):", snap.babel_routes.len());
    for r in &snap.babel_routes {
        let tag = if r.via_ipv6 { " [RFC9229 v4-via-v6]" } else { "" };
        let _ = writeln!(
            out,
            "  {:<34} via {:<30} metric={}{}",
            r.prefix, r.next_hop, r.metric, tag
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn babel_tlv_codec_and_rfc8967_hmac_auth() {
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let rid = [1, 2, 3, 4, 5, 6, 7, 8];
        let body = vec![
            BabelTlv::Hello {
                unicast: false,
                seqno: 42,
                interval_cs: 400,
            },
            BabelTlv::RouterId(rid),
            BabelTlv::Update {
                ae: AE_IPV4_VIA_IPV6,
                flags: 0,
                plen: 24,
                omitted: 0,
                interval_cs: 1600,
                seqno: 7,
                metric: 96,
                prefix: vec![10, 20, 30],
            },
        ];

        let signed = sign_babel_packet(
            &body,
            b"super-secret-babel-key",
            100,
            b"router-a",
            src,
            BABEL_PORT,
            BABEL_MCAST_ADDR,
            BABEL_PORT,
        );
        assert!(verify_babel_packet(
            &signed,
            b"super-secret-babel-key",
            src,
            BABEL_PORT,
            BABEL_MCAST_ADDR,
            BABEL_PORT,
        ));
        assert!(!verify_babel_packet(
            &signed,
            b"wrong-key",
            src,
            BABEL_PORT,
            BABEL_MCAST_ADDR,
            BABEL_PORT,
        ));

        let dec = decode_babel_packet(&signed).expect("valid signed Babel packet");
        assert_eq!(dec.body.len(), 4); // 3 TLVs + PC TLV
        assert_eq!(dec.trailer.len(), 1); // MAC TLV
    }

    #[test]
    fn babel_rfc8966_feasibility_and_rfc9229_v4_via_v6_routes() {
        let local_rid = [0xaa; 8];
        let peer_rid = [0xbb; 8];
        let peer_ll: Ipv6Addr = "fe80::2".parse().unwrap();
        let mut eng = BabelEngine::new(local_rid, true);
        let t0 = Instant::now();

        let pkt1 = BabelPacket {
            body: vec![
                BabelTlv::Hello {
                    unicast: false,
                    seqno: 1,
                    interval_cs: 400,
                },
                BabelTlv::RouterId(peer_rid),
                BabelTlv::Update {
                    ae: AE_IPV4_VIA_IPV6,
                    flags: 0,
                    plen: 24,
                    omitted: 0,
                    interval_cs: 1600,
                    seqno: 10,
                    metric: 100,
                    prefix: vec![192, 168, 50],
                },
            ],
            trailer: Vec::new(),
        };
        let acts = eng.process_packet(&pkt1, peer_ll, 3, "eth1", 96, t0);
        assert_eq!(
            acts,
            vec![BabelAction::Install {
                prefix: "192.168.50.0/24".into(),
                next_hop: IpAddr::V6(peer_ll),
                scope_id: 3,
            }]
        );

        // RFC 8966 §3.5.1 Feasibility Condition: same seqno with WORSE refmetric (200 >= 100)
        // from a different neighbor is infeasible!
        let peer2_ll: Ipv6Addr = "fe80::3".parse().unwrap();
        assert!(!eng.is_feasible("192.168.50.0/24", peer_rid, 10, 200));
        // Higher seqno (11) IS feasible even with higher refmetric.
        assert!(eng.is_feasible("192.168.50.0/24", peer_rid, 11, 200));
        // Retraction (metric 0xFFFF) from the selected neighbor withdraws the route.
        let retract = BabelPacket {
            body: vec![
                BabelTlv::RouterId(peer_rid),
                BabelTlv::Update {
                    ae: AE_IPV4_VIA_IPV6,
                    flags: 0,
                    plen: 24,
                    omitted: 0,
                    interval_cs: 1600,
                    seqno: 10,
                    metric: BABEL_INFINITY,
                    prefix: vec![192, 168, 50],
                },
            ],
            trailer: Vec::new(),
        };
        let w = eng.process_packet(&retract, peer_ll, 3, "eth1", 96, t0 + Duration::from_secs(1));
        assert_eq!(
            w,
            vec![BabelAction::Withdraw {
                prefix: "192.168.50.0/24".into()
            }]
        );
        let _ = peer2_ll;
    }
}
