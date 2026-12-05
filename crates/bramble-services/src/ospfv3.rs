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

pub const LSA_ROUTER: u16 = 0x2001;
pub const LSA_NETWORK: u16 = 0x2002;
pub const LSA_LINK: u16 = 0x0008;
pub const LSA_INTRA_AREA_PREFIX: u16 = 0x2009;
pub const LSA_AS_EXTERNAL: u16 = 0x4005;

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

/// Pure-Rust OSPFv3 LSDB & Dijkstra SPF calculator for IPv6 unicast routes.
#[derive(Debug, Default)]
pub struct Ospfv3Lsdb {
    pub router_lsas: BTreeMap<(u32, Ipv4Addr), Ospfv3RouterLsa>,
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
                    let v = link.neighbor_router_id;
                    let nd = d.saturating_add(u32::from(link.metric));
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
        for (aid_str, area_cfg) in &o3.area {
            let _ = aid_str;
            for ifname in &area_cfg.interface {
                let c_if = std::ffi::CString::new(ifname.as_str()).ok();
                if let Some(c) = c_if {
                    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
                    if idx != 0 {
                        let _ = sock.join_multicast_v6(&ALL_SPF_ROUTERS_V6, idx);
                    }
                }
            }
        }

        let mut last_hello = Instant::now() - Duration::from_secs(15);
        let mut buf = [0u8; 4096];
        loop {
            if last_hello.elapsed() >= Duration::from_secs(10) {
                for (aid_str, area_cfg) in &o3.area {
                    let aid = parse_area_id(aid_str);
                    for ifname in &area_cfg.interface {
                        if o3.passive_interface.contains(ifname) {
                            continue;
                        }
                        let hello = Ospfv3Hello {
                            interface_id: 1,
                            rtr_priority: 1,
                            options: [0x00, 0x00, 0x13], // V6 | E | R
                            hello_interval: 10,
                            dead_interval: 40,
                            dr: Ipv4Addr::UNSPECIFIED,
                            bdr: Ipv4Addr::UNSPECIFIED,
                            neighbors: Vec::new(),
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
                        let mut addr: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
                        addr.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                        addr.sin6_addr.s6_addr = ALL_SPF_ROUTERS_V6.octets();
                        if let Ok(c_if) = std::ffi::CString::new(ifname.as_str()) {
                            addr.sin6_scope_id = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                        }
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
                && hdr.pkt_type == Ospfv3PktType::Hello as u8
                && let Some(_hello) = decode_ospfv3_hello(body)
            {
                let src_v6 = Ipv6Addr::from(src_addr.sin6_addr.s6_addr);
                let mut g = status.inner.write().expect("ospfv3 status lock");
                if !g.neighbors.iter().any(|x| x.router_id == hdr.router_id.to_string()) {
                    g.neighbors.push(Ospfv3NeighborSummary {
                        router_id: hdr.router_id.to_string(),
                        area: Ipv4Addr::from(hdr.area_id).to_string(),
                        iface: src_addr.sin6_scope_id.to_string(),
                        link_local: src_v6.to_string(),
                        state: "2-Way".into(),
                    });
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
}
