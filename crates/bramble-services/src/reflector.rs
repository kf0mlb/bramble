//! Pure-Rust mDNS (`224.0.0.251:5353`) and SSDP (`239.255.255.250:1900`) multicast reflector across VLANs/zones.

use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::syslog::LogRingBuffer;

pub const MDNS_MCAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
pub const MDNS_MCAST_ADDR_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xfb);
pub const MDNS_PORT: u16 = 5353;
pub const SSDP_MCAST_ADDR: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
pub const SSDP_MCAST_ADDR_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x0c);
pub const SSDP_PORT: u16 = 1900;

/// Validate an mDNS packet per RFC 6762 §18 (DNS header >= 12B, OPCODE=0, RCODE=0, non-empty counts).
pub fn is_valid_mdns_packet(pkt: &[u8]) -> bool {
    if pkt.len() < 12 {
        return false;
    }
    let opcode = (pkt[2] >> 3) & 0x0F;
    let rcode = pkt[3] & 0x0F;
    if opcode != 0 || rcode != 0 {
        return false;
    }
    let qd = u16::from_be_bytes([pkt[4], pkt[5]]);
    let an = u16::from_be_bytes([pkt[6], pkt[7]]);
    let ns = u16::from_be_bytes([pkt[8], pkt[9]]);
    let ar = u16::from_be_bytes([pkt[10], pkt[11]]);
    (qd | an | ns | ar) != 0
}

/// Validate an SSDP multicast packet (UPnP DA `M-SEARCH * HTTP/1.1` or `NOTIFY * HTTP/1.1`).
pub fn is_valid_ssdp_packet(pkt: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(pkt) else {
        return false;
    };
    let first_line = text.lines().next().unwrap_or("").trim();
    first_line.eq_ignore_ascii_case("M-SEARCH * HTTP/1.1")
        || first_line.eq_ignore_ascii_case("NOTIFY * HTTP/1.1")
}

/// Live packet counters for `show mdns` and `show ssdp`.
#[derive(Debug, Clone, Default)]
pub struct ReflectorStatus {
    pub mdns_relayed: Arc<AtomicU64>,
    pub ssdp_relayed: Arc<AtomicU64>,
}

impl ReflectorStatus {
    pub fn new() -> Self {
        Self::default()
    }
}

/// Configured interface IPv4 subnet for matching incoming multicast sources and sending outgoing multicast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IfaceNet {
    pub name: String,
    pub ip: Ipv4Addr,
    pub mask: u32,
}

impl IfaceNet {
    pub fn contains(&self, src: Ipv4Addr) -> bool {
        (u32::from(src) & self.mask) == (u32::from(self.ip) & self.mask)
    }
}

/// Short-lived hash cache to suppress multicast reflection loops.
pub struct RecentPacketCache {
    seen: VecDeque<(u64, Instant)>,
    ttl: Duration,
}

impl RecentPacketCache {
    pub fn new(ttl: Duration) -> Self {
        Self {
            seen: VecDeque::with_capacity(128),
            ttl,
        }
    }

    /// Returns `true` if this packet hash was recently seen (loop/duplicate), else inserts it and returns `false`.
    pub fn check_and_insert(&mut self, data: &[u8], now: Instant) -> bool {
        while let Some((_, ts)) = self.seen.front() {
            if now.duration_since(*ts) > self.ttl {
                self.seen.pop_front();
            } else {
                break;
            }
        }
        let mut h = std::collections::hash_map::DefaultHasher::new();
        data.hash(&mut h);
        let digest = h.finish();
        if self.seen.iter().any(|(d, _)| *d == digest) {
            return true;
        }
        if self.seen.len() >= 256 {
            self.seen.pop_front();
        }
        self.seen.push_back((digest, now));
        false
    }
}

fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, u32)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let IpAddr::V4(ip) = ip_s.parse::<IpAddr>().ok()? else {
        return None;
    };
    let pfx: u32 = pfx_s.parse().ok()?;
    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
    Some((ip, mask))
}

/// Resolve configured interface names to their IPv4 addresses & masks from `Config`.
pub fn resolve_interface_nets(config: &Config, names: &[String]) -> Vec<IfaceNet> {
    let mut out = Vec::new();
    for target in names {
        let mut found = None;
        for (eth_name, eth) in &config.interfaces.ethernet {
            if eth_name == target {
                found = eth.address.iter().find_map(|a| parse_v4_cidr(a));
            }
            for (vid, vif) in &eth.vif {
                if format!("{eth_name}.{vid}") == *target {
                    found = vif.address.iter().find_map(|a| parse_v4_cidr(a));
                }
            }
        }
        for (bname, bond) in &config.interfaces.bonding {
            if bname == target {
                found = bond.address.iter().find_map(|a| parse_v4_cidr(a));
            }
            for (vid, vif) in &bond.vif {
                if format!("{bname}.{vid}") == *target {
                    found = vif.address.iter().find_map(|a| parse_v4_cidr(a));
                }
            }
        }
        for (br_name, br) in &config.interfaces.bridge {
            if br_name == target {
                found = br.address.iter().find_map(|a| parse_v4_cidr(a));
            }
        }
        if let Some((ip, mask)) = found {
            out.push(IfaceNet {
                name: target.clone(),
                ip,
                mask,
            });
        }
    }
    out
}

/// Find which configured interface a multicast packet originated from (and ignore our own IPs).
pub fn match_source_interface<'a>(nets: &'a [IfaceNet], src: Ipv4Addr) -> Option<&'a IfaceNet> {
    if nets.iter().any(|n| n.ip == src) {
        return None;
    }
    nets.iter().find(|n| n.contains(src))
}

/// Run an mDNS or SSDP multicast reflector across `ifaces`.
pub async fn run_multicast_reflector(
    proto_name: &'static str,
    mcast_addr: Ipv4Addr,
    port: u16,
    config: Config,
    ifaces: Vec<String>,
    counter: Arc<AtomicU64>,
    logger: LogRingBuffer,
) {
    let nets = resolve_interface_nets(&config, &ifaces);
    if nets.len() < 2 {
        logger.log(
            SyslogLevel::Warning,
            proto_name,
            format!("{proto_name} reflector needs at least 2 interfaces with static IPv4 addresses"),
        );
        return;
    }

    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        use std::sync::atomic::Ordering;

        let sock = match Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)) {
            Ok(s) => s,
            Err(e) => {
                logger.log(SyslogLevel::Warning, proto_name, format!("socket error: {e}"));
                return;
            }
        };
        let _ = sock.set_reuse_address(true);
        #[cfg(unix)]
        unsafe {
            use std::os::fd::AsRawFd;
            let optval: libc::c_int = 1;
            libc::setsockopt(
                sock.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_REUSEPORT,
                (&optval as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let _ = sock.set_nonblocking(true);
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        if let Err(e) = sock.bind(&bind_addr.into()) {
            logger.log(
                SyslogLevel::Warning,
                proto_name,
                format!("bind {bind_addr} failed: {e}"),
            );
            return;
        }
        let _ = sock.set_multicast_loop_v4(false);
        // RFC 6762 §11 requires TTL=255 for mDNS; UPnP DA recommends TTL=4 for SSDP.
        let mcast_ttl = if port == MDNS_PORT { 255 } else { 4 };
        let _ = sock.set_multicast_ttl_v4(mcast_ttl);
        for net in &nets {
            if let Err(e) = sock.join_multicast_v4(&mcast_addr, &net.ip) {
                logger.log(
                    SyslogLevel::Warning,
                    proto_name,
                    format!("join {mcast_addr} on {} ({}) failed: {e}", net.name, net.ip),
                );
            }
        }

        let std_sock: std::net::UdpSocket = sock.into();
        let Ok(udp) = tokio::net::UdpSocket::from_std(std_sock) else {
            return;
        };
        logger.log(
            SyslogLevel::Info,
            proto_name,
            format!(
                "{proto_name} reflector active on {} ({mcast_addr}:{port})",
                nets.iter()
                    .map(|n| n.name.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );

        let dest = SocketAddr::V4(SocketAddrV4::new(mcast_addr, port));
        let mut cache = RecentPacketCache::new(Duration::from_millis(500));
        let mut buf = [0u8; 4096];

        loop {
            let Ok((n, src)) = udp.recv_from(&mut buf).await else {
                continue;
            };
            let IpAddr::V4(src_v4) = src.ip() else {
                continue;
            };
            let Some(src_net) = match_source_interface(&nets, src_v4) else {
                continue;
            };
            let payload = &buf[..n];
            let valid = if port == MDNS_PORT {
                is_valid_mdns_packet(payload)
            } else {
                is_valid_ssdp_packet(payload)
            };
            if !valid || cache.check_and_insert(payload, Instant::now()) {
                continue;
            }
            for dst_net in &nets {
                if dst_net.name == src_net.name {
                    continue;
                }
                let raw_if: libc::in_addr = libc::in_addr {
                    s_addr: u32::from(dst_net.ip).to_be(),
                };
                unsafe {
                    use std::os::fd::AsRawFd;
                    libc::setsockopt(
                        udp.as_raw_fd(),
                        libc::IPPROTO_IP,
                        libc::IP_MULTICAST_IF,
                        (&raw_if as *const libc::in_addr).cast(),
                        std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
                    );
                }
                if udp.send_to(payload, dest).await.is_ok() {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (mcast_addr, port, counter, SocketAddr::V4(SocketAddrV4::new(mcast_addr, port)));
        logger.log(
            SyslogLevel::Info,
            proto_name,
            format!("{proto_name} reflector configured (non-Linux stub)"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_vlan_nets_and_suppresses_loops() {
        let mut cfg = Config::default();
        let mut eth = bramble_config::schema::EthernetConfig::default();
        eth.address.push("10.10.1.1/24".into());
        let mut vif10 = bramble_config::schema::VlanConfig::default();
        vif10.address.push("10.10.10.1/24".into());
        eth.vif.insert(10, vif10);
        cfg.interfaces.ethernet.insert("eth1".into(), eth);

        let nets = resolve_interface_nets(&cfg, &["eth1".into(), "eth1.10".into()]);
        assert_eq!(nets.len(), 2);
        assert_eq!(
            match_source_interface(&nets, Ipv4Addr::new(10, 10, 10, 42)).map(|n| n.name.as_str()),
            Some("eth1.10")
        );
        // Own router IP must be ignored.
        assert!(match_source_interface(&nets, Ipv4Addr::new(10, 10, 10, 1)).is_none());

        let mut cache = RecentPacketCache::new(Duration::from_millis(500));
        let now = Instant::now();
        assert!(!cache.check_and_insert(b"mdns-query", now));
        assert!(cache.check_and_insert(b"mdns-query", now + Duration::from_millis(100)));
        assert!(!cache.check_and_insert(b"mdns-query", now + Duration::from_millis(600)));

        // RFC 6762 mDNS header validation
        let mut mdns_ok = [0u8; 12];
        mdns_ok[5] = 1; // QDCOUNT=1, OPCODE=0, RCODE=0
        assert!(is_valid_mdns_packet(&mdns_ok));
        let mut mdns_bad_rcode = mdns_ok;
        mdns_bad_rcode[3] = 3; // RCODE != 0 rejected
        assert!(!is_valid_mdns_packet(&mdns_bad_rcode));
        assert!(!is_valid_mdns_packet(&[0u8; 12])); // all-zero counts rejected

        // UPnP SSDP validation
        assert!(is_valid_ssdp_packet(b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n"));
        assert!(is_valid_ssdp_packet(b"NOTIFY * HTTP/1.1\r\nNT: upnp:rootdevice\r\n\r\n"));
        assert!(!is_valid_ssdp_packet(b"GET / HTTP/1.1\r\n\r\n"));
    }
}
