//! Pure-Rust IPv6 Router Advertisement (RFC 4861 / 8106) and DHCPv6-PD (RFC 8415) services.

use std::collections::HashMap;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, SocketAddr};
use std::net::Ipv6Addr;
use std::sync::{Arc, RwLock};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::routing_proto::{DynamicRoutingStatus, Ipv6PdStatus};
use crate::syslog::LogRingBuffer;

/// Build an ICMPv6 Router Advertisement (Type 134) payload (RFC 4861).
pub fn build_ipv6_ra_packet(
    managed: bool,
    other_config: bool,
    prefixes: &[(Ipv6Addr, u8)],
    rdnss: &[Ipv6Addr],
) -> Vec<u8> {
    build_ipv6_ra_packet_with_sll(managed, other_config, prefixes, rdnss, None, 1800)
}

/// Build an ICMPv6 Router Advertisement (Type 134) payload with optional Source
/// Link-Layer Address option (Type 1, RFC 4861 §4.6.1) and configurable Router Lifetime.
pub fn build_ipv6_ra_packet_with_sll(
    managed: bool,
    other_config: bool,
    prefixes: &[(Ipv6Addr, u8)],
    rdnss: &[Ipv6Addr],
    src_mac: Option<[u8; 6]>,
    router_lifetime: u16,
) -> Vec<u8> {
    let sll_len = if src_mac.is_some() { 8 } else { 0 };
    let rdnss_len = if rdnss.is_empty() { 0 } else { 8 + rdnss.len() * 16 };
    let mut pkt = Vec::with_capacity(16 + sll_len + prefixes.len() * 32 + rdnss_len);
    pkt.push(134); // Type: Router Advertisement
    pkt.push(0); // Code
    pkt.extend_from_slice(&[0u8; 2]); // Checksum (computed by kernel for ICMPv6)
    pkt.push(64); // Cur Hop Limit
    let mut flags = 0u8;
    if managed {
        flags |= 0x80;
    }
    if other_config {
        flags |= 0x40;
    }
    pkt.push(flags);
    pkt.extend_from_slice(&router_lifetime.to_be_bytes()); // Router Lifetime
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer

    if let Some(mac) = src_mac {
        pkt.push(1); // Source Link-Layer Address Option (RFC 4861 §4.6.1)
        pkt.push(1); // Length = 1 * 8 = 8 bytes
        pkt.extend_from_slice(&mac);
    }

    for &(pfx_ip, pfx_len) in prefixes {
        pkt.push(3); // Prefix Information Option
        pkt.push(4); // Length = 4 * 8 = 32 bytes
        pkt.push(pfx_len);
        pkt.push(0xc0); // L=1, A=1 (on-link + autonomous SLAAC)
        pkt.extend_from_slice(&86400u32.to_be_bytes()); // Valid Lifetime
        pkt.extend_from_slice(&14400u32.to_be_bytes()); // Preferred Lifetime
        pkt.extend_from_slice(&[0u8; 4]); // Reserved
        pkt.extend_from_slice(&pfx_ip.octets());
    }

    if !rdnss.is_empty() {
        pkt.push(25); // RDNSS Option (RFC 8106)
        pkt.push((1 + rdnss.len() * 2) as u8);
        pkt.extend_from_slice(&[0u8; 2]); // Reserved
        pkt.extend_from_slice(&3600u32.to_be_bytes()); // Lifetime
        for dns in rdnss {
            pkt.extend_from_slice(&dns.octets());
        }
    }

    pkt
}

/// Validate an incoming ICMPv6 Router Solicitation (Type 133, Code 0, RFC 4861 §6.1.1).
pub fn parse_ipv6_rs_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 8 && pkt[0] == 133 && pkt[1] == 0
}

/// Parse an IPv6 CIDR string like `2001:db8:1::/64`.
pub fn parse_cidr_v6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (addr_s, plen_s) = s.split_once('/')?;
    let addr: Ipv6Addr = addr_s.parse().ok()?;
    let plen: u8 = plen_s.parse().ok()?;
    if plen > 128 {
        return None;
    }
    Some((addr, plen))
}

/// DHCPv6 message types (RFC 8415 §7.3).
pub const DHCPV6_MSG_SOLICIT: u8 = 1;
pub const DHCPV6_MSG_ADVERTISE: u8 = 2;
pub const DHCPV6_MSG_REQUEST: u8 = 3;
pub const DHCPV6_MSG_RENEW: u8 = 5;
pub const DHCPV6_MSG_REBIND: u8 = 6;
pub const DHCPV6_MSG_REPLY: u8 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcpv6IaPrefix {
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub prefix_len: u8,
    pub prefix: Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcpv6ParsedMsg {
    pub msg_type: u8,
    pub xid: [u8; 3],
    pub client_id: Option<Vec<u8>>,
    pub server_id: Option<Vec<u8>>,
    pub iaid: u32,
    pub t1: u32,
    pub t2: u32,
    pub prefixes: Vec<Dhcpv6IaPrefix>,
    pub dns_servers: Vec<Ipv6Addr>,
    pub status_code: Option<u16>,
}

/// Build an RFC 8415 §11.4 DUID-LL (Type 3, Hardware Type 1 = Ethernet).
pub fn build_dhcpv6_duid_ll(mac: [u8; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&3u16.to_be_bytes()); // DUID-LL
    out.extend_from_slice(&1u16.to_be_bytes()); // Hardware type Ethernet
    out.extend_from_slice(&mac);
    out
}

/// Build a DHCPv6 Solicit (MsgType = 1) requesting an `IA_PD` (Option 25).
pub fn build_dhcpv6_solicit_pd(xid: [u8; 3], duid: &[u8], prefix_len: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(DHCPV6_MSG_SOLICIT);
    out.extend_from_slice(&xid);
    // OPTION_CLIENTID (1)
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(duid.len() as u16).to_be_bytes());
    out.extend_from_slice(duid);
    // OPTION_ELAPSED_TIME (8)
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // OPTION_IA_PD (25) with nested OPTION_IAPREFIX (26)
    let mut iapd = Vec::with_capacity(41);
    iapd.extend_from_slice(&1u32.to_be_bytes()); // IAID = 1
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T1
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T2
    iapd.extend_from_slice(&26u16.to_be_bytes()); // OPTION_IAPREFIX
    iapd.extend_from_slice(&25u16.to_be_bytes());
    iapd.extend_from_slice(&0u32.to_be_bytes()); // preferred
    iapd.extend_from_slice(&0u32.to_be_bytes()); // valid
    iapd.push(prefix_len);
    iapd.extend_from_slice(&[0u8; 16]); // ::
    out.extend_from_slice(&25u16.to_be_bytes());
    out.extend_from_slice(&(iapd.len() as u16).to_be_bytes());
    out.extend_from_slice(&iapd);
    out
}

/// Build a DHCPv6 `REQUEST` (3), `RENEW` (5), or `REBIND` (6) packet for `IA_PD` (RFC 8415).
pub fn build_dhcpv6_request_pd(
    msg_type: u8,
    xid: [u8; 3],
    client_duid: &[u8],
    server_duid: Option<&[u8]>,
    iaid: u32,
    prefix: Ipv6Addr,
    prefix_len: u8,
    elapsed_cs: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.push(msg_type);
    out.extend_from_slice(&xid);
    // OPTION_CLIENTID (1)
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(client_duid.len() as u16).to_be_bytes());
    out.extend_from_slice(client_duid);
    // OPTION_SERVERID (2) — required for REQUEST/RENEW, omitted for REBIND
    if let Some(sid) = server_duid {
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&(sid.len() as u16).to_be_bytes());
        out.extend_from_slice(sid);
    }
    // OPTION_ELAPSED_TIME (8)
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&elapsed_cs.to_be_bytes());
    // OPTION_IA_PD (25) with nested OPTION_IAPREFIX (26)
    let mut iapd = Vec::with_capacity(41);
    iapd.extend_from_slice(&iaid.to_be_bytes());
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T1
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T2
    iapd.extend_from_slice(&26u16.to_be_bytes()); // OPTION_IAPREFIX
    iapd.extend_from_slice(&25u16.to_be_bytes());
    iapd.extend_from_slice(&0u32.to_be_bytes()); // preferred
    iapd.extend_from_slice(&0u32.to_be_bytes()); // valid
    iapd.push(prefix_len);
    iapd.extend_from_slice(&prefix.octets());
    out.extend_from_slice(&25u16.to_be_bytes());
    out.extend_from_slice(&(iapd.len() as u16).to_be_bytes());
    out.extend_from_slice(&iapd);
    out
}

/// Parse a full DHCPv6 message (RFC 8415) extracting DUIDs, `IA_PD` prefixes, DNS, and status.
pub fn parse_dhcpv6_message(pkt: &[u8]) -> Option<Dhcpv6ParsedMsg> {
    if pkt.len() < 4 {
        return None;
    }
    let msg_type = pkt[0];
    let xid = [pkt[1], pkt[2], pkt[3]];
    let mut client_id = None;
    let mut server_id = None;
    let mut iaid = 1u32;
    let mut t1 = 0u32;
    let mut t2 = 0u32;
    let mut prefixes = Vec::new();
    let mut dns_servers = Vec::new();
    let mut status_code = None;

    let mut off = 4;
    while off + 4 <= pkt.len() {
        let code = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let len = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
        if off + 4 + len > pkt.len() {
            break;
        }
        let body = &pkt[off + 4..off + 4 + len];
        match code {
            1 => client_id = Some(body.to_vec()),
            2 => server_id = Some(body.to_vec()),
            13 if body.len() >= 2 => {
                status_code = Some(u16::from_be_bytes([body[0], body[1]]));
            }
            23 => {
                for chunk in body.chunks_exact(16) {
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(chunk);
                    dns_servers.push(Ipv6Addr::from(oct));
                }
            }
            25 if body.len() >= 12 => {
                iaid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                t1 = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                t2 = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                let mut sub_off = 12;
                while sub_off + 4 <= body.len() {
                    let sc = u16::from_be_bytes([body[sub_off], body[sub_off + 1]]);
                    let sl = usize::from(u16::from_be_bytes([body[sub_off + 2], body[sub_off + 3]]));
                    if sub_off + 4 + sl > body.len() {
                        break;
                    }
                    let sbody = &body[sub_off + 4..sub_off + 4 + sl];
                    if sc == 26 && sbody.len() >= 25 {
                        let preferred_lifetime =
                            u32::from_be_bytes([sbody[0], sbody[1], sbody[2], sbody[3]]);
                        let valid_lifetime =
                            u32::from_be_bytes([sbody[4], sbody[5], sbody[6], sbody[7]]);
                        let prefix_len = sbody[8];
                        let mut oct = [0u8; 16];
                        oct.copy_from_slice(&sbody[9..25]);
                        prefixes.push(Dhcpv6IaPrefix {
                            preferred_lifetime,
                            valid_lifetime,
                            prefix_len,
                            prefix: Ipv6Addr::from(oct),
                        });
                    } else if sc == 13 && sbody.len() >= 2 && status_code.is_none() {
                        status_code = Some(u16::from_be_bytes([sbody[0], sbody[1]]));
                    }
                    sub_off += 4 + sl;
                }
            }
            _ => {}
        }
        off += 4 + len;
    }

    Some(Dhcpv6ParsedMsg {
        msg_type,
        xid,
        client_id,
        server_id,
        iaid,
        t1,
        t2,
        prefixes,
        dns_servers,
        status_code,
    })
}

/// Parse an `OPTION_IAPREFIX (26)` inside `OPTION_IA_PD (25)` from a DHCPv6 Advertise/Reply.
pub fn parse_dhcpv6_ia_pd(pkt: &[u8]) -> Option<(Ipv6Addr, u8)> {
    let parsed = parse_dhcpv6_message(pkt)?;
    let p = parsed.prefixes.first()?;
    Some((p.prefix, p.prefix_len))
}

/// Derive a `/64` LAN subnet from a delegated prefix (`delegated_len <= 64`) and `sla_id`.
pub fn derive_delegated_subnet(
    delegated_prefix: Ipv6Addr,
    delegated_len: u8,
    sla_id: u8,
) -> Option<(Ipv6Addr, u8)> {
    if delegated_len > 64 {
        return None;
    }
    let mask: u128 = if delegated_len == 0 {
        0
    } else {
        !0u128 << (128 - u32::from(delegated_len))
    };
    let base = u128::from(delegated_prefix) & mask;
    let host_bits = 64 - u32::from(delegated_len);
    if host_bits == 0 {
        if sla_id != 0 {
            return None;
        }
        return Some((Ipv6Addr::from(base), 64));
    }
    if host_bits < 8 && u32::from(sla_id) >= (1u32 << host_bits) {
        return None;
    }
    let subnet = base | (u128::from(sla_id) << 64);
    Some((Ipv6Addr::from(subnet), 64))
}

type SharedDelegatedPrefixes = Arc<RwLock<HashMap<String, Vec<(Ipv6Addr, u8)>>>>;

/// Run IPv6 Router Advertisement (RFC 4861 / RFC 8106) and DHCPv6-PD (RFC 8415) services.
pub async fn run_ipv6_services(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let v6 = &config.routing.ipv6;
    if v6.ra.is_empty() && v6.dhcpv6_pd.is_empty() {
        return;
    }

    let delegated_map: SharedDelegatedPrefixes = Arc::new(RwLock::new(HashMap::new()));
    let pd_notify = Arc::new(tokio::sync::Notify::new());

    let mut handles = Vec::new();
    for (wan_if, pd) in &v6.dhcpv6_pd {
        if pd.disable {
            continue;
        }
        let wan_if = wan_if.clone();
        let pd_cfg = pd.clone();
        let cfg_clone = config.clone();
        let status_clone = status.clone();
        let logger_clone = logger.clone();
        let map_clone = Arc::clone(&delegated_map);
        let notify_clone = Arc::clone(&pd_notify);
        handles.push(tokio::spawn(async move {
            run_dhcpv6_pd_iface(
                wan_if,
                pd_cfg,
                cfg_clone,
                status_clone,
                logger_clone,
                map_clone,
                notify_clone,
            )
            .await;
        }));
    }

    for (lan_if, ra) in &v6.ra {
        if ra.disable {
            continue;
        }
        let lan_if = lan_if.clone();
        let ra_cfg = ra.clone();
        let cfg_clone = config.clone();
        let logger_clone = logger.clone();
        let map_clone = Arc::clone(&delegated_map);
        let notify_clone = Arc::clone(&pd_notify);
        handles.push(tokio::spawn(async move {
            run_ipv6_ra_iface(
                lan_if,
                ra_cfg,
                cfg_clone,
                logger_clone,
                map_clone,
                notify_clone,
            )
            .await;
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn interface_mac_from_config(config: &Config, ifname: &str) -> [u8; 6] {
    let mac_str = config
        .interfaces
        .ethernet
        .get(ifname)
        .and_then(|e| e.mac.as_deref().or(e.hw_id.as_deref()));
    if let Some(s) = mac_str {
        let parts: Vec<u8> = s
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if parts.len() == 6 {
            return [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]];
        }
    }
    let mut out = [0x02, 0x42, 0x52, 0x4D, 0x00, 0x01];
    let sum: u8 = ifname.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    out[5] = sum.max(1);
    out
}

#[cfg(not(target_os = "linux"))]
async fn run_ipv6_ra_iface(
    lan_if: String,
    _ra: bramble_config::schema::Ipv6RaConfig,
    _config: Config,
    logger: LogRingBuffer,
    _delegated: SharedDelegatedPrefixes,
    _pd_notify: Arc<tokio::sync::Notify>,
) {
    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!("IPv6 RA listener on {lan_if} skipped (requires Linux AF_INET6/ICMPv6)"),
    );
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(target_os = "linux")]
async fn run_ipv6_ra_iface(
    lan_if: String,
    ra: bramble_config::schema::Ipv6RaConfig,
    config: Config,
    logger: LogRingBuffer,
    delegated: SharedDelegatedPrefixes,
    pd_notify: Arc<tokio::sync::Notify>,
) {
    use std::os::fd::RawFd;
    const SOL_ICMPV6: libc::c_int = 58;
    const ICMP6_FILTER: libc::c_int = 1;

    let c_if = std::ffi::CString::new(lan_if.as_str()).unwrap_or_default();
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex == 0 {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!("IPv6 RA on {lan_if}: interface index not found"),
        );
        return;
    }

    let sock = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK,
            libc::IPPROTO_ICMPV6,
        )
    };
    if sock < 0 {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!("IPv6 RA on {lan_if}: failed to open ICMPv6 raw socket"),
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
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            (lan_if.len() + 1) as libc::socklen_t,
        );
        let hops: libc::c_int = 255;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_UNICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let ifidx_i32 = ifindex as libc::c_int;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            &ifidx_i32 as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let loop_flag: libc::c_int = 0;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_LOOP,
            &loop_flag as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Join All-Routers multicast (ff02::2) to receive Router Solicitations (Type 133).
        let all_routers: Ipv6Addr = "ff02::2".parse().expect("valid ff02::2");
        let mreq = libc::ipv6_mreq {
            ipv6mr_multiaddr: libc::in6_addr {
                s6_addr: all_routers.octets(),
            },
            ipv6mr_interface: ifindex,
        };
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
        );
        // Block all ICMPv6 except Router Solicitation (Type 133).
        let mut filter = [u32::MAX; 8];
        filter[133 >> 5] &= !(1u32 << (133 & 31));
        libc::setsockopt(
            sock,
            SOL_ICMPV6,
            ICMP6_FILTER,
            filter.as_ptr() as *const libc::c_void,
            std::mem::size_of::<[u32; 8]>() as libc::socklen_t,
        );
    }

    let mac = interface_mac_from_config(&config, &lan_if);
    let static_prefixes: Vec<(Ipv6Addr, u8)> =
        ra.prefix.iter().filter_map(|p| parse_cidr_v6(p)).collect();
    let rdnss: Vec<Ipv6Addr> = ra.rdnss.iter().filter_map(|s| s.parse().ok()).collect();
    let all_nodes: Ipv6Addr = "ff02::1".parse().expect("valid ff02::1");
    let dst = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: all_nodes.octets(),
        },
        sin6_scope_id: ifindex,
    };

    let build_current_ra = || {
        let mut prefixes = static_prefixes.clone();
        if let Ok(guard) = delegated.read()
            && let Some(dyn_pfxs) = guard.get(&lan_if)
        {
            for &p in dyn_pfxs {
                if !prefixes.contains(&p) {
                    prefixes.push(p);
                }
            }
        }
        build_ipv6_ra_packet_with_sll(
            ra.managed,
            ra.other_config,
            &prefixes,
            &rdnss,
            Some(mac),
            1800,
        )
    };

    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!("Started RFC 4861 Router Advertisement daemon on {lan_if}"),
    );

    let mut initial_remaining = 3u8;
    let mut next_ra = Instant::now();
    let mut last_sent = Instant::now() - Duration::from_secs(10);
    let mut rx_buf = [0u8; 1500];

    loop {
        let now = Instant::now();
        if now >= next_ra {
            let pkt = build_current_ra();
            unsafe {
                libc::sendto(
                    sock,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
            }
            last_sent = now;
            if initial_remaining > 1 {
                initial_remaining -= 1;
                next_ra = now + Duration::from_secs(16);
            } else {
                initial_remaining = 0;
                next_ra = now + Duration::from_secs(300);
            }
        }

        // Poll for incoming Router Solicitations (Type 133).
        let mut rs_received = false;
        loop {
            let n = unsafe {
                libc::recv(
                    sock,
                    rx_buf.as_mut_ptr() as *mut libc::c_void,
                    rx_buf.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            if parse_ipv6_rs_packet(&rx_buf[..n as usize]) {
                rs_received = true;
            }
        }
        if rs_received && now.duration_since(last_sent) >= Duration::from_secs(3) {
            let pkt = build_current_ra();
            unsafe {
                libc::sendto(
                    sock,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
            }
            last_sent = Instant::now();
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            _ = pd_notify.notified() => {
                next_ra = Instant::now();
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_dhcpv6_pd_iface(
    wan_if: String,
    _pd: bramble_config::schema::Dhcpv6PdConfig,
    _config: Config,
    _status: DynamicRoutingStatus,
    logger: LogRingBuffer,
    _delegated: SharedDelegatedPrefixes,
    _pd_notify: Arc<tokio::sync::Notify>,
) {
    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!("DHCPv6-PD client on {wan_if} skipped (requires Linux UDPv6/netlink)"),
    );
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(target_os = "linux")]
async fn run_dhcpv6_pd_iface(
    wan_if: String,
    pd: bramble_config::schema::Dhcpv6PdConfig,
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
    delegated: SharedDelegatedPrefixes,
    pd_notify: Arc<tokio::sync::Notify>,
) {
    use std::os::fd::AsRawFd;
    use tokio::net::UdpSocket;

    let mac = interface_mac_from_config(&config, &wan_if);
    let duid = build_dhcpv6_duid_ll(mac);

    let sock2 = match socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) {
        Ok(s) => s,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "ipv6",
                format!("DHCPv6-PD on {wan_if}: failed to create UDPv6 socket: {e}"),
            );
            return;
        }
    };
    let _ = sock2.set_reuse_address(true);
    let _ = sock2.set_nonblocking(true);
    unsafe {
        let c_if = std::ffi::CString::new(wan_if.as_str()).unwrap_or_default();
        let ifindex = libc::if_nametoindex(c_if.as_ptr());
        libc::setsockopt(
            sock2.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            (wan_if.len() + 1) as libc::socklen_t,
        );
        if ifindex > 0 {
            let ifidx_i32 = ifindex as libc::c_int;
            libc::setsockopt(
                sock2.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                &ifidx_i32 as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let hops: libc::c_int = 1;
        libc::setsockopt(
            sock2.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let bind_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 546);
    if let Err(e) = sock2.bind(&socket2::SockAddr::from(bind_addr)) {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!("DHCPv6-PD on {wan_if}: bind [::]:546 failed: {e}"),
        );
        return;
    }

    let std_sock: std::net::UdpSocket = sock2.into();
    let Ok(sock) = UdpSocket::from_std(std_sock) else {
        return;
    };
    let mcast_dst = SocketAddr::new(
        IpAddr::V6("ff02::1:2".parse().expect("valid ff02::1:2")),
        547,
    );

    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!(
            "Started RFC 8415 DHCPv6-PD client on {wan_if} (requesting /{})",
            pd.prefix_len
        ),
    );

    let mut rx_buf = [0u8; 1500];
    let mut xid_counter: u32 = 1;

    loop {
        let xid = [
            ((xid_counter >> 16) & 0xFF) as u8,
            ((xid_counter >> 8) & 0xFF) as u8,
            (xid_counter & 0xFF) as u8,
        ];
        xid_counter = xid_counter.wrapping_add(1);

        // 1. SOLICIT -> ADVERTISE
        let solicit = build_dhcpv6_solicit_pd(xid, &duid, pd.prefix_len);
        let mut backoff = Duration::from_secs(1);
        let adv = loop {
            let _ = sock.send_to(&solicit, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(backoff, sock.recv_from(&mut rx_buf)).await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_ADVERTISE
                && msg.xid == xid
                && msg.client_id.as_deref() == Some(duid.as_slice())
                && msg.server_id.is_some()
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                break msg;
            }
            backoff = (backoff * 2).min(Duration::from_secs(120));
        };

        let Some(server_duid) = adv.server_id else {
            continue;
        };
        let Some(offered) = adv.prefixes.first().cloned() else {
            continue;
        };

        // 2. REQUEST -> REPLY
        let req_xid = [
            ((xid_counter >> 16) & 0xFF) as u8,
            ((xid_counter >> 8) & 0xFF) as u8,
            (xid_counter & 0xFF) as u8,
        ];
        xid_counter = xid_counter.wrapping_add(1);
        let request = build_dhcpv6_request_pd(
            DHCPV6_MSG_REQUEST,
            req_xid,
            &duid,
            Some(&server_duid),
            adv.iaid,
            offered.prefix,
            offered.prefix_len,
            0,
        );
        let mut got_reply = None;
        for attempt in 0..4u32 {
            let _ = sock.send_to(&request, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(1 << attempt), sock.recv_from(&mut rx_buf))
                    .await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_REPLY
                && msg.xid == req_xid
                && msg.client_id.as_deref() == Some(duid.as_slice())
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                got_reply = Some(msg);
                break;
            }
        }

        let Some(mut lease) = got_reply else {
            continue;
        };

        loop {
            let Some(pfx) = lease.prefixes.first().cloned() else {
                break;
            };
            let delegated_str = format!("{}/{}", pfx.prefix, pfx.prefix_len);
            logger.log(
                SyslogLevel::Info,
                "ipv6",
                format!("DHCPv6-PD acquired prefix {delegated_str} on {wan_if}"),
            );
            status.set_ipv6_pd(vec![Ipv6PdStatus {
                wan_interface: wan_if.clone(),
                delegated_prefix: delegated_str,
            }]);

            // Install delegated /64 addresses on LAN interfaces and notify RA tasks.
            let mut next_map: HashMap<String, Vec<(Ipv6Addr, u8)>> = HashMap::new();
            for (lan_if, &sla_id) in &pd.delegate_to {
                if let Some((lan_pfx, lan_plen)) =
                    derive_delegated_subnet(pfx.prefix, pfx.prefix_len, sla_id)
                {
                    next_map.entry(lan_if.clone()).or_default().push((lan_pfx, lan_plen));
                    let router_ip = Ipv6Addr::from(u128::from(lan_pfx) | 1u128);
                    install_ipv6_addr_linux(lan_if, router_ip, lan_plen).await;
                }
            }
            if let Ok(mut guard) = delegated.write() {
                for (lan_if, pfxs) in next_map {
                    guard.insert(lan_if, pfxs);
                }
            }
            pd_notify.notify_waiters();

            let valid_secs = pfx.valid_lifetime.max(60) as u64;
            let t1_secs = if lease.t1 > 0 {
                lease.t1 as u64
            } else {
                valid_secs / 2
            };
            tokio::time::sleep(Duration::from_secs(t1_secs)).await;

            // 3. RENEW -> REPLY, fallback to REBIND -> REPLY
            let ren_xid = [
                ((xid_counter >> 16) & 0xFF) as u8,
                ((xid_counter >> 8) & 0xFF) as u8,
                (xid_counter & 0xFF) as u8,
            ];
            xid_counter = xid_counter.wrapping_add(1);
            let renew = build_dhcpv6_request_pd(
                DHCPV6_MSG_RENEW,
                ren_xid,
                &duid,
                Some(&server_duid),
                lease.iaid,
                pfx.prefix,
                pfx.prefix_len,
                0,
            );
            let _ = sock.send_to(&renew, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut rx_buf)).await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_REPLY
                && msg.xid == ren_xid
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                lease = msg;
                continue;
            }

            let reb_xid = [
                ((xid_counter >> 16) & 0xFF) as u8,
                ((xid_counter >> 8) & 0xFF) as u8,
                (xid_counter & 0xFF) as u8,
            ];
            xid_counter = xid_counter.wrapping_add(1);
            let rebind = build_dhcpv6_request_pd(
                DHCPV6_MSG_REBIND,
                reb_xid,
                &duid,
                None,
                lease.iaid,
                pfx.prefix,
                pfx.prefix_len,
                0,
            );
            let _ = sock.send_to(&rebind, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut rx_buf)).await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_REPLY
                && msg.xid == reb_xid
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                lease = msg;
                continue;
            }
            break;
        }
    }
}

#[cfg(target_os = "linux")]
async fn install_ipv6_addr_linux(ifname: &str, ip: Ipv6Addr, prefix_len: u8) {
    let Ok((connection, handle, _)) = rtnetlink::new_connection() else {
        return;
    };
    tokio::spawn(connection);
    let c_if = std::ffi::CString::new(ifname).unwrap_or_default();
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex > 0 {
        let _ = handle
            .address()
            .add(ifindex, IpAddr::V6(ip), prefix_len)
            .replace()
            .execute()
            .await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_ra_and_dhcpv6_pd_roundtrip() {
        let ra = build_ipv6_ra_packet(
            false,
            true,
            &[("2001:db8:1::".parse().unwrap(), 64)],
            &["2001:db8:1::1".parse().unwrap()],
        );
        assert_eq!(ra[0], 134);
        assert_eq!(ra.len(), 16 + 32 + 24);

        let sol = build_dhcpv6_solicit_pd([1, 2, 3], b"bramble-duid", 56);
        assert_eq!(sol[0], 1);
        assert_eq!(
            parse_dhcpv6_ia_pd(&sol),
            Some((Ipv6Addr::UNSPECIFIED, 56))
        );
    }

    #[test]
    fn ipv6_ra_sll_rs_and_dhcpv6_pd_state_machine_codecs() {
        let mac = [0x02, 0x42, 0x52, 0x4D, 0x00, 0x10];
        let ra = build_ipv6_ra_packet_with_sll(
            true,
            true,
            &[("2001:db8:abcd::".parse().unwrap(), 64)],
            &["2001:db8:abcd::1".parse().unwrap()],
            Some(mac),
            1800,
        );
        assert_eq!(ra[0], 134);
        assert_eq!(ra[5], 0xC0); // M=1, O=1
        assert_eq!(u16::from_be_bytes([ra[6], ra[7]]), 1800);
        // SLL option right after 16-byte RA header
        assert_eq!(ra[16], 1);
        assert_eq!(ra[17], 1);
        assert_eq!(&ra[18..24], &mac);
        assert_eq!(ra.len(), 16 + 8 + 32 + 24);

        // Router Solicitation validation
        let mut rs = vec![133u8, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_ipv6_rs_packet(&rs));
        rs[0] = 134;
        assert!(!parse_ipv6_rs_packet(&rs));
        assert!(!parse_ipv6_rs_packet(&[133, 0, 0]));

        // DUID-LL & REQUEST/RENEW/REBIND + parse_dhcpv6_message
        let duid = build_dhcpv6_duid_ll(mac);
        assert_eq!(&duid[..4], &[0, 3, 0, 1]);
        assert_eq!(&duid[4..10], &mac);

        let sid = b"isp-server-duid";
        let req = build_dhcpv6_request_pd(
            DHCPV6_MSG_REQUEST,
            [0xAA, 0xBB, 0xCC],
            &duid,
            Some(sid),
            42,
            "2001:db8:1200::".parse().unwrap(),
            56,
            100,
        );
        let parsed = parse_dhcpv6_message(&req).expect("parsed REQUEST");
        assert_eq!(parsed.msg_type, DHCPV6_MSG_REQUEST);
        assert_eq!(parsed.xid, [0xAA, 0xBB, 0xCC]);
        assert_eq!(parsed.client_id.as_deref(), Some(duid.as_slice()));
        assert_eq!(parsed.server_id.as_deref(), Some(sid.as_slice()));
        assert_eq!(parsed.iaid, 42);
        assert_eq!(parsed.prefixes.len(), 1);
        assert_eq!(parsed.prefixes[0].prefix_len, 56);
        assert_eq!(
            parsed.prefixes[0].prefix,
            "2001:db8:1200::".parse::<Ipv6Addr>().unwrap()
        );

        // REBIND omits SERVERID
        let reb = build_dhcpv6_request_pd(
            DHCPV6_MSG_REBIND,
            [1, 2, 3],
            &duid,
            None,
            42,
            "2001:db8:1200::".parse().unwrap(),
            56,
            0,
        );
        let parsed_reb = parse_dhcpv6_message(&reb).expect("parsed REBIND");
        assert_eq!(parsed_reb.msg_type, DHCPV6_MSG_REBIND);
        assert!(parsed_reb.server_id.is_none());

        // Subnet derivation from /56 and /64
        assert_eq!(
            derive_delegated_subnet("2001:db8:1200::".parse().unwrap(), 56, 5),
            Some(("2001:db8:1200:5::".parse().unwrap(), 64))
        );
        assert_eq!(
            derive_delegated_subnet("2001:db8:1200::".parse().unwrap(), 64, 0),
            Some(("2001:db8:1200::".parse().unwrap(), 64))
        );
        assert_eq!(
            derive_delegated_subnet("2001:db8:1200::".parse().unwrap(), 64, 1),
            None
        );
    }
}
