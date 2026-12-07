//! Pure-Rust RIPng (RFC 2080, UDP/521, `ff02::9`) IPv6 distance-vector routing daemon.

#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::collections::HashMap;
use std::fmt::Write as _;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::net::Ipv6Addr;
use std::time::{Duration, Instant};

use bramble_config::Config;
#[cfg(target_os = "linux")]
use bramble_config::schema::SyslogLevel;

#[cfg(target_os = "linux")]
use crate::routing_proto::{addressable_interfaces, runtime_interface_addrs};
use crate::routing_proto::{DynamicRoutingStatus, RipngRouteStatus};
use crate::syslog::LogRingBuffer;

pub const RIPNG_PORT: u16 = 521;
pub const RIPNG_MCAST_ADDR: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 9);
pub const RIPNG_NEXT_HOP_METRIC: u8 = 0xff;
/// RFC 2080 §2.2: hold a timed-out / poisoned route at metric 16 for 120 seconds before deleting.
pub const RIPNG_GARBAGE_COLLECTION_SECS: u64 = 120;
/// Safe RTE chunk count per UDP datagram (4 + 25 * 20 = 504 bytes, well within 1280B IPv6 min MTU).
#[cfg(target_os = "linux")]
const RIPNG_MAX_RTES_PER_PKT: usize = 25;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipngRte {
    pub prefix: Ipv6Addr,
    pub route_tag: u16,
    pub prefix_len: u8,
    pub metric: u8,
}

impl RipngRte {
    pub fn next_hop(addr: Ipv6Addr) -> Self {
        Self {
            prefix: addr,
            route_tag: 0,
            prefix_len: 0,
            metric: RIPNG_NEXT_HOP_METRIC,
        }
    }

    pub fn is_next_hop(&self) -> bool {
        self.metric == RIPNG_NEXT_HOP_METRIC
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipngPacket {
    pub command: u8, // 1 = Request, 2 = Response
    pub version: u8, // 1 (RFC 2080)
    pub entries: Vec<RipngRte>,
}

impl RipngPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.entries.len() * 20);
        out.push(self.command);
        out.push(self.version);
        out.extend_from_slice(&0u16.to_be_bytes());
        for e in &self.entries {
            out.extend_from_slice(&e.prefix.octets());
            out.extend_from_slice(&e.route_tag.to_be_bytes());
            out.push(e.prefix_len);
            out.push(e.metric);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 4 || raw[1] != 1 {
            return None;
        }
        let command = raw[0];
        if command != 1 && command != 2 {
            return None;
        }
        let version = raw[1];
        let mut entries = Vec::new();
        for chunk in raw[4..].chunks_exact(20) {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&chunk[0..16]);
            entries.push(RipngRte {
                prefix: Ipv6Addr::from(octets),
                route_tag: u16::from_be_bytes([chunk[16], chunk[17]]),
                prefix_len: chunk[18],
                metric: chunk[19],
            });
        }
        Some(Self {
            command,
            version,
            entries,
        })
    }
}

pub fn parse_v6_cidr(cidr: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    let ip: Ipv6Addr = ip_s.parse().ok()?;
    let len: u8 = pfx_s.parse().ok()?;
    if len > 128 {
        return None;
    }
    Some((ip, len))
}

pub fn v6_network(ip: Ipv6Addr, prefix_len: u8) -> Ipv6Addr {
    let len = prefix_len.min(128);
    if len == 0 {
        return Ipv6Addr::UNSPECIFIED;
    }
    let mask = if len == 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - u32::from(len))
    };
    Ipv6Addr::from(u128::from(ip) & mask)
}

pub fn is_v6_link_local(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xffc0) == 0xfe80
}

#[cfg(target_os = "linux")]
fn v6_in_cidr(ip: Ipv6Addr, net: Ipv6Addr, prefix_len: u8) -> bool {
    v6_network(ip, prefix_len) == v6_network(net, prefix_len)
}

fn ripng_metric_after_hop(advertised: u8) -> u8 {
    advertised.saturating_add(1).min(16)
}

#[derive(Debug, Clone)]
struct RipngRouteEntry {
    prefix_ip: Ipv6Addr,
    prefix_len: u8,
    prefix: String,
    next_hop: Ipv6Addr,
    scope_id: u32,
    metric: u8,
    route_tag: u16,
    learned_from: Ipv6Addr,
    last_updated: Instant,
    garbage_since: Option<Instant>,
    changed: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RipngFibAction {
    Install {
        prefix: String,
        gateway: Ipv6Addr,
        scope_id: u32,
    },
    Withdraw {
        prefix: String,
    },
}

/// RFC 2080 RIPng routing table with Next-Hop RTE handling, 120s garbage-collection hold-down,
/// triggered-update tracking, and per-interface Split Horizon with Poison Reverse.
#[derive(Debug, Default)]
pub struct RipngTable {
    entries: HashMap<String, RipngRouteEntry>,
}

impl RipngTable {
    pub fn process_response(
        &mut self,
        entries: &[RipngRte],
        src_ip: Ipv6Addr,
        scope_id: u32,
        now: Instant,
    ) -> Vec<RipngFibAction> {
        let mut actions = Vec::new();
        let mut current_nh = src_ip;

        for rte in entries {
            // RFC 2080 §2.1.1 Next-Hop RTE
            if rte.is_next_hop() {
                if rte.prefix.is_unspecified() || !is_v6_link_local(rte.prefix) {
                    current_nh = src_ip;
                } else {
                    current_nh = rte.prefix;
                }
                continue;
            }
            if rte.metric > 16
                || rte.prefix_len > 128
                || rte.prefix.is_multicast()
                || rte.prefix.is_loopback()
                || is_v6_link_local(rte.prefix)
            {
                continue;
            }
            let net_ip = v6_network(rte.prefix, rte.prefix_len);
            let pfx = format!("{net_ip}/{}", rte.prefix_len);
            let new_metric = ripng_metric_after_hop(rte.metric);

            if let Some(entry) = self.entries.get_mut(&pfx) {
                if entry.learned_from == src_ip && entry.scope_id == scope_id {
                    entry.last_updated = now;
                    if new_metric < 16 {
                        let was_poisoned = entry.garbage_since.is_some();
                        entry.garbage_since = None;
                        let moved = entry.next_hop != current_nh
                            || entry.metric != new_metric
                            || was_poisoned;
                        entry.metric = new_metric;
                        entry.next_hop = current_nh;
                        entry.route_tag = rte.route_tag;
                        if moved {
                            entry.changed = true;
                            actions.push(RipngFibAction::Install {
                                prefix: pfx,
                                gateway: current_nh,
                                scope_id,
                            });
                        }
                    } else if entry.garbage_since.is_none() {
                        entry.metric = 16;
                        entry.garbage_since = Some(now);
                        entry.changed = true;
                        actions.push(RipngFibAction::Withdraw { prefix: pfx });
                    }
                    continue;
                }
                if new_metric < entry.metric {
                    entry.next_hop = current_nh;
                    entry.scope_id = scope_id;
                    entry.metric = new_metric;
                    entry.route_tag = rte.route_tag;
                    entry.learned_from = src_ip;
                    entry.last_updated = now;
                    entry.garbage_since = None;
                    entry.changed = true;
                    actions.push(RipngFibAction::Install {
                        prefix: pfx,
                        gateway: current_nh,
                        scope_id,
                    });
                }
                continue;
            }

            if new_metric < 16 {
                self.entries.insert(
                    pfx.clone(),
                    RipngRouteEntry {
                        prefix_ip: net_ip,
                        prefix_len: rte.prefix_len,
                        prefix: pfx.clone(),
                        next_hop: current_nh,
                        scope_id,
                        metric: new_metric,
                        route_tag: rte.route_tag,
                        learned_from: src_ip,
                        last_updated: now,
                        garbage_since: None,
                        changed: true,
                    },
                );
                actions.push(RipngFibAction::Install {
                    prefix: pfx,
                    gateway: current_nh,
                    scope_id,
                });
            }
        }
        actions
    }

    /// Advance timeout and 120s garbage-collection timers.
    pub fn tick_timers(&mut self, now: Instant, timeout_dur: Duration) -> Vec<String> {
        let mut newly_expired = Vec::new();
        let gc_dur = Duration::from_secs(RIPNG_GARBAGE_COLLECTION_SECS);
        for entry in self.entries.values_mut() {
            if entry.garbage_since.is_none() && now.duration_since(entry.last_updated) >= timeout_dur
            {
                entry.metric = 16;
                entry.garbage_since = Some(now);
                entry.changed = true;
                newly_expired.push(entry.prefix.clone());
            }
        }
        self.entries.retain(|_, entry| match entry.garbage_since {
            Some(gc) => now.duration_since(gc) < gc_dur,
            None => true,
        });
        newly_expired
    }

    pub fn has_changed(&self) -> bool {
        self.entries.values().any(|e| e.changed)
    }

    pub fn clear_changed(&mut self) {
        for entry in self.entries.values_mut() {
            entry.changed = false;
        }
    }

    /// Build outbound RTEs for interface `out_scope_id` applying RFC 2080 §2.6 Split Horizon
    /// with Poison Reverse.
    pub fn build_response_rtes(
        &self,
        local_adv: &[RipngRte],
        out_scope_id: Option<u32>,
        only_changed: bool,
    ) -> Vec<RipngRte> {
        let mut out = Vec::new();
        if !only_changed {
            out.extend_from_slice(local_adv);
        }
        for entry in self.entries.values() {
            if only_changed && !entry.changed {
                continue;
            }
            let metric = if out_scope_id.is_some() && out_scope_id == Some(entry.scope_id) {
                16
            } else {
                entry.metric
            };
            out.push(RipngRte {
                prefix: entry.prefix_ip,
                route_tag: entry.route_tag,
                prefix_len: entry.prefix_len,
                metric,
            });
        }
        out
    }

    pub fn status_snapshot(&self) -> Vec<RipngRouteStatus> {
        let mut out: Vec<RipngRouteStatus> = self
            .entries
            .values()
            .filter(|e| e.garbage_since.is_none() && e.metric < 16)
            .map(|e| RipngRouteStatus {
                prefix: e.prefix.clone(),
                next_hop: e.next_hop.to_string(),
                metric: u32::from(e.metric),
                learned_from: e.learned_from.to_string(),
            })
            .collect();
        out.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        out
    }
}

#[cfg(target_os = "linux")]
fn iface_index(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
    (idx != 0).then_some(idx)
}

#[cfg(target_os = "linux")]
async fn ripng_active_interfaces(config: &Config, logger: &LogRingBuffer) -> Vec<(String, u32, bool)> {
    let ripng = &config.routing.ripng;
    let runtime = runtime_interface_addrs(logger).await;
    let nets: Vec<(Ipv6Addr, u8)> = ripng.network.iter().filter_map(|c| parse_v6_cidr(c)).collect();
    let mut seen: HashSet<String> = HashSet::new();
    let mut out = Vec::new();

    for (ifname, cfg_addrs) in addressable_interfaces(config) {
        let is_passive = ripng.passive_interface.iter().any(|p| p == &ifname);
        let iface_explicit = ripng.interface.iter().any(|i| i == &ifname);
        let mut v6_addrs: Vec<(Ipv6Addr, u8)> = cfg_addrs
            .iter()
            .filter_map(|s| parse_v6_cidr(s))
            .collect();
        if let Some(rt) = runtime.get(&ifname) {
            for a in rt.iter().filter_map(|s| parse_v6_cidr(s)) {
                if !v6_addrs.iter().any(|(ip, _)| *ip == a.0) {
                    v6_addrs.push(a);
                }
            }
        }
        let in_network = v6_addrs
            .iter()
            .any(|&(ip, _)| !is_v6_link_local(ip) && nets.iter().any(|&(net, len)| v6_in_cidr(ip, net, len)));
        if (iface_explicit || in_network) && seen.insert(ifname.clone()) {
            if let Some(idx) = iface_index(&ifname) {
                out.push((ifname, idx, is_passive));
            }
        }
    }
    for ifname in &ripng.interface {
        if seen.insert(ifname.clone()) {
            let is_passive = ripng.passive_interface.iter().any(|p| p == ifname);
            if let Some(idx) = iface_index(ifname) {
                out.push((ifname.clone(), idx, is_passive));
            }
        }
    }
    out
}

#[cfg(target_os = "linux")]
async fn ripng_send_chunked(
    sock: &tokio::net::UdpSocket,
    dest: SocketAddrV6,
    rtes: &[RipngRte],
) {
    if rtes.is_empty() {
        return;
    }
    for chunk in rtes.chunks(RIPNG_MAX_RTES_PER_PKT) {
        let pkt = RipngPacket {
            command: 2,
            version: 1,
            entries: chunk.to_vec(),
        }
        .encode();
        let _ = sock.send_to(&pkt, SocketAddr::V6(dest)).await;
    }
}

#[cfg(target_os = "linux")]
async fn ripng_install_route(
    installed: &mut HashMap<String, (Ipv6Addr, u32)>,
    prefix: &str,
    gateway: Ipv6Addr,
    scope_id: u32,
    logger: &LogRingBuffer,
) {
    if installed.get(prefix) == Some(&(gateway, scope_id)) {
        return;
    }
    if let Some((old_gw, _)) = installed.remove(prefix) {
        let _ = bramble_dataplane::withdraw_dynamic_route_async(
            prefix,
            IpAddr::V6(old_gw),
            bramble_dataplane::RTPROT_RIP,
        )
        .await;
    }
    match bramble_dataplane::install_dynamic_route_on_iface_async(
        prefix,
        IpAddr::V6(gateway),
        bramble_dataplane::RTPROT_RIP,
        (scope_id != 0).then_some(scope_id),
    )
    .await
    {
        Ok(()) => {
            installed.insert(prefix.to_owned(), (gateway, scope_id));
        }
        Err(e) => logger.log(
            SyslogLevel::Warning,
            "ripng",
            format!("failed to install {prefix} via {gateway}: {e}"),
        ),
    }
}

#[cfg(target_os = "linux")]
async fn ripng_withdraw_route(
    installed: &mut HashMap<String, (Ipv6Addr, u32)>,
    prefix: &str,
    logger: &LogRingBuffer,
) {
    let Some((gw, _)) = installed.remove(prefix) else {
        return;
    };
    if let Err(e) = bramble_dataplane::withdraw_dynamic_route_async(
        prefix,
        IpAddr::V6(gw),
        bramble_dataplane::RTPROT_RIP,
    )
    .await
    {
        logger.log(
            SyslogLevel::Warning,
            "ripng",
            format!("failed to withdraw {prefix} via {gw}: {e}"),
        );
    }
}

/// Run the background RIPng daemon on UDP/521 (`ff02::9`, RFC 2080).
pub async fn run_ripng_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let ripng = &config.routing.ripng;
    if ripng.network.is_empty() && ripng.interface.is_empty() && !ripng.default_information_originate {
        return;
    }

    let update_secs = u64::from(ripng.update_interval.max(1));
    let timeout_secs = u64::from(ripng.route_timeout.max(ripng.update_interval.max(1)));
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (update_secs, timeout_secs, status, logger);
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
            let _ = s.set_multicast_hops_v6(255);
            let _ = s.set_multicast_loop_v6(false);
            let bind_addr = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, RIPNG_PORT, 0, 0);
            if let Err(e) = s.bind(&bind_addr.into()) {
                logger.log(
                    SyslogLevel::Warning,
                    "ripng",
                    format!("failed to bind UDP/521: {e}"),
                );
                return;
            }
            if let Err(e) = s.set_nonblocking(true) {
                logger.log(
                    SyslogLevel::Warning,
                    "ripng",
                    format!("failed to set nonblocking: {e}"),
                );
                return;
            }
            match tokio::net::UdpSocket::from_std(s.into()) {
                Ok(u) => u,
                Err(e) => {
                    logger.log(
                        SyslogLevel::Warning,
                        "ripng",
                        format!("failed to wrap tokio UDPv6 socket: {e}"),
                    );
                    return;
                }
            }
        }
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "ripng",
                format!("failed to open UDPv6 socket: {e}"),
            );
            return;
        }
    };

    let mut joined_ifaces: HashSet<u32> = HashSet::new();
    let mut active_ifaces = ripng_active_interfaces(&config, &logger).await;
    for (ifn, idx, _) in &active_ifaces {
        if sock.join_multicast_v6(&RIPNG_MCAST_ADDR, *idx).is_ok() {
            joined_ifaces.insert(*idx);
            logger.log(
                SyslogLevel::Info,
                "ripng",
                format!("joined ff02::9 on {ifn} (ifindex {idx})"),
            );
        }
    }

    let mut local_adv: Vec<RipngRte> = ripng
        .network
        .iter()
        .filter_map(|c| parse_v6_cidr(c))
        .map(|(ip, len)| RipngRte {
            prefix: v6_network(ip, len),
            route_tag: 0,
            prefix_len: len,
            metric: 1,
        })
        .collect();
    if ripng.default_information_originate {
        local_adv.push(RipngRte {
            prefix: Ipv6Addr::UNSPECIFIED,
            route_tag: 0,
            prefix_len: 0,
            metric: 1,
        });
    }

    logger.log(
        SyslogLevel::Info,
        "ripng",
        format!(
            "RIPng (RFC 2080) listening on [::]:521 ({} advertised prefixes, {} active interfaces, update={}s, timeout={}s)",
            local_adv.len(),
            active_ifaces.len(),
            update_secs,
            timeout_secs,
        ),
    );

    // Send initial RFC 2080 full-table Request on non-passive interfaces.
    let req = RipngPacket {
        command: 1,
        version: 1,
        entries: vec![RipngRte {
            prefix: Ipv6Addr::UNSPECIFIED,
            route_tag: 0,
            prefix_len: 0,
            metric: 16,
        }],
    }
    .encode();
    for (_, idx, is_passive) in &active_ifaces {
        if !*is_passive {
            let dst = SocketAddrV6::new(RIPNG_MCAST_ADDR, RIPNG_PORT, 0, *idx);
            let _ = sock.send_to(&req, SocketAddr::V6(dst)).await;
        }
    }

    let mut table = RipngTable::default();
    let mut installed: HashMap<String, (Ipv6Addr, u32)> = HashMap::new();
    let mut buf = [0u8; 2048];
    let mut update_tick = tokio::time::interval(Duration::from_secs(update_secs));
    let mut last_triggered = Instant::now() - Duration::from_secs(10);

    loop {
        tokio::select! {
            _ = update_tick.tick() => {
                let now = Instant::now();
                active_ifaces = ripng_active_interfaces(&config, &logger).await;
                for (ifn, idx, _) in &active_ifaces {
                    if !joined_ifaces.contains(idx) && sock.join_multicast_v6(&RIPNG_MCAST_ADDR, *idx).is_ok() {
                        joined_ifaces.insert(*idx);
                        logger.log(SyslogLevel::Info, "ripng", format!("joined ff02::9 on {ifn} (ifindex {idx})"));
                    }
                }
                let expired = table.tick_timers(now, Duration::from_secs(timeout_secs));
                for pfx in expired {
                    ripng_withdraw_route(&mut installed, &pfx, &logger).await;
                }
                for (_, idx, is_passive) in &active_ifaces {
                    if *is_passive {
                        continue;
                    }
                    let rtes = table.build_response_rtes(&local_adv, Some(*idx), false);
                    let dst = SocketAddrV6::new(RIPNG_MCAST_ADDR, RIPNG_PORT, 0, *idx);
                    ripng_send_chunked(&sock, dst, &rtes).await;
                }
                table.clear_changed();
                status.set_ripng(table.status_snapshot());
            }
            recv = sock.recv_from(&mut buf) => {
                let Ok((n, SocketAddr::V6(src))) = recv else { continue; };
                let Some(pkt) = RipngPacket::decode(&buf[..n]) else { continue; };
                let src_ip = *src.ip();
                let scope_id = src.scope_id();
                let now = Instant::now();
                match pkt.command {
                    1 => {
                        let is_passive = active_ifaces
                            .iter()
                            .any(|(_, idx, passive)| *idx == scope_id && *passive);
                        if !is_passive {
                            let rtes = table.build_response_rtes(&local_adv, Some(scope_id), false);
                            ripng_send_chunked(&sock, src, &rtes).await;
                        }
                    }
                    2 => {
                        if !is_v6_link_local(src_ip) {
                            // RFC 2080 §2.4.2: Responses must originate from a link-local address.
                            continue;
                        }
                        let actions = table.process_response(&pkt.entries, src_ip, scope_id, now);
                        for act in actions {
                            match act {
                                RipngFibAction::Install { prefix, gateway, scope_id } => {
                                    ripng_install_route(&mut installed, &prefix, gateway, scope_id, &logger).await;
                                }
                                RipngFibAction::Withdraw { prefix } => {
                                    ripng_withdraw_route(&mut installed, &prefix, &logger).await;
                                }
                            }
                        }
                        status.set_ripng(table.status_snapshot());
                        if table.has_changed() && now.duration_since(last_triggered) >= Duration::from_secs(2) {
                            last_triggered = now;
                            for (_, idx, is_passive) in &active_ifaces {
                                if *is_passive {
                                    continue;
                                }
                                let rtes = table.build_response_rtes(&local_adv, Some(*idx), true);
                                let dst = SocketAddrV6::new(RIPNG_MCAST_ADDR, RIPNG_PORT, 0, *idx);
                                ripng_send_chunked(&sock, dst, &rtes).await;
                            }
                            table.clear_changed();
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    }
}

pub fn format_ripng_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.ripng_routes.is_empty() {
        return "No RIPng routes learned.\n".into();
    }
    let mut out = format!(
        "{:<34} {:<30} {:<8} {}\n",
        "Prefix", "Next-Hop", "Metric", "Learned From"
    );
    for r in &snap.ripng_routes {
        let _ = writeln!(
            out,
            "{:<34} {:<30} {:<8} {}",
            r.prefix, r.next_hop, r.metric, r.learned_from
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ripng_packet_codec_and_next_hop_rte_roundtrip() {
        let nh: Ipv6Addr = "fe80::1".parse().unwrap();
        let pfx: Ipv6Addr = "2001:db8:42::".parse().unwrap();
        let pkt = RipngPacket {
            command: 2,
            version: 1,
            entries: vec![
                RipngRte::next_hop(nh),
                RipngRte {
                    prefix: pfx,
                    route_tag: 0x1234,
                    prefix_len: 48,
                    metric: 3,
                },
            ],
        };
        let raw = pkt.encode();
        assert_eq!(raw.len(), 4 + 40);
        let dec = RipngPacket::decode(&raw).expect("valid RIPng packet");
        assert_eq!(dec, pkt);
        assert!(dec.entries[0].is_next_hop());
        assert!(!dec.entries[1].is_next_hop());
    }

    #[test]
    fn ripng_rfc2080_next_hop_poison_reverse_and_holddown() {
        let mut table = RipngTable::default();
        let t0 = Instant::now();
        let peer_a: Ipv6Addr = "fe80::10".parse().unwrap();
        let nh_override: Ipv6Addr = "fe80::99".parse().unwrap();
        let net: Ipv6Addr = "2001:db8:100::".parse().unwrap();

        // 1. Response with explicit Next-Hop RTE (0xFF) followed by route RTE
        let actions = table.process_response(
            &[
                RipngRte::next_hop(nh_override),
                RipngRte {
                    prefix: net,
                    route_tag: 7,
                    prefix_len: 48,
                    metric: 2,
                },
            ],
            peer_a,
            5,
            t0,
        );
        assert_eq!(
            actions,
            vec![RipngFibAction::Install {
                prefix: "2001:db8:100::/48".into(),
                gateway: nh_override,
                scope_id: 5,
            }]
        );

        // 2. Per-interface Split Horizon with Poison Reverse (RFC 2080 §2.6):
        // out the learning interface (scope 5) -> metric 16; out another interface (scope 6) -> metric 3.
        let to_same_if = table.build_response_rtes(&[], Some(5), false);
        assert_eq!(to_same_if.len(), 1);
        assert_eq!(to_same_if[0].metric, 16);

        let to_other_if = table.build_response_rtes(&[], Some(6), false);
        assert_eq!(to_other_if.len(), 1);
        assert_eq!(to_other_if[0].metric, 3);

        // 3. Timeout triggers Withdraw and enters 120s garbage-collection hold-down at metric 16.
        let expired = table.tick_timers(t0 + Duration::from_secs(181), Duration::from_secs(180));
        assert_eq!(expired, vec!["2001:db8:100::/48".to_string()]);
        assert!(table.status_snapshot().is_empty());
        let poisoned = table.build_response_rtes(&[], Some(6), false);
        assert_eq!(poisoned.len(), 1);
        assert_eq!(poisoned[0].metric, 16);

        // 4. After 120s garbage collection completes, entry is purged.
        let _ = table.tick_timers(t0 + Duration::from_secs(302), Duration::from_secs(180));
        assert!(table.build_response_rtes(&[], Some(6), false).is_empty());
    }
}
