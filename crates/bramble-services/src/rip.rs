//! Pure-Rust RIPv2 (RFC 2453, UDP/520) distance-vector routing daemon.

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::routing_proto::{
    DynamicRoutingStatus, RipRouteStatus, addressable_interfaces, mask_to_prefix_len,
    parse_v4_addrs, parse_v4_cidr, prefix_len_to_mask, runtime_interface_addrs, v4_in_cidr,
    v4_network,
};
use crate::syslog::LogRingBuffer;

pub const RIP_PORT: u16 = 520;
pub const RIP_MCAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipRte {
    pub route_tag: u16,
    pub prefix: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipPacket {
    pub command: u8, // 1 = Request, 2 = Response
    pub version: u8, // 2
    pub entries: Vec<RipRte>,
}

impl RipPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.entries.len() * 20);
        out.push(self.command);
        out.push(self.version);
        out.extend_from_slice(&0u16.to_be_bytes());
        for e in &self.entries {
            out.extend_from_slice(&2u16.to_be_bytes()); // AF_INET
            out.extend_from_slice(&e.route_tag.to_be_bytes());
            out.extend_from_slice(&e.prefix.octets());
            out.extend_from_slice(&e.mask.octets());
            out.extend_from_slice(&e.next_hop.octets());
            out.extend_from_slice(&e.metric.to_be_bytes());
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 4 || raw[1] != 2 {
            return None;
        }
        let command = raw[0];
        let version = raw[1];
        let mut entries = Vec::new();
        for chunk in raw[4..].chunks_exact(20) {
            let af = u16::from_be_bytes([chunk[0], chunk[1]]);
            if af != 2 && af != 0 {
                continue;
            }
            entries.push(RipRte {
                route_tag: u16::from_be_bytes([chunk[2], chunk[3]]),
                prefix: Ipv4Addr::new(chunk[4], chunk[5], chunk[6], chunk[7]),
                mask: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
                next_hop: Ipv4Addr::new(chunk[12], chunk[13], chunk[14], chunk[15]),
                metric: u32::from_be_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]),
            });
        }
        Some(Self {
            command,
            version,
            entries,
        })
    }
}

/// Resolve the next-hop for a received RIP route entry (RFC 2453 Section 4.4).
///
/// A zero next-hop field means "route via whoever sent this packet"; any other value is a
/// third-party next-hop that must be on the same subnet as the sender.
fn rip_next_hop(advertised: Ipv4Addr, src: IpAddr) -> IpAddr {
    if advertised.is_unspecified() {
        src
    } else {
        IpAddr::V4(advertised)
    }
}

/// Apply the RIP hop-count increment, saturating at infinity (16).
fn rip_metric_after_hop(advertised: u32) -> u32 {
    advertised.saturating_add(1).min(16)
}

/// RFC 2453 §3.8: hold a timed-out / poisoned route at metric 16 for 120 seconds before deleting.
const RIP_GARBAGE_COLLECTION_SECS: u64 = 120;
/// RFC 2453 §3.1: maximum RTEs per RIPv2 UDP packet (4-byte header + 25 * 20 = 504 bytes).
const RIP_MAX_RTES_PER_PKT: usize = 25;

#[derive(Debug, Clone)]
struct RipRouteEntry {
    prefix_ip: Ipv4Addr,
    prefix_len: u8,
    prefix: String,
    next_hop: IpAddr,
    metric: u32,
    route_tag: u16,
    learned_from: IpAddr,
    last_updated: Instant,
    garbage_since: Option<Instant>,
    changed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum RipFibAction {
    None,
    Install { prefix: String, gateway: IpAddr },
    Withdraw { prefix: String },
}

/// RFC 2453 RIPv2 routing table with best-metric selection, 120s garbage-collection hold-down,
/// triggered-update tracking, and Split Horizon with Poison Reverse.
#[derive(Debug, Default)]
struct RipTable {
    entries: HashMap<String, RipRouteEntry>,
}

impl RipTable {
    fn process_rte(&mut self, rte: &RipRte, src_ip: IpAddr, now: Instant) -> RipFibAction {
        if rte.metric > 16 || rte.prefix.is_multicast() || rte.prefix.is_loopback() {
            return RipFibAction::None;
        }
        let pfx_len = mask_to_prefix_len(rte.mask);
        if prefix_len_to_mask(pfx_len) != rte.mask {
            return RipFibAction::None;
        }
        let net_ip = v4_network(rte.prefix, pfx_len);
        let pfx = format!("{net_ip}/{pfx_len}");
        let nh_addr = rip_next_hop(rte.next_hop, src_ip);
        let new_metric = rip_metric_after_hop(rte.metric);

        if let Some(entry) = self.entries.get_mut(&pfx) {
            if entry.learned_from == src_ip {
                entry.last_updated = now;
                if new_metric < 16 {
                    let was_poisoned = entry.garbage_since.is_some();
                    entry.garbage_since = None;
                    let moved = entry.next_hop != nh_addr || entry.metric != new_metric || was_poisoned;
                    entry.metric = new_metric;
                    entry.next_hop = nh_addr;
                    entry.route_tag = rte.route_tag;
                    if moved {
                        entry.changed = true;
                        return RipFibAction::Install {
                            prefix: pfx,
                            gateway: nh_addr,
                        };
                    }
                    return RipFibAction::None;
                } else if entry.garbage_since.is_none() {
                    // Peer poisoned this prefix (metric 16): start 120s garbage collection.
                    entry.metric = 16;
                    entry.garbage_since = Some(now);
                    entry.changed = true;
                    return RipFibAction::Withdraw { prefix: pfx };
                }
                return RipFibAction::None;
            }
            // Different neighbor: RFC 2453 §3.9.2 — only adopt if strictly better metric.
            if new_metric < entry.metric {
                entry.next_hop = nh_addr;
                entry.metric = new_metric;
                entry.route_tag = rte.route_tag;
                entry.learned_from = src_ip;
                entry.last_updated = now;
                entry.garbage_since = None;
                entry.changed = true;
                return RipFibAction::Install {
                    prefix: pfx,
                    gateway: nh_addr,
                };
            }
            return RipFibAction::None;
        }

        if new_metric < 16 {
            self.entries.insert(
                pfx.clone(),
                RipRouteEntry {
                    prefix_ip: net_ip,
                    prefix_len: pfx_len,
                    prefix: pfx.clone(),
                    next_hop: nh_addr,
                    metric: new_metric,
                    route_tag: rte.route_tag,
                    learned_from: src_ip,
                    last_updated: now,
                    garbage_since: None,
                    changed: true,
                },
            );
            return RipFibAction::Install {
                prefix: pfx,
                gateway: nh_addr,
            };
        }
        RipFibAction::None
    }

    /// Advance timeout and 120s garbage-collection timers.
    /// Returns prefixes that just timed out and must be withdrawn from the kernel FIB.
    fn tick_timers(&mut self, now: Instant, timeout_dur: Duration) -> Vec<String> {
        let mut newly_expired = Vec::new();
        let gc_dur = Duration::from_secs(RIP_GARBAGE_COLLECTION_SECS);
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

    fn has_changed(&self) -> bool {
        self.entries.values().any(|e| e.changed)
    }

    fn clear_changed(&mut self) {
        for entry in self.entries.values_mut() {
            entry.changed = false;
        }
    }

    /// Build outbound RTEs for a peer (or multicast when `peer_ip` is `None`),
    /// applying Split Horizon with Poison Reverse (RFC 2453 §3.4.3).
    fn build_response_rtes(
        &self,
        local_adv: &[RipRte],
        peer_ip: Option<IpAddr>,
        only_changed: bool,
    ) -> Vec<RipRte> {
        let mut out = Vec::new();
        if !only_changed {
            out.extend_from_slice(local_adv);
        }
        for entry in self.entries.values() {
            if only_changed && !entry.changed {
                continue;
            }
            // RFC 2453 §3.4.3 Split Horizon with Poison Reverse: if sending directly to the
            // neighbor that taught us this route, advertise metric 16 (unreachable).
            let metric = if peer_ip == Some(entry.learned_from) {
                16
            } else {
                entry.metric
            };
            out.push(RipRte {
                route_tag: entry.route_tag,
                prefix: entry.prefix_ip,
                mask: prefix_len_to_mask(entry.prefix_len),
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric,
            });
        }
        out
    }

    fn status_snapshot(&self) -> Vec<RipRouteStatus> {
        let mut out: Vec<RipRouteStatus> = self
            .entries
            .values()
            .filter(|e| e.garbage_since.is_none() && e.metric < 16)
            .map(|e| RipRouteStatus {
                prefix: e.prefix.clone(),
                next_hop: e.next_hop.to_string(),
                metric: e.metric,
                learned_from: e.learned_from.to_string(),
            })
            .collect();
        out.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        out
    }
}

/// Install a RIP-learned route into the kernel FIB, replacing it if the next-hop changed.
///
/// `installed` maps prefix -> the next-hop it is currently installed via, so a later withdrawal
/// targets the exact route this daemon created and never touches one owned by another protocol.
async fn rip_install_route(
    installed: &mut HashMap<String, IpAddr>,
    prefix: &str,
    gateway: IpAddr,
    logger: &LogRingBuffer,
) {
    // RIP re-advertises every update interval; skip the netlink round trip when nothing moved.
    if installed.get(prefix) == Some(&gateway) {
        return;
    }
    if let Some(old_gw) = installed.remove(prefix) {
        let _ = bramble_dataplane::withdraw_dynamic_route_async(
            prefix,
            old_gw,
            bramble_dataplane::RTPROT_RIP,
        )
        .await;
    }
    match bramble_dataplane::install_dynamic_route_async(
        prefix,
        gateway,
        bramble_dataplane::RTPROT_RIP,
    )
    .await
    {
        Ok(()) => {
            installed.insert(prefix.to_owned(), gateway);
        }
        Err(e) => logger.log(
            SyslogLevel::Warning,
            "rip",
            format!("failed to install {prefix} via {gateway}: {e}"),
        ),
    }
}

/// Withdraw a previously installed RIP route (metric 16 received, or the route timed out).
async fn rip_withdraw_route(
    installed: &mut HashMap<String, IpAddr>,
    prefix: &str,
    logger: &LogRingBuffer,
) {
    let Some(gw) = installed.remove(prefix) else {
        return;
    };
    if let Err(e) =
        bramble_dataplane::withdraw_dynamic_route_async(prefix, gw, bramble_dataplane::RTPROT_RIP)
            .await
    {
        logger.log(
            SyslogLevel::Warning,
            "rip",
            format!("failed to withdraw {prefix} via {gw}: {e}"),
        );
    }
}

async fn rip_send_chunked(
    sock: &tokio::net::UdpSocket,
    dest: SocketAddr,
    rtes: &[RipRte],
) {
    if rtes.is_empty() {
        return;
    }
    for chunk in rtes.chunks(RIP_MAX_RTES_PER_PKT) {
        let pkt = RipPacket {
            command: 2,
            version: 2,
            entries: chunk.to_vec(),
        }
        .encode();
        let _ = sock.send_to(&pkt, dest).await;
    }
}

struct RipInterfacePlan {
    join_ips: Vec<Ipv4Addr>,
    tx_mcast_ips: Vec<Ipv4Addr>,
    local_ips: HashSet<Ipv4Addr>,
    local_subnets: HashSet<String>,
    any_non_passive: bool,
}

/// Determine active (and non-passive) local IPv4 addresses and directly connected subnets
/// for RIP based on `rip.interface`, `rip.network`, and `rip.passive_interface`.
async fn rip_active_interface_plan(config: &Config, logger: &LogRingBuffer) -> RipInterfacePlan {
    let rip = &config.routing.rip;
    let runtime = runtime_interface_addrs(logger).await;
    let nets: Vec<(Ipv4Addr, u8)> = rip.network.iter().filter_map(|c| parse_v4_cidr(c)).collect();
    let mut join_ips = Vec::new();
    let mut tx_mcast_ips = Vec::new();
    let mut local_ips = HashSet::new();
    let mut local_subnets = HashSet::new();
    let mut any_non_passive = false;

    for (ifname, cfg_addrs) in addressable_interfaces(config) {
        let is_passive = rip.passive_interface.iter().any(|p| p == &ifname);
        let iface_explicit = rip.interface.iter().any(|i| i == &ifname);
        let mut addrs = parse_v4_addrs(cfg_addrs);
        if let Some(rt) = runtime.get(&ifname) {
            for a in parse_v4_addrs(rt) {
                if !addrs.iter().any(|(ip, _)| *ip == a.0) {
                    addrs.push(a);
                }
            }
        }
        for (ip, plen) in addrs {
            local_ips.insert(ip);
            local_subnets.insert(format!("{}/{plen}", v4_network(ip, plen)));
            let in_network = nets.iter().any(|&(net, len)| v4_in_cidr(ip, net, len));
            if iface_explicit || in_network {
                join_ips.push(ip);
                if !is_passive {
                    tx_mcast_ips.push(ip);
                    any_non_passive = true;
                }
            }
        }
    }
    // If no interface matched (e.g. neighbor-only unicast config), allow sending unless all
    // configured interfaces were explicitly marked passive.
    if join_ips.is_empty() && rip.passive_interface.is_empty() {
        any_non_passive = true;
    }
    RipInterfacePlan {
        join_ips,
        tx_mcast_ips,
        local_ips,
        local_subnets,
        any_non_passive,
    }
}

async fn rip_send_multicast(
    sock: &tokio::net::UdpSocket,
    tx_mcast_ips: &[Ipv4Addr],
    dest: SocketAddr,
    payload: &[u8],
) {
    #[cfg(target_os = "linux")]
    if !tx_mcast_ips.is_empty() {
        let sock_ref = socket2::SockRef::from(sock);
        for &if_ip in tx_mcast_ips {
            let _ = sock_ref.set_multicast_if_v4(&if_ip);
            let _ = sock.send_to(payload, dest).await;
        }
        return;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = tx_mcast_ips;
    let _ = sock.send_to(payload, dest).await;
}

async fn rip_send_chunked_multicast(
    sock: &tokio::net::UdpSocket,
    tx_mcast_ips: &[Ipv4Addr],
    dest: SocketAddr,
    rtes: &[RipRte],
) {
    if rtes.is_empty() {
        return;
    }
    for chunk in rtes.chunks(RIP_MAX_RTES_PER_PKT) {
        let pkt = RipPacket {
            command: 2,
            version: 2,
            entries: chunk.to_vec(),
        }
        .encode();
        rip_send_multicast(sock, tx_mcast_ips, dest, &pkt).await;
    }
}

/// Run the background RIPv2 daemon on UDP/520 (RFC 2453).
pub async fn run_rip_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let rip = &config.routing.rip;
    if rip.network.is_empty() && rip.interface.is_empty() && rip.neighbor.is_empty() {
        return;
    }

    let sock = match tokio::net::UdpSocket::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        RIP_PORT,
    ))
    .await
    {
        Ok(s) => s,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "rip",
                format!("failed to bind UDP/{RIP_PORT}: {e}"),
            );
            return;
        }
    };

    let _ = sock.set_multicast_loop_v4(false);
    let plan = rip_active_interface_plan(&config, &logger).await;
    let can_multicast_tx = plan.any_non_passive;
    if plan.join_ips.is_empty() {
        let _ = sock.join_multicast_v4(RIP_MCAST_ADDR, Ipv4Addr::UNSPECIFIED);
    } else {
        for ip in &plan.join_ips {
            let _ = sock.join_multicast_v4(RIP_MCAST_ADDR, *ip);
        }
    }

    logger.log(
        SyslogLevel::Info,
        "rip",
        format!(
            "RIPv2 daemon listening on UDP/{RIP_PORT} (update={}s, timeout={}s, gc={}s)",
            rip.update_interval, rip.route_timeout, RIP_GARBAGE_COLLECTION_SECS
        ),
    );

    let mut adv_entries: Vec<RipRte> = rip
        .network
        .iter()
        .filter_map(|c| parse_v4_cidr(c))
        .map(|(ip, pfx)| RipRte {
            route_tag: 0,
            prefix: v4_network(ip, pfx),
            mask: prefix_len_to_mask(pfx),
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 1,
        })
        .collect();
    if rip.default_information_originate {
        adv_entries.push(RipRte {
            route_tag: 0,
            prefix: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 1,
        });
    }

    let req_pkt = RipPacket {
        command: 1,
        version: 2,
        entries: vec![RipRte {
            route_tag: 0,
            prefix: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 16,
        }],
    }
    .encode();
    let mcast_dest = SocketAddr::new(IpAddr::V4(RIP_MCAST_ADDR), RIP_PORT);
    if can_multicast_tx {
        rip_send_multicast(&sock, &plan.tx_mcast_ips, mcast_dest, &req_pkt).await;
    }
    for nbr in &rip.neighbor {
        if let Ok(ip) = nbr.parse::<IpAddr>() {
            let _ = sock.send_to(&req_pkt, SocketAddr::new(ip, RIP_PORT)).await;
        }
    }

    let mut table = RipTable::default();
    // Prefix -> next-hop for every route this daemon put in the kernel FIB (RTPROT_RIP).
    let mut installed: HashMap<String, IpAddr> = HashMap::new();
    let mut last_update = Instant::now() - Duration::from_secs(u64::from(rip.update_interval));
    let update_dur = Duration::from_secs(u64::from(rip.update_interval).max(1));
    let timeout_dur = Duration::from_secs(u64::from(rip.route_timeout).max(10));
    let mut buf = [0u8; 1500];

    loop {
        let periodic_due = last_update.elapsed() >= update_dur;
        let triggered_due = !periodic_due && table.has_changed();
        if periodic_due || triggered_due {
            if periodic_due {
                last_update = Instant::now();
            }
            let only_changed = !periodic_due;
            if can_multicast_tx {
                let mcast_rtes = table.build_response_rtes(&adv_entries, None, only_changed);
                rip_send_chunked_multicast(&sock, &plan.tx_mcast_ips, mcast_dest, &mcast_rtes).await;
            }
            for nbr in &rip.neighbor {
                if let Ok(ip) = nbr.parse::<IpAddr>() {
                    let peer_rtes = table.build_response_rtes(&adv_entries, Some(ip), only_changed);
                    rip_send_chunked(&sock, SocketAddr::new(ip, RIP_PORT), &peer_rtes).await;
                }
            }
            table.clear_changed();
        }

        if let Ok(Ok((n, src))) =
            tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await
            && let Some(pkt) = RipPacket::decode(&buf[..n])
        {
            if let IpAddr::V4(v4) = src.ip()
                && plan.local_ips.contains(&v4)
            {
                // Ignore packets sourced from our own local interfaces.
            } else if pkt.command == 1 {
                let peer_rtes = table.build_response_rtes(&adv_entries, Some(src.ip()), false);
                rip_send_chunked(&sock, src, &peer_rtes).await;
            } else if pkt.command == 2 {
                let now = Instant::now();
                for rte in &pkt.entries {
                    let plen = mask_to_prefix_len(rte.mask);
                    let pfx = format!("{}/{plen}", v4_network(rte.prefix, plen));
                    if plan.local_subnets.contains(&pfx) {
                        // Never overwrite or withdraw directly connected kernel routes.
                        continue;
                    }
                    match table.process_rte(rte, src.ip(), now) {
                        RipFibAction::Install { prefix, gateway } => {
                            rip_install_route(&mut installed, &prefix, gateway, &logger).await;
                        }
                        RipFibAction::Withdraw { prefix } => {
                            rip_withdraw_route(&mut installed, &prefix, &logger).await;
                        }
                        RipFibAction::None => {}
                    }
                }
            }
        }

        let now = Instant::now();
        let expired = table.tick_timers(now, timeout_dur);
        for pfx in &expired {
            rip_withdraw_route(&mut installed, pfx, &logger).await;
        }
        if !expired.is_empty() {
            logger.log(
                SyslogLevel::Notice,
                "rip",
                format!(
                    "{} route(s) timed out, withdrawn from FIB (120s garbage-collection started)",
                    expired.len()
                ),
            );
        }
        status.set_rip(table.status_snapshot());
    }
}

pub fn format_rip_routes(config: &Config, status: &DynamicRoutingStatus) -> String {
    let rip = &config.routing.rip;
    if rip.network.is_empty() && rip.interface.is_empty() && rip.neighbor.is_empty() {
        return "RIP is not configured.\n".into();
    }
    let routes = status.snapshot().rip_routes;
    if routes.is_empty() {
        return format!(
            "RIPv2 active (update={}s, timeout={}s); no remote routes learned.\n",
            rip.update_interval, rip.route_timeout
        );
    }
    let mut out = String::new();
    writeln!(
        out,
        "{:<20} {:<18} {:>6} {}",
        "Network", "Next Hop", "Metric", "From"
    )
    .ok();
    for r in routes {
        writeln!(
            out,
            "{:<20} {:<18} {:>6} {}",
            r.prefix, r.next_hop, r.metric, r.learned_from
        )
        .ok();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ripv2_packet_roundtrip() {
        let pkt = RipPacket {
            command: 2,
            version: 2,
            entries: vec![RipRte {
                route_tag: 0,
                prefix: Ipv4Addr::new(10, 20, 0, 0),
                mask: Ipv4Addr::new(255, 255, 0, 0),
                next_hop: Ipv4Addr::new(192, 0, 2, 1),
                metric: 2,
            }],
        };
        let raw = pkt.encode();
        assert_eq!(raw.len(), 24);
        assert_eq!(RipPacket::decode(&raw), Some(pkt));
    }

    #[test]
    fn rip_next_hop_and_metric_rules() {
        let src: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // A zero next-hop means "via the sender".
        assert_eq!(rip_next_hop(Ipv4Addr::UNSPECIFIED, src), src);
        // A third-party next-hop is used verbatim.
        assert_eq!(
            rip_next_hop(Ipv4Addr::new(10, 0, 0, 9), src),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))
        );

        // Hop count increments...
        assert_eq!(rip_metric_after_hop(1), 2);
        assert_eq!(rip_metric_after_hop(14), 15);
        // ...and saturates at infinity rather than wrapping.
        assert_eq!(rip_metric_after_hop(15), 16);
        assert_eq!(rip_metric_after_hop(16), 16);
        assert_eq!(rip_metric_after_hop(u32::MAX), 16);
    }

    #[test]
    fn rip_table_best_metric_poison_reverse_and_garbage_collection() {
        let peer_a: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer_b: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let rte_m2 = RipRte {
            route_tag: 0,
            prefix: Ipv4Addr::new(192, 168, 50, 0),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 1, // becomes 2 after hop
        };
        let rte_m5 = RipRte {
            metric: 4, // becomes 5 after hop
            ..rte_m2.clone()
        };

        let mut table = RipTable::default();
        let t0 = Instant::now();
        assert_eq!(
            table.process_rte(&rte_m2, peer_a, t0),
            RipFibAction::Install {
                prefix: "192.168.50.0/24".into(),
                gateway: peer_a,
            }
        );

        // Worse metric from peer_b must NOT overwrite peer_a's metric 2 route.
        assert_eq!(table.process_rte(&rte_m5, peer_b, t0), RipFibAction::None);
        assert_eq!(table.status_snapshot()[0].metric, 2);
        assert_eq!(table.status_snapshot()[0].learned_from, "10.0.0.1");

        // Split Horizon with Poison Reverse: peer_a gets metric 16; peer_b gets metric 2.
        let to_a = table.build_response_rtes(&[], Some(peer_a), false);
        assert_eq!(to_a.len(), 1);
        assert_eq!(to_a[0].metric, 16);
        let to_b = table.build_response_rtes(&[], Some(peer_b), false);
        assert_eq!(to_b.len(), 1);
        assert_eq!(to_b[0].metric, 2);

        // Triggered update flag clears on clear_changed.
        assert!(table.has_changed());
        table.clear_changed();
        assert!(!table.has_changed());

        // Timeout starts 120s garbage collection: withdraws from FIB, stays poisoned in table.
        let t1 = t0 + Duration::from_secs(180);
        let expired = table.tick_timers(t1, Duration::from_secs(180));
        assert_eq!(expired, vec!["192.168.50.0/24".to_owned()]);
        assert!(table.status_snapshot().is_empty());
        assert!(table.has_changed());
        let trig = table.build_response_rtes(&[], Some(peer_b), true);
        assert_eq!(trig.len(), 1);
        assert_eq!(trig[0].metric, 16);

        // After 120s garbage collection, entry is purged completely.
        let t2 = t1 + Duration::from_secs(RIP_GARBAGE_COLLECTION_SECS);
        let expired2 = table.tick_timers(t2, Duration::from_secs(180));
        assert!(expired2.is_empty());
        assert!(table.entries.is_empty());
    }
}
