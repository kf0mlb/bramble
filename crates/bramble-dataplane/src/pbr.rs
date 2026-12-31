//! Policy-Based Routing (`ip rule`) and Dual-WAN failover route switching.

use bramble_config::Config;
use bramble_config::schema::PolicyRouteRule;

use crate::DataplaneError;

/// Address family targeted by a Policy-Based Routing rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PbrAddressFamily {
    V4,
    V6,
    /// Interface-only rule (`inbound-interface` with no `source`/`destination` prefix) that applies
    /// to both IPv4 and IPv6 rule databases.
    Dual,
}

/// Classify whether a PBR rule targets IPv4 (`ip -4 rule`), IPv6 (`ip -6 rule`), or both.
///
/// If neither `source` nor `destination` is specified, inspects the target custom routing table's
/// routes: pure-IPv6 tables yield [`PbrAddressFamily::V6`], pure-IPv4 tables yield
/// [`PbrAddressFamily::V4`], and mixed or empty tables yield [`PbrAddressFamily::Dual`].
pub fn classify_pbr_rule_family(
    rule: &PolicyRouteRule,
    config: &Config,
) -> Result<PbrAddressFamily, DataplaneError> {
    let src_v6 = rule.source.as_deref().map(|s| s.contains(':'));
    let dst_v6 = rule.destination.as_deref().map(|d| d.contains(':'));
    match (src_v6, dst_v6) {
        (Some(true), Some(false)) | (Some(false), Some(true)) => Err(DataplaneError::Netlink(
            "PBR rule mixes IPv4 and IPv6 prefixes".into(),
        )),
        (Some(true), _) | (_, Some(true)) => Ok(PbrAddressFamily::V6),
        (Some(false), _) | (_, Some(false)) => Ok(PbrAddressFamily::V4),
        (None, None) => {
            if let Some(tid) = rule.table
                && let Some(tbl) = config.routing.table.get(&tid)
                && !tbl.route.is_empty()
            {
                let has_v4 = tbl.route.keys().any(|p| !p.contains(':'));
                let has_v6 = tbl.route.keys().any(|p| p.contains(':'));
                return Ok(match (has_v4, has_v6) {
                    (true, false) => PbrAddressFamily::V4,
                    (false, true) => PbrAddressFamily::V6,
                    _ => PbrAddressFamily::Dual,
                });
            }
            Ok(PbrAddressFamily::Dual)
        }
    }
}

/// Build `ip [-6] rule add ...` arguments for a single Policy-Based Routing rule.
pub fn build_pbr_rule_args(rule_num: u32, rule: &PolicyRouteRule) -> Option<Vec<String>> {
    if rule.disable {
        return None;
    }
    let table = rule.table?;
    let is_v6 = rule.source.as_deref().is_some_and(|s| s.contains(':'))
        || rule.destination.as_deref().is_some_and(|d| d.contains(':'));
    let mut args = Vec::new();
    if is_v6 {
        args.push("-6".into());
    }
    args.extend([
        "rule".into(),
        "add".into(),
        "priority".into(),
        (1000 + rule_num).to_string(),
    ]);
    if let Some(src) = &rule.source {
        args.push("from".into());
        args.push(src.clone());
    }
    if let Some(dst) = &rule.destination {
        args.push("to".into());
        args.push(dst.clone());
    }
    if let Some(iif) = &rule.inbound_interface {
        args.push("iif".into());
        args.push(iif.clone());
    }
    args.push("table".into());
    args.push(table.to_string());
    Some(args)
}

/// Collect active weighted ECMP next-hops `(gateway, weight, interface)` from config.
pub fn collect_ecmp_nexthops(config: &Config) -> Vec<(String, u8, Option<String>)> {
    if !config.routing.ecmp.enable {
        return Vec::new();
    }
    config
        .routing
        .ecmp
        .nexthop
        .iter()
        .filter(|(_, nh)| !nh.disable)
        .map(|(ip, nh)| (ip.clone(), nh.weight, nh.interface.clone()))
        .collect()
}

/// Select the highest-priority (lowest `priority` value) healthy WAN interface.
/// Falls back to the lowest `priority` interface if all WANs are currently down.
pub fn select_active_wan(candidates: &[(String, u32, bool)]) -> Option<String> {
    if candidates.is_empty() {
        return None;
    }
    let best_up = candidates
        .iter()
        .filter(|(_, _, up)| *up)
        .min_by_key(|(name, prio, _)| (*prio, name.as_str()));
    if let Some((name, _, _)) = best_up {
        return Some(name.clone());
    }
    candidates
        .iter()
        .min_by_key(|(name, prio, _)| (*prio, name.as_str()))
        .map(|(name, _, _)| name.clone())
}

/// Reconcile Policy-Based Routing (`ip rule`) entries on Linux.
pub fn reconcile_pbr_rules(config: &Config) -> Result<(), DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DataplaneError::Netlink(format!("tokio runtime: {e}")))?;
        rt.block_on(reconcile_pbr_linux(config))
    }
}

#[cfg(target_os = "linux")]
async fn reconcile_pbr_linux(config: &Config) -> Result<(), DataplaneError> {
    use futures::stream::TryStreamExt;
    use ipnetwork::{Ipv4Network, Ipv6Network};
    use netlink_packet_route::rule::{RuleAction, RuleAttribute};
    use rtnetlink::{IpVersion, new_connection};

    let (connection, handle, _) =
        new_connection().map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    tokio::spawn(connection);

    // Clear previously installed Bramble PBR rules (priorities 1000..=32000) in both IPv4 & IPv6.
    for version in [IpVersion::V4, IpVersion::V6] {
        let mut rules = handle.rule().get(version).execute();
        let mut to_del = Vec::new();
        while let Ok(Some(rule_msg)) = rules.try_next().await {
            let prio = rule_msg.attributes.iter().find_map(|a| match a {
                RuleAttribute::Priority(p) => Some(*p),
                _ => None,
            });
            if let Some(p) = prio
                && (1000..=32000).contains(&p)
            {
                to_del.push(rule_msg);
            }
        }
        for r in to_del {
            let _ = handle.rule().del(r).execute().await;
        }
    }

    for (&rnum, rule) in &config.routing.policy {
        if rule.disable {
            continue;
        }
        let Some(table) = rule.table else {
            continue;
        };
        let family = classify_pbr_rule_family(rule, config)?;
        if matches!(family, PbrAddressFamily::V4 | PbrAddressFamily::Dual) {
            let mut req = handle
                .rule()
                .add()
                .v4()
                .action(RuleAction::ToTable)
                .priority(1000 + rnum)
                .table_id(table);
            if let Some(src) = &rule.source {
                let net: Ipv4Network = src
                    .parse()
                    .map_err(|e| DataplaneError::Netlink(format!("invalid PBR source `{src}`: {e}")))?;
                req = req.source_prefix(net.ip(), net.prefix());
            }
            if let Some(dst) = &rule.destination {
                let net: Ipv4Network = dst
                    .parse()
                    .map_err(|e| DataplaneError::Netlink(format!("invalid PBR dest `{dst}`: {e}")))?;
                req = req.destination_prefix(net.ip(), net.prefix());
            }
            if let Some(iif) = &rule.inbound_interface {
                req = req.input_interface(iif.clone());
            }
            req.execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("add IPv4 PBR rule {rnum}: {e}")))?;
        }
        if matches!(family, PbrAddressFamily::V6 | PbrAddressFamily::Dual) {
            let mut req = handle
                .rule()
                .add()
                .v6()
                .action(RuleAction::ToTable)
                .priority(1000 + rnum)
                .table_id(table);
            if let Some(src) = &rule.source {
                let net: Ipv6Network = src
                    .parse()
                    .map_err(|e| DataplaneError::Netlink(format!("invalid IPv6 PBR source `{src}`: {e}")))?;
                req = req.source_prefix(net.ip(), net.prefix());
            }
            if let Some(dst) = &rule.destination {
                let net: Ipv6Network = dst
                    .parse()
                    .map_err(|e| DataplaneError::Netlink(format!("invalid IPv6 PBR dest `{dst}`: {e}")))?;
                req = req.destination_prefix(net.ip(), net.prefix());
            }
            if let Some(iif) = &rule.inbound_interface {
                req = req.input_interface(iif.clone());
            }
            req.execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("add IPv6 PBR rule {rnum}: {e}")))?;
        }
    }
    Ok(())
}

/// Switch the Linux default IPv4 route to the selected active WAN interface.
pub fn switch_default_route(ifname: &str, next_hop: Option<&str>) -> Result<(), DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, next_hop);
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DataplaneError::Netlink(format!("tokio runtime: {e}")))?;
        rt.block_on(switch_default_route_linux(ifname, next_hop))
    }
}

#[cfg(target_os = "linux")]
async fn switch_default_route_linux(
    ifname: &str,
    next_hop: Option<&str>,
) -> Result<(), DataplaneError> {
    use futures::stream::TryStreamExt;
    use rtnetlink::new_connection;
    use std::net::Ipv4Addr;

    let (connection, handle, _) =
        new_connection().map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    tokio::spawn(connection);

    let mut links = handle.link().get().match_name(ifname.to_owned()).execute();
    let link = links
        .try_next()
        .await
        .map_err(|e| DataplaneError::Netlink(format!("lookup {ifname}: {e}")))?
        .ok_or_else(|| DataplaneError::Netlink(format!("interface `{ifname}` not found")))?;

    let mut req = handle
        .route()
        .add()
        .v4()
        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
        .output_interface(link.header.index)
        .replace();
    if let Some(gw_str) = next_hop {
        let gw: Ipv4Addr = gw_str
            .parse()
            .map_err(|e| DataplaneError::Netlink(format!("invalid gateway `{gw_str}`: {e}")))?;
        req = req.gateway(gw);
    }
    req.execute()
        .await
        .map_err(|e| DataplaneError::Netlink(format!("switch default route via {ifname}: {e}")))?;
    Ok(())
}

/// Flush Linux conntrack entries (best-effort) via `NETLINK_NETFILTER` (`ctnetlink`) on WAN failover.
pub fn flush_conntrack() {
    #[cfg(target_os = "linux")]
    {
        const NETLINK_NETFILTER: i32 = 12;
        // NFNL_SUBSYS_CTNETLINK (1) << 8 | IPCTNL_MSG_CT_DELETE (2)
        const MSG_TYPE: u16 = (1 << 8) | 2;
        const NLM_F_REQUEST: u16 = 0x0001;
        const NLM_F_ACK: u16 = 0x0004;

        let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
        if fd < 0 {
            return;
        }
        // 16-byte nlmsghdr + 4-byte nfgenmsg (AF_INET=2, NFNETLINK_V0=0, res_id=0)
        let mut msg = [0u8; 20];
        msg[0..4].copy_from_slice(&20u32.to_ne_bytes());
        msg[4..6].copy_from_slice(&MSG_TYPE.to_ne_bytes());
        msg[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_ACK).to_ne_bytes());
        msg[8..12].copy_from_slice(&1u32.to_ne_bytes());
        // AF_UNSPEC (0) flushes both IPv4 and IPv6 conntrack entries on failover.
        msg[16] = libc::AF_UNSPEC as u8;

        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        sa.nl_family = libc::AF_NETLINK as u16;
        if unsafe {
            libc::bind(
                fd,
                (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } >= 0
        {
            let sent = unsafe { libc::send(fd, msg.as_ptr().cast(), msg.len(), 0) };
            if sent >= 0 {
                let mut ack = [0u8; 256];
                let _ = unsafe { libc::recv(fd, ack.as_mut_ptr().cast(), ack.len(), 0) };
            }
        }
        unsafe { libc::close(fd) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_pbr_rule_args_and_selects_active_wan() {
        let rule = PolicyRouteRule {
            source: Some("10.10.2.0/24".into()),
            inbound_interface: Some("eth1".into()),
            table: Some(20),
            ..Default::default()
        };
        let args = build_pbr_rule_args(10, &rule).unwrap();
        assert_eq!(
            args,
            vec![
                "rule",
                "add",
                "priority",
                "1010",
                "from",
                "10.10.2.0/24",
                "iif",
                "eth1",
                "table",
                "20"
            ]
        );

        let wans = vec![
            ("eth0".to_owned(), 1, false),
            ("eth2".to_owned(), 2, true),
        ];
        assert_eq!(select_active_wan(&wans).as_deref(), Some("eth2"));
        let all_down = vec![
            ("eth0".to_owned(), 1, false),
            ("eth2".to_owned(), 2, false),
        ];
        assert_eq!(select_active_wan(&all_down).as_deref(), Some("eth0"));
    }

    #[test]
    fn ipv6_pbr_classification_and_rule_args() {
        let mut cfg = Config::default();
        let mut tbl6 = bramble_config::schema::RoutingTableConfig::default();
        tbl6.route.insert(
            "::/0".into(),
            bramble_config::schema::StaticRouteConfig {
                next_hop: Some("2001:db8:2::1".into()),
                ..Default::default()
            },
        );
        cfg.routing.table.insert(60, tbl6);

        let v6_rule = PolicyRouteRule {
            source: Some("2001:db8:10::/48".into()),
            inbound_interface: Some("eth1".into()),
            table: Some(60),
            ..Default::default()
        };
        assert_eq!(
            classify_pbr_rule_family(&v6_rule, &cfg).unwrap(),
            PbrAddressFamily::V6
        );
        let args = build_pbr_rule_args(20, &v6_rule).unwrap();
        assert_eq!(
            args,
            vec![
                "-6",
                "rule",
                "add",
                "priority",
                "1020",
                "from",
                "2001:db8:10::/48",
                "iif",
                "eth1",
                "table",
                "60"
            ]
        );

        // Interface-only rule targeting a pure-IPv6 table infers V6.
        let iif_v6_rule = PolicyRouteRule {
            inbound_interface: Some("eth1".into()),
            table: Some(60),
            ..Default::default()
        };
        assert_eq!(
            classify_pbr_rule_family(&iif_v6_rule, &cfg).unwrap(),
            PbrAddressFamily::V6
        );

        // Interface-only rule targeting an empty/unpopulated table targets both V4 and V6.
        let iif_dual_rule = PolicyRouteRule {
            inbound_interface: Some("eth1".into()),
            table: Some(99),
            ..Default::default()
        };
        assert_eq!(
            classify_pbr_rule_family(&iif_dual_rule, &cfg).unwrap(),
            PbrAddressFamily::Dual
        );

        // Mixed IPv4 source + IPv6 destination must be rejected.
        let mixed = PolicyRouteRule {
            source: Some("10.0.0.0/24".into()),
            destination: Some("2001:db8::/32".into()),
            table: Some(60),
            ..Default::default()
        };
        assert!(classify_pbr_rule_family(&mixed, &cfg).is_err());
    }
}
