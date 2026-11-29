//! Policy-Based Routing (`ip rule`) and Dual-WAN failover route switching.

use bramble_config::Config;
use bramble_config::schema::PolicyRouteRule;

use crate::DataplaneError;

/// Build `ip rule add ...` arguments for a single Policy-Based Routing rule.
pub fn build_pbr_rule_args(rule_num: u32, rule: &PolicyRouteRule) -> Option<Vec<String>> {
    if rule.disable {
        return None;
    }
    let table = rule.table?;
    let mut args = vec![
        "rule".into(),
        "add".into(),
        "priority".into(),
        (1000 + rule_num).to_string(),
    ];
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
        use std::process::Command;

        // Clear any previously installed Bramble PBR rules (priorities 1000..=32000).
        if let Ok(out) = Command::new("ip").args(["rule", "show"]).output() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if let Some((prio_str, _)) = line.split_once(':')
                    && let Ok(prio) = prio_str.trim().parse::<u32>()
                    && (1000..=32000).contains(&prio)
                {
                    let _ = Command::new("ip")
                        .args(["rule", "del", "priority", &prio.to_string()])
                        .output();
                }
            }
        }

        for (&rnum, rule) in &config.routing.policy {
            let Some(args) = build_pbr_rule_args(rnum, rule) else {
                continue;
            };
            let out = Command::new("ip")
                .args(&args)
                .output()
                .map_err(|e| DataplaneError::Command(format!("failed to run `ip`: {e}")))?;
            if !out.status.success() {
                let stderr = String::from_utf8_lossy(&out.stderr);
                return Err(DataplaneError::Command(format!(
                    "`ip {}` failed: {}",
                    args.join(" "),
                    stderr.trim()
                )));
            }
        }
        Ok(())
    }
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
        use std::process::Command;

        let mut args = vec!["route".to_owned(), "replace".to_owned(), "default".to_owned()];
        if let Some(gw) = next_hop {
            args.push("via".to_owned());
            args.push(gw.to_owned());
        }
        args.push("dev".to_owned());
        args.push(ifname.to_owned());

        let out = Command::new("ip")
            .args(&args)
            .output()
            .map_err(|e| DataplaneError::Command(format!("failed to run `ip`: {e}")))?;
        if !out.status.success() {
            let stderr = String::from_utf8_lossy(&out.stderr);
            return Err(DataplaneError::Command(format!(
                "`ip {}` failed: {}",
                args.join(" "),
                stderr.trim()
            )));
        }
        Ok(())
    }
}

/// Flush Linux conntrack entries (best-effort) on WAN failover.
pub fn flush_conntrack() {
    #[cfg(target_os = "linux")]
    {
        let _ = std::process::Command::new("conntrack").arg("-F").output();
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
}
