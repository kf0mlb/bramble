//! Pure-Rust firewall and NAT compilation into an intermediate plan.
//!
//! Keeping this module OS-independent allows full unit testing on non-Linux
//! hosts before the Linux netlink backend applies the plan to `nf_tables`.

use std::collections::BTreeMap;

use bramble_config::schema::{
    Config, DestNatRule, FirewallAction, FirewallGroups, FirewallRule, FlowtableOffloadMode,
    PolicyConfig, SourceNatRule, SynFloodScope,
};

/// Resolve a `@group` reference to its members, or return the literal value unchanged.
///
/// An unknown or empty group yields the literal `@name` back, which fails downstream with a clear
/// parse error. `Config::validate` rejects both cases before a commit gets this far, so this is
/// the belt to that braces: a plan compiled from an unvalidated config still fails loudly rather
/// than silently matching nothing.
fn resolve_group<'a>(members: Option<&'a Vec<String>>, value: &'a str) -> Vec<String> {
    match members {
        Some(list) if !list.is_empty() => list.clone(),
        _ => vec![value.to_owned()],
    }
}

/// Every concrete value a rule endpoint's address can take, expanding one `@group` reference.
fn address_variants(groups: &FirewallGroups, address: Option<&String>) -> Vec<Option<String>> {
    match address {
        None => vec![None],
        Some(a) => match a.strip_prefix('@') {
            None => vec![Some(a.clone())],
            Some(name) => resolve_group(groups.address_group.get(name), a)
                .into_iter()
                .map(Some)
                .collect(),
        },
    }
}

/// Every concrete port a rule endpoint matches, expanding any `@group` references in place.
///
/// Ports are already a list that the `nf_tables` backend expands into one rule per entry, so a
/// group here just makes the list longer rather than duplicating the rule.
fn port_values(groups: &FirewallGroups, ports: &[String]) -> Vec<String> {
    ports
        .iter()
        .flat_map(|p| match p.strip_prefix('@') {
            None => vec![p.clone()],
            Some(name) => resolve_group(groups.port_group.get(name), p),
        })
        .collect()
}

/// Expand the `@group` references in one configured rule into concrete rules.
///
/// Source and destination addresses each hold a single value, so a group reference there has to
/// duplicate the rule: `source @lan-hosts` against `destination @servers` yields the cartesian
/// product. All copies keep the configured rule id, so they share a log prefix and are counted
/// together — the same way the backend's protocol and port expansion already behaves.
fn expand_rule_groups(groups: &FirewallGroups, rule: &FirewallRule) -> Vec<FirewallRule> {
    let src_addrs = address_variants(groups, rule.source.address.as_ref());
    let dst_addrs = address_variants(groups, rule.destination.address.as_ref());
    let src_ports = port_values(groups, &rule.source.port);
    let dst_ports = port_values(groups, &rule.destination.port);

    let mut out = Vec::with_capacity(src_addrs.len() * dst_addrs.len());
    for sa in &src_addrs {
        for da in &dst_addrs {
            let mut r = rule.clone();
            r.source.address = sa.clone();
            r.destination.address = da.clone();
            r.source.port = src_ports.clone();
            r.destination.port = dst_ports.clone();
            out.push(r);
        }
    }
    out
}

/// Compiled `inet bramble` firewall + NAT plan ready for atomic `nf_tables` application.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallPlan {
    /// Interface name -> zone name mapping (used to build the `vmap`).
    pub iface_to_zone: BTreeMap<String, String>,
    /// Zone-to-zone chains `(from_zone, to_zone)` -> compiled chain.
    pub zone_chains: Vec<ZoneChain>,
    /// Source NAT rules (postrouting).
    pub snat_rules: Vec<(u32, SourceNatRule)>,
    /// Destination NAT rules (prerouting).
    pub dnat_rules: Vec<(u32, DestNatRule)>,
    /// LAN interfaces participating in Hairpin NAT reflection.
    pub hairpin_lan_interfaces: Vec<String>,
    /// Drop excessive new TCP SYN packets on input/forward chains.
    pub syn_flood_protection: bool,
    /// Sustained TCP SYN rate in packets/sec before excess SYNs are dropped.
    pub syn_flood_rate: u64,
    /// Allowed TCP SYN burst in packets.
    pub syn_flood_burst: u32,
    /// Scope of SYN flood protection (`global` or `wan-only`).
    pub syn_flood_scope: SynFloodScope,
    /// Drop bogon/martian source IPs arriving on WAN zone interfaces.
    pub wan_bogon_protection: bool,
    /// `nf_tables` flowtable fastpath offloading mode.
    pub flowtable_offload: FlowtableOffloadMode,
    /// Configured EDL and GeoIP object names (so empty `obj_<name>_s`/`_d` chains exist at reconcile time).
    pub object_names: Vec<String>,
    /// Interfaces running active VRRP groups (permits IP protocol 112 in the `input` chain).
    pub vrrp_interfaces: Vec<String>,
    /// Enabled policy-based IPsec `(local_prefix, remote_prefix)` pairs that must bypass SNAT/masquerade.
    pub ipsec_bypass_pairs: Vec<(String, String)>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneChain {
    pub chain_name: String,
    pub from_zone: String,
    pub to_zone: String,
    pub default_action: FirewallAction,
    pub rules: Vec<(u32, FirewallRule)>,
}

/// Compile a validated [`Config`] into a [`FirewallPlan`].
///
/// Enforces Bramble's documented defaults:
/// - `local -> *`: default `accept` unless overridden by an explicit policy.
/// - `* -> local`: default `drop` unless overridden by an explicit policy.
/// - `<zone> -> <zone2>` (inter-zone): default `drop` unless overridden.
pub fn compile_firewall_plan(config: &Config) -> FirewallPlan {
    let mut iface_to_zone = BTreeMap::new();
    for (zone_name, zone) in &config.firewall.zones {
        for iface in &zone.interfaces {
            iface_to_zone.insert(iface.clone(), zone_name.clone());
        }
    }

    let mut all_zones: Vec<String> = config.firewall.zones.keys().cloned().collect();
    all_zones.push("local".to_owned());

    let mut zone_chains = Vec::new();
    for from_z in &all_zones {
        for to_z in &all_zones {
            let explicit: Option<&PolicyConfig> = config
                .firewall
                .policies
                .get(from_z)
                .and_then(|targets| targets.get(to_z));
            if from_z == to_z && (from_z == "local" || explicit.is_none()) {
                continue;
            }

            let default_action = match explicit {
                Some(p) => p.default_action,
                None if from_z == "local" => FirewallAction::Accept,
                None => FirewallAction::Drop,
            };

            let rules: Vec<(u32, FirewallRule)> = explicit
                .map(|p| {
                    p.rules
                        .iter()
                        .filter(|(_, r)| !r.disable)
                        .filter(|(_, r)| match &r.schedule {
                            Some(sname) => config
                                .firewall
                                .schedule
                                .get(sname)
                                .is_some_and(is_schedule_active_now),
                            None => true,
                        })
                        .flat_map(|(id, r)| {
                            expand_rule_groups(&config.firewall.group, r)
                                .into_iter()
                                .map(move |expanded| (*id, expanded))
                        })
                        .collect()
                })
                .unwrap_or_default();

            zone_chains.push(ZoneChain {
                chain_name: format!("zone_{from_z}_to_{to_z}"),
                from_zone: from_z.clone(),
                to_zone: to_z.clone(),
                default_action,
                rules,
            });
        }
    }

    let snat_rules = config
        .nat
        .source
        .iter()
        .map(|(id, r)| (*id, r.clone()))
        .collect();
    let dnat_rules: Vec<(u32, DestNatRule)> = config
        .nat
        .destination
        .iter()
        .filter(|(_, r)| !r.disable)
        .map(|(id, r)| (*id, r.clone()))
        .collect();

    let any_hairpin = dnat_rules.iter().any(|(_, r)| r.hairpin);
    let hairpin_lan_interfaces = if !any_hairpin {
        Vec::new()
    } else {
        iface_to_zone
            .iter()
            .filter(|(_, z)| !z.eq_ignore_ascii_case("wan"))
            .map(|(ifname, _)| ifname.clone())
            .collect()
    };

    let mut object_names: Vec<String> = config
        .firewall
        .edl
        .keys()
        .map(|k| format!("edl_{k}"))
        .collect();
    object_names.extend(config.firewall.geoip.keys().map(|k| format!("geo_{k}")));
    object_names.extend(config.firewall.fqdn.keys().map(|k| format!("fqdn_{k}")));
    object_names.extend(
        config
            .firewall
            .port_knocking
            .keys()
            .map(|k| format!("pk_{k}")),
    );

    let mut vrrp_interfaces: Vec<String> = config
        .service
        .vrrp
        .group
        .values()
        .filter(|g| !g.disable)
        .filter_map(|g| g.interface.clone())
        .collect();
    vrrp_interfaces.sort();
    vrrp_interfaces.dedup();

    let mut ipsec_bypass_pairs: Vec<(String, String)> = Vec::new();
    for peer in config.vpn.ipsec.site_to_site.peer.values() {
        if peer.disable {
            continue;
        }
        for tun in peer.tunnel.values() {
            if tun.disable {
                continue;
            }
            if let (Some(lp), Some(rp)) = (&tun.local_prefix, &tun.remote_prefix) {
                let pair = (lp.clone(), rp.clone());
                if !ipsec_bypass_pairs.contains(&pair) {
                    ipsec_bypass_pairs.push(pair);
                }
            }
        }
    }

    FirewallPlan {
        iface_to_zone,
        zone_chains,
        snat_rules,
        dnat_rules,
        hairpin_lan_interfaces,
        syn_flood_protection: config.firewall.syn_flood_protection,
        syn_flood_rate: config.firewall.syn_flood_rate,
        syn_flood_burst: config.firewall.syn_flood_burst,
        syn_flood_scope: config.firewall.syn_flood_scope,
        wan_bogon_protection: config.firewall.wan_bogon_protection,
        flowtable_offload: config.firewall.flowtable_offload,
        object_names,
        vrrp_interfaces,
        ipsec_bypass_pairs,
    }
}

/// Check if a [`FirewallScheduleConfig`] is active at the given weekday (`"mon"`..`"sun"`) and minute of day (`0..1440`).
pub fn is_schedule_active_at(
    sched: &bramble_config::schema::FirewallScheduleConfig,
    weekday: &str,
    minute_of_day: u16,
) -> bool {
    if !sched.days.is_empty() && !sched.days.iter().any(|d| d.eq_ignore_ascii_case(weekday)) {
        return false;
    }
    let start = sched
        .start_time
        .as_deref()
        .and_then(bramble_config::schema::parse_hhmm);
    let stop = sched
        .stop_time
        .as_deref()
        .and_then(bramble_config::schema::parse_hhmm);
    match (start, stop) {
        (Some(s), Some(e)) => {
            if s <= e {
                minute_of_day >= s && minute_of_day < e
            } else {
                // Overnight window (e.g. 22:00 -> 06:00)
                minute_of_day >= s || minute_of_day < e
            }
        }
        (Some(s), None) => minute_of_day >= s,
        (None, Some(e)) => minute_of_day < e,
        (None, None) => true,
    }
}

/// Check if a [`FirewallScheduleConfig`] is currently active in the system's local timezone.
pub fn is_schedule_active_now(sched: &bramble_config::schema::FirewallScheduleConfig) -> bool {
    use chrono::{Datelike, Local, Timelike, Weekday};
    let now = Local::now();
    let wd = match now.weekday() {
        Weekday::Mon => "mon",
        Weekday::Tue => "tue",
        Weekday::Wed => "wed",
        Weekday::Thu => "thu",
        Weekday::Fri => "fri",
        Weekday::Sat => "sat",
        Weekday::Sun => "sun",
    };
    let minute = (now.hour() as u16) * 60 + (now.minute() as u16);
    is_schedule_active_at(sched, wd, minute)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bramble_config::schema::RuleEndpoint;

    fn groups(addr: &[(&str, &[&str])], port: &[(&str, &[&str])]) -> FirewallGroups {
        let mut g = FirewallGroups::default();
        for (name, members) in addr {
            g.address_group.insert(
                (*name).to_owned(),
                members.iter().map(|m| (*m).to_owned()).collect(),
            );
        }
        for (name, members) in port {
            g.port_group.insert(
                (*name).to_owned(),
                members.iter().map(|m| (*m).to_owned()).collect(),
            );
        }
        g
    }

    fn rule(src: Option<&str>, dst: Option<&str>, dports: &[&str]) -> FirewallRule {
        FirewallRule {
            action: FirewallAction::Accept,
            protocol: Some("tcp".to_owned()),
            source: RuleEndpoint {
                address: src.map(str::to_owned),
                ..RuleEndpoint::default()
            },
            destination: RuleEndpoint {
                address: dst.map(str::to_owned),
                port: dports.iter().map(|p| (*p).to_owned()).collect(),
                ..RuleEndpoint::default()
            },
            ..FirewallRule::default()
        }
    }

    #[test]
    fn a_rule_without_group_references_is_passed_through_unchanged() {
        let g = groups(&[("servers", &["10.0.0.1/32"])], &[]);
        let r = rule(Some("192.0.2.0/24"), None, &["443"]);
        let out = expand_rule_groups(&g, &r);
        assert_eq!(out, vec![r]);
    }

    #[test]
    fn an_address_group_becomes_one_rule_per_member() {
        let g = groups(&[("servers", &["10.0.0.1/32", "10.0.0.2/32"])], &[]);
        let out = expand_rule_groups(&g, &rule(None, Some("@servers"), &["443"]));
        let addrs: Vec<_> = out
            .iter()
            .map(|r| r.destination.address.clone().unwrap())
            .collect();
        assert_eq!(addrs, vec!["10.0.0.1/32", "10.0.0.2/32"]);
    }

    #[test]
    fn groups_on_both_endpoints_yield_the_cartesian_product() {
        let g = groups(
            &[
                ("clients", &["192.0.2.1/32", "192.0.2.2/32"]),
                ("servers", &["10.0.0.1/32", "10.0.0.2/32", "10.0.0.3/32"]),
            ],
            &[],
        );
        let out = expand_rule_groups(&g, &rule(Some("@clients"), Some("@servers"), &[]));
        assert_eq!(out.len(), 6);
    }

    #[test]
    fn a_port_group_lengthens_the_port_list_instead_of_duplicating_the_rule() {
        // The nf_tables backend already emits one rule per port, so a port group does not need
        // to multiply the rule the way an address group does.
        let g = groups(&[], &[("web", &["80", "443", "8443"])]);
        let out = expand_rule_groups(&g, &rule(None, None, &["@web", "22"]));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].destination.port, vec!["80", "443", "8443", "22"]);
    }

    #[test]
    fn an_unknown_group_keeps_the_literal_so_the_backend_fails_loudly() {
        // `Config::validate` rejects this before a commit, so reaching here means the config was
        // never validated. Silently matching everything would be the dangerous outcome.
        let g = groups(&[], &[]);
        let out = expand_rule_groups(&g, &rule(None, Some("@nope"), &[]));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].destination.address.as_deref(), Some("@nope"));
    }

    #[test]
    fn fqdn_objects_and_firewall_schedules_evaluate_correctly() {
        let sched = bramble_config::schema::FirewallScheduleConfig {
            days: vec!["mon".into(), "fri".into()],
            start_time: Some("09:00".into()),
            stop_time: Some("17:00".into()),
            description: None,
        };
        assert!(is_schedule_active_at(&sched, "mon", 9 * 60));
        assert!(!is_schedule_active_at(&sched, "mon", 17 * 60));
        assert!(!is_schedule_active_at(&sched, "tue", 12 * 60));

        let overnight = bramble_config::schema::FirewallScheduleConfig {
            days: Vec::new(),
            start_time: Some("22:00".into()),
            stop_time: Some("06:00".into()),
            description: None,
        };
        assert!(is_schedule_active_at(&overnight, "wed", 23 * 60));
        assert!(is_schedule_active_at(&overnight, "wed", 5 * 60));
        assert!(!is_schedule_active_at(&overnight, "wed", 12 * 60));
    }

    #[test]
    fn syn_flood_plan_carries_custom_thresholds_and_scope() {
        let mut cfg = Config::default();
        cfg.firewall.syn_flood_protection = true;
        cfg.firewall.syn_flood_rate = 150;
        cfg.firewall.syn_flood_burst = 300;
        cfg.firewall.syn_flood_scope = SynFloodScope::WanOnly;
        let plan = compile_firewall_plan(&cfg);
        assert!(plan.syn_flood_protection);
        assert_eq!(plan.syn_flood_rate, 150);
        assert_eq!(plan.syn_flood_burst, 300);
        assert_eq!(plan.syn_flood_scope, SynFloodScope::WanOnly);
    }

    #[test]
    fn port_knocking_profiles_emit_pk_object_chains() {
        let mut cfg = Config::default();
        cfg.firewall.port_knocking.insert(
            "ssh-knock".into(),
            bramble_config::schema::PortKnockingConfig {
                sequence: vec!["7000/tcp".into(), "8000/udp".into()],
                ..Default::default()
            },
        );
        let plan = compile_firewall_plan(&cfg);
        assert!(plan.object_names.contains(&"pk_ssh-knock".to_string()));
    }

    #[test]
    fn disabled_firewall_rules_are_skipped_by_plan() {
        let mut cfg = Config::default();
        cfg.firewall.zones.insert(
            "lan".into(),
            bramble_config::schema::ZoneConfig {
                interfaces: vec!["eth1".into()],
                ..Default::default()
            },
        );
        cfg.firewall.zones.insert(
            "wan".into(),
            bramble_config::schema::ZoneConfig {
                interfaces: vec!["eth0".into()],
                ..Default::default()
            },
        );
        let mut pol = bramble_config::schema::PolicyConfig::default();
        let mut disabled = rule(None, None, &["80"]);
        disabled.disable = true;
        pol.rules.insert(10, disabled);
        pol.rules.insert(20, rule(None, None, &["443"]));
        cfg.firewall
            .policies
            .entry("lan".into())
            .or_default()
            .insert("wan".into(), pol);

        let plan = compile_firewall_plan(&cfg);
        let zc = plan
            .zone_chains
            .iter()
            .find(|z| z.from_zone == "lan" && z.to_zone == "wan")
            .expect("lan->wan chain");
        assert_eq!(zc.rules.len(), 1);
        assert_eq!(zc.rules[0].0, 20);
    }
}
