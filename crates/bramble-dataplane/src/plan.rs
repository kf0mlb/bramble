//! Pure-Rust firewall and NAT compilation into an intermediate plan.
//!
//! Keeping this module OS-independent allows full unit testing on non-Linux
//! hosts before the Linux netlink backend applies the plan to `nf_tables`.

use std::collections::BTreeMap;

use bramble_config::schema::{
    Config, DestNatRule, FirewallAction, FirewallRule, FlowtableOffloadMode, PolicyConfig,
    SourceNatRule,
};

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
    /// Drop bogon/martian source IPs arriving on WAN zone interfaces.
    pub wan_bogon_protection: bool,
    /// `nf_tables` flowtable fastpath offloading mode.
    pub flowtable_offload: FlowtableOffloadMode,
    /// Configured EDL and GeoIP object names (so empty `obj_<name>_s`/`_d` chains exist at reconcile time).
    pub object_names: Vec<String>,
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
            if from_z == to_z {
                continue;
            }
            let explicit: Option<&PolicyConfig> = config
                .firewall
                .policies
                .get(from_z)
                .and_then(|targets| targets.get(to_z));

            let default_action = match explicit {
                Some(p) => p.default_action,
                None if from_z == "local" => FirewallAction::Accept,
                None => FirewallAction::Drop,
            };

            let rules = explicit
                .map(|p| {
                    p.rules
                        .iter()
                        .map(|(id, r)| (*id, r.clone()))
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

    FirewallPlan {
        iface_to_zone,
        zone_chains,
        snat_rules,
        dnat_rules,
        hairpin_lan_interfaces,
        syn_flood_protection: config.firewall.syn_flood_protection,
        wan_bogon_protection: config.firewall.wan_bogon_protection,
        flowtable_offload: config.firewall.flowtable_offload,
        object_names,
    }
}
