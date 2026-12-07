//! Linux kernel dataplane reconciliation (`rtnetlink` + `nf_tables`).
//!
//! Kernel-facing implementations are gated behind `#[cfg(target_os = "linux")]`
//! so the workspace compiles and tests cleanly on non-Linux dev machines.

#[cfg(target_os = "linux")]
pub mod linux;
pub mod conntrack;
pub mod plan;
pub mod pbr;
pub mod qos;
pub mod stats;
pub mod xfrm;

use bramble_config::Config;
use thiserror::Error;

pub use conntrack::read_conntrack_proc_format;
pub use plan::{FirewallPlan, ZoneChain, compile_firewall_plan};
pub use stats::{FirewallRuleStats, correlate_firewall_stats};

/// Errors returned by dataplane reconciliation.
#[derive(Debug, Error)]
pub enum DataplaneError {
    #[error("dataplane operations require Linux")]
    UnsupportedPlatform,

    #[error("netlink error: {0}")]
    Netlink(String),

    #[error("nftables error: {0}")]
    Nftables(String),

    #[error("command error: {0}")]
    Command(String),
}

/// Live interface summary returned by operational queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceStatus {
    pub name: String,
    pub up: bool,
    pub mac: String,
    pub addresses: Vec<String>,
}

/// Live route summary returned by operational queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteStatus {
    pub prefix: String,
    pub next_hop: Option<String>,
    pub interface: Option<String>,
    pub source: String,
}

/// Compiled EDL/GeoIP payload pushed to `nf_tables` object chains (`obj_<name>_s`/`_d`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdlDataplaneEntry {
    pub name: String,
    pub host_ips: Vec<std::net::Ipv4Addr>,
    pub cidrs: Vec<String>,
}

/// Verify whether the current host supports the Linux dataplane.
pub const fn is_supported() -> bool {
    cfg!(target_os = "linux")
}

/// Auto-discover factory MACs (`hw-id`) for any configured interfaces missing them.
pub fn discover_hardware_macs(config: &mut Config) -> Result<bool, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::discover_hardware_macs(config)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Reconcile interfaces, VLANs, addresses, and static routes with the Linux kernel.
pub fn reconcile_interfaces_and_routes(config: &Config) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::reconcile_interfaces_and_routes(config)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Compile and atomically apply the `inet bramble` zone firewall and NAT rules.
pub fn reconcile_firewall(config: &Config) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        let plan = compile_firewall_plan(config);
        linux::firewall::apply_firewall_plan(&plan)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Reconcile the entire dataplane (interfaces, routes, firewall/NAT, and QoS).
pub fn reconcile_all(config: &Config) -> Result<(), DataplaneError> {
    reconcile_interfaces_and_routes(config)?;
    match pbr::reconcile_pbr_rules(config) {
        Ok(()) | Err(DataplaneError::UnsupportedPlatform) => {}
        Err(e) => return Err(e),
    }
    reconcile_firewall(config)?;
    match qos::reconcile_qos(config) {
        Ok(()) | Err(DataplaneError::UnsupportedPlatform) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Query live kernel interface state.
pub fn query_interfaces() -> Result<Vec<InterfaceStatus>, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::query_interfaces()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Query live kernel routing table.
pub fn query_routes() -> Result<Vec<RouteStatus>, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::query_routes()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Query live `nf_tables` hit counters for every configured firewall rule and default action.
pub fn query_firewall_statistics(config: &Config) -> Result<Vec<FirewallRuleStats>, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        let raw = linux::firewall::query_rule_counters()?;
        Ok(correlate_firewall_stats(config, &raw))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(correlate_firewall_stats(config, &[]))
    }
}

/// Atomically update `nf_tables` EDL sets and `edl_filter` rules.
pub fn apply_edl_sets(entries: &[EdlDataplaneEntry]) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::firewall::apply_edl_sets(entries)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = entries;
        Ok(())
    }
}

/// Apply a dynamically acquired DHCPv4 lease to `ifname` (async).
pub async fn apply_dhcp_lease_async(
    ifname: &str,
    ip: std::net::Ipv4Addr,
    prefix: u8,
    gateway: Option<std::net::Ipv4Addr>,
) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::apply_dhcp_lease_async(ifname, ip, prefix, gateway).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, ip, prefix, gateway);
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Kernel route-protocol id for routes learned via Babel (`RTPROT_BABEL`, RFC 8966).
pub const RTPROT_BABEL: u8 = 42;
/// Kernel route-protocol id for routes learned via BGP (`RTPROT_BGP`, matches `query_routes_async`).
pub const RTPROT_BGP: u8 = 186;
/// Kernel route-protocol id for routes learned via IS-IS (`RTPROT_ISIS`, ISO/IEC 10589).
pub const RTPROT_ISIS: u8 = 187;
/// Kernel route-protocol id for routes learned via OSPF (`RTPROT_OSPF`, matches `query_routes_async`).
pub const RTPROT_OSPF: u8 = 188;
/// Kernel route-protocol id for routes learned via RIP (`RTPROT_RIP`, matches `query_routes_async`).
pub const RTPROT_RIP: u8 = 189;

/// Install (or replace) a route learned by a dynamic routing protocol (async).
pub async fn install_dynamic_route_async(
    prefix: &str,
    gateway: std::net::IpAddr,
    rt_proto: u8,
) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::install_dynamic_route_async(prefix, gateway, rt_proto).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (prefix, gateway, rt_proto);
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Install (or replace) a dynamic route with an explicit egress `ifindex` (required for IPv6 link-local gateways).
pub async fn install_dynamic_route_on_iface_async(
    prefix: &str,
    gateway: std::net::IpAddr,
    rt_proto: u8,
    oif_index: Option<u32>,
) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::install_dynamic_route_on_iface_async(
            prefix, gateway, rt_proto, oif_index,
        )
        .await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (prefix, gateway, rt_proto, oif_index);
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Withdraw a previously installed dynamic route (async).
pub async fn withdraw_dynamic_route_async(
    prefix: &str,
    gateway: std::net::IpAddr,
    rt_proto: u8,
) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        linux::interfaces::withdraw_dynamic_route_async(prefix, gateway, rt_proto).await
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (prefix, gateway, rt_proto);
        Err(DataplaneError::UnsupportedPlatform)
    }
}

/// Apply a dynamically acquired DHCPv4 lease to `ifname` (blocking).
pub fn apply_dhcp_lease(
    ifname: &str,
    ip: std::net::Ipv4Addr,
    prefix: u8,
    gateway: Option<std::net::Ipv4Addr>,
) -> Result<(), DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
        rt.block_on(linux::interfaces::apply_dhcp_lease_async(
            ifname, ip, prefix, gateway,
        ))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ifname, ip, prefix, gateway);
        Err(DataplaneError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bramble_config::{ConfigStore, FirewallAction};

    fn tok(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn firewall_plan_enforces_local_and_interzone_defaults() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store
            .set(&tok("firewall policy from lan to wan default-action accept"))
            .unwrap();
        store.commit().unwrap();

        let plan = compile_firewall_plan(store.running());
        assert_eq!(plan.iface_to_zone.get("eth0").map(String::as_str), Some("wan"));
        assert_eq!(plan.iface_to_zone.get("eth1").map(String::as_str), Some("lan"));

        let find = |from: &str, to: &str| -> FirewallAction {
            plan.zone_chains
                .iter()
                .find(|c| c.from_zone == from && c.to_zone == to)
                .expect("chain exists")
                .default_action
        };

        assert_eq!(find("lan", "wan"), FirewallAction::Accept);
        assert_eq!(find("wan", "lan"), FirewallAction::Drop);
        assert_eq!(find("wan", "local"), FirewallAction::Drop);
        assert_eq!(find("local", "wan"), FirewallAction::Accept);
    }

    #[test]
    fn firewall_plan_compiles_dnat_and_hairpin_nat() {
        let mut store = ConfigStore::default();
        store.set(&tok("firewall zone wan interface eth0")).unwrap();
        store.set(&tok("firewall zone lan interface eth1")).unwrap();
        store.set(&tok("nat destination rule 10 inbound-interface eth0")).unwrap();
        store.set(&tok("nat destination rule 10 protocol tcp")).unwrap();
        store.set(&tok("nat destination rule 10 destination port 443")).unwrap();
        store.set(&tok("nat destination rule 10 translation address 10.10.1.50")).unwrap();
        store.set(&tok("nat destination rule 10 translation port 8443")).unwrap();
        store.set(&tok("nat destination rule 10 hairpin true")).unwrap();
        store.commit().unwrap();

        let plan = compile_firewall_plan(store.running());
        assert_eq!(plan.dnat_rules.len(), 1);
        assert!(plan.dnat_rules[0].1.hairpin);
        assert_eq!(plan.dnat_rules[0].1.translation_port.as_deref(), Some("8443"));
        assert_eq!(plan.hairpin_lan_interfaces, vec!["eth1"]);
    }
}
