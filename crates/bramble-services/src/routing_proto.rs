//! Shared dynamic routing status types, IPv4 CIDR helpers, and re-exports for
//! BGP-4/MP-BGP, BFD, OSPFv2, IPv6 RA/DHCPv6-PD, and RIPv2.

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};

use bramble_config::Config;
#[cfg(target_os = "linux")]
use bramble_config::schema::SyslogLevel;

use crate::syslog::LogRingBuffer;

pub use crate::bfd::*;
pub use crate::bgp::*;
pub use crate::ipv6_ra::*;
pub use crate::ospfv2::*;
pub use crate::rip::*;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpPeerStatus {
    pub neighbor: String,
    pub remote_as: u32,
    pub state: String,
    pub prefixes_rx: u32,
    pub prefixes_tx: u32,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfNeighborStatus {
    pub router_id: String,
    pub neighbor_ip: String,
    pub area: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6PdStatus {
    pub wan_interface: String,
    pub delegated_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipRouteStatus {
    pub prefix: String,
    pub next_hop: String,
    pub metric: u32,
    pub learned_from: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdPeerStatus {
    pub peer: String,
    pub state: String,
    pub local_disc: u32,
    pub remote_disc: u32,
    pub detect_ms: u32,
}

#[derive(Debug, Clone, Default)]
pub struct DynamicRoutingSnapshot {
    pub bgp_peers: Vec<BgpPeerStatus>,
    pub ospf_neighbors: Vec<OspfNeighborStatus>,
    pub rip_routes: Vec<RipRouteStatus>,
    pub ipv6_pd: Vec<Ipv6PdStatus>,
    pub bfd_peers: Vec<BfdPeerStatus>,
}

/// Thread-safe live status handle for `show bgp summary`, `show ospf neighbor`, and `show ipv6 dhcpv6-pd`.
#[derive(Debug, Clone, Default)]
pub struct DynamicRoutingStatus {
    inner: Arc<RwLock<DynamicRoutingSnapshot>>,
}

impl DynamicRoutingStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> DynamicRoutingSnapshot {
        self.inner.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn set_bgp(&self, peers: Vec<BgpPeerStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.bgp_peers = peers;
        }
    }

    pub fn set_ospf(&self, neighbors: Vec<OspfNeighborStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.ospf_neighbors = neighbors;
        }
    }

    pub fn set_rip(&self, routes: Vec<RipRouteStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.rip_routes = routes;
        }
    }

    pub fn set_ipv6_pd(&self, pd: Vec<Ipv6PdStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.ipv6_pd = pd;
        }
    }

    pub fn set_bfd(&self, bfd: Vec<BfdPeerStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.bfd_peers = bfd;
        }
    }
}

pub(crate) fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    Some((ip_s.parse().ok()?, pfx_s.parse().ok()?))
}

pub(crate) fn v4_network(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len.min(32))
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

pub(crate) fn v4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix_len: u8) -> bool {
    v4_network(ip, prefix_len) == net
}

pub(crate) fn mask_to_prefix_len(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

pub(crate) fn prefix_len_to_mask(pfx: u8) -> Ipv4Addr {
    let m = if pfx == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(pfx))
    };
    Ipv4Addr::from(m)
}

/// Every enabled interface that can carry an IPv4 address, with its configured addresses.
///
/// Covers ethernet and bonding interfaces, their `vif` VLAN sub-interfaces (named
/// `<parent>.<vid>`, matching what the dataplane creates), and bridges. WireGuard is left out on
/// purpose: a WireGuard link carries no multicast, so an OSPF socket there could never hear a
/// hello, and enabling one would only produce a neighbour that never comes up.
pub(crate) fn addressable_interfaces(config: &Config) -> Vec<(String, &Vec<String>)> {
    let mut out: Vec<(String, &Vec<String>)> = Vec::new();

    for (ifname, eth) in &config.interfaces.ethernet {
        if eth.disable {
            continue;
        }
        out.push((ifname.clone(), &eth.address));
        for (vid, vlan) in &eth.vif {
            if !vlan.disable {
                out.push((format!("{ifname}.{vid}"), &vlan.address));
            }
        }
    }
    for (ifname, bond) in &config.interfaces.bonding {
        if bond.disable {
            continue;
        }
        out.push((ifname.clone(), &bond.address));
        for (vid, vlan) in &bond.vif {
            if !vlan.disable {
                out.push((format!("{ifname}.{vid}"), &vlan.address));
            }
        }
    }
    for (ifname, br) in &config.interfaces.bridge {
        if !br.disable {
            out.push((ifname.clone(), &br.address));
        }
    }

    out
}

/// Parse the `a.b.c.d/len` entries of an address list, skipping anything that is not one.
///
/// `dhcp` lives in the same list as static addresses, so this is also what filters it out; the
/// address a DHCP interface actually holds comes from the running kernel instead.
pub(crate) fn parse_v4_addrs<'a>(addrs: impl IntoIterator<Item = &'a String>) -> Vec<(Ipv4Addr, u8)> {
    addrs
        .into_iter()
        .filter_map(|a| {
            let (ip_s, pfx_s) = a.split_once('/')?;
            Some((ip_s.parse::<Ipv4Addr>().ok()?, pfx_s.parse::<u8>().ok()?))
        })
        .collect()
}

/// Interface name -> live kernel addresses, shared by OSPFv2 and RIPv2.
///
/// An empty map means "ask the configuration instead", which is what happens off Linux and when
/// the query fails.
#[cfg(target_os = "linux")]
pub(crate) async fn runtime_interface_addrs(logger: &LogRingBuffer) -> HashMap<String, Vec<String>> {
    match bramble_dataplane::linux::interfaces::query_interfaces_async().await {
        Ok(ifaces) => ifaces
            .into_iter()
            .map(|i| (i.name, i.addresses))
            .collect::<HashMap<_, _>>(),
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "routing",
                format!(
                    "could not read live interface addresses ({e}); falling back to configured \
                     addresses only, so a `dhcp` interface will not be enabled"
                ),
            );
            HashMap::new()
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub(crate) async fn runtime_interface_addrs(_logger: &LogRingBuffer) -> HashMap<String, Vec<String>> {
    HashMap::new()
}
