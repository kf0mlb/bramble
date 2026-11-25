//! `rtnetlink`-based interface naming (`hw-id` / `mac`), addressing, VLANs, and static routes.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bramble_config::Config;
use futures::TryStreamExt;
use ipnetwork::IpNetwork;
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{LinkAttribute, LinkFlag, LinkMessage};
use netlink_packet_route::route::{RouteAddress, RouteAttribute};
use rtnetlink::{Handle, new_connection};

use crate::{DataplaneError, InterfaceStatus, RouteStatus};

fn format_mac(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn parse_mac(mac: &str) -> Result<Vec<u8>, DataplaneError> {
    let bytes: Result<Vec<u8>, _> = mac
        .split(':')
        .map(|part| u8::from_str_radix(part, 16))
        .collect();
    let bytes = bytes.map_err(|_| DataplaneError::Netlink(format!("invalid MAC `{mac}`")))?;
    if bytes.len() != 6 {
        return Err(DataplaneError::Netlink(format!(
            "MAC `{mac}` must have 6 octets"
        )));
    }
    Ok(bytes)
}

fn link_name(msg: &LinkMessage) -> Option<String> {
    msg.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::IfName(name) => Some(name.clone()),
        _ => None,
    })
}

fn link_perm_mac(msg: &LinkMessage) -> Option<String> {
    let perm = msg.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::PermAddress(bytes) if bytes.len() == 6 => Some(format_mac(bytes)),
        _ => None,
    });
    perm.or_else(|| {
        msg.attributes.iter().find_map(|attr| match attr {
            LinkAttribute::Address(bytes) if bytes.len() == 6 => Some(format_mac(bytes)),
            _ => None,
        })
    })
}

fn link_current_mac(msg: &LinkMessage) -> Option<String> {
    msg.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::Address(bytes) if bytes.len() == 6 => Some(format_mac(bytes)),
        _ => None,
    })
}

async fn connect() -> Result<Handle, DataplaneError> {
    let (connection, handle, _) =
        new_connection().map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    tokio::spawn(connection);
    Ok(handle)
}

async fn get_all_links(handle: &Handle) -> Result<Vec<LinkMessage>, DataplaneError> {
    handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))
}

/// Auto-discover physical NICs and populate their factory MAC (`hw-id`) in
/// `config.interfaces.ethernet` (adding newly seen physical NICs if absent).
pub async fn discover_hardware_macs_async(config: &mut Config) -> Result<bool, DataplaneError> {
    let handle = connect().await?;
    let links = get_all_links(&handle).await?;
    let mut changed = false;

    for (ifname, eth) in &mut config.interfaces.ethernet {
        if eth.hw_id.is_some() {
            continue;
        }
        if let Some(link) = links
            .iter()
            .find(|l| link_name(l).as_deref() == Some(ifname.as_str()))
            && let Some(mac) = link_perm_mac(link)
        {
            eth.hw_id = Some(mac);
            changed = true;
        }
    }

    for link in &links {
        let Some(name) = link_name(link) else {
            continue;
        };
        if name == "lo" || name.contains('.') || name.starts_with("wg") {
            continue;
        }
        if config.interfaces.ethernet.contains_key(&name) {
            continue;
        }
        if let Some(mac) = link_perm_mac(link) {
            config.interfaces.ethernet.insert(
                name,
                bramble_config::schema::EthernetConfig {
                    hw_id: Some(mac),
                    ..Default::default()
                },
            );
            changed = true;
        }
    }

    Ok(changed)
}

/// Reconcile ethernet links (`hw-id` rename, `mac` spoof, up), addresses, VLANs,
/// and static routes against the Linux kernel via `rtnetlink`.
pub async fn reconcile_interfaces_and_routes_async(config: &Config) -> Result<(), DataplaneError> {
    let handle = connect().await?;

    // Enable IPv4/IPv6 forwarding.
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
    let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", b"1\n");

    for (target_name, eth) in &config.interfaces.ethernet {
        let links = get_all_links(&handle).await?;

        // 1. Locate link by `hw-id` first, falling back to `target_name`.
        let matched = if let Some(hw_id) = &eth.hw_id {
            links
                .iter()
                .find(|l| link_perm_mac(l).as_deref() == Some(hw_id.as_str()))
                .or_else(|| {
                    links
                        .iter()
                        .find(|l| link_name(l).as_deref() == Some(target_name.as_str()))
                })
        } else {
            links
                .iter()
                .find(|l| link_name(l).as_deref() == Some(target_name.as_str()))
        };

        let Some(link) = matched else {
            return Err(DataplaneError::Netlink(format!(
                "interface `{target_name}` not found in kernel"
            )));
        };

        let idx = link.header.index;
        let current_name = link_name(link).unwrap_or_default();

        // 2. Rename if needed (must bring link down before renaming on Linux).
        if current_name != *target_name {
            handle
                .link()
                .set(idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {current_name}: {e}")))?;
            handle
                .link()
                .set(idx)
                .name(target_name.clone())
                .execute()
                .await
                .map_err(|e| {
                    DataplaneError::Netlink(format!("rename {current_name} -> {target_name}: {e}"))
                })?;
        }

        // 3. Apply MAC spoofing if configured.
        if let Some(spoof_mac) = &eth.mac
            && link_current_mac(link).as_deref() != Some(spoof_mac.as_str())
        {
            let mac_bytes = parse_mac(spoof_mac)?;
            handle
                .link()
                .set(idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down for mac {target_name}: {e}")))?;
            handle
                .link()
                .set(idx)
                .address(mac_bytes)
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("set mac {target_name}: {e}")))?;
        }

        // 4. Bring link up.
        handle
            .link()
            .set(idx)
            .up()
            .execute()
            .await
            .map_err(|e| DataplaneError::Netlink(format!("up {target_name}: {e}")))?;

        // 5. Reconcile IP addresses (skipping `dhcp`, handled by bramble-services).
        sync_addresses(&handle, idx, &eth.address).await?;

        // 6. Reconcile 802.1Q VLAN sub-interfaces (`vif`).
        for (vid, vlan) in &eth.vif {
            let vlan_name = format!("{target_name}.{vid}");
            let latest_links = get_all_links(&handle).await?;
            let vlan_idx = match latest_links
                .iter()
                .find(|l| link_name(l).as_deref() == Some(vlan_name.as_str()))
            {
                Some(existing) => existing.header.index,
                None => {
                    handle
                        .link()
                        .add()
                        .vlan(vlan_name.clone(), idx, *vid)
                        .execute()
                        .await
                        .map_err(|e| {
                            DataplaneError::Netlink(format!("create vlan {vlan_name}: {e}"))
                        })?;
                    let after = get_all_links(&handle).await?;
                    after
                        .iter()
                        .find(|l| link_name(l).as_deref() == Some(vlan_name.as_str()))
                        .ok_or_else(|| {
                            DataplaneError::Netlink(format!("vlan {vlan_name} missing after add"))
                        })?
                        .header
                        .index
                }
            };

            handle
                .link()
                .set(vlan_idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {vlan_name}: {e}")))?;
            sync_addresses(&handle, vlan_idx, &vlan.address).await?;
        }
    }

    // 7. Reconcile static routes.
    for (prefix_str, route_cfg) in &config.routing.r#static {
        let Some(nh_str) = &route_cfg.next_hop else {
            continue;
        };
        let prefix: IpNetwork = prefix_str
            .parse()
            .map_err(|e| DataplaneError::Netlink(format!("invalid prefix {prefix_str}: {e}")))?;
        let nh: IpAddr = nh_str
            .parse()
            .map_err(|e| DataplaneError::Netlink(format!("invalid next-hop {nh_str}: {e}")))?;

        match (prefix, nh) {
            (IpNetwork::V4(net), IpAddr::V4(gw)) => {
                handle
                    .route()
                    .add()
                    .v4()
                    .destination_prefix(net.ip(), net.prefix())
                    .gateway(gw)
                    .replace()
                    .execute()
                    .await
                    .map_err(|e| DataplaneError::Netlink(format!("route {prefix_str}: {e}")))?;
            }
            (IpNetwork::V6(net), IpAddr::V6(gw)) => {
                handle
                    .route()
                    .add()
                    .v6()
                    .destination_prefix(net.ip(), net.prefix())
                    .gateway(gw)
                    .replace()
                    .execute()
                    .await
                    .map_err(|e| DataplaneError::Netlink(format!("route {prefix_str}: {e}")))?;
            }
            _ => {
                return Err(DataplaneError::Netlink(format!(
                    "address family mismatch between `{prefix_str}` and `{nh_str}`"
                )));
            }
        }
    }

    Ok(())
}

async fn sync_addresses(
    handle: &Handle,
    ifindex: u32,
    desired: &[String],
) -> Result<(), DataplaneError> {
    let desired_nets: Vec<IpNetwork> = desired
        .iter()
        .filter(|s| s.as_str() != "dhcp")
        .map(|s| {
            s.parse::<IpNetwork>()
                .map_err(|e| DataplaneError::Netlink(format!("invalid address `{s}`: {e}")))
        })
        .collect::<Result<_, _>>()?;

    let existing_msgs: Vec<_> = handle
        .address()
        .get()
        .set_link_index_filter(ifindex)
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

    let mut existing_nets: Vec<(IpNetwork, netlink_packet_route::address::AddressMessage)> =
        Vec::new();
    for msg in existing_msgs {
        let prefix = msg.header.prefix_len;
        if let Some(ip) = msg.attributes.iter().find_map(|a| match a {
            AddressAttribute::Address(ip) => Some(*ip),
            _ => None,
        }) {
            // Leave kernel-managed IPv6 link-local addresses alone.
            if let IpAddr::V6(v6) = ip
                && v6.is_unicast_link_local()
            {
                continue;
            }
            if let Ok(net) = IpNetwork::new(ip, prefix) {
                existing_nets.push((net, msg));
            }
        }
    }

    // Remove stale addresses.
    for (net, msg) in &existing_nets {
        if !desired_nets.contains(net) {
            handle
                .address()
                .del(msg.clone())
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("del addr {net}: {e}")))?;
        }
    }

    // Add missing addresses.
    for net in desired_nets {
        if !existing_nets.iter().any(|(e, _)| *e == net) {
            handle
                .address()
                .add(ifindex, net.ip(), net.prefix())
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("add addr {net}: {e}")))?;
        }
    }

    Ok(())
}

/// Query live interface state and addresses from the Linux kernel.
pub async fn query_interfaces_async() -> Result<Vec<InterfaceStatus>, DataplaneError> {
    let handle = connect().await?;
    let links = get_all_links(&handle).await?;
    let addrs: Vec<_> = handle
        .address()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

    let mut result = Vec::new();
    for link in links {
        let name = link_name(&link).unwrap_or_else(|| format!("if{}", link.header.index));
        let mac = link_current_mac(&link).unwrap_or_default();
        let up = link.header.flags.contains(&LinkFlag::Up);
        let mut if_addrs = Vec::new();
        for addr in &addrs {
            if addr.header.index == link.header.index
                && let Some(ip) = addr.attributes.iter().find_map(|a| match a {
                    AddressAttribute::Address(ip) => Some(*ip),
                    _ => None,
                })
            {
                if_addrs.push(format!("{ip}/{}", addr.header.prefix_len));
            }
        }
        result.push(InterfaceStatus {
            name,
            up,
            mac,
            addresses: if_addrs,
        });
    }
    Ok(result)
}

/// Query live IPv4 and IPv6 routes from the Linux kernel.
pub async fn query_routes_async() -> Result<Vec<RouteStatus>, DataplaneError> {
    let handle = connect().await?;
    let links = get_all_links(&handle).await?;
    let ifnames: std::collections::HashMap<u32, String> = links
        .iter()
        .filter_map(|l| link_name(l).map(|n| (l.header.index, n)))
        .collect();
    let mut routes = Vec::new();

    for version in [rtnetlink::IpVersion::V4, rtnetlink::IpVersion::V6] {
        let msgs: Vec<_> = handle
            .route()
            .get(version.clone())
            .execute()
            .try_collect()
            .await
            .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

        for msg in msgs {
            let dst_len = msg.header.destination_prefix_length;
            let mut dst: Option<IpAddr> = None;
            let mut gw: Option<IpAddr> = None;
            let mut oif: Option<u32> = None;
            for attr in &msg.attributes {
                match attr {
                    RouteAttribute::Destination(RouteAddress::Inet(ip)) => dst = Some(IpAddr::V4(*ip)),
                    RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
                        dst = Some(IpAddr::V6(*ip))
                    }
                    RouteAttribute::Gateway(RouteAddress::Inet(ip)) => gw = Some(IpAddr::V4(*ip)),
                    RouteAttribute::Gateway(RouteAddress::Inet6(ip)) => gw = Some(IpAddr::V6(*ip)),
                    RouteAttribute::Oif(idx) => oif = Some(*idx),
                    _ => {}
                }
            }
            let prefix = match dst {
                Some(ip) => format!("{ip}/{dst_len}"),
                None => match version {
                    rtnetlink::IpVersion::V4 => format!("{}/0", Ipv4Addr::UNSPECIFIED),
                    rtnetlink::IpVersion::V6 => format!("{}/0", Ipv6Addr::UNSPECIFIED),
                },
            };
            routes.push(RouteStatus {
                prefix,
                next_hop: gw.map(|g| g.to_string()),
                interface: oif.and_then(|idx| ifnames.get(&idx).cloned()),
            });
        }
    }

    Ok(routes)
}

/// Synchronous wrapper for `reconcile_interfaces_and_routes_async`.
pub fn reconcile_interfaces_and_routes(config: &Config) -> Result<(), DataplaneError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    rt.block_on(reconcile_interfaces_and_routes_async(config))
}

/// Synchronous wrapper for `discover_hardware_macs_async`.
pub fn discover_hardware_macs(config: &mut Config) -> Result<bool, DataplaneError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    rt.block_on(discover_hardware_macs_async(config))
}

/// Synchronous wrapper for `query_interfaces_async`.
pub fn query_interfaces() -> Result<Vec<InterfaceStatus>, DataplaneError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    rt.block_on(query_interfaces_async())
}

/// Synchronous wrapper for `query_routes_async`.
pub fn query_routes() -> Result<Vec<RouteStatus>, DataplaneError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    rt.block_on(query_routes_async())
}

/// Apply a dynamically leased IPv4 address and optional default gateway to `ifname`.
pub async fn apply_dhcp_lease_async(
    ifname: &str,
    ip: Ipv4Addr,
    prefix: u8,
    gateway: Option<Ipv4Addr>,
) -> Result<(), DataplaneError> {
    let handle = connect().await?;
    let links = get_all_links(&handle).await?;
    let link = links
        .iter()
        .find(|l| link_name(l).as_deref() == Some(ifname))
        .ok_or_else(|| DataplaneError::Netlink(format!("interface `{ifname}` not found")))?;
    let idx = link.header.index;

    sync_addresses(&handle, idx, &[format!("{ip}/{prefix}")]).await?;

    if let Some(gw) = gateway {
        handle
            .route()
            .add()
            .v4()
            .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
            .gateway(gw)
            .replace()
            .execute()
            .await
            .map_err(|e| DataplaneError::Netlink(format!("default route via {gw}: {e}")))?;
    }
    Ok(())
}
