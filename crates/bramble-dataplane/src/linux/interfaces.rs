//! `rtnetlink`-based interface naming (`hw-id` / `mac`), addressing, VLANs, and static routes.

use std::collections::{BTreeMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bramble_config::schema::{
    BondHashPolicy, BondingMode, LacpRate, TunnelConfig, TunnelEncap, VlanConfig,
};
use bramble_config::Config;
use futures::TryStreamExt;
use ipnetwork::IpNetwork;
use netlink_packet_route::address::AddressAttribute;
use netlink_packet_route::link::{
    InfoData, InfoGreTun, InfoKind, InfoVti, InfoVxlan, LinkAttribute, LinkFlag, LinkInfo,
    LinkMessage,
};
use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteProtocol};
use netlink_packet_utils::nla::{DefaultNla, Nla};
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
    let is_nonzero_mac = |bytes: &[u8]| bytes.len() == 6 && bytes.iter().any(|&b| b != 0);
    let perm = msg.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::PermAddress(bytes) if is_nonzero_mac(bytes) => Some(format_mac(bytes)),
        _ => None,
    });
    perm.or_else(|| {
        msg.attributes.iter().find_map(|attr| match attr {
            LinkAttribute::Address(bytes) if is_nonzero_mac(bytes) => Some(format_mac(bytes)),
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

fn link_controller(msg: &LinkMessage) -> Option<u32> {
    msg.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::Controller(idx) if *idx != 0 => Some(*idx),
        _ => None,
    })
}

fn link_mtu(msg: &LinkMessage) -> Option<u32> {
    msg.attributes.iter().find_map(|attr| match attr {
        LinkAttribute::Mtu(mtu) => Some(*mtu),
        _ => None,
    })
}

fn is_virtual_link(msg: &LinkMessage, name: &str) -> bool {
    if name == "lo"
        || name.contains('.')
        || name.starts_with("wg")
        || name.starts_with("bond")
        || name.starts_with("br")
        || name.starts_with("ppp")
        || name.starts_with("gre")
        || name.starts_with("erspan")
        || name.starts_with("ip_vti")
        || name.starts_with("tun")
        || name.starts_with("vx")
        || name.starts_with("ifb")
    {
        return true;
    }
    msg.attributes.iter().any(|attr| {
        if let LinkAttribute::LinkInfo(infos) = attr {
            infos.iter().any(|info| matches!(info, LinkInfo::Kind(_)))
        } else {
            false
        }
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

    let before_len = config.interfaces.ethernet.len();
    config.interfaces.ethernet.retain(|_, eth| {
        !(eth.hw_id.as_deref() == Some("00:00:00:00:00:00") && eth.address.is_empty())
    });
    if config.interfaces.ethernet.len() != before_len {
        changed = true;
    }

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
        if is_virtual_link(link, &name) {
            continue;
        }
        if config.interfaces.ethernet.contains_key(&name)
            || config.interfaces.bonding.contains_key(&name)
            || config.interfaces.bridge.contains_key(&name)
        {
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

fn bond_mode_num(mode: BondingMode) -> u8 {
    match mode {
        BondingMode::BalanceRr => 0,
        BondingMode::ActiveBackup => 1,
        BondingMode::BalanceXor => 2,
        BondingMode::Broadcast => 3,
        BondingMode::Ieee8023ad => 4,
        BondingMode::BalanceTlb => 5,
        BondingMode::BalanceAlb => 6,
    }
}

fn bond_hash_num(hp: BondHashPolicy) -> u8 {
    match hp {
        BondHashPolicy::Layer2 => 0,
        BondHashPolicy::Layer3Plus4 => 1,
        BondHashPolicy::Layer2Plus3 => 2,
        BondHashPolicy::Encap2Plus3 => 3,
        BondHashPolicy::Encap3Plus4 => 4,
    }
}

fn write_sysfs_if_diff(path: &str, desired: &str) {
    if let Ok(cur) = std::fs::read_to_string(path)
        && cur.trim() == desired
    {
        return;
    }
    let _ = std::fs::write(path, format!("{desired}\n"));
}

async fn apply_mac_and_mtu(
    handle: &Handle,
    idx: u32,
    ifname: &str,
    link: &LinkMessage,
    mac: Option<&String>,
    mtu: Option<u32>,
) -> Result<(), DataplaneError> {
    if let Some(spoof_mac) = mac
        && link_current_mac(link).as_deref() != Some(spoof_mac.as_str())
    {
        let mac_bytes = parse_mac(spoof_mac)?;
        handle
            .link()
            .set(idx)
            .down()
            .execute()
            .await
            .map_err(|e| DataplaneError::Netlink(format!("down for mac {ifname}: {e}")))?;
        handle
            .link()
            .set(idx)
            .address(mac_bytes)
            .execute()
            .await
            .map_err(|e| DataplaneError::Netlink(format!("set mac {ifname}: {e}")))?;
    }
    if let Some(m) = mtu
        && link_mtu(link) != Some(m)
    {
        handle
            .link()
            .set(idx)
            .mtu(m)
            .execute()
            .await
            .map_err(|e| DataplaneError::Netlink(format!("set mtu {m} on {ifname}: {e}")))?;
    }
    Ok(())
}

async fn reconcile_vifs(
    handle: &Handle,
    parent_name: &str,
    parent_idx: u32,
    vifs: &BTreeMap<u16, VlanConfig>,
) -> Result<(), DataplaneError> {
    // Remove stale VLAN sub-interfaces on this parent that are no longer configured.
    let prefix = format!("{parent_name}.");
    let existing_links = get_all_links(handle).await?;
    for link in &existing_links {
        if let Some(name) = link_name(link)
            && let Some(suffix) = name.strip_prefix(&prefix)
            && let Ok(vid) = suffix.parse::<u16>()
            && !vifs.contains_key(&vid)
        {
            let _ = handle.link().del(link.header.index).execute().await;
        }
    }

    for (vid, vlan) in vifs {
        let vlan_name = format!("{parent_name}.{vid}");
        let latest_links = get_all_links(handle).await?;
        let existing_link = latest_links
            .iter()
            .find(|l| link_name(l).as_deref() == Some(vlan_name.as_str()));

        let vlan_idx = match existing_link {
            Some(existing) => existing.header.index,
            None => {
                handle
                    .link()
                    .add()
                    .vlan(vlan_name.clone(), parent_idx, *vid)
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!("create vlan {vlan_name}: {e}"))
                    })?;
                let after = get_all_links(handle).await?;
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

        if let Some(m) = vlan.mtu {
            handle
                .link()
                .set(vlan_idx)
                .mtu(m)
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("set mtu {m} on {vlan_name}: {e}")))?;
        }

        if vlan.disable {
            handle
                .link()
                .set(vlan_idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {vlan_name}: {e}")))?;
        } else {
            handle
                .link()
                .set(vlan_idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {vlan_name}: {e}")))?;
            sync_addresses(handle, vlan_idx, &vlan.address).await?;
        }
    }
    Ok(())
}

/// Reconcile ethernet, bonding, bridge, VLAN (`vif`) links, addresses, and static
/// routes against the Linux kernel via `rtnetlink`.
pub async fn reconcile_interfaces_and_routes_async(config: &Config) -> Result<(), DataplaneError> {
    let handle = connect().await?;

    // Enable IPv4/IPv6 forwarding, loose RPF (for ECMP/PBR/multi-WAN/VTI), and conntrack accounting.
    let _ = std::fs::write("/proc/sys/net/ipv4/ip_forward", b"1\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", b"2\n");
    let _ = std::fs::write("/proc/sys/net/ipv4/conf/default/rp_filter", b"2\n");
    let _ = std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", b"1\n");
    let _ = std::fs::write("/proc/sys/net/netfilter/nf_conntrack_acct", b"1\n");
    let _ = std::fs::write("/proc/sys/net/bridge/bridge-nf-call-iptables", b"0\n");
    let _ = std::fs::write("/proc/sys/net/bridge/bridge-nf-call-ip6tables", b"0\n");

    let bond_members: HashSet<&str> = config
        .interfaces
        .bonding
        .values()
        .flat_map(|b| b.member.iter().map(String::as_str))
        .collect();

    // 1. Reconcile physical ethernet interfaces and their VLAN sub-interfaces.
    for (target_name, eth) in &config.interfaces.ethernet {
        let links = get_all_links(&handle).await?;

        let matched = if let Some(hw_id) = &eth.hw_id {
            links
                .iter()
                .find(|l| {
                    let lname = link_name(l).unwrap_or_default();
                    !is_virtual_link(l, &lname)
                        && link_perm_mac(l).as_deref() == Some(hw_id.as_str())
                })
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

        apply_mac_and_mtu(
            &handle,
            idx,
            target_name,
            link,
            eth.mac.as_ref(),
            eth.mtu,
        )
        .await?;

        if eth.disable {
            handle
                .link()
                .set(idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {target_name}: {e}")))?;
        } else if !bond_members.contains(target_name.as_str()) {
            handle
                .link()
                .set(idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {target_name}: {e}")))?;
            sync_addresses(&handle, idx, &eth.address).await?;
        }

        reconcile_vifs(&handle, target_name, idx, &eth.vif).await?;
    }

    // 2. Reconcile bonding (LACP / 802.3ad & link aggregation) interfaces.
    for (bond_name, bond) in &config.interfaces.bonding {
        let links = get_all_links(&handle).await?;
        let miimon = bond.miimon.unwrap_or(100);
        let hash_policy = bond.hash_policy.unwrap_or(BondHashPolicy::Layer2Plus3);

        let bond_idx = match links
            .iter()
            .find(|l| link_name(l).as_deref() == Some(bond_name.as_str()))
        {
            Some(existing) => existing.header.index,
            None => {
                handle
                    .link()
                    .add()
                    .bond(bond_name.clone())
                    .mode(bond_mode_num(bond.mode))
                    .miimon(miimon)
                    .xmit_hash_policy(bond_hash_num(hash_policy))
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!("create bond {bond_name}: {e}"))
                    })?;
                let after = get_all_links(&handle).await?;
                after
                    .iter()
                    .find(|l| link_name(l).as_deref() == Some(bond_name.as_str()))
                    .ok_or_else(|| {
                        DataplaneError::Netlink(format!("bond {bond_name} missing after add"))
                    })?
                    .header
                    .index
            }
        };

        // Sync bonding sysfs parameters (e.g. lacp_rate, xmit_hash_policy, miimon).
        let sys_bond = format!("/sys/class/net/{bond_name}/bonding");
        write_sysfs_if_diff(&format!("{sys_bond}/miimon"), &miimon.to_string());
        write_sysfs_if_diff(&format!("{sys_bond}/xmit_hash_policy"), hash_policy.as_str());
        if let Some(rate) = bond.lacp_rate {
            let rate_str = match rate {
                LacpRate::Slow => "slow",
                LacpRate::Fast => "fast",
            };
            write_sysfs_if_diff(&format!("{sys_bond}/lacp_rate"), rate_str);
        }

        // Detach any current slaves no longer in `bond.member`.
        let links = get_all_links(&handle).await?;
        let desired_members: HashSet<&str> = bond.member.iter().map(String::as_str).collect();
        for link in &links {
            if link_controller(link) == Some(bond_idx)
                && let Some(slave_name) = link_name(link)
                && !desired_members.contains(slave_name.as_str())
            {
                let _ = handle
                    .link()
                    .set(link.header.index)
                    .nocontroller()
                    .execute()
                    .await;
            }
        }

        // Enslave configured members (must be down before enslaving on Linux).
        for member_name in &bond.member {
            let Some(member_link) = links
                .iter()
                .find(|l| link_name(l).as_deref() == Some(member_name.as_str()))
            else {
                return Err(DataplaneError::Netlink(format!(
                    "bonding `{bond_name}` member `{member_name}` not found in kernel"
                )));
            };
            let m_idx = member_link.header.index;
            if link_controller(member_link) != Some(bond_idx) {
                handle
                    .link()
                    .set(m_idx)
                    .down()
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!("down slave {member_name}: {e}"))
                    })?;
                handle
                    .link()
                    .set(m_idx)
                    .controller(bond_idx)
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!(
                            "enslave {member_name} -> {bond_name}: {e}"
                        ))
                    })?;
            }
        }

        let links = get_all_links(&handle).await?;
        if let Some(bond_link) = links.iter().find(|l| l.header.index == bond_idx) {
            apply_mac_and_mtu(
                &handle,
                bond_idx,
                bond_name,
                bond_link,
                bond.mac.as_ref(),
                bond.mtu,
            )
            .await?;
        }

        if bond.disable {
            handle
                .link()
                .set(bond_idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {bond_name}: {e}")))?;
        } else {
            handle
                .link()
                .set(bond_idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {bond_name}: {e}")))?;
            sync_addresses(&handle, bond_idx, &bond.address).await?;
        }

        reconcile_vifs(&handle, bond_name, bond_idx, &bond.vif).await?;
    }

    // 3. Reconcile Layer-2 bridge interfaces.
    for (br_name, br) in &config.interfaces.bridge {
        let links = get_all_links(&handle).await?;
        let br_idx = match links
            .iter()
            .find(|l| link_name(l).as_deref() == Some(br_name.as_str()))
        {
            Some(existing) => existing.header.index,
            None => {
                handle
                    .link()
                    .add()
                    .bridge(br_name.clone())
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!("create bridge {br_name}: {e}"))
                    })?;
                let after = get_all_links(&handle).await?;
                after
                    .iter()
                    .find(|l| link_name(l).as_deref() == Some(br_name.as_str()))
                    .ok_or_else(|| {
                        DataplaneError::Netlink(format!("bridge {br_name} missing after add"))
                    })?
                    .header
                    .index
            }
        };

        write_sysfs_if_diff(
            &format!("/sys/class/net/{br_name}/bridge/stp_state"),
            if br.stp { "1" } else { "0" },
        );

        let links = get_all_links(&handle).await?;
        let desired_members: HashSet<&str> = br.member.iter().map(String::as_str).collect();
        for link in &links {
            if link_controller(link) == Some(br_idx)
                && let Some(port_name) = link_name(link)
                && !desired_members.contains(port_name.as_str())
            {
                let _ = handle
                    .link()
                    .set(link.header.index)
                    .nocontroller()
                    .execute()
                    .await;
            }
        }

        for member_name in &br.member {
            let Some(member_link) = links
                .iter()
                .find(|l| link_name(l).as_deref() == Some(member_name.as_str()))
            else {
                return Err(DataplaneError::Netlink(format!(
                    "bridge `{br_name}` member `{member_name}` not found in kernel"
                )));
            };
            let m_idx = member_link.header.index;
            if link_controller(member_link) != Some(br_idx) {
                handle
                    .link()
                    .set(m_idx)
                    .controller(br_idx)
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!(
                            "attach {member_name} -> {br_name}: {e}"
                        ))
                    })?;
            }
            let _ = handle.link().set(m_idx).up().execute().await;
        }

        let links = get_all_links(&handle).await?;
        if let Some(br_link) = links.iter().find(|l| l.header.index == br_idx) {
            apply_mac_and_mtu(&handle, br_idx, br_name, br_link, br.mac.as_ref(), br.mtu).await?;
        }

        if br.disable {
            handle
                .link()
                .set(br_idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {br_name}: {e}")))?;
        } else {
            handle
                .link()
                .set(br_idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {br_name}: {e}")))?;
            sync_addresses(&handle, br_idx, &br.address).await?;
        }
    }

    // 3b. Reconcile WireGuard interfaces (delete stale wg links, create/configure configured ones).
    let links = get_all_links(&handle).await?;
    for link in &links {
        let is_wg = link.attributes.iter().any(|attr| {
            matches!(attr, LinkAttribute::LinkInfo(infos) if infos.iter().any(|i| matches!(i, LinkInfo::Kind(InfoKind::Wireguard))))
        });
        if is_wg
            && let Some(name) = link_name(link)
            && !config.interfaces.wireguard.contains_key(&name)
        {
            let _ = handle.link().del(link.header.index).execute().await;
        }
    }
    for (wg_name, wg) in &config.interfaces.wireguard {
        let links = get_all_links(&handle).await?;
        let wg_idx = match links
            .iter()
            .find(|l| link_name(l).as_deref() == Some(wg_name.as_str()))
        {
            Some(existing) => existing.header.index,
            None => {
                handle
                    .link()
                    .add()
                    .wireguard(wg_name.clone())
                    .execute()
                    .await
                    .map_err(|e| {
                        DataplaneError::Netlink(format!("create wireguard {wg_name}: {e}"))
                    })?;
                let after = get_all_links(&handle).await?;
                after
                    .iter()
                    .find(|l| link_name(l).as_deref() == Some(wg_name.as_str()))
                    .ok_or_else(|| {
                        DataplaneError::Netlink(format!("wireguard {wg_name} missing after add"))
                    })?
                    .header
                    .index
            }
        };

        let links = get_all_links(&handle).await?;
        if let Some(wg_link) = links.iter().find(|l| l.header.index == wg_idx) {
            let mtu = Some(wg.mtu.unwrap_or(1420));
            apply_mac_and_mtu(&handle, wg_idx, wg_name, wg_link, None, mtu).await?;
        }

        if wg.disable {
            handle
                .link()
                .set(wg_idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {wg_name}: {e}")))?;
        } else {
            handle
                .link()
                .set(wg_idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {wg_name}: {e}")))?;
            sync_addresses(&handle, wg_idx, &wg.address).await?;
        }
    }

    // 3c. Reconcile overlay tunnel interfaces (GRE, VTI, VXLAN).
    reconcile_tunnel_interfaces(&handle, config).await?;

    // 4. Withdraw stale Bramble-managed static/ECMP routes, then reconcile static routes & ECMP.
    withdraw_stale_static_and_ecmp_routes(&handle, config).await?;
    for (prefix_str, route_cfg) in &config.routing.r#static {
        apply_static_route(&handle, prefix_str, route_cfg, None).await?;
    }
    for (&table_id, tbl) in &config.routing.table {
        for (prefix_str, route_cfg) in &tbl.route {
            apply_static_route(&handle, prefix_str, route_cfg, Some(table_id)).await?;
        }
    }

    // 5. Reconcile ECMP weighted multipath default route if enabled.
    if config.routing.ecmp.enable && !config.routing.ecmp.nexthop.is_empty() {
        apply_ecmp_default_route(&handle, config).await?;
    }

    Ok(())
}

async fn withdraw_stale_static_and_ecmp_routes(
    handle: &Handle,
    config: &Config,
) -> Result<(), DataplaneError> {
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteProtocol};
    use std::collections::HashSet;

    // Build expected `(table_id, normalized_prefix_str, priority_opt)` set.
    let mut desired: HashSet<(u32, IpNetwork, Option<u32>)> = HashSet::new();
    for (prefix_str, route_cfg) in &config.routing.r#static {
        if route_cfg.next_hop.is_some()
            && let Ok(net) = prefix_str.parse::<IpNetwork>()
        {
            desired.insert((254, net, route_cfg.distance.map(u32::from)));
        }
    }
    for (&table_id, tbl) in &config.routing.table {
        for (prefix_str, route_cfg) in &tbl.route {
            if route_cfg.next_hop.is_some()
                && let Ok(net) = prefix_str.parse::<IpNetwork>()
            {
                desired.insert((table_id, net, route_cfg.distance.map(u32::from)));
            }
        }
    }
    let ecmp_active = config.routing.ecmp.enable && !config.routing.ecmp.nexthop.is_empty();

    for version in [rtnetlink::IpVersion::V4, rtnetlink::IpVersion::V6] {
        let msgs: Vec<_> = handle
            .route()
            .get(version.clone())
            .execute()
            .try_collect()
            .await
            .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

        for msg in msgs {
            if msg.header.protocol != RouteProtocol::Static {
                continue;
            }
            let dst_len = msg.header.destination_prefix_length;
            let mut table_id = u32::from(msg.header.table);
            let mut dst: Option<IpAddr> = None;
            let mut priority: Option<u32> = None;
            let mut has_multipath = false;
            for attr in &msg.attributes {
                match attr {
                    RouteAttribute::Table(t) => table_id = *t,
                    RouteAttribute::Destination(RouteAddress::Inet(ip)) => dst = Some(IpAddr::V4(*ip)),
                    RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
                        dst = Some(IpAddr::V6(*ip))
                    }
                    RouteAttribute::Priority(p) => priority = Some(*p),
                    RouteAttribute::MultiPath(_) => has_multipath = true,
                    _ => {}
                }
            }
            let msg_prefix_str = match dst {
                Some(ip) => format!("{ip}/{dst_len}"),
                None => match version {
                    rtnetlink::IpVersion::V4 => format!("{}/0", Ipv4Addr::UNSPECIFIED),
                    rtnetlink::IpVersion::V6 => format!("{}/0", Ipv6Addr::UNSPECIFIED),
                },
            };
            let Ok(msg_prefix) = msg_prefix_str.parse::<IpNetwork>() else {
                continue;
            };

            let keep_ecmp = ecmp_active
                && table_id == 254
                && msg_prefix == IpNetwork::V4("0.0.0.0/0".parse().expect("valid default"))
                && has_multipath;
            let keep_static = desired.contains(&(table_id, msg_prefix, priority));
            if !keep_ecmp && !keep_static {
                let _ = handle.route().del(msg).execute().await;
            }
        }
    }
    Ok(())
}

async fn apply_ecmp_default_route(
    handle: &Handle,
    config: &Config,
) -> Result<(), DataplaneError> {
    use netlink_packet_route::route::{RouteAddress, RouteAttribute, RouteNextHop};

    let links = get_all_links(handle).await?;
    let mut hops = Vec::new();
    for (nh_str, nh_cfg) in &config.routing.ecmp.nexthop {
        if nh_cfg.disable {
            continue;
        }
        let Ok(IpAddr::V4(gw)) = nh_str.parse::<IpAddr>() else {
            continue;
        };
        let ifindex = nh_cfg
            .interface
            .as_deref()
            .and_then(|name| {
                links
                    .iter()
                    .find(|l| link_name(l).as_deref() == Some(name))
                    .map(|l| l.header.index)
            })
            .unwrap_or(0);
        let mut hop = RouteNextHop::default();
        hop.hops = nh_cfg.weight.saturating_sub(1);
        hop.interface_index = ifindex;
        hop.attributes = vec![RouteAttribute::Gateway(RouteAddress::Inet(gw))];
        hops.push(hop);
    }
    if hops.is_empty() {
        return Ok(());
    }
    let mut req = handle
        .route()
        .add()
        .v4()
        .destination_prefix(std::net::Ipv4Addr::UNSPECIFIED, 0)
        .replace();
    req.message_mut().header.protocol = netlink_packet_route::route::RouteProtocol::Static;
    req.message_mut()
        .attributes
        .push(RouteAttribute::MultiPath(hops));
    req.execute()
        .await
        .map_err(|e| DataplaneError::Netlink(format!("ecmp default route: {e}")))?;
    Ok(())
}

async fn apply_static_route(
    handle: &Handle,
    prefix_str: &str,
    route_cfg: &bramble_config::schema::StaticRouteConfig,
    table_id: Option<u32>,
) -> Result<(), DataplaneError> {
    let Some(nh_str) = &route_cfg.next_hop else {
        return Ok(());
    };
    let prefix: IpNetwork = prefix_str
        .parse()
        .map_err(|e| DataplaneError::Netlink(format!("invalid prefix {prefix_str}: {e}")))?;
    let nh: IpAddr = nh_str
        .parse()
        .map_err(|e| DataplaneError::Netlink(format!("invalid next-hop {nh_str}: {e}")))?;

    match (prefix, nh) {
        (IpNetwork::V4(net), IpAddr::V4(gw)) => {
            let mut req = handle
                .route()
                .add()
                .v4()
                .destination_prefix(net.ip(), net.prefix())
                .gateway(gw)
                .replace();
            req.message_mut().header.protocol = netlink_packet_route::route::RouteProtocol::Static;
            if let Some(tid) = table_id {
                req = req.table_id(tid);
            }
            if let Some(dist) = route_cfg.distance {
                req.message_mut()
                    .attributes
                    .push(netlink_packet_route::route::RouteAttribute::Priority(u32::from(dist)));
            }
            req.execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("route {prefix_str}: {e}")))?;
        }
        (IpNetwork::V6(net), IpAddr::V6(gw)) => {
            let mut req = handle
                .route()
                .add()
                .v6()
                .destination_prefix(net.ip(), net.prefix())
                .gateway(gw)
                .replace();
            req.message_mut().header.protocol = netlink_packet_route::route::RouteProtocol::Static;
            if let Some(tid) = table_id {
                req = req.table_id(tid);
            }
            if let Some(dist) = route_cfg.distance {
                req.message_mut()
                    .attributes
                    .push(netlink_packet_route::route::RouteAttribute::Priority(u32::from(dist)));
            }
            req.execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("route {prefix_str}: {e}")))?;
        }
        _ => {
            return Err(DataplaneError::Netlink(format!(
                "address family mismatch between `{prefix_str}` and `{nh_str}`"
            )));
        }
    }
    Ok(())
}

async fn sync_addresses(
    handle: &Handle,
    ifindex: u32,
    desired: &[String],
) -> Result<(), DataplaneError> {
    let has_dhcp = desired.iter().any(|s| s == "dhcp");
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

    // Remove stale addresses (preserve dynamic DHCPv4 leases when `dhcp` is configured).
    for (net, msg) in &existing_nets {
        if has_dhcp && net.is_ipv4() {
            continue;
        }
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
            let source = match u8::from(msg.header.protocol) {
                2 => "kernel",
                3 => "boot",
                4 => "static",
                9 => "ra",
                16 => "dhcp",
                186 => "bgp",
                188 => "ospf",
                189 => "rip",
                0 => "unspec",
                _ => "other",
            }
            .to_owned();
            routes.push(RouteStatus {
                prefix,
                next_hop: gw.map(|g| g.to_string()),
                interface: oif.and_then(|idx| ifnames.get(&idx).cloned()),
                source,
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

/// Install (or replace) a route learned by a dynamic routing protocol, tagged with its kernel
/// protocol id (`RTPROT_BGP` = 186, `RTPROT_OSPF` = 188, `RTPROT_RIP` = 189) so `query_routes_async`
/// reports its true source.
pub async fn install_dynamic_route_async(
    prefix_str: &str,
    gateway: IpAddr,
    rt_proto: u8,
) -> Result<(), DataplaneError> {
    install_dynamic_route_on_iface_async(prefix_str, gateway, rt_proto, None).await
}

pub async fn install_dynamic_route_on_iface_async(
    prefix_str: &str,
    gateway: IpAddr,
    rt_proto: u8,
    oif_index: Option<u32>,
) -> Result<(), DataplaneError> {
    let handle = connect().await?;
    let prefix: IpNetwork = prefix_str
        .parse()
        .map_err(|e| DataplaneError::Netlink(format!("invalid prefix {prefix_str}: {e}")))?;

    match (prefix, gateway) {
        (IpNetwork::V4(net), IpAddr::V4(gw)) => {
            let mut req = handle
                .route()
                .add()
                .v4()
                .destination_prefix(net.ip(), net.prefix())
                .gateway(gw)
                .replace();
            if let Some(idx) = oif_index {
                req = req.output_interface(idx);
            }
            req.message_mut().header.protocol = RouteProtocol::from(rt_proto);
            req.execute().await.map_err(|e| {
                DataplaneError::Netlink(format!("dynamic route {prefix_str} via {gw}: {e}"))
            })?;
        }
        (IpNetwork::V6(net), IpAddr::V6(gw)) => {
            let mut req = handle
                .route()
                .add()
                .v6()
                .destination_prefix(net.ip(), net.prefix())
                .gateway(gw)
                .replace();
            if let Some(idx) = oif_index {
                req = req.output_interface(idx);
            }
            req.message_mut().header.protocol = RouteProtocol::from(rt_proto);
            req.execute().await.map_err(|e| {
                DataplaneError::Netlink(format!("dynamic route {prefix_str} via {gw}: {e}"))
            })?;
        }
        (IpNetwork::V4(net), IpAddr::V6(gw)) => {
            // RFC 8950 / BGP Unnumbered: IPv4 prefix routed via an IPv6 next-hop using Linux
            // `RTA_VIA` (NLA type 18: 2-byte AF_INET6 followed by 16-byte IPv6 address).
            let mut req = handle
                .route()
                .add()
                .v4()
                .destination_prefix(net.ip(), net.prefix())
                .replace();
            if let Some(idx) = oif_index {
                req = req.output_interface(idx);
            }
            let mut via = Vec::with_capacity(18);
            via.extend_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
            via.extend_from_slice(&gw.octets());
            req.message_mut()
                .attributes
                .push(RouteAttribute::Other(DefaultNla::new(18, via)));
            req.message_mut().header.protocol = RouteProtocol::from(rt_proto);
            req.execute().await.map_err(|e| {
                DataplaneError::Netlink(format!("dynamic route {prefix_str} via inet6 {gw}: {e}"))
            })?;
        }
        _ => {
            return Err(DataplaneError::Netlink(format!(
                "address family mismatch between `{prefix_str}` and gateway `{gateway}`"
            )));
        }
    }
    Ok(())
}

/// Withdraw a previously installed dynamic route exactly matching `prefix`/`gateway`/`rt_proto`.
pub async fn withdraw_dynamic_route_async(
    prefix_str: &str,
    gateway: IpAddr,
    rt_proto: u8,
) -> Result<(), DataplaneError> {
    let handle = connect().await?;
    let prefix: IpNetwork = prefix_str
        .parse()
        .map_err(|e| DataplaneError::Netlink(format!("invalid prefix {prefix_str}: {e}")))?;
    let version = if prefix.is_ipv4() {
        rtnetlink::IpVersion::V4
    } else {
        rtnetlink::IpVersion::V6
    };

    let msgs: Vec<_> = handle
        .route()
        .get(version.clone())
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

    for msg in msgs {
        if u8::from(msg.header.protocol) != rt_proto {
            continue;
        }
        let dst_len = msg.header.destination_prefix_length;
        let mut dst: Option<IpAddr> = None;
        let mut gw: Option<IpAddr> = None;
        for attr in &msg.attributes {
            match attr {
                RouteAttribute::Destination(RouteAddress::Inet(ip)) => dst = Some(IpAddr::V4(*ip)),
                RouteAttribute::Destination(RouteAddress::Inet6(ip)) => {
                    dst = Some(IpAddr::V6(*ip))
                }
                RouteAttribute::Gateway(RouteAddress::Inet(ip)) => gw = Some(IpAddr::V4(*ip)),
                RouteAttribute::Gateway(RouteAddress::Inet6(ip)) => gw = Some(IpAddr::V6(*ip)),
                other if other.kind() == 18 && other.value_len() == 18 => {
                    let mut raw = [0u8; 18];
                    other.emit_value(&mut raw);
                    let fam = u16::from_ne_bytes([raw[0], raw[1]]);
                    if fam == libc::AF_INET6 as u16 {
                        let mut octs = [0u8; 16];
                        octs.copy_from_slice(&raw[2..18]);
                        gw = Some(IpAddr::V6(Ipv6Addr::from(octs)));
                    }
                }
                _ => {}
            }
        }
        let msg_prefix_str = match dst {
            Some(ip) => format!("{ip}/{dst_len}"),
            None => match version {
                rtnetlink::IpVersion::V4 => format!("{}/0", Ipv4Addr::UNSPECIFIED),
                rtnetlink::IpVersion::V6 => format!("{}/0", Ipv6Addr::UNSPECIFIED),
            },
        };
        let Ok(msg_prefix) = msg_prefix_str.parse::<IpNetwork>() else {
            continue;
        };
        if msg_prefix == prefix && gw == Some(gateway) {
            handle
                .route()
                .del(msg)
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("withdraw route {prefix_str}: {e}")))?;
        }
    }
    Ok(())
}

// Kernel `<linux/if_tunnel.h>` IFLA_GRE_* / IFLA_VTI_* NLA attribute types.
const IFLA_GRE_IFLAGS: u16 = 2;
const IFLA_GRE_OFLAGS: u16 = 3;
const IFLA_GRE_IKEY: u16 = 4;
const IFLA_GRE_OKEY: u16 = 5;
const IFLA_GRE_LOCAL: u16 = 6;
const IFLA_GRE_REMOTE: u16 = 7;
const IFLA_GRE_TTL: u16 = 8;
const GRE_KEY_FLAG: u16 = 0x2000;

const IFLA_VTI_IKEY: u16 = 2;
const IFLA_VTI_OKEY: u16 = 3;
const IFLA_VTI_LOCAL: u16 = 4;
const IFLA_VTI_REMOTE: u16 = 5;

fn parse_tunnel_ipv4(name: &str, field: &str, raw: &str) -> Result<Ipv4Addr, DataplaneError> {
    raw.parse::<Ipv4Addr>()
        .map_err(|_| DataplaneError::Netlink(format!("tunnel {name} invalid {field} `{raw}`")))
}

fn build_tunnel_link_info(
    name: &str,
    tun: &TunnelConfig,
) -> Result<(InfoKind, InfoData), DataplaneError> {
    match tun.encapsulation {
        TunnelEncap::Gre => {
            let mut nlas = Vec::new();
            if let Some(k) = tun.key {
                let flag_bytes = GRE_KEY_FLAG.to_be_bytes().to_vec();
                nlas.push(InfoGreTun::Other(DefaultNla::new(
                    IFLA_GRE_IFLAGS,
                    flag_bytes.clone(),
                )));
                nlas.push(InfoGreTun::Other(DefaultNla::new(
                    IFLA_GRE_OFLAGS,
                    flag_bytes,
                )));
                let bytes = k.to_be_bytes().to_vec();
                nlas.push(InfoGreTun::Other(DefaultNla::new(IFLA_GRE_IKEY, bytes.clone())));
                nlas.push(InfoGreTun::Other(DefaultNla::new(IFLA_GRE_OKEY, bytes)));
            }
            if let Some(lip) = &tun.local_ip {
                let ip = parse_tunnel_ipv4(name, "local-ip", lip)?;
                nlas.push(InfoGreTun::Other(DefaultNla::new(
                    IFLA_GRE_LOCAL,
                    ip.octets().to_vec(),
                )));
            }
            if let Some(rip) = &tun.remote_ip {
                let ip = parse_tunnel_ipv4(name, "remote-ip", rip)?;
                nlas.push(InfoGreTun::Other(DefaultNla::new(
                    IFLA_GRE_REMOTE,
                    ip.octets().to_vec(),
                )));
            }
            if let Some(ttl) = tun.ttl {
                nlas.push(InfoGreTun::Other(DefaultNla::new(IFLA_GRE_TTL, vec![ttl])));
            }
            Ok((InfoKind::GreTun, InfoData::GreTun(nlas)))
        }
        TunnelEncap::Vti => {
            let mut nlas = Vec::new();
            if let Some(k) = tun.key {
                let bytes = k.to_be_bytes().to_vec();
                nlas.push(InfoVti::Other(DefaultNla::new(IFLA_VTI_IKEY, bytes.clone())));
                nlas.push(InfoVti::Other(DefaultNla::new(IFLA_VTI_OKEY, bytes)));
            }
            if let Some(lip) = &tun.local_ip {
                let ip = parse_tunnel_ipv4(name, "local-ip", lip)?;
                nlas.push(InfoVti::Other(DefaultNla::new(
                    IFLA_VTI_LOCAL,
                    ip.octets().to_vec(),
                )));
            }
            if let Some(rip) = &tun.remote_ip {
                let ip = parse_tunnel_ipv4(name, "remote-ip", rip)?;
                nlas.push(InfoVti::Other(DefaultNla::new(
                    IFLA_VTI_REMOTE,
                    ip.octets().to_vec(),
                )));
            }
            Ok((InfoKind::Vti, InfoData::Vti(nlas)))
        }
        TunnelEncap::Vxlan => {
            let mut nlas = vec![InfoVxlan::Id(tun.vni.unwrap_or(0))];
            if let Some(lip) = &tun.local_ip {
                let ip = parse_tunnel_ipv4(name, "local-ip", lip)?;
                nlas.push(InfoVxlan::Local(ip.octets().to_vec()));
            }
            if let Some(rip) = &tun.remote_ip {
                let ip = parse_tunnel_ipv4(name, "remote-ip", rip)?;
                nlas.push(InfoVxlan::Group(ip.octets().to_vec()));
            }
            if let Some(ttl) = tun.ttl {
                nlas.push(InfoVxlan::Ttl(ttl));
            }
            nlas.push(InfoVxlan::Port(tun.port.unwrap_or(4789)));
            Ok((InfoKind::Vxlan, InfoData::Vxlan(nlas)))
        }
    }
}

async fn reconcile_tunnel_interfaces(
    handle: &Handle,
    config: &Config,
) -> Result<(), DataplaneError> {
    let links = get_all_links(handle).await?;
    for link in &links {
        let is_tunnel = link.attributes.iter().any(|attr| {
            matches!(
                attr,
                LinkAttribute::LinkInfo(infos)
                    if infos.iter().any(|i| matches!(
                        i,
                        LinkInfo::Kind(InfoKind::GreTun | InfoKind::Vti | InfoKind::Vxlan)
                    ))
            )
        });
        if is_tunnel
            && let Some(name) = link_name(link)
            && !config.interfaces.tunnel.contains_key(&name)
        {
            let _ = handle.link().del(link.header.index).execute().await;
        }
    }

    for (tun_name, tun) in &config.interfaces.tunnel {
        let (expected_kind, info_data) = build_tunnel_link_info(tun_name, tun)?;
        let links = get_all_links(handle).await?;
        let existing_idx = match links
            .iter()
            .find(|l| link_name(l).as_deref() == Some(tun_name.as_str()))
        {
            Some(existing) => {
                let same_kind = existing.attributes.iter().any(|attr| {
                    matches!(
                        attr,
                        LinkAttribute::LinkInfo(infos)
                            if infos.iter().any(|i| matches!(i, LinkInfo::Kind(k) if *k == expected_kind))
                    )
                });
                if same_kind {
                    Some(existing.header.index)
                } else {
                    let _ = handle.link().del(existing.header.index).execute().await;
                    None
                }
            }
            None => None,
        };

        let tun_idx = match existing_idx {
            Some(idx) => idx,
            None => {
                let mut req = handle.link().add().name(tun_name.clone());
                req.message_mut().attributes.push(LinkAttribute::LinkInfo(vec![
                    LinkInfo::Kind(expected_kind),
                    LinkInfo::Data(info_data),
                ]));
                req.execute().await.map_err(|e| {
                    DataplaneError::Netlink(format!("create tunnel {tun_name}: {e}"))
                })?;
                let after = get_all_links(handle).await?;
                after
                    .iter()
                    .find(|l| link_name(l).as_deref() == Some(tun_name.as_str()))
                    .ok_or_else(|| {
                        DataplaneError::Netlink(format!("tunnel {tun_name} missing after add"))
                    })?
                    .header
                    .index
            }
        };

        let links = get_all_links(handle).await?;
        if let Some(tun_link) = links.iter().find(|l| l.header.index == tun_idx)
            && tun.mtu.is_some()
        {
            apply_mac_and_mtu(handle, tun_idx, tun_name, tun_link, None, tun.mtu).await?;
        }

        if tun.disable {
            handle
                .link()
                .set(tun_idx)
                .down()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("down {tun_name}: {e}")))?;
        } else {
            if tun.encapsulation == TunnelEncap::Vti {
                let _ = std::fs::write(
                    format!("/proc/sys/net/ipv4/conf/{tun_name}/disable_policy"),
                    b"1\n",
                );
                let _ = std::fs::write(
                    format!("/proc/sys/net/ipv4/conf/{tun_name}/rp_filter"),
                    b"0\n",
                );
            }
            handle
                .link()
                .set(tun_idx)
                .up()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("up {tun_name}: {e}")))?;
            sync_addresses(handle, tun_idx, &tun.address).await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_tunnel_link_info_covers_gre_vti_vxlan() {
        let gre = TunnelConfig {
            encapsulation: TunnelEncap::Gre,
            local_ip: Some("192.0.2.1".into()),
            remote_ip: Some("198.51.100.1".into()),
            key: Some(42),
            ttl: Some(64),
            ..Default::default()
        };
        let (kind, data) = build_tunnel_link_info("tun0", &gre).unwrap();
        assert_eq!(kind, InfoKind::GreTun);
        // IFLAGS + OFLAGS + IKEY + OKEY + LOCAL + REMOTE + TTL = 7 NLAs
        assert!(matches!(data, InfoData::GreTun(nlas) if nlas.len() == 7));

        let vti = TunnelConfig {
            encapsulation: TunnelEncap::Vti,
            local_ip: Some("192.0.2.1".into()),
            remote_ip: Some("198.51.100.1".into()),
            key: Some(100),
            ..Default::default()
        };
        let (kind, data) = build_tunnel_link_info("vti0", &vti).unwrap();
        assert_eq!(kind, InfoKind::Vti);
        assert!(matches!(data, InfoData::Vti(nlas) if nlas.len() == 4));

        let vxlan = TunnelConfig {
            encapsulation: TunnelEncap::Vxlan,
            local_ip: Some("192.0.2.1".into()),
            remote_ip: Some("198.51.100.1".into()),
            vni: Some(1000),
            port: Some(4789),
            ttl: Some(64),
            ..Default::default()
        };
        let (kind, data) = build_tunnel_link_info("vxlan0", &vxlan).unwrap();
        assert_eq!(kind, InfoKind::Vxlan);
        assert!(matches!(data, InfoData::Vxlan(nlas) if nlas.len() == 5));
    }
}
