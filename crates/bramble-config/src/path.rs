//! Path-based `set` / `delete` engine and tab-completion / contextual help tree.

use std::collections::BTreeMap;

use crate::schema::{
    AcmeChallengeType, AcmeDnsProvider, BondHashPolicy, BondingConfig, BondingMode, BridgeConfig,
    Config, ConfigError, DestNatRule, DhcpNetworkConfig, DhcpStaticMapping, EthernetConfig,
    FirewallAction, FirewallRule, LacpRate, NetwatchMode, PolicyConfig, PolicyRouteRule, PppoeAuto,
    PppoeConfig, SourceNatRule, StaticRouteConfig, TunnelConfig, TunnelEncap, VlanConfig,
    WireGuardConfig, WireGuardPeerConfig, ZoneConfig, hash_password, normalize_mac, validate_cidr,
    validate_interface_address, validate_ip,
};

/// A single completion or contextual-help entry at a configuration path level.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathOption {
    pub name: String,
    pub description: &'static str,
}

impl PathOption {
    fn new(name: impl Into<String>, description: &'static str) -> Self {
        Self {
            name: name.into(),
            description,
        }
    }
}

fn need<'a>(path: &'a [String], idx: usize, ctx: &str) -> Result<&'a str, ConfigError> {
    path.get(idx)
        .map(String::as_str)
        .ok_or_else(|| ConfigError::MissingValue(ctx.to_owned()))
}

fn parse_port_u16(field: &str, val: &str) -> Result<u16, ConfigError> {
    val.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
        field: field.into(),
        value: val.into(),
        reason: "expected port number (0-65535)".into(),
    })
}

fn parse_u32(field: &str, val: &str) -> Result<u32, ConfigError> {
    val.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
        field: field.into(),
        value: val.into(),
        reason: "expected positive integer".into(),
    })
}

fn parse_action(val: &str) -> Result<FirewallAction, ConfigError> {
    match val {
        "accept" => Ok(FirewallAction::Accept),
        "drop" => Ok(FirewallAction::Drop),
        "reject" => Ok(FirewallAction::Reject),
        _ => Err(ConfigError::InvalidValue {
            field: "action".into(),
            value: val.into(),
            reason: "expected accept, drop, or reject".into(),
        }),
    }
}

fn push_unique(vec: &mut Vec<String>, val: &str) {
    if !vec.iter().any(|existing| existing == val) {
        vec.push(val.to_owned());
    }
}

fn remove_item(vec: &mut Vec<String>, val: &str) {
    vec.retain(|existing| existing != val);
}

/// Apply a hierarchical `set` path to `config`.
pub fn apply_set(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    let top = need(path, 0, "top-level section")?;
    match top {
        "system" => set_system(config, &path[1..]),
        "interfaces" => set_interfaces(config, &path[1..]),
        "firewall" => set_firewall(config, &path[1..]),
        "nat" => set_nat(config, &path[1..]),
        "routing" => set_routing(config, &path[1..]),
        "service" => set_service(config, &path[1..]),
        "vpn" => set_vpn(config, &path[1..]),
        other => Err(ConfigError::InvalidPath(other.to_owned())),
    }
}

/// Apply a hierarchical `delete` path to `config`.
pub fn apply_delete(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    let top = need(path, 0, "top-level section")?;
    match top {
        "system" => delete_system(config, &path[1..]),
        "interfaces" => delete_interfaces(config, &path[1..]),
        "firewall" => delete_firewall(config, &path[1..]),
        "nat" => delete_nat(config, &path[1..]),
        "routing" => delete_routing(config, &path[1..]),
        "service" => delete_service(config, &path[1..]),
        "vpn" => delete_vpn(config, &path[1..]),
        other => Err(ConfigError::InvalidPath(other.to_owned())),
    }
}

fn set_system(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "system option")? {
        "host-name" => config.system.host_name = need(path, 1, "host-name")?.to_owned(),
        "domain-name" => config.system.domain_name = Some(need(path, 1, "domain-name")?.to_owned()),
        "time-zone" => {
            let tz = need(path, 1, "time-zone")?;
            crate::schema::validate_time_zone(tz)?;
            config.system.time_zone = Some(tz.to_owned());
        }
        "login" => match need(path, 1, "user|banner")? {
            "user" => {
                let username = need(path, 2, "username")?.to_owned();
                let user = config.system.login.user.entry(username).or_default();
                match need(path, 3, "user property")? {
                    "password" => {
                        let plain = need(path, 4, "password")?;
                        user.encrypted_password = Some(hash_password(plain)?);
                        user.must_change_password = false;
                    }
                    "encrypted-password" => {
                        user.encrypted_password =
                            Some(need(path, 4, "encrypted-password")?.to_owned());
                        user.must_change_password = false;
                    }
                    "must-change-password" => {
                        user.must_change_password =
                            parse_bool_flag(path, 4, "must-change-password")?;
                    }
                    "level" => {
                        user.level =
                            crate::schema::UserLevel::parse(need(path, 4, "admin|operator|read-only")?)?;
                    }
                    "ssh-key" => {
                        if path.len() < 5 {
                            return Err(ConfigError::MissingValue("ssh public key".into()));
                        }
                        let key = path[4..].join(" ");
                        let mut parts = key.split_whitespace();
                        let alg = parts.next().unwrap_or("");
                        let b64 = parts.next().unwrap_or("");
                        if !alg.starts_with("ssh-")
                            && !alg.starts_with("ecdsa-sha2-")
                            && !alg.starts_with("sk-ssh-")
                            && !alg.starts_with("sk-ecdsa-")
                            || b64.is_empty()
                        {
                            return Err(ConfigError::InvalidValue {
                                field: "ssh-key".into(),
                                value: key,
                                reason: "expected OpenSSH public key (<type> <base64> [comment])"
                                    .into(),
                            });
                        }
                        push_unique(&mut user.ssh_keys, &key);
                    }
                    other => return Err(ConfigError::InvalidPath(format!("login user {other}"))),
                }
            }
            "banner" => {
                let kind = need(path, 2, "pre-login|motd|post-login")?;
                if path.len() < 4 {
                    return Err(ConfigError::MissingValue("banner text".into()));
                }
                let text = path[3..].join(" ").replace("\\n", "\n");
                match kind {
                    "pre-login" => config.system.login.banner.pre_login = Some(text),
                    "motd" => config.system.login.banner.motd = Some(text),
                    "post-login" => config.system.login.banner.post_login = Some(text),
                    other => return Err(ConfigError::InvalidPath(format!("login banner {other}"))),
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("login {other}"))),
        },
        "ntp" => {
            if need(path, 1, "ntp option")? != "server" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            push_unique(&mut config.system.ntp.servers, need(path, 2, "ntp server")?);
        }
        "ssh" => {
            if need(path, 1, "ssh option")? != "port" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            config.system.ssh.port = parse_port_u16("ssh port", need(path, 2, "ssh port")?)?;
        }
        "syslog" => {
            if need(path, 1, "syslog option")? != "host" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            let target = need(path, 2, "syslog host")?.to_owned();
            let entry = config.system.syslog.host.entry(target).or_default();
            if let Some(prop) = path.get(3) {
                match prop.as_str() {
                    "port" => {
                        entry.port = parse_port_u16("syslog port", need(path, 4, "syslog port")?)?;
                    }
                    "level" => {
                        let raw = need(path, 4, "syslog level")?;
                        entry.level = crate::schema::SyslogLevel::parse_str(raw).ok_or_else(|| {
                            ConfigError::InvalidValue {
                                field: "syslog level".into(),
                                value: raw.into(),
                                reason: "expected emerg|alert|crit|err|warning|notice|info|debug"
                                    .into(),
                            }
                        })?;
                    }
                    other => {
                        return Err(ConfigError::InvalidPath(format!("syslog host {other}")));
                    }
                }
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("system {other}"))),
    }
    Ok(())
}

fn delete_system(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "system option")? {
        "domain-name" => config.system.domain_name = None,
        "time-zone" => config.system.time_zone = None,
        "login" => match need(path, 1, "user|banner")? {
            "user" => {
                let username = need(path, 2, "username")?;
                if path.len() == 3 {
                    config.system.login.user.remove(username);
                } else if let Some(user) = config.system.login.user.get_mut(username) {
                    match path[3].as_str() {
                        "password" | "encrypted-password" => user.encrypted_password = None,
                        "must-change-password" => user.must_change_password = false,
                        // Deleting the level restores the default, which is `admin`.
                        "level" => user.level = crate::schema::UserLevel::default(),
                        "ssh-key" => {
                            if path.len() > 4 {
                                let key = path[4..].join(" ");
                                remove_item(&mut user.ssh_keys, &key);
                            } else {
                                user.ssh_keys.clear();
                            }
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!("login user {other}")));
                        }
                    }
                }
            }
            "banner" => {
                if path.len() == 2 {
                    config.system.login.banner = Default::default();
                } else {
                    match path[2].as_str() {
                        "pre-login" => config.system.login.banner.pre_login = None,
                        "motd" => config.system.login.banner.motd = None,
                        "post-login" => config.system.login.banner.post_login = None,
                        other => {
                            return Err(ConfigError::InvalidPath(format!("login banner {other}")));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("login {other}"))),
        },
        "ntp" => {
            if path.len() == 1 {
                config.system.ntp.servers.clear();
            } else if path[1] == "server" {
                if let Some(srv) = path.get(2) {
                    remove_item(&mut config.system.ntp.servers, srv);
                } else {
                    config.system.ntp.servers.clear();
                }
            }
        }
        "syslog" => {
            if path.len() == 1 {
                config.system.syslog.host.clear();
            } else if path[1] == "host" {
                if let Some(target) = path.get(2) {
                    if path.len() == 3 {
                        config.system.syslog.host.remove(target);
                    } else if let Some(host) = config.system.syslog.host.get_mut(target) {
                        match path[3].as_str() {
                            "port" => host.port = 514,
                            "level" => host.level = crate::schema::SyslogLevel::Info,
                            other => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "syslog host {other}"
                                )));
                            }
                        }
                    }
                } else {
                    config.system.syslog.host.clear();
                }
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("system {other}"))),
    }
    Ok(())
}

fn parse_mtu(val: &str) -> Result<u32, ConfigError> {
    let mtu: u32 = val.parse().map_err(|_| ConfigError::InvalidValue {
        field: "mtu".into(),
        value: val.into(),
        reason: "expected integer MTU (68-9216)".into(),
    })?;
    if !(68..=9216).contains(&mtu) {
        return Err(ConfigError::InvalidValue {
            field: "mtu".into(),
            value: val.into(),
            reason: "MTU must be between 68 and 9216".into(),
        });
    }
    Ok(mtu)
}

fn parse_bool_flag(path: &[String], idx: usize, field: &str) -> Result<bool, ConfigError> {
    match path.get(idx).map(String::as_str) {
        None | Some("true") | Some("enable") => Ok(true),
        Some("false") | Some("disable") => Ok(false),
        Some(other) => Err(ConfigError::InvalidValue {
            field: field.into(),
            value: other.into(),
            reason: "expected true or false".into(),
        }),
    }
}

fn set_pppoe(pppoe_map: &mut BTreeMap<u16, PppoeConfig>, path: &[String]) -> Result<(), ConfigError> {
    let unit_str = need(path, 0, "pppoe unit")?;
    let unit: u16 = unit_str.parse().map_err(|_| ConfigError::InvalidValue {
        field: "pppoe".into(),
        value: unit_str.into(),
        reason: "expected PPPoE unit number (0-65535)".into(),
    })?;
    let pppoe = pppoe_map.entry(unit).or_insert_with(PppoeConfig::default);
    match need(path, 1, "pppoe property")? {
        "description" => pppoe.description = Some(need(path, 2, "description")?.to_owned()),
        "user-id" => pppoe.user_id = Some(need(path, 2, "user-id")?.to_owned()),
        "password" => pppoe.password = Some(need(path, 2, "password")?.to_owned()),
        "service-name" => pppoe.service_name = Some(need(path, 2, "service-name")?.to_owned()),
        "mtu" => {
            let val = need(path, 2, "mtu")?;
            let mtu: u32 = val.parse().map_err(|_| ConfigError::InvalidValue {
                field: "pppoe mtu".into(),
                value: val.into(),
                reason: "expected integer MTU (68-1492)".into(),
            })?;
            if !(68..=1492).contains(&mtu) {
                return Err(ConfigError::InvalidValue {
                    field: "pppoe mtu".into(),
                    value: val.into(),
                    reason: "PPPoE MTU must be between 68 and 1492".into(),
                });
            }
            pppoe.mtu = Some(mtu);
        }
        "default-route" => {
            let val = need(path, 2, "auto|none")?;
            pppoe.default_route = PppoeAuto::parse_str(val).ok_or_else(|| ConfigError::InvalidValue {
                field: "pppoe default-route".into(),
                value: val.into(),
                reason: "expected auto or none".into(),
            })?;
        }
        "name-server" => {
            let val = need(path, 2, "auto|none")?;
            pppoe.name_server = PppoeAuto::parse_str(val).ok_or_else(|| ConfigError::InvalidValue {
                field: "pppoe name-server".into(),
                value: val.into(),
                reason: "expected auto or none".into(),
            })?;
        }
        "disable" => pppoe.disable = parse_bool_flag(path, 2, "pppoe disable")?,
        other => return Err(ConfigError::InvalidPath(format!("pppoe {other}"))),
    }
    Ok(())
}

fn delete_pppoe(pppoe_map: &mut BTreeMap<u16, PppoeConfig>, path: &[String]) -> Result<(), ConfigError> {
    let unit: u16 = parse_port_u16("pppoe", need(path, 0, "pppoe unit")?)?;
    if path.len() == 1 {
        pppoe_map.remove(&unit);
    } else if let Some(pppoe) = pppoe_map.get_mut(&unit) {
        match path[1].as_str() {
            "description" => pppoe.description = None,
            "user-id" => pppoe.user_id = None,
            "password" => pppoe.password = None,
            "service-name" => pppoe.service_name = None,
            "mtu" => pppoe.mtu = None,
            "default-route" => pppoe.default_route = PppoeAuto::Auto,
            "name-server" => pppoe.name_server = PppoeAuto::Auto,
            "disable" => pppoe.disable = false,
            other => return Err(ConfigError::InvalidPath(format!("pppoe {other}"))),
        }
    }
    Ok(())
}

fn set_vif(vif_map: &mut BTreeMap<u16, VlanConfig>, path: &[String]) -> Result<(), ConfigError> {
    let vid_str = need(path, 0, "vlan id")?;
    let vid: u16 = vid_str.parse().map_err(|_| ConfigError::InvalidValue {
        field: "vif".into(),
        value: vid_str.into(),
        reason: "expected VLAN ID (1-4094)".into(),
    })?;
    if vid == 0 || vid > 4094 {
        return Err(ConfigError::InvalidValue {
            field: "vif".into(),
            value: vid_str.into(),
            reason: "VLAN ID must be between 1 and 4094".into(),
        });
    }
    let vlan = vif_map.entry(vid).or_insert_with(VlanConfig::default);
    match need(path, 1, "vif property")? {
        "description" => vlan.description = Some(need(path, 2, "description")?.to_owned()),
        "mtu" => vlan.mtu = Some(parse_mtu(need(path, 2, "mtu")?)?),
        "disable" => vlan.disable = parse_bool_flag(path, 2, "vif disable")?,
        "address" => {
            let addr = need(path, 2, "vlan address")?;
            validate_interface_address("vif address", addr)?;
            push_unique(&mut vlan.address, addr);
        }
        "pppoe" => set_pppoe(&mut vlan.pppoe, &path[2..])?,
        other => return Err(ConfigError::InvalidPath(format!("vif {other}"))),
    }
    Ok(())
}

fn delete_vif(vif_map: &mut BTreeMap<u16, VlanConfig>, path: &[String]) -> Result<(), ConfigError> {
    let vid: u16 = parse_port_u16("vif", need(path, 0, "vlan id")?)?;
    if path.len() == 1 {
        vif_map.remove(&vid);
    } else if let Some(vlan) = vif_map.get_mut(&vid) {
        match path[1].as_str() {
            "description" => vlan.description = None,
            "mtu" => vlan.mtu = None,
            "disable" => vlan.disable = false,
            "address" => {
                if let Some(addr) = path.get(2) {
                    remove_item(&mut vlan.address, addr);
                } else {
                    vlan.address.clear();
                }
            }
            "pppoe" => delete_pppoe(&mut vlan.pppoe, &path[2..])?,
            other => return Err(ConfigError::InvalidPath(format!("vif {other}"))),
        }
    }
    Ok(())
}

fn set_interfaces(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "interface type")? {
        "ethernet" => {
            let ifname = need(path, 1, "ethernet interface name")?.to_owned();
            let eth = config
                .interfaces
                .ethernet
                .entry(ifname)
                .or_insert_with(EthernetConfig::default);
            match need(path, 2, "ethernet property")? {
                "description" => eth.description = Some(need(path, 3, "description")?.to_owned()),
                "hw-id" => {
                    let mac = need(path, 3, "hw-id mac address")?;
                    eth.hw_id = Some(normalize_mac("ethernet hw-id", mac)?);
                }
                "mac" => {
                    let mac = need(path, 3, "mac address")?;
                    eth.mac = Some(normalize_mac("ethernet mac", mac)?);
                }
                "mtu" => eth.mtu = Some(parse_mtu(need(path, 3, "mtu")?)?),
                "disable" => eth.disable = parse_bool_flag(path, 3, "ethernet disable")?,
                "address" => {
                    let addr = need(path, 3, "address")?;
                    validate_interface_address("ethernet address", addr)?;
                    push_unique(&mut eth.address, addr);
                }
                "vif" => set_vif(&mut eth.vif, &path[3..])?,
                "pppoe" => set_pppoe(&mut eth.pppoe, &path[3..])?,
                other => return Err(ConfigError::InvalidPath(format!("ethernet {other}"))),
            }
        }
        "bonding" => {
            let ifname = need(path, 1, "bonding interface name")?.to_owned();
            let bond = config
                .interfaces
                .bonding
                .entry(ifname)
                .or_insert_with(BondingConfig::default);
            match need(path, 2, "bonding property")? {
                "description" => bond.description = Some(need(path, 3, "description")?.to_owned()),
                "mode" => {
                    let val = need(path, 3, "bonding mode")?;
                    bond.mode = BondingMode::parse_str(val).ok_or_else(|| ConfigError::InvalidValue {
                        field: "bonding mode".into(),
                        value: val.into(),
                        reason: "expected 802.3ad, active-backup, balance-rr, balance-xor, broadcast, balance-tlb, or balance-alb".into(),
                    })?;
                }
                "hash-policy" => {
                    let val = need(path, 3, "bonding hash-policy")?;
                    bond.hash_policy = Some(BondHashPolicy::parse_str(val).ok_or_else(|| {
                        ConfigError::InvalidValue {
                            field: "bonding hash-policy".into(),
                            value: val.into(),
                            reason: "expected layer2, layer2+3, layer3+4, encap2+3, or encap3+4"
                                .into(),
                        }
                    })?);
                }
                "lacp-rate" => {
                    let val = need(path, 3, "lacp-rate")?;
                    bond.lacp_rate = Some(LacpRate::parse_str(val).ok_or_else(|| {
                        ConfigError::InvalidValue {
                            field: "bonding lacp-rate".into(),
                            value: val.into(),
                            reason: "expected slow or fast".into(),
                        }
                    })?);
                }
                "miimon" => {
                    let val = need(path, 3, "miimon interval ms")?;
                    let ms: u32 = val.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "bonding miimon".into(),
                        value: val.into(),
                        reason: "expected non-negative integer milliseconds".into(),
                    })?;
                    bond.miimon = Some(ms);
                }
                "mac" => {
                    let mac = need(path, 3, "mac address")?;
                    bond.mac = Some(normalize_mac("bonding mac", mac)?);
                }
                "mtu" => bond.mtu = Some(parse_mtu(need(path, 3, "mtu")?)?),
                "disable" => bond.disable = parse_bool_flag(path, 3, "bonding disable")?,
                "member" => {
                    let member = if path.get(3).map(String::as_str) == Some("interface") {
                        need(path, 4, "member interface name")?
                    } else {
                        need(path, 3, "member interface name")?
                    };
                    push_unique(&mut bond.member, member);
                }
                "address" => {
                    let addr = need(path, 3, "address")?;
                    validate_interface_address("bonding address", addr)?;
                    push_unique(&mut bond.address, addr);
                }
                "vif" => set_vif(&mut bond.vif, &path[3..])?,
                "pppoe" => set_pppoe(&mut bond.pppoe, &path[3..])?,
                other => return Err(ConfigError::InvalidPath(format!("bonding {other}"))),
            }
        }
        "bridge" => {
            let ifname = need(path, 1, "bridge interface name")?.to_owned();
            let br = config
                .interfaces
                .bridge
                .entry(ifname)
                .or_insert_with(BridgeConfig::default);
            match need(path, 2, "bridge property")? {
                "description" => br.description = Some(need(path, 3, "description")?.to_owned()),
                "stp" => br.stp = parse_bool_flag(path, 3, "bridge stp")?,
                "mac" => {
                    let mac = need(path, 3, "mac address")?;
                    br.mac = Some(normalize_mac("bridge mac", mac)?);
                }
                "mtu" => br.mtu = Some(parse_mtu(need(path, 3, "mtu")?)?),
                "disable" => br.disable = parse_bool_flag(path, 3, "bridge disable")?,
                "member" => {
                    let member = if path.get(3).map(String::as_str) == Some("interface") {
                        need(path, 4, "member interface name")?
                    } else {
                        need(path, 3, "member interface name")?
                    };
                    push_unique(&mut br.member, member);
                }
                "address" => {
                    let addr = need(path, 3, "address")?;
                    validate_interface_address("bridge address", addr)?;
                    push_unique(&mut br.address, addr);
                }
                other => return Err(ConfigError::InvalidPath(format!("bridge {other}"))),
            }
        }
        "wireguard" => {
            let ifname = need(path, 1, "wireguard interface name")?.to_owned();
            let wg = config
                .interfaces
                .wireguard
                .entry(ifname)
                .or_insert_with(WireGuardConfig::default);
            match need(path, 2, "wireguard property")? {
                "description" => wg.description = Some(need(path, 3, "description")?.to_owned()),
                "address" => {
                    let addr = need(path, 3, "address")?;
                    validate_cidr("wireguard address", addr)?;
                    push_unique(&mut wg.address, addr);
                }
                "listen-port" => {
                    wg.listen_port = Some(parse_port_u16(
                        "wireguard listen-port",
                        need(path, 3, "listen-port")?,
                    )?);
                }
                "private-key" => wg.private_key = Some(need(path, 3, "private-key")?.to_owned()),
                "mtu" => wg.mtu = Some(parse_mtu(need(path, 3, "mtu")?)?),
                "disable" => wg.disable = parse_bool_flag(path, 3, "wireguard disable")?,
                "peer" => {
                    let peer_name = need(path, 3, "peer name")?.to_owned();
                    let peer = wg
                        .peer
                        .entry(peer_name)
                        .or_insert_with(WireGuardPeerConfig::default);
                    match need(path, 4, "peer property")? {
                        "public-key" => {
                            peer.public_key = Some(need(path, 5, "public-key")?.to_owned())
                        }
                        "preshared-key" => {
                            peer.preshared_key = Some(need(path, 5, "preshared-key")?.to_owned())
                        }
                        "endpoint" => peer.endpoint = Some(need(path, 5, "endpoint")?.to_owned()),
                        "persistent-keepalive" => {
                            peer.persistent_keepalive = Some(parse_port_u16(
                                "wireguard persistent-keepalive",
                                need(path, 5, "seconds")?,
                            )?);
                        }
                        "allowed-ips" => {
                            let cidr = need(path, 5, "allowed-ips")?;
                            validate_cidr("allowed-ips", cidr)?;
                            push_unique(&mut peer.allowed_ips, cidr);
                        }
                        other => return Err(ConfigError::InvalidPath(format!("peer {other}"))),
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("wireguard {other}"))),
            }
        }
        "tunnel" => {
            let ifname = need(path, 1, "tunnel interface name")?.to_owned();
            let tun = config
                .interfaces
                .tunnel
                .entry(ifname)
                .or_insert_with(TunnelConfig::default);
            match need(path, 2, "tunnel property")? {
                "description" => tun.description = Some(need(path, 3, "description")?.to_owned()),
                "encapsulation" => {
                    tun.encapsulation = match need(path, 3, "encapsulation")?.to_lowercase().as_str() {
                        "gre" => TunnelEncap::Gre,
                        "vti" => TunnelEncap::Vti,
                        "vxlan" => TunnelEncap::Vxlan,
                        other => {
                            return Err(ConfigError::InvalidValue {
                                field: "tunnel encapsulation".into(),
                                value: other.to_owned(),
                                reason: "must be `gre`, `vti`, or `vxlan`".into(),
                            });
                        }
                    };
                }
                "local-ip" => {
                    let ip = need(path, 3, "local-ip")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| {
                        ConfigError::InvalidValue {
                            field: "tunnel local-ip".into(),
                            value: ip.to_owned(),
                            reason: "is not a valid IPv4 address".into(),
                        }
                    })?;
                    tun.local_ip = Some(ip.to_owned());
                }
                "remote-ip" => {
                    let ip = need(path, 3, "remote-ip")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| {
                        ConfigError::InvalidValue {
                            field: "tunnel remote-ip".into(),
                            value: ip.to_owned(),
                            reason: "is not a valid IPv4 address".into(),
                        }
                    })?;
                    tun.remote_ip = Some(ip.to_owned());
                }
                "address" => {
                    let addr = need(path, 3, "address")?;
                    validate_cidr("tunnel address", addr)?;
                    push_unique(&mut tun.address, addr);
                }
                "key" => {
                    let raw = need(path, 3, "key")?;
                    let val: u32 = raw.parse().map_err(|_| {
                        ConfigError::InvalidValue {
                            field: "tunnel key".into(),
                            value: raw.to_owned(),
                            reason: "must be a u32".into(),
                        }
                    })?;
                    tun.key = Some(val);
                }
                "vni" => {
                    let raw = need(path, 3, "vni")?;
                    let val: u32 = raw.parse().map_err(|_| {
                        ConfigError::InvalidValue {
                            field: "tunnel vni".into(),
                            value: raw.to_owned(),
                            reason: "must be 0-16777215".into(),
                        }
                    })?;
                    if val > 16_777_215 {
                        return Err(ConfigError::InvalidValue {
                            field: "tunnel vni".into(),
                            value: val.to_string(),
                            reason: "must be 0-16777215".into(),
                        });
                    }
                    tun.vni = Some(val);
                }
                "port" => {
                    tun.port = Some(parse_port_u16("tunnel port", need(path, 3, "port")?)?);
                }
                "ttl" => {
                    let raw = need(path, 3, "ttl")?;
                    let val: u8 = raw.parse().map_err(|_| {
                        ConfigError::InvalidValue {
                            field: "tunnel ttl".into(),
                            value: raw.to_owned(),
                            reason: "must be 0-255".into(),
                        }
                    })?;
                    tun.ttl = Some(val);
                }
                "mtu" => tun.mtu = Some(parse_mtu(need(path, 3, "mtu")?)?),
                "disable" => tun.disable = parse_bool_flag(path, 3, "tunnel disable")?,
                other => return Err(ConfigError::InvalidPath(format!("tunnel {other}"))),
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("interfaces {other}"))),
    }
    Ok(())
}

fn delete_interfaces(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "interface type")? {
        "ethernet" => {
            let ifname = need(path, 1, "ethernet interface name")?;
            if path.len() == 2 {
                config.interfaces.ethernet.remove(ifname);
                return Ok(());
            }
            let Some(eth) = config.interfaces.ethernet.get_mut(ifname) else {
                return Ok(());
            };
            match path[2].as_str() {
                "description" => eth.description = None,
                "hw-id" => eth.hw_id = None,
                "mac" => eth.mac = None,
                "mtu" => eth.mtu = None,
                "disable" => eth.disable = false,
                "address" => {
                    if let Some(addr) = path.get(3) {
                        remove_item(&mut eth.address, addr);
                    } else {
                        eth.address.clear();
                    }
                }
                "vif" => delete_vif(&mut eth.vif, &path[3..])?,
                "pppoe" => delete_pppoe(&mut eth.pppoe, &path[3..])?,
                other => return Err(ConfigError::InvalidPath(format!("ethernet {other}"))),
            }
        }
        "bonding" => {
            let ifname = need(path, 1, "bonding interface name")?;
            if path.len() == 2 {
                config.interfaces.bonding.remove(ifname);
                return Ok(());
            }
            let Some(bond) = config.interfaces.bonding.get_mut(ifname) else {
                return Ok(());
            };
            match path[2].as_str() {
                "description" => bond.description = None,
                "mode" => bond.mode = BondingMode::default(),
                "hash-policy" => bond.hash_policy = None,
                "lacp-rate" => bond.lacp_rate = None,
                "miimon" => bond.miimon = None,
                "mac" => bond.mac = None,
                "mtu" => bond.mtu = None,
                "disable" => bond.disable = false,
                "member" => {
                    let member_arg = if path.get(3).map(String::as_str) == Some("interface") {
                        path.get(4)
                    } else {
                        path.get(3)
                    };
                    if let Some(m) = member_arg {
                        remove_item(&mut bond.member, m);
                    } else {
                        bond.member.clear();
                    }
                }
                "address" => {
                    if let Some(addr) = path.get(3) {
                        remove_item(&mut bond.address, addr);
                    } else {
                        bond.address.clear();
                    }
                }
                "vif" => delete_vif(&mut bond.vif, &path[3..])?,
                "pppoe" => delete_pppoe(&mut bond.pppoe, &path[3..])?,
                other => return Err(ConfigError::InvalidPath(format!("bonding {other}"))),
            }
        }
        "bridge" => {
            let ifname = need(path, 1, "bridge interface name")?;
            if path.len() == 2 {
                config.interfaces.bridge.remove(ifname);
                return Ok(());
            }
            let Some(br) = config.interfaces.bridge.get_mut(ifname) else {
                return Ok(());
            };
            match path[2].as_str() {
                "description" => br.description = None,
                "stp" => br.stp = false,
                "mac" => br.mac = None,
                "mtu" => br.mtu = None,
                "disable" => br.disable = false,
                "member" => {
                    let member_arg = if path.get(3).map(String::as_str) == Some("interface") {
                        path.get(4)
                    } else {
                        path.get(3)
                    };
                    if let Some(m) = member_arg {
                        remove_item(&mut br.member, m);
                    } else {
                        br.member.clear();
                    }
                }
                "address" => {
                    if let Some(addr) = path.get(3) {
                        remove_item(&mut br.address, addr);
                    } else {
                        br.address.clear();
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("bridge {other}"))),
            }
        }
        "wireguard" => {
            let ifname = need(path, 1, "wireguard interface name")?;
            if path.len() == 2 {
                config.interfaces.wireguard.remove(ifname);
            } else if let Some(wg) = config.interfaces.wireguard.get_mut(ifname) {
                match path[2].as_str() {
                    "description" => wg.description = None,
                    "listen-port" => wg.listen_port = None,
                    "private-key" => wg.private_key = None,
                    "mtu" => wg.mtu = None,
                    "disable" => wg.disable = false,
                    "address" => {
                        if let Some(addr) = path.get(3) {
                            remove_item(&mut wg.address, addr);
                        } else {
                            wg.address.clear();
                        }
                    }
                    "peer" => {
                        let peer_name = need(path, 3, "peer name")?;
                        if path.len() == 4 {
                            wg.peer.remove(peer_name);
                        } else if let Some(peer) = wg.peer.get_mut(peer_name) {
                            match path[4].as_str() {
                                "public-key" => peer.public_key = None,
                                "preshared-key" => peer.preshared_key = None,
                                "endpoint" => peer.endpoint = None,
                                "persistent-keepalive" => peer.persistent_keepalive = None,
                                "allowed-ips" => {
                                    if let Some(cidr) = path.get(5) {
                                        remove_item(&mut peer.allowed_ips, cidr);
                                    } else {
                                        peer.allowed_ips.clear();
                                    }
                                }
                                other => return Err(ConfigError::InvalidPath(format!("peer {other}"))),
                            }
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("wireguard {other}"))),
                }
            }
        }
        "tunnel" => {
            let ifname = need(path, 1, "tunnel interface name")?;
            if path.len() == 2 {
                config.interfaces.tunnel.remove(ifname);
            } else if let Some(tun) = config.interfaces.tunnel.get_mut(ifname) {
                match path[2].as_str() {
                    "description" => tun.description = None,
                    "encapsulation" => tun.encapsulation = TunnelEncap::Gre,
                    "local-ip" => tun.local_ip = None,
                    "remote-ip" => tun.remote_ip = None,
                    "address" => {
                        if let Some(addr) = path.get(3) {
                            remove_item(&mut tun.address, addr);
                        } else {
                            tun.address.clear();
                        }
                    }
                    "key" => tun.key = None,
                    "vni" => tun.vni = None,
                    "port" => tun.port = None,
                    "ttl" => tun.ttl = None,
                    "mtu" => tun.mtu = None,
                    "disable" => tun.disable = false,
                    other => return Err(ConfigError::InvalidPath(format!("tunnel {other}"))),
                }
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("interfaces {other}"))),
    }
    Ok(())
}

fn set_firewall(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "firewall section")? {
        "zone" => {
            let zone_name = need(path, 1, "zone name")?.to_owned();
            let zone = config
                .firewall
                .zones
                .entry(zone_name)
                .or_insert_with(ZoneConfig::default);
            match need(path, 2, "zone property")? {
                "description" => zone.description = Some(need(path, 3, "description")?.to_owned()),
                "interface" => {
                    push_unique(&mut zone.interfaces, need(path, 3, "interface name")?)
                }
                other => return Err(ConfigError::InvalidPath(format!("zone {other}"))),
            }
        }
        "group" => match need(path, 1, "group type")? {
            "address-group" => {
                let name = need(path, 2, "address-group name")?.to_owned();
                if need(path, 3, "address-group property")? != "address" {
                    return Err(ConfigError::InvalidPath(path[3].clone()));
                }
                let entry = config.firewall.group.address_group.entry(name).or_default();
                push_unique(entry, need(path, 4, "address")?);
            }
            "port-group" => {
                let name = need(path, 2, "port-group name")?.to_owned();
                if need(path, 3, "port-group property")? != "port" {
                    return Err(ConfigError::InvalidPath(path[3].clone()));
                }
                let entry = config.firewall.group.port_group.entry(name).or_default();
                push_unique(entry, need(path, 4, "port")?);
            }
            other => return Err(ConfigError::InvalidPath(format!("group {other}"))),
        },
        "policy" => {
            if need(path, 1, "from")? != "from" || need(path, 3, "to")? != "to" {
                return Err(ConfigError::InvalidPath(
                    "expected `firewall policy from <zone> to <zone> ...`".into(),
                ));
            }
            let from_zone = need(path, 2, "source zone")?.to_owned();
            let to_zone = need(path, 4, "destination zone")?.to_owned();
            let policy = config
                .firewall
                .policies
                .entry(from_zone)
                .or_default()
                .entry(to_zone)
                .or_insert_with(PolicyConfig::default);
            match need(path, 5, "policy property")? {
                "default-action" => {
                    policy.default_action = parse_action(need(path, 6, "default-action")?)?;
                }
                "rule" => {
                    let rule_num = parse_u32("rule", need(path, 6, "rule number")?)?;
                    let rule = policy
                        .rules
                        .entry(rule_num)
                        .or_insert_with(FirewallRule::default);
                    match need(path, 7, "rule property")? {
                        "description" => {
                            rule.description = Some(need(path, 8, "description")?.to_owned())
                        }
                        "action" => rule.action = parse_action(need(path, 8, "action")?)?,
                        "protocol" => {
                            let proto = need(path, 8, "protocol")?.to_ascii_lowercase();
                            let valid_named = matches!(
                                proto.as_str(),
                                "all"
                                    | "tcp"
                                    | "udp"
                                    | "tcp_udp"
                                    | "tcp/udp"
                                    | "icmp"
                                    | "icmpv6"
                                    | "igmp"
                                    | "ipip"
                                    | "sit"
                                    | "gre"
                                    | "esp"
                                    | "ah"
                                    | "ospf"
                                    | "pim"
                                    | "vrrp"
                                    | "sctp"
                            );
                            if !valid_named && proto.parse::<u8>().is_err() {
                                return Err(ConfigError::InvalidValue {
                                    field: "firewall rule protocol".into(),
                                    value: proto,
                                    reason: "expected tcp, udp, tcp_udp, icmp, icmpv6, esp, ah, gre, ospf, igmp, pim, vrrp, ipip, sit, sctp, all, or IP protocol number (0-255)".into(),
                                });
                            }
                            rule.protocol = Some(proto);
                        }
                        "limit" => {
                            let raw = need(path, 8, "packets/sec")?;
                            let trimmed = raw.strip_suffix("/sec").unwrap_or(raw);
                            let pps: u32 = trimmed.parse().map_err(|_| ConfigError::InvalidValue {
                                field: "firewall rule limit".into(),
                                value: raw.into(),
                                reason: "expected positive integer packets/sec (e.g. 50 or 50/sec)"
                                    .into(),
                            })?;
                            if pps == 0 {
                                return Err(ConfigError::InvalidValue {
                                    field: "firewall rule limit".into(),
                                    value: raw.into(),
                                    reason: "must be >= 1".into(),
                                });
                            }
                            rule.rate_limit_per_sec = Some(pps);
                        }
                        "schedule" => {
                            rule.schedule = Some(need(path, 8, "schedule name")?.to_owned());
                        }
                        "disable" => {
                            rule.disable = parse_bool_flag(path, 8, "firewall rule disable")?;
                        }
                        "source" => match need(path, 8, "source property")? {
                            "address" => {
                                rule.source.address = Some(need(path, 9, "address")?.to_owned())
                            }
                            "port" => {
                                push_unique(&mut rule.source.port, need(path, 9, "port")?)
                            }
                            "edl" => {
                                rule.source.edl = Some(need(path, 9, "edl name")?.to_owned())
                            }
                            "geoip" => {
                                rule.source.geoip = Some(need(path, 9, "geoip name")?.to_owned())
                            }
                            "fqdn" => {
                                rule.source.fqdn = Some(need(path, 9, "fqdn name")?.to_owned())
                            }
                            "port-knock" => {
                                rule.source.port_knock =
                                    Some(need(path, 9, "port-knock profile")?.to_owned())
                            }
                            other => {
                                return Err(ConfigError::InvalidPath(format!("source {other}")));
                            }
                        },
                        "destination" => match need(path, 8, "destination property")? {
                            "address" => {
                                rule.destination.address =
                                    Some(need(path, 9, "address")?.to_owned())
                            }
                            "port" => {
                                push_unique(&mut rule.destination.port, need(path, 9, "port")?)
                            }
                            "edl" => {
                                rule.destination.edl = Some(need(path, 9, "edl name")?.to_owned())
                            }
                            "geoip" => {
                                rule.destination.geoip =
                                    Some(need(path, 9, "geoip name")?.to_owned())
                            }
                            "fqdn" => {
                                rule.destination.fqdn =
                                    Some(need(path, 9, "fqdn name")?.to_owned())
                            }
                            "port-knock" => {
                                rule.destination.port_knock =
                                    Some(need(path, 9, "port-knock profile")?.to_owned())
                            }
                            other => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "destination {other}"
                                )));
                            }
                        },
                        other => return Err(ConfigError::InvalidPath(format!("rule {other}"))),
                    }
                }
        other => return Err(ConfigError::InvalidPath(format!("policy {other}"))),
            }
        }
        "edl" => {
            let name = need(path, 1, "edl name")?.to_owned();
            let entry = config.firewall.edl.entry(name).or_default();
            if let Some(prop) = path.get(2) {
                match prop.as_str() {
                    "url" => {
                        let url = need(path, 3, "edl URL")?;
                        if !url.starts_with("http://") && !url.starts_with("https://") {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall edl url".into(),
                                value: url.into(),
                                reason: "expected http:// or https:// URL".into(),
                            });
                        }
                        entry.url = Some(url.to_owned());
                    }
                    "refresh" => {
                        let raw = need(path, 3, "hours")?;
                        let hrs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "firewall edl refresh".into(),
                            value: raw.into(),
                            reason: "expected positive integer hours".into(),
                        })?;
                        if hrs == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall edl refresh".into(),
                                value: raw.into(),
                                reason: "must be >= 1".into(),
                            });
                        }
                        entry.refresh_hours = hrs;
                    }
                    "description" => {
                        if path.len() < 4 {
                            return Err(ConfigError::MissingValue("description".into()));
                        }
                        entry.description = Some(path[3..].join(" "));
                    }
                    other => return Err(ConfigError::InvalidPath(format!("edl {other}"))),
                }
            }
        }
        "geoip" => {
            let name = need(path, 1, "geoip rule name")?.to_owned();
            let entry = config.firewall.geoip.entry(name).or_default();
            if let Some(prop) = path.get(2) {
                match prop.as_str() {
                    "country" => {
                        let cc = need(path, 3, "country code")?.to_ascii_uppercase();
                        if cc.len() != 2 || !cc.chars().all(|c| c.is_ascii_alphabetic()) {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall geoip country".into(),
                                value: cc,
                                reason: "expected 2-letter ISO country code (e.g. CN, RU)".into(),
                            });
                        }
                        push_unique(&mut entry.country, &cc);
                    }
                    "asn" => {
                        let raw = need(path, 3, "ASN")?.to_ascii_uppercase();
                        let digits = raw.strip_prefix("AS").unwrap_or(&raw);
                        if digits.is_empty() || digits.parse::<u32>().is_err() {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall geoip asn".into(),
                                value: raw,
                                reason: "expected ASN number (e.g. AS4134 or 4134)".into(),
                            });
                        }
                        push_unique(&mut entry.asn, &format!("AS{digits}"));
                    }
                    "refresh" => {
                        let raw = need(path, 3, "hours")?;
                        let hrs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "firewall geoip refresh".into(),
                            value: raw.into(),
                            reason: "expected positive integer hours".into(),
                        })?;
                        if hrs == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall geoip refresh".into(),
                                value: raw.into(),
                                reason: "must be >= 1".into(),
                            });
                        }
                        entry.refresh_hours = hrs;
                    }
                    "description" => {
                        if path.len() < 4 {
                            return Err(ConfigError::MissingValue("description".into()));
                        }
                        entry.description = Some(path[3..].join(" "));
                    }
                    other => return Err(ConfigError::InvalidPath(format!("geoip {other}"))),
                }
            }
        }
        "fqdn" => {
            let name = need(path, 1, "fqdn object name")?.to_owned();
            let entry = config.firewall.fqdn.entry(name).or_default();
            if let Some(prop) = path.get(2) {
                match prop.as_str() {
                    "hostname" => {
                        let host = need(path, 3, "hostname")?.to_ascii_lowercase();
                        push_unique(&mut entry.hostname, &host);
                    }
                    "refresh" => {
                        let raw = need(path, 3, "seconds (>= 30)")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "firewall fqdn refresh".into(),
                            value: raw.into(),
                            reason: "expected integer seconds >= 30".into(),
                        })?;
                        if secs < 30 {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall fqdn refresh".into(),
                                value: raw.into(),
                                reason: "must be >= 30".into(),
                            });
                        }
                        entry.refresh_secs = secs;
                    }
                    "description" => {
                        if path.len() < 4 {
                            return Err(ConfigError::MissingValue("description".into()));
                        }
                        entry.description = Some(path[3..].join(" "));
                    }
                    other => return Err(ConfigError::InvalidPath(format!("fqdn {other}"))),
                }
            }
        }
        "port-knocking" => {
            let name = need(path, 1, "port-knocking profile name")?.to_owned();
            let entry = config.firewall.port_knocking.entry(name).or_default();
            if let Some(prop) = path.get(2) {
                match prop.as_str() {
                    "sequence" => {
                        let raw = need(path, 3, "port[/tcp|/udp]")?;
                        let Some((port, proto)) = crate::schema::parse_knock_spec(raw) else {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall port-knocking sequence".into(),
                                value: raw.into(),
                                reason: "expected <port>[/tcp|/udp] with port 1..65535".into(),
                            });
                        };
                        entry.sequence.push(format!("{port}/{proto}"));
                    }
                    "close-sequence" => {
                        let raw = need(path, 3, "port[/tcp|/udp]")?;
                        let Some((port, proto)) = crate::schema::parse_knock_spec(raw) else {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall port-knocking close-sequence".into(),
                                value: raw.into(),
                                reason: "expected <port>[/tcp|/udp] with port 1..65535".into(),
                            });
                        };
                        entry.close_sequence.push(format!("{port}/{proto}"));
                    }
                    "sequence-timeout" => {
                        let raw = need(path, 3, "seconds (>= 1)")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "firewall port-knocking sequence-timeout".into(),
                            value: raw.into(),
                            reason: "expected positive integer seconds".into(),
                        })?;
                        if secs == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall port-knocking sequence-timeout".into(),
                                value: raw.into(),
                                reason: "must be >= 1".into(),
                            });
                        }
                        entry.sequence_timeout = secs;
                    }
                    "open-duration" => {
                        let raw = need(path, 3, "seconds (>= 1)")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "firewall port-knocking open-duration".into(),
                            value: raw.into(),
                            reason: "expected positive integer seconds".into(),
                        })?;
                        if secs == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall port-knocking open-duration".into(),
                                value: raw.into(),
                                reason: "must be >= 1".into(),
                            });
                        }
                        entry.open_duration = secs;
                    }
                    "interface" => {
                        entry.interface = Some(need(path, 3, "interface name")?.to_owned());
                    }
                    "description" => {
                        if path.len() < 4 {
                            return Err(ConfigError::MissingValue("description".into()));
                        }
                        entry.description = Some(path[3..].join(" "));
                    }
                    other => {
                        return Err(ConfigError::InvalidPath(format!(
                            "port-knocking {other}"
                        )));
                    }
                }
            }
        }
        "schedule" => {
            let name = need(path, 1, "schedule name")?.to_owned();
            let entry = config.firewall.schedule.entry(name).or_default();
            if let Some(prop) = path.get(2) {
                match prop.as_str() {
                    "days" => {
                        let day = need(path, 3, "weekday (mon..sun)")?.to_ascii_lowercase();
                        if !matches!(
                            day.as_str(),
                            "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun"
                        ) {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall schedule days".into(),
                                value: day,
                                reason: "expected mon, tue, wed, thu, fri, sat, or sun".into(),
                            });
                        }
                        push_unique(&mut entry.days, &day);
                    }
                    "start-time" => {
                        let t = need(path, 3, "HH:MM")?;
                        if crate::schema::parse_hhmm(t).is_none() {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall schedule start-time".into(),
                                value: t.into(),
                                reason: "expected 24-hour HH:MM".into(),
                            });
                        }
                        entry.start_time = Some(t.to_owned());
                    }
                    "stop-time" => {
                        let t = need(path, 3, "HH:MM")?;
                        if crate::schema::parse_hhmm(t).is_none() {
                            return Err(ConfigError::InvalidValue {
                                field: "firewall schedule stop-time".into(),
                                value: t.into(),
                                reason: "expected 24-hour HH:MM".into(),
                            });
                        }
                        entry.stop_time = Some(t.to_owned());
                    }
                    "description" => {
                        if path.len() < 4 {
                            return Err(ConfigError::MissingValue("description".into()));
                        }
                        entry.description = Some(path[3..].join(" "));
                    }
                    other => return Err(ConfigError::InvalidPath(format!("schedule {other}"))),
                }
            }
        }
        "syn-flood-protection" => match need(path, 1, "enable|disable|rate|burst|scope")? {
            "enable" => config.firewall.syn_flood_protection = true,
            "disable" => config.firewall.syn_flood_protection = false,
            "rate" => {
                let raw = need(path, 2, "packets/sec")?;
                let v: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                    field: "firewall syn-flood-protection rate".into(),
                    value: raw.into(),
                    reason: "expected integer packets/sec (>= 1)".into(),
                })?;
                if v == 0 {
                    return Err(ConfigError::InvalidValue {
                        field: "firewall syn-flood-protection rate".into(),
                        value: raw.into(),
                        reason: "rate must be at least 1 packet/sec".into(),
                    });
                }
                config.firewall.syn_flood_rate = v;
            }
            "burst" => {
                let raw = need(path, 2, "packets")?;
                let v: u32 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                    field: "firewall syn-flood-protection burst".into(),
                    value: raw.into(),
                    reason: "expected integer packet burst (>= 1)".into(),
                })?;
                if v == 0 {
                    return Err(ConfigError::InvalidValue {
                        field: "firewall syn-flood-protection burst".into(),
                        value: raw.into(),
                        reason: "burst must be at least 1 packet".into(),
                    });
                }
                config.firewall.syn_flood_burst = v;
            }
            "scope" => {
                let raw = need(path, 2, "global|wan-only")?;
                config.firewall.syn_flood_scope = match raw {
                    "global" => crate::schema::SynFloodScope::Global,
                    "wan-only" => crate::schema::SynFloodScope::WanOnly,
                    other => {
                        return Err(ConfigError::InvalidValue {
                            field: "firewall syn-flood-protection scope".into(),
                            value: other.into(),
                            reason: "expected global or wan-only".into(),
                        });
                    }
                };
            }
            other => {
                return Err(ConfigError::InvalidValue {
                    field: "firewall syn-flood-protection".into(),
                    value: other.into(),
                    reason: "expected enable, disable, rate, burst, or scope".into(),
                });
            }
        },
        "wan-bogon-protection" => {
            config.firewall.wan_bogon_protection = match need(path, 1, "enable|disable")? {
                "enable" => true,
                "disable" => false,
                other => {
                    return Err(ConfigError::InvalidValue {
                        field: "firewall wan-bogon-protection".into(),
                        value: other.into(),
                        reason: "expected enable or disable".into(),
                    });
                }
            };
        }
        "flowtable-offload" => {
            let raw = need(path, 1, "off|software|hardware")?;
            config.firewall.flowtable_offload = match raw {
                "off" | "disable" => crate::schema::FlowtableOffloadMode::Off,
                "software" => crate::schema::FlowtableOffloadMode::Software,
                "hardware" => crate::schema::FlowtableOffloadMode::Hardware,
                _ => {
                    return Err(ConfigError::InvalidValue {
                        field: "firewall flowtable-offload".into(),
                        value: raw.into(),
                        reason: "expected off, software, or hardware".into(),
                    });
                }
            };
        }
        other => return Err(ConfigError::InvalidPath(format!("firewall {other}"))),
    }
    Ok(())
}

fn delete_firewall(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "firewall section")? {
        "zone" => {
            let zone_name = need(path, 1, "zone name")?;
            if path.len() == 2 {
                config.firewall.zones.remove(zone_name);
            } else if let Some(zone) = config.firewall.zones.get_mut(zone_name) {
                match path[2].as_str() {
                    "description" => zone.description = None,
                    "interface" => {
                        if let Some(iface) = path.get(3) {
                            remove_item(&mut zone.interfaces, iface);
                        } else {
                            zone.interfaces.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("zone {other}"))),
                }
            }
        }
        "policy" => {
            if need(path, 1, "from")? != "from" {
                return Err(ConfigError::InvalidPath(
                    "expected `firewall policy from <zone> to <zone>`".into(),
                ));
            }
            let from_zone = need(path, 2, "source zone")?;
            if path.len() == 3 {
                config.firewall.policies.remove(from_zone);
                return Ok(());
            }
            if need(path, 3, "to")? != "to" {
                return Err(ConfigError::InvalidPath(
                    "expected `firewall policy from <zone> to <zone>`".into(),
                ));
            }
            let to_zone = need(path, 4, "destination zone")?;
            if path.len() == 5 {
                let remove_from = if let Some(targets) = config.firewall.policies.get_mut(from_zone)
                {
                    targets.remove(to_zone);
                    targets.is_empty()
                } else {
                    false
                };
                if remove_from {
                    config.firewall.policies.remove(from_zone);
                }
            } else if path.get(5).map(String::as_str) == Some("rule") {
                let rule_num = parse_u32("rule", need(path, 6, "rule number")?)?;
                if let Some(policy) = config
                    .firewall
                    .policies
                    .get_mut(from_zone)
                    .and_then(|t| t.get_mut(to_zone))
                {
                    if path.len() == 7 {
                        policy.rules.remove(&rule_num);
                    } else if let Some(rule) = policy.rules.get_mut(&rule_num) {
                        match path[7].as_str() {
                            "description" => rule.description = None,
                            "protocol" => rule.protocol = None,
                            "limit" => rule.rate_limit_per_sec = None,
                            "schedule" => rule.schedule = None,
                            "disable" => rule.disable = false,
                            "source" => match path.get(8).map(String::as_str) {
                                Some("address") => rule.source.address = None,
                                Some("port") => {
                                    if let Some(p) = path.get(9) {
                                        remove_item(&mut rule.source.port, p);
                                    } else {
                                        rule.source.port.clear();
                                    }
                                }
                                Some("edl") => rule.source.edl = None,
                                Some("geoip") => rule.source.geoip = None,
                                Some("fqdn") => rule.source.fqdn = None,
                                Some("port-knock") => rule.source.port_knock = None,
                                None => rule.source = Default::default(),
                                Some(other) => {
                                    return Err(ConfigError::InvalidPath(format!("source {other}")));
                                }
                            },
                            "destination" => match path.get(8).map(String::as_str) {
                                Some("address") => rule.destination.address = None,
                                Some("port") => {
                                    if let Some(p) = path.get(9) {
                                        remove_item(&mut rule.destination.port, p);
                                    } else {
                                        rule.destination.port.clear();
                                    }
                                }
                                Some("edl") => rule.destination.edl = None,
                                Some("geoip") => rule.destination.geoip = None,
                                Some("fqdn") => rule.destination.fqdn = None,
                                Some("port-knock") => rule.destination.port_knock = None,
                                None => rule.destination = Default::default(),
                                Some(other) => {
                                    return Err(ConfigError::InvalidPath(format!(
                                        "destination {other}"
                                    )));
                                }
                            },
                            other => return Err(ConfigError::InvalidPath(format!("rule {other}"))),
                        }
                    }
                }
            }
        }
        "fqdn" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.firewall.fqdn.remove(name);
                } else if let Some(fq) = config.firewall.fqdn.get_mut(name) {
                    match path[2].as_str() {
                        "hostname" => {
                            if let Some(h) = path.get(3) {
                                remove_item(&mut fq.hostname, &h.to_ascii_lowercase());
                            } else {
                                fq.hostname.clear();
                            }
                        }
                        "refresh" => fq.refresh_secs = 300,
                        "description" => fq.description = None,
                        other => return Err(ConfigError::InvalidPath(format!("fqdn {other}"))),
                    }
                }
            } else {
                config.firewall.fqdn.clear();
            }
        }
        "port-knocking" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.firewall.port_knocking.remove(name);
                } else if let Some(pk) = config.firewall.port_knocking.get_mut(name) {
                    match path[2].as_str() {
                        "sequence" => {
                            if let Some(raw) = path.get(3) {
                                let norm = crate::schema::parse_knock_spec(raw)
                                    .map(|(p, pr)| format!("{p}/{pr}"))
                                    .unwrap_or_else(|| raw.to_owned());
                                remove_item(&mut pk.sequence, &norm);
                            } else {
                                pk.sequence.clear();
                            }
                        }
                        "close-sequence" => {
                            if let Some(raw) = path.get(3) {
                                let norm = crate::schema::parse_knock_spec(raw)
                                    .map(|(p, pr)| format!("{p}/{pr}"))
                                    .unwrap_or_else(|| raw.to_owned());
                                remove_item(&mut pk.close_sequence, &norm);
                            } else {
                                pk.close_sequence.clear();
                            }
                        }
                        "sequence-timeout" => pk.sequence_timeout = 15,
                        "open-duration" => pk.open_duration = 300,
                        "interface" => pk.interface = None,
                        "description" => pk.description = None,
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "port-knocking {other}"
                            )));
                        }
                    }
                }
            } else {
                config.firewall.port_knocking.clear();
            }
        }
        "group" => match need(path, 1, "group type")? {
            "address-group" => {
                if let Some(name) = path.get(2) {
                    if path.len() == 3 {
                        config.firewall.group.address_group.remove(name);
                    } else if path.get(3).map(String::as_str) == Some("address") {
                        if let Some(list) = config.firewall.group.address_group.get_mut(name) {
                            if let Some(addr) = path.get(4) {
                                remove_item(list, addr);
                            } else {
                                list.clear();
                            }
                        }
                    } else {
                        return Err(ConfigError::InvalidPath(format!(
                            "address-group {}",
                            path[3]
                        )));
                    }
                } else {
                    config.firewall.group.address_group.clear();
                }
            }
            "port-group" => {
                if let Some(name) = path.get(2) {
                    if path.len() == 3 {
                        config.firewall.group.port_group.remove(name);
                    } else if path.get(3).map(String::as_str) == Some("port") {
                        if let Some(list) = config.firewall.group.port_group.get_mut(name) {
                            if let Some(port) = path.get(4) {
                                remove_item(list, port);
                            } else {
                                list.clear();
                            }
                        }
                    } else {
                        return Err(ConfigError::InvalidPath(format!(
                            "port-group {}",
                            path[3]
                        )));
                    }
                } else {
                    config.firewall.group.port_group.clear();
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("group {other}"))),
        },
        "schedule" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.firewall.schedule.remove(name);
                } else if let Some(s) = config.firewall.schedule.get_mut(name) {
                    match path[2].as_str() {
                        "days" => {
                            if let Some(d) = path.get(3) {
                                remove_item(&mut s.days, &d.to_ascii_lowercase());
                            } else {
                                s.days.clear();
                            }
                        }
                        "start-time" => s.start_time = None,
                        "stop-time" => s.stop_time = None,
                        "description" => s.description = None,
                        other => return Err(ConfigError::InvalidPath(format!("schedule {other}"))),
                    }
                }
            } else {
                config.firewall.schedule.clear();
            }
        }
        "syn-flood-protection" => match path.get(1).map(String::as_str) {
            None => {
                config.firewall.syn_flood_protection = false;
                config.firewall.syn_flood_rate = crate::schema::DEFAULT_SYN_FLOOD_RATE;
                config.firewall.syn_flood_burst = crate::schema::DEFAULT_SYN_FLOOD_BURST;
                config.firewall.syn_flood_scope = crate::schema::SynFloodScope::Global;
            }
            Some("rate") => {
                config.firewall.syn_flood_rate = crate::schema::DEFAULT_SYN_FLOOD_RATE;
            }
            Some("burst") => {
                config.firewall.syn_flood_burst = crate::schema::DEFAULT_SYN_FLOOD_BURST;
            }
            Some("scope") => {
                config.firewall.syn_flood_scope = crate::schema::SynFloodScope::Global;
            }
            Some(other) => {
                return Err(ConfigError::InvalidPath(format!(
                    "syn-flood-protection {other}"
                )));
            }
        },
        "wan-bogon-protection" => config.firewall.wan_bogon_protection = false,
        "flowtable-offload" => {
            config.firewall.flowtable_offload = crate::schema::FlowtableOffloadMode::Off
        }
        "edl" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.firewall.edl.remove(name);
                } else if let Some(edl) = config.firewall.edl.get_mut(name) {
                    match path[2].as_str() {
                        "url" => edl.url = None,
                        "refresh" => edl.refresh_hours = 24,
                        "description" => edl.description = None,
                        other => return Err(ConfigError::InvalidPath(format!("edl {other}"))),
                    }
                }
            } else {
                config.firewall.edl.clear();
            }
        }
        "geoip" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.firewall.geoip.remove(name);
                } else if let Some(geo) = config.firewall.geoip.get_mut(name) {
                    match path[2].as_str() {
                        "country" => {
                            if let Some(cc) = path.get(3) {
                                remove_item(&mut geo.country, &cc.to_ascii_uppercase());
                            } else {
                                geo.country.clear();
                            }
                        }
                        "asn" => {
                            if let Some(asn) = path.get(3) {
                                let norm = format!(
                                    "AS{}",
                                    asn.to_ascii_uppercase().strip_prefix("AS").unwrap_or(asn)
                                );
                                remove_item(&mut geo.asn, &norm);
                            } else {
                                geo.asn.clear();
                            }
                        }
                        "refresh" => geo.refresh_hours = 168,
                        "description" => geo.description = None,
                        other => return Err(ConfigError::InvalidPath(format!("geoip {other}"))),
                    }
                }
            } else {
                config.firewall.geoip.clear();
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("firewall {other}"))),
    }
    Ok(())
}

fn set_nat(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "nat type")? {
        "source" => {
            if need(path, 1, "rule")? != "rule" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            let rule_num = parse_u32("nat source rule", need(path, 2, "rule number")?)?;
            let rule = config
                .nat
                .source
                .entry(rule_num)
                .or_insert_with(SourceNatRule::default);
            match need(path, 3, "source nat property")? {
                "description" => rule.description = Some(need(path, 4, "description")?.to_owned()),
                "outbound-interface" => {
                    rule.outbound_interface = Some(need(path, 4, "outbound-interface")?.to_owned())
                }
                "source" => {
                    if need(path, 4, "address")? != "address" {
                        return Err(ConfigError::InvalidPath(path[4].clone()));
                    }
                    let addr = need(path, 5, "source address")?;
                    validate_cidr("nat source address", addr)?;
                    rule.source_address = Some(addr.to_owned());
                }
                "translation" => {
                    if need(path, 4, "address")? != "address" {
                        return Err(ConfigError::InvalidPath(path[4].clone()));
                    }
                    let addr = need(path, 5, "translation address")?;
                    if addr != "masquerade" {
                        validate_ip("nat translation address", addr)?;
                    }
                    rule.translation_address = Some(addr.to_owned());
                }
                other => return Err(ConfigError::InvalidPath(format!("nat source {other}"))),
            }
        }
        "destination" => {
            if need(path, 1, "rule")? != "rule" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            let rule_num = parse_u32("nat destination rule", need(path, 2, "rule number")?)?;
            let rule = config
                .nat
                .destination
                .entry(rule_num)
                .or_insert_with(DestNatRule::default);
            match need(path, 3, "destination nat property")? {
                "description" => rule.description = Some(need(path, 4, "description")?.to_owned()),
                "inbound-interface" => {
                    rule.inbound_interface = Some(need(path, 4, "inbound-interface")?.to_owned())
                }
                "protocol" => rule.protocol = Some(need(path, 4, "protocol")?.to_owned()),
                "destination" => match need(path, 4, "destination property")? {
                    "address" => {
                        let addr = need(path, 5, "destination address")?;
                        validate_ip("nat destination address", addr)?;
                        rule.destination_address = Some(addr.to_owned());
                    }
                    "port" => {
                        rule.destination_port = Some(need(path, 5, "destination port")?.to_owned());
                    }
                    other => return Err(ConfigError::InvalidPath(format!("destination {other}"))),
                },
                "hairpin" => rule.hairpin = parse_bool_flag(path, 4, "nat destination hairpin")?,
                "disable" => rule.disable = parse_bool_flag(path, 4, "nat destination disable")?,
                "translation" => match need(path, 4, "translation property")? {
                    "address" => {
                        let addr = need(path, 5, "translation address")?;
                        validate_ip("nat translation address", addr)?;
                        rule.translation_address = Some(addr.to_owned());
                    }
                    "port" => {
                        rule.translation_port = Some(need(path, 5, "translation port")?.to_owned())
                    }
                    other => {
                        return Err(ConfigError::InvalidPath(format!("translation {other}")));
                    }
                },
                other => return Err(ConfigError::InvalidPath(format!("nat destination {other}"))),
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("nat {other}"))),
    }
    Ok(())
}

fn delete_nat(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "nat type")? {
        "source" => {
            if need(path, 1, "rule")? == "rule" {
                let rule_num = parse_u32("rule", need(path, 2, "rule number")?)?;
                if path.len() == 3 {
                    config.nat.source.remove(&rule_num);
                } else if let Some(rule) = config.nat.source.get_mut(&rule_num) {
                    match path[3].as_str() {
                        "description" => rule.description = None,
                        "outbound-interface" => rule.outbound_interface = None,
                        "source" => rule.source_address = None,
                        "translation" => rule.translation_address = None,
                        other => return Err(ConfigError::InvalidPath(format!("source nat {other}"))),
                    }
                }
            }
        }
        "destination" => {
            if need(path, 1, "rule")? == "rule" {
                let rule_num = parse_u32("rule", need(path, 2, "rule number")?)?;
                if path.len() == 3 {
                    config.nat.destination.remove(&rule_num);
                } else if let Some(rule) = config.nat.destination.get_mut(&rule_num) {
                    match path[3].as_str() {
                        "description" => rule.description = None,
                        "inbound-interface" => rule.inbound_interface = None,
                        "protocol" => rule.protocol = None,
                        "destination" => match path.get(4).map(String::as_str) {
                            Some("address") => rule.destination_address = None,
                            Some("port") => rule.destination_port = None,
                            None => {
                                rule.destination_address = None;
                                rule.destination_port = None;
                            }
                            Some(other) => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "destination {other}"
                                )));
                            }
                        },
                        "hairpin" => rule.hairpin = false,
                        "disable" => rule.disable = false,
                        "translation" => match path.get(4).map(String::as_str) {
                            Some("address") => rule.translation_address = None,
                            Some("port") => rule.translation_port = None,
                            None => {
                                rule.translation_address = None;
                                rule.translation_port = None;
                            }
                            Some(other) => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "translation {other}"
                                )));
                            }
                        },
                        other => return Err(ConfigError::InvalidPath(format!("dest nat {other}"))),
                    }
                }
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("nat {other}"))),
    }
    Ok(())
}

fn set_static_route_map(
    routes: &mut BTreeMap<String, StaticRouteConfig>,
    path: &[String],
) -> Result<(), ConfigError> {
    if need(path, 0, "route")? != "route" {
        return Err(ConfigError::InvalidPath("expected `route <cidr> ...`".into()));
    }
    let prefix = need(path, 1, "route prefix")?.to_owned();
    validate_cidr("static route", &prefix)?;
    let route = routes
        .entry(prefix)
        .or_insert_with(StaticRouteConfig::default);
    match need(path, 2, "route property")? {
        "next-hop" => {
            let nh = need(path, 3, "next-hop")?;
            validate_ip("next-hop", nh)?;
            route.next_hop = Some(nh.to_owned());
        }
        "distance" => {
            let d = need(path, 3, "distance")?;
            route.distance = Some(d.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                field: "distance".into(),
                value: d.into(),
                reason: "expected 0-255".into(),
            })?);
        }
        "description" => route.description = Some(need(path, 3, "description")?.to_owned()),
        other => return Err(ConfigError::InvalidPath(format!("route {other}"))),
    }
    Ok(())
}

fn delete_static_route_map(
    routes: &mut BTreeMap<String, StaticRouteConfig>,
    path: &[String],
) -> Result<(), ConfigError> {
    if need(path, 0, "route")? != "route" {
        return Err(ConfigError::InvalidPath("expected `route <prefix>`".into()));
    }
    let prefix = need(path, 1, "route prefix")?;
    if path.len() == 2 {
        routes.remove(prefix);
    } else if let Some(route) = routes.get_mut(prefix) {
        match path[2].as_str() {
            "next-hop" => route.next_hop = None,
            "distance" => route.distance = None,
            "description" => route.description = None,
            other => return Err(ConfigError::InvalidPath(format!("route {other}"))),
        }
    }
    Ok(())
}

fn set_routing(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "routing type")? {
        "static" => set_static_route_map(&mut config.routing.r#static, &path[1..])?,
        "table" => {
            let tid = parse_u32("routing table", need(path, 1, "table id")?)?;
            let tbl = config.routing.table.entry(tid).or_default();
            match need(path, 2, "table property")? {
                "description" => tbl.description = Some(need(path, 3, "description")?.to_owned()),
                "route" => set_static_route_map(&mut tbl.route, &path[2..])?,
                other => return Err(ConfigError::InvalidPath(format!("routing table {other}"))),
            }
        }
        "policy" => {
            if need(path, 1, "rule")? != "rule" {
                return Err(ConfigError::InvalidPath("expected `routing policy rule <num>`".into()));
            }
            let rnum = parse_u32("routing policy rule", need(path, 2, "rule number")?)?;
            let rule = config
                .routing
                .policy
                .entry(rnum)
                .or_insert_with(PolicyRouteRule::default);
            match need(path, 3, "policy rule property")? {
                "description" => rule.description = Some(need(path, 4, "description")?.to_owned()),
                "source" => {
                    let cidr = need(path, 4, "source CIDR")?;
                    validate_cidr("routing policy source", cidr)?;
                    rule.source = Some(cidr.to_owned());
                }
                "destination" => {
                    let cidr = need(path, 4, "destination CIDR")?;
                    validate_cidr("routing policy destination", cidr)?;
                    rule.destination = Some(cidr.to_owned());
                }
                "inbound-interface" => {
                    rule.inbound_interface = Some(need(path, 4, "inbound-interface")?.to_owned());
                }
                "table" => {
                    rule.table = Some(parse_u32("routing policy table", need(path, 4, "table id")?)?);
                }
                "disable" => rule.disable = parse_bool_flag(path, 4, "routing policy disable")?,
                other => return Err(ConfigError::InvalidPath(format!("routing policy {other}"))),
            }
        }
        "wan-failover" => match need(path, 1, "wan-failover property")? {
            "enable" => {
                config.routing.wan_failover.enable =
                    parse_bool_flag(path, 2, "wan-failover enable")?;
            }
            "flush-conntrack" => {
                config.routing.wan_failover.flush_conntrack =
                    parse_bool_flag(path, 2, "wan-failover flush-conntrack")?;
            }
            "interface" => {
                let ifname = need(path, 2, "wan interface name")?.to_owned();
                let wan = config
                    .routing
                    .wan_failover
                    .interface
                    .entry(ifname)
                    .or_default();
                match need(path, 3, "wan interface property")? {
                    "description" => wan.description = Some(need(path, 4, "description")?.to_owned()),
                    "next-hop" => {
                        let nh = need(path, 4, "next-hop")?;
                        validate_ip("wan-failover next-hop", nh)?;
                        wan.next_hop = Some(nh.to_owned());
                    }
                    "priority" => {
                        wan.priority = parse_u32("wan-failover priority", need(path, 4, "priority")?)?;
                    }
                    "probe-target" => {
                        wan.probe_target = Some(need(path, 4, "probe-target")?.to_owned());
                    }
                    "probe-mode" => {
                        let m = need(path, 4, "icmp|tcp")?;
                        wan.probe_mode = NetwatchMode::parse_str(m).ok_or_else(|| {
                            ConfigError::InvalidValue {
                                field: "wan-failover probe-mode".into(),
                                value: m.into(),
                                reason: "expected icmp or tcp".into(),
                            }
                        })?;
                    }
                    "probe-port" => {
                        wan.probe_port = Some(parse_port_u16("probe-port", need(path, 4, "port")?)?);
                    }
                    "interval" => {
                        let iv = parse_u32("wan-failover interval", need(path, 4, "seconds")?)? as u64;
                        if iv == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "wan-failover interval".into(),
                                value: "0".into(),
                                reason: "interval must be >= 1 second".into(),
                            });
                        }
                        wan.interval_secs = iv;
                    }
                    "fall-count" => {
                        wan.fall_count =
                            parse_u32("wan-failover fall-count", need(path, 4, "count")?)?;
                    }
                    "rise-count" => {
                        wan.rise_count =
                            parse_u32("wan-failover rise-count", need(path, 4, "count")?)?;
                    }
                    other => return Err(ConfigError::InvalidPath(format!("wan-failover {other}"))),
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("wan-failover {other}"))),
        },
        "bgp" => {
            let asn = parse_u32("bgp asn", need(path, 1, "bgp ASN")?)?;
            let bgp = config.routing.bgp.entry(asn).or_default();
            if path.len() <= 2 {
                return Ok(());
            }
            match need(path, 2, "bgp field")? {
                "router-id" => {
                    let ip = need(path, 3, "router-id")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                        field: "router-id".into(),
                        value: ip.into(),
                        reason: "expected IPv4 router-id".into(),
                    })?;
                    bgp.router_id = Some(ip.to_owned());
                }
                "network" => {
                    let cidr = need(path, 3, "network")?;
                    validate_cidr("bgp network", cidr)?;
                    push_unique(&mut bgp.network, cidr);
                }
                "ipv6-network" => {
                    let cidr = need(path, 3, "ipv6-network")?;
                    validate_cidr("bgp ipv6-network", cidr)?;
                    push_unique(&mut bgp.ipv6_network, cidr);
                }
                "graceful-restart" => {
                    bgp.graceful_restart = parse_bool_flag(path, 3, "bgp graceful-restart")?;
                }
                "graceful-restart-time" => {
                    let s = need(path, 3, "graceful-restart-time")?;
                    let v: u16 = s.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "graceful-restart-time".into(),
                        value: s.into(),
                        reason: "expected seconds 1-4095 (RFC 4724)".into(),
                    })?;
                    if v == 0 || v > 4095 {
                        return Err(ConfigError::InvalidValue {
                            field: "graceful-restart-time".into(),
                            value: s.into(),
                            reason: "expected seconds 1-4095 (RFC 4724)".into(),
                        });
                    }
                    bgp.graceful_restart_time = v;
                }
                "neighbor" => {
                    let nip = need(path, 3, "neighbor IP")?;
                    nip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                        field: "neighbor".into(),
                        value: nip.into(),
                        reason: "expected neighbor IP address".into(),
                    })?;
                    let nbr = bgp.neighbor.entry(nip.to_owned()).or_default();
                    if path.len() <= 4 {
                        return Ok(());
                    }
                    match need(path, 4, "neighbor field")? {
                        "remote-as" => {
                            nbr.remote_as = Some(parse_u32("remote-as", need(path, 5, "remote-as")?)?);
                        }
                        "description" => {
                            nbr.description = Some(need(path, 5, "description")?.to_owned());
                        }
                        "ebgp-multihop" => {
                            let s = need(path, 5, "ebgp-multihop")?;
                            nbr.ebgp_multihop = Some(s.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                field: "ebgp-multihop".into(),
                                value: s.into(),
                                reason: "expected TTL 1-255".into(),
                            })?);
                        }
                        "bfd" => nbr.bfd = parse_bool_flag(path, 5, "bgp neighbor bfd")?,
                        "ipv6-unicast" => {
                            nbr.ipv6_unicast = parse_bool_flag(path, 5, "bgp neighbor ipv6-unicast")?;
                        }
                        "evpn" => {
                            nbr.evpn = parse_bool_flag(path, 5, "bgp neighbor evpn")?;
                        }
                        "extended-nexthop" => {
                            nbr.extended_nexthop =
                                parse_bool_flag(path, 5, "bgp neighbor extended-nexthop")?;
                        }
                        "interface" => {
                            nbr.interface = Some(need(path, 5, "interface name")?.to_owned());
                        }
                        "password" => {
                            let pw = need(path, 5, "TCP MD5 password")?;
                            if pw.is_empty() || pw.len() > 80 {
                                return Err(ConfigError::InvalidValue {
                                    field: "password".into(),
                                    value: "<redacted>".into(),
                                    reason: "TCP MD5 password must be 1..=80 bytes (RFC 2385)".into(),
                                });
                            }
                            nbr.password = Some(pw.to_owned());
                        }
                        "tcp-ao-key" => {
                            let key = need(path, 5, "TCP-AO master key")?;
                            if key.is_empty() || key.len() > 80 {
                                return Err(ConfigError::InvalidValue {
                                    field: "tcp-ao-key".into(),
                                    value: "<redacted>".into(),
                                    reason: "TCP-AO key must be 1..=80 bytes (RFC 5925)".into(),
                                });
                            }
                            nbr.tcp_ao_key = Some(key.to_owned());
                        }
                        "tcp-ao-send-id" => {
                            let s = need(path, 5, "tcp-ao-send-id")?;
                            nbr.tcp_ao_send_id = s.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                field: "tcp-ao-send-id".into(),
                                value: s.into(),
                                reason: "expected 0-255".into(),
                            })?;
                        }
                        "tcp-ao-recv-id" => {
                            let s = need(path, 5, "tcp-ao-recv-id")?;
                            nbr.tcp_ao_recv_id = s.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                field: "tcp-ao-recv-id".into(),
                                value: s.into(),
                                reason: "expected 0-255".into(),
                            })?;
                        }
                        "tcp-ao-alg" => {
                            let s = need(path, 5, "hmac-sha1|aes-128-cmac|hmac-sha256")?;
                            nbr.tcp_ao_alg = match s {
                                "hmac-sha1" => crate::schema::TcpAoAlgorithm::HmacSha1,
                                "aes-128-cmac" => crate::schema::TcpAoAlgorithm::Aes128Cmac,
                                "hmac-sha256" => crate::schema::TcpAoAlgorithm::HmacSha256,
                                other => {
                                    return Err(ConfigError::InvalidValue {
                                        field: "tcp-ao-alg".into(),
                                        value: other.into(),
                                        reason: "expected hmac-sha1, aes-128-cmac, or hmac-sha256".into(),
                                    });
                                }
                            };
                        }
                        "route-map-in" => {
                            nbr.route_map_in = Some(need(path, 5, "route-map name")?.to_owned());
                        }
                        "route-map-out" => {
                            nbr.route_map_out = Some(need(path, 5, "route-map name")?.to_owned());
                        }
                        "disable" => nbr.disable = parse_bool_flag(path, 5, "bgp neighbor disable")?,
                        other => return Err(ConfigError::InvalidPath(format!("bgp neighbor {other}"))),
                    }
                }
                "evpn" => match need(path, 3, "bgp evpn field")? {
                    "enable" => bgp.evpn.enable = parse_bool_flag(path, 4, "bgp evpn enable")?,
                    "advertise-all-vni" => {
                        bgp.evpn.advertise_all_vni =
                            parse_bool_flag(path, 4, "bgp evpn advertise-all-vni")?;
                    }
                    "vni" => {
                        let vni_s = need(path, 4, "VNI (1-16777215)")?;
                        let vni = parse_u32("bgp evpn vni", vni_s)?;
                        let vcfg = bgp.evpn.vni.entry(vni).or_default();
                        if path.len() > 5 {
                            match need(path, 5, "vni field")? {
                                "vxlan-interface" => {
                                    vcfg.vxlan_interface =
                                        Some(need(path, 6, "vxlan interface")?.to_owned());
                                }
                                "rd" => {
                                    vcfg.rd = Some(need(path, 6, "route distinguisher")?.to_owned());
                                }
                                "import-rt" => {
                                    let rt = need(path, 6, "import route-target")?;
                                    push_unique(&mut vcfg.import_rt, rt);
                                }
                                "export-rt" => {
                                    let rt = need(path, 6, "export route-target")?;
                                    push_unique(&mut vcfg.export_rt, rt);
                                }
                                "vtep-ip" => {
                                    let ip = need(path, 6, "vtep-ip")?;
                                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                        field: "bgp evpn vtep-ip".into(),
                                        value: ip.into(),
                                        reason: "expected IPv4 VTEP address".into(),
                                    })?;
                                    vcfg.vtep_ip = Some(ip.to_owned());
                                }
                                other => {
                                    return Err(ConfigError::InvalidPath(format!(
                                        "bgp evpn vni {other}"
                                    )));
                                }
                            }
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("bgp evpn {other}"))),
                },
                other => return Err(ConfigError::InvalidPath(format!("bgp {other}"))),
            }
        }
        "ospf" => match need(path, 1, "ospf field")? {
            "router-id" => {
                let ip = need(path, 2, "router-id")?;
                ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                    field: "router-id".into(),
                    value: ip.into(),
                    reason: "expected IPv4 router-id".into(),
                })?;
                config.routing.ospf.router_id = Some(ip.to_owned());
            }
            "area" => {
                let area_id = need(path, 2, "area id")?.to_owned();
                let area = config.routing.ospf.area.entry(area_id).or_default();
                if path.len() > 3 {
                    if need(path, 3, "area field")? != "network" {
                        return Err(ConfigError::InvalidPath(format!("ospf area {}", path[3])));
                    }
                    let cidr = need(path, 4, "network")?;
                    validate_cidr("ospf network", cidr)?;
                    push_unique(&mut area.network, cidr);
                }
            }
            "passive-interface" => {
                let iface = need(path, 2, "passive-interface")?;
                push_unique(&mut config.routing.ospf.passive_interface, iface);
            }
            "default-information" => {
                if need(path, 2, "default-information")? != "originate" {
                    return Err(ConfigError::InvalidPath(format!("ospf default-information {}", path[2])));
                }
                config.routing.ospf.default_information_originate = true;
            }
            other => return Err(ConfigError::InvalidPath(format!("ospf {other}"))),
        },
        "ospfv3" => match need(path, 1, "ospfv3 field")? {
            "router-id" => {
                let ip = need(path, 2, "router-id")?;
                ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                    field: "router-id".into(),
                    value: ip.into(),
                    reason: "expected 32-bit IPv4-formatted router-id".into(),
                })?;
                config.routing.ospfv3.router_id = Some(ip.to_owned());
            }
            "area" => {
                let area_id = need(path, 2, "area id")?.to_owned();
                let area = config.routing.ospfv3.area.entry(area_id).or_default();
                if path.len() > 3 {
                    if need(path, 3, "area field")? != "interface" {
                        return Err(ConfigError::InvalidPath(format!("ospfv3 area {}", path[3])));
                    }
                    let ifname = need(path, 4, "interface")?;
                    push_unique(&mut area.interface, ifname);
                }
            }
            "passive-interface" => {
                let iface = need(path, 2, "passive-interface")?;
                push_unique(&mut config.routing.ospfv3.passive_interface, iface);
            }
            "default-information" => {
                if need(path, 2, "default-information")? != "originate" {
                    return Err(ConfigError::InvalidPath(format!(
                        "ospfv3 default-information {}",
                        path[2]
                    )));
                }
                config.routing.ospfv3.default_information_originate = true;
            }
            other => return Err(ConfigError::InvalidPath(format!("ospfv3 {other}"))),
        },
        "igmp-proxy" => match need(path, 1, "igmp-proxy field")? {
            "enable" => config.routing.igmp_proxy.enable = parse_bool_flag(path, 2, "igmp-proxy enable")?,
            "interface" => {
                let ifname = need(path, 2, "interface name")?.to_owned();
                let icfg = config.routing.igmp_proxy.interface.entry(ifname).or_default();
                if path.len() > 3 {
                    match need(path, 3, "interface field")? {
                        "role" => {
                            icfg.role = match need(path, 4, "role")?.to_lowercase().as_str() {
                                "upstream" => crate::schema::IgmpProxyRole::Upstream,
                                "downstream" => crate::schema::IgmpProxyRole::Downstream,
                                "disabled" => crate::schema::IgmpProxyRole::Disabled,
                                other => {
                                    return Err(ConfigError::InvalidValue {
                                        field: "igmp-proxy role".into(),
                                        value: other.into(),
                                        reason: "must be `upstream`, `downstream`, or `disabled`".into(),
                                    });
                                }
                            };
                        }
                        "alt-subnet" => {
                            let sub = need(path, 4, "alt-subnet")?;
                            validate_cidr("igmp-proxy alt-subnet", sub)?;
                            push_unique(&mut icfg.alt_subnet, sub);
                        }
                        "threshold" => {
                            let raw = need(path, 4, "threshold")?;
                            let t: u8 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                                field: "igmp-proxy threshold".into(),
                                value: raw.into(),
                                reason: "expected TTL threshold 0-255".into(),
                            })?;
                            icfg.threshold = Some(t);
                        }
                        other => return Err(ConfigError::InvalidPath(format!("igmp-proxy interface {other}"))),
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("igmp-proxy {other}"))),
        },
        "mld-proxy" => match need(path, 1, "mld-proxy field")? {
            "enable" => config.routing.mld_proxy.enable = parse_bool_flag(path, 2, "mld-proxy enable")?,
            "interface" => {
                let ifname = need(path, 2, "interface name")?.to_owned();
                let icfg = config.routing.mld_proxy.interface.entry(ifname).or_default();
                if path.len() > 3 {
                    match need(path, 3, "interface field")? {
                        "role" => {
                            icfg.role = match need(path, 4, "role")?.to_lowercase().as_str() {
                                "upstream" => crate::schema::IgmpProxyRole::Upstream,
                                "downstream" => crate::schema::IgmpProxyRole::Downstream,
                                "disabled" => crate::schema::IgmpProxyRole::Disabled,
                                other => {
                                    return Err(ConfigError::InvalidValue {
                                        field: "mld-proxy role".into(),
                                        value: other.into(),
                                        reason: "must be `upstream`, `downstream`, or `disabled`".into(),
                                    });
                                }
                            };
                        }
                        "alt-subnet" => {
                            let sub = need(path, 4, "alt-subnet")?;
                            validate_cidr("mld-proxy alt-subnet", sub)?;
                            push_unique(&mut icfg.alt_subnet, sub);
                        }
                        "threshold" => {
                            let raw = need(path, 4, "threshold")?;
                            let t: u8 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                                field: "mld-proxy threshold".into(),
                                value: raw.into(),
                                reason: "expected hop-limit threshold 0-255".into(),
                            })?;
                            icfg.threshold = Some(t);
                        }
                        other => return Err(ConfigError::InvalidPath(format!("mld-proxy interface {other}"))),
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("mld-proxy {other}"))),
        },
        "pim" => match need(path, 1, "pim field")? {
            "enable" => config.routing.pim.enable = parse_bool_flag(path, 2, "pim enable")?,
            "interface" => {
                let iface = need(path, 2, "interface")?;
                push_unique(&mut config.routing.pim.interface, iface);
            }
            "rp" => {
                let rp_ip = need(path, 2, "rp address")?;
                rp_ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                    field: "pim rp".into(),
                    value: rp_ip.into(),
                    reason: "expected IPv4 RP address".into(),
                })?;
                let rp = config.routing.pim.rp.entry(rp_ip.to_owned()).or_default();
                if path.len() > 3 {
                    if need(path, 3, "rp field")? != "group" {
                        return Err(ConfigError::InvalidPath(format!("pim rp {}", path[3])));
                    }
                    let grp = need(path, 4, "group")?;
                    validate_cidr("pim rp group", grp)?;
                    push_unique(&mut rp.group, grp);
                }
            }
            "spt-threshold" => {
                let raw = need(path, 2, "spt-threshold")?;
                config.routing.pim.spt_threshold = Some(parse_u32("pim spt-threshold", raw)?);
            }
            "bsr" => match need(path, 2, "pim bsr field")? {
                "enable" => config.routing.pim.bsr.enable = parse_bool_flag(path, 3, "pim bsr enable")?,
                "candidate-bsr" => {
                    config.routing.pim.bsr.candidate_bsr =
                        parse_bool_flag(path, 3, "pim bsr candidate-bsr")?;
                }
                "bsr-address" => {
                    let ip = need(path, 3, "bsr-address")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                        field: "pim bsr bsr-address".into(),
                        value: ip.into(),
                        reason: "expected IPv4 address".into(),
                    })?;
                    config.routing.pim.bsr.bsr_address = Some(ip.to_owned());
                }
                "bsr-priority" => {
                    let raw = need(path, 3, "bsr-priority")?;
                    config.routing.pim.bsr.bsr_priority =
                        raw.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                            field: "pim bsr bsr-priority".into(),
                            value: raw.into(),
                            reason: "expected 0-255".into(),
                        })?;
                }
                "hash-mask-len" => {
                    let raw = need(path, 3, "hash-mask-len")?;
                    let v: u8 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "pim bsr hash-mask-len".into(),
                        value: raw.into(),
                        reason: "expected 0-32".into(),
                    })?;
                    if v > 32 {
                        return Err(ConfigError::InvalidValue {
                            field: "pim bsr hash-mask-len".into(),
                            value: raw.into(),
                            reason: "expected 0-32".into(),
                        });
                    }
                    config.routing.pim.bsr.hash_mask_len = v;
                }
                "candidate-rp" => {
                    config.routing.pim.bsr.candidate_rp =
                        parse_bool_flag(path, 3, "pim bsr candidate-rp")?;
                }
                "rp-address" => {
                    let ip = need(path, 3, "rp-address")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                        field: "pim bsr rp-address".into(),
                        value: ip.into(),
                        reason: "expected IPv4 address".into(),
                    })?;
                    config.routing.pim.bsr.rp_address = Some(ip.to_owned());
                }
                "rp-priority" => {
                    let raw = need(path, 3, "rp-priority")?;
                    config.routing.pim.bsr.rp_priority =
                        raw.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                            field: "pim bsr rp-priority".into(),
                            value: raw.into(),
                            reason: "expected 0-255".into(),
                        })?;
                }
                "rp-holdtime" => {
                    let raw = need(path, 3, "rp-holdtime")?;
                    let v: u16 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "pim bsr rp-holdtime".into(),
                        value: raw.into(),
                        reason: "expected seconds (1-65535)".into(),
                    })?;
                    if v == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "pim bsr rp-holdtime".into(),
                            value: raw.into(),
                            reason: "expected seconds (1-65535)".into(),
                        });
                    }
                    config.routing.pim.bsr.rp_holdtime = v;
                }
                "rp-group" => {
                    let grp = need(path, 3, "rp-group")?;
                    validate_cidr("pim bsr rp-group", grp)?;
                    push_unique(&mut config.routing.pim.bsr.rp_group, grp);
                }
                other => return Err(ConfigError::InvalidPath(format!("pim bsr {other}"))),
            },
            other => return Err(ConfigError::InvalidPath(format!("pim {other}"))),
        },
        "rip" => match need(path, 1, "rip field")? {
            "network" => {
                let cidr = need(path, 2, "network")?;
                validate_cidr("rip network", cidr)?;
                push_unique(&mut config.routing.rip.network, cidr);
            }
            "interface" => {
                let iface = need(path, 2, "interface")?;
                push_unique(&mut config.routing.rip.interface, iface);
            }
            "passive-interface" => {
                let iface = need(path, 2, "passive-interface")?;
                push_unique(&mut config.routing.rip.passive_interface, iface);
            }
            "neighbor" => {
                let ip = need(path, 2, "neighbor")?;
                ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                    field: "neighbor".into(),
                    value: ip.into(),
                    reason: "expected IPv4 neighbor address".into(),
                })?;
                push_unique(&mut config.routing.rip.neighbor, ip);
            }
            "default-information" => {
                if need(path, 2, "default-information")? != "originate" {
                    return Err(ConfigError::InvalidPath(format!("rip default-information {}", path[2])));
                }
                config.routing.rip.default_information_originate = true;
            }
            "timers" => match need(path, 2, "timers field")? {
                "update" => {
                    let s = need(path, 3, "update interval")?;
                    config.routing.rip.update_interval =
                        s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                            field: "timers update".into(),
                            value: s.into(),
                            reason: "expected seconds (1-65535)".into(),
                        })?;
                }
                "timeout" => {
                    let s = need(path, 3, "route timeout")?;
                    config.routing.rip.route_timeout =
                        s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                            field: "timers timeout".into(),
                            value: s.into(),
                            reason: "expected seconds (1-65535)".into(),
                        })?;
                }
                other => return Err(ConfigError::InvalidPath(format!("rip timers {other}"))),
            },
            other => return Err(ConfigError::InvalidPath(format!("rip {other}"))),
        },
        "ripng" => match need(path, 1, "ripng field")? {
            "network" => {
                let cidr = need(path, 2, "network")?;
                validate_cidr("ripng network", cidr)?;
                push_unique(&mut config.routing.ripng.network, cidr);
            }
            "interface" => {
                let iface = need(path, 2, "interface")?;
                push_unique(&mut config.routing.ripng.interface, iface);
            }
            "passive-interface" => {
                let iface = need(path, 2, "passive-interface")?;
                push_unique(&mut config.routing.ripng.passive_interface, iface);
            }
            "default-information" => {
                if need(path, 2, "default-information")? != "originate" {
                    return Err(ConfigError::InvalidPath(format!("ripng default-information {}", path[2])));
                }
                config.routing.ripng.default_information_originate = true;
            }
            "timers" => match need(path, 2, "timers field")? {
                "update" => {
                    let s = need(path, 3, "update interval")?;
                    config.routing.ripng.update_interval =
                        s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                            field: "ripng timers update".into(),
                            value: s.into(),
                            reason: "expected seconds (1-65535)".into(),
                        })?;
                }
                "timeout" => {
                    let s = need(path, 3, "route timeout")?;
                    config.routing.ripng.route_timeout =
                        s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                            field: "ripng timers timeout".into(),
                            value: s.into(),
                            reason: "expected seconds (1-65535)".into(),
                        })?;
                }
                other => return Err(ConfigError::InvalidPath(format!("ripng timers {other}"))),
            },
            other => return Err(ConfigError::InvalidPath(format!("ripng {other}"))),
        },
        "babel" => match need(path, 1, "babel field")? {
            "enable" => config.routing.babel.enable = parse_bool_flag(path, 2, "babel enable")?,
            "router-id" => {
                config.routing.babel.router_id = Some(need(path, 2, "babel router-id")?.to_owned());
            }
            "redistribute-connected" => {
                config.routing.babel.redistribute_connected =
                    parse_bool_flag(path, 2, "babel redistribute-connected")?;
            }
            "redistribute-static" => {
                config.routing.babel.redistribute_static =
                    parse_bool_flag(path, 2, "babel redistribute-static")?;
            }
            "hmac-key" => {
                config.routing.babel.hmac_key = Some(need(path, 2, "babel hmac-key")?.to_owned());
            }
            "hmac-key-id" => {
                config.routing.babel.hmac_key_id = Some(need(path, 2, "babel hmac-key-id")?.to_owned());
            }
            "ipv4-via-ipv6" => {
                config.routing.babel.ipv4_via_ipv6 =
                    parse_bool_flag(path, 2, "babel ipv4-via-ipv6")?;
            }
            "interface" => {
                let ifn = need(path, 2, "interface name")?.to_owned();
                let icfg = config.routing.babel.interface.entry(ifn).or_default();
                if path.len() > 3 {
                    match need(path, 3, "babel interface field")? {
                        "wired" => icfg.wired = parse_bool_flag(path, 4, "babel wired")?,
                        "hello-interval-ms" => {
                            let raw = need(path, 4, "hello-interval-ms")?;
                            icfg.hello_interval_ms =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "babel hello-interval-ms".into(),
                                    value: raw.into(),
                                    reason: "expected milliseconds (100-65535)".into(),
                                })?;
                        }
                        "update-interval-ms" => {
                            let raw = need(path, 4, "update-interval-ms")?;
                            icfg.update_interval_ms =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "babel update-interval-ms".into(),
                                    value: raw.into(),
                                    reason: "expected milliseconds (100-65535)".into(),
                                })?;
                        }
                        "rxcost" => {
                            let raw = need(path, 4, "rxcost")?;
                            icfg.rxcost =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "babel rxcost".into(),
                                    value: raw.into(),
                                    reason: "expected 1-65534".into(),
                                })?;
                        }
                        "split-horizon" => {
                            icfg.split_horizon = parse_bool_flag(path, 4, "babel split-horizon")?;
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "babel interface {other}"
                            )));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("babel {other}"))),
        },
        "isis" => match need(path, 1, "isis field")? {
            "enable" => config.routing.isis.enable = parse_bool_flag(path, 2, "isis enable")?,
            "net" => {
                let net = need(path, 2, "isis net")?;
                if !crate::schema::is_valid_isis_net(net) {
                    return Err(ConfigError::InvalidValue {
                        field: "isis net".into(),
                        value: net.into(),
                        reason: "expected dotted hex ISO NET (e.g. 49.0001.1921.6800.1001.00)".into(),
                    });
                }
                config.routing.isis.net = Some(net.to_owned());
            }
            "level" => {
                config.routing.isis.level = match need(path, 2, "isis level")?.to_lowercase().as_str() {
                    "level-1" => crate::schema::IsisLevel::Level1,
                    "level-2" => crate::schema::IsisLevel::Level2,
                    "level-1-2" => crate::schema::IsisLevel::Level12,
                    other => {
                        return Err(ConfigError::InvalidValue {
                            field: "isis level".into(),
                            value: other.into(),
                            reason: "expected `level-1`, `level-2`, or `level-1-2`".into(),
                        });
                    }
                };
            }
            "metric-style" => {
                let style = need(path, 2, "metric-style")?.to_lowercase();
                if !matches!(style.as_str(), "wide" | "narrow" | "transition") {
                    return Err(ConfigError::InvalidValue {
                        field: "isis metric-style".into(),
                        value: style,
                        reason: "expected `wide`, `narrow`, or `transition`".into(),
                    });
                }
                config.routing.isis.metric_style = style;
            }
            "multi-topology" => {
                config.routing.isis.multi_topology =
                    parse_bool_flag(path, 2, "isis multi-topology")?;
            }
            "password" => {
                config.routing.isis.password = Some(need(path, 2, "isis password")?.to_owned());
            }
            "interface" => {
                let ifn = need(path, 2, "interface name")?.to_owned();
                let icfg = config.routing.isis.interface.entry(ifn).or_default();
                if path.len() > 3 {
                    match need(path, 3, "isis interface field")? {
                        "passive" => icfg.passive = parse_bool_flag(path, 4, "isis passive")?,
                        "metric" => {
                            let raw = need(path, 4, "metric")?;
                            icfg.metric = parse_u32("isis metric", raw)?;
                        }
                        "priority" => {
                            let raw = need(path, 4, "priority")?;
                            icfg.priority =
                                raw.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                    field: "isis priority".into(),
                                    value: raw.into(),
                                    reason: "expected 0-127".into(),
                                })?;
                        }
                        "hello-interval" => {
                            let raw = need(path, 4, "hello-interval")?;
                            icfg.hello_interval =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "isis hello-interval".into(),
                                    value: raw.into(),
                                    reason: "expected seconds (1-65535)".into(),
                                })?;
                        }
                        "hello-multiplier" => {
                            let raw = need(path, 4, "hello-multiplier")?;
                            icfg.hello_multiplier =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "isis hello-multiplier".into(),
                                    value: raw.into(),
                                    reason: "expected 1-65535".into(),
                                })?;
                        }
                        "point-to-point" => {
                            icfg.point_to_point =
                                parse_bool_flag(path, 4, "isis point-to-point")?;
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "isis interface {other}"
                            )));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("isis {other}"))),
        },
        "ecmp" => match need(path, 1, "ecmp field")? {
            "enable" => config.routing.ecmp.enable = parse_bool_flag(path, 2, "ecmp enable")?,
            "next-hop" => {
                let nh_ip = need(path, 2, "next-hop IP")?;
                nh_ip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                    field: "next-hop".into(),
                    value: nh_ip.into(),
                    reason: "expected IP address".into(),
                })?;
                let nh = config.routing.ecmp.nexthop.entry(nh_ip.to_owned()).or_default();
                if path.len() > 3 {
                    match need(path, 3, "next-hop field")? {
                        "weight" => {
                            let s = need(path, 4, "weight")?;
                            nh.weight = s.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                field: "weight".into(),
                                value: s.into(),
                                reason: "expected weight 1-255".into(),
                            })?;
                        }
                        "interface" => {
                            nh.interface = Some(need(path, 4, "interface")?.to_owned());
                        }
                        "disable" => nh.disable = parse_bool_flag(path, 4, "ecmp next-hop disable")?,
                        other => return Err(ConfigError::InvalidPath(format!("ecmp next-hop {other}"))),
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("ecmp {other}"))),
        },
        "ipv6" => match need(path, 1, "ipv6 field")? {
            "ra" => {
                let iface = need(path, 2, "interface")?.to_owned();
                let ra = config.routing.ipv6.ra.entry(iface).or_default();
                if path.len() > 3 {
                    match need(path, 3, "ra field")? {
                        "prefix" => {
                            let pfx = need(path, 4, "prefix")?;
                            validate_cidr("ipv6 ra prefix", pfx)?;
                            push_unique(&mut ra.prefix, pfx);
                        }
                        "managed" => ra.managed = parse_bool_flag(path, 4, "ra managed")?,
                        "other-config" => ra.other_config = parse_bool_flag(path, 4, "ra other-config")?,
                        "rdnss" => {
                            let ip = need(path, 4, "rdnss")?;
                            ip.parse::<std::net::Ipv6Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "rdnss".into(),
                                value: ip.into(),
                                reason: "expected IPv6 address".into(),
                            })?;
                            push_unique(&mut ra.rdnss, ip);
                        }
                        "disable" => ra.disable = parse_bool_flag(path, 4, "ra disable")?,
                        other => return Err(ConfigError::InvalidPath(format!("ipv6 ra {other}"))),
                    }
                }
            }
            "dhcpv6-pd" => {
                let wan = need(path, 2, "wan interface")?.to_owned();
                let pd = config.routing.ipv6.dhcpv6_pd.entry(wan).or_default();
                if path.len() > 3 {
                    match need(path, 3, "dhcpv6-pd field")? {
                        "prefix-length" => {
                            let s = need(path, 4, "prefix-length")?;
                            pd.prefix_len = s.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                field: "prefix-length".into(),
                                value: s.into(),
                                reason: "expected 48-64".into(),
                            })?;
                        }
                        "interface" => {
                            let lan = need(path, 4, "lan interface")?.to_owned();
                            let sla = if path.get(5).map(String::as_str) == Some("sla-id") {
                                let s = need(path, 6, "sla-id")?;
                                s.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                    field: "sla-id".into(),
                                    value: s.into(),
                                    reason: "expected integer 0-255".into(),
                                })?
                            } else {
                                0
                            };
                            pd.delegate_to.insert(lan, sla);
                        }
                        "disable" => pd.disable = parse_bool_flag(path, 4, "dhcpv6-pd disable")?,
                        other => return Err(ConfigError::InvalidPath(format!("ipv6 dhcpv6-pd {other}"))),
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("ipv6 {other}"))),
        },
        "bfd" => {
            if need(path, 1, "peer")? != "peer" {
                return Err(ConfigError::InvalidPath("expected `routing bfd peer <ip>`".into()));
            }
            let peer_ip = need(path, 2, "BFD peer IP")?.to_owned();
            validate_ip("routing bfd peer", &peer_ip)?;
            let entry = config.routing.bfd.peer.entry(peer_ip).or_default();
            if path.len() > 3 {
                match need(path, 3, "bfd peer field")? {
                    "min-tx" => {
                        let s = need(path, 4, "milliseconds (>= 50)")?;
                        entry.min_tx_ms = s.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "routing bfd min-tx".into(),
                            value: s.into(),
                            reason: "expected integer ms".into(),
                        })?;
                    }
                    "min-rx" => {
                        let s = need(path, 4, "milliseconds (>= 50)")?;
                        entry.min_rx_ms = s.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "routing bfd min-rx".into(),
                            value: s.into(),
                            reason: "expected integer ms".into(),
                        })?;
                    }
                    "multiplier" => {
                        let s = need(path, 4, "multiplier (>= 1)")?;
                        entry.multiplier = s.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "routing bfd multiplier".into(),
                            value: s.into(),
                            reason: "expected integer 1-255".into(),
                        })?;
                    }
                    "source-address" => {
                        let ip = need(path, 4, "source IP")?;
                        validate_ip("routing bfd source-address", ip)?;
                        entry.source_address = Some(ip.to_owned());
                    }
                    "disable" => entry.disable = parse_bool_flag(path, 4, "bfd peer disable")?,
                    other => return Err(ConfigError::InvalidPath(format!("bfd peer {other}"))),
                }
            }
        }
        "prefix-list" => {
            let name = need(path, 1, "prefix-list name")?.to_owned();
            if need(path, 2, "rule")? != "rule" {
                return Err(ConfigError::InvalidPath("expected `routing prefix-list <name> rule <n>`".into()));
            }
            let rnum: u32 = need(path, 3, "rule number")?.parse().map_err(|_| ConfigError::InvalidValue {
                field: "prefix-list rule".into(),
                value: path[3].clone(),
                reason: "expected integer rule number".into(),
            })?;
            let pl = config.routing.prefix_list.entry(name).or_default();
            let rule = pl.rule.entry(rnum).or_default();
            match need(path, 4, "prefix-list rule field")? {
                "action" => {
                    rule.action = match need(path, 5, "permit | deny")? {
                        "permit" => crate::schema::PolicyAction::Permit,
                        "deny" => crate::schema::PolicyAction::Deny,
                        other => return Err(ConfigError::InvalidValue {
                            field: "prefix-list action".into(),
                            value: other.into(),
                            reason: "expected permit or deny".into(),
                        }),
                    };
                }
                "prefix" => {
                    let pfx = need(path, 5, "CIDR prefix")?;
                    validate_cidr("prefix-list prefix", pfx)?;
                    rule.prefix = pfx.to_owned();
                }
                "ge" => {
                    let s = need(path, 5, "min prefix length")?;
                    rule.ge = Some(s.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "prefix-list ge".into(),
                        value: s.into(),
                        reason: "expected integer 0-128".into(),
                    })?);
                }
                "le" => {
                    let s = need(path, 5, "max prefix length")?;
                    rule.le = Some(s.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "prefix-list le".into(),
                        value: s.into(),
                        reason: "expected integer 0-128".into(),
                    })?);
                }
                other => return Err(ConfigError::InvalidPath(format!("prefix-list rule {other}"))),
            }
        }
        "route-map" => {
            let name = need(path, 1, "route-map name")?.to_owned();
            if need(path, 2, "rule")? != "rule" {
                return Err(ConfigError::InvalidPath("expected `routing route-map <name> rule <n>`".into()));
            }
            let rnum: u32 = need(path, 3, "rule number")?.parse().map_err(|_| ConfigError::InvalidValue {
                field: "route-map rule".into(),
                value: path[3].clone(),
                reason: "expected integer rule number".into(),
            })?;
            let rm = config.routing.route_map.entry(name).or_default();
            let rule = rm.rule.entry(rnum).or_default();
            match need(path, 4, "route-map rule field")? {
                "action" => {
                    rule.action = match need(path, 5, "permit | deny")? {
                        "permit" => crate::schema::PolicyAction::Permit,
                        "deny" => crate::schema::PolicyAction::Deny,
                        other => return Err(ConfigError::InvalidValue {
                            field: "route-map action".into(),
                            value: other.into(),
                            reason: "expected permit or deny".into(),
                        }),
                    };
                }
                "match" => match need(path, 5, "prefix-list | community")? {
                    "prefix-list" => {
                        rule.match_prefix_list = Some(need(path, 6, "prefix-list name")?.to_owned());
                    }
                    "community" => {
                        let c = need(path, 6, "AA:NN")?;
                        if crate::schema::parse_bgp_community(c).is_none() {
                            return Err(ConfigError::InvalidValue {
                                field: "route-map match community".into(),
                                value: c.into(),
                                reason: "expected AA:NN".into(),
                            });
                        }
                        rule.match_community = Some(c.to_owned());
                    }
                    "rpki" => {
                        rule.match_rpki = Some(match need(path, 6, "valid | invalid | not-found")? {
                            "valid" => crate::schema::RpkiState::Valid,
                            "invalid" => crate::schema::RpkiState::Invalid,
                            "not-found" => crate::schema::RpkiState::NotFound,
                            other => {
                                return Err(ConfigError::InvalidValue {
                                    field: "route-map match rpki".into(),
                                    value: other.into(),
                                    reason: "expected `valid`, `invalid`, or `not-found`".into(),
                                });
                            }
                        });
                    }
                    other => return Err(ConfigError::InvalidPath(format!("route-map match {other}"))),
                },
                "set" => match need(path, 5, "local-preference | metric | community | as-path-prepend")? {
                    "local-preference" => {
                        let s = need(path, 6, "local-preference")?;
                        rule.set_local_pref = Some(s.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "route-map set local-preference".into(),
                            value: s.into(),
                            reason: "expected u32".into(),
                        })?);
                    }
                    "metric" => {
                        let s = need(path, 6, "MED")?;
                        rule.set_med = Some(s.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "route-map set metric".into(),
                            value: s.into(),
                            reason: "expected u32".into(),
                        })?);
                    }
                    "community" => {
                        let c = need(path, 6, "AA:NN")?;
                        if crate::schema::parse_bgp_community(c).is_none() {
                            return Err(ConfigError::InvalidValue {
                                field: "route-map set community".into(),
                                value: c.into(),
                                reason: "expected AA:NN".into(),
                            });
                        }
                        rule.set_community = Some(c.to_owned());
                    }
                    "as-path-prepend" => {
                        let s = need(path, 6, "count")?;
                        rule.set_as_path_prepend = Some(s.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "route-map set as-path-prepend".into(),
                            value: s.into(),
                            reason: "expected u8".into(),
                        })?);
                    }
                    other => return Err(ConfigError::InvalidPath(format!("route-map set {other}"))),
                },
                other => return Err(ConfigError::InvalidPath(format!("route-map rule {other}"))),
            }
        }
        "rpki" => match need(path, 1, "rpki field")? {
            "enable" => config.routing.rpki.enable = parse_bool_flag(path, 2, "rpki enable")?,
            "poll-interval" => {
                let raw = need(path, 2, "poll-interval")?;
                config.routing.rpki.poll_interval_secs = parse_u32("rpki poll-interval", raw)?;
            }
            "cache" => {
                let cname = need(path, 2, "cache name")?.to_owned();
                let ccfg = config.routing.rpki.cache.entry(cname).or_default();
                if path.len() > 3 {
                    match need(path, 3, "rpki cache field")? {
                        "host" => ccfg.host = need(path, 4, "host")?.to_owned(),
                        "port" => {
                            ccfg.port = parse_port_u16("rpki cache port", need(path, 4, "port")?)?;
                        }
                        "preference" => {
                            let raw = need(path, 4, "preference")?;
                            ccfg.preference =
                                raw.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                    field: "rpki cache preference".into(),
                                    value: raw.into(),
                                    reason: "expected 0-255".into(),
                                })?;
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!("rpki cache {other}")));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("rpki {other}"))),
        },
        "nhrp" => match need(path, 1, "nhrp field")? {
            "enable" => config.routing.nhrp.enable = parse_bool_flag(path, 2, "nhrp enable")?,
            "interface" => {
                let ifn = need(path, 2, "interface name")?.to_owned();
                let ncfg = config.routing.nhrp.interface.entry(ifn).or_default();
                if path.len() > 3 {
                    match need(path, 3, "nhrp interface field")? {
                        "network-id" => {
                            ncfg.network_id =
                                parse_u32("nhrp network-id", need(path, 4, "network-id")?)?;
                        }
                        "holdtime" => {
                            let raw = need(path, 4, "holdtime")?;
                            ncfg.holdtime =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "nhrp holdtime".into(),
                                    value: raw.into(),
                                    reason: "expected seconds (1-65535)".into(),
                                })?;
                        }
                        "nhs" => {
                            let ip = need(path, 4, "nhs IPv4 address")?;
                            ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "nhrp nhs".into(),
                                value: ip.into(),
                                reason: "expected IPv4 NHS address".into(),
                            })?;
                            push_unique(&mut ncfg.nhs, ip);
                        }
                        "map" => {
                            let proto_ip = need(path, 4, "overlay IPv4")?;
                            let nbma_ip = need(path, 5, "NBMA underlay IPv4")?;
                            proto_ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "nhrp map overlay".into(),
                                value: proto_ip.into(),
                                reason: "expected IPv4 address".into(),
                            })?;
                            nbma_ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "nhrp map nbma".into(),
                                value: nbma_ip.into(),
                                reason: "expected IPv4 address".into(),
                            })?;
                            ncfg.map.insert(proto_ip.to_owned(), nbma_ip.to_owned());
                        }
                        "authentication" => {
                            ncfg.authentication =
                                Some(need(path, 4, "nhrp authentication key")?.to_owned());
                        }
                        "redirect" => {
                            ncfg.redirect = parse_bool_flag(path, 4, "nhrp redirect")?;
                        }
                        "shortcut" => {
                            ncfg.shortcut = parse_bool_flag(path, 4, "nhrp shortcut")?;
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "nhrp interface {other}"
                            )));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("nhrp {other}"))),
        },
        "mpls" => match need(path, 1, "mpls field")? {
            "enable" => config.routing.mpls.enable = parse_bool_flag(path, 2, "mpls enable")?,
            "platform-labels" => {
                config.routing.mpls.platform_labels =
                    parse_u32("mpls platform-labels", need(path, 2, "platform-labels")?)?;
            }
            "interface" => {
                push_unique(&mut config.routing.mpls.interface, need(path, 2, "interface")?);
            }
            "ldp" => match need(path, 2, "mpls ldp field")? {
                "enable" => {
                    config.routing.mpls.ldp.enable = parse_bool_flag(path, 3, "mpls ldp enable")?;
                }
                "router-id" => {
                    let ip = need(path, 3, "router-id")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                        field: "mpls ldp router-id".into(),
                        value: ip.into(),
                        reason: "expected IPv4 LSR router-id".into(),
                    })?;
                    config.routing.mpls.ldp.router_id = Some(ip.to_owned());
                }
                "transport-address" => {
                    let ip = need(path, 3, "transport-address")?;
                    ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                        field: "mpls ldp transport-address".into(),
                        value: ip.into(),
                        reason: "expected IPv4 transport address".into(),
                    })?;
                    config.routing.mpls.ldp.transport_address = Some(ip.to_owned());
                }
                "hello-holdtime" => {
                    let raw = need(path, 3, "hello-holdtime")?;
                    config.routing.mpls.ldp.hello_holdtime =
                        raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                            field: "mpls ldp hello-holdtime".into(),
                            value: raw.into(),
                            reason: "expected seconds (1-65535)".into(),
                        })?;
                }
                "keepalive-holdtime" => {
                    let raw = need(path, 3, "keepalive-holdtime")?;
                    config.routing.mpls.ldp.keepalive_holdtime =
                        raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                            field: "mpls ldp keepalive-holdtime".into(),
                            value: raw.into(),
                            reason: "expected seconds (1-65535)".into(),
                        })?;
                }
                other => return Err(ConfigError::InvalidPath(format!("mpls ldp {other}"))),
            },
            "static-lsp" => {
                let lname = need(path, 2, "static-lsp name")?.to_owned();
                let lsp = config.routing.mpls.static_lsp.entry(lname).or_default();
                if path.len() > 3 {
                    match need(path, 3, "static-lsp field")? {
                        "in-label" => {
                            lsp.in_label = Some(parse_u32("in-label", need(path, 4, "in-label")?)?);
                        }
                        "prefix" => {
                            let p = need(path, 4, "prefix CIDR")?;
                            validate_cidr("mpls static-lsp prefix", p)?;
                            lsp.prefix = Some(p.to_owned());
                        }
                        "out-label" => {
                            lsp.out_label =
                                Some(parse_u32("out-label", need(path, 4, "out-label")?)?);
                        }
                        "next-hop" => {
                            let ip = need(path, 4, "next-hop IP")?;
                            validate_ip("mpls static-lsp next-hop", ip)?;
                            lsp.next_hop = Some(ip.to_owned());
                        }
                        "interface" => {
                            lsp.interface = Some(need(path, 4, "interface")?.to_owned());
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "mpls static-lsp {other}"
                            )));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("mpls {other}"))),
        },
        "rsvp-te" => match need(path, 1, "rsvp-te field")? {
            "enable" => config.routing.rsvp_te.enable = parse_bool_flag(path, 2, "rsvp-te enable")?,
            "router-id" => {
                let ip = need(path, 2, "router-id")?;
                ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                    field: "rsvp-te router-id".into(),
                    value: ip.into(),
                    reason: "expected IPv4 address".into(),
                })?;
                config.routing.rsvp_te.router_id = Some(ip.to_owned());
            }
            "interface" => {
                push_unique(&mut config.routing.rsvp_te.interface, need(path, 2, "interface")?);
            }
            "refresh-interval" => {
                let raw = need(path, 2, "refresh-interval")?;
                config.routing.rsvp_te.refresh_interval =
                    raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                        field: "rsvp-te refresh-interval".into(),
                        value: raw.into(),
                        reason: "expected seconds (1-65535)".into(),
                    })?;
            }
            "tunnel" => {
                let tname = need(path, 2, "tunnel name")?.to_owned();
                let tcfg = config.routing.rsvp_te.tunnel.entry(tname).or_default();
                if path.len() > 3 {
                    match need(path, 3, "rsvp-te tunnel field")? {
                        "tunnel-id" => {
                            let raw = need(path, 4, "tunnel-id")?;
                            tcfg.tunnel_id =
                                raw.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                    field: "rsvp-te tunnel-id".into(),
                                    value: raw.into(),
                                    reason: "expected 1-65535".into(),
                                })?;
                        }
                        "destination" => {
                            let ip = need(path, 4, "destination IPv4")?;
                            ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "rsvp-te destination".into(),
                                value: ip.into(),
                                reason: "expected IPv4 destination".into(),
                            })?;
                            tcfg.destination = ip.to_owned();
                        }
                        "source" => {
                            let ip = need(path, 4, "source IPv4")?;
                            ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "rsvp-te source".into(),
                                value: ip.into(),
                                reason: "expected IPv4 source".into(),
                            })?;
                            tcfg.source = Some(ip.to_owned());
                        }
                        "bandwidth-kbps" => {
                            tcfg.bandwidth_kbps = parse_u32(
                                "rsvp-te bandwidth-kbps",
                                need(path, 4, "bandwidth-kbps")?,
                            )?;
                        }
                        "setup-priority" => {
                            let raw = need(path, 4, "setup-priority")?;
                            tcfg.setup_priority =
                                raw.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                    field: "rsvp-te setup-priority".into(),
                                    value: raw.into(),
                                    reason: "expected 0-7".into(),
                                })?;
                        }
                        "hold-priority" => {
                            let raw = need(path, 4, "hold-priority")?;
                            tcfg.hold_priority =
                                raw.parse::<u8>().map_err(|_| ConfigError::InvalidValue {
                                    field: "rsvp-te hold-priority".into(),
                                    value: raw.into(),
                                    reason: "expected 0-7".into(),
                                })?;
                        }
                        "explicit-path" => {
                            let hop = need(path, 4, "ERO hop IPv4")?;
                            hop.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                                field: "rsvp-te explicit-path".into(),
                                value: hop.into(),
                                reason: "expected IPv4 hop".into(),
                            })?;
                            tcfg.explicit_path.push(hop.to_owned());
                        }
                        "record-route" => {
                            tcfg.record_route = parse_bool_flag(path, 4, "rsvp-te record-route")?;
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "rsvp-te tunnel {other}"
                            )));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("rsvp-te {other}"))),
        },
        "segment-routing" => match need(path, 1, "segment-routing field")? {
            "enable" => {
                config.routing.segment_routing.enable =
                    parse_bool_flag(path, 2, "segment-routing enable")?;
            }
            "srgb-start" => {
                config.routing.segment_routing.srgb_start =
                    parse_u32("segment-routing srgb-start", need(path, 2, "srgb-start")?)?;
            }
            "srgb-range" => {
                config.routing.segment_routing.srgb_range =
                    parse_u32("segment-routing srgb-range", need(path, 2, "srgb-range")?)?;
            }
            "prefix-sid" => {
                let pfx = need(path, 2, "prefix CIDR")?;
                validate_cidr("segment-routing prefix-sid", pfx)?;
                let idx = parse_u32("prefix-sid index", need(path, 3, "SID index")?)?;
                config
                    .routing
                    .segment_routing
                    .prefix_sid
                    .insert(pfx.to_owned(), idx);
            }
            "srv6" => match need(path, 2, "srv6 field")? {
                "enable" => {
                    config.routing.segment_routing.srv6.enable =
                        parse_bool_flag(path, 3, "srv6 enable")?;
                }
                "locator" => {
                    let loc = need(path, 3, "IPv6 locator CIDR")?;
                    validate_cidr("srv6 locator", loc)?;
                    config.routing.segment_routing.srv6.locator = Some(loc.to_owned());
                }
                "local-sid" => {
                    let sid = need(path, 3, "IPv6 local SID")?.to_owned();
                    let scfg = config
                        .routing
                        .segment_routing
                        .srv6
                        .local_sid
                        .entry(sid)
                        .or_default();
                    if path.len() > 4 {
                        match need(path, 4, "local-sid field")? {
                            "action" => {
                                scfg.action = need(path, 5, "end|end-dx4|end-dx6|end-dt4|end-dt6")?
                                    .to_lowercase();
                            }
                            "next-hop" => {
                                let ip = need(path, 5, "next-hop IP")?;
                                validate_ip("srv6 local-sid next-hop", ip)?;
                                scfg.next_hop = Some(ip.to_owned());
                            }
                            "table" => {
                                scfg.table = Some(parse_u32("srv6 table", need(path, 5, "table")?)?);
                            }
                            "interface" => {
                                scfg.interface = Some(need(path, 5, "interface")?.to_owned());
                            }
                            other => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "srv6 local-sid {other}"
                                )));
                            }
                        }
                    }
                }
                "policy" => {
                    let pname = need(path, 3, "SRv6 policy name")?.to_owned();
                    let pcfg = config
                        .routing
                        .segment_routing
                        .srv6
                        .policy
                        .entry(pname)
                        .or_default();
                    if path.len() > 4 {
                        match need(path, 4, "srv6 policy field")? {
                            "prefix" => {
                                let p = need(path, 5, "prefix CIDR")?;
                                validate_cidr("srv6 policy prefix", p)?;
                                pcfg.prefix = Some(p.to_owned());
                            }
                            "mode" => {
                                pcfg.mode = need(path, 5, "encap|inline")?.to_lowercase();
                            }
                            "sid" => {
                                let s = need(path, 5, "IPv6 SID")?;
                                s.parse::<std::net::Ipv6Addr>().map_err(|_| {
                                    ConfigError::InvalidValue {
                                        field: "srv6 policy sid".into(),
                                        value: s.into(),
                                        reason: "expected IPv6 SID".into(),
                                    }
                                })?;
                                pcfg.sid_list.push(s.to_owned());
                            }
                            other => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "srv6 policy {other}"
                                )));
                            }
                        }
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("srv6 {other}"))),
            },
            other => return Err(ConfigError::InvalidPath(format!("segment-routing {other}"))),
        },
        other => return Err(ConfigError::InvalidPath(format!("routing {other}"))),
    }
    Ok(())
}

fn delete_routing(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "routing type")? {
        "static" => delete_static_route_map(&mut config.routing.r#static, &path[1..])?,
        "table" => {
            let tid = parse_u32("routing table", need(path, 1, "table id")?)?;
            if path.len() == 2 {
                config.routing.table.remove(&tid);
            } else if let Some(tbl) = config.routing.table.get_mut(&tid) {
                match path[2].as_str() {
                    "description" => tbl.description = None,
                    "route" => delete_static_route_map(&mut tbl.route, &path[2..])?,
                    other => return Err(ConfigError::InvalidPath(format!("routing table {other}"))),
                }
            }
        }
        "policy" => {
            if need(path, 1, "rule")? == "rule" {
                let rnum = parse_u32("rule", need(path, 2, "rule number")?)?;
                if path.len() == 3 {
                    config.routing.policy.remove(&rnum);
                } else if let Some(rule) = config.routing.policy.get_mut(&rnum) {
                    match path[3].as_str() {
                        "description" => rule.description = None,
                        "source" => rule.source = None,
                        "destination" => rule.destination = None,
                        "inbound-interface" => rule.inbound_interface = None,
                        "table" => rule.table = None,
                        "disable" => rule.disable = false,
                        other => return Err(ConfigError::InvalidPath(format!("routing policy {other}"))),
                    }
                }
            }
        }
        "wan-failover" => match need(path, 1, "wan-failover property")? {
            "enable" => config.routing.wan_failover.enable = false,
            "flush-conntrack" => config.routing.wan_failover.flush_conntrack = true,
            "interface" => {
                let ifname = need(path, 2, "wan interface name")?;
                if path.len() == 3 {
                    config.routing.wan_failover.interface.remove(ifname);
                } else if let Some(wan) = config.routing.wan_failover.interface.get_mut(ifname) {
                    match path[3].as_str() {
                        "description" => wan.description = None,
                        "next-hop" => wan.next_hop = None,
                        "priority" => wan.priority = 10,
                        "probe-target" => wan.probe_target = None,
                        "probe-mode" => wan.probe_mode = NetwatchMode::Icmp,
                        "probe-port" => wan.probe_port = None,
                        "interval" => wan.interval_secs = 5,
                        "fall-count" => wan.fall_count = 3,
                        "rise-count" => wan.rise_count = 2,
                        other => return Err(ConfigError::InvalidPath(format!("wan-failover {other}"))),
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("wan-failover {other}"))),
        },
        "bgp" => {
            if let Some(asn_s) = path.get(1) {
                let asn = parse_u32("bgp asn", asn_s)?;
                if path.len() == 2 {
                    config.routing.bgp.remove(&asn);
                } else if let Some(bgp) = config.routing.bgp.get_mut(&asn) {
                    match path[2].as_str() {
                        "router-id" => bgp.router_id = None,
                        "network" => {
                            if let Some(n) = path.get(3) {
                                bgp.network.retain(|x| x != n);
                            } else {
                                bgp.network.clear();
                            }
                        }
                        "ipv6-network" => {
                            if let Some(n) = path.get(3) {
                                bgp.ipv6_network.retain(|x| x != n);
                            } else {
                                bgp.ipv6_network.clear();
                            }
                        }
                        "graceful-restart" => bgp.graceful_restart = false,
                        "graceful-restart-time" => {
                            bgp.graceful_restart_time = crate::schema::DEFAULT_BGP_GRACEFUL_RESTART_TIME;
                        }
                        "neighbor" => {
                            if let Some(nip) = path.get(3) {
                                if path.len() == 4 {
                                    bgp.neighbor.remove(nip);
                                } else if let Some(nbr) = bgp.neighbor.get_mut(nip) {
                                    match path[4].as_str() {
                                        "remote-as" => nbr.remote_as = None,
                                        "description" => nbr.description = None,
                                        "ebgp-multihop" => nbr.ebgp_multihop = None,
                                        "bfd" => nbr.bfd = false,
                                        "ipv6-unicast" => nbr.ipv6_unicast = false,
                                        "evpn" => nbr.evpn = false,
                                        "extended-nexthop" => nbr.extended_nexthop = false,
                                        "interface" => nbr.interface = None,
                                        "password" => nbr.password = None,
                                        "tcp-ao-key" => nbr.tcp_ao_key = None,
                                        "tcp-ao-send-id" => nbr.tcp_ao_send_id = 0,
                                        "tcp-ao-recv-id" => nbr.tcp_ao_recv_id = 0,
                                        "tcp-ao-alg" => {
                                            nbr.tcp_ao_alg = crate::schema::TcpAoAlgorithm::HmacSha1;
                                        }
                                        "route-map-in" => nbr.route_map_in = None,
                                        "route-map-out" => nbr.route_map_out = None,
                                        "disable" => nbr.disable = false,
                                        other => return Err(ConfigError::InvalidPath(format!("bgp neighbor {other}"))),
                                    }
                                }
                            } else {
                                bgp.neighbor.clear();
                            }
                        }
                        "evpn" => {
                            if path.len() == 3 {
                                bgp.evpn = Default::default();
                            } else {
                                match path[3].as_str() {
                                    "enable" => bgp.evpn.enable = false,
                                    "advertise-all-vni" => bgp.evpn.advertise_all_vni = false,
                                    "vni" => {
                                        if let Some(vs) = path.get(4).and_then(|s| s.parse::<u32>().ok()) {
                                            bgp.evpn.vni.remove(&vs);
                                        } else {
                                            bgp.evpn.vni.clear();
                                        }
                                    }
                                    other => {
                                        return Err(ConfigError::InvalidPath(format!(
                                            "bgp evpn {other}"
                                        )));
                                    }
                                }
                            }
                        }
                        other => return Err(ConfigError::InvalidPath(format!("bgp {other}"))),
                    }
                }
            } else {
                config.routing.bgp.clear();
            }
        }
        "ospf" => {
            if path.len() == 1 {
                config.routing.ospf = Default::default();
            } else {
                match path[1].as_str() {
                    "router-id" => config.routing.ospf.router_id = None,
                    "area" => {
                        if let Some(a) = path.get(2) {
                            if path.get(3).map(String::as_str) == Some("network") {
                                if let Some(area) = config.routing.ospf.area.get_mut(a) {
                                    if let Some(net) = path.get(4) {
                                        area.network.retain(|x| x != net);
                                    } else {
                                        area.network.clear();
                                    }
                                    if area.network.is_empty() {
                                        config.routing.ospf.area.remove(a);
                                    }
                                }
                            } else {
                                config.routing.ospf.area.remove(a);
                            }
                        } else {
                            config.routing.ospf.area.clear();
                        }
                    }
                    "passive-interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.ospf.passive_interface.retain(|x| x != i);
                        } else {
                            config.routing.ospf.passive_interface.clear();
                        }
                    }
                    "default-information" => config.routing.ospf.default_information_originate = false,
                    other => return Err(ConfigError::InvalidPath(format!("ospf {other}"))),
                }
            }
        }
        "ospfv3" => {
            if path.len() == 1 {
                config.routing.ospfv3 = Default::default();
            } else {
                match path[1].as_str() {
                    "router-id" => config.routing.ospfv3.router_id = None,
                    "area" => {
                        if let Some(a) = path.get(2) {
                            if path.get(3).map(String::as_str) == Some("interface") {
                                if let Some(area) = config.routing.ospfv3.area.get_mut(a) {
                                    if let Some(ifn) = path.get(4) {
                                        area.interface.retain(|x| x != ifn);
                                    } else {
                                        area.interface.clear();
                                    }
                                    if area.interface.is_empty() {
                                        config.routing.ospfv3.area.remove(a);
                                    }
                                }
                            } else {
                                config.routing.ospfv3.area.remove(a);
                            }
                        } else {
                            config.routing.ospfv3.area.clear();
                        }
                    }
                    "passive-interface" => {
                        if let Some(ifn) = path.get(2) {
                            config.routing.ospfv3.passive_interface.retain(|x| x != ifn);
                        } else {
                            config.routing.ospfv3.passive_interface.clear();
                        }
                    }
                    "default-information" => config.routing.ospfv3.default_information_originate = false,
                    other => return Err(ConfigError::InvalidPath(format!("ospfv3 {other}"))),
                }
            }
        }
        "igmp-proxy" => {
            if path.len() == 1 {
                config.routing.igmp_proxy = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.igmp_proxy.enable = false,
                    "interface" => {
                        if let Some(ifn) = path.get(2) {
                            if path.len() == 3 {
                                config.routing.igmp_proxy.interface.remove(ifn);
                            } else if let Some(icfg) = config.routing.igmp_proxy.interface.get_mut(ifn) {
                                match path[3].as_str() {
                                    "role" => icfg.role = crate::schema::IgmpProxyRole::Downstream,
                                    "alt-subnet" => {
                                        if let Some(s) = path.get(4) {
                                            icfg.alt_subnet.retain(|x| x != s);
                                        } else {
                                            icfg.alt_subnet.clear();
                                        }
                                    }
                                    "threshold" => icfg.threshold = None,
                                    other => return Err(ConfigError::InvalidPath(format!("igmp-proxy interface {other}"))),
                                }
                            }
                        } else {
                            config.routing.igmp_proxy.interface.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("igmp-proxy {other}"))),
                }
            }
        }
        "mld-proxy" => {
            if path.len() == 1 {
                config.routing.mld_proxy = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.mld_proxy.enable = false,
                    "interface" => {
                        if let Some(ifn) = path.get(2) {
                            if path.len() == 3 {
                                config.routing.mld_proxy.interface.remove(ifn);
                            } else if let Some(icfg) = config.routing.mld_proxy.interface.get_mut(ifn) {
                                match path[3].as_str() {
                                    "role" => icfg.role = crate::schema::IgmpProxyRole::Downstream,
                                    "alt-subnet" => {
                                        if let Some(s) = path.get(4) {
                                            icfg.alt_subnet.retain(|x| x != s);
                                        } else {
                                            icfg.alt_subnet.clear();
                                        }
                                    }
                                    "threshold" => icfg.threshold = None,
                                    other => return Err(ConfigError::InvalidPath(format!("mld-proxy interface {other}"))),
                                }
                            }
                        } else {
                            config.routing.mld_proxy.interface.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("mld-proxy {other}"))),
                }
            }
        }
        "pim" => {
            if path.len() == 1 {
                config.routing.pim = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.pim.enable = false,
                    "interface" => {
                        if let Some(ifn) = path.get(2) {
                            config.routing.pim.interface.retain(|x| x != ifn);
                        } else {
                            config.routing.pim.interface.clear();
                        }
                    }
                    "rp" => {
                        if let Some(rp) = path.get(2) {
                            if path.get(3).map(String::as_str) == Some("group") {
                                if let Some(rcfg) = config.routing.pim.rp.get_mut(rp) {
                                    if let Some(g) = path.get(4) {
                                        rcfg.group.retain(|x| x != g);
                                    } else {
                                        rcfg.group.clear();
                                    }
                                }
                            } else {
                                config.routing.pim.rp.remove(rp);
                            }
                        } else {
                            config.routing.pim.rp.clear();
                        }
                    }
                    "spt-threshold" => config.routing.pim.spt_threshold = None,
                    "bsr" => {
                        if path.len() == 2 {
                            config.routing.pim.bsr = Default::default();
                        } else {
                            match path[2].as_str() {
                                "enable" => config.routing.pim.bsr.enable = false,
                                "candidate-bsr" => config.routing.pim.bsr.candidate_bsr = false,
                                "bsr-address" => config.routing.pim.bsr.bsr_address = None,
                                "bsr-priority" => config.routing.pim.bsr.bsr_priority = 64,
                                "hash-mask-len" => config.routing.pim.bsr.hash_mask_len = 30,
                                "candidate-rp" => config.routing.pim.bsr.candidate_rp = false,
                                "rp-address" => config.routing.pim.bsr.rp_address = None,
                                "rp-priority" => config.routing.pim.bsr.rp_priority = 192,
                                "rp-holdtime" => config.routing.pim.bsr.rp_holdtime = 150,
                                "rp-group" => {
                                    if let Some(g) = path.get(3) {
                                        config.routing.pim.bsr.rp_group.retain(|x| x != g);
                                    } else {
                                        config.routing.pim.bsr.rp_group.clear();
                                    }
                                }
                                other => return Err(ConfigError::InvalidPath(format!("pim bsr {other}"))),
                            }
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("pim {other}"))),
                }
            }
        }
        "rip" => {
            if path.len() == 1 {
                config.routing.rip = Default::default();
            } else {
                match path[1].as_str() {
                    "network" => {
                        if let Some(n) = path.get(2) {
                            config.routing.rip.network.retain(|x| x != n);
                        } else {
                            config.routing.rip.network.clear();
                        }
                    }
                    "interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.rip.interface.retain(|x| x != i);
                        } else {
                            config.routing.rip.interface.clear();
                        }
                    }
                    "passive-interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.rip.passive_interface.retain(|x| x != i);
                        } else {
                            config.routing.rip.passive_interface.clear();
                        }
                    }
                    "neighbor" => {
                        if let Some(n) = path.get(2) {
                            config.routing.rip.neighbor.retain(|x| x != n);
                        } else {
                            config.routing.rip.neighbor.clear();
                        }
                    }
                    "default-information" => {
                        config.routing.rip.default_information_originate = false;
                    }
                    "timers" => {
                        config.routing.rip.update_interval = 30;
                        config.routing.rip.route_timeout = 180;
                    }
                    other => return Err(ConfigError::InvalidPath(format!("rip {other}"))),
                }
            }
        }
        "ripng" => {
            if path.len() == 1 {
                config.routing.ripng = Default::default();
            } else {
                match path[1].as_str() {
                    "network" => {
                        if let Some(n) = path.get(2) {
                            config.routing.ripng.network.retain(|x| x != n);
                        } else {
                            config.routing.ripng.network.clear();
                        }
                    }
                    "interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.ripng.interface.retain(|x| x != i);
                        } else {
                            config.routing.ripng.interface.clear();
                        }
                    }
                    "passive-interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.ripng.passive_interface.retain(|x| x != i);
                        } else {
                            config.routing.ripng.passive_interface.clear();
                        }
                    }
                    "default-information" => {
                        config.routing.ripng.default_information_originate = false;
                    }
                    "timers" => {
                        config.routing.ripng.update_interval = 30;
                        config.routing.ripng.route_timeout = 180;
                    }
                    other => return Err(ConfigError::InvalidPath(format!("ripng {other}"))),
                }
            }
        }
        "babel" => {
            if path.len() == 1 {
                config.routing.babel = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.babel.enable = false,
                    "router-id" => config.routing.babel.router_id = None,
                    "redistribute-connected" => config.routing.babel.redistribute_connected = false,
                    "redistribute-static" => config.routing.babel.redistribute_static = false,
                    "hmac-key" => config.routing.babel.hmac_key = None,
                    "hmac-key-id" => config.routing.babel.hmac_key_id = None,
                    "ipv4-via-ipv6" => config.routing.babel.ipv4_via_ipv6 = true,
                    "interface" => {
                        if let Some(ifn) = path.get(2) {
                            if path.len() == 3 {
                                config.routing.babel.interface.remove(ifn);
                            } else if let Some(icfg) = config.routing.babel.interface.get_mut(ifn) {
                                match path[3].as_str() {
                                    "wired" => icfg.wired = true,
                                    "hello-interval-ms" => icfg.hello_interval_ms = 4000,
                                    "update-interval-ms" => icfg.update_interval_ms = 16_000,
                                    "rxcost" => icfg.rxcost = 96,
                                    "split-horizon" => icfg.split_horizon = true,
                                    other => {
                                        return Err(ConfigError::InvalidPath(format!(
                                            "babel interface {other}"
                                        )));
                                    }
                                }
                            }
                        } else {
                            config.routing.babel.interface.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("babel {other}"))),
                }
            }
        }
        "isis" => {
            if path.len() == 1 {
                config.routing.isis = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.isis.enable = false,
                    "net" => config.routing.isis.net = None,
                    "level" => config.routing.isis.level = crate::schema::IsisLevel::Level12,
                    "metric-style" => config.routing.isis.metric_style = "wide".into(),
                    "multi-topology" => config.routing.isis.multi_topology = true,
                    "password" => config.routing.isis.password = None,
                    "interface" => {
                        if let Some(ifn) = path.get(2) {
                            if path.len() == 3 {
                                config.routing.isis.interface.remove(ifn);
                            } else if let Some(icfg) = config.routing.isis.interface.get_mut(ifn) {
                                match path[3].as_str() {
                                    "passive" => icfg.passive = false,
                                    "metric" => icfg.metric = 10,
                                    "priority" => icfg.priority = 64,
                                    "hello-interval" => icfg.hello_interval = 10,
                                    "hello-multiplier" => icfg.hello_multiplier = 3,
                                    "point-to-point" => icfg.point_to_point = false,
                                    other => {
                                        return Err(ConfigError::InvalidPath(format!(
                                            "isis interface {other}"
                                        )));
                                    }
                                }
                            }
                        } else {
                            config.routing.isis.interface.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("isis {other}"))),
                }
            }
        }
        "ecmp" => {
            if path.len() == 1 {
                config.routing.ecmp = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.ecmp.enable = false,
                    "next-hop" => {
                        if let Some(nh) = path.get(2) {
                            config.routing.ecmp.nexthop.remove(nh);
                        } else {
                            config.routing.ecmp.nexthop.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("ecmp {other}"))),
                }
            }
        }
        "ipv6" => {
            if path.len() == 1 {
                config.routing.ipv6 = Default::default();
            } else {
                match path[1].as_str() {
                    "ra" => {
                        if let Some(i) = path.get(2) {
                            config.routing.ipv6.ra.remove(i);
                        } else {
                            config.routing.ipv6.ra.clear();
                        }
                    }
                    "dhcpv6-pd" => {
                        if let Some(w) = path.get(2) {
                            config.routing.ipv6.dhcpv6_pd.remove(w);
                        } else {
                            config.routing.ipv6.dhcpv6_pd.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("ipv6 {other}"))),
                }
            }
        }
        "bfd" => {
            if path.len() == 1 {
                config.routing.bfd = Default::default();
            } else if path[1] == "peer" {
                if let Some(p) = path.get(2) {
                    if path.len() == 3 {
                        config.routing.bfd.peer.remove(p);
                    } else if let Some(entry) = config.routing.bfd.peer.get_mut(p) {
                        match path[3].as_str() {
                            "min-tx" => entry.min_tx_ms = 300,
                            "min-rx" => entry.min_rx_ms = 300,
                            "multiplier" => entry.multiplier = 3,
                            "source-address" => entry.source_address = None,
                            "disable" => entry.disable = false,
                            other => return Err(ConfigError::InvalidPath(format!("bfd peer {other}"))),
                        }
                    }
                } else {
                    config.routing.bfd.peer.clear();
                }
            }
        }
        "prefix-list" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.routing.prefix_list.remove(name);
                } else if path.get(2).map(String::as_str) == Some("rule")
                    && let Some(rnum) = path.get(3).and_then(|s| s.parse::<u32>().ok())
                    && let Some(pl) = config.routing.prefix_list.get_mut(name)
                {
                    pl.rule.remove(&rnum);
                }
            } else {
                config.routing.prefix_list.clear();
            }
        }
        "route-map" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.routing.route_map.remove(name);
                } else if path.get(2).map(String::as_str) == Some("rule")
                    && let Some(rnum) = path.get(3).and_then(|s| s.parse::<u32>().ok())
                    && let Some(rm) = config.routing.route_map.get_mut(name)
                {
                    rm.rule.remove(&rnum);
                }
            } else {
                config.routing.route_map.clear();
            }
        }
        "rpki" => {
            if path.len() == 1 {
                config.routing.rpki = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.rpki.enable = false,
                    "poll-interval" => config.routing.rpki.poll_interval_secs = 300,
                    "cache" => {
                        if let Some(cname) = path.get(2) {
                            config.routing.rpki.cache.remove(cname);
                        } else {
                            config.routing.rpki.cache.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("rpki {other}"))),
                }
            }
        }
        "nhrp" => {
            if path.len() == 1 {
                config.routing.nhrp = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.nhrp.enable = false,
                    "interface" => {
                        if let Some(ifn) = path.get(2) {
                            if path.len() == 3 {
                                config.routing.nhrp.interface.remove(ifn);
                            } else if let Some(ncfg) = config.routing.nhrp.interface.get_mut(ifn) {
                                match path[3].as_str() {
                                    "network-id" => ncfg.network_id = 1,
                                    "holdtime" => ncfg.holdtime = 300,
                                    "nhs" => {
                                        if let Some(ip) = path.get(4) {
                                            ncfg.nhs.retain(|x| x != ip);
                                        } else {
                                            ncfg.nhs.clear();
                                        }
                                    }
                                    "map" => {
                                        if let Some(ip) = path.get(4) {
                                            ncfg.map.remove(ip);
                                        } else {
                                            ncfg.map.clear();
                                        }
                                    }
                                    "authentication" => ncfg.authentication = None,
                                    "redirect" => ncfg.redirect = false,
                                    "shortcut" => ncfg.shortcut = false,
                                    other => {
                                        return Err(ConfigError::InvalidPath(format!(
                                            "nhrp interface {other}"
                                        )));
                                    }
                                }
                            }
                        } else {
                            config.routing.nhrp.interface.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("nhrp {other}"))),
                }
            }
        }
        "mpls" => {
            if path.len() == 1 {
                config.routing.mpls = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.mpls.enable = false,
                    "platform-labels" => config.routing.mpls.platform_labels = 100_000,
                    "interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.mpls.interface.retain(|x| x != i);
                        } else {
                            config.routing.mpls.interface.clear();
                        }
                    }
                    "ldp" => config.routing.mpls.ldp = Default::default(),
                    "static-lsp" => {
                        if let Some(n) = path.get(2) {
                            config.routing.mpls.static_lsp.remove(n);
                        } else {
                            config.routing.mpls.static_lsp.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("mpls {other}"))),
                }
            }
        }
        "rsvp-te" => {
            if path.len() == 1 {
                config.routing.rsvp_te = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.rsvp_te.enable = false,
                    "router-id" => config.routing.rsvp_te.router_id = None,
                    "interface" => {
                        if let Some(i) = path.get(2) {
                            config.routing.rsvp_te.interface.retain(|x| x != i);
                        } else {
                            config.routing.rsvp_te.interface.clear();
                        }
                    }
                    "refresh-interval" => config.routing.rsvp_te.refresh_interval = 30,
                    "tunnel" => {
                        if let Some(t) = path.get(2) {
                            config.routing.rsvp_te.tunnel.remove(t);
                        } else {
                            config.routing.rsvp_te.tunnel.clear();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("rsvp-te {other}"))),
                }
            }
        }
        "segment-routing" => {
            if path.len() == 1 {
                config.routing.segment_routing = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.routing.segment_routing.enable = false,
                    "srgb-start" => config.routing.segment_routing.srgb_start = 16_000,
                    "srgb-range" => config.routing.segment_routing.srgb_range = 8_000,
                    "prefix-sid" => {
                        if let Some(p) = path.get(2) {
                            config.routing.segment_routing.prefix_sid.remove(p);
                        } else {
                            config.routing.segment_routing.prefix_sid.clear();
                        }
                    }
                    "srv6" => {
                        if path.len() == 2 {
                            config.routing.segment_routing.srv6 = Default::default();
                        } else {
                            match path[2].as_str() {
                                "enable" => config.routing.segment_routing.srv6.enable = false,
                                "locator" => config.routing.segment_routing.srv6.locator = None,
                                "local-sid" => {
                                    if let Some(s) = path.get(3) {
                                        config.routing.segment_routing.srv6.local_sid.remove(s);
                                    } else {
                                        config.routing.segment_routing.srv6.local_sid.clear();
                                    }
                                }
                                "policy" => {
                                    if let Some(p) = path.get(3) {
                                        config.routing.segment_routing.srv6.policy.remove(p);
                                    } else {
                                        config.routing.segment_routing.srv6.policy.clear();
                                    }
                                }
                                other => return Err(ConfigError::InvalidPath(format!("srv6 {other}"))),
                            }
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("segment-routing {other}"))),
                }
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("routing {other}"))),
    }
    Ok(())
}

fn set_service(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "service name")? {
        "dhcp-server" => match need(path, 1, "dhcp-server property")? {
            "vrrp-group" => {
                config.service.dhcp_server.vrrp_group =
                    Some(need(path, 2, "vrrp group name")?.to_owned());
            }
            "sync-peer" => {
                let ip = need(path, 2, "sync peer IP")?;
                validate_ip("dhcp-server sync-peer", ip)?;
                config.service.dhcp_server.sync_peer = Some(ip.to_owned());
            }
            "sync-port" => {
                config.service.dhcp_server.sync_port =
                    parse_port_u16("dhcp-server sync-port", need(path, 2, "port")?)?;
            }
            "network" => {
                let cidr = need(path, 2, "dhcp network CIDR")?.to_owned();
                validate_cidr("dhcp-server network", &cidr)?;
                let net = config
                    .service
                    .dhcp_server
                    .network
                    .entry(cidr)
                    .or_insert_with(DhcpNetworkConfig::default);
                match need(path, 3, "dhcp network property")? {
                "range" => match need(path, 4, "start|stop")? {
                    "start" => {
                        let ip = need(path, 5, "range start")?;
                        validate_ip("dhcp range start", ip)?;
                        net.range_start = Some(ip.to_owned());
                    }
                    "stop" => {
                        let ip = need(path, 5, "range stop")?;
                        validate_ip("dhcp range stop", ip)?;
                        net.range_stop = Some(ip.to_owned());
                    }
                    other => return Err(ConfigError::InvalidPath(format!("range {other}"))),
                },
                "default-router" => {
                    let ip = need(path, 4, "default-router")?;
                    validate_ip("default-router", ip)?;
                    net.default_router = Some(ip.to_owned());
                }
                "lease" => {
                    let secs = parse_u32("dhcp lease", need(path, 4, "lease seconds")?)?;
                    net.lease = Some(secs);
                }
                "domain-name" => {
                    net.domain_name = Some(need(path, 4, "domain-name")?.to_owned());
                }
                "vrrp-group" => {
                    net.vrrp_group = Some(need(path, 4, "vrrp group name")?.to_owned());
                }
                "dns-server" => {
                    let ip = need(path, 4, "dns-server")?;
                    validate_ip("dns-server", ip)?;
                    push_unique(&mut net.dns_server, ip);
                }
                "ntp-server" => {
                    let ip = need(path, 4, "ntp-server")?;
                    validate_ip("ntp-server", ip)?;
                    push_unique(&mut net.ntp_server, ip);
                }
                "option" => {
                    let code_str = need(path, 4, "option code")?;
                    let code: u8 = code_str.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "dhcp option".into(),
                        value: code_str.into(),
                        reason: "expected DHCP option code (1-254)".into(),
                    })?;
                    if code == 0 || code == 255 {
                        return Err(ConfigError::InvalidValue {
                            field: "dhcp option".into(),
                            value: code_str.into(),
                            reason: "option code must be between 1 and 254".into(),
                        });
                    }
                    let val = need(path, 5, "option value")?.to_owned();
                    net.option.insert(code, val);
                }
                "static-mapping" => {
                    let name = need(path, 4, "mapping name")?.to_owned();
                    let mapping = net
                        .static_mapping
                        .entry(name)
                        .or_insert_with(DhcpStaticMapping::default);
                    match need(path, 5, "mac|ip")? {
                        "mac" => {
                            let mac = need(path, 6, "mac")?;
                            mapping.mac = Some(normalize_mac("static-mapping mac", mac)?);
                        }
                        "ip" => {
                            let ip = need(path, 6, "ip")?;
                            validate_ip("static-mapping ip", ip)?;
                            mapping.ip = Some(ip.to_owned());
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!(
                                "static-mapping {other}"
                            )));
                        }
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("dhcp-server {other}"))),
            }
            }
            other => return Err(ConfigError::InvalidPath(format!("dhcp-server {other}"))),
        }
        "dns-forwarder" => match need(path, 1, "dns-forwarder property")? {
            "listen-address" => {
                let ip = need(path, 2, "listen-address")?;
                validate_ip("listen-address", ip)?;
                push_unique(&mut config.service.dns_forwarder.listen_address, ip);
                if path.get(3).map(String::as_str) == Some("note") {
                    let note = need(path, 4, "note")?.to_owned();
                    config
                        .service
                        .dns_forwarder
                        .listen_note
                        .insert(ip.to_owned(), note);
                }
            }
            "listen-interface" => {
                let iface = need(path, 2, "interface name")?;
                push_unique(&mut config.service.dns_forwarder.listen_interface, iface);
                if path.get(3).map(String::as_str) == Some("note") {
                    let note = need(path, 4, "note")?.to_owned();
                    config
                        .service
                        .dns_forwarder
                        .listen_note
                        .insert(iface.to_owned(), note);
                }
            }
            "upstream" => {
                if path.len() < 3 {
                    return Err(ConfigError::MissingValue("upstream".into()));
                }
                if path.get(3).map(String::as_str) == Some("note") {
                    let ip = need(path, 2, "upstream")?;
                    validate_ip("upstream", ip)?;
                    let note = need(path, 4, "note")?.to_owned();
                    push_unique(&mut config.service.dns_forwarder.upstream, ip);
                    config
                        .service
                        .dns_forwarder
                        .upstream_note
                        .insert(ip.to_owned(), note);
                } else {
                    let mut parsed = Vec::new();
                    for token in &path[2..] {
                        for part in token.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                            validate_ip("upstream", part)?;
                            parsed.push(part);
                        }
                    }
                    if parsed.is_empty() {
                        return Err(ConfigError::MissingValue("upstream".into()));
                    }
                    for ip in parsed {
                        push_unique(&mut config.service.dns_forwarder.upstream, ip);
                    }
                }
            }
            "register-dhcp-leases" => {
                let val = need(path, 2, "true|false")?;
                config.service.dns_forwarder.register_dhcp_leases = match val {
                    "true" | "enable" => true,
                    "false" | "disable" => false,
                    _ => {
                        return Err(ConfigError::InvalidValue {
                            field: "register-dhcp-leases".into(),
                            value: val.into(),
                            reason: "expected true or false".into(),
                        });
                    }
                };
            }
            "block-domain" => {
                let dom = need(path, 2, "domain")?.to_ascii_lowercase();
                push_unique(&mut config.service.dns_forwarder.block_domains, &dom);
            }
            "blocklist" => {
                let url = need(path, 2, "blocklist URL")?;
                if !url.starts_with("http://") && !url.starts_with("https://") {
                    return Err(ConfigError::InvalidValue {
                        field: "dns-forwarder blocklist".into(),
                        value: url.into(),
                        reason: "expected http:// or https:// URL".into(),
                    });
                }
                push_unique(&mut config.service.dns_forwarder.blocklist_urls, url);
            }
            "blocklist-refresh" => {
                let raw = need(path, 2, "hours")?;
                let hrs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                    field: "blocklist-refresh".into(),
                    value: raw.into(),
                    reason: "expected positive integer hours".into(),
                })?;
                if hrs == 0 {
                    return Err(ConfigError::InvalidValue {
                        field: "blocklist-refresh".into(),
                        value: raw.into(),
                        reason: "must be >= 1".into(),
                    });
                }
                config.service.dns_forwarder.blocklist_refresh_hours = hrs;
            }
            other => return Err(ConfigError::InvalidPath(format!("dns-forwarder {other}"))),
        },
        "netwatch" => {
            if need(path, 1, "netwatch option")? != "host" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            let target = need(path, 2, "netwatch target")?.to_owned();
            let entry = config.service.netwatch.host.entry(target).or_default();
            if let Some(prop) = path.get(3) {
                match prop.as_str() {
                    "interval" => {
                        let raw = need(path, 4, "interval seconds")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "netwatch interval".into(),
                            value: raw.into(),
                            reason: "expected positive integer seconds".into(),
                        })?;
                        if secs == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "netwatch interval".into(),
                                value: raw.into(),
                                reason: "must be >= 1".into(),
                            });
                        }
                        entry.interval_secs = secs;
                    }
                    "timeout" => {
                        let raw = need(path, 4, "timeout seconds")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "netwatch timeout".into(),
                            value: raw.into(),
                            reason: "expected positive integer seconds".into(),
                        })?;
                        if secs == 0 {
                            return Err(ConfigError::InvalidValue {
                                field: "netwatch timeout".into(),
                                value: raw.into(),
                                reason: "must be >= 1".into(),
                            });
                        }
                        entry.timeout_secs = secs;
                    }
                    "mode" => {
                        let raw = need(path, 4, "icmp|tcp")?;
                        entry.mode = match raw {
                            "icmp" => crate::schema::NetwatchMode::Icmp,
                            "tcp" => crate::schema::NetwatchMode::Tcp,
                            _ => {
                                return Err(ConfigError::InvalidValue {
                                    field: "netwatch mode".into(),
                                    value: raw.into(),
                                    reason: "expected `icmp` or `tcp`".into(),
                                });
                            }
                        };
                    }
                    "port" => {
                        entry.port =
                            Some(parse_port_u16("netwatch port", need(path, 4, "port")?)?);
                    }
                    "description" => {
                        if path.len() < 5 {
                            return Err(ConfigError::MissingValue("description".into()));
                        }
                        entry.description = Some(path[4..].join(" "));
                    }
                    other => return Err(ConfigError::InvalidPath(format!("netwatch host {other}"))),
                }
            }
        }
        "ddns" => {
            let name = need(path, 1, "ddns profile name")?.to_owned();
            let entry = config.service.ddns.entry(name).or_default();
            if let Some(prop) = path.get(2) {
                match prop.as_str() {
                    "provider" => {
                        let raw = need(path, 3, "cloudflare|duckdns|generic")?;
                        entry.provider = match raw {
                            "cloudflare" => crate::schema::DdnsProvider::Cloudflare,
                            "duckdns" => crate::schema::DdnsProvider::Duckdns,
                            "generic" => crate::schema::DdnsProvider::Generic,
                            _ => {
                                return Err(ConfigError::InvalidValue {
                                    field: "service ddns provider".into(),
                                    value: raw.into(),
                                    reason: "expected cloudflare, duckdns, or generic".into(),
                                });
                            }
                        };
                    }
                    "hostname" => entry.hostname = Some(need(path, 3, "hostname")?.to_owned()),
                    "token" => entry.token = Some(need(path, 3, "API token")?.to_owned()),
                    "zone" => entry.zone = Some(need(path, 3, "zone ID or domain")?.to_owned()),
                    "url" => {
                        let url = need(path, 3, "DDNS update URL")?;
                        if !url.starts_with("http://") && !url.starts_with("https://") {
                            return Err(ConfigError::InvalidValue {
                                field: "service ddns url".into(),
                                value: url.into(),
                                reason: "expected http:// or https:// URL".into(),
                            });
                        }
                        entry.url = Some(url.to_owned());
                    }
                    "interface" => entry.interface = Some(need(path, 3, "interface")?.to_owned()),
                    "interval" => {
                        let raw = need(path, 3, "seconds")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "service ddns interval".into(),
                            value: raw.into(),
                            reason: "expected positive integer seconds".into(),
                        })?;
                        if secs < 30 {
                            return Err(ConfigError::InvalidValue {
                                field: "service ddns interval".into(),
                                value: raw.into(),
                                reason: "must be >= 30 seconds".into(),
                            });
                        }
                        entry.interval_secs = secs;
                    }
                    other => return Err(ConfigError::InvalidPath(format!("ddns {other}"))),
                }
            }
        }
        "netflow" => match need(path, 1, "netflow property")? {
            "collector" => {
                let raw = need(path, 2, "collector <ip:port>")?;
                if raw.parse::<std::net::SocketAddr>().is_err() {
                    return Err(ConfigError::InvalidValue {
                        field: "service netflow collector".into(),
                        value: raw.into(),
                        reason: "expected <ip>:<port> (e.g. 10.10.1.50:2055)".into(),
                    });
                }
                push_unique(&mut config.service.netflow.collectors, raw);
            }
            "version" => {
                let raw = need(path, 2, "v5|ipfix")?;
                config.service.netflow.version = match raw {
                    "v5" => crate::schema::NetflowVersion::V5,
                    "ipfix" => crate::schema::NetflowVersion::Ipfix,
                    _ => {
                        return Err(ConfigError::InvalidValue {
                            field: "service netflow version".into(),
                            value: raw.into(),
                            reason: "expected v5 or ipfix".into(),
                        });
                    }
                };
            }
            "interval" => {
                let raw = need(path, 2, "seconds")?;
                let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                    field: "service netflow interval".into(),
                    value: raw.into(),
                    reason: "expected positive integer seconds".into(),
                })?;
                if secs < 5 {
                    return Err(ConfigError::InvalidValue {
                        field: "service netflow interval".into(),
                        value: raw.into(),
                        reason: "must be >= 5 seconds".into(),
                    });
                }
                config.service.netflow.interval_secs = secs;
            }
            "engine-id" => {
                config.service.netflow.engine_id =
                    parse_u32("netflow engine-id", need(path, 2, "engine-id")?)?;
            }
            other => return Err(ConfigError::InvalidPath(format!("netflow {other}"))),
        },
        "qos" => {
            if need(path, 1, "interface")? != "interface" {
                return Err(ConfigError::InvalidPath(path[1].clone()));
            }
            let ifname = need(path, 2, "interface name")?.to_owned();
            let entry = config.service.qos.entry(ifname).or_default();
            match need(path, 3, "qos property")? {
                "download" => {
                    let mbps = parse_u32("qos download", need(path, 4, "mbps")?)?;
                    if mbps == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service qos download".into(),
                            value: "0".into(),
                            reason: "must be >= 1 Mbps".into(),
                        });
                    }
                    entry.download_mbps = Some(mbps);
                }
                "upload" => {
                    let mbps = parse_u32("qos upload", need(path, 4, "mbps")?)?;
                    if mbps == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service qos upload".into(),
                            value: "0".into(),
                            reason: "must be >= 1 Mbps".into(),
                        });
                    }
                    entry.upload_mbps = Some(mbps);
                }
                "overhead" => {
                    entry.overhead = Some(parse_port_u16("qos overhead", need(path, 4, "bytes")?)?);
                }
                "ack-filter" => {
                    entry.ack_filter = match need(path, 4, "enable|disable")? {
                        "enable" => true,
                        "disable" => false,
                        other => {
                            return Err(ConfigError::InvalidValue {
                                field: "service qos ack-filter".into(),
                                value: other.into(),
                                reason: "expected enable or disable".into(),
                            });
                        }
                    };
                }
                "host" => {
                    let host_ip = need(path, 4, "host IP or CIDR")?.to_owned();
                    let h = entry.host.entry(host_ip).or_default();
                    let prop = need(path, 5, "qos host property")?;
                    match prop {
                        "description" => {
                            h.description = Some(need(path, 6, "description")?.to_owned())
                        }
                        "download" | "upload" | "ceil-download" | "ceil-upload" => {
                            let mbps = parse_u32(&format!("qos host {prop}"), need(path, 6, "mbps")?)?;
                            if mbps == 0 {
                                return Err(ConfigError::InvalidValue {
                                    field: format!("service qos host {prop}"),
                                    value: "0".into(),
                                    reason: "bandwidth must be >= 1 Mbps".into(),
                                });
                            }
                            match prop {
                                "download" => h.download_mbps = Some(mbps),
                                "upload" => h.upload_mbps = Some(mbps),
                                "ceil-download" => h.ceil_download_mbps = Some(mbps),
                                "ceil-upload" => h.ceil_upload_mbps = Some(mbps),
                                _ => unreachable!(),
                            }
                        }
                        other => return Err(ConfigError::InvalidPath(format!("qos host {other}"))),
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("qos {other}"))),
            }
        }
        "vrrp" => {
            if need(path, 1, "group")? != "group" {
                return Err(ConfigError::InvalidPath("expected `service vrrp group <name>`".into()));
            }
            let gname = need(path, 2, "vrrp group name")?.to_owned();
            let grp = config.service.vrrp.group.entry(gname).or_default();
            match need(path, 3, "vrrp property")? {
                "description" => grp.description = Some(need(path, 4, "description")?.to_owned()),
                "interface" => grp.interface = Some(need(path, 4, "interface name")?.to_owned()),
                "vrid" => {
                    let val = need(path, 4, "vrid (1-255)")?;
                    let v: u8 = val.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "service vrrp vrid".into(),
                        value: val.into(),
                        reason: "expected integer 1-255".into(),
                    })?;
                    if v == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service vrrp vrid".into(),
                            value: val.into(),
                            reason: "vrid must be 1-255".into(),
                        });
                    }
                    grp.vrid = Some(v);
                }
                "priority" => {
                    let val = need(path, 4, "priority (1-255)")?;
                    let p: u8 = val.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "service vrrp priority".into(),
                        value: val.into(),
                        reason: "expected integer 1-255".into(),
                    })?;
                    if p == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service vrrp priority".into(),
                            value: val.into(),
                            reason: "priority must be 1-255".into(),
                        });
                    }
                    grp.priority = p;
                }
                "advertise-interval" => {
                    let val = need(path, 4, "seconds (1-255)")?;
                    let iv: u8 = val.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "service vrrp advertise-interval".into(),
                        value: val.into(),
                        reason: "expected integer 1-255".into(),
                    })?;
                    if iv == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service vrrp advertise-interval".into(),
                            value: val.into(),
                            reason: "advertise-interval must be >= 1".into(),
                        });
                    }
                    grp.advertise_interval = iv;
                }
                "preempt" => grp.preempt = parse_bool_flag(path, 4, "service vrrp preempt")?,
                "virtual-address" => {
                    let cidr = need(path, 4, "virtual-address CIDR")?;
                    validate_cidr("vrrp virtual-address", cidr)?;
                    push_unique(&mut grp.virtual_address, cidr);
                }
                "disable" => grp.disable = parse_bool_flag(path, 4, "service vrrp disable")?,
                other => return Err(ConfigError::InvalidPath(format!("vrrp {other}"))),
            }
        }
        "conntrack-sync" => {
            let cts = &mut config.service.conntrack_sync;
            match need(path, 1, "conntrack-sync property")? {
                "enable" => cts.enable = parse_bool_flag(path, 2, "service conntrack-sync enable")?,
                "interface" => cts.interface = Some(need(path, 2, "interface name")?.to_owned()),
                "peer-address" => {
                    let ip = need(path, 2, "peer IP address")?;
                    ip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                        field: "service conntrack-sync peer-address".into(),
                        value: ip.into(),
                        reason: "expected valid IP address".into(),
                    })?;
                    cts.peer_address = Some(ip.to_owned());
                }
                "port" => {
                    let val = need(path, 2, "UDP port (1-65535)")?;
                    let p: u16 = val.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "service conntrack-sync port".into(),
                        value: val.into(),
                        reason: "expected integer 1-65535".into(),
                    })?;
                    if p == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service conntrack-sync port".into(),
                            value: val.into(),
                            reason: "port must be 1-65535".into(),
                        });
                    }
                    cts.port = p;
                }
                "sync-interval" => {
                    let val = need(path, 2, "seconds (>= 1)")?;
                    let s: u64 = val.parse().map_err(|_| ConfigError::InvalidValue {
                        field: "service conntrack-sync sync-interval".into(),
                        value: val.into(),
                        reason: "expected positive integer".into(),
                    })?;
                    if s == 0 {
                        return Err(ConfigError::InvalidValue {
                            field: "service conntrack-sync sync-interval".into(),
                            value: val.into(),
                            reason: "sync-interval must be >= 1".into(),
                        });
                    }
                    cts.sync_interval_secs = s;
                }
                "secret" => {
                    let sec = need(path, 2, "shared secret (>= 16 characters)")?;
                    if sec.len() < 16 {
                        return Err(ConfigError::InvalidValue {
                            field: "service conntrack-sync secret".into(),
                            value: "********".into(),
                            reason: "secret must be at least 16 characters".into(),
                        });
                    }
                    cts.secret = Some(sec.to_owned());
                }
                "encryption" => {
                    cts.encryption = match path.get(2).map(String::as_str) {
                        None | Some("enable" | "true") => true,
                        Some("disable" | "false") => false,
                        Some(other) => {
                            return Err(ConfigError::InvalidValue {
                                field: "service conntrack-sync encryption".into(),
                                value: other.into(),
                                reason: "expected enable or disable".into(),
                            });
                        }
                    };
                }
                "disable" => cts.disable = parse_bool_flag(path, 2, "service conntrack-sync disable")?,
                other => return Err(ConfigError::InvalidPath(format!("conntrack-sync {other}"))),
            }
        }
        "snmp" => match need(path, 1, "snmp property")? {
            "listen-address" => {
                let ip = need(path, 2, "listen-address")?;
                ip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                    field: "listen-address".into(),
                    value: ip.into(),
                    reason: "expected IP address".into(),
                })?;
                config.service.snmp.listen_address = Some(ip.to_owned());
            }
            "port" => {
                let s = need(path, 2, "port")?;
                config.service.snmp.port = s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                    field: "port".into(),
                    value: s.into(),
                    reason: "expected UDP port 1-65535".into(),
                })?;
            }
            "contact" => config.service.snmp.contact = Some(need(path, 2, "contact")?.to_owned()),
            "location" => config.service.snmp.location = Some(need(path, 2, "location")?.to_owned()),
            "description" => {
                config.service.snmp.description = Some(need(path, 2, "description")?.to_owned());
            }
            "community" => {
                let cname = need(path, 2, "community name")?.to_owned();
                let entry = config.service.snmp.community.entry(cname).or_default();
                if path.len() > 3 {
                    match need(path, 3, "community field")? {
                        "authorization" => {
                            let val = need(path, 4, "authorization")?;
                            if val != "ro" {
                                return Err(ConfigError::InvalidValue {
                                    field: "authorization".into(),
                                    value: val.into(),
                                    reason: "SNMP agent is read-only (`ro`)".into(),
                                });
                            }
                            entry.authorization = val.to_owned();
                        }
                        "network" => {
                            let cidr = need(path, 4, "network")?;
                            validate_cidr("snmp community network", cidr)?;
                            entry.network = Some(cidr.to_owned());
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!("snmp community {other}")));
                        }
                    }
                }
            }
            "v3" => {
                if need(path, 2, "v3 section")? != "user" {
                    return Err(ConfigError::InvalidPath(format!("snmp v3 {}", path[2])));
                }
                let uname = need(path, 3, "v3 username")?.to_owned();
                let user = config.service.snmp.v3.user.entry(uname).or_default();
                if path.len() > 4 {
                    match need(path, 4, "v3 user field")? {
                        "auth" => match need(path, 5, "auth field")? {
                            "type" => {
                                let t = need(path, 6, "auth type")?;
                                if !matches!(t, "sha256" | "sha1") {
                                    return Err(ConfigError::InvalidValue {
                                        field: "auth type".into(),
                                        value: t.into(),
                                        reason: "expected `sha256` or `sha1`".into(),
                                    });
                                }
                                user.auth_type = t.to_owned();
                            }
                            "plaintext-key" | "password" => {
                                user.auth_password =
                                    Some(need(path, 6, "auth password")?.to_owned());
                            }
                            other => {
                                return Err(ConfigError::InvalidPath(format!("snmp v3 auth {other}")));
                            }
                        },
                        "privacy" => match need(path, 5, "privacy field")? {
                            "type" => {
                                let t = need(path, 6, "privacy type")?;
                                if !matches!(t, "aes128" | "none") {
                                    return Err(ConfigError::InvalidValue {
                                        field: "privacy type".into(),
                                        value: t.into(),
                                        reason: "expected `aes128` or `none`".into(),
                                    });
                                }
                                user.priv_type = t.to_owned();
                            }
                            "plaintext-key" | "password" => {
                                user.priv_password =
                                    Some(need(path, 6, "privacy password")?.to_owned());
                            }
                            other => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "snmp v3 privacy {other}"
                                )));
                            }
                        },
                        "mode" => {
                            let m = need(path, 5, "mode")?;
                            if m != "ro" {
                                return Err(ConfigError::InvalidValue {
                                    field: "mode".into(),
                                    value: m.into(),
                                    reason: "SNMP agent is read-only (`ro`)".into(),
                                });
                            }
                            user.mode = m.to_owned();
                        }
                        other => return Err(ConfigError::InvalidPath(format!("snmp v3 user {other}"))),
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("snmp {other}"))),
        },
        "metrics" => match need(path, 1, "metrics property")? {
            "enable" => config.service.metrics.enable = parse_bool_flag(path, 2, "metrics enable")?,
            "listen-address" => {
                let ip = need(path, 2, "listen-address")?;
                ip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                    field: "listen-address".into(),
                    value: ip.into(),
                    reason: "expected IP address".into(),
                })?;
                config.service.metrics.listen_address = Some(ip.to_owned());
            }
            "port" => {
                let s = need(path, 2, "port")?;
                config.service.metrics.port =
                    s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                        field: "port".into(),
                        value: s.into(),
                        reason: "expected TCP port 1-65535".into(),
                    })?;
            }
            other => return Err(ConfigError::InvalidPath(format!("metrics {other}"))),
        },
        "mdns" => {
            if need(path, 1, "mdns subsection")? != "repeater" {
                return Err(ConfigError::InvalidPath(format!("mdns {}", path[1])));
            }
            match need(path, 2, "mdns repeater field")? {
                "interface" => {
                    let iface = need(path, 3, "interface")?;
                    push_unique(&mut config.service.mdns.repeater.interface, iface);
                }
                "disable" => {
                    config.service.mdns.repeater.disable =
                        parse_bool_flag(path, 3, "mdns repeater disable")?;
                }
                other => return Err(ConfigError::InvalidPath(format!("mdns repeater {other}"))),
            }
        }
        "ssdp-relay" => match need(path, 1, "ssdp-relay field")? {
            "interface" => {
                let iface = need(path, 2, "interface")?;
                push_unique(&mut config.service.ssdp_relay.interface, iface);
            }
            "disable" => {
                config.service.ssdp_relay.disable =
                    parse_bool_flag(path, 2, "ssdp-relay disable")?;
            }
            other => return Err(ConfigError::InvalidPath(format!("ssdp-relay {other}"))),
        },
        "api" => match need(path, 1, "api field")? {
            "enable" => config.service.api.enable = parse_bool_flag(path, 2, "api enable")?,
            "listen-address" => {
                let ip = need(path, 2, "listen-address")?;
                ip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                    field: "listen-address".into(),
                    value: ip.into(),
                    reason: "expected IP address".into(),
                })?;
                config.service.api.listen_address = Some(ip.to_owned());
            }
            "port" => {
                let s = need(path, 2, "port")?;
                config.service.api.port = s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                    field: "port".into(),
                    value: s.into(),
                    reason: "expected TCP port 1-65535".into(),
                })?;
            }
            "cors-allow-origin" => {
                config.service.api.cors_allow_origin =
                    Some(need(path, 2, "cors-allow-origin")?.to_owned());
            }
            "allow-insecure-http" => {
                config.service.api.allow_insecure_http =
                    parse_bool_flag(path, 2, "allow-insecure-http")?;
            }
            "tls" => match need(path, 2, "cert|key")? {
                "cert" => {
                    config.service.api.tls_cert = Some(need(path, 3, "PEM cert path")?.to_owned());
                }
                "key" => {
                    config.service.api.tls_key = Some(need(path, 3, "PEM key path")?.to_owned());
                }
                other => return Err(ConfigError::InvalidPath(format!("service api tls {other}"))),
            },
            "acme" => match need(path, 2, "acme field")? {
                "enable" => {
                    config.service.api.acme.enable = parse_bool_flag(path, 3, "acme enable")?;
                }
                "domain" => {
                    let dom = need(path, 3, "domain")?;
                    push_unique(&mut config.service.api.acme.domain, dom);
                }
                "email" => {
                    config.service.api.acme.email = Some(need(path, 3, "email")?.to_owned());
                }
                "directory-url" => {
                    config.service.api.acme.directory_url =
                        Some(need(path, 3, "directory-url")?.to_owned());
                }
                "staging" => {
                    config.service.api.acme.staging = parse_bool_flag(path, 3, "acme staging")?;
                }
                "challenge" => {
                    config.service.api.acme.challenge = match need(path, 3, "challenge")? {
                        "http-01" => AcmeChallengeType::Http01,
                        "dns-01" => AcmeChallengeType::Dns01,
                        "tls-alpn-01" => AcmeChallengeType::TlsAlpn01,
                        other => {
                            return Err(ConfigError::InvalidValue {
                                field: "acme challenge".into(),
                                value: other.to_owned(),
                                reason: "expected http-01, dns-01, or tls-alpn-01".into(),
                            });
                        }
                    };
                }
                "http-port" => {
                    config.service.api.acme.http_port =
                        parse_port_u16("acme http-port", need(path, 3, "http-port")?)?;
                }
                "tls-alpn-port" => {
                    config.service.api.acme.tls_alpn_port =
                        parse_port_u16("acme tls-alpn-port", need(path, 3, "tls-alpn-port")?)?;
                }
                "dns" => match need(path, 3, "acme dns field")? {
                    "provider" => {
                        config.service.api.acme.dns.provider =
                            Some(match need(path, 4, "dns provider")? {
                                "cloudflare" => AcmeDnsProvider::Cloudflare,
                                "duckdns" => AcmeDnsProvider::Duckdns,
                                "webhook" => AcmeDnsProvider::Webhook,
                                other => {
                                    return Err(ConfigError::InvalidValue {
                                        field: "acme dns provider".into(),
                                        value: other.to_owned(),
                                        reason: "expected cloudflare, duckdns, or webhook".into(),
                                    });
                                }
                            });
                    }
                    "api-token" => {
                        config.service.api.acme.dns.api_token =
                            Some(need(path, 4, "api-token")?.to_owned());
                    }
                    "zone-id" => {
                        config.service.api.acme.dns.zone_id =
                            Some(need(path, 4, "zone-id")?.to_owned());
                    }
                    "webhook-url" => {
                        config.service.api.acme.dns.webhook_url =
                            Some(need(path, 4, "webhook-url")?.to_owned());
                    }
                    "propagation-delay" => {
                        let raw = need(path, 4, "propagation-delay")?;
                        let secs: u64 = raw.parse().map_err(|_| ConfigError::InvalidValue {
                            field: "acme dns propagation-delay".into(),
                            value: raw.to_owned(),
                            reason: "expected seconds (0-600)".into(),
                        })?;
                        if secs > 600 {
                            return Err(ConfigError::InvalidValue {
                                field: "acme dns propagation-delay".into(),
                                value: raw.to_owned(),
                                reason: "expected seconds (0-600)".into(),
                            });
                        }
                        config.service.api.acme.dns.propagation_delay = secs;
                    }
                    other => return Err(ConfigError::InvalidPath(format!("api acme dns {other}"))),
                },
                "state-dir" => {
                    config.service.api.acme.state_dir =
                        Some(need(path, 3, "state-dir")?.to_owned());
                }
                other => return Err(ConfigError::InvalidPath(format!("api acme {other}"))),
            },
            other => return Err(ConfigError::InvalidPath(format!("api {other}"))),
        },
        other => return Err(ConfigError::InvalidPath(format!("service {other}"))),
    }
    Ok(())
}

fn delete_service(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    match need(path, 0, "service name")? {
        "dhcp-server" => match need(path, 1, "dhcp-server property")? {
            "vrrp-group" => config.service.dhcp_server.vrrp_group = None,
            "sync-peer" => config.service.dhcp_server.sync_peer = None,
            "sync-port" => config.service.dhcp_server.sync_port = 6470,
            "network" => {
                let cidr = need(path, 2, "dhcp network")?;
                if path.len() == 3 {
                    config.service.dhcp_server.network.remove(cidr);
                } else if let Some(net) = config.service.dhcp_server.network.get_mut(cidr) {
                    match path[3].as_str() {
                        "range" => match path.get(4).map(String::as_str) {
                            Some("start") => net.range_start = None,
                            Some("stop") => net.range_stop = None,
                            None => {
                                net.range_start = None;
                                net.range_stop = None;
                            }
                            Some(other) => {
                                return Err(ConfigError::InvalidPath(format!("range {other}")));
                            }
                        },
                        "default-router" => net.default_router = None,
                        "lease" => net.lease = None,
                        "domain-name" => net.domain_name = None,
                        "vrrp-group" => net.vrrp_group = None,
                        "dns-server" => {
                            if let Some(ip) = path.get(4) {
                                remove_item(&mut net.dns_server, ip);
                            } else {
                                net.dns_server.clear();
                            }
                        }
                        "ntp-server" => {
                            if let Some(ip) = path.get(4) {
                                remove_item(&mut net.ntp_server, ip);
                            } else {
                                net.ntp_server.clear();
                            }
                        }
                        "option" => {
                            if let Some(code_str) = path.get(4) {
                                if let Ok(code) = code_str.parse::<u8>() {
                                    net.option.remove(&code);
                                }
                            } else {
                                net.option.clear();
                            }
                        }
                        "static-mapping" => {
                            if let Some(name) = path.get(4) {
                                if path.len() == 5 {
                                    net.static_mapping.remove(name);
                                } else if let Some(m) = net.static_mapping.get_mut(name) {
                                    match path[5].as_str() {
                                        "mac" => m.mac = None,
                                        "ip" => m.ip = None,
                                        other => {
                                            return Err(ConfigError::InvalidPath(format!(
                                                "static-mapping {other}"
                                            )));
                                        }
                                    }
                                }
                            } else {
                                net.static_mapping.clear();
                            }
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!("dhcp-server {other}")));
                        }
                    }
                }
            }
            other => return Err(ConfigError::InvalidPath(format!("dhcp-server {other}"))),
        }
        "dns-forwarder" => match need(path, 1, "dns-forwarder property")? {
            "listen-address" => {
                if let Some(ip) = path.get(2) {
                    if path.get(3).map(String::as_str) == Some("note") {
                        config.service.dns_forwarder.listen_note.remove(ip);
                    } else {
                        remove_item(&mut config.service.dns_forwarder.listen_address, ip);
                        config.service.dns_forwarder.listen_note.remove(ip);
                    }
                } else {
                    for ip in config.service.dns_forwarder.listen_address.drain(..) {
                        config.service.dns_forwarder.listen_note.remove(&ip);
                    }
                }
            }
            "listen-interface" => {
                if let Some(iface) = path.get(2) {
                    if path.get(3).map(String::as_str) == Some("note") {
                        config.service.dns_forwarder.listen_note.remove(iface);
                    } else {
                        remove_item(&mut config.service.dns_forwarder.listen_interface, iface);
                        config.service.dns_forwarder.listen_note.remove(iface);
                    }
                } else {
                    for iface in config.service.dns_forwarder.listen_interface.drain(..) {
                        config.service.dns_forwarder.listen_note.remove(&iface);
                    }
                }
            }
            "upstream" => {
                if let Some(ip) = path.get(2) {
                    if path.get(3).map(String::as_str) == Some("note") {
                        config.service.dns_forwarder.upstream_note.remove(ip);
                    } else {
                        remove_item(&mut config.service.dns_forwarder.upstream, ip);
                        config.service.dns_forwarder.upstream_note.remove(ip);
                    }
                } else {
                    config.service.dns_forwarder.upstream.clear();
                    config.service.dns_forwarder.upstream_note.clear();
                }
            }
            "block-domain" => {
                if let Some(dom) = path.get(2) {
                    remove_item(
                        &mut config.service.dns_forwarder.block_domains,
                        &dom.to_ascii_lowercase(),
                    );
                } else {
                    config.service.dns_forwarder.block_domains.clear();
                }
            }
            "blocklist" => {
                if let Some(url) = path.get(2) {
                    remove_item(&mut config.service.dns_forwarder.blocklist_urls, url);
                } else {
                    config.service.dns_forwarder.blocklist_urls.clear();
                }
            }
            "blocklist-refresh" => {
                config.service.dns_forwarder.blocklist_refresh_hours = 24;
            }
            other => return Err(ConfigError::InvalidPath(format!("dns-forwarder {other}"))),
        },
        "netwatch" => {
            if path.len() == 1 {
                config.service.netwatch.host.clear();
            } else if path[1] == "host" {
                if let Some(target) = path.get(2) {
                    if path.len() == 3 {
                        config.service.netwatch.host.remove(target);
                    } else if let Some(host) = config.service.netwatch.host.get_mut(target) {
                        match path[3].as_str() {
                            "mode" => host.mode = crate::schema::NetwatchMode::Icmp,
                            "port" => host.port = None,
                            "interval" => host.interval_secs = 10,
                            "timeout" => host.timeout_secs = 2,
                            "description" => host.description = None,
                            other => {
                                return Err(ConfigError::InvalidPath(format!(
                                    "netwatch host {other}"
                                )));
                            }
                        }
                    }
                } else {
                    config.service.netwatch.host.clear();
                }
            }
        }
        "ddns" => {
            if let Some(name) = path.get(1) {
                if path.len() == 2 {
                    config.service.ddns.remove(name);
                } else if let Some(ddns) = config.service.ddns.get_mut(name) {
                    match path[2].as_str() {
                        "hostname" => ddns.hostname = None,
                        "token" => ddns.token = None,
                        "zone" => ddns.zone = None,
                        "url" => ddns.url = None,
                        "interface" => ddns.interface = None,
                        "interval" => ddns.interval_secs = 300,
                        other => return Err(ConfigError::InvalidPath(format!("ddns {other}"))),
                    }
                }
            } else {
                config.service.ddns.clear();
            }
        }
        "netflow" => {
            if path.len() == 1 {
                config.service.netflow = crate::schema::NetflowConfig::default();
            } else {
                match path[1].as_str() {
                    "collector" => {
                        if let Some(addr) = path.get(2) {
                            remove_item(&mut config.service.netflow.collectors, addr);
                        } else {
                            config.service.netflow.collectors.clear();
                        }
                    }
                    "version" => {
                        config.service.netflow.version = crate::schema::NetflowVersion::Ipfix;
                    }
                    "interval" => {
                        config.service.netflow.interval_secs = 30;
                    }
                    "engine-id" => {
                        config.service.netflow.engine_id = 1;
                    }
                    other => return Err(ConfigError::InvalidPath(format!("netflow {other}"))),
                }
            }
        }
        "qos" => {
            if path.len() == 1 {
                config.service.qos.clear();
            } else if path[1] == "interface" {
                if let Some(ifname) = path.get(2) {
                    if path.len() == 3 {
                        config.service.qos.remove(ifname);
                    } else if let Some(q) = config.service.qos.get_mut(ifname) {
                        match path[3].as_str() {
                            "download" => q.download_mbps = None,
                            "upload" => q.upload_mbps = None,
                            "overhead" => q.overhead = None,
                            "ack-filter" => q.ack_filter = false,
                            "host" => {
                                let host_ip = need(path, 4, "host IP or CIDR")?;
                                if path.len() == 5 {
                                    q.host.remove(host_ip);
                                } else if let Some(h) = q.host.get_mut(host_ip) {
                                    match path[5].as_str() {
                                        "description" => h.description = None,
                                        "download" => h.download_mbps = None,
                                        "upload" => h.upload_mbps = None,
                                        "ceil-download" => h.ceil_download_mbps = None,
                                        "ceil-upload" => h.ceil_upload_mbps = None,
                                        other => {
                                            return Err(ConfigError::InvalidPath(format!(
                                                "qos host {other}"
                                            )));
                                        }
                                    }
                                }
                            }
                            other => return Err(ConfigError::InvalidPath(format!("qos {other}"))),
                        }
                    }
                } else {
                    config.service.qos.clear();
                }
            }
        }
        "vrrp" => {
            if path.len() == 1 {
                config.service.vrrp.group.clear();
            } else if path[1] == "group" {
                if let Some(gname) = path.get(2) {
                    if path.len() == 3 {
                        config.service.vrrp.group.remove(gname);
                    } else if let Some(grp) = config.service.vrrp.group.get_mut(gname) {
                        match path[3].as_str() {
                            "description" => grp.description = None,
                            "interface" => grp.interface = None,
                            "vrid" => grp.vrid = None,
                            "priority" => grp.priority = 100,
                            "advertise-interval" => grp.advertise_interval = 1,
                            "preempt" => grp.preempt = true,
                            "virtual-address" => {
                                if let Some(addr) = path.get(4) {
                                    remove_item(&mut grp.virtual_address, addr);
                                } else {
                                    grp.virtual_address.clear();
                                }
                            }
                            "disable" => grp.disable = false,
                            other => return Err(ConfigError::InvalidPath(format!("vrrp {other}"))),
                        }
                    }
                } else {
                    config.service.vrrp.group.clear();
                }
            }
        }
        "conntrack-sync" => {
            if path.len() == 1 {
                config.service.conntrack_sync = Default::default();
            } else {
                let cts = &mut config.service.conntrack_sync;
                match path[1].as_str() {
                    "enable" => cts.enable = false,
                    "interface" => cts.interface = None,
                    "peer-address" => cts.peer_address = None,
                    "port" => cts.port = 3780,
                    "sync-interval" => cts.sync_interval_secs = 1,
                    "secret" => cts.secret = None,
                    "encryption" => cts.encryption = true,
                    "disable" => cts.disable = false,
                    other => return Err(ConfigError::InvalidPath(format!("conntrack-sync {other}"))),
                }
            }
        }
        "snmp" => {
            if path.len() == 1 {
                config.service.snmp = Default::default();
            } else {
                match path[1].as_str() {
                    "listen-address" => config.service.snmp.listen_address = None,
                    "port" => config.service.snmp.port = 161,
                    "contact" => config.service.snmp.contact = None,
                    "location" => config.service.snmp.location = None,
                    "description" => config.service.snmp.description = None,
                    "community" => {
                        if let Some(cname) = path.get(2) {
                            if path.len() == 3 {
                                config.service.snmp.community.remove(cname);
                            } else if let Some(c) = config.service.snmp.community.get_mut(cname) {
                                match path[3].as_str() {
                                    "network" => c.network = None,
                                    "authorization" => c.authorization = "ro".into(),
                                    other => {
                                        return Err(ConfigError::InvalidPath(format!(
                                            "snmp community {other}"
                                        )));
                                    }
                                }
                            }
                        } else {
                            config.service.snmp.community.clear();
                        }
                    }
                    "v3" => {
                        if path.get(2).map(String::as_str) == Some("user") {
                            if let Some(uname) = path.get(3) {
                                config.service.snmp.v3.user.remove(uname);
                            } else {
                                config.service.snmp.v3.user.clear();
                            }
                        } else {
                            config.service.snmp.v3 = Default::default();
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("snmp {other}"))),
                }
            }
        }
        "metrics" => {
            if path.len() == 1 {
                config.service.metrics = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.service.metrics.enable = false,
                    "listen-address" => config.service.metrics.listen_address = None,
                    "port" => config.service.metrics.port = 9100,
                    other => return Err(ConfigError::InvalidPath(format!("metrics {other}"))),
                }
            }
        }
        "mdns" => {
            if path.len() == 1 {
                config.service.mdns = Default::default();
            } else if path[1] == "repeater" {
                if path.len() == 2 {
                    config.service.mdns.repeater = Default::default();
                } else {
                    match path[2].as_str() {
                        "interface" => {
                            if let Some(iface) = path.get(3) {
                                config
                                    .service
                                    .mdns
                                    .repeater
                                    .interface
                                    .retain(|i| i != iface);
                            } else {
                                config.service.mdns.repeater.interface.clear();
                            }
                        }
                        "disable" => config.service.mdns.repeater.disable = false,
                        other => {
                            return Err(ConfigError::InvalidPath(format!("mdns repeater {other}")));
                        }
                    }
                }
            } else {
                return Err(ConfigError::InvalidPath(format!("mdns {}", path[1])));
            }
        }
        "ssdp-relay" => {
            if path.len() == 1 {
                config.service.ssdp_relay = Default::default();
            } else {
                match path[1].as_str() {
                    "interface" => {
                        if let Some(iface) = path.get(2) {
                            config.service.ssdp_relay.interface.retain(|i| i != iface);
                        } else {
                            config.service.ssdp_relay.interface.clear();
                        }
                    }
                    "disable" => config.service.ssdp_relay.disable = false,
                    other => return Err(ConfigError::InvalidPath(format!("ssdp-relay {other}"))),
                }
            }
        }
        "api" => {
            if path.len() == 1 {
                config.service.api = Default::default();
            } else {
                match path[1].as_str() {
                    "enable" => config.service.api.enable = false,
                    "listen-address" => config.service.api.listen_address = None,
                    "port" => config.service.api.port = 8080,
                    "cors-allow-origin" => config.service.api.cors_allow_origin = None,
                    "allow-insecure-http" => config.service.api.allow_insecure_http = false,
                    "tls" => {
                        if path.len() == 2 {
                            config.service.api.tls_cert = None;
                            config.service.api.tls_key = None;
                        } else {
                            match path[2].as_str() {
                                "cert" => config.service.api.tls_cert = None,
                                "key" => config.service.api.tls_key = None,
                                other => {
                                    return Err(ConfigError::InvalidPath(format!(
                                        "service api tls {other}"
                                    )));
                                }
                            }
                        }
                    }
                    "acme" => {
                        if path.len() == 2 {
                            config.service.api.acme = Default::default();
                        } else {
                            match path[2].as_str() {
                                "enable" => config.service.api.acme.enable = false,
                                "domain" => {
                                    if let Some(d) = path.get(3) {
                                        remove_item(&mut config.service.api.acme.domain, d);
                                    } else {
                                        config.service.api.acme.domain.clear();
                                    }
                                }
                                "email" => config.service.api.acme.email = None,
                                "directory-url" => config.service.api.acme.directory_url = None,
                                "staging" => config.service.api.acme.staging = false,
                                "challenge" => {
                                    config.service.api.acme.challenge = AcmeChallengeType::Http01;
                                }
                                "http-port" => config.service.api.acme.http_port = 80,
                                "tls-alpn-port" => config.service.api.acme.tls_alpn_port = 443,
                                "dns" => {
                                    if path.len() == 3 {
                                        config.service.api.acme.dns = Default::default();
                                    } else {
                                        match path[3].as_str() {
                                            "provider" => {
                                                config.service.api.acme.dns.provider = None;
                                            }
                                            "api-token" => {
                                                config.service.api.acme.dns.api_token = None;
                                            }
                                            "zone-id" => {
                                                config.service.api.acme.dns.zone_id = None;
                                            }
                                            "webhook-url" => {
                                                config.service.api.acme.dns.webhook_url = None;
                                            }
                                            "propagation-delay" => {
                                                config.service.api.acme.dns.propagation_delay = 20;
                                            }
                                            other => {
                                                return Err(ConfigError::InvalidPath(format!(
                                                    "api acme dns {other}"
                                                )));
                                            }
                                        }
                                    }
                                }
                                "state-dir" => config.service.api.acme.state_dir = None,
                                other => {
                                    return Err(ConfigError::InvalidPath(format!(
                                        "api acme {other}"
                                    )));
                                }
                            }
                        }
                    }
                    other => return Err(ConfigError::InvalidPath(format!("api {other}"))),
                }
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("service {other}"))),
    }
    Ok(())
}

fn set_vpn(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    if need(path, 0, "vpn subsection")? != "ipsec" {
        return Err(ConfigError::InvalidPath(format!("vpn {}", path[0])));
    }
    match need(path, 1, "ipsec section")? {
        "ike-group" => {
            let gname = need(path, 2, "ike-group name")?.to_owned();
            let grp = config.vpn.ipsec.ike_group.entry(gname).or_default();
            if path.len() <= 3 {
                return Ok(());
            }
            match need(path, 3, "ike-group field")? {
                "lifetime" => {
                    let s = need(path, 4, "lifetime")?;
                    grp.lifetime = s.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
                        field: "lifetime".into(),
                        value: s.into(),
                        reason: "expected positive integer seconds".into(),
                    })?;
                }
                "key-exchange" => {
                    let v = need(path, 4, "key-exchange")?;
                    grp.key_exchange = match v {
                        "ikev2" => crate::schema::IkeVersion::Ikev2,
                        // `ikev1` was accepted, stored, and reported back by `show vpn ipsec`,
                        // while the daemon spoke IKEv2 to the peer regardless. The enum variant
                        // stays so existing saved configurations still deserialize and fail
                        // validation with a message, rather than failing to parse at all.
                        other => {
                            return Err(ConfigError::InvalidValue {
                                field: "key-exchange".into(),
                                value: other.into(),
                                reason: "only `ikev2` is implemented".into(),
                            });
                        }
                    };
                }
                "proposal" => {
                    let id_s = need(path, 4, "proposal id")?;
                    let id = id_s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                        field: "proposal".into(),
                        value: id_s.into(),
                        reason: "expected integer 1..65535".into(),
                    })?;
                    let prop = grp.proposal.entry(id).or_default();
                    if path.len() <= 5 {
                        return Ok(());
                    }
                    match need(path, 5, "proposal field")? {
                        "encryption" => {
                            let val = need(path, 6, "encryption")?;
                            if !matches!(val, "aes256" | "aes128" | "aes256gcm16") {
                                return Err(ConfigError::InvalidValue {
                                    field: "encryption".into(),
                                    value: val.into(),
                                    reason: "expected aes256, aes128, or aes256gcm16".into(),
                                });
                            }
                            prop.encryption = val.to_owned();
                        }
                        "hash" => {
                            let val = need(path, 6, "hash")?;
                            if !matches!(val, "sha256" | "sha512" | "sha1") {
                                return Err(ConfigError::InvalidValue {
                                    field: "hash".into(),
                                    value: val.into(),
                                    reason: "expected sha256, sha512, or sha1".into(),
                                });
                            }
                            prop.hash = val.to_owned();
                        }
                        "dh-group" => {
                            let val = need(path, 6, "dh-group")?;
                            let dg = val.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                                field: "dh-group".into(),
                                value: val.into(),
                                reason: "expected 19".into(),
                            })?;
                            if !matches!(dg, 19 | 20 | 31) {
                                return Err(ConfigError::InvalidValue {
                                    field: "dh-group".into(),
                                    value: val.into(),
                                    reason: "supported DH groups: 19 (ecp256), 20 (ecp384), 31 (curve25519)".into(),
                                });
                            }
                            prop.dh_group = dg;
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!("ike proposal {other}")));
                        }
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("ike-group {other}"))),
            }
        }
        "esp-group" => {
            let gname = need(path, 2, "esp-group name")?.to_owned();
            let grp = config.vpn.ipsec.esp_group.entry(gname).or_default();
            if path.len() <= 3 {
                return Ok(());
            }
            match need(path, 3, "esp-group field")? {
                "lifetime" => {
                    let s = need(path, 4, "lifetime")?;
                    grp.lifetime = s.parse::<u32>().map_err(|_| ConfigError::InvalidValue {
                        field: "lifetime".into(),
                        value: s.into(),
                        reason: "expected positive integer seconds".into(),
                    })?;
                }
                "pfs" => {
                    let val = need(path, 4, "pfs")?;
                    if !matches!(
                        val,
                        "disable" | "enable" | "dh-group19" | "dh-group20" | "dh-group31"
                    ) {
                        return Err(ConfigError::InvalidValue {
                            field: "pfs".into(),
                            value: val.into(),
                            reason: "expected disable, enable, dh-group19, dh-group20, or dh-group31".into(),
                        });
                    }
                    grp.pfs = val.to_owned();
                }
                "proposal" => {
                    let id_s = need(path, 4, "proposal id")?;
                    let id = id_s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                        field: "proposal".into(),
                        value: id_s.into(),
                        reason: "expected integer 1..65535".into(),
                    })?;
                    let prop = grp.proposal.entry(id).or_default();
                    if path.len() <= 5 {
                        return Ok(());
                    }
                    match need(path, 5, "proposal field")? {
                        "encryption" => {
                            let val = need(path, 6, "encryption")?;
                            if !matches!(val, "aes256" | "aes128" | "aes256gcm16") {
                                return Err(ConfigError::InvalidValue {
                                    field: "encryption".into(),
                                    value: val.into(),
                                    reason: "expected aes256, aes128, or aes256gcm16".into(),
                                });
                            }
                            prop.encryption = val.to_owned();
                        }
                        "hash" => {
                            let val = need(path, 6, "hash")?;
                            if !matches!(val, "sha256" | "sha512" | "sha1") {
                                return Err(ConfigError::InvalidValue {
                                    field: "hash".into(),
                                    value: val.into(),
                                    reason: "expected sha256, sha512, or sha1".into(),
                                });
                            }
                            prop.hash = val.to_owned();
                        }
                        other => {
                            return Err(ConfigError::InvalidPath(format!("esp proposal {other}")));
                        }
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("esp-group {other}"))),
            }
        }
        "site-to-site" => {
            if need(path, 2, "site-to-site field")? != "peer" {
                return Err(ConfigError::InvalidPath(format!("site-to-site {}", path[2])));
            }
            let paddr = need(path, 3, "peer address")?.to_owned();
            let peer = config.vpn.ipsec.site_to_site.peer.entry(paddr).or_default();
            if path.len() <= 4 {
                return Ok(());
            }
            match need(path, 4, "peer field")? {
                "description" => {
                    peer.description = Some(need(path, 5, "description")?.to_owned());
                }
                "disable" => peer.disable = true,
                "local-address" => {
                    let ip = need(path, 5, "local-address")?;
                    ip.parse::<std::net::IpAddr>().map_err(|_| ConfigError::InvalidValue {
                        field: "local-address".into(),
                        value: ip.into(),
                        reason: "expected IP address".into(),
                    })?;
                    peer.local_address = Some(ip.to_owned());
                }
                "connection-type" => {
                    let ct = need(path, 5, "connection-type")?;
                    peer.connection_type = match ct {
                        "initiate" => crate::schema::IpsecConnectionType::Initiate,
                        "respond" => crate::schema::IpsecConnectionType::Respond,
                        other => {
                            return Err(ConfigError::InvalidValue {
                                field: "connection-type".into(),
                                value: other.into(),
                                reason: "expected `initiate` or `respond`".into(),
                            });
                        }
                    };
                }
                "ike-group" => {
                    peer.ike_group = Some(need(path, 5, "ike-group")?.to_owned());
                }
                "default-esp-group" => {
                    peer.default_esp_group = Some(need(path, 5, "default-esp-group")?.to_owned());
                }
                "authentication" => match need(path, 5, "authentication field")? {
                    "mode" => {
                        let m = need(path, 6, "mode")?;
                        if m != "pre-shared-secret" {
                            return Err(ConfigError::InvalidValue {
                                field: "mode".into(),
                                value: m.into(),
                                reason: "supported mode: pre-shared-secret".into(),
                            });
                        }
                        peer.authentication.mode = m.to_owned();
                    }
                    "pre-shared-secret" => {
                        peer.authentication.pre_shared_secret =
                            Some(need(path, 6, "pre-shared-secret")?.to_owned());
                    }
                    "id" => peer.authentication.id = Some(need(path, 6, "id")?.to_owned()),
                    "remote-id" => {
                        peer.authentication.remote_id = Some(need(path, 6, "remote-id")?.to_owned());
                    }
                    other => {
                        return Err(ConfigError::InvalidPath(format!("authentication {other}")));
                    }
                },
                "vti" => {
                    if need(path, 5, "vti field")? != "bind" {
                        return Err(ConfigError::InvalidPath(format!("vti {}", path[5])));
                    }
                    let vti = need(path, 6, "vti interface")?.to_owned();
                    peer.vti_bind = Some(vti);
                }
                "tunnel" => {
                    let tid_s = need(path, 5, "tunnel id")?;
                    let tid = tid_s.parse::<u16>().map_err(|_| ConfigError::InvalidValue {
                        field: "tunnel".into(),
                        value: tid_s.into(),
                        reason: "expected tunnel integer ID".into(),
                    })?;
                    let tun = peer.tunnel.entry(tid).or_default();
                    if path.len() <= 6 {
                        return Ok(());
                    }
                    match need(path, 6, "tunnel field")? {
                        "local" => {
                            if need(path, 7, "local field")? != "prefix" {
                                return Err(ConfigError::InvalidPath(format!(
                                    "tunnel local {}",
                                    path[7]
                                )));
                            }
                            let pfx = need(path, 8, "prefix")?;
                            validate_cidr("local prefix", pfx)?;
                            tun.local_prefix = Some(pfx.to_owned());
                        }
                        "remote" => {
                            if need(path, 7, "remote field")? != "prefix" {
                                return Err(ConfigError::InvalidPath(format!(
                                    "tunnel remote {}",
                                    path[7]
                                )));
                            }
                            let pfx = need(path, 8, "prefix")?;
                            validate_cidr("remote prefix", pfx)?;
                            tun.remote_prefix = Some(pfx.to_owned());
                        }
                        "esp-group" => {
                            tun.esp_group = Some(need(path, 7, "esp-group")?.to_owned());
                        }
                        "disable" => tun.disable = true,
                        other => return Err(ConfigError::InvalidPath(format!("tunnel {other}"))),
                    }
                }
                other => return Err(ConfigError::InvalidPath(format!("peer {other}"))),
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("ipsec {other}"))),
    }
    Ok(())
}

fn delete_vpn(config: &mut Config, path: &[String]) -> Result<(), ConfigError> {
    if path.is_empty() {
        config.vpn = Default::default();
        return Ok(());
    }
    if path[0] != "ipsec" {
        return Err(ConfigError::InvalidPath(format!("vpn {}", path[0])));
    }
    if path.len() == 1 {
        config.vpn.ipsec = Default::default();
        return Ok(());
    }
    match path[1].as_str() {
        "ike-group" => {
            if let Some(gname) = path.get(2) {
                if path.len() == 3 {
                    config.vpn.ipsec.ike_group.remove(gname);
                } else if let Some(grp) = config.vpn.ipsec.ike_group.get_mut(gname) {
                    match path[3].as_str() {
                        "proposal" => {
                            if let Some(id_s) = path.get(4) {
                                if let Ok(id) = id_s.parse::<u16>() {
                                    grp.proposal.remove(&id);
                                }
                            } else {
                                grp.proposal.clear();
                            }
                        }
                        "lifetime" => grp.lifetime = 28800,
                        "key-exchange" => grp.key_exchange = crate::schema::IkeVersion::Ikev2,
                        other => {
                            return Err(ConfigError::InvalidPath(format!("ike-group {other}")));
                        }
                    }
                }
            } else {
                config.vpn.ipsec.ike_group.clear();
            }
        }
        "esp-group" => {
            if let Some(gname) = path.get(2) {
                if path.len() == 3 {
                    config.vpn.ipsec.esp_group.remove(gname);
                } else if let Some(grp) = config.vpn.ipsec.esp_group.get_mut(gname) {
                    match path[3].as_str() {
                        "proposal" => {
                            if let Some(id_s) = path.get(4) {
                                if let Ok(id) = id_s.parse::<u16>() {
                                    grp.proposal.remove(&id);
                                }
                            } else {
                                grp.proposal.clear();
                            }
                        }
                        "lifetime" => grp.lifetime = 3600,
                        "pfs" => grp.pfs = "disable".into(),
                        other => {
                            return Err(ConfigError::InvalidPath(format!("esp-group {other}")));
                        }
                    }
                }
            } else {
                config.vpn.ipsec.esp_group.clear();
            }
        }
        "site-to-site" => {
            if path.len() == 2 {
                config.vpn.ipsec.site_to_site = Default::default();
                return Ok(());
            }
            if path[2] != "peer" {
                return Err(ConfigError::InvalidPath(format!("site-to-site {}", path[2])));
            }
            if let Some(paddr) = path.get(3) {
                if path.len() == 4 {
                    config.vpn.ipsec.site_to_site.peer.remove(paddr);
                } else if let Some(peer) = config.vpn.ipsec.site_to_site.peer.get_mut(paddr) {
                    match path[4].as_str() {
                        "description" => peer.description = None,
                        "disable" => peer.disable = false,
                        "local-address" => peer.local_address = None,
                        "connection-type" => {
                            peer.connection_type = crate::schema::IpsecConnectionType::Initiate;
                        }
                        "ike-group" => peer.ike_group = None,
                        "default-esp-group" => peer.default_esp_group = None,
                        "vti" => peer.vti_bind = None,
                        "authentication" => {
                            if let Some(sub) = path.get(5) {
                                match sub.as_str() {
                                    "pre-shared-secret" => {
                                        peer.authentication.pre_shared_secret = None;
                                    }
                                    "id" => peer.authentication.id = None,
                                    "remote-id" => peer.authentication.remote_id = None,
                                    other => {
                                        return Err(ConfigError::InvalidPath(format!(
                                            "authentication {other}"
                                        )));
                                    }
                                }
                            } else {
                                peer.authentication = Default::default();
                            }
                        }
                        "tunnel" => {
                            if let Some(tid_s) = path.get(5) {
                                if let Ok(tid) = tid_s.parse::<u16>() {
                                    if path.len() == 6 {
                                        peer.tunnel.remove(&tid);
                                    } else if let Some(tun) = peer.tunnel.get_mut(&tid) {
                                        match path[6].as_str() {
                                            "local" => tun.local_prefix = None,
                                            "remote" => tun.remote_prefix = None,
                                            "esp-group" => tun.esp_group = None,
                                            "disable" => tun.disable = false,
                                            other => {
                                                return Err(ConfigError::InvalidPath(format!(
                                                    "tunnel {other}"
                                                )));
                                            }
                                        }
                                    }
                                }
                            } else {
                                peer.tunnel.clear();
                            }
                        }
                        other => return Err(ConfigError::InvalidPath(format!("peer {other}"))),
                    }
                }
            } else {
                config.vpn.ipsec.site_to_site.peer.clear();
            }
        }
        other => return Err(ConfigError::InvalidPath(format!("ipsec {other}"))),
    }
    Ok(())
}

/// Suggest valid next path tokens (with descriptions) given `prefix` tokens.
pub fn complete_path_options(config: &Config, prefix: &[String]) -> Vec<PathOption> {
    let strs: Vec<&str> = prefix.iter().map(String::as_str).collect();
    match strs.as_slice() {
        [] => vec![
            PathOption::new("system", "System hostname, time, NTP, and SSH settings"),
            PathOption::new("interfaces", "Network interfaces (ethernet, VLAN, WireGuard)"),
            PathOption::new("firewall", "Zone-based firewall zones, groups, and policies"),
            PathOption::new("nat", "Source (masquerade/SNAT) and destination (port-forward) NAT"),
            PathOption::new("routing", "Static and dynamic routing tables"),
            PathOption::new("service", "Built-in services (DHCP server, DNS forwarder)"),
            PathOption::new("vpn", "Site-to-site IPsec (IKEv1/IKEv2) VPN"),
        ],
        ["system"] => vec![
            PathOption::new("host-name", "Router hostname"),
            PathOption::new("domain-name", "Local DNS domain name"),
            PathOption::new("time-zone", "System time zone (e.g. America/Chicago)"),
            PathOption::new("login", "Local user accounts and SSH keys"),
            PathOption::new("ntp", "Network Time Protocol client settings"),
            PathOption::new("ssh", "SSH management service settings"),
            PathOption::new("syslog", "Remote syslog (RFC 5424) forwarding"),
        ],
        ["system", "login"] => vec![
            PathOption::new("user", "Local user account"),
            PathOption::new("banner", "Login banners (pre-login, motd, post-login)"),
        ],
        ["system", "login", "banner"] => vec![
            PathOption::new("pre-login", "Banner shown before login prompt"),
            PathOption::new("motd", "Message of the day shown after login"),
            PathOption::new("post-login", "Banner shown after login before prompt"),
        ],
        ["system", "login", "banner", _] => vec![PathOption::new(
            "<text>",
            "Quoted banner text (use \\n for newlines)",
        )],
        ["system", "login", "user"] => config
            .system
            .login
            .user
            .keys()
            .map(|u| PathOption::new(u, "Configured local user"))
            .collect(),
        ["system", "login", "user", _] => vec![
            PathOption::new("password", "Set user password (hashed with Argon2)"),
            PathOption::new("ssh-key", "Add OpenSSH public key for key auth"),
            PathOption::new("level", "Privilege level (admin, operator, read-only)"),
            PathOption::new(
                "must-change-password",
                "Force password change on next login (true | false)",
            ),
        ],
        ["system", "login", "user", _, "must-change-password"] => vec![
            PathOption::new("true", "Require password rotation on next login"),
            PathOption::new("false", "No forced password rotation"),
        ],
        ["system", "login", "user", _, "password"] => {
            vec![PathOption::new("<password>", "Plaintext password (hashed on set)")]
        }
        ["system", "login", "user", _, "level"] => vec![
            PathOption::new("admin", "Full control: configuration mode, upgrades, reboot"),
            PathOption::new("operator", "Diagnostics, clear counters, backups; no config changes"),
            PathOption::new("read-only", "Operational `show` and diagnostics only"),
        ],
        ["system", "login", "user", _, "ssh-key"] => vec![PathOption::new(
            "<openssh-key>",
            "OpenSSH public key (e.g. \"ssh-ed25519 AAAA... user@host\")",
        )],
        ["system", "host-name"] => vec![PathOption::new("<hostname>", "Router hostname")],
        ["system", "domain-name"] => vec![PathOption::new("<domain>", "Local DNS domain name")],
        ["system", "time-zone"] => chrono_tz::TZ_VARIANTS
            .iter()
            .map(|tz| PathOption::new(tz.name(), "IANA time zone"))
            .collect(),
        ["system", "ntp"] => vec![PathOption::new("server", "NTP server hostname or IP")],
        ["system", "ntp", "server"] => {
            vec![PathOption::new("<host|ip>", "NTP server hostname or IPv4/IPv6")]
        }
        ["system", "ssh"] => vec![PathOption::new("port", "SSH listening port (default 22)")],
        ["system", "ssh", "port"] => vec![PathOption::new("<port>", "TCP port (1-65535)")],
        ["system", "syslog"] => vec![PathOption::new("host", "Remote syslog server IP or hostname")],
        ["system", "syslog", "host"] => config
            .system
            .syslog
            .host
            .keys()
            .map(|h| PathOption::new(h, "Configured syslog host"))
            .collect(),
        ["system", "syslog", "host", _] => vec![
            PathOption::new("port", "UDP port (default 514)"),
            PathOption::new("level", "Minimum severity (emerg..debug, default info)"),
        ],
        ["system", "syslog", "host", _, "port"] => {
            vec![PathOption::new("<port>", "UDP port (1-65535)")]
        }
        ["system", "syslog", "host", _, "level"] => vec![
            PathOption::new("emerg", "Emergency (0)"),
            PathOption::new("alert", "Alert (1)"),
            PathOption::new("crit", "Critical (2)"),
            PathOption::new("err", "Error (3)"),
            PathOption::new("warning", "Warning (4)"),
            PathOption::new("notice", "Notice (5)"),
            PathOption::new("info", "Informational (6)"),
            PathOption::new("debug", "Debug (7)"),
        ],
        ["interfaces"] => vec![
            PathOption::new("ethernet", "Physical ethernet interface"),
            PathOption::new("bonding", "Link aggregation / LACP bond interface"),
            PathOption::new("bridge", "Layer-2 ethernet bridge interface"),
            PathOption::new("wireguard", "WireGuard VPN tunnel interface"),
            PathOption::new("tunnel", "Overlay tunnel interface (GRE, VTI, VXLAN)"),
        ],
        ["interfaces", "ethernet"] => config
            .interfaces
            .ethernet
            .keys()
            .map(|k| PathOption::new(k, "Configured ethernet interface"))
            .collect(),
        ["interfaces", "ethernet", _] => vec![
            PathOption::new("description", "Human-readable interface description"),
            PathOption::new("hw-id", "Factory permanent MAC used to pin interface name"),
            PathOption::new("mac", "Override/spoof runtime MAC address"),
            PathOption::new("mtu", "Maximum transmission unit (68-9216)"),
            PathOption::new("disable", "Administratively disable interface"),
            PathOption::new("address", "IPv4/IPv6 CIDR address or `dhcp`"),
            PathOption::new("vif", "802.1Q VLAN sub-interface (1-4094)"),
            PathOption::new("pppoe", "PPPoE client interface (e.g. pppoe 0)"),
        ],
        ["interfaces", "ethernet", _, "address"] => {
            vec![PathOption::new("<cidr|dhcp>", "IPv4/IPv6 CIDR (e.g. 10.10.1.1/24) or `dhcp`")]
        }
        ["interfaces", "ethernet", _, "hw-id" | "mac"] => vec![PathOption::new(
            "<mac>",
            "48-bit MAC (aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, or aabbccddeeff)",
        )],
        ["interfaces", "ethernet", _, "mtu"] => {
            vec![PathOption::new("<mtu>", "MTU in bytes (68-9216)")]
        }
        ["interfaces", "ethernet", _, "description"] => {
            vec![PathOption::new("<text>", "Quoted description string")]
        }
        ["interfaces", "ethernet", ifname, "vif"] => {
            let mut opts: Vec<PathOption> = config
                .interfaces
                .ethernet
                .get(*ifname)
                .map(|e| {
                    e.vif
                        .keys()
                        .map(|v| PathOption::new(v.to_string(), "Configured VLAN ID"))
                        .collect()
                })
                .unwrap_or_default();
            opts.insert(0, PathOption::new("<1-4094>", "802.1Q VLAN ID (1-4094)"));
            opts
        }
        ["interfaces", "ethernet" | "bonding", _, "vif", _] => vec![
            PathOption::new("description", "VLAN description"),
            PathOption::new("mtu", "VLAN MTU in bytes (68-9216)"),
            PathOption::new("disable", "Administratively disable VLAN sub-interface"),
            PathOption::new("address", "IPv4/IPv6 CIDR address or `dhcp`"),
            PathOption::new("pppoe", "PPPoE client over VLAN (e.g. pppoe 0)"),
        ],
        ["interfaces", "ethernet" | "bonding", _, "pppoe", _]
        | ["interfaces", "ethernet" | "bonding", _, "vif", _, "pppoe", _] => vec![
            PathOption::new("description", "PPPoE interface description"),
            PathOption::new("user-id", "PPPoE authentication username"),
            PathOption::new("password", "PPPoE authentication password"),
            PathOption::new("service-name", "Optional PPPoE AC/service name"),
            PathOption::new("mtu", "PPPoE MTU in bytes (68-1492, default 1492)"),
            PathOption::new("default-route", "Install default route via PPPoE (auto | none)"),
            PathOption::new("name-server", "Use peer DNS servers (auto | none)"),
            PathOption::new("disable", "Administratively disable PPPoE session"),
        ],
        ["interfaces", "ethernet" | "bonding", _, "pppoe", _, "default-route" | "name-server"]
        | ["interfaces", "ethernet" | "bonding", _, "vif", _, "pppoe", _, "default-route" | "name-server"] => {
            vec![
                PathOption::new("auto", "Automatically install from PPPoE peer (default)"),
                PathOption::new("none", "Do not install automatically"),
            ]
        }
        ["interfaces", "bonding"] => config
            .interfaces
            .bonding
            .keys()
            .map(|k| PathOption::new(k, "Configured bonding interface"))
            .collect(),
        ["interfaces", "bonding", _] => vec![
            PathOption::new("description", "Bond interface description"),
            PathOption::new("mode", "Bonding mode (802.3ad, active-backup, balance-rr, ...)"),
            PathOption::new("hash-policy", "Transmit hash policy (layer2, layer2+3, layer3+4)"),
            PathOption::new("lacp-rate", "LACPDU transmit rate (slow, fast)"),
            PathOption::new("miimon", "MII link monitoring interval in ms"),
            PathOption::new("mac", "Override runtime MAC address"),
            PathOption::new("mtu", "Maximum transmission unit (68-9216)"),
            PathOption::new("disable", "Administratively disable bond interface"),
            PathOption::new("member", "Member interface to enslave"),
            PathOption::new("address", "IPv4/IPv6 CIDR address or `dhcp`"),
            PathOption::new("vif", "802.1Q VLAN sub-interface (1-4094)"),
            PathOption::new("pppoe", "PPPoE client interface (e.g. pppoe 0)"),
        ],
        ["interfaces", "bonding", _, "mode"] => vec![
            PathOption::new("802.3ad", "IEEE 802.3ad Dynamic Link Aggregation (LACP)"),
            PathOption::new("active-backup", "Active-backup fault tolerance"),
            PathOption::new("balance-rr", "Round-robin packet striping"),
            PathOption::new("balance-xor", "XOR transmit hash"),
            PathOption::new("broadcast", "Broadcast on all slaves"),
            PathOption::new("balance-tlb", "Adaptive transmit load balancing"),
            PathOption::new("balance-alb", "Adaptive load balancing"),
        ],
        ["interfaces", "bonding", _, "hash-policy"] => vec![
            PathOption::new("layer2", "MAC address hash"),
            PathOption::new("layer2+3", "MAC + IP address hash (default)"),
            PathOption::new("layer3+4", "IP + TCP/UDP port hash"),
            PathOption::new("encap2+3", "Encapsulated MAC + IP hash"),
            PathOption::new("encap3+4", "Encapsulated IP + port hash"),
        ],
        ["interfaces", "bonding", _, "lacp-rate"] => vec![
            PathOption::new("slow", "30s LACPDU interval (default)"),
            PathOption::new("fast", "1s LACPDU interval"),
        ],
        ["interfaces", "bonding", _, "member"] => {
            let mut opts: Vec<PathOption> = config
                .interfaces
                .ethernet
                .keys()
                .map(|k| PathOption::new(k, "Ethernet member interface"))
                .collect();
            opts.insert(0, PathOption::new("interface", "Member interface name"));
            opts
        }
        ["interfaces", "bonding", _, "member", "interface"] => config
            .interfaces
            .ethernet
            .keys()
            .map(|k| PathOption::new(k, "Ethernet member interface"))
            .collect(),
        ["interfaces", "bonding", ifname, "vif"] => {
            let mut opts: Vec<PathOption> = config
                .interfaces
                .bonding
                .get(*ifname)
                .map(|b| {
                    b.vif
                        .keys()
                        .map(|v| PathOption::new(v.to_string(), "Configured VLAN ID"))
                        .collect()
                })
                .unwrap_or_default();
            opts.insert(0, PathOption::new("<1-4094>", "802.1Q VLAN ID (1-4094)"));
            opts
        }
        ["interfaces", "bridge"] => config
            .interfaces
            .bridge
            .keys()
            .map(|k| PathOption::new(k, "Configured bridge interface"))
            .collect(),
        ["interfaces", "bridge", _] => vec![
            PathOption::new("description", "Bridge interface description"),
            PathOption::new("stp", "Enable Spanning Tree Protocol (true | false)"),
            PathOption::new("mac", "Override runtime MAC address"),
            PathOption::new("mtu", "Maximum transmission unit (68-9216)"),
            PathOption::new("disable", "Administratively disable bridge interface"),
            PathOption::new("member", "Member interface to attach to bridge"),
            PathOption::new("address", "IPv4/IPv6 CIDR address or `dhcp`"),
        ],
        ["interfaces", "bridge", _, "stp"] => vec![
            PathOption::new("true", "Enable Spanning Tree Protocol"),
            PathOption::new("false", "Disable Spanning Tree Protocol"),
        ],
        ["interfaces", "bridge", _, "member"] => {
            let mut opts: Vec<PathOption> = config
                .interfaces
                .ethernet
                .keys()
                .map(|k| PathOption::new(k, "Ethernet member interface"))
                .collect();
            opts.extend(
                config
                    .interfaces
                    .bonding
                    .keys()
                    .map(|k| PathOption::new(k, "Bonding member interface")),
            );
            opts.insert(0, PathOption::new("interface", "Member interface name"));
            opts
        }
        ["interfaces", "bridge", _, "member", "interface"] => {
            let mut opts: Vec<PathOption> = config
                .interfaces
                .ethernet
                .keys()
                .map(|k| PathOption::new(k, "Ethernet member interface"))
                .collect();
            opts.extend(
                config
                    .interfaces
                    .bonding
                    .keys()
                    .map(|k| PathOption::new(k, "Bonding member interface")),
            );
            opts
        }
        ["interfaces", "wireguard"] => config
            .interfaces
            .wireguard
            .keys()
            .map(|k| PathOption::new(k, "Configured WireGuard interface"))
            .collect(),
        ["interfaces", "wireguard", _] => vec![
            PathOption::new("description", "Tunnel description"),
            PathOption::new("address", "Tunnel CIDR address"),
            PathOption::new("listen-port", "UDP listen port"),
            PathOption::new("private-key", "Base64 WireGuard private key"),
            PathOption::new("mtu", "Tunnel MTU (68-9216, default 1420)"),
            PathOption::new("disable", "Administratively disable tunnel"),
            PathOption::new("peer", "WireGuard peer configuration"),
        ],
        ["interfaces", "wireguard", _, "peer", _] => vec![
            PathOption::new("public-key", "Peer Base64 public key"),
            PathOption::new("preshared-key", "Optional Base64 preshared key"),
            PathOption::new("endpoint", "Peer <host:port> endpoint"),
            PathOption::new("persistent-keepalive", "NAT keepalive interval in seconds (e.g. 25)"),
            PathOption::new("allowed-ips", "Routed CIDR allowed for this peer"),
        ],
        ["interfaces", "wireguard", ifname, "peer"] => config
            .interfaces
            .wireguard
            .get(*ifname)
            .map(|w| {
                w.peer
                    .keys()
                    .map(|p| PathOption::new(p, "Configured WireGuard peer"))
                    .collect()
            })
            .unwrap_or_default(),
        ["interfaces", "tunnel"] => config
            .interfaces
            .tunnel
            .keys()
            .map(|k| PathOption::new(k, "Configured overlay tunnel interface"))
            .collect(),
        ["interfaces", "tunnel", _] => vec![
            PathOption::new("description", "Tunnel description"),
            PathOption::new("encapsulation", "Tunnel encapsulation (gre, vti, vxlan)"),
            PathOption::new("local-ip", "Local underlay IPv4 address"),
            PathOption::new("remote-ip", "Remote underlay IPv4 address"),
            PathOption::new("address", "Tunnel CIDR address"),
            PathOption::new("key", "GRE/VTI tunnel key (u32)"),
            PathOption::new("vni", "VXLAN Network Identifier (0-16777215)"),
            PathOption::new("port", "VXLAN UDP destination port (default 4789)"),
            PathOption::new("ttl", "Outer IP TTL (0-255)"),
            PathOption::new("mtu", "Tunnel MTU (68-9216)"),
            PathOption::new("disable", "Administratively disable tunnel"),
        ],
        ["interfaces", "tunnel", _, "encapsulation"] => vec![
            PathOption::new("gre", "Generic Routing Encapsulation (GRE)"),
            PathOption::new("vti", "Virtual Tunnel Interface (IPsec route-based)"),
            PathOption::new("vxlan", "Virtual Extensible LAN (VXLAN)"),
        ],
        ["firewall"] => vec![
            PathOption::new("zone", "Security zone definitions and interface bindings"),
            PathOption::new("policy", "Zone-to-zone firewall policies and rules"),
            PathOption::new("group", "Reusable address and port groups"),
            PathOption::new("edl", "External Dynamic Lists (IP/CIDR blocklists/allowlists)"),
            PathOption::new("geoip", "GeoIP country & ASN prefix sets"),
            PathOption::new("fqdn", "FQDN-based dynamic firewall address objects"),
            PathOption::new("schedule", "Time-based firewall schedules"),
            PathOption::new("port-knocking", "Staged port-knocking dynamic allowlists"),
            PathOption::new("syn-flood-protection", "SYN-flood rate-limit protection preset"),
            PathOption::new("wan-bogon-protection", "Drop bogon/martian source IPs on WAN"),
            PathOption::new("flowtable-offload", "nf_tables fastpath flowtable offloading"),
        ],
        ["firewall", "flowtable-offload"] => vec![
            PathOption::new("off", "Disable flowtable offloading (default)"),
            PathOption::new("software", "Software fastpath flowtable offloading"),
            PathOption::new("hardware", "Hardware NIC flowtable offloading (if supported)"),
        ],
        ["firewall", "syn-flood-protection"] => vec![
            PathOption::new("enable", "Enable SYN flood rate-limiting"),
            PathOption::new("disable", "Disable SYN flood rate-limiting"),
            PathOption::new("rate", "Sustained TCP SYN rate in packets/sec (default 25)"),
            PathOption::new("burst", "Allowed TCP SYN burst in packets (default 50)"),
            PathOption::new("scope", "Chain scope: global (default) or wan-only"),
        ],
        ["firewall", "syn-flood-protection", "scope"] => vec![
            PathOption::new("global", "Apply SYN limit on all input/forward traffic (default)"),
            PathOption::new("wan-only", "Apply SYN limit only on WAN-zone interfaces"),
        ],
        ["firewall", "wan-bogon-protection"] => vec![
            PathOption::new("enable", "Enable protection preset"),
            PathOption::new("disable", "Disable protection preset"),
        ],
        ["firewall", "geoip"] => config
            .firewall
            .geoip
            .keys()
            .map(|k| PathOption::new(k, "Configured GeoIP/ASN set"))
            .collect(),
        ["firewall", "geoip", _] => vec![
            PathOption::new("country", "2-letter ISO country code (e.g. CN, RU)"),
            PathOption::new("asn", "Autonomous System Number (e.g. AS4134)"),
            PathOption::new("refresh", "Refresh interval in hours (default 168)"),
            PathOption::new("description", "GeoIP object description"),
        ],
        ["firewall", "fqdn"] => config
            .firewall
            .fqdn
            .keys()
            .map(|k| PathOption::new(k, "Configured FQDN address object"))
            .collect(),
        ["firewall", "fqdn", _] => vec![
            PathOption::new("hostname", "FQDN hostname to resolve (e.g. api.github.com)"),
            PathOption::new("refresh", "DNS refresh interval in seconds (default 300, min 30)"),
            PathOption::new("description", "FQDN object description"),
        ],
        ["firewall", "port-knocking"] => config
            .firewall
            .port_knocking
            .keys()
            .map(|k| PathOption::new(k, "Configured port-knocking profile"))
            .collect(),
        ["firewall", "port-knocking", _] => vec![
            PathOption::new("sequence", "Ordered knock step (<port>[/tcp|/udp], e.g. 7000/tcp)"),
            PathOption::new("close-sequence", "Optional ordered close/revoke knock step"),
            PathOption::new("sequence-timeout", "Seconds allowed between consecutive knocks (default 15)"),
            PathOption::new("open-duration", "Seconds unlocked IP stays allowed (default 300)"),
            PathOption::new("interface", "Optional ingress interface restriction (e.g. eth0)"),
            PathOption::new("description", "Port-knocking profile description"),
        ],
        ["firewall", "port-knocking", _, "interface"] => config
            .interfaces
            .ethernet
            .keys()
            .map(|k| PathOption::new(k, "Ethernet interface"))
            .collect(),
        ["firewall", "schedule"] => config
            .firewall
            .schedule
            .keys()
            .map(|k| PathOption::new(k, "Configured time-based schedule"))
            .collect(),
        ["firewall", "schedule", _] => vec![
            PathOption::new("days", "Weekday (mon, tue, wed, thu, fri, sat, sun)"),
            PathOption::new("start-time", "Daily start time (24h HH:MM)"),
            PathOption::new("stop-time", "Daily stop time (24h HH:MM)"),
            PathOption::new("description", "Schedule description"),
        ],
        ["firewall", "schedule", _, "days"] => ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
            .into_iter()
            .map(|d| PathOption::new(d, "Day of week"))
            .collect(),
        ["firewall", "edl"] => config
            .firewall
            .edl
            .keys()
            .map(|k| PathOption::new(k, "Configured EDL"))
            .collect(),
        ["firewall", "edl", _] => vec![
            PathOption::new("url", "HTTP(S) URL of IP/CIDR list"),
            PathOption::new("refresh", "Refresh interval in hours (default 24)"),
            PathOption::new("description", "EDL object description"),
        ],
        ["firewall", "zone"] => config
            .firewall
            .zones
            .keys()
            .map(|k| PathOption::new(k, "Configured security zone"))
            .collect(),
        ["firewall", "zone", _] => vec![
            PathOption::new("description", "Zone description"),
            PathOption::new("interface", "Assign interface (e.g. eth0, eth1.20) to zone"),
        ],
        ["firewall", "group"] => vec![
            PathOption::new("address-group", "Named group of IP/CIDR addresses"),
            PathOption::new("port-group", "Named group of TCP/UDP ports"),
        ],
        ["firewall", "group", "address-group"] => config
            .firewall
            .group
            .address_group
            .keys()
            .map(|k| PathOption::new(k, "Configured address-group"))
            .collect(),
        ["firewall", "group", "address-group", _] => {
            vec![PathOption::new("address", "IP or CIDR to add to group")]
        }
        ["firewall", "group", "port-group"] => config
            .firewall
            .group
            .port_group
            .keys()
            .map(|k| PathOption::new(k, "Configured port-group"))
            .collect(),
        ["firewall", "group", "port-group", _] => {
            vec![PathOption::new("port", "Port number or range to add to group")]
        }
        ["firewall", "policy"] => vec![PathOption::new("from", "Source zone for traffic")],
        ["firewall", "policy", "from"] => {
            let mut z: Vec<PathOption> = config
                .firewall
                .zones
                .keys()
                .map(|k| PathOption::new(k, "Configured security zone"))
                .collect();
            z.push(PathOption::new("local", "Built-in zone for the router itself"));
            z
        }
        ["firewall", "policy", "from", _] => {
            vec![PathOption::new("to", "Destination zone for traffic")]
        }
        ["firewall", "policy", "from", _, "to"] => {
            let mut z: Vec<PathOption> = config
                .firewall
                .zones
                .keys()
                .map(|k| PathOption::new(k, "Configured security zone"))
                .collect();
            z.push(PathOption::new("local", "Built-in zone for the router itself"));
            z
        }
        ["firewall", "policy", "from", _, "to", _] => vec![
            PathOption::new("default-action", "Action when no rule matches (default: drop)"),
            PathOption::new("rule", "Numbered firewall rule"),
        ],
        ["firewall", "policy", "from", from_z, "to", to_z, "rule"] => config
            .firewall
            .policies
            .get(*from_z)
            .and_then(|t| t.get(*to_z))
            .map(|p| {
                p.rules
                    .keys()
                    .map(|r| PathOption::new(r.to_string(), "Configured rule number"))
                    .collect()
            })
            .unwrap_or_default(),
        ["firewall", "policy", "from", _, "to", _, "default-action"] => vec![
            PathOption::new("accept", "Allow traffic"),
            PathOption::new("drop", "Silently drop traffic"),
            PathOption::new("reject", "Drop and send ICMP/TCP reject"),
        ],
        ["firewall", "policy", "from", _, "to", _, "rule", _] => vec![
            PathOption::new("description", "Rule description"),
            PathOption::new("action", "accept | drop | reject"),
            PathOption::new("protocol", "tcp | udp | icmp | all"),
            PathOption::new("source", "Match source address or port"),
            PathOption::new("destination", "Match destination address or port"),
            PathOption::new("limit", "Rate limit in packets/sec (e.g. 50 or 50/sec)"),
            PathOption::new("schedule", "Time-based schedule name"),
            PathOption::new("disable", "Temporarily disable this rule (true | false)"),
        ],
        ["firewall", "policy", "from", _, "to", _, "rule", _, "disable"] => vec![
            PathOption::new("true", "Disable rule without deleting it"),
            PathOption::new("false", "Re-enable rule"),
        ],
        ["firewall", "policy", "from", _, "to", _, "rule", _, "schedule"] => config
            .firewall
            .schedule
            .keys()
            .map(|k| PathOption::new(k, "Configured firewall schedule"))
            .collect(),
        ["firewall", "policy", "from", _, "to", _, "rule", _, "limit"] => {
            vec![PathOption::new("<pps>", "Packets per second (e.g. 50 or 50/sec)")]
        }
        ["firewall", "policy", "from", _, "to", _, "rule", _, "action"] => vec![
            PathOption::new("accept", "Allow matching traffic"),
            PathOption::new("drop", "Silently drop matching traffic"),
            PathOption::new("reject", "Reject matching traffic"),
        ],
        ["firewall", "policy", "from", _, "to", _, "rule", _, "source" | "destination"] => vec![
            PathOption::new("address", "IP or CIDR address"),
            PathOption::new("port", "TCP/UDP port number"),
            PathOption::new("edl", "Configured External Dynamic List object"),
            PathOption::new("geoip", "Configured GeoIP/ASN object"),
            PathOption::new("fqdn", "Configured FQDN address object"),
            PathOption::new("port-knock", "Configured port-knocking dynamic allowlist"),
        ],
        ["firewall", "policy", "from", _, "to", _, "rule", _, "source" | "destination", "edl"] => {
            config
                .firewall
                .edl
                .keys()
                .map(|k| PathOption::new(k, "Configured EDL object"))
                .collect()
        }
        ["firewall", "policy", "from", _, "to", _, "rule", _, "source" | "destination", "geoip"] => {
            config
                .firewall
                .geoip
                .keys()
                .map(|k| PathOption::new(k, "Configured GeoIP/ASN object"))
                .collect()
        }
        ["firewall", "policy", "from", _, "to", _, "rule", _, "source" | "destination", "fqdn"] => {
            config
                .firewall
                .fqdn
                .keys()
                .map(|k| PathOption::new(k, "Configured FQDN address object"))
                .collect()
        }
        ["firewall", "policy", "from", _, "to", _, "rule", _, "source" | "destination", "port-knock"] => {
            config
                .firewall
                .port_knocking
                .keys()
                .map(|k| PathOption::new(k, "Configured port-knocking dynamic allowlist"))
                .collect()
        }
        ["firewall", "policy", "from", _, "to", _, "rule", _, "protocol"] => vec![
            PathOption::new("tcp", "TCP protocol (IP 6)"),
            PathOption::new("udp", "UDP protocol (IP 17)"),
            PathOption::new("tcp_udp", "Both TCP and UDP"),
            PathOption::new("icmp", "ICMP protocol (IP 1)"),
            PathOption::new("icmpv6", "ICMPv6 protocol (IP 58)"),
            PathOption::new("esp", "IPsec ESP (IP 50)"),
            PathOption::new("ah", "IPsec AH (IP 51)"),
            PathOption::new("gre", "GRE tunnel encapsulation (IP 47)"),
            PathOption::new("ospf", "OSPFv2 / OSPFv3 routing (IP 89)"),
            PathOption::new("igmp", "IGMP multicast (IP 2)"),
            PathOption::new("pim", "PIM-SM multicast routing (IP 103)"),
            PathOption::new("vrrp", "VRRP high availability (IP 112)"),
            PathOption::new("ipip", "IP-in-IP encapsulation (IP 4)"),
            PathOption::new("sit", "6in4 / SIT encapsulation (IP 41)"),
            PathOption::new("sctp", "SCTP protocol (IP 132)"),
            PathOption::new("all", "Any IP protocol"),
            PathOption::new("<0-255>", "Numeric IANA IP protocol number"),
        ],
        ["nat"] => vec![
            PathOption::new("source", "Source NAT (masquerade / SNAT)"),
            PathOption::new("destination", "Destination NAT (port forwarding / DNAT)"),
        ],
        ["nat", "source" | "destination"] => vec![PathOption::new("rule", "Numbered NAT rule")],
        ["nat", "source", "rule"] => config
            .nat
            .source
            .keys()
            .map(|r| PathOption::new(r.to_string(), "Configured source NAT rule"))
            .collect(),
        ["nat", "destination", "rule"] => config
            .nat
            .destination
            .keys()
            .map(|r| PathOption::new(r.to_string(), "Configured destination NAT rule"))
            .collect(),
        ["nat", "source", "rule", _] => vec![
            PathOption::new("description", "Rule description"),
            PathOption::new("outbound-interface", "Egress interface (e.g. eth0)"),
            PathOption::new("source", "Source CIDR to match"),
            PathOption::new("translation", "Translated IP or `masquerade`"),
        ],
        ["nat", "source", "rule", _, "source" | "translation"] => {
            vec![PathOption::new("address", "IP/CIDR or `masquerade`")]
        }
        ["nat", "destination", "rule", _] => vec![
            PathOption::new("description", "Rule description"),
            PathOption::new("inbound-interface", "Ingress interface (e.g. eth0)"),
            PathOption::new("protocol", "tcp | udp | tcp_udp"),
            PathOption::new("destination", "Original destination address/port"),
            PathOption::new("translation", "Internal target IP and port"),
            PathOption::new("hairpin", "Enable Hairpin NAT reflection (true | false)"),
            PathOption::new("disable", "Disable this DNAT rule"),
        ],
        ["nat", "destination", "rule", _, "protocol"] => vec![
            PathOption::new("tcp", "TCP protocol"),
            PathOption::new("udp", "UDP protocol"),
            PathOption::new("tcp_udp", "Both TCP and UDP"),
        ],
        ["nat", "destination", "rule", _, "destination"] => vec![
            PathOption::new("address", "External destination IP address"),
            PathOption::new("port", "External destination port or range (e.g. 443 or 8000-8010)"),
        ],
        ["nat", "destination", "rule", _, "translation"] => vec![
            PathOption::new("address", "Internal target IP address"),
            PathOption::new("port", "Internal target port"),
        ],
        ["routing"] => vec![
            PathOption::new("static", "Static routes (main table)"),
            PathOption::new("table", "Custom routing tables for Policy-Based Routing"),
            PathOption::new("policy", "Policy-Based Routing (PBR) rules"),
            PathOption::new("wan-failover", "Dual-WAN failover with link health probes"),
            PathOption::new("bgp", "BGP-4 / MP-BGP dynamic routing (AS number)"),
            PathOption::new("ospf", "OSPFv2 dynamic routing"),
            PathOption::new("ospfv3", "OSPFv3 (RFC 5340) IPv6 dynamic routing"),
            PathOption::new("rip", "RIPv2 dynamic routing (UDP/520)"),
            PathOption::new("ripng", "RIPng (RFC 2080) IPv6 dynamic routing (UDP/521)"),
            PathOption::new("babel", "Babel (RFC 8966/8967/9229) loop-avoiding routing"),
            PathOption::new("isis", "IS-IS (ISO/IEC 10589 / RFC 5308 / RFC 5120) routing"),
            PathOption::new("ecmp", "ECMP weighted multipath WAN load balancing"),
            PathOption::new("ipv6", "IPv6 Router Advertisement (RA) & DHCPv6-PD"),
            PathOption::new("bfd", "BFD (RFC 5880) fast failover peers"),
            PathOption::new("prefix-list", "IP prefix-list for BGP route filtering"),
            PathOption::new("route-map", "BGP route-map policy (match/set)"),
            PathOption::new("igmp-proxy", "IGMPv2/v3 multicast proxy across VLANs/zones"),
            PathOption::new("mld-proxy", "MLDv2 (RFC 3810/4605) IPv6 multicast proxy"),
            PathOption::new("pim", "PIM-SM (RFC 7761) & BSR (RFC 5059) multicast routing"),
            PathOption::new("rpki", "RPKI-to-Router (RFC 8210) ROA cache client"),
            PathOption::new("nhrp", "NHRP (RFC 2332) dynamic multipoint GRE/IPsec overlays"),
            PathOption::new("mpls", "MPLS & LDP (RFC 5036) label switching"),
            PathOption::new("rsvp-te", "RSVP-TE (RFC 3209) traffic engineering LSPs"),
            PathOption::new("segment-routing", "Segment Routing — SR-MPLS & SRv6 (RFC 8402/8986)"),
        ],
        ["routing", "bgp", _] => vec![
            PathOption::new("router-id", "BGP IPv4 router-id"),
            PathOption::new("network", "Originate IPv4 CIDR prefix"),
            PathOption::new("ipv6-network", "Originate IPv6 unicast CIDR prefix (MP-BGP)"),
            PathOption::new("graceful-restart", "Enable RFC 4724 BGP Graceful Restart"),
            PathOption::new("graceful-restart-time", "RFC 4724 restart time in seconds (1-4095, default 120)"),
            PathOption::new("neighbor", "BGP peer IPv4/IPv6 address"),
            PathOption::new("evpn", "BGP EVPN (RFC 7432/8365) VXLAN overlay control plane"),
        ],
        ["routing", "bgp", _, "graceful-restart"] => vec![
            PathOption::new("true", "Enable RFC 4724 Graceful Restart"),
            PathOption::new("false", "Disable RFC 4724 Graceful Restart"),
        ],
        ["routing", "bgp", _, "neighbor", _] => vec![
            PathOption::new("remote-as", "Peer autonomous system number"),
            PathOption::new("description", "Neighbor description"),
            PathOption::new("ebgp-multihop", "eBGP multihop TTL"),
            PathOption::new("bfd", "Enable BFD fast failover for this neighbor"),
            PathOption::new("ipv6-unicast", "Enable MP-BGP IPv6 unicast address family"),
            PathOption::new("evpn", "Enable L2VPN EVPN (AFI 25 / SAFI 70) address family"),
            PathOption::new("extended-nexthop", "Enable RFC 8950 IPv4-over-IPv6 next-hop (BGP Unnumbered)"),
            PathOption::new("interface", "Bind interface for link-local IPv6 / unnumbered BGP peering"),
            PathOption::new("password", "RFC 2385 TCP MD5 shared password (1-80 bytes)"),
            PathOption::new("tcp-ao-key", "RFC 5925 TCP-AO master key (1-80 bytes)"),
            PathOption::new("tcp-ao-send-id", "RFC 5925 TCP-AO SendID (0-255, default 0)"),
            PathOption::new("tcp-ao-recv-id", "RFC 5925 TCP-AO RecvID (0-255, default 0)"),
            PathOption::new("tcp-ao-alg", "RFC 5925 TCP-AO MAC algorithm (hmac-sha1, aes-128-cmac, hmac-sha256)"),
            PathOption::new("route-map-in", "Inbound BGP route-map"),
            PathOption::new("route-map-out", "Outbound BGP route-map"),
            PathOption::new("disable", "Administratively shut down neighbor"),
        ],
        ["routing", "bgp", _, "neighbor", _, "bfd" | "ipv6-unicast" | "evpn" | "extended-nexthop" | "disable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "bgp", _, "evpn"] => vec![
            PathOption::new("enable", "Enable BGP EVPN control plane"),
            PathOption::new("advertise-all-vni", "Advertise all configured VXLAN VNIs"),
            PathOption::new("vni", "Configure VNI (1-16777215)"),
        ],
        ["routing", "bgp", _, "evpn", "enable" | "advertise-all-vni"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "bgp", _, "evpn", "vni", _] => vec![
            PathOption::new("vxlan-interface", "Local VXLAN interface name (e.g. vxlan100)"),
            PathOption::new("rd", "Route Distinguisher (e.g. 65001:100)"),
            PathOption::new("import-rt", "Import Route Target (e.g. 65001:100)"),
            PathOption::new("export-rt", "Export Route Target (e.g. 65001:100)"),
            PathOption::new("vtep-ip", "Local VTEP IPv4 address"),
        ],
        ["routing", "bgp", _, "neighbor", _, "tcp-ao-alg"] => vec![
            PathOption::new("hmac-sha1", "HMAC-SHA-1-96 (RFC 5926 default)"),
            PathOption::new("aes-128-cmac", "AES-128-CMAC-96 (RFC 5926)"),
            PathOption::new("hmac-sha256", "HMAC-SHA-256"),
        ],
        ["routing", "bfd"] => vec![PathOption::new("peer", "BFD peer IP address")],
        ["routing", "bfd", "peer"] => config
            .routing
            .bfd
            .peer
            .keys()
            .map(|k| PathOption::new(k, "Configured BFD peer"))
            .collect(),
        ["routing", "bfd", "peer", _] => vec![
            PathOption::new("min-tx", "Desired min TX interval in ms (default 300)"),
            PathOption::new("min-rx", "Required min RX interval in ms (default 300)"),
            PathOption::new("multiplier", "Detection multiplier (default 3)"),
            PathOption::new("source-address", "Optional local source IP"),
            PathOption::new("disable", "Disable this BFD peer"),
        ],
        ["routing", "prefix-list"] => config
            .routing
            .prefix_list
            .keys()
            .map(|k| PathOption::new(k, "Configured prefix-list"))
            .collect(),
        ["routing", "prefix-list", _] => vec![PathOption::new("rule", "Prefix-list rule number")],
        ["routing", "prefix-list", _, "rule", _] => vec![
            PathOption::new("action", "permit | deny"),
            PathOption::new("prefix", "CIDR prefix (e.g. 10.0.0.0/8)"),
            PathOption::new("ge", "Minimum prefix length"),
            PathOption::new("le", "Maximum prefix length"),
        ],
        ["routing", "route-map"] => config
            .routing
            .route_map
            .keys()
            .map(|k| PathOption::new(k, "Configured route-map"))
            .collect(),
        ["routing", "route-map", _] => vec![PathOption::new("rule", "Route-map rule number")],
        ["routing", "route-map", _, "rule", _] => vec![
            PathOption::new("action", "permit | deny"),
            PathOption::new("match", "Match prefix-list, community, or rpki"),
            PathOption::new("set", "Set local-preference, metric, community, or as-path-prepend"),
        ],
        ["routing", "route-map", _, "rule", _, "match"] => vec![
            PathOption::new("prefix-list", "Match configured prefix-list name"),
            PathOption::new("community", "Match standard BGP community AA:NN"),
            PathOption::new("rpki", "Match RFC 6811 RPKI ROA state (valid|invalid|not-found)"),
        ],
        ["routing", "route-map", _, "rule", _, "match", "rpki"] => vec![
            PathOption::new("valid", "RPKI ROA Valid"),
            PathOption::new("invalid", "RPKI ROA Invalid"),
            PathOption::new("not-found", "RPKI ROA NotFound"),
        ],
        ["routing", "rpki"] => vec![
            PathOption::new("enable", "Enable RPKI-to-Router (RFC 8210) client"),
            PathOption::new("poll-interval", "SerialQuery poll interval in seconds (default 300)"),
            PathOption::new("cache", "Configure RTR validator cache server"),
        ],
        ["routing", "rpki", "enable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "rpki", "cache"] => config
            .routing
            .rpki
            .cache
            .keys()
            .map(|c| PathOption::new(c, "Configured RPKI cache"))
            .collect(),
        ["routing", "rpki", "cache", _] => vec![
            PathOption::new("host", "RTR server hostname or IP"),
            PathOption::new("port", "RTR TCP port (default 323)"),
            PathOption::new("preference", "Cache preference (lower preferred, default 1)"),
        ],
        ["routing", "nhrp"] => vec![
            PathOption::new("enable", "Enable NHRP (RFC 2332) daemon"),
            PathOption::new("interface", "Enable NHRP on multipoint GRE/tunnel interface"),
        ],
        ["routing", "nhrp", "enable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "nhrp", "interface"] => config
            .routing
            .nhrp
            .interface
            .keys()
            .map(|i| PathOption::new(i, "Configured NHRP interface"))
            .collect(),
        ["routing", "nhrp", "interface", _] => vec![
            PathOption::new("network-id", "NHRP network ID (default 1)"),
            PathOption::new("holdtime", "Registration holding time in seconds (default 300)"),
            PathOption::new("nhs", "Next-Hop Server overlay IPv4 address"),
            PathOption::new("map", "Static overlay IP -> NBMA underlay IP mapping"),
            PathOption::new("authentication", "NHRP shared authentication key"),
            PathOption::new("redirect", "Enable hub Traffic Indication (Redirect)"),
            PathOption::new("shortcut", "Enable spoke NHRP Resolution shortcuts"),
        ],
        ["routing", "nhrp", "interface", _, "redirect" | "shortcut"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "mpls"] => vec![
            PathOption::new("enable", "Enable MPLS forwarding"),
            PathOption::new("platform-labels", "Max MPLS label space (default 100000)"),
            PathOption::new("interface", "Enable MPLS input & LDP on interface"),
            PathOption::new("ldp", "LDP (RFC 5036) label distribution settings"),
            PathOption::new("static-lsp", "Static MPLS LFIB / push / swap / pop LSP"),
        ],
        ["routing", "mpls", "enable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "mpls", "ldp"] => vec![
            PathOption::new("enable", "Enable LDP discovery & TCP/646 session daemon"),
            PathOption::new("router-id", "LDP 32-bit IPv4 LSR-ID"),
            PathOption::new("transport-address", "IPv4 TCP/646 transport address"),
            PathOption::new("hello-holdtime", "Hello holdtime in seconds (default 15)"),
            PathOption::new("keepalive-holdtime", "Keepalive holdtime in seconds (default 180)"),
        ],
        ["routing", "mpls", "static-lsp", _] => vec![
            PathOption::new("in-label", "Incoming 20-bit MPLS label (swap/pop)"),
            PathOption::new("prefix", "Ingress IP CIDR prefix (push)"),
            PathOption::new("out-label", "Outgoing MPLS label (omit for PHP/pop)"),
            PathOption::new("next-hop", "Next-hop IP address"),
            PathOption::new("interface", "Egress interface"),
        ],
        ["routing", "rsvp-te"] => vec![
            PathOption::new("enable", "Enable RSVP-TE (RFC 3209) signaling"),
            PathOption::new("router-id", "RSVP-TE IPv4 router-id"),
            PathOption::new("interface", "Enable RSVP-TE on interface"),
            PathOption::new("refresh-interval", "RSVP Path/Resv refresh interval in seconds (default 30)"),
            PathOption::new("tunnel", "Configure RSVP-TE LSP tunnel"),
        ],
        ["routing", "rsvp-te", "tunnel", _] => vec![
            PathOption::new("tunnel-id", "16-bit RSVP Tunnel ID"),
            PathOption::new("destination", "Egress LER IPv4 address"),
            PathOption::new("source", "Ingress LER IPv4 source"),
            PathOption::new("bandwidth-kbps", "Requested bandwidth in kbps"),
            PathOption::new("setup-priority", "Setup priority 0-7 (default 7)"),
            PathOption::new("hold-priority", "Hold priority 0-7 (default 7)"),
            PathOption::new("explicit-path", "Append IPv4 hop to ERO explicit path"),
            PathOption::new("record-route", "Enable RRO route recording"),
        ],
        ["routing", "segment-routing"] => vec![
            PathOption::new("enable", "Enable Segment Routing (SR-MPLS / SRv6)"),
            PathOption::new("srgb-start", "SR Global Block base label (default 16000)"),
            PathOption::new("srgb-range", "SRGB label range size (default 8000)"),
            PathOption::new("prefix-sid", "Map prefix CIDR to SR-MPLS SID index"),
            PathOption::new("srv6", "SRv6 (RFC 8986) locator, local-sid, and policies"),
        ],
        ["routing", "segment-routing", "srv6"] => vec![
            PathOption::new("enable", "Enable SRv6 dataplane programming"),
            PathOption::new("locator", "SRv6 IPv6 locator prefix (e.g. fc00:1::/48)"),
            PathOption::new("local-sid", "Configure End / End.DX4 / End.DX6 / End.DT4 / End.DT6 SID"),
            PathOption::new("policy", "Configure SRv6 headend encap/inline SID-list policy"),
        ],
        ["routing", "segment-routing", "srv6", "local-sid", _, "action"] => vec![
            PathOption::new("end", "SRv6 End (endpoint)"),
            PathOption::new("end-dx4", "SRv6 End.DX4 (decapsulate IPv4 cross-connect)"),
            PathOption::new("end-dx6", "SRv6 End.DX6 (decapsulate IPv6 cross-connect)"),
            PathOption::new("end-dt4", "SRv6 End.DT4 (decapsulate IPv4 table lookup)"),
            PathOption::new("end-dt6", "SRv6 End.DT6 (decapsulate IPv6 table lookup)"),
        ],
        ["routing", "segment-routing", "srv6", "policy", _, "mode"] => vec![
            PathOption::new("encap", "Encapsulate in outer IPv6 + SRH (H.Encaps)"),
            PathOption::new("inline", "Insert SRH inline (H.Insert)"),
        ],
        ["routing", "ospf"] => vec![
            PathOption::new("router-id", "OSPF IPv4 router-id"),
            PathOption::new("area", "OSPF area ID (e.g. 0.0.0.0)"),
            PathOption::new("passive-interface", "Suppress OSPF Hellos on interface"),
            PathOption::new("default-information", "Originate default route"),
        ],
        ["routing", "ospf", "area"] => config
            .routing
            .ospf
            .area
            .keys()
            .map(|a| PathOption::new(a, "Configured OSPF area"))
            .collect(),
        ["routing", "ospf", "area", _] => vec![
            PathOption::new("network", "Bind IPv4 CIDR network to OSPF area"),
        ],
        ["routing", "ospf", "area", area_id, "network"] => config
            .routing
            .ospf
            .area
            .get(*area_id)
            .map(|a| {
                a.network
                    .iter()
                    .map(|n| PathOption::new(n, "Configured OSPF network"))
                    .collect()
            })
            .unwrap_or_default(),
        ["routing", "ospf", "passive-interface"] => config
            .routing
            .ospf
            .passive_interface
            .iter()
            .map(|i| PathOption::new(i, "Configured passive interface"))
            .collect(),
        ["routing", "ospf", "default-information"] => vec![
            PathOption::new("originate", "Originate default route 0.0.0.0/0"),
        ],
        ["routing", "ospfv3"] => vec![
            PathOption::new("router-id", "OSPFv3 32-bit router-id (e.g. 1.1.1.1)"),
            PathOption::new("area", "OSPFv3 area ID (e.g. 0.0.0.0)"),
            PathOption::new("passive-interface", "Suppress OSPFv3 Hellos on interface"),
            PathOption::new("default-information", "Originate IPv6 default route ::/0"),
        ],
        ["routing", "ospfv3", "area"] => config
            .routing
            .ospfv3
            .area
            .keys()
            .map(|a| PathOption::new(a, "Configured OSPFv3 area"))
            .collect(),
        ["routing", "ospfv3", "area", _] => vec![
            PathOption::new("interface", "Bind interface to OSPFv3 area"),
        ],
        ["routing", "ospfv3", "default-information"] => vec![
            PathOption::new("originate", "Originate default route ::/0"),
        ],
        ["routing", "igmp-proxy"] => vec![
            PathOption::new("enable", "Enable IGMPv2/v3 proxy"),
            PathOption::new("interface", "Configure upstream/downstream interface"),
        ],
        ["routing", "igmp-proxy", "enable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "igmp-proxy", "interface"] => config
            .routing
            .igmp_proxy
            .interface
            .keys()
            .map(|i| PathOption::new(i, "Configured IGMP proxy interface"))
            .collect(),
        ["routing", "igmp-proxy", "interface", _] => vec![
            PathOption::new("role", "upstream | downstream | disabled"),
            PathOption::new("alt-subnet", "Allowed multicast source CIDR"),
            PathOption::new("threshold", "Minimum IP TTL threshold (0-255)"),
        ],
        ["routing", "igmp-proxy", "interface", _, "role"] => vec![
            PathOption::new("upstream", "Upstream interface toward multicast source/ISP"),
            PathOption::new("downstream", "Downstream LAN/VLAN interface with receivers"),
            PathOption::new("disabled", "Ignore IGMP on this interface"),
        ],
        ["routing", "mld-proxy"] => vec![
            PathOption::new("enable", "Enable MLDv2 IPv6 multicast proxy"),
            PathOption::new("interface", "Configure upstream/downstream interface"),
        ],
        ["routing", "mld-proxy", "enable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "mld-proxy", "interface"] => config
            .routing
            .mld_proxy
            .interface
            .keys()
            .map(|i| PathOption::new(i, "Configured MLDv2 proxy interface"))
            .collect(),
        ["routing", "mld-proxy", "interface", _] => vec![
            PathOption::new("role", "upstream | downstream | disabled"),
            PathOption::new("alt-subnet", "Allowed IPv6 multicast source CIDR"),
            PathOption::new("threshold", "Minimum hop-limit threshold (0-255)"),
        ],
        ["routing", "mld-proxy", "interface", _, "role"] => vec![
            PathOption::new("upstream", "Upstream interface toward IPv6 multicast source/ISP"),
            PathOption::new("downstream", "Downstream LAN/VLAN interface with IPv6 receivers"),
            PathOption::new("disabled", "Ignore MLD on this interface"),
        ],
        ["routing", "pim"] => vec![
            PathOption::new("enable", "Enable PIM-SM multicast routing"),
            PathOption::new("interface", "Enable PIM-SM on interface"),
            PathOption::new("rp", "Static Rendezvous Point (RP) IPv4 address"),
            PathOption::new("spt-threshold", "Shortest-path tree switchover threshold (kbps)"),
            PathOption::new("bsr", "PIM-SM Bootstrap Router (RFC 5059) dynamic RP discovery"),
        ],
        ["routing", "pim", "enable"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "pim", "rp", _] => vec![
            PathOption::new("group", "Multicast group CIDR (e.g. 224.0.0.0/4)"),
        ],
        ["routing", "pim", "bsr"] => vec![
            PathOption::new("enable", "Enable RFC 5059 BSR listener & dynamic RP election"),
            PathOption::new("candidate-bsr", "Act as Candidate-BSR originating Bootstrap messages"),
            PathOption::new("bsr-address", "Local C-BSR IPv4 address"),
            PathOption::new("bsr-priority", "C-BSR priority 0-255 (higher wins, default 64)"),
            PathOption::new("hash-mask-len", "Group-to-RP hash mask length 0-32 (default 30)"),
            PathOption::new("candidate-rp", "Act as Candidate-RP sending C-RP Advertisements"),
            PathOption::new("rp-address", "Local C-RP IPv4 address"),
            PathOption::new("rp-priority", "C-RP priority 0-255 (lower wins, default 192)"),
            PathOption::new("rp-holdtime", "C-RP advertisement holdtime in seconds (default 150)"),
            PathOption::new("rp-group", "Group CIDR served by this C-RP (e.g. 224.0.0.0/4)"),
        ],
        ["routing", "pim", "bsr", "enable" | "candidate-bsr" | "candidate-rp"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "rip"] => vec![
            PathOption::new("network", "Advertise/enable RIP on CIDR network"),
            PathOption::new("interface", "Enable RIP on interface"),
            PathOption::new("passive-interface", "Suppress RIP updates on interface"),
            PathOption::new("neighbor", "Unicast RIP neighbor IP"),
            PathOption::new("default-information", "Originate default route"),
            PathOption::new("timers", "Update and timeout timers"),
        ],
        ["routing", "ripng"] => vec![
            PathOption::new("network", "Advertise/enable RIPng on IPv6 CIDR network"),
            PathOption::new("interface", "Enable RIPng on interface"),
            PathOption::new("passive-interface", "Suppress RIPng updates on interface"),
            PathOption::new("default-information", "Originate IPv6 default route ::/0"),
            PathOption::new("timers", "Update and timeout timers"),
        ],
        ["routing", "ripng", "default-information"] => vec![
            PathOption::new("originate", "Originate default route ::/0"),
        ],
        ["routing", "ripng", "timers"] => vec![
            PathOption::new("update", "Update interval in seconds (default 30)"),
            PathOption::new("timeout", "Route expiration timeout in seconds (default 180)"),
        ],
        ["routing", "babel"] => vec![
            PathOption::new("enable", "Enable Babel (RFC 8966) routing daemon"),
            PathOption::new("router-id", "Optional 8-byte router-id (hex or IPv4-derived)"),
            PathOption::new("interface", "Enable Babel on interface"),
            PathOption::new("redistribute-connected", "Redistribute connected IPv4/IPv6 prefixes"),
            PathOption::new("redistribute-static", "Redistribute static routes"),
            PathOption::new("hmac-key", "RFC 8967 HMAC-SHA256 authentication key"),
            PathOption::new("hmac-key-id", "Optional RFC 8967 key label/ID"),
            PathOption::new("ipv4-via-ipv6", "Enable RFC 9229 IPv4-over-IPv6 next-hops"),
        ],
        ["routing", "babel", "enable" | "redistribute-connected" | "redistribute-static" | "ipv4-via-ipv6"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "babel", "interface"] => config
            .routing
            .babel
            .interface
            .keys()
            .map(|i| PathOption::new(i, "Configured Babel interface"))
            .collect(),
        ["routing", "babel", "interface", _] => vec![
            PathOption::new("wired", "Wired link mode (true=wired, false=wireless ETX)"),
            PathOption::new("hello-interval-ms", "Hello interval in ms (default 4000)"),
            PathOption::new("update-interval-ms", "Update interval in ms (default 16000)"),
            PathOption::new("rxcost", "Base link RX cost 1-65534 (default 96)"),
            PathOption::new("split-horizon", "Enable split-horizon on wired links"),
        ],
        ["routing", "babel", "interface", _, "wired" | "split-horizon"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "isis"] => vec![
            PathOption::new("enable", "Enable IS-IS (ISO/IEC 10589) routing daemon"),
            PathOption::new("net", "ISO Network Entity Title (e.g. 49.0001.1921.6800.1001.00)"),
            PathOption::new("level", "IS-IS level (level-1 | level-2 | level-1-2)"),
            PathOption::new("metric-style", "Metric style (wide | narrow | transition)"),
            PathOption::new("multi-topology", "Enable RFC 5120 Multi-Topology IPv6 (MT-ID 2)"),
            PathOption::new("password", "Area/domain authentication password (TLV 10)"),
            PathOption::new("interface", "Enable IS-IS on interface"),
        ],
        ["routing", "isis", "enable" | "multi-topology"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "isis", "level"] => vec![
            PathOption::new("level-1", "Level-1 intra-area only"),
            PathOption::new("level-2", "Level-2 backbone only"),
            PathOption::new("level-1-2", "Level-1 and Level-2 (default)"),
        ],
        ["routing", "isis", "metric-style"] => vec![
            PathOption::new("wide", "Wide 24-bit metrics (RFC 5305/5308, default)"),
            PathOption::new("narrow", "Legacy 6-bit narrow metrics"),
            PathOption::new("transition", "Generate and accept both narrow and wide"),
        ],
        ["routing", "isis", "interface"] => config
            .routing
            .isis
            .interface
            .keys()
            .map(|i| PathOption::new(i, "Configured IS-IS interface"))
            .collect(),
        ["routing", "isis", "interface", _] => vec![
            PathOption::new("passive", "Suppress IS-IS Hellos on interface"),
            PathOption::new("metric", "Interface link metric (default 10)"),
            PathOption::new("priority", "DIS election priority 0-127 (default 64)"),
            PathOption::new("hello-interval", "IIH interval in seconds (default 10)"),
            PathOption::new("hello-multiplier", "IIH hold multiplier (default 3)"),
            PathOption::new("point-to-point", "Treat circuit as point-to-point (P2P IIH)"),
        ],
        ["routing", "isis", "interface", _, "passive" | "point-to-point"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["routing", "ecmp"] => vec![
            PathOption::new("enable", "Enable weighted ECMP multipath default route"),
            PathOption::new("next-hop", "Multipath gateway IP address"),
        ],
        ["routing", "ecmp", "next-hop", _] => vec![
            PathOption::new("weight", "Relative traffic weight (1-255)"),
            PathOption::new("interface", "Egress WAN interface"),
            PathOption::new("disable", "Exclude next-hop from multipath"),
        ],
        ["routing", "ipv6"] => vec![
            PathOption::new("ra", "IPv6 Router Advertisement (SLAAC/RDNSS) per interface"),
            PathOption::new("dhcpv6-pd", "DHCPv6 Prefix Delegation client on WAN interface"),
        ],
        ["routing", "static"] => vec![PathOption::new("route", "Destination CIDR prefix")],
        ["routing", "table", _, "route"] | ["routing", "static", "route"] => config
            .routing
            .r#static
            .keys()
            .map(|k| PathOption::new(k, "Configured static route"))
            .collect(),
        ["routing", "table", _, "route", _] | ["routing", "static", "route", _] => vec![
            PathOption::new("next-hop", "Next-hop gateway IP address"),
            PathOption::new("distance", "Administrative distance (0-255)"),
            PathOption::new("description", "Route description"),
        ],
        ["routing", "table", _] => vec![
            PathOption::new("description", "Table description"),
            PathOption::new("route", "Static route inside this table"),
        ],
        ["routing", "policy"] => vec![PathOption::new("rule", "Numbered PBR rule")],
        ["routing", "policy", "rule"] => config
            .routing
            .policy
            .keys()
            .map(|r| PathOption::new(r.to_string(), "Configured PBR rule"))
            .collect(),
        ["routing", "policy", "rule", _] => vec![
            PathOption::new("description", "Rule description"),
            PathOption::new("source", "Source CIDR to match"),
            PathOption::new("destination", "Destination CIDR to match"),
            PathOption::new("inbound-interface", "Ingress interface to match"),
            PathOption::new("table", "Target routing table ID"),
            PathOption::new("disable", "Disable this PBR rule"),
        ],
        ["routing", "wan-failover"] => vec![
            PathOption::new("enable", "Enable Dual-WAN failover supervisor"),
            PathOption::new("flush-conntrack", "Flush conntrack on failover (true | false)"),
            PathOption::new("interface", "WAN interface health probe & priority"),
        ],
        ["routing", "wan-failover", "interface"] => config
            .routing
            .wan_failover
            .interface
            .keys()
            .map(|k| PathOption::new(k, "Configured WAN failover interface"))
            .collect(),
        ["routing", "wan-failover", "interface", _] => vec![
            PathOption::new("description", "WAN link description"),
            PathOption::new("next-hop", "Gateway IP for default route on this WAN"),
            PathOption::new("priority", "Preference order (lower = higher priority)"),
            PathOption::new("probe-target", "Health probe target IP/host (default 1.1.1.1)"),
            PathOption::new("probe-mode", "Health probe mode (icmp | tcp)"),
            PathOption::new("probe-port", "TCP port when probe-mode is tcp"),
            PathOption::new("interval", "Probe interval in seconds (default 5)"),
            PathOption::new("fall-count", "Consecutive failures to mark down (default 3)"),
            PathOption::new("rise-count", "Consecutive successes to mark up (default 2)"),
        ],
        ["service"] => vec![
            PathOption::new("dhcp-server", "Built-in DHCPv4 server"),
            PathOption::new("dns-forwarder", "Built-in DNS forwarder"),
            PathOption::new("netwatch", "Link availability watchdog (ICMP/TCP)"),
            PathOption::new("ddns", "Dynamic DNS client (Cloudflare, DuckDNS, HTTPS)"),
            PathOption::new("netflow", "NetFlow v5 / IPFIX flow exporter"),
            PathOption::new("qos", "SQM / CAKE & HTB traffic shaping per interface"),
            PathOption::new("vrrp", "VRRP active/passive high availability"),
            PathOption::new("conntrack-sync", "Stateful conntrack HA sync across VRRP peers"),
            PathOption::new("snmp", "SNMPv2c/v3 read-only monitoring agent"),
            PathOption::new("metrics", "Prometheus /metrics HTTP exporter"),
            PathOption::new("mdns", "mDNS (224.0.0.251:5353) repeater across VLANs"),
            PathOption::new("ssdp-relay", "SSDP (239.255.255.250:1900) relay across VLANs"),
            PathOption::new("api", "REST & WebSocket Management API"),
        ],
        ["service", "api"] => vec![
            PathOption::new("enable", "Enable REST & WebSocket API server"),
            PathOption::new("listen-address", "Local IP to bind (default 0.0.0.0)"),
            PathOption::new("port", "TCP listen port (default 8080)"),
            PathOption::new("cors-allow-origin", "CORS Access-Control-Allow-Origin header"),
            PathOption::new(
                "allow-insecure-http",
                "Allow plaintext HTTP instead of default self-signed HTTPS (default false)",
            ),
            PathOption::new("tls", "Static PEM certificate and private key paths"),
            PathOption::new("acme", "ACME / Let's Encrypt automatic TLS certificates"),
        ],
        ["service", "api", "allow-insecure-http"] => vec![
            PathOption::new("true", "Permit plaintext HTTP when ACME/static TLS are unset"),
            PathOption::new("false", "Require HTTPS (default; auto-generates self-signed cert)"),
        ],
        ["service", "api", "tls"] => vec![
            PathOption::new("cert", "Path to PEM certificate chain file"),
            PathOption::new("key", "Path to PEM private key file (PKCS#8)"),
        ],
        ["service", "api", "acme"] => vec![
            PathOption::new("enable", "Enable ACME automatic TLS provisioning"),
            PathOption::new("domain", "Certificate SAN domain name (FQDN or *.domain for dns-01)"),
            PathOption::new("email", "Contact email for ACME account registration"),
            PathOption::new("directory-url", "Custom ACMEv2 directory URL"),
            PathOption::new("staging", "Use Let's Encrypt staging directory"),
            PathOption::new("challenge", "Validation method (http-01 | dns-01 | tls-alpn-01)"),
            PathOption::new("http-port", "HTTP-01 challenge listener port (default 80)"),
            PathOption::new("tls-alpn-port", "TLS-ALPN-01 challenge listener port (default 443)"),
            PathOption::new("dns", "DNS-01 provider settings (Cloudflare, DuckDNS, Webhook)"),
            PathOption::new("state-dir", "Directory for ACME account & cert PEM files"),
        ],
        ["service", "api", "acme", "enable" | "staging"] => vec![
            PathOption::new("true", "Enable"),
            PathOption::new("false", "Disable"),
        ],
        ["service", "api", "acme", "challenge"] => vec![
            PathOption::new("http-01", "HTTP-01 on TCP/80 (default)"),
            PathOption::new("dns-01", "DNS-01 TXT record via provider API (supports wildcards, no inbound ports)"),
            PathOption::new("tls-alpn-01", "TLS-ALPN-01 (RFC 8737) on TCP/443 (no port 80 needed)"),
        ],
        ["service", "api", "acme", "dns"] => vec![
            PathOption::new("provider", "DNS provider (cloudflare | duckdns | webhook)"),
            PathOption::new("api-token", "Provider API token (redacted in show configuration)"),
            PathOption::new("zone-id", "Optional Cloudflare Zone ID (skips zone lookup)"),
            PathOption::new("webhook-url", "Webhook URL for generic DNS-01 provider"),
            PathOption::new("propagation-delay", "Seconds to wait for DNS TXT propagation (default 20)"),
        ],
        ["service", "api", "acme", "dns", "provider"] => vec![
            PathOption::new("cloudflare", "Cloudflare DNS API (requires Zone:Read + DNS:Edit)"),
            PathOption::new("duckdns", "DuckDNS TXT API"),
            PathOption::new("webhook", "Generic HTTP(S) webhook (POST present/cleanup JSON)"),
        ],
        ["service", "mdns"] => vec![PathOption::new("repeater", "mDNS multicast repeater")],
        ["service", "mdns", "repeater"] => vec![
            PathOption::new("interface", "Interface or VLAN to bridge mDNS traffic"),
            PathOption::new("disable", "Disable mDNS repeater"),
        ],
        ["service", "ssdp-relay"] => vec![
            PathOption::new("interface", "Interface or VLAN to bridge SSDP traffic"),
            PathOption::new("disable", "Disable SSDP relay"),
        ],
        ["service", "snmp"] => vec![
            PathOption::new("community", "SNMPv2c community string"),
            PathOption::new("v3", "SNMPv3 USM user credentials"),
            PathOption::new("listen-address", "Local IP to bind UDP/161"),
            PathOption::new("port", "UDP listen port (default 161)"),
            PathOption::new("contact", "sysContact.0 value"),
            PathOption::new("location", "sysLocation.0 value"),
            PathOption::new("description", "sysDescr.0 override"),
        ],
        ["service", "snmp", "community"] => config
            .service
            .snmp
            .community
            .keys()
            .map(|k| PathOption::new(k, "Configured SNMPv2c community"))
            .collect(),
        ["service", "snmp", "community", _] => vec![
            PathOption::new("authorization", "Access mode (ro)"),
            PathOption::new("network", "Allowed client CIDR subnet"),
        ],
        ["service", "snmp", "v3"] => vec![PathOption::new("user", "SNMPv3 USM user")],
        ["service", "snmp", "v3", "user"] => config
            .service
            .snmp
            .v3
            .user
            .keys()
            .map(|k| PathOption::new(k, "Configured SNMPv3 user"))
            .collect(),
        ["service", "snmp", "v3", "user", _] => vec![
            PathOption::new("auth", "Authentication algorithm and key"),
            PathOption::new("privacy", "Encryption algorithm and key"),
            PathOption::new("mode", "Access mode (ro)"),
        ],
        ["service", "snmp", "v3", "user", _, "auth"] => vec![
            PathOption::new("type", "sha256 | sha1"),
            PathOption::new("plaintext-key", "Auth passphrase (min 8 chars)"),
        ],
        ["service", "snmp", "v3", "user", _, "privacy"] => vec![
            PathOption::new("type", "aes128 | none"),
            PathOption::new("plaintext-key", "Privacy passphrase (min 8 chars)"),
        ],
        ["service", "metrics"] => vec![
            PathOption::new("enable", "Enable Prometheus /metrics HTTP server"),
            PathOption::new("listen-address", "Local IP to bind (default 0.0.0.0)"),
            PathOption::new("port", "TCP listen port (default 9100)"),
        ],
        ["service", "vrrp"] => vec![PathOption::new("group", "VRRP virtual router group")],
        ["service", "vrrp", "group"] => config
            .service
            .vrrp
            .group
            .keys()
            .map(|k| PathOption::new(k, "Configured VRRP group"))
            .collect(),
        ["service", "vrrp", "group", _] => vec![
            PathOption::new("description", "Group description"),
            PathOption::new("interface", "Interface to run VRRP on (e.g. eth1, br0)"),
            PathOption::new("vrid", "Virtual Router ID (1-255)"),
            PathOption::new("priority", "Router priority (1-255, default 100)"),
            PathOption::new("advertise-interval", "Advertisement interval in seconds (default 1)"),
            PathOption::new("preempt", "Allow higher-priority router to preempt (true | false)"),
            PathOption::new("virtual-address", "Virtual IP CIDR (e.g. 10.10.1.1/24)"),
            PathOption::new("disable", "Disable this VRRP group"),
        ],
        ["service", "conntrack-sync"] => vec![
            PathOption::new("enable", "Enable stateful conntrack synchronization"),
            PathOption::new("interface", "Interface to send/receive conntrack sync"),
            PathOption::new("peer-address", "Unicast peer IP (omit for multicast 225.0.0.50)"),
            PathOption::new("port", "UDP sync port (default 3780)"),
            PathOption::new("sync-interval", "Sync interval in seconds (default 1)"),
            PathOption::new("secret", "Shared secret authenticating/encrypting the sync stream (>= 16 chars)"),
            PathOption::new("encryption", "ChaCha20-Poly1305 v3 wire encryption (enable | disable, default enable)"),
            PathOption::new("disable", "Disable conntrack synchronization"),
        ],
        ["service", "conntrack-sync", "encryption"] => vec![
            PathOption::new("enable", "Encrypt sync batches with ChaCha20-Poly1305 (default)"),
            PathOption::new("disable", "Use v2 HMAC-SHA256 authentication only"),
        ],
        ["service", "qos"] => vec![PathOption::new("interface", "Interface to shape")],
        ["service", "qos", "interface"] => config
            .interfaces
            .ethernet
            .keys()
            .map(|k| PathOption::new(k, "Configured ethernet interface"))
            .collect(),
        ["service", "qos", "interface", _] => vec![
            PathOption::new("download", "Ingress CAKE/HTB bandwidth limit in Mbps"),
            PathOption::new("upload", "Egress CAKE/HTB bandwidth limit in Mbps"),
            PathOption::new("overhead", "Link framing overhead in bytes (e.g. 18 or 44)"),
            PathOption::new("ack-filter", "enable | disable CAKE TCP ACK filtering"),
            PathOption::new("host", "Per-host HTB + FQ-CoDel rate limit by IP/CIDR"),
        ],
        ["service", "qos", "interface", ifname, "host"] => config
            .service
            .qos
            .get(*ifname)
            .map(|q| {
                q.host
                    .keys()
                    .map(|h| PathOption::new(h, "Configured QoS host IP/CIDR"))
                    .collect()
            })
            .unwrap_or_default(),
        ["service", "qos", "interface", _, "host", _] => vec![
            PathOption::new("description", "Host description"),
            PathOption::new("download", "Guaranteed download rate in Mbps"),
            PathOption::new("upload", "Guaranteed upload rate in Mbps"),
            PathOption::new("ceil-download", "Maximum burst download ceiling in Mbps"),
            PathOption::new("ceil-upload", "Maximum burst upload ceiling in Mbps"),
        ],
        ["service", "qos", "interface", _, "download" | "upload"] => {
            vec![PathOption::new("<mbps>", "Bandwidth limit in Mbps (e.g. 300)")]
        }
        ["service", "qos", "interface", _, "overhead"] => {
            vec![PathOption::new("<bytes>", "Framing overhead bytes (e.g. 18 or 44)")]
        }
        ["service", "qos", "interface", _, "ack-filter"] => vec![
            PathOption::new("enable", "Enable TCP ACK filtering"),
            PathOption::new("disable", "Disable TCP ACK filtering"),
        ],
        ["service", "netflow"] => vec![
            PathOption::new("collector", "Collector <ip:port> (e.g. 10.10.1.50:2055)"),
            PathOption::new("version", "Flow protocol version (v5 | ipfix)"),
            PathOption::new("interval", "Export interval in seconds (default 30)"),
            PathOption::new("engine-id", "Observation domain / engine ID (default 1)"),
        ],
        ["service", "netflow", "version"] => vec![
            PathOption::new("ipfix", "IPFIX v10 (RFC 7011, default)"),
            PathOption::new("v5", "NetFlow v5"),
        ],
        ["service", "ddns"] => config
            .service
            .ddns
            .keys()
            .map(|k| PathOption::new(k, "Configured DDNS profile"))
            .collect(),
        ["service", "ddns", _] => vec![
            PathOption::new("provider", "cloudflare | duckdns | generic"),
            PathOption::new("hostname", "FQDN or DuckDNS subdomain"),
            PathOption::new("token", "API token or DuckDNS token"),
            PathOption::new("zone", "Cloudflare zone ID or domain"),
            PathOption::new("url", "Generic HTTPS update URL ({ip}, {hostname})"),
            PathOption::new("interface", "Optional WAN interface"),
            PathOption::new("interval", "Check interval in seconds (default 300)"),
        ],
        ["service", "ddns", _, "provider"] => vec![
            PathOption::new("cloudflare", "Cloudflare DNS API v4"),
            PathOption::new("duckdns", "DuckDNS HTTPS update"),
            PathOption::new("generic", "Generic HTTPS update URL"),
        ],
        ["service", "netwatch"] => vec![PathOption::new("host", "Monitored host IP or hostname")],
        ["service", "netwatch", "host"] => config
            .service
            .netwatch
            .host
            .keys()
            .map(|h| PathOption::new(h, "Monitored netwatch target"))
            .collect(),
        ["service", "netwatch", "host", _] => vec![
            PathOption::new("mode", "Probe mode (icmp | tcp)"),
            PathOption::new("port", "TCP port (when mode is tcp)"),
            PathOption::new("interval", "Probe interval in seconds (default 10)"),
            PathOption::new("timeout", "Probe timeout in seconds (default 2)"),
            PathOption::new("description", "Host description"),
        ],
        ["service", "netwatch", "host", _, "mode"] => vec![
            PathOption::new("icmp", "ICMP echo probe"),
            PathOption::new("tcp", "TCP connect probe"),
        ],
        ["service", "dhcp-server"] => vec![
            PathOption::new("network", "Served subnet CIDR"),
            PathOption::new("vrrp-group", "Only serve DHCP when this VRRP group is Master"),
            PathOption::new("sync-peer", "Peer router IP for live DHCP lease synchronization"),
            PathOption::new("sync-port", "UDP port for DHCP lease sync (default 6470)"),
        ],
        ["service", "dhcp-server", "vrrp-group"]
        | ["service", "dhcp-server", "network", _, "vrrp-group"] => config
            .service
            .vrrp
            .group
            .keys()
            .map(|k| PathOption::new(k, "Configured VRRP group"))
            .collect(),
        ["service", "dhcp-server", "network"] => config
            .service
            .dhcp_server
            .network
            .keys()
            .map(|k| PathOption::new(k, "Configured DHCP subnet"))
            .collect(),
        ["service", "dhcp-server", "network", _] => vec![
            PathOption::new("range", "Dynamic lease pool start/stop"),
            PathOption::new("default-router", "Gateway IP handed to clients"),
            PathOption::new("lease", "Lease duration in seconds (default 3600)"),
            PathOption::new("domain-name", "Domain name (DHCP option 15)"),
            PathOption::new("vrrp-group", "Only serve this subnet when VRRP group is Master"),
            PathOption::new("dns-server", "DNS server IP handed to clients"),
            PathOption::new("ntp-server", "NTP server IP (DHCP option 42)"),
            PathOption::new("option", "Custom DHCP option by code (1-254)"),
            PathOption::new("static-mapping", "Static MAC-to-IP reservation"),
        ],
        ["service", "dhcp-server", "network", _, "range"] => vec![
            PathOption::new("start", "First IP in dynamic pool"),
            PathOption::new("stop", "Last IP in dynamic pool"),
        ],
        ["service", "dhcp-server", "network", _, "range", "start" | "stop"] => {
            vec![PathOption::new("<ip>", "IPv4 address within subnet")]
        }
        ["service", "dhcp-server", "network", _, "default-router" | "dns-server" | "ntp-server"] => {
            vec![PathOption::new("<ip>", "IPv4 address")]
        }
        ["service", "dhcp-server", "network", _, "lease"] => {
            vec![PathOption::new("<seconds>", "Lease duration in seconds (default 3600)")]
        }
        ["service", "dhcp-server", "network", _, "domain-name"] => {
            vec![PathOption::new("<domain>", "DNS domain name (Option 15)")]
        }
        ["service", "dhcp-server", "network", cidr, "static-mapping"] => config
            .service
            .dhcp_server
            .network
            .get(*cidr)
            .map(|n| {
                n.static_mapping
                    .keys()
                    .map(|k| PathOption::new(k, "Configured static mapping"))
                    .collect()
            })
            .unwrap_or_default(),
        ["service", "dhcp-server", "network", _, "static-mapping", _] => vec![
            PathOption::new("mac", "Client MAC address"),
            PathOption::new("ip", "Reserved IPv4 address"),
        ],
        ["service", "dns-forwarder"] => vec![
            PathOption::new("listen-interface", "Interface whose assigned IPs bind DNS listener"),
            PathOption::new("listen-address", "Local IP to bind DNS listener"),
            PathOption::new("upstream", "Upstream DNS resolver IP"),
            PathOption::new(
                "register-dhcp-leases",
                "Auto-register active DHCP client hostnames in local DNS (true | false)",
            ),
            PathOption::new("block-domain", "Manually sinkhole a domain (RPZ/0.0.0.0)"),
            PathOption::new("blocklist", "Remote hosts/Adblock/RPZ blocklist URL"),
            PathOption::new("blocklist-refresh", "Refresh interval in hours (default 24)"),
        ],
        ["service", "dns-forwarder", "listen-interface"] => {
            vec![PathOption::new("<ifname>", "Interface name (e.g. eth1, eth1.10, br0)")]
        }
        ["service", "dns-forwarder", "listen-interface" | "listen-address" | "upstream", _] => {
            vec![PathOption::new("note", "Optional label / vendor note")]
        }
        ["service", "dns-forwarder", "listen-address"] => {
            vec![PathOption::new("<ip>", "Local IPv4 address to listen on")]
        }
        ["service", "dns-forwarder", "upstream"] => {
            vec![PathOption::new("<ip>", "Upstream DNS resolver IPv4 (e.g. 1.1.1.1)")]
        }
        ["service", "dns-forwarder", "register-dhcp-leases"] => vec![
            PathOption::new("true", "Register DHCP hostnames in DNS"),
            PathOption::new("false", "Do not register DHCP hostnames"),
        ],
        ["vpn"] => vec![PathOption::new("ipsec", "IPsec IKEv1/IKEv2 site-to-site VPN")],
        ["vpn", "ipsec"] => vec![
            PathOption::new("ike-group", "IKE Phase 1 (ISAKMP/IKEv2) profile"),
            PathOption::new("esp-group", "ESP Phase 2 (IPsec) profile"),
            PathOption::new("site-to-site", "Site-to-site IPsec peer configuration"),
        ],
        ["vpn", "ipsec", "ike-group"] => config
            .vpn
            .ipsec
            .ike_group
            .keys()
            .map(|k| PathOption::new(k, "Configured IKE group"))
            .collect(),
        ["vpn", "ipsec", "ike-group", _] => vec![
            PathOption::new("lifetime", "IKE SA lifetime in seconds (default 28800)"),
            PathOption::new("key-exchange", "IKE version (ikev2 | ikev1)"),
            PathOption::new("proposal", "IKE proposal number (1..65535)"),
        ],
        ["vpn", "ipsec", "ike-group", _, "key-exchange"] => vec![
            PathOption::new("ikev2", "Use IKEv2 (RFC 7296)"),
            PathOption::new("ikev1", "Use IKEv1 Main/Quick mode (RFC 2409)"),
        ],
        ["vpn", "ipsec", "ike-group", g, "proposal"] => config
            .vpn
            .ipsec
            .ike_group
            .get(*g)
            .map(|grp| {
                grp.proposal
                    .keys()
                    .map(|id| PathOption::new(id.to_string(), "IKE proposal ID"))
                    .collect()
            })
            .unwrap_or_default(),
        ["vpn", "ipsec", "ike-group", _, "proposal", _] => vec![
            PathOption::new("encryption", "Cipher (aes256 | aes128 | aes256gcm16)"),
            PathOption::new("hash", "Integrity/PRF hash (sha256 | sha512 | sha1)"),
            PathOption::new("dh-group", "Diffie-Hellman group (19 | 20 | 31)"),
        ],
        ["vpn", "ipsec", "esp-group"] => config
            .vpn
            .ipsec
            .esp_group
            .keys()
            .map(|k| PathOption::new(k, "Configured ESP group"))
            .collect(),
        ["vpn", "ipsec", "esp-group", _] => vec![
            PathOption::new("lifetime", "ESP SA lifetime in seconds (default 3600)"),
            PathOption::new(
                "pfs",
                "Perfect Forward Secrecy (dh-group19 | dh-group20 | dh-group31 | enable | disable)",
            ),
            PathOption::new("proposal", "ESP proposal number (1..65535)"),
        ],
        ["vpn", "ipsec", "esp-group", g, "proposal"] => config
            .vpn
            .ipsec
            .esp_group
            .get(*g)
            .map(|grp| {
                grp.proposal
                    .keys()
                    .map(|id| PathOption::new(id.to_string(), "ESP proposal ID"))
                    .collect()
            })
            .unwrap_or_default(),
        ["vpn", "ipsec", "esp-group", _, "proposal", _] => vec![
            PathOption::new("encryption", "Cipher (aes256 | aes128 | aes256gcm16)"),
            PathOption::new("hash", "Integrity hash (sha256 | sha512 | sha1)"),
        ],
        ["vpn", "ipsec", "site-to-site"] => {
            vec![PathOption::new("peer", "Remote IPsec peer IP or hostname")]
        }
        ["vpn", "ipsec", "site-to-site", "peer"] => config
            .vpn
            .ipsec
            .site_to_site
            .peer
            .keys()
            .map(|k| PathOption::new(k, "Configured IPsec peer"))
            .collect(),
        ["vpn", "ipsec", "site-to-site", "peer", _] => vec![
            PathOption::new("description", "Peer description"),
            PathOption::new("disable", "Administratively disable this peer"),
            PathOption::new("local-address", "Local WAN IP address for IKE/ESP"),
            PathOption::new("connection-type", "initiate | respond"),
            PathOption::new("ike-group", "IKE group profile name"),
            PathOption::new("default-esp-group", "Default ESP group profile name"),
            PathOption::new("vti", "Route-based VTI interface binding"),
            PathOption::new("authentication", "Peer authentication settings"),
            PathOption::new("tunnel", "Traffic-selector tunnel ID"),
        ],
        ["vpn", "ipsec", "site-to-site", "peer", _, "vti"] => vec![
            PathOption::new("bind", "Bind this peer to a VTI tunnel interface"),
        ],
        ["vpn", "ipsec", "site-to-site", "peer", _, "vti", "bind"] => config
            .interfaces
            .tunnel
            .iter()
            .filter(|(_, t)| t.encapsulation == crate::schema::TunnelEncap::Vti)
            .map(|(k, _)| PathOption::new(k, "VTI tunnel interface"))
            .collect(),
        ["vpn", "ipsec", "site-to-site", "peer", _, "connection-type"] => vec![
            PathOption::new("initiate", "Actively initiate IKE SA"),
            PathOption::new("respond", "Wait passively for remote peer to initiate"),
        ],
        ["vpn", "ipsec", "site-to-site", "peer", _, "ike-group"] => config
            .vpn
            .ipsec
            .ike_group
            .keys()
            .map(|k| PathOption::new(k, "IKE group"))
            .collect(),
        ["vpn", "ipsec", "site-to-site", "peer", _, "default-esp-group"] => config
            .vpn
            .ipsec
            .esp_group
            .keys()
            .map(|k| PathOption::new(k, "ESP group"))
            .collect(),
        ["vpn", "ipsec", "site-to-site", "peer", _, "authentication"] => vec![
            PathOption::new("mode", "Authentication mode (pre-shared-secret)"),
            PathOption::new("pre-shared-secret", "Pre-shared key string"),
            PathOption::new("id", "Local IKE identity"),
            PathOption::new("remote-id", "Remote IKE identity"),
        ],
        ["vpn", "ipsec", "site-to-site", "peer", p, "tunnel"] => config
            .vpn
            .ipsec
            .site_to_site
            .peer
            .get(*p)
            .map(|peer| {
                peer.tunnel
                    .keys()
                    .map(|id| PathOption::new(id.to_string(), "Tunnel ID"))
                    .collect()
            })
            .unwrap_or_default(),
        // `esp-group` is deliberately absent: every tunnel of a peer rides one CHILD_SA and
        // therefore one ESP cipher suite, so `Config::validate` refuses the override. Offering
        // it in completion would walk the operator into a commit that cannot succeed.
        ["vpn", "ipsec", "site-to-site", "peer", _, "tunnel", _] => vec![
            PathOption::new("local", "Local protected subnet"),
            PathOption::new("remote", "Remote protected subnet"),
            PathOption::new("disable", "Disable this tunnel"),
        ],
        ["vpn", "ipsec", "site-to-site", "peer", _, "tunnel", _, "local" | "remote"] => {
            vec![PathOption::new("prefix", "CIDR prefix (e.g. 10.10.1.0/24)")]
        }
        _ => Vec::new(),
    }
}

/// Suggest valid next path token names for tab-completion given `prefix` tokens.
pub fn complete_path(config: &Config, prefix: &[String]) -> Vec<String> {
    complete_path_options(config, prefix)
        .into_iter()
        .map(|opt| opt.name)
        .collect()
}

#[cfg(test)]
mod tunnel_tests {
    use super::*;
    use crate::render::{render_commands, render_curly};

    #[test]
    fn tunnel_set_validate_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["interfaces", "tunnel", "tun0", "encapsulation", "gre"],
            &["interfaces", "tunnel", "tun0", "local-ip", "203.0.113.1"],
            &["interfaces", "tunnel", "tun0", "remote-ip", "198.51.100.1"],
            &["interfaces", "tunnel", "tun0", "address", "10.255.0.1/30"],
            &["interfaces", "tunnel", "tun0", "key", "100"],
            &["interfaces", "tunnel", "tun0", "ttl", "64"],
            &["interfaces", "tunnel", "tun0", "mtu", "1476"],
            &["interfaces", "tunnel", "tun0", "description", "HQ GRE"],
            &["interfaces", "tunnel", "vxlan0", "encapsulation", "vxlan"],
            &["interfaces", "tunnel", "vxlan0", "vni", "1000"],
            &["interfaces", "tunnel", "vxlan0", "port", "4789"],
            &["interfaces", "tunnel", "vti0", "encapsulation", "vti"],
            &["interfaces", "tunnel", "vti0", "disable"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("tunnel tun0 {"));
        assert!(curly.contains("encapsulation gre"));
        assert!(curly.contains("vni 1000"));
        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set interfaces tunnel tun0 key 100"));
        assert!(cmds.contains("set interfaces tunnel vti0 disable"));

        let opts = complete_path(&cfg, &["interfaces".into(), "tunnel".into(), "tun0".into(), "encapsulation".into()]);
        assert_eq!(opts, vec!["gre", "vti", "vxlan"]);

        apply_delete(&mut cfg, &["interfaces".into(), "tunnel".into(), "vti0".into()]).unwrap();
        assert!(!cfg.interfaces.tunnel.contains_key("vti0"));
    }

    #[test]
    fn acme_set_validate_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["service", "api", "enable", "true"],
            &["service", "api", "acme", "enable", "true"],
            &["service", "api", "acme", "domain", "gw.example.com"],
            &["service", "api", "acme", "email", "noc@example.com"],
            &["service", "api", "acme", "staging", "true"],
            &["service", "api", "acme", "http-port", "8088"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("acme {"));
        assert!(curly.contains("domain gw.example.com"));
        assert!(curly.contains("staging true"));
        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set service api acme http-port 8088"));

        apply_delete(&mut cfg, &["service".into(), "api".into(), "acme".into()]).unwrap();
        assert!(!cfg.service.api.acme.enable);
        assert!(cfg.service.api.acme.domain.is_empty());
    }

    #[test]
    fn ospfv3_and_mpbgp_v6_set_validate_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["routing", "ospfv3", "router-id", "1.1.1.1"],
            &["routing", "ospfv3", "area", "0.0.0.0", "interface", "eth0"],
            &["routing", "ospfv3", "passive-interface", "eth1"],
            &["routing", "ospfv3", "default-information", "originate"],
            &["routing", "bgp", "65001", "ipv6-network", "2001:db8:1::/48"],
            &["routing", "bgp", "65001", "neighbor", "2001:db8::2", "remote-as", "65002"],
            &["routing", "bgp", "65001", "neighbor", "2001:db8::2", "ipv6-unicast", "true"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("ospfv3 {"));
        assert!(curly.contains("ipv6-network 2001:db8:1::/48"));
        assert!(curly.contains("ipv6-unicast"));
        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set routing ospfv3 area 0.0.0.0 interface eth0"));

        apply_delete(&mut cfg, &["routing".into(), "ospfv3".into()]).unwrap();
        assert!(cfg.routing.ospfv3.area.is_empty());
    }

    #[test]
    fn multicast_set_validate_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["routing", "igmp-proxy", "enable", "true"],
            &["routing", "igmp-proxy", "interface", "eth0", "role", "upstream"],
            &["routing", "igmp-proxy", "interface", "eth1.10", "role", "downstream"],
            &["routing", "igmp-proxy", "interface", "eth1.10", "threshold", "1"],
            &["routing", "pim", "enable", "true"],
            &["routing", "pim", "interface", "eth0"],
            &["routing", "pim", "rp", "10.0.0.1", "group", "239.0.0.0/8"],
            &["routing", "pim", "spt-threshold", "100"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("igmp-proxy {"));
        assert!(curly.contains("pim {"));
        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set routing igmp-proxy interface eth0 role upstream"));
        assert!(cmds.contains("set routing pim rp 10.0.0.1 group 239.0.0.0/8"));

        apply_delete(&mut cfg, &["routing".into(), "pim".into()]).unwrap();
        assert!(!cfg.routing.pim.enable);
    }

    #[test]
    fn ripng_mld_proxy_and_pim_bsr_set_validate_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["routing", "ripng", "network", "2001:db8:1::/64"],
            &["routing", "ripng", "interface", "eth0"],
            &["routing", "ripng", "passive-interface", "eth1"],
            &["routing", "ripng", "default-information", "originate"],
            &["routing", "ripng", "timers", "update", "20"],
            &["routing", "ripng", "timers", "timeout", "120"],
            &["routing", "mld-proxy", "enable", "true"],
            &["routing", "mld-proxy", "interface", "eth0", "role", "upstream"],
            &["routing", "mld-proxy", "interface", "eth0", "alt-subnet", "2001:db8::/32"],
            &["routing", "mld-proxy", "interface", "eth1", "role", "downstream"],
            &["routing", "mld-proxy", "interface", "eth1", "threshold", "2"],
            &["routing", "pim", "enable", "true"],
            &["routing", "pim", "bsr", "enable", "true"],
            &["routing", "pim", "bsr", "candidate-bsr", "true"],
            &["routing", "pim", "bsr", "bsr-address", "10.0.0.1"],
            &["routing", "pim", "bsr", "bsr-priority", "128"],
            &["routing", "pim", "bsr", "hash-mask-len", "30"],
            &["routing", "pim", "bsr", "candidate-rp", "true"],
            &["routing", "pim", "bsr", "rp-address", "10.0.0.1"],
            &["routing", "pim", "bsr", "rp-priority", "100"],
            &["routing", "pim", "bsr", "rp-holdtime", "180"],
            &["routing", "pim", "bsr", "rp-group", "239.0.0.0/8"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("ripng {"));
        assert!(curly.contains("mld-proxy {"));
        assert!(curly.contains("bsr {"));
        assert!(curly.contains("bsr-priority 128"));
        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set routing ripng network 2001:db8:1::/64"));
        assert!(cmds.contains("set routing mld-proxy interface eth0 role upstream"));
        assert!(cmds.contains("set routing pim bsr rp-group 239.0.0.0/8"));

        // Invalid IPv4 CIDR on ripng network must fail validation.
        let mut bad = cfg.clone();
        bad.routing.ripng.network.push("10.0.0.0/24".into());
        assert!(bad.validate().is_err());

        apply_delete(&mut cfg, &["routing".into(), "ripng".into()]).unwrap();
        assert!(cfg.routing.ripng.network.is_empty());
        apply_delete(&mut cfg, &["routing".into(), "mld-proxy".into()]).unwrap();
        assert!(!cfg.routing.mld_proxy.enable);
        apply_delete(&mut cfg, &["routing".into(), "pim".into(), "bsr".into()]).unwrap();
        assert!(!cfg.routing.pim.bsr.enable);
    }

    #[test]
    fn babel_and_isis_set_validate_redact_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["routing", "babel", "enable", "true"],
            &["routing", "babel", "router-id", "10.0.0.1"],
            &["routing", "babel", "redistribute-connected", "true"],
            &["routing", "babel", "redistribute-static", "true"],
            &["routing", "babel", "hmac-key", "babel-secret-key-99"],
            &["routing", "babel", "hmac-key-id", "k1"],
            &["routing", "babel", "ipv4-via-ipv6", "true"],
            &["routing", "babel", "interface", "eth1", "wired", "true"],
            &["routing", "babel", "interface", "eth1", "hello-interval-ms", "2000"],
            &["routing", "babel", "interface", "eth1", "update-interval-ms", "8000"],
            &["routing", "babel", "interface", "eth1", "rxcost", "96"],
            &["routing", "babel", "interface", "eth1", "split-horizon", "true"],
            &["routing", "isis", "enable", "true"],
            &["routing", "isis", "net", "49.0001.1921.6800.1001.00"],
            &["routing", "isis", "level", "level-2"],
            &["routing", "isis", "metric-style", "wide"],
            &["routing", "isis", "multi-topology", "true"],
            &["routing", "isis", "password", "isis-area-secret"],
            &["routing", "isis", "interface", "eth1", "metric", "20"],
            &["routing", "isis", "interface", "eth1", "priority", "100"],
            &["routing", "isis", "interface", "eth1", "hello-interval", "5"],
            &["routing", "isis", "interface", "eth1", "hello-multiplier", "4"],
            &["routing", "isis", "interface", "eth1", "point-to-point", "true"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("babel {"));
        assert!(curly.contains("isis {"));
        assert!(curly.contains("hmac-key \"********\""));
        assert!(curly.contains("password \"********\""));
        assert!(!curly.contains("babel-secret-key-99"));
        assert!(!curly.contains("isis-area-secret"));

        let red = cfg.redacted();
        assert_eq!(red.routing.babel.hmac_key.as_deref(), Some(crate::schema::REDACTED));
        assert_eq!(red.routing.isis.password.as_deref(), Some(crate::schema::REDACTED));

        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set routing babel hmac-key babel-secret-key-99"));
        assert!(cmds.contains("set routing isis net 49.0001.1921.6800.1001.00"));
        assert!(cmds.contains("set routing isis password isis-area-secret"));

        // IS-IS enabled without NET must fail validation.
        let mut bad = cfg.clone();
        bad.routing.isis.net = None;
        assert!(bad.validate().is_err());

        apply_delete(&mut cfg, &["routing".into(), "babel".into()]).unwrap();
        assert!(!cfg.routing.babel.enable);
        apply_delete(&mut cfg, &["routing".into(), "isis".into()]).unwrap();
        assert!(!cfg.routing.isis.enable);
    }

    #[test]
    fn rpki_evpn_and_nhrp_set_validate_redact_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["routing", "rpki", "enable", "true"],
            &["routing", "rpki", "poll-interval", "120"],
            &["routing", "rpki", "cache", "stayrtr", "host", "10.0.0.50"],
            &["routing", "rpki", "cache", "stayrtr", "port", "8282"],
            &["routing", "rpki", "cache", "stayrtr", "preference", "1"],
            &["routing", "route-map", "ISP_IN", "rule", "10", "action", "deny"],
            &["routing", "route-map", "ISP_IN", "rule", "10", "match", "rpki", "invalid"],
            &["routing", "bgp", "65001", "router-id", "192.0.2.10"],
            &["routing", "bgp", "65001", "neighbor", "192.0.2.20", "remote-as", "65001"],
            &["routing", "bgp", "65001", "neighbor", "192.0.2.20", "evpn", "true"],
            &["routing", "bgp", "65001", "evpn", "enable", "true"],
            &["routing", "bgp", "65001", "evpn", "advertise-all-vni", "true"],
            &["routing", "bgp", "65001", "evpn", "vni", "10010", "vxlan-interface", "vxlan10010"],
            &["routing", "bgp", "65001", "evpn", "vni", "10010", "rd", "65001:10010"],
            &["routing", "bgp", "65001", "evpn", "vni", "10010", "import-rt", "65001:10010"],
            &["routing", "bgp", "65001", "evpn", "vni", "10010", "export-rt", "65001:10010"],
            &["routing", "bgp", "65001", "evpn", "vni", "10010", "vtep-ip", "192.0.2.10"],
            &["routing", "nhrp", "enable", "true"],
            &["routing", "nhrp", "interface", "gre0", "network-id", "10"],
            &["routing", "nhrp", "interface", "gre0", "holdtime", "600"],
            &["routing", "nhrp", "interface", "gre0", "nhs", "10.255.0.1"],
            &["routing", "nhrp", "interface", "gre0", "map", "10.255.0.1", "198.51.100.1"],
            &["routing", "nhrp", "interface", "gre0", "authentication", "dmvpn-secret-42"],
            &["routing", "nhrp", "interface", "gre0", "redirect", "true"],
            &["routing", "nhrp", "interface", "gre0", "shortcut", "true"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("rpki {"));
        assert!(curly.contains("match rpki invalid"));
        assert!(curly.contains("evpn {"));
        assert!(curly.contains("nhrp {"));
        assert!(curly.contains("authentication \"********\""));
        assert!(!curly.contains("dmvpn-secret-42"));

        let red = cfg.redacted();
        assert_eq!(
            red.routing.nhrp.interface["gre0"].authentication.as_deref(),
            Some(crate::schema::REDACTED)
        );

        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set routing rpki cache stayrtr host 10.0.0.50"));
        assert!(cmds.contains("set routing bgp 65001 evpn vni 10010 vtep-ip 192.0.2.10"));
        assert!(cmds.contains("set routing nhrp interface gre0 authentication dmvpn-secret-42"));

        apply_delete(&mut cfg, &["routing".into(), "rpki".into()]).unwrap();
        assert!(!cfg.routing.rpki.enable);
        apply_delete(&mut cfg, &["routing".into(), "nhrp".into()]).unwrap();
        assert!(!cfg.routing.nhrp.enable);
    }

    #[test]
    fn mpls_rsvp_te_and_segment_routing_set_validate_render_and_delete() {
        let mut cfg = Config::default();
        let sets: &[&[&str]] = &[
            &["routing", "mpls", "enable", "true"],
            &["routing", "mpls", "platform-labels", "100000"],
            &["routing", "mpls", "interface", "eth0"],
            &["routing", "mpls", "ldp", "enable", "true"],
            &["routing", "mpls", "ldp", "router-id", "10.255.0.1"],
            &["routing", "mpls", "ldp", "transport-address", "10.255.0.1"],
            &["routing", "mpls", "ldp", "hello-holdtime", "15"],
            &["routing", "mpls", "ldp", "keepalive-holdtime", "180"],
            &["routing", "mpls", "static-lsp", "core1", "in-label", "100"],
            &["routing", "mpls", "static-lsp", "core1", "out-label", "200"],
            &["routing", "mpls", "static-lsp", "core1", "next-hop", "10.0.0.2"],
            &["routing", "mpls", "static-lsp", "core1", "interface", "eth0"],
            &["routing", "mpls", "static-lsp", "ing1", "prefix", "10.20.0.0/24"],
            &["routing", "mpls", "static-lsp", "ing1", "out-label", "300"],
            &["routing", "mpls", "static-lsp", "ing1", "next-hop", "10.0.0.2"],
            &["routing", "rsvp-te", "enable", "true"],
            &["routing", "rsvp-te", "router-id", "10.255.0.1"],
            &["routing", "rsvp-te", "interface", "eth0"],
            &["routing", "rsvp-te", "refresh-interval", "30"],
            &["routing", "rsvp-te", "tunnel", "te1", "destination", "10.255.0.2"],
            &["routing", "rsvp-te", "tunnel", "te1", "source", "10.255.0.1"],
            &["routing", "rsvp-te", "tunnel", "te1", "tunnel-id", "10"],
            &["routing", "rsvp-te", "tunnel", "te1", "bandwidth-kbps", "100000"],
            &["routing", "rsvp-te", "tunnel", "te1", "setup-priority", "5"],
            &["routing", "rsvp-te", "tunnel", "te1", "hold-priority", "4"],
            &["routing", "rsvp-te", "tunnel", "te1", "explicit-path", "10.0.0.2"],
            &["routing", "rsvp-te", "tunnel", "te1", "record-route", "true"],
            &["routing", "segment-routing", "enable", "true"],
            &["routing", "segment-routing", "srgb-start", "16000"],
            &["routing", "segment-routing", "srgb-range", "8000"],
            &["routing", "segment-routing", "prefix-sid", "10.255.0.1/32", "101"],
            &["routing", "segment-routing", "srv6", "enable", "true"],
            &["routing", "segment-routing", "srv6", "locator", "fc00:0:1::/48"],
            &["routing", "segment-routing", "srv6", "local-sid", "fc00:0:1::100", "action", "end-dx4"],
            &["routing", "segment-routing", "srv6", "local-sid", "fc00:0:1::100", "next-hop", "10.0.0.2"],
            &["routing", "segment-routing", "srv6", "local-sid", "fc00:0:1::100", "interface", "eth0"],
            &["routing", "segment-routing", "srv6", "local-sid", "fc00:0:1::200", "action", "end-dt4"],
            &["routing", "segment-routing", "srv6", "local-sid", "fc00:0:1::200", "table", "254"],
            &["routing", "segment-routing", "srv6", "policy", "to-dc2", "prefix", "2001:db8:200::/48"],
            &["routing", "segment-routing", "srv6", "policy", "to-dc2", "mode", "encap"],
            &["routing", "segment-routing", "srv6", "policy", "to-dc2", "sid", "fc00:0:2::1"],
            &["routing", "segment-routing", "srv6", "policy", "to-dc2", "sid", "fc00:0:3::100"],
        ];
        for path in sets {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        cfg.validate().unwrap();

        let curly = render_curly(&cfg);
        assert!(curly.contains("mpls {"));
        assert!(curly.contains("static-lsp core1 {"));
        assert!(curly.contains("rsvp-te {"));
        assert!(curly.contains("tunnel te1 {"));
        assert!(curly.contains("segment-routing {"));
        assert!(curly.contains("srv6 {"));
        assert!(curly.contains("policy to-dc2 {"));

        let cmds = render_commands(&cfg);
        assert!(cmds.contains("set routing mpls ldp router-id 10.255.0.1"));
        assert!(cmds.contains("set routing rsvp-te tunnel te1 destination 10.255.0.2"));
        assert!(cmds.contains("set routing segment-routing prefix-sid 10.255.0.1/32 101"));
        assert!(cmds.contains("set routing segment-routing srv6 policy to-dc2 sid fc00:0:3::100"));

        // Validation guards: setup_priority < hold_priority and SRGB out of 20-bit range.
        let mut bad_rsvp = cfg.clone();
        bad_rsvp.routing.rsvp_te.tunnel.get_mut("te1").unwrap().setup_priority = 2;
        bad_rsvp.routing.rsvp_te.tunnel.get_mut("te1").unwrap().hold_priority = 5;
        assert!(bad_rsvp.validate().is_err());

        let mut bad_sr = cfg.clone();
        bad_sr.routing.segment_routing.srgb_start = 1_048_000;
        bad_sr.routing.segment_routing.srgb_range = 2000;
        assert!(bad_sr.validate().is_err());

        apply_delete(&mut cfg, &["routing".into(), "mpls".into()]).unwrap();
        assert!(!cfg.routing.mpls.enable);
        apply_delete(&mut cfg, &["routing".into(), "rsvp-te".into()]).unwrap();
        assert!(!cfg.routing.rsvp_te.enable);
        apply_delete(&mut cfg, &["routing".into(), "segment-routing".into()]).unwrap();
        assert!(!cfg.routing.segment_routing.enable);
    }

    #[test]
    fn firewall_group_set_and_delete() {
        let mut cfg = Config::default();
        for path in [
            &["firewall", "group", "address-group", "rfc1918", "address", "10.0.0.0/8"][..],
            &["firewall", "group", "address-group", "rfc1918", "address", "192.168.0.0/16"][..],
            &["firewall", "group", "port-group", "web", "port", "80"][..],
            &["firewall", "group", "port-group", "web", "port", "443"][..],
        ] {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        assert_eq!(
            cfg.firewall.group.address_group.get("rfc1918").unwrap(),
            &vec!["10.0.0.0/8".to_string(), "192.168.0.0/16".to_string()]
        );
        assert_eq!(
            cfg.firewall.group.port_group.get("web").unwrap(),
            &vec!["80".to_string(), "443".to_string()]
        );

        apply_delete(
            &mut cfg,
            &[
                "firewall".into(),
                "group".into(),
                "address-group".into(),
                "rfc1918".into(),
                "address".into(),
                "10.0.0.0/8".into(),
            ],
        )
        .unwrap();
        assert_eq!(
            cfg.firewall.group.address_group.get("rfc1918").unwrap(),
            &vec!["192.168.0.0/16".to_string()]
        );

        apply_delete(
            &mut cfg,
            &[
                "firewall".into(),
                "group".into(),
                "address-group".into(),
                "rfc1918".into(),
            ],
        )
        .unwrap();
        assert!(!cfg.firewall.group.address_group.contains_key("rfc1918"));

        apply_delete(
            &mut cfg,
            &[
                "firewall".into(),
                "group".into(),
                "port-group".into(),
                "web".into(),
            ],
        )
        .unwrap();
        assert!(!cfg.firewall.group.port_group.contains_key("web"));
    }

    #[test]
    fn acme_dns01_and_tls_alpn01_config_validation_and_redaction() {
        let mut cfg = Config::default();
        for path in [
            &["service", "api", "acme", "enable", "true"][..],
            &["service", "api", "acme", "domain", "*.example.com"][..],
            &["service", "api", "acme", "email", "ops@example.com"][..],
        ] {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        // Wildcard domain is rejected under default http-01 challenge.
        assert!(cfg.validate().is_err());

        // Switching to dns-01 without a provider still fails validation.
        apply_set(
            &mut cfg,
            &["service", "api", "acme", "challenge", "dns-01"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(cfg.validate().is_err());

        // Configuring Cloudflare provider + token + propagation-delay succeeds.
        for path in [
            &["service", "api", "acme", "dns", "provider", "cloudflare"][..],
            &["service", "api", "acme", "dns", "api-token", "cf-secret-token"][..],
            &["service", "api", "acme", "dns", "zone-id", "zone123"][..],
            &["service", "api", "acme", "dns", "propagation-delay", "30"][..],
        ] {
            let owned: Vec<String> = path.iter().map(|s| (*s).to_string()).collect();
            apply_set(&mut cfg, &owned).unwrap();
        }
        assert!(cfg.validate().is_ok());

        // Redaction hides api-token in both Config::redacted() and render_curly().
        let redacted = cfg.redacted();
        assert_eq!(
            redacted.service.api.acme.dns.api_token.as_deref(),
            Some(crate::schema::REDACTED)
        );
        let curly = crate::render_curly(&cfg);
        assert!(curly.contains("challenge dns-01"));
        assert!(curly.contains("provider cloudflare"));
        assert!(curly.contains("api-token \"********\""));
        assert!(!curly.contains("cf-secret-token"));
        let cmds = crate::render_commands(&cfg);
        assert!(cmds.contains("set service api acme challenge dns-01"));
        assert!(cmds.contains("set service api acme dns provider cloudflare"));

        // TLS-ALPN-01 rejects wildcard domains, accepts normal domains.
        apply_set(
            &mut cfg,
            &["service", "api", "acme", "challenge", "tls-alpn-01"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &["service", "api", "acme", "tls-alpn-port", "443"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(cfg.validate().is_err());
        apply_delete(
            &mut cfg,
            &["service", "api", "acme", "domain", "*.example.com"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        apply_set(
            &mut cfg,
            &["service", "api", "acme", "domain", "gw.example.com"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(cfg.validate().is_ok());

        // Delete resets challenge back to http-01 and clears dns settings.
        apply_delete(
            &mut cfg,
            &["service", "api", "acme", "dns"]
                .iter()
                .map(|s| (*s).to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert!(cfg.service.api.acme.dns.provider.is_none());
        assert!(cfg.service.api.acme.dns.api_token.is_none());
    }
}
