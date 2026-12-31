//! Typed configuration schema and semantic validation for Bramble.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Errors produced when parsing, mutating, or validating a configuration.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("invalid configuration path: {0}")]
    InvalidPath(String),

    #[error("missing value for `{0}`")]
    MissingValue(String),

    #[error("invalid value `{value}` for `{field}`: {reason}")]
    InvalidValue {
        field: String,
        value: String,
        reason: String,
    },

    #[error("validation failed: {0}")]
    Validation(String),

    #[error("revision {0} not found in rollback history")]
    RevisionNotFound(usize),

    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Top-level Bramble router configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub system: SystemConfig,
    pub interfaces: InterfacesConfig,
    pub firewall: FirewallConfig,
    pub nat: NatConfig,
    pub routing: RoutingConfig,
    pub service: ServiceConfig,
    pub vpn: VpnConfig,
}

/// Placeholder substituted for a stored credential whenever a configuration is serialized for
/// display, export, or an API response rather than for reload.
pub const REDACTED: &str = "<redacted>";

impl Config {
    /// Return a copy of this configuration with every stored credential replaced by [`REDACTED`].
    ///
    /// Any path that hands a whole `Config` to a reader rather than to the config store must go
    /// through this: the REST API, `show configuration`, and configuration exports or backups. A
    /// field that was `None` stays `None`, so the result still shows which secrets are set without
    /// disclosing them.
    ///
    /// The result is for reading only. Committing it back would overwrite real credentials with
    /// the literal placeholder.
    #[must_use]
    pub fn redacted(&self) -> Config {
        fn blank(field: &mut Option<String>) {
            if field.is_some() {
                *field = Some(REDACTED.to_string());
            }
        }
        fn blank_pppoe(map: &mut BTreeMap<u16, PppoeConfig>) {
            for p in map.values_mut() {
                blank(&mut p.password);
            }
        }

        let mut c = self.clone();

        for user in c.system.login.user.values_mut() {
            blank(&mut user.encrypted_password);
        }

        for eth in c.interfaces.ethernet.values_mut() {
            blank_pppoe(&mut eth.pppoe);
            for vif in eth.vif.values_mut() {
                blank_pppoe(&mut vif.pppoe);
            }
        }
        for bond in c.interfaces.bonding.values_mut() {
            blank_pppoe(&mut bond.pppoe);
            for vif in bond.vif.values_mut() {
                blank_pppoe(&mut vif.pppoe);
            }
        }
        for wg in c.interfaces.wireguard.values_mut() {
            blank(&mut wg.private_key);
            for peer in wg.peer.values_mut() {
                blank(&mut peer.preshared_key);
            }
        }

        for ddns in c.service.ddns.values_mut() {
            blank(&mut ddns.token);
        }
        blank(&mut c.service.api.acme.dns.api_token);
        if !c.service.snmp.community.is_empty() {
            let old = std::mem::take(&mut c.service.snmp.community);
            for (idx, (_, val)) in old.into_iter().enumerate() {
                c.service
                    .snmp
                    .community
                    .insert(format!("<redacted-{}>", idx + 1), val);
            }
        }
        for user in c.service.snmp.v3.user.values_mut() {
            blank(&mut user.auth_password);
            blank(&mut user.priv_password);
        }

        for peer in c.vpn.ipsec.site_to_site.peer.values_mut() {
            blank(&mut peer.authentication.pre_shared_secret);
        }

        for bgp in c.routing.bgp.values_mut() {
            for nbr in bgp.neighbor.values_mut() {
                blank(&mut nbr.password);
                blank(&mut nbr.tcp_ao_key);
            }
        }
        blank(&mut c.routing.babel.hmac_key);
        blank(&mut c.routing.isis.password);
        for nhrp_if in c.routing.nhrp.interface.values_mut() {
            blank(&mut nhrp_if.authentication);
        }

        c
    }

    /// Check that every `@group` reference resolves, and that groups themselves are well formed.
    ///
    /// A reference to a group that does not exist, or to one with no members, used to reach the
    /// `nf_tables` backend as the literal string `@name` and fail there with a confusing
    /// "invalid CIDR `@name`" — after the rest of the ruleset had already been accepted. Catching
    /// it here means the commit is refused with the group name in the message and the running
    /// ruleset is never disturbed.
    fn validate_firewall_groups(&self) -> Result<(), ConfigError> {
        for (name, members) in &self.firewall.group.address_group {
            if members.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "firewall group address-group `{name}` has no addresses"
                )));
            }
            for m in members {
                if m.starts_with('@') {
                    return Err(ConfigError::Validation(format!(
                        "firewall group address-group `{name}` member `{m}` is itself a group reference; groups cannot be nested"
                    )));
                }
            }
        }
        for (name, members) in &self.firewall.group.port_group {
            if members.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "firewall group port-group `{name}` has no ports"
                )));
            }
            for m in members {
                if m.starts_with('@') {
                    return Err(ConfigError::Validation(format!(
                        "firewall group port-group `{name}` member `{m}` is itself a group reference; groups cannot be nested"
                    )));
                }
            }
        }

        let check_addr = |value: &Option<String>, what: &str| -> Result<(), ConfigError> {
            if let Some(v) = value
                && let Some(group) = v.strip_prefix('@')
                && !self.firewall.group.address_group.contains_key(group)
            {
                return Err(ConfigError::Validation(format!(
                    "{what} references address-group `{group}`, which is not defined under `firewall group address-group`"
                )));
            }
            Ok(())
        };
        let check_ports = |values: &[String], what: &str| -> Result<(), ConfigError> {
            for v in values {
                if let Some(group) = v.strip_prefix('@')
                    && !self.firewall.group.port_group.contains_key(group)
                {
                    return Err(ConfigError::Validation(format!(
                        "{what} references port-group `{group}`, which is not defined under `firewall group port-group`"
                    )));
                }
            }
            Ok(())
        };

        for (from_zone, targets) in &self.firewall.policies {
            for (to_zone, policy) in targets {
                for (id, rule) in &policy.rules {
                    let what = format!("firewall policy from {from_zone} to {to_zone} rule {id}");
                    check_addr(&rule.source.address, &format!("{what} source address"))?;
                    check_addr(&rule.destination.address, &format!("{what} destination address"))?;
                    check_ports(&rule.source.port, &format!("{what} source port"))?;
                    check_ports(&rule.destination.port, &format!("{what} destination port"))?;
                }
            }
        }

        // NAT does not expand groups, so a reference there would reach the backend as a literal.
        for (id, r) in &self.nat.source {
            if r.source_address.as_deref().is_some_and(|a| a.starts_with('@')) {
                return Err(ConfigError::Validation(format!(
                    "nat source rule {id} source-address cannot use a `@group` reference; NAT rules take a literal address or CIDR"
                )));
            }
        }
        for (id, r) in &self.nat.destination {
            if r.destination_address.as_deref().is_some_and(|a| a.starts_with('@')) {
                return Err(ConfigError::Validation(format!(
                    "nat destination rule {id} destination-address cannot use a `@group` reference; NAT rules take a literal address or CIDR"
                )));
            }
        }

        Ok(())
    }

    /// Refuse settings the implementation does not actually honour.
    ///
    /// Each of these was previously accepted, rendered back, and then ignored by the code that
    /// was supposed to act on it, so the running configuration described behaviour the box did
    /// not have. Failing the commit is the honest outcome until the feature exists; the message
    /// says which part is missing so it is clear this is a gap, not a typo.
    fn validate_implemented_only(&self) -> Result<(), ConfigError> {
        for (gname, grp) in &self.vpn.ipsec.ike_group {
            if grp.key_exchange != IkeVersion::Ikev2 {
                return Err(ConfigError::Validation(format!(
                    "vpn ipsec ike-group `{gname}` sets key-exchange `{}`, but only IKEv2 is implemented",
                    grp.key_exchange.as_str()
                )));
            }
            for (pid, prop) in &grp.proposal {
                if !matches!(prop.dh_group, 19 | 20 | 31) {
                    return Err(ConfigError::Validation(format!(
                        "vpn ipsec ike-group `{gname}` proposal {pid} sets dh-group {}, but only groups 19 (ECP-256), 20 (ECP-384), and 31 (Curve25519) are implemented",
                        prop.dh_group
                    )));
                }
            }
        }
        for (gname, grp) in &self.vpn.ipsec.esp_group {
            if !matches!(
                grp.pfs.as_str(),
                "disable" | "enable" | "dh-group19" | "dh-group20" | "dh-group31"
            ) {
                return Err(ConfigError::Validation(format!(
                    "vpn ipsec esp-group `{gname}` sets pfs `{}`, but only `disable`, `enable`, `dh-group19`, `dh-group20`, or `dh-group31` are implemented",
                    grp.pfs
                )));
            }
        }

        // One CHILD_SA carries every tunnel of a peer, so it has exactly one cipher suite.
        // A per-tunnel override was accepted, rendered and tab-completed, and then resolved
        // once per *peer* from `default-esp-group` before the tunnel loop ever ran. Honouring
        // it would take one CHILD_SA per tunnel; until then, say so instead of lying.
        for (paddr, peer) in &self.vpn.ipsec.site_to_site.peer {
            for (tid, tun) in &peer.tunnel {
                if tun.esp_group.is_some() {
                    return Err(ConfigError::Validation(format!(
                        "vpn ipsec site-to-site peer `{paddr}` tunnel {tid} sets `esp-group`, but all tunnels of a peer share one CHILD_SA and therefore one ESP cipher suite; set `default-esp-group` on the peer instead"
                    )));
                }
            }
        }

        for (uname, user) in &self.service.snmp.v3.user {
            if !matches!(user.priv_type.as_str(), "aes128" | "none") {
                return Err(ConfigError::Validation(format!(
                    "service snmp v3 user `{uname}` sets privacy type `{}`, but only `aes128` (AES-128-CFB) and `none` are implemented",
                    user.priv_type
                )));
            }
        }
        for (cname, c) in &self.service.snmp.community {
            if c.authorization != "ro" {
                return Err(ConfigError::Validation(format!(
                    "service snmp community `{cname}` sets authorization `{}`, but the agent is read-only and never processes SET requests",
                    c.authorization
                )));
            }
        }

        Ok(())
    }

    /// Validate cross-section invariants before committing a configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.system.host_name.trim().is_empty() {
            return Err(ConfigError::Validation(
                "system host-name cannot be empty".into(),
            ));
        }

        if let Some(tz) = &self.system.time_zone {
            validate_time_zone(tz)?;
        }

        // Demoting the last admin would leave nobody able to enter configuration mode, and the
        // only way back would be reflashing. Refuse the commit instead.
        if !self.system.login.user.is_empty()
            && !self
                .system
                .login
                .user
                .values()
                .any(|u| u.level == UserLevel::Admin)
        {
            return Err(ConfigError::Validation(
                "at least one user must have `level admin`; otherwise no one could enter configuration mode".into(),
            ));
        }

        if self.firewall.zones.contains_key("local") {
            return Err(ConfigError::Validation(
                "`local` is a built-in zone and cannot be explicitly defined".into(),
            ));
        }

        if self.firewall.syn_flood_rate == 0 {
            return Err(ConfigError::Validation(
                "firewall syn-flood-protection rate must be at least 1 packet/sec".into(),
            ));
        }
        if self.firewall.syn_flood_burst == 0 {
            return Err(ConfigError::Validation(
                "firewall syn-flood-protection burst must be at least 1 packet".into(),
            ));
        }

        self.validate_firewall_groups()?;
        self.validate_implemented_only()?;

        let mut iface_to_zone: HashMap<&str, &str> = HashMap::new();
        for (zone_name, zone) in &self.firewall.zones {
            for iface in &zone.interfaces {
                if let Some(prev) = iface_to_zone.insert(iface.as_str(), zone_name.as_str()) {
                    return Err(ConfigError::Validation(format!(
                        "interface `{iface}` is assigned to both zone `{prev}` and `{zone_name}`"
                    )));
                }
            }
        }

        for (from_zone, targets) in &self.firewall.policies {
            if targets.is_empty() {
                continue;
            }
            if !self.zone_exists(from_zone) {
                return Err(ConfigError::Validation(format!(
                    "firewall policy references unknown source zone `{from_zone}`"
                )));
            }
            for (to_zone, policy) in targets {
                if !self.zone_exists(to_zone) {
                    return Err(ConfigError::Validation(format!(
                        "firewall policy references unknown destination zone `{to_zone}`"
                    )));
                }
                for (rnum, rule) in &policy.rules {
                    for (side, ep) in [("source", &rule.source), ("destination", &rule.destination)]
                    {
                        if let Some(edl_name) = &ep.edl
                            && !self.firewall.edl.contains_key(edl_name)
                        {
                            return Err(ConfigError::Validation(format!(
                                "firewall policy {from_zone}->{to_zone} rule {rnum} {side} references unknown edl `{edl_name}`"
                            )));
                        }
                        if let Some(geo_name) = &ep.geoip
                            && !self.firewall.geoip.contains_key(geo_name)
                        {
                            return Err(ConfigError::Validation(format!(
                                "firewall policy {from_zone}->{to_zone} rule {rnum} {side} references unknown geoip `{geo_name}`"
                            )));
                        }
                        if let Some(fqdn_name) = &ep.fqdn
                            && !self.firewall.fqdn.contains_key(fqdn_name)
                        {
                            return Err(ConfigError::Validation(format!(
                                "firewall policy {from_zone}->{to_zone} rule {rnum} {side} references unknown fqdn `{fqdn_name}`"
                            )));
                        }
                        if let Some(pk_name) = &ep.port_knock
                            && !self.firewall.port_knocking.contains_key(pk_name)
                        {
                            return Err(ConfigError::Validation(format!(
                                "firewall policy {from_zone}->{to_zone} rule {rnum} {side} references unknown port-knock `{pk_name}`"
                            )));
                        }
                    }
                    if let Some(sched_name) = &rule.schedule
                        && !self.firewall.schedule.contains_key(sched_name)
                    {
                        return Err(ConfigError::Validation(format!(
                            "firewall policy {from_zone}->{to_zone} rule {rnum} references unknown schedule `{sched_name}`"
                        )));
                    }
                }
            }
        }
        for (name, fq) in &self.firewall.fqdn {
            if fq.refresh_secs < 30 {
                return Err(ConfigError::Validation(format!(
                    "firewall fqdn `{name}` refresh-secs must be >= 30"
                )));
            }
        }
        for (name, pk) in &self.firewall.port_knocking {
            if pk.sequence.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "firewall port-knocking `{name}` must define at least one knock in `sequence`"
                )));
            }
            for step in &pk.sequence {
                if parse_knock_spec(step).is_none() {
                    return Err(ConfigError::Validation(format!(
                        "firewall port-knocking `{name}` invalid sequence step `{step}` (expected <port>[/tcp|/udp], port 1..65535)"
                    )));
                }
            }
            for step in &pk.close_sequence {
                if parse_knock_spec(step).is_none() {
                    return Err(ConfigError::Validation(format!(
                        "firewall port-knocking `{name}` invalid close-sequence step `{step}` (expected <port>[/tcp|/udp], port 1..65535)"
                    )));
                }
            }
            if pk.sequence_timeout == 0 {
                return Err(ConfigError::Validation(format!(
                    "firewall port-knocking `{name}` sequence-timeout must be >= 1"
                )));
            }
            if pk.open_duration == 0 {
                return Err(ConfigError::Validation(format!(
                    "firewall port-knocking `{name}` open-duration must be >= 1"
                )));
            }
        }
        for (name, sched) in &self.firewall.schedule {
            for day in &sched.days {
                if !matches!(
                    day.as_str(),
                    "mon" | "tue" | "wed" | "thu" | "fri" | "sat" | "sun"
                ) {
                    return Err(ConfigError::Validation(format!(
                        "firewall schedule `{name}` invalid day `{day}` (expected mon..sun)"
                    )));
                }
            }
            for (lbl, t_opt) in [("start-time", &sched.start_time), ("stop-time", &sched.stop_time)]
            {
                if let Some(t) = t_opt
                    && parse_hhmm(t).is_none()
                {
                    return Err(ConfigError::Validation(format!(
                        "firewall schedule `{name}` invalid {lbl} `{t}` (expected HH:MM)"
                    )));
                }
            }
        }

        for (name, ddns) in &self.service.ddns {
            match ddns.provider {
                DdnsProvider::Cloudflare => {
                    if ddns.hostname.is_none() || ddns.token.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "service ddns `{name}` (cloudflare) requires `hostname` and `token`"
                        )));
                    }
                }
                DdnsProvider::Duckdns => {
                    if ddns.hostname.is_none() || ddns.token.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "service ddns `{name}` (duckdns) requires `hostname` and `token`"
                        )));
                    }
                }
                DdnsProvider::Generic => {
                    if ddns.url.is_none() {
                        return Err(ConfigError::Validation(format!(
                            "service ddns `{name}` (generic) requires `url`"
                        )));
                    }
                }
            }
        }

        for addr in &self.service.netflow.collectors {
            if addr.parse::<std::net::SocketAddr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "service netflow collector `{addr}` must be <ip>:<port>"
                )));
            }
        }

        // Validate interface MTUs and bond/bridge membership.
        let check_mtu = |label: &str, mtu: Option<u32>| -> Result<(), ConfigError> {
            if let Some(m) = mtu
                && !(68..=9216).contains(&m)
            {
                return Err(ConfigError::Validation(format!(
                    "{label} mtu `{m}` must be between 68 and 9216"
                )));
            }
            Ok(())
        };

        for (ifname, eth) in &self.interfaces.ethernet {
            check_mtu(&format!("ethernet `{ifname}`"), eth.mtu)?;
            for (vid, vlan) in &eth.vif {
                check_mtu(&format!("ethernet `{ifname}` vif {vid}"), vlan.mtu)?;
            }
        }

        let mut enslaved_to: HashMap<&str, String> = HashMap::new();
        for (bond_name, bond) in &self.interfaces.bonding {
            check_mtu(&format!("bonding `{bond_name}`"), bond.mtu)?;
            for (vid, vlan) in &bond.vif {
                check_mtu(&format!("bonding `{bond_name}` vif {vid}"), vlan.mtu)?;
            }
            for member in &bond.member {
                if member == bond_name {
                    return Err(ConfigError::Validation(format!(
                        "bonding `{bond_name}` cannot enslave itself"
                    )));
                }
                if let Some(prev) = enslaved_to.insert(member.as_str(), format!("bonding `{bond_name}`")) {
                    return Err(ConfigError::Validation(format!(
                        "interface `{member}` cannot belong to both {prev} and bonding `{bond_name}`"
                    )));
                }
                if let Some(eth) = self.interfaces.ethernet.get(member)
                    && !eth.address.is_empty()
                {
                    return Err(ConfigError::Validation(format!(
                        "interface `{member}` is a member of bonding `{bond_name}` and cannot have its own IP address"
                    )));
                }
            }
        }

        for (br_name, br) in &self.interfaces.bridge {
            check_mtu(&format!("bridge `{br_name}`"), br.mtu)?;
            for member in &br.member {
                if member == br_name {
                    return Err(ConfigError::Validation(format!(
                        "bridge `{br_name}` cannot enslave itself"
                    )));
                }
                if let Some(prev) = enslaved_to.insert(member.as_str(), format!("bridge `{br_name}`")) {
                    return Err(ConfigError::Validation(format!(
                        "interface `{member}` cannot belong to both {prev} and bridge `{br_name}`"
                    )));
                }
                if let Some(eth) = self.interfaces.ethernet.get(member)
                    && !eth.address.is_empty()
                {
                    return Err(ConfigError::Validation(format!(
                        "interface `{member}` is a member of bridge `{br_name}` and cannot have its own IP address"
                    )));
                }
            }
        }

        for (wg_name, wg) in &self.interfaces.wireguard {
            check_mtu(&format!("wireguard `{wg_name}`"), wg.mtu)?;
        }

        for (tun_name, tun) in &self.interfaces.tunnel {
            check_mtu(&format!("tunnel `{tun_name}`"), tun.mtu)?;
            if let Some(lip) = &tun.local_ip
                && lip.parse::<std::net::Ipv4Addr>().is_err()
            {
                return Err(ConfigError::Validation(format!(
                    "tunnel `{tun_name}` local-ip `{lip}` is not a valid IPv4 address"
                )));
            }
            if let Some(rip) = &tun.remote_ip
                && rip.parse::<std::net::Ipv4Addr>().is_err()
            {
                return Err(ConfigError::Validation(format!(
                    "tunnel `{tun_name}` remote-ip `{rip}` is not a valid IPv4 address"
                )));
            }
            for addr in &tun.address {
                let Some((ip, pfx)) = addr.split_once('/') else {
                    return Err(ConfigError::Validation(format!(
                        "tunnel `{tun_name}` address `{addr}` must be in CIDR notation"
                    )));
                };
                let parsed_ip: std::net::IpAddr = ip.parse().map_err(|_| {
                    ConfigError::Validation(format!(
                        "tunnel `{tun_name}` address `{addr}` has invalid IP"
                    ))
                })?;
                let pfx_num: u8 = pfx.parse().map_err(|_| {
                    ConfigError::Validation(format!(
                        "tunnel `{tun_name}` address `{addr}` has invalid prefix length"
                    ))
                })?;
                let max_pfx = if parsed_ip.is_ipv4() { 32 } else { 128 };
                if pfx_num > max_pfx {
                    return Err(ConfigError::Validation(format!(
                        "tunnel `{tun_name}` address `{addr}` prefix out of range"
                    )));
                }
            }
            if let Some(vni) = tun.vni
                && vni > 16_777_215
            {
                return Err(ConfigError::Validation(format!(
                    "tunnel `{tun_name}` vni `{vni}` must be between 0 and 16777215"
                )));
            }
            if !tun.disable && tun.encapsulation == TunnelEncap::Vxlan && tun.vni.is_none() {
                return Err(ConfigError::Validation(format!(
                    "vxlan tunnel `{tun_name}` requires `vni` when enabled"
                )));
            }
        }

        // Validate PPPoE instances (unique unit numbers across all interfaces, MTU <= 1492).
        let mut pppoe_units: HashMap<u16, String> = HashMap::new();
        let mut check_pppoe = |parent: &str, map: &BTreeMap<u16, PppoeConfig>| -> Result<(), ConfigError> {
            for (&unit, pppoe) in map {
                if let Some(prev) = pppoe_units.insert(unit, parent.to_owned()) {
                    return Err(ConfigError::Validation(format!(
                        "pppoe unit `pppoe{unit}` is defined on both {prev} and {parent}"
                    )));
                }
                if let Some(m) = pppoe.mtu
                    && !(68..=1492).contains(&m)
                {
                    return Err(ConfigError::Validation(format!(
                        "pppoe{unit} on {parent} mtu `{m}` must be between 68 and 1492"
                    )));
                }
                if !pppoe.disable
                    && (pppoe.user_id.as_deref().unwrap_or("").is_empty()
                        || pppoe.password.as_deref().unwrap_or("").is_empty())
                {
                    return Err(ConfigError::Validation(format!(
                        "pppoe{unit} on {parent} requires both `user-id` and `password`"
                    )));
                }
            }
            Ok(())
        };

        for (ifname, eth) in &self.interfaces.ethernet {
            check_pppoe(&format!("ethernet `{ifname}`"), &eth.pppoe)?;
            for (vid, vlan) in &eth.vif {
                check_pppoe(&format!("ethernet `{ifname}` vif {vid}"), &vlan.pppoe)?;
            }
        }
        for (bond_name, bond) in &self.interfaces.bonding {
            check_pppoe(&format!("bonding `{bond_name}`"), &bond.pppoe)?;
            for (vid, vlan) in &bond.vif {
                check_pppoe(&format!("bonding `{bond_name}` vif {vid}"), &vlan.pppoe)?;
            }
        }

        for (&tid, _) in &self.routing.table {
            if tid == 0 || tid == 253 || tid == 254 || tid == 255 {
                return Err(ConfigError::Validation(format!(
                    "routing table ID `{tid}` is reserved by Linux (use 1-252 or >= 256)"
                )));
            }
        }
        for (&rnum, rule) in &self.routing.policy {
            if !rule.disable && rule.table.is_none() {
                return Err(ConfigError::Validation(format!(
                    "routing policy rule {rnum} requires a target `table`"
                )));
            }
            if let (Some(src), Some(dst)) = (&rule.source, &rule.destination) {
                let src_v6 = src.contains(':');
                let dst_v6 = dst.contains(':');
                if src_v6 != dst_v6 {
                    return Err(ConfigError::Validation(format!(
                        "routing policy rule {rnum} mixes IPv4 and IPv6 prefixes (`{src}` vs `{dst}`)"
                    )));
                }
            }
        }

        let mut vrrp_pairs: HashMap<(&str, u8), &str> = HashMap::new();
        for (gname, grp) in &self.service.vrrp.group {
            if grp.disable {
                continue;
            }
            let iface = grp.interface.as_deref().ok_or_else(|| {
                ConfigError::Validation(format!("service vrrp group `{gname}` requires `interface`"))
            })?;
            let vrid = grp.vrid.ok_or_else(|| {
                ConfigError::Validation(format!("service vrrp group `{gname}` requires `vrid`"))
            })?;
            if vrid == 0 {
                return Err(ConfigError::Validation(format!(
                    "service vrrp group `{gname}` vrid must be 1-255"
                )));
            }
            if grp.priority == 0 {
                return Err(ConfigError::Validation(format!(
                    "service vrrp group `{gname}` priority must be 1-255"
                )));
            }
            if grp.virtual_address.is_empty() {
                return Err(ConfigError::Validation(format!(
                    "service vrrp group `{gname}` requires at least one `virtual-address`"
                )));
            }
            if let Some(prev) = vrrp_pairs.insert((iface, vrid), gname.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "vrid {vrid} on `{iface}` is used by both `{prev}` and `{gname}`"
                )));
            }
        }
        let cts = &self.service.conntrack_sync;
        if cts.enable && !cts.disable {
            if cts.port == 0 {
                return Err(ConfigError::Validation(
                    "service conntrack-sync port must be 1-65535".into(),
                ));
            }
            if cts.sync_interval_secs == 0 {
                return Err(ConfigError::Validation(
                    "service conntrack-sync sync-interval must be >= 1".into(),
                ));
            }
            if let Some(peer) = &cts.peer_address {
                peer.parse::<IpAddr>().map_err(|_| ConfigError::InvalidValue {
                    field: "service conntrack-sync peer-address".into(),
                    value: peer.clone(),
                    reason: "expected valid IP address".into(),
                })?;
            }
        }

        if let Some(vg) = &self.service.dhcp_server.vrrp_group
            && !self.service.vrrp.group.contains_key(vg)
        {
            return Err(ConfigError::Validation(format!(
                "service dhcp-server vrrp-group `{vg}` references unknown VRRP group"
            )));
        }
        for (cidr, net) in &self.service.dhcp_server.network {
            if let Some(vg) = &net.vrrp_group
                && !self.service.vrrp.group.contains_key(vg)
            {
                return Err(ConfigError::Validation(format!(
                    "service dhcp-server network `{cidr}` vrrp-group `{vg}` references unknown VRRP group"
                )));
            }
        }

        // Refusing the commit is the only way to keep an unauthenticated receiver off the
        // wire: the daemon binds the port as soon as `enable` is set.
        let cts = &self.service.conntrack_sync;
        if cts.enable && !cts.disable {
            match cts.secret.as_deref() {
                None => {
                    return Err(ConfigError::Validation(
                        "service conntrack-sync requires `secret`; without it any host that can reach the port could inject conntrack entries".into(),
                    ));
                }
                Some(sec) if sec.len() < 16 => {
                    return Err(ConfigError::Validation(format!(
                        "service conntrack-sync secret must be at least 16 characters (got {})",
                        sec.len()
                    )));
                }
                Some(_) => {}
            }
            if cts.peer_address.is_none() {
                return Err(ConfigError::Validation(
                    "service conntrack-sync requires `peer-address`; batches from any other source are dropped".into(),
                ));
            }
        }

        for (uname, u) in &self.service.snmp.v3.user {
            if let Some(pw) = &u.auth_password
                && pw.len() < 8
            {
                return Err(ConfigError::Validation(format!(
                    "service snmp v3 user `{uname}` auth-password must be at least 8 characters"
                )));
            }
            if let Some(pw) = &u.priv_password
                && pw.len() < 8
            {
                return Err(ConfigError::Validation(format!(
                    "service snmp v3 user `{uname}` priv-password must be at least 8 characters"
                )));
            }
        }

        for (&asn, bgp) in &self.routing.bgp {
            if asn == 0 {
                return Err(ConfigError::Validation("routing bgp ASN cannot be 0".into()));
            }
            if bgp.graceful_restart_time == 0 || bgp.graceful_restart_time > 4095 {
                return Err(ConfigError::Validation(format!(
                    "routing bgp {asn} graceful-restart-time must be 1..=4095 seconds (RFC 4724)"
                )));
            }
            for net in &bgp.ipv6_network {
                let valid = net
                    .split_once('/')
                    .and_then(|(ip, pfx)| {
                        let ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
                        let pfx = pfx.parse::<u8>().ok()?;
                        Some((ip, pfx <= 128))
                    })
                    .is_some_and(|(_, ok)| ok);
                if !valid {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} ipv6-network `{net}` is not a valid IPv6 CIDR"
                    )));
                }
            }
            for (nbr_ip, nbr) in &bgp.neighbor {
                if !nbr.disable && nbr.remote_as.is_none() {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} neighbor `{nbr_ip}` requires `remote-as`"
                    )));
                }
                if let Some(rm) = &nbr.route_map_in
                    && !self.routing.route_map.contains_key(rm)
                {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} neighbor `{nbr_ip}` route-map-in references unknown route-map `{rm}`"
                    )));
                }
                if let Some(rm) = &nbr.route_map_out
                    && !self.routing.route_map.contains_key(rm)
                {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} neighbor `{nbr_ip}` route-map-out references unknown route-map `{rm}`"
                    )));
                }
                if nbr.password.is_some() && nbr.tcp_ao_key.is_some() {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} neighbor `{nbr_ip}` cannot configure both TCP MD5 `password` (RFC 2385) and `tcp-ao-key` (RFC 5925)"
                    )));
                }
                if let Some(pw) = &nbr.password
                    && (pw.is_empty() || pw.len() > 80)
                {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} neighbor `{nbr_ip}` TCP MD5 password must be 1..=80 bytes (RFC 2385)"
                    )));
                }
                if let Some(key) = &nbr.tcp_ao_key
                    && (key.is_empty() || key.len() > 80)
                {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} neighbor `{nbr_ip}` TCP-AO key must be 1..=80 bytes (RFC 5925)"
                    )));
                }
            }
        }
        if let Some(rid) = &self.routing.ospfv3.router_id
            && rid.parse::<std::net::Ipv4Addr>().is_err()
        {
            return Err(ConfigError::Validation(format!(
                "routing ospfv3 router-id `{rid}` must be a 32-bit IPv4-formatted ID"
            )));
        }
        for (aid, _) in &self.routing.ospfv3.area {
            if aid.parse::<std::net::Ipv4Addr>().is_err() && aid.parse::<u32>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "routing ospfv3 area `{aid}` must be an IPv4-formatted area ID or u32"
                )));
            }
        }
        if self.routing.igmp_proxy.enable {
            let upstream_count = self
                .routing
                .igmp_proxy
                .interface
                .values()
                .filter(|i| i.role == IgmpProxyRole::Upstream)
                .count();
            if upstream_count > 1 {
                return Err(ConfigError::Validation(
                    "routing igmp-proxy allows at most one `upstream` interface".into(),
                ));
            }
        }
        for (ifn, icfg) in &self.routing.igmp_proxy.interface {
            for sub in &icfg.alt_subnet {
                let valid = sub
                    .split_once('/')
                    .and_then(|(ip, pfx)| {
                        let _ip = ip.parse::<std::net::Ipv4Addr>().ok()?;
                        let p = pfx.parse::<u8>().ok()?;
                        Some(p <= 32)
                    })
                    .unwrap_or(false);
                if !valid {
                    return Err(ConfigError::Validation(format!(
                        "routing igmp-proxy interface `{ifn}` alt-subnet `{sub}` must be an IPv4 CIDR"
                    )));
                }
            }
        }
        for (rp_ip, rp_cfg) in &self.routing.pim.rp {
            rp_ip.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                field: "routing pim rp".into(),
                value: rp_ip.clone(),
                reason: "expected IPv4 RP address".into(),
            })?;
            for grp in &rp_cfg.group {
                let valid = grp
                    .split_once('/')
                    .and_then(|(ip, pfx)| {
                        let ip = ip.parse::<std::net::Ipv4Addr>().ok()?;
                        let p = pfx.parse::<u8>().ok()?;
                        Some(ip.is_multicast() && (4..=32).contains(&p))
                    })
                    .unwrap_or(false);
                if !valid {
                    return Err(ConfigError::Validation(format!(
                        "routing pim rp `{rp_ip}` group `{grp}` must be an IPv4 multicast CIDR (224.0.0.0/4)"
                    )));
                }
            }
        }
        let bsr = &self.routing.pim.bsr;
        if bsr.hash_mask_len > 32 {
            return Err(ConfigError::Validation(format!(
                "routing pim bsr hash-mask-len `{}` must be 0..=32 (RFC 5059)",
                bsr.hash_mask_len
            )));
        }
        if bsr.rp_holdtime == 0 {
            return Err(ConfigError::Validation(
                "routing pim bsr rp-holdtime must be >= 1 second (RFC 5059)".into(),
            ));
        }
        if let Some(addr) = &bsr.bsr_address {
            addr.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                field: "routing pim bsr bsr-address".into(),
                value: addr.clone(),
                reason: "expected IPv4 C-BSR address".into(),
            })?;
        }
        if let Some(addr) = &bsr.rp_address {
            addr.parse::<std::net::Ipv4Addr>().map_err(|_| ConfigError::InvalidValue {
                field: "routing pim bsr rp-address".into(),
                value: addr.clone(),
                reason: "expected IPv4 C-RP address".into(),
            })?;
        }
        for grp in &bsr.rp_group {
            let valid = grp
                .split_once('/')
                .and_then(|(ip, pfx)| {
                    let ip = ip.parse::<std::net::Ipv4Addr>().ok()?;
                    let p = pfx.parse::<u8>().ok()?;
                    Some(ip.is_multicast() && (4..=32).contains(&p))
                })
                .unwrap_or(false);
            if !valid {
                return Err(ConfigError::Validation(format!(
                    "routing pim bsr rp-group `{grp}` must be an IPv4 multicast CIDR (224.0.0.0/4)"
                )));
            }
        }
        if self.routing.mld_proxy.enable {
            let upstream_count = self
                .routing
                .mld_proxy
                .interface
                .values()
                .filter(|i| i.role == IgmpProxyRole::Upstream)
                .count();
            if upstream_count > 1 {
                return Err(ConfigError::Validation(
                    "routing mld-proxy allows at most one `upstream` interface".into(),
                ));
            }
        }
        for (ifn, icfg) in &self.routing.mld_proxy.interface {
            for sub in &icfg.alt_subnet {
                let valid = sub
                    .split_once('/')
                    .and_then(|(ip, pfx)| {
                        let _ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
                        let p = pfx.parse::<u8>().ok()?;
                        Some(p <= 128)
                    })
                    .unwrap_or(false);
                if !valid {
                    return Err(ConfigError::Validation(format!(
                        "routing mld-proxy interface `{ifn}` alt-subnet `{sub}` must be an IPv6 CIDR"
                    )));
                }
            }
        }
        if self.routing.ripng.update_interval == 0 {
            return Err(ConfigError::Validation(
                "routing ripng timers update must be >= 1 second".into(),
            ));
        }
        if self.routing.ripng.route_timeout < self.routing.ripng.update_interval {
            return Err(ConfigError::Validation(
                "routing ripng timers timeout must be >= update interval".into(),
            ));
        }
        for net in &self.routing.ripng.network {
            let valid = net
                .split_once('/')
                .and_then(|(ip, pfx)| {
                    let _ip = ip.parse::<std::net::Ipv6Addr>().ok()?;
                    let p = pfx.parse::<u8>().ok()?;
                    Some(p <= 128)
                })
                .unwrap_or(false);
            if !valid {
                return Err(ConfigError::Validation(format!(
                    "routing ripng network `{net}` must be an IPv6 CIDR"
                )));
            }
        }
        let babel = &self.routing.babel;
        if let Some(key) = &babel.hmac_key
            && (key.is_empty() || key.len() > 64)
        {
            return Err(ConfigError::Validation(
                "routing babel hmac-key must be 1..=64 bytes (RFC 8967)".into(),
            ));
        }
        for (ifn, icfg) in &babel.interface {
            if icfg.rxcost == 0 || icfg.rxcost == 0xffff {
                return Err(ConfigError::Validation(format!(
                    "routing babel interface `{ifn}` rxcost must be 1..=65534"
                )));
            }
            if icfg.hello_interval_ms < 100 || icfg.update_interval_ms < 100 {
                return Err(ConfigError::Validation(format!(
                    "routing babel interface `{ifn}` hello/update intervals must be >= 100 ms"
                )));
            }
        }
        let isis = &self.routing.isis;
        if isis.enable && isis.net.is_none() {
            return Err(ConfigError::Validation(
                "routing isis requires `net` (ISO Network Entity Title, e.g. 49.0001.1921.6800.1001.00) when enabled".into(),
            ));
        }
        if let Some(net) = &isis.net
            && !is_valid_isis_net(net)
        {
            return Err(ConfigError::Validation(format!(
                "routing isis net `{net}` is not a valid ISO NET (expected dotted hex, 8..=20 bytes, e.g. 49.0001.1921.6800.1001.00)"
            )));
        }
        if !matches!(isis.metric_style.as_str(), "wide" | "narrow" | "transition") {
            return Err(ConfigError::Validation(format!(
                "routing isis metric-style `{}` must be `wide`, `narrow`, or `transition`",
                isis.metric_style
            )));
        }
        for (ifn, icfg) in &isis.interface {
            if icfg.metric == 0 || icfg.metric > 16_777_214 {
                return Err(ConfigError::Validation(format!(
                    "routing isis interface `{ifn}` metric must be 1..=16777214"
                )));
            }
            if icfg.priority > 127 {
                return Err(ConfigError::Validation(format!(
                    "routing isis interface `{ifn}` priority must be 0..=127"
                )));
            }
            if icfg.hello_interval == 0 || icfg.hello_multiplier == 0 {
                return Err(ConfigError::Validation(format!(
                    "routing isis interface `{ifn}` hello-interval and hello-multiplier must be >= 1"
                )));
            }
        }
        let rpki = &self.routing.rpki;
        if rpki.poll_interval_secs < 10 {
            return Err(ConfigError::Validation(
                "routing rpki poll-interval must be >= 10 seconds".into(),
            ));
        }
        for (cname, ccfg) in &rpki.cache {
            if ccfg.host.trim().is_empty() {
                return Err(ConfigError::Validation(format!(
                    "routing rpki cache `{cname}` requires a `host`"
                )));
            }
            if ccfg.port == 0 {
                return Err(ConfigError::Validation(format!(
                    "routing rpki cache `{cname}` port must be 1..=65535"
                )));
            }
        }
        for (&asn, bgp) in &self.routing.bgp {
            for (&vni, vcfg) in &bgp.evpn.vni {
                if vni == 0 || vni > 16_777_215 {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} evpn vni `{vni}` must be 1..=16777215 (24-bit VNI)"
                    )));
                }
                if let Some(ip) = &vcfg.vtep_ip
                    && ip.parse::<std::net::Ipv4Addr>().is_err()
                {
                    return Err(ConfigError::Validation(format!(
                        "routing bgp {asn} evpn vni {vni} vtep-ip `{ip}` must be an IPv4 address"
                    )));
                }
            }
        }
        for (ifn, ncfg) in &self.routing.nhrp.interface {
            if ncfg.holdtime == 0 {
                return Err(ConfigError::Validation(format!(
                    "routing nhrp interface `{ifn}` holdtime must be >= 1 second"
                )));
            }
            for nhs in &ncfg.nhs {
                if nhs.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(ConfigError::Validation(format!(
                        "routing nhrp interface `{ifn}` nhs `{nhs}` must be an IPv4 address"
                    )));
                }
            }
            for (proto_ip, nbma_ip) in &ncfg.map {
                if proto_ip.parse::<std::net::Ipv4Addr>().is_err()
                    || nbma_ip.parse::<std::net::Ipv4Addr>().is_err()
                {
                    return Err(ConfigError::Validation(format!(
                        "routing nhrp interface `{ifn}` map `{proto_ip}` -> `{nbma_ip}` requires IPv4 addresses"
                    )));
                }
            }
        }
        let mpls = &self.routing.mpls;
        if mpls.platform_labels < 16 || mpls.platform_labels > 1_048_575 {
            return Err(ConfigError::Validation(format!(
                "routing mpls platform-labels `{}` must be 16..=1048575",
                mpls.platform_labels
            )));
        }
        if let Some(rid) = &mpls.ldp.router_id
            && rid.parse::<std::net::Ipv4Addr>().is_err()
        {
            return Err(ConfigError::Validation(format!(
                "routing mpls ldp router-id `{rid}` must be an IPv4 address"
            )));
        }
        if let Some(ta) = &mpls.ldp.transport_address
            && ta.parse::<std::net::Ipv4Addr>().is_err()
        {
            return Err(ConfigError::Validation(format!(
                "routing mpls ldp transport-address `{ta}` must be an IPv4 address"
            )));
        }
        for (lname, lsp) in &mpls.static_lsp {
            if let Some(lbl) = lsp.in_label
                && !(16..=1_048_575).contains(&lbl)
            {
                return Err(ConfigError::Validation(format!(
                    "routing mpls static-lsp `{lname}` in-label `{lbl}` must be 16..=1048575"
                )));
            }
            if let Some(lbl) = lsp.out_label
                && lbl > 1_048_575
            {
                return Err(ConfigError::Validation(format!(
                    "routing mpls static-lsp `{lname}` out-label `{lbl}` must be 0..=1048575"
                )));
            }
        }
        let rsvp = &self.routing.rsvp_te;
        if let Some(rid) = &rsvp.router_id
            && rid.parse::<std::net::Ipv4Addr>().is_err()
        {
            return Err(ConfigError::Validation(format!(
                "routing rsvp-te router-id `{rid}` must be an IPv4 address"
            )));
        }
        for (tname, tcfg) in &rsvp.tunnel {
            if tcfg.destination.parse::<std::net::Ipv4Addr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "routing rsvp-te tunnel `{tname}` destination `{}` must be an IPv4 address",
                    tcfg.destination
                )));
            }
            if tcfg.setup_priority > 7 || tcfg.hold_priority > 7 {
                return Err(ConfigError::Validation(format!(
                    "routing rsvp-te tunnel `{tname}` setup/hold priorities must be 0..=7 (RFC 3209)"
                )));
            }
            if tcfg.setup_priority < tcfg.hold_priority {
                return Err(ConfigError::Validation(format!(
                    "routing rsvp-te tunnel `{tname}` setup-priority ({}) must be >= hold-priority ({})",
                    tcfg.setup_priority, tcfg.hold_priority
                )));
            }
            for hop in &tcfg.explicit_path {
                if hop.parse::<std::net::Ipv4Addr>().is_err() {
                    return Err(ConfigError::Validation(format!(
                        "routing rsvp-te tunnel `{tname}` explicit-path hop `{hop}` must be an IPv4 address"
                    )));
                }
            }
        }
        let sr = &self.routing.segment_routing;
        if sr.srgb_start < 16 || sr.srgb_start.saturating_add(sr.srgb_range) > 1_048_575 {
            return Err(ConfigError::Validation(
                "routing segment-routing SRGB must stay within 16..=1048575".into(),
            ));
        }
        for (pfx, &sid_idx) in &sr.prefix_sid {
            validate_cidr("segment-routing prefix-sid", pfx)?;
            if sid_idx >= sr.srgb_range {
                return Err(ConfigError::Validation(format!(
                    "routing segment-routing prefix-sid `{pfx}` index {sid_idx} exceeds srgb-range {}",
                    sr.srgb_range
                )));
            }
        }
        if let Some(loc) = &sr.srv6.locator {
            let ok = loc
                .split_once('/')
                .and_then(|(ip, p)| Some((ip.parse::<std::net::Ipv6Addr>().ok()?, p.parse::<u8>().ok()?)))
                .is_some_and(|(_, p)| p <= 128);
            if !ok {
                return Err(ConfigError::Validation(format!(
                    "routing segment-routing srv6 locator `{loc}` must be an IPv6 CIDR"
                )));
            }
        }
        for (sid, scfg) in &sr.srv6.local_sid {
            if sid.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(ConfigError::Validation(format!(
                    "routing segment-routing srv6 local-sid `{sid}` must be an IPv6 address"
                )));
            }
            if !matches!(
                scfg.action.as_str(),
                "end" | "end-dx4" | "end-dx6" | "end-dt4" | "end-dt6"
            ) {
                return Err(ConfigError::Validation(format!(
                    "routing segment-routing srv6 local-sid `{sid}` action `{}` must be end|end-dx4|end-dx6|end-dt4|end-dt6",
                    scfg.action
                )));
            }
        }
        for (pname, pcfg) in &sr.srv6.policy {
            if let Some(pfx) = &pcfg.prefix {
                validate_cidr("srv6 policy prefix", pfx)?;
            }
            if !matches!(pcfg.mode.as_str(), "encap" | "inline") {
                return Err(ConfigError::Validation(format!(
                    "routing segment-routing srv6 policy `{pname}` mode `{}` must be `encap` or `inline`",
                    pcfg.mode
                )));
            }
            for sid in &pcfg.sid_list {
                if sid.parse::<std::net::Ipv6Addr>().is_err() {
                    return Err(ConfigError::Validation(format!(
                        "routing segment-routing srv6 policy `{pname}` sid `{sid}` must be an IPv6 address"
                    )));
                }
            }
        }
        for (peer_ip, bfd) in &self.routing.bfd.peer {
            peer_ip.parse::<IpAddr>().map_err(|_| ConfigError::InvalidValue {
                field: "routing bfd peer".into(),
                value: peer_ip.clone(),
                reason: "expected valid IP address".into(),
            })?;
            if !bfd.disable {
                if bfd.min_tx_ms < 50 || bfd.min_rx_ms < 50 {
                    return Err(ConfigError::Validation(format!(
                        "routing bfd peer `{peer_ip}` min-tx/min-rx must be >= 50ms"
                    )));
                }
                if bfd.multiplier == 0 {
                    return Err(ConfigError::Validation(format!(
                        "routing bfd peer `{peer_ip}` multiplier must be >= 1"
                    )));
                }
            }
        }
        for (pname, plist) in &self.routing.prefix_list {
            for (&rnum, rule) in &plist.rule {
                validate_cidr(
                    &format!("routing prefix-list `{pname}` rule {rnum} prefix"),
                    &rule.prefix,
                )?;
                if let (Some(ge), Some(le)) = (rule.ge, rule.le)
                    && ge > le
                {
                    return Err(ConfigError::Validation(format!(
                        "routing prefix-list `{pname}` rule {rnum} ge ({ge}) > le ({le})"
                    )));
                }
            }
        }
        for (rname, rm) in &self.routing.route_map {
            for (&rnum, rule) in &rm.rule {
                if let Some(pl) = &rule.match_prefix_list
                    && !self.routing.prefix_list.contains_key(pl)
                {
                    return Err(ConfigError::Validation(format!(
                        "routing route-map `{rname}` rule {rnum} references unknown prefix-list `{pl}`"
                    )));
                }
                if let Some(c) = &rule.match_community
                    && parse_bgp_community(c).is_none()
                {
                    return Err(ConfigError::Validation(format!(
                        "routing route-map `{rname}` rule {rnum} invalid match-community `{c}` (expected AA:NN)"
                    )));
                }
                if let Some(c) = &rule.set_community
                    && parse_bgp_community(c).is_none()
                {
                    return Err(ConfigError::Validation(format!(
                        "routing route-map `{rname}` rule {rnum} invalid set-community `{c}` (expected AA:NN)"
                    )));
                }
            }
        }
        for (nh_ip, nh) in &self.routing.ecmp.nexthop {
            if !nh.disable && nh.weight == 0 {
                return Err(ConfigError::Validation(format!(
                    "routing ecmp next-hop `{nh_ip}` weight must be >= 1"
                )));
            }
        }
        for (wan_if, pd) in &self.routing.ipv6.dhcpv6_pd {
            if !pd.disable && !(48..=64).contains(&pd.prefix_len) {
                return Err(ConfigError::Validation(format!(
                    "routing ipv6 dhcpv6-pd `{wan_if}` prefix-length must be 48-64"
                )));
            }
        }

        if self.service.api.tls_cert.is_some() != self.service.api.tls_key.is_some() {
            return Err(ConfigError::Validation(
                "service api tls requires both `cert` and `key` paths to be set".into(),
            ));
        }

        if self.service.api.acme.enable && self.service.api.acme.domain.is_empty() {
            return Err(ConfigError::Validation(
                "service api acme requires at least one domain when enabled".into(),
            ));
        }
        for d in &self.service.api.acme.domain {
            let check_dom = d.strip_prefix("*.").unwrap_or(d);
            if d.starts_with("*.") && self.service.api.acme.challenge != AcmeChallengeType::Dns01 {
                return Err(ConfigError::Validation(format!(
                    "service api acme wildcard domain `{d}` requires `challenge dns-01`"
                )));
            }
            if check_dom.is_empty()
                || check_dom.chars().any(char::is_whitespace)
                || !check_dom.contains('.')
                || check_dom.parse::<std::net::IpAddr>().is_ok()
            {
                return Err(ConfigError::Validation(format!(
                    "service api acme domain `{d}` must be a valid FQDN"
                )));
            }
        }
        if self.service.api.acme.http_port == 0 {
            return Err(ConfigError::Validation(
                "service api acme http-port must be 1-65535".into(),
            ));
        }
        if self.service.api.acme.tls_alpn_port == 0 {
            return Err(ConfigError::Validation(
                "service api acme tls-alpn-port must be 1-65535".into(),
            ));
        }
        if let Some(url) = &self.service.api.acme.directory_url
            && !(url.starts_with("https://") || url.starts_with("http://"))
        {
            return Err(ConfigError::Validation(format!(
                "service api acme directory-url `{url}` must start with https:// or http://"
            )));
        }
        if self.service.api.acme.enable && self.service.api.acme.challenge == AcmeChallengeType::Dns01
        {
            let dns = &self.service.api.acme.dns;
            let Some(provider) = dns.provider else {
                return Err(ConfigError::Validation(
                    "service api acme with `challenge dns-01` requires `dns provider <cloudflare|duckdns|webhook>`".into(),
                ));
            };
            match provider {
                AcmeDnsProvider::Cloudflare | AcmeDnsProvider::Duckdns => {
                    if dns.api_token.as_deref().is_none_or(|t| t.trim().is_empty()) {
                        return Err(ConfigError::Validation(format!(
                            "service api acme dns provider `{}` requires `dns api-token`",
                            provider.as_str()
                        )));
                    }
                }
                AcmeDnsProvider::Webhook => {
                    let Some(url) = dns.webhook_url.as_deref() else {
                        return Err(ConfigError::Validation(
                            "service api acme dns provider `webhook` requires `dns webhook-url`".into(),
                        ));
                    };
                    if !(url.starts_with("https://") || url.starts_with("http://")) {
                        return Err(ConfigError::Validation(format!(
                            "service api acme dns webhook-url `{url}` must start with https:// or http://"
                        )));
                    }
                }
            }
        }

        for (peer_addr, peer) in &self.vpn.ipsec.site_to_site.peer {
            if peer.disable {
                continue;
            }
            if let Some(ike) = &peer.ike_group
                && !self.vpn.ipsec.ike_group.contains_key(ike)
            {
                return Err(ConfigError::Validation(format!(
                    "vpn ipsec site-to-site peer `{peer_addr}` references unknown ike-group `{ike}`"
                )));
            }
            if let Some(esp) = &peer.default_esp_group
                && !self.vpn.ipsec.esp_group.contains_key(esp)
            {
                return Err(ConfigError::Validation(format!(
                    "vpn ipsec site-to-site peer `{peer_addr}` references unknown default-esp-group `{esp}`"
                )));
            }
            if let Some(vti_name) = &peer.vti_bind {
                match self.interfaces.tunnel.get(vti_name) {
                    Some(t) if t.encapsulation == TunnelEncap::Vti && t.key.is_some() => {}
                    Some(t) if t.encapsulation != TunnelEncap::Vti => {
                        return Err(ConfigError::Validation(format!(
                            "vpn ipsec site-to-site peer `{peer_addr}` vti bind `{vti_name}` must reference a tunnel with `encapsulation vti`"
                        )));
                    }
                    Some(_) => {
                        return Err(ConfigError::Validation(format!(
                            "vpn ipsec site-to-site peer `{peer_addr}` vti bind `{vti_name}` requires `interfaces tunnel {vti_name} key <id>`"
                        )));
                    }
                    None => {
                        return Err(ConfigError::Validation(format!(
                            "vpn ipsec site-to-site peer `{peer_addr}` references unknown VTI interface `{vti_name}`"
                        )));
                    }
                }
            }
            for (&tid, tun) in &peer.tunnel {
                if tun.disable {
                    continue;
                }
                if let Some(esp) = &tun.esp_group
                    && !self.vpn.ipsec.esp_group.contains_key(esp)
                {
                    return Err(ConfigError::Validation(format!(
                        "vpn ipsec site-to-site peer `{peer_addr}` tunnel {tid} references unknown esp-group `{esp}`"
                    )));
                }
            }
        }

        Ok(())
    }

    fn zone_exists(&self, name: &str) -> bool {
        name == "local" || self.firewall.zones.contains_key(name)
    }
}

/// Core system settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SystemConfig {
    pub host_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub time_zone: Option<String>,
    pub login: LoginConfig,
    pub ntp: NtpConfig,
    pub ssh: SshConfig,
    pub syslog: SyslogConfig,
}

impl Default for SystemConfig {
    fn default() -> Self {
        Self {
            host_name: "bramble".to_owned(),
            domain_name: None,
            time_zone: None,
            login: LoginConfig::default(),
            ntp: NtpConfig::default(),
            ssh: SshConfig::default(),
            syslog: SyslogConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoginConfig {
    pub user: BTreeMap<String, UserConfig>,
    pub banner: BannerConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BannerConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_login: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub motd: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_login: Option<String>,
}

/// Privilege level of a local account.
///
/// Levels are a strict ladder: every `Operator` capability is also a `ReadOnly` capability plus
/// more, and `Admin` adds the rest. Use [`UserLevel::rank`] to compare rather than matching on
/// every variant at each call site.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum UserLevel {
    /// Operational `show` and diagnostic commands only. Cannot enter configuration mode, clear
    /// counters, or change system state.
    ReadOnly,
    /// Everything `ReadOnly` can do, plus clearing counters and leases, live monitoring, and
    /// taking configuration backups. Cannot enter configuration mode, flash an image, restore a
    /// backup, or reboot.
    Operator,
    /// Full control: configuration mode, image upgrades, restores, and reboot.
    ///
    /// This is the default so that an account defined before privilege levels existed keeps the
    /// access it had. Set a level explicitly on every account you add.
    #[default]
    Admin,
}

impl UserLevel {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadOnly => "read-only",
            Self::Operator => "operator",
            Self::Admin => "admin",
        }
    }

    /// Position on the privilege ladder: higher grants strictly more.
    #[must_use]
    pub fn rank(self) -> u8 {
        match self {
            Self::ReadOnly => 0,
            Self::Operator => 1,
            Self::Admin => 2,
        }
    }

    /// True when this level includes everything `required` allows.
    #[must_use]
    pub fn allows(self, required: UserLevel) -> bool {
        self.rank() >= required.rank()
    }

    pub fn parse(s: &str) -> Result<Self, ConfigError> {
        match s {
            "admin" => Ok(Self::Admin),
            "operator" => Ok(Self::Operator),
            "read-only" | "readonly" => Ok(Self::ReadOnly),
            other => Err(ConfigError::InvalidValue {
                field: "level".into(),
                value: other.into(),
                reason: "expected admin, operator, or read-only".into(),
            }),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct UserConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_password: Option<String>,
    pub ssh_keys: Vec<String>,
    /// Privilege level. Defaults to [`UserLevel::Admin`] so that configurations written before
    /// levels existed keep working unchanged.
    pub level: UserLevel,
    /// Require the user to rotate their password on next login (set on the seeded `admin` account).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub must_change_password: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NtpConfig {
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SshConfig {
    pub port: u16,
}

impl Default for SshConfig {
    fn default() -> Self {
        Self { port: 22 }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyslogConfig {
    pub host: BTreeMap<String, SyslogHostConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SyslogHostConfig {
    pub port: u16,
    pub level: SyslogLevel,
}

impl Default for SyslogHostConfig {
    fn default() -> Self {
        Self {
            port: 514,
            level: SyslogLevel::Info,
        }
    }
}

/// RFC 5424 syslog severity levels (0 = Emergency .. 7 = Debug).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum SyslogLevel {
    Emergency = 0,
    Alert = 1,
    Critical = 2,
    Error = 3,
    Warning = 4,
    Notice = 5,
    #[default]
    Info = 6,
    Debug = 7,
}

impl SyslogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Emergency => "emerg",
            Self::Alert => "alert",
            Self::Critical => "crit",
            Self::Error => "err",
            Self::Warning => "warning",
            Self::Notice => "notice",
            Self::Info => "info",
            Self::Debug => "debug",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "emerg" | "emergency" => Some(Self::Emergency),
            "alert" => Some(Self::Alert),
            "crit" | "critical" => Some(Self::Critical),
            "err" | "error" => Some(Self::Error),
            "warn" | "warning" => Some(Self::Warning),
            "notice" => Some(Self::Notice),
            "info" => Some(Self::Info),
            "debug" => Some(Self::Debug),
            _ => None,
        }
    }
}

/// Network interfaces configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct InterfacesConfig {
    pub ethernet: BTreeMap<String, EthernetConfig>,
    pub bonding: BTreeMap<String, BondingConfig>,
    pub bridge: BTreeMap<String, BridgeConfig>,
    pub wireguard: BTreeMap<String, WireGuardConfig>,
    pub tunnel: BTreeMap<String, TunnelConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EthernetConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Permanent factory MAC address used to pin this interface name at boot.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hw_id: Option<String>,
    /// Optional runtime MAC address override (spoofing).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub address: Vec<String>,
    pub vif: BTreeMap<u16, VlanConfig>,
    pub pppoe: BTreeMap<u16, PppoeConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VlanConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub address: Vec<String>,
    pub pppoe: BTreeMap<u16, PppoeConfig>,
}

/// Auto/none toggle for PPPoE default-route and name-server installation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PppoeAuto {
    #[default]
    Auto,
    None,
}

impl PppoeAuto {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::None => "none",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "auto" | "enable" | "true" => Some(Self::Auto),
            "none" | "disable" | "false" => Some(Self::None),
            _ => None,
        }
    }
}

/// PPPoE client (`pppoe <unit>`) configuration on an Ethernet, VLAN, or Bonding interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PppoeConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    pub default_route: PppoeAuto,
    pub name_server: PppoeAuto,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

impl Default for PppoeConfig {
    fn default() -> Self {
        Self {
            description: None,
            user_id: None,
            password: None,
            service_name: None,
            mtu: None,
            default_route: PppoeAuto::Auto,
            name_server: PppoeAuto::Auto,
            disable: false,
        }
    }
}

/// Linux bonding mode (defaults to `802.3ad` LACP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BondingMode {
    #[default]
    #[serde(rename = "802.3ad")]
    Ieee8023ad,
    #[serde(rename = "active-backup")]
    ActiveBackup,
    #[serde(rename = "balance-rr")]
    BalanceRr,
    #[serde(rename = "balance-xor")]
    BalanceXor,
    #[serde(rename = "broadcast")]
    Broadcast,
    #[serde(rename = "balance-tlb")]
    BalanceTlb,
    #[serde(rename = "balance-alb")]
    BalanceAlb,
}

impl BondingMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ieee8023ad => "802.3ad",
            Self::ActiveBackup => "active-backup",
            Self::BalanceRr => "balance-rr",
            Self::BalanceXor => "balance-xor",
            Self::Broadcast => "broadcast",
            Self::BalanceTlb => "balance-tlb",
            Self::BalanceAlb => "balance-alb",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "802.3ad" | "lacp" => Some(Self::Ieee8023ad),
            "active-backup" => Some(Self::ActiveBackup),
            "balance-rr" | "round-robin" => Some(Self::BalanceRr),
            "balance-xor" | "xor-hash" => Some(Self::BalanceXor),
            "broadcast" => Some(Self::Broadcast),
            "balance-tlb" | "transmit-load-balance" => Some(Self::BalanceTlb),
            "balance-alb" | "adaptive-load-balance" => Some(Self::BalanceAlb),
            _ => None,
        }
    }
}

/// Transmit hash policy for `802.3ad` and `balance-xor` bonding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum BondHashPolicy {
    #[serde(rename = "layer2")]
    Layer2,
    #[default]
    #[serde(rename = "layer2+3")]
    Layer2Plus3,
    #[serde(rename = "layer3+4")]
    Layer3Plus4,
    #[serde(rename = "encap2+3")]
    Encap2Plus3,
    #[serde(rename = "encap3+4")]
    Encap3Plus4,
}

impl BondHashPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Layer2 => "layer2",
            Self::Layer2Plus3 => "layer2+3",
            Self::Layer3Plus4 => "layer3+4",
            Self::Encap2Plus3 => "encap2+3",
            Self::Encap3Plus4 => "encap3+4",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "layer2" => Some(Self::Layer2),
            "layer2+3" => Some(Self::Layer2Plus3),
            "layer3+4" => Some(Self::Layer3Plus4),
            "encap2+3" => Some(Self::Encap2Plus3),
            "encap3+4" => Some(Self::Encap3Plus4),
            _ => None,
        }
    }
}

/// LACPDU transmission rate for `802.3ad` bonding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum LacpRate {
    #[default]
    Slow,
    Fast,
}

impl LacpRate {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Slow => "slow",
            Self::Fast => "fast",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "slow" => Some(Self::Slow),
            "fast" => Some(Self::Fast),
            _ => None,
        }
    }
}

/// Link aggregation (`interfaces bonding <bondX>`) configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BondingConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub mode: BondingMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash_policy: Option<BondHashPolicy>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lacp_rate: Option<LacpRate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub miimon: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub member: Vec<String>,
    pub address: Vec<String>,
    pub vif: BTreeMap<u16, VlanConfig>,
    pub pppoe: BTreeMap<u16, PppoeConfig>,
}

/// Layer-2 Ethernet bridge (`interfaces bridge <brX>`) configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BridgeConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub member: Vec<String>,
    pub address: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub address: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub private_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub peer: BTreeMap<String, WireGuardPeerConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WireGuardPeerConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub preshared_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub persistent_keepalive: Option<u16>,
    pub allowed_ips: Vec<String>,
}

/// Encapsulation protocol for an overlay tunnel interface (`interfaces tunnel <name>`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TunnelEncap {
    #[default]
    Gre,
    Vti,
    Vxlan,
}

impl TunnelEncap {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Gre => "gre",
            Self::Vti => "vti",
            Self::Vxlan => "vxlan",
        }
    }
}

/// Overlay tunnel interface configuration (`gre`, `vti`, `vxlan`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TunnelConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub encapsulation: TunnelEncap,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_ip: Option<String>,
    pub address: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vni: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttl: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

/// Zone-based firewall configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FlowtableOffloadMode {
    #[default]
    Off,
    Software,
    Hardware,
}

impl FlowtableOffloadMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Software => "software",
            Self::Hardware => "hardware",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SynFloodScope {
    /// Apply the SYN rate-limit rule globally on `input` and `forward` chains.
    #[default]
    Global,
    /// Apply the SYN rate-limit rule only on interfaces belonging to the `wan` zone.
    WanOnly,
}

impl SynFloodScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::WanOnly => "wan-only",
        }
    }
}

pub const DEFAULT_SYN_FLOOD_RATE: u64 = 25;
pub const DEFAULT_SYN_FLOOD_BURST: u32 = 50;

fn default_syn_flood_rate() -> u64 {
    DEFAULT_SYN_FLOOD_RATE
}

fn default_syn_flood_burst() -> u32 {
    DEFAULT_SYN_FLOOD_BURST
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallConfig {
    pub group: FirewallGroups,
    pub zones: BTreeMap<String, ZoneConfig>,
    /// Nested map: `policies[from_zone][to_zone]`.
    pub policies: BTreeMap<String, BTreeMap<String, PolicyConfig>>,
    /// External Dynamic Lists (EDLs) for periodic IP/CIDR blocklists/allowlists.
    pub edl: BTreeMap<String, EdlConfig>,
    /// GeoIP / ASN-based prefix sets.
    pub geoip: BTreeMap<String, GeoIpConfig>,
    /// FQDN-based firewall address objects (`firewall fqdn <name>`).
    pub fqdn: BTreeMap<String, FqdnObjectConfig>,
    /// Time-based firewall schedules (`firewall schedule <name>`).
    pub schedule: BTreeMap<String, FirewallScheduleConfig>,
    /// MikroTik-style staged port-knocking profiles (`firewall port-knocking <name>`).
    pub port_knocking: BTreeMap<String, PortKnockingConfig>,
    /// Drop excessive new TCP SYN packets on input/forward chains.
    pub syn_flood_protection: bool,
    /// Maximum sustained TCP SYN rate in packets/sec before dropping excess SYNs (default 25).
    #[serde(default = "default_syn_flood_rate")]
    pub syn_flood_rate: u64,
    /// Maximum burst of TCP SYN packets allowed above the sustained rate (default 50).
    #[serde(default = "default_syn_flood_burst")]
    pub syn_flood_burst: u32,
    /// Scope of SYN flood protection (`global` or `wan-only`).
    pub syn_flood_scope: SynFloodScope,
    /// Drop bogon/martian source IPs arriving on WAN zone interfaces.
    pub wan_bogon_protection: bool,
    /// `nf_tables` flowtable fastpath offloading mode (`off`, `software`, `hardware`).
    pub flowtable_offload: FlowtableOffloadMode,
}

impl Default for FirewallConfig {
    fn default() -> Self {
        Self {
            group: FirewallGroups::default(),
            zones: BTreeMap::new(),
            policies: BTreeMap::new(),
            edl: BTreeMap::new(),
            geoip: BTreeMap::new(),
            fqdn: BTreeMap::new(),
            schedule: BTreeMap::new(),
            port_knocking: BTreeMap::new(),
            syn_flood_protection: false,
            syn_flood_rate: DEFAULT_SYN_FLOOD_RATE,
            syn_flood_burst: DEFAULT_SYN_FLOOD_BURST,
            syn_flood_scope: SynFloodScope::Global,
            wan_bogon_protection: false,
            flowtable_offload: FlowtableOffloadMode::Off,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GeoIpConfig {
    pub country: Vec<String>,
    pub asn: Vec<String>,
    pub refresh_hours: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for GeoIpConfig {
    fn default() -> Self {
        Self {
            country: Vec::new(),
            asn: Vec::new(),
            refresh_hours: 168,
            description: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EdlConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    pub refresh_hours: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for EdlConfig {
    fn default() -> Self {
        Self {
            url: None,
            refresh_hours: 24,
            description: None,
        }
    }
}

/// FQDN-based firewall address object (`firewall fqdn <name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FqdnObjectConfig {
    pub hostname: Vec<String>,
    pub refresh_secs: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for FqdnObjectConfig {
    fn default() -> Self {
        Self {
            hostname: Vec::new(),
            refresh_secs: 300,
            description: None,
        }
    }
}

/// Time-based firewall schedule (`firewall schedule <name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallScheduleConfig {
    pub days: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stop_time: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// MikroTik-style staged port-knocking profile (`firewall port-knocking <name>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortKnockingConfig {
    /// Ordered knock steps (`<port>`, `<port>/tcp`, or `<port>/udp`).
    pub sequence: Vec<String>,
    /// Optional ordered close/revoke sequence (`<port>`, `<port>/tcp`, or `<port>/udp`).
    pub close_sequence: Vec<String>,
    /// Seconds allowed between consecutive knocks before stage progress expires (default 15).
    pub sequence_timeout: u64,
    /// Seconds an unlocked source IP remains in the dynamic allowlist (default 300).
    pub open_duration: u64,
    /// Optional ingress interface restriction (e.g. `eth0`); if unset, listens on all interfaces.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for PortKnockingConfig {
    fn default() -> Self {
        Self {
            sequence: Vec::new(),
            close_sequence: Vec::new(),
            sequence_timeout: 15,
            open_duration: 300,
            interface: None,
            description: None,
        }
    }
}

/// Parse a knock step specification (`"7000"`, `"7000/tcp"`, `"8000/udp"`) into `(port, normalized_proto)`.
pub fn parse_knock_spec(spec: &str) -> Option<(u16, &'static str)> {
    let trimmed = spec.trim();
    let (port_s, proto_s) = match trimmed.split_once('/') {
        Some((p, pr)) => (p, pr),
        None => (trimmed, "tcp"),
    };
    let port: u16 = port_s.parse().ok()?;
    if port == 0 {
        return None;
    }
    let proto = match proto_s.to_ascii_lowercase().as_str() {
        "tcp" => "tcp",
        "udp" => "udp",
        _ => return None,
    };
    Some((port, proto))
}

/// Parse `"HH:MM"` (24-hour) into minutes since midnight (`0..1440`).
pub fn parse_hhmm(s: &str) -> Option<u16> {
    let (hh_s, mm_s) = s.split_once(':')?;
    if hh_s.len() != 2 || mm_s.len() != 2 {
        return None;
    }
    let hh: u16 = hh_s.parse().ok()?;
    let mm: u16 = mm_s.parse().ok()?;
    if hh < 24 && mm < 60 {
        Some(hh * 60 + mm)
    } else {
        None
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallGroups {
    pub address_group: BTreeMap<String, Vec<String>>,
    pub port_group: BTreeMap<String, Vec<String>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ZoneConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub interfaces: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FirewallAction {
    Accept,
    #[default]
    Drop,
    Reject,
}

impl std::fmt::Display for FirewallAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Accept => f.write_str("accept"),
            Self::Drop => f.write_str("drop"),
            Self::Reject => f.write_str("reject"),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyConfig {
    pub default_action: FirewallAction,
    pub rules: BTreeMap<u32, FirewallRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FirewallRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub action: FirewallAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    pub source: RuleEndpoint,
    pub destination: RuleEndpoint,
    /// Optional packet rate limit (packets/sec) for this rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rate_limit_per_sec: Option<u32>,
    /// Optional time-based schedule name (`firewall schedule <name>`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schedule: Option<String>,
    /// Temporarily disable this rule without deleting it (`set ... rule <n> disable`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleEndpoint {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub port: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub edl: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub geoip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fqdn: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port_knock: Option<String>,
}

/// Source and destination NAT configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NatConfig {
    pub source: BTreeMap<u32, SourceNatRule>,
    pub destination: BTreeMap<u32, DestNatRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SourceNatRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outbound_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub translation_address: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DestNatRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbound_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_port: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub translation_address: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub translation_port: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hairpin: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

/// Static, policy-based, and failover routing configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub r#static: BTreeMap<String, StaticRouteConfig>,
    pub table: BTreeMap<u32, RoutingTableConfig>,
    pub policy: BTreeMap<u32, PolicyRouteRule>,
    pub wan_failover: WanFailoverConfig,
    pub bgp: BTreeMap<u32, BgpAsConfig>,
    pub ospf: OspfConfig,
    pub ospfv3: Ospfv3Config,
    pub rip: RipConfig,
    pub ripng: RipngConfig,
    pub babel: BabelConfig,
    pub isis: IsisConfig,
    pub ecmp: EcmpConfig,
    pub ipv6: Ipv6RoutingConfig,
    pub bfd: BfdConfig,
    pub prefix_list: BTreeMap<String, PrefixListConfig>,
    pub route_map: BTreeMap<String, RouteMapConfig>,
    pub igmp_proxy: IgmpProxyConfig,
    pub mld_proxy: MldProxyConfig,
    pub pim: PimConfig,
    pub rpki: RpkiConfig,
    pub nhrp: NhrpConfig,
    pub mpls: MplsConfig,
    pub rsvp_te: RsvpTeConfig,
    pub segment_routing: SegmentRoutingConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StaticRouteConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distance: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

/// Custom routing table (`routing table <id> route <prefix>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingTableConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub route: BTreeMap<String, StaticRouteConfig>,
}

/// Policy-Based Routing rule (`routing policy rule <num>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PolicyRouteRule {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inbound_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

/// Dual-WAN / Multi-WAN failover with per-link health probes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WanFailoverConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub flush_conntrack: bool,
    pub interface: BTreeMap<String, WanInterfaceConfig>,
}

impl Default for WanFailoverConfig {
    fn default() -> Self {
        Self {
            enable: false,
            flush_conntrack: true,
            interface: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct WanInterfaceConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    pub priority: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_target: Option<String>,
    pub probe_mode: NetwatchMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe_port: Option<u16>,
    pub interval_secs: u64,
    pub fall_count: u32,
    pub rise_count: u32,
}

impl Default for WanInterfaceConfig {
    fn default() -> Self {
        Self {
            description: None,
            next_hop: None,
            priority: 10,
            probe_target: None,
            probe_mode: NetwatchMode::Icmp,
            probe_port: None,
            interval_secs: 5,
            fall_count: 3,
            rise_count: 2,
        }
    }
}

/// Built-in network services.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    pub dhcp_server: DhcpServerConfig,
    pub dns_forwarder: DnsForwarderConfig,
    pub netwatch: NetwatchConfig,
    pub ddns: BTreeMap<String, DdnsConfig>,
    pub netflow: NetflowConfig,
    pub qos: BTreeMap<String, QosInterfaceConfig>,
    pub vrrp: VrrpConfig,
    pub conntrack_sync: ConntrackSyncConfig,
    pub snmp: SnmpConfig,
    pub metrics: MetricsConfig,
    pub mdns: MdnsConfig,
    pub ssdp_relay: SsdpRelayConfig,
    pub api: ApiConfig,
}

/// VRRP active/passive high availability configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VrrpConfig {
    pub group: BTreeMap<String, VrrpGroupConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VrrpGroupConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrid: Option<u8>,
    pub priority: u8,
    pub advertise_interval: u8,
    pub preempt: bool,
    pub virtual_address: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

impl Default for VrrpGroupConfig {
    fn default() -> Self {
        Self {
            description: None,
            interface: None,
            vrid: None,
            priority: 100,
            advertise_interval: 1,
            preempt: true,
            virtual_address: Vec::new(),
            disable: false,
        }
    }
}

fn default_true() -> bool {
    true
}

/// Stateful conntrack synchronization across VRRP HA peers (`service conntrack-sync`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ConntrackSyncConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_address: Option<String>,
    pub port: u16,
    pub sync_interval_secs: u64,
    /// Shared secret authenticating (and encrypting in v3) the sync stream.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
    /// Encrypt sync batches with ChaCha20-Poly1305 (v3, default `true`). Set `false` for v2 HMAC-only.
    #[serde(default = "default_true")]
    pub encryption: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

impl Default for ConntrackSyncConfig {
    fn default() -> Self {
        Self {
            enable: false,
            interface: None,
            peer_address: None,
            port: 3780,
            sync_interval_secs: 1,
            secret: None,
            encryption: true,
            disable: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QosInterfaceConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overhead: Option<u16>,
    pub ack_filter: bool,
    pub host: BTreeMap<String, QosHostConfig>,
}

/// Per-host HTB + FQ-CoDel bandwidth shaping rule under `service qos interface <if> host <ip>`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct QosHostConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceil_download_mbps: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ceil_upload_mbps: Option<u32>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetflowVersion {
    V5,
    #[default]
    Ipfix,
}

impl NetflowVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V5 => "v5",
            Self::Ipfix => "ipfix",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetflowConfig {
    pub collectors: Vec<String>,
    pub version: NetflowVersion,
    pub interval_secs: u64,
    pub engine_id: u32,
}

impl Default for NetflowConfig {
    fn default() -> Self {
        Self {
            collectors: Vec::new(),
            version: NetflowVersion::Ipfix,
            interval_secs: 30,
            engine_id: 1,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DdnsProvider {
    Cloudflare,
    Duckdns,
    #[default]
    Generic,
}

impl DdnsProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare",
            Self::Duckdns => "duckdns",
            Self::Generic => "generic",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DdnsConfig {
    pub provider: DdnsProvider,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    pub interval_secs: u64,
}

impl Default for DdnsConfig {
    fn default() -> Self {
        Self {
            provider: DdnsProvider::Generic,
            hostname: None,
            token: None,
            zone: None,
            url: None,
            interface: None,
            interval_secs: 300,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DhcpServerConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrrp_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sync_peer: Option<String>,
    pub sync_port: u16,
    pub network: BTreeMap<String, DhcpNetworkConfig>,
}

impl Default for DhcpServerConfig {
    fn default() -> Self {
        Self {
            vrrp_group: None,
            sync_peer: None,
            sync_port: 6470,
            network: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DhcpNetworkConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub range_stop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_router: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub domain_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vrrp_group: Option<String>,
    pub dns_server: Vec<String>,
    pub ntp_server: Vec<String>,
    pub option: BTreeMap<u8, String>,
    pub static_mapping: BTreeMap<String, DhcpStaticMapping>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DhcpStaticMapping {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct DnsForwarderConfig {
    pub listen_address: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub listen_interface: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub listen_note: BTreeMap<String, String>,
    pub upstream: Vec<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub upstream_note: BTreeMap<String, String>,
    pub register_dhcp_leases: bool,
    pub block_domains: Vec<String>,
    pub blocklist_urls: Vec<String>,
    pub blocklist_refresh_hours: u64,
}

impl Default for DnsForwarderConfig {
    fn default() -> Self {
        Self {
            listen_address: Vec::new(),
            listen_interface: Vec::new(),
            listen_note: BTreeMap::new(),
            upstream: Vec::new(),
            upstream_note: BTreeMap::new(),
            register_dhcp_leases: false,
            block_domains: Vec::new(),
            blocklist_urls: Vec::new(),
            blocklist_refresh_hours: 24,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetwatchConfig {
    pub host: BTreeMap<String, NetwatchHostConfig>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NetwatchMode {
    #[default]
    Icmp,
    Tcp,
}

impl NetwatchMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Icmp => "icmp",
            Self::Tcp => "tcp",
        }
    }

    pub fn parse_str(s: &str) -> Option<Self> {
        match s {
            "icmp" => Some(Self::Icmp),
            "tcp" => Some(Self::Tcp),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetwatchHostConfig {
    pub interval_secs: u64,
    pub timeout_secs: u64,
    pub mode: NetwatchMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

impl Default for NetwatchHostConfig {
    fn default() -> Self {
        Self {
            interval_secs: 10,
            timeout_secs: 2,
            mode: NetwatchMode::Icmp,
            port: None,
            description: None,
        }
    }
}

/// Validate an IANA time zone name (e.g. `America/Chicago` or `UTC`).
pub fn validate_time_zone(value: &str) -> Result<chrono_tz::Tz, ConfigError> {
    value
        .parse::<chrono_tz::Tz>()
        .map_err(|_| ConfigError::InvalidValue {
            field: "system time-zone".into(),
            value: value.into(),
            reason: "expected a valid IANA time zone (e.g. America/Chicago, UTC)".into(),
        })
}

/// Validate an interface address string (`dhcp` or `<ip>/<prefix>`).
pub(crate) fn validate_interface_address(field: &str, value: &str) -> Result<(), ConfigError> {
    if value == "dhcp" {
        return Ok(());
    }
    validate_cidr(field, value)
}

/// Validate a CIDR string (`<ip>/<prefix>`).
pub(crate) fn validate_cidr(field: &str, value: &str) -> Result<(), ConfigError> {
    let Some((ip_str, prefix_str)) = value.split_once('/') else {
        return Err(ConfigError::InvalidValue {
            field: field.into(),
            value: value.into(),
            reason: "expected CIDR notation (e.g. 10.10.1.1/24)".into(),
        });
    };
    let ip: IpAddr = ip_str.parse().map_err(|_| ConfigError::InvalidValue {
        field: field.into(),
        value: value.into(),
        reason: "invalid IP address".into(),
    })?;
    let prefix: u8 = prefix_str.parse().map_err(|_| ConfigError::InvalidValue {
        field: field.into(),
        value: value.into(),
        reason: "invalid prefix length".into(),
    })?;
    let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
    if prefix > max_prefix {
        return Err(ConfigError::InvalidValue {
            field: field.into(),
            value: value.into(),
            reason: format!("prefix length must be <= {max_prefix}"),
        });
    }
    Ok(())
}

/// Validate a standalone IP address string.
pub(crate) fn validate_ip(field: &str, value: &str) -> Result<(), ConfigError> {
    value.parse::<IpAddr>().map_err(|_| ConfigError::InvalidValue {
        field: field.into(),
        value: value.into(),
        reason: "invalid IP address".into(),
    })?;
    Ok(())
}

/// Validate and normalize a 48-bit MAC address (`aa:bb:cc:dd:ee:ff`, `aa-bb-cc-dd-ee-ff`, or `aabbccddeeff`).
pub(crate) fn normalize_mac(field: &str, value: &str) -> Result<String, ConfigError> {
    let hex: String = if value.contains(':') {
        let parts: Vec<&str> = value.split(':').collect();
        if parts.len() != 6
            || !parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ConfigError::InvalidValue {
                field: field.into(),
                value: value.into(),
                reason: "expected 48-bit MAC (aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, or aabbccddeeff)"
                    .into(),
            });
        }
        parts.concat()
    } else if value.contains('-') {
        let parts: Vec<&str> = value.split('-').collect();
        if parts.len() != 6
            || !parts
                .iter()
                .all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            return Err(ConfigError::InvalidValue {
                field: field.into(),
                value: value.into(),
                reason: "expected 48-bit MAC (aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, or aabbccddeeff)"
                    .into(),
            });
        }
        parts.concat()
    } else if value.len() == 12 && value.bytes().all(|b| b.is_ascii_hexdigit()) {
        value.to_owned()
    } else {
        return Err(ConfigError::InvalidValue {
            field: field.into(),
            value: value.into(),
            reason: "expected 48-bit MAC (aa:bb:cc:dd:ee:ff, aa-bb-cc-dd-ee-ff, or aabbccddeeff)"
                .into(),
        });
    };

    let lower = hex.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    Ok(format!(
        "{}:{}:{}:{}:{}:{}",
        std::str::from_utf8(&bytes[0..2]).unwrap(),
        std::str::from_utf8(&bytes[2..4]).unwrap(),
        std::str::from_utf8(&bytes[4..6]).unwrap(),
        std::str::from_utf8(&bytes[6..8]).unwrap(),
        std::str::from_utf8(&bytes[8..10]).unwrap(),
        std::str::from_utf8(&bytes[10..12]).unwrap(),
    ))
}

/// SNMPv2c / SNMPv3 read-only agent configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<String>,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contact: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub community: BTreeMap<String, SnmpCommunityConfig>,
    pub v3: SnmpV3Config,
}

impl Default for SnmpConfig {
    fn default() -> Self {
        Self {
            listen_address: None,
            port: 161,
            contact: None,
            location: None,
            description: None,
            community: BTreeMap::new(),
            v3: SnmpV3Config::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpCommunityConfig {
    pub authorization: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<String>,
}

impl Default for SnmpCommunityConfig {
    fn default() -> Self {
        Self {
            authorization: "ro".into(),
            network: None,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpV3Config {
    pub user: BTreeMap<String, SnmpV3UserConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SnmpV3UserConfig {
    pub auth_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_password: Option<String>,
    pub priv_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub priv_password: Option<String>,
    pub mode: String,
}

impl Default for SnmpV3UserConfig {
    fn default() -> Self {
        Self {
            auth_type: "sha256".into(),
            auth_password: None,
            priv_type: "aes128".into(),
            priv_password: None,
            mode: "ro".into(),
        }
    }
}

/// Prometheus `/metrics` HTTP exporter configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MetricsConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<String>,
    pub port: u16,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen_address: None,
            port: 9100,
        }
    }
}

/// mDNS (`224.0.0.251:5353`) reflector configuration across VLANs/interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MdnsConfig {
    pub repeater: MdnsRepeaterConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MdnsRepeaterConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub interface: Vec<String>,
}

/// SSDP (`239.255.255.250:1900`) UPnP/DLNA relay configuration across VLANs/interfaces.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SsdpRelayConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub interface: Vec<String>,
}

/// BGP-4 autonomous system configuration (`routing bgp <asn>`).
pub const DEFAULT_BGP_GRACEFUL_RESTART_TIME: u16 = 120;

fn default_bgp_gr_time() -> u16 {
    DEFAULT_BGP_GRACEFUL_RESTART_TIME
}

/// TCP-AO (RFC 5925) MAC algorithm for BGP session authentication.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TcpAoAlgorithm {
    #[default]
    HmacSha1,
    Aes128Cmac,
    HmacSha256,
}

impl TcpAoAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac-sha1",
            Self::Aes128Cmac => "aes-128-cmac",
            Self::HmacSha256 => "hmac-sha256",
        }
    }

    /// Linux kernel `tcp_ao_add.alg_name` identifier.
    pub fn kernel_alg_name(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac(sha1)",
            Self::Aes128Cmac => "cmac(aes128)",
            Self::HmacSha256 => "hmac(sha256)",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BgpAsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    pub network: Vec<String>,
    pub ipv6_network: Vec<String>,
    /// Enable RFC 4724 BGP Graceful Restart capability and stale-route retention.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub graceful_restart: bool,
    /// RFC 4724 Restart Time in seconds (1..=4095, default 120).
    #[serde(default = "default_bgp_gr_time")]
    pub graceful_restart_time: u16,
    pub neighbor: BTreeMap<String, BgpNeighborConfig>,
    pub evpn: BgpEvpnConfig,
}

impl Default for BgpAsConfig {
    fn default() -> Self {
        Self {
            router_id: None,
            network: Vec::new(),
            ipv6_network: Vec::new(),
            graceful_restart: false,
            graceful_restart_time: DEFAULT_BGP_GRACEFUL_RESTART_TIME,
            neighbor: BTreeMap::new(),
            evpn: BgpEvpnConfig::default(),
        }
    }
}

/// BGP EVPN (RFC 7432 / RFC 8365) L2VPN VXLAN control-plane configuration (`routing bgp <asn> evpn`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BgpEvpnConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub advertise_all_vni: bool,
    pub vni: BTreeMap<u32, EvpnVniConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EvpnVniConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vxlan_interface: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rd: Option<String>,
    pub import_rt: Vec<String>,
    pub export_rt: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vtep_ip: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BgpNeighborConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_as: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ebgp_multihop: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bfd: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ipv6_unicast: bool,
    /// Enable L2VPN EVPN (AFI 25 / SAFI 70, RFC 7432) address family with this peer.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub evpn: bool,
    /// Enable RFC 8950 Extended Next Hop Encoding (IPv4 unicast over IPv6 next-hop / BGP Unnumbered).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub extended_nexthop: bool,
    /// Optional egress interface (required for link-local IPv6 / BGP Unnumbered peers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// Optional RFC 2385 TCP MD5 authentication password (1..=80 bytes).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    /// Optional RFC 5925 TCP-AO master key (1..=80 bytes; mutually exclusive with `password`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tcp_ao_key: Option<String>,
    /// RFC 5925 TCP-AO SendID (`0..=255`, default `0`).
    #[serde(default)]
    pub tcp_ao_send_id: u8,
    /// RFC 5925 TCP-AO RecvID (`0..=255`, default `0`).
    #[serde(default)]
    pub tcp_ao_recv_id: u8,
    /// RFC 5925 TCP-AO MAC algorithm (`hmac-sha1`, `aes-128-cmac`, `hmac-sha256`).
    #[serde(default)]
    pub tcp_ao_alg: TcpAoAlgorithm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_map_in: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route_map_out: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

/// BFD (RFC 5880) fast failover configuration (`routing bfd`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BfdConfig {
    pub peer: BTreeMap<String, BfdPeerConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BfdPeerConfig {
    pub min_tx_ms: u32,
    pub min_rx_ms: u32,
    pub multiplier: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_address: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

impl Default for BfdPeerConfig {
    fn default() -> Self {
        Self {
            min_tx_ms: 300,
            min_rx_ms: 300,
            multiplier: 3,
            source_address: None,
            disable: false,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PolicyAction {
    #[default]
    Permit,
    Deny,
}

impl PolicyAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permit => "permit",
            Self::Deny => "deny",
        }
    }
}

/// IP prefix-list (`routing prefix-list <name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrefixListConfig {
    pub rule: BTreeMap<u32, PrefixListRule>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PrefixListRule {
    pub action: PolicyAction,
    pub prefix: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ge: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub le: Option<u8>,
}

/// BGP route-map (`routing route-map <name>`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteMapConfig {
    pub rule: BTreeMap<u32, RouteMapRule>,
}

/// RFC 6811 RPKI Route Origin Validation state for BGP route-map matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RpkiState {
    Valid,
    Invalid,
    NotFound,
}

impl RpkiState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::Invalid => "invalid",
            Self::NotFound => "not-found",
        }
    }
}

/// RPKI-to-Router (RFC 8210) validator cache client configuration (`routing rpki`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RpkiConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub poll_interval_secs: u32,
    pub cache: BTreeMap<String, RpkiCacheConfig>,
}

impl Default for RpkiConfig {
    fn default() -> Self {
        Self {
            enable: false,
            poll_interval_secs: 300,
            cache: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RpkiCacheConfig {
    pub host: String,
    pub port: u16,
    pub preference: u8,
}

impl Default for RpkiCacheConfig {
    fn default() -> Self {
        Self {
            host: String::new(),
            port: 323,
            preference: 1,
        }
    }
}

/// NHRP (RFC 2332) dynamic multipoint GRE/IPsec overlay configuration (`routing nhrp`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NhrpConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub interface: BTreeMap<String, NhrpInterfaceConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NhrpInterfaceConfig {
    pub network_id: u32,
    pub holdtime: u16,
    pub nhs: Vec<String>,
    pub map: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authentication: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redirect: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub shortcut: bool,
}

impl Default for NhrpInterfaceConfig {
    fn default() -> Self {
        Self {
            network_id: 1,
            holdtime: 300,
            nhs: Vec::new(),
            map: BTreeMap::new(),
            authentication: None,
            redirect: false,
            shortcut: false,
        }
    }
}

/// MPLS & LDP (RFC 5036) label switching configuration (`routing mpls`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MplsConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub platform_labels: u32,
    pub interface: Vec<String>,
    pub ldp: MplsLdpConfig,
    pub static_lsp: BTreeMap<String, MplsStaticLspConfig>,
}

impl Default for MplsConfig {
    fn default() -> Self {
        Self {
            enable: false,
            platform_labels: 100_000,
            interface: Vec::new(),
            ldp: MplsLdpConfig::default(),
            static_lsp: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MplsLdpConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transport_address: Option<String>,
    pub hello_holdtime: u16,
    pub keepalive_holdtime: u16,
}

impl Default for MplsLdpConfig {
    fn default() -> Self {
        Self {
            enable: false,
            router_id: None,
            transport_address: None,
            hello_holdtime: 15,
            keepalive_holdtime: 180,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MplsStaticLspConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub in_label: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub out_label: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

/// RSVP-TE (RFC 3209) traffic engineering configuration (`routing rsvp-te`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RsvpTeConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    pub interface: Vec<String>,
    pub refresh_interval: u16,
    pub tunnel: BTreeMap<String, RsvpTeTunnelConfig>,
}

impl Default for RsvpTeConfig {
    fn default() -> Self {
        Self {
            enable: false,
            router_id: None,
            interface: Vec::new(),
            refresh_interval: 30,
            tunnel: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RsvpTeTunnelConfig {
    pub tunnel_id: u16,
    pub destination: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub bandwidth_kbps: u32,
    pub setup_priority: u8,
    pub hold_priority: u8,
    pub explicit_path: Vec<String>,
    pub record_route: bool,
}

impl Default for RsvpTeTunnelConfig {
    fn default() -> Self {
        Self {
            tunnel_id: 1,
            destination: String::new(),
            source: None,
            bandwidth_kbps: 0,
            setup_priority: 7,
            hold_priority: 7,
            explicit_path: Vec::new(),
            record_route: true,
        }
    }
}

/// Segment Routing — SR-MPLS & SRv6 (RFC 8402 / RFC 8986) configuration (`routing segment-routing`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SegmentRoutingConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub srgb_start: u32,
    pub srgb_range: u32,
    pub prefix_sid: BTreeMap<String, u32>,
    pub srv6: Srv6Config,
}

impl Default for SegmentRoutingConfig {
    fn default() -> Self {
        Self {
            enable: false,
            srgb_start: 16_000,
            srgb_range: 8_000,
            prefix_sid: BTreeMap::new(),
            srv6: Srv6Config::default(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Srv6Config {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    pub local_sid: BTreeMap<String, Srv6LocalSidConfig>,
    pub policy: BTreeMap<String, Srv6PolicyConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Srv6LocalSidConfig {
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub table: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
}

impl Default for Srv6LocalSidConfig {
    fn default() -> Self {
        Self {
            action: "end".into(),
            next_hop: None,
            table: None,
            interface: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Srv6PolicyConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    pub mode: String,
    pub sid_list: Vec<String>,
}

impl Default for Srv6PolicyConfig {
    fn default() -> Self {
        Self {
            prefix: None,
            mode: "encap".into(),
            sid_list: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RouteMapRule {
    pub action: PolicyAction,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_prefix_list: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_community: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub match_rpki: Option<RpkiState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_local_pref: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_med: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_community: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub set_as_path_prepend: Option<u8>,
}

/// Parse a standard BGP community `"AA:NN"` (RFC 1997) into `(asn_high, val_low)`.
pub fn parse_bgp_community(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once(':')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// OSPFv2 dynamic routing configuration (`routing ospf`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OspfConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    pub area: BTreeMap<String, OspfAreaConfig>,
    pub passive_interface: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_information_originate: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OspfAreaConfig {
    pub network: Vec<String>,
}

/// OSPFv3 (RFC 5340) IPv6 dynamic routing configuration (`routing ospfv3`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ospfv3Config {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    pub area: BTreeMap<String, Ospfv3AreaConfig>,
    pub passive_interface: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_information_originate: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ospfv3AreaConfig {
    pub interface: Vec<String>,
}

/// Interface role in IGMP proxy (`upstream` toward ISP/source, `downstream` toward LAN/VLANs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IgmpProxyRole {
    #[default]
    Downstream,
    Upstream,
    Disabled,
}

impl IgmpProxyRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Downstream => "downstream",
            Self::Upstream => "upstream",
            Self::Disabled => "disabled",
        }
    }
}

/// IGMPv2/v3 multicast proxy configuration (`routing igmp-proxy`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IgmpProxyConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub interface: BTreeMap<String, IgmpProxyInterfaceConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IgmpProxyInterfaceConfig {
    pub role: IgmpProxyRole,
    pub alt_subnet: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u8>,
}

/// MLDv2 (RFC 3810 / RFC 4605) IPv6 multicast proxy configuration (`routing mld-proxy`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MldProxyConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub interface: BTreeMap<String, MldProxyInterfaceConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct MldProxyInterfaceConfig {
    pub role: IgmpProxyRole,
    pub alt_subnet: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub threshold: Option<u8>,
}

/// PIM-SM Bootstrap Router (RFC 5059) dynamic RP discovery configuration (`routing pim bsr`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PimBsrConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub candidate_bsr: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bsr_address: Option<String>,
    pub bsr_priority: u8,
    pub hash_mask_len: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub candidate_rp: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rp_address: Option<String>,
    pub rp_priority: u8,
    pub rp_holdtime: u16,
    pub rp_group: Vec<String>,
}

impl Default for PimBsrConfig {
    fn default() -> Self {
        Self {
            enable: false,
            candidate_bsr: false,
            bsr_address: None,
            bsr_priority: 64,
            hash_mask_len: 30,
            candidate_rp: false,
            rp_address: None,
            rp_priority: 192,
            rp_holdtime: 150,
            rp_group: Vec::new(),
        }
    }
}

/// PIM-SM (RFC 7761) multicast routing configuration (`routing pim`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PimConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub rp: BTreeMap<String, PimRpConfig>,
    pub interface: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spt_threshold: Option<u32>,
    pub bsr: PimBsrConfig,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PimRpConfig {
    pub group: Vec<String>,
}

/// RIPng (RFC 2080) IPv6 dynamic routing configuration (`routing ripng`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RipngConfig {
    pub network: Vec<String>,
    pub interface: Vec<String>,
    pub passive_interface: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_information_originate: bool,
    pub update_interval: u16,
    pub route_timeout: u16,
}

impl Default for RipngConfig {
    fn default() -> Self {
        Self {
            network: Vec::new(),
            interface: Vec::new(),
            passive_interface: Vec::new(),
            default_information_originate: false,
            update_interval: 30,
            route_timeout: 180,
        }
    }
}

/// Babel (RFC 8966 / RFC 8967 HMAC / RFC 9229 IPv4-via-IPv6) routing configuration (`routing babel`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BabelConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub router_id: Option<String>,
    pub interface: BTreeMap<String, BabelInterfaceConfig>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_connected: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redistribute_static: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hmac_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hmac_key_id: Option<String>,
    pub ipv4_via_ipv6: bool,
}

impl Default for BabelConfig {
    fn default() -> Self {
        Self {
            enable: false,
            router_id: None,
            interface: BTreeMap::new(),
            redistribute_connected: false,
            redistribute_static: false,
            hmac_key: None,
            hmac_key_id: None,
            ipv4_via_ipv6: true,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct BabelInterfaceConfig {
    pub wired: bool,
    pub hello_interval_ms: u16,
    pub update_interval_ms: u16,
    pub rxcost: u16,
    pub split_horizon: bool,
}

impl Default for BabelInterfaceConfig {
    fn default() -> Self {
        Self {
            wired: true,
            hello_interval_ms: 4000,
            update_interval_ms: 16_000,
            rxcost: 96,
            split_horizon: true,
        }
    }
}

/// IS-IS routing level (`level-1`, `level-2`, or `level-1-2`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IsisLevel {
    Level1,
    Level2,
    #[default]
    Level12,
}

impl IsisLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Level1 => "level-1",
            Self::Level2 => "level-2",
            Self::Level12 => "level-1-2",
        }
    }
}

/// Validate an ISO Network Entity Title (NET) such as `49.0001.1921.6800.1001.00`.
pub fn is_valid_isis_net(net: &str) -> bool {
    let hex: String = net.chars().filter(|&c| c != '.').collect();
    if hex.len() < 16 || hex.len() > 40 || hex.len() % 2 != 0 {
        return false;
    }
    hex.chars().all(|c| c.is_ascii_hexdigit())
}

/// IS-IS (ISO/IEC 10589 / RFC 1195 / RFC 5308 / RFC 5120) routing configuration (`routing isis`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IsisConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<String>,
    pub level: IsisLevel,
    pub metric_style: String,
    pub multi_topology: bool,
    pub interface: BTreeMap<String, IsisInterfaceConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
}

impl Default for IsisConfig {
    fn default() -> Self {
        Self {
            enable: false,
            net: None,
            level: IsisLevel::Level12,
            metric_style: "wide".into(),
            multi_topology: true,
            interface: BTreeMap::new(),
            password: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IsisInterfaceConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub passive: bool,
    pub metric: u32,
    pub priority: u8,
    pub hello_interval: u16,
    pub hello_multiplier: u16,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub point_to_point: bool,
}

impl Default for IsisInterfaceConfig {
    fn default() -> Self {
        Self {
            passive: false,
            metric: 10,
            priority: 64,
            hello_interval: 10,
            hello_multiplier: 3,
            point_to_point: false,
        }
    }
}

/// RIPv2 dynamic routing configuration (`routing rip`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RipConfig {
    pub network: Vec<String>,
    pub interface: Vec<String>,
    pub passive_interface: Vec<String>,
    pub neighbor: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub default_information_originate: bool,
    pub update_interval: u16,
    pub route_timeout: u16,
}

impl Default for RipConfig {
    fn default() -> Self {
        Self {
            network: Vec::new(),
            interface: Vec::new(),
            passive_interface: Vec::new(),
            neighbor: Vec::new(),
            default_information_originate: false,
            update_interval: 30,
            route_timeout: 180,
        }
    }
}

/// ECMP / weighted multipath WAN load-balancing configuration (`routing ecmp`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EcmpConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub nexthop: BTreeMap<String, EcmpNexthopConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EcmpNexthopConfig {
    pub weight: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

impl Default for EcmpNexthopConfig {
    fn default() -> Self {
        Self {
            weight: 1,
            interface: None,
            disable: false,
        }
    }
}

/// IPv6 Router Advertisement (SLAAC/RDNSS) and DHCPv6-PD configuration (`routing ipv6`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6RoutingConfig {
    pub ra: BTreeMap<String, Ipv6RaConfig>,
    pub dhcpv6_pd: BTreeMap<String, Dhcpv6PdConfig>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Ipv6RaConfig {
    pub prefix: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub managed: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub other_config: bool,
    pub rdnss: Vec<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Dhcpv6PdConfig {
    pub prefix_len: u8,
    pub delegate_to: BTreeMap<String, u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

impl Default for Dhcpv6PdConfig {
    fn default() -> Self {
        Self {
            prefix_len: 56,
            delegate_to: BTreeMap::new(),
            disable: false,
        }
    }
}

/// REST & WebSocket Management API configuration (`service api`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ApiConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub listen_address: Option<String>,
    pub port: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_allow_origin: Option<String>,
    /// Permit plaintext HTTP when neither ACME nor static TLS is configured (default `false`: auto-generates persistent self-signed TLS).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_insecure_http: bool,
    /// Optional path to a static PEM certificate chain file (`service api tls cert`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_cert: Option<String>,
    /// Optional path to a static PEM private key file (`service api tls key`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tls_key: Option<String>,
    pub acme: AcmeConfig,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen_address: None,
            port: 8080,
            cors_allow_origin: None,
            allow_insecure_http: false,
            tls_cert: None,
            tls_key: None,
            acme: AcmeConfig::default(),
        }
    }
}

/// ACME challenge validation method (RFC 8555 / RFC 8737).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeChallengeType {
    #[default]
    Http01,
    Dns01,
    TlsAlpn01,
}

impl AcmeChallengeType {
    pub fn as_str(self) -> &'static str {
        match self {
            AcmeChallengeType::Http01 => "http-01",
            AcmeChallengeType::Dns01 => "dns-01",
            AcmeChallengeType::TlsAlpn01 => "tls-alpn-01",
        }
    }
}

/// DNS provider backend for ACME `dns-01` validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AcmeDnsProvider {
    Cloudflare,
    Duckdns,
    Webhook,
}

impl AcmeDnsProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            AcmeDnsProvider::Cloudflare => "cloudflare",
            AcmeDnsProvider::Duckdns => "duckdns",
            AcmeDnsProvider::Webhook => "webhook",
        }
    }
}

/// DNS-01 provider settings (`service api acme dns`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeDnsConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<AcmeDnsProvider>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub zone_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    pub propagation_delay: u64,
}

impl Default for AcmeDnsConfig {
    fn default() -> Self {
        Self {
            provider: None,
            api_token: None,
            zone_id: None,
            webhook_url: None,
            propagation_delay: 20,
        }
    }
}

/// ACME / Let's Encrypt automatic certificate provisioning (`service api acme`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AcmeConfig {
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub enable: bool,
    pub domain: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub directory_url: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub staging: bool,
    pub challenge: AcmeChallengeType,
    pub http_port: u16,
    pub tls_alpn_port: u16,
    pub dns: AcmeDnsConfig,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub state_dir: Option<String>,
}

impl Default for AcmeConfig {
    fn default() -> Self {
        Self {
            enable: false,
            domain: Vec::new(),
            email: None,
            directory_url: None,
            staging: false,
            challenge: AcmeChallengeType::Http01,
            http_port: 80,
            tls_alpn_port: 443,
            dns: AcmeDnsConfig::default(),
            state_dir: None,
        }
    }
}

/// Top-level VPN configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnConfig {
    pub ipsec: IpsecConfig,
}

/// IPsec IKEv1 / IKEv2 site-to-site VPN configuration.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecConfig {
    pub ike_group: BTreeMap<String, IkeGroupConfig>,
    pub esp_group: BTreeMap<String, EspGroupConfig>,
    pub site_to_site: IpsecSiteToSiteConfig,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IkeVersion {
    Ikev1,
    #[default]
    Ikev2,
}

impl IkeVersion {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ikev1 => "ikev1",
            Self::Ikev2 => "ikev2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IkeGroupConfig {
    pub lifetime: u32,
    pub key_exchange: IkeVersion,
    pub proposal: BTreeMap<u16, IkeProposalConfig>,
}

impl Default for IkeGroupConfig {
    fn default() -> Self {
        Self {
            lifetime: 28800,
            key_exchange: IkeVersion::Ikev2,
            proposal: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IkeProposalConfig {
    pub encryption: String,
    pub hash: String,
    pub dh_group: u16,
}

impl Default for IkeProposalConfig {
    fn default() -> Self {
        Self {
            encryption: "aes256".into(),
            hash: "sha256".into(),
            // 19 (ECP-256) is the only group the IKE implementation performs. The default used to
            // be 14, which was proposed on the wire while the key exchange was always P-256.
            dh_group: 19,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EspGroupConfig {
    pub lifetime: u32,
    pub pfs: String,
    pub proposal: BTreeMap<u16, EspProposalConfig>,
}

impl Default for EspGroupConfig {
    fn default() -> Self {
        Self {
            lifetime: 3600,
            // PFS requires a fresh Diffie-Hellman exchange at CHILD_SA rekey, and Bramble does not
            // implement CREATE_CHILD_SA at all, so `disable` is the only value that describes what
            // happens. The default used to be `dh-group14`, which described nothing.
            pfs: "disable".into(),
            proposal: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct EspProposalConfig {
    pub encryption: String,
    pub hash: String,
}

impl Default for EspProposalConfig {
    fn default() -> Self {
        Self {
            encryption: "aes256".into(),
            hash: "sha256".into(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecSiteToSiteConfig {
    pub peer: BTreeMap<String, IpsecPeerConfig>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IpsecConnectionType {
    #[default]
    Initiate,
    Respond,
}

impl IpsecConnectionType {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Initiate => "initiate",
            Self::Respond => "respond",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecAuthConfig {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_shared_secret: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_id: Option<String>,
}

impl Default for IpsecAuthConfig {
    fn default() -> Self {
        Self {
            mode: "pre-shared-secret".into(),
            pre_shared_secret: None,
            id: None,
            remote_id: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecPeerConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
    pub authentication: IpsecAuthConfig,
    pub connection_type: IpsecConnectionType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_esp_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ike_group: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_address: Option<String>,
    /// Optional VTI interface name (`interfaces tunnel <name>` with `encapsulation vti`) for
    /// route-based IPsec (`0.0.0.0/0 <-> 0.0.0.0/0` XFRM SAs/policies bound by `XFRMA_MARK`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vti_bind: Option<String>,
    pub tunnel: BTreeMap<u16, IpsecTunnelConfig>,
}

impl Default for IpsecPeerConfig {
    fn default() -> Self {
        Self {
            description: None,
            disable: false,
            authentication: IpsecAuthConfig::default(),
            connection_type: IpsecConnectionType::Initiate,
            default_esp_group: None,
            ike_group: None,
            local_address: None,
            vti_bind: None,
            tunnel: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecTunnelConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub esp_group: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable: bool,
}

/// Hash a plaintext password with Argon2id (PHC string format).
pub fn hash_password(plain: &str) -> Result<String, ConfigError> {
    use argon2::password_hash::{PasswordHasher, SaltString};
    use argon2::Argon2;
    use rand_core::OsRng;

    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(plain.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| ConfigError::Validation(format!("password hashing failed: {e}")))
}

/// Verify a plaintext password against a stored Argon2id PHC hash.
pub fn verify_password(hash: &str, candidate: &str) -> bool {
    use argon2::password_hash::{PasswordHash, PasswordVerifier};
    use argon2::Argon2;

    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(candidate.as_bytes(), &parsed)
        .is_ok()
}
