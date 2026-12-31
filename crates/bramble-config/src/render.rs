//! Multi-format configuration renderers (curly-brace, `set` commands, JSON, diff).

use std::collections::BTreeMap;
use std::fmt::Write;

use crate::schema::{Config, ConfigError, PppoeAuto, PppoeConfig, REDACTED, VlanConfig};

/// Leaf keywords in a `set ...` command line whose following value is a credential.
///
/// Used by [`redact_command_line`] so that line-oriented output (diffs in particular) can hide a
/// secret's value while still being derived from the real one, which is what lets a diff report
/// *that* a credential changed without disclosing it.
const SECRET_LEAF_TOKENS: &[&str] = &[
    "password",
    "plaintext-password",
    "encrypted-password",
    "private-key",
    "preshared-key",
    "plaintext-key",
    "pre-shared-secret",
    "auth-password",
    "priv-password",
    "tcp-ao-key",
    "token",
    "secret",
];

/// Truncate a rendered `set ...` line after a credential keyword, replacing the value with
/// [`REDACTED`]. Lines that set no credential are returned unchanged.
///
/// Matching is on the keyword, not on position, so a value containing spaces is still removed in
/// full. A configuration element that happens to be *named* one of these keywords is over-redacted
/// rather than leaked.
#[must_use]
pub fn redact_command_line(line: &str) -> String {
    let toks: Vec<&str> = line.split(' ').collect();
    for (i, tok) in toks.iter().enumerate() {
        if i + 1 < toks.len() && SECRET_LEAF_TOKENS.contains(tok) {
            // `quote` so the placeholder is spelled exactly as it would be had the value itself
            // been replaced before rendering, which is what `Config::redacted` does.
            return format!("{} {}", toks[..=i].join(" "), quote(REDACTED));
        }
    }
    line.to_owned()
}

fn quote(s: &str) -> String {
    if s.chars().all(|c| c.is_ascii_alphanumeric() || "-_./:".contains(c)) && !s.is_empty() {
        s.to_owned()
    } else {
        format!("\"{}\"", s.replace('\"', "\\\""))
    }
}

fn render_pppoe_curly(out: &mut String, indent: &str, pppoe: &BTreeMap<u16, PppoeConfig>) {
    for (unit, p) in pppoe {
        writeln!(out, "{indent}pppoe {unit} {{").ok();
        if let Some(desc) = &p.description {
            writeln!(out, "{indent}    description {}", quote(desc)).ok();
        }
        if let Some(uid) = &p.user_id {
            writeln!(out, "{indent}    user-id {}", quote(uid)).ok();
        }
        if p.password.is_some() {
            writeln!(out, "{indent}    password \"********\"").ok();
        }
        if let Some(svc) = &p.service_name {
            writeln!(out, "{indent}    service-name {}", quote(svc)).ok();
        }
        if let Some(mtu) = p.mtu {
            writeln!(out, "{indent}    mtu {mtu}").ok();
        }
        if p.default_route != PppoeAuto::Auto {
            writeln!(out, "{indent}    default-route {}", p.default_route.as_str()).ok();
        }
        if p.name_server != PppoeAuto::Auto {
            writeln!(out, "{indent}    name-server {}", p.name_server.as_str()).ok();
        }
        if p.disable {
            writeln!(out, "{indent}    disable").ok();
        }
        writeln!(out, "{indent}}}").ok();
    }
}

fn render_pppoe_commands(out: &mut String, prefix: &str, pppoe: &BTreeMap<u16, PppoeConfig>) {
    for (unit, p) in pppoe {
        if let Some(desc) = &p.description {
            writeln!(out, "set {prefix} pppoe {unit} description {}", quote(desc)).ok();
        }
        if let Some(uid) = &p.user_id {
            writeln!(out, "set {prefix} pppoe {unit} user-id {}", quote(uid)).ok();
        }
        if let Some(pw) = &p.password {
            writeln!(out, "set {prefix} pppoe {unit} password {}", quote(pw)).ok();
        }
        if let Some(svc) = &p.service_name {
            writeln!(out, "set {prefix} pppoe {unit} service-name {}", quote(svc)).ok();
        }
        if let Some(mtu) = p.mtu {
            writeln!(out, "set {prefix} pppoe {unit} mtu {mtu}").ok();
        }
        if p.default_route != PppoeAuto::Auto {
            writeln!(
                out,
                "set {prefix} pppoe {unit} default-route {}",
                p.default_route.as_str()
            )
            .ok();
        }
        if p.name_server != PppoeAuto::Auto {
            writeln!(
                out,
                "set {prefix} pppoe {unit} name-server {}",
                p.name_server.as_str()
            )
            .ok();
        }
        if p.disable {
            writeln!(out, "set {prefix} pppoe {unit} disable").ok();
        }
    }
}

fn render_vif_curly(out: &mut String, vif: &BTreeMap<u16, VlanConfig>) {
    for (vid, vlan) in vif {
        writeln!(out, "        vif {vid} {{").ok();
        if let Some(desc) = &vlan.description {
            writeln!(out, "            description {}", quote(desc)).ok();
        }
        if let Some(mtu) = vlan.mtu {
            writeln!(out, "            mtu {mtu}").ok();
        }
        if vlan.disable {
            writeln!(out, "            disable").ok();
        }
        for addr in &vlan.address {
            writeln!(out, "            address {}", quote(addr)).ok();
        }
        render_pppoe_curly(out, "            ", &vlan.pppoe);
        writeln!(out, "        }}").ok();
    }
}

fn render_vif_commands(out: &mut String, prefix: &str, vif: &BTreeMap<u16, VlanConfig>) {
    for (vid, vlan) in vif {
        if let Some(desc) = &vlan.description {
            writeln!(out, "set {prefix} vif {vid} description {}", quote(desc)).ok();
        }
        if let Some(mtu) = vlan.mtu {
            writeln!(out, "set {prefix} vif {vid} mtu {mtu}").ok();
        }
        if vlan.disable {
            writeln!(out, "set {prefix} vif {vid} disable").ok();
        }
        for addr in &vlan.address {
            writeln!(out, "set {prefix} vif {vid} address {}", quote(addr)).ok();
        }
        render_pppoe_commands(out, &format!("{prefix} vif {vid}"), &vlan.pppoe);
    }
}

/// Render the configuration in VyOS/JunOS curly-brace format.
pub fn render_curly(config: &Config) -> String {
    let mut out = String::new();

    // system
    writeln!(out, "system {{").ok();
    writeln!(out, "    host-name {}", quote(&config.system.host_name)).ok();
    if let Some(d) = &config.system.domain_name {
        writeln!(out, "    domain-name {}", quote(d)).ok();
    }
    if let Some(tz) = &config.system.time_zone {
        writeln!(out, "    time-zone {}", quote(tz)).ok();
    }
    let b = &config.system.login.banner;
    if !config.system.login.user.is_empty()
        || b.pre_login.is_some()
        || b.motd.is_some()
        || b.post_login.is_some()
    {
        writeln!(out, "    login {{").ok();
        if b.pre_login.is_some() || b.motd.is_some() || b.post_login.is_some() {
            writeln!(out, "        banner {{").ok();
            if let Some(t) = &b.pre_login {
                writeln!(out, "            pre-login {}", quote(&t.replace('\n', "\\n"))).ok();
            }
            if let Some(t) = &b.motd {
                writeln!(out, "            motd {}", quote(&t.replace('\n', "\\n"))).ok();
            }
            if let Some(t) = &b.post_login {
                writeln!(out, "            post-login {}", quote(&t.replace('\n', "\\n"))).ok();
            }
            writeln!(out, "        }}").ok();
        }
        for (uname, user) in &config.system.login.user {
            writeln!(out, "        user {uname} {{").ok();
            if user.encrypted_password.is_some() {
                writeln!(out, "            encrypted-password <redacted>").ok();
            }
            writeln!(out, "            level {}", user.level.as_str()).ok();
            if user.must_change_password {
                writeln!(out, "            must-change-password true").ok();
            }
            for k in &user.ssh_keys {
                writeln!(out, "            ssh-key {}", quote(k)).ok();
            }
            writeln!(out, "        }}").ok();
        }
        writeln!(out, "    }}").ok();
    }
    if !config.system.ntp.servers.is_empty() {
        writeln!(out, "    ntp {{").ok();
        for s in &config.system.ntp.servers {
            writeln!(out, "        server {}", quote(s)).ok();
        }
        writeln!(out, "    }}").ok();
    }
    writeln!(out, "    ssh {{").ok();
    writeln!(out, "        port {}", config.system.ssh.port).ok();
    writeln!(out, "    }}").ok();
    if !config.system.syslog.host.is_empty() {
        writeln!(out, "    syslog {{").ok();
        for (target, host) in &config.system.syslog.host {
            writeln!(out, "        host {target} {{").ok();
            writeln!(out, "            port {}", host.port).ok();
            writeln!(out, "            level {}", host.level.as_str()).ok();
            writeln!(out, "        }}").ok();
        }
        writeln!(out, "    }}").ok();
    }
    writeln!(out, "}}").ok();

    // interfaces
    if !config.interfaces.ethernet.is_empty()
        || !config.interfaces.bonding.is_empty()
        || !config.interfaces.bridge.is_empty()
        || !config.interfaces.wireguard.is_empty()
        || !config.interfaces.tunnel.is_empty()
    {
        writeln!(out, "interfaces {{").ok();
        for (name, eth) in &config.interfaces.ethernet {
            writeln!(out, "    ethernet {name} {{").ok();
            if let Some(desc) = &eth.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            if let Some(hw_id) = &eth.hw_id {
                writeln!(out, "        hw-id {}", quote(hw_id)).ok();
            }
            if let Some(mac) = &eth.mac {
                writeln!(out, "        mac {}", quote(mac)).ok();
            }
            if let Some(mtu) = eth.mtu {
                writeln!(out, "        mtu {mtu}").ok();
            }
            if eth.disable {
                writeln!(out, "        disable").ok();
            }
            for addr in &eth.address {
                writeln!(out, "        address {}", quote(addr)).ok();
            }
            render_vif_curly(&mut out, &eth.vif);
            render_pppoe_curly(&mut out, "        ", &eth.pppoe);
            writeln!(out, "    }}").ok();
        }
        for (name, bond) in &config.interfaces.bonding {
            writeln!(out, "    bonding {name} {{").ok();
            if let Some(desc) = &bond.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "        mode {}", bond.mode.as_str()).ok();
            if let Some(hp) = bond.hash_policy {
                writeln!(out, "        hash-policy {}", hp.as_str()).ok();
            }
            if let Some(rate) = bond.lacp_rate {
                writeln!(out, "        lacp-rate {}", rate.as_str()).ok();
            }
            if let Some(miimon) = bond.miimon {
                writeln!(out, "        miimon {miimon}").ok();
            }
            if let Some(mac) = &bond.mac {
                writeln!(out, "        mac {}", quote(mac)).ok();
            }
            if let Some(mtu) = bond.mtu {
                writeln!(out, "        mtu {mtu}").ok();
            }
            if bond.disable {
                writeln!(out, "        disable").ok();
            }
            for member in &bond.member {
                writeln!(out, "        member {member}").ok();
            }
            for addr in &bond.address {
                writeln!(out, "        address {}", quote(addr)).ok();
            }
            render_vif_curly(&mut out, &bond.vif);
            render_pppoe_curly(&mut out, "        ", &bond.pppoe);
            writeln!(out, "    }}").ok();
        }
        for (name, br) in &config.interfaces.bridge {
            writeln!(out, "    bridge {name} {{").ok();
            if let Some(desc) = &br.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            if br.stp {
                writeln!(out, "        stp true").ok();
            }
            if let Some(mac) = &br.mac {
                writeln!(out, "        mac {}", quote(mac)).ok();
            }
            if let Some(mtu) = br.mtu {
                writeln!(out, "        mtu {mtu}").ok();
            }
            if br.disable {
                writeln!(out, "        disable").ok();
            }
            for member in &br.member {
                writeln!(out, "        member {member}").ok();
            }
            for addr in &br.address {
                writeln!(out, "        address {}", quote(addr)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (name, wg) in &config.interfaces.wireguard {
            writeln!(out, "    wireguard {name} {{").ok();
            if let Some(desc) = &wg.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            for addr in &wg.address {
                writeln!(out, "        address {}", quote(addr)).ok();
            }
            if let Some(port) = wg.listen_port {
                writeln!(out, "        listen-port {port}").ok();
            }
            if wg.private_key.is_some() {
                writeln!(out, "        private-key <redacted>").ok();
            }
            if let Some(mtu) = wg.mtu {
                writeln!(out, "        mtu {mtu}").ok();
            }
            if wg.disable {
                writeln!(out, "        disable").ok();
            }
            for (pname, peer) in &wg.peer {
                writeln!(out, "        peer {pname} {{").ok();
                if let Some(pk) = &peer.public_key {
                    writeln!(out, "            public-key {}", quote(pk)).ok();
                }
                if peer.preshared_key.is_some() {
                    writeln!(out, "            preshared-key <redacted>").ok();
                }
                if let Some(ep) = &peer.endpoint {
                    writeln!(out, "            endpoint {}", quote(ep)).ok();
                }
                if let Some(ka) = peer.persistent_keepalive {
                    writeln!(out, "            persistent-keepalive {ka}").ok();
                }
                for ip in &peer.allowed_ips {
                    writeln!(out, "            allowed-ips {}", quote(ip)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (name, tun) in &config.interfaces.tunnel {
            writeln!(out, "    tunnel {name} {{").ok();
            if let Some(desc) = &tun.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "        encapsulation {}", tun.encapsulation.as_str()).ok();
            if let Some(lip) = &tun.local_ip {
                writeln!(out, "        local-ip {}", quote(lip)).ok();
            }
            if let Some(rip) = &tun.remote_ip {
                writeln!(out, "        remote-ip {}", quote(rip)).ok();
            }
            for addr in &tun.address {
                writeln!(out, "        address {}", quote(addr)).ok();
            }
            if let Some(k) = tun.key {
                writeln!(out, "        key {k}").ok();
            }
            if let Some(vni) = tun.vni {
                writeln!(out, "        vni {vni}").ok();
            }
            if let Some(port) = tun.port {
                writeln!(out, "        port {port}").ok();
            }
            if let Some(ttl) = tun.ttl {
                writeln!(out, "        ttl {ttl}").ok();
            }
            if let Some(mtu) = tun.mtu {
                writeln!(out, "        mtu {mtu}").ok();
            }
            if tun.disable {
                writeln!(out, "        disable").ok();
            }
            writeln!(out, "    }}").ok();
        }
        writeln!(out, "}}").ok();
    }

    // firewall
    if !config.firewall.zones.is_empty()
        || !config.firewall.policies.is_empty()
        || !config.firewall.group.address_group.is_empty()
        || !config.firewall.group.port_group.is_empty()
        || !config.firewall.edl.is_empty()
        || !config.firewall.geoip.is_empty()
        || !config.firewall.fqdn.is_empty()
        || !config.firewall.schedule.is_empty()
        || !config.firewall.port_knocking.is_empty()
        || config.firewall.syn_flood_protection
        || config.firewall.syn_flood_rate != crate::schema::DEFAULT_SYN_FLOOD_RATE
        || config.firewall.syn_flood_burst != crate::schema::DEFAULT_SYN_FLOOD_BURST
        || config.firewall.syn_flood_scope != crate::schema::SynFloodScope::Global
        || config.firewall.wan_bogon_protection
        || config.firewall.flowtable_offload != crate::schema::FlowtableOffloadMode::Off
    {
        writeln!(out, "firewall {{").ok();
        if config.firewall.syn_flood_protection {
            writeln!(out, "    syn-flood-protection enable").ok();
        }
        if config.firewall.syn_flood_rate != crate::schema::DEFAULT_SYN_FLOOD_RATE {
            writeln!(
                out,
                "    syn-flood-protection rate {}",
                config.firewall.syn_flood_rate
            )
            .ok();
        }
        if config.firewall.syn_flood_burst != crate::schema::DEFAULT_SYN_FLOOD_BURST {
            writeln!(
                out,
                "    syn-flood-protection burst {}",
                config.firewall.syn_flood_burst
            )
            .ok();
        }
        if config.firewall.syn_flood_scope != crate::schema::SynFloodScope::Global {
            writeln!(
                out,
                "    syn-flood-protection scope {}",
                config.firewall.syn_flood_scope.as_str()
            )
            .ok();
        }
        if config.firewall.wan_bogon_protection {
            writeln!(out, "    wan-bogon-protection enable").ok();
        }
        if config.firewall.flowtable_offload != crate::schema::FlowtableOffloadMode::Off {
            writeln!(
                out,
                "    flowtable-offload {}",
                config.firewall.flowtable_offload.as_str()
            )
            .ok();
        }
        if !config.firewall.group.address_group.is_empty()
            || !config.firewall.group.port_group.is_empty()
        {
            writeln!(out, "    group {{").ok();
            for (gname, members) in &config.firewall.group.address_group {
                writeln!(out, "        address-group {gname} {{").ok();
                for m in members {
                    writeln!(out, "            address {}", quote(m)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            for (gname, members) in &config.firewall.group.port_group {
                writeln!(out, "        port-group {gname} {{").ok();
                for m in members {
                    writeln!(out, "            port {}", quote(m)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (zname, zone) in &config.firewall.zones {
            writeln!(out, "    zone {zname} {{").ok();
            if let Some(desc) = &zone.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            for iface in &zone.interfaces {
                writeln!(out, "        interface {}", quote(iface)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (from_z, targets) in &config.firewall.policies {
            for (to_z, policy) in targets {
                writeln!(out, "    policy from {from_z} to {to_z} {{").ok();
                writeln!(out, "        default-action {}", policy.default_action).ok();
                for (rnum, rule) in &policy.rules {
                    writeln!(out, "        rule {rnum} {{").ok();
                    if let Some(desc) = &rule.description {
                        writeln!(out, "            description {}", quote(desc)).ok();
                    }
                    writeln!(out, "            action {}", rule.action).ok();
                    if let Some(proto) = &rule.protocol {
                        writeln!(out, "            protocol {}", quote(proto)).ok();
                    }
                    if rule.source.address.is_some()
                        || !rule.source.port.is_empty()
                        || rule.source.edl.is_some()
                        || rule.source.geoip.is_some()
                        || rule.source.fqdn.is_some()
                        || rule.source.port_knock.is_some()
                    {
                        writeln!(out, "            source {{").ok();
                        if let Some(addr) = &rule.source.address {
                            writeln!(out, "                address {}", quote(addr)).ok();
                        }
                        for p in &rule.source.port {
                            writeln!(out, "                port {}", quote(p)).ok();
                        }
                        if let Some(edl) = &rule.source.edl {
                            writeln!(out, "                edl {}", quote(edl)).ok();
                        }
                        if let Some(geo) = &rule.source.geoip {
                            writeln!(out, "                geoip {}", quote(geo)).ok();
                        }
                        if let Some(fq) = &rule.source.fqdn {
                            writeln!(out, "                fqdn {}", quote(fq)).ok();
                        }
                        if let Some(pk) = &rule.source.port_knock {
                            writeln!(out, "                port-knock {}", quote(pk)).ok();
                        }
                        writeln!(out, "            }}").ok();
                    }
                    if rule.destination.address.is_some()
                        || !rule.destination.port.is_empty()
                        || rule.destination.edl.is_some()
                        || rule.destination.geoip.is_some()
                        || rule.destination.fqdn.is_some()
                        || rule.destination.port_knock.is_some()
                    {
                        writeln!(out, "            destination {{").ok();
                        if let Some(addr) = &rule.destination.address {
                            writeln!(out, "                address {}", quote(addr)).ok();
                        }
                        for p in &rule.destination.port {
                            writeln!(out, "                port {}", quote(p)).ok();
                        }
                        if let Some(edl) = &rule.destination.edl {
                            writeln!(out, "                edl {}", quote(edl)).ok();
                        }
                        if let Some(geo) = &rule.destination.geoip {
                            writeln!(out, "                geoip {}", quote(geo)).ok();
                        }
                        if let Some(fq) = &rule.destination.fqdn {
                            writeln!(out, "                fqdn {}", quote(fq)).ok();
                        }
                        if let Some(pk) = &rule.destination.port_knock {
                            writeln!(out, "                port-knock {}", quote(pk)).ok();
                        }
                        writeln!(out, "            }}").ok();
                    }
                    if let Some(pps) = rule.rate_limit_per_sec {
                        writeln!(out, "            limit {pps}").ok();
                    }
                    if let Some(sched) = &rule.schedule {
                        writeln!(out, "            schedule {}", quote(sched)).ok();
                    }
                    if rule.disable {
                        writeln!(out, "            disable").ok();
                    }
                    writeln!(out, "        }}").ok();
                }
                writeln!(out, "    }}").ok();
            }
        }
        for (name, edl) in &config.firewall.edl {
            writeln!(out, "    edl {name} {{").ok();
            if let Some(u) = &edl.url {
                writeln!(out, "        url {}", quote(u)).ok();
            }
            writeln!(out, "        refresh {}", edl.refresh_hours).ok();
            if let Some(desc) = &edl.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (name, geo) in &config.firewall.geoip {
            writeln!(out, "    geoip {name} {{").ok();
            for cc in &geo.country {
                writeln!(out, "        country {}", quote(cc)).ok();
            }
            for asn in &geo.asn {
                writeln!(out, "        asn {}", quote(asn)).ok();
            }
            writeln!(out, "        refresh {}", geo.refresh_hours).ok();
            if let Some(desc) = &geo.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (name, fq) in &config.firewall.fqdn {
            writeln!(out, "    fqdn {name} {{").ok();
            for h in &fq.hostname {
                writeln!(out, "        hostname {}", quote(h)).ok();
            }
            if fq.refresh_secs != 300 {
                writeln!(out, "        refresh {}", fq.refresh_secs).ok();
            }
            if let Some(desc) = &fq.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (name, pk) in &config.firewall.port_knocking {
            writeln!(out, "    port-knocking {name} {{").ok();
            for step in &pk.sequence {
                writeln!(out, "        sequence {}", quote(step)).ok();
            }
            for step in &pk.close_sequence {
                writeln!(out, "        close-sequence {}", quote(step)).ok();
            }
            if pk.sequence_timeout != 15 {
                writeln!(out, "        sequence-timeout {}", pk.sequence_timeout).ok();
            }
            if pk.open_duration != 300 {
                writeln!(out, "        open-duration {}", pk.open_duration).ok();
            }
            if let Some(iface) = &pk.interface {
                writeln!(out, "        interface {}", quote(iface)).ok();
            }
            if let Some(desc) = &pk.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (name, sched) in &config.firewall.schedule {
            writeln!(out, "    schedule {name} {{").ok();
            for d in &sched.days {
                writeln!(out, "        days {}", quote(d)).ok();
            }
            if let Some(st) = &sched.start_time {
                writeln!(out, "        start-time {}", quote(st)).ok();
            }
            if let Some(sp) = &sched.stop_time {
                writeln!(out, "        stop-time {}", quote(sp)).ok();
            }
            if let Some(desc) = &sched.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            writeln!(out, "    }}").ok();
        }
        writeln!(out, "}}").ok();
    }

    // nat
    if !config.nat.source.is_empty() || !config.nat.destination.is_empty() {
        writeln!(out, "nat {{").ok();
        if !config.nat.source.is_empty() {
            writeln!(out, "    source {{").ok();
            for (rnum, rule) in &config.nat.source {
                writeln!(out, "        rule {rnum} {{").ok();
                if let Some(oif) = &rule.outbound_interface {
                    writeln!(out, "            outbound-interface {}", quote(oif)).ok();
                }
                if let Some(src) = &rule.source_address {
                    writeln!(out, "            source address {}", quote(src)).ok();
                }
                if let Some(tr) = &rule.translation_address {
                    writeln!(out, "            translation address {}", quote(tr)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.nat.destination.is_empty() {
            writeln!(out, "    destination {{").ok();
            for (rnum, rule) in &config.nat.destination {
                writeln!(out, "        rule {rnum} {{").ok();
                if let Some(desc) = &rule.description {
                    writeln!(out, "            description {}", quote(desc)).ok();
                }
                if let Some(iif) = &rule.inbound_interface {
                    writeln!(out, "            inbound-interface {}", quote(iif)).ok();
                }
                if let Some(proto) = &rule.protocol {
                    writeln!(out, "            protocol {}", quote(proto)).ok();
                }
                if let Some(da) = &rule.destination_address {
                    writeln!(out, "            destination address {}", quote(da)).ok();
                }
                if let Some(dp) = &rule.destination_port {
                    writeln!(out, "            destination port {}", quote(dp)).ok();
                }
                if let Some(ta) = &rule.translation_address {
                    writeln!(out, "            translation address {}", quote(ta)).ok();
                }
                if let Some(tp) = &rule.translation_port {
                    writeln!(out, "            translation port {}", quote(tp)).ok();
                }
                if rule.hairpin {
                    writeln!(out, "            hairpin true").ok();
                }
                if rule.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        writeln!(out, "}}").ok();
    }

    // routing
    let wf = &config.routing.wan_failover;
    let has_wf = wf.enable || !wf.flush_conntrack || !wf.interface.is_empty();
    let has_dyn = !config.routing.bgp.is_empty()
        || config.routing.ospfv3.router_id.is_some()
        || !config.routing.ospfv3.area.is_empty()
        || !config.routing.ospfv3.passive_interface.is_empty()
        || config.routing.ospfv3.default_information_originate
        || config.routing.igmp_proxy.enable
        || !config.routing.igmp_proxy.interface.is_empty()
        || config.routing.mld_proxy.enable
        || !config.routing.mld_proxy.interface.is_empty()
        || config.routing.pim.enable
        || !config.routing.pim.rp.is_empty()
        || !config.routing.pim.interface.is_empty()
        || config.routing.pim.bsr.enable
        || config.routing.pim.bsr.candidate_bsr
        || config.routing.pim.bsr.candidate_rp
        || config.routing.ospf.router_id.is_some()
        || !config.routing.ospf.area.is_empty()
        || !config.routing.rip.network.is_empty()
        || !config.routing.rip.interface.is_empty()
        || !config.routing.rip.neighbor.is_empty()
        || !config.routing.ripng.network.is_empty()
        || !config.routing.ripng.interface.is_empty()
        || !config.routing.ripng.passive_interface.is_empty()
        || config.routing.ripng.default_information_originate
        || config.routing.ripng.update_interval != 30
        || config.routing.ripng.route_timeout != 180
        || config.routing.babel.enable
        || !config.routing.babel.interface.is_empty()
        || config.routing.babel.router_id.is_some()
        || config.routing.babel.hmac_key.is_some()
        || config.routing.isis.enable
        || config.routing.isis.net.is_some()
        || !config.routing.isis.interface.is_empty()
        || config.routing.rpki.enable
        || !config.routing.rpki.cache.is_empty()
        || config.routing.nhrp.enable
        || !config.routing.nhrp.interface.is_empty()
        || config.routing.mpls.enable
        || config.routing.mpls.ldp.enable
        || !config.routing.mpls.interface.is_empty()
        || !config.routing.mpls.static_lsp.is_empty()
        || config.routing.rsvp_te.enable
        || !config.routing.rsvp_te.tunnel.is_empty()
        || config.routing.segment_routing.enable
        || config.routing.segment_routing.srv6.enable
        || !config.routing.segment_routing.prefix_sid.is_empty()
        || config.routing.ecmp.enable
        || !config.routing.ecmp.nexthop.is_empty()
        || !config.routing.ipv6.ra.is_empty()
        || !config.routing.ipv6.dhcpv6_pd.is_empty()
        || !config.routing.bfd.peer.is_empty()
        || !config.routing.prefix_list.is_empty()
        || !config.routing.route_map.is_empty();
    if !config.routing.r#static.is_empty()
        || !config.routing.table.is_empty()
        || !config.routing.policy.is_empty()
        || has_wf
        || has_dyn
    {
        writeln!(out, "routing {{").ok();
        if !config.routing.r#static.is_empty() {
            writeln!(out, "    static {{").ok();
            for (prefix, r) in &config.routing.r#static {
                writeln!(out, "        route {prefix} {{").ok();
                if let Some(nh) = &r.next_hop {
                    writeln!(out, "            next-hop {}", quote(nh)).ok();
                }
                if let Some(d) = r.distance {
                    writeln!(out, "            distance {d}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (tid, tbl) in &config.routing.table {
            writeln!(out, "    table {tid} {{").ok();
            if let Some(desc) = &tbl.description {
                writeln!(out, "        description {}", quote(desc)).ok();
            }
            for (prefix, r) in &tbl.route {
                writeln!(out, "        route {prefix} {{").ok();
                if let Some(nh) = &r.next_hop {
                    writeln!(out, "            next-hop {}", quote(nh)).ok();
                }
                if let Some(d) = r.distance {
                    writeln!(out, "            distance {d}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.routing.policy.is_empty() {
            writeln!(out, "    policy {{").ok();
            for (rnum, rule) in &config.routing.policy {
                writeln!(out, "        rule {rnum} {{").ok();
                if let Some(desc) = &rule.description {
                    writeln!(out, "            description {}", quote(desc)).ok();
                }
                if let Some(src) = &rule.source {
                    writeln!(out, "            source {}", quote(src)).ok();
                }
                if let Some(dst) = &rule.destination {
                    writeln!(out, "            destination {}", quote(dst)).ok();
                }
                if let Some(iif) = &rule.inbound_interface {
                    writeln!(out, "            inbound-interface {}", quote(iif)).ok();
                }
                if let Some(t) = rule.table {
                    writeln!(out, "            table {t}").ok();
                }
                if rule.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if has_wf {
            writeln!(out, "    wan-failover {{").ok();
            if wf.enable {
                writeln!(out, "        enable").ok();
            }
            if !wf.flush_conntrack {
                writeln!(out, "        flush-conntrack false").ok();
            }
            for (ifname, w) in &wf.interface {
                writeln!(out, "        interface {ifname} {{").ok();
                if let Some(nh) = &w.next_hop {
                    writeln!(out, "            next-hop {}", quote(nh)).ok();
                }
                writeln!(out, "            priority {}", w.priority).ok();
                if let Some(t) = &w.probe_target {
                    writeln!(out, "            probe-target {}", quote(t)).ok();
                }
                writeln!(out, "            probe-mode {}", w.probe_mode.as_str()).ok();
                if let Some(p) = w.probe_port {
                    writeln!(out, "            probe-port {p}").ok();
                }
                writeln!(out, "            interval {}", w.interval_secs).ok();
                writeln!(out, "            fall-count {}", w.fall_count).ok();
                writeln!(out, "            rise-count {}", w.rise_count).ok();
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (&asn, bgp) in &config.routing.bgp {
            writeln!(out, "    bgp {asn} {{").ok();
            if let Some(rid) = &bgp.router_id {
                writeln!(out, "        router-id {}", quote(rid)).ok();
            }
            for net in &bgp.network {
                writeln!(out, "        network {}", quote(net)).ok();
            }
            for net in &bgp.ipv6_network {
                writeln!(out, "        ipv6-network {}", quote(net)).ok();
            }
            if bgp.graceful_restart {
                writeln!(out, "        graceful-restart").ok();
            }
            if bgp.graceful_restart_time != crate::schema::DEFAULT_BGP_GRACEFUL_RESTART_TIME {
                writeln!(out, "        graceful-restart-time {}", bgp.graceful_restart_time).ok();
            }
            for (nip, nbr) in &bgp.neighbor {
                writeln!(out, "        neighbor {nip} {{").ok();
                if let Some(ras) = nbr.remote_as {
                    writeln!(out, "            remote-as {ras}").ok();
                }
                if let Some(d) = &nbr.description {
                    writeln!(out, "            description {}", quote(d)).ok();
                }
                if let Some(mh) = nbr.ebgp_multihop {
                    writeln!(out, "            ebgp-multihop {mh}").ok();
                }
                if nbr.bfd {
                    writeln!(out, "            bfd").ok();
                }
                if nbr.ipv6_unicast {
                    writeln!(out, "            ipv6-unicast").ok();
                }
                if nbr.evpn {
                    writeln!(out, "            evpn").ok();
                }
                if nbr.extended_nexthop {
                    writeln!(out, "            extended-nexthop").ok();
                }
                if let Some(ifn) = &nbr.interface {
                    writeln!(out, "            interface {}", quote(ifn)).ok();
                }
                if nbr.password.is_some() {
                    writeln!(out, "            password \"********\"").ok();
                }
                if nbr.tcp_ao_key.is_some() {
                    writeln!(out, "            tcp-ao-key \"********\"").ok();
                }
                if nbr.tcp_ao_send_id != 0 {
                    writeln!(out, "            tcp-ao-send-id {}", nbr.tcp_ao_send_id).ok();
                }
                if nbr.tcp_ao_recv_id != 0 {
                    writeln!(out, "            tcp-ao-recv-id {}", nbr.tcp_ao_recv_id).ok();
                }
                if nbr.tcp_ao_alg != crate::schema::TcpAoAlgorithm::HmacSha1 {
                    writeln!(out, "            tcp-ao-alg {}", nbr.tcp_ao_alg.as_str()).ok();
                }
                if let Some(rm) = &nbr.route_map_in {
                    writeln!(out, "            route-map-in {}", quote(rm)).ok();
                }
                if let Some(rm) = &nbr.route_map_out {
                    writeln!(out, "            route-map-out {}", quote(rm)).ok();
                }
                if nbr.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            let evpn = &bgp.evpn;
            if evpn.enable || evpn.advertise_all_vni || !evpn.vni.is_empty() {
                writeln!(out, "        evpn {{").ok();
                if evpn.enable {
                    writeln!(out, "            enable true").ok();
                }
                if evpn.advertise_all_vni {
                    writeln!(out, "            advertise-all-vni true").ok();
                }
                for (vni, vcfg) in &evpn.vni {
                    writeln!(out, "            vni {vni} {{").ok();
                    if let Some(vi) = &vcfg.vxlan_interface {
                        writeln!(out, "                vxlan-interface {}", quote(vi)).ok();
                    }
                    if let Some(rd) = &vcfg.rd {
                        writeln!(out, "                rd {}", quote(rd)).ok();
                    }
                    for rt in &vcfg.import_rt {
                        writeln!(out, "                import-rt {}", quote(rt)).ok();
                    }
                    for rt in &vcfg.export_rt {
                        writeln!(out, "                export-rt {}", quote(rt)).ok();
                    }
                    if let Some(ip) = &vcfg.vtep_ip {
                        writeln!(out, "                vtep-ip {}", quote(ip)).ok();
                    }
                    writeln!(out, "            }}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let ospf = &config.routing.ospf;
        if ospf.router_id.is_some()
            || !ospf.area.is_empty()
            || !ospf.passive_interface.is_empty()
            || ospf.default_information_originate
        {
            writeln!(out, "    ospf {{").ok();
            if let Some(rid) = &ospf.router_id {
                writeln!(out, "        router-id {}", quote(rid)).ok();
            }
            for (aid, area) in &ospf.area {
                writeln!(out, "        area {aid} {{").ok();
                for net in &area.network {
                    writeln!(out, "            network {}", quote(net)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            for iface in &ospf.passive_interface {
                writeln!(out, "        passive-interface {}", quote(iface)).ok();
            }
            if ospf.default_information_originate {
                writeln!(out, "        default-information originate").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let ospfv3 = &config.routing.ospfv3;
        if ospfv3.router_id.is_some()
            || !ospfv3.area.is_empty()
            || !ospfv3.passive_interface.is_empty()
            || ospfv3.default_information_originate
        {
            writeln!(out, "    ospfv3 {{").ok();
            if let Some(rid) = &ospfv3.router_id {
                writeln!(out, "        router-id {}", quote(rid)).ok();
            }
            for (aid, area) in &ospfv3.area {
                writeln!(out, "        area {aid} {{").ok();
                for iface in &area.interface {
                    writeln!(out, "            interface {}", quote(iface)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            for iface in &ospfv3.passive_interface {
                writeln!(out, "        passive-interface {}", quote(iface)).ok();
            }
            if ospfv3.default_information_originate {
                writeln!(out, "        default-information originate").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let igmp = &config.routing.igmp_proxy;
        if igmp.enable || !igmp.interface.is_empty() {
            writeln!(out, "    igmp-proxy {{").ok();
            if igmp.enable {
                writeln!(out, "        enable true").ok();
            }
            for (ifn, icfg) in &igmp.interface {
                writeln!(out, "        interface {ifn} {{").ok();
                writeln!(out, "            role {}", icfg.role.as_str()).ok();
                for sub in &icfg.alt_subnet {
                    writeln!(out, "            alt-subnet {}", quote(sub)).ok();
                }
                if let Some(t) = icfg.threshold {
                    writeln!(out, "            threshold {t}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let mld = &config.routing.mld_proxy;
        if mld.enable || !mld.interface.is_empty() {
            writeln!(out, "    mld-proxy {{").ok();
            if mld.enable {
                writeln!(out, "        enable true").ok();
            }
            for (ifn, icfg) in &mld.interface {
                writeln!(out, "        interface {ifn} {{").ok();
                writeln!(out, "            role {}", icfg.role.as_str()).ok();
                for sub in &icfg.alt_subnet {
                    writeln!(out, "            alt-subnet {}", quote(sub)).ok();
                }
                if let Some(t) = icfg.threshold {
                    writeln!(out, "            threshold {t}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let pim = &config.routing.pim;
        let bsr = &pim.bsr;
        let has_bsr = bsr.enable
            || bsr.candidate_bsr
            || bsr.bsr_address.is_some()
            || bsr.bsr_priority != 64
            || bsr.hash_mask_len != 30
            || bsr.candidate_rp
            || bsr.rp_address.is_some()
            || bsr.rp_priority != 192
            || bsr.rp_holdtime != 150
            || !bsr.rp_group.is_empty();
        if pim.enable || !pim.rp.is_empty() || !pim.interface.is_empty() || pim.spt_threshold.is_some() || has_bsr {
            writeln!(out, "    pim {{").ok();
            if pim.enable {
                writeln!(out, "        enable true").ok();
            }
            for ifn in &pim.interface {
                writeln!(out, "        interface {}", quote(ifn)).ok();
            }
            for (rp, rcfg) in &pim.rp {
                writeln!(out, "        rp {rp} {{").ok();
                for grp in &rcfg.group {
                    writeln!(out, "            group {}", quote(grp)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            if let Some(spt) = pim.spt_threshold {
                writeln!(out, "        spt-threshold {spt}").ok();
            }
            if has_bsr {
                writeln!(out, "        bsr {{").ok();
                if bsr.enable {
                    writeln!(out, "            enable true").ok();
                }
                if bsr.candidate_bsr {
                    writeln!(out, "            candidate-bsr true").ok();
                }
                if let Some(addr) = &bsr.bsr_address {
                    writeln!(out, "            bsr-address {}", quote(addr)).ok();
                }
                if bsr.bsr_priority != 64 {
                    writeln!(out, "            bsr-priority {}", bsr.bsr_priority).ok();
                }
                if bsr.hash_mask_len != 30 {
                    writeln!(out, "            hash-mask-len {}", bsr.hash_mask_len).ok();
                }
                if bsr.candidate_rp {
                    writeln!(out, "            candidate-rp true").ok();
                }
                if let Some(addr) = &bsr.rp_address {
                    writeln!(out, "            rp-address {}", quote(addr)).ok();
                }
                if bsr.rp_priority != 192 {
                    writeln!(out, "            rp-priority {}", bsr.rp_priority).ok();
                }
                if bsr.rp_holdtime != 150 {
                    writeln!(out, "            rp-holdtime {}", bsr.rp_holdtime).ok();
                }
                for grp in &bsr.rp_group {
                    writeln!(out, "            rp-group {}", quote(grp)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let rip = &config.routing.rip;
        if !rip.network.is_empty()
            || !rip.interface.is_empty()
            || !rip.passive_interface.is_empty()
            || !rip.neighbor.is_empty()
            || rip.default_information_originate
            || rip.update_interval != 30
            || rip.route_timeout != 180
        {
            writeln!(out, "    rip {{").ok();
            for net in &rip.network {
                writeln!(out, "        network {}", quote(net)).ok();
            }
            for iface in &rip.interface {
                writeln!(out, "        interface {}", quote(iface)).ok();
            }
            for iface in &rip.passive_interface {
                writeln!(out, "        passive-interface {}", quote(iface)).ok();
            }
            for nbr in &rip.neighbor {
                writeln!(out, "        neighbor {}", quote(nbr)).ok();
            }
            if rip.default_information_originate {
                writeln!(out, "        default-information originate").ok();
            }
            if rip.update_interval != 30 || rip.route_timeout != 180 {
                writeln!(out, "        timers {{").ok();
                writeln!(out, "            update {}", rip.update_interval).ok();
                writeln!(out, "            timeout {}", rip.route_timeout).ok();
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let ripng = &config.routing.ripng;
        if !ripng.network.is_empty()
            || !ripng.interface.is_empty()
            || !ripng.passive_interface.is_empty()
            || ripng.default_information_originate
            || ripng.update_interval != 30
            || ripng.route_timeout != 180
        {
            writeln!(out, "    ripng {{").ok();
            for net in &ripng.network {
                writeln!(out, "        network {}", quote(net)).ok();
            }
            for iface in &ripng.interface {
                writeln!(out, "        interface {}", quote(iface)).ok();
            }
            for iface in &ripng.passive_interface {
                writeln!(out, "        passive-interface {}", quote(iface)).ok();
            }
            if ripng.default_information_originate {
                writeln!(out, "        default-information originate").ok();
            }
            if ripng.update_interval != 30 || ripng.route_timeout != 180 {
                writeln!(out, "        timers {{").ok();
                writeln!(out, "            update {}", ripng.update_interval).ok();
                writeln!(out, "            timeout {}", ripng.route_timeout).ok();
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let babel = &config.routing.babel;
        if babel.enable
            || !babel.interface.is_empty()
            || babel.router_id.is_some()
            || babel.redistribute_connected
            || babel.redistribute_static
            || babel.hmac_key.is_some()
            || babel.hmac_key_id.is_some()
            || !babel.ipv4_via_ipv6
        {
            writeln!(out, "    babel {{").ok();
            if babel.enable {
                writeln!(out, "        enable true").ok();
            }
            if let Some(rid) = &babel.router_id {
                writeln!(out, "        router-id {}", quote(rid)).ok();
            }
            if babel.redistribute_connected {
                writeln!(out, "        redistribute-connected true").ok();
            }
            if babel.redistribute_static {
                writeln!(out, "        redistribute-static true").ok();
            }
            if babel.hmac_key.is_some() {
                writeln!(out, "        hmac-key \"********\"").ok();
            }
            if let Some(kid) = &babel.hmac_key_id {
                writeln!(out, "        hmac-key-id {}", quote(kid)).ok();
            }
            if !babel.ipv4_via_ipv6 {
                writeln!(out, "        ipv4-via-ipv6 false").ok();
            }
            for (ifn, icfg) in &babel.interface {
                writeln!(out, "        interface {ifn} {{").ok();
                if !icfg.wired {
                    writeln!(out, "            wired false").ok();
                }
                if icfg.hello_interval_ms != 4000 {
                    writeln!(out, "            hello-interval-ms {}", icfg.hello_interval_ms).ok();
                }
                if icfg.update_interval_ms != 16_000 {
                    writeln!(out, "            update-interval-ms {}", icfg.update_interval_ms).ok();
                }
                if icfg.rxcost != 96 {
                    writeln!(out, "            rxcost {}", icfg.rxcost).ok();
                }
                if !icfg.split_horizon {
                    writeln!(out, "            split-horizon false").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let isis = &config.routing.isis;
        if isis.enable
            || isis.net.is_some()
            || !isis.interface.is_empty()
            || isis.level != crate::schema::IsisLevel::Level12
            || isis.metric_style != "wide"
            || !isis.multi_topology
            || isis.password.is_some()
        {
            writeln!(out, "    isis {{").ok();
            if isis.enable {
                writeln!(out, "        enable true").ok();
            }
            if let Some(net) = &isis.net {
                writeln!(out, "        net {}", quote(net)).ok();
            }
            if isis.level != crate::schema::IsisLevel::Level12 {
                writeln!(out, "        level {}", isis.level.as_str()).ok();
            }
            if isis.metric_style != "wide" {
                writeln!(out, "        metric-style {}", quote(&isis.metric_style)).ok();
            }
            if !isis.multi_topology {
                writeln!(out, "        multi-topology false").ok();
            }
            if isis.password.is_some() {
                writeln!(out, "        password \"********\"").ok();
            }
            for (ifn, icfg) in &isis.interface {
                writeln!(out, "        interface {ifn} {{").ok();
                if icfg.passive {
                    writeln!(out, "            passive true").ok();
                }
                if icfg.metric != 10 {
                    writeln!(out, "            metric {}", icfg.metric).ok();
                }
                if icfg.priority != 64 {
                    writeln!(out, "            priority {}", icfg.priority).ok();
                }
                if icfg.hello_interval != 10 {
                    writeln!(out, "            hello-interval {}", icfg.hello_interval).ok();
                }
                if icfg.hello_multiplier != 3 {
                    writeln!(out, "            hello-multiplier {}", icfg.hello_multiplier).ok();
                }
                if icfg.point_to_point {
                    writeln!(out, "            point-to-point true").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let ecmp = &config.routing.ecmp;
        if ecmp.enable || !ecmp.nexthop.is_empty() {
            writeln!(out, "    ecmp {{").ok();
            if ecmp.enable {
                writeln!(out, "        enable true").ok();
            }
            for (nh_ip, nh) in &ecmp.nexthop {
                writeln!(out, "        next-hop {nh_ip} {{").ok();
                writeln!(out, "            weight {}", nh.weight).ok();
                if let Some(i) = &nh.interface {
                    writeln!(out, "            interface {}", quote(i)).ok();
                }
                if nh.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let v6 = &config.routing.ipv6;
        if !v6.ra.is_empty() || !v6.dhcpv6_pd.is_empty() {
            writeln!(out, "    ipv6 {{").ok();
            for (iface, ra) in &v6.ra {
                writeln!(out, "        ra {iface} {{").ok();
                for p in &ra.prefix {
                    writeln!(out, "            prefix {}", quote(p)).ok();
                }
                if ra.managed {
                    writeln!(out, "            managed true").ok();
                }
                if ra.other_config {
                    writeln!(out, "            other-config true").ok();
                }
                for r in &ra.rdnss {
                    writeln!(out, "            rdnss {}", quote(r)).ok();
                }
                if ra.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            for (wan, pd) in &v6.dhcpv6_pd {
                writeln!(out, "        dhcpv6-pd {wan} {{").ok();
                writeln!(out, "            prefix-length {}", pd.prefix_len).ok();
                for (lan, sla) in &pd.delegate_to {
                    writeln!(out, "            interface {lan} sla-id {sla}").ok();
                }
                if pd.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.routing.bfd.peer.is_empty() {
            writeln!(out, "    bfd {{").ok();
            for (pip, bp) in &config.routing.bfd.peer {
                writeln!(out, "        peer {pip} {{").ok();
                writeln!(out, "            min-tx {}", bp.min_tx_ms).ok();
                writeln!(out, "            min-rx {}", bp.min_rx_ms).ok();
                writeln!(out, "            multiplier {}", bp.multiplier).ok();
                if let Some(src) = &bp.source_address {
                    writeln!(out, "            source-address {}", quote(src)).ok();
                }
                if bp.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (pname, pl) in &config.routing.prefix_list {
            writeln!(out, "    prefix-list {pname} {{").ok();
            for (rnum, r) in &pl.rule {
                writeln!(out, "        rule {rnum} {{").ok();
                writeln!(out, "            action {}", r.action.as_str()).ok();
                writeln!(out, "            prefix {}", quote(&r.prefix)).ok();
                if let Some(ge) = r.ge {
                    writeln!(out, "            ge {ge}").ok();
                }
                if let Some(le) = r.le {
                    writeln!(out, "            le {le}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        for (rname, rm) in &config.routing.route_map {
            writeln!(out, "    route-map {rname} {{").ok();
            for (rnum, r) in &rm.rule {
                writeln!(out, "        rule {rnum} {{").ok();
                writeln!(out, "            action {}", r.action.as_str()).ok();
                if let Some(pl) = &r.match_prefix_list {
                    writeln!(out, "            match prefix-list {}", quote(pl)).ok();
                }
                if let Some(mc) = &r.match_community {
                    writeln!(out, "            match community {}", quote(mc)).ok();
                }
                if let Some(rpki_st) = r.match_rpki {
                    writeln!(out, "            match rpki {}", rpki_st.as_str()).ok();
                }
                if let Some(lp) = r.set_local_pref {
                    writeln!(out, "            set local-preference {lp}").ok();
                }
                if let Some(med) = r.set_med {
                    writeln!(out, "            set metric {med}").ok();
                }
                if let Some(sc) = &r.set_community {
                    writeln!(out, "            set community {}", quote(sc)).ok();
                }
                if let Some(ap) = r.set_as_path_prepend {
                    writeln!(out, "            set as-path-prepend {ap}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let rpki = &config.routing.rpki;
        if rpki.enable || !rpki.cache.is_empty() || rpki.poll_interval_secs != 300 {
            writeln!(out, "    rpki {{").ok();
            if rpki.enable {
                writeln!(out, "        enable true").ok();
            }
            if rpki.poll_interval_secs != 300 {
                writeln!(out, "        poll-interval {}", rpki.poll_interval_secs).ok();
            }
            for (cname, ccfg) in &rpki.cache {
                writeln!(out, "        cache {cname} {{").ok();
                if !ccfg.host.is_empty() {
                    writeln!(out, "            host {}", quote(&ccfg.host)).ok();
                }
                if ccfg.port != 323 {
                    writeln!(out, "            port {}", ccfg.port).ok();
                }
                if ccfg.preference != 1 {
                    writeln!(out, "            preference {}", ccfg.preference).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let nhrp = &config.routing.nhrp;
        if nhrp.enable || !nhrp.interface.is_empty() {
            writeln!(out, "    nhrp {{").ok();
            if nhrp.enable {
                writeln!(out, "        enable true").ok();
            }
            for (ifn, ncfg) in &nhrp.interface {
                writeln!(out, "        interface {ifn} {{").ok();
                if ncfg.network_id != 1 {
                    writeln!(out, "            network-id {}", ncfg.network_id).ok();
                }
                if ncfg.holdtime != 300 {
                    writeln!(out, "            holdtime {}", ncfg.holdtime).ok();
                }
                for nhs in &ncfg.nhs {
                    writeln!(out, "            nhs {}", quote(nhs)).ok();
                }
                for (proto_ip, nbma_ip) in &ncfg.map {
                    writeln!(out, "            map {proto_ip} {}", quote(nbma_ip)).ok();
                }
                if ncfg.authentication.is_some() {
                    writeln!(out, "            authentication \"********\"").ok();
                }
                if ncfg.redirect {
                    writeln!(out, "            redirect true").ok();
                }
                if ncfg.shortcut {
                    writeln!(out, "            shortcut true").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let mpls = &config.routing.mpls;
        if mpls.enable
            || mpls.ldp.enable
            || !mpls.interface.is_empty()
            || !mpls.static_lsp.is_empty()
            || mpls.platform_labels != 100_000
        {
            writeln!(out, "    mpls {{").ok();
            if mpls.enable {
                writeln!(out, "        enable true").ok();
            }
            if mpls.platform_labels != 100_000 {
                writeln!(out, "        platform-labels {}", mpls.platform_labels).ok();
            }
            for ifn in &mpls.interface {
                writeln!(out, "        interface {}", quote(ifn)).ok();
            }
            let ldp = &mpls.ldp;
            if ldp.enable || ldp.router_id.is_some() || ldp.transport_address.is_some() {
                writeln!(out, "        ldp {{").ok();
                if ldp.enable {
                    writeln!(out, "            enable true").ok();
                }
                if let Some(rid) = &ldp.router_id {
                    writeln!(out, "            router-id {}", quote(rid)).ok();
                }
                if let Some(ta) = &ldp.transport_address {
                    writeln!(out, "            transport-address {}", quote(ta)).ok();
                }
                if ldp.hello_holdtime != 15 {
                    writeln!(out, "            hello-holdtime {}", ldp.hello_holdtime).ok();
                }
                if ldp.keepalive_holdtime != 180 {
                    writeln!(out, "            keepalive-holdtime {}", ldp.keepalive_holdtime).ok();
                }
                writeln!(out, "        }}").ok();
            }
            for (lname, lsp) in &mpls.static_lsp {
                writeln!(out, "        static-lsp {lname} {{").ok();
                if let Some(l) = lsp.in_label {
                    writeln!(out, "            in-label {l}").ok();
                }
                if let Some(p) = &lsp.prefix {
                    writeln!(out, "            prefix {}", quote(p)).ok();
                }
                if let Some(l) = lsp.out_label {
                    writeln!(out, "            out-label {l}").ok();
                }
                if let Some(nh) = &lsp.next_hop {
                    writeln!(out, "            next-hop {}", quote(nh)).ok();
                }
                if let Some(i) = &lsp.interface {
                    writeln!(out, "            interface {}", quote(i)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let rsvp = &config.routing.rsvp_te;
        if rsvp.enable
            || rsvp.router_id.is_some()
            || !rsvp.interface.is_empty()
            || rsvp.refresh_interval != 30
            || !rsvp.tunnel.is_empty()
        {
            writeln!(out, "    rsvp-te {{").ok();
            if rsvp.enable {
                writeln!(out, "        enable true").ok();
            }
            if let Some(rid) = &rsvp.router_id {
                writeln!(out, "        router-id {}", quote(rid)).ok();
            }
            if rsvp.refresh_interval != 30 {
                writeln!(out, "        refresh-interval {}", rsvp.refresh_interval).ok();
            }
            for ifn in &rsvp.interface {
                writeln!(out, "        interface {}", quote(ifn)).ok();
            }
            for (tname, tcfg) in &rsvp.tunnel {
                writeln!(out, "        tunnel {tname} {{").ok();
                writeln!(out, "            tunnel-id {}", tcfg.tunnel_id).ok();
                if !tcfg.destination.is_empty() {
                    writeln!(out, "            destination {}", quote(&tcfg.destination)).ok();
                }
                if let Some(s) = &tcfg.source {
                    writeln!(out, "            source {}", quote(s)).ok();
                }
                if tcfg.bandwidth_kbps != 0 {
                    writeln!(out, "            bandwidth-kbps {}", tcfg.bandwidth_kbps).ok();
                }
                if tcfg.setup_priority != 7 {
                    writeln!(out, "            setup-priority {}", tcfg.setup_priority).ok();
                }
                if tcfg.hold_priority != 7 {
                    writeln!(out, "            hold-priority {}", tcfg.hold_priority).ok();
                }
                for hop in &tcfg.explicit_path {
                    writeln!(out, "            explicit-path {}", quote(hop)).ok();
                }
                if !tcfg.record_route {
                    writeln!(out, "            record-route false").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let sr = &config.routing.segment_routing;
        let has_srv6 = sr.srv6.enable
            || sr.srv6.locator.is_some()
            || !sr.srv6.local_sid.is_empty()
            || !sr.srv6.policy.is_empty();
        if sr.enable
            || sr.srgb_start != 16_000
            || sr.srgb_range != 8_000
            || !sr.prefix_sid.is_empty()
            || has_srv6
        {
            writeln!(out, "    segment-routing {{").ok();
            if sr.enable {
                writeln!(out, "        enable true").ok();
            }
            if sr.srgb_start != 16_000 {
                writeln!(out, "        srgb-start {}", sr.srgb_start).ok();
            }
            if sr.srgb_range != 8_000 {
                writeln!(out, "        srgb-range {}", sr.srgb_range).ok();
            }
            for (pfx, idx) in &sr.prefix_sid {
                writeln!(out, "        prefix-sid {} {idx}", quote(pfx)).ok();
            }
            if has_srv6 {
                writeln!(out, "        srv6 {{").ok();
                if sr.srv6.enable {
                    writeln!(out, "            enable true").ok();
                }
                if let Some(loc) = &sr.srv6.locator {
                    writeln!(out, "            locator {}", quote(loc)).ok();
                }
                for (sid, scfg) in &sr.srv6.local_sid {
                    writeln!(out, "            local-sid {sid} {{").ok();
                    writeln!(out, "                action {}", scfg.action).ok();
                    if let Some(nh) = &scfg.next_hop {
                        writeln!(out, "                next-hop {}", quote(nh)).ok();
                    }
                    if let Some(tbl) = scfg.table {
                        writeln!(out, "                table {tbl}").ok();
                    }
                    if let Some(ifn) = &scfg.interface {
                        writeln!(out, "                interface {}", quote(ifn)).ok();
                    }
                    writeln!(out, "            }}").ok();
                }
                for (pname, pcfg) in &sr.srv6.policy {
                    writeln!(out, "            policy {pname} {{").ok();
                    if let Some(pfx) = &pcfg.prefix {
                        writeln!(out, "                prefix {}", quote(pfx)).ok();
                    }
                    if pcfg.mode != "encap" {
                        writeln!(out, "                mode {}", pcfg.mode).ok();
                    }
                    for sid in &pcfg.sid_list {
                        writeln!(out, "                sid {}", quote(sid)).ok();
                    }
                    writeln!(out, "            }}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        writeln!(out, "}}").ok();
    }

    // service
    if !config.service.dhcp_server.network.is_empty()
        || !config.service.dns_forwarder.listen_address.is_empty()
        || !config.service.dns_forwarder.listen_interface.is_empty()
        || !config.service.dns_forwarder.upstream.is_empty()
        || !config.service.netwatch.host.is_empty()
        || !config.service.ddns.is_empty()
        || !config.service.netflow.collectors.is_empty()
        || !config.service.qos.is_empty()
        || !config.service.vrrp.group.is_empty()
        || config.service.conntrack_sync.enable
        || config.service.conntrack_sync.interface.is_some()
        || config.service.conntrack_sync.peer_address.is_some()
        || config.service.conntrack_sync.secret.is_some()
        || !config.service.snmp.community.is_empty()
        || !config.service.snmp.v3.user.is_empty()
        || config.service.metrics.enable
        || !config.service.mdns.repeater.interface.is_empty()
        || !config.service.ssdp_relay.interface.is_empty()
        || config.service.api.enable
        || config.service.api.listen_address.is_some()
        || config.service.api.port != 8080
        || config.service.api.acme.enable
        || !config.service.api.acme.domain.is_empty()
    {
        writeln!(out, "service {{").ok();
        let d = &config.service.dhcp_server;
        if !d.network.is_empty() || d.vrrp_group.is_some() || d.sync_peer.is_some() {
            writeln!(out, "    dhcp-server {{").ok();
            if let Some(vg) = &d.vrrp_group {
                writeln!(out, "        vrrp-group {}", quote(vg)).ok();
            }
            if let Some(peer) = &d.sync_peer {
                writeln!(out, "        sync-peer {}", quote(peer)).ok();
            }
            if d.sync_port != 6470 {
                writeln!(out, "        sync-port {}", d.sync_port).ok();
            }
            for (cidr, net) in &d.network {
                writeln!(out, "        network {cidr} {{").ok();
                if let Some(s) = &net.range_start {
                    writeln!(out, "            range start {}", quote(s)).ok();
                }
                if let Some(e) = &net.range_stop {
                    writeln!(out, "            range stop {}", quote(e)).ok();
                }
                if let Some(gw) = &net.default_router {
                    writeln!(out, "            default-router {}", quote(gw)).ok();
                }
                if let Some(lease) = net.lease {
                    writeln!(out, "            lease {lease}").ok();
                }
                if let Some(domain) = &net.domain_name {
                    writeln!(out, "            domain-name {}", quote(domain)).ok();
                }
                if let Some(vg) = &net.vrrp_group {
                    writeln!(out, "            vrrp-group {}", quote(vg)).ok();
                }
                for dns in &net.dns_server {
                    writeln!(out, "            dns-server {}", quote(dns)).ok();
                }
                for ntp in &net.ntp_server {
                    writeln!(out, "            ntp-server {}", quote(ntp)).ok();
                }
                for (code, val) in &net.option {
                    writeln!(out, "            option {code} {}", quote(val)).ok();
                }
                for (mname, m) in &net.static_mapping {
                    writeln!(out, "            static-mapping {mname} {{").ok();
                    if let Some(mac) = &m.mac {
                        writeln!(out, "                mac {}", quote(mac)).ok();
                    }
                    if let Some(ip) = &m.ip {
                        writeln!(out, "                ip {}", quote(ip)).ok();
                    }
                    writeln!(out, "            }}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.service.dns_forwarder.listen_address.is_empty()
            || !config.service.dns_forwarder.listen_interface.is_empty()
            || !config.service.dns_forwarder.upstream.is_empty()
        {
            writeln!(out, "    dns-forwarder {{").ok();
            for iface in &config.service.dns_forwarder.listen_interface {
                if let Some(note) = config.service.dns_forwarder.listen_note.get(iface) {
                    writeln!(
                        out,
                        "        listen-interface {} note {}",
                        quote(iface),
                        quote(note)
                    )
                    .ok();
                } else {
                    writeln!(out, "        listen-interface {}", quote(iface)).ok();
                }
            }
            for ip in &config.service.dns_forwarder.listen_address {
                if let Some(note) = config.service.dns_forwarder.listen_note.get(ip) {
                    writeln!(
                        out,
                        "        listen-address {} note {}",
                        quote(ip),
                        quote(note)
                    )
                    .ok();
                } else {
                    writeln!(out, "        listen-address {}", quote(ip)).ok();
                }
            }
            for ip in &config.service.dns_forwarder.upstream {
                if let Some(note) = config.service.dns_forwarder.upstream_note.get(ip) {
                    writeln!(out, "        upstream {} note {}", quote(ip), quote(note)).ok();
                } else {
                    writeln!(out, "        upstream {}", quote(ip)).ok();
                }
            }
            if config.service.dns_forwarder.register_dhcp_leases {
                writeln!(out, "        register-dhcp-leases true").ok();
            }
            for dom in &config.service.dns_forwarder.block_domains {
                writeln!(out, "        block-domain {}", quote(dom)).ok();
            }
            for url in &config.service.dns_forwarder.blocklist_urls {
                writeln!(out, "        blocklist {}", quote(url)).ok();
            }
            if config.service.dns_forwarder.blocklist_refresh_hours != 24 {
                writeln!(
                    out,
                    "        blocklist-refresh {}",
                    config.service.dns_forwarder.blocklist_refresh_hours
                )
                .ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.service.netwatch.host.is_empty() {
            writeln!(out, "    netwatch {{").ok();
            for (target, host) in &config.service.netwatch.host {
                writeln!(out, "        host {target} {{").ok();
                writeln!(out, "            mode {}", host.mode.as_str()).ok();
                if let Some(p) = host.port {
                    writeln!(out, "            port {p}").ok();
                }
                writeln!(out, "            interval {}", host.interval_secs).ok();
                writeln!(out, "            timeout {}", host.timeout_secs).ok();
                if let Some(desc) = &host.description {
                    writeln!(out, "            description {}", quote(desc)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.service.ddns.is_empty() {
            writeln!(out, "    ddns {{").ok();
            for (name, ddns) in &config.service.ddns {
                writeln!(out, "        {name} {{").ok();
                writeln!(out, "            provider {}", ddns.provider.as_str()).ok();
                if let Some(h) = &ddns.hostname {
                    writeln!(out, "            hostname {}", quote(h)).ok();
                }
                if ddns.token.is_some() {
                    writeln!(out, "            token \"********\"").ok();
                }
                if let Some(z) = &ddns.zone {
                    writeln!(out, "            zone {}", quote(z)).ok();
                }
                if let Some(u) = &ddns.url {
                    writeln!(out, "            url {}", quote(u)).ok();
                }
                if let Some(iface) = &ddns.interface {
                    writeln!(out, "            interface {}", quote(iface)).ok();
                }
                writeln!(out, "            interval {}", ddns.interval_secs).ok();
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.service.netflow.collectors.is_empty() {
            writeln!(out, "    netflow {{").ok();
            for c in &config.service.netflow.collectors {
                writeln!(out, "        collector {}", quote(c)).ok();
            }
            writeln!(
                out,
                "        version {}",
                config.service.netflow.version.as_str()
            )
            .ok();
            writeln!(out, "        interval {}", config.service.netflow.interval_secs).ok();
            if config.service.netflow.engine_id != 1 {
                writeln!(out, "        engine-id {}", config.service.netflow.engine_id).ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.service.qos.is_empty() {
            writeln!(out, "    qos {{").ok();
            for (ifname, q) in &config.service.qos {
                writeln!(out, "        interface {ifname} {{").ok();
                if let Some(dl) = q.download_mbps {
                    writeln!(out, "            download {dl}").ok();
                }
                if let Some(ul) = q.upload_mbps {
                    writeln!(out, "            upload {ul}").ok();
                }
                if let Some(oh) = q.overhead {
                    writeln!(out, "            overhead {oh}").ok();
                }
                if q.ack_filter {
                    writeln!(out, "            ack-filter enable").ok();
                }
                for (ip, h) in &q.host {
                    writeln!(out, "            host {ip} {{").ok();
                    if let Some(desc) = &h.description {
                        writeln!(out, "                description {}", quote(desc)).ok();
                    }
                    if let Some(dl) = h.download_mbps {
                        writeln!(out, "                download {dl}").ok();
                    }
                    if let Some(ul) = h.upload_mbps {
                        writeln!(out, "                upload {ul}").ok();
                    }
                    if let Some(cdl) = h.ceil_download_mbps {
                        writeln!(out, "                ceil-download {cdl}").ok();
                    }
                    if let Some(cul) = h.ceil_upload_mbps {
                        writeln!(out, "                ceil-upload {cul}").ok();
                    }
                    writeln!(out, "            }}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        if !config.service.vrrp.group.is_empty() {
            writeln!(out, "    vrrp {{").ok();
            for (gname, grp) in &config.service.vrrp.group {
                writeln!(out, "        group {gname} {{").ok();
                if let Some(desc) = &grp.description {
                    writeln!(out, "            description {}", quote(desc)).ok();
                }
                if let Some(iface) = &grp.interface {
                    writeln!(out, "            interface {}", quote(iface)).ok();
                }
                if let Some(vrid) = grp.vrid {
                    writeln!(out, "            vrid {vrid}").ok();
                }
                writeln!(out, "            priority {}", grp.priority).ok();
                writeln!(out, "            advertise-interval {}", grp.advertise_interval).ok();
                if !grp.preempt {
                    writeln!(out, "            preempt false").ok();
                }
                for addr in &grp.virtual_address {
                    writeln!(out, "            virtual-address {}", quote(addr)).ok();
                }
                if grp.disable {
                    writeln!(out, "            disable").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let cts = &config.service.conntrack_sync;
        if cts.enable
            || cts.interface.is_some()
            || cts.peer_address.is_some()
            || cts.secret.is_some()
            || cts.disable
        {
            writeln!(out, "    conntrack-sync {{").ok();
            if cts.enable {
                writeln!(out, "        enable").ok();
            }
            if let Some(iface) = &cts.interface {
                writeln!(out, "        interface {}", quote(iface)).ok();
            }
            if let Some(peer) = &cts.peer_address {
                writeln!(out, "        peer-address {}", quote(peer)).ok();
            }
            writeln!(out, "        port {}", cts.port).ok();
            if cts.sync_interval_secs != 1 {
                writeln!(out, "        sync-interval {}", cts.sync_interval_secs).ok();
            }
            if cts.secret.is_some() {
                writeln!(out, "        secret \"********\"").ok();
            }
            if !cts.encryption {
                writeln!(out, "        encryption disable").ok();
            }
            if cts.disable {
                writeln!(out, "        disable").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let snmp = &config.service.snmp;
        if !snmp.community.is_empty() || !snmp.v3.user.is_empty() {
            writeln!(out, "    snmp {{").ok();
            if let Some(la) = &snmp.listen_address {
                writeln!(out, "        listen-address {}", quote(la)).ok();
            }
            writeln!(out, "        port {}", snmp.port).ok();
            if let Some(c) = &snmp.contact {
                writeln!(out, "        contact {}", quote(c)).ok();
            }
            if let Some(l) = &snmp.location {
                writeln!(out, "        location {}", quote(l)).ok();
            }
            if let Some(d) = &snmp.description {
                writeln!(out, "        description {}", quote(d)).ok();
            }
            for (_cname, c) in &snmp.community {
                writeln!(out, "        community <redacted> {{").ok();
                writeln!(out, "            authorization {}", c.authorization).ok();
                if let Some(net) = &c.network {
                    writeln!(out, "            network {}", quote(net)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            if !snmp.v3.user.is_empty() {
                writeln!(out, "        v3 {{").ok();
                for (uname, u) in &snmp.v3.user {
                    writeln!(out, "            user {uname} {{").ok();
                    writeln!(out, "                auth {{").ok();
                    writeln!(out, "                    type {}", u.auth_type).ok();
                    if u.auth_password.is_some() {
                        writeln!(out, "                    plaintext-key \"********\"").ok();
                    }
                    writeln!(out, "                }}").ok();
                    if u.priv_type != "none" || u.priv_password.is_some() {
                        writeln!(out, "                privacy {{").ok();
                        writeln!(out, "                    type {}", u.priv_type).ok();
                        if u.priv_password.is_some() {
                            writeln!(out, "                    plaintext-key \"********\"").ok();
                        }
                        writeln!(out, "                }}").ok();
                    }
                    writeln!(out, "                mode {}", u.mode).ok();
                    writeln!(out, "            }}").ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let m = &config.service.metrics;
        if m.enable || m.listen_address.is_some() || m.port != 9100 {
            writeln!(out, "    metrics {{").ok();
            if m.enable {
                writeln!(out, "        enable true").ok();
            }
            if let Some(la) = &m.listen_address {
                writeln!(out, "        listen-address {}", quote(la)).ok();
            }
            writeln!(out, "        port {}", m.port).ok();
            writeln!(out, "    }}").ok();
        }
        let mdns = &config.service.mdns.repeater;
        if !mdns.interface.is_empty() || mdns.disable {
            writeln!(out, "    mdns {{").ok();
            writeln!(out, "        repeater {{").ok();
            for iface in &mdns.interface {
                writeln!(out, "            interface {}", quote(iface)).ok();
            }
            if mdns.disable {
                writeln!(out, "            disable").ok();
            }
            writeln!(out, "        }}").ok();
            writeln!(out, "    }}").ok();
        }
        let ssdp = &config.service.ssdp_relay;
        if !ssdp.interface.is_empty() || ssdp.disable {
            writeln!(out, "    ssdp-relay {{").ok();
            for iface in &ssdp.interface {
                writeln!(out, "        interface {}", quote(iface)).ok();
            }
            if ssdp.disable {
                writeln!(out, "        disable").ok();
            }
            writeln!(out, "    }}").ok();
        }
        let api = &config.service.api;
        let acme = &api.acme;
        let has_acme_dns = acme.dns.provider.is_some()
            || acme.dns.api_token.is_some()
            || acme.dns.zone_id.is_some()
            || acme.dns.webhook_url.is_some()
            || acme.dns.propagation_delay != 20;
        let has_acme = acme.enable
            || !acme.domain.is_empty()
            || acme.email.is_some()
            || acme.directory_url.is_some()
            || acme.staging
            || acme.challenge != crate::schema::AcmeChallengeType::Http01
            || acme.http_port != 80
            || acme.tls_alpn_port != 443
            || has_acme_dns
            || acme.state_dir.is_some();
        if api.enable
            || api.listen_address.is_some()
            || api.port != 8080
            || api.cors_allow_origin.is_some()
            || api.allow_insecure_http
            || api.tls_cert.is_some()
            || api.tls_key.is_some()
            || has_acme
        {
            writeln!(out, "    api {{").ok();
            if api.enable {
                writeln!(out, "        enable true").ok();
            }
            if let Some(la) = &api.listen_address {
                writeln!(out, "        listen-address {}", quote(la)).ok();
            }
            writeln!(out, "        port {}", api.port).ok();
            if let Some(cors) = &api.cors_allow_origin {
                writeln!(out, "        cors-allow-origin {}", quote(cors)).ok();
            }
            if api.allow_insecure_http {
                writeln!(out, "        allow-insecure-http true").ok();
            }
            if api.tls_cert.is_some() || api.tls_key.is_some() {
                writeln!(out, "        tls {{").ok();
                if let Some(c) = &api.tls_cert {
                    writeln!(out, "            cert {}", quote(c)).ok();
                }
                if let Some(k) = &api.tls_key {
                    writeln!(out, "            key {}", quote(k)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            if has_acme {
                writeln!(out, "        acme {{").ok();
                if acme.enable {
                    writeln!(out, "            enable true").ok();
                }
                for d in &acme.domain {
                    writeln!(out, "            domain {}", quote(d)).ok();
                }
                if let Some(e) = &acme.email {
                    writeln!(out, "            email {}", quote(e)).ok();
                }
                if let Some(u) = &acme.directory_url {
                    writeln!(out, "            directory-url {}", quote(u)).ok();
                }
                if acme.staging {
                    writeln!(out, "            staging true").ok();
                }
                if acme.challenge != crate::schema::AcmeChallengeType::Http01 {
                    writeln!(out, "            challenge {}", acme.challenge.as_str()).ok();
                }
                if acme.http_port != 80 {
                    writeln!(out, "            http-port {}", acme.http_port).ok();
                }
                if acme.tls_alpn_port != 443 {
                    writeln!(out, "            tls-alpn-port {}", acme.tls_alpn_port).ok();
                }
                if has_acme_dns {
                    writeln!(out, "            dns {{").ok();
                    if let Some(p) = acme.dns.provider {
                        writeln!(out, "                provider {}", p.as_str()).ok();
                    }
                    if acme.dns.api_token.is_some() {
                        writeln!(out, "                api-token \"********\"").ok();
                    }
                    if let Some(z) = &acme.dns.zone_id {
                        writeln!(out, "                zone-id {}", quote(z)).ok();
                    }
                    if let Some(w) = &acme.dns.webhook_url {
                        writeln!(out, "                webhook-url {}", quote(w)).ok();
                    }
                    if acme.dns.propagation_delay != 20 {
                        writeln!(out, "                propagation-delay {}", acme.dns.propagation_delay).ok();
                    }
                    writeln!(out, "            }}").ok();
                }
                if let Some(sd) = &acme.state_dir {
                    writeln!(out, "            state-dir {}", quote(sd)).ok();
                }
                writeln!(out, "        }}").ok();
            }
            writeln!(out, "    }}").ok();
        }
        writeln!(out, "}}").ok();
    }

    // vpn
    let ipsec = &config.vpn.ipsec;
    if !ipsec.ike_group.is_empty()
        || !ipsec.esp_group.is_empty()
        || !ipsec.site_to_site.peer.is_empty()
    {
        writeln!(out, "vpn {{").ok();
        writeln!(out, "    ipsec {{").ok();
        for (gname, grp) in &ipsec.ike_group {
            writeln!(out, "        ike-group {gname} {{").ok();
            writeln!(out, "            lifetime {}", grp.lifetime).ok();
            writeln!(out, "            key-exchange {}", grp.key_exchange.as_str()).ok();
            for (pid, prop) in &grp.proposal {
                writeln!(out, "            proposal {pid} {{").ok();
                writeln!(out, "                encryption {}", prop.encryption).ok();
                writeln!(out, "                hash {}", prop.hash).ok();
                writeln!(out, "                dh-group {}", prop.dh_group).ok();
                writeln!(out, "            }}").ok();
            }
            writeln!(out, "        }}").ok();
        }
        for (gname, grp) in &ipsec.esp_group {
            writeln!(out, "        esp-group {gname} {{").ok();
            writeln!(out, "            lifetime {}", grp.lifetime).ok();
            writeln!(out, "            pfs {}", grp.pfs).ok();
            for (pid, prop) in &grp.proposal {
                writeln!(out, "            proposal {pid} {{").ok();
                writeln!(out, "                encryption {}", prop.encryption).ok();
                writeln!(out, "                hash {}", prop.hash).ok();
                writeln!(out, "            }}").ok();
            }
            writeln!(out, "        }}").ok();
        }
        if !ipsec.site_to_site.peer.is_empty() {
            writeln!(out, "        site-to-site {{").ok();
            for (paddr, peer) in &ipsec.site_to_site.peer {
                writeln!(out, "            peer {paddr} {{").ok();
                if let Some(desc) = &peer.description {
                    writeln!(out, "                description {}", quote(desc)).ok();
                }
                if peer.disable {
                    writeln!(out, "                disable").ok();
                }
                if let Some(la) = &peer.local_address {
                    writeln!(out, "                local-address {}", quote(la)).ok();
                }
                writeln!(
                    out,
                    "                connection-type {}",
                    peer.connection_type.as_str()
                )
                .ok();
                if let Some(ike) = &peer.ike_group {
                    writeln!(out, "                ike-group {}", quote(ike)).ok();
                }
                if let Some(esp) = &peer.default_esp_group {
                    writeln!(out, "                default-esp-group {}", quote(esp)).ok();
                }
                if let Some(vti) = &peer.vti_bind {
                    writeln!(out, "                vti {{").ok();
                    writeln!(out, "                    bind {}", quote(vti)).ok();
                    writeln!(out, "                }}").ok();
                }
                if peer.authentication.pre_shared_secret.is_some()
                    || peer.authentication.id.is_some()
                    || peer.authentication.remote_id.is_some()
                {
                    writeln!(out, "                authentication {{").ok();
                    writeln!(out, "                    mode {}", peer.authentication.mode).ok();
                    if peer.authentication.pre_shared_secret.is_some() {
                        writeln!(out, "                    pre-shared-secret \"********\"").ok();
                    }
                    if let Some(id) = &peer.authentication.id {
                        writeln!(out, "                    id {}", quote(id)).ok();
                    }
                    if let Some(rid) = &peer.authentication.remote_id {
                        writeln!(out, "                    remote-id {}", quote(rid)).ok();
                    }
                    writeln!(out, "                }}").ok();
                }
                for (tid, tun) in &peer.tunnel {
                    writeln!(out, "                tunnel {tid} {{").ok();
                    if let Some(lp) = &tun.local_prefix {
                        writeln!(out, "                    local {{").ok();
                        writeln!(out, "                        prefix {}", quote(lp)).ok();
                        writeln!(out, "                    }}").ok();
                    }
                    if let Some(rp) = &tun.remote_prefix {
                        writeln!(out, "                    remote {{").ok();
                        writeln!(out, "                        prefix {}", quote(rp)).ok();
                        writeln!(out, "                    }}").ok();
                    }
                    if let Some(esp) = &tun.esp_group {
                        writeln!(out, "                    esp-group {}", quote(esp)).ok();
                    }
                    if tun.disable {
                        writeln!(out, "                    disable").ok();
                    }
                    writeln!(out, "                }}").ok();
                }
                writeln!(out, "            }}").ok();
            }
            writeln!(out, "        }}").ok();
        }
        writeln!(out, "    }}").ok();
        writeln!(out, "}}").ok();
    }

    out
}

/// Render the configuration as flat `set ...` commands.
pub fn render_commands(config: &Config) -> String {
    let mut out = String::new();
    writeln!(out, "set system host-name {}", quote(&config.system.host_name)).ok();
    if let Some(d) = &config.system.domain_name {
        writeln!(out, "set system domain-name {}", quote(d)).ok();
    }
    if let Some(tz) = &config.system.time_zone {
        writeln!(out, "set system time-zone {}", quote(tz)).ok();
    }
    for (uname, user) in &config.system.login.user {
        if let Some(hash) = &user.encrypted_password {
            writeln!(
                out,
                "set system login user {uname} encrypted-password {}",
                quote(hash)
            )
            .ok();
        }
        writeln!(
            out,
            "set system login user {uname} level {}",
            user.level.as_str()
        )
        .ok();
        if user.must_change_password {
            writeln!(out, "set system login user {uname} must-change-password true").ok();
        }
        for k in &user.ssh_keys {
            writeln!(out, "set system login user {uname} ssh-key {}", quote(k)).ok();
        }
    }
    if let Some(t) = &config.system.login.banner.pre_login {
        writeln!(
            out,
            "set system login banner pre-login {}",
            quote(&t.replace('\n', "\\n"))
        )
        .ok();
    }
    if let Some(t) = &config.system.login.banner.motd {
        writeln!(
            out,
            "set system login banner motd {}",
            quote(&t.replace('\n', "\\n"))
        )
        .ok();
    }
    if let Some(t) = &config.system.login.banner.post_login {
        writeln!(
            out,
            "set system login banner post-login {}",
            quote(&t.replace('\n', "\\n"))
        )
        .ok();
    }
    for s in &config.system.ntp.servers {
        writeln!(out, "set system ntp server {}", quote(s)).ok();
    }
    writeln!(out, "set system ssh port {}", config.system.ssh.port).ok();
    for (target, host) in &config.system.syslog.host {
        writeln!(out, "set system syslog host {target} port {}", host.port).ok();
        writeln!(
            out,
            "set system syslog host {target} level {}",
            host.level.as_str()
        )
        .ok();
    }

    for (name, eth) in &config.interfaces.ethernet {
        if let Some(desc) = &eth.description {
            writeln!(out, "set interfaces ethernet {name} description {}", quote(desc)).ok();
        }
        if let Some(hw_id) = &eth.hw_id {
            writeln!(out, "set interfaces ethernet {name} hw-id {}", quote(hw_id)).ok();
        }
        if let Some(mac) = &eth.mac {
            writeln!(out, "set interfaces ethernet {name} mac {}", quote(mac)).ok();
        }
        if let Some(mtu) = eth.mtu {
            writeln!(out, "set interfaces ethernet {name} mtu {mtu}").ok();
        }
        if eth.disable {
            writeln!(out, "set interfaces ethernet {name} disable").ok();
        }
        for addr in &eth.address {
            writeln!(out, "set interfaces ethernet {name} address {}", quote(addr)).ok();
        }
        render_vif_commands(&mut out, &format!("interfaces ethernet {name}"), &eth.vif);
        render_pppoe_commands(&mut out, &format!("interfaces ethernet {name}"), &eth.pppoe);
    }
    for (name, bond) in &config.interfaces.bonding {
        if let Some(desc) = &bond.description {
            writeln!(out, "set interfaces bonding {name} description {}", quote(desc)).ok();
        }
        writeln!(out, "set interfaces bonding {name} mode {}", bond.mode.as_str()).ok();
        if let Some(hp) = bond.hash_policy {
            writeln!(out, "set interfaces bonding {name} hash-policy {}", hp.as_str()).ok();
        }
        if let Some(rate) = bond.lacp_rate {
            writeln!(out, "set interfaces bonding {name} lacp-rate {}", rate.as_str()).ok();
        }
        if let Some(miimon) = bond.miimon {
            writeln!(out, "set interfaces bonding {name} miimon {miimon}").ok();
        }
        if let Some(mac) = &bond.mac {
            writeln!(out, "set interfaces bonding {name} mac {}", quote(mac)).ok();
        }
        if let Some(mtu) = bond.mtu {
            writeln!(out, "set interfaces bonding {name} mtu {mtu}").ok();
        }
        if bond.disable {
            writeln!(out, "set interfaces bonding {name} disable").ok();
        }
        for member in &bond.member {
            writeln!(out, "set interfaces bonding {name} member {member}").ok();
        }
        for addr in &bond.address {
            writeln!(out, "set interfaces bonding {name} address {}", quote(addr)).ok();
        }
        render_vif_commands(&mut out, &format!("interfaces bonding {name}"), &bond.vif);
        render_pppoe_commands(&mut out, &format!("interfaces bonding {name}"), &bond.pppoe);
    }
    for (name, br) in &config.interfaces.bridge {
        if let Some(desc) = &br.description {
            writeln!(out, "set interfaces bridge {name} description {}", quote(desc)).ok();
        }
        if br.stp {
            writeln!(out, "set interfaces bridge {name} stp true").ok();
        }
        if let Some(mac) = &br.mac {
            writeln!(out, "set interfaces bridge {name} mac {}", quote(mac)).ok();
        }
        if let Some(mtu) = br.mtu {
            writeln!(out, "set interfaces bridge {name} mtu {mtu}").ok();
        }
        if br.disable {
            writeln!(out, "set interfaces bridge {name} disable").ok();
        }
        for member in &br.member {
            writeln!(out, "set interfaces bridge {name} member {member}").ok();
        }
        for addr in &br.address {
            writeln!(out, "set interfaces bridge {name} address {}", quote(addr)).ok();
        }
    }
    for (name, wg) in &config.interfaces.wireguard {
        if let Some(desc) = &wg.description {
            writeln!(out, "set interfaces wireguard {name} description {}", quote(desc)).ok();
        }
        for addr in &wg.address {
            writeln!(out, "set interfaces wireguard {name} address {}", quote(addr)).ok();
        }
        if let Some(port) = wg.listen_port {
            writeln!(out, "set interfaces wireguard {name} listen-port {port}").ok();
        }
        if let Some(key) = &wg.private_key {
            writeln!(out, "set interfaces wireguard {name} private-key {}", quote(key)).ok();
        }
        if let Some(mtu) = wg.mtu {
            writeln!(out, "set interfaces wireguard {name} mtu {mtu}").ok();
        }
        if wg.disable {
            writeln!(out, "set interfaces wireguard {name} disable").ok();
        }
        for (pname, peer) in &wg.peer {
            if let Some(pk) = &peer.public_key {
                writeln!(out, "set interfaces wireguard {name} peer {pname} public-key {}", quote(pk)).ok();
            }
            if let Some(psk) = &peer.preshared_key {
                writeln!(out, "set interfaces wireguard {name} peer {pname} preshared-key {}", quote(psk)).ok();
            }
            if let Some(ep) = &peer.endpoint {
                writeln!(out, "set interfaces wireguard {name} peer {pname} endpoint {}", quote(ep)).ok();
            }
            if let Some(ka) = peer.persistent_keepalive {
                writeln!(out, "set interfaces wireguard {name} peer {pname} persistent-keepalive {ka}").ok();
            }
            for ip in &peer.allowed_ips {
                writeln!(out, "set interfaces wireguard {name} peer {pname} allowed-ips {}", quote(ip)).ok();
            }
        }
    }
    for (name, tun) in &config.interfaces.tunnel {
        if let Some(desc) = &tun.description {
            writeln!(out, "set interfaces tunnel {name} description {}", quote(desc)).ok();
        }
        writeln!(
            out,
            "set interfaces tunnel {name} encapsulation {}",
            tun.encapsulation.as_str()
        )
        .ok();
        if let Some(lip) = &tun.local_ip {
            writeln!(out, "set interfaces tunnel {name} local-ip {}", quote(lip)).ok();
        }
        if let Some(rip) = &tun.remote_ip {
            writeln!(out, "set interfaces tunnel {name} remote-ip {}", quote(rip)).ok();
        }
        for addr in &tun.address {
            writeln!(out, "set interfaces tunnel {name} address {}", quote(addr)).ok();
        }
        if let Some(k) = tun.key {
            writeln!(out, "set interfaces tunnel {name} key {k}").ok();
        }
        if let Some(vni) = tun.vni {
            writeln!(out, "set interfaces tunnel {name} vni {vni}").ok();
        }
        if let Some(port) = tun.port {
            writeln!(out, "set interfaces tunnel {name} port {port}").ok();
        }
        if let Some(ttl) = tun.ttl {
            writeln!(out, "set interfaces tunnel {name} ttl {ttl}").ok();
        }
        if let Some(mtu) = tun.mtu {
            writeln!(out, "set interfaces tunnel {name} mtu {mtu}").ok();
        }
        if tun.disable {
            writeln!(out, "set interfaces tunnel {name} disable").ok();
        }
    }

    // Groups come before the rules that reference them, so an exported script reads in the
    // order a person would type it.
    for (gname, members) in &config.firewall.group.address_group {
        for m in members {
            writeln!(
                out,
                "set firewall group address-group {gname} address {}",
                quote(m)
            )
            .ok();
        }
    }
    for (gname, members) in &config.firewall.group.port_group {
        for m in members {
            writeln!(out, "set firewall group port-group {gname} port {}", quote(m)).ok();
        }
    }
    for (zname, zone) in &config.firewall.zones {
        if let Some(desc) = &zone.description {
            writeln!(
                out,
                "set firewall zone {zname} description {}",
                quote(desc)
            )
            .ok();
        }
        for iface in &zone.interfaces {
            writeln!(out, "set firewall zone {zname} interface {}", quote(iface)).ok();
        }
    }
    for (from_z, targets) in &config.firewall.policies {
        for (to_z, policy) in targets {
            writeln!(
                out,
                "set firewall policy from {from_z} to {to_z} default-action {}",
                policy.default_action
            )
            .ok();
            for (rnum, rule) in &policy.rules {
                if let Some(desc) = &rule.description {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} description {}",
                        quote(desc)
                    )
                    .ok();
                }
                writeln!(
                    out,
                    "set firewall policy from {from_z} to {to_z} rule {rnum} action {}",
                    rule.action
                )
                .ok();
                if let Some(proto) = &rule.protocol {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} protocol {}",
                        quote(proto)
                    )
                    .ok();
                }
                if let Some(addr) = &rule.source.address {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} source address {}",
                        quote(addr)
                    )
                    .ok();
                }
                for p in &rule.source.port {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} source port {}",
                        quote(p)
                    )
                    .ok();
                }
                if let Some(edl) = &rule.source.edl {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} source edl {}",
                        quote(edl)
                    )
                    .ok();
                }
                if let Some(geo) = &rule.source.geoip {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} source geoip {}",
                        quote(geo)
                    )
                    .ok();
                }
                if let Some(fq) = &rule.source.fqdn {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} source fqdn {}",
                        quote(fq)
                    )
                    .ok();
                }
                if let Some(pk) = &rule.source.port_knock {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} source port-knock {}",
                        quote(pk)
                    )
                    .ok();
                }
                if let Some(addr) = &rule.destination.address {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} destination address {}",
                        quote(addr)
                    )
                    .ok();
                }
                for p in &rule.destination.port {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} destination port {}",
                        quote(p)
                    )
                    .ok();
                }
                if let Some(edl) = &rule.destination.edl {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} destination edl {}",
                        quote(edl)
                    )
                    .ok();
                }
                if let Some(geo) = &rule.destination.geoip {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} destination geoip {}",
                        quote(geo)
                    )
                    .ok();
                }
                if let Some(fq) = &rule.destination.fqdn {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} destination fqdn {}",
                        quote(fq)
                    )
                    .ok();
                }
                if let Some(pk) = &rule.destination.port_knock {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} destination port-knock {}",
                        quote(pk)
                    )
                    .ok();
                }
                if let Some(pps) = rule.rate_limit_per_sec {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} limit {pps}"
                    )
                    .ok();
                }
                if let Some(sched) = &rule.schedule {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} schedule {}",
                        quote(sched)
                    )
                    .ok();
                }
                if rule.disable {
                    writeln!(
                        out,
                        "set firewall policy from {from_z} to {to_z} rule {rnum} disable"
                    )
                    .ok();
                }
            }
        }
    }
    if config.firewall.syn_flood_protection {
        writeln!(out, "set firewall syn-flood-protection enable").ok();
    }
    if config.firewall.syn_flood_rate != crate::schema::DEFAULT_SYN_FLOOD_RATE {
        writeln!(
            out,
            "set firewall syn-flood-protection rate {}",
            config.firewall.syn_flood_rate
        )
        .ok();
    }
    if config.firewall.syn_flood_burst != crate::schema::DEFAULT_SYN_FLOOD_BURST {
        writeln!(
            out,
            "set firewall syn-flood-protection burst {}",
            config.firewall.syn_flood_burst
        )
        .ok();
    }
    if config.firewall.syn_flood_scope != crate::schema::SynFloodScope::Global {
        writeln!(
            out,
            "set firewall syn-flood-protection scope {}",
            config.firewall.syn_flood_scope.as_str()
        )
        .ok();
    }
    if config.firewall.wan_bogon_protection {
        writeln!(out, "set firewall wan-bogon-protection enable").ok();
    }
    if config.firewall.flowtable_offload != crate::schema::FlowtableOffloadMode::Off {
        writeln!(
            out,
            "set firewall flowtable-offload {}",
            config.firewall.flowtable_offload.as_str()
        )
        .ok();
    }

    for (name, edl) in &config.firewall.edl {
        if let Some(u) = &edl.url {
            writeln!(out, "set firewall edl {name} url {}", quote(u)).ok();
        }
        writeln!(out, "set firewall edl {name} refresh {}", edl.refresh_hours).ok();
        if let Some(desc) = &edl.description {
            writeln!(out, "set firewall edl {name} description {}", quote(desc)).ok();
        }
    }
    for (name, geo) in &config.firewall.geoip {
        for cc in &geo.country {
            writeln!(out, "set firewall geoip {name} country {}", quote(cc)).ok();
        }
        for asn in &geo.asn {
            writeln!(out, "set firewall geoip {name} asn {}", quote(asn)).ok();
        }
        writeln!(out, "set firewall geoip {name} refresh {}", geo.refresh_hours).ok();
        if let Some(desc) = &geo.description {
            writeln!(out, "set firewall geoip {name} description {}", quote(desc)).ok();
        }
    }
    for (name, fq) in &config.firewall.fqdn {
        for h in &fq.hostname {
            writeln!(out, "set firewall fqdn {name} hostname {}", quote(h)).ok();
        }
        if fq.refresh_secs != 300 {
            writeln!(out, "set firewall fqdn {name} refresh {}", fq.refresh_secs).ok();
        }
        if let Some(desc) = &fq.description {
            writeln!(out, "set firewall fqdn {name} description {}", quote(desc)).ok();
        }
    }
    for (name, pk) in &config.firewall.port_knocking {
        for step in &pk.sequence {
            writeln!(
                out,
                "set firewall port-knocking {name} sequence {}",
                quote(step)
            )
            .ok();
        }
        for step in &pk.close_sequence {
            writeln!(
                out,
                "set firewall port-knocking {name} close-sequence {}",
                quote(step)
            )
            .ok();
        }
        if pk.sequence_timeout != 15 {
            writeln!(
                out,
                "set firewall port-knocking {name} sequence-timeout {}",
                pk.sequence_timeout
            )
            .ok();
        }
        if pk.open_duration != 300 {
            writeln!(
                out,
                "set firewall port-knocking {name} open-duration {}",
                pk.open_duration
            )
            .ok();
        }
        if let Some(iface) = &pk.interface {
            writeln!(
                out,
                "set firewall port-knocking {name} interface {}",
                quote(iface)
            )
            .ok();
        }
        if let Some(desc) = &pk.description {
            writeln!(
                out,
                "set firewall port-knocking {name} description {}",
                quote(desc)
            )
            .ok();
        }
    }
    for (name, sched) in &config.firewall.schedule {
        for d in &sched.days {
            writeln!(out, "set firewall schedule {name} days {}", quote(d)).ok();
        }
        if let Some(st) = &sched.start_time {
            writeln!(out, "set firewall schedule {name} start-time {}", quote(st)).ok();
        }
        if let Some(sp) = &sched.stop_time {
            writeln!(out, "set firewall schedule {name} stop-time {}", quote(sp)).ok();
        }
        if let Some(desc) = &sched.description {
            writeln!(out, "set firewall schedule {name} description {}", quote(desc)).ok();
        }
    }

    for (rnum, rule) in &config.nat.source {
        if let Some(oif) = &rule.outbound_interface {
            writeln!(out, "set nat source rule {rnum} outbound-interface {}", quote(oif)).ok();
        }
        if let Some(src) = &rule.source_address {
            writeln!(out, "set nat source rule {rnum} source address {}", quote(src)).ok();
        }
        if let Some(tr) = &rule.translation_address {
            writeln!(out, "set nat source rule {rnum} translation address {}", quote(tr)).ok();
        }
    }
    for (rnum, rule) in &config.nat.destination {
        if let Some(desc) = &rule.description {
            writeln!(out, "set nat destination rule {rnum} description {}", quote(desc)).ok();
        }
        if let Some(iif) = &rule.inbound_interface {
            writeln!(out, "set nat destination rule {rnum} inbound-interface {}", quote(iif)).ok();
        }
        if let Some(proto) = &rule.protocol {
            writeln!(out, "set nat destination rule {rnum} protocol {}", quote(proto)).ok();
        }
        if let Some(da) = &rule.destination_address {
            writeln!(out, "set nat destination rule {rnum} destination address {}", quote(da)).ok();
        }
        if let Some(dp) = &rule.destination_port {
            writeln!(out, "set nat destination rule {rnum} destination port {}", quote(dp)).ok();
        }
        if let Some(ta) = &rule.translation_address {
            writeln!(out, "set nat destination rule {rnum} translation address {}", quote(ta)).ok();
        }
        if let Some(tp) = &rule.translation_port {
            writeln!(out, "set nat destination rule {rnum} translation port {}", quote(tp)).ok();
        }
        if rule.hairpin {
            writeln!(out, "set nat destination rule {rnum} hairpin true").ok();
        }
        if rule.disable {
            writeln!(out, "set nat destination rule {rnum} disable").ok();
        }
    }

    for (prefix, r) in &config.routing.r#static {
        if let Some(nh) = &r.next_hop {
            writeln!(out, "set routing static route {prefix} next-hop {}", quote(nh)).ok();
        }
        if let Some(d) = r.distance {
            writeln!(out, "set routing static route {prefix} distance {d}").ok();
        }
    }
    for (tid, tbl) in &config.routing.table {
        if let Some(desc) = &tbl.description {
            writeln!(out, "set routing table {tid} description {}", quote(desc)).ok();
        }
        for (prefix, r) in &tbl.route {
            if let Some(nh) = &r.next_hop {
                writeln!(out, "set routing table {tid} route {prefix} next-hop {}", quote(nh)).ok();
            }
            if let Some(d) = r.distance {
                writeln!(out, "set routing table {tid} route {prefix} distance {d}").ok();
            }
        }
    }
    for (rnum, rule) in &config.routing.policy {
        if let Some(desc) = &rule.description {
            writeln!(out, "set routing policy rule {rnum} description {}", quote(desc)).ok();
        }
        if let Some(src) = &rule.source {
            writeln!(out, "set routing policy rule {rnum} source {}", quote(src)).ok();
        }
        if let Some(dst) = &rule.destination {
            writeln!(out, "set routing policy rule {rnum} destination {}", quote(dst)).ok();
        }
        if let Some(iif) = &rule.inbound_interface {
            writeln!(out, "set routing policy rule {rnum} inbound-interface {}", quote(iif)).ok();
        }
        if let Some(t) = rule.table {
            writeln!(out, "set routing policy rule {rnum} table {t}").ok();
        }
        if rule.disable {
            writeln!(out, "set routing policy rule {rnum} disable").ok();
        }
    }
    let wf = &config.routing.wan_failover;
    if wf.enable {
        writeln!(out, "set routing wan-failover enable").ok();
    }
    if !wf.flush_conntrack {
        writeln!(out, "set routing wan-failover flush-conntrack false").ok();
    }
    for (ifname, w) in &wf.interface {
        if let Some(nh) = &w.next_hop {
            writeln!(out, "set routing wan-failover interface {ifname} next-hop {}", quote(nh)).ok();
        }
        writeln!(out, "set routing wan-failover interface {ifname} priority {}", w.priority).ok();
        if let Some(t) = &w.probe_target {
            writeln!(out, "set routing wan-failover interface {ifname} probe-target {}", quote(t)).ok();
        }
        writeln!(out, "set routing wan-failover interface {ifname} probe-mode {}", w.probe_mode.as_str()).ok();
        if let Some(p) = w.probe_port {
            writeln!(out, "set routing wan-failover interface {ifname} probe-port {p}").ok();
        }
        writeln!(out, "set routing wan-failover interface {ifname} interval {}", w.interval_secs).ok();
        writeln!(out, "set routing wan-failover interface {ifname} fall-count {}", w.fall_count).ok();
        writeln!(out, "set routing wan-failover interface {ifname} rise-count {}", w.rise_count).ok();
    }
    for (&asn, bgp) in &config.routing.bgp {
        if let Some(rid) = &bgp.router_id {
            writeln!(out, "set routing bgp {asn} router-id {}", quote(rid)).ok();
        }
        for net in &bgp.network {
            writeln!(out, "set routing bgp {asn} network {}", quote(net)).ok();
        }
        for net in &bgp.ipv6_network {
            writeln!(out, "set routing bgp {asn} ipv6-network {}", quote(net)).ok();
        }
        if bgp.graceful_restart {
            writeln!(out, "set routing bgp {asn} graceful-restart").ok();
        }
        if bgp.graceful_restart_time != crate::schema::DEFAULT_BGP_GRACEFUL_RESTART_TIME {
            writeln!(
                out,
                "set routing bgp {asn} graceful-restart-time {}",
                bgp.graceful_restart_time
            )
            .ok();
        }
        for (nip, nbr) in &bgp.neighbor {
            if let Some(ras) = nbr.remote_as {
                writeln!(out, "set routing bgp {asn} neighbor {nip} remote-as {ras}").ok();
            }
            if let Some(d) = &nbr.description {
                writeln!(out, "set routing bgp {asn} neighbor {nip} description {}", quote(d)).ok();
            }
            if let Some(mh) = nbr.ebgp_multihop {
                writeln!(out, "set routing bgp {asn} neighbor {nip} ebgp-multihop {mh}").ok();
            }
            if nbr.bfd {
                writeln!(out, "set routing bgp {asn} neighbor {nip} bfd").ok();
            }
            if nbr.ipv6_unicast {
                writeln!(out, "set routing bgp {asn} neighbor {nip} ipv6-unicast").ok();
            }
            if nbr.evpn {
                writeln!(out, "set routing bgp {asn} neighbor {nip} evpn").ok();
            }
            if nbr.extended_nexthop {
                writeln!(out, "set routing bgp {asn} neighbor {nip} extended-nexthop").ok();
            }
            if let Some(ifn) = &nbr.interface {
                writeln!(out, "set routing bgp {asn} neighbor {nip} interface {}", quote(ifn)).ok();
            }
            if let Some(pw) = &nbr.password {
                writeln!(out, "set routing bgp {asn} neighbor {nip} password {}", quote(pw)).ok();
            }
            if let Some(key) = &nbr.tcp_ao_key {
                writeln!(out, "set routing bgp {asn} neighbor {nip} tcp-ao-key {}", quote(key)).ok();
            }
            if nbr.tcp_ao_send_id != 0 {
                writeln!(
                    out,
                    "set routing bgp {asn} neighbor {nip} tcp-ao-send-id {}",
                    nbr.tcp_ao_send_id
                )
                .ok();
            }
            if nbr.tcp_ao_recv_id != 0 {
                writeln!(
                    out,
                    "set routing bgp {asn} neighbor {nip} tcp-ao-recv-id {}",
                    nbr.tcp_ao_recv_id
                )
                .ok();
            }
            if nbr.tcp_ao_alg != crate::schema::TcpAoAlgorithm::HmacSha1 {
                writeln!(
                    out,
                    "set routing bgp {asn} neighbor {nip} tcp-ao-alg {}",
                    nbr.tcp_ao_alg.as_str()
                )
                .ok();
            }
            if let Some(rm) = &nbr.route_map_in {
                writeln!(out, "set routing bgp {asn} neighbor {nip} route-map-in {}", quote(rm)).ok();
            }
            if let Some(rm) = &nbr.route_map_out {
                writeln!(out, "set routing bgp {asn} neighbor {nip} route-map-out {}", quote(rm)).ok();
            }
            if nbr.disable {
                writeln!(out, "set routing bgp {asn} neighbor {nip} disable").ok();
            }
        }
        let evpn = &bgp.evpn;
        if evpn.enable {
            writeln!(out, "set routing bgp {asn} evpn enable true").ok();
        }
        if evpn.advertise_all_vni {
            writeln!(out, "set routing bgp {asn} evpn advertise-all-vni true").ok();
        }
        for (vni, vcfg) in &evpn.vni {
            writeln!(out, "set routing bgp {asn} evpn vni {vni}").ok();
            if let Some(vi) = &vcfg.vxlan_interface {
                writeln!(out, "set routing bgp {asn} evpn vni {vni} vxlan-interface {}", quote(vi)).ok();
            }
            if let Some(rd) = &vcfg.rd {
                writeln!(out, "set routing bgp {asn} evpn vni {vni} rd {}", quote(rd)).ok();
            }
            for rt in &vcfg.import_rt {
                writeln!(out, "set routing bgp {asn} evpn vni {vni} import-rt {}", quote(rt)).ok();
            }
            for rt in &vcfg.export_rt {
                writeln!(out, "set routing bgp {asn} evpn vni {vni} export-rt {}", quote(rt)).ok();
            }
            if let Some(ip) = &vcfg.vtep_ip {
                writeln!(out, "set routing bgp {asn} evpn vni {vni} vtep-ip {}", quote(ip)).ok();
            }
        }
    }
    let ospf = &config.routing.ospf;
    if let Some(rid) = &ospf.router_id {
        writeln!(out, "set routing ospf router-id {}", quote(rid)).ok();
    }
    for (aid, area) in &ospf.area {
        for net in &area.network {
            writeln!(out, "set routing ospf area {aid} network {}", quote(net)).ok();
        }
    }
    for iface in &ospf.passive_interface {
        writeln!(out, "set routing ospf passive-interface {}", quote(iface)).ok();
    }
    if ospf.default_information_originate {
        writeln!(out, "set routing ospf default-information originate").ok();
    }
    let ospfv3 = &config.routing.ospfv3;
    if let Some(rid) = &ospfv3.router_id {
        writeln!(out, "set routing ospfv3 router-id {}", quote(rid)).ok();
    }
    for (aid, area) in &ospfv3.area {
        for iface in &area.interface {
            writeln!(out, "set routing ospfv3 area {aid} interface {}", quote(iface)).ok();
        }
    }
    for iface in &ospfv3.passive_interface {
        writeln!(out, "set routing ospfv3 passive-interface {}", quote(iface)).ok();
    }
    if ospfv3.default_information_originate {
        writeln!(out, "set routing ospfv3 default-information originate").ok();
    }
    let igmp = &config.routing.igmp_proxy;
    if igmp.enable {
        writeln!(out, "set routing igmp-proxy enable true").ok();
    }
    for (ifn, icfg) in &igmp.interface {
        writeln!(out, "set routing igmp-proxy interface {ifn} role {}", icfg.role.as_str()).ok();
        for sub in &icfg.alt_subnet {
            writeln!(out, "set routing igmp-proxy interface {ifn} alt-subnet {}", quote(sub)).ok();
        }
        if let Some(t) = icfg.threshold {
            writeln!(out, "set routing igmp-proxy interface {ifn} threshold {t}").ok();
        }
    }
    let mld = &config.routing.mld_proxy;
    if mld.enable {
        writeln!(out, "set routing mld-proxy enable true").ok();
    }
    for (ifn, icfg) in &mld.interface {
        writeln!(out, "set routing mld-proxy interface {ifn} role {}", icfg.role.as_str()).ok();
        for sub in &icfg.alt_subnet {
            writeln!(out, "set routing mld-proxy interface {ifn} alt-subnet {}", quote(sub)).ok();
        }
        if let Some(t) = icfg.threshold {
            writeln!(out, "set routing mld-proxy interface {ifn} threshold {t}").ok();
        }
    }
    let pim = &config.routing.pim;
    if pim.enable {
        writeln!(out, "set routing pim enable true").ok();
    }
    for ifn in &pim.interface {
        writeln!(out, "set routing pim interface {}", quote(ifn)).ok();
    }
    for (rp, rcfg) in &pim.rp {
        if rcfg.group.is_empty() {
            writeln!(out, "set routing pim rp {rp}").ok();
        } else {
            for grp in &rcfg.group {
                writeln!(out, "set routing pim rp {rp} group {}", quote(grp)).ok();
            }
        }
    }
    if let Some(spt) = pim.spt_threshold {
        writeln!(out, "set routing pim spt-threshold {spt}").ok();
    }
    let bsr = &pim.bsr;
    if bsr.enable {
        writeln!(out, "set routing pim bsr enable true").ok();
    }
    if bsr.candidate_bsr {
        writeln!(out, "set routing pim bsr candidate-bsr true").ok();
    }
    if let Some(addr) = &bsr.bsr_address {
        writeln!(out, "set routing pim bsr bsr-address {}", quote(addr)).ok();
    }
    if bsr.bsr_priority != 64 {
        writeln!(out, "set routing pim bsr bsr-priority {}", bsr.bsr_priority).ok();
    }
    if bsr.hash_mask_len != 30 {
        writeln!(out, "set routing pim bsr hash-mask-len {}", bsr.hash_mask_len).ok();
    }
    if bsr.candidate_rp {
        writeln!(out, "set routing pim bsr candidate-rp true").ok();
    }
    if let Some(addr) = &bsr.rp_address {
        writeln!(out, "set routing pim bsr rp-address {}", quote(addr)).ok();
    }
    if bsr.rp_priority != 192 {
        writeln!(out, "set routing pim bsr rp-priority {}", bsr.rp_priority).ok();
    }
    if bsr.rp_holdtime != 150 {
        writeln!(out, "set routing pim bsr rp-holdtime {}", bsr.rp_holdtime).ok();
    }
    for grp in &bsr.rp_group {
        writeln!(out, "set routing pim bsr rp-group {}", quote(grp)).ok();
    }
    let rip = &config.routing.rip;
    for net in &rip.network {
        writeln!(out, "set routing rip network {}", quote(net)).ok();
    }
    for iface in &rip.interface {
        writeln!(out, "set routing rip interface {}", quote(iface)).ok();
    }
    for iface in &rip.passive_interface {
        writeln!(out, "set routing rip passive-interface {}", quote(iface)).ok();
    }
    for nbr in &rip.neighbor {
        writeln!(out, "set routing rip neighbor {}", quote(nbr)).ok();
    }
    if rip.default_information_originate {
        writeln!(out, "set routing rip default-information originate").ok();
    }
    if rip.update_interval != 30 {
        writeln!(out, "set routing rip timers update {}", rip.update_interval).ok();
    }
    if rip.route_timeout != 180 {
        writeln!(out, "set routing rip timers timeout {}", rip.route_timeout).ok();
    }
    let ripng = &config.routing.ripng;
    for net in &ripng.network {
        writeln!(out, "set routing ripng network {}", quote(net)).ok();
    }
    for iface in &ripng.interface {
        writeln!(out, "set routing ripng interface {}", quote(iface)).ok();
    }
    for iface in &ripng.passive_interface {
        writeln!(out, "set routing ripng passive-interface {}", quote(iface)).ok();
    }
    if ripng.default_information_originate {
        writeln!(out, "set routing ripng default-information originate").ok();
    }
    if ripng.update_interval != 30 {
        writeln!(out, "set routing ripng timers update {}", ripng.update_interval).ok();
    }
    if ripng.route_timeout != 180 {
        writeln!(out, "set routing ripng timers timeout {}", ripng.route_timeout).ok();
    }
    let babel = &config.routing.babel;
    if babel.enable {
        writeln!(out, "set routing babel enable true").ok();
    }
    if let Some(rid) = &babel.router_id {
        writeln!(out, "set routing babel router-id {}", quote(rid)).ok();
    }
    if babel.redistribute_connected {
        writeln!(out, "set routing babel redistribute-connected true").ok();
    }
    if babel.redistribute_static {
        writeln!(out, "set routing babel redistribute-static true").ok();
    }
    if let Some(key) = &babel.hmac_key {
        writeln!(out, "set routing babel hmac-key {}", quote(key)).ok();
    }
    if let Some(kid) = &babel.hmac_key_id {
        writeln!(out, "set routing babel hmac-key-id {}", quote(kid)).ok();
    }
    if !babel.ipv4_via_ipv6 {
        writeln!(out, "set routing babel ipv4-via-ipv6 false").ok();
    }
    for (ifn, icfg) in &babel.interface {
        writeln!(out, "set routing babel interface {ifn}").ok();
        if !icfg.wired {
            writeln!(out, "set routing babel interface {ifn} wired false").ok();
        }
        if icfg.hello_interval_ms != 4000 {
            writeln!(out, "set routing babel interface {ifn} hello-interval-ms {}", icfg.hello_interval_ms).ok();
        }
        if icfg.update_interval_ms != 16_000 {
            writeln!(out, "set routing babel interface {ifn} update-interval-ms {}", icfg.update_interval_ms).ok();
        }
        if icfg.rxcost != 96 {
            writeln!(out, "set routing babel interface {ifn} rxcost {}", icfg.rxcost).ok();
        }
        if !icfg.split_horizon {
            writeln!(out, "set routing babel interface {ifn} split-horizon false").ok();
        }
    }
    let isis = &config.routing.isis;
    if isis.enable {
        writeln!(out, "set routing isis enable true").ok();
    }
    if let Some(net) = &isis.net {
        writeln!(out, "set routing isis net {}", quote(net)).ok();
    }
    if isis.level != crate::schema::IsisLevel::Level12 {
        writeln!(out, "set routing isis level {}", isis.level.as_str()).ok();
    }
    if isis.metric_style != "wide" {
        writeln!(out, "set routing isis metric-style {}", quote(&isis.metric_style)).ok();
    }
    if !isis.multi_topology {
        writeln!(out, "set routing isis multi-topology false").ok();
    }
    if let Some(pw) = &isis.password {
        writeln!(out, "set routing isis password {}", quote(pw)).ok();
    }
    for (ifn, icfg) in &isis.interface {
        writeln!(out, "set routing isis interface {ifn}").ok();
        if icfg.passive {
            writeln!(out, "set routing isis interface {ifn} passive true").ok();
        }
        if icfg.metric != 10 {
            writeln!(out, "set routing isis interface {ifn} metric {}", icfg.metric).ok();
        }
        if icfg.priority != 64 {
            writeln!(out, "set routing isis interface {ifn} priority {}", icfg.priority).ok();
        }
        if icfg.hello_interval != 10 {
            writeln!(out, "set routing isis interface {ifn} hello-interval {}", icfg.hello_interval).ok();
        }
        if icfg.hello_multiplier != 3 {
            writeln!(out, "set routing isis interface {ifn} hello-multiplier {}", icfg.hello_multiplier).ok();
        }
        if icfg.point_to_point {
            writeln!(out, "set routing isis interface {ifn} point-to-point true").ok();
        }
    }
    let ecmp = &config.routing.ecmp;
    if ecmp.enable {
        writeln!(out, "set routing ecmp enable true").ok();
    }
    for (nh_ip, nh) in &ecmp.nexthop {
        writeln!(out, "set routing ecmp next-hop {nh_ip} weight {}", nh.weight).ok();
        if let Some(i) = &nh.interface {
            writeln!(out, "set routing ecmp next-hop {nh_ip} interface {}", quote(i)).ok();
        }
        if nh.disable {
            writeln!(out, "set routing ecmp next-hop {nh_ip} disable").ok();
        }
    }
    for (iface, ra) in &config.routing.ipv6.ra {
        for p in &ra.prefix {
            writeln!(out, "set routing ipv6 ra {iface} prefix {}", quote(p)).ok();
        }
        if ra.managed {
            writeln!(out, "set routing ipv6 ra {iface} managed true").ok();
        }
        if ra.other_config {
            writeln!(out, "set routing ipv6 ra {iface} other-config true").ok();
        }
        for r in &ra.rdnss {
            writeln!(out, "set routing ipv6 ra {iface} rdnss {}", quote(r)).ok();
        }
        if ra.disable {
            writeln!(out, "set routing ipv6 ra {iface} disable").ok();
        }
    }
    for (wan, pd) in &config.routing.ipv6.dhcpv6_pd {
        writeln!(out, "set routing ipv6 dhcpv6-pd {wan} prefix-length {}", pd.prefix_len).ok();
        for (lan, sla) in &pd.delegate_to {
            writeln!(out, "set routing ipv6 dhcpv6-pd {wan} interface {lan} sla-id {sla}").ok();
        }
        if pd.disable {
            writeln!(out, "set routing ipv6 dhcpv6-pd {wan} disable").ok();
        }
    }
    for (pip, bp) in &config.routing.bfd.peer {
        writeln!(out, "set routing bfd peer {pip} min-tx {}", bp.min_tx_ms).ok();
        writeln!(out, "set routing bfd peer {pip} min-rx {}", bp.min_rx_ms).ok();
        writeln!(out, "set routing bfd peer {pip} multiplier {}", bp.multiplier).ok();
        if let Some(src) = &bp.source_address {
            writeln!(out, "set routing bfd peer {pip} source-address {}", quote(src)).ok();
        }
        if bp.disable {
            writeln!(out, "set routing bfd peer {pip} disable").ok();
        }
    }
    for (pname, pl) in &config.routing.prefix_list {
        for (rnum, r) in &pl.rule {
            writeln!(out, "set routing prefix-list {pname} rule {rnum} action {}", r.action.as_str()).ok();
            writeln!(out, "set routing prefix-list {pname} rule {rnum} prefix {}", quote(&r.prefix)).ok();
            if let Some(ge) = r.ge {
                writeln!(out, "set routing prefix-list {pname} rule {rnum} ge {ge}").ok();
            }
            if let Some(le) = r.le {
                writeln!(out, "set routing prefix-list {pname} rule {rnum} le {le}").ok();
            }
        }
    }
    for (rname, rm) in &config.routing.route_map {
        for (rnum, r) in &rm.rule {
            writeln!(out, "set routing route-map {rname} rule {rnum} action {}", r.action.as_str()).ok();
            if let Some(pl) = &r.match_prefix_list {
                writeln!(out, "set routing route-map {rname} rule {rnum} match prefix-list {}", quote(pl)).ok();
            }
            if let Some(mc) = &r.match_community {
                writeln!(out, "set routing route-map {rname} rule {rnum} match community {}", quote(mc)).ok();
            }
            if let Some(rpki_st) = r.match_rpki {
                writeln!(out, "set routing route-map {rname} rule {rnum} match rpki {}", rpki_st.as_str()).ok();
            }
            if let Some(lp) = r.set_local_pref {
                writeln!(out, "set routing route-map {rname} rule {rnum} set local-preference {lp}").ok();
            }
            if let Some(med) = r.set_med {
                writeln!(out, "set routing route-map {rname} rule {rnum} set metric {med}").ok();
            }
            if let Some(sc) = &r.set_community {
                writeln!(out, "set routing route-map {rname} rule {rnum} set community {}", quote(sc)).ok();
            }
            if let Some(ap) = r.set_as_path_prepend {
                writeln!(out, "set routing route-map {rname} rule {rnum} set as-path-prepend {ap}").ok();
            }
        }
    }
    let rpki = &config.routing.rpki;
    if rpki.enable {
        writeln!(out, "set routing rpki enable true").ok();
    }
    if rpki.poll_interval_secs != 300 {
        writeln!(out, "set routing rpki poll-interval {}", rpki.poll_interval_secs).ok();
    }
    for (cname, ccfg) in &rpki.cache {
        if !ccfg.host.is_empty() {
            writeln!(out, "set routing rpki cache {cname} host {}", quote(&ccfg.host)).ok();
        }
        if ccfg.port != 323 {
            writeln!(out, "set routing rpki cache {cname} port {}", ccfg.port).ok();
        }
        if ccfg.preference != 1 {
            writeln!(out, "set routing rpki cache {cname} preference {}", ccfg.preference).ok();
        }
    }
    let nhrp = &config.routing.nhrp;
    if nhrp.enable {
        writeln!(out, "set routing nhrp enable true").ok();
    }
    for (ifn, ncfg) in &nhrp.interface {
        writeln!(out, "set routing nhrp interface {ifn}").ok();
        if ncfg.network_id != 1 {
            writeln!(out, "set routing nhrp interface {ifn} network-id {}", ncfg.network_id).ok();
        }
        if ncfg.holdtime != 300 {
            writeln!(out, "set routing nhrp interface {ifn} holdtime {}", ncfg.holdtime).ok();
        }
        for nhs in &ncfg.nhs {
            writeln!(out, "set routing nhrp interface {ifn} nhs {}", quote(nhs)).ok();
        }
        for (proto_ip, nbma_ip) in &ncfg.map {
            writeln!(out, "set routing nhrp interface {ifn} map {proto_ip} {}", quote(nbma_ip)).ok();
        }
        if let Some(auth) = &ncfg.authentication {
            writeln!(out, "set routing nhrp interface {ifn} authentication {}", quote(auth)).ok();
        }
        if ncfg.redirect {
            writeln!(out, "set routing nhrp interface {ifn} redirect true").ok();
        }
        if ncfg.shortcut {
            writeln!(out, "set routing nhrp interface {ifn} shortcut true").ok();
        }
    }
    let mpls = &config.routing.mpls;
    if mpls.enable {
        writeln!(out, "set routing mpls enable true").ok();
    }
    if mpls.platform_labels != 100_000 {
        writeln!(out, "set routing mpls platform-labels {}", mpls.platform_labels).ok();
    }
    for ifn in &mpls.interface {
        writeln!(out, "set routing mpls interface {}", quote(ifn)).ok();
    }
    let ldp = &mpls.ldp;
    if ldp.enable {
        writeln!(out, "set routing mpls ldp enable true").ok();
    }
    if let Some(rid) = &ldp.router_id {
        writeln!(out, "set routing mpls ldp router-id {}", quote(rid)).ok();
    }
    if let Some(ta) = &ldp.transport_address {
        writeln!(out, "set routing mpls ldp transport-address {}", quote(ta)).ok();
    }
    if ldp.hello_holdtime != 15 {
        writeln!(out, "set routing mpls ldp hello-holdtime {}", ldp.hello_holdtime).ok();
    }
    if ldp.keepalive_holdtime != 180 {
        writeln!(out, "set routing mpls ldp keepalive-holdtime {}", ldp.keepalive_holdtime).ok();
    }
    for (lname, lsp) in &mpls.static_lsp {
        if let Some(l) = lsp.in_label {
            writeln!(out, "set routing mpls static-lsp {lname} in-label {l}").ok();
        }
        if let Some(p) = &lsp.prefix {
            writeln!(out, "set routing mpls static-lsp {lname} prefix {}", quote(p)).ok();
        }
        if let Some(l) = lsp.out_label {
            writeln!(out, "set routing mpls static-lsp {lname} out-label {l}").ok();
        }
        if let Some(nh) = &lsp.next_hop {
            writeln!(out, "set routing mpls static-lsp {lname} next-hop {}", quote(nh)).ok();
        }
        if let Some(i) = &lsp.interface {
            writeln!(out, "set routing mpls static-lsp {lname} interface {}", quote(i)).ok();
        }
    }
    let rsvp = &config.routing.rsvp_te;
    if rsvp.enable {
        writeln!(out, "set routing rsvp-te enable true").ok();
    }
    if let Some(rid) = &rsvp.router_id {
        writeln!(out, "set routing rsvp-te router-id {}", quote(rid)).ok();
    }
    if rsvp.refresh_interval != 30 {
        writeln!(out, "set routing rsvp-te refresh-interval {}", rsvp.refresh_interval).ok();
    }
    for ifn in &rsvp.interface {
        writeln!(out, "set routing rsvp-te interface {}", quote(ifn)).ok();
    }
    for (tname, tcfg) in &rsvp.tunnel {
        writeln!(out, "set routing rsvp-te tunnel {tname} tunnel-id {}", tcfg.tunnel_id).ok();
        if !tcfg.destination.is_empty() {
            writeln!(out, "set routing rsvp-te tunnel {tname} destination {}", quote(&tcfg.destination)).ok();
        }
        if let Some(s) = &tcfg.source {
            writeln!(out, "set routing rsvp-te tunnel {tname} source {}", quote(s)).ok();
        }
        if tcfg.bandwidth_kbps != 0 {
            writeln!(out, "set routing rsvp-te tunnel {tname} bandwidth-kbps {}", tcfg.bandwidth_kbps).ok();
        }
        if tcfg.setup_priority != 7 {
            writeln!(out, "set routing rsvp-te tunnel {tname} setup-priority {}", tcfg.setup_priority).ok();
        }
        if tcfg.hold_priority != 7 {
            writeln!(out, "set routing rsvp-te tunnel {tname} hold-priority {}", tcfg.hold_priority).ok();
        }
        for hop in &tcfg.explicit_path {
            writeln!(out, "set routing rsvp-te tunnel {tname} explicit-path {}", quote(hop)).ok();
        }
        if !tcfg.record_route {
            writeln!(out, "set routing rsvp-te tunnel {tname} record-route false").ok();
        }
    }
    let sr = &config.routing.segment_routing;
    if sr.enable {
        writeln!(out, "set routing segment-routing enable true").ok();
    }
    if sr.srgb_start != 16_000 {
        writeln!(out, "set routing segment-routing srgb-start {}", sr.srgb_start).ok();
    }
    if sr.srgb_range != 8_000 {
        writeln!(out, "set routing segment-routing srgb-range {}", sr.srgb_range).ok();
    }
    for (pfx, idx) in &sr.prefix_sid {
        writeln!(out, "set routing segment-routing prefix-sid {} {idx}", quote(pfx)).ok();
    }
    if sr.srv6.enable {
        writeln!(out, "set routing segment-routing srv6 enable true").ok();
    }
    if let Some(loc) = &sr.srv6.locator {
        writeln!(out, "set routing segment-routing srv6 locator {}", quote(loc)).ok();
    }
    for (sid, scfg) in &sr.srv6.local_sid {
        writeln!(out, "set routing segment-routing srv6 local-sid {sid} action {}", scfg.action).ok();
        if let Some(nh) = &scfg.next_hop {
            writeln!(out, "set routing segment-routing srv6 local-sid {sid} next-hop {}", quote(nh)).ok();
        }
        if let Some(tbl) = scfg.table {
            writeln!(out, "set routing segment-routing srv6 local-sid {sid} table {tbl}").ok();
        }
        if let Some(ifn) = &scfg.interface {
            writeln!(out, "set routing segment-routing srv6 local-sid {sid} interface {}", quote(ifn)).ok();
        }
    }
    for (pname, pcfg) in &sr.srv6.policy {
        if let Some(pfx) = &pcfg.prefix {
            writeln!(out, "set routing segment-routing srv6 policy {pname} prefix {}", quote(pfx)).ok();
        }
        if pcfg.mode != "encap" {
            writeln!(out, "set routing segment-routing srv6 policy {pname} mode {}", pcfg.mode).ok();
        }
        for sid in &pcfg.sid_list {
            writeln!(out, "set routing segment-routing srv6 policy {pname} sid {}", quote(sid)).ok();
        }
    }

    let d = &config.service.dhcp_server;
    if let Some(vg) = &d.vrrp_group {
        writeln!(out, "set service dhcp-server vrrp-group {}", quote(vg)).ok();
    }
    if let Some(peer) = &d.sync_peer {
        writeln!(out, "set service dhcp-server sync-peer {}", quote(peer)).ok();
    }
    if d.sync_port != 6470 {
        writeln!(out, "set service dhcp-server sync-port {}", d.sync_port).ok();
    }
    for (cidr, net) in &d.network {
        if let Some(s) = &net.range_start {
            writeln!(out, "set service dhcp-server network {cidr} range start {}", quote(s)).ok();
        }
        if let Some(e) = &net.range_stop {
            writeln!(out, "set service dhcp-server network {cidr} range stop {}", quote(e)).ok();
        }
        if let Some(gw) = &net.default_router {
            writeln!(
                out,
                "set service dhcp-server network {cidr} default-router {}",
                quote(gw)
            )
            .ok();
        }
        if let Some(lease) = net.lease {
            writeln!(out, "set service dhcp-server network {cidr} lease {lease}").ok();
        }
        if let Some(domain) = &net.domain_name {
            writeln!(
                out,
                "set service dhcp-server network {cidr} domain-name {}",
                quote(domain)
            )
            .ok();
        }
        if let Some(vg) = &net.vrrp_group {
            writeln!(
                out,
                "set service dhcp-server network {cidr} vrrp-group {}",
                quote(vg)
            )
            .ok();
        }
        for dns in &net.dns_server {
            writeln!(
                out,
                "set service dhcp-server network {cidr} dns-server {}",
                quote(dns)
            )
            .ok();
        }
        for ntp in &net.ntp_server {
            writeln!(
                out,
                "set service dhcp-server network {cidr} ntp-server {}",
                quote(ntp)
            )
            .ok();
        }
        for (code, val) in &net.option {
            writeln!(
                out,
                "set service dhcp-server network {cidr} option {code} {}",
                quote(val)
            )
            .ok();
        }
        for (mname, m) in &net.static_mapping {
            if let Some(mac) = &m.mac {
                writeln!(
                    out,
                    "set service dhcp-server network {cidr} static-mapping {mname} mac {}",
                    quote(mac)
                )
                .ok();
            }
            if let Some(ip) = &m.ip {
                writeln!(
                    out,
                    "set service dhcp-server network {cidr} static-mapping {mname} ip {}",
                    quote(ip)
                )
                .ok();
            }
        }
    }

    for iface in &config.service.dns_forwarder.listen_interface {
        writeln!(
            out,
            "set service dns-forwarder listen-interface {}",
            quote(iface)
        )
        .ok();
        if let Some(note) = config.service.dns_forwarder.listen_note.get(iface) {
            writeln!(
                out,
                "set service dns-forwarder listen-interface {} note {}",
                quote(iface),
                quote(note)
            )
            .ok();
        }
    }
    for ip in &config.service.dns_forwarder.listen_address {
        writeln!(out, "set service dns-forwarder listen-address {}", quote(ip)).ok();
        if let Some(note) = config.service.dns_forwarder.listen_note.get(ip) {
            writeln!(
                out,
                "set service dns-forwarder listen-address {} note {}",
                quote(ip),
                quote(note)
            )
            .ok();
        }
    }
    for ip in &config.service.dns_forwarder.upstream {
        writeln!(out, "set service dns-forwarder upstream {}", quote(ip)).ok();
        if let Some(note) = config.service.dns_forwarder.upstream_note.get(ip) {
            writeln!(
                out,
                "set service dns-forwarder upstream {} note {}",
                quote(ip),
                quote(note)
            )
            .ok();
        }
    }
    if config.service.dns_forwarder.register_dhcp_leases {
        writeln!(out, "set service dns-forwarder register-dhcp-leases true").ok();
    }
    for dom in &config.service.dns_forwarder.block_domains {
        writeln!(out, "set service dns-forwarder block-domain {}", quote(dom)).ok();
    }
    for url in &config.service.dns_forwarder.blocklist_urls {
        writeln!(out, "set service dns-forwarder blocklist {}", quote(url)).ok();
    }
    if config.service.dns_forwarder.blocklist_refresh_hours != 24 {
        writeln!(
            out,
            "set service dns-forwarder blocklist-refresh {}",
            config.service.dns_forwarder.blocklist_refresh_hours
        )
        .ok();
    }
    for (target, host) in &config.service.netwatch.host {
        writeln!(
            out,
            "set service netwatch host {target} mode {}",
            host.mode.as_str()
        )
        .ok();
        if let Some(p) = host.port {
            writeln!(out, "set service netwatch host {target} port {p}").ok();
        }
        writeln!(
            out,
            "set service netwatch host {target} interval {}",
            host.interval_secs
        )
        .ok();
        writeln!(
            out,
            "set service netwatch host {target} timeout {}",
            host.timeout_secs
        )
        .ok();
        if let Some(desc) = &host.description {
            writeln!(
                out,
                "set service netwatch host {target} description {}",
                quote(desc)
            )
            .ok();
        }
    }
    for (name, ddns) in &config.service.ddns {
        writeln!(
            out,
            "set service ddns {name} provider {}",
            ddns.provider.as_str()
        )
        .ok();
        if let Some(h) = &ddns.hostname {
            writeln!(out, "set service ddns {name} hostname {}", quote(h)).ok();
        }
        if let Some(t) = &ddns.token {
            writeln!(out, "set service ddns {name} token {}", quote(t)).ok();
        }
        if let Some(z) = &ddns.zone {
            writeln!(out, "set service ddns {name} zone {}", quote(z)).ok();
        }
        if let Some(u) = &ddns.url {
            writeln!(out, "set service ddns {name} url {}", quote(u)).ok();
        }
        if let Some(iface) = &ddns.interface {
            writeln!(out, "set service ddns {name} interface {}", quote(iface)).ok();
        }
        writeln!(
            out,
            "set service ddns {name} interval {}",
            ddns.interval_secs
        )
        .ok();
    }
    if !config.service.netflow.collectors.is_empty() {
        for c in &config.service.netflow.collectors {
            writeln!(out, "set service netflow collector {}", quote(c)).ok();
        }
        writeln!(
            out,
            "set service netflow version {}",
            config.service.netflow.version.as_str()
        )
        .ok();
        writeln!(
            out,
            "set service netflow interval {}",
            config.service.netflow.interval_secs
        )
        .ok();
        if config.service.netflow.engine_id != 1 {
            writeln!(
                out,
                "set service netflow engine-id {}",
                config.service.netflow.engine_id
            )
            .ok();
        }
    }
    for (ifname, q) in &config.service.qos {
        if let Some(dl) = q.download_mbps {
            writeln!(out, "set service qos interface {ifname} download {dl}").ok();
        }
        if let Some(ul) = q.upload_mbps {
            writeln!(out, "set service qos interface {ifname} upload {ul}").ok();
        }
        if let Some(oh) = q.overhead {
            writeln!(out, "set service qos interface {ifname} overhead {oh}").ok();
        }
        if q.ack_filter {
            writeln!(out, "set service qos interface {ifname} ack-filter enable").ok();
        }
        for (ip, h) in &q.host {
            if let Some(desc) = &h.description {
                writeln!(
                    out,
                    "set service qos interface {ifname} host {ip} description {}",
                    quote(desc)
                )
                .ok();
            }
            if let Some(dl) = h.download_mbps {
                writeln!(out, "set service qos interface {ifname} host {ip} download {dl}").ok();
            }
            if let Some(ul) = h.upload_mbps {
                writeln!(out, "set service qos interface {ifname} host {ip} upload {ul}").ok();
            }
            if let Some(cdl) = h.ceil_download_mbps {
                writeln!(
                    out,
                    "set service qos interface {ifname} host {ip} ceil-download {cdl}"
                )
                .ok();
            }
            if let Some(cul) = h.ceil_upload_mbps {
                writeln!(
                    out,
                    "set service qos interface {ifname} host {ip} ceil-upload {cul}"
                )
                .ok();
            }
        }
    }
    for (gname, grp) in &config.service.vrrp.group {
        if let Some(desc) = &grp.description {
            writeln!(out, "set service vrrp group {gname} description {}", quote(desc)).ok();
        }
        if let Some(iface) = &grp.interface {
            writeln!(out, "set service vrrp group {gname} interface {}", quote(iface)).ok();
        }
        if let Some(vrid) = grp.vrid {
            writeln!(out, "set service vrrp group {gname} vrid {vrid}").ok();
        }
        writeln!(out, "set service vrrp group {gname} priority {}", grp.priority).ok();
        writeln!(
            out,
            "set service vrrp group {gname} advertise-interval {}",
            grp.advertise_interval
        )
        .ok();
        if !grp.preempt {
            writeln!(out, "set service vrrp group {gname} preempt false").ok();
        }
        for addr in &grp.virtual_address {
            writeln!(
                out,
                "set service vrrp group {gname} virtual-address {}",
                quote(addr)
            )
            .ok();
        }
        if grp.disable {
            writeln!(out, "set service vrrp group {gname} disable").ok();
        }
    }

    let cts = &config.service.conntrack_sync;
    if cts.enable {
        writeln!(out, "set service conntrack-sync enable").ok();
    }
    if let Some(iface) = &cts.interface {
        writeln!(out, "set service conntrack-sync interface {}", quote(iface)).ok();
    }
    if let Some(peer) = &cts.peer_address {
        writeln!(out, "set service conntrack-sync peer-address {}", quote(peer)).ok();
    }
    if cts.enable || cts.port != 3780 {
        writeln!(out, "set service conntrack-sync port {}", cts.port).ok();
    }
    if cts.sync_interval_secs != 1 {
        writeln!(
            out,
            "set service conntrack-sync sync-interval {}",
            cts.sync_interval_secs
        )
        .ok();
    }
    if let Some(sec) = &cts.secret {
        writeln!(out, "set service conntrack-sync secret {}", quote(sec)).ok();
    }
    if !cts.encryption {
        writeln!(out, "set service conntrack-sync encryption disable").ok();
    }
    if cts.disable {
        writeln!(out, "set service conntrack-sync disable").ok();
    }

    let snmp = &config.service.snmp;
    if let Some(la) = &snmp.listen_address {
        writeln!(out, "set service snmp listen-address {}", quote(la)).ok();
    }
    if !snmp.community.is_empty() || !snmp.v3.user.is_empty() || snmp.port != 161 {
        writeln!(out, "set service snmp port {}", snmp.port).ok();
    }
    if let Some(c) = &snmp.contact {
        writeln!(out, "set service snmp contact {}", quote(c)).ok();
    }
    if let Some(l) = &snmp.location {
        writeln!(out, "set service snmp location {}", quote(l)).ok();
    }
    if let Some(d) = &snmp.description {
        writeln!(out, "set service snmp description {}", quote(d)).ok();
    }
    for (_cname, c) in &snmp.community {
        writeln!(
            out,
            "set service snmp community <redacted> authorization {}",
            c.authorization
        )
        .ok();
        if let Some(net) = &c.network {
            writeln!(
                out,
                "set service snmp community <redacted> network {}",
                quote(net)
            )
            .ok();
        }
    }
    for (uname, u) in &snmp.v3.user {
        writeln!(
            out,
            "set service snmp v3 user {uname} auth type {}",
            u.auth_type
        )
        .ok();
        if let Some(pw) = &u.auth_password {
            writeln!(
                out,
                "set service snmp v3 user {uname} auth plaintext-key {}",
                quote(pw)
            )
            .ok();
        }
        writeln!(
            out,
            "set service snmp v3 user {uname} privacy type {}",
            u.priv_type
        )
        .ok();
        if let Some(pw) = &u.priv_password {
            writeln!(
                out,
                "set service snmp v3 user {uname} privacy plaintext-key {}",
                quote(pw)
            )
            .ok();
        }
        writeln!(out, "set service snmp v3 user {uname} mode {}", u.mode).ok();
    }

    let m = &config.service.metrics;
    if m.enable {
        writeln!(out, "set service metrics enable true").ok();
    }
    if let Some(la) = &m.listen_address {
        writeln!(out, "set service metrics listen-address {}", quote(la)).ok();
    }
    if m.enable || m.port != 9100 {
        writeln!(out, "set service metrics port {}", m.port).ok();
    }

    for iface in &config.service.mdns.repeater.interface {
        writeln!(out, "set service mdns repeater interface {}", quote(iface)).ok();
    }
    if config.service.mdns.repeater.disable {
        writeln!(out, "set service mdns repeater disable").ok();
    }
    for iface in &config.service.ssdp_relay.interface {
        writeln!(out, "set service ssdp-relay interface {}", quote(iface)).ok();
    }
    if config.service.ssdp_relay.disable {
        writeln!(out, "set service ssdp-relay disable").ok();
    }
    let api = &config.service.api;
    if api.enable {
        writeln!(out, "set service api enable true").ok();
    }
    if let Some(la) = &api.listen_address {
        writeln!(out, "set service api listen-address {}", quote(la)).ok();
    }
    if api.enable || api.port != 8080 {
        writeln!(out, "set service api port {}", api.port).ok();
    }
    if let Some(cors) = &api.cors_allow_origin {
        writeln!(out, "set service api cors-allow-origin {}", quote(cors)).ok();
    }
    if api.allow_insecure_http {
        writeln!(out, "set service api allow-insecure-http true").ok();
    }
    if let Some(c) = &api.tls_cert {
        writeln!(out, "set service api tls cert {}", quote(c)).ok();
    }
    if let Some(k) = &api.tls_key {
        writeln!(out, "set service api tls key {}", quote(k)).ok();
    }
    let acme = &api.acme;
    if acme.enable {
        writeln!(out, "set service api acme enable true").ok();
    }
    for d in &acme.domain {
        writeln!(out, "set service api acme domain {}", quote(d)).ok();
    }
    if let Some(e) = &acme.email {
        writeln!(out, "set service api acme email {}", quote(e)).ok();
    }
    if let Some(u) = &acme.directory_url {
        writeln!(out, "set service api acme directory-url {}", quote(u)).ok();
    }
    if acme.staging {
        writeln!(out, "set service api acme staging true").ok();
    }
    if acme.challenge != crate::schema::AcmeChallengeType::Http01 {
        writeln!(out, "set service api acme challenge {}", acme.challenge.as_str()).ok();
    }
    if acme.http_port != 80 {
        writeln!(out, "set service api acme http-port {}", acme.http_port).ok();
    }
    if acme.tls_alpn_port != 443 {
        writeln!(out, "set service api acme tls-alpn-port {}", acme.tls_alpn_port).ok();
    }
    if let Some(p) = acme.dns.provider {
        writeln!(out, "set service api acme dns provider {}", p.as_str()).ok();
    }
    if let Some(tok) = &acme.dns.api_token {
        writeln!(out, "set service api acme dns api-token {}", quote(tok)).ok();
    }
    if let Some(z) = &acme.dns.zone_id {
        writeln!(out, "set service api acme dns zone-id {}", quote(z)).ok();
    }
    if let Some(w) = &acme.dns.webhook_url {
        writeln!(out, "set service api acme dns webhook-url {}", quote(w)).ok();
    }
    if acme.dns.propagation_delay != 20 {
        writeln!(
            out,
            "set service api acme dns propagation-delay {}",
            acme.dns.propagation_delay
        )
        .ok();
    }
    if let Some(sd) = &acme.state_dir {
        writeln!(out, "set service api acme state-dir {}", quote(sd)).ok();
    }

    for (gname, grp) in &config.vpn.ipsec.ike_group {
        writeln!(out, "set vpn ipsec ike-group {gname} lifetime {}", grp.lifetime).ok();
        writeln!(
            out,
            "set vpn ipsec ike-group {gname} key-exchange {}",
            grp.key_exchange.as_str()
        )
        .ok();
        for (pid, prop) in &grp.proposal {
            writeln!(
                out,
                "set vpn ipsec ike-group {gname} proposal {pid} encryption {}",
                prop.encryption
            )
            .ok();
            writeln!(
                out,
                "set vpn ipsec ike-group {gname} proposal {pid} hash {}",
                prop.hash
            )
            .ok();
            writeln!(
                out,
                "set vpn ipsec ike-group {gname} proposal {pid} dh-group {}",
                prop.dh_group
            )
            .ok();
        }
    }
    for (gname, grp) in &config.vpn.ipsec.esp_group {
        writeln!(out, "set vpn ipsec esp-group {gname} lifetime {}", grp.lifetime).ok();
        writeln!(out, "set vpn ipsec esp-group {gname} pfs {}", grp.pfs).ok();
        for (pid, prop) in &grp.proposal {
            writeln!(
                out,
                "set vpn ipsec esp-group {gname} proposal {pid} encryption {}",
                prop.encryption
            )
            .ok();
            writeln!(
                out,
                "set vpn ipsec esp-group {gname} proposal {pid} hash {}",
                prop.hash
            )
            .ok();
        }
    }
    for (paddr, peer) in &config.vpn.ipsec.site_to_site.peer {
        if let Some(desc) = &peer.description {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} description {}",
                quote(desc)
            )
            .ok();
        }
        if peer.disable {
            writeln!(out, "set vpn ipsec site-to-site peer {paddr} disable").ok();
        }
        if let Some(la) = &peer.local_address {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} local-address {}",
                quote(la)
            )
            .ok();
        }
        writeln!(
            out,
            "set vpn ipsec site-to-site peer {paddr} connection-type {}",
            peer.connection_type.as_str()
        )
        .ok();
        if let Some(ike) = &peer.ike_group {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} ike-group {}",
                quote(ike)
            )
            .ok();
        }
        if let Some(esp) = &peer.default_esp_group {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} default-esp-group {}",
                quote(esp)
            )
            .ok();
        }
        writeln!(
            out,
            "set vpn ipsec site-to-site peer {paddr} authentication mode {}",
            peer.authentication.mode
        )
        .ok();
        if let Some(psk) = &peer.authentication.pre_shared_secret {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} authentication pre-shared-secret {}",
                quote(psk)
            )
            .ok();
        }
        if let Some(id) = &peer.authentication.id {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} authentication id {}",
                quote(id)
            )
            .ok();
        }
        if let Some(rid) = &peer.authentication.remote_id {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} authentication remote-id {}",
                quote(rid)
            )
            .ok();
        }
        if let Some(vti) = &peer.vti_bind {
            writeln!(
                out,
                "set vpn ipsec site-to-site peer {paddr} vti bind {}",
                quote(vti)
            )
            .ok();
        }
        for (tid, tun) in &peer.tunnel {
            if let Some(lp) = &tun.local_prefix {
                writeln!(
                    out,
                    "set vpn ipsec site-to-site peer {paddr} tunnel {tid} local prefix {}",
                    quote(lp)
                )
                .ok();
            }
            if let Some(rp) = &tun.remote_prefix {
                writeln!(
                    out,
                    "set vpn ipsec site-to-site peer {paddr} tunnel {tid} remote prefix {}",
                    quote(rp)
                )
                .ok();
            }
            if let Some(esp) = &tun.esp_group {
                writeln!(
                    out,
                    "set vpn ipsec site-to-site peer {paddr} tunnel {tid} esp-group {}",
                    quote(esp)
                )
                .ok();
            }
            if tun.disable {
                writeln!(
                    out,
                    "set vpn ipsec site-to-site peer {paddr} tunnel {tid} disable"
                )
                .ok();
            }
        }
    }

    out
}

/// Render the configuration in VyOS/JunOS curly-brace format, optionally scoped to `prefix`.
pub fn render_curly_at(config: &Config, prefix: &[String]) -> String {
    let full = render_curly(config);
    if prefix.is_empty() {
        return full;
    }

    let lines: Vec<&str> = full.lines().collect();
    let mut start_idx = 0;
    let mut depth = 0usize;

    // Walk down matching each prefix token against block headers like `ethernet eth0 {`.
    let mut matched = 0usize;
    let mut i = 0usize;
    while i < lines.len() && matched < prefix.len() {
        let trimmed = lines[i].trim();
        let header = trimmed.strip_suffix(" {").unwrap_or(trimmed);
        let words: Vec<&str> = header.split_whitespace().collect();
        let remaining = &prefix[matched..];

        // Match 1 or 2 tokens (e.g. `interfaces`, or `ethernet eth0`, or `policy from lan to wan`).
        if trimmed.ends_with(" {") && !words.is_empty() && remaining.len() >= words.len() {
            let matches_all = words
                .iter()
                .zip(remaining.iter())
                .all(|(w, p)| *w == p.as_str());
            if matches_all {
                matched += words.len();
                depth += 1;
                start_idx = i;
                i += 1;
                continue;
            }
        }
        i += 1;
    }

    if matched < prefix.len() {
        return String::new();
    }

    // Collect the matched block until its closing brace at the same indent.
    let base_indent = lines[start_idx].len() - lines[start_idx].trim_start().len();
    let mut out = String::new();
    let mut brace_balance = 0isize;
    for line in &lines[start_idx..] {
        let trimmed = line.trim();
        if trimmed.ends_with('{') {
            brace_balance += 1;
        }
        if trimmed == "}" {
            brace_balance -= 1;
        }
        let stripped = line.get(base_indent.min(line.len())..).unwrap_or(line);
        writeln!(out, "{stripped}").ok();
        if brace_balance <= 0 && depth > 0 {
            break;
        }
    }
    out
}

/// Render flat `set ...` commands, optionally filtered to a `prefix` subtree.
pub fn render_commands_at(config: &Config, prefix: &[String]) -> String {
    let full = render_commands(config);
    if prefix.is_empty() {
        return full;
    }
    let needle = format!("set {} ", prefix.join(" "));
    let mut out = String::new();
    for line in full.lines() {
        if line.starts_with(&needle) {
            writeln!(out, "{line}").ok();
        }
    }
    out
}

/// Render a line-by-line curly-brace diff between `running` and `candidate` at `prefix`.
/// Uncommitted additions are prefixed with `+`, removals with `-`.
pub fn render_curly_diff_at(running: &Config, candidate: &Config, prefix: &[String]) -> String {
    let old_str = render_curly_at(running, prefix);
    let new_str = render_curly_at(candidate, prefix);
    if old_str == new_str {
        return new_str;
    }

    let old: Vec<&str> = old_str.lines().collect();
    let new: Vec<&str> = new_str.lines().collect();
    let (m, n) = (old.len(), new.len());
    let mut dp = vec![vec![0usize; n + 1]; m + 1];
    for i in (0..m).rev() {
        for j in (0..n).rev() {
            dp[i][j] = if old[i] == new[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut out = String::new();
    let (mut i, mut j) = (0, 0);
    while i < m && j < n {
        if old[i] == new[j] {
            writeln!(out, "  {}", new[j]).ok();
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            writeln!(out, "- {}", old[i]).ok();
            i += 1;
        } else {
            writeln!(out, "+ {}", new[j]).ok();
            j += 1;
        }
    }
    while i < m {
        writeln!(out, "- {}", old[i]).ok();
        i += 1;
    }
    while j < n {
        writeln!(out, "+ {}", new[j]).ok();
        j += 1;
    }
    out
}

/// Render the configuration as pretty-printed JSON.
pub fn render_json(config: &Config) -> Result<String, ConfigError> {
    Ok(serde_json::to_string_pretty(config)?)
}

/// Render a simple line-by-line diff between `running` and `candidate` `set` commands.
/// Render a `-`/`+` line diff between two configurations.
///
/// Lines are *compared* with their real values, so changing a password still produces a diff, but
/// are *printed* through [`redact_command_line`], so the value itself never reaches a terminal, an
/// API response, or a pasted bug report.
pub fn render_diff(running: &Config, candidate: &Config) -> String {
    let old_lines: Vec<String> = render_commands(running).lines().map(str::to_owned).collect();
    let new_lines: Vec<String> = render_commands(candidate).lines().map(str::to_owned).collect();

    let mut out = String::new();
    for line in &old_lines {
        if !new_lines.contains(line) {
            writeln!(out, "- {}", redact_command_line(line)).ok();
        }
    }
    for line in &new_lines {
        if !old_lines.contains(line) {
            writeln!(out, "+ {}", redact_command_line(line)).ok();
        }
    }
    if out.is_empty() {
        "No changes.\n".to_owned()
    } else {
        out
    }
}
