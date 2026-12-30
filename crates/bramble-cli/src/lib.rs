//! Interactive VyOS-style CLI and command parser for Bramble.

pub mod api;
pub mod backup;
pub mod diag;
pub(crate) mod highlight;
pub mod speedtest;
pub mod ssh;
pub mod sysmon;
pub mod traffic;

use std::borrow::Cow;
use std::fmt::Write;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bramble_config::{
    Config, ConfigStore, PathOption, UserLevel, complete_path_options, hash_password, render_json,
    verify_password,
};
use bramble_dataplane::{DataplaneError, compile_firewall_plan};
use bramble_services::{ConfirmTracker, ServiceManager};
use bramble_services::ntp::NtpSnapshot;
use chrono::{DateTime, Utc};
use chrono_tz::Tz;
use rustyline::completion::{Completer, Pair};
use rustyline::config::CompletionType;
use rustyline::error::ReadlineError;
use rustyline::highlight::{CmdKind, Highlighter};
use rustyline::hint::Hinter;
use rustyline::validate::Validator;
use rustyline::{Config as RustyConfig, Context, Editor, Helper};

/// Operating mode of the interactive shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Operational,
    Configuration,
}

/// Interactive shell state shared with the tab-completer and SSH sessions.
pub struct ShellState {
    pub store: Arc<Mutex<ConfigStore>>,
    pub mode: Mode,
    pub edit_path: Vec<String>,
    pub config_path: Option<PathBuf>,
    /// Shared cross-session `commit-confirm` tracker (owned by [`ServiceManager`] when running
    /// inside `brambled`, so any SSH, console, or API session can `confirm`).
    pub confirm_tracker: ConfirmTracker,
    pub services: Option<Arc<ServiceManager>>,
    pub dry_run: bool,
    /// Privilege level of the authenticated account driving this shell.
    ///
    /// Defaults to [`UserLevel::Admin`]: a shell nobody authenticated to (the dry-run shell, unit
    /// tests, and a console on a box with no accounts configured) is as privileged as it has
    /// always been. The SSH and console paths overwrite it with the real level once the user
    /// authenticates.
    pub level: UserLevel,
    /// Authenticated username driving this shell (used for audit logs and forced password change).
    pub auth_user: Option<String>,
    /// Audit source tag (`"console"` or `"ssh:<ip>"`).
    pub audit_source: String,
}

/// Minimum privilege required by an operational command, keyed on its first token.
///
/// Commands absent from this table need [`UserLevel::ReadOnly`], i.e. anyone who got a shell.
/// Configuration mode is gated separately, in [`ShellState::require_level`]'s caller for
/// `configure`, because it is a mode switch rather than a single command.
fn required_level(command: &str) -> UserLevel {
    match command {
        // Mutates the box or its software.
        "configure" | "update" | "restore" | "reboot" | "poweroff" | "set" | "delete"
        | "commit" | "commit-confirm" | "confirm" | "rollback" | "save" | "load" => {
            UserLevel::Admin
        }
        // Resets counters or state, or copies the configuration off the box.
        "clear" | "backup" | "generate" => UserLevel::Operator,
        // show, monitor, ping, traceroute, speedtest, exit, help.
        _ => UserLevel::ReadOnly,
    }
}

impl ShellState {
    pub fn new(store: ConfigStore, config_path: Option<PathBuf>) -> Self {
        Self::shared(Arc::new(Mutex::new(store)), config_path, None)
    }

    pub fn new_dry_run(store: ConfigStore) -> Self {
        Self {
            dry_run: true,
            ..Self::new(store, None)
        }
    }

    pub fn with_services(
        store: ConfigStore,
        config_path: Option<PathBuf>,
        services: Arc<ServiceManager>,
    ) -> Self {
        Self::shared(Arc::new(Mutex::new(store)), config_path, Some(services))
    }

    pub fn shared(
        store: Arc<Mutex<ConfigStore>>,
        config_path: Option<PathBuf>,
        services: Option<Arc<ServiceManager>>,
    ) -> Self {
        let confirm_tracker = services
            .as_ref()
            .map(|s| s.confirm_tracker().clone())
            .unwrap_or_default();
        Self::shared_with_confirm(store, config_path, services, confirm_tracker)
    }

    pub fn shared_with_confirm(
        store: Arc<Mutex<ConfigStore>>,
        config_path: Option<PathBuf>,
        services: Option<Arc<ServiceManager>>,
        confirm_tracker: ConfirmTracker,
    ) -> Self {
        Self {
            store,
            mode: Mode::Operational,
            edit_path: Vec::new(),
            config_path,
            confirm_tracker,
            services,
            dry_run: false,
            level: UserLevel::Admin,
            auth_user: None,
            audit_source: "console".into(),
        }
    }

    /// Set the privilege level for this shell, normally straight after authentication.
    pub fn set_level(&mut self, level: UserLevel) {
        self.level = level;
    }

    /// Record the authenticated username and source channel (`"console"` or `"ssh:<ip>"`).
    pub fn set_session_context(&mut self, user: Option<String>, source: String) {
        self.auth_user = user;
        self.audit_source = source;
    }

    fn must_change_password(&self) -> bool {
        let Some(user) = self.auth_user.as_deref() else {
            return false;
        };
        let guard = self.store.lock().expect("config store lock");
        guard
            .running()
            .system
            .login
            .user
            .get(user)
            .is_some_and(|u| u.must_change_password)
    }

    fn rotate_own_password(&self, new_password: &str) -> Result<String, String> {
        let Some(user) = self.auth_user.clone() else {
            return Err("no authenticated user in this session".into());
        };
        if new_password.len() < 8 {
            return Err("new password must be at least 8 characters".into());
        }
        let hashed = hash_password(new_password).map_err(|e| e.to_string())?;
        let mut guard = self.store.lock().expect("config store lock");
        let cur_same = guard
            .running()
            .system
            .login
            .user
            .get(&user)
            .and_then(|u| u.encrypted_password.as_deref())
            .is_some_and(|h| verify_password(h, new_password));
        if cur_same {
            return Err("new password must differ from the current password".into());
        }
        let mut next = guard.running().clone();
        if let Some(u) = next.system.login.user.get_mut(&user) {
            u.encrypted_password = Some(hashed.clone());
            u.must_change_password = false;
        }
        let _ = guard.replace_running_and_candidate(next);
        if let Some(path) = &self.config_path {
            let _ = guard.save_json_file(path);
        }
        if let Some(svc) = &self.services {
            svc.audit_log().record(
                Some(svc.logger()),
                &user,
                &self.audit_source,
                "password-change",
                None,
                "rotated account password",
            );
        }
        Ok(format!("Password updated for `{user}`.\n"))
    }

    /// Look up `username`'s configured level, falling back to [`UserLevel::Admin`] for an account
    /// that is not in the configuration (which is how the console behaves when no accounts exist).
    pub fn level_for_user(store: &Arc<Mutex<ConfigStore>>, username: &str) -> UserLevel {
        let guard = store.lock().expect("config store lock");
        guard
            .running()
            .system
            .login
            .user
            .get(username)
            .map_or(UserLevel::Admin, |u| u.level)
    }

    /// Reject a command the current level does not reach.
    fn require_level(&self, required: UserLevel, what: &str) -> Result<(), String> {
        if self.level.allows(required) {
            Ok(())
        } else {
            Err(format!(
                "permission denied: `{what}` requires level {} but this account is {}",
                required.as_str(),
                self.level.as_str()
            ))
        }
    }

    /// Format the current prompt including `[edit ...]` if inside a subtree.
    pub fn prompt(&self) -> String {
        let guard = self.store.lock().expect("config store lock");
        let host = &guard.running().system.host_name;
        match self.mode {
            Mode::Operational => format!("{host}> "),
            Mode::Configuration => {
                if self.edit_path.is_empty() {
                    format!("{host}# ")
                } else {
                    format!("{host}# [edit {}] ", self.edit_path.join(" "))
                }
            }
        }
    }

    /// Check and enforce an expired `commit-confirm` timer.
    pub fn check_confirm_timeout(&mut self) -> Option<String> {
        let pending = self.confirm_tracker.take_if_expired(Instant::now())?;
        let rev = pending.revision;
        apply_confirm_rollback(
            &self.store,
            rev,
            self.services.as_ref(),
            self.config_path.as_ref(),
            self.dry_run,
        );
        Some(format!(
            "commit-confirm timer expired; automatically rolled back to revision {rev}"
        ))
    }

    fn exec_confirm(&mut self) -> Result<Option<String>, String> {
        if let Some(pending) = self.confirm_tracker.confirm() {
            if let Some(path) = &self.config_path {
                let guard = self.store.lock().expect("config store lock");
                guard.save_json_file(path).map_err(|e| e.to_string())?;
            }
            Ok(Some(format!(
                "Commit confirmed (revision {}).\n",
                pending.revision
            )))
        } else {
            Ok(Some("No pending commit-confirm to confirm.\n".into()))
        }
    }

    /// Execute a single command line, returning `Ok(Some(output))` or `Ok(None)` to exit.
    pub fn execute(&mut self, raw_line: &str) -> Result<Option<String>, String> {
        let timeout_notice = self.check_confirm_timeout();
        let (cmd_part, pipe_part) = split_pipe(raw_line);
        let tokens = tokenize(cmd_part)?;
        if tokens.is_empty() {
            return Ok(Some(String::new()));
        }

        // Enforce forced password rotation before allowing any other command (e.g. over SSH).
        if self.must_change_password() {
            if tokens[0] == "exit" || tokens[0] == "quit" {
                return Ok(None);
            }
            if tokens[0] == "passwd" {
                let new_pw = tokens
                    .get(1)
                    .ok_or_else(|| "usage: passwd <new-password> (minimum 8 characters)".to_owned())?;
                return Ok(Some(self.rotate_own_password(new_pw)?));
            }
            return Err(
                "Password change required before continuing. Run: passwd <new-password> (min 8 chars)"
                    .into(),
            );
        }

        // Contextual `?` or `help ...` at any command level.
        if tokens.last().map(String::as_str) == Some("?") {
            return Ok(Some(self.contextual_help(&tokens[..tokens.len() - 1])));
        }
        if tokens[0] == "help" && tokens.len() > 1 {
            return Ok(Some(self.contextual_help(&tokens[1..])));
        }

        // Enforce the privilege level before dispatch, so an under-privileged account cannot
        // reach any command handler. Configuration mode is covered too: `configure` requires
        // admin, and every configuration-mode verb is listed as admin in `required_level`.
        self.require_level(required_level(tokens[0].as_str()), &tokens[0])?;

        let output = match self.mode {
            Mode::Operational => self.exec_operational(&tokens)?,
            Mode::Configuration => self.exec_configuration(&tokens)?,
        };

        let Some(mut text) = output else {
            return Ok(None);
        };
        if let Some(notice) = timeout_notice {
            text = format!("{notice}\n{text}");
        }

        if let Some(pipe) = pipe_part {
            Ok(Some(apply_pipe(&text, pipe)?))
        } else {
            Ok(Some(text))
        }
    }

    fn contextual_help(&self, prefix: &[String]) -> String {
        self.contextual_help_in(self.mode, prefix)
    }

    /// `?` / `help ...` output for `prefix` interpreted in `mode`.
    ///
    /// The mode is a parameter rather than `self.mode` so configuration mode's `do
    /// <operational-cmd>` can recurse with `Mode::Operational` and reuse every operational
    /// help arm, instead of answering with a canned one-liner.
    fn contextual_help_in(&self, mode: Mode, prefix: &[String]) -> String {
        match (mode, prefix.first().map(String::as_str)) {
            (Mode::Operational, None) => operational_help().to_owned(),
            (Mode::Operational, Some("show" | "sh")) => match prefix.len() {
                1 => format_options(&[
                    PathOption {
                        name: "version".into(),
                        description: "Show Bramble version",
                    },
                    PathOption {
                        name: "date".into(),
                        description: "Show current system time and timezone",
                    },
                    PathOption {
                        name: "ntp".into(),
                        description: "Show NTP synchronization status",
                    },
                    PathOption {
                        name: "log".into(),
                        description: "Show recent system log entries",
                    },
                    PathOption {
                        name: "netwatch".into(),
                        description: "Show Netwatch link watchdog status",
                    },
                    PathOption {
                        name: "ddns".into(),
                        description: "Show Dynamic DNS client status",
                    },
                    PathOption {
                        name: "netflow".into(),
                        description: "Show NetFlow/IPFIX exporter status",
                    },
                    PathOption {
                        name: "qos".into(),
                        description: "Show SQM/CAKE QoS shaping status",
                    },
                    PathOption {
                        name: "wireguard".into(),
                        description: "Show WireGuard interface and peer status",
                    },
                    PathOption {
                        name: "vpn".into(),
                        description: "Show IPsec VPN status and security associations",
                    },
                    PathOption {
                        name: "snmp".into(),
                        description: "Show SNMPv2c/v3 agent counters and config",
                    },
                    PathOption {
                        name: "metrics".into(),
                        description: "Show Prometheus /metrics exporter status",
                    },
                    PathOption {
                        name: "api".into(),
                        description: "Show REST & WebSocket API server status",
                    },
                    PathOption {
                        name: "acme".into(),
                        description: "Show ACME / Let's Encrypt TLS certificate status",
                    },
                    PathOption {
                        name: "mdns".into(),
                        description: "Show mDNS repeater interfaces and relayed packets",
                    },
                    PathOption {
                        name: "ssdp".into(),
                        description: "Show SSDP relay interfaces and relayed packets",
                    },
                    PathOption {
                        name: "bgp".into(),
                        description: "Show BGP-4 neighbor summary",
                    },
                    PathOption {
                        name: "ospf".into(),
                        description: "Show OSPFv2 neighbor table",
                    },
                    PathOption {
                        name: "ospfv3".into(),
                        description: "Show OSPFv3 (RFC 5340) IPv6 routing status",
                    },
                    PathOption {
                        name: "multicast".into(),
                        description: "Show IGMP/MLDv2 proxy and PIM-SM / BSR multicast status",
                    },
                    PathOption {
                        name: "rip".into(),
                        description: "Show RIPv2 learned routes",
                    },
                    PathOption {
                        name: "ripng".into(),
                        description: "Show RIPng (RFC 2080) IPv6 learned routes",
                    },
                    PathOption {
                        name: "babel".into(),
                        description: "Show Babel (RFC 8966/9229) neighbors and routes",
                    },
                    PathOption {
                        name: "isis".into(),
                        description: "Show IS-IS (ISO 10589/RFC 5120) adjacencies and routes",
                    },
                    PathOption {
                        name: "rpki".into(),
                        description: "Show RPKI-to-Router (RFC 8210) caches and ROA VRP counts",
                    },
                    PathOption {
                        name: "evpn".into(),
                        description: "Show BGP EVPN (RFC 7432/8365) VNIs and remote MAC/VTEP table",
                    },
                    PathOption {
                        name: "nhrp".into(),
                        description: "Show NHRP (RFC 2332) multipoint GRE/IPsec overlay cache",
                    },
                    PathOption {
                        name: "mpls".into(),
                        description: "Show MPLS / LDP (RFC 5036) peers and label forwarding table",
                    },
                    PathOption {
                        name: "rsvp-te".into(),
                        description: "Show RSVP-TE (RFC 3209) traffic-engineered LSP tunnels",
                    },
                    PathOption {
                        name: "segment-routing".into(),
                        description: "Show Segment Routing SR-MPLS Prefix-SIDs and SRv6 SIDs/policies",
                    },
                    PathOption {
                        name: "bfd".into(),
                        description: "Show BFD (RFC 5880) fast-failover peer status",
                    },
                    PathOption {
                        name: "ecmp".into(),
                        description: "Show ECMP weighted multipath next-hops",
                    },
                    PathOption {
                        name: "bandwidth".into(),
                        description: "Show per-interface or per-host bandwidth accounting",
                    },
                    PathOption {
                        name: "wan-failover".into(),
                        description: "Show WAN failover probe state and active uplink",
                    },
                    PathOption {
                        name: "vrrp".into(),
                        description: "Show VRRP group state and virtual addresses",
                    },
                    PathOption {
                        name: "conntrack-sync".into(),
                        description: "Show stateful conntrack HA sync status and counters",
                    },
                    PathOption {
                        name: "dns".into(),
                        description: "Show DNS sinkhole blocklist status",
                    },
                    PathOption {
                        name: "system".into(),
                        description: "Show system status, image, or commit history",
                    },
                    PathOption {
                        name: "interfaces".into(),
                        description: "Show live kernel interface state",
                    },
                    PathOption {
                        name: "routes".into(),
                        description: "Show live kernel routing table",
                    },
                    PathOption {
                        name: "firewall".into(),
                        description: "Show zone-pair firewall policy matrix",
                    },
                    PathOption {
                        name: "conntrack".into(),
                        description: "Show active kernel conntrack sessions",
                    },
                    PathOption {
                        name: "dhcp".into(),
                        description: "Show DHCP server state",
                    },
                    PathOption {
                        name: "ip".into(),
                        description: "Cisco-style IP operational views",
                    },
                    PathOption {
                        name: "configuration".into(),
                        description: "Show running configuration",
                    },
                ]),
                2 if prefix[1] == "system" => format_options(&[
                    PathOption {
                        name: "status".into(),
                        description: "Show CPU, memory, disk, and interface counters",
                    },
                    PathOption {
                        name: "image".into(),
                        description: "Show active A/B boot slot and upgrade state",
                    },
                    PathOption {
                        name: "commit".into(),
                        description: "Show commit revision history for rollback",
                    },
                    PathOption {
                        name: "audit".into(),
                        description: "Show persistent configuration audit log",
                    },
                    PathOption {
                        name: "auth-lockouts".into(),
                        description: "Show active SSH/API authentication IP lockouts",
                    },
                ]),
                2 if matches!(prefix[1].as_str(), "configuration" | "config" | "conf") => {
                    format_options(&[
                        PathOption {
                            name: "<cr>".into(),
                            description: "Curly-brace format",
                        },
                        PathOption {
                            name: "commands".into(),
                            description: "Flat `set` commands",
                        },
                        PathOption {
                            name: "json".into(),
                            description: "Canonical JSON format",
                        },
                    ])
                }
                2 if prefix[1] == "dhcp" => format_options(&[PathOption {
                    name: "leases".into(),
                    description: "Show active DHCPv4 leases",
                }]),
                2 if matches!(prefix[1].as_str(), "firewall" | "fw") => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Show zone-pair firewall policy matrix",
                    },
                    PathOption {
                        name: "statistics".into(),
                        description: "Show per-rule packet/byte hit counters",
                    },
                    PathOption {
                        name: "edl".into(),
                        description: "Show External Dynamic List (EDL) status & counts",
                    },
                    PathOption {
                        name: "geoip".into(),
                        description: "Show GeoIP/ASN prefix set status & counts",
                    },
                    PathOption {
                        name: "port-knocking".into(),
                        description: "Show staged port-knocking profiles & active unlocked IPs",
                    },
                ]),
                2 if prefix[1] == "dns" => format_options(&[PathOption {
                    name: "blocklist".into(),
                    description: "Show DNS sinkhole blocklist counts & blocked query count",
                }]),
                2 if prefix[1] == "bandwidth" => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Show both interface and host bandwidth sections",
                    },
                    PathOption {
                        name: "interfaces".into(),
                        description: "Show per-interface byte/packet accounting only",
                    },
                    PathOption {
                        name: "hosts".into(),
                        description: "Show per-host byte/packet accounting only",
                    },
                ]),
                2 if prefix[1] == "vpn" => format_options(&[PathOption {
                    name: "ipsec".into(),
                    description: "Show IPsec IKEv2 status and security associations",
                }]),
                3 if prefix[1] == "vpn" && prefix[2] == "ipsec" => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Show peers and established child security associations",
                    },
                    PathOption {
                        name: "status".into(),
                        description: "Alias for `show vpn ipsec` (same output)",
                    },
                    PathOption {
                        name: "sa".into(),
                        description: "Alias for `show vpn ipsec` (same output)",
                    },
                ]),
                2 if prefix[1] == "log" => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Show last 100 log entries",
                    },
                    PathOption {
                        name: "<lines>".into(),
                        description: "Number of recent log entries (e.g. show log 50)",
                    },
                ]),
                2 if prefix[1] == "ip" => format_options(&[
                    PathOption {
                        name: "address".into(),
                        description: "Show live kernel interface addresses",
                    },
                    PathOption {
                        name: "route".into(),
                        description: "Show live kernel routing table",
                    },
                ]),
                _ => "No further options.\n".into(),
            },
            (Mode::Configuration, None) => config_help().to_owned(),
            (Mode::Configuration, Some("set" | "delete" | "del" | "edit" | "show" | "sh")) => {
                let mut full_prefix = self.edit_path.clone();
                full_prefix.extend_from_slice(&prefix[1..]);
                let guard = self.store.lock().expect("config store lock");
                let opts = complete_path_options(guard.candidate(), &full_prefix);
                if opts.is_empty() {
                    if matches!(prefix.first().map(String::as_str), Some("show" | "sh")) {
                        "  <cr>       Show configuration at this path\n  commands   Show as `set` commands\n".into()
                    } else {
                        "  <value>    Enter a value for this option (no fixed sub-commands)\n".into()
                    }
                } else {
                    format_options(&opts)
                }
            }
            (Mode::Operational, Some("backup" | "restore")) => match prefix.len() {
                1 => format_options(&[PathOption {
                    name: "config".into(),
                    description: "Back up or restore running configuration",
                }]),
                2 if prefix[1] == "config" => format_options(&[PathOption {
                    name: "<url|file>".into(),
                    description: "HTTPS/WebDAV URL or local file path",
                }]),
                _ => format_options(&[
                    PathOption {
                        name: "passphrase".into(),
                        description: "Optional Argon2+ChaCha20 encryption passphrase",
                    },
                    PathOption {
                        name: "username".into(),
                        description: "HTTP/WebDAV Basic auth username",
                    },
                    PathOption {
                        name: "password".into(),
                        description: "HTTP/WebDAV Basic auth password",
                    },
                    PathOption {
                        name: "token".into(),
                        description: "HTTP Bearer auth token",
                    },
                ]),
            },
            (Mode::Operational, Some("speedtest")) => match prefix.len() {
                1 => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Run default WAN speedtest (40 MB, 4 parallel streams)",
                    },
                    PathOption {
                        name: "wan".into(),
                        description: "WAN latency & throughput test [size <MB>] [parallel <n>]",
                    },
                    PathOption {
                        name: "server".into(),
                        description: "Listen for LAN TCP throughput test [port <port>]",
                    },
                    PathOption {
                        name: "client".into(),
                        description: "Run LAN TCP test to <host> [port <p>] [seconds <s>] [parallel <n>]",
                    },
                ]),
                _ if prefix.get(1).map(String::as_str) == Some("wan") => format_options(&[
                    PathOption {
                        name: "size".into(),
                        description: "Total download size in MB (e.g. size 80, default 40)",
                    },
                    PathOption {
                        name: "parallel".into(),
                        description: "Parallel HTTP streams 1-16 (e.g. parallel 4, default 4)",
                    },
                ]),
                _ if prefix.get(1).map(String::as_str) == Some("server") => format_options(&[
                    PathOption {
                        name: "port".into(),
                        description: "TCP listen port (e.g. port 5201, default 5201)",
                    },
                ]),
                2 if prefix.get(1).map(String::as_str) == Some("client") => format_options(&[
                    PathOption {
                        name: "<host>".into(),
                        description: "Target speedtest server IP or hostname (e.g. 10.10.1.1)",
                    },
                ]),
                _ if prefix.get(1).map(String::as_str) == Some("client") => format_options(&[
                    PathOption {
                        name: "port".into(),
                        description: "Target TCP port (e.g. port 5201, default 5201)",
                    },
                    PathOption {
                        name: "seconds".into(),
                        description: "Test duration in seconds 1-60 (e.g. seconds 10, default 5)",
                    },
                    PathOption {
                        name: "parallel".into(),
                        description: "Parallel TCP streams 1-16 (e.g. parallel 4, default 1)",
                    },
                ]),
                _ => "No further options.\n".into(),
            },
            (Mode::Operational, Some("ping")) => match prefix.len() {
                1 => format_options(&[PathOption {
                    name: "<host>".into(),
                    description: "Target IPv4/IPv6 address or hostname (e.g. 1.1.1.1 or google.com)",
                }]),
                _ => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Send the default number of echo requests",
                    },
                    PathOption {
                        name: "-c".into(),
                        description: "Echo request count (e.g. -c 10)",
                    },
                ]),
            },
            (Mode::Operational, Some("traceroute")) => format_options(&[PathOption {
                name: "<host>".into(),
                description: "Target IPv4/IPv6 address or hostname (e.g. 1.1.1.1 or google.com)",
            }]),
            (Mode::Operational, Some("monitor")) => match prefix.len() {
                1 => format_options(&[
                    PathOption {
                        name: "system".into(),
                        description: "Live htop-style system & interface TUI",
                    },
                    PathOption {
                        name: "traffic".into(),
                        description: "Live packet capture on <interface> [filter]",
                    },
                ]),
                2 if prefix[1] == "traffic" => format_options(&[PathOption {
                    name: "<interface>".into(),
                    description: "Interface name (e.g. eth0, eth1, wg0)",
                }]),
                _ if prefix.get(1).map(String::as_str) == Some("traffic") => format_options(&[
                    PathOption {
                        name: "tcp | udp | icmp | arp".into(),
                        description: "Optional protocol filter",
                    },
                    PathOption {
                        name: "port <n>".into(),
                        description: "Optional TCP/UDP port filter (e.g. port 443)",
                    },
                    PathOption {
                        name: "host <ip>".into(),
                        description: "Optional IPv4/IPv6 host filter (e.g. host 10.10.1.50)",
                    },
                ]),
                _ => "No further options.\n".into(),
            },
            (Mode::Operational, Some("clear")) => match prefix.len() {
                1 => format_options(&[
                    PathOption {
                        name: "dhcp".into(),
                        description: "Clear DHCP server state",
                    },
                    PathOption {
                        name: "firewall".into(),
                        description: "Clear firewall counters",
                    },
                    PathOption {
                        name: "log".into(),
                        description: "Clear in-memory system log ring buffer",
                    },
                    PathOption {
                        name: "system".into(),
                        description: "Clear system runtime state (auth-lockouts)",
                    },
                ]),
                2 if prefix[1] == "system" => format_options(&[PathOption {
                    name: "auth-lockouts".into(),
                    description: "Clear SSH/API authentication IP lockouts (optional IP)",
                }]),
                2 if prefix[1] == "dhcp" => format_options(&[PathOption {
                    name: "leases".into(),
                    description: "Clear active DHCPv4 leases",
                }]),
                3 if prefix[1] == "dhcp" && prefix[2] == "leases" => format_options(&[
                    PathOption {
                        name: "<cr>".into(),
                        description: "Clear all active DHCPv4 leases",
                    },
                    PathOption {
                        name: "all".into(),
                        description: "Clear all active DHCPv4 leases",
                    },
                    PathOption {
                        name: "<ip|mac>".into(),
                        description: "Clear a specific lease by IP or MAC (e.g. 10.10.1.100)",
                    },
                ]),
                2 if matches!(prefix[1].as_str(), "firewall" | "fw") => format_options(&[
                    PathOption {
                        name: "statistics".into(),
                        description: "Reset nf_tables per-rule packet/byte hit counters",
                    },
                    PathOption {
                        name: "port-knocking".into(),
                        description: "Clear active port-knocking unlocked IPs (optional profile name)",
                    },
                ]),
                _ => "No further options.\n".into(),
            },
            (Mode::Configuration, Some("rollback")) => format_options(&[PathOption {
                name: "<revision>".into(),
                description: "Revision number from `run show system commit` (e.g. rollback 2)",
            }]),
            (Mode::Configuration, Some("commit-confirm")) => format_options(&[PathOption {
                name: "[minutes]".into(),
                description: "Auto-rollback timer in minutes (default 5, e.g. commit-confirm 2)",
            }]),
            (Mode::Configuration, Some("save" | "load")) => format_options(&[PathOption {
                name: "<file>".into(),
                description: "Config file path (e.g. /config/backup.txt)",
            }]),
            (Mode::Operational, Some("update")) => match prefix.len() {
                1 => format_options(&[PathOption {
                    name: "system".into(),
                    description: "System OS operations",
                }]),
                2 if prefix[1] == "system" => format_options(&[PathOption {
                    name: "image".into(),
                    description: "Flash A/B upgrade bundle from <url|file>",
                }]),
                3 if prefix[1] == "system" && prefix[2] == "image" => format_options(&[PathOption {
                    name: "<url|file>".into(),
                    description: "HTTP(S) URL, file:// URL, or local path to .tar.gz bundle",
                }]),
                // Past the source, both modifiers are optional and may appear in either order.
                _ if prefix.get(1).map(String::as_str) == Some("system")
                    && prefix.get(2).map(String::as_str) == Some("image") =>
                {
                    if prefix.last().map(String::as_str) == Some("sha256") {
                        format_options(&[PathOption {
                            name: "<digest>".into(),
                            description: "64-character hex SHA-256 of the whole bundle",
                        }])
                    } else {
                        format_options(&[
                            PathOption {
                                name: "<cr>".into(),
                                description: "Flash the bundle with no extra verification",
                            },
                            PathOption {
                                name: "sha256".into(),
                                description:
                                    "Pin the bundle to a 64-char hex digest obtained out of band",
                            },
                            PathOption {
                                name: "allow-insecure-transport".into(),
                                description: "Permit a plaintext http:// source (refused by default)",
                            },
                            PathOption {
                                name: "allow-unsigned".into(),
                                description: "Permit flashing an unsigned bundle without manifest.sig (dev only)",
                            },
                        ])
                    }
                }
                _ => "No further options.\n".into(),
            },
            (Mode::Operational, Some("generate")) => match prefix.len() {
                1 => format_options(&[PathOption {
                    name: "wireguard".into(),
                    description: "WireGuard key material",
                }]),
                2 if prefix[1] == "wireguard" => format_options(&[PathOption {
                    name: "keypair".into(),
                    description: "Generate a new WireGuard X25519 private/public keypair",
                }]),
                _ => "No further options.\n".into(),
            },
            (Mode::Configuration, Some("do")) => {
                self.contextual_help_in(Mode::Operational, &prefix[1..])
            }
            _ => "No further help available at this level.\n".into(),
        }
    }

    fn exec_operational(&mut self, tokens: &[String]) -> Result<Option<String>, String> {
        match tokens[0].as_str() {
            "configure" | "conf" => {
                self.mode = Mode::Configuration;
                self.edit_path.clear();
                Ok(Some("Entering configuration mode.".into()))
            }
            "confirm" => self.exec_confirm(),
            "show" | "sh" => self.exec_show_operational(&tokens[1..]).map(Some),
            "ping" => diag::run_ping(&tokens[1..]).map(Some),
            "traceroute" => diag::run_traceroute(&tokens[1..]).map(Some),
            "speedtest" => speedtest::run_speedtest(&tokens[1..]).map(Some),
            "monitor" => self.exec_monitor_operational(&tokens[1..]).map(Some),
            "update" => self.exec_update_operational(&tokens[1..]).map(Some),
            "backup" => self.exec_backup_operational(&tokens[1..]).map(Some),
            "restore" => self.exec_restore_operational(&tokens[1..]).map(Some),
            "generate" => exec_generate_operational(&tokens[1..]).map(Some),
            "clear" => self.exec_clear_operational(&tokens[1..]).map(Some),
            "reboot" => exec_power(true).map(Some),
            "poweroff" => exec_power(false).map(Some),
            "help" => Ok(Some(operational_help().into())),
            "exit" | "quit" => Ok(None),
            other => Err(format!("unknown operational command `{other}` (try `help` or `?`)")),
        }
    }

    fn config_dir(&self) -> PathBuf {
        self.config_path
            .as_deref()
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
            .to_path_buf()
    }

    fn show_system_image(&self) -> String {
        let active = bramble_services::upgrade::current_slot();
        let pending = bramble_services::upgrade::read_pending_upgrade(&self.config_dir());
        let mut out = format!(
            "Active slot:  {} ({})\nVersion:      {} ({})\n",
            active.label(),
            active.dir_name(),
            env!("CARGO_PKG_VERSION"),
            env!("BRAMBLE_GIT_HASH")
        );
        if let Some(p) = pending {
            writeln!(
                out,
                "Pending boot: {} (version {}, awaiting boot-ok)",
                p.target_slot.label(),
                p.version.as_deref().unwrap_or("unknown")
            )
            .ok();
        }
        out
    }

    fn show_system_commit(&self) -> String {
        let guard = self.store.lock().expect("config store lock");
        let history = guard.history();
        if history.is_empty() {
            return "No commits recorded in this session yet.\n".into();
        }
        let tz = guard.running().system.time_zone.as_deref();
        let mut out = String::from("Rev   Committed At\n");
        for rev in history.iter().rev() {
            writeln!(
                out,
                "{:<5} {}",
                rev.id,
                format_timestamp(rev.timestamp_unix, tz)
            )
            .ok();
        }
        out
    }

    fn exec_monitor_operational(&self, args: &[String]) -> Result<String, String> {
        match args.first().map(String::as_str) {
            Some("system") if args.len() == 1 => {
                let hostname = self
                    .store
                    .lock()
                    .expect("config store lock")
                    .running()
                    .system
                    .host_name
                    .clone();
                sysmon::run_console_monitor(&hostname)?;
                Ok(String::new())
            }
            Some("traffic") if args.len() >= 2 => {
                traffic::run_console_traffic_monitor(&args[1], &args[2..])?;
                Ok(String::new())
            }
            _ => Err("usage: monitor <system | traffic <interface> [tcp|udp|icmp|arp|port <n>|host <ip>]>".into()),
        }
    }

    fn exec_update_operational(&self, args: &[String]) -> Result<String, String> {
        const USAGE: &str = "usage: update system image <url|file> [sha256 <digest>] [allow-insecure-transport] [allow-unsigned]";
        if !matches!(
            (args.first().map(String::as_str), args.get(1).map(String::as_str)),
            (Some("system"), Some("image"))
        ) || args.len() < 3
        {
            return Err(USAGE.into());
        }
        let source = &args[2];

        // Optional trailing modifiers. `sha256 <digest>` pins the whole archive against a digest
        // the operator got out of band; it is the only check here that detects substitution,
        // because the bundle's own manifest travels inside the bundle. `allow-insecure-transport`
        // re-enables plaintext http:// downloads.
        let mut opts = bramble_services::upgrade::UpgradeOptions::default();
        let mut i = 3;
        while i < args.len() {
            match args[i].as_str() {
                "sha256" => {
                    let digest = args.get(i + 1).ok_or_else(|| USAGE.to_string())?;
                    if digest.len() != 64 || !digest.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Err(format!(
                            "`{digest}` is not a 64-character hex sha256 digest"
                        ));
                    }
                    opts.expected_bundle_sha256 = Some(digest.clone());
                    i += 2;
                }
                "allow-insecure-transport" => {
                    opts.allow_insecure_transport = true;
                    i += 1;
                }
                "allow-unsigned" => {
                    opts.allow_unsigned = true;
                    i += 1;
                }
                other => return Err(format!("unexpected `{other}`; {USAGE}")),
            }
        }

        // Pre-flight check: refuse to flash an A/B upgrade if the running or saved
        // configuration fails validation, so the next boot cannot fall back to defaults.
        {
            let guard = self.store.lock().expect("config store lock");
            guard.running().validate().map_err(|e| {
                format!("Pre-flight configuration validation failed; fix before upgrading: {e}")
            })?;
        }
        if let Some(cfg_path) = &self.config_path
            && cfg_path.exists()
        {
            ConfigStore::load_json_file(cfg_path).map_err(|e| {
                format!(
                    "Pre-flight saved configuration check failed ({}): {e}",
                    cfg_path.display()
                )
            })?;
        }

        if opts.allow_unsigned {
            if let Some(svc) = &self.services {
                svc.logger().warn(
                    "upgrade",
                    format!("flashing {source} with `allow-unsigned` override: Ed25519 signature check bypassed"),
                );
            }
        }

        let outcome = bramble_services::upgrade::apply_upgrade_from_source_opts(
            source,
            &self.config_dir(),
            &opts,
        )
        .map_err(|e| e.to_string())?;
        if let Some(svc) = &self.services {
            svc.logger().notice(
                "upgrade",
                format!(
                    "flashed {} (version {}) from {source}; reboot to activate",
                    outcome.target_slot.label(),
                    outcome.version.as_deref().unwrap_or("unknown")
                ),
            );
        }
        Ok(format!(
            "Flashed {} ({} bytes kernel, {} bytes initramfs, version {}).\nRun `reboot` to boot into {} (automatic rollback armed).\n",
            outcome.target_slot.label(),
            outcome.vmlinuz_bytes,
            outcome.initramfs_bytes,
            outcome.version.as_deref().unwrap_or("unknown"),
            outcome.target_slot.label()
        ))
    }

    fn exec_clear_operational(&self, args: &[String]) -> Result<String, String> {
        match args.first().map(String::as_str) {
            Some("dhcp") if matches!(args.get(1).map(String::as_str), Some("leases")) => {
                let Some(svc) = &self.services else {
                    return Ok("DHCP service manager not active.\n".into());
                };
                let count = match args.get(2).map(String::as_str) {
                    None | Some("all") => svc.leases().clear_all(),
                    Some(target) => svc.leases().clear_matching(target),
                };
                Ok(format!("Cleared {count} DHCP lease(s).\n"))
            }
            Some("log") if args.len() == 1 => {
                let Some(svc) = &self.services else {
                    return Ok("Log service manager not active.\n".into());
                };
                let count = svc.logger().clear();
                Ok(format!("Cleared {count} log entry(ies).\n"))
            }
            Some("firewall" | "fw")
                if matches!(args.get(1).map(String::as_str), Some("statistics" | "stats")) =>
            {
                if !self.dry_run {
                    let guard = self.store.lock().expect("config store lock");
                    match bramble_dataplane::reconcile_firewall(guard.running()) {
                        Ok(()) | Err(DataplaneError::UnsupportedPlatform) => {}
                        Err(e) => return Err(format!("failed to clear firewall statistics: {e}")),
                    }
                }
                Ok("Cleared firewall statistics.\n".into())
            }
            Some("firewall" | "fw")
                if matches!(
                    args.get(1).map(String::as_str),
                    Some("port-knocking" | "port-knock")
                ) =>
            {
                let Some(svc) = &self.services else {
                    return Ok("Port-knocking service manager not active.\n".into());
                };
                let target = args.get(2).map(String::as_str);
                let cleared = svc.port_knock_status().clear_and_sync(target);
                match target {
                    Some(name) => Ok(format!(
                        "Cleared {cleared} active unlocked IP(s) for port-knocking profile `{name}`.\n"
                    )),
                    None => Ok(format!(
                        "Cleared {cleared} active unlocked IP(s) across all port-knocking profiles.\n"
                    )),
                }
            }
            Some("system")
                if matches!(args.get(1).map(String::as_str), Some("auth-lockouts")) =>
            {
                let Some(svc) = &self.services else {
                    return Ok("Service manager not active.\n".into());
                };
                let target = args.get(2).map(String::as_str);
                let cleared = svc.auth_limiter().clear(target);
                Ok(format!("Cleared {cleared} authentication lockout entry(ies).\n"))
            }
            _ => Err(
                "usage: clear <dhcp leases [all | <ip|mac>] | firewall <statistics | port-knocking [profile]> | system auth-lockouts [ip] | log>"
                    .into(),
            ),
        }
    }

    fn exec_backup_operational(&self, args: &[String]) -> Result<String, String> {
        if args.first().map(String::as_str) != Some("config") || args.len() < 2 {
            return Err(
                "usage: backup config <url|file> [passphrase <secret>] [username <user> password <pass> | token <bearer>]"
                    .into(),
            );
        }
        let target = &args[1];
        let (passphrase, auth) = parse_backup_opts(&args[2..])?;

        let json = {
            let guard = self.store.lock().expect("config store lock");
            render_json(guard.running()).map_err(|e| e.to_string())?
        };
        let payload = match passphrase.as_deref() {
            Some(p) => backup::encrypt_config_json(&json, p)?,
            None => json,
        };
        backup::write_backup_target(target, &payload, &auth)?;
        if let Some(svc) = &self.services {
            svc.logger().info(
                "backup",
                format!(
                    "backed up running config to {target} ({})",
                    if passphrase.is_some() {
                        "encrypted"
                    } else {
                        "plaintext"
                    }
                ),
            );
        }
        Ok(format!(
            "Configuration backed up to {target} ({}).\n",
            if passphrase.is_some() {
                "encrypted"
            } else {
                "plaintext"
            }
        ))
    }

    fn exec_restore_operational(&self, args: &[String]) -> Result<String, String> {
        if args.first().map(String::as_str) != Some("config") || args.len() < 2 {
            return Err(
                "usage: restore config <url|file> [passphrase <secret>] [username <user> password <pass> | token <bearer>]"
                    .into(),
            );
        }
        let source = &args[1];
        let (passphrase, auth) = parse_backup_opts(&args[2..])?;

        let raw = backup::read_backup_source(source, &auth)?;
        let json = backup::decode_backup_payload(&raw, passphrase.as_deref())?;

        let mut guard = self.store.lock().expect("config store lock");
        guard.load_json_str(&json).map_err(|e| e.to_string())?;
        let rev = guard.commit().map_err(|e| e.to_string())?;
        let note = if self.dry_run {
            ""
        } else {
            apply_dataplane(guard.running())?
        };
        if let Some(svc) = &self.services {
            svc.reconcile(guard.running()).map_err(|e| e.to_string())?;
            svc.logger()
                .notice("backup", format!("restored config from {source}"));
        }
        if let Some(path) = &self.config_path {
            guard.save_json_file(path).map_err(|e| e.to_string())?;
        }
        Ok(match rev {
            Some(r) => format!("Restored configuration from {source} (revision {r}){note}.\n"),
            None => format!("Restored configuration from {source} (no changes){note}.\n"),
        })
    }

    fn exec_show_operational(&self, args: &[String]) -> Result<String, String> {
        match args.first().map(String::as_str) {
            Some("version") | Some("ver") => Ok(format!(
                "Bramble {} ({})\n",
                env!("CARGO_PKG_VERSION"),
                env!("BRAMBLE_GIT_HASH")
            )),
            Some("system") if matches!(args.get(1).map(String::as_str), Some("image")) => {
                Ok(self.show_system_image())
            }
            Some("system") if matches!(args.get(1).map(String::as_str), Some("commit" | "commits")) => {
                Ok(self.show_system_commit())
            }
            Some("system") if matches!(args.get(1).map(String::as_str), Some("audit")) => {
                let limit: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(50);
                let Some(svc) = &self.services else {
                    return Ok("Audit log not active.\n".into());
                };
                let entries = svc.audit_log().recent(limit);
                if entries.is_empty() {
                    return Ok("No configuration audit entries recorded.\n".into());
                }
                let mut out = String::from("Timestamp             User         Source             Action          Rev\n");
                for e in entries {
                    let rev = e.revision.map_or_else(|| "-".into(), |r| r.to_string());
                    writeln!(
                        out,
                        "{:<21} {:<12} {:<18} {:<15} {}",
                        e.timestamp, e.user, e.source, e.action, rev
                    )
                    .ok();
                }
                Ok(out)
            }
            Some("system") if matches!(args.get(1).map(String::as_str), Some("auth-lockouts")) => {
                let Some(svc) = &self.services else {
                    return Ok("Auth limiter not active.\n".into());
                };
                let list = svc.auth_limiter().list();
                if list.is_empty() {
                    return Ok("No active authentication lockouts or recent failures.\n".into());
                }
                let mut out = String::from("Source IP         Locked  Remaining  RecentFails  TotalFails\n");
                for item in list {
                    writeln!(
                        out,
                        "{:<17} {:<7} {:<10} {:<12} {}",
                        item.source_ip,
                        if item.locked { "yes" } else { "no" },
                        format!("{}s", item.remaining_secs),
                        item.recent_failures,
                        item.total_failures
                    )
                    .ok();
                }
                Ok(out)
            }
            Some("system") if matches!(args.get(1).map(String::as_str), Some("status")) => {
                let hostname = self
                    .store
                    .lock()
                    .expect("config store lock")
                    .running()
                    .system
                    .host_name
                    .clone();
                Ok(sysmon::show_system_status(&hostname))
            }
            Some("netwatch") => Ok(show_netwatch(self.services.as_deref())),
            Some("ddns") => {
                let guard = self.store.lock().expect("config store lock");
                let tz = guard.running().system.time_zone.clone();
                drop(guard);
                Ok(show_ddns(self.services.as_deref(), tz.as_deref()))
            }
            Some("netflow") => {
                let guard = self.store.lock().expect("config store lock");
                let tz = guard.running().system.time_zone.clone();
                drop(guard);
                Ok(show_netflow(self.services.as_deref(), tz.as_deref()))
            }
            Some("qos") => {
                let guard = self.store.lock().expect("config store lock");
                bramble_dataplane::qos::query_qos_status(guard.running()).map_err(|e| e.to_string())
            }
            Some("wireguard") => {
                let guard = self.store.lock().expect("config store lock");
                bramble_services::wireguard::query_wireguard_status(guard.running())
                    .map_err(|e| e.to_string())
            }
            Some("vpn") => {
                let sub = args.get(1).map(String::as_str);
                let leaf = args.get(2).map(String::as_str);
                match (sub, leaf) {
                    (Some("ipsec"), None | Some("sa") | Some("status")) => {
                        let guard = self.store.lock().expect("config store lock");
                        let Some(svc) = self.services.as_deref() else {
                            return Ok("IPsec status unavailable (no service manager).\n".into());
                        };
                        Ok(bramble_services::ipsec::format_ipsec_status(
                            guard.running(),
                            svc.ipsec_status(),
                        ))
                    }
                    _ => Err("usage: show vpn ipsec [sa|status]".into()),
                }
            }
            Some("snmp") => {
                let guard = self.store.lock().expect("config store lock");
                let snmp = &guard.running().service.snmp;
                if snmp.community.is_empty() && snmp.v3.user.is_empty() {
                    return Ok("SNMP agent is not configured.\n".into());
                }
                let mut out = format!(
                    "SNMPv2c/v3 Read-Only Agent (port {}):\n  Communities: {}\n  USM v3 users: {}\n",
                    snmp.port,
                    snmp.community.keys().cloned().collect::<Vec<_>>().join(", "),
                    snmp.v3.user.keys().cloned().collect::<Vec<_>>().join(", "),
                );
                if let Some(svc) = self.services.as_deref() {
                    use std::sync::atomic::Ordering;
                    let s = svc.snmp_status();
                    out.push_str(&format!(
                        "  Requests served: {} (v2c: {}, v3: {}, auth failures: {})\n",
                        s.requests_served.load(Ordering::Relaxed),
                        s.v2c_requests.load(Ordering::Relaxed),
                        s.v3_requests.load(Ordering::Relaxed),
                        s.auth_failures.load(Ordering::Relaxed),
                    ));
                }
                Ok(out)
            }
            Some("metrics") => {
                let guard = self.store.lock().expect("config store lock");
                let m = &guard.running().service.metrics;
                if !m.enable {
                    return Ok("Prometheus /metrics exporter is disabled.\n".into());
                }
                let bind = m.listen_address.as_deref().unwrap_or("0.0.0.0");
                Ok(format!("Prometheus /metrics exporter: http://{bind}:{}/metrics\n", m.port))
            }
            Some("api") => {
                let guard = self.store.lock().expect("config store lock");
                let api = &guard.running().service.api;
                if !api.enable {
                    return Ok("REST & WebSocket API is disabled.\n".into());
                }
                let bind = api.listen_address.as_deref().unwrap_or("0.0.0.0");
                let (scheme, tls_mode) = if self
                    .services
                    .as_deref()
                    .and_then(|s| s.acme_status().tls_identity())
                    .is_some()
                {
                    ("https", "acme")
                } else if api.tls_cert.is_some() && api.tls_key.is_some() {
                    ("https", "static")
                } else if api.allow_insecure_http {
                    ("http", "plain-http (allow-insecure-http)")
                } else {
                    ("https", "self-signed")
                };
                Ok(format!(
                    "REST & WebSocket API: {scheme}://{bind}:{}/api/v1 (ws: /api/v1/ws, tls: {tls_mode})\n",
                    api.port
                ))
            }
            Some("acme") => {
                let out = self
                    .services
                    .as_deref()
                    .map(|s| s.acme_status().format_status())
                    .unwrap_or_else(|| "ACME status unavailable (dry-run mode).\n".into());
                Ok(out)
            }
            Some("mdns") => {
                let guard = self.store.lock().expect("config store lock");
                let r = &guard.running().service.mdns.repeater;
                if r.disable || r.interface.is_empty() {
                    return Ok("mDNS repeater is not active.\n".into());
                }
                let count = self
                    .services
                    .as_deref()
                    .map(|s| {
                        s.reflector_status()
                            .mdns_relayed
                            .load(std::sync::atomic::Ordering::Relaxed)
                    })
                    .unwrap_or(0);
                Ok(format!(
                    "mDNS repeater (224.0.0.251:5353): interfaces [{}], packets relayed: {count}\n",
                    r.interface.join(", ")
                ))
            }
            Some("ssdp") => {
                let guard = self.store.lock().expect("config store lock");
                let r = &guard.running().service.ssdp_relay;
                if r.disable || r.interface.is_empty() {
                    return Ok("SSDP relay is not active.\n".into());
                }
                let count = self
                    .services
                    .as_deref()
                    .map(|s| {
                        s.reflector_status()
                            .ssdp_relayed
                            .load(std::sync::atomic::Ordering::Relaxed)
                    })
                    .unwrap_or(0);
                Ok(format!(
                    "SSDP relay (239.255.255.250:1900): interfaces [{}], packets relayed: {count}\n",
                    r.interface.join(", ")
                ))
            }
            Some("bgp") => {
                let guard = self.store.lock().expect("config store lock");
                let Some(svc) = self.services.as_deref() else {
                    return Ok("BGP status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_bgp_summary(
                    guard.running(),
                    svc.routing_status(),
                ))
            }
            Some("bfd") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("BFD status unavailable (no service manager).\n".into());
                };
                let peers = svc.routing_status().snapshot().bfd_peers;
                if peers.is_empty() {
                    return Ok("No BFD peers configured.\n".into());
                }
                let mut out = String::from("BFD Peers:\n");
                for p in peers {
                    out.push_str(&format!(
                        "  {:<18} state={:<9} my_disc={:#010x} peer_disc={:#010x} detect={}ms\n",
                        p.peer, p.state, p.local_disc, p.remote_disc, p.detect_ms
                    ));
                }
                Ok(out)
            }
            Some("ospf") => {
                let guard = self.store.lock().expect("config store lock");
                let Some(svc) = self.services.as_deref() else {
                    return Ok("OSPF status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_ospf_neighbors(
                    guard.running(),
                    svc.routing_status(),
                ))
            }
            Some("ospfv3") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("OSPFv3 status unavailable (no service manager).\n".into());
                };
                Ok(svc.ospfv3_status().format_status())
            }
            Some("multicast") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("Multicast status unavailable (no service manager).\n".into());
                };
                Ok(svc.multicast_status().format_status())
            }
            Some("rip") => {
                let guard = self.store.lock().expect("config store lock");
                let Some(svc) = self.services.as_deref() else {
                    return Ok("RIP status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_rip_routes(
                    guard.running(),
                    svc.routing_status(),
                ))
            }
            Some("ripng") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("RIPng status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_ripng_status(
                    svc.routing_status(),
                ))
            }
            Some("babel") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("Babel status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_babel_status(
                    svc.routing_status(),
                ))
            }
            Some("isis") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("IS-IS status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_isis_status(
                    svc.routing_status(),
                ))
            }
            Some("rpki") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("RPKI status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_rpki_status(
                    svc.routing_status(),
                ))
            }
            Some("evpn") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("EVPN status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_evpn_status(
                    svc.routing_status(),
                ))
            }
            Some("nhrp") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("NHRP status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_nhrp_status(
                    svc.routing_status(),
                ))
            }
            Some("mpls") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("MPLS status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_mpls_status(
                    svc.routing_status(),
                ))
            }
            Some("rsvp-te") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("RSVP-TE status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_rsvp_status(
                    svc.routing_status(),
                ))
            }
            Some("segment-routing") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("Segment Routing status unavailable (no service manager).\n".into());
                };
                Ok(bramble_services::routing_proto::format_segment_routing_status(
                    svc.routing_status(),
                ))
            }
            Some("ecmp") => {
                let guard = self.store.lock().expect("config store lock");
                let hops = bramble_dataplane::pbr::collect_ecmp_nexthops(guard.running());
                if hops.is_empty() {
                    return Ok("ECMP multipath is disabled or has no active next-hops.\n".into());
                }
                let mut out = String::from("ECMP Multipath Default Route Next-Hops:\n");
                for (gw, w, iface) in hops {
                    out.push_str(&format!(
                        "  via {gw} weight {w}{}\n",
                        iface.map(|i| format!(" dev {i}")).unwrap_or_default()
                    ));
                }
                Ok(out)
            }
            Some("bandwidth") => {
                let section = match args.get(1).map(String::as_str) {
                    None => None,
                    Some("interfaces" | "hosts") => args.get(1).map(String::as_str),
                    Some(other) => {
                        return Err(format!("unknown bandwidth section `{other}`; expected `interfaces` or `hosts`"));
                    }
                };
                bramble_dataplane::qos::query_bandwidth_report(section).map_err(|e| e.to_string())
            }
            Some("wan-failover") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("WAN failover status unavailable (no service manager).\n".into());
                };
                let rows = svc.wan_failover_status().snapshot();
                if rows.is_empty() {
                    return Ok("WAN failover is not enabled or has no interfaces configured.\n".into());
                }
                let mut out = String::from("WAN Failover Status:\n");
                out.push_str(&format!(
                    "  {:<12} {:>4} {:<8} {:<8} {:<16} {:>8} {:<16}\n",
                    "Interface", "Prio", "State", "Active", "Probe Target", "RTT", "Next-Hop"
                ));
                for r in rows {
                    let rtt = r
                        .last_rtt_ms
                        .map(|ms| format!("{ms} ms"))
                        .unwrap_or_else(|| "-".into());
                    out.push_str(&format!(
                        "  {:<12} {:>4} {:<8} {:<8} {:<16} {:>8} {:<16}\n",
                        r.interface,
                        r.priority,
                        r.state.as_str(),
                        if r.active { "*" } else { "-" },
                        r.probe_target,
                        rtt,
                        r.next_hop.as_deref().unwrap_or("dev")
                    ));
                }
                Ok(out)
            }
            Some("vrrp") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("VRRP status unavailable (no service manager).\n".into());
                };
                let rows = svc.vrrp_status().snapshot();
                if rows.is_empty() {
                    return Ok("No VRRP groups configured.\n".into());
                }
                let mut out = String::from("VRRP Groups:\n");
                out.push_str(&format!(
                    "  {:<12} {:<10} {:>4} {:>4} {:<8} {:<16} {:>6}  {}\n",
                    "Group", "Interface", "VRID", "Prio", "State", "Master IP", "Trans", "VIPs"
                ));
                for r in rows {
                    let master = r
                        .master_ip
                        .map(|ip| ip.to_string())
                        .unwrap_or_else(|| "-".into());
                    out.push_str(&format!(
                        "  {:<12} {:<10} {:>4} {:>4} {:<8} {:<16} {:>6}  {}\n",
                        r.name,
                        r.interface,
                        r.vrid,
                        r.priority,
                        r.state.as_str(),
                        master,
                        r.transitions,
                        r.virtual_addresses.join(", ")
                    ));
                }
                Ok(out)
            }
            Some("dns") if matches!(args.get(1).map(String::as_str), Some("blocklist")) => {
                let guard = self.store.lock().expect("config store lock");
                let tz = guard.running().system.time_zone.clone();
                drop(guard);
                Ok(show_dns_blocklist(self.services.as_deref(), tz.as_deref()))
            }
            Some("dns") if args.len() == 1 => {
                let guard = self.store.lock().expect("config store lock");
                let dns = &guard.running().service.dns_forwarder;
                let mut out = String::new();
                writeln!(out, "DNS Forwarder:").ok();
                for iface in &dns.listen_interface {
                    let note = dns
                        .listen_note
                        .get(iface)
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default();
                    writeln!(out, "  Listen interface: {iface}{note}").ok();
                }
                for ip in &dns.listen_address {
                    let note = dns
                        .listen_note
                        .get(ip)
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default();
                    writeln!(out, "  Listen address:   {ip}{note}").ok();
                }
                for ip in &dns.upstream {
                    let note = dns
                        .upstream_note
                        .get(ip)
                        .map(|n| format!(" ({n})"))
                        .unwrap_or_default();
                    writeln!(out, "  Upstream server:  {ip}{note}").ok();
                }
                writeln!(
                    out,
                    "  Register leases:  {}",
                    if dns.register_dhcp_leases { "enabled" } else { "disabled" }
                )
                .ok();
                Ok(out)
            }
            Some("configuration") | Some("config") | Some("conf") => {
                let guard = self.store.lock().expect("config store lock");
                match args.get(1).map(String::as_str) {
                    None => Ok(guard.show_running_curly()),
                    Some("commands") | Some("cmds") => Ok(guard.show_running_commands()),
                    Some("json") => render_json(&guard.running().redacted())
                        .map(|s| format!("{s}\n"))
                        .map_err(|e| e.to_string()),
                    Some(other) => Err(format!("unknown configuration format `{other}`")),
                }
            }
            Some("interfaces") | Some("int") => {
                let cfg = self.store.lock().expect("config store lock").running().clone();
                show_interfaces_table(&cfg)
            }
            Some("routes") | Some("route") => show_routes_table(),
            Some("ip") if matches!(args.get(1).map(String::as_str), Some("route" | "ro")) => {
                show_routes_table()
            }
            Some("ip") if matches!(args.get(1).map(String::as_str), Some("address" | "addr")) => {
                let cfg = self.store.lock().expect("config store lock").running().clone();
                show_interfaces_table(&cfg)
            }
            Some("firewall") | Some("fw") => {
                let guard = self.store.lock().expect("config store lock");
                if matches!(
                    args.get(1).map(String::as_str),
                    Some("edl" | "edls")
                ) {
                    let tz = guard.running().system.time_zone.clone();
                    drop(guard);
                    return Ok(show_firewall_edl(self.services.as_deref(), tz.as_deref()));
                }
                if matches!(args.get(1).map(String::as_str), Some("geoip")) {
                    let tz = guard.running().system.time_zone.clone();
                    drop(guard);
                    return Ok(show_firewall_geoip(self.services.as_deref(), tz.as_deref()));
                }
                if matches!(
                    args.get(1).map(String::as_str),
                    Some("port-knocking" | "port-knock")
                ) {
                    drop(guard);
                    return Ok(show_firewall_port_knocking(self.services.as_deref()));
                }
                if matches!(
                    args.get(1).map(String::as_str),
                    Some("statistics" | "stats")
                ) {
                    let stats = bramble_dataplane::query_firewall_statistics(guard.running())
                        .map_err(|e| e.to_string())?;
                    let mut out = String::from(
                        "From         To           Rule     Action   Packets      Bytes        Description\n",
                    );
                    for s in stats {
                        writeln!(
                            out,
                            "{:<12} {:<12} {:<8} {:<8} {:<12} {:<12} {}",
                            s.from_zone,
                            s.to_zone,
                            s.rule_label,
                            s.action,
                            s.packets,
                            s.bytes,
                            s.description.as_deref().unwrap_or("-")
                        )
                        .ok();
                    }
                    return Ok(out);
                }
                let plan = compile_firewall_plan(guard.running());
                let mut out = String::from("From             To               Default  Rules\n");
                for zc in plan.zone_chains {
                    writeln!(
                        out,
                        "{:<16} {:<16} {:<8} {}",
                        zc.from_zone,
                        zc.to_zone,
                        zc.default_action,
                        zc.rules.len()
                    )
                    .ok();
                }
                Ok(out)
            }
            Some("conntrack") | Some("ct") => show_conntrack(),
            Some("conntrack-sync") => {
                let Some(svc) = self.services.as_deref() else {
                    return Ok("Conntrack sync status unavailable (no service manager).\n".into());
                };
                let s = svc.conntrack_sync_status().snapshot();
                if !s.enabled {
                    return Ok("Conntrack HA sync is disabled.\n".into());
                }
                let authenticated = {
                    let guard = self.store.lock().expect("config store lock");
                    guard.running().service.conntrack_sync.secret.is_some()
                };
                Ok(format!(
                    "Conntrack HA Sync:\n  interface : {}\n  peer      : {}:{}\n  auth      : {}\n  tx/rx     : {} / {} entries\n  last error: {}\n",
                    s.interface.as_deref().unwrap_or("(any)"),
                    s.peer,
                    s.port,
                    if authenticated {
                        "ChaCha20-Poly1305 AEAD (v3 encrypted)"
                    } else {
                        "NONE - receiver not started"
                    },
                    s.entries_tx,
                    s.entries_rx,
                    s.last_error.as_deref().unwrap_or("none"),
                ))
            }
            Some("date") | Some("time") => {
                let guard = self.store.lock().expect("config store lock");
                Ok(show_date(guard.running().system.time_zone.as_deref()))
            }
            Some("ntp") => {
                let guard = self.store.lock().expect("config store lock");
                let servers = guard.running().system.ntp.servers.clone();
                let tz = guard.running().system.time_zone.clone();
                drop(guard);
                let snap = self.services.as_ref().map(|s| s.ntp_status().snapshot());
                Ok(show_ntp(&servers, tz.as_deref(), snap))
            }
            Some("log") => {
                let limit = match args.get(1) {
                    Some(raw) => Some(
                        raw.parse::<usize>()
                            .map_err(|_| format!("invalid log line count `{raw}`"))?,
                    ),
                    None => Some(100),
                };
                let guard = self.store.lock().expect("config store lock");
                let tz = guard.running().system.time_zone.clone();
                drop(guard);
                Ok(show_log(self.services.as_deref(), tz.as_deref(), limit))
            }
            Some("dhcp") if matches!(args.get(1).map(String::as_str), Some("leases")) => {
                let Some(svc) = &self.services else {
                    return Ok("DHCP service manager not active.\n".into());
                };
                let leases = svc.leases().list_active();
                if leases.is_empty() {
                    return Ok("No active DHCP leases.\n".into());
                }
                let mut out = String::from("IP               MAC                Hostname\n");
                for l in leases {
                    writeln!(
                        out,
                        "{:<16} {:<18} {}",
                        l.ip,
                        l.mac,
                        l.hostname.as_deref().unwrap_or("-")
                    )
                    .ok();
                }
                Ok(out)
            }
            _ => Err(
                "usage: show <version | date | ntp | log [n] | netwatch | system <status|image|commit> | interfaces | routes | firewall | conntrack | dhcp leases | configuration [commands|json]>"
                    .into(),
            ),
        }
    }

    fn exec_configuration(&mut self, tokens: &[String]) -> Result<Option<String>, String> {
        match tokens[0].as_str() {
            "set" => {
                let mut full = self.edit_path.clone();
                full.extend_from_slice(&tokens[1..]);
                self.store
                    .lock()
                    .expect("config store lock")
                    .set(&full)
                    .map_err(|e| e.to_string())?;
                Ok(Some(String::new()))
            }
            "delete" | "del" => {
                let mut full = self.edit_path.clone();
                full.extend_from_slice(&tokens[1..]);
                self.store
                    .lock()
                    .expect("config store lock")
                    .delete(&full)
                    .map_err(|e| e.to_string())?;
                Ok(Some(String::new()))
            }
            "rename" => {
                // VyOS-style: rename firewall policy from <z> to <z> rule <old> to <new>
                let mut full = self.edit_path.clone();
                full.extend_from_slice(&tokens[1..]);
                if full.len() == 10
                    && full[0] == "firewall"
                    && full[1] == "policy"
                    && full[2] == "from"
                    && full[4] == "to"
                    && full[6] == "rule"
                    && full[8] == "to"
                {
                    let old_id: u32 = full[7]
                        .parse()
                        .map_err(|_| format!("invalid rule number `{}`", full[7]))?;
                    let new_id: u32 = full[9]
                        .parse()
                        .map_err(|_| format!("invalid target rule number `{}`", full[9]))?;
                    self.store
                        .lock()
                        .expect("config store lock")
                        .rename_firewall_rule(&full[3], &full[5], old_id, new_id)
                        .map_err(|e| e.to_string())?;
                    Ok(Some(String::new()))
                } else {
                    Err("usage: rename firewall policy from <zone> to <zone> rule <old> to <new>".into())
                }
            }
            "edit" => {
                if tokens.len() < 2 {
                    return Err("usage: edit <path...>".into());
                }
                self.edit_path.extend_from_slice(&tokens[1..]);
                Ok(Some(String::new()))
            }
            "up" => {
                self.edit_path.pop();
                Ok(Some(String::new()))
            }
            "top" => {
                self.edit_path.clear();
                Ok(Some(String::new()))
            }
            "show" | "sh" => {
                let guard = self.store.lock().expect("config store lock");
                let args = &tokens[1..];
                if args.len() == 1 && args[0] == "json" {
                    render_json(&guard.candidate().redacted())
                        .map(|s| Some(format!("{s}\n")))
                        .map_err(|e| e.to_string())
                } else if args.last().map(String::as_str) == Some("commands") {
                    let mut scope = self.edit_path.clone();
                    scope.extend_from_slice(&args[..args.len() - 1]);
                    let out = guard.show_candidate_commands_at(&scope);
                    Ok(Some(if out.is_empty() {
                        "No configuration at that path.\n".into()
                    } else {
                        out
                    }))
                } else {
                    let mut scope = self.edit_path.clone();
                    scope.extend_from_slice(args);
                    let out = guard.show_candidate_curly_at(&scope);
                    Ok(Some(if out.is_empty() {
                        "No configuration at that path.\n".into()
                    } else {
                        out
                    }))
                }
            }
            "load" => {
                let target = tokens
                    .get(1)
                    .map(PathBuf::from)
                    .ok_or_else(|| "usage: load <path>".to_owned())?;
                self.store
                    .lock()
                    .expect("config store lock")
                    .load_file(&target)
                    .map_err(|e| e.to_string())?;
                Ok(Some(format!(
                    "Loaded configuration from {} into candidate (use `compare` and `commit`).\n",
                    target.display()
                )))
            }
            "compare" => Ok(Some(self.store.lock().expect("config store lock").compare())),
            "commit" => {
                let mut guard = self.store.lock().expect("config store lock");
                let diff = guard.compare();
                match guard.commit().map_err(|e| e.to_string())? {
                    Some(rev) => {
                        let note = if self.dry_run {
                            ""
                        } else {
                            apply_dataplane(guard.running())?
                        };
                        if let Some(svc) = &self.services {
                            svc.reconcile(guard.running()).map_err(|e| e.to_string())?;
                            svc.audit_log().record(
                                Some(svc.logger()),
                                self.auth_user.as_deref().unwrap_or("console"),
                                &self.audit_source,
                                "commit",
                                Some(rev),
                                &diff,
                            );
                        }
                        let _ = self.confirm_tracker.confirm();
                        Ok(Some(format!("Committed revision {rev}.{note}\n")))
                    }
                    None => Ok(Some("No configuration changes to commit.\n".into())),
                }
            }
            "commit-confirm" => {
                let mins: u64 = match tokens.get(1) {
                    Some(s) => s.parse().map_err(|_| format!("invalid minutes `{s}`"))?,
                    None => 5,
                };
                if mins == 0 {
                    return Err("commit-confirm minutes must be >= 1".into());
                }
                let mut guard = self.store.lock().expect("config store lock");
                let diff = guard.compare();
                match guard.commit().map_err(|e| e.to_string())? {
                    Some(rev) => {
                        let note = if self.dry_run {
                            ""
                        } else {
                            apply_dataplane(guard.running())?
                        };
                        if let Some(svc) = &self.services {
                            svc.reconcile(guard.running()).map_err(|e| e.to_string())?;
                            svc.audit_log().record(
                                Some(svc.logger()),
                                self.auth_user.as_deref().unwrap_or("console"),
                                &self.audit_source,
                                "commit-confirm",
                                Some(rev),
                                &diff,
                            );
                        }
                        let dur = Duration::from_secs(mins * 60);
                        let armed = self.confirm_tracker.arm(dur, rev);

                        if let Some(svc) = &self.services {
                            let tracker = self.confirm_tracker.clone();
                            let store = Arc::clone(&self.store);
                            let svc_clone = Arc::clone(svc);
                            let cfg_path = self.config_path.clone();
                            let dry_run = self.dry_run;
                            let seq = armed.seq;
                            svc.runtime().spawn(async move {
                                tokio::time::sleep(dur).await;
                                if let Some(expired) = tracker.take_if_seq(seq) {
                                    let _ = tokio::task::spawn_blocking(move || {
                                        apply_confirm_rollback(
                                            &store,
                                            expired.revision,
                                            Some(&svc_clone),
                                            cfg_path.as_ref(),
                                            dry_run,
                                        );
                                    })
                                    .await;
                                }
                            });
                        }

                        Ok(Some(format!(
                            "Committed revision {rev}.{note} Run `confirm` within {mins}m (from any session or Web UI) or it will roll back.\n"
                        )))
                    }
                    None => Ok(Some("No configuration changes to commit.\n".into())),
                }
            }
            "confirm" => self.exec_confirm(),
            "discard" => {
                self.store.lock().expect("config store lock").discard();
                Ok(Some("Uncommitted changes discarded.\n".into()))
            }
            "rollback" => {
                let rev: usize = tokens
                    .get(1)
                    .ok_or_else(|| "usage: rollback <revision>".to_owned())?
                    .parse()
                    .map_err(|_| "revision must be a positive integer".to_owned())?;
                let mut guard = self.store.lock().expect("config store lock");
                guard.rollback(rev).map_err(|e| e.to_string())?;
                let note = apply_dataplane(guard.running())?;
                if let Some(svc) = &self.services {
                    svc.audit_log().record(
                        Some(svc.logger()),
                        self.auth_user.as_deref().unwrap_or("console"),
                        &self.audit_source,
                        "rollback",
                        Some(rev),
                        &format!("rolled back to revision {rev}"),
                    );
                }
                Ok(Some(format!("Rolled back to revision {rev}.{note}\n")))
            }
            "save" => {
                let target = tokens
                    .get(1)
                    .map(PathBuf::from)
                    .or_else(|| self.config_path.clone())
                    .ok_or_else(|| "no config file path specified (use `save <path>`)".to_owned())?;
                self.store
                    .lock()
                    .expect("config store lock")
                    .save_json_file(&target)
                    .map_err(|e| e.to_string())?;
                Ok(Some(format!("Saved configuration to {}.\n", target.display())))
            }
            "do" => {
                if tokens.len() < 2 {
                    return Err("usage: do <operational-command>".into());
                }
                self.exec_operational(&tokens[1..])
            }
            "help" => Ok(Some(config_help().into())),
            "exit" => {
                if tokens.get(1).map(String::as_str) == Some("discard") {
                    self.store.lock().expect("config store lock").discard();
                    self.mode = Mode::Operational;
                    self.edit_path.clear();
                    return Ok(Some(
                        "Discarded uncommitted changes; exiting configuration mode.\n".into(),
                    ));
                }
                if self.store.lock().expect("config store lock").is_dirty() {
                    return Err(
                        "uncommitted changes exist (use `commit`, `discard`, or `exit discard`)"
                            .into(),
                    );
                }
                self.mode = Mode::Operational;
                self.edit_path.clear();
                Ok(Some("Exiting configuration mode.\n".into()))
            }
            other => Err(format!("unknown configuration command `{other}` (try `help` or `?`)")),
        }
    }
}

fn format_options(opts: &[PathOption]) -> String {
    let width = opts.iter().map(|o| o.name.len()).max().unwrap_or(0).max(12);
    let mut out = String::new();
    for opt in opts {
        writeln!(out, "  {:<width$}  {}", opt.name, opt.description).ok();
    }
    out
}

/// Format the shell prompt for the current configuration and mode.
pub fn prompt(config: &Config, mode: Mode) -> String {
    let suffix = match mode {
        Mode::Operational => '>',
        Mode::Configuration => '#',
    };
    format!("{}{}", config.system.host_name, suffix)
}

#[derive(Clone)]
struct BrambleHelper {
    state: Arc<Mutex<ShellState>>,
    last_complete_prefix: Arc<Mutex<String>>,
}

impl Helper for BrambleHelper {}
impl Hinter for BrambleHelper {
    type Hint = String;
}
impl Highlighter for BrambleHelper {
    fn highlight<'l>(&self, line: &'l str, _pos: usize) -> Cow<'l, str> {
        if !color_enabled() || line.is_empty() {
            return Cow::Borrowed(line);
        }
        let guard = self.state.lock().expect("shell state lock");
        Cow::Owned(highlight::highlight_line(&guard, line))
    }

    fn highlight_candidate<'c>(
        &self,
        candidate: &'c str,
        _completion: CompletionType,
    ) -> Cow<'c, str> {
        if !color_enabled() || candidate.is_empty() {
            return Cow::Borrowed(candidate);
        }
        let prefix = self
            .last_complete_prefix
            .lock()
            .expect("complete prefix lock")
            .clone();
        let guard = self.state.lock().expect("shell state lock");
        // Candidate display strings may include an aligned description (`name    desc`).
        // Highlight only the leading token so descriptions stay neutral like `?` help.
        if let Some(ws_idx) = candidate.find(|c: char| c.is_ascii_whitespace()) {
            let (tok, rest) = candidate.split_at(ws_idx);
            let colored = highlight::highlight_candidate(&guard, &prefix, tok);
            Cow::Owned(format!("{colored}{rest}"))
        } else {
            Cow::Owned(highlight::highlight_candidate(&guard, &prefix, candidate))
        }
    }

    fn highlight_char(&self, _line: &str, _pos: usize, kind: CmdKind) -> bool {
        color_enabled() && kind != CmdKind::MoveCursor
    }
}
impl Validator for BrambleHelper {}

impl Completer for BrambleHelper {
    type Candidate = Pair;

    fn complete(
        &self,
        line: &str,
        pos: usize,
        _ctx: &Context<'_>,
    ) -> rustyline::Result<(usize, Vec<Pair>)> {
        let before = &line[..pos];
        if let Ok(mut last) = self.last_complete_prefix.lock() {
            *last = before.to_owned();
        }
        let ends_with_space = before.ends_with(char::is_whitespace);
        let mut parts: Vec<String> = before.split_whitespace().map(str::to_owned).collect();
        let current = if ends_with_space {
            String::new()
        } else {
            parts.pop().unwrap_or_default()
        };
        let start = pos - current.len();

        let state = self.state.lock().expect("shell state lock");
        if state.mode == Mode::Configuration
            && matches!(parts.first().map(String::as_str), Some("set" | "delete" | "del" | "edit" | "show" | "sh"))
        {
            let mut prefix = state.edit_path.clone();
            prefix.extend_from_slice(&parts[1..]);
            let store_guard = state.store.lock().expect("config store lock");
            let opts = complete_path_options(store_guard.candidate(), &prefix);
            // If only a `<placeholder>` value hint exists, display both the placeholder
            // and its description so CompletionType::List prints them without inserting `<...>`.
            if current.is_empty()
                && opts.len() == 1
                && opts[0].name.starts_with('<')
                && opts[0].name.ends_with('>')
            {
                return Ok((
                    start,
                    vec![
                        Pair {
                            display: format!("{:<16}  {}", opts[0].name, opts[0].description),
                            replacement: String::new(),
                        },
                        Pair {
                            display: String::new(),
                            replacement: String::new(),
                        },
                    ],
                ));
            }
            let matches: Vec<CompletionOption> = opts
                .into_iter()
                .filter(|o| !(o.name.starts_with('<') && o.name.ends_with('>')))
                .filter(|o| o.name.starts_with(&current))
                .map(CompletionOption::from)
                .collect();
            return Ok(finalize_pair_matches(start, matches));
        }

        let (eff_mode, eff_parts): (Mode, &[String]) =
            if state.mode == Mode::Configuration && parts.first().map(String::as_str) == Some("do")
            {
                (Mode::Operational, &parts[1..])
            } else {
                (state.mode, &parts[..])
            };

        let matches: Vec<CompletionOption> = static_completion_options(&state, eff_mode, eff_parts)
            .into_iter()
            .filter(|o| o.name.starts_with(&current))
            .collect();
        Ok(finalize_pair_matches(start, matches))
    }
}

/// Owned `(name, description)` pair for Tab-completion display on Console and SSH.
#[derive(Debug, Clone)]
pub(crate) struct CompletionOption {
    pub name: String,
    pub description: String,
}

impl From<PathOption> for CompletionOption {
    fn from(o: PathOption) -> Self {
        Self {
            name: o.name,
            description: o.description.to_owned(),
        }
    }
}

fn finalize_pair_matches(start: usize, matches: Vec<CompletionOption>) -> (usize, Vec<Pair>) {
    if matches.len() == 1 {
        let m = &matches[0];
        return (
            start,
            vec![Pair {
                display: m.name.clone(),
                replacement: format!("{} ", m.name),
            }],
        );
    }
    let width = matches.iter().map(|m| m.name.len()).max().unwrap_or(0).max(12);
    let pairs = matches
        .into_iter()
        .map(|m| {
            let display = if m.description.is_empty() {
                m.name.clone()
            } else {
                format!("{:<width$}  {}", m.name, m.description)
            };
            Pair {
                display,
                replacement: m.name,
            }
        })
        .collect();
    (start, pairs)
}

/// Pair each candidate from [`static_completions`] with its `?` contextual-help description.
pub(crate) fn static_completion_options(
    state: &ShellState,
    eff_mode: Mode,
    eff_parts: &[String],
) -> Vec<CompletionOption> {
    let help = state.contextual_help_in(eff_mode, eff_parts);
    let mut descs = std::collections::HashMap::new();
    for line in help.lines() {
        let trimmed = line.trim();
        if let Some((name, rest)) = trimmed.split_once("  ") {
            let name = name.trim();
            let desc = rest.trim();
            if !name.is_empty() && !desc.is_empty() {
                descs.entry(name.to_owned()).or_insert_with(|| desc.to_owned());
            }
        }
    }
    static_completions(eff_mode, eff_parts)
        .into_iter()
        .map(|name| {
            let description = descs.get(&name).cloned().unwrap_or_default();
            CompletionOption { name, description }
        })
        .collect()
}

/// Tab-completion candidates for everything that is *not* a configuration path.
///
/// The console completer (`BrambleHelper::complete`) and the SSH line editor
/// (`ssh::ssh_complete`) used to carry separate copies of this table and drifted apart, so a
/// sub-command added to one front-end silently went missing in the other. Both now call this,
/// and configuration paths — which need the candidate config — stay with their caller.
///
/// `eff_parts` is the already-typed words with the trailing partial word removed, and with a
/// leading `do` stripped in configuration mode. Every candidate here must be a literal the
/// matching `exec_*` handler actually accepts; free-form arguments (a URL, a host, an interface
/// name) have no candidates and are described by `contextual_help` instead.
pub(crate) fn static_completions(eff_mode: Mode, eff_parts: &[String]) -> Vec<String> {
    fn words(ws: &[&str]) -> Vec<String> {
        ws.iter().map(|w| (*w).to_owned()).collect()
    }
    let arg = |i: usize| eff_parts.get(i).map(String::as_str);
    let last = eff_parts.last().map(String::as_str);

    match (eff_mode, eff_parts.first().map(String::as_str)) {
        (Mode::Operational, None) => words(&[
            "configure",
            "confirm",
            "show",
            "clear",
            "monitor",
            "update",
            "backup",
            "restore",
            "generate",
            "speedtest",
            "ping",
            "traceroute",
            "reboot",
            "poweroff",
            "help",
            "exit",
        ]),
        (Mode::Operational, Some("show" | "sh")) => match eff_parts.len() {
            1 => words(&[
                "version",
                "date",
                "ntp",
                "log",
                "netwatch",
                "ddns",
                "netflow",
                "qos",
                "wireguard",
                "vpn",
                "snmp",
                "metrics",
                "api",
                "acme",
                "mdns",
                "ssdp",
                "bgp",
                "ospf",
                "ospfv3",
                "multicast",
                "rip",
                "ripng",
                "babel",
                "isis",
                "rpki",
                "evpn",
                "nhrp",
                "mpls",
                "rsvp-te",
                "segment-routing",
                "bfd",
                "ecmp",
                "bandwidth",
                "wan-failover",
                "vrrp",
                "conntrack-sync",
                "dns",
                "system",
                "interfaces",
                "routes",
                "firewall",
                "conntrack",
                "dhcp",
                "ip",
                "configuration",
            ]),
            2 => match eff_parts[1].as_str() {
                "system" => words(&["status", "image", "commit", "audit", "auth-lockouts"]),
                "firewall" | "fw" => words(&["statistics", "edl", "geoip", "port-knocking"]),
                "dns" => words(&["blocklist"]),
                "dhcp" => words(&["leases"]),
                "bandwidth" => words(&["interfaces", "hosts"]),
                "ip" => words(&["address", "route"]),
                "vpn" => words(&["ipsec"]),
                "configuration" | "config" | "conf" => words(&["commands", "json"]),
                _ => Vec::new(),
            },
            3 if eff_parts[1] == "vpn" && eff_parts[2] == "ipsec" => words(&["sa", "status"]),
            _ => Vec::new(),
        },
        (Mode::Operational, Some("clear")) => match eff_parts.len() {
            1 => words(&["dhcp", "firewall", "log", "system"]),
            2 => match eff_parts[1].as_str() {
                "dhcp" => words(&["leases"]),
                "firewall" | "fw" => words(&["statistics", "port-knocking"]),
                "system" => words(&["auth-lockouts"]),
                _ => Vec::new(),
            },
            // `clear dhcp leases <ip|mac>` also takes a free-form target.
            3 if eff_parts[1] == "dhcp" && eff_parts[2] == "leases" => words(&["all"]),
            _ => Vec::new(),
        },
        (Mode::Operational, Some("monitor")) => match eff_parts.len() {
            1 => words(&["system", "traffic"]),
            // `monitor traffic <interface>` takes an interface name, then repeatable filters.
            n if n >= 3 && eff_parts[1] == "traffic" => {
                if matches!(last, Some("port" | "host")) {
                    Vec::new()
                } else {
                    words(&["tcp", "udp", "icmp", "arp", "port", "host"])
                }
            }
            _ => Vec::new(),
        },
        (Mode::Operational, Some("update")) => match eff_parts.len() {
            1 => words(&["system"]),
            2 if eff_parts[1] == "system" => words(&["image"]),
            // `update system image <url|file>` takes the source, then optional modifiers.
            n if n >= 4 && arg(1) == Some("system") && arg(2) == Some("image") => {
                if last == Some("sha256") {
                    Vec::new()
                } else {
                    words(&["sha256", "allow-insecure-transport", "allow-unsigned"])
                }
            }
            _ => Vec::new(),
        },
        (Mode::Operational, Some("backup" | "restore")) => match eff_parts.len() {
            1 => words(&["config"]),
            n if n >= 3 && eff_parts[1] == "config" => {
                if matches!(last, Some("passphrase" | "username" | "password" | "token")) {
                    Vec::new()
                } else {
                    words(&["passphrase", "username", "password", "token"])
                }
            }
            _ => Vec::new(),
        },
        // `ping <host>` takes the target first; `-c <count>` is the only modifier.
        (Mode::Operational, Some("ping")) if eff_parts.len() >= 2 && last != Some("-c") => {
            words(&["-c"])
        }
        (Mode::Operational, Some("generate")) => match eff_parts.len() {
            1 => words(&["wireguard"]),
            2 if eff_parts[1] == "wireguard" => words(&["keypair"]),
            _ => Vec::new(),
        },
        (Mode::Operational, Some("speedtest")) => match eff_parts.len() {
            1 => words(&["wan", "server", "client"]),
            _ => match eff_parts[1].as_str() {
                "wan" => words(&["size", "parallel"]),
                "server" => words(&["port"]),
                // `speedtest client <host>` takes the target before any modifier.
                "client" if eff_parts.len() >= 3 => words(&["port", "seconds", "parallel"]),
                _ => Vec::new(),
            },
        },
        (Mode::Configuration, None) => words(&[
            "set",
            "delete",
            "rename",
            "edit",
            "up",
            "top",
            "show",
            "compare",
            "commit",
            "commit-confirm",
            "confirm",
            "discard",
            "rollback",
            "save",
            "load",
            "do",
            "help",
            "exit",
        ]),
        _ => Vec::new(),
    }
}

/// Prompt for console username/password when `system.login.user` is non-empty.
///
/// Returns the authenticated account's name, or `None` when no accounts are configured and the
/// console is therefore unauthenticated.
fn console_login(
    store: &Arc<Mutex<ConfigStore>>,
    config_path: Option<&PathBuf>,
    services: Option<&Arc<ServiceManager>>,
) -> Option<String> {
    let pre_login = {
        let guard = store.lock().expect("config store lock");
        let login = &guard.running().system.login;
        if login.user.is_empty() {
            return None;
        }
        login.banner.pre_login.clone()
    };
    if let Some(banner) = pre_login {
        println!("{banner}");
    }
    loop {
        let has_users = {
            let guard = store.lock().expect("config store lock");
            !guard.running().system.login.user.is_empty()
        };
        if !has_users {
            return None;
        }

        print!("bramble login: ");
        let _ = std::io::stdout().flush();
        let mut user = String::new();
        if std::io::stdin().read_line(&mut user).is_err() {
            continue;
        }
        let user = user.trim();
        if user.is_empty() {
            continue;
        }

        print!("Password: ");
        let _ = std::io::stdout().flush();
        let pass = read_password_from_stdin();

        let (valid, must_change) = {
            let guard = store.lock().expect("config store lock");
            guard
                .running()
                .system
                .login
                .user
                .get(user)
                .map(|u| {
                    let ok = u
                        .encrypted_password
                        .as_deref()
                        .is_some_and(|hash| verify_password(hash, &pass));
                    (ok, u.must_change_password)
                })
                .unwrap_or((false, false))
        };
        if valid {
            if let Some(svc) = services {
                svc.auth_limiter().record_console_success();
            }
            if must_change {
                println!("Password change required for `{user}` before continuing.");
                loop {
                    print!("New password (min 8 chars): ");
                    let _ = std::io::stdout().flush();
                    let new1 = read_password_from_stdin();
                    if new1.len() < 8 {
                        println!("Password must be at least 8 characters.");
                        continue;
                    }
                    if new1 == pass {
                        println!("New password must differ from the current password.");
                        continue;
                    }
                    print!("Confirm new password: ");
                    let _ = std::io::stdout().flush();
                    let new2 = read_password_from_stdin();
                    if new1 != new2 {
                        println!("Passwords do not match. Try again.");
                        continue;
                    }
                    match hash_password(&new1) {
                        Ok(hashed) => {
                            let mut guard = store.lock().expect("config store lock");
                            let mut next = guard.running().clone();
                            if let Some(u) = next.system.login.user.get_mut(user) {
                                u.encrypted_password = Some(hashed);
                                u.must_change_password = false;
                            }
                            let _ = guard.replace_running_and_candidate(next);
                            if let Some(p) = config_path {
                                let _ = guard.save_json_file(p);
                            }
                            if let Some(svc) = services {
                                svc.audit_log().record(
                                    Some(svc.logger()),
                                    user,
                                    "console",
                                    "password-change",
                                    None,
                                    "rotated default password on first console login",
                                );
                            }
                            println!("Password updated and saved.");
                            break;
                        }
                        Err(e) => println!("Failed to hash password: {e}"),
                    }
                }
            }
            return Some(user.to_owned());
        }
        if let Some(svc) = services {
            let delay = svc.auth_limiter().record_console_failure();
            svc.logger().warn(
                "console",
                format!("rejected console login for user `{user}` (delay {}s)", delay.as_secs()),
            );
            std::thread::sleep(delay);
        }
        println!("Login incorrect.");
    }
}

fn read_password_from_stdin() -> String {
    #[cfg(target_os = "linux")]
    {
        use std::io::BufRead;
        let mut term: libc::termios = unsafe { std::mem::zeroed() };
        let has_tty = unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut term) } == 0;
        if has_tty {
            let mut no_echo = term;
            no_echo.c_lflag &= !libc::ECHO;
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &no_echo);
            }
        }
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        if has_tty {
            unsafe {
                libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &term);
            }
            println!();
        }
        line.trim_end_matches(&['\r', '\n'][..]).to_owned()
    }
    #[cfg(not(target_os = "linux"))]
    {
        rpassword::read_password().unwrap_or_default()
    }
}

/// Run the interactive Bramble REPL.
pub fn run_repl(
    store: Arc<Mutex<ConfigStore>>,
    config_path: Option<PathBuf>,
    services: Option<Arc<ServiceManager>>,
) -> Result<(), String> {
    loop {
        let console_user = console_login(&store, config_path.as_ref(), services.as_ref());
        {
            let guard = store.lock().expect("config store lock");
            let b = &guard.running().system.login.banner;
            if let Some(motd) = &b.motd {
                println!("{motd}");
            }
            if let Some(post) = &b.post_login {
                println!("{post}");
            }
        }
        let mut shell = ShellState::shared(
            Arc::clone(&store),
            config_path.clone(),
            services.clone(),
        );
        if let Some(user) = &console_user {
            shell.set_level(ShellState::level_for_user(&store, user));
            shell.set_session_context(Some(user.clone()), "console".into());
        }
        let state = Arc::new(Mutex::new(shell));
        let helper = BrambleHelper {
            state: Arc::clone(&state),
            last_complete_prefix: Arc::new(Mutex::new(String::new())),
        };

        let rl_cfg = RustyConfig::builder()
            .completion_type(CompletionType::List)
            .build();
        let mut rl = Editor::with_config(rl_cfg).map_err(|e| e.to_string())?;
        rl.set_helper(Some(helper));

        loop {
            let prompt_str = {
                let mut guard = state.lock().expect("shell state lock");
                if let Some(msg) = guard.check_confirm_timeout() {
                    println!("{msg}");
                }
                colorize_prompt(&guard.prompt())
            };

            match rl.readline(&prompt_str) {
                Ok(line) => {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        let _ = rl.add_history_entry(trimmed);
                    }
                    let mut guard = state.lock().expect("shell state lock");
                    match guard.execute(trimmed) {
                        Ok(Some(out)) => {
                            if !out.is_empty() {
                                print_paged_console(&out);
                            }
                        }
                        Ok(None) => {
                            println!("Logged out.");
                            break;
                        }
                        Err(err) => {
                            if color_enabled() {
                                eprintln!("\x1b[1;31merror:\x1b[0m {err}");
                            } else {
                                eprintln!("error: {err}");
                            }
                        }
                    }
                }
                Err(ReadlineError::Interrupted) => continue,
                Err(ReadlineError::Eof) => {
                    println!("Logged out.");
                    break;
                }
                Err(err) => return Err(err.to_string()),
            }
        }

        let has_users = !store
            .lock()
            .expect("config store lock")
            .running()
            .system
            .login
            .user
            .is_empty();
        if !has_users {
            print!("Press Enter to start a new session...");
            let _ = std::io::stdout().flush();
            let mut dummy = String::new();
            let _ = std::io::stdin().read_line(&mut dummy);
        }
        print!("\x1b[2J\x1b[3J\x1b[H");
        let _ = std::io::stdout().flush();
    }
}

fn console_page_lines() -> usize {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        if libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) == 0 && ws.ws_row > 4 {
            return (ws.ws_row as usize).saturating_sub(2);
        }
    }
    22
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
enum PagerKey {
    Page,
    Line,
    Quit,
}

fn read_pager_key() -> PagerKey {
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        unsafe {
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(libc::STDIN_FILENO, &mut orig) == 0 {
                let mut raw = orig;
                raw.c_lflag &= !(libc::ICANON | libc::ECHO);
                raw.c_cc[libc::VMIN] = 1;
                raw.c_cc[libc::VTIME] = 0;
                if libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) == 0 {
                    let mut buf = [0u8; 1];
                    let res = std::io::stdin().read_exact(&mut buf);
                    let _ = libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &orig);
                    if res.is_ok() {
                        return match buf[0] {
                            b' ' => PagerKey::Page,
                            b'\r' | b'\n' | b'j' => PagerKey::Line,
                            b'q' | b'Q' | 0x1b | 0x03 => PagerKey::Quit,
                            _ => PagerKey::Page,
                        };
                    }
                }
            }
        }
    }
    let mut line = String::new();
    let _ = std::io::stdin().read_line(&mut line);
    if line.trim().eq_ignore_ascii_case("q") {
        PagerKey::Quit
    } else {
        PagerKey::Page
    }
}

pub(crate) fn color_enabled() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

pub(crate) fn colorize_prompt(prompt: &str) -> String {
    if !color_enabled() {
        return prompt.to_owned();
    }
    if let Some(idx) = prompt.find(" [edit ") {
        let head = &prompt[..idx];
        let edit_part = &prompt[idx..];
        return format!("\x1b[33m{head}\x1b[90m{edit_part}\x1b[0m");
    }
    if prompt.contains('#') {
        format!("\x1b[33m{prompt}\x1b[0m")
    } else {
        format!("\x1b[32m{prompt}\x1b[0m")
    }
}

pub(crate) fn colorize_output(out: &str) -> String {
    if !color_enabled() {
        return out.to_owned();
    }
    let mut colored = String::with_capacity(out.len() + 64);
    for (i, line) in out.split_inclusive('\n').enumerate() {
        let _ = i;
        let (body, nl) = match line.strip_suffix('\n') {
            Some(b) => (b, "\n"),
            None => (line, ""),
        };
        if body.starts_with('+') {
            colored.push_str("\x1b[32m");
            colored.push_str(body);
            colored.push_str("\x1b[0m");
        } else if body.starts_with('-') {
            colored.push_str("\x1b[31m");
            colored.push_str(body);
            colored.push_str("\x1b[0m");
        } else if body.contains("[warning]") || body.starts_with("warning:") {
            colored.push_str("\x1b[33m");
            colored.push_str(body);
            colored.push_str("\x1b[0m");
        } else if body.contains("[error]")
            || body.contains("[crit]")
            || body.contains("[alert]")
            || body.contains("[emerg]")
            || body.starts_with("  error:")
        {
            colored.push_str("\x1b[31m");
            colored.push_str(body);
            colored.push_str("\x1b[0m");
        } else if let Some(help_line) = highlight::colorize_help_line(body) {
            colored.push_str(&help_line);
        } else {
            let line_colored = body
                .replace(" up ", " \x1b[32mup\x1b[0m ")
                .replace(" down ", " \x1b[31mdown\x1b[0m ")
                .replace(" accept ", " \x1b[32maccept\x1b[0m ")
                .replace(" drop ", " \x1b[31mdrop\x1b[0m ")
                .replace(" reject ", " \x1b[31mreject\x1b[0m ");
            colored.push_str(&line_colored);
        }
        colored.push_str(nl);
    }
    colored
}

fn print_paged_console(out: &str) {
    let colored = colorize_output(out);
    let page_lines = console_page_lines();
    let lines: Vec<&str> = colored.lines().collect();
    if lines.len() <= page_lines {
        print!("{colored}");
        if !colored.ends_with('\n') {
            println!();
        }
        return;
    }

    let mut idx = 0usize;
    let mut next_pause = page_lines;
    while idx < lines.len() {
        let end = next_pause.min(lines.len());
        for line in &lines[idx..end] {
            println!("{line}");
        }
        idx = end;
        if idx >= lines.len() {
            break;
        }
        print!("-- More -- (Space: page, Enter: line, q: quit) ");
        let _ = std::io::stdout().flush();
        let key = read_pager_key();
        print!("\r\x1b[2K");
        let _ = std::io::stdout().flush();
        match key {
            PagerKey::Page => next_pause = idx + page_lines,
            PagerKey::Line => next_pause = idx + 1,
            PagerKey::Quit => break,
        }
    }
}

fn split_pipe(line: &str) -> (&str, Option<&str>) {
    let mut in_quotes = false;
    for (idx, ch) in line.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '|' if !in_quotes => return (&line[..idx], Some(line[idx + 1..].trim())),
            _ => {}
        }
    }
    (line, None)
}

fn apply_pipe(input: &str, pipe_expr: &str) -> Result<String, String> {
    let parts: Vec<&str> = pipe_expr.split_whitespace().collect();
    match parts.as_slice() {
        ["include" | "inc" | "match", pat] => {
            let lines: Vec<&str> = input.lines().filter(|l| l.contains(pat)).collect();
            Ok(if lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", lines.join("\n"))
            })
        }
        ["exclude" | "exc", pat] => {
            let lines: Vec<&str> = input.lines().filter(|l| !l.contains(pat)).collect();
            Ok(if lines.is_empty() {
                String::new()
            } else {
                format!("{}\n", lines.join("\n"))
            })
        }
        ["count"] => Ok(format!("{}\n", input.lines().count())),
        _ => Err(format!("unsupported pipe filter `{pipe_expr}`")),
    }
}

fn tokenize(input: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_quotes = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '\\' if in_quotes => {
                if let Some(next) = chars.next() {
                    current.push(next);
                }
            }
            c if c.is_whitespace() && !in_quotes => {
                if !current.is_empty() {
                    tokens.push(std::mem::take(&mut current));
                }
            }
            c => current.push(c),
        }
    }
    if in_quotes {
        return Err("unterminated double quote".into());
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    Ok(tokens)
}

pub(crate) fn apply_confirm_rollback(
    store: &Arc<Mutex<ConfigStore>>,
    rollback_rev: usize,
    services: Option<&Arc<ServiceManager>>,
    config_path: Option<&PathBuf>,
    dry_run: bool,
) {
    let mut guard = store.lock().expect("config store lock");
    if guard.rollback(rollback_rev).is_ok() {
        if !dry_run {
            let _ = apply_dataplane(guard.running());
        }
        if let Some(svc) = services {
            let _ = svc.reconcile(guard.running());
            svc.logger().warn(
                "config",
                format!("commit-confirm timer expired; rolled back to revision {rollback_rev}"),
            );
        }
        if let Some(path) = config_path {
            let _ = guard.save_json_file(path);
        }
    }
}

fn apply_dataplane(config: &Config) -> Result<&'static str, String> {
    match bramble_dataplane::reconcile_all(config) {
        Ok(()) => Ok(""),
        Err(DataplaneError::UnsupportedPlatform) => {
            Ok(" (dry-run: Linux dataplane inactive on this OS)")
        }
        Err(err) => Err(format!("dataplane reconciliation failed: {err}")),
    }
}

pub(crate) fn is_visible_interface(name: &str, cfg: &bramble_config::Config) -> bool {
    if name.starts_with("ifb") {
        return false;
    }
    if name.starts_with("bond") {
        let base = name.split('.').next().unwrap_or(name);
        return cfg.interfaces.bonding.contains_key(base);
    }
    true
}

fn show_interfaces_table(cfg: &bramble_config::Config) -> Result<String, String> {
    let ifaces = bramble_dataplane::query_interfaces().map_err(|e| e.to_string())?;
    let mut out = String::from("Interface        State  MAC                Addresses\n");
    for i in ifaces.into_iter().filter(|i| is_visible_interface(&i.name, cfg)) {
        let state = if i.up { "up" } else { "down" };
        let addrs = if i.addresses.is_empty() {
            "-".to_owned()
        } else {
            i.addresses.join(", ")
        };
        writeln!(out, "{:<16} {:<6} {:<18} {}", i.name, state, i.mac, addrs).ok();
    }
    Ok(out)
}

fn show_routes_table() -> Result<String, String> {
    let routes = bramble_dataplane::query_routes().map_err(|e| e.to_string())?;
    let mut out = String::from("Prefix                   Next-Hop          Interface    Source\n");
    for r in routes {
        writeln!(
            out,
            "{:<24} {:<17} {:<12} {}",
            r.prefix,
            r.next_hop.as_deref().unwrap_or("connected"),
            r.interface.as_deref().unwrap_or("-"),
            r.source
        )
        .ok();
    }
    Ok(out)
}

fn show_conntrack() -> Result<String, String> {
    match bramble_dataplane::read_conntrack_proc_format() {
        Ok(raw) => {
            if raw.trim().is_empty() {
                return Ok("No active conntrack sessions.\n".into());
            }
            Ok(raw)
        }
        Err(DataplaneError::UnsupportedPlatform) => Err("conntrack inspection requires Linux".into()),
        Err(e) => Err(format!("unable to read kernel conntrack table: {e}")),
    }
}

pub(crate) fn exec_power(restart: bool) -> Result<String, String> {
    #[cfg(target_os = "linux")]
    {
        unsafe {
            libc::sync();
            let cmd = if restart {
                libc::LINUX_REBOOT_CMD_RESTART
            } else {
                libc::LINUX_REBOOT_CMD_POWER_OFF
            };
            if libc::reboot(cmd) != 0 {
                return Err(format!(
                    "power operation failed: {}",
                    std::io::Error::last_os_error()
                ));
            }
        }
        Ok(if restart {
            "Rebooting...\n".into()
        } else {
            "Powering off...\n".into()
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = restart;
        Err("reboot/poweroff requires Linux".into())
    }
}

fn format_timestamp(unix_secs: u64, tz_name: Option<&str>) -> String {
    let Some(utc) = DateTime::<Utc>::from_timestamp(unix_secs as i64, 0) else {
        return format!("{unix_secs}s");
    };
    if let Some(name) = tz_name
        && let Ok(tz) = name.parse::<Tz>()
    {
        return utc.with_timezone(&tz).format("%Y-%m-%d %H:%M:%S %Z").to_string();
    }
    utc.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn show_date(tz_name: Option<&str>) -> String {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let utc_str = format_timestamp(now_secs, None);
    let local_str = format_timestamp(now_secs, tz_name);
    let tz_label = tz_name.unwrap_or("UTC (default)");
    format!("Local time: {local_str}\nUTC time:   {utc_str}\nTime zone:  {tz_label}\n")
}

fn show_ntp(servers: &[String], tz_name: Option<&str>, snap: Option<NtpSnapshot>) -> String {
    if servers.is_empty() {
        return "No NTP servers configured.\n".into();
    }
    let mut out = String::new();
    writeln!(out, "Configured servers: {}", servers.join(", ")).ok();
    match snap {
        Some(s) => {
            if let Some(srv) = &s.synced_server {
                writeln!(out, "Status:             synchronized").ok();
                writeln!(out, "Active server:      {srv}").ok();
                if let Some(ts) = s.last_sync_unix {
                    writeln!(out, "Last sync:          {}", format_timestamp(ts, tz_name)).ok();
                }
                if let Some(off) = s.last_offset_secs {
                    writeln!(out, "Last offset:        {off:+}s").ok();
                }
            } else {
                writeln!(out, "Status:             not yet synchronized").ok();
            }
            if let Some(err) = &s.last_error {
                writeln!(out, "Last error:         {err}").ok();
            }
        }
        None => {
            writeln!(out, "Status:             NTP service manager not active").ok();
        }
    }
    out
}

fn show_log(svc: Option<&ServiceManager>, tz_name: Option<&str>, limit: Option<usize>) -> String {
    let Some(svc) = svc else {
        return "Log service manager not active.\n".into();
    };
    let entries = svc.logger().recent(limit);
    if entries.is_empty() {
        return "Log buffer is empty.\n".into();
    }
    let mut out = String::new();
    for entry in entries {
        writeln!(
            out,
            "{} [{}] {}: {}",
            format_timestamp(entry.timestamp_unix, tz_name),
            entry.level.as_str(),
            entry.app_name,
            entry.message
        )
        .ok();
    }
    out
}

fn parse_backup_opts(args: &[String]) -> Result<(Option<String>, backup::BackupAuth), String> {
    let mut passphrase = None;
    let mut username = None;
    let mut password = None;
    let mut token = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "passphrase" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("expected value after `passphrase`".into());
                };
                passphrase = Some(val.clone());
                i += 2;
            }
            "username" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("expected value after `username`".into());
                };
                username = Some(val.clone());
                i += 2;
            }
            "password" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("expected value after `password`".into());
                };
                password = Some(val.clone());
                i += 2;
            }
            "token" => {
                let Some(val) = args.get(i + 1) else {
                    return Err("expected value after `token`".into());
                };
                token = Some(val.clone());
                i += 2;
            }
            other => {
                return Err(format!(
                    "unknown backup/restore option `{other}` (expected passphrase, username, password, or token)"
                ));
            }
        }
    }
    let auth = if let Some(tok) = token {
        backup::BackupAuth::Bearer(tok)
    } else if let Some(u) = username {
        backup::BackupAuth::Basic {
            username: u,
            password: password.unwrap_or_default(),
        }
    } else if password.is_some() {
        return Err("`password` requires `username`".into());
    } else {
        backup::BackupAuth::None
    };
    Ok((passphrase, auth))
}

fn show_netwatch(svc: Option<&ServiceManager>) -> String {
    let Some(svc) = svc else {
        return "Netwatch service manager not active.\n".into();
    };
    let entries = svc.netwatch_status().list();
    if entries.is_empty() {
        return "No Netwatch hosts configured.\n".into();
    }
    let mut out = String::from("Target           Mode     State    RTT      Up/Down   Description\n");
    for e in entries {
        let mode = match (e.mode, e.port) {
            (bramble_config::NetwatchMode::Tcp, Some(p)) => format!("tcp/{p}"),
            _ => e.mode.as_str().to_owned(),
        };
        let rtt = e
            .last_rtt_ms
            .map(|ms| format!("{ms}ms"))
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "{:<16} {:<8} {:<8} {:<8} {}/{:<7} {}",
            e.target,
            mode,
            e.state.as_str(),
            rtt,
            e.up_count,
            e.down_count,
            e.description.as_deref().unwrap_or("-")
        )
        .ok();
    }
    out
}

fn show_ddns(svc: Option<&ServiceManager>, tz_name: Option<&str>) -> String {
    let Some(svc) = svc else {
        return "DDNS service manager not active.\n".into();
    };
    let entries = svc.ddns_status().list();
    if entries.is_empty() {
        return "No DDNS profiles configured.\n".into();
    }
    let mut out = String::from(
        "Profile          Provider    Hostname                 Last IP          Last Update\n",
    );
    for e in entries {
        let updated = e
            .last_update_unix
            .map(|ts| format_timestamp(ts, tz_name))
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "{:<16} {:<11} {:<24} {:<16} {}",
            e.name,
            e.provider.as_str(),
            e.hostname.as_deref().unwrap_or("-"),
            e.last_ip.as_deref().unwrap_or("-"),
            updated
        )
        .ok();
        if let Some(err) = &e.last_error {
            writeln!(out, "  error: {err}").ok();
        }
    }
    out
}

fn show_netflow(svc: Option<&ServiceManager>, tz_name: Option<&str>) -> String {
    let Some(svc) = svc else {
        return "NetFlow service manager not active.\n".into();
    };
    let s = svc.netflow_status().snapshot();
    if s.collectors.is_empty() {
        return "No NetFlow/IPFIX collectors configured.\n".into();
    }
    let last = s
        .last_export_unix
        .map(|ts| format_timestamp(ts, tz_name))
        .unwrap_or_else(|| "-".into());
    let mut out = format!(
        "NetFlow/IPFIX Exporter\n  Version:        {}\n  Collectors:     {}\n  Interval:       {}s\n  Flows exported: {}\n  Packets sent:   {}\n  Last export:    {}\n",
        s.version.as_str(),
        s.collectors.join(", "),
        s.interval_secs,
        s.flows_exported,
        s.packets_sent,
        last,
    );
    if let Some(err) = &s.last_error {
        writeln!(out, "  Last error:     {err}").ok();
    }
    out
}

fn show_dns_blocklist(svc: Option<&ServiceManager>, tz_name: Option<&str>) -> String {
    let Some(svc) = svc else {
        return "DNS blocklist service manager not active.\n".into();
    };
    let snap = svc.dns_blocklist().snapshot();
    let mut out = String::new();
    writeln!(out, "Blocked domains: {}", snap.domain_count).ok();
    writeln!(out, "Blocked queries: {}", snap.blocked_queries).ok();
    if snap.urls.is_empty() {
        writeln!(out, "Blocklist URLs:  (none)").ok();
    } else {
        writeln!(out, "Blocklist URLs:  {}", snap.urls.join(", ")).ok();
    }
    if let Some(ts) = snap.last_refresh_unix {
        writeln!(out, "Last refresh:    {}", format_timestamp(ts, tz_name)).ok();
    }
    if let Some(err) = &snap.last_error {
        writeln!(out, "Last error:      {err}").ok();
    }
    out
}

fn show_firewall_edl(svc: Option<&ServiceManager>, tz_name: Option<&str>) -> String {
    let Some(svc) = svc else {
        return "EDL service manager not active.\n".into();
    };
    let list = svc.edl_status().list();
    if list.is_empty() {
        return "No firewall EDLs configured.\n".into();
    }
    let mut out = String::from("Name             IPs     CIDRs   Last Refresh\n");
    for e in list {
        let refresh = e
            .last_refresh_unix
            .map(|ts| format_timestamp(ts, tz_name))
            .unwrap_or_else(|| "-".into());
        writeln!(
            out,
            "{:<16} {:<7} {:<7} {}",
            e.name, e.ip_count, e.cidr_count, refresh
        )
        .ok();
        if let Some(err) = &e.last_error {
            writeln!(out, "  error: {err}").ok();
        }
    }
    out
}

fn show_firewall_geoip(svc: Option<&ServiceManager>, tz_name: Option<&str>) -> String {
    let Some(svc) = svc else {
        return "GeoIP service manager not active.\n".into();
    };
    let list = svc.geoip_status().list();
    if list.is_empty() {
        return "No firewall GeoIP/ASN sets configured.\n".into();
    }
    let mut out =
        String::from("Name             Prefixes  Targets             Last Refresh\n");
    for e in list {
        let refresh = e
            .last_refresh_unix
            .map(|ts| format_timestamp(ts, tz_name))
            .unwrap_or_else(|| "-".into());
        let mut targets = e.countries.clone();
        targets.extend(e.asns.iter().cloned());
        writeln!(
            out,
            "{:<16} {:<9} {:<19} {}",
            e.name,
            e.cidr_count,
            targets.join(","),
            refresh
        )
        .ok();
        if let Some(err) = &e.last_error {
            writeln!(out, "  error: {err}").ok();
        }
    }
    out
}

fn show_firewall_port_knocking(svc: Option<&ServiceManager>) -> String {
    let Some(svc) = svc else {
        return "Port-knocking service manager not active.\n".into();
    };
    let list = svc.port_knock_status().snapshot();
    if list.is_empty() {
        return "No firewall port-knocking profiles configured.\n".into();
    }
    let mut out = String::from(
        "Profile          Interface  Sequence                  SeqTmo  OpenDur  Unlocked  Unlocks\n",
    );
    for p in list {
        writeln!(
            out,
            "{:<16} {:<10} {:<25} {:<7} {:<8} {:<9} {}",
            p.name,
            p.interface.as_deref().unwrap_or("any"),
            p.sequence.join(" -> "),
            format!("{}s", p.sequence_timeout),
            format!("{}s", p.open_duration),
            p.unlocked.len(),
            p.total_unlocks,
        )
        .ok();
        if let Some(desc) = &p.description {
            writeln!(out, "  description: {desc}").ok();
        }
        if !p.close_sequence.is_empty() {
            writeln!(out, "  close-sequence: {}", p.close_sequence.join(" -> ")).ok();
        }
        for u in &p.unlocked {
            writeln!(out, "  unlocked: {} ({}s remaining)", u.ip, u.remaining_secs).ok();
        }
        for s in &p.pending {
            writeln!(
                out,
                "  in-progress: {} (stage {}/{}, {}s remaining)",
                s.ip, s.stage, s.total_stages, s.remaining_secs
            )
            .ok();
        }
    }
    out
}

fn exec_generate_operational(args: &[String]) -> Result<String, String> {
    match (
        args.first().map(String::as_str),
        args.get(1).map(String::as_str),
    ) {
        (Some("wireguard"), Some("keypair")) if args.len() == 2 => {
            let (priv_k, pub_k) =
                bramble_services::wireguard::generate_wireguard_keypair()
                    .map_err(|e| e.to_string())?;
            Ok(format!("Private key: {priv_k}\nPublic key:  {pub_k}"))
        }
        _ => Err("usage: generate wireguard keypair".into()),
    }
}

fn operational_help() -> &'static str {
    "Operational commands (append `?` to any command for sub-options):\n  configure                       Enter configuration mode\n  confirm                         Confirm a pending commit-confirm timer\n  show version                    Show Bramble version\n  show date                       Show current system time and timezone\n  show ntp                        Show NTP synchronization status\n  show log [n]                    Show recent system log entries\n  show netwatch                   Show Netwatch link watchdog status\n  show ddns                       Show Dynamic DNS client status\n  show netflow                    Show NetFlow/IPFIX exporter status\n  show qos                        Show SQM/CAKE QoS shaping status\n  show bandwidth [interfaces|hosts]\n                                  Show per-interface or per-host accounting\n  show wireguard                  Show WireGuard interface and peer status\n  show vpn ipsec [sa|status]      Show IPsec VPN status and security associations\n  show snmp                       Show SNMPv2c/v3 agent counters\n  show metrics                    Show Prometheus /metrics exporter status\n  show api                        Show REST & WebSocket API server status\n  show acme                       Show ACME / Let's Encrypt TLS certificate status\n  show mdns                       Show mDNS repeater interfaces and relayed packets\n  show ssdp                       Show SSDP relay interfaces and relayed packets\n  show bgp                        Show BGP-4 neighbor summary\n  show ospf                       Show OSPFv2 neighbor table\n  show ospfv3                     Show OSPFv3 (RFC 5340) IPv6 routing status\n  show multicast                  Show IGMP/MLDv2 proxy and PIM-SM / BSR multicast status\n  show rip                        Show RIPv2 learned routes\n  show ripng                      Show RIPng (RFC 2080) IPv6 learned routes\n  show babel                      Show Babel (RFC 8966/9229) neighbors and routes\n  show isis                       Show IS-IS (ISO 10589/RFC 5120) adjacencies and routes\n  show rpki                       Show RPKI-to-Router (RFC 8210) caches and ROA VRP counts\n  show evpn                       Show BGP EVPN (RFC 7432/8365) VNIs and remote MAC/VTEP table\n  show nhrp                       Show NHRP (RFC 2332) multipoint GRE/IPsec overlay cache\n  show mpls                       Show MPLS / LDP (RFC 5036) peers and label table\n  show rsvp-te                    Show RSVP-TE (RFC 3209) traffic-engineered LSPs\n  show segment-routing            Show SR-MPLS Prefix-SIDs and SRv6 Local SIDs/policies\n  show ecmp                       Show ECMP weighted multipath next-hops\n  show wan-failover               Show WAN failover probe state and active uplink\n  show vrrp                       Show VRRP group state and virtual addresses\n  show dns blocklist              Show DNS sinkhole blocklist counts\n  show system status              Show CPU, memory, disk, and interface counters\n  show system image               Show active A/B boot slot and upgrade state\n  show system commit              Show commit revision history for rollback\n  show interfaces                 Show live kernel interface state\n  show routes | show ip route     Show live kernel routing table\n  show ip address                 Show live kernel interface addresses\n  show firewall                   Show zone-pair firewall policy matrix\n  show firewall statistics        Show per-rule packet/byte hit counters\n  show firewall edl               Show External Dynamic List status & counts\n  show firewall geoip             Show GeoIP/ASN prefix set status & counts\n  show firewall port-knocking     Show staged port-knocking profiles & unlocked IPs\n  show conntrack                  Show active kernel conntrack sessions\n  show dhcp leases                Show active DHCPv4 leases\n  show configuration [commands|json]\n                                  Show running config (curly-brace by default)\n  generate wireguard keypair      Generate a new WireGuard X25519 keypair\n  clear dhcp leases [all|ip|mac]  Clear active DHCPv4 leases\n  clear firewall statistics       Reset nf_tables firewall hit counters\n  clear firewall port-knocking [profile]\n                                  Clear active port-knocking unlocked IPs\n  clear log                       Clear in-memory system log ring buffer\n  monitor system                  Launch live htop-style system & interface TUI\n  monitor traffic <if> [filter]   Live capture; filter tcp|udp|icmp|arp, port <n>, host <ip>\n  update system image <url|file> [sha256 <digest>] [allow-insecure-transport]\n                                  Flash OS upgrade bundle to inactive A/B slot\n  backup config <url|file>        Back up running config (optional passphrase)\n  restore config <url|file>       Restore config from backup (optional passphrase)\n  speedtest [wan|server|client]   Run WAN HTTPS or LAN TCP throughput test\n  ping <host> [-c <count>]        Send ICMP echo requests\n  traceroute <host>               Trace route to host\n  reboot | poweroff               Sync disks and reboot/poweroff system\n  exit                            Exit the shell\n"
}

fn config_help() -> &'static str {
    "Configuration commands (append `?` to any command for sub-options):\n  set <path...>                   Set a configuration value\n  delete <path...>                Delete a configuration value or subtree\n  edit <path...> | up | top       Navigate configuration hierarchy\n  show [commands | json]          Show candidate configuration\n  compare                         Diff running vs. candidate configuration\n  commit                          Apply candidate configuration\n  commit-confirm [minutes]        Commit with automatic rollback timer\n  confirm                         Confirm a pending commit-confirm\n  discard                         Discard uncommitted changes\n  rollback <rev>                  Revert to a previous revision\n  save [path]                     Save running config to JSON\n  load <path>                     Load JSON or `set`-command file into candidate\n  do <operational-cmd>            Run an operational command\n  exit [discard]                  Return to operational mode\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prompt_reflects_mode_and_hostname() {
        let cfg = Config::default();
        assert_eq!(prompt(&cfg, Mode::Operational), "bramble>");
        assert_eq!(prompt(&cfg, Mode::Configuration), "bramble#");
    }

    #[test]
    fn shell_workflow_set_edit_commit_and_pipe() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        shell.execute("configure").unwrap();
        shell.execute("edit interfaces ethernet eth0").unwrap();
        shell.execute("set description \"WAN - Fiber\"").unwrap();
        shell.execute("set address dhcp").unwrap();
        shell.execute("top").unwrap();
        shell.execute("commit").unwrap();

        let out = shell
            .execute("do show configuration commands | include eth0")
            .unwrap()
            .unwrap();
        assert!(out.contains("WAN - Fiber"));
        assert!(out.contains("address dhcp"));
    }

    #[test]
    fn contextual_help_lists_suboptions_with_descriptions() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();

        let help = shell.execute("set system ?").unwrap().unwrap();
        assert!(help.contains("host-name"));
        assert!(help.contains("ntp"));
        assert!(help.contains("ssh"));

        let fw_help = shell.execute("help set firewall policy from").unwrap().unwrap();
        assert!(fw_help.contains("local"));

        let dns_help = shell
            .execute("set service dns-forwarder upstream ?")
            .unwrap()
            .unwrap();
        assert!(dns_help.contains("<ip>"));
    }

    fn owned(words: &[&str]) -> Vec<String> {
        words.iter().map(|w| (*w).to_owned()).collect()
    }

    /// Every tab-completion candidate must also be described by `?` at the same level.
    ///
    /// The two tables are written by hand and had drifted: `update system image` completed
    /// nothing past the URL and `?` never named `sha256` or `allow-insecure-transport`, and
    /// `show bandwidth`, `show wan-failover`, `show vrrp`, `show dns` and `show vpn` completed
    /// but were absent from `show ?`.
    #[test]
    fn every_completion_candidate_is_described_by_contextual_help() {
        let shell = ShellState::new(ConfigStore::default(), None);
        let levels: &[&[&str]] = &[
            &["show"],
            &["show", "system"],
            &["show", "firewall"],
            &["show", "ip"],
            &["show", "vpn"],
            &["show", "vpn", "ipsec"],
            &["show", "bandwidth"],
            &["show", "dhcp"],
            &["show", "dns"],
            &["show", "configuration"],
            &["clear"],
            &["clear", "dhcp"],
            &["clear", "dhcp", "leases"],
            &["clear", "firewall"],
            &["monitor"],
            &["generate"],
            &["generate", "wireguard"],
            &["speedtest"],
            &["backup"],
            &["restore"],
            &["update"],
            &["update", "system"],
        ];
        for level in levels {
            let prefix = owned(level);
            let help = shell.contextual_help(&prefix);
            for name in static_completions(Mode::Operational, &prefix) {
                assert!(
                    help.lines()
                        .any(|l| l.split_whitespace().next() == Some(name.as_str())),
                    "`{path} {name}` completes but `{path} ?` does not list it:\n{help}",
                    path = level.join(" "),
                );
            }
        }
    }

    #[test]
    fn update_image_help_and_completion_list_the_optional_modifiers() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        let source = "https://releases.example.net/bramble-update-x86_64.tar.gz";

        let help = shell
            .execute(&format!("update system image {source} ?"))
            .unwrap()
            .unwrap();
        assert!(help.contains("sha256"), "{help}");
        assert!(help.contains("allow-insecure-transport"), "{help}");

        let after_source = owned(&["update", "system", "image", source]);
        let opts = static_completions(Mode::Operational, &after_source);
        assert!(opts.contains(&"sha256".to_owned()));
        assert!(opts.contains(&"allow-insecure-transport".to_owned()));

        // The source itself and the digest are free-form: suggest nothing in either slot.
        assert!(static_completions(Mode::Operational, &after_source[..3]).is_empty());
        let mut awaiting_digest = after_source.clone();
        awaiting_digest.push("sha256".into());
        assert!(static_completions(Mode::Operational, &awaiting_digest).is_empty());
        let digest_help = shell
            .execute(&format!("update system image {source} sha256 ?"))
            .unwrap()
            .unwrap();
        assert!(digest_help.contains("<digest>"), "{digest_help}");
        assert!(!digest_help.contains("allow-insecure-transport"), "{digest_help}");
    }

    #[test]
    fn monitor_traffic_completes_its_filter_keywords() {
        let after_iface = owned(&["monitor", "traffic", "eth0"]);
        let opts = static_completions(Mode::Operational, &after_iface);
        for kw in ["tcp", "udp", "icmp", "arp", "port", "host"] {
            assert!(opts.contains(&kw.to_owned()), "missing `{kw}`: {opts:?}");
        }
        // The interface name is free-form, and so is the value after `port`/`host`.
        assert!(static_completions(Mode::Operational, &after_iface[..2]).is_empty());
        let mut awaiting_port = after_iface.clone();
        awaiting_port.push("port".into());
        assert!(static_completions(Mode::Operational, &awaiting_port).is_empty());
    }

    /// `do <operational-cmd> ?` used to answer with a canned one-liner instead of the real
    /// operational help for that level.
    #[test]
    fn do_prefix_reuses_operational_contextual_help() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();

        let help = shell.execute("do show system ?").unwrap().unwrap();
        assert!(help.contains("image"), "{help}");
        assert!(help.contains("commit"), "{help}");

        let top = shell.execute("do ?").unwrap().unwrap();
        assert_eq!(top, operational_help());
    }

    #[test]
    fn operational_help_matches_what_the_handlers_accept() {
        let help = operational_help();
        for line in [
            "show bandwidth",
            "show wan-failover",
            "show vrrp",
            "show dns blocklist",
            "show ip address",
            "show firewall edl",
            "show firewall geoip",
            "ping <host> [-c <count>]",
            "[sha256 <digest>] [allow-insecure-transport]",
        ] {
            assert!(help.contains(line), "`help` is missing `{line}`");
        }
        // `show configuration curly` is rejected by the handler; the default is curly-brace.
        assert!(!help.contains("curly, commands, json"));
    }

    #[test]
    fn scoped_show_inside_edit_renders_only_subtree() {
        let mut shell = ShellState::new(ConfigStore::default(), None);
        shell.execute("configure").unwrap();
        shell.execute("set system host-name router").unwrap();
        shell.execute("set interfaces ethernet eth0 address dhcp").unwrap();
        shell.execute("edit interfaces ethernet eth0").unwrap();

        let scoped = shell.execute("show").unwrap().unwrap();
        assert!(scoped.contains("ethernet eth0"));
        assert!(!scoped.contains("host-name"));

        let cmds = shell.execute("show commands").unwrap().unwrap();
        assert!(cmds.contains("set interfaces ethernet eth0 address dhcp"));
        assert!(!cmds.contains("host-name"));
    }

    #[test]
    fn ping_and_traceroute_require_target_host() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        assert!(shell.execute("ping").is_err());
        assert!(shell.execute("traceroute").is_err());
    }

    #[test]
    fn config_show_accepts_optional_namespace_path() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        shell.execute("configure").unwrap();
        shell.execute("set system host-name router").unwrap();
        shell.execute("set interfaces ethernet eth0 address dhcp").unwrap();
        shell
            .execute("set service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1")
            .unwrap();

        let eth0 = shell.execute("show interfaces ethernet eth0").unwrap().unwrap();
        assert!(eth0.contains("ethernet eth0"));
        assert!(!eth0.contains("host-name"));
        assert!(!eth0.contains("dhcp-server"));

        let dhcp = shell.execute("show service dhcp-server").unwrap().unwrap();
        assert!(dhcp.contains("dhcp-server"));
        assert!(!dhcp.contains("eth0"));
    }

    #[test]
    fn config_show_marks_uncommitted_additions_and_removals() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        shell.execute("configure").unwrap();
        shell.execute("set system host-name router-v1").unwrap();
        let diff_view = shell.execute("show system").unwrap().unwrap();
        assert!(diff_view.contains("+     host-name router-v1"));
        assert!(diff_view.contains("-     host-name bramble"));

        shell.execute("commit").unwrap();
        let clean_view = shell.execute("show system").unwrap().unwrap();
        assert!(!clean_view.contains("+ "));
        assert!(!clean_view.contains("- "));
    }

    #[test]
    fn show_date_and_show_ntp_reflect_config() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        let date_default = shell.execute("show date").unwrap().unwrap();
        assert!(date_default.contains("UTC (default)"));

        let ntp_empty = shell.execute("show ntp").unwrap().unwrap();
        assert!(ntp_empty.contains("No NTP servers configured."));

        shell.execute("configure").unwrap();
        shell.execute("set system time-zone America/Chicago").unwrap();
        shell.execute("set system ntp server pool.ntp.org").unwrap();
        shell.execute("commit").unwrap();
        shell.execute("exit").unwrap();

        let date_tz = shell.execute("show date").unwrap().unwrap();
        assert!(date_tz.contains("Time zone:  America/Chicago"));
        assert!(date_tz.contains("Local time:"));

        let ntp_cfg = shell.execute("show ntp").unwrap().unwrap();
        assert!(ntp_cfg.contains("Configured servers: pool.ntp.org"));

        let img = shell.execute("show system image").unwrap().unwrap();
        assert!(img.contains("Active slot:"));
        let st = shell.execute("show system status").unwrap().unwrap();
        assert!(st.contains("Host:"));
        assert!(st.contains("CPU:"));
        let nw = shell.execute("show netwatch").unwrap().unwrap();
        assert!(nw.contains("Netwatch"));
        assert!(shell.execute("update system image").is_err());

        let backup_path = std::env::temp_dir().join("bramble_test_backup.json");
        let bcmd = format!("backup config {} passphrase secretpw", backup_path.display());
        let bout = shell.execute(&bcmd).unwrap().unwrap();
        assert!(bout.contains("encrypted"));

        let rcmd = format!("restore config {} passphrase secretpw", backup_path.display());
        let rout = shell.execute(&rcmd).unwrap().unwrap();
        assert!(rout.contains("Restored configuration"));
        let _ = std::fs::remove_file(&backup_path);

        let commits = shell.execute("show system commit").unwrap().unwrap();
        assert!(commits.contains("Rev"));
        assert!(commits.contains("1"));
    }

    #[test]
    fn commit_confirm_auto_rolls_back_on_expiry() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        shell.execute("configure").unwrap();
        shell.execute("set system host-name tmp-confirm").unwrap();
        let out = shell.execute("commit-confirm 1").unwrap().unwrap();
        assert!(out.contains("Run `confirm` within 1m"));
        assert_eq!(
            shell.store.lock().unwrap().running().system.host_name,
            "tmp-confirm"
        );

        // Simulate timer expiry
        {
            let mut p = shell.confirm_tracker.status().unwrap();
            p.deadline = Instant::now() - Duration::from_secs(1);
            shell.confirm_tracker.set_for_test(Some(p));
        }

        let after = shell.execute("show system host-name").unwrap().unwrap();
        assert!(after.contains("automatically rolled back"));
        assert_eq!(
            shell.store.lock().unwrap().running().system.host_name,
            "bramble"
        );
    }

    #[test]
    fn commit_confirm_can_be_confirmed_from_another_session_in_operational_mode() {
        let store = Arc::new(Mutex::new(ConfigStore::default()));
        let tracker = ConfirmTracker::new();

        // Session A commits with a rollback timer and then disconnects.
        let mut session_a = ShellState::shared_with_confirm(
            Arc::clone(&store),
            None,
            None,
            tracker.clone(),
        );
        session_a.dry_run = true;
        session_a.execute("configure").unwrap();
        session_a.execute("set system host-name edge-new").unwrap();
        let msg = session_a.execute("commit-confirm 5").unwrap().unwrap();
        assert!(msg.contains("Run `confirm` within 5m"));
        assert!(tracker.status().is_some());
        drop(session_a);

        // Read-only session cannot confirm an admin commit-confirm.
        let mut ro_session = ShellState::shared_with_confirm(
            Arc::clone(&store),
            None,
            None,
            tracker.clone(),
        );
        ro_session.dry_run = true;
        ro_session.set_level(UserLevel::ReadOnly);
        assert!(ro_session.execute("confirm").is_err());
        assert!(tracker.status().is_some());

        // Session B reconnects (lands in Operational mode) and runs `confirm` directly.
        let mut session_b = ShellState::shared_with_confirm(
            Arc::clone(&store),
            None,
            None,
            tracker.clone(),
        );
        session_b.dry_run = true;
        let confirmed = session_b.execute("confirm").unwrap().unwrap();
        assert!(confirmed.contains("Commit confirmed"));
        assert!(tracker.status().is_none());
        assert_eq!(store.lock().unwrap().running().system.host_name, "edge-new");
    }

    #[test]
    fn read_only_shell_can_show_but_not_configure() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        shell.set_level(UserLevel::ReadOnly);

        assert!(shell.execute("show version").unwrap().is_some());

        for cmd in [
            "configure",
            "clear log",
            "update system image /tmp/x.tar.gz",
            "reboot",
        ] {
            let err = shell
                .execute(cmd)
                .expect_err("read-only account must not run `{cmd}`");
            assert!(err.contains("permission denied"), "{cmd}: {err}");
        }
        // Still operational mode: the rejected `configure` must not have switched modes.
        assert!(shell.prompt().ends_with("> "));
    }

    #[test]
    fn operator_shell_can_clear_but_not_configure() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        shell.set_level(UserLevel::Operator);

        assert!(shell.execute("clear log").is_ok());
        let err = shell.execute("configure").expect_err("operator must not configure");
        assert!(err.contains("permission denied"));
        assert!(err.contains("admin"));
    }

    #[test]
    fn admin_shell_is_unrestricted() {
        let mut shell = ShellState::new_dry_run(ConfigStore::default());
        assert_eq!(shell.level, UserLevel::Admin);
        shell.execute("configure").unwrap();
        shell.execute("set system host-name gate").unwrap();
        shell.execute("commit").unwrap();
        assert_eq!(
            shell.store.lock().unwrap().running().system.host_name,
            "gate"
        );
    }

    #[test]
    fn api_route_levels_default_to_admin_for_writes() {
        use crate::api::required_api_level;
        assert_eq!(required_api_level("GET", "/api/v1/config"), UserLevel::ReadOnly);
        assert_eq!(required_api_level("GET", "/api/v1/routes"), UserLevel::ReadOnly);
        assert_eq!(
            required_api_level("POST", "/api/v1/config/commit"),
            UserLevel::Admin
        );
        assert_eq!(
            required_api_level("POST", "/api/v1/dhcp/clear"),
            UserLevel::Operator
        );
        // A route nobody classified must not be reachable below admin.
        assert_eq!(
            required_api_level("POST", "/api/v1/some/future/route"),
            UserLevel::Admin
        );
    }
}
