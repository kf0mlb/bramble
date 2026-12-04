//! Embedded `russh` SSH management server for remote Bramble CLI sessions.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use bramble_config::{ConfigStore, UserLevel, complete_path_options, verify_password};
use bramble_services::ServiceManager;
use rand_core::OsRng;
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey, PublicKey};
use russh::server::{Auth, Handler, Msg, Server, Session};
use russh::{Channel, ChannelId, CryptoVec};

use crate::{Mode, ShellState};

/// Load an existing Ed25519 host key from `dir/ssh_host_ed25519_key`, or generate one.
pub fn load_or_generate_host_key(dir: &Path) -> Result<PrivateKey, String> {
    let key_path = dir.join("ssh_host_ed25519_key");
    if key_path.exists() {
        return PrivateKey::read_openssh_file(&key_path)
            .map_err(|e| format!("failed to read SSH host key {}: {e}", key_path.display()));
    }

    let key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
        .map_err(|e| format!("failed to generate Ed25519 host key: {e}"))?;

    if !dir.as_os_str().is_empty() {
        let _ = std::fs::create_dir_all(dir);
    }
    let _ = key.write_openssh_file(&key_path, LineEnding::LF);
    Ok(key)
}

#[derive(Clone)]
struct BrambleSshServer {
    store: Arc<Mutex<ConfigStore>>,
    config_path: Option<PathBuf>,
    services: Option<Arc<ServiceManager>>,
}

impl Server for BrambleSshServer {
    type Handler = BrambleSshHandler;

    fn new_client(&mut self, _peer_addr: Option<SocketAddr>) -> Self::Handler {
        BrambleSshHandler {
            store: Arc::clone(&self.store),
            config_path: self.config_path.clone(),
            services: self.services.clone(),
            channels: HashMap::new(),
            line_buffers: HashMap::new(),
            shells: HashMap::new(),
            histories: HashMap::new(),
            history_idx: HashMap::new(),
            esc_state: HashMap::new(),
            cursor_pos: HashMap::new(),
            monitor_tasks: HashMap::new(),
            auth_user: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
enum EscState {
    #[default]
    Normal,
    Esc,
    Ss3,
    Csi(Vec<u8>),
}

fn word_left_pos(buf: &str, cur: usize) -> usize {
    let bytes = buf.as_bytes();
    let mut i = cur.min(bytes.len());
    while i > 0 && bytes[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    while i > 0 && !bytes[i - 1].is_ascii_whitespace() {
        i -= 1;
    }
    i
}

fn word_right_pos(buf: &str, cur: usize) -> usize {
    let bytes = buf.as_bytes();
    let len = bytes.len();
    let mut i = cur.min(len);
    while i < len && !bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    while i < len && bytes[i].is_ascii_whitespace() {
        i += 1;
    }
    i
}

struct BrambleSshHandler {
    store: Arc<Mutex<ConfigStore>>,
    config_path: Option<PathBuf>,
    services: Option<Arc<ServiceManager>>,
    channels: HashMap<ChannelId, Channel<Msg>>,
    line_buffers: HashMap<ChannelId, String>,
    shells: HashMap<ChannelId, Arc<Mutex<ShellState>>>,
    histories: HashMap<ChannelId, Vec<String>>,
    history_idx: HashMap<ChannelId, Option<usize>>,
    esc_state: HashMap<ChannelId, EscState>,
    cursor_pos: HashMap<ChannelId, usize>,
    monitor_tasks: HashMap<ChannelId, tokio::task::JoinHandle<()>>,
    /// Account name russh accepted, recorded so every shell opened on this connection can be
    /// given that account's privilege level.
    auth_user: Option<String>,
}

fn send_crlf(session: &mut Session, channel: ChannelId, text: &str) {
    let normalized = text.replace('\n', "\r\n");
    let _ = session.data(channel, CryptoVec::from(normalized));
}

fn ssh_complete(shell: &ShellState, buf: &str) -> (Option<String>, Vec<String>) {
    let ends_with_space = buf.ends_with(char::is_whitespace);
    let mut parts: Vec<String> = buf.split_whitespace().map(str::to_owned).collect();
    let current = if ends_with_space {
        String::new()
    } else {
        parts.pop().unwrap_or_default()
    };

    let (eff_mode, eff_parts): (Mode, &[String]) =
        if shell.mode == Mode::Configuration && parts.first().map(String::as_str) == Some("do") {
            (Mode::Operational, &parts[1..])
        } else {
            (shell.mode, &parts[..])
        };

    let options: Vec<String> = match (eff_mode, eff_parts.first().map(String::as_str)) {
        (Mode::Operational, None) => [
            "configure",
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
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        (Mode::Operational, Some("speedtest")) if eff_parts.len() == 1 => {
            vec!["wan".into(), "server".into(), "client".into()]
        }
        (Mode::Operational, Some("generate")) if eff_parts.len() == 1 => {
            vec!["wireguard".into()]
        }
        (Mode::Operational, Some("generate"))
            if eff_parts.len() == 2 && eff_parts[1] == "wireguard" =>
        {
            vec!["keypair".into()]
        }
        (Mode::Operational, Some("monitor")) if eff_parts.len() == 1 => {
            vec!["system".into(), "traffic".into()]
        }
        (Mode::Operational, Some("update")) if eff_parts.len() == 1 => vec!["system".into()],
        (Mode::Operational, Some("backup" | "restore")) if eff_parts.len() == 1 => {
            vec!["config".into()]
        }
        (Mode::Operational, Some("backup" | "restore"))
            if eff_parts.len() >= 3 && eff_parts[1] == "config" =>
        {
            vec![
                "passphrase".into(),
                "username".into(),
                "password".into(),
                "token".into(),
            ]
        }
        (Mode::Operational, Some("update"))
            if eff_parts.len() == 2 && eff_parts[1] == "system" =>
        {
            vec!["image".into()]
        }
        (Mode::Operational, Some("show" | "sh")) if eff_parts.len() == 1 => [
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
            "mdns",
            "ssdp",
            "bgp",
            "ospf",
            "rip",
            "ecmp",
            "bandwidth",
            "wan-failover",
            "vrrp",
            "dns",
            "system",
            "interfaces",
            "routes",
            "firewall",
            "conntrack",
            "dhcp",
            "ip",
            "configuration",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        (Mode::Operational, Some("show" | "sh")) if eff_parts.len() == 2 => {
            match eff_parts[1].as_str() {
                "system" => vec!["status".into(), "image".into(), "commit".into()],
                "firewall" | "fw" => vec!["statistics".into(), "edl".into(), "geoip".into()],
                "dns" => vec!["blocklist".into()],
                "dhcp" => vec!["leases".into()],
                "bandwidth" => vec!["interfaces".into(), "hosts".into()],
                "ip" => vec!["address".into(), "route".into()],
                "vpn" => vec!["ipsec".into()],
                "configuration" | "config" | "conf" => vec!["commands".into(), "json".into()],
                _ => Vec::new(),
            }
        }
        (Mode::Operational, Some("clear")) if eff_parts.len() == 1 => {
            vec!["dhcp".into(), "firewall".into(), "log".into()]
        }
        (Mode::Operational, Some("clear"))
            if eff_parts.len() == 2 && eff_parts[1] == "dhcp" =>
        {
            vec!["leases".into()]
        }
        (Mode::Operational, Some("clear"))
            if eff_parts.len() == 2 && (eff_parts[1] == "firewall" || eff_parts[1] == "fw") =>
        {
            vec!["statistics".into()]
        }
        (Mode::Operational, Some("show" | "sh"))
            if eff_parts.len() == 3 && eff_parts[1] == "vpn" && eff_parts[2] == "ipsec" =>
        {
            vec!["sa".into(), "status".into()]
        }
        (Mode::Configuration, None) => [
            "set",
            "delete",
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
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
        (Mode::Configuration, Some("set" | "delete" | "del" | "edit" | "show" | "sh")) => {
            let mut prefix = shell.edit_path.clone();
            prefix.extend_from_slice(&parts[1..]);
            let guard = shell.store.lock().expect("config store lock");
            let opts = complete_path_options(guard.candidate(), &prefix);
            if current.is_empty()
                && opts.len() == 1
                && opts[0].name.starts_with('<')
                && opts[0].name.ends_with('>')
            {
                return (
                    None,
                    vec![format!("{}  -- {}", opts[0].name, opts[0].description)],
                );
            }
            opts.into_iter()
                .filter(|o| !(o.name.starts_with('<') && o.name.ends_with('>')))
                .map(|o| o.name)
                .collect()
        }
        _ => Vec::new(),
    };

    let matches: Vec<String> = options
        .into_iter()
        .filter(|o| o.starts_with(&current))
        .collect();
    if matches.len() == 1 {
        let suffix = matches[0][current.len()..].to_owned();
        (Some(format!("{suffix} ")), matches)
    } else {
        (None, matches)
    }
}

#[async_trait::async_trait]
impl Handler for BrambleSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        let ok = {
            let guard = self.store.lock().expect("config store lock");
            guard
                .running()
                .system
                .login
                .user
                .get(user)
                .and_then(|u| u.encrypted_password.as_deref())
                .is_some_and(|hash| verify_password(hash, password))
        };
        if ok {
            self.auth_user = Some(user.to_owned());
            if let Some(svc) = &self.services {
                svc.logger()
                    .info("ssh", format!("accepted password for user `{user}`"));
            }
            Ok(Auth::Accept)
        } else {
            if let Some(svc) = &self.services {
                svc.logger()
                    .warn("ssh", format!("rejected password for user `{user}`"));
            }
            Ok(Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &PublicKey,
    ) -> Result<Auth, Self::Error> {
        let ok = {
            let guard = self.store.lock().expect("config store lock");
            guard
                .running()
                .system
                .login
                .user
                .get(user)
                .is_some_and(|u| matches_authorized_key(&u.ssh_keys, public_key))
        };
        if ok {
            self.auth_user = Some(user.to_owned());
            if let Some(svc) = &self.services {
                svc.logger()
                    .info("ssh", format!("accepted publickey for user `{user}`"));
            }
            Ok(Auth::Accept)
        } else {
            if let Some(svc) = &self.services {
                svc.logger()
                    .warn("ssh", format!("rejected publickey for user `{user}`"));
            }
            Ok(Auth::Reject {
                proceed_with_methods: None,
            })
        }
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let id = channel.id();
        self.channels.insert(id, channel);
        self.line_buffers.insert(id, String::new());
        self.histories.insert(id, Vec::new());
        self.history_idx.insert(id, None);
        self.esc_state.insert(id, EscState::Normal);
        let mut shell = ShellState::shared(
            Arc::clone(&self.store),
            self.config_path.clone(),
            self.services.clone(),
        );
        // An SSH session always went through authentication, so an account that is somehow not in
        // the configuration gets the lowest level rather than the default.
        shell.set_level(match &self.auth_user {
            Some(user) => ShellState::level_for_user(&self.store, user),
            None => UserLevel::ReadOnly,
        });
        self.shells.insert(id, Arc::new(Mutex::new(shell)));
        Ok(true)
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        Ok(())
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let (motd, post_login) = {
            let guard = self.store.lock().expect("config store lock");
            let b = &guard.running().system.login.banner;
            (b.motd.clone(), b.post_login.clone())
        };
        let prompt = self
            .shells
            .get(&channel)
            .map(|s| s.lock().expect("shell lock").prompt())
            .unwrap_or_else(|| "bramble> ".into());
        let mut greeting = String::from("Bramble OS\n");
        if let Some(m) = motd {
            greeting.push_str(&m);
            greeting.push('\n');
        }
        if let Some(p) = post_login {
            greeting.push_str(&p);
            greeting.push('\n');
        }
        greeting.push_str(&crate::colorize_prompt(&prompt));
        send_crlf(session, channel, &greeting);
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let _ = session.channel_success(channel);
        let cmd = String::from_utf8_lossy(data).trim().to_owned();
        if let Some(shell) = self.shells.get(&channel).cloned() {
            let res = tokio::task::spawn_blocking(move || {
                shell.lock().expect("shell lock").execute(&cmd)
            })
            .await;
            match res {
                Ok(Ok(Some(out))) => send_crlf(session, channel, &out),
                Ok(Ok(None)) => {}
                Ok(Err(err)) => send_crlf(session, channel, &format!("error: {err}\n")),
                Err(err) => send_crlf(session, channel, &format!("internal error: {err}\n")),
            }
        }
        let _ = session.exit_status_request(channel, 0);
        let _ = session.eof(channel);
        let _ = session.close(channel);
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        for &byte in data {
            if self.monitor_tasks.contains_key(&channel) {
                if matches!(byte, b'q' | b'Q' | 0x03) {
                    if let Some(handle) = self.monitor_tasks.remove(&channel) {
                        handle.abort();
                    }
                    let p = self
                        .shells
                        .get(&channel)
                        .map(|s| s.lock().expect("shell lock").prompt())
                        .unwrap_or_else(|| "bramble> ".into());
                    send_crlf(session, channel, &format!("\x1b[?25h\n{p}"));
                }
                continue;
            }
            // Handle ANSI escape sequences (arrows, Home/End, Ctrl+Left/Right, Alt+b/f, Delete)
            let esc = self.esc_state.get(&channel).cloned().unwrap_or_default();
            match esc {
                EscState::Esc => {
                    match byte {
                        b'[' => {
                            self.esc_state.insert(channel, EscState::Csi(Vec::new()));
                        }
                        b'O' => {
                            self.esc_state.insert(channel, EscState::Ss3);
                        }
                        b'b' => {
                            self.esc_state.insert(channel, EscState::Normal);
                            let cur = self.cursor_pos.get(&channel).copied().unwrap_or(0);
                            let next = self
                                .line_buffers
                                .get(&channel)
                                .map(|b| word_left_pos(b, cur))
                                .unwrap_or(0);
                            if next < cur {
                                self.cursor_pos.insert(channel, next);
                                let _ = session.data(
                                    channel,
                                    CryptoVec::from(format!("\x1b[{}D", cur - next)),
                                );
                            }
                        }
                        b'f' => {
                            self.esc_state.insert(channel, EscState::Normal);
                            let len = self.line_buffers.get(&channel).map(String::len).unwrap_or(0);
                            let cur = self.cursor_pos.get(&channel).copied().unwrap_or(len);
                            let next = self
                                .line_buffers
                                .get(&channel)
                                .map(|b| word_right_pos(b, cur))
                                .unwrap_or(len);
                            if next > cur {
                                self.cursor_pos.insert(channel, next);
                                let _ = session.data(
                                    channel,
                                    CryptoVec::from(format!("\x1b[{}C", next - cur)),
                                );
                            }
                        }
                        _ => {
                            self.esc_state.insert(channel, EscState::Normal);
                        }
                    }
                    continue;
                }
                EscState::Ss3 => {
                    self.esc_state.insert(channel, EscState::Normal);
                    if byte == b'H' {
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(0);
                        if cur > 0 {
                            self.cursor_pos.insert(channel, 0);
                            let _ = session.data(channel, CryptoVec::from(format!("\x1b[{cur}D")));
                        }
                    } else if byte == b'F' {
                        let len = self.line_buffers.get(&channel).map(String::len).unwrap_or(0);
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(len);
                        if cur < len {
                            self.cursor_pos.insert(channel, len);
                            let _ = session.data(
                                channel,
                                CryptoVec::from(format!("\x1b[{}C", len - cur)),
                            );
                        }
                    }
                    continue;
                }
                EscState::Csi(mut params) => {
                    if (0x30..=0x3f).contains(&byte) {
                        if params.len() < 16 {
                            params.push(byte);
                        }
                        self.esc_state.insert(channel, EscState::Csi(params));
                        continue;
                    }
                    self.esc_state.insert(channel, EscState::Normal);
                    let is_ctrl = params.ends_with(b";5") || params == b"5";
                    if byte == b'A' || byte == b'B' {
                        let hist = self.histories.get(&channel).cloned().unwrap_or_default();
                        if !hist.is_empty() {
                            let cur_idx = self.history_idx.get(&channel).copied().flatten();
                            let next_idx = match (byte, cur_idx) {
                                (b'A', None) => Some(hist.len() - 1),
                                (b'A', Some(i)) => Some(i.saturating_sub(1)),
                                (b'B', Some(i)) if i + 1 < hist.len() => Some(i + 1),
                                _ => None,
                            };
                            self.history_idx.insert(channel, next_idx);
                            let new_line = next_idx.map(|i| hist[i].clone()).unwrap_or_default();
                            let old_len = self
                                .line_buffers
                                .get(&channel)
                                .map(String::len)
                                .unwrap_or(0);
                            let old_cur = self.cursor_pos.get(&channel).copied().unwrap_or(old_len);
                            if let Some(buf) = self.line_buffers.get_mut(&channel) {
                                *buf = new_line.clone();
                            }
                            self.cursor_pos.insert(channel, new_line.len());
                            let clear = format!(
                                "{}\x1b[K{}",
                                "\x1b[D".repeat(old_cur),
                                new_line
                            );
                            let _ = session.data(channel, CryptoVec::from(clear));
                        }
                    } else if byte == b'D' {
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(0);
                        let next = if is_ctrl {
                            self.line_buffers
                                .get(&channel)
                                .map(|b| word_left_pos(b, cur))
                                .unwrap_or(0)
                        } else {
                            cur.saturating_sub(1)
                        };
                        if next < cur {
                            self.cursor_pos.insert(channel, next);
                            let _ = session.data(
                                channel,
                                CryptoVec::from(format!("\x1b[{}D", cur - next)),
                            );
                        }
                    } else if byte == b'C' {
                        let len = self.line_buffers.get(&channel).map(String::len).unwrap_or(0);
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(len);
                        let next = if is_ctrl {
                            self.line_buffers
                                .get(&channel)
                                .map(|b| word_right_pos(b, cur))
                                .unwrap_or(len)
                        } else {
                            (cur + 1).min(len)
                        };
                        if next > cur {
                            self.cursor_pos.insert(channel, next);
                            let _ = session.data(
                                channel,
                                CryptoVec::from(format!("\x1b[{}C", next - cur)),
                            );
                        }
                    } else if byte == b'H'
                        || (byte == b'~' && (params == b"1" || params == b"7"))
                    {
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(0);
                        if cur > 0 {
                            self.cursor_pos.insert(channel, 0);
                            let _ =
                                session.data(channel, CryptoVec::from(format!("\x1b[{cur}D")));
                        }
                    } else if byte == b'F'
                        || (byte == b'~' && (params == b"4" || params == b"8"))
                    {
                        let len = self.line_buffers.get(&channel).map(String::len).unwrap_or(0);
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(len);
                        if cur < len {
                            self.cursor_pos.insert(channel, len);
                            let _ = session.data(
                                channel,
                                CryptoVec::from(format!("\x1b[{}C", len - cur)),
                            );
                        }
                    } else if byte == b'~' && params == b"3" {
                        // Forward Delete key
                        let len = self.line_buffers.get(&channel).map(String::len).unwrap_or(0);
                        let cur = self.cursor_pos.get(&channel).copied().unwrap_or(len);
                        if cur < len
                            && let Some(buf) = self.line_buffers.get_mut(&channel)
                        {
                            buf.remove(cur);
                            let tail = &buf[cur..];
                            let redraw = if tail.is_empty() {
                                "\x1b[K".to_string()
                            } else {
                                format!("{tail}\x1b[K\x1b[{}D", tail.len())
                            };
                            let _ = session.data(channel, CryptoVec::from(redraw));
                        }
                    }
                    continue;
                }
                EscState::Normal => {}
            }

            match byte {
                0x1b => {
                    self.esc_state.insert(channel, EscState::Esc);
                }
                0x01 => {
                    // Ctrl+A -> Home
                    let cur = self.cursor_pos.get(&channel).copied().unwrap_or(0);
                    if cur > 0 {
                        self.cursor_pos.insert(channel, 0);
                        let _ = session.data(channel, CryptoVec::from(format!("\x1b[{cur}D")));
                    }
                }
                0x05 => {
                    // Ctrl+E -> End
                    let len = self.line_buffers.get(&channel).map(String::len).unwrap_or(0);
                    let cur = self.cursor_pos.get(&channel).copied().unwrap_or(len);
                    if cur < len {
                        self.cursor_pos.insert(channel, len);
                        let _ = session.data(
                            channel,
                            CryptoVec::from(format!("\x1b[{}C", len - cur)),
                        );
                    }
                }
                b'\r' | b'\n' => {
                    send_crlf(session, channel, "\n");
                    let line = self
                        .line_buffers
                        .get_mut(&channel)
                        .map(std::mem::take)
                        .unwrap_or_default();
                    self.cursor_pos.insert(channel, 0);
                    let trimmed = line.trim().to_owned();
                    if !trimmed.is_empty()
                        && let Some(hist) = self.histories.get_mut(&channel)
                        && hist.last() != Some(&trimmed)
                    {
                        hist.push(trimmed.clone());
                    }
                    self.history_idx.insert(channel, None);
                    let Some(shell) = self.shells.get(&channel).cloned() else {
                        continue;
                    };
                    let is_monitor_system = {
                        let guard = shell.lock().expect("shell lock");
                        guard.mode == Mode::Operational && trimmed == "monitor system"
                    };
                    if is_monitor_system {
                        let hostname = self
                            .store
                            .lock()
                            .expect("config store lock")
                            .running()
                            .system
                            .host_name
                            .clone();
                        let ssh_handle = session.handle();
                        let task = tokio::spawn(async move {
                            let _ = ssh_handle
                                .data(channel, CryptoVec::from("\x1b[?25l"))
                                .await;
                            let mut prev = crate::sysmon::collect_snapshot();
                            let initial = crate::sysmon::render_status_report(
                                &hostname, &prev, &prev, 1.0, true,
                            )
                            .replace('\n', "\r\n");
                            let _ = ssh_handle.data(channel, CryptoVec::from(initial)).await;
                            let mut interval =
                                tokio::time::interval(std::time::Duration::from_secs(1));
                            interval.tick().await;
                            loop {
                                interval.tick().await;
                                let cur = crate::sysmon::collect_snapshot();
                                let frame = crate::sysmon::render_status_report(
                                    &hostname, &prev, &cur, 1.0, true,
                                )
                                .replace('\n', "\r\n");
                                if ssh_handle.data(channel, CryptoVec::from(frame)).await.is_err() {
                                    break;
                                }
                                prev = cur;
                            }
                        });
                        self.monitor_tasks.insert(channel, task);
                        continue;
                    }
                    let is_monitor_traffic = {
                        let guard = shell.lock().expect("shell lock");
                        guard.mode == Mode::Operational
                            && (trimmed == "monitor traffic"
                                || trimmed.starts_with("monitor traffic "))
                    };
                    if is_monitor_traffic {
                        let tokens: Vec<String> =
                            trimmed.split_whitespace().map(str::to_owned).collect();
                        if tokens.len() < 3 {
                            let p = shell.lock().expect("shell lock").prompt();
                            send_crlf(
                                session,
                                channel,
                                &format!(
                                    "error: usage: monitor traffic <interface> [tcp|udp|icmp|arp|port <n>|host <ip>]\n{p}"
                                ),
                            );
                            continue;
                        }
                        let iface = tokens[2].clone();
                        let filter = match crate::traffic::TrafficFilter::parse(&tokens[3..]) {
                            Ok(f) => f,
                            Err(err) => {
                                let p = shell.lock().expect("shell lock").prompt();
                                send_crlf(session, channel, &format!("error: {err}\n{p}"));
                                continue;
                            }
                        };
                        #[cfg(not(target_os = "linux"))]
                        {
                            let _ = (iface, filter);
                            let p = shell.lock().expect("shell lock").prompt();
                            send_crlf(
                                session,
                                channel,
                                &format!("error: live `monitor traffic` capture requires Linux\n{p}"),
                            );
                            continue;
                        }
                        #[cfg(target_os = "linux")]
                        {
                            let cap = match crate::traffic::RawPacketCapture::open(&iface) {
                                Ok(c) => c,
                                Err(err) => {
                                    let p = shell.lock().expect("shell lock").prompt();
                                    send_crlf(session, channel, &format!("error: {err}\n{p}"));
                                    continue;
                                }
                            };
                            let ssh_handle = session.handle();
                            let (tx, mut rx) = tokio::sync::mpsc::channel::<String>(64);
                            std::thread::spawn(move || {
                                let mut buf = [0u8; 2048];
                                loop {
                                    if tx.is_closed() {
                                        break;
                                    }
                                    if let Some(len) = cap.next_packet(&mut buf)
                                        && let Some(pkt) =
                                            crate::traffic::decode_ethernet_frame(&buf[..len])
                                        && filter.matches(&pkt)
                                    {
                                        let line = crate::traffic::format_packet_line(&pkt);
                                        if tx.blocking_send(line).is_err() {
                                            break;
                                        }
                                    }
                                }
                            });
                            let task = tokio::spawn(async move {
                                let _ = ssh_handle
                                    .data(
                                        channel,
                                        CryptoVec::from(format!(
                                            "Capturing on {iface} (press `q` or Ctrl-C to stop)...\r\n"
                                        )),
                                    )
                                    .await;
                                while let Some(line) = rx.recv().await {
                                    let out = format!("{line}\r\n");
                                    if ssh_handle.data(channel, CryptoVec::from(out)).await.is_err()
                                    {
                                        break;
                                    }
                                }
                            });
                            self.monitor_tasks.insert(channel, task);
                            continue;
                        }
                    }
                    let is_speedtest = {
                        let guard = shell.lock().expect("shell lock");
                        guard.mode == Mode::Operational
                            && (trimmed == "speedtest" || trimmed.starts_with("speedtest "))
                    };
                    if is_speedtest {
                        let tokens: Vec<String> =
                            trimmed.split_whitespace().map(str::to_owned).collect();
                        let ssh_handle = session.handle();
                        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<String>();
                        let prompt = shell.lock().expect("shell lock").prompt();
                        tokio::task::spawn_blocking(move || {
                            let res = crate::speedtest::run_speedtest_with_progress(
                                &tokens[1..],
                                |line| {
                                    let _ = tx.send(format!("{line}\r\n"));
                                },
                            );
                            match res {
                                Ok(final_out) => {
                                    if !final_out.is_empty() {
                                        let _ = tx.send(final_out.replace('\n', "\r\n"));
                                    }
                                }
                                Err(err) => {
                                    let _ = tx.send(format!("error: {err}\r\n"));
                                }
                            }
                            let _ = tx.send(prompt);
                        });
                        tokio::spawn(async move {
                            while let Some(msg) = rx.recv().await {
                                if ssh_handle.data(channel, CryptoVec::from(msg)).await.is_err() {
                                    break;
                                }
                            }
                        });
                        continue;
                    }
                    let res = tokio::task::spawn_blocking(move || {
                        let mut guard = shell.lock().expect("shell lock");
                        let exec_res = guard.execute(&trimmed);
                        let next_prompt = guard.prompt();
                        (exec_res, next_prompt)
                    })
                    .await;

                    match res {
                        Ok((Ok(Some(out)), p)) => {
                            if !out.is_empty() {
                                let colored = crate::colorize_output(&out);
                                send_crlf(session, channel, &colored);
                                if !colored.ends_with('\n') {
                                    send_crlf(session, channel, "\n");
                                }
                            }
                            send_crlf(session, channel, &crate::colorize_prompt(&p));
                        }
                        Ok((Ok(None), _)) => {
                            let _ = session.eof(channel);
                            let _ = session.close(channel);
                            return Ok(());
                        }
                        Ok((Err(err), p)) => {
                            let msg = if crate::color_enabled() {
                                format!("\x1b[1;31merror:\x1b[0m {err}\n")
                            } else {
                                format!("error: {err}\n")
                            };
                            send_crlf(session, channel, &msg);
                            send_crlf(session, channel, &crate::colorize_prompt(&p));
                        }
                        Err(err) => {
                            send_crlf(session, channel, &format!("internal error: {err}\n"));
                        }
                    }
                }
                b'\t' => {
                    let Some(shell) = self.shells.get(&channel).cloned() else {
                        continue;
                    };
                    let buf_copy = self
                        .line_buffers
                        .get(&channel)
                        .cloned()
                        .unwrap_or_default();
                    let (insert, matches, prompt) = {
                        let guard = shell.lock().expect("shell lock");
                        let (ins, m) = ssh_complete(&guard, &buf_copy);
                        (ins, m, guard.prompt())
                    };
                    if let Some(suffix) = insert {
                        if let Some(buf) = self.line_buffers.get_mut(&channel) {
                            buf.push_str(&suffix);
                            self.cursor_pos.insert(channel, buf.len());
                        }
                        let _ = session.data(channel, CryptoVec::from(suffix));
                    } else if !matches.is_empty() {
                        send_crlf(session, channel, "\n");
                        for m in &matches {
                            send_crlf(session, channel, &format!("  {m}\n"));
                        }
                        send_crlf(session, channel, &format!("{prompt}{buf_copy}"));
                        self.cursor_pos.insert(channel, buf_copy.len());
                    }
                }
                0x7f | 0x08 => {
                    let cur = self
                        .cursor_pos
                        .get(&channel)
                        .copied()
                        .unwrap_or_else(|| {
                            self.line_buffers.get(&channel).map(String::len).unwrap_or(0)
                        });
                    if cur > 0
                        && let Some(buf) = self.line_buffers.get_mut(&channel)
                        && cur <= buf.len()
                    {
                        buf.remove(cur - 1);
                        let new_cur = cur - 1;
                        self.cursor_pos.insert(channel, new_cur);
                        let tail = &buf[new_cur..];
                        let move_back = if tail.is_empty() {
                            String::new()
                        } else {
                            format!("\x1b[{}D", tail.len())
                        };
                        let seq = format!("\x08\x1b[K{tail}{move_back}");
                        let _ = session.data(channel, CryptoVec::from(seq));
                    }
                }
                0x03 => {
                    if let Some(buf) = self.line_buffers.get_mut(&channel) {
                        buf.clear();
                    }
                    self.cursor_pos.insert(channel, 0);
                    let p = self
                        .shells
                        .get(&channel)
                        .map(|s| s.lock().expect("shell lock").prompt())
                        .unwrap_or_else(|| "bramble> ".into());
                    send_crlf(session, channel, &format!("^C\n{p}"));
                }
                0x04 => {
                    if self
                        .line_buffers
                        .get(&channel)
                        .is_some_and(String::is_empty)
                    {
                        let _ = session.eof(channel);
                        let _ = session.close(channel);
                        return Ok(());
                    }
                }
                b if (0x20..=0x7e).contains(&b) => {
                    let cur = self
                        .cursor_pos
                        .get(&channel)
                        .copied()
                        .unwrap_or_else(|| {
                            self.line_buffers.get(&channel).map(String::len).unwrap_or(0)
                        });
                    if let Some(buf) = self.line_buffers.get_mut(&channel) {
                        let idx = cur.min(buf.len());
                        buf.insert(idx, b as char);
                        self.cursor_pos.insert(channel, idx + 1);
                        let tail = &buf[idx + 1..];
                        if tail.is_empty() {
                            let _ = session.data(channel, CryptoVec::from(&[b][..]));
                        } else {
                            let seq = format!(
                                "{}{}\x1b[{}D",
                                b as char,
                                tail,
                                tail.len()
                            );
                            let _ = session.data(channel, CryptoVec::from(seq));
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

/// Start the embedded SSH server on `0.0.0.0:<port>`.
pub async fn run_ssh_server(
    port: u16,
    host_key_dir: PathBuf,
    store: Arc<Mutex<ConfigStore>>,
    config_path: Option<PathBuf>,
    services: Option<Arc<ServiceManager>>,
) -> Result<(), String> {
    let key = load_or_generate_host_key(&host_key_dir)?;
    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port))
        .await
        .map_err(|e| format!("ssh bind error: {e}"))?;

    let mut server = BrambleSshServer {
        store: Arc::clone(&store),
        config_path,
        services,
    };
    let mut cached_banner: (Option<String>, Option<&'static str>) = (None, None);

    loop {
        let (stream, peer) = listener
            .accept()
            .await
            .map_err(|e| format!("ssh accept error: {e}"))?;
        let pre_login = {
            let guard = store.lock().expect("config store lock");
            guard
                .running()
                .system
                .login
                .banner
                .pre_login
                .clone()
                .map(|mut b| {
                    if !b.ends_with('\n') {
                        b.push('\n');
                    }
                    b
                })
        };
        if cached_banner.0 != pre_login {
            cached_banner = (
                pre_login.clone(),
                pre_login.map(|s| Box::leak(s.into_boxed_str()) as &'static str),
            );
        }
        let mut cfg = russh::server::Config::default();
        cfg.keys.push(key.clone());
        cfg.inactivity_timeout = Some(std::time::Duration::from_secs(3600));
        cfg.auth_banner = cached_banner.1;

        let handler = server.new_client(Some(peer));
        tokio::spawn(async move {
            if let Ok(session) = russh::server::run_stream(Arc::new(cfg), stream, handler).await {
                let _ = session.await;
            }
        });
    }
}

fn matches_authorized_key(ssh_keys: &[String], presented: &PublicKey) -> bool {
    ssh_keys.iter().any(|k| {
        PublicKey::from_openssh(k.trim())
            .map(|parsed| parsed.key_data() == presented.key_data())
            .unwrap_or(false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn public_key_matches_authorized_openssh_entry() {
        let priv_key = PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap();
        let pub_key = priv_key.public_key().clone();
        let openssh = format!("{} user@laptop", pub_key.to_openssh().unwrap().trim());

        assert!(matches_authorized_key(&[openssh], &pub_key));

        let other = PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
            .unwrap()
            .public_key()
            .clone();
        assert!(!matches_authorized_key(
            &[pub_key.to_openssh().unwrap()],
            &other
        ));
    }

    #[test]
    fn word_jump_positions_navigate_by_words() {
        let line = "set interfaces ethernet eth1";
        assert_eq!(word_left_pos(line, line.len()), 24);
        assert_eq!(word_left_pos(line, 24), 15);
        assert_eq!(word_left_pos(line, 15), 4);
        assert_eq!(word_left_pos(line, 4), 0);
        assert_eq!(word_left_pos(line, 0), 0);

        assert_eq!(word_right_pos(line, 0), 4);
        assert_eq!(word_right_pos(line, 4), 15);
        assert_eq!(word_right_pos(line, 15), 24);
        assert_eq!(word_right_pos(line, 24), line.len());
        assert_eq!(word_right_pos(line, line.len()), line.len());
    }
}
