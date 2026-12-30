//! In-memory ring-buffer logger and RFC 5424 UDP syslog forwarder.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bramble_config::{SyslogHostConfig, SyslogLevel};
use chrono::{DateTime, Utc};
use tokio::net::UdpSocket;
use tokio::sync::broadcast;

const DEFAULT_RING_CAPACITY: usize = 500;
const LOCAL0_FACILITY: u8 = 16;

/// Single structured log entry stored in the ring buffer and forwarded via syslog.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    pub timestamp_unix: u64,
    pub level: SyslogLevel,
    pub facility: u8,
    pub app_name: String,
    pub message: String,
}

/// Thread-safe in-memory ring buffer with live broadcast for remote syslog forwarding.
#[derive(Debug, Clone)]
pub struct LogRingBuffer {
    inner: Arc<Mutex<VecDeque<LogEntry>>>,
    capacity: usize,
    tx: broadcast::Sender<LogEntry>,
}

impl Default for LogRingBuffer {
    fn default() -> Self {
        Self::new(DEFAULT_RING_CAPACITY)
    }
}

impl LogRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let (tx, _) = broadcast::channel(256);
        Self {
            inner: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            capacity: capacity.max(1),
            tx,
        }
    }

    pub fn log(&self, level: SyslogLevel, app_name: &str, message: impl Into<String>) {
        let timestamp_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let entry = LogEntry {
            timestamp_unix,
            level,
            facility: LOCAL0_FACILITY,
            app_name: app_name.to_owned(),
            message: message.into(),
        };
        {
            let mut guard = self.inner.lock().expect("log ring buffer lock");
            if guard.len() >= self.capacity {
                guard.pop_front();
            }
            guard.push_back(entry.clone());
        }
        let _ = self.tx.send(entry);
    }

    pub fn info(&self, app: &str, msg: impl Into<String>) {
        self.log(SyslogLevel::Info, app, msg);
    }

    pub fn notice(&self, app: &str, msg: impl Into<String>) {
        self.log(SyslogLevel::Notice, app, msg);
    }

    pub fn warn(&self, app: &str, msg: impl Into<String>) {
        self.log(SyslogLevel::Warning, app, msg);
    }

    pub fn error(&self, app: &str, msg: impl Into<String>) {
        self.log(SyslogLevel::Error, app, msg);
    }

    pub fn clear(&self) -> usize {
        let mut guard = self.inner.lock().expect("log ring buffer lock");
        let n = guard.len();
        guard.clear();
        n
    }

    pub fn recent(&self, limit: Option<usize>) -> Vec<LogEntry> {
        let guard = self.inner.lock().expect("log ring buffer lock");
        let len = guard.len();
        let skip = limit.map(|n| len.saturating_sub(n)).unwrap_or(0);
        guard.iter().skip(skip).cloned().collect()
    }

    pub fn subscribe(&self) -> broadcast::Receiver<LogEntry> {
        self.tx.subscribe()
    }
}

/// RFC 5424 §6.1 / RFC 5426 §3.2 recommended max UDP syslog datagram payload.
const MAX_UDP_SYSLOG_BYTES: usize = 2048;

/// Sanitize an RFC 5424 header token (`HOSTNAME` max 255, `APP-NAME` max 48):
/// keep only PRINTUSASCII (`0x21..=0x7e`, no spaces or control characters), or `"-"` if empty.
fn sanitize_rfc5424_token(s: &str, max_len: usize) -> String {
    let cleaned: String = s
        .chars()
        .filter(|&c| c.is_ascii() && (0x21..=0x7e).contains(&(c as u8)))
        .take(max_len)
        .collect();
    if cleaned.is_empty() {
        "-".to_owned()
    } else {
        cleaned
    }
}

/// Truncate `s` to at most `max_bytes` on a valid UTF-8 character boundary.
fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Format a [`LogEntry`] as an RFC 5424 syslog datagram string.
pub fn format_rfc5424(entry: &LogEntry, hostname: &str) -> String {
    // RFC 5424 §6.2.1: PRI = facility (0..=23) * 8 + severity (0..=7).
    let pri = u16::from(entry.facility.min(23)) * 8 + (entry.level as u16).min(7);
    let ts = DateTime::<Utc>::from_timestamp(entry.timestamp_unix as i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "-".to_owned());
    let host = sanitize_rfc5424_token(hostname, 255);
    let app = sanitize_rfc5424_token(&entry.app_name, 48);
    let msg: String = entry
        .message
        .chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect();
    let full = format!("<{pri}>1 {ts} {host} {app} - - - {msg}");
    truncate_utf8(&full, MAX_UDP_SYSLOG_BYTES).to_owned()
}

async fn send_rfc5424_to_hosts(
    sock4: &Option<UdpSocket>,
    sock6: &Option<UdpSocket>,
    hosts: &[(String, SyslogHostConfig)],
    entry: &LogEntry,
    hostname: &str,
) {
    let payload = format_rfc5424(entry, hostname);
    for (target, cfg) in hosts {
        if entry.level <= cfg.level
            && let Ok(mut addrs) = tokio::net::lookup_host((target.as_str(), cfg.port)).await
            && let Some(addr) = addrs.next()
        {
            match addr {
                std::net::SocketAddr::V4(_) => {
                    if let Some(s4) = sock4 {
                        let _ = s4.send_to(payload.as_bytes(), addr).await;
                    }
                }
                std::net::SocketAddr::V6(_) => {
                    if let Some(s6) = sock6 {
                        let _ = s6.send_to(payload.as_bytes(), addr).await;
                    }
                }
            }
        }
    }
}

/// Forward log entries over UDP (IPv4 & IPv6) in RFC 5424 / RFC 5426 format to configured hosts.
pub async fn run_syslog_forwarder(
    mut rx: broadcast::Receiver<LogEntry>,
    hostname: String,
    hosts: Vec<(String, SyslogHostConfig)>,
) {
    if hosts.is_empty() {
        return;
    }
    let sock4 = UdpSocket::bind("0.0.0.0:0").await.ok();
    let sock6 = UdpSocket::bind("[::]:0").await.ok();
    if sock4.is_none() && sock6.is_none() {
        return;
    }
    loop {
        match rx.recv().await {
            Ok(entry) => {
                send_rfc5424_to_hosts(&sock4, &sock6, &hosts, &entry, &hostname).await;
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Parse a Linux `/dev/kmsg` `bramble:<from>-<to>:<rule>[:<action>]` record into
/// `(SyslogLevel, logfmt_payload)` for remote syslog / SIEM forwarding.
pub fn format_kmsg_firewall_logfmt(record: &str) -> Option<(SyslogLevel, String)> {
    let (_, msg) = record.split_once(';')?;
    let msg = msg.trim();
    let idx = msg.find("bramble:")?;
    let after = &msg[idx + "bramble:".len()..];
    let mut parts = after.split_whitespace();
    let tag = parts.next()?;
    let mut tag_parts = tag.split(':');
    let zone_raw = tag_parts.next()?;
    let rule = tag_parts.next()?;
    let action = tag_parts.next().unwrap_or("match");
    let (from_zone, to_zone) = zone_raw.split_once('-').unwrap_or((zone_raw, "-"));

    let mut in_if = "";
    let mut out_if = "";
    let mut src = "";
    let mut dst = "";
    let mut proto = "";
    let mut spt = "";
    let mut dpt = "";
    let mut len = "";
    for tok in parts {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "IN" => in_if = v,
                "OUT" => out_if = v,
                "SRC" => src = v,
                "DST" => dst = v,
                "PROTO" => proto = v,
                "SPT" => spt = v,
                "DPT" => dpt = v,
                "LEN" => len = v,
                _ => {}
            }
        }
    }

    let level = match action {
        "drop" | "reject" => SyslogLevel::Notice,
        _ => SyslogLevel::Info,
    };

    let mut kv = vec![
        format!("action={action}"),
        format!("from_zone={from_zone}"),
        format!("to_zone={to_zone}"),
        format!("rule={rule}"),
    ];
    if !in_if.is_empty() {
        kv.push(format!("in={in_if}"));
    }
    if !out_if.is_empty() {
        kv.push(format!("out={out_if}"));
    }
    if !proto.is_empty() {
        kv.push(format!("proto={proto}"));
    }
    if !src.is_empty() {
        kv.push(format!("src={src}"));
    }
    if !spt.is_empty() {
        kv.push(format!("spt={spt}"));
    }
    if !dst.is_empty() {
        kv.push(format!("dst={dst}"));
    }
    if !dpt.is_empty() {
        kv.push(format!("dpt={dpt}"));
    }
    if !len.is_empty() {
        kv.push(format!("len={len}"));
    }
    Some((level, kv.join(" ")))
}

/// Tail Linux `/dev/kmsg` for `bramble:` `nf_tables` firewall log events and forward them as
/// RFC 5424 `logfmt` (`app-name = firewall`) to configured remote syslog hosts.
pub async fn run_firewall_kmsg_syslog_forwarder(
    hostname: String,
    hosts: Vec<(String, SyslogHostConfig)>,
) {
    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Seek, SeekFrom};
        use std::os::unix::fs::OpenOptionsExt;
        use std::time::Duration;

        if hosts.is_empty() {
            return;
        }
        let sock4 = UdpSocket::bind("0.0.0.0:0").await.ok();
        let sock6 = UdpSocket::bind("[::]:0").await.ok();
        if sock4.is_none() && sock6.is_none() {
            return;
        }
        let Ok(mut file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/kmsg")
        else {
            return;
        };
        // Start at the tail so config commits do not replay historical kernel messages.
        let _ = file.seek(SeekFrom::End(0));

        let mut buf = [0u8; 8192];
        loop {
            let mut batch: Vec<(SyslogLevel, String)> = Vec::new();
            for _ in 0..512 {
                match file.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let line = String::from_utf8_lossy(&buf[..n]);
                        if let Some(ev) = format_kmsg_firewall_logfmt(&line) {
                            batch.push(ev);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
                    Err(_) => break,
                }
            }
            if !batch.is_empty() {
                let now_unix = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                for (level, message) in batch {
                    let entry = LogEntry {
                        timestamp_unix: now_unix,
                        level,
                        facility: LOCAL0_FACILITY,
                        app_name: "firewall".to_owned(),
                        message,
                    };
                    send_rfc5424_to_hosts(&sock4, &sock6, &hosts, &entry, &hostname).await;
                }
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (hostname, hosts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc5424_sanitizes_tokens_clamps_pri_and_truncates_utf8() {
        let entry = LogEntry {
            timestamp_unix: 1_700_000_000,
            level: SyslogLevel::Warning,
            facility: 99, // clamped to 23 -> 23*8 + 4 = 188
            app_name: "my app name\t!".into(),
            message: "line1\nline2\rline3".into(),
        };
        let out = format_rfc5424(&entry, "bad host name");
        assert!(out.starts_with("<188>1 "));
        assert!(out.contains(" badhostname myappname! - - - line1 line2 line3"));

        let long_entry = LogEntry {
            timestamp_unix: 1_700_000_000,
            level: SyslogLevel::Info,
            facility: 16,
            app_name: "a".repeat(80),
            message: "é".repeat(1500),
        };
        let trunc = format_rfc5424(&long_entry, &"h".repeat(300));
        assert!(trunc.len() <= MAX_UDP_SYSLOG_BYTES);
        assert!(std::str::from_utf8(trunc.as_bytes()).is_ok());
    }

    #[test]
    fn formats_kmsg_firewall_events_as_logfmt() {
        let tcp = "4,100,12345,-;bramble:lan-wan:default:accept IN=eth1 OUT=eth0 SRC=10.10.1.50 DST=1.1.1.1 LEN=60 PROTO=TCP SPT=54321 DPT=443\n";
        let (lvl, msg) = format_kmsg_firewall_logfmt(tcp).expect("tcp logfmt");
        assert_eq!(lvl, SyslogLevel::Info);
        assert_eq!(
            msg,
            "action=accept from_zone=lan to_zone=wan rule=default in=eth1 out=eth0 proto=TCP src=10.10.1.50 spt=54321 dst=1.1.1.1 dpt=443 len=60"
        );

        let icmp = "4,101,12346,-;bramble:lan-wan:10:reject IN=eth1 OUT=eth0 SRC=10.10.1.199 DST=198.51.100.10 LEN=84 PROTO=ICMP TYPE=8 CODE=0\n";
        let (lvl2, msg2) = format_kmsg_firewall_logfmt(icmp).expect("icmp logfmt");
        assert_eq!(lvl2, SyslogLevel::Notice);
        assert_eq!(
            msg2,
            "action=reject from_zone=lan to_zone=wan rule=10 in=eth1 out=eth0 proto=ICMP src=10.10.1.199 dst=198.51.100.10 len=84"
        );
        assert!(format_kmsg_firewall_logfmt("6,1,10,-;unrelated kernel log\n").is_none());
    }
}
