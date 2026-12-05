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
                let payload = format_rfc5424(&entry, &hostname);
                for (target, cfg) in &hosts {
                    if entry.level <= cfg.level
                        && let Ok(mut addrs) =
                            tokio::net::lookup_host((target.as_str(), cfg.port)).await
                        && let Some(addr) = addrs.next()
                    {
                        match addr {
                            std::net::SocketAddr::V4(_) => {
                                if let Some(ref s4) = sock4 {
                                    let _ = s4.send_to(payload.as_bytes(), addr).await;
                                }
                            }
                            std::net::SocketAddr::V6(_) => {
                                if let Some(ref s6) = sock6 {
                                    let _ = s6.send_to(payload.as_bytes(), addr).await;
                                }
                            }
                        }
                    }
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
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
}
