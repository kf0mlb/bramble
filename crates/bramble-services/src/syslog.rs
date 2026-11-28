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

/// Format a [`LogEntry`] as an RFC 5424 syslog datagram string.
pub fn format_rfc5424(entry: &LogEntry, hostname: &str) -> String {
    let pri = u16::from(entry.facility) * 8 + (entry.level as u16);
    let ts = DateTime::<Utc>::from_timestamp(entry.timestamp_unix as i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_else(|| "-".to_owned());
    let host = if hostname.trim().is_empty() {
        "-"
    } else {
        hostname
    };
    let app = if entry.app_name.trim().is_empty() {
        "-"
    } else {
        entry.app_name.as_str()
    };
    format!("<{pri}>1 {ts} {host} {app} - - - {}", entry.message)
}

/// Forward log entries over UDP in RFC 5424 format to configured syslog hosts.
pub async fn run_syslog_forwarder(
    mut rx: broadcast::Receiver<LogEntry>,
    hostname: String,
    hosts: Vec<(String, SyslogHostConfig)>,
) {
    if hosts.is_empty() {
        return;
    }
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0").await else {
        return;
    };
    loop {
        match rx.recv().await {
            Ok(entry) => {
                let payload = format_rfc5424(&entry, &hostname);
                for (target, cfg) in &hosts {
                    if entry.level <= cfg.level {
                        let _ = sock
                            .send_to(payload.as_bytes(), (target.as_str(), cfg.port))
                            .await;
                    }
                }
            }
            Err(broadcast::error::RecvError::Lagged(_)) => continue,
            Err(broadcast::error::RecvError::Closed) => break,
        }
    }
}
