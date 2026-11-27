//! Lightweight SNTPv4 client (RFC 4330) for system clock synchronization.

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

use crate::ServiceError;
use crate::syslog::LogRingBuffer;

/// Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

/// Retry delays (seconds) when initial/periodic sync fails (e.g. WAN DHCP still starting).
const RETRY_DELAYS_SECS: &[u64] = &[2, 5, 15, 30, 60];

/// Point-in-time snapshot of NTP client state for `show ntp`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NtpSnapshot {
    pub servers: Vec<String>,
    pub synced_server: Option<String>,
    pub last_sync_unix: Option<u64>,
    pub last_offset_secs: Option<i64>,
    pub last_error: Option<String>,
}

/// Thread-safe handle to live NTP synchronization status.
#[derive(Debug, Clone, Default)]
pub struct NtpStatus {
    inner: Arc<Mutex<NtpSnapshot>>,
}

impl NtpStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_servers(&self, servers: Vec<String>) {
        let mut guard = self.inner.lock().expect("ntp status lock");
        guard.servers = servers;
        if guard.servers.is_empty() {
            guard.synced_server = None;
            guard.last_error = None;
        }
    }

    pub fn record_success(&self, server: &str, unix_secs: u64, offset_secs: i64) {
        let mut guard = self.inner.lock().expect("ntp status lock");
        guard.synced_server = Some(server.to_owned());
        guard.last_sync_unix = Some(unix_secs);
        guard.last_offset_secs = Some(offset_secs);
        guard.last_error = None;
    }

    pub fn record_error(&self, err: String) {
        let mut guard = self.inner.lock().expect("ntp status lock");
        guard.last_error = Some(err);
    }

    pub fn snapshot(&self) -> NtpSnapshot {
        self.inner.lock().expect("ntp status lock").clone()
    }
}

/// Build a 48-byte SNTPv4 client request packet (LI=0, VN=4, Mode=3).
pub fn build_sntp_request() -> [u8; 48] {
    let mut pkt = [0u8; 48];
    pkt[0] = 0b00_100_011; // LI=0, VN=4, Mode=3 (Client)
    pkt
}

/// Parse the transmit timestamp (seconds since Unix epoch) from a 48-byte SNTP reply.
pub fn parse_sntp_reply(pkt: &[u8]) -> Option<u64> {
    if pkt.len() < 48 {
        return None;
    }
    let mode = pkt[0] & 0x07;
    if mode != 4 && mode != 5 {
        return None;
    }
    let ntp_secs = u32::from_be_bytes(pkt[40..44].try_into().ok()?);
    u64::from(ntp_secs).checked_sub(NTP_UNIX_OFFSET)
}

/// Query a single NTP server and return Unix epoch seconds.
pub async fn query_ntp(server: &str) -> Result<u64, ServiceError> {
    let sock = UdpSocket::bind("0.0.0.0:0").await?;
    sock.connect((server, 123)).await?;
    let req = build_sntp_request();
    sock.send(&req).await?;

    let mut resp = [0u8; 48];
    let len = timeout(Duration::from_secs(3), sock.recv(&mut resp))
        .await
        .map_err(|_| ServiceError::Config(format!("ntp timeout from `{server}`")))??;
    parse_sntp_reply(&resp[..len])
        .ok_or_else(|| ServiceError::Config(format!("invalid ntp reply from `{server}`")))
}

/// Periodically sync system time from configured NTP servers.
pub async fn run_ntp_sync(
    servers: Vec<String>,
    status: NtpStatus,
    logger: Option<LogRingBuffer>,
) {
    if servers.is_empty() {
        return;
    }
    let mut consecutive_failures = 0usize;
    loop {
        let mut synced = false;
        let mut last_err = None;
        for srv in &servers {
            match query_ntp(srv).await {
                Ok(unix_secs) => {
                    let local_secs = SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    let offset_secs = (unix_secs as i128 - local_secs as i128)
                        .clamp(i64::MIN as i128, i64::MAX as i128)
                        as i64;
                    if unix_secs.abs_diff(local_secs) > 1 {
                        set_system_clock(unix_secs);
                    }
                    status.record_success(srv, unix_secs, offset_secs);
                    if let Some(log) = &logger {
                        log.info(
                            "ntp",
                            format!("synchronized to {srv} (offset {offset_secs:+}s)"),
                        );
                    }
                    synced = true;
                    break;
                }
                Err(err) => {
                    last_err = Some(err.to_string());
                }
            }
        }
        if synced {
            consecutive_failures = 0;
            sleep(Duration::from_secs(3600)).await;
        } else {
            if let Some(err) = last_err {
                status.record_error(err.clone());
                if let Some(log) = &logger {
                    log.warn("ntp", format!("sync failed: {err}"));
                }
            }
            let delay = RETRY_DELAYS_SECS
                [consecutive_failures.min(RETRY_DELAYS_SECS.len() - 1)];
            consecutive_failures += 1;
            sleep(Duration::from_secs(delay)).await;
        }
    }
}

fn set_system_clock(unix_secs: u64) {
    #[cfg(target_os = "linux")]
    unsafe {
        let ts = libc::timespec {
            tv_sec: unix_secs as libc::time_t,
            tv_nsec: 0,
        };
        let _ = libc::clock_settime(libc::CLOCK_REALTIME, &ts);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = unix_secs;
}
