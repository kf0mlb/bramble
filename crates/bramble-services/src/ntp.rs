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

/// Build a 48-byte SNTPv4 client request packet (LI=0, VN=4, Mode=3) with current Transmit Timestamp.
pub fn build_sntp_request() -> [u8; 48] {
    build_sntp_request_with_tx(current_ntp_timestamp())
}

/// Build a 48-byte SNTPv4 client request packet with an explicit 64-bit NTP Transmit Timestamp.
pub fn build_sntp_request_with_tx(tx_ntp_timestamp: u64) -> [u8; 48] {
    let mut pkt = [0u8; 48];
    pkt[0] = 0b00_100_011; // LI=0, VN=4, Mode=3 (Client)
    pkt[40..48].copy_from_slice(&tx_ntp_timestamp.to_be_bytes());
    pkt
}

/// Convert a `SystemTime` to a 64-bit NTP 32.32 fixed-point timestamp.
pub fn system_time_to_ntp(t: SystemTime) -> u64 {
    let dur = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = dur.as_secs().saturating_add(NTP_UNIX_OFFSET);
    let frac = ((u64::from(dur.subsec_nanos()) << 32) / 1_000_000_000) & 0xFFFF_FFFF;
    (secs << 32) | frac
}

fn current_ntp_timestamp() -> u64 {
    system_time_to_ntp(SystemTime::now())
}

/// Parsed RFC 4330 SNTPv4 measurement.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SntpMeasurement {
    pub unix_secs: u64,
    pub offset_secs: i64,
    pub delay_ms: u64,
    pub stratum: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SntpValidationError {
    TooShort,
    InvalidVersionOrMode,
    UnsynchronizedLeap,
    KissOfDeath(String),
    InvalidStratum(u8),
    OriginateMismatch,
    InvalidTransmitTimestamp,
}

impl std::fmt::Display for SntpValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooShort => write!(f, "packet shorter than 48 bytes"),
            Self::InvalidVersionOrMode => write!(f, "invalid NTP version or mode"),
            Self::UnsynchronizedLeap => write!(f, "server leap indicator is 3 (unsynchronized)"),
            Self::KissOfDeath(code) => write!(f, "received Kiss-o'-Death ({code})"),
            Self::InvalidStratum(s) => write!(f, "invalid stratum {s}"),
            Self::OriginateMismatch => write!(f, "originate timestamp mismatch"),
            Self::InvalidTransmitTimestamp => write!(f, "invalid transmit timestamp"),
        }
    }
}

/// Validate an SNTPv4 reply per RFC 4330 §5/§8 and compute symmetric clock offset & RTT delay.
pub fn parse_sntp_reply_strict(
    pkt: &[u8],
    expected_originate_ts: u64,
    t4_ntp_ts: u64,
) -> Result<SntpMeasurement, SntpValidationError> {
    if pkt.len() < 48 {
        return Err(SntpValidationError::TooShort);
    }
    let li = (pkt[0] >> 6) & 0x03;
    let vn = (pkt[0] >> 3) & 0x07;
    let mode = pkt[0] & 0x07;
    if (vn != 3 && vn != 4) || (mode != 4 && mode != 5) {
        return Err(SntpValidationError::InvalidVersionOrMode);
    }
    if li == 3 {
        return Err(SntpValidationError::UnsynchronizedLeap);
    }
    let stratum = pkt[1];
    if stratum == 0 {
        let kod = String::from_utf8_lossy(&pkt[12..16])
            .trim_end_matches('\0')
            .to_string();
        return Err(SntpValidationError::KissOfDeath(kod));
    }
    if stratum >= 16 {
        return Err(SntpValidationError::InvalidStratum(stratum));
    }
    let originate_ts = u64::from_be_bytes(pkt[24..32].try_into().expect("8 bytes"));
    if originate_ts != expected_originate_ts {
        return Err(SntpValidationError::OriginateMismatch);
    }
    let rx_ts = u64::from_be_bytes(pkt[32..40].try_into().expect("8 bytes"));
    let tx_ts = u64::from_be_bytes(pkt[40..48].try_into().expect("8 bytes"));
    let tx_secs = tx_ts >> 32;
    let unix_secs = tx_secs
        .checked_sub(NTP_UNIX_OFFSET)
        .ok_or(SntpValidationError::InvalidTransmitTimestamp)?;

    // RFC 4330 §5: theta = ((T2 - T1) + (T3 - T4)) / 2, delta = (T4 - T1) - (T3 - T2)
    let t1 = expected_originate_ts as i128;
    let t2 = if rx_ts != 0 { rx_ts } else { tx_ts } as i128;
    let t3 = tx_ts as i128;
    let t4 = t4_ntp_ts as i128;
    let offset_fp = ((t2 - t1) + (t3 - t4)) / 2;
    let offset_secs = (offset_fp >> 32).clamp(i64::MIN as i128, i64::MAX as i128) as i64;
    let delay_fp = ((t4 - t1) - (t3 - t2)).max(0);
    let delay_ms = ((delay_fp * 1000) >> 32) as u64;

    Ok(SntpMeasurement {
        unix_secs,
        offset_secs,
        delay_ms,
        stratum,
    })
}

/// Parse the transmit timestamp (seconds since Unix epoch) from a 48-byte SNTP reply.
pub fn parse_sntp_reply(pkt: &[u8]) -> Option<u64> {
    if pkt.len() < 48 {
        return None;
    }
    let li = (pkt[0] >> 6) & 0x03;
    let mode = pkt[0] & 0x07;
    if li == 3 || (mode != 4 && mode != 5) {
        return None;
    }
    let ntp_secs = u32::from_be_bytes(pkt[40..44].try_into().ok()?);
    u64::from(ntp_secs).checked_sub(NTP_UNIX_OFFSET)
}

/// Query a single NTP server and return Unix epoch seconds (with RFC 4330 validation).
pub async fn query_ntp(server: &str) -> Result<u64, ServiceError> {
    let target = tokio::net::lookup_host((server, 123))
        .await?
        .next()
        .ok_or_else(|| ServiceError::Config(format!("cannot resolve ntp server `{server}`")))?;
    let bind_addr = if target.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(target).await?;
    let t1 = current_ntp_timestamp();
    let req = build_sntp_request_with_tx(t1);
    sock.send(&req).await?;

    let mut resp = [0u8; 48];
    let len = timeout(Duration::from_secs(3), sock.recv(&mut resp))
        .await
        .map_err(|_| ServiceError::Config(format!("ntp timeout from `{server}`")))??;
    let t4 = current_ntp_timestamp();
    let meas = parse_sntp_reply_strict(&resp[..len], t1, t4)
        .map_err(|e| ServiceError::Config(format!("invalid ntp reply from `{server}`: {e}")))?;
    Ok(meas.unix_secs)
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
            tv_sec: unix_secs as _,
            tv_nsec: 0,
        };
        let _ = libc::clock_settime(libc::CLOCK_REALTIME, &ts);
    }
    #[cfg(not(target_os = "linux"))]
    let _ = unix_secs;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_sntp_validation_checks_kod_leap_originate_and_offset() {
        let t1 = (1_700_000_000u64 + NTP_UNIX_OFFSET) << 32;
        let t4 = (1_700_000_002u64 + NTP_UNIX_OFFSET) << 32;
        let req = build_sntp_request_with_tx(t1);
        assert_eq!(&req[40..48], &t1.to_be_bytes());

        let mut reply = [0u8; 48];
        reply[0] = 0b00_100_100; // LI=0, VN=4, Mode=4 (Server)
        reply[1] = 2; // Stratum 2
        reply[24..32].copy_from_slice(&t1.to_be_bytes()); // Originate = T1
        let server_ts = (1_700_000_011u64 + NTP_UNIX_OFFSET) << 32;
        reply[32..40].copy_from_slice(&server_ts.to_be_bytes()); // T2
        reply[40..48].copy_from_slice(&server_ts.to_be_bytes()); // T3

        let meas = parse_sntp_reply_strict(&reply, t1, t4).expect("valid strict SNTP");
        assert_eq!(meas.unix_secs, 1_700_000_011);
        assert_eq!(meas.offset_secs, 10);
        assert_eq!(meas.stratum, 2);

        // Kiss-o'-Death (Stratum 0)
        let mut kod = reply;
        kod[1] = 0;
        kod[12..16].copy_from_slice(b"RATE");
        assert_eq!(
            parse_sntp_reply_strict(&kod, t1, t4),
            Err(SntpValidationError::KissOfDeath("RATE".to_string()))
        );

        // LI == 3 (unsynchronized)
        let mut li3 = reply;
        li3[0] = 0b11_100_100;
        assert_eq!(
            parse_sntp_reply_strict(&li3, t1, t4),
            Err(SntpValidationError::UnsynchronizedLeap)
        );
        assert_eq!(parse_sntp_reply(&li3), None);

        // Originate mismatch
        let mut bad_orig = reply;
        bad_orig[24..32].copy_from_slice(&0u64.to_be_bytes());
        assert_eq!(
            parse_sntp_reply_strict(&bad_orig, t1, t4),
            Err(SntpValidationError::OriginateMismatch)
        );
    }
}
