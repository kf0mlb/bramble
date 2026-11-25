//! Lightweight SNTPv4 client (RFC 4330) for system clock synchronization.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

use crate::ServiceError;

/// Seconds between NTP epoch (1900-01-01) and Unix epoch (1970-01-01).
const NTP_UNIX_OFFSET: u64 = 2_208_988_800;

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
pub async fn run_ntp_sync(servers: Vec<String>) {
    if servers.is_empty() {
        return;
    }
    loop {
        for srv in &servers {
            if let Ok(unix_secs) = query_ntp(srv).await {
                let local_secs = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if unix_secs.abs_diff(local_secs) > 1 {
                    set_system_clock(unix_secs);
                }
                break;
            }
        }
        sleep(Duration::from_secs(3600)).await;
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
