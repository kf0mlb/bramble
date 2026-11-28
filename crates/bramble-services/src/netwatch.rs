//! Netwatch link availability watchdog (ICMP echo and TCP connect probes).

use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::net::{IpAddr, SocketAddr};
use std::net::ToSocketAddrs;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bramble_config::{NetwatchHostConfig, NetwatchMode};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinkState {
    #[default]
    Unknown,
    Up,
    Down,
}

impl LinkState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetwatchHostStatus {
    pub target: String,
    pub mode: NetwatchMode,
    pub port: Option<u16>,
    pub description: Option<String>,
    pub state: LinkState,
    pub last_rtt_ms: Option<u64>,
    pub last_check_unix: Option<u64>,
    pub up_count: u64,
    pub down_count: u64,
}

#[derive(Debug, Clone, Default)]
pub struct NetwatchStatus {
    inner: Arc<Mutex<BTreeMap<String, NetwatchHostStatus>>>,
}

impl NetwatchStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, hosts: &BTreeMap<String, NetwatchHostConfig>) {
        let mut guard = self.inner.lock().expect("netwatch status lock");
        guard.retain(|k, _| hosts.contains_key(k));
        for (target, cfg) in hosts {
            guard
                .entry(target.clone())
                .and_modify(|s| {
                    s.mode = cfg.mode;
                    s.port = cfg.port;
                    s.description = cfg.description.clone();
                })
                .or_insert_with(|| NetwatchHostStatus {
                    target: target.clone(),
                    mode: cfg.mode,
                    port: cfg.port,
                    description: cfg.description.clone(),
                    state: LinkState::Unknown,
                    last_rtt_ms: None,
                    last_check_unix: None,
                    up_count: 0,
                    down_count: 0,
                });
        }
    }

    pub fn record_probe(&self, target: &str, up: bool, rtt_ms: Option<u64>) -> Option<(LinkState, LinkState)> {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self.inner.lock().expect("netwatch status lock");
        let entry = guard.get_mut(target)?;
        let prev = entry.state;
        let next = if up { LinkState::Up } else { LinkState::Down };
        entry.state = next;
        entry.last_rtt_ms = rtt_ms;
        entry.last_check_unix = Some(now_unix);
        if up {
            entry.up_count += 1;
        } else {
            entry.down_count += 1;
        }
        if prev != next {
            Some((prev, next))
        } else {
            None
        }
    }

    pub fn list(&self) -> Vec<NetwatchHostStatus> {
        self.inner
            .lock()
            .expect("netwatch status lock")
            .values()
            .cloned()
            .collect()
    }
}

/// Run a single probe task for one Netwatch target.
pub async fn run_netwatch_host(
    target: String,
    cfg: NetwatchHostConfig,
    status: NetwatchStatus,
    logger: LogRingBuffer,
) {
    let interval = Duration::from_secs(cfg.interval_secs.max(1));
    let probe_timeout = Duration::from_secs(cfg.timeout_secs.max(1));

    loop {
        let started = Instant::now();
        let ok = match cfg.mode {
            NetwatchMode::Tcp => {
                let port = cfg.port.unwrap_or(80);
                probe_tcp(&target, port, probe_timeout).await
            }
            NetwatchMode::Icmp => probe_icmp(&target, probe_timeout).await,
        };
        let rtt_ms = ok.then(|| started.elapsed().as_millis() as u64);

        if let Some((prev, next)) = status.record_probe(&target, ok, rtt_ms) {
            match next {
                LinkState::Down => {
                    logger.warn(
                        "netwatch",
                        format!("host {target} transitioned {} -> down", prev.as_str()),
                    );
                }
                LinkState::Up => {
                    logger.notice(
                        "netwatch",
                        format!(
                            "host {target} transitioned {} -> up ({} ms)",
                            prev.as_str(),
                            rtt_ms.unwrap_or(0)
                        ),
                    );
                }
                LinkState::Unknown => {}
            }
        }

        sleep(interval).await;
    }
}

async fn probe_tcp(target: &str, port: u16, dur: Duration) -> bool {
    let target_owned = target.to_owned();
    let resolved = tokio::task::spawn_blocking(move || {
        (target_owned.as_str(), port)
            .to_socket_addrs()
            .ok()
            .and_then(|mut it| it.next())
    })
    .await
    .ok()
    .flatten();

    let Some(addr) = resolved else {
        return false;
    };
    matches!(timeout(dur, TcpStream::connect(addr)).await, Ok(Ok(_)))
}

async fn probe_icmp(target: &str, dur: Duration) -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (target, dur);
        false
    }

    #[cfg(target_os = "linux")]
    {
        let target_owned = target.to_owned();
        tokio::task::spawn_blocking(move || icmp_echo_once(&target_owned, dur))
            .await
            .unwrap_or(false)
    }
}

#[cfg(target_os = "linux")]
fn icmp_echo_once(target: &str, dur: Duration) -> bool {
    let Ok(addr) = (target, 0).to_socket_addrs().map(|mut it| {
        it.find_map(|sa| match sa {
            SocketAddr::V4(v4) => Some(*v4.ip()),
            SocketAddr::V6(_) => None,
        })
    }) else {
        return false;
    };
    let Some(dst_ip) = addr else {
        return false;
    };

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if fd < 0 {
        return false;
    }

    let tv = libc::timeval {
        tv_sec: dur.as_secs() as libc::time_t,
        tv_usec: dur.subsec_micros() as libc::suseconds_t,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let id = (std::process::id() as u16) ^ 0x4E57;
    let seq = 1u16;
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // Echo Request
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as libc::sa_family_t;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(dst_ip.octets()),
    };

    let sent = unsafe {
        libc::sendto(
            fd,
            pkt.as_ptr() as *const libc::c_void,
            pkt.len(),
            0,
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        unsafe { libc::close(fd) };
        return false;
    }

    let mut buf = [0u8; 256];
    let ok = loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n <= 0 {
            break false;
        }
        let n = n as usize;
        if n < 28 {
            continue;
        }
        let ihl = ((buf[0] & 0x0f) as usize) * 4;
        if n < ihl + 8 {
            continue;
        }
        let icmp = &buf[ihl..n];
        if icmp[0] == 0
            && u16::from_be_bytes([icmp[4], icmp[5]]) == id
            && u16::from_be_bytes([icmp[6], icmp[7]]) == seq
        {
            break true;
        }
    };
    unsafe { libc::close(fd) };
    let _ = IpAddr::V4(dst_ip);
    ok
}

#[cfg(target_os = "linux")]
fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([c[0], c[1]])));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(rem) << 8);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}
