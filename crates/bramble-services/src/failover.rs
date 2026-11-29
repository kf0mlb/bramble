//! Dual-WAN / Multi-WAN failover supervisor with per-interface health probes.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bramble_config::NetwatchMode;
use bramble_config::schema::WanFailoverConfig;
use bramble_dataplane::pbr::{flush_conntrack, select_active_wan, switch_default_route};
use tokio::net::TcpStream;
use tokio::time::{sleep, timeout};

use crate::netwatch::LinkState;
use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanLinkSnapshot {
    pub interface: String,
    pub priority: u32,
    pub next_hop: Option<String>,
    pub probe_target: String,
    pub probe_mode: NetwatchMode,
    pub state: LinkState,
    pub active: bool,
    pub last_rtt_ms: Option<u64>,
    pub up_streak: u32,
    pub down_streak: u32,
}

#[derive(Debug, Clone, Default)]
pub struct WanFailoverStatus {
    inner: Arc<Mutex<BTreeMap<String, WanLinkSnapshot>>>,
}

impl WanFailoverStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &WanFailoverConfig) {
        let mut guard = self.inner.lock().expect("wan-failover status lock");
        if !cfg.enable {
            guard.clear();
            return;
        }
        guard.retain(|k, _| cfg.interface.contains_key(k));
        for (ifname, w) in &cfg.interface {
            guard
                .entry(ifname.clone())
                .and_modify(|e| {
                    e.priority = w.priority;
                    e.next_hop = w.next_hop.clone();
                    e.probe_target = w.probe_target.clone().unwrap_or_else(|| "1.1.1.1".into());
                    e.probe_mode = w.probe_mode;
                })
                .or_insert_with(|| WanLinkSnapshot {
                    interface: ifname.clone(),
                    priority: w.priority,
                    next_hop: w.next_hop.clone(),
                    probe_target: w.probe_target.clone().unwrap_or_else(|| "1.1.1.1".into()),
                    probe_mode: w.probe_mode,
                    state: LinkState::Unknown,
                    active: false,
                    last_rtt_ms: None,
                    up_streak: 0,
                    down_streak: 0,
                });
        }
    }

    pub fn snapshot(&self) -> Vec<WanLinkSnapshot> {
        self.inner
            .lock()
            .expect("wan-failover status lock")
            .values()
            .cloned()
            .collect()
    }
}

async fn probe_wan_link(
    ifname: &str,
    target: &str,
    mode: NetwatchMode,
    port: Option<u16>,
) -> Option<u64> {
    let start = Instant::now();
    match mode {
        NetwatchMode::Tcp => {
            let p = port.unwrap_or(443);
            let addr = format!("{target}:{p}");
            match timeout(Duration::from_secs(2), TcpStream::connect(&addr)).await {
                Ok(Ok(_)) => Some(start.elapsed().as_millis() as u64),
                _ => None,
            }
        }
        NetwatchMode::Icmp => {
            #[cfg(target_os = "linux")]
            {
                let if_owned = ifname.to_owned();
                let tgt_owned = target.to_owned();
                tokio::task::spawn_blocking(move || icmp_probe_linux(&if_owned, &tgt_owned))
                    .await
                    .ok()
                    .flatten()
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (ifname, target, start);
                None
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn icmp_probe_linux(ifname: &str, target: &str) -> Option<u64> {
    use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
    use std::os::fd::RawFd;

    let dst_v4: Ipv4Addr = if let Ok(ip) = target.parse::<Ipv4Addr>() {
        ip
    } else {
        (target, 0)
            .to_socket_addrs()
            .ok()?
            .find_map(|sa| match sa.ip() {
                IpAddr::V4(v4) => Some(v4),
                IpAddr::V6(_) => None,
            })?
    };

    struct RawSock(RawFd);
    impl Drop for RawSock {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }

    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP) };
    if fd < 0 {
        return None;
    }
    let sock = RawSock(fd);

    let if_bytes = ifname.as_bytes();
    unsafe {
        libc::setsockopt(
            sock.0,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            if_bytes.as_ptr().cast(),
            if_bytes.len() as libc::socklen_t,
        );
        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        libc::setsockopt(
            sock.0,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let id = (std::process::id() as u16) ^ 0x4252;
    let mut pkt = [0u8; 16];
    pkt[0] = 8; // Echo Request
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
    let mut sum: u32 = 0;
    for chunk in pkt.chunks(2) {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    let csum = !(sum as u16);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());

    let mut sa: libc::sockaddr_in = unsafe { std::mem::zeroed() };
    sa.sin_family = libc::AF_INET as u16;
    sa.sin_addr = libc::in_addr {
        s_addr: u32::from(dst_v4).to_be(),
    };

    let start = Instant::now();
    let sent = unsafe {
        libc::sendto(
            sock.0,
            pkt.as_ptr().cast(),
            pkt.len(),
            0,
            (&sa as *const libc::sockaddr_in).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        return None;
    }

    let mut rx = [0u8; 256];
    loop {
        if start.elapsed() >= Duration::from_secs(2) {
            return None;
        }
        let n = unsafe { libc::recv(sock.0, rx.as_mut_ptr().cast(), rx.len(), 0) };
        if n < 28 {
            return None;
        }
        let ihl = usize::from(rx[0] & 0x0f) * 4;
        if (n as usize) < ihl + 8 {
            continue;
        }
        let icmp = &rx[ihl..n as usize];
        if icmp[0] == 0 && u16::from_be_bytes([icmp[4], icmp[5]]) == id {
            return Some(start.elapsed().as_millis() as u64);
        }
    }
}

/// Supervise Dual-WAN health probes and switch the default route on failover/failback.
pub async fn run_wan_failover(
    cfg: WanFailoverConfig,
    status: WanFailoverStatus,
    logger: LogRingBuffer,
) {
    if !cfg.enable || cfg.interface.is_empty() {
        return;
    }

    let min_interval = cfg
        .interface
        .values()
        .map(|w| w.interval_secs.max(1))
        .min()
        .unwrap_or(5);

    let mut current_active: Option<String> = None;

    loop {
        let mut candidates: Vec<(String, u32, bool)> = Vec::with_capacity(cfg.interface.len());

        for (ifname, w) in &cfg.interface {
            let target = w.probe_target.as_deref().unwrap_or("1.1.1.1");
            let rtt = probe_wan_link(ifname, target, w.probe_mode, w.probe_port).await;

            let mut guard = status.inner.lock().expect("wan-failover status lock");
            let is_up = if let Some(entry) = guard.get_mut(ifname) {
                entry.last_rtt_ms = rtt;
                if rtt.is_some() {
                    entry.up_streak = entry.up_streak.saturating_add(1);
                    entry.down_streak = 0;
                    if entry.state != LinkState::Up && entry.up_streak >= w.rise_count.max(1) {
                        entry.state = LinkState::Up;
                        logger.info("wan-failover", format!("WAN `{ifname}` probe UP ({target})"));
                    }
                } else {
                    entry.down_streak = entry.down_streak.saturating_add(1);
                    entry.up_streak = 0;
                    if entry.state != LinkState::Down && entry.down_streak >= w.fall_count.max(1) {
                        entry.state = LinkState::Down;
                        logger.warn(
                            "wan-failover",
                            format!("WAN `{ifname}` probe DOWN ({target})"),
                        );
                    }
                }
                entry.state != LinkState::Down
            } else {
                true
            };
            candidates.push((ifname.clone(), w.priority, is_up));
        }

        if let Some(best) = select_active_wan(&candidates) {
            let changed = current_active.as_deref() != Some(best.as_str());
            if changed {
                let nh = cfg
                    .interface
                    .get(&best)
                    .and_then(|w| w.next_hop.as_deref());
                match switch_default_route(&best, nh) {
                    Ok(()) => {
                        logger.info(
                            "wan-failover",
                            format!(
                                "active WAN switched {} -> `{best}` (next-hop={})",
                                current_active.as_deref().unwrap_or("none"),
                                nh.unwrap_or("dev")
                            ),
                        );
                        if cfg.flush_conntrack && current_active.is_some() {
                            flush_conntrack();
                        }
                        current_active = Some(best.clone());
                    }
                    Err(err) => {
                        logger.error(
                            "wan-failover",
                            format!("failed to switch default route to `{best}`: {err}"),
                        );
                    }
                }
            }

            let mut guard = status.inner.lock().expect("wan-failover status lock");
            for (ifname, entry) in guard.iter_mut() {
                entry.active = Some(ifname.as_str()) == current_active.as_deref();
            }
        }

        sleep(Duration::from_secs(min_interval)).await;
    }
}
