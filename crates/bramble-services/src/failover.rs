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
                let res = tokio::process::Command::new("ping")
                    .args(["-I", ifname, "-c", "1", "-W", "2", target])
                    .output()
                    .await;
                match res {
                    Ok(out) if out.status.success() => Some(start.elapsed().as_millis() as u64),
                    _ => None,
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                let _ = (ifname, target);
                None
            }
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
