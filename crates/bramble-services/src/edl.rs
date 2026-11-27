//! External Dynamic Lists (EDLs) periodic IP/CIDR blocklist & allowlist fetcher.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bramble_config::{EdlConfig, EdlDirection, FirewallAction};
use bramble_dataplane::{EdlDataplaneEntry, apply_edl_sets};
use tokio::time::sleep;

use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdlEntryStatus {
    pub name: String,
    pub url: Option<String>,
    pub action: FirewallAction,
    pub direction: EdlDirection,
    pub ip_count: usize,
    pub cidr_count: usize,
    pub last_refresh_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct EdlStatus {
    inner: Arc<Mutex<BTreeMap<String, EdlEntryStatus>>>,
}

impl EdlStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, edls: &BTreeMap<String, EdlConfig>) {
        let mut guard = self.inner.lock().expect("edl status lock");
        guard.retain(|k, _| edls.contains_key(k));
        for (name, cfg) in edls {
            guard
                .entry(name.clone())
                .and_modify(|s| {
                    s.url = cfg.url.clone();
                    s.action = cfg.action;
                    s.direction = cfg.direction;
                })
                .or_insert_with(|| EdlEntryStatus {
                    name: name.clone(),
                    url: cfg.url.clone(),
                    action: cfg.action,
                    direction: cfg.direction,
                    ip_count: 0,
                    cidr_count: 0,
                    last_refresh_unix: None,
                    last_error: None,
                });
        }
    }

    pub fn record_success(&self, name: &str, ip_count: usize, cidr_count: usize) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(entry) = self.inner.lock().expect("edl status lock").get_mut(name) {
            entry.ip_count = ip_count;
            entry.cidr_count = cidr_count;
            entry.last_refresh_unix = Some(now_unix);
            entry.last_error = None;
        }
    }

    pub fn record_error(&self, name: &str, err: String) {
        if let Some(entry) = self.inner.lock().expect("edl status lock").get_mut(name) {
            entry.last_error = Some(err);
        }
    }

    pub fn list(&self) -> Vec<EdlEntryStatus> {
        self.inner
            .lock()
            .expect("edl status lock")
            .values()
            .cloned()
            .collect()
    }
}

/// Parse IPv4 host addresses and IPv4 CIDR prefixes from an EDL text body
/// (supporting `#` and `;` comments like Spamhaus DROP/EDROP).
pub fn parse_edl_text(text: &str) -> (Vec<Ipv4Addr>, Vec<String>) {
    let mut host_ips = Vec::new();
    let mut cidrs = Vec::new();
    for raw_line in text.lines() {
        let no_comment = raw_line
            .split(['#', ';'])
            .next()
            .unwrap_or("")
            .trim();
        let token = no_comment.split_whitespace().next().unwrap_or("");
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = token.parse::<Ipv4Addr>() {
            host_ips.push(ip);
        } else if let Some((ip_str, prefix_str)) = token.split_once('/')
            && ip_str.parse::<Ipv4Addr>().is_ok()
            && let Ok(prefix) = prefix_str.parse::<u8>()
            && prefix <= 32
        {
            if prefix == 32 {
                if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                    host_ips.push(ip);
                }
            } else {
                cidrs.push(format!("{ip_str}/{prefix}"));
            }
        }
    }
    (host_ips, cidrs)
}

/// Periodically download and push configured EDLs into `nf_tables` sets.
pub async fn run_edl_refresher(
    edls: BTreeMap<String, EdlConfig>,
    status: EdlStatus,
    logger: LogRingBuffer,
) {
    if edls.is_empty() {
        let _ = apply_edl_sets(&[]);
        return;
    }

    let min_refresh_hrs = edls
        .values()
        .map(|e| e.refresh_hours.max(1))
        .min()
        .unwrap_or(24);
    let retry_secs = [5u64, 15, 30, 60];
    let mut failures = 0usize;

    loop {
        let mut compiled = Vec::new();
        let mut any_err = false;
        for (name, cfg) in &edls {
            let Some(url) = &cfg.url else {
                continue;
            };
            let url_clone = url.clone();
            let res = tokio::task::spawn_blocking(move || fetch_edl_url(&url_clone)).await;
            match res {
                Ok(Ok(body)) => {
                    let (host_ips, cidrs) = parse_edl_text(&body);
                    let ip_count = host_ips.len();
                    let cidr_count = cidrs.len();
                    status.record_success(name, ip_count, cidr_count);
                    logger.info(
                        "edl",
                        format!("loaded EDL `{name}` ({ip_count} IPs, {cidr_count} CIDRs)"),
                    );
                    compiled.push(EdlDataplaneEntry {
                        name: name.clone(),
                        action: cfg.action,
                        direction: cfg.direction,
                        host_ips,
                        cidrs,
                    });
                }
                Ok(Err(err)) => {
                    any_err = true;
                    status.record_error(name, err.clone());
                    logger.warn("edl", format!("EDL `{name}` fetch failed: {err}"));
                }
                Err(_) => {
                    any_err = true;
                }
            }
        }

        if !compiled.is_empty()
            && let Err(err) = apply_edl_sets(&compiled)
        {
            logger.error("edl", format!("failed to apply EDL nf_tables sets: {err}"));
        }

        if any_err {
            let delay = retry_secs[failures.min(retry_secs.len() - 1)];
            failures += 1;
            sleep(Duration::from_secs(delay)).await;
        } else {
            failures = 0;
            sleep(Duration::from_secs(min_refresh_hrs * 3600)).await;
        }
    }
}

fn fetch_edl_url(url: &str) -> Result<String, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(20))
        .build();
    let resp = agent
        .get(url)
        .call()
        .map_err(|e| format!("fetch `{url}`: {e}"))?;
    let mut text = String::new();
    resp.into_reader()
        .take(16 * 1024 * 1024)
        .read_to_string(&mut text)
        .map_err(|e| format!("read `{url}`: {e}"))?;
    Ok(text)
}
