//! External Dynamic Lists (EDLs) periodic IP/CIDR blocklist & allowlist fetcher.

use std::collections::BTreeMap;
use std::io::Read;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bramble_config::{EdlConfig, GeoIpConfig};
use bramble_dataplane::{EdlDataplaneEntry, apply_edl_sets};
use tokio::time::sleep;

use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EdlEntryStatus {
    pub name: String,
    pub url: Option<String>,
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
                })
                .or_insert_with(|| EdlEntryStatus {
                    name: name.clone(),
                    url: cfg.url.clone(),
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
        } else if let Ok(ip) = token.parse::<Ipv6Addr>() {
            // v6 has no packed set here, so it travels as a /128 in `cidrs`; the dataplane
            // already matches either family from a CIDR string.
            cidrs.push(format!("{ip}/128"));
        } else if let Some((ip_str, prefix_str)) = token.split_once('/')
            && let Ok(prefix) = prefix_str.parse::<u8>()
        {
            if ip_str.parse::<Ipv4Addr>().is_ok() && prefix <= 32 {
                if prefix == 32 {
                    if let Ok(ip) = ip_str.parse::<Ipv4Addr>() {
                        host_ips.push(ip);
                    }
                } else {
                    cidrs.push(format!("{ip_str}/{prefix}"));
                }
            } else if let Ok(ip) = ip_str.parse::<Ipv6Addr>()
                && prefix <= 128
            {
                // Normalise, so `2001:DB8::/32` and `2001:db8:0::/32` dedupe to one rule.
                cidrs.push(format!("{ip}/{prefix}"));
            }
        }
    }
    host_ips.sort_unstable();
    host_ips.dedup();
    cidrs.sort_unstable();
    cidrs.dedup();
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
                        name: format!("edl_{name}"),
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

        if !compiled.is_empty() {
            match tokio::task::spawn_blocking(move || apply_edl_sets(&compiled)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    logger.error("edl", format!("failed to apply EDL nf_tables sets: {err}"));
                }
                Err(err) => {
                    logger.error("edl", format!("EDL nf_tables apply task panicked: {err}"));
                }
            }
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeoIpEntryStatus {
    pub name: String,
    pub countries: Vec<String>,
    pub asns: Vec<String>,
    pub cidr_count: usize,
    pub last_refresh_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct GeoIpStatus {
    inner: Arc<Mutex<BTreeMap<String, GeoIpEntryStatus>>>,
}

impl GeoIpStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, geoips: &BTreeMap<String, GeoIpConfig>) {
        let mut guard = self.inner.lock().expect("geoip status lock");
        guard.retain(|k, _| geoips.contains_key(k));
        for (name, cfg) in geoips {
            guard
                .entry(name.clone())
                .and_modify(|s| {
                    s.countries = cfg.country.clone();
                    s.asns = cfg.asn.clone();
                })
                .or_insert_with(|| GeoIpEntryStatus {
                    name: name.clone(),
                    countries: cfg.country.clone(),
                    asns: cfg.asn.clone(),
                    cidr_count: 0,
                    last_refresh_unix: None,
                    last_error: None,
                });
        }
    }

    pub fn record_success(&self, name: &str, cidr_count: usize) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(entry) = self.inner.lock().expect("geoip status lock").get_mut(name) {
            entry.cidr_count = cidr_count;
            entry.last_refresh_unix = Some(now_unix);
            entry.last_error = None;
        }
    }

    pub fn record_error(&self, name: &str, err: String) {
        if let Some(entry) = self.inner.lock().expect("geoip status lock").get_mut(name) {
            entry.last_error = Some(err);
        }
    }

    pub fn list(&self) -> Vec<GeoIpEntryStatus> {
        self.inner
            .lock()
            .expect("geoip status lock")
            .values()
            .cloned()
            .collect()
    }
}

/// Extract IPv4 prefixes from a RIPE Stat `announced-prefixes` JSON response.
pub fn parse_ripe_announced_prefixes(json_str: &str) -> Result<Vec<String>, String> {
    let val: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid RIPE Stat JSON: {e}"))?;
    let mut cidrs = Vec::new();
    if let Some(arr) = val
        .get("data")
        .and_then(|d| d.get("prefixes"))
        .and_then(|p| p.as_array())
    {
        for item in arr {
            if let Some(prefix) = item.get("prefix").and_then(|p| p.as_str())
                && let Some((ip_str, plen_str)) = prefix.split_once('/')
                && ip_str.parse::<Ipv4Addr>().is_ok()
                && plen_str.parse::<u8>().is_ok_and(|p| p <= 32)
            {
                cidrs.push(prefix.to_owned());
            }
        }
    }
    Ok(cidrs)
}

fn parse_ripe_country_resources(json_str: &str) -> Result<Vec<String>, String> {
    let val: serde_json::Value =
        serde_json::from_str(json_str).map_err(|e| format!("invalid RIPE Stat JSON: {e}"))?;
    let mut cidrs = Vec::new();
    if let Some(arr) = val
        .get("data")
        .and_then(|d| d.get("resources"))
        .and_then(|r| r.get("ipv4"))
        .and_then(|p| p.as_array())
    {
        for item in arr {
            if let Some(prefix) = item.as_str()
                && let Some((ip_str, plen_str)) = prefix.split_once('/')
                && ip_str.parse::<Ipv4Addr>().is_ok()
                && plen_str.parse::<u8>().is_ok_and(|p| p <= 32)
            {
                cidrs.push(prefix.to_owned());
            }
        }
    }
    Ok(cidrs)
}

/// Periodically download and push both EDLs and GeoIP/ASN sets into `nf_tables`.
pub async fn run_edl_and_geoip_refresher(
    edls: BTreeMap<String, EdlConfig>,
    edl_status: EdlStatus,
    geoips: BTreeMap<String, GeoIpConfig>,
    geoip_status: GeoIpStatus,
    logger: LogRingBuffer,
) {
    if edls.is_empty() && geoips.is_empty() {
        let _ = apply_edl_sets(&[]);
        return;
    }

    let min_edl = edls.values().map(|e| e.refresh_hours.max(1)).min();
    let min_geo = geoips.values().map(|g| g.refresh_hours.max(1)).min();
    let min_refresh_hrs = [min_edl, min_geo]
        .into_iter()
        .flatten()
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
            match tokio::task::spawn_blocking(move || fetch_edl_url(&url_clone)).await {
                Ok(Ok(body)) => {
                    let (host_ips, cidrs) = parse_edl_text(&body);
                    let ip_count = host_ips.len();
                    let cidr_count = cidrs.len();
                    edl_status.record_success(name, ip_count, cidr_count);
                    logger.info(
                        "edl",
                        format!("loaded EDL `{name}` ({ip_count} IPs, {cidr_count} CIDRs)"),
                    );
                    compiled.push(EdlDataplaneEntry {
                        name: format!("edl_{name}"),
                        host_ips,
                        cidrs,
                    });
                }
                Ok(Err(err)) => {
                    any_err = true;
                    edl_status.record_error(name, err.clone());
                    logger.warn("edl", format!("EDL `{name}` fetch failed: {err}"));
                }
                Err(_) => any_err = true,
            }
        }

        for (name, cfg) in &geoips {
            let cfg_clone = cfg.clone();
            match tokio::task::spawn_blocking(move || fetch_geoip_prefixes(&cfg_clone)).await {
                Ok(Ok((host_ips, cidrs))) => {
                    let total = host_ips.len() + cidrs.len();
                    geoip_status.record_success(name, total);
                    logger.info(
                        "geoip",
                        format!("loaded GeoIP/ASN `{name}` ({total} prefixes)"),
                    );
                    compiled.push(EdlDataplaneEntry {
                        name: format!("geo_{name}"),
                        host_ips,
                        cidrs,
                    });
                }
                Ok(Err(err)) => {
                    any_err = true;
                    geoip_status.record_error(name, err.clone());
                    logger.warn("geoip", format!("GeoIP/ASN `{name}` fetch failed: {err}"));
                }
                Err(_) => any_err = true,
            }
        }

        if !compiled.is_empty() {
            match tokio::task::spawn_blocking(move || apply_edl_sets(&compiled)).await {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    logger.error("edl", format!("failed to apply nf_tables sets: {err}"));
                }
                Err(err) => {
                    logger.error("edl", format!("nf_tables set apply task panicked: {err}"));
                }
            }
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

fn fetch_geoip_prefixes(cfg: &GeoIpConfig) -> Result<(Vec<Ipv4Addr>, Vec<String>), String> {
    let mut host_ips = Vec::new();
    let mut cidrs = Vec::new();

    for cc in &cfg.country {
        let lower = cc.to_ascii_lowercase();
        let ipverse_url = format!(
            "https://raw.githubusercontent.com/ipverse/country-ip-blocks/master/country/{lower}/ipv4-aggregated.txt"
        );
        match fetch_edl_url(&ipverse_url) {
            Ok(body) => {
                let (ips, nets) = parse_edl_text(&body);
                host_ips.extend(ips);
                cidrs.extend(nets);
            }
            Err(_) => {
                let ripe_url = format!(
                    "https://stat.ripe.net/data/country-resource-list/data.json?resource={lower}&v4_format=prefix"
                );
                let body = fetch_edl_url(&ripe_url)?;
                cidrs.extend(parse_ripe_country_resources(&body)?);
            }
        }
    }

    for asn in &cfg.asn {
        let url = format!(
            "https://stat.ripe.net/data/announced-prefixes/data.json?resource={asn}"
        );
        let body = fetch_edl_url(&url)?;
        let nets = parse_ripe_announced_prefixes(&body)?;
        cidrs.extend(nets);
    }

    Ok((host_ips, cidrs))
}

/// Periodically resolve `firewall.fqdn` hostnames into `nf_tables` `fqdn_<name>` sets
/// and re-reconcile firewall rules when `firewall.schedule` active windows transition.
pub async fn run_fqdn_and_schedule_refresher(
    config: bramble_config::Config,
    logger: LogRingBuffer,
) {
    let has_fqdn = !config.firewall.fqdn.is_empty();
    let has_sched = !config.firewall.schedule.is_empty();
    if !has_fqdn && !has_sched {
        return;
    }

    let min_fqdn_secs = config
        .firewall
        .fqdn
        .values()
        .map(|f| f.refresh_secs.max(30))
        .min()
        .unwrap_or(300);

    let mut last_sched_state: BTreeMap<String, bool> = config
        .firewall
        .schedule
        .iter()
        .map(|(k, s)| (k.clone(), bramble_dataplane::plan::is_schedule_active_now(s)))
        .collect();
    let mut last_fqdn_refresh = std::time::Instant::now() - Duration::from_secs(min_fqdn_secs);

    loop {
        if has_fqdn && last_fqdn_refresh.elapsed() >= Duration::from_secs(min_fqdn_secs) {
            let mut entries = Vec::with_capacity(config.firewall.fqdn.len());
            for (name, fq) in &config.firewall.fqdn {
                let mut host_ips = Vec::new();
                let mut cidrs = Vec::new();
                for host in &fq.hostname {
                    if let Ok(addrs) = tokio::net::lookup_host((host.as_str(), 0)).await {
                        for addr in addrs {
                            match addr.ip() {
                                std::net::IpAddr::V4(v4) => {
                                    if !host_ips.contains(&v4) {
                                        host_ips.push(v4);
                                    }
                                }
                                // Dropping AAAA records made an FQDN object silently
                                // one-sided: a dual-stack host matched the rule over IPv4 and
                                // sailed past it over IPv6. v6 addresses ride as /128 CIDRs,
                                // which the dataplane matches the same way.
                                std::net::IpAddr::V6(v6) => {
                                    let pfx = format!("{v6}/128");
                                    if !cidrs.contains(&pfx) {
                                        cidrs.push(pfx);
                                    }
                                }
                            }
                        }
                    }
                }
                entries.push(EdlDataplaneEntry {
                    name: format!("fqdn_{name}"),
                    host_ips,
                    cidrs,
                });
            }
            if !entries.is_empty() {
                if let Err(err) = apply_edl_sets(&entries) {
                    if bramble_dataplane::is_supported() {
                        logger.warn("fqdn", format!("failed to apply FQDN sets: {err}"));
                    }
                } else {
                    logger.info("fqdn", format!("refreshed {} FQDN firewall set(s)", entries.len()));
                }
            }
            last_fqdn_refresh = std::time::Instant::now();
        }

        if has_sched {
            let cur: BTreeMap<String, bool> = config
                .firewall
                .schedule
                .iter()
                .map(|(k, s)| (k.clone(), bramble_dataplane::plan::is_schedule_active_now(s)))
                .collect();
            if cur != last_sched_state {
                last_sched_state = cur;
                if let Err(err) = bramble_dataplane::reconcile_firewall(&config)
                    && bramble_dataplane::is_supported()
                {
                    logger.warn("schedule", format!("failed to re-apply scheduled firewall rules: {err}"));
                } else {
                    logger.info("schedule", "reconciled firewall rules on schedule transition");
                }
            }
        }

        sleep(Duration::from_secs(15)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every IPv6 line in a downloaded list used to be dropped on the floor: the parser only
    /// ever tried `Ipv4Addr`, so a dual-stack blocklist (Spamhaus publishes DROPv6) was applied
    /// over IPv4 and silently ignored over IPv6.
    #[test]
    fn parse_edl_text_keeps_both_families() {
        let list = "\
# comment line
203.0.113.7
198.51.100.0/24
192.0.2.9/32
2001:db8:dead::1          ; inline comment
2001:db8:beef::/48
2001:DB8:BEEF::/48
not-an-address
";
        let (ips, cidrs) = parse_edl_text(list);

        assert_eq!(ips, vec![Ipv4Addr::new(192, 0, 2, 9), Ipv4Addr::new(203, 0, 113, 7)]);
        // A /32 collapses into the packed v4 set rather than becoming a one-address rule.
        assert!(!cidrs.iter().any(|c| c.contains("192.0.2.9")));

        assert!(cidrs.contains(&"198.51.100.0/24".to_string()));
        assert!(cidrs.contains(&"2001:db8:dead::1/128".to_string()));
        assert!(cidrs.contains(&"2001:db8:beef::/48".to_string()));
        // The two spellings of the same v6 prefix must collapse to one rule.
        assert_eq!(
            cidrs.iter().filter(|c| c.as_str() == "2001:db8:beef::/48").count(),
            1
        );
        assert!(!cidrs.iter().any(|c| c.contains("not-an-address")));
    }

    /// A prefix length that belongs to the other family must not be accepted.
    #[test]
    fn parse_edl_text_rejects_out_of_range_prefixes() {
        let (ips, cidrs) = parse_edl_text("198.51.100.0/64\n2001:db8::/129\n");
        assert!(ips.is_empty(), "got {ips:?}");
        assert!(cidrs.is_empty(), "got {cidrs:?}");
    }
}
