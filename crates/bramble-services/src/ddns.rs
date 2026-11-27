//! Dynamic DNS (DDNS) client supporting Cloudflare, DuckDNS, and generic HTTPS.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bramble_config::{DdnsConfig, DdnsProvider};
use tokio::time::sleep;

use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DdnsEntryStatus {
    pub name: String,
    pub provider: DdnsProvider,
    pub hostname: Option<String>,
    pub last_ip: Option<String>,
    pub last_update_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct DdnsStatus {
    inner: Arc<Mutex<BTreeMap<String, DdnsEntryStatus>>>,
}

impl DdnsStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, entries: &BTreeMap<String, DdnsConfig>) {
        let mut guard = self.inner.lock().expect("ddns status lock");
        guard.retain(|k, _| entries.contains_key(k));
        for (name, cfg) in entries {
            guard
                .entry(name.clone())
                .and_modify(|s| {
                    s.provider = cfg.provider;
                    s.hostname = cfg.hostname.clone();
                })
                .or_insert_with(|| DdnsEntryStatus {
                    name: name.clone(),
                    provider: cfg.provider,
                    hostname: cfg.hostname.clone(),
                    last_ip: None,
                    last_update_unix: None,
                    last_error: None,
                });
        }
    }

    pub fn last_ip(&self, name: &str) -> Option<String> {
        self.inner
            .lock()
            .expect("ddns status lock")
            .get(name)
            .and_then(|s| s.last_ip.clone())
    }

    pub fn record_success(&self, name: &str, ip: &str) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Some(entry) = self.inner.lock().expect("ddns status lock").get_mut(name) {
            entry.last_ip = Some(ip.to_owned());
            entry.last_update_unix = Some(now_unix);
            entry.last_error = None;
        }
    }

    pub fn record_error(&self, name: &str, err: String) {
        if let Some(entry) = self.inner.lock().expect("ddns status lock").get_mut(name) {
            entry.last_error = Some(err);
        }
    }

    pub fn list(&self) -> Vec<DdnsEntryStatus> {
        self.inner
            .lock()
            .expect("ddns status lock")
            .values()
            .cloned()
            .collect()
    }
}

pub async fn run_ddns_updater(
    entries: BTreeMap<String, DdnsConfig>,
    status: DdnsStatus,
    logger: LogRingBuffer,
) {
    if entries.is_empty() {
        return;
    }

    let min_interval = entries
        .values()
        .map(|e| e.interval_secs.max(30))
        .min()
        .unwrap_or(300);

    loop {
        let public_ip = tokio::task::spawn_blocking(detect_public_ipv4).await;
        let ip = match public_ip {
            Ok(Ok(ip)) => ip,
            Ok(Err(err)) => {
                logger.warn("ddns", format!("failed to detect public IP: {err}"));
                sleep(Duration::from_secs(60)).await;
                continue;
            }
            Err(_) => {
                sleep(Duration::from_secs(60)).await;
                continue;
            }
        };

        for (name, cfg) in &entries {
            if status.last_ip(name).as_deref() == Some(ip.as_str()) {
                continue;
            }
            let cfg_clone = cfg.clone();
            let ip_clone = ip.clone();
            match tokio::task::spawn_blocking(move || update_ddns_entry(&cfg_clone, &ip_clone)).await
            {
                Ok(Ok(())) => {
                    status.record_success(name, &ip);
                    logger.info(
                        "ddns",
                        format!(
                            "updated DDNS `{name}` ({}) -> {ip}",
                            cfg.hostname.as_deref().unwrap_or("-")
                        ),
                    );
                }
                Ok(Err(err)) => {
                    status.record_error(name, err.clone());
                    logger.warn("ddns", format!("DDNS `{name}` update failed: {err}"));
                }
                Err(_) => {}
            }
        }

        sleep(Duration::from_secs(min_interval)).await;
    }
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(15))
        .build()
}

fn detect_public_ipv4() -> Result<String, String> {
    let agent = http_agent();
    for url in ["https://api.ipify.org", "https://ipv4.icanhazip.com"] {
        if let Ok(resp) = agent.get(url).call()
            && let Ok(body) = resp.into_string()
        {
            let trimmed = body.trim();
            if trimmed.parse::<Ipv4Addr>().is_ok() {
                return Ok(trimmed.to_owned());
            }
        }
    }
    Err("all public IP lookup endpoints failed".into())
}

pub fn format_generic_ddns_url(template: &str, hostname: Option<&str>, ip: &str) -> String {
    if template.contains("{ip}") || template.contains("{hostname}") {
        template
            .replace("{ip}", ip)
            .replace("{hostname}", hostname.unwrap_or(""))
    } else {
        let sep = if template.contains('?') { '&' } else { '?' };
        match hostname {
            Some(h) => format!("{template}{sep}hostname={h}&myip={ip}"),
            None => format!("{template}{sep}myip={ip}"),
        }
    }
}

fn update_ddns_entry(cfg: &DdnsConfig, ip: &str) -> Result<(), String> {
    let agent = http_agent();
    match cfg.provider {
        DdnsProvider::Duckdns => {
            let domain = cfg
                .hostname
                .as_deref()
                .ok_or_else(|| "missing hostname".to_owned())?
                .trim_end_matches(".duckdns.org");
            let token = cfg
                .token
                .as_deref()
                .ok_or_else(|| "missing token".to_owned())?;
            let url = format!("https://www.duckdns.org/update?domains={domain}&token={token}&ip={ip}");
            let body = agent
                .get(&url)
                .call()
                .map_err(|e| format!("duckdns request: {e}"))?
                .into_string()
                .map_err(|e| format!("duckdns read: {e}"))?;
            if !body.trim().starts_with("OK") {
                return Err(format!("duckdns rejected update: {}", body.trim()));
            }
            Ok(())
        }
        DdnsProvider::Generic => {
            let tpl = cfg
                .url
                .as_deref()
                .ok_or_else(|| "missing url".to_owned())?;
            let url = format_generic_ddns_url(tpl, cfg.hostname.as_deref(), ip);
            let mut req = agent.get(&url);
            if let Some(tok) = &cfg.token {
                req = req.set("Authorization", &format!("Bearer {tok}"));
            }
            let resp = req.call().map_err(|e| format!("generic ddns: {e}"))?;
            if resp.status() >= 400 {
                return Err(format!("HTTP {}", resp.status()));
            }
            Ok(())
        }
        DdnsProvider::Cloudflare => {
            let hostname = cfg
                .hostname
                .as_deref()
                .ok_or_else(|| "missing hostname".to_owned())?;
            let token = cfg
                .token
                .as_deref()
                .ok_or_else(|| "missing token".to_owned())?;
            let auth = format!("Bearer {token}");

            let zone_id = resolve_cloudflare_zone_id(&agent, &auth, cfg.zone.as_deref(), hostname)?;

            let list_url = format!(
                "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records?type=A&name={hostname}"
            );
            let list_body = agent
                .get(&list_url)
                .set("Authorization", &auth)
                .call()
                .map_err(|e| format!("cloudflare list records: {e}"))?
                .into_string()
                .map_err(|e| format!("cloudflare list read: {e}"))?;
            let list_json: serde_json::Value = serde_json::from_str(&list_body)
                .map_err(|e| format!("cloudflare list json: {e}"))?;

            let record_id = list_json["result"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|rec| rec["id"].as_str())
                .map(str::to_owned);

            let body = serde_json::json!({
                "type": "A",
                "name": hostname,
                "content": ip,
                "ttl": 120,
                "proxied": false,
            })
            .to_string();

            let resp_body = if let Some(id) = record_id {
                let put_url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records/{id}"
                );
                agent
                    .put(&put_url)
                    .set("Authorization", &auth)
                    .set("Content-Type", "application/json")
                    .send_string(&body)
                    .map_err(|e| format!("cloudflare update: {e}"))?
                    .into_string()
                    .map_err(|e| format!("cloudflare update read: {e}"))?
            } else {
                let post_url = format!(
                    "https://api.cloudflare.com/client/v4/zones/{zone_id}/dns_records"
                );
                agent
                    .post(&post_url)
                    .set("Authorization", &auth)
                    .set("Content-Type", "application/json")
                    .send_string(&body)
                    .map_err(|e| format!("cloudflare create: {e}"))?
                    .into_string()
                    .map_err(|e| format!("cloudflare create read: {e}"))?
            };
            let resp_json: serde_json::Value = serde_json::from_str(&resp_body)
                .map_err(|e| format!("cloudflare response json: {e}"))?;

            if resp_json["success"].as_bool() != Some(true) {
                return Err(format!("cloudflare API error: {}", resp_json["errors"]));
            }
            Ok(())
        }
    }
}

fn resolve_cloudflare_zone_id(
    agent: &ureq::Agent,
    auth: &str,
    zone_cfg: Option<&str>,
    hostname: &str,
) -> Result<String, String> {
    if let Some(z) = zone_cfg
        && z.len() == 32
        && z.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Ok(z.to_owned());
    }
    let zone_name = zone_cfg.map(str::to_owned).unwrap_or_else(|| {
        let parts: Vec<&str> = hostname.split('.').collect();
        if parts.len() >= 2 {
            parts[parts.len() - 2..].join(".")
        } else {
            hostname.to_owned()
        }
    });
    let url = format!("https://api.cloudflare.com/client/v4/zones?name={zone_name}");
    let body = agent
        .get(&url)
        .set("Authorization", auth)
        .call()
        .map_err(|e| format!("cloudflare zone lookup: {e}"))?
        .into_string()
        .map_err(|e| format!("cloudflare zone read: {e}"))?;
    let json: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| format!("cloudflare zone json: {e}"))?;
    json["result"]
        .as_array()
        .and_then(|arr| arr.first())
        .and_then(|z| z["id"].as_str())
        .map(str::to_owned)
        .ok_or_else(|| format!("cloudflare zone `{zone_name}` not found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_generic_ddns_urls() {
        assert_eq!(
            format_generic_ddns_url(
                "https://ddns.example.com/update?host={hostname}&ip={ip}",
                Some("gw.example.com"),
                "203.0.113.10"
            ),
            "https://ddns.example.com/update?host=gw.example.com&ip=203.0.113.10"
        );
        assert_eq!(
            format_generic_ddns_url(
                "https://ddns.example.com/nic/update",
                Some("gw.example.com"),
                "203.0.113.10"
            ),
            "https://ddns.example.com/nic/update?hostname=gw.example.com&myip=203.0.113.10"
        );
    }
}
