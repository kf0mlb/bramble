//! Built-in DNS forwarder with automatic DHCP lease hostname resolution.

use std::collections::HashSet;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bramble_config::Config;
use tokio::net::UdpSocket;
use tokio::time::{sleep, timeout};

use crate::ServiceError;
use crate::lease::LeaseTable;
use crate::syslog::LogRingBuffer;

/// Live DNS RPZ / blocklist sinkhole state shared between the forwarder and CLI.
#[derive(Debug, Clone, Default)]
pub struct DnsBlocklist {
    domains: Arc<RwLock<HashSet<String>>>,
    blocked_queries: Arc<AtomicU64>,
    meta: Arc<Mutex<DnsBlocklistMeta>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsBlocklistMeta {
    pub domain_count: usize,
    pub urls: Vec<String>,
    pub last_refresh_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsBlocklistSnapshot {
    pub domain_count: usize,
    pub blocked_queries: u64,
    pub urls: Vec<String>,
    pub last_refresh_unix: Option<u64>,
    pub last_error: Option<String>,
}

impl DnsBlocklist {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_domains(&self, set: HashSet<String>, urls: Vec<String>, refreshed: bool) {
        let count = set.len();
        *self.domains.write().expect("dns blocklist write lock") = set;
        let mut meta = self.meta.lock().expect("dns blocklist meta lock");
        meta.domain_count = count;
        meta.urls = urls;
        if refreshed {
            meta.last_refresh_unix = Some(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            );
            meta.last_error = None;
        }
    }

    pub fn record_error(&self, err: String) {
        self.meta.lock().expect("dns blocklist meta lock").last_error = Some(err);
    }

    pub fn is_blocked(&self, qname: &str) -> bool {
        let norm = qname.trim().trim_end_matches('.').to_ascii_lowercase();
        if norm.is_empty() {
            return false;
        }
        let guard = self.domains.read().expect("dns blocklist read lock");
        if guard.is_empty() {
            return false;
        }
        let mut cur = norm.as_str();
        loop {
            if guard.contains(cur) {
                return true;
            }
            let Some((_, rest)) = cur.split_once('.') else {
                return false;
            };
            cur = rest;
        }
    }

    pub fn inc_blocked(&self) {
        self.blocked_queries.fetch_add(1, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> DnsBlocklistSnapshot {
        let meta = self.meta.lock().expect("dns blocklist meta lock");
        DnsBlocklistSnapshot {
            domain_count: meta.domain_count,
            blocked_queries: self.blocked_queries.load(Ordering::Relaxed),
            urls: meta.urls.clone(),
            last_refresh_unix: meta.last_refresh_unix,
            last_error: meta.last_error.clone(),
        }
    }
}

/// Parse hosts-file, plain-domain, Adblock (`||domain^`), or RPZ (`domain CNAME .`) lines.
pub fn parse_blocklist_text(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    for raw_line in text.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('!') || line.starts_with('[') || line.starts_with(';') {
            continue;
        }
        let candidate = if let Some(inner) = line.strip_prefix("||") {
            inner.split(['^', '/', '$']).next().unwrap_or("")
        } else {
            let mut parts = line.split_whitespace();
            let first = parts.next().unwrap_or("");
            match first {
                "0.0.0.0" | "127.0.0.1" | "::" | "::1" => parts.next().unwrap_or(""),
                _ => first.strip_prefix("*.").unwrap_or(first),
            }
        };
        let dom = candidate.trim().trim_end_matches('.').to_ascii_lowercase();
        if !dom.is_empty()
            && dom != "localhost"
            && dom != "localhost.localdomain"
            && dom.contains('.')
            && !dom.contains('*')
        {
            set.insert(dom);
        }
    }
    set
}

/// Build a sinkhole DNS response (`0.0.0.0` for A, `::` for AAAA, NXDOMAIN otherwise).
pub fn build_sinkhole_response(query: &[u8], qtype: u16, q_end: usize) -> Vec<u8> {
    match qtype {
        1 => build_a_response(query, q_end, Ipv4Addr::UNSPECIFIED),
        28 => {
            let mut resp = Vec::with_capacity(q_end + 28);
            resp.extend_from_slice(&query[..q_end]);
            resp[2] = (query[2] & 0x01) | 0x84;
            resp[3] = 0x80;
            resp[6..8].copy_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&28u16.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&16u16.to_be_bytes());
            resp.extend_from_slice(&Ipv6Addr::UNSPECIFIED.octets());
            resp
        }
        _ => {
            let mut resp = query[..q_end].to_vec();
            resp[2] = (query[2] & 0x01) | 0x84;
            resp[3] = 0x83; // NXDOMAIN
            resp
        }
    }
}

/// Periodically download and refresh configured DNS blocklists.
pub async fn run_blocklist_refresher(
    static_domains: Vec<String>,
    urls: Vec<String>,
    refresh_hours: u64,
    blocklist: DnsBlocklist,
    logger: LogRingBuffer,
) {
    let base: HashSet<String> = static_domains
        .iter()
        .map(|s| s.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    blocklist.set_domains(base.clone(), urls.clone(), urls.is_empty());
    if urls.is_empty() {
        return;
    }

    let retry_secs = [5u64, 15, 30, 60];
    let mut failures = 0usize;
    loop {
        let urls_clone = urls.clone();
        let res = tokio::task::spawn_blocking(move || fetch_all_blocklists(&urls_clone)).await;
        match res {
            Ok(Ok(mut merged)) => {
                merged.extend(base.iter().cloned());
                let total = merged.len();
                blocklist.set_domains(merged, urls.clone(), true);
                logger.info("dns", format!("loaded {total} blocked domains"));
                failures = 0;
                sleep(Duration::from_secs(refresh_hours.max(1) * 3600)).await;
            }
            Ok(Err(err)) => {
                blocklist.record_error(err.clone());
                logger.warn("dns", format!("blocklist refresh failed: {err}"));
                let delay = retry_secs[failures.min(retry_secs.len() - 1)];
                failures += 1;
                sleep(Duration::from_secs(delay)).await;
            }
            Err(_) => {
                sleep(Duration::from_secs(30)).await;
            }
        }
    }
}

fn fetch_all_blocklists(urls: &[String]) -> Result<HashSet<String>, String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(20))
        .build();
    let mut merged = HashSet::new();
    for url in urls {
        let resp = agent
            .get(url)
            .call()
            .map_err(|e| format!("fetch `{url}`: {e}"))?;
        let mut text = String::new();
        resp.into_reader()
            .take(32 * 1024 * 1024)
            .read_to_string(&mut text)
            .map_err(|e| format!("read `{url}`: {e}"))?;
        merged.extend(parse_blocklist_text(&text));
    }
    Ok(merged)
}

/// Extract the queried QNAME (e.g. `nas.home.arpa`) and QTYPE from a raw DNS packet.
pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if i + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[i..i + len]).into_owned());
        i += len;
    }
    if i + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    let q_end = i + 4;
    Some((labels.join("."), qtype, q_end))
}

/// Build an A-record DNS response for `query` pointing to `ip`.
pub fn build_a_response(query: &[u8], q_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&query[..q_end]);
    // Set QR=1 (response), AA=1 (authoritative), keep RD, set RA=1
    resp[2] = (query[2] & 0x01) | 0x84;
    resp[3] = 0x80;
    // ANCOUNT = 1
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    // Answer: pointer to QNAME at offset 12 (0xC00C), TYPE A (1), CLASS IN (1), TTL 60s, RDLENGTH 4
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    resp
}

/// Try to resolve a DNS query locally from active DHCP leases.
pub fn resolve_local(
    query: &[u8],
    domain: Option<&str>,
    leases: &LeaseTable,
) -> Option<Vec<u8>> {
    let (qname, qtype, q_end) = parse_dns_question(query)?;
    // Only answer A (1) queries locally.
    if qtype != 1 {
        return None;
    }
    let short_name = match domain {
        Some(d) => qname
            .strip_suffix(&format!(".{d}"))
            .unwrap_or(qname.as_str()),
        None => qname.as_str(),
    };
    let ip = leases.find_by_hostname(short_name)?;
    Some(build_a_response(query, q_end, ip))
}

/// Forward a raw DNS query through `upstreams` in priority order, failing over
/// on timeout, I/O error, or `SERVFAIL`/`REFUSED` responses.
pub async fn forward_query_ordered(
    query: &[u8],
    upstreams: &[SocketAddr],
    per_server_timeout: Duration,
) -> Option<Vec<u8>> {
    if query.len() < 2 {
        return None;
    }
    let mut fallback_error_resp: Option<Vec<u8>> = None;

    for &upstream_addr in upstreams {
        let bind_addr = if upstream_addr.is_ipv6() {
            "[::]:0"
        } else {
            "0.0.0.0:0"
        };
        let Ok(up) = UdpSocket::bind(bind_addr).await else {
            continue;
        };
        if up.send_to(query, upstream_addr).await.is_err() {
            continue;
        }
        let mut resp = [0u8; 1500];
        let Ok(Ok((rlen, _))) = timeout(per_server_timeout, up.recv_from(&mut resp)).await else {
            continue;
        };
        if rlen < 12 || resp[0..2] != query[0..2] {
            continue;
        }
        let rcode = resp[3] & 0x0F;
        if rcode == 2 || rcode == 5 {
            // SERVFAIL or REFUSED: try next upstream, keep as fallback if all fail.
            if fallback_error_resp.is_none() {
                fallback_error_resp = Some(resp[..rlen].to_vec());
            }
            continue;
        }
        return Some(resp[..rlen].to_vec());
    }

    fallback_error_resp
}

/// Run the DNS forwarder on the configured listen addresses.
pub async fn run_dns_forwarder(
    config: &Config,
    leases: LeaseTable,
    blocklist: DnsBlocklist,
) -> Result<(), ServiceError> {
    let dns = &config.service.dns_forwarder;
    if dns.listen_address.is_empty() || dns.upstream.is_empty() {
        return Ok(());
    }

    let mut listen_ips = Vec::with_capacity(dns.listen_address.len());
    for addr in &dns.listen_address {
        let ip: IpAddr = addr
            .parse()
            .map_err(|e| ServiceError::Config(format!("invalid dns listen address `{addr}`: {e}")))?;
        listen_ips.push(ip);
    }

    let mut upstream_addrs = Vec::with_capacity(dns.upstream.len());
    for addr in &dns.upstream {
        let ip: IpAddr = addr
            .parse()
            .map_err(|e| ServiceError::Config(format!("invalid dns upstream `{addr}`: {e}")))?;
        upstream_addrs.push(SocketAddr::new(ip, 53));
    }

    let upstreams = Arc::new(upstream_addrs);
    let domain = config.system.domain_name.clone();
    let register_leases = dns.register_dhcp_leases;

    let mut sockets = Vec::with_capacity(listen_ips.len());
    for listen_ip in listen_ips {
        sockets.push(Arc::new(UdpSocket::bind(SocketAddr::new(listen_ip, 53)).await?));
    }

    let mut listeners = tokio::task::JoinSet::new();
    for sock in sockets {
        let upstreams = Arc::clone(&upstreams);
        let leases = leases.clone();
        let domain = domain.clone();
        let blocklist = blocklist.clone();
        listeners.spawn(async move {
            let mut buf = [0u8; 1500];
            loop {
                let Ok((len, client)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = buf[..len].to_vec();
                if let Some((qname, qtype, q_end)) = parse_dns_question(&query)
                    && blocklist.is_blocked(&qname)
                {
                    blocklist.inc_blocked();
                    let resp = build_sinkhole_response(&query, qtype, q_end);
                    let _ = sock.send_to(&resp, client).await;
                    continue;
                }
                if register_leases
                    && let Some(local_resp) = resolve_local(&query, domain.as_deref(), &leases)
                {
                    let _ = sock.send_to(&local_resp, client).await;
                    continue;
                }

                let sock_reply = Arc::clone(&sock);
                let upstreams_ref = Arc::clone(&upstreams);
                tokio::spawn(async move {
                    if let Some(resp) =
                        forward_query_ordered(&query, &upstreams_ref, Duration::from_secs(2)).await
                    {
                        let _ = sock_reply.send_to(&resp, client).await;
                    }
                });
            }
        });
    }

    while listeners.join_next().await.is_some() {}
    Ok(())
}
