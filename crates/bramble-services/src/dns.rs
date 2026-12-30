//! Built-in DNS forwarder with automatic DHCP lease hostname resolution.

use std::collections::{BTreeMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bramble_config::Config;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::{sleep, timeout};

use crate::ServiceError;
use crate::lease::LeaseTable;
use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone)]
struct CachedRemoteBlocklist {
    urls: Vec<String>,
    domains: HashSet<String>,
    fetched_at: Instant,
}

/// Live DNS RPZ / blocklist sinkhole state shared between the forwarder and CLI.
#[derive(Debug, Clone, Default)]
pub struct DnsBlocklist {
    domains: Arc<RwLock<HashSet<String>>>,
    blocked_queries: Arc<AtomicU64>,
    meta: Arc<Mutex<DnsBlocklistMeta>>,
    cached_remote: Arc<Mutex<Option<CachedRemoteBlocklist>>>,
    refresh_notify: Arc<Notify>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsBlocklistMeta {
    pub domain_count: usize,
    pub urls: Vec<String>,
    pub url_counts: BTreeMap<String, usize>,
    pub last_refresh_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DnsBlocklistSnapshot {
    pub domain_count: usize,
    pub blocked_queries: u64,
    pub urls: Vec<String>,
    pub url_counts: BTreeMap<String, usize>,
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

    pub fn set_url_counts(&self, counts: BTreeMap<String, usize>) {
        self.meta.lock().expect("dns blocklist meta lock").url_counts = counts;
    }

    pub fn trigger_refresh(&self) {
        self.clear_cached_remote();
        self.refresh_notify.notify_one();
    }

    pub fn record_error(&self, err: String) {
        self.meta.lock().expect("dns blocklist meta lock").last_error = Some(err);
    }

    fn get_cached_remote(&self, urls: &[String]) -> Option<(HashSet<String>, Instant)> {
        let guard = self.cached_remote.lock().expect("dns blocklist cache lock");
        guard
            .as_ref()
            .filter(|c| c.urls == urls)
            .map(|c| (c.domains.clone(), c.fetched_at))
    }

    fn set_cached_remote(&self, urls: Vec<String>, domains: HashSet<String>, fetched_at: Instant) {
        *self.cached_remote.lock().expect("dns blocklist cache lock") =
            Some(CachedRemoteBlocklist {
                urls,
                domains,
                fetched_at,
            });
    }

    fn clear_cached_remote(&self) {
        *self.cached_remote.lock().expect("dns blocklist cache lock") = None;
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
            url_counts: meta.url_counts.clone(),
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
            resp[4..6].copy_from_slice(&1u16.to_be_bytes());
            resp[6..8].copy_from_slice(&1u16.to_be_bytes());
            resp[8..12].fill(0);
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
            resp[4..6].copy_from_slice(&1u16.to_be_bytes());
            resp[6..12].fill(0);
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
    if urls.is_empty() {
        blocklist.clear_cached_remote();
        blocklist.set_url_counts(BTreeMap::new());
        blocklist.set_domains(base, urls, true);
        return;
    }

    let refresh_dur = Duration::from_secs(refresh_hours.max(1) * 3600);
    if let Some((mut cached, fetched_at)) = blocklist.get_cached_remote(&urls) {
        // Reuse already-downloaded blocklists across unrelated commits (while immediately
        // applying any changes to `static_domains`) and wait out the remaining refresh timer.
        cached.extend(base.iter().cloned());
        blocklist.set_domains(cached, urls.clone(), false);
        let elapsed = fetched_at.elapsed();
        if elapsed < refresh_dur {
            tokio::select! {
                _ = sleep(refresh_dur - elapsed) => {}
                _ = blocklist.refresh_notify.notified() => {}
            }
        }
    } else {
        blocklist.set_domains(base.clone(), urls.clone(), false);
    }

    let retry_secs = [5u64, 15, 30, 60];
    let mut failures = 0usize;
    loop {
        let urls_clone = urls.clone();
        let res = tokio::task::spawn_blocking(move || fetch_all_blocklists(&urls_clone)).await;
        match res {
            Ok(Ok((fetched, url_counts))) => {
                blocklist.set_cached_remote(urls.clone(), fetched.clone(), Instant::now());
                blocklist.set_url_counts(url_counts);
                let mut merged = fetched;
                merged.extend(base.iter().cloned());
                let total = merged.len();
                blocklist.set_domains(merged, urls.clone(), true);
                logger.info("dns", format!("loaded {total} blocked domains"));
                failures = 0;
                tokio::select! {
                    _ = sleep(refresh_dur) => {}
                    _ = blocklist.refresh_notify.notified() => {}
                }
            }
            Ok(Err(err)) => {
                blocklist.record_error(err.clone());
                logger.warn("dns", format!("blocklist refresh failed: {err}"));
                let delay = retry_secs[failures.min(retry_secs.len() - 1)];
                failures += 1;
                tokio::select! {
                    _ = sleep(Duration::from_secs(delay)) => {}
                    _ = blocklist.refresh_notify.notified() => {}
                }
            }
            Err(_) => {
                tokio::select! {
                    _ = sleep(Duration::from_secs(30)) => {}
                    _ = blocklist.refresh_notify.notified() => {}
                }
            }
        }
    }
}

fn fetch_all_blocklists(
    urls: &[String],
) -> Result<(HashSet<String>, BTreeMap<String, usize>), String> {
    let agent = ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(5))
        .timeout_read(Duration::from_secs(20))
        .build();
    let mut merged = HashSet::new();
    let mut counts = BTreeMap::new();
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
        let parsed = parse_blocklist_text(&text);
        counts.insert(url.clone(), parsed.len());
        merged.extend(parsed);
    }
    Ok((merged, counts))
}

/// Extract the queried QNAME (e.g. `nas.home.arpa`) and QTYPE from a raw DNS packet.
///
/// Enforces RFC 1035 §2.3.4 / §4.1.1 bounds: `QR=0`, `OPCODE=0`, `QDCOUNT >= 1`,
/// label length `<= 63` (rejecting compression pointers in questions), total wire
/// QNAME length `<= 255`, and `QCLASS` IN (1) or ANY (255).
pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, u16, usize)> {
    if pkt.len() < 12 {
        return None;
    }
    let qr = (pkt[2] & 0x80) != 0;
    let opcode = (pkt[2] >> 3) & 0x0F;
    if qr || opcode != 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut labels = Vec::new();
    let mut i = 12;
    let mut wire_len = 0usize;
    while i < pkt.len() {
        let len = pkt[i] as usize;
        i += 1;
        if len == 0 {
            break;
        }
        if len > 63 {
            return None;
        }
        wire_len += 1 + len;
        if wire_len + 1 > 255 || i + len > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[i..i + len]).into_owned());
        i += len;
    }
    if i + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[i], pkt[i + 1]]);
    let qclass = u16::from_be_bytes([pkt[i + 2], pkt[i + 3]]);
    if qclass != 1 && qclass != 255 {
        return None;
    }
    let q_end = i + 4;
    Some((labels.join("."), qtype, q_end))
}

/// Build an RFC 1035 error response (e.g. `FORMERR=1`, `NOTIMP=4`) with zero RR counts.
pub fn build_error_response(query: &[u8], rcode: u8) -> Vec<u8> {
    if query.len() < 12 {
        return Vec::new();
    }
    let mut resp = query[..12].to_vec();
    // Set QR=1, preserve OPCODE and RD, clear AA and TC
    resp[2] = (query[2] & 0x79) | 0x80;
    // Set RA=1 and RCODE
    resp[3] = 0x80 | (rcode & 0x0F);
    // Clear QDCOUNT, ANCOUNT, NSCOUNT, ARCOUNT
    resp[4..12].fill(0);
    resp
}

/// Build an authoritative `NOERROR` / `NODATA` (`ANCOUNT=0`) response for a known local name.
pub fn build_nodata_response(query: &[u8], q_end: usize) -> Vec<u8> {
    let mut resp = query[..q_end].to_vec();
    resp[2] = (query[2] & 0x01) | 0x84;
    resp[3] = 0x80;
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..12].fill(0);
    resp
}

/// Build an A-record DNS response for `query` pointing to `ip`.
pub fn build_a_response(query: &[u8], q_end: usize, ip: Ipv4Addr) -> Vec<u8> {
    let mut resp = Vec::with_capacity(q_end + 16);
    resp.extend_from_slice(&query[..q_end]);
    // Set QR=1 (response), AA=1 (authoritative), keep RD, set RA=1
    resp[2] = (query[2] & 0x01) | 0x84;
    resp[3] = 0x80;
    // QDCOUNT = 1, ANCOUNT = 1, NSCOUNT = 0, ARCOUNT = 0 (strip EDNS0 OPT count)
    resp[4..6].copy_from_slice(&1u16.to_be_bytes());
    resp[6..8].copy_from_slice(&1u16.to_be_bytes());
    resp[8..12].fill(0);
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
///
/// Returns an `A` record for `QTYPE=A`, or an authoritative `NODATA` response
/// when the hostname matches a local lease for other query types (preventing
/// local names from leaking upstream per RFC 4074).
pub fn resolve_local(
    query: &[u8],
    domain: Option<&str>,
    leases: &LeaseTable,
) -> Option<Vec<u8>> {
    let (qname, qtype, q_end) = parse_dns_question(query)?;
    let short_name = match domain {
        Some(d) => {
            let q_lower = qname.to_ascii_lowercase();
            let suffix = format!(".{}", d.to_ascii_lowercase());
            if q_lower.ends_with(&suffix) {
                &qname[..qname.len() - suffix.len()]
            } else {
                qname.as_str()
            }
        }
        None => qname.as_str(),
    };
    let ip = leases.find_by_hostname(short_name)?;
    if qtype == 1 {
        Some(build_a_response(query, q_end, ip))
    } else {
        Some(build_nodata_response(query, q_end))
    }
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
        let mut resp = [0u8; 4096];
        let Ok(Ok((rlen, _))) = timeout(per_server_timeout, up.recv_from(&mut resp)).await else {
            continue;
        };
        if rlen < 12 || resp[0..2] != query[0..2] || (resp[2] & 0x80) == 0 {
            continue;
        }
        // RFC 5625 / RFC 7766: if TC (Truncated) is set, retry over TCP/53 to this upstream.
        let pkt = if (resp[2] & 0x02) != 0 {
            forward_query_tcp(query, upstream_addr, per_server_timeout)
                .await
                .unwrap_or_else(|| resp[..rlen].to_vec())
        } else {
            resp[..rlen].to_vec()
        };
        let rcode = pkt[3] & 0x0F;
        if rcode == 2 || rcode == 5 {
            // SERVFAIL or REFUSED: try next upstream, keep as fallback if all fail.
            if fallback_error_resp.is_none() {
                fallback_error_resp = Some(pkt);
            }
            continue;
        }
        return Some(pkt);
    }

    fallback_error_resp
}

/// Forward a DNS query over TCP/53 (2-byte big-endian length prefix per RFC 1035 §4.2.2).
async fn forward_query_tcp(
    query: &[u8],
    upstream_addr: SocketAddr,
    per_server_timeout: Duration,
) -> Option<Vec<u8>> {
    let len_u16 = u16::try_from(query.len()).ok()?;
    let fut = async {
        let mut stream = TcpStream::connect(upstream_addr).await.ok()?;
        stream.write_all(&len_u16.to_be_bytes()).await.ok()?;
        stream.write_all(query).await.ok()?;
        let mut len_buf = [0u8; 2];
        stream.read_exact(&mut len_buf).await.ok()?;
        let resp_len = u16::from_be_bytes(len_buf) as usize;
        if resp_len < 12 {
            return None;
        }
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await.ok()?;
        if resp[0..2] != query[0..2] || (resp[2] & 0x80) == 0 {
            return None;
        }
        Some(resp)
    };
    timeout(per_server_timeout, fut).await.ok().flatten()
}

/// Process a single DNS query packet (shared by UDP/53 and TCP/53 listeners).
async fn handle_dns_query(
    query: &[u8],
    register_leases: bool,
    domain: Option<&str>,
    leases: &LeaseTable,
    blocklist: &DnsBlocklist,
    upstreams: &[SocketAddr],
) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    // RFC 1035 §4.1.1: ignore packets with QR=1 (responses).
    if (query[2] & 0x80) != 0 {
        return None;
    }
    let opcode = (query[2] >> 3) & 0x0F;
    if opcode != 0 {
        return Some(build_error_response(query, 4)); // NOTIMP
    }
    let Some((qname, qtype, q_end)) = parse_dns_question(query) else {
        return Some(build_error_response(query, 1)); // FORMERR
    };
    if blocklist.is_blocked(&qname) {
        blocklist.inc_blocked();
        return Some(build_sinkhole_response(query, qtype, q_end));
    }
    if register_leases
        && let Some(local_resp) = resolve_local(query, domain, leases)
    {
        return Some(local_resp);
    }
    forward_query_ordered(query, upstreams, Duration::from_secs(2)).await
}

#[cfg(target_os = "linux")]
fn bind_dns_socket(addr: SocketAddr, is_tcp: bool) -> std::io::Result<socket2::Socket> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::os::unix::io::AsRawFd;
    let (ty, proto) = if is_tcp {
        (Type::STREAM, Protocol::TCP)
    } else {
        (Type::DGRAM, Protocol::UDP)
    };
    let sock = Socket::new(Domain::for_address(addr), ty, Some(proto))?;
    sock.set_nonblocking(true)?;
    sock.set_reuse_address(true)?;
    // Allow binding VRRP virtual IPs before the VIP is promoted on this node.
    let freebind: libc::c_int = 1;
    unsafe {
        let (level, opt) = if addr.is_ipv4() {
            (libc::SOL_IP, libc::IP_FREEBIND)
        } else {
            (libc::SOL_IPV6, libc::IPV6_FREEBIND)
        };
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            opt,
            (&freebind as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
    sock.bind(&addr.into())?;
    if is_tcp {
        sock.listen(128)?;
    }
    Ok(sock)
}

async fn bind_dns_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    #[cfg(target_os = "linux")]
    {
        let std_sock: std::net::UdpSocket = bind_dns_socket(addr, false)?.into();
        UdpSocket::from_std(std_sock)
    }
    #[cfg(not(target_os = "linux"))]
    {
        UdpSocket::bind(addr).await
    }
}

async fn bind_dns_tcp(addr: SocketAddr) -> std::io::Result<TcpListener> {
    #[cfg(target_os = "linux")]
    {
        let std_sock: std::net::TcpListener = bind_dns_socket(addr, true)?.into();
        TcpListener::from_std(std_sock)
    }
    #[cfg(not(target_os = "linux"))]
    {
        TcpListener::bind(addr).await
    }
}

/// Resolve all IPv4/IPv6 addresses assigned to `ifname` from config (and live kernel state on Linux).
pub fn resolve_interface_listen_ips(config: &Config, ifname: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let mut push_cidr = |raw: &str| {
        if raw.eq_ignore_ascii_case("dhcp") {
            return;
        }
        let ip_part = raw.split('/').next().unwrap_or(raw).trim();
        if let Ok(ip) = ip_part.parse::<IpAddr>()
            && !ips.contains(&ip)
        {
            ips.push(ip);
        }
    };

    if let Some((parent, vid_str)) = ifname.split_once('.')
        && let Ok(vid) = vid_str.parse::<u16>()
    {
        if let Some(eth) = config.interfaces.ethernet.get(parent)
            && let Some(vlan) = eth.vif.get(&vid)
        {
            for a in &vlan.address {
                push_cidr(a);
            }
        }
        if let Some(bond) = config.interfaces.bonding.get(parent)
            && let Some(vlan) = bond.vif.get(&vid)
        {
            for a in &vlan.address {
                push_cidr(a);
            }
        }
    } else {
        if let Some(eth) = config.interfaces.ethernet.get(ifname) {
            for a in &eth.address {
                push_cidr(a);
            }
        }
        if let Some(bond) = config.interfaces.bonding.get(ifname) {
            for a in &bond.address {
                push_cidr(a);
            }
        }
        if let Some(br) = config.interfaces.bridge.get(ifname) {
            for a in &br.address {
                push_cidr(a);
            }
        }
        if let Some(wg) = config.interfaces.wireguard.get(ifname) {
            for a in &wg.address {
                push_cidr(a);
            }
        }
        if let Some(lo) = config.interfaces.loopback.get(ifname) {
            for a in &lo.address {
                push_cidr(a);
            }
        }
        if let Some(vti) = config.interfaces.vti.get(ifname) {
            for a in &vti.address {
                push_cidr(a);
            }
        }
        if let Some(gre) = config.interfaces.gre.get(ifname) {
            for a in &gre.address {
                push_cidr(a);
            }
        }
        if let Some(vx) = config.interfaces.vxlan.get(ifname) {
            for a in &vx.address {
                push_cidr(a);
            }
        }
    }

    if let Ok(live_ifs) = bramble_dataplane::query_interfaces()
        && let Some(live) = live_ifs.into_iter().find(|i| i.name == ifname)
    {
        for a in &live.addresses {
            push_cidr(a);
        }
    }
    ips
}

/// Run the DNS forwarder on the configured listen addresses & interfaces (UDP/53 and TCP/53 per RFC 5625/7766).
pub async fn run_dns_forwarder(
    config: &Config,
    leases: LeaseTable,
    blocklist: DnsBlocklist,
) -> Result<(), ServiceError> {
    let dns = &config.service.dns_forwarder;
    if (dns.listen_address.is_empty() && dns.listen_interface.is_empty()) || dns.upstream.is_empty()
    {
        return Ok(());
    }

    let mut listen_ips = Vec::with_capacity(dns.listen_address.len() + dns.listen_interface.len());
    for addr in &dns.listen_address {
        let ip: IpAddr = addr
            .parse()
            .map_err(|e| ServiceError::Config(format!("invalid dns listen address `{addr}`: {e}")))?;
        if !listen_ips.contains(&ip) {
            listen_ips.push(ip);
        }
    }
    for iface in &dns.listen_interface {
        for ip in resolve_interface_listen_ips(config, iface) {
            if matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80) {
                continue;
            }
            if !listen_ips.contains(&ip) {
                listen_ips.push(ip);
            }
        }
    }
    if listen_ips.is_empty() {
        return Ok(());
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

    let mut udp_sockets = Vec::with_capacity(listen_ips.len());
    let mut tcp_listeners = Vec::with_capacity(listen_ips.len());
    for listen_ip in listen_ips {
        let addr = SocketAddr::new(listen_ip, 53);
        udp_sockets.push(Arc::new(bind_dns_udp(addr).await?));
        tcp_listeners.push(bind_dns_tcp(addr).await?);
    }

    let mut listeners = tokio::task::JoinSet::new();
    for sock in udp_sockets {
        let upstreams = Arc::clone(&upstreams);
        let leases = leases.clone();
        let domain = domain.clone();
        let blocklist = blocklist.clone();
        listeners.spawn(async move {
            let mut buf = [0u8; 4096];
            loop {
                let Ok((len, client)) = sock.recv_from(&mut buf).await else {
                    break;
                };
                let query = buf[..len].to_vec();
                let sock_reply = Arc::clone(&sock);
                let upstreams_ref = Arc::clone(&upstreams);
                let leases_ref = leases.clone();
                let domain_ref = domain.clone();
                let blocklist_ref = blocklist.clone();
                tokio::spawn(async move {
                    if let Some(resp) = handle_dns_query(
                        &query,
                        register_leases,
                        domain_ref.as_deref(),
                        &leases_ref,
                        &blocklist_ref,
                        &upstreams_ref,
                    )
                    .await
                    {
                        let _ = sock_reply.send_to(&resp, client).await;
                    }
                });
            }
        });
    }

    for tcp in tcp_listeners {
        let upstreams = Arc::clone(&upstreams);
        let leases = leases.clone();
        let domain = domain.clone();
        let blocklist = blocklist.clone();
        listeners.spawn(async move {
            loop {
                let Ok((mut stream, _client)) = tcp.accept().await else {
                    break;
                };
                let upstreams_ref = Arc::clone(&upstreams);
                let leases_ref = leases.clone();
                let domain_ref = domain.clone();
                let blocklist_ref = blocklist.clone();
                tokio::spawn(async move {
                    let mut len_buf = [0u8; 2];
                    loop {
                        let Ok(Ok(_)) =
                            timeout(Duration::from_secs(10), stream.read_exact(&mut len_buf)).await
                        else {
                            break;
                        };
                        let qlen = u16::from_be_bytes(len_buf) as usize;
                        if qlen == 0 {
                            break;
                        }
                        let mut query = vec![0u8; qlen];
                        if timeout(Duration::from_secs(5), stream.read_exact(&mut query))
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if let Some(resp) = handle_dns_query(
                            &query,
                            register_leases,
                            domain_ref.as_deref(),
                            &leases_ref,
                            &blocklist_ref,
                            &upstreams_ref,
                        )
                        .await
                            && let Ok(rlen) = u16::try_from(resp.len())
                        {
                            if stream.write_all(&rlen.to_be_bytes()).await.is_err()
                                || stream.write_all(&resp).await.is_err()
                            {
                                break;
                            }
                        }
                    }
                });
            }
        });
    }

    while listeners.join_next().await.is_some() {}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_query(id: u16, labels: &[&str], qtype: u16, add_edns0_opt: bool) -> Vec<u8> {
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&id.to_be_bytes());
        pkt.extend_from_slice(&[0x01, 0x00]); // RD=1
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
        pkt.extend_from_slice(&0u16.to_be_bytes()); // ANCOUNT=0
        pkt.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT=0
        pkt.extend_from_slice(&(if add_edns0_opt { 1u16 } else { 0u16 }).to_be_bytes()); // ARCOUNT
        for label in labels {
            pkt.push(label.len() as u8);
            pkt.extend_from_slice(label.as_bytes());
        }
        pkt.push(0);
        pkt.extend_from_slice(&qtype.to_be_bytes());
        pkt.extend_from_slice(&1u16.to_be_bytes()); // QCLASS=IN
        if add_edns0_opt {
            // Minimal EDNS0 OPT RR: root(0), TYPE=41, UDP size=4096, ext-rcode=0, RDLEN=0
            pkt.push(0);
            pkt.extend_from_slice(&41u16.to_be_bytes());
            pkt.extend_from_slice(&4096u16.to_be_bytes());
            pkt.extend_from_slice(&0u32.to_be_bytes());
            pkt.extend_from_slice(&0u16.to_be_bytes());
        }
        pkt
    }

    #[test]
    fn edns0_arcount_is_zeroed_in_local_and_sinkhole_responses() {
        let query = build_query(0xABCD, &["ads", "example", "com"], 1, true);
        let (_, qtype, q_end) = parse_dns_question(&query).expect("valid EDNS0 query");
        let a_resp = build_a_response(&query, q_end, Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(u16::from_be_bytes([a_resp[4], a_resp[5]]), 1);
        assert_eq!(u16::from_be_bytes([a_resp[6], a_resp[7]]), 1);
        assert_eq!(&a_resp[8..12], &[0, 0, 0, 0]);

        let sink_resp = build_sinkhole_response(&query, qtype, q_end);
        assert_eq!(&sink_resp[8..12], &[0, 0, 0, 0]);

        let nx_resp = build_sinkhole_response(&query, 16, q_end);
        assert_eq!(nx_resp[3] & 0x0F, 3); // NXDOMAIN
        assert_eq!(&nx_resp[6..12], &[0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn parse_dns_question_enforces_rfc1035_limits() {
        let mut pkt = build_query(0x1122, &["ok"], 1, false);
        // Set QR=1 (response packet) -> rejected
        pkt[2] |= 0x80;
        assert!(parse_dns_question(&pkt).is_none());

        // Label with compression pointer (0xC0) in QNAME -> rejected
        let mut ptr_pkt = build_query(0x1122, &["ok"], 1, false);
        ptr_pkt[12] = 0xC0;
        assert!(parse_dns_question(&ptr_pkt).is_none());
    }

    #[test]
    fn resolve_local_returns_nodata_for_aaaa_and_matches_case_insensitively() {
        let leases = LeaseTable::new();
        leases.upsert(
            "aa:bb:cc:dd:ee:ff".to_string(),
            Ipv4Addr::new(192, 168, 10, 50),
            Some("nas".to_string()),
            Duration::from_secs(3600),
        );

        let q_a = build_query(0x2233, &["nas", "HOME", "ARPA"], 1, true);
        let resp_a = resolve_local(&q_a, Some("home.arpa"), &leases).expect("A match");
        assert_eq!(u16::from_be_bytes([resp_a[6], resp_a[7]]), 1);
        assert_eq!(&resp_a[8..12], &[0, 0, 0, 0]);

        let q_aaaa = build_query(0x2234, &["nas", "home", "arpa"], 28, true);
        let resp_aaaa = resolve_local(&q_aaaa, Some("home.arpa"), &leases).expect("NODATA for AAAA");
        assert_eq!(resp_aaaa[3] & 0x0F, 0); // NOERROR
        assert_eq!(&resp_aaaa[6..12], &[0, 0, 0, 0, 0, 0]); // ANCOUNT=0, NSCOUNT=0, ARCOUNT=0
    }

    #[test]
    fn error_response_sets_rcode_and_clears_counts() {
        let q = build_query(0x4455, &["bad"], 1, true);
        let formerr = build_error_response(&q, 1);
        assert_eq!(formerr.len(), 12);
        assert_eq!(formerr[0..2], q[0..2]);
        assert_ne!(formerr[2] & 0x80, 0);
        assert_eq!(formerr[3] & 0x0F, 1);
        assert_eq!(&formerr[4..12], &[0; 8]);
    }

    #[test]
    fn dns_blocklist_remote_cache_reuses_same_urls_and_invalidates_on_change() {
        let bl = DnsBlocklist::new();
        let urls = vec!["https://example.invalid/list.txt".to_owned()];
        let mut doms = HashSet::new();
        doms.insert("ads.example.com".to_owned());
        bl.set_cached_remote(urls.clone(), doms, Instant::now());

        let (cached, _) = bl.get_cached_remote(&urls).expect("cache hit for identical URLs");
        assert!(cached.contains("ads.example.com"));
        assert!(bl.get_cached_remote(&["https://example.invalid/other.txt".to_owned()]).is_none());

        bl.clear_cached_remote();
        assert!(bl.get_cached_remote(&urls).is_none());
    }
}
