//! Pure-Rust REST (HTTP/1.1 + JSON) & WebSocket (RFC 6455) Management API for Bramble.

use std::collections::HashMap;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use bramble_config::{
    ConfigStore, UserLevel, hash_password, render_curly, render_diff, verify_password,
};
use bramble_services::ServiceManager;
use hmac::{Hmac, Mac};
use rand_core::{OsRng, RngCore};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use serde::{Deserialize, Serialize};
use sha1::{Digest as Sha1Digest, Sha1};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};

type HmacSha256 = Hmac<Sha256>;

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
pub const WEBUI_HTML: &str = include_str!("webui.html");

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

#[derive(Deserialize)]
struct ConfigMutReq {
    path: Option<Vec<String>>,
    command: Option<String>,
}

#[derive(Deserialize)]
struct RollbackReq {
    revision: usize,
}

#[derive(Deserialize)]
struct CommitConfirmReq {
    minutes: Option<u64>,
}

#[derive(Deserialize)]
struct CompleteReq {
    prefix: Vec<String>,
}

#[derive(Deserialize)]
struct PcapReq {
    interface: String,
    filter: Option<String>,
    max_packets: Option<usize>,
    duration_secs: Option<u64>,
}

#[derive(Deserialize)]
struct HostReq {
    host: String,
}

#[derive(Deserialize)]
struct DhcpClearReq {
    target: String,
}

#[derive(Deserialize)]
struct ReorderFwRulesReq {
    from_zone: String,
    to_zone: String,
    order: Vec<u32>,
}

#[derive(Serialize)]
struct ApiErrorBody {
    error: String,
}

/// Issue a signed HMAC-SHA256 bearer token (`base64(user:exp).base64(mac)`).
pub fn issue_token(secret: &[u8; 32], username: &str, ttl_secs: u64) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + ttl_secs;
    let payload = format!("{username}:{exp}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac key");
    mac.update(payload.as_bytes());
    let sig = mac.finalize().into_bytes();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!("{}.{}", b64.encode(payload.as_bytes()), b64.encode(sig))
}

fn password_fingerprint(pw_hash: &str) -> String {
    use sha2::Digest;
    let digest = Sha256::digest(pw_hash.as_bytes());
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        use std::fmt::Write;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Issue a bearer token bound to the user's current password hash with a unique random `jti`
/// nonce so rotating the password invalidates all prior tokens and logging out + re-logging in
/// within the same second cannot collide with a just-revoked token.
pub fn issue_token_bound(
    secret: &[u8; 32],
    username: &str,
    pw_hash: &str,
    ttl_secs: u64,
) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        + ttl_secs;
    let fp = password_fingerprint(pw_hash);
    let mut jti_bytes = [0u8; 8];
    OsRng.fill_bytes(&mut jti_bytes);
    let mut jti = String::with_capacity(16);
    for b in jti_bytes {
        use std::fmt::Write;
        let _ = write!(jti, "{b:02x}");
    }
    let payload = format!("{username}:{fp}:{jti}:{exp}");
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac key");
    mac.update(payload.as_bytes());
    let sig = mac.finalize().into_bytes();
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    format!("{}.{}", b64.encode(payload.as_bytes()), b64.encode(sig))
}

/// Verify an HMAC-SHA256 bearer token and return `(username, optional_pw_fingerprint, expiry)`.
fn verify_token_parts(secret: &[u8; 32], token: &str) -> Option<(String, Option<String>, u64)> {
    let (p_b64, s_b64) = token.split_once('.')?;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let payload_bytes = b64.decode(p_b64).ok()?;
    let sig_bytes = b64.decode(s_b64).ok()?;

    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).ok()?;
    mac.update(&payload_bytes);
    mac.verify_slice(&sig_bytes).ok()?;

    let payload = String::from_utf8(payload_bytes).ok()?;
    let (head, exp_s) = payload.rsplit_once(':')?;
    let exp: u64 = exp_s.parse().ok()?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    if now > exp {
        return None;
    }
    // Supported formats: `{user}:{fp}:{jti}:{exp}`, legacy `{user}:{fp}:{exp}`, `{user}:{exp}`.
    let parts: Vec<&str> = head.split(':').collect();
    match parts.as_slice() {
        [user, fp, _jti] => Some(((*user).to_owned(), Some((*fp).to_owned()), exp)),
        [user, fp] => Some(((*user).to_owned(), Some((*fp).to_owned()), exp)),
        [user] => Some(((*user).to_owned(), None, exp)),
        _ => None,
    }
}

/// Verify an HMAC-SHA256 bearer token and return the authenticated username.
pub fn verify_token(secret: &[u8; 32], token: &str) -> Option<String> {
    verify_token_parts(secret, token).map(|(user, _, _)| user)
}

type RevokedTokens = Arc<Mutex<HashMap<String, u64>>>;

fn is_token_revoked(revoked: &RevokedTokens, token: &str) -> bool {
    let guard = revoked.lock().expect("revoked tokens lock");
    guard.contains_key(token)
}

fn revoke_token(revoked: &RevokedTokens, token: String, exp: u64) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut guard = revoked.lock().expect("revoked tokens lock");
    guard.retain(|_, v| *v >= now);
    guard.insert(token, exp);
}

/// Minimum privilege level required for an authenticated API route.
///
/// The default for anything that is not a `GET` is [`UserLevel::Admin`], so a route added later
/// is locked down until someone decides otherwise rather than being open by omission. `GET` routes
/// expose only operational state and the already-redacted configuration, so they need
/// [`UserLevel::ReadOnly`].
pub fn required_api_level(method: &str, path: &str) -> UserLevel {
    match (method, path) {
        // Diagnostics and counter resets: no configuration change, no state the box boots from.
        ("POST", "/api/v1/dhcp/clear")
        | ("POST", "/api/v1/dns/blocklist/refresh")
        | ("POST", "/api/v1/firewall/port-knocking/clear")
        | ("POST", "/api/v1/tools/wg-keygen")
        | ("POST", "/api/v1/tools/ping")
        | ("POST", "/api/v1/tools/traceroute")
        | ("POST", "/api/v1/diag/pcap") => UserLevel::Operator,
        // Tab completion over the config tree reveals no values.
        ("POST", "/api/v1/cli/complete")
        | ("POST", "/api/v1/auth/change-password")
        | ("POST", "/api/v1/auth/logout") => UserLevel::ReadOnly,
        ("GET", _) => UserLevel::ReadOnly,
        _ => UserLevel::Admin,
    }
}

/// Compute RFC 6455 `Sec-WebSocket-Accept` header value.
pub fn websocket_accept_key(client_key: &str) -> String {
    let mut hasher = Sha1::new();
    hasher.update(client_key.trim().as_bytes());
    hasher.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(hasher.finalize())
}

/// Encode a UTF-8 text payload as an unmasked RFC 6455 WebSocket frame.
pub fn encode_ws_text_frame(text: &str) -> Vec<u8> {
    let payload = text.as_bytes();
    let mut out = Vec::with_capacity(10 + payload.len());
    out.push(0x81); // FIN + text frame
    if payload.len() < 126 {
        out.push(payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

const SEC_HEADERS: &str = "X-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n";

fn json_resp(status: &str, body: &str, cors: Option<&str>) -> Vec<u8> {
    let cors_hdr = cors
        .map(|o| format!("Access-Control-Allow-Origin: {o}\r\nAccess-Control-Allow-Headers: Authorization, Content-Type\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS\r\n"))
        .unwrap_or_default();
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{SEC_HEADERS}{cors_hdr}Connection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn err_resp(status: &str, msg: &str, cors: Option<&str>) -> Vec<u8> {
    let body = serde_json::to_string(&ApiErrorBody {
        error: msg.to_owned(),
    })
    .unwrap_or_else(|_| "{\"error\":\"internal error\"}".into());
    json_resp(status, &body, cors)
}

fn bin_resp(
    status: &str,
    content_type: &str,
    filename: &str,
    body: &[u8],
    cors: Option<&str>,
) -> Vec<u8> {
    let cors_hdr = cors
        .map(|origin| format!("Access-Control-Allow-Origin: {origin}\r\n"))
        .unwrap_or_default();
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nContent-Length: {}\r\n{SEC_HEADERS}{cors_hdr}Connection: close\r\n\r\n",
        body.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(body);
    out
}

fn split_tokens(line: &str) -> Vec<String> {
    line.split_whitespace().map(str::to_owned).collect()
}

fn apply_commit_and_reconcile(
    store: &Arc<Mutex<ConfigStore>>,
    config_path: Option<&PathBuf>,
    services: Option<&Arc<ServiceManager>>,
) -> Result<Option<usize>, String> {
    let (rev, running) = {
        let mut guard = store.lock().expect("config store lock");
        let rev = guard.commit().map_err(|e| e.to_string())?;
        if let Some(path) = config_path {
            guard.save_json_file(path).map_err(|e| e.to_string())?;
        }
        (rev, guard.running().clone())
    };
    if bramble_dataplane::is_supported() {
        bramble_dataplane::reconcile_all(&running).map_err(|e| e.to_string())?;
    }
    if let Some(svc) = services {
        svc.reconcile(&running).map_err(|e| e.to_string())?;
        let _ = svc.confirm_tracker().confirm();
    }
    Ok(rev)
}

fn apply_commit_confirm_and_reconcile(
    store: &Arc<Mutex<ConfigStore>>,
    config_path: Option<&PathBuf>,
    services: Option<&Arc<ServiceManager>>,
    minutes: u64,
) -> Result<Option<(usize, u64)>, String> {
    if minutes == 0 {
        return Err("commit-confirm minutes must be >= 1".into());
    }
    let (rev, running) = {
        let mut guard = store.lock().expect("config store lock");
        let Some(rev) = guard.commit().map_err(|e| e.to_string())? else {
            return Ok(None);
        };
        (rev, guard.running().clone())
    };
    if bramble_dataplane::is_supported() {
        bramble_dataplane::reconcile_all(&running).map_err(|e| e.to_string())?;
    }
    if let Some(svc) = services {
        svc.reconcile(&running).map_err(|e| e.to_string())?;
        let dur = Duration::from_secs(minutes * 60);
        let armed = svc.confirm_tracker().arm(dur, rev);
        let tracker = svc.confirm_tracker().clone();
        let st = Arc::clone(store);
        let svc_clone = Arc::clone(svc);
        let cfg_path = config_path.cloned();
        let seq = armed.seq;
        svc.runtime().spawn(async move {
            tokio::time::sleep(dur).await;
            if let Some(expired) = tracker.take_if_seq(seq) {
                let _ = tokio::task::spawn_blocking(move || {
                    crate::apply_confirm_rollback(
                        &st,
                        expired.revision,
                        Some(&svc_clone),
                        cfg_path.as_ref(),
                        false,
                    );
                })
                .await;
            }
        });
    }
    Ok(Some((rev, minutes * 60)))
}

fn build_telemetry_snapshot(
    store: &Arc<Mutex<ConfigStore>>,
    services: Option<&Arc<ServiceManager>>,
    sys_metrics: &crate::sysmon::SystemMetricsHistory,
    traffic_history: &crate::sysmon::TrafficHistory,
) -> serde_json::Value {
    let guard = store.lock().expect("config store lock");
    let running = guard.running();
    let hostname = running.system.host_name.clone();
    let revision = guard.history().last().map(|r| r.id).unwrap_or(0);
    drop(guard);

    let leases = services
        .map(|s| s.leases().list_active().len())
        .unwrap_or(0);
    let ipsec_up = services
        .map(|s| {
            s.ipsec_status()
                .snapshot()
                .into_iter()
                .filter(|t| t.state == "up")
                .count()
        })
        .unwrap_or(0);
    let bgp_est = services
        .map(|s| {
            s.routing_status()
                .snapshot()
                .bgp_peers
                .into_iter()
                .filter(|p| p.state == "Established")
                .count()
        })
        .unwrap_or(0);

    let pending_confirm = services.and_then(|s| s.confirm_tracker().status()).map(|p| {
        let rem = p
            .deadline
            .saturating_duration_since(std::time::Instant::now())
            .as_secs();
        serde_json::json!({
            "revision": p.revision,
            "remaining_secs": rem,
        })
    });

    serde_json::json!({
        "hostname": hostname,
        "version": env!("CARGO_PKG_VERSION"),
        "revision": revision,
        "dhcp_active_leases": leases,
        "ipsec_tunnels_up": ipsec_up,
        "bgp_peers_established": bgp_est,
        "pending_confirm": pending_confirm,
        "sys_sample": sys_metrics.latest(),
        "traffic_latest": traffic_history.latest(),
    })
}

struct TlsStream {
    io: TcpStream,
    conn: rustls::ServerConnection,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_stash: Vec<u8>,
    read_stash_pos: usize,
}

impl TlsStream {
    fn new(io: TcpStream, cfg: Arc<rustls::ServerConfig>) -> io::Result<Self> {
        let conn = rustls::ServerConnection::new(cfg)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;
        Ok(Self {
            io,
            conn,
            write_buf: Vec::new(),
            write_pos: 0,
            read_stash: Vec::new(),
            read_stash_pos: 0,
        })
    }

    fn flush_tls(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            while self.write_pos < self.write_buf.len() {
                match Pin::new(&mut self.io).poll_write(cx, &self.write_buf[self.write_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                    }
                    Poll::Ready(Ok(n)) => self.write_pos += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.write_buf.clear();
            self.write_pos = 0;
            if !self.conn.wants_write() {
                return Poll::Ready(Ok(()));
            }
            if let Err(e) = self.conn.write_tls(&mut self.write_buf) {
                return Poll::Ready(Err(e));
            }
        }
    }
}

impl AsyncRead for TlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        loop {
            if let Poll::Ready(Err(e)) = me.flush_tls(cx) {
                return Poll::Ready(Err(e));
            }
            let mut plain = vec![0u8; buf.remaining().max(1)];
            match me.conn.reader().read(&mut plain) {
                Ok(n) if n > 0 => {
                    buf.put_slice(&plain[..n]);
                    return Poll::Ready(Ok(()));
                }
                Ok(_) => return Poll::Ready(Ok(())),
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }

            // First feed any stashed ciphertext that `read_tls` could not absorb previously.
            if me.read_stash_pos < me.read_stash.len() {
                let mut slice = &me.read_stash[me.read_stash_pos..];
                let consumed = me.conn.read_tls(&mut slice)?;
                me.read_stash_pos += consumed;
                if me.read_stash_pos >= me.read_stash.len() {
                    me.read_stash.clear();
                    me.read_stash_pos = 0;
                }
                me.conn
                    .process_new_packets()
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                continue;
            }

            if !me.conn.wants_read() {
                return Poll::Ready(Ok(()));
            }
            let mut tmp = [0u8; 16384];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut me.io).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        return Poll::Ready(Ok(()));
                    }
                    let mut slice = filled;
                    let consumed = me.conn.read_tls(&mut slice)?;
                    if !slice.is_empty() {
                        me.read_stash.clear();
                        me.read_stash.extend_from_slice(slice);
                        me.read_stash_pos = 0;
                    }
                    if consumed > 0 {
                        me.conn
                            .process_new_packets()
                            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
                    }
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for TlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let n = me.conn.writer().write(data)?;
        let _ = me.flush_tls(cx)?;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        match me.flush_tls(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.io).poll_flush(cx),
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let me = self.get_mut();
        me.conn.send_close_notify();
        match me.flush_tls(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut me.io).poll_shutdown(cx),
            other => other,
        }
    }
}

fn build_tls_config(
    certs_der: Vec<Vec<u8>>,
    key_der: Vec<u8>,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let certs: Vec<CertificateDer<'static>> = certs_der.into_iter().map(CertificateDer::from).collect();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der));
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS protocol versions error: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| format!("TLS certificate/key error: {e}"))?;
    Ok(Arc::new(cfg))
}

const MAX_HEADER_BYTES: usize = 32 * 1024;
const MAX_DEFAULT_BODY_BYTES: usize = 1024 * 1024;
const MAX_UPGRADE_BODY_BYTES: usize = 256 * 1024 * 1024;

fn find_header_end(buf: &[u8]) -> Option<(usize, usize)> {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        return Some((pos, pos + 4));
    }
    if let Some(pos) = buf.windows(2).position(|w| w == b"\n\n") {
        return Some((pos, pos + 2));
    }
    None
}

async fn read_body_bytes<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    initial: &[u8],
    content_length: usize,
    expect_continue: bool,
) -> Result<Vec<u8>, ()> {
    let mut body = Vec::with_capacity(content_length.max(initial.len()));
    body.extend_from_slice(initial);
    if body.len() >= content_length {
        if content_length > 0 {
            body.truncate(content_length);
        }
        return Ok(body);
    }
    if expect_continue {
        let _ = stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await;
    }
    let mut chunk = vec![0u8; 65536];
    while body.len() < content_length {
        let remaining = content_length - body.len();
        let to_read = remaining.min(chunk.len());
        let Ok(n) = stream.read(&mut chunk[..to_read]).await else {
            return Err(());
        };
        if n == 0 {
            return Err(());
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Ok(body)
}

async fn handle_http_client<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    mut stream: S,
    peer_ip: String,
    secret: [u8; 32],
    revoked: RevokedTokens,
    store: Arc<Mutex<ConfigStore>>,
    config_path: Option<PathBuf>,
    services: Option<Arc<ServiceManager>>,
    cors: Option<String>,
    traffic_history: crate::sysmon::TrafficHistory,
    sys_metrics: crate::sysmon::SystemMetricsHistory,
) {
    let mut raw_buf = Vec::with_capacity(8192);
    let mut tmp = [0u8; 8192];
    let (head_end, body_start) = loop {
        if let Some(pos) = find_header_end(&raw_buf) {
            break pos;
        }
        if raw_buf.len() >= MAX_HEADER_BYTES {
            let _ = stream
                .write_all(&err_resp("431 Request Header Fields Too Large", "headers too large", cors.as_deref()))
                .await;
            return;
        }
        let Ok(n) = stream.read(&mut tmp).await else {
            return;
        };
        if n == 0 {
            return;
        }
        raw_buf.extend_from_slice(&tmp[..n]);
    };

    let head = String::from_utf8_lossy(&raw_buf[..head_end]).into_owned();
    let initial_body = &raw_buf[body_start..];
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let target = parts.next().unwrap_or("/").to_owned();
    let (path, query) = target
        .split_once('?')
        .map(|(p, q)| (p.to_owned(), q.to_owned()))
        .unwrap_or_else(|| (target.clone(), String::new()));

    let mut headers: HashMap<String, String> = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
    }
    let content_length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    let expect_continue = headers
        .get("expect")
        .is_some_and(|v| v.eq_ignore_ascii_case("100-continue"));

    let cors_ref = cors.as_deref();
    if method == "OPTIONS" {
        let _ = stream.write_all(&json_resp("204 No Content", "", cors_ref)).await;
        return;
    }

    if method == "GET" && (path == "/" || path == "/index.html") {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n{SEC_HEADERS}Connection: close\r\n\r\n{}",
            WEBUI_HTML.len(),
            WEBUI_HTML
        );
        let _ = stream.write_all(resp.as_bytes()).await;
        return;
    }

    // Public login endpoint
    if method == "POST" && path == "/api/v1/auth/login" {
        if content_length > MAX_DEFAULT_BODY_BYTES {
            let _ = stream
                .write_all(&err_resp("413 Payload Too Large", "login payload too large", cors_ref))
                .await;
            return;
        }
        let Ok(body_bytes) = read_body_bytes(&mut stream, initial_body, content_length, expect_continue).await else {
            return;
        };
        let body = String::from_utf8_lossy(&body_bytes);
        let Ok(req) = serde_json::from_str::<LoginReq>(&body) else {
            let _ = stream
                .write_all(&err_resp("400 Bad Request", "invalid JSON login payload", cors_ref))
                .await;
            return;
        };
        if let Some(svc) = &services
            && let Some(rem) = svc.auth_limiter().check_locked(&peer_ip)
        {
            svc.logger().warn(
                "api",
                format!("blocked login attempt from locked-out IP {peer_ip} ({rem}s remaining)"),
            );
            let _ = stream
                .write_all(&err_resp(
                    "429 Too Many Requests",
                    &format!("too many failed login attempts; retry in {rem}s"),
                    cors_ref,
                ))
                .await;
            return;
        }
        // A configuration with no users must deny every login, not accept every login. The API is
        // reachable from any zone whose policy allows it, so an empty user table is a lockout to
        // be fixed from the console, never an open door.
        let authed = {
            let guard = store.lock().expect("config store lock");
            let users = &guard.running().system.login.user;
            if let Some(u) = users.get(&req.username)
                && let Some(hash) = &u.encrypted_password
            {
                verify_password(hash, &req.password)
            } else {
                false
            }
        };
        if !authed {
            if let Some(svc) = &services {
                if let Some(lock_secs) = svc.auth_limiter().record_failure(&peer_ip) {
                    svc.logger().warn(
                        "api",
                        format!(
                            "locked out IP {peer_ip} for {lock_secs}s after repeated failed API logins (user `{}`)",
                            req.username
                        ),
                    );
                } else {
                    svc.logger().warn(
                        "api",
                        format!("rejected API login for user `{}` from {peer_ip}", req.username),
                    );
                }
            }
            let _ = stream
                .write_all(&err_resp("401 Unauthorized", "invalid credentials", cors_ref))
                .await;
            return;
        }
        if let Some(svc) = &services {
            svc.auth_limiter().record_success(&peer_ip);
        }
        let (level, must_change, pw_hash) = {
            let guard = store.lock().expect("config store lock");
            guard
                .running()
                .system
                .login
                .user
                .get(&req.username)
                .map_or((UserLevel::ReadOnly, false, String::new()), |u| {
                    (
                        u.level,
                        u.must_change_password,
                        u.encrypted_password.clone().unwrap_or_default(),
                    )
                })
        };
        let token = issue_token_bound(&secret, &req.username, &pw_hash, 86_400);
        // `level` is advisory: the Web UI uses it to hide controls. Enforcement happens on every
        // request in `required_api_level`, never here.
        let resp_body = serde_json::json!({
            "token": token,
            "username": req.username,
            "level": level.as_str(),
            "must_change_password": must_change,
        })
        .to_string();
        let _ = stream.write_all(&json_resp("200 OK", &resp_body, cors_ref)).await;
        return;
    }

    // Authenticate all other /api/v1/* endpoints
    let bearer = headers
        .get("authorization")
        .and_then(|v| v.strip_prefix("Bearer ").or_else(|| v.strip_prefix("bearer ")))
        .map(str::to_owned)
        .or_else(|| {
            query
                .split('&')
                .find_map(|kv| kv.strip_prefix("token=").map(str::to_owned))
        });
    let Some(tok) = bearer else {
        let _ = stream
            .write_all(&err_resp("401 Unauthorized", "missing bearer token", cors_ref))
            .await;
        return;
    };
    let Some((auth_user, token_pw_fp, token_exp)) = verify_token_parts(&secret, &tok) else {
        let _ = stream
            .write_all(&err_resp("401 Unauthorized", "invalid or expired token", cors_ref))
            .await;
        return;
    };
    if is_token_revoked(&revoked, &tok) {
        let _ = stream
            .write_all(&err_resp("401 Unauthorized", "token has been revoked", cors_ref))
            .await;
        return;
    }

    // Resolve the level, password hash, and forced password-change flag on every request so
    // demoting, deleting, or rotating a user's password takes effect immediately.
    let user_meta = {
        let guard = store.lock().expect("config store lock");
        guard
            .running()
            .system
            .login
            .user
            .get(&auth_user)
            .map(|u| {
                (
                    u.level,
                    u.must_change_password,
                    u.encrypted_password.clone().unwrap_or_default(),
                )
            })
    };
    let Some((level, must_change, cur_pw_hash)) = user_meta else {
        let _ = stream
            .write_all(&err_resp("401 Unauthorized", "account no longer exists", cors_ref))
            .await;
        return;
    };
    if let Some(fp) = &token_pw_fp
        && password_fingerprint(&cur_pw_hash) != *fp
    {
        let _ = stream
            .write_all(&err_resp(
                "401 Unauthorized",
                "session invalidated after password change; please sign in again",
                cors_ref,
            ))
            .await;
        return;
    }
    if must_change && !(method == "POST" && path == "/api/v1/auth/change-password") {
        let _ = stream
            .write_all(&err_resp(
                "403 Forbidden",
                "password change required before accessing the API (POST /api/v1/auth/change-password)",
                cors_ref,
            ))
            .await;
        return;
    }
    let required = required_api_level(&method, &path);
    if !level.allows(required) {
        let _ = stream
            .write_all(&err_resp(
                "403 Forbidden",
                &format!(
                    "`{method} {path}` requires level {} but `{auth_user}` is {}",
                    required.as_str(),
                    level.as_str()
                ),
                cors_ref,
            ))
            .await;
        return;
    }

    // WebSocket live telemetry stream
    if method == "GET" && path == "/api/v1/ws" {
        if let Some(ws_key) = headers.get("sec-websocket-key") {
            let accept = websocket_accept_key(ws_key);
            let upgrade = format!(
                "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
            );
            if stream.write_all(upgrade.as_bytes()).await.is_err() {
                return;
            }
            loop {
                let snap = build_telemetry_snapshot(
                    &store,
                    services.as_ref(),
                    &sys_metrics,
                    &traffic_history,
                );
                let frame = encode_ws_text_frame(&snap.to_string());
                if stream.write_all(&frame).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            return;
        }
        let _ = stream
            .write_all(&err_resp("400 Bad Request", "missing Sec-WebSocket-Key", cors_ref))
            .await;
        return;
    }

    // Read full request body after authentication & RBAC have succeeded.
    let max_body = if method == "POST" && path == "/api/v1/system/upgrade" {
        MAX_UPGRADE_BODY_BYTES
    } else {
        MAX_DEFAULT_BODY_BYTES
    };
    if content_length > max_body {
        let _ = stream
            .write_all(&err_resp(
                "413 Payload Too Large",
                &format!("request body exceeds limit ({} MiB)", max_body / (1024 * 1024)),
                cors_ref,
            ))
            .await;
        return;
    }
    let Ok(body_bytes) = read_body_bytes(&mut stream, initial_body, content_length, expect_continue).await else {
        let _ = stream
            .write_all(&err_resp("400 Bad Request", "incomplete request body", cors_ref))
            .await;
        return;
    };
    let body_str = if path == "/api/v1/system/upgrade" {
        String::new()
    } else {
        String::from_utf8_lossy(&body_bytes).into_owned()
    };
    let body = body_str.as_str();

    // Admin reboot: flush the HTTP response before calling `reboot(2)`.
    if method == "POST" && path == "/api/v1/system/reboot" {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = stream
                .write_all(&err_resp(
                    "400 Bad Request",
                    "reboot is only supported on Linux hardware",
                    cors_ref,
                ))
                .await;
            return;
        }
        #[cfg(target_os = "linux")]
        {
            if let Some(svc) = services.as_ref() {
                svc.logger()
                    .warn("system", format!("reboot initiated via Web UI by `{auth_user}`"));
            }
            let reply = json_resp(
                "200 OK",
                &serde_json::json!({ "status": "rebooting" }).to_string(),
                cors_ref,
            );
            let _ = stream.write_all(&reply).await;
            let _ = stream.flush().await;
            tokio::spawn(async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = crate::exec_power(true);
            });
            return;
        }
    }

    let reply = match (method.as_str(), path.as_str()) {
        ("POST", "/api/v1/auth/logout") => {
            revoke_token(&revoked, tok.clone(), token_exp);
            json_resp("200 OK", "{\"logged_out\":true}", cors_ref)
        }
        ("POST", "/api/v1/auth/change-password") => {
            #[derive(Deserialize)]
            struct ChangePwReq {
                current_password: String,
                new_password: String,
            }
            match serde_json::from_str::<ChangePwReq>(body) {
                Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
                Ok(req) => {
                    if req.new_password.len() < 8 {
                        err_resp(
                            "400 Bad Request",
                            "new password must be at least 8 characters",
                            cors_ref,
                        )
                    } else if req.new_password == req.current_password {
                        err_resp(
                            "400 Bad Request",
                            "new password must differ from current password",
                            cors_ref,
                        )
                    } else {
                        let cur_ok = {
                            let guard = store.lock().expect("config store lock");
                            guard
                                .running()
                                .system
                                .login
                                .user
                                .get(&auth_user)
                                .and_then(|u| u.encrypted_password.as_deref())
                                .is_some_and(|h| verify_password(h, &req.current_password))
                        };
                        if !cur_ok {
                            err_resp("401 Unauthorized", "current password is incorrect", cors_ref)
                        } else {
                            match hash_password(&req.new_password) {
                                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                                Ok(hashed) => {
                                    let mut guard = store.lock().expect("config store lock");
                                    let mut next = guard.running().clone();
                                    if let Some(u) = next.system.login.user.get_mut(&auth_user) {
                                        u.encrypted_password = Some(hashed.clone());
                                        u.must_change_password = false;
                                    }
                                    if let Err(e) = guard.replace_running_and_candidate(next) {
                                        err_resp("500 Internal Server Error", &e.to_string(), cors_ref)
                                    } else {
                                        if let Some(p) = &config_path {
                                            let _ = guard.save_json_file(p);
                                        }
                                        if let Some(svc) = &services {
                                            svc.audit_log().record(
                                                Some(svc.logger()),
                                                &auth_user,
                                                &format!("api:{peer_ip}"),
                                                "password-change",
                                                None,
                                                "rotated account password via API",
                                            );
                                        }
                                        let fresh_token =
                                            issue_token_bound(&secret, &auth_user, &hashed, 86_400);
                                        json_resp(
                                            "200 OK",
                                            &serde_json::json!({
                                                "changed": true,
                                                "token": fresh_token
                                            })
                                            .to_string(),
                                            cors_ref,
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        ("GET", "/api/v1/config") => {
            let guard = store.lock().expect("config store lock");
            // `redacted()` before serializing: the raw `Config` carries password hashes, WireGuard
            // private keys, IPsec PSKs, PPPoE and DDNS credentials in cleartext, and the Web UI
            // never needs any of them.
            let json = serde_json::json!({
                "revision": guard.history().last().map(|r| r.id).unwrap_or(0),
                "curly": render_curly(guard.running()),
                "config": guard.running().redacted(),
            });
            json_resp("200 OK", &json.to_string(), cors_ref)
        }
        ("GET", "/api/v1/config/candidate") => {
            let guard = store.lock().expect("config store lock");
            let diff = render_diff(guard.running(), guard.candidate());
            let json = serde_json::json!({
                "has_changes": guard.running() != guard.candidate(),
                "diff": diff,
                "curly": render_curly(guard.candidate()),
                "config": guard.candidate().redacted(),
            });
            json_resp("200 OK", &json.to_string(), cors_ref)
        }
        ("POST", "/api/v1/config/set") => match serde_json::from_str::<ConfigMutReq>(body) {
            Ok(req) => {
                let tokens = if let Some(p) = req.path {
                    p
                } else if let Some(cmd) = req.command {
                    let t = split_tokens(&cmd);
                    if t.first().map(String::as_str) == Some("set") {
                        t[1..].to_vec()
                    } else {
                        t
                    }
                } else {
                    Vec::new()
                };
                let mut guard = store.lock().expect("config store lock");
                match guard.set(&tokens) {
                    Ok(()) => json_resp("200 OK", "{\"ok\":true}", cors_ref),
                    Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
                }
            }
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("POST", "/api/v1/config/delete") => match serde_json::from_str::<ConfigMutReq>(body) {
            Ok(req) => {
                let tokens = if let Some(p) = req.path {
                    p
                } else if let Some(cmd) = req.command {
                    let t = split_tokens(&cmd);
                    if t.first().map(String::as_str) == Some("delete") {
                        t[1..].to_vec()
                    } else {
                        t
                    }
                } else {
                    Vec::new()
                };
                let mut guard = store.lock().expect("config store lock");
                match guard.delete(&tokens) {
                    Ok(()) => json_resp("200 OK", "{\"ok\":true}", cors_ref),
                    Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
                }
            }
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("POST", "/api/v1/config/commit") => {
            let st = Arc::clone(&store);
            let cp = config_path.clone();
            let sv = services.clone();
            let diff = {
                let guard = store.lock().expect("config store lock");
                guard.compare()
            };
            match tokio::task::spawn_blocking(move || {
                apply_commit_and_reconcile(&st, cp.as_ref(), sv.as_ref())
            })
            .await
            {
                Ok(Ok(rev)) => {
                    if let (Some(r), Some(svc)) = (rev, services.as_ref()) {
                        svc.audit_log().record(
                            Some(svc.logger()),
                            &auth_user,
                            &format!("api:{peer_ip}"),
                            "commit",
                            Some(r),
                            &diff,
                        );
                    }
                    json_resp(
                        "200 OK",
                        &serde_json::json!({ "revision": rev }).to_string(),
                        cors_ref,
                    )
                }
                Ok(Err(e)) => err_resp("400 Bad Request", &e, cors_ref),
                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
            }
        }
        ("POST", "/api/v1/config/commit-confirm") => {
            let parsed_mins = if body.trim().is_empty() {
                Ok(5)
            } else {
                serde_json::from_str::<CommitConfirmReq>(body)
                    .map(|req| req.minutes.unwrap_or(5))
                    .map_err(|e| e.to_string())
            };
            match parsed_mins {
                Err(e) => err_resp("400 Bad Request", &e, cors_ref),
                Ok(mins) => {
                    let st = Arc::clone(&store);
                    let cp = config_path.clone();
                    let sv = services.clone();
                    match tokio::task::spawn_blocking(move || {
                        apply_commit_confirm_and_reconcile(&st, cp.as_ref(), sv.as_ref(), mins)
                    })
                    .await
                    {
                        Ok(Ok(Some((rev, remaining_secs)))) => json_resp(
                            "200 OK",
                            &serde_json::json!({
                                "revision": rev,
                                "minutes": mins,
                                "remaining_secs": remaining_secs,
                            })
                            .to_string(),
                            cors_ref,
                        ),
                        Ok(Ok(None)) => json_resp(
                            "200 OK",
                            &serde_json::json!({ "revision": serde_json::Value::Null }).to_string(),
                            cors_ref,
                        ),
                        Ok(Err(e)) => err_resp("400 Bad Request", &e, cors_ref),
                        Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                    }
                }
            }
        }
        ("POST", "/api/v1/config/confirm") => {
            let confirmed = services
                .as_ref()
                .and_then(|s| s.confirm_tracker().confirm());
            if let Some(pending) = confirmed {
                let save_res = if let Some(path) = &config_path {
                    let guard = store.lock().expect("config store lock");
                    guard.save_json_file(path).map_err(|e| e.to_string())
                } else {
                    Ok(())
                };
                match save_res {
                    Ok(()) => json_resp(
                        "200 OK",
                        &serde_json::json!({ "confirmed": true, "revision": pending.revision })
                            .to_string(),
                        cors_ref,
                    ),
                    Err(e) => err_resp("500 Internal Server Error", &e, cors_ref),
                }
            } else {
                json_resp(
                    "200 OK",
                    &serde_json::json!({ "confirmed": false }).to_string(),
                    cors_ref,
                )
            }
        }
        ("POST", "/api/v1/config/discard") => {
            let mut guard = store.lock().expect("config store lock");
            guard.discard();
            json_resp("200 OK", "{\"ok\":true}", cors_ref)
        }
        ("GET", "/api/v1/config/history") => {
            let guard = store.lock().expect("config store lock");
            let entries = build_history_entries(&guard);
            json_resp("200 OK", &serde_json::Value::Array(entries).to_string(), cors_ref)
        }
        ("POST", "/api/v1/config/rollback") => match serde_json::from_str::<RollbackReq>(body) {
            Ok(req) => {
                let res = {
                    let mut guard = store.lock().expect("config store lock");
                    guard.rollback(req.revision).map_err(|e| e.to_string())
                };
                match res {
                    Ok(()) => {
                        let st = Arc::clone(&store);
                        let cp = config_path.clone();
                        let sv = services.clone();
                        match tokio::task::spawn_blocking(move || {
                            apply_commit_and_reconcile(&st, cp.as_ref(), sv.as_ref())
                        })
                        .await
                        {
                            Ok(Ok(rev)) => json_resp(
                                "200 OK",
                                &serde_json::json!({ "revision": rev }).to_string(),
                                cors_ref,
                            ),
                            Ok(Err(e)) => err_resp("500 Internal Server Error", &e, cors_ref),
                            Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                        }
                    }
                    Err(e) => err_resp("400 Bad Request", &e, cors_ref),
                }
            }
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("GET", "/api/v1/system/status") => {
            let snap = build_telemetry_snapshot(
                &store,
                services.as_ref(),
                &sys_metrics,
                &traffic_history,
            );
            json_resp("200 OK", &snap.to_string(), cors_ref)
        }
        ("GET", "/api/v1/system/metrics") => {
            let snap = sys_metrics.snapshot();
            json_resp("200 OK", &snap.to_string(), cors_ref)
        }
        ("GET", "/api/v1/system/audit") => {
            let entries = services
                .as_ref()
                .map(|s| s.audit_log().recent(100))
                .unwrap_or_default();
            json_resp(
                "200 OK",
                &serde_json::json!({ "entries": entries }).to_string(),
                cors_ref,
            )
        }
        ("GET", "/api/v1/system/auth-lockouts") => {
            let lockouts = services
                .as_ref()
                .map(|s| s.auth_limiter().list())
                .unwrap_or_default();
            json_resp(
                "200 OK",
                &serde_json::json!({ "lockouts": lockouts }).to_string(),
                cors_ref,
            )
        }
        ("POST", "/api/v1/system/auth-lockouts/clear") => {
            #[derive(Deserialize, Default)]
            struct ClearLockReq {
                source_ip: Option<String>,
            }
            let parsed: Result<ClearLockReq, _> = if body.trim().is_empty() {
                Ok(ClearLockReq::default())
            } else {
                serde_json::from_str(body)
            };
            match parsed {
                Ok(req) => {
                    let cleared = services
                        .as_ref()
                        .map(|s| s.auth_limiter().clear(req.source_ip.as_deref()))
                        .unwrap_or(0);
                    json_resp(
                        "200 OK",
                        &serde_json::json!({ "cleared": cleared }).to_string(),
                        cors_ref,
                    )
                }
                Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
            }
        }
        ("GET", "/api/v1/interfaces") => {
            match tokio::task::spawn_blocking(bramble_dataplane::query_interfaces).await {
                Ok(Ok(list)) => {
                    let cfg = store.lock().expect("config store lock").running().clone();
                    let rows: Vec<_> = list
                        .into_iter()
                        .filter(|i| crate::is_visible_interface(&i.name, &cfg))
                        .map(|i| {
                            serde_json::json!({
                                "name": i.name,
                                "up": i.up,
                                "mac": i.mac,
                                "addresses": i.addresses,
                            })
                        })
                        .collect();
                    json_resp("200 OK", &serde_json::Value::Array(rows).to_string(), cors_ref)
                }
                Ok(Err(e)) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
            }
        }
        ("GET", "/api/v1/routes") => {
            match tokio::task::spawn_blocking(bramble_dataplane::query_routes).await {
                Ok(Ok(list)) => {
                    let rows: Vec<_> = list
                        .into_iter()
                        .map(|r| {
                            serde_json::json!({
                                "prefix": r.prefix,
                                "next_hop": r.next_hop,
                                "interface": r.interface,
                                "source": r.source,
                            })
                        })
                        .collect();
                    json_resp("200 OK", &serde_json::Value::Array(rows).to_string(), cors_ref)
                }
                Ok(Err(e)) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
            }
        }
        ("GET", "/api/v1/dhcp/leases") => {
            let leases = services
                .map(|s| s.leases().list_active())
                .unwrap_or_default();
            let rows: Vec<_> = leases
                .into_iter()
                .map(|l| {
                    serde_json::json!({
                        "ip": l.ip.to_string(),
                        "mac": l.mac,
                        "hostname": l.hostname,
                    })
                })
                .collect();
            json_resp("200 OK", &serde_json::Value::Array(rows).to_string(), cors_ref)
        }
        ("GET", "/api/v1/dns/blocklist") => {
            let snap = services
                .map(|s| s.dns_blocklist().snapshot())
                .unwrap_or_default();
            json_resp(
                "200 OK",
                &serde_json::json!({
                    "domain_count": snap.domain_count,
                    "blocked_queries": snap.blocked_queries,
                    "urls": snap.urls,
                    "url_counts": snap.url_counts,
                    "last_refresh_unix": snap.last_refresh_unix,
                    "last_error": snap.last_error,
                })
                .to_string(),
                cors_ref,
            )
        }
        ("POST", "/api/v1/dns/blocklist/refresh") => {
            if let Some(svc) = services {
                svc.dns_blocklist().trigger_refresh();
            }
            json_resp("200 OK", r#"{"triggered":true}"#, cors_ref)
        }
        ("GET", "/api/v1/vpn/ipsec") => {
            let guard = store.lock().expect("config store lock");
            let text = services
                .map(|s| bramble_services::ipsec::format_ipsec_status(guard.running(), s.ipsec_status()))
                .unwrap_or_default();
            json_resp("200 OK", &serde_json::json!({ "status": text }).to_string(), cors_ref)
        }
        ("GET", "/api/v1/vpn/wireguard") => {
            let cfg = {
                let guard = store.lock().expect("config store lock");
                guard.running().clone()
            };
            let wg_ifaces = cfg.interfaces.wireguard.clone();
            let text = tokio::task::spawn_blocking(move || {
                bramble_services::wireguard::query_wireguard_status(&cfg)
                    .unwrap_or_else(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| e.to_string());
            json_resp(
                "200 OK",
                &serde_json::json!({ "status": text, "interfaces": wg_ifaces }).to_string(),
                cors_ref,
            )
        }
        ("GET", "/api/v1/qos") => {
            let cfg = {
                let guard = store.lock().expect("config store lock");
                guard.running().clone()
            };
            let qos_cfg = cfg.service.qos.clone();
            let text = tokio::task::spawn_blocking(move || {
                bramble_dataplane::qos::query_qos_status(&cfg).unwrap_or_else(|e| e.to_string())
            })
            .await
            .unwrap_or_else(|e| e.to_string());
            json_resp(
                "200 OK",
                &serde_json::json!({ "status": text, "qos": qos_cfg }).to_string(),
                cors_ref,
            )
        }
        ("GET", "/api/v1/firewall") => {
            let cfg = {
                let guard = store.lock().expect("config store lock");
                guard.running().clone()
            };
            let fw = cfg.firewall.clone();
            let stats = if bramble_dataplane::is_supported() {
                tokio::task::spawn_blocking(move || {
                    bramble_dataplane::query_firewall_statistics(&cfg).ok()
                })
                .await
                .ok()
                .flatten()
                .map(|rows| {
                    rows.into_iter()
                        .map(|r| {
                            serde_json::json!({
                                "from_zone": r.from_zone,
                                "to_zone": r.to_zone,
                                "rule": r.rule_label,
                                "action": r.action.to_string(),
                                "packets": r.packets,
                                "bytes": r.bytes,
                            })
                        })
                        .collect::<Vec<_>>()
                })
            } else {
                None
            };
            let edl_status: Vec<_> = services
                .as_ref()
                .map(|s| {
                    s.edl_status()
                        .list()
                        .into_iter()
                        .map(|e| {
                            serde_json::json!({
                                "name": e.name,
                                "url": e.url,
                                "ip_count": e.ip_count,
                                "cidr_count": e.cidr_count,
                                "last_refresh_unix": e.last_refresh_unix,
                                "last_error": e.last_error,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let geoip_status: Vec<_> = services
                .as_ref()
                .map(|s| {
                    s.geoip_status()
                        .list()
                        .into_iter()
                        .map(|g| {
                            serde_json::json!({
                                "name": g.name,
                                "countries": g.countries,
                                "asns": g.asns,
                                "cidr_count": g.cidr_count,
                                "last_refresh_unix": g.last_refresh_unix,
                                "last_error": g.last_error,
                            })
                        })
                        .collect()
                })
                .unwrap_or_default();
            let port_knock_status = services
                .as_ref()
                .map(|s| s.port_knock_status().snapshot())
                .unwrap_or_default();
            json_resp(
                "200 OK",
                &serde_json::json!({
                    "firewall": fw,
                    "statistics": stats,
                    "edl_status": edl_status,
                    "geoip_status": geoip_status,
                    "port_knock_status": port_knock_status
                })
                .to_string(),
                cors_ref,
            )
        }
        ("POST", "/api/v1/firewall/port-knocking/clear") => {
            #[derive(Deserialize, Default)]
            struct PkClearReq {
                profile: Option<String>,
            }
            let parsed: Result<PkClearReq, _> = if body.trim().is_empty() {
                Ok(PkClearReq::default())
            } else {
                serde_json::from_str(body)
            };
            match parsed {
                Ok(req) => {
                    let cleared = services
                        .as_ref()
                        .map(|s| s.port_knock_status().clear_and_sync(req.profile.as_deref()))
                        .unwrap_or(0);
                    json_resp(
                        "200 OK",
                        &serde_json::json!({ "cleared": cleared }).to_string(),
                        cors_ref,
                    )
                }
                Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
            }
        }
        ("POST", "/api/v1/firewall/policy/reorder") => {
            match serde_json::from_str::<ReorderFwRulesReq>(body) {
                Ok(req) => {
                    let mut guard = store.lock().expect("config store lock");
                    match guard.reorder_firewall_rules(&req.from_zone, &req.to_zone, &req.order) {
                        Ok(()) => json_resp(
                            "200 OK",
                            &serde_json::json!({ "dirty": guard.running() != guard.candidate() })
                                .to_string(),
                            cors_ref,
                        ),
                        Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
                    }
                }
                Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
            }
        }
        ("GET", "/api/v1/nat") => {
            let guard = store.lock().expect("config store lock");
            json_resp(
                "200 OK",
                &serde_json::json!({ "nat": guard.running().nat }).to_string(),
                cors_ref,
            )
        }
        ("GET", "/api/v1/acme") => {
            let snap = services
                .map(|s| s.acme_status().snapshot())
                .unwrap_or_default();
            json_resp(
                "200 OK",
                &serde_json::to_string(&snap).unwrap_or_else(|_| "{}".into()),
                cors_ref,
            )
        }
        ("POST", "/api/v1/acme/renew") => {
            if let Some(s) = services {
                s.acme_status().trigger_renew();
                json_resp("200 OK", r#"{"status":"renewal triggered"}"#, cors_ref)
            } else {
                err_resp("503 Service Unavailable", "services unavailable", cors_ref)
            }
        }
        ("POST", "/api/v1/dhcp/clear") => match serde_json::from_str::<DhcpClearReq>(body) {
            Ok(req) => {
                let removed = services
                    .map(|s| {
                        if req.target == "all" {
                            s.leases().clear_all()
                        } else {
                            s.leases().clear_matching(&req.target)
                        }
                    })
                    .unwrap_or(0);
                json_resp("200 OK", &serde_json::json!({ "cleared": removed }).to_string(), cors_ref)
            }
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("POST", "/api/v1/cli/complete") => match serde_json::from_str::<CompleteReq>(body) {
            Ok(req) => {
                let guard = store.lock().expect("config store lock");
                let opts: Vec<_> = bramble_config::complete_path_options(guard.candidate(), &req.prefix)
                    .into_iter()
                    .map(|o| serde_json::json!({ "name": o.name, "description": o.description }))
                    .collect();
                json_resp("200 OK", &serde_json::Value::Array(opts).to_string(), cors_ref)
            }
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("POST", "/api/v1/tools/wg-keygen") => {
            match bramble_services::wireguard::generate_wireguard_keypair() {
                Ok((priv_k, pub_k)) => json_resp(
                    "200 OK",
                    &serde_json::json!({ "private_key": priv_k, "public_key": pub_k }).to_string(),
                    cors_ref,
                ),
                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
            }
        }
        ("POST", "/api/v1/tools/ping") => match serde_json::from_str::<HostReq>(body) {
            Ok(req) => match tokio::task::spawn_blocking(move || crate::diag::run_ping(&[req.host])).await {
                Ok(Ok(out)) => json_resp("200 OK", &serde_json::json!({ "output": out }).to_string(), cors_ref),
                Ok(Err(e)) => err_resp("400 Bad Request", &e, cors_ref),
                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
            },
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("POST", "/api/v1/tools/traceroute") => match serde_json::from_str::<HostReq>(body) {
            Ok(req) => match tokio::task::spawn_blocking(move || crate::diag::run_traceroute(&[req.host])).await {
                Ok(Ok(out)) => json_resp("200 OK", &serde_json::json!({ "output": out }).to_string(), cors_ref),
                Ok(Err(e)) => err_resp("400 Bad Request", &e, cors_ref),
                Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
            },
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("GET", "/api/v1/traffic/history") => {
            let iface = query
                .split('&')
                .find_map(|kv| kv.strip_prefix("interface="))
                .filter(|s| !s.is_empty());
            let snap = traffic_history.snapshot(iface);
            json_resp("200 OK", &snap.to_string(), cors_ref)
        }
        ("GET", "/api/v1/traffic/live") => {
            let payload = tokio::task::spawn_blocking(|| {
                let events = read_firewall_kmsg_events(200);
                let raw_ct = bramble_dataplane::read_conntrack_proc_format().unwrap_or_default();
                let flows = parse_conntrack_live_flows(&raw_ct, 300);
                serde_json::json!({
                    "events": events,
                    "flows": flows,
                })
            })
            .await
            .unwrap_or_else(|_| serde_json::json!({ "events": [], "flows": [] }));
            json_resp("200 OK", &payload.to_string(), cors_ref)
        }
        ("POST", "/api/v1/diag/pcap") => match serde_json::from_str::<PcapReq>(body) {
            Ok(req) => {
                let ifn = req.interface.clone();
                let flt = req.filter.unwrap_or_default();
                let max_p = req.max_packets.unwrap_or(200);
                let dur = req.duration_secs.unwrap_or(5);
                match tokio::task::spawn_blocking(move || {
                    crate::traffic::capture_pcap_bytes(&ifn, &flt, max_p, dur)
                })
                .await
                {
                    Ok(Ok((pcap_bytes, _count))) => {
                        let safe_if: String = req
                            .interface
                            .chars()
                            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.')
                            .collect();
                        let fname = format!("bramble-{}.pcap", if safe_if.is_empty() { "capture" } else { &safe_if });
                        bin_resp("200 OK", "application/vnd.tcpdump.pcap", &fname, &pcap_bytes, cors_ref)
                    }
                    Ok(Err(e)) => err_resp("400 Bad Request", &e, cors_ref),
                    Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                }
            }
            Err(e) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
        },
        ("GET", "/api/v1/routing") => {
            let guard = store.lock().expect("config store lock");
            let running = guard.running();
            let payload = if let Some(s) = services {
                let st = s.routing_status();
                serde_json::json!({
                    "bgp": bramble_services::routing_proto::format_bgp_summary(running, st),
                    "ospf": bramble_services::routing_proto::format_ospf_neighbors(running, st),
                    "rip": bramble_services::routing_proto::format_rip_routes(running, st),
                    "ripng": bramble_services::routing_proto::format_ripng_status(st),
                    "babel": bramble_services::routing_proto::format_babel_status(st),
                    "isis": bramble_services::routing_proto::format_isis_status(st),
                    "rpki": bramble_services::routing_proto::format_rpki_status(st),
                    "evpn": bramble_services::routing_proto::format_evpn_status(st),
                    "nhrp": bramble_services::routing_proto::format_nhrp_status(st),
                    "mpls": bramble_services::routing_proto::format_mpls_status(st),
                    "rsvp_te": bramble_services::routing_proto::format_rsvp_status(st),
                    "segment_routing": bramble_services::routing_proto::format_segment_routing_status(st),
                    "multicast": s.multicast_status().format_status(),
                })
            } else {
                serde_json::json!({
                    "bgp": "",
                    "ospf": "",
                    "rip": "",
                    "ripng": "",
                    "babel": "",
                    "isis": "",
                    "rpki": "",
                    "evpn": "",
                    "nhrp": "",
                    "mpls": "",
                    "rsvp_te": "",
                    "segment_routing": "",
                    "multicast": "",
                })
            };
            json_resp("200 OK", &payload.to_string(), cors_ref)
        }
        ("GET", "/api/v1/system/image") => {
            let active = bramble_services::upgrade::current_slot();
            let config_dir = config_path
                .as_deref()
                .and_then(|p| p.parent())
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| std::path::Path::new("."));
            let pending = bramble_services::upgrade::read_pending_upgrade(config_dir).map(|p| {
                serde_json::json!({
                    "target_slot": p.target_slot.label(),
                    "previous_slot": p.previous_slot.label(),
                    "version": p.version,
                })
            });
            let payload = serde_json::json!({
                "version": env!("CARGO_PKG_VERSION"),
                "active_slot": active.label(),
                "inactive_slot": active.other().label(),
                "pending": pending,
            });
            json_resp("200 OK", &payload.to_string(), cors_ref)
        }
        ("POST", "/api/v1/system/upgrade") => {
            if body_bytes.is_empty() {
                err_resp("400 Bad Request", "empty upgrade bundle upload", cors_ref)
            } else {
                let expected_sha = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("sha256="))
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned);
                let allow_unsigned = query
                    .split('&')
                    .any(|kv| kv == "allow_unsigned=true" || kv == "allow_unsigned=1");
                if allow_unsigned
                    && let Some(svc) = services.as_ref()
                {
                    svc.logger().warn(
                        "upgrade",
                        "Web UI upgrade requested with allow_unsigned=true: Ed25519 signature check bypassed",
                    );
                }
                let config_dir = config_path
                    .as_deref()
                    .and_then(|p| p.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("."))
                    .to_path_buf();
                let opts = bramble_services::upgrade::UpgradeOptions {
                    allow_unsigned,
                    expected_bundle_sha256: expected_sha,
                    ..Default::default()
                };
                let res = tokio::task::spawn_blocking(move || {
                    bramble_services::upgrade::apply_upgrade_from_bytes_opts(
                        &body_bytes,
                        &config_dir,
                        &opts,
                    )
                })
                .await;
                match res {
                    Ok(Ok(outcome)) => {
                        if let Some(svc) = services.as_ref() {
                            svc.logger().info(
                                "upgrade",
                                format!(
                                    "flashed {} to slot {} via Web UI ({} bytes vmlinuz, {} bytes initramfs)",
                                    outcome.version.as_deref().unwrap_or("unknown"),
                                    outcome.target_slot.label(),
                                    outcome.vmlinuz_bytes,
                                    outcome.initramfs_bytes
                                ),
                            );
                        }
                        let payload = serde_json::json!({
                            "active_slot": outcome.active_slot.label(),
                            "target_slot": outcome.target_slot.label(),
                            "version": outcome.version,
                            "vmlinuz_bytes": outcome.vmlinuz_bytes,
                            "initramfs_bytes": outcome.initramfs_bytes,
                        });
                        json_resp("200 OK", &payload.to_string(), cors_ref)
                    }
                    Ok(Err(e)) => err_resp("400 Bad Request", &e.to_string(), cors_ref),
                    Err(e) => err_resp("500 Internal Server Error", &e.to_string(), cors_ref),
                }
            }
        }
        ("GET", "/api/v1/logs") => {
            let entries = services
                .map(|s| s.logger().recent(Some(100)))
                .unwrap_or_default();
            let rows: Vec<_> = entries
                .into_iter()
                .map(|e| {
                    serde_json::json!({
                        "timestamp": e.timestamp_unix,
                        "level": e.level.as_str(),
                        "facility": e.facility,
                        "message": e.message,
                    })
                })
                .collect();
            json_resp("200 OK", &serde_json::Value::Array(rows).to_string(), cors_ref)
        }
        _ => err_resp("404 Not Found", "unknown API endpoint", cors_ref),
    };

    let _ = stream.write_all(&reply).await;
    let _ = stream.flush().await;
}

/// Run the REST & WebSocket API server when `service.api.enable` is true.
pub async fn run_api_server(
    store: Arc<Mutex<ConfigStore>>,
    config_path: Option<PathBuf>,
    services: Option<Arc<ServiceManager>>,
) {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);

    let traffic_history = crate::sysmon::TrafficHistory::new();
    let sys_metrics = crate::sysmon::SystemMetricsHistory::new();
    let th_bg = traffic_history.clone();
    let sm_bg = sys_metrics.clone();
    tokio::spawn(async move {
        loop {
            th_bg.sample_proc_net_dev();
            sm_bg.sample_proc();
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });

    let mut current_bind: Option<SocketAddr> = None;
    let mut listener: Option<TcpListener> = None;
    let mut cached_identity: Option<(Vec<Vec<u8>>, Vec<u8>)> = None;
    let mut cached_tls: Option<Arc<rustls::ServerConfig>> = None;
    let revoked_tokens: RevokedTokens = Arc::new(Mutex::new(HashMap::new()));

    loop {
        let (enable, desired_addr, cors, allow_insecure_http, tls_cert, tls_key, host_name) = {
            let guard = store.lock().expect("config store lock");
            let running = guard.running();
            let api = &running.service.api;
            let ip: IpAddr = api
                .listen_address
                .as_deref()
                .and_then(|s| s.parse().ok())
                .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
            (
                api.enable,
                SocketAddr::new(ip, api.port),
                api.cors_allow_origin.clone(),
                api.allow_insecure_http,
                api.tls_cert.clone(),
                api.tls_key.clone(),
                running.system.host_name.clone(),
            )
        };

        if !enable {
            listener = None;
            current_bind = None;
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }

        // TLS precedence: 1) ACMEv2 cert, 2) static cert/key, 3) persistent self-signed cert
        // under `<config_dir>/tls/` (unless `allow-insecure-http true` is explicitly set).
        let (live_id, tls_source): (Option<(Vec<Vec<u8>>, Vec<u8>)>, &'static str) =
            if let Some(id) = services.as_ref().and_then(|s| s.acme_status().tls_identity()) {
                (Some(id), "ACME")
            } else if let (Some(cp), Some(kp)) = (tls_cert.as_deref(), tls_key.as_deref()) {
                match bramble_services::acme::load_static_tls_files(cp, kp) {
                    Ok(id) => (Some(id), "static"),
                    Err(e) => {
                        if let Some(svc) = services.as_ref() {
                            svc.logger().warn("api", format!("failed to load static TLS: {e}"));
                        }
                        (None, "none")
                    }
                }
            } else if allow_insecure_http {
                (None, "plain-http")
            } else {
                let tls_dir = config_path
                    .as_deref()
                    .and_then(|p| p.parent())
                    .filter(|p| !p.as_os_str().is_empty())
                    .unwrap_or_else(|| std::path::Path::new("/config"))
                    .join("tls");
                let listen_ip = (!desired_addr.ip().is_unspecified()).then_some(desired_addr.ip());
                match bramble_services::acme::load_or_generate_self_signed_tls(
                    &tls_dir,
                    &host_name,
                    listen_ip,
                ) {
                    Ok(id) => (Some(id), "self-signed"),
                    Err(e) => {
                        if let Some(svc) = services.as_ref() {
                            svc.logger()
                                .warn("api", format!("failed to initialize self-signed TLS: {e}"));
                        }
                        (None, "none")
                    }
                }
            };

        if live_id != cached_identity {
            cached_tls = match &live_id {
                Some((certs, key)) => match build_tls_config(certs.clone(), key.clone()) {
                    Ok(cfg) => {
                        if let Some(svc) = services.as_ref() {
                            svc.logger()
                                .info("api", format!("loaded {tls_source} TLS certificate for HTTPS"));
                        }
                        Some(cfg)
                    }
                    Err(e) => {
                        if let Some(svc) = services.as_ref() {
                            svc.logger().warn("api", format!("failed to load TLS cert: {e}"));
                        }
                        None
                    }
                },
                None => None,
            };
            cached_identity = live_id;
        }

        if current_bind != Some(desired_addr) {
            match TcpListener::bind(desired_addr).await {
                Ok(l) => {
                    if let Some(svc) = services.as_ref() {
                        let scheme = if cached_tls.is_some() { "https" } else { "http" };
                        svc.logger().info(
                            "api",
                            format!("REST & WebSocket API listening on {scheme}://{desired_addr}/api/v1"),
                        );
                    }
                    listener = Some(l);
                    current_bind = Some(desired_addr);
                }
                Err(e) => {
                    if let Some(svc) = services.as_ref() {
                        svc.logger()
                            .warn("api", format!("failed to bind {desired_addr}: {e}"));
                    }
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    continue;
                }
            }
        }

        if let Some(ref l) = listener {
            match tokio::time::timeout(Duration::from_secs(2), l.accept()).await {
                Ok(Ok((stream, peer_addr))) => {
                    let peer_ip = peer_addr.ip().to_string();
                    let rv = Arc::clone(&revoked_tokens);
                    let st = Arc::clone(&store);
                    let cp = config_path.clone();
                    let sv = services.clone();
                    let cr = cors.clone();
                    let th = traffic_history.clone();
                    let sm = sys_metrics.clone();
                    if let Some(tls_cfg) = cached_tls.clone() {
                        tokio::spawn(async move {
                            if let Ok(tls) = TlsStream::new(stream, tls_cfg) {
                                handle_http_client(
                                    tls, peer_ip, secret, rv, st, cp, sv, cr, th, sm,
                                )
                                .await;
                            }
                        });
                    } else {
                        tokio::spawn(handle_http_client(
                            stream, peer_ip, secret, rv, st, cp, sv, cr, th, sm,
                        ));
                    }
                }
                Ok(Err(_)) | Err(_) => {}
            }
        }
    }
}

fn build_history_entries(store: &ConfigStore) -> Vec<serde_json::Value> {
    let history = store.history();
    let running = store.running();
    history
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let next_cfg = if i + 1 < history.len() {
                &history[i + 1].config
            } else {
                running
            };
            let diff = render_diff(&r.config, next_cfg);
            serde_json::json!({
                "revision": r.id,
                "timestamp": r.timestamp_unix,
                "diff": diff,
            })
        })
        .collect()
}

fn parse_kmsg_firewall_line(record: &str) -> Option<serde_json::Value> {
    let (hdr, msg) = record.split_once(';')?;
    let msg = msg.trim();
    let idx = msg.find("bramble:")?;
    let after = &msg[idx + "bramble:".len()..];
    let mut parts = after.split_whitespace();
    let tag = parts.next()?;
    let mut tag_parts = tag.split(':');
    let zone_raw = tag_parts.next()?;
    let rule = tag_parts.next()?;
    let action = tag_parts.next().unwrap_or("");
    let zone_pair = if let Some((fz, tz)) = zone_raw.split_once('-') {
        format!("{fz} -> {tz}")
    } else {
        zone_raw.to_owned()
    };

    let mut hdr_parts = hdr.split(',');
    let _level = hdr_parts.next();
    let seq: u64 = hdr_parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);
    let ts_us: u64 = hdr_parts.next().and_then(|s| s.parse().ok()).unwrap_or(0);

    let mut in_if = "";
    let mut out_if = "";
    let mut src = "";
    let mut dst = "";
    let mut proto = "";
    let mut spt = "";
    let mut dpt = "";
    let mut len = "";
    for tok in parts {
        if let Some((k, v)) = tok.split_once('=') {
            match k {
                "IN" => in_if = v,
                "OUT" => out_if = v,
                "SRC" => src = v,
                "DST" => dst = v,
                "PROTO" => proto = v,
                "SPT" => spt = v,
                "DPT" => dpt = v,
                "LEN" => len = v,
                _ => {}
            }
        }
    }

    Some(serde_json::json!({
        "seq": seq,
        "uptime_ms": ts_us / 1000,
        "zone_pair": zone_pair,
        "rule": rule,
        "action": action,
        "in_if": in_if,
        "out_if": out_if,
        "src": src,
        "dst": dst,
        "proto": proto,
        "spt": spt,
        "dpt": dpt,
        "len": len,
        "raw": msg,
    }))
}

fn read_firewall_kmsg_events(max_events: usize) -> Vec<serde_json::Value> {
    #[cfg(target_os = "linux")]
    {
        use std::collections::VecDeque;
        use std::io::Read;
        use std::os::unix::fs::OpenOptionsExt;

        let Ok(mut file) = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open("/dev/kmsg")
        else {
            return Vec::new();
        };

        let mut ring = VecDeque::with_capacity(max_events);
        let mut buf = [0u8; 8192];
        for _ in 0..8192 {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    let line = String::from_utf8_lossy(&buf[..n]);
                    if let Some(ev) = parse_kmsg_firewall_line(&line) {
                        if ring.len() >= max_events {
                            ring.pop_front();
                        }
                        ring.push_back(ev);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(e) if e.raw_os_error() == Some(libc::EPIPE) => continue,
                Err(_) => break,
            }
        }
        ring.into_iter().collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = max_events;
        Vec::new()
    }
}

fn parse_conntrack_live_flows(raw: &str, max_flows: usize) -> Vec<serde_json::Value> {
    let mut rows: Vec<(u64, serde_json::Value)> = Vec::new();
    for line in raw.lines() {
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 6 {
            continue;
        }
        let family = toks[0];
        let proto = toks[2];
        let ttl: u64 = toks[4].parse().unwrap_or(0);
        let unreplied = line.contains("[UNREPLIED]");
        let assured = line.contains("[ASSURED]");
        let state = if !toks[5].contains('=') && !toks[5].starts_with('[') {
            toks[5].to_owned()
        } else if unreplied {
            "UNREPLIED".to_owned()
        } else if assured {
            "ASSURED".to_owned()
        } else {
            "-".to_owned()
        };

        let mut src = "";
        let mut dst = "";
        let mut sport = "";
        let mut dport = "";
        let mut reply_src = "";
        let mut reply_dst = "";
        let mut packets: u64 = 0;
        let mut bytes: u64 = 0;
        let mut seen_src = false;
        let mut seen_dst = false;
        let mut seen_sport = false;
        let mut seen_dport = false;

        for tok in &toks[5..] {
            if let Some((k, v)) = tok.split_once('=') {
                match k {
                    "src" => {
                        if !seen_src {
                            src = v;
                            seen_src = true;
                        } else if reply_src.is_empty() {
                            reply_src = v;
                        }
                    }
                    "dst" => {
                        if !seen_dst {
                            dst = v;
                            seen_dst = true;
                        } else if reply_dst.is_empty() {
                            reply_dst = v;
                        }
                    }
                    "sport" => {
                        if !seen_sport {
                            sport = v;
                            seen_sport = true;
                        }
                    }
                    "dport" => {
                        if !seen_dport {
                            dport = v;
                            seen_dport = true;
                        }
                    }
                    "packets" => packets = packets.saturating_add(v.parse().unwrap_or(0)),
                    "bytes" => bytes = bytes.saturating_add(v.parse().unwrap_or(0)),
                    _ => {}
                }
            }
        }
        if src.is_empty() || dst.is_empty() {
            continue;
        }
        let nat = (!reply_dst.is_empty() && reply_dst != src)
            || (!reply_src.is_empty() && reply_src != dst);
        rows.push((
            bytes,
            serde_json::json!({
                "family": family,
                "proto": proto,
                "ttl": ttl,
                "state": state,
                "src": src,
                "sport": sport,
                "dst": dst,
                "dport": dport,
                "reply_src": reply_src,
                "reply_dst": reply_dst,
                "nat": nat,
                "unreplied": unreplied,
                "packets": packets,
                "bytes": bytes,
            }),
        ));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    rows.into_iter().take(max_flows).map(|(_, v)| v).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_token_issue_and_verify_roundtrip() {
        let secret = [0x42u8; 32];
        let tok = issue_token(&secret, "admin", 3600);
        assert_eq!(verify_token(&secret, &tok).as_deref(), Some("admin"));
        assert_eq!(verify_token(&[0x99u8; 32], &tok), None);
    }

    #[test]
    fn websocket_accept_and_frame_encoding() {
        // RFC 6455 Section 1.3 example key
        assert_eq!(
            websocket_accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
        let frame = encode_ws_text_frame("hello");
        assert_eq!(frame, vec![0x81, 5, b'h', b'e', b'l', b'l', b'o']);
    }

    #[test]
    fn webui_html_is_embedded() {
        assert!(WEBUI_HTML.contains("<title>Bramble</title>"));
        assert!(WEBUI_HTML.contains("/api/v1/ws"));
        assert!(WEBUI_HTML.contains(r#":root[data-theme="light"]"#));
        assert!(WEBUI_HTML.contains("toggleTheme()"));
        assert!(WEBUI_HTML.contains("--accent: #ce81f8;"));
        assert!(WEBUI_HTML.contains("/api/v1/config/commit-confirm"));
        assert!(WEBUI_HTML.contains("/api/v1/config/confirm"));
        assert!(WEBUI_HTML.contains("confirm-pill"));
        assert!(WEBUI_HTML.contains("/api/v1/system/image"));
        assert!(WEBUI_HTML.contains("/api/v1/system/upgrade"));
        assert!(WEBUI_HTML.contains("/api/v1/system/reboot"));
    }

    #[test]
    fn commit_confirm_routes_require_admin() {
        assert_eq!(
            required_api_level("POST", "/api/v1/config/commit-confirm"),
            UserLevel::Admin
        );
        assert_eq!(
            required_api_level("POST", "/api/v1/config/confirm"),
            UserLevel::Admin
        );
        assert_eq!(
            required_api_level("POST", "/api/v1/system/upgrade"),
            UserLevel::Admin
        );
        assert_eq!(
            required_api_level("POST", "/api/v1/system/reboot"),
            UserLevel::Admin
        );
        assert_eq!(
            required_api_level("GET", "/api/v1/system/image"),
            UserLevel::ReadOnly
        );
    }

    #[test]
    fn commit_history_entries_show_changes_introduced_by_each_revision() {
        let mut store = ConfigStore::default();
        store
            .set(&["system", "host-name", "r1"].map(str::to_owned))
            .unwrap();
        store.commit().unwrap();
        store
            .set(&["system", "domain-name", "example.test"].map(str::to_owned))
            .unwrap();
        store.commit().unwrap();

        let entries = build_history_entries(&store);
        assert_eq!(entries.len(), 2);
        assert!(entries[0]["diff"].as_str().unwrap().contains("host-name r1"));
        assert!(entries[1]["diff"].as_str().unwrap().contains("domain-name example.test"));
    }

    #[test]
    fn issue_token_bound_generates_unique_tokens_within_same_second() {
        let secret = [0x42u8; 32];
        let t1 = issue_token_bound(&secret, "admin", "$argon2id$hash1", 3600);
        let t2 = issue_token_bound(&secret, "admin", "$argon2id$hash1", 3600);
        assert_ne!(t1, t2, "tokens issued within the same second must have distinct jti nonces");
        let (u1, fp1, _) = verify_token_parts(&secret, &t1).expect("t1 verifies");
        let (u2, fp2, _) = verify_token_parts(&secret, &t2).expect("t2 verifies");
        assert_eq!(u1, "admin");
        assert_eq!(u2, "admin");
        assert_eq!(fp1, fp2);
        assert!(fp1.is_some());
    }

    #[test]
    fn parses_firewall_kmsg_and_conntrack_live_flows() {
        let kmsg = "4,1823,49102345,-;bramble:lan-wan:10:reject IN=eth1 OUT=eth0 SRC=10.10.1.199 DST=1.1.1.1 LEN=84 PROTO=ICMP TYPE=8 CODE=0\n";
        let ev = parse_kmsg_firewall_line(kmsg).expect("bramble kmsg line parses");
        assert_eq!(ev["seq"], 1823);
        assert_eq!(ev["zone_pair"], "lan -> wan");
        assert_eq!(ev["rule"], "10");
        assert_eq!(ev["action"], "reject");
        assert_eq!(ev["in_if"], "eth1");
        assert_eq!(ev["out_if"], "eth0");
        assert_eq!(ev["src"], "10.10.1.199");
        assert_eq!(ev["dst"], "1.1.1.1");
        assert_eq!(ev["proto"], "ICMP");
        assert!(parse_kmsg_firewall_line("6,1,100,-;unrelated kernel message\n").is_none());

        let ct = "\
ipv4     2 icmp     1 29 src=10.10.1.199 dst=1.1.1.1 type=8 code=0 id=42 packets=9 bytes=756 [UNREPLIED] src=1.1.1.1 dst=172.30.19.11 type=0 code=0 id=42 packets=0 bytes=0 mark=0
ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.1.50 dst=8.8.8.8 sport=51234 dport=443 packets=12 bytes=1800 src=8.8.8.8 dst=172.30.19.11 sport=443 dport=51234 packets=10 bytes=4200 [ASSURED] mark=0
";
        let flows = parse_conntrack_live_flows(ct, 100);
        assert_eq!(flows.len(), 2);
        assert_eq!(flows[0]["proto"], "tcp");
        assert_eq!(flows[0]["nat"], true);
        assert_eq!(flows[0]["bytes"], 6000);
        assert_eq!(flows[1]["proto"], "icmp");
        assert_eq!(flows[1]["unreplied"], true);
        assert_eq!(flows[1]["reply_dst"], "172.30.19.11");
    }
}
