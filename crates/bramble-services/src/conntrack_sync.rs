//! Pure-Rust stateful conntrack synchronization (`NETLINK_NETFILTER` / `ctnetlink`)
//! across VRRP HA pairs.

use std::net::{IpAddr, Ipv4Addr};
#[cfg(target_os = "linux")]
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bramble_config::Config;
#[cfg(target_os = "linux")]
use tokio::net::UdpSocket;
use tokio::time::sleep;

use crate::syslog::LogRingBuffer;
use crate::vrrp::VrrpStatus;
#[cfg(target_os = "linux")]
use crate::vrrp::VrrpState;

pub const CONNTRACK_SYNC_MCAST_ADDR: Ipv4Addr = Ipv4Addr::new(225, 0, 0, 50);
const BATCH_MAGIC: &[u8; 4] = b"BCTS";
/// Version 1 was unauthenticated: a batch was `magic | version | count | records`, and the
/// receiver injected whatever arrived into the kernel conntrack table from any source. Version
/// 2 adds a timestamp and a trailing HMAC-SHA256 over everything before it. v1 batches are
/// rejected outright rather than accepted for compatibility - accepting them would leave the
/// hole open for anyone who simply sends the old version byte.
const BATCH_VERSION: u8 = 2;
/// Version 3 encrypts the conntrack record payload with ChaCha20-Poly1305 (12-byte random nonce,
/// 16-byte Poly1305 tag, header authenticated as AAD) using a key derived from `secret`.
const BATCH_VERSION_V3: u8 = 3;
const RECORD_LEN: usize = 34;
/// Bytes before the records: magic(4) | version(1) | count(2) | unix seconds(8).
const BATCH_HEADER_LEN: usize = 15;
const BATCH_TAG_LEN: usize = 32;
const V3_NONCE_LEN: usize = 12;
const V3_TAG_LEN: usize = 16;
/// How far a batch's timestamp may sit from our clock. Long enough to tolerate a second or two
/// of drift between HA peers, short enough that a captured batch is not worth replaying.
const BATCH_MAX_SKEW_SECS: u64 = 30;

type HmacSha256 = hmac::Hmac<sha2::Sha256>;

fn batch_tag(secret: &[u8], body: &[u8]) -> [u8; BATCH_TAG_LEN] {
    use hmac::Mac;
    let mut mac = <HmacSha256 as Mac>::new_from_slice(secret).expect("hmac accepts any key length");
    mac.update(body);
    let digest = mac.finalize().into_bytes();
    let mut tag = [0u8; BATCH_TAG_LEN];
    tag.copy_from_slice(&digest);
    tag
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConntrackSyncEntry {
    pub proto: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub reply_src_ip: Ipv4Addr,
    pub reply_dst_ip: Ipv4Addr,
    pub reply_src_port: u16,
    pub reply_dst_port: u16,
    pub timeout_secs: u32,
    pub tcp_state: u8,
    pub mark: u32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConntrackSyncSnapshot {
    pub enabled: bool,
    pub interface: Option<String>,
    pub peer: String,
    pub port: u16,
    pub entries_tx: u64,
    pub entries_rx: u64,
    pub last_sync_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ConntrackSyncStatus {
    inner: Arc<Mutex<ConntrackSyncSnapshot>>,
}

impl ConntrackSyncStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, enabled: bool, interface: Option<String>, peer: String, port: u16) {
        let mut g = self.inner.lock().expect("conntrack sync status lock");
        g.enabled = enabled;
        g.interface = interface;
        g.peer = peer;
        g.port = port;
        if !enabled {
            g.last_error = None;
        }
    }

    pub fn record_tx(&self, count: u64) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut g = self.inner.lock().expect("conntrack sync status lock");
        g.entries_tx += count;
        g.last_sync_unix = Some(now_unix);
        g.last_error = None;
    }

    pub fn record_rx(&self, count: u64) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut g = self.inner.lock().expect("conntrack sync status lock");
        g.entries_rx += count;
        g.last_sync_unix = Some(now_unix);
        g.last_error = None;
    }

    pub fn record_error(&self, err: String) {
        self.inner
            .lock()
            .expect("conntrack sync status lock")
            .last_error = Some(err);
    }

    pub fn snapshot(&self) -> ConntrackSyncSnapshot {
        self.inner.lock().expect("conntrack sync status lock").clone()
    }
}

/// Encode a batch of conntrack entries into a compact UDP payload (`BCTS` v1).
/// Encode and authenticate a batch. `now_unix` is taken as an argument so the codec stays
/// testable without a clock.
pub fn encode_conntrack_batch_at(
    entries: &[ConntrackSyncEntry],
    secret: &[u8],
    now_unix: u64,
) -> Vec<u8> {
    let entries = &entries[..entries.len().min(36)];
    let mut out =
        Vec::with_capacity(BATCH_HEADER_LEN + entries.len() * RECORD_LEN + BATCH_TAG_LEN);
    out.extend_from_slice(BATCH_MAGIC);
    out.push(BATCH_VERSION);
    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    out.extend_from_slice(&now_unix.to_be_bytes());
    for e in entries {
        out.push(e.proto);
        out.extend_from_slice(&e.src_ip.octets());
        out.extend_from_slice(&e.dst_ip.octets());
        out.extend_from_slice(&e.src_port.to_be_bytes());
        out.extend_from_slice(&e.dst_port.to_be_bytes());
        out.extend_from_slice(&e.reply_src_ip.octets());
        out.extend_from_slice(&e.reply_dst_ip.octets());
        out.extend_from_slice(&e.reply_src_port.to_be_bytes());
        out.extend_from_slice(&e.reply_dst_port.to_be_bytes());
        out.extend_from_slice(&e.timeout_secs.to_be_bytes());
        out.push(e.tcp_state);
        out.extend_from_slice(&e.mark.to_be_bytes());
    }
    let tag = batch_tag(secret, &out);
    out.extend_from_slice(&tag);
    out
}

pub fn encode_conntrack_batch(entries: &[ConntrackSyncEntry], secret: &[u8]) -> Vec<u8> {
    encode_conntrack_batch_at(entries, secret, unix_now())
}

/// Why a received batch was not applied. Reported so an operator can tell a misconfigured
/// secret from a clock skew from someone probing the port.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BatchReject {
    /// Not a `BCTS` batch, or a version this build does not speak (v1 is unauthenticated).
    Malformed,
    /// The HMAC did not match: the wrong secret, or a forgery.
    BadTag,
    /// Timestamp outside the replay window.
    Stale,
}

/// Decode and authenticate a `BCTS` v2 payload. `now_unix` is an argument so the replay
/// window is testable.
pub fn decode_conntrack_batch_at(
    buf: &[u8],
    secret: &[u8],
    now_unix: u64,
) -> Result<Vec<ConntrackSyncEntry>, BatchReject> {
    if buf.len() < BATCH_HEADER_LEN + BATCH_TAG_LEN
        || &buf[0..4] != BATCH_MAGIC
        || buf[4] != BATCH_VERSION
    {
        return Err(BatchReject::Malformed);
    }
    let count = usize::from(u16::from_be_bytes([buf[5], buf[6]]));
    let body_len = BATCH_HEADER_LEN + count * RECORD_LEN;
    if buf.len() < body_len + BATCH_TAG_LEN {
        return Err(BatchReject::Malformed);
    }
    // Authenticate before looking at anything else in the payload.
    let expect = batch_tag(secret, &buf[..body_len]);
    let got = &buf[body_len..body_len + BATCH_TAG_LEN];
    let mut diff = 0u8;
    for (a, b) in expect.iter().zip(got) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(BatchReject::BadTag);
    }
    let stamp = u64::from_be_bytes([
        buf[7], buf[8], buf[9], buf[10], buf[11], buf[12], buf[13], buf[14],
    ]);
    if now_unix.abs_diff(stamp) > BATCH_MAX_SKEW_SECS {
        return Err(BatchReject::Stale);
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r = &buf[BATCH_HEADER_LEN + i * RECORD_LEN..BATCH_HEADER_LEN + (i + 1) * RECORD_LEN];
        out.push(ConntrackSyncEntry {
            proto: r[0],
            src_ip: Ipv4Addr::new(r[1], r[2], r[3], r[4]),
            dst_ip: Ipv4Addr::new(r[5], r[6], r[7], r[8]),
            src_port: u16::from_be_bytes([r[9], r[10]]),
            dst_port: u16::from_be_bytes([r[11], r[12]]),
            reply_src_ip: Ipv4Addr::new(r[13], r[14], r[15], r[16]),
            reply_dst_ip: Ipv4Addr::new(r[17], r[18], r[19], r[20]),
            reply_src_port: u16::from_be_bytes([r[21], r[22]]),
            reply_dst_port: u16::from_be_bytes([r[23], r[24]]),
            timeout_secs: u32::from_be_bytes([r[25], r[26], r[27], r[28]]),
            tcp_state: r[29],
            mark: u32::from_be_bytes([r[30], r[31], r[32], r[33]]),
        });
    }
    Ok(out)
}

pub fn decode_conntrack_batch(
    buf: &[u8],
    secret: &[u8],
) -> Result<Vec<ConntrackSyncEntry>, BatchReject> {
    decode_conntrack_batch_at(buf, secret, unix_now())
}

fn derive_v3_aead_key(secret: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    let mut hasher = sha2::Sha256::new();
    hasher.update(b"bramble-ctsync-v3:");
    hasher.update(secret);
    let digest = hasher.finalize();
    let mut key = [0u8; 32];
    key.copy_from_slice(&digest);
    key
}

/// Encode and encrypt a batch using `BCTS` v3 (ChaCha20-Poly1305 with header as AAD).
pub fn encode_conntrack_batch_v3_at(
    entries: &[ConntrackSyncEntry],
    secret: &[u8],
    now_unix: u64,
) -> Vec<u8> {
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};
    use ring::rand::{SecureRandom, SystemRandom};

    let entries = &entries[..entries.len().min(36)];
    let mut header = Vec::with_capacity(BATCH_HEADER_LEN);
    header.extend_from_slice(BATCH_MAGIC);
    header.push(BATCH_VERSION_V3);
    header.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    header.extend_from_slice(&now_unix.to_be_bytes());

    let mut payload = Vec::with_capacity(entries.len() * RECORD_LEN + V3_TAG_LEN);
    for e in entries {
        payload.push(e.proto);
        payload.extend_from_slice(&e.src_ip.octets());
        payload.extend_from_slice(&e.dst_ip.octets());
        payload.extend_from_slice(&e.src_port.to_be_bytes());
        payload.extend_from_slice(&e.dst_port.to_be_bytes());
        payload.extend_from_slice(&e.reply_src_ip.octets());
        payload.extend_from_slice(&e.reply_dst_ip.octets());
        payload.extend_from_slice(&e.reply_src_port.to_be_bytes());
        payload.extend_from_slice(&e.reply_dst_port.to_be_bytes());
        payload.extend_from_slice(&e.timeout_secs.to_be_bytes());
        payload.push(e.tcp_state);
        payload.extend_from_slice(&e.mark.to_be_bytes());
    }

    let mut nonce_bytes = [0u8; V3_NONCE_LEN];
    let rng = SystemRandom::new();
    rng.fill(&mut nonce_bytes).expect("system rng");

    let key_bytes = derive_v3_aead_key(secret);
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).expect("aead key"));
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce_bytes),
        Aad::from(&header),
        &mut payload,
    )
    .expect("chacha20-poly1305 seal");

    let mut out = Vec::with_capacity(BATCH_HEADER_LEN + V3_NONCE_LEN + payload.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&payload);
    out
}

pub fn encode_conntrack_batch_v3(entries: &[ConntrackSyncEntry], secret: &[u8]) -> Vec<u8> {
    encode_conntrack_batch_v3_at(entries, secret, unix_now())
}

/// Decrypt and authenticate a `BCTS` v3 ChaCha20-Poly1305 batch.
pub fn decode_conntrack_batch_v3_at(
    buf: &[u8],
    secret: &[u8],
    now_unix: u64,
) -> Result<Vec<ConntrackSyncEntry>, BatchReject> {
    use ring::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, Nonce, UnboundKey};

    if buf.len() < BATCH_HEADER_LEN + V3_NONCE_LEN + V3_TAG_LEN
        || &buf[0..4] != BATCH_MAGIC
        || buf[4] != BATCH_VERSION_V3
    {
        return Err(BatchReject::Malformed);
    }
    let count = usize::from(u16::from_be_bytes([buf[5], buf[6]]));
    let expected_len = BATCH_HEADER_LEN + V3_NONCE_LEN + count * RECORD_LEN + V3_TAG_LEN;
    if buf.len() < expected_len {
        return Err(BatchReject::Malformed);
    }

    let header = &buf[..BATCH_HEADER_LEN];
    let mut nonce_bytes = [0u8; V3_NONCE_LEN];
    nonce_bytes.copy_from_slice(&buf[BATCH_HEADER_LEN..BATCH_HEADER_LEN + V3_NONCE_LEN]);
    let mut ciphertext =
        buf[BATCH_HEADER_LEN + V3_NONCE_LEN..expected_len].to_vec();

    let key_bytes = derive_v3_aead_key(secret);
    let key = LessSafeKey::new(UnboundKey::new(&CHACHA20_POLY1305, &key_bytes).expect("aead key"));
    let plain = key
        .open_in_place(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(header),
            &mut ciphertext,
        )
        .map_err(|_| BatchReject::BadTag)?;

    let stamp = u64::from_be_bytes([
        header[7], header[8], header[9], header[10], header[11], header[12], header[13], header[14],
    ]);
    if now_unix.abs_diff(stamp) > BATCH_MAX_SKEW_SECS {
        return Err(BatchReject::Stale);
    }

    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let r = &plain[i * RECORD_LEN..(i + 1) * RECORD_LEN];
        out.push(ConntrackSyncEntry {
            proto: r[0],
            src_ip: Ipv4Addr::new(r[1], r[2], r[3], r[4]),
            dst_ip: Ipv4Addr::new(r[5], r[6], r[7], r[8]),
            src_port: u16::from_be_bytes([r[9], r[10]]),
            dst_port: u16::from_be_bytes([r[11], r[12]]),
            reply_src_ip: Ipv4Addr::new(r[13], r[14], r[15], r[16]),
            reply_dst_ip: Ipv4Addr::new(r[17], r[18], r[19], r[20]),
            reply_src_port: u16::from_be_bytes([r[21], r[22]]),
            reply_dst_port: u16::from_be_bytes([r[23], r[24]]),
            timeout_secs: u32::from_be_bytes([r[25], r[26], r[27], r[28]]),
            tcp_state: r[29],
            mark: u32::from_be_bytes([r[30], r[31], r[32], r[33]]),
        });
    }
    Ok(out)
}

pub fn decode_conntrack_batch_v3(
    buf: &[u8],
    secret: &[u8],
) -> Result<Vec<ConntrackSyncEntry>, BatchReject> {
    decode_conntrack_batch_v3_at(buf, secret, unix_now())
}

fn tcp_state_code(tok: &str) -> u8 {
    match tok {
        "SYN_SENT" => 1,
        "SYN_RECV" => 2,
        "ESTABLISHED" => 3,
        "FIN_WAIT" => 4,
        "CLOSE_WAIT" => 5,
        "LAST_ACK" => 6,
        "TIME_WAIT" => 7,
        "CLOSE" => 8,
        _ => 3,
    }
}

/// Parse `/proc/net/nf_conntrack` IPv4 lines into [`ConntrackSyncEntry`] tuples (original + reply).
pub fn parse_conntrack_entries_for_sync(raw: &str) -> Vec<ConntrackSyncEntry> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 7 || tokens[0] != "ipv4" {
            continue;
        }
        let Ok(proto) = tokens[3].parse::<u8>() else {
            continue;
        };
        if proto != 6 && proto != 17 {
            continue;
        }
        let timeout_secs = tokens[4].parse::<u32>().unwrap_or(120).max(10);
        let mut tcp_state = 3u8;
        let mut src_ips = Vec::with_capacity(2);
        let mut dst_ips = Vec::with_capacity(2);
        let mut sports = Vec::with_capacity(2);
        let mut dports = Vec::with_capacity(2);
        let mut mark = 0u32;

        for tok in &tokens[5..] {
            if matches!(
                *tok,
                "SYN_SENT"
                    | "SYN_RECV"
                    | "ESTABLISHED"
                    | "FIN_WAIT"
                    | "CLOSE_WAIT"
                    | "LAST_ACK"
                    | "TIME_WAIT"
                    | "CLOSE"
            ) {
                tcp_state = tcp_state_code(tok);
            } else if let Some(v) = tok.strip_prefix("src=")
                && let Ok(ip) = v.parse::<Ipv4Addr>()
            {
                src_ips.push(ip);
            } else if let Some(v) = tok.strip_prefix("dst=")
                && let Ok(ip) = v.parse::<Ipv4Addr>()
            {
                dst_ips.push(ip);
            } else if let Some(v) = tok.strip_prefix("sport=")
                && let Ok(p) = v.parse::<u16>()
            {
                sports.push(p);
            } else if let Some(v) = tok.strip_prefix("dport=")
                && let Ok(p) = v.parse::<u16>()
            {
                dports.push(p);
            } else if let Some(v) = tok.strip_prefix("mark=")
                && let Ok(m) = v.parse::<u32>()
            {
                mark = m;
            }
        }

        if src_ips.len() >= 2 && dst_ips.len() >= 2 && sports.len() >= 2 && dports.len() >= 2 {
            out.push(ConntrackSyncEntry {
                proto,
                src_ip: src_ips[0],
                dst_ip: dst_ips[0],
                src_port: sports[0],
                dst_port: dports[0],
                reply_src_ip: src_ips[1],
                reply_dst_ip: dst_ips[1],
                reply_src_port: sports[1],
                reply_dst_port: dports[1],
                timeout_secs,
                tcp_state,
                mark,
            });
        }
    }
    out
}

fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (payload.len() % 4)) % 4;
    buf.resize(buf.len() + pad, 0);
}

fn push_nested<F>(buf: &mut Vec<u8>, nla_type: u16, build: F)
where
    F: FnOnce(&mut Vec<u8>),
{
    let start = buf.len();
    buf.extend_from_slice(&0u16.to_ne_bytes());
    buf.extend_from_slice(&(nla_type | 0x8000).to_ne_bytes()); // NLA_F_NESTED
    build(buf);
    let total = (buf.len() - start) as u16;
    buf[start..start + 2].copy_from_slice(&total.to_ne_bytes());
}

fn push_tuple(
    buf: &mut Vec<u8>,
    attr_type: u16,
    proto: u8,
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sport: u16,
    dport: u16,
) {
    // CTA_TUPLE_IP = 1, CTA_IP_V4_SRC = 1, CTA_IP_V4_DST = 2
    // CTA_TUPLE_PROTO = 2, CTA_PROTO_NUM = 1, CTA_PROTO_SRC_PORT = 2, CTA_PROTO_DST_PORT = 3
    push_nested(buf, attr_type, |b| {
        push_nested(b, 1, |ip| {
            push_nla(ip, 1, &src.octets());
            push_nla(ip, 2, &dst.octets());
        });
        push_nested(b, 2, |pr| {
            push_nla(pr, 1, &[proto]);
            push_nla(pr, 2, &sport.to_be_bytes());
            push_nla(pr, 3, &dport.to_be_bytes());
        });
    });
}

/// Build a pure-Rust `NETLINK_NETFILTER` (`IPCTNL_MSG_CT_NEW`) message to inject/refresh a flow.
pub fn build_ctnetlink_new_msg(entry: &ConntrackSyncEntry, seq: u32) -> Vec<u8> {
    // NFNL_SUBSYS_CTNETLINK (1) << 8 | IPCTNL_MSG_CT_NEW (0)
    const MSG_TYPE: u16 = 1 << 8;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_ACK: u16 = 0x0004;
    const NLM_F_CREATE: u16 = 0x0400;

    let mut msg = Vec::with_capacity(192);
    // nlmsghdr (16 bytes)
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&MSG_TYPE.to_ne_bytes());
    msg.extend_from_slice(&(NLM_F_REQUEST | NLM_F_CREATE | NLM_F_ACK).to_ne_bytes());
    msg.extend_from_slice(&seq.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    // nfgenmsg (4 bytes): AF_INET=2, NFNETLINK_V0=0, res_id=0
    msg.extend_from_slice(&[2u8, 0, 0, 0]);

    // CTA_TUPLE_ORIG (1) and CTA_TUPLE_REPLY (2)
    push_tuple(
        &mut msg,
        1,
        entry.proto,
        entry.src_ip,
        entry.dst_ip,
        entry.src_port,
        entry.dst_port,
    );
    push_tuple(
        &mut msg,
        2,
        entry.proto,
        entry.reply_src_ip,
        entry.reply_dst_ip,
        entry.reply_src_port,
        entry.reply_dst_port,
    );
    // CTA_STATUS (3): IPS_CONFIRMED (1<<3) | IPS_ASSURED (1<<2) | IPS_SEEN_REPLY (1<<1)
    let status_bits: u32 = (1 << 3) | (1 << 2) | (1 << 1);
    push_nla(&mut msg, 3, &status_bits.to_be_bytes());
    // CTA_TIMEOUT (7)
    push_nla(&mut msg, 7, &entry.timeout_secs.to_be_bytes());
    // CTA_MARK (8)
    if entry.mark != 0 {
        push_nla(&mut msg, 8, &entry.mark.to_be_bytes());
    }
    // CTA_PROTOINFO (4) -> CTA_PROTOINFO_TCP (1) -> CTA_PROTOINFO_TCP_STATE (1)
    if entry.proto == 6 {
        push_nested(&mut msg, 4, |pi| {
            push_nested(pi, 1, |tcp| {
                push_nla(tcp, 1, &[entry.tcp_state]);
            });
        });
    }

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());
    msg
}

#[cfg(target_os = "linux")]
fn inject_conntrack_batch_linux(entries: &[ConntrackSyncEntry]) {
    const NETLINK_NETFILTER: i32 = 12;
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_NETFILTER) };
    if fd < 0 {
        return;
    }
    let mut sa: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    sa.nl_family = libc::AF_NETLINK as u16;
    if unsafe {
        libc::bind(
            fd,
            (&sa as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } >= 0
    {
        let mut ack = [0u8; 256];
        for (i, entry) in entries.iter().enumerate() {
            let msg = build_ctnetlink_new_msg(entry, (i + 1) as u32);
            unsafe {
                libc::send(fd, msg.as_ptr().cast(), msg.len(), 0);
                libc::recv(fd, ack.as_mut_ptr().cast(), ack.len(), libc::MSG_DONTWAIT);
            }
        }
    }
    unsafe { libc::close(fd) };
}

/// Run the stateful conntrack synchronization daemon (`service conntrack-sync`).
pub async fn run_conntrack_sync(
    config: Config,
    status: ConntrackSyncStatus,
    vrrp: VrrpStatus,
    logger: LogRingBuffer,
) {
    let cts = &config.service.conntrack_sync;
    if !cts.enable || cts.disable {
        status.configure(false, None, String::new(), cts.port);
        return;
    }

    // `Config::validate` refuses a commit that enables sync without a secret, so reaching
    // here without one means a hand-edited running.json. Refuse to bind rather than fall back
    // to the unauthenticated behaviour.
    let Some(secret) = cts.secret.as_deref().map(|s| s.as_bytes().to_vec()) else {
        status.configure(false, None, String::new(), cts.port);
        status.record_error("conntrack-sync has no `secret`; receiver not started".into());
        logger.warn(
            "conntrack-sync",
            "refusing to start: `service conntrack-sync secret` is unset, and an unauthenticated receiver would let any host inject conntrack entries",
        );
        return;
    };

    let peer_ip: IpAddr = cts
        .peer_address
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(CONNTRACK_SYNC_MCAST_ADDR));
    let port = cts.port;
    let encrypted = cts.encryption;
    status.configure(true, cts.interface.clone(), peer_ip.to_string(), port);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (vrrp, &secret, encrypted);
        logger.info(
            "conntrack-sync",
            format!(
                "conntrack-sync configured (peer {peer_ip}:{port}, non-Linux host)"
            ),
        );
        loop {
            sleep(Duration::from_secs(3600)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;

        let sock2 = match socket2::Socket::new(
            socket2::Domain::IPV4,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ) {
            Ok(s) => s,
            Err(e) => {
                status.record_error(format!("socket: {e}"));
                return;
            }
        };
        let _ = sock2.set_reuse_address(true);
        let _ = sock2.set_nonblocking(true);
        if let Some(iface) = &cts.interface {
            let c_if = std::ffi::CString::new(iface.as_str()).unwrap_or_default();
            unsafe {
                libc::setsockopt(
                    sock2.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_BINDTODEVICE,
                    c_if.as_ptr() as *const libc::c_void,
                    (iface.len() + 1) as libc::socklen_t,
                );
            }
        }
        let bind_addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        if let Err(e) = sock2.bind(&bind_addr.into()) {
            status.record_error(format!("bind {bind_addr}: {e}"));
            return;
        }
        if peer_ip == IpAddr::V4(CONNTRACK_SYNC_MCAST_ADDR) {
            let _ = sock2.set_multicast_loop_v4(false);
            let _ = sock2.join_multicast_v4(&CONNTRACK_SYNC_MCAST_ADDR, &Ipv4Addr::UNSPECIFIED);
        }

        let std_sock: std::net::UdpSocket = sock2.into();
        let Ok(udp) = UdpSocket::from_std(std_sock) else {
            return;
        };
        let udp = Arc::new(udp);
        let target = SocketAddr::new(peer_ip, port);

        logger.info(
            "conntrack-sync",
            format!("Started stateful conntrack sync (peer {target})"),
        );

        let rx_udp = Arc::clone(&udp);
        let rx_status = status.clone();
        let rx_secret = secret.clone();
        let rx_logger = logger.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            // Rejections are logged at most once a minute per reason: a host spraying the
            // port (even alternating between v1, bad-HMAC, and stale batches) must not be
            // able to fill the log ring and push real events out of it.
            let mut last_report: [Option<std::time::Instant>; 3] = [None; 3];
            while let Ok((n, from)) = rx_udp.recv_from(&mut buf).await {
                // The batch is authenticated below; this only keeps the obvious case cheap
                // and makes `show conntrack-sync` honest about where traffic came from.
                if from.ip() != peer_ip {
                    continue;
                }
                let decoded = if encrypted {
                    decode_conntrack_batch_v3(&buf[..n], &rx_secret)
                } else {
                    decode_conntrack_batch(&buf[..n], &rx_secret)
                };
                match decoded {
                    Ok(entries) if !entries.is_empty() => {
                        inject_conntrack_batch_linux(&entries);
                        rx_status.record_rx(entries.len() as u64);
                    }
                    Ok(_) => {}
                    Err(why) => {
                        let slot = match why {
                            BatchReject::Malformed => 0,
                            BatchReject::BadTag => 1,
                            BatchReject::Stale => 2,
                        };
                        let fresh = match last_report[slot] {
                            Some(at) if at.elapsed() < Duration::from_secs(60) => false,
                            _ => true,
                        };
                        if fresh {
                            last_report[slot] = Some(std::time::Instant::now());
                            let msg = match why {
                                BatchReject::BadTag => "authentication failed (wrong secret?)",
                                BatchReject::Stale => "timestamp outside the replay window (clocks out of step?)",
                                BatchReject::Malformed => "malformed or unauthenticated (v1) batch",
                            };
                            rx_status.record_error(format!("dropped batch from {}: {msg}", from.ip()));
                            rx_logger.warn(
                                "conntrack-sync",
                                format!("dropped batch from {}: {msg}", from.ip()),
                            );
                        }
                    }
                }
            }
        });

        let interval = Duration::from_secs(cts.sync_interval_secs.max(1));
        loop {
            sleep(interval).await;
            let groups = vrrp.snapshot();
            // Transmit when at least one VRRP group is Master, or when VRRP is not configured.
            let should_tx =
                groups.is_empty() || groups.iter().any(|g| g.state == VrrpState::Master);
            if !should_tx {
                continue;
            }
            let Ok(raw) = bramble_dataplane::read_conntrack_proc_format() else {
                continue;
            };
            let entries = parse_conntrack_entries_for_sync(&raw);
            if entries.is_empty() {
                continue;
            }
            for chunk in entries.chunks(36) {
                let pkt = if encrypted {
                    encode_conntrack_batch_v3(chunk, &secret)
                } else {
                    encode_conntrack_batch(chunk, &secret)
                };
                if let Err(e) = udp.send_to(&pkt, target).await {
                    status.record_error(format!("send: {e}"));
                } else {
                    status.record_tx(chunk.len() as u64);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_conntrack_sync_entries_and_roundtrips_batch_and_ctnetlink() {
        let sample = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.1.50 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=1800 src=1.1.1.1 dst=192.0.2.1 sport=443 dport=51234 packets=10 bytes=4200 [ASSURED] mark=7 use=1\n";
        let entries = parse_conntrack_entries_for_sync(sample);
        assert_eq!(entries.len(), 1);
        let e = &entries[0];
        assert_eq!(e.proto, 6);
        assert_eq!(e.src_ip, Ipv4Addr::new(10, 10, 1, 50));
        assert_eq!(e.reply_dst_ip, Ipv4Addr::new(192, 0, 2, 1));
        assert_eq!(e.tcp_state, 3);
        assert_eq!(e.mark, 7);

        let secret = b"correct horse battery staple";
        let encoded = encode_conntrack_batch_at(&entries, secret, 1_000_000);
        let decoded =
            decode_conntrack_batch_at(&encoded, secret, 1_000_000).expect("valid batch");
        assert_eq!(decoded, entries);
        assert_eq!(
            decode_conntrack_batch_at(b"BAD!", secret, 1_000_000),
            Err(BatchReject::Malformed)
        );

        let nl = build_ctnetlink_new_msg(e, 1);
        let nl_len = u32::from_ne_bytes([nl[0], nl[1], nl[2], nl[3]]) as usize;
        assert_eq!(nl_len, nl.len());
        assert_eq!(nl[16], 2); // AF_INET
    }

    fn one_entry() -> Vec<ConntrackSyncEntry> {
        vec![ConntrackSyncEntry {
            proto: 6,
            src_ip: Ipv4Addr::new(10, 0, 0, 1),
            dst_ip: Ipv4Addr::new(10, 0, 0, 2),
            src_port: 1234,
            dst_port: 443,
            reply_src_ip: Ipv4Addr::new(10, 0, 0, 2),
            reply_dst_ip: Ipv4Addr::new(10, 0, 0, 1),
            reply_src_port: 443,
            reply_dst_port: 1234,
            timeout_secs: 60,
            tcp_state: 3,
            mark: 0,
        }]
    }

    /// The whole point of the HMAC: a batch forged by anything that does not hold the secret
    /// must not reach `inject_conntrack_batch_linux`, because that writes straight into the
    /// kernel's conntrack table and a forged ESTABLISHED entry walks through a stateful policy.
    #[test]
    fn a_batch_signed_with_the_wrong_secret_is_rejected() {
        let entries = one_entry();
        let forged = encode_conntrack_batch_at(&entries, b"the attacker's guess", 1_000_000);
        assert_eq!(
            decode_conntrack_batch_at(&forged, b"the real shared secret", 1_000_000),
            Err(BatchReject::BadTag)
        );
    }

    /// Flipping any byte of the payload has to invalidate the tag, including the ones an
    /// attacker would most want to change.
    #[test]
    fn tampering_with_an_authenticated_batch_is_rejected() {
        let secret = b"the real shared secret";
        let good = encode_conntrack_batch_at(&one_entry(), secret, 1_000_000);
        for i in 0..good.len() {
            let mut bad = good.clone();
            bad[i] ^= 0x01;
            assert!(
                decode_conntrack_batch_at(&bad, secret, 1_000_000).is_err(),
                "flipping byte {i} must invalidate the batch"
            );
        }
    }

    /// A batch captured off the wire stops being useful once it ages out of the window.
    #[test]
    fn a_replayed_batch_expires() {
        let secret = b"the real shared secret";
        let pkt = encode_conntrack_batch_at(&one_entry(), secret, 1_000_000);
        assert!(decode_conntrack_batch_at(&pkt, secret, 1_000_020).is_ok());
        assert_eq!(
            decode_conntrack_batch_at(&pkt, secret, 1_000_000 + BATCH_MAX_SKEW_SECS + 1),
            Err(BatchReject::Stale)
        );
        // Also in the other direction, so a peer running fast cannot pre-date batches.
        assert_eq!(
            decode_conntrack_batch_at(&pkt, secret, 1_000_000 - BATCH_MAX_SKEW_SECS - 1),
            Err(BatchReject::Stale)
        );
    }

    /// v1 had no authentication at all. Accepting it "for compatibility" would mean anyone
    /// could opt back into the hole by sending a 1 in the version byte.
    #[test]
    fn an_unauthenticated_v1_batch_is_refused() {
        let mut v1 = Vec::new();
        v1.extend_from_slice(BATCH_MAGIC);
        v1.push(1);
        v1.extend_from_slice(&1u16.to_be_bytes());
        v1.extend_from_slice(&[0u8; RECORD_LEN]);
        assert_eq!(
            decode_conntrack_batch_at(&v1, b"the real shared secret", 1_000_000),
            Err(BatchReject::Malformed)
        );
    }
}
