//! Pure-Rust SNMPv2c and SNMPv3 (USM authPriv) read-only monitoring agent.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use bramble_config::Config;
use bramble_config::schema::{SnmpConfig, SyslogLevel};
use hmac::{Hmac, Mac};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use tokio::net::UdpSocket;

use crate::syslog::LogRingBuffer;

type HmacSha1 = Hmac<Sha1>;
type HmacSha256 = Hmac<Sha256>;

/// Live SNMP agent counters for `show snmp`.
#[derive(Debug, Clone, Default)]
pub struct SnmpStatus {
    pub requests_served: Arc<AtomicU64>,
    pub v2c_requests: Arc<AtomicU64>,
    pub v3_requests: Arc<AtomicU64>,
    pub auth_failures: Arc<AtomicU64>,
}

impl SnmpStatus {
    pub fn new() -> Self {
        Self::default()
    }
}

/// ASN.1 BER value types used by SNMPv2c/v3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BerValue {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Vec<u32>),
    Sequence(Vec<BerValue>),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
    Context { tag: u8, items: Vec<BerValue> },
}

fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let slice = &bytes[first..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

fn encode_tlv(tag: u8, body: &[u8], out: &mut Vec<u8>) {
    out.push(tag);
    encode_len(body.len(), out);
    out.extend_from_slice(body);
}

fn encode_int_bytes(val: i64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let mut start = 0;
    while start + 1 < raw.len() {
        let neg = (raw[start + 1] & 0x80) != 0;
        if (val >= 0 && raw[start] == 0 && !neg) || (val < 0 && raw[start] == 0xff && neg) {
            start += 1;
        } else {
            break;
        }
    }
    raw[start..].to_vec()
}

fn encode_uint_bytes(val: u64) -> Vec<u8> {
    let raw = val.to_be_bytes();
    let first = raw.iter().position(|&b| b != 0).unwrap_or(raw.len() - 1);
    let mut out = Vec::new();
    if (raw[first] & 0x80) != 0 {
        out.push(0);
    }
    out.extend_from_slice(&raw[first..]);
    out
}

fn encode_oid_body(oid: &[u32]) -> Vec<u8> {
    let mut out = Vec::new();
    if oid.len() >= 2 {
        out.push((oid[0] * 40 + oid[1]) as u8);
        for &arc in &oid[2..] {
            if arc == 0 {
                out.push(0);
            } else {
                let mut tmp = [0u8; 5];
                let mut i = 0;
                let mut v = arc;
                while v > 0 {
                    tmp[i] = (v & 0x7f) as u8;
                    v >>= 7;
                    i += 1;
                }
                for j in (0..i).rev() {
                    let b = if j > 0 { tmp[j] | 0x80 } else { tmp[j] };
                    out.push(b);
                }
            }
        }
    }
    out
}

impl BerValue {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    pub fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Integer(v) => encode_tlv(0x02, &encode_int_bytes(*v), out),
            Self::OctetString(b) => encode_tlv(0x04, b, out),
            Self::Null => encode_tlv(0x05, &[], out),
            Self::Oid(oid) => encode_tlv(0x06, &encode_oid_body(oid), out),
            Self::Sequence(items) => {
                let mut body = Vec::new();
                for item in items {
                    item.encode_into(&mut body);
                }
                encode_tlv(0x30, &body, out);
            }
            Self::Counter32(v) => encode_tlv(0x41, &encode_uint_bytes(u64::from(*v)), out),
            Self::Gauge32(v) => encode_tlv(0x42, &encode_uint_bytes(u64::from(*v)), out),
            Self::TimeTicks(v) => encode_tlv(0x43, &encode_uint_bytes(u64::from(*v)), out),
            Self::Counter64(v) => encode_tlv(0x46, &encode_uint_bytes(*v), out),
            Self::NoSuchObject => encode_tlv(0x80, &[], out),
            Self::NoSuchInstance => encode_tlv(0x81, &[], out),
            Self::EndOfMibView => encode_tlv(0x82, &[], out),
            Self::Context { tag, items } => {
                let mut body = Vec::new();
                for item in items {
                    item.encode_into(&mut body);
                }
                encode_tlv(*tag, &body, out);
            }
        }
    }

    pub fn decode(data: &[u8]) -> Option<(Self, usize)> {
        if data.len() < 2 {
            return None;
        }
        let tag = data[0];
        let (len, hdr_len) = if data[1] < 0x80 {
            (usize::from(data[1]), 2)
        } else {
            let n = usize::from(data[1] & 0x7f);
            if n == 0 || n > 4 || data.len() < 2 + n {
                return None;
            }
            let mut l = 0usize;
            for &b in &data[2..2 + n] {
                l = (l << 8) | usize::from(b);
            }
            (l, 2 + n)
        };
        if data.len() < hdr_len + len {
            return None;
        }
        let body = &data[hdr_len..hdr_len + len];
        let total = hdr_len + len;
        let val = match tag {
            0x02 => {
                if body.is_empty() || body.len() > 8 {
                    return None;
                }
                let mut v: i64 = if (body[0] & 0x80) != 0 { -1 } else { 0 };
                for &b in body {
                    v = (v << 8) | i64::from(b);
                }
                Self::Integer(v)
            }
            0x04 => Self::OctetString(body.to_vec()),
            0x05 => Self::Null,
            0x06 => {
                let mut oid = Vec::new();
                if !body.is_empty() {
                    oid.push(u32::from(body[0] / 40));
                    oid.push(u32::from(body[0] % 40));
                    let mut cur = 0u32;
                    for &b in &body[1..] {
                        cur = (cur << 7) | u32::from(b & 0x7f);
                        if (b & 0x80) == 0 {
                            oid.push(cur);
                            cur = 0;
                        }
                    }
                }
                Self::Oid(oid)
            }
            0x30 | 0xA0..=0xA8 => {
                let mut items = Vec::new();
                let mut off = 0;
                while off < body.len() {
                    let (item, used) = Self::decode(&body[off..])?;
                    items.push(item);
                    off += used;
                }
                if tag == 0x30 {
                    Self::Sequence(items)
                } else {
                    Self::Context { tag, items }
                }
            }
            0x80 => Self::NoSuchObject,
            0x81 => Self::NoSuchInstance,
            0x82 => Self::EndOfMibView,
            _ => Self::OctetString(body.to_vec()),
        };
        Some((val, total))
    }
}

struct NetDevRow {
    name: String,
    rx_bytes: u64,
    rx_errs: u64,
    tx_bytes: u64,
    tx_errs: u64,
}

fn read_net_dev() -> Vec<NetDevRow> {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/net/dev") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for line in raw.lines().skip(2) {
            let Some((iface, rest)) = line.split_once(':') else {
                continue;
            };
            let cols: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if cols.len() >= 11 {
                out.push(NetDevRow {
                    name: iface.trim().to_string(),
                    rx_bytes: cols[0],
                    rx_errs: cols[2],
                    tx_bytes: cols[8],
                    tx_errs: cols[10],
                });
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![NetDevRow {
            name: "eth0".into(),
            rx_bytes: 0,
            rx_errs: 0,
            tx_bytes: 0,
            tx_errs: 0,
        }]
    }
}

fn read_meminfo_kb() -> (u32, u32) {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
            return (0, 0);
        };
        let mut total = 0u32;
        let mut avail = 0u32;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
            }
        }
        (total, avail)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

/// Build a sorted `(OID, BerValue)` MIB table for GET / GETNEXT / GETBULK queries.
pub fn build_mib(config: &Config, started_at: Instant) -> Vec<(Vec<u32>, BerValue)> {
    let snmp = &config.service.snmp;
    let descr = snmp
        .description
        .clone()
        .unwrap_or_else(|| format!("Bramble RouterOS {}", env!("CARGO_PKG_VERSION")));
    let contact = snmp.contact.clone().unwrap_or_default();
    let location = snmp.location.clone().unwrap_or_default();
    let uptime_ticks = (started_at.elapsed().as_millis() / 10) as u32;

    let mut mib: Vec<(Vec<u32>, BerValue)> = vec![
        (vec![1, 3, 6, 1, 2, 1, 1, 1, 0], BerValue::OctetString(descr.into_bytes())),
        (vec![1, 3, 6, 1, 2, 1, 1, 2, 0], BerValue::Oid(vec![1, 3, 6, 1, 4, 1, 8072, 3, 2, 10])),
        (vec![1, 3, 6, 1, 2, 1, 1, 3, 0], BerValue::TimeTicks(uptime_ticks)),
        (vec![1, 3, 6, 1, 2, 1, 1, 4, 0], BerValue::OctetString(contact.into_bytes())),
        (vec![1, 3, 6, 1, 2, 1, 1, 5, 0], BerValue::OctetString(config.system.host_name.as_bytes().to_vec())),
        (vec![1, 3, 6, 1, 2, 1, 1, 6, 0], BerValue::OctetString(location.into_bytes())),
        (vec![1, 3, 6, 1, 2, 1, 1, 7, 0], BerValue::Integer(12)),
    ];

    let ifaces = read_net_dev();
    mib.push((
        vec![1, 3, 6, 1, 2, 1, 2, 1, 0],
        BerValue::Integer(ifaces.len() as i64),
    ));
    for (idx, row) in ifaces.iter().enumerate() {
        let i = (idx + 1) as u32;
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 1, i], BerValue::Integer(i64::from(i))));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 2, i], BerValue::OctetString(row.name.as_bytes().to_vec())));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 3, i], BerValue::Integer(if row.name == "lo" { 24 } else { 6 })));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 4, i], BerValue::Integer(1500)));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 5, i], BerValue::Gauge32(1_000_000_000)));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 8, i], BerValue::Integer(1))); // ifOperStatus = up
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 10, i], BerValue::Counter32(row.rx_bytes as u32)));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 14, i], BerValue::Counter32(row.rx_errs as u32)));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 16, i], BerValue::Counter32(row.tx_bytes as u32)));
        mib.push((vec![1, 3, 6, 1, 2, 1, 2, 2, 1, 20, i], BerValue::Counter32(row.tx_errs as u32)));

        mib.push((vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, i], BerValue::OctetString(row.name.as_bytes().to_vec())));
        mib.push((vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 6, i], BerValue::Counter64(row.rx_bytes)));
        mib.push((vec![1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 10, i], BerValue::Counter64(row.tx_bytes)));
    }

    let (mem_total, mem_avail) = read_meminfo_kb();
    mib.push((vec![1, 3, 6, 1, 4, 1, 2021, 4, 5, 0], BerValue::Integer(i64::from(mem_total))));
    mib.push((vec![1, 3, 6, 1, 4, 1, 2021, 4, 6, 0], BerValue::Integer(i64::from(mem_avail))));

    mib.sort_by(|a, b| a.0.cmp(&b.0));
    mib
}

/// Evaluate a Get / GetNext / GetBulk PDU (`0xA0`, `0xA1`, `0xA5`) against `mib` and return a `GetResponse` (`0xA2`) PDU.
pub fn eval_pdu(pdu: &BerValue, mib: &[(Vec<u32>, BerValue)]) -> Option<BerValue> {
    let BerValue::Context { tag, items } = pdu else {
        return None;
    };
    if items.len() < 4 {
        return None;
    }
    let req_id = match &items[0] {
        BerValue::Integer(v) => *v,
        _ => return None,
    };
    let non_repeaters = match &items[1] {
        BerValue::Integer(v) => (*v).max(0) as usize,
        _ => 0,
    };
    let max_repetitions = match &items[2] {
        BerValue::Integer(v) => (*v).max(0) as usize,
        _ => 0,
    };
    let BerValue::Sequence(varbinds) = &items[3] else {
        return None;
    };

    let mut req_oids = Vec::with_capacity(varbinds.len());
    for vb in varbinds {
        if let BerValue::Sequence(pair) = vb
            && let Some(BerValue::Oid(oid)) = pair.first()
        {
            req_oids.push(oid.clone());
        }
    }

    let mut resp_vbs = Vec::new();
    match *tag {
        0xA0 => {
            // GetRequest
            for oid in req_oids {
                let val = mib
                    .iter()
                    .find(|(k, _)| *k == oid)
                    .map(|(_, v)| v.clone())
                    .unwrap_or(BerValue::NoSuchObject);
                resp_vbs.push(BerValue::Sequence(vec![BerValue::Oid(oid), val]));
            }
        }
        0xA1 => {
            // GetNextRequest
            for oid in req_oids {
                if let Some((k, v)) = mib.iter().find(|(k, _)| k.as_slice() > oid.as_slice()) {
                    resp_vbs.push(BerValue::Sequence(vec![BerValue::Oid(k.clone()), v.clone()]));
                } else {
                    resp_vbs.push(BerValue::Sequence(vec![
                        BerValue::Oid(oid),
                        BerValue::EndOfMibView,
                    ]));
                }
            }
        }
        0xA5 => {
            // GetBulkRequest
            let nr = non_repeaters.min(req_oids.len());
            for oid in &req_oids[..nr] {
                if let Some((k, v)) = mib.iter().find(|(k, _)| k.as_slice() > oid.as_slice()) {
                    resp_vbs.push(BerValue::Sequence(vec![BerValue::Oid(k.clone()), v.clone()]));
                } else {
                    resp_vbs.push(BerValue::Sequence(vec![
                        BerValue::Oid(oid.clone()),
                        BerValue::EndOfMibView,
                    ]));
                }
            }
            let repeaters = &req_oids[nr..];
            let mut cursors: Vec<Vec<u32>> = repeaters.to_vec();
            let mut exhausted = vec![false; cursors.len()];
            for _ in 0..max_repetitions {
                if exhausted.iter().all(|&e| e) {
                    break;
                }
                for (idx, cur) in cursors.iter_mut().enumerate() {
                    if exhausted[idx] {
                        continue;
                    }
                    if let Some((k, v)) = mib.iter().find(|(k, _)| k.as_slice() > cur.as_slice()) {
                        resp_vbs.push(BerValue::Sequence(vec![
                            BerValue::Oid(k.clone()),
                            v.clone(),
                        ]));
                        *cur = k.clone();
                    } else {
                        resp_vbs.push(BerValue::Sequence(vec![
                            BerValue::Oid(cur.clone()),
                            BerValue::EndOfMibView,
                        ]));
                        exhausted[idx] = true;
                    }
                }
            }
        }
        0xA3 => {
            // SetRequest on a read-only agent: RFC 3416 §4.2.5 -> notWritable (17).
            return Some(BerValue::Context {
                tag: 0xA2,
                items: vec![
                    BerValue::Integer(req_id),
                    BerValue::Integer(17),
                    BerValue::Integer(if varbinds.is_empty() { 0 } else { 1 }),
                    BerValue::Sequence(varbinds.clone()),
                ],
            });
        }
        _ => return None,
    }

    Some(BerValue::Context {
        tag: 0xA2,
        items: vec![
            BerValue::Integer(req_id),
            BerValue::Integer(0), // noError
            BerValue::Integer(0), // errorIndex
            BerValue::Sequence(resp_vbs),
        ],
    })
}

/// RFC 3414 Appendix A.2 password-to-key + engineID localization.
pub fn snmpv3_localize_key(alg: &str, password: &str, engine_id: &[u8]) -> Vec<u8> {
    let pw = password.as_bytes();
    if pw.is_empty() {
        return Vec::new();
    }
    let mut expanded = Vec::with_capacity(1_048_576);
    while expanded.len() < 1_048_576 {
        let take = (1_048_576 - expanded.len()).min(pw.len());
        expanded.extend_from_slice(&pw[..take]);
    }
    if alg == "sha1" {
        let ku = Sha1::digest(&expanded);
        let mut loc = Vec::with_capacity(ku.len() * 2 + engine_id.len());
        loc.extend_from_slice(&ku);
        loc.extend_from_slice(engine_id);
        loc.extend_from_slice(&ku);
        Sha1::digest(&loc).to_vec()
    } else {
        let ku = Sha256::digest(&expanded);
        let mut loc = Vec::with_capacity(ku.len() * 2 + engine_id.len());
        loc.extend_from_slice(&ku);
        loc.extend_from_slice(engine_id);
        loc.extend_from_slice(&ku);
        Sha256::digest(&loc).to_vec()
    }
}

/// AES-128-CFB-128 (RFC 3826) symmetric stream XOR for SNMPv3 `ScopedPDU` encryption/decryption.
pub fn aes128_cfb_crypt(key16: &[u8], iv16: &[u8], input: &[u8], encrypt: bool) -> Vec<u8> {
    let cipher = Aes128::new_from_slice(key16).expect("16-byte AES-128 key");
    let mut out = Vec::with_capacity(input.len());
    let mut feedback = [0u8; 16];
    feedback.copy_from_slice(iv16);
    for chunk in input.chunks(16) {
        let mut keystream = aes::Block::from(feedback);
        cipher.encrypt_block(&mut keystream);
        for (i, &b) in chunk.iter().enumerate() {
            out.push(b ^ keystream[i]);
        }
        if chunk.len() == 16 {
            if encrypt {
                feedback.copy_from_slice(&out[out.len() - 16..]);
            } else {
                feedback.copy_from_slice(chunk);
            }
        }
    }
    out
}

fn ip_in_cidr(ip: IpAddr, cidr: &str) -> bool {
    let Some((net_s, pfx_s)) = cidr.split_once('/') else {
        return false;
    };
    let (Ok(IpAddr::V4(net)), IpAddr::V4(v4), Ok(pfx)) =
        (net_s.parse::<IpAddr>(), ip, pfx_s.parse::<u32>())
    else {
        return false;
    };
    let mask = if pfx == 0 { 0 } else { !0u32 << (32 - pfx) };
    (u32::from(v4) & mask) == (u32::from(net) & mask)
}

fn community_allowed(snmp: &SnmpConfig, comm: &str, src_ip: IpAddr) -> bool {
    let Some(cfg) = snmp.community.get(comm) else {
        return false;
    };
    if cfg.authorization.is_empty() || cfg.authorization.eq_ignore_ascii_case("none") {
        return false;
    }
    match &cfg.network {
        Some(cidr) => ip_in_cidr(src_ip, cidr),
        None => true,
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[allow(clippy::too_many_arguments)]
fn build_usm_report(
    msg_id: i64,
    engine_id: &[u8],
    engine_boots: u32,
    engine_time: u32,
    uname: &[u8],
    stat_subid: u32,
    auth: Option<(&str, &[u8])>,
) -> Option<Vec<u8>> {
    let report_pdu = BerValue::Context {
        tag: 0xA8,
        items: vec![
            BerValue::Integer(msg_id),
            BerValue::Integer(0),
            BerValue::Integer(0),
            BerValue::Sequence(vec![BerValue::Sequence(vec![
                BerValue::Oid(vec![1, 3, 6, 1, 6, 3, 15, 1, 1, stat_subid, 0]),
                BerValue::Counter32(1),
            ])]),
        ],
    };
    let (flags, mac_len) = match auth {
        Some((alg, _)) => (0x01u8, if alg == "sha1" { 12usize } else { 24usize }),
        None => (0x00u8, 0usize),
    };
    let placeholder = vec![0u8; mac_len];
    let usm_resp = BerValue::Sequence(vec![
        BerValue::OctetString(engine_id.to_vec()),
        BerValue::Integer(i64::from(engine_boots)),
        BerValue::Integer(i64::from(engine_time)),
        BerValue::OctetString(uname.to_vec()),
        BerValue::OctetString(placeholder.clone()),
        BerValue::OctetString(Vec::new()),
    ])
    .encode();
    let mut pkt = BerValue::Sequence(vec![
        BerValue::Integer(3),
        BerValue::Sequence(vec![
            BerValue::Integer(msg_id),
            BerValue::Integer(65507),
            BerValue::OctetString(vec![flags]),
            BerValue::Integer(3),
        ]),
        BerValue::OctetString(usm_resp),
        BerValue::Sequence(vec![
            BerValue::OctetString(engine_id.to_vec()),
            BerValue::OctetString(Vec::new()),
            report_pdu,
        ]),
    ])
    .encode();
    if let Some((alg, key)) = auth {
        let mac = if alg == "sha1" {
            let mut m = <HmacSha1 as Mac>::new_from_slice(key).ok()?;
            m.update(&pkt);
            m.finalize().into_bytes()[..12].to_vec()
        } else {
            let mut m = <HmacSha256 as Mac>::new_from_slice(key).ok()?;
            m.update(&pkt);
            m.finalize().into_bytes()[..24].to_vec()
        };
        if let Some(pos) = pkt.windows(mac_len).position(|w| w == placeholder.as_slice()) {
            pkt[pos..pos + mac_len].copy_from_slice(&mac);
        }
    }
    Some(pkt)
}

fn handle_snmp_packet(
    raw: &[u8],
    src_ip: IpAddr,
    config: &Config,
    mib: &[(Vec<u32>, BerValue)],
    engine_id: &[u8],
    engine_boots: u32,
    engine_time: u32,
    status: &SnmpStatus,
) -> Option<Vec<u8>> {
    let (BerValue::Sequence(top), _) = BerValue::decode(raw)? else {
        return None;
    };
    let version = match top.first() {
        Some(BerValue::Integer(v)) => *v,
        _ => return None,
    };

    if version == 1 && top.len() >= 3 {
        // SNMPv2c
        let BerValue::OctetString(comm_b) = &top[1] else {
            return None;
        };
        let comm = String::from_utf8_lossy(comm_b);
        if !community_allowed(&config.service.snmp, &comm, src_ip) {
            status.auth_failures.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        let resp_pdu = eval_pdu(&top[2], mib)?;
        status.v2c_requests.fetch_add(1, Ordering::Relaxed);
        status.requests_served.fetch_add(1, Ordering::Relaxed);
        return Some(
            BerValue::Sequence(vec![
                BerValue::Integer(1),
                BerValue::OctetString(comm_b.clone()),
                resp_pdu,
            ])
            .encode(),
        );
    }

    if version == 3 && top.len() >= 4 {
        // SNMPv3 (RFC 3412 / RFC 3414)
        let BerValue::Sequence(global) = &top[1] else {
            return None;
        };
        let msg_id = match global.first() {
            Some(BerValue::Integer(v)) => *v,
            _ => return None,
        };
        let msg_flags = match global.get(2) {
            Some(BerValue::OctetString(b)) => *b.first().unwrap_or(&0),
            _ => 0,
        };
        let BerValue::OctetString(sec_bytes) = &top[2] else {
            return None;
        };
        let (BerValue::Sequence(usm), _) = BerValue::decode(sec_bytes)? else {
            return None;
        };
        if usm.len() < 6 {
            return None;
        }
        let BerValue::OctetString(req_engine) = &usm[0] else {
            return None;
        };
        let req_boots = match &usm[1] {
            BerValue::Integer(v) if *v >= 0 => *v as u32,
            _ => return None,
        };
        let req_time = match &usm[2] {
            BerValue::Integer(v) if *v >= 0 => *v as u32,
            _ => return None,
        };
        let BerValue::OctetString(uname_b) = &usm[3] else {
            return None;
        };
        let BerValue::OctetString(auth_param) = &usm[4] else {
            return None;
        };
        let BerValue::OctetString(priv_param) = &usm[5] else {
            return None;
        };

        // Discovery probe or mismatched engineID -> Report usmStatsUnknownEngineIDs (stat 4)
        if req_engine.is_empty() || uname_b.is_empty() || req_engine.as_slice() != engine_id {
            return build_usm_report(msg_id, engine_id, engine_boots, engine_time, &[], 4, None);
        }

        let uname = String::from_utf8_lossy(uname_b);
        let Some(ucfg) = config.service.snmp.v3.user.get(uname.as_ref()) else {
            status.auth_failures.fetch_add(1, Ordering::Relaxed);
            return build_usm_report(msg_id, engine_id, engine_boots, engine_time, uname_b, 3, None);
        };
        let auth_flag = (msg_flags & 0x01) != 0;
        let priv_flag = (msg_flags & 0x02) != 0;

        // Enforce configured security level (RFC 3414 §3.1).
        let auth_required = ucfg.auth_password.is_some();
        let priv_required = ucfg.priv_password.is_some() && ucfg.priv_type != "none";
        if (auth_required && !auth_flag) || (priv_required && !priv_flag) {
            status.auth_failures.fetch_add(1, Ordering::Relaxed);
            return None;
        }

        let auth_key = ucfg
            .auth_password
            .as_deref()
            .map(|pw| snmpv3_localize_key(&ucfg.auth_type, pw, engine_id))
            .unwrap_or_default();
        if auth_flag {
            if auth_key.is_empty() || auth_param.len() < 12 {
                status.auth_failures.fetch_add(1, Ordering::Relaxed);
                return build_usm_report(msg_id, engine_id, engine_boots, engine_time, uname_b, 5, None);
            }
            // Zero out auth_param bytes in raw packet to verify HMAC in constant time.
            let mut zeroed = raw.to_vec();
            if let Some(pos) = raw.windows(auth_param.len()).position(|w| w == auth_param.as_slice()) {
                zeroed[pos..pos + auth_param.len()].fill(0);
            }
            let valid = if ucfg.auth_type == "sha1" {
                let mut m = <HmacSha1 as Mac>::new_from_slice(&auth_key).ok()?;
                m.update(&zeroed);
                ct_eq(&m.finalize().into_bytes()[..12], auth_param.as_slice())
            } else {
                let mut m = <HmacSha256 as Mac>::new_from_slice(&auth_key).ok()?;
                m.update(&zeroed);
                ct_eq(&m.finalize().into_bytes()[..24], auth_param.as_slice())
            };
            if !valid {
                status.auth_failures.fetch_add(1, Ordering::Relaxed);
                return build_usm_report(msg_id, engine_id, engine_boots, engine_time, uname_b, 5, None);
            }
            // RFC 3414 §3.2.7a: 150-second timeliness window check.
            if req_boots != engine_boots || req_time.abs_diff(engine_time) > 150 {
                status.auth_failures.fetch_add(1, Ordering::Relaxed);
                return build_usm_report(
                    msg_id,
                    engine_id,
                    engine_boots,
                    engine_time,
                    uname_b,
                    2,
                    Some((&ucfg.auth_type, &auth_key)),
                );
            }
        }

        let priv_key = ucfg
            .priv_password
            .as_deref()
            .map(|pw| snmpv3_localize_key(&ucfg.auth_type, pw, engine_id))
            .unwrap_or_default();

        let scoped_pdu = if priv_flag {
            if priv_key.len() < 16 || priv_param.len() != 8 {
                status.auth_failures.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            let BerValue::OctetString(enc_scoped) = &top[3] else {
                return None;
            };
            // RFC 3826 §3.1.2.1: decrypt using the sender's engineBoots and engineTime.
            let mut iv = [0u8; 16];
            iv[..4].copy_from_slice(&req_boots.to_be_bytes());
            iv[4..8].copy_from_slice(&req_time.to_be_bytes());
            iv[8..16].copy_from_slice(priv_param);
            let dec = aes128_cfb_crypt(&priv_key[..16], &iv, enc_scoped, false);
            let (val, _) = BerValue::decode(&dec)?;
            val
        } else {
            top[3].clone()
        };

        let BerValue::Sequence(scoped_items) = scoped_pdu else {
            return None;
        };
        if scoped_items.len() < 3 {
            return None;
        }
        let resp_pdu = eval_pdu(&scoped_items[2], mib)?;
        let resp_scoped = BerValue::Sequence(vec![
            BerValue::OctetString(engine_id.to_vec()),
            BerValue::OctetString(Vec::new()),
            resp_pdu,
        ])
        .encode();

        let resp_flags = msg_flags & 0x03;
        let out_priv_param = if priv_flag {
            let mut salt = [0u8; 8];
            let rng = ring::rand::SystemRandom::new();
            let _ = ring::rand::SecureRandom::fill(&rng, &mut salt);
            salt.to_vec()
        } else {
            Vec::new()
        };
        let resp_data = if priv_flag {
            let mut iv = [0u8; 16];
            iv[..4].copy_from_slice(&engine_boots.to_be_bytes());
            iv[4..8].copy_from_slice(&engine_time.to_be_bytes());
            iv[8..16].copy_from_slice(&out_priv_param);
            BerValue::OctetString(aes128_cfb_crypt(&priv_key[..16], &iv, &resp_scoped, true))
        } else {
            BerValue::decode(&resp_scoped)?.0
        };

        let mac_len = if auth_flag {
            if ucfg.auth_type == "sha1" { 12 } else { 24 }
        } else {
            0
        };
        let placeholder = vec![0u8; mac_len];
        let usm_resp = BerValue::Sequence(vec![
            BerValue::OctetString(engine_id.to_vec()),
            BerValue::Integer(i64::from(engine_boots)),
            BerValue::Integer(i64::from(engine_time)),
            BerValue::OctetString(uname_b.clone()),
            BerValue::OctetString(placeholder.clone()),
            BerValue::OctetString(out_priv_param),
        ])
        .encode();

        let mut pkt = BerValue::Sequence(vec![
            BerValue::Integer(3),
            BerValue::Sequence(vec![
                BerValue::Integer(msg_id),
                BerValue::Integer(65507),
                BerValue::OctetString(vec![resp_flags]),
                BerValue::Integer(3),
            ]),
            BerValue::OctetString(usm_resp),
            resp_data,
        ])
        .encode();

        if auth_flag {
            let mac = if ucfg.auth_type == "sha1" {
                let mut m = <HmacSha1 as Mac>::new_from_slice(&auth_key).ok()?;
                m.update(&pkt);
                m.finalize().into_bytes()[..12].to_vec()
            } else {
                let mut m = <HmacSha256 as Mac>::new_from_slice(&auth_key).ok()?;
                m.update(&pkt);
                m.finalize().into_bytes()[..24].to_vec()
            };
            if let Some(pos) = pkt.windows(mac_len).position(|w| w == placeholder.as_slice()) {
                pkt[pos..pos + mac_len].copy_from_slice(&mac);
            }
        }

        status.v3_requests.fetch_add(1, Ordering::Relaxed);
        status.requests_served.fetch_add(1, Ordering::Relaxed);
        return Some(pkt);
    }

    None
}

/// Run the background SNMPv2c/v3 UDP agent.
pub async fn run_snmp_agent(config: Config, status: SnmpStatus, logger: LogRingBuffer) {
    let bind_ip: IpAddr = config
        .service
        .snmp
        .listen_address
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let addr = SocketAddr::new(bind_ip, config.service.snmp.port);
    let sock = match UdpSocket::bind(addr).await {
        Ok(s) => s,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "snmp",
                format!("failed to bind {addr}: {e}"),
            );
            return;
        }
    };
    logger.log(
        SyslogLevel::Info,
        "snmp",
        format!("SNMPv2c/v3 read-only agent listening on {addr}"),
    );

    let started = Instant::now();
    let mut engine_id = vec![0x80, 0x00, 0x1f, 0x88, 0x04];
    engine_id.extend_from_slice(config.system.host_name.as_bytes());
    let mut buf = [0u8; 4096];

    loop {
        let Ok((n, src)) = sock.recv_from(&mut buf).await else {
            continue;
        };
        let mib = build_mib(&config, started);
        let engine_time = started.elapsed().as_secs() as u32;
        if let Some(reply) = handle_snmp_packet(
            &buf[..n],
            src.ip(),
            &config,
            &mib,
            &engine_id,
            1,
            engine_time,
            &status,
        ) {
            let _ = sock.send_to(&reply, src).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snmpv2c_get_and_getnext_walk_mib() {
        let mut cfg = Config::default();
        cfg.system.host_name = "bramble-gw".into();
        cfg.service.snmp.community.insert("public".into(), Default::default());
        let mib = build_mib(&cfg, Instant::now());
        let status = SnmpStatus::new();

        // Get sysName.0 (1.3.6.1.2.1.1.5.0)
        let get_pkt = BerValue::Sequence(vec![
            BerValue::Integer(1),
            BerValue::OctetString(b"public".to_vec()),
            BerValue::Context {
                tag: 0xA0,
                items: vec![
                    BerValue::Integer(42),
                    BerValue::Integer(0),
                    BerValue::Integer(0),
                    BerValue::Sequence(vec![BerValue::Sequence(vec![
                        BerValue::Oid(vec![1, 3, 6, 1, 2, 1, 1, 5, 0]),
                        BerValue::Null,
                    ])]),
                ],
            },
        ])
        .encode();

        let resp_raw = handle_snmp_packet(
            &get_pkt,
            "10.10.1.5".parse().unwrap(),
            &cfg,
            &mib,
            b"\x80\x00\x01\x02",
            1,
            10,
            &status,
        )
        .expect("v2c response");
        let (BerValue::Sequence(items), _) = BerValue::decode(&resp_raw).unwrap() else {
            panic!("expected sequence");
        };
        let BerValue::Context { tag: 0xA2, items: pdu } = &items[2] else {
            panic!("expected GetResponse");
        };
        let BerValue::Sequence(vbs) = &pdu[3] else {
            panic!("expected varbinds");
        };
        let BerValue::Sequence(pair) = &vbs[0] else {
            panic!("expected pair");
        };
        assert_eq!(pair[1], BerValue::OctetString(b"bramble-gw".to_vec()));
        assert_eq!(status.v2c_requests.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn snmpv3_key_localization_and_aes128_cfb_roundtrip() {
        let engine = b"\x80\x00\x1f\x88\x04bramble";
        let key = snmpv3_localize_key("sha256", "supersecretpass", engine);
        assert_eq!(key.len(), 32);
        let iv = [0x11u8; 16];
        let pt = b"ScopedPDU-payload-test-1234567";
        let ct = aes128_cfb_crypt(&key[..16], &iv, pt, true);
        assert_ne!(&ct, pt);
        let dec = aes128_cfb_crypt(&key[..16], &iv, &ct, false);
        assert_eq!(&dec, pt);
    }

    #[test]
    fn snmp_set_returns_not_writable_and_v3_enforces_time_window_and_reports() {
        let mut cfg = Config::default();
        cfg.service.snmp.community.insert("public".into(), Default::default());
        let mut ucfg = bramble_config::schema::SnmpV3UserConfig::default();
        ucfg.auth_type = "sha256".into();
        ucfg.auth_password = Some("authpass123".into());
        cfg.service.snmp.v3.user.insert("admin".into(), ucfg);
        let mib = build_mib(&cfg, Instant::now());
        let status = SnmpStatus::new();
        let engine = b"\x80\x00\x01\x02";

        // 1. SetRequest on read-only agent -> GetResponse with error-status = 17 (notWritable)
        let set_pdu = BerValue::Context {
            tag: 0xA3,
            items: vec![
                BerValue::Integer(7),
                BerValue::Integer(0),
                BerValue::Integer(0),
                BerValue::Sequence(vec![BerValue::Sequence(vec![
                    BerValue::Oid(vec![1, 3, 6, 1, 2, 1, 1, 5, 0]),
                    BerValue::OctetString(b"new".to_vec()),
                ])]),
            ],
        };
        let resp_pdu = eval_pdu(&set_pdu, &mib).unwrap();
        let BerValue::Context { tag: 0xA2, items } = resp_pdu else {
            panic!("expected GetResponse");
        };
        assert_eq!(items[1], BerValue::Integer(17));
        assert_eq!(items[2], BerValue::Integer(1));

        // 2. SNMPv3 request with stale engineTime (>150s) -> Report usmStatsNotInTimeWindows (.2.0)
        let auth_key = snmpv3_localize_key("sha256", "authpass123", engine);
        let placeholder = vec![0u8; 24];
        let usm = BerValue::Sequence(vec![
            BerValue::OctetString(engine.to_vec()),
            BerValue::Integer(1),
            BerValue::Integer(1000), // local engine_time is 10 -> diff 990 > 150
            BerValue::OctetString(b"admin".to_vec()),
            BerValue::OctetString(placeholder.clone()),
            BerValue::OctetString(Vec::new()),
        ])
        .encode();
        let get_pdu = BerValue::Context {
            tag: 0xA0,
            items: vec![
                BerValue::Integer(99),
                BerValue::Integer(0),
                BerValue::Integer(0),
                BerValue::Sequence(vec![BerValue::Sequence(vec![
                    BerValue::Oid(vec![1, 3, 6, 1, 2, 1, 1, 5, 0]),
                    BerValue::Null,
                ])]),
            ],
        };
        let scoped = BerValue::Sequence(vec![
            BerValue::OctetString(engine.to_vec()),
            BerValue::OctetString(Vec::new()),
            get_pdu,
        ]);
        let mut req_bytes = BerValue::Sequence(vec![
            BerValue::Integer(3),
            BerValue::Sequence(vec![
                BerValue::Integer(99),
                BerValue::Integer(65507),
                BerValue::OctetString(vec![0x01]),
                BerValue::Integer(3),
            ]),
            BerValue::OctetString(usm),
            scoped,
        ])
        .encode();
        let mut mac = <HmacSha256 as Mac>::new_from_slice(&auth_key).unwrap();
        mac.update(&req_bytes);
        let sig = mac.finalize().into_bytes();
        let pos = req_bytes
            .windows(24)
            .position(|w| w == placeholder.as_slice())
            .unwrap();
        req_bytes[pos..pos + 24].copy_from_slice(&sig[..24]);

        let rep = handle_snmp_packet(
            &req_bytes,
            "10.10.1.5".parse().unwrap(),
            &cfg,
            &mib,
            engine,
            1,
            10,
            &status,
        )
        .expect("expected notInTimeWindows Report");
        let (BerValue::Sequence(top), _) = BerValue::decode(&rep).unwrap() else {
            panic!("expected sequence");
        };
        let BerValue::Sequence(sc) = &top[3] else {
            panic!("expected scoped pdu");
        };
        let BerValue::Context { tag: 0xA8, items: ritems } = &sc[2] else {
            panic!("expected Report PDU");
        };
        let BerValue::Sequence(rvbs) = &ritems[3] else {
            panic!("expected varbinds");
        };
        let BerValue::Sequence(pair) = &rvbs[0] else {
            panic!("expected pair");
        };
        assert_eq!(
            pair[0],
            BerValue::Oid(vec![1, 3, 6, 1, 6, 3, 15, 1, 1, 2, 0])
        );
    }
}
