//! NetFlow v5 and IPFIX (v10) flow exporter reading Linux conntrack accounting.

use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bramble_config::{NetflowConfig, NetflowVersion};
use tokio::time::sleep;

use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    pub key: FlowKey,
    pub packets: u32,
    pub bytes: u32,
    pub first_ms: u32,
    pub last_ms: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowKeyV6 {
    pub src_ip: Ipv6Addr,
    pub dst_ip: Ipv6Addr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecordV6 {
    pub key: FlowKeyV6,
    pub packets: u64,
    pub bytes: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetflowStatsSnapshot {
    pub collectors: Vec<String>,
    pub version: NetflowVersion,
    pub interval_secs: u64,
    pub flows_exported: u64,
    pub packets_sent: u64,
    pub last_export_unix: Option<u64>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct NetflowStatus {
    inner: Arc<Mutex<NetflowStatsSnapshot>>,
}

impl NetflowStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &NetflowConfig) {
        let mut guard = self.inner.lock().expect("netflow status lock");
        guard.collectors = cfg.collectors.clone();
        guard.version = cfg.version;
        guard.interval_secs = cfg.interval_secs;
        if cfg.collectors.is_empty() {
            guard.last_error = None;
        }
    }

    pub fn record_export(&self, flows: u64, packets: u64) {
        let now_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let mut guard = self.inner.lock().expect("netflow status lock");
        guard.flows_exported += flows;
        guard.packets_sent += packets;
        guard.last_export_unix = Some(now_unix);
        guard.last_error = None;
    }

    pub fn record_error(&self, err: String) {
        self.inner.lock().expect("netflow status lock").last_error = Some(err);
    }

    pub fn snapshot(&self) -> NetflowStatsSnapshot {
        self.inner.lock().expect("netflow status lock").clone()
    }
}

pub async fn run_netflow_exporter(
    cfg: NetflowConfig,
    status: NetflowStatus,
    logger: LogRingBuffer,
) {
    if cfg.collectors.is_empty() {
        return;
    }

    let addrs: Vec<SocketAddr> = cfg
        .collectors
        .iter()
        .filter_map(|s| s.parse::<SocketAddr>().ok())
        .collect();
    if addrs.is_empty() {
        return;
    }

    // Best-effort enable Linux conntrack byte/packet accounting.
    let _ = std::fs::write("/proc/sys/net/netfilter/nf_conntrack_acct", "1\n");

    let sock_v4 = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(e) => {
            status.record_error(format!("bind UDP socket: {e}"));
            return;
        }
    };
    let sock_v6 = UdpSocket::bind("[::]:0").ok();

    let start = Instant::now();
    let interval = Duration::from_secs(cfg.interval_secs.max(5));
    let mut prev_totals: HashMap<FlowKey, (u64, u64)> = HashMap::new();
    let mut prev_totals_v6: HashMap<FlowKeyV6, (u64, u64)> = HashMap::new();
    let mut seq = 0u32;

    loop {
        sleep(interval).await;

        let uptime_ms = start.elapsed().as_millis() as u32;
        let unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);

        let raw_text = std::fs::read_to_string("/proc/net/nf_conntrack").unwrap_or_default();
        let raw_flows = parse_conntrack_flows(&raw_text);
        let mut active_keys = HashMap::with_capacity(raw_flows.len());
        let mut delta_records = Vec::new();

        for (key, total_pkts, total_bytes) in raw_flows {
            active_keys.insert(key.clone(), (total_pkts, total_bytes));
            let (prev_pkts, prev_bytes) = prev_totals.get(&key).copied().unwrap_or((0, 0));
            let d_pkts = total_pkts.saturating_sub(prev_pkts);
            let d_bytes = total_bytes.saturating_sub(prev_bytes);
            if d_pkts > 0 {
                delta_records.push(FlowRecord {
                    key,
                    packets: d_pkts.min(u32::MAX as u64) as u32,
                    bytes: d_bytes.min(u32::MAX as u64) as u32,
                    first_ms: uptime_ms.saturating_sub(interval.as_millis() as u32),
                    last_ms: uptime_ms,
                });
            }
        }
        prev_totals = active_keys;

        let mut delta_v6 = Vec::new();
        if matches!(cfg.version, NetflowVersion::Ipfix) {
            let raw_v6 = parse_conntrack_flows_v6(&raw_text);
            let mut active_v6 = HashMap::with_capacity(raw_v6.len());
            for (key, total_pkts, total_bytes) in raw_v6 {
                active_v6.insert(key.clone(), (total_pkts, total_bytes));
                let (prev_pkts, prev_bytes) = prev_totals_v6.get(&key).copied().unwrap_or((0, 0));
                let d_pkts = total_pkts.saturating_sub(prev_pkts);
                let d_bytes = total_bytes.saturating_sub(prev_bytes);
                if d_pkts > 0 {
                    delta_v6.push(FlowRecordV6 {
                        key,
                        packets: d_pkts,
                        bytes: d_bytes,
                    });
                }
            }
            prev_totals_v6 = active_v6;
        }

        if delta_records.is_empty() && delta_v6.is_empty() {
            continue;
        }

        let mut packets_sent = 0u64;
        let mut last_err: Option<String> = None;
        for chunk in delta_records.chunks(25) {
            let payload = match cfg.version {
                NetflowVersion::V5 => {
                    let p = encode_netflow_v5(chunk, uptime_ms, unix_secs, seq);
                    seq = seq.wrapping_add(chunk.len() as u32);
                    p
                }
                NetflowVersion::Ipfix => {
                    let p = encode_ipfix(chunk, unix_secs, seq, cfg.engine_id);
                    seq = seq.wrapping_add(chunk.len() as u32);
                    p
                }
            };
            for addr in &addrs {
                let s = if addr.is_ipv6() {
                    sock_v6.as_ref().unwrap_or(&sock_v4)
                } else {
                    &sock_v4
                };
                match s.send_to(&payload, addr) {
                    Ok(_) => packets_sent += 1,
                    Err(e) => last_err = Some(format!("send to {addr}: {e}")),
                }
            }
        }
        for chunk in delta_v6.chunks(20) {
            let payload = encode_ipfix_v6(chunk, unix_secs, seq, cfg.engine_id);
            seq = seq.wrapping_add(chunk.len() as u32);
            for addr in &addrs {
                let s = if addr.is_ipv6() {
                    sock_v6.as_ref().unwrap_or(&sock_v4)
                } else {
                    &sock_v4
                };
                match s.send_to(&payload, addr) {
                    Ok(_) => packets_sent += 1,
                    Err(e) => last_err = Some(format!("send to {addr}: {e}")),
                }
            }
        }

        if let Some(err) = last_err {
            status.record_error(err.clone());
            logger.warn("netflow", format!("export error: {err}"));
        } else {
            status.record_export((delta_records.len() + delta_v6.len()) as u64, packets_sent);
        }
    }
}

/// Parse `/proc/net/nf_conntrack` lines into `(FlowKey, total_packets, total_bytes)`.
pub fn parse_conntrack_flows(raw: &str) -> Vec<(FlowKey, u64, u64)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 || tokens[0] != "ipv4" {
            continue;
        }
        let Ok(proto) = tokens[3].parse::<u8>() else {
            continue;
        };
        let mut src_ip = None;
        let mut dst_ip = None;
        let mut src_port = 0u16;
        let mut dst_port = 0u16;
        let mut packets = 0u64;
        let mut bytes = 0u64;

        // Take only the original direction tuple (first src/dst/sport/dport/packets/bytes).
        for tok in &tokens[4..] {
            if let Some(v) = tok.strip_prefix("src=")
                && src_ip.is_none()
            {
                src_ip = v.parse::<Ipv4Addr>().ok();
            } else if let Some(v) = tok.strip_prefix("dst=")
                && dst_ip.is_none()
            {
                dst_ip = v.parse::<Ipv4Addr>().ok();
            } else if let Some(v) = tok.strip_prefix("sport=")
                && src_port == 0
            {
                src_port = v.parse::<u16>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("dport=")
                && dst_port == 0
            {
                dst_port = v.parse::<u16>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("packets=")
                && packets == 0
            {
                packets = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("bytes=")
                && bytes == 0
            {
                bytes = v.parse::<u64>().unwrap_or(0);
            }
        }

        if let (Some(src), Some(dst)) = (src_ip, dst_ip) {
            out.push((
                FlowKey {
                    src_ip: src,
                    dst_ip: dst,
                    src_port,
                    dst_port,
                    proto,
                },
                packets,
                bytes,
            ));
        }
    }
    out
}

/// Parse IPv6 `/proc/net/nf_conntrack` lines into `(FlowKeyV6, total_packets, total_bytes)`.
pub fn parse_conntrack_flows_v6(raw: &str) -> Vec<(FlowKeyV6, u64, u64)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 || tokens[0] != "ipv6" {
            continue;
        }
        let Ok(proto) = tokens[3].parse::<u8>() else {
            continue;
        };
        let mut src_ip = None;
        let mut dst_ip = None;
        let mut src_port = 0u16;
        let mut dst_port = 0u16;
        let mut packets = 0u64;
        let mut bytes = 0u64;

        for tok in &tokens[4..] {
            if let Some(v) = tok.strip_prefix("src=")
                && src_ip.is_none()
            {
                src_ip = v.parse::<Ipv6Addr>().ok();
            } else if let Some(v) = tok.strip_prefix("dst=")
                && dst_ip.is_none()
            {
                dst_ip = v.parse::<Ipv6Addr>().ok();
            } else if let Some(v) = tok.strip_prefix("sport=")
                && src_port == 0
            {
                src_port = v.parse::<u16>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("dport=")
                && dst_port == 0
            {
                dst_port = v.parse::<u16>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("packets=")
                && packets == 0
            {
                packets = v.parse::<u64>().unwrap_or(0);
            } else if let Some(v) = tok.strip_prefix("bytes=")
                && bytes == 0
            {
                bytes = v.parse::<u64>().unwrap_or(0);
            }
        }

        if let (Some(src), Some(dst)) = (src_ip, dst_ip) {
            out.push((
                FlowKeyV6 {
                    src_ip: src,
                    dst_ip: dst,
                    src_port,
                    dst_port,
                    proto,
                },
                packets,
                bytes,
            ));
        }
    }
    out
}

/// Encode a NetFlow v5 UDP datagram (24-byte header + N * 48-byte records).
pub fn encode_netflow_v5(
    flows: &[FlowRecord],
    uptime_ms: u32,
    unix_secs: u32,
    seq: u32,
) -> Vec<u8> {
    let count = flows.len().min(30) as u16;
    let mut buf = Vec::with_capacity(24 + (count as usize) * 48);

    // Header (24 bytes)
    buf.extend_from_slice(&5u16.to_be_bytes()); // version = 5
    buf.extend_from_slice(&count.to_be_bytes());
    buf.extend_from_slice(&uptime_ms.to_be_bytes());
    buf.extend_from_slice(&unix_secs.to_be_bytes());
    buf.extend_from_slice(&0u32.to_be_bytes()); // unix_nsecs
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.push(0); // engine_type
    buf.push(0); // engine_id
    buf.extend_from_slice(&0u16.to_be_bytes()); // sampling_interval

    // Records (48 bytes each)
    for f in flows.iter().take(count as usize) {
        buf.extend_from_slice(&f.key.src_ip.octets());
        buf.extend_from_slice(&f.key.dst_ip.octets());
        buf.extend_from_slice(&[0u8; 4]); // nexthop
        buf.extend_from_slice(&0u16.to_be_bytes()); // input if
        buf.extend_from_slice(&0u16.to_be_bytes()); // output if
        buf.extend_from_slice(&f.packets.to_be_bytes());
        buf.extend_from_slice(&f.bytes.to_be_bytes());
        buf.extend_from_slice(&f.first_ms.to_be_bytes());
        buf.extend_from_slice(&f.last_ms.to_be_bytes());
        buf.extend_from_slice(&f.key.src_port.to_be_bytes());
        buf.extend_from_slice(&f.key.dst_port.to_be_bytes());
        buf.push(0); // pad1
        buf.push(0); // tcp_flags
        buf.push(f.key.proto);
        buf.push(0); // tos
        buf.extend_from_slice(&0u16.to_be_bytes()); // src_as
        buf.extend_from_slice(&0u16.to_be_bytes()); // dst_as
        buf.push(0); // src_mask
        buf.push(0); // dst_mask
        buf.extend_from_slice(&0u16.to_be_bytes()); // pad2
    }
    buf
}

/// Encode an IPFIX (v10, RFC 7011) UDP datagram with Template Set (256) + Data Set (capped at 60 flows per MTU).
pub fn encode_ipfix(
    flows: &[FlowRecord],
    unix_secs: u32,
    seq: u32,
    domain_id: u32,
) -> Vec<u8> {
    let flows = &flows[..flows.len().min(60)];
    // Template Set (Set ID = 2): 4B set hdr + 4B tpl hdr + 7 * 4B fields = 36 bytes
    const TEMPLATE_SET_LEN: u16 = 36;
    // Data record: 4 (saddr) + 4 (daddr) + 2 (sport) + 2 (dport) + 1 (proto) + 4 (pkts) + 4 (bytes) = 21 bytes
    let data_records_len = flows.len() * 21;
    let data_set_unpadded = 4 + data_records_len;
    let data_set_pad = (4 - (data_set_unpadded % 4)) % 4;
    let data_set_len = (data_set_unpadded + data_set_pad) as u16;
    let total_len = 16 + TEMPLATE_SET_LEN + data_set_len;

    let mut buf = Vec::with_capacity(total_len as usize);

    // IPFIX Header (16 bytes)
    buf.extend_from_slice(&10u16.to_be_bytes()); // version = 10
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&unix_secs.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&domain_id.to_be_bytes());

    // Template Set (36 bytes)
    buf.extend_from_slice(&2u16.to_be_bytes()); // Set ID = 2 (Template)
    buf.extend_from_slice(&TEMPLATE_SET_LEN.to_be_bytes());
    buf.extend_from_slice(&256u16.to_be_bytes()); // Template ID = 256
    buf.extend_from_slice(&7u16.to_be_bytes()); // Field count = 7
    for (ie_id, len) in [
        (8u16, 4u16),  // sourceIPv4Address
        (12u16, 4u16), // destinationIPv4Address
        (7u16, 2u16),  // sourceTransportPort
        (11u16, 2u16), // destinationTransportPort
        (4u16, 1u16),  // protocolIdentifier
        (2u16, 4u16),  // packetDeltaCount
        (1u16, 4u16),  // octetDeltaCount
    ] {
        buf.extend_from_slice(&ie_id.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
    }

    // Data Set (Set ID = 256)
    buf.extend_from_slice(&256u16.to_be_bytes());
    buf.extend_from_slice(&data_set_len.to_be_bytes());
    for f in flows {
        buf.extend_from_slice(&f.key.src_ip.octets());
        buf.extend_from_slice(&f.key.dst_ip.octets());
        buf.extend_from_slice(&f.key.src_port.to_be_bytes());
        buf.extend_from_slice(&f.key.dst_port.to_be_bytes());
        buf.push(f.key.proto);
        buf.extend_from_slice(&f.packets.to_be_bytes());
        buf.extend_from_slice(&f.bytes.to_be_bytes());
    }
    buf.resize(total_len as usize, 0);
    buf
}

/// Encode an IPFIX (v10, RFC 7011) IPv6 UDP datagram with Template ID 257 and 64-bit delta counters.
pub fn encode_ipfix_v6(
    flows: &[FlowRecordV6],
    unix_secs: u32,
    seq: u32,
    domain_id: u32,
) -> Vec<u8> {
    let flows = &flows[..flows.len().min(20)];
    const TEMPLATE_SET_LEN: u16 = 36;
    // Data record: 16 (saddr6) + 16 (daddr6) + 2 (sport) + 2 (dport) + 1 (proto) + 8 (pkts64) + 8 (bytes64) = 53 bytes
    let data_records_len = flows.len() * 53;
    let data_set_unpadded = 4 + data_records_len;
    let data_set_pad = (4 - (data_set_unpadded % 4)) % 4;
    let data_set_len = (data_set_unpadded + data_set_pad) as u16;
    let total_len = 16 + TEMPLATE_SET_LEN + data_set_len;

    let mut buf = Vec::with_capacity(total_len as usize);
    buf.extend_from_slice(&10u16.to_be_bytes());
    buf.extend_from_slice(&total_len.to_be_bytes());
    buf.extend_from_slice(&unix_secs.to_be_bytes());
    buf.extend_from_slice(&seq.to_be_bytes());
    buf.extend_from_slice(&domain_id.to_be_bytes());

    // Template Set (Set ID = 2, Template ID = 257)
    buf.extend_from_slice(&2u16.to_be_bytes());
    buf.extend_from_slice(&TEMPLATE_SET_LEN.to_be_bytes());
    buf.extend_from_slice(&257u16.to_be_bytes());
    buf.extend_from_slice(&7u16.to_be_bytes());
    for (ie_id, len) in [
        (27u16, 16u16), // sourceIPv6Address
        (28u16, 16u16), // destinationIPv6Address
        (7u16, 2u16),   // sourceTransportPort
        (11u16, 2u16),  // destinationTransportPort
        (4u16, 1u16),   // protocolIdentifier
        (2u16, 8u16),   // packetDeltaCount (64-bit)
        (1u16, 8u16),   // octetDeltaCount (64-bit)
    ] {
        buf.extend_from_slice(&ie_id.to_be_bytes());
        buf.extend_from_slice(&len.to_be_bytes());
    }

    // Data Set (Set ID = 257)
    buf.extend_from_slice(&257u16.to_be_bytes());
    buf.extend_from_slice(&data_set_len.to_be_bytes());
    for f in flows {
        buf.extend_from_slice(&f.key.src_ip.octets());
        buf.extend_from_slice(&f.key.dst_ip.octets());
        buf.extend_from_slice(&f.key.src_port.to_be_bytes());
        buf.extend_from_slice(&f.key.dst_port.to_be_bytes());
        buf.push(f.key.proto);
        buf.extend_from_slice(&f.packets.to_be_bytes());
        buf.extend_from_slice(&f.bytes.to_be_bytes());
    }
    buf.resize(total_len as usize, 0);
    buf
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_conntrack_and_encodes_v5_and_ipfix() {
        let sample = "ipv4     2 tcp      6 431999 ESTABLISHED src=10.10.1.50 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=1800 src=1.1.1.1 dst=172.27.255.112 sport=443 dport=51234 packets=10 bytes=4200\n";
        let parsed = parse_conntrack_flows(sample);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].0.src_ip, Ipv4Addr::new(10, 10, 1, 50));
        assert_eq!(parsed[0].0.dst_port, 443);
        assert_eq!(parsed[0].1, 12);
        assert_eq!(parsed[0].2, 1800);

        let rec = FlowRecord {
            key: parsed[0].0.clone(),
            packets: 12,
            bytes: 1800,
            first_ms: 100,
            last_ms: 200,
        };
        let v5 = encode_netflow_v5(&[rec.clone()], 200, 1_700_000_000, 1);
        assert_eq!(v5.len(), 24 + 48);
        assert_eq!(&v5[0..4], &[0, 5, 0, 1]);

        let ipfix = encode_ipfix(&[rec], 1_700_000_000, 1, 1);
        assert_eq!(&ipfix[0..2], &[0, 10]); // IPFIX version 10
        assert_eq!(ipfix.len() % 4, 0);

        let sample_v6 = "ipv6     10 tcp      6 431999 ESTABLISHED src=2001:db8:1::10 dst=2606:4700:4700::1111 sport=51234 dport=443 packets=20 bytes=6400 src=2606:4700:4700::1111 dst=2001:db8:1::10 sport=443 dport=51234 packets=15 bytes=3200\n";
        let parsed_v6 = parse_conntrack_flows_v6(sample_v6);
        assert_eq!(parsed_v6.len(), 1);
        let rec_v6 = FlowRecordV6 {
            key: parsed_v6[0].0.clone(),
            packets: parsed_v6[0].1,
            bytes: parsed_v6[0].2,
        };
        let ipfix_v6 = encode_ipfix_v6(&[rec_v6], 1_700_000_000, 5, 1);
        assert_eq!(&ipfix_v6[0..2], &[0, 10]);
        assert_eq!(ipfix_v6.len() % 4, 0);
    }
}
