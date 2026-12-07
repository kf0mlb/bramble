//! Pure-Rust RPKI-to-Router (RTR, RFC 8210 v0/v1) client and RFC 6811 Route Origin Validation
//! (ROA VRP table) integrated with BGP route-maps (`match rpki valid|invalid|not-found`).

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::{RpkiState, SyslogLevel};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::ripng::v6_network;
use crate::routing_proto::{DynamicRoutingStatus, RpkiCacheStatus, v4_network};
use crate::syslog::LogRingBuffer;

pub const RTR_VERSION_0: u8 = 0;
pub const RTR_VERSION_1: u8 = 1;

pub const RTR_PDU_SERIAL_NOTIFY: u8 = 0;
pub const RTR_PDU_SERIAL_QUERY: u8 = 1;
pub const RTR_PDU_RESET_QUERY: u8 = 2;
pub const RTR_PDU_CACHE_RESPONSE: u8 = 3;
pub const RTR_PDU_IPV4_PREFIX: u8 = 4;
pub const RTR_PDU_IPV6_PREFIX: u8 = 6;
pub const RTR_PDU_END_OF_DATA: u8 = 7;
pub const RTR_PDU_CACHE_RESET: u8 = 8;
pub const RTR_PDU_ERROR_REPORT: u8 = 10;

/// RFC 8210 RPKI-to-Router Protocol Data Unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RtrPdu {
    SerialNotify {
        version: u8,
        session_id: u16,
        serial: u32,
    },
    SerialQuery {
        version: u8,
        session_id: u16,
        serial: u32,
    },
    ResetQuery {
        version: u8,
    },
    CacheResponse {
        version: u8,
        session_id: u16,
    },
    Ipv4Prefix {
        version: u8,
        announce: bool,
        prefix_len: u8,
        max_len: u8,
        prefix: Ipv4Addr,
        asn: u32,
    },
    Ipv6Prefix {
        version: u8,
        announce: bool,
        prefix_len: u8,
        max_len: u8,
        prefix: Ipv6Addr,
        asn: u32,
    },
    EndOfData {
        version: u8,
        session_id: u16,
        serial: u32,
        refresh: u32,
        retry: u32,
        expire: u32,
    },
    CacheReset {
        version: u8,
    },
    ErrorReport {
        version: u8,
        error_code: u16,
        text: String,
    },
}

pub fn encode_rtr_pdu(pdu: &RtrPdu) -> Vec<u8> {
    let mut out = Vec::new();
    match pdu {
        RtrPdu::SerialNotify {
            version,
            session_id,
            serial,
        } => {
            out.push(*version);
            out.push(RTR_PDU_SERIAL_NOTIFY);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&12u32.to_be_bytes());
            out.extend_from_slice(&serial.to_be_bytes());
        }
        RtrPdu::SerialQuery {
            version,
            session_id,
            serial,
        } => {
            out.push(*version);
            out.push(RTR_PDU_SERIAL_QUERY);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&12u32.to_be_bytes());
            out.extend_from_slice(&serial.to_be_bytes());
        }
        RtrPdu::ResetQuery { version } => {
            out.push(*version);
            out.push(RTR_PDU_RESET_QUERY);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
        }
        RtrPdu::CacheResponse {
            version,
            session_id,
        } => {
            out.push(*version);
            out.push(RTR_PDU_CACHE_RESPONSE);
            out.extend_from_slice(&session_id.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
        }
        RtrPdu::Ipv4Prefix {
            version,
            announce,
            prefix_len,
            max_len,
            prefix,
            asn,
        } => {
            out.push(*version);
            out.push(RTR_PDU_IPV4_PREFIX);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&20u32.to_be_bytes());
            out.push(if *announce { 1 } else { 0 });
            out.push(*prefix_len);
            out.push(*max_len);
            out.push(0);
            out.extend_from_slice(&prefix.octets());
            out.extend_from_slice(&asn.to_be_bytes());
        }
        RtrPdu::Ipv6Prefix {
            version,
            announce,
            prefix_len,
            max_len,
            prefix,
            asn,
        } => {
            out.push(*version);
            out.push(RTR_PDU_IPV6_PREFIX);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&32u32.to_be_bytes());
            out.push(if *announce { 1 } else { 0 });
            out.push(*prefix_len);
            out.push(*max_len);
            out.push(0);
            out.extend_from_slice(&prefix.octets());
            out.extend_from_slice(&asn.to_be_bytes());
        }
        RtrPdu::EndOfData {
            version,
            session_id,
            serial,
            refresh,
            retry,
            expire,
        } => {
            out.push(*version);
            out.push(RTR_PDU_END_OF_DATA);
            out.extend_from_slice(&session_id.to_be_bytes());
            let len = if *version == 0 { 12u32 } else { 24u32 };
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&serial.to_be_bytes());
            if *version >= 1 {
                out.extend_from_slice(&refresh.to_be_bytes());
                out.extend_from_slice(&retry.to_be_bytes());
                out.extend_from_slice(&expire.to_be_bytes());
            }
        }
        RtrPdu::CacheReset { version } => {
            out.push(*version);
            out.push(RTR_PDU_CACHE_RESET);
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&8u32.to_be_bytes());
        }
        RtrPdu::ErrorReport {
            version,
            error_code,
            text,
        } => {
            let tb = text.as_bytes();
            let len = (16 + tb.len()) as u32;
            out.push(*version);
            out.push(RTR_PDU_ERROR_REPORT);
            out.extend_from_slice(&error_code.to_be_bytes());
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(&0u32.to_be_bytes()); // encapsulated PDU len = 0
            out.extend_from_slice(&(tb.len() as u32).to_be_bytes());
            out.extend_from_slice(tb);
        }
    }
    out
}

/// Decode one RTR PDU from the front of `raw`, returning `(pdu, consumed_bytes)`.
pub fn decode_rtr_pdu(raw: &[u8]) -> Option<(RtrPdu, usize)> {
    if raw.len() < 8 {
        return None;
    }
    let version = raw[0];
    let ptype = raw[1];
    let field2 = u16::from_be_bytes([raw[2], raw[3]]);
    let len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    if len < 8 || len > raw.len() {
        return None;
    }
    let pdu = match ptype {
        RTR_PDU_SERIAL_NOTIFY if len >= 12 => RtrPdu::SerialNotify {
            version,
            session_id: field2,
            serial: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
        },
        RTR_PDU_SERIAL_QUERY if len >= 12 => RtrPdu::SerialQuery {
            version,
            session_id: field2,
            serial: u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]),
        },
        RTR_PDU_RESET_QUERY => RtrPdu::ResetQuery { version },
        RTR_PDU_CACHE_RESPONSE => RtrPdu::CacheResponse {
            version,
            session_id: field2,
        },
        RTR_PDU_IPV4_PREFIX if len >= 20 => RtrPdu::Ipv4Prefix {
            version,
            announce: (raw[8] & 1) != 0,
            prefix_len: raw[9],
            max_len: raw[10],
            prefix: Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]),
            asn: u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]),
        },
        RTR_PDU_IPV6_PREFIX if len >= 32 => {
            let mut o = [0u8; 16];
            o.copy_from_slice(&raw[12..28]);
            RtrPdu::Ipv6Prefix {
                version,
                announce: (raw[8] & 1) != 0,
                prefix_len: raw[9],
                max_len: raw[10],
                prefix: Ipv6Addr::from(o),
                asn: u32::from_be_bytes([raw[28], raw[29], raw[30], raw[31]]),
            }
        }
        RTR_PDU_END_OF_DATA if len >= 12 => {
            let serial = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]);
            let (refresh, retry, expire) = if len >= 24 {
                (
                    u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]),
                    u32::from_be_bytes([raw[16], raw[17], raw[18], raw[19]]),
                    u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]),
                )
            } else {
                (3600, 600, 7200)
            };
            RtrPdu::EndOfData {
                version,
                session_id: field2,
                serial,
                refresh,
                retry,
                expire,
            }
        }
        RTR_PDU_CACHE_RESET => RtrPdu::CacheReset { version },
        RTR_PDU_ERROR_REPORT if len >= 16 => {
            let enc_len = u32::from_be_bytes([raw[8], raw[9], raw[10], raw[11]]) as usize;
            let text_off = 12usize.saturating_add(enc_len);
            let text = if text_off + 4 <= len {
                let tlen = u32::from_be_bytes([
                    raw[text_off],
                    raw[text_off + 1],
                    raw[text_off + 2],
                    raw[text_off + 3],
                ]) as usize;
                let end = (text_off + 4 + tlen).min(len);
                String::from_utf8_lossy(&raw[text_off + 4..end]).into_owned()
            } else {
                String::new()
            };
            RtrPdu::ErrorReport {
                version,
                error_code: field2,
                text,
            }
        }
        _ => return None,
    };
    Some((pdu, len))
}

#[derive(Debug, Default)]
struct VrpInner {
    /// `(network, prefix_len, max_len, origin_asn)`
    v4: BTreeSet<(Ipv4Addr, u8, u8, u32)>,
    v6: BTreeSet<(Ipv6Addr, u8, u8, u32)>,
}

/// Thread-safe Validated ROA Payload (VRP) store supporting RFC 6811 Route Origin Validation.
#[derive(Debug, Clone, Default)]
pub struct RpkiVrpTable {
    inner: Arc<RwLock<VrpInner>>,
}

impl RpkiVrpTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn clear(&self) {
        if let Ok(mut g) = self.inner.write() {
            g.v4.clear();
            g.v6.clear();
        }
    }

    pub fn apply_v4(&self, announce: bool, prefix: Ipv4Addr, plen: u8, max_len: u8, asn: u32) {
        if plen > 32 || max_len < plen || max_len > 32 {
            return;
        }
        let key = (v4_network(prefix, plen), plen, max_len, asn);
        if let Ok(mut g) = self.inner.write() {
            if announce {
                g.v4.insert(key);
            } else {
                g.v4.remove(&key);
            }
        }
    }

    pub fn apply_v6(&self, announce: bool, prefix: Ipv6Addr, plen: u8, max_len: u8, asn: u32) {
        if plen > 128 || max_len < plen || max_len > 128 {
            return;
        }
        let key = (v6_network(prefix, plen), plen, max_len, asn);
        if let Ok(mut g) = self.inner.write() {
            if announce {
                g.v6.insert(key);
            } else {
                g.v6.remove(&key);
            }
        }
    }

    pub fn counts(&self) -> (usize, usize) {
        self.inner
            .read()
            .map(|g| (g.v4.len(), g.v6.len()))
            .unwrap_or((0, 0))
    }

    /// RFC 6811 §2 Route Origin Validation for an IPv4 prefix and origin ASN.
    pub fn validate_v4(&self, prefix: Ipv4Addr, plen: u8, origin_as: u32) -> RpkiState {
        let Ok(g) = self.inner.read() else {
            return RpkiState::NotFound;
        };
        let mut covered = false;
        for &(vrp_net, vrp_plen, vrp_max, vrp_asn) in &g.v4 {
            if vrp_plen <= plen && v4_network(prefix, vrp_plen) == vrp_net {
                covered = true;
                if vrp_asn != 0 && vrp_asn == origin_as && plen <= vrp_max {
                    return RpkiState::Valid;
                }
            }
        }
        if covered {
            RpkiState::Invalid
        } else {
            RpkiState::NotFound
        }
    }

    /// RFC 6811 §2 Route Origin Validation for an IPv6 prefix and origin ASN.
    pub fn validate_v6(&self, prefix: Ipv6Addr, plen: u8, origin_as: u32) -> RpkiState {
        let Ok(g) = self.inner.read() else {
            return RpkiState::NotFound;
        };
        let mut covered = false;
        for &(vrp_net, vrp_plen, vrp_max, vrp_asn) in &g.v6 {
            if vrp_plen <= plen && v6_network(prefix, vrp_plen) == vrp_net {
                covered = true;
                if vrp_asn != 0 && vrp_asn == origin_as && plen <= vrp_max {
                    return RpkiState::Valid;
                }
            }
        }
        if covered {
            RpkiState::Invalid
        } else {
            RpkiState::NotFound
        }
    }
}

/// Run the background RPKI-to-Router (RFC 8210) cache client daemon.
pub async fn run_rpki_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let rpki = &config.routing.rpki;
    if !rpki.enable || rpki.cache.is_empty() {
        return;
    }

    let mut caches: Vec<(String, String, u16, u8)> = rpki
        .cache
        .iter()
        .map(|(name, c)| (name.clone(), c.host.clone(), c.port, c.preference))
        .collect();
    caches.sort_by_key(|(_, _, _, pref)| *pref);
    let poll_secs = u64::from(rpki.poll_interval_secs.max(10));
    let vrps = status.rpki_vrps().clone();

    logger.log(
        SyslogLevel::Info,
        "rpki",
        format!(
            "RPKI/RTR (RFC 8210) client started ({} configured cache(s), poll={}s)",
            caches.len(),
            poll_secs
        ),
    );

    let mut cache_idx = 0usize;
    let mut session_id: Option<u16> = None;
    let mut serial: u32 = 0;

    loop {
        let (cname, host, port, pref) = &caches[cache_idx % caches.len()];
        let target = format!("{host}:{port}");
        let mut connected = false;

        if let Ok(Ok(mut stream)) =
            tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&target)).await
        {
            connected = true;
            let req = match session_id {
                Some(sid) => encode_rtr_pdu(&RtrPdu::SerialQuery {
                    version: RTR_VERSION_1,
                    session_id: sid,
                    serial,
                }),
                None => encode_rtr_pdu(&RtrPdu::ResetQuery {
                    version: RTR_VERSION_1,
                }),
            };
            if stream.write_all(&req).await.is_ok() {
                let mut rx = Vec::new();
                let mut tmp = [0u8; 4096];
                let mut done = false;
                while !done {
                    match tokio::time::timeout(Duration::from_secs(15), stream.read(&mut tmp)).await {
                        Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                        Ok(Ok(n)) => {
                            rx.extend_from_slice(&tmp[..n]);
                            while let Some((pdu, used)) = decode_rtr_pdu(&rx) {
                                rx.drain(..used);
                                match pdu {
                                    RtrPdu::CacheResponse {
                                        session_id: sid, ..
                                    } => {
                                        if session_id != Some(sid) {
                                            vrps.clear();
                                            session_id = Some(sid);
                                        }
                                    }
                                    RtrPdu::Ipv4Prefix {
                                        announce,
                                        prefix_len,
                                        max_len,
                                        prefix,
                                        asn,
                                        ..
                                    } => {
                                        vrps.apply_v4(announce, prefix, prefix_len, max_len, asn);
                                    }
                                    RtrPdu::Ipv6Prefix {
                                        announce,
                                        prefix_len,
                                        max_len,
                                        prefix,
                                        asn,
                                        ..
                                    } => {
                                        vrps.apply_v6(announce, prefix, prefix_len, max_len, asn);
                                    }
                                    RtrPdu::EndOfData {
                                        session_id: sid,
                                        serial: ser,
                                        ..
                                    } => {
                                        session_id = Some(sid);
                                        serial = ser;
                                        done = true;
                                        break;
                                    }
                                    RtrPdu::CacheReset { .. } | RtrPdu::ErrorReport { .. } => {
                                        session_id = None;
                                        done = true;
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
        } else {
            cache_idx = cache_idx.wrapping_add(1);
        }

        let (v4_cnt, v6_cnt) = vrps.counts();
        status.set_rpki(vec![RpkiCacheStatus {
            name: cname.clone(),
            endpoint: target,
            preference: *pref,
            state: if connected { "Connected".into() } else { "Disconnected".into() },
            serial,
            vrp_v4_count: v4_cnt,
            vrp_v6_count: v6_cnt,
        }]);

        tokio::time::sleep(Duration::from_secs(poll_secs)).await;
    }
}

pub fn format_rpki_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.rpki_caches.is_empty() {
        return "No RPKI/RTR caches active.\n".into();
    }
    let mut out = String::from("RPKI-to-Router (RFC 8210) Caches:\n");
    for c in &snap.rpki_caches {
        let _ = writeln!(
            out,
            "  {:<14} {:<24} pref={:<3} state={:<12} serial={:<10} VRPs: v4={} v6={}",
            c.name, c.endpoint, c.preference, c.state, c.serial, c.vrp_v4_count, c.vrp_v6_count
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtr_rfc8210_pdu_roundtrip_and_rfc6811_validation() {
        let pdus = vec![
            RtrPdu::ResetQuery { version: 1 },
            RtrPdu::SerialQuery {
                version: 1,
                session_id: 42,
                serial: 9001,
            },
            RtrPdu::CacheResponse {
                version: 1,
                session_id: 42,
            },
            RtrPdu::Ipv4Prefix {
                version: 1,
                announce: true,
                prefix_len: 20,
                max_len: 24,
                prefix: Ipv4Addr::new(198, 51, 100, 0),
                asn: 64512,
            },
            RtrPdu::Ipv6Prefix {
                version: 1,
                announce: true,
                prefix_len: 32,
                max_len: 48,
                prefix: "2001:db8::".parse().unwrap(),
                asn: 64512,
            },
            RtrPdu::EndOfData {
                version: 1,
                session_id: 42,
                serial: 9002,
                refresh: 3600,
                retry: 600,
                expire: 7200,
            },
        ];
        let mut wire = Vec::new();
        for p in &pdus {
            wire.extend_from_slice(&encode_rtr_pdu(p));
        }
        let mut off = 0;
        let mut decoded = Vec::new();
        while off < wire.len() {
            let (p, n) = decode_rtr_pdu(&wire[off..]).expect("valid RTR PDU");
            decoded.push(p);
            off += n;
        }
        assert_eq!(decoded, pdus);

        let tbl = RpkiVrpTable::new();
        tbl.apply_v4(true, Ipv4Addr::new(198, 51, 100, 0), 20, 24, 64512);
        tbl.apply_v6(true, "2001:db8::".parse().unwrap(), 32, 48, 64512);

        // RFC 6811 IPv4 ROV checks
        assert_eq!(
            tbl.validate_v4(Ipv4Addr::new(198, 51, 100, 0), 24, 64512),
            RpkiState::Valid
        );
        // More specific than max_len (25 > 24) -> Invalid
        assert_eq!(
            tbl.validate_v4(Ipv4Addr::new(198, 51, 100, 0), 25, 64512),
            RpkiState::Invalid
        );
        // Wrong origin ASN -> Invalid
        assert_eq!(
            tbl.validate_v4(Ipv4Addr::new(198, 51, 100, 0), 24, 65099),
            RpkiState::Invalid
        );
        // Uncovered prefix -> NotFound
        assert_eq!(
            tbl.validate_v4(Ipv4Addr::new(203, 0, 113, 0), 24, 65099),
            RpkiState::NotFound
        );

        // RFC 6811 IPv6 ROV checks
        assert_eq!(
            tbl.validate_v6("2001:db8:1::".parse().unwrap(), 48, 64512),
            RpkiState::Valid
        );
        assert_eq!(
            tbl.validate_v6("2001:db8:1::".parse().unwrap(), 64, 64512),
            RpkiState::Invalid
        );
    }
}
