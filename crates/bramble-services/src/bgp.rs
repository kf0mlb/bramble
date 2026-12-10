//! Pure-Rust BGP-4 / MP-BGP (RFC 4271, 4760, 5492, 6793, 2918, 8950, 4724, 2385, 5925).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::routing_proto::{BgpPeerStatus, DynamicRoutingStatus, parse_v4_cidr};
use crate::syslog::LogRingBuffer;

pub const BGP_PORT: u16 = 179;
const BGP_MARKER: [u8; 16] = [0xff; 16];
/// RFC 6793: 2-byte placeholder ASN when local ASN > 65535.
const BGP_AS_TRANS: u16 = 23456;
const BGP_LOCAL_HOLD_TIME: u16 = 90;
const BGP_DEFAULT_LOCAL_PREF: u32 = 100;

/// RFC 4724 BGP Graceful Restart capability (Capability Code 64).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpGracefulRestartCap {
    /// Upper 4 bits of the 16-bit Restart Flags/Time field (`0x8` = Restart State `R` bit).
    pub restart_flags: u8,
    /// 12-bit Restart Time in seconds (`0..=4095`).
    pub restart_time: u16,
    /// Per-(AFI, SAFI) forwarding state tuples `(afi, safi, flags)` where `flags & 0x80` = `F` bit.
    pub afis: Vec<(u16, u8, u8)>,
}

/// RFC 5492 BGP Capabilities negotiated in OPEN Optional Parameters.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BgpCapabilities {
    /// Capability 1: Multiprotocol Extensions (AFI=1 IPv4, SAFI=1 Unicast).
    pub mp_ipv4_unicast: bool,
    /// Capability 1: Multiprotocol Extensions (AFI=2 IPv6, SAFI=1 Unicast, RFC 4760).
    pub mp_ipv6_unicast: bool,
    /// Capability 1: Multiprotocol Extensions (AFI=25 L2VPN, SAFI=70 EVPN, RFC 7432).
    pub mp_l2vpn_evpn: bool,
    /// Capability 2: Route Refresh (RFC 2918).
    pub route_refresh: bool,
    /// Capability 5: Extended Next Hop Encoding for IPv4 Unicast via IPv6 next-hop (RFC 8950).
    pub extended_nexthop_v4_via_v6: bool,
    /// Capability 64: Graceful Restart (RFC 4724).
    pub graceful_restart: Option<BgpGracefulRestartCap>,
    /// Capability 65: Support for 4-octet AS number space (RFC 6793).
    pub four_byte_as: Option<u32>,
}

impl BgpCapabilities {
    pub fn encode_open_params(&self) -> Vec<u8> {
        let mut caps = Vec::new();
        if self.mp_ipv4_unicast {
            // Cap 1, len 4: AFI=1 (u16), reserved=0 (u8), SAFI=1 (u8)
            caps.extend_from_slice(&[1, 4, 0, 1, 0, 1]);
        }
        if self.mp_ipv6_unicast {
            // Cap 1, len 4: AFI=2 (IPv6), reserved=0, SAFI=1 (Unicast)
            caps.extend_from_slice(&[1, 4, 0, 2, 0, 1]);
        }
        if self.mp_l2vpn_evpn {
            // Cap 1, len 4: AFI=25 (L2VPN), reserved=0, SAFI=70 (EVPN, RFC 7432)
            caps.extend_from_slice(&[1, 4, 0, 25, 0, 70]);
        }
        if self.route_refresh {
            caps.extend_from_slice(&[2, 0]);
        }
        if self.extended_nexthop_v4_via_v6 {
            // RFC 8950 Cap 5, len 6: NLRI AFI=1 (IPv4), NLRI SAFI=1 (Unicast), NH AFI=2 (IPv6)
            caps.extend_from_slice(&[5, 6, 0, 1, 0, 1, 0, 2]);
        }
        if let Some(gr) = &self.graceful_restart {
            // RFC 4724 Cap 64: 2-byte flags+time followed by N * 4-byte (AFI, SAFI, flags)
            let clen = 2 + gr.afis.len() * 4;
            if clen <= 255 {
                caps.push(64);
                caps.push(clen as u8);
                let hdr = (u16::from(gr.restart_flags & 0x0f) << 12) | (gr.restart_time & 0x0fff);
                caps.extend_from_slice(&hdr.to_be_bytes());
                for &(afi, safi, flags) in &gr.afis {
                    caps.extend_from_slice(&afi.to_be_bytes());
                    caps.push(safi);
                    caps.push(flags);
                }
            }
        }
        if let Some(asn) = self.four_byte_as {
            caps.extend_from_slice(&[65, 4]);
            caps.extend_from_slice(&asn.to_be_bytes());
        }
        if caps.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(2 + caps.len());
        out.push(2); // Optional Parameter Type 2 = Capabilities
        out.push(caps.len() as u8);
        out.extend_from_slice(&caps);
        out
    }

    pub fn decode_open_params(mut params: &[u8]) -> Self {
        let mut out = Self::default();
        while params.len() >= 2 {
            let ptype = params[0];
            let plen = usize::from(params[1]);
            if 2 + plen > params.len() {
                break;
            }
            let mut pval = &params[2..2 + plen];
            if ptype == 2 {
                while pval.len() >= 2 {
                    let ccode = pval[0];
                    let clen = usize::from(pval[1]);
                    if 2 + clen > pval.len() {
                        break;
                    }
                    let cval = &pval[2..2 + clen];
                    match ccode {
                        1 if cval == [0, 1, 0, 1] => out.mp_ipv4_unicast = true,
                        1 if cval == [0, 2, 0, 1] => out.mp_ipv6_unicast = true,
                        1 if cval == [0, 25, 0, 70] => out.mp_l2vpn_evpn = true,
                        2 => out.route_refresh = true,
                        5 if cval.len() >= 6 && cval.len() % 6 == 0 => {
                            for chunk in cval.chunks_exact(6) {
                                let nlri_afi = u16::from_be_bytes([chunk[0], chunk[1]]);
                                let nlri_safi = u16::from_be_bytes([chunk[2], chunk[3]]);
                                let nh_afi = u16::from_be_bytes([chunk[4], chunk[5]]);
                                if nlri_afi == 1 && nlri_safi == 1 && nh_afi == 2 {
                                    out.extended_nexthop_v4_via_v6 = true;
                                }
                            }
                        }
                        64 if cval.len() >= 2 && (cval.len() - 2) % 4 == 0 => {
                            let hdr = u16::from_be_bytes([cval[0], cval[1]]);
                            let restart_flags = ((hdr >> 12) & 0x0f) as u8;
                            let restart_time = hdr & 0x0fff;
                            let mut afis = Vec::new();
                            for chunk in cval[2..].chunks_exact(4) {
                                let afi = u16::from_be_bytes([chunk[0], chunk[1]]);
                                afis.push((afi, chunk[2], chunk[3]));
                            }
                            out.graceful_restart = Some(BgpGracefulRestartCap {
                                restart_flags,
                                restart_time,
                                afis,
                            });
                        }
                        65 if cval.len() == 4 => {
                            out.four_byte_as =
                                Some(u32::from_be_bytes([cval[0], cval[1], cval[2], cval[3]]));
                        }
                        _ => {}
                    }
                    pval = &pval[2 + clen..];
                }
            }
            params = &params[2 + plen..];
        }
        out
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpMessage {
    Open {
        version: u8,
        my_as: u16,
        hold_time: u16,
        bgp_id: Ipv4Addr,
    },
    Update {
        withdrawn: Vec<(Ipv4Addr, u8)>,
        origin: u8,
        as_path: Vec<u16>,
        next_hop: Option<Ipv4Addr>,
        nlri: Vec<(Ipv4Addr, u8)>,
    },
    Notification {
        code: u8,
        subcode: u8,
    },
    Keepalive,
    /// RFC 2918 Route Refresh (type 5).
    RouteRefresh {
        afi: u16,
        safi: u8,
    },
}

/// Decoded UPDATE attributes with 4-byte AS_PATH, LOCAL_PREF, and MED (RFC 4271 / RFC 6793).
#[derive(Debug, Clone, PartialEq, Eq)]
struct BgpUpdateFull {
    withdrawn: Vec<(Ipv4Addr, u8)>,
    origin: u8,
    as_path: Vec<u32>,
    next_hop: Option<Ipv4Addr>,
    med: Option<u32>,
    local_pref: Option<u32>,
    communities: Vec<(u16, u16)>,
    nlri: Vec<(Ipv4Addr, u8)>,
}

fn encode_nlri(prefixes: &[(Ipv4Addr, u8)], out: &mut Vec<u8>) {
    for &(ip, pfx) in prefixes {
        out.push(pfx);
        let nbytes = usize::from(pfx).div_ceil(8);
        out.extend_from_slice(&ip.octets()[..nbytes]);
    }
}

fn decode_nlri(mut buf: &[u8]) -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let pfx = buf[0];
        let nbytes = usize::from(pfx).div_ceil(8);
        if buf.len() < 1 + nbytes || nbytes > 4 {
            break;
        }
        let mut oct = [0u8; 4];
        oct[..nbytes].copy_from_slice(&buf[1..1 + nbytes]);
        out.push((Ipv4Addr::from(oct), pfx));
        buf = &buf[1 + nbytes..];
    }
    out
}

pub fn encode_nlri_v6(prefixes: &[(Ipv6Addr, u8)], out: &mut Vec<u8>) {
    for &(ip, pfx) in prefixes {
        out.push(pfx);
        let nbytes = usize::from(pfx).div_ceil(8);
        out.extend_from_slice(&ip.octets()[..nbytes]);
    }
}

pub fn decode_nlri_v6(mut buf: &[u8]) -> Vec<(Ipv6Addr, u8)> {
    let mut out = Vec::new();
    while !buf.is_empty() {
        let pfx = buf[0];
        let nbytes = usize::from(pfx).div_ceil(8);
        if buf.len() < 1 + nbytes || nbytes > 16 {
            break;
        }
        let mut oct = [0u8; 16];
        oct[..nbytes].copy_from_slice(&buf[1..1 + nbytes]);
        out.push((Ipv6Addr::from(oct), pfx));
        buf = &buf[1 + nbytes..];
    }
    out
}

/// Encode RFC 4760 `MP_REACH_NLRI` (Attr 14) for AFI=2 (IPv6), SAFI=1 (Unicast).
pub fn encode_mp_reach_ipv6(next_hop: Ipv6Addr, prefixes: &[(Ipv6Addr, u8)]) -> Vec<u8> {
    let mut val = Vec::new();
    val.extend_from_slice(&2u16.to_be_bytes()); // AFI = 2 (IPv6)
    val.push(1); // SAFI = 1 (Unicast)
    val.push(16); // Next hop len = 16
    val.extend_from_slice(&next_hop.octets());
    val.push(0); // Reserved
    encode_nlri_v6(prefixes, &mut val);
    let mut attr = Vec::with_capacity(4 + val.len());
    attr.push(0x90); // Optional, non-transitive, extended-length
    attr.push(14); // MP_REACH_NLRI
    attr.extend_from_slice(&(val.len() as u16).to_be_bytes());
    attr.extend_from_slice(&val);
    attr
}

/// Decode RFC 4760 `MP_REACH_NLRI` attribute value for AFI=2, SAFI=1.
pub fn decode_mp_reach_ipv6(val: &[u8]) -> Option<(Ipv6Addr, Vec<(Ipv6Addr, u8)>)> {
    if val.len() < 5 {
        return None;
    }
    let afi = u16::from_be_bytes([val[0], val[1]]);
    let safi = val[2];
    if afi != 2 || safi != 1 {
        return None;
    }
    let nh_len = usize::from(val[3]);
    if (nh_len != 16 && nh_len != 32) || 4 + nh_len + 1 > val.len() {
        return None;
    }
    let mut nh = [0u8; 16];
    nh.copy_from_slice(&val[4..20]);
    let nlri = decode_nlri_v6(&val[4 + nh_len + 1..]);
    Some((Ipv6Addr::from(nh), nlri))
}

/// Encode RFC 4760 `MP_UNREACH_NLRI` (Attr 15) for AFI=2 (IPv6), SAFI=1 (Unicast).
pub fn encode_mp_unreach_ipv6(prefixes: &[(Ipv6Addr, u8)]) -> Vec<u8> {
    let mut val = Vec::new();
    val.extend_from_slice(&2u16.to_be_bytes()); // AFI = 2 (IPv6)
    val.push(1); // SAFI = 1 (Unicast)
    encode_nlri_v6(prefixes, &mut val);
    let mut attr = Vec::with_capacity(4 + val.len());
    attr.push(0x90); // Optional, non-transitive, extended-length
    attr.push(15); // MP_UNREACH_NLRI
    attr.extend_from_slice(&(val.len() as u16).to_be_bytes());
    attr.extend_from_slice(&val);
    attr
}

/// Decode RFC 4760 `MP_UNREACH_NLRI` attribute value for AFI=2, SAFI=1.
pub fn decode_mp_unreach_ipv6(val: &[u8]) -> Option<Vec<(Ipv6Addr, u8)>> {
    if val.len() < 3 {
        return None;
    }
    let afi = u16::from_be_bytes([val[0], val[1]]);
    let safi = val[2];
    if afi != 2 || safi != 1 {
        return None;
    }
    Some(decode_nlri_v6(&val[3..]))
}

fn parse_v6_cidr(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (ip_s, pfx_s) = s.split_once('/')?;
    let ip = ip_s.parse::<Ipv6Addr>().ok()?;
    let pfx = pfx_s.parse::<u8>().ok()?;
    if pfx <= 128 { Some((ip, pfx)) } else { None }
}

/// Extract RFC 4760 `MP_REACH_NLRI` (14) and `MP_UNREACH_NLRI` (15) IPv6 unicast prefixes from a BGP UPDATE body.
pub fn decode_bgp_mp_v6_attrs(
    body: &[u8],
) -> (Option<(Ipv6Addr, Vec<(Ipv6Addr, u8)>)>, Vec<(Ipv6Addr, u8)>) {
    let mut reach = None;
    let mut unreach = Vec::new();
    if body.len() < 4 {
        return (reach, unreach);
    }
    let w_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if 2 + w_len + 2 > body.len() {
        return (reach, unreach);
    }
    let pa_off = 2 + w_len;
    let pa_len = usize::from(u16::from_be_bytes([body[pa_off], body[pa_off + 1]]));
    let nlri_off = pa_off + 2 + pa_len;
    if nlri_off > body.len() {
        return (reach, unreach);
    }
    let mut cur = &body[pa_off + 2..nlri_off];
    while cur.len() >= 3 {
        let flags = cur[0];
        let tc = cur[1];
        let ext = (flags & 0x10) != 0;
        let (alen, hdr) = if ext && cur.len() >= 4 {
            (usize::from(u16::from_be_bytes([cur[2], cur[3]])), 4)
        } else {
            (usize::from(cur[2]), 3)
        };
        if hdr + alen > cur.len() {
            break;
        }
        let val = &cur[hdr..hdr + alen];
        match tc {
            14 => {
                if let Some(r) = decode_mp_reach_ipv6(val) {
                    reach = Some(r);
                }
            }
            15 => {
                if let Some(u) = decode_mp_unreach_ipv6(val) {
                    unreach.extend(u);
                }
            }
            _ => {}
        }
        cur = &cur[hdr + alen..];
    }
    (reach, unreach)
}

/// Encode RFC 8950 `MP_REACH_NLRI` (Attr 14) for AFI=1 (IPv4), SAFI=1 (Unicast) with a
/// 16-byte IPv6 next-hop (BGP Unnumbered / Extended Next Hop Encoding).
pub fn encode_mp_reach_ipv4_via_ipv6(next_hop: Ipv6Addr, prefixes: &[(Ipv4Addr, u8)]) -> Vec<u8> {
    let mut val = Vec::new();
    val.extend_from_slice(&1u16.to_be_bytes()); // AFI = 1 (IPv4)
    val.push(1); // SAFI = 1 (Unicast)
    val.push(16); // Next hop len = 16 (IPv6)
    val.extend_from_slice(&next_hop.octets());
    val.push(0); // Reserved
    encode_nlri(prefixes, &mut val);
    let mut attr = Vec::with_capacity(4 + val.len());
    attr.push(0x90); // Optional, non-transitive, extended-length
    attr.push(14); // MP_REACH_NLRI
    attr.extend_from_slice(&(val.len() as u16).to_be_bytes());
    attr.extend_from_slice(&val);
    attr
}

/// Decode RFC 8950 `MP_REACH_NLRI` attribute value for AFI=1, SAFI=1 with 16- or 32-byte IPv6 next-hop.
pub fn decode_mp_reach_ipv4_via_ipv6(val: &[u8]) -> Option<(Ipv6Addr, Vec<(Ipv4Addr, u8)>)> {
    if val.len() < 5 {
        return None;
    }
    let afi = u16::from_be_bytes([val[0], val[1]]);
    let safi = val[2];
    if afi != 1 || safi != 1 {
        return None;
    }
    let nh_len = usize::from(val[3]);
    if (nh_len != 16 && nh_len != 32) || 4 + nh_len + 1 > val.len() {
        return None;
    }
    let mut nh = [0u8; 16];
    nh.copy_from_slice(&val[4..20]);
    let nlri = decode_nlri(&val[4 + nh_len + 1..]);
    Some((Ipv6Addr::from(nh), nlri))
}

/// Encode RFC 8950 `MP_UNREACH_NLRI` (Attr 15) for AFI=1 (IPv4), SAFI=1 (Unicast).
pub fn encode_mp_unreach_ipv4(prefixes: &[(Ipv4Addr, u8)]) -> Vec<u8> {
    let mut val = Vec::new();
    val.extend_from_slice(&1u16.to_be_bytes()); // AFI = 1 (IPv4)
    val.push(1); // SAFI = 1 (Unicast)
    encode_nlri(prefixes, &mut val);
    let mut attr = Vec::with_capacity(4 + val.len());
    attr.push(0x90); // Optional, non-transitive, extended-length
    attr.push(15); // MP_UNREACH_NLRI
    attr.extend_from_slice(&(val.len() as u16).to_be_bytes());
    attr.extend_from_slice(&val);
    attr
}

/// Decode `MP_UNREACH_NLRI` attribute value for AFI=1, SAFI=1.
pub fn decode_mp_unreach_ipv4(val: &[u8]) -> Option<Vec<(Ipv4Addr, u8)>> {
    if val.len() < 3 {
        return None;
    }
    let afi = u16::from_be_bytes([val[0], val[1]]);
    let safi = val[2];
    if afi != 1 || safi != 1 {
        return None;
    }
    Some(decode_nlri(&val[3..]))
}

/// Extract RFC 8950 IPv4-via-IPv6 `MP_REACH_NLRI` (14) and `MP_UNREACH_NLRI` (15) from a BGP UPDATE body.
pub fn decode_bgp_mp_v4_ext_nh_attrs(
    body: &[u8],
) -> (Option<(Ipv6Addr, Vec<(Ipv4Addr, u8)>)>, Vec<(Ipv4Addr, u8)>) {
    let mut reach = None;
    let mut unreach = Vec::new();
    if body.len() < 4 {
        return (reach, unreach);
    }
    let w_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if 2 + w_len + 2 > body.len() {
        return (reach, unreach);
    }
    let pa_off = 2 + w_len;
    let pa_len = usize::from(u16::from_be_bytes([body[pa_off], body[pa_off + 1]]));
    let nlri_off = pa_off + 2 + pa_len;
    if nlri_off > body.len() {
        return (reach, unreach);
    }
    let mut cur = &body[pa_off + 2..nlri_off];
    while cur.len() >= 3 {
        let flags = cur[0];
        let tc = cur[1];
        let ext = (flags & 0x10) != 0;
        let (alen, hdr) = if ext && cur.len() >= 4 {
            (usize::from(u16::from_be_bytes([cur[2], cur[3]])), 4)
        } else {
            (usize::from(cur[2]), 3)
        };
        if hdr + alen > cur.len() {
            break;
        }
        let val = &cur[hdr..hdr + alen];
        match tc {
            14 => {
                if let Some(r) = decode_mp_reach_ipv4_via_ipv6(val) {
                    reach = Some(r);
                }
            }
            15 => {
                if let Some(u) = decode_mp_unreach_ipv4(val) {
                    unreach.extend(u);
                }
            }
            _ => {}
        }
        cur = &cur[hdr + alen..];
    }
    (reach, unreach)
}

/// Encode a complete BGP UPDATE frame advertising IPv4 unicast prefixes via an IPv6 next-hop (RFC 8950).
pub fn encode_bgp_mp_ipv4_via_ipv6_update(
    origin: u8,
    as_path: &[u32],
    next_hop: Ipv6Addr,
    prefixes: &[(Ipv4Addr, u8)],
    four_byte_as: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len = 0
    let mut pa = Vec::new();
    pa.extend_from_slice(&[0x40, 1, 1, origin]);
    let as_width = if four_byte_as { 4 } else { 2 };
    let seg_len = if as_path.is_empty() { 0 } else { 2 + as_path.len() * as_width };
    pa.extend_from_slice(&[0x40, 2, seg_len as u8]);
    if !as_path.is_empty() {
        pa.push(2); // AS_SEQUENCE
        pa.push(as_path.len() as u8);
        for &asn in as_path {
            if four_byte_as {
                pa.extend_from_slice(&asn.to_be_bytes());
            } else {
                pa.extend_from_slice(&(asn.min(65535) as u16).to_be_bytes());
            }
        }
    }
    pa.extend_from_slice(&encode_mp_reach_ipv4_via_ipv6(next_hop, prefixes));
    body.extend_from_slice(&(pa.len() as u16).to_be_bytes());
    body.extend_from_slice(&pa);
    let total = 19 + body.len();
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&BGP_MARKER);
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&body);
    frame
}

/// RFC 4724 §2 End-of-RIB (EoR) marker for IPv4 Unicast (empty 23-byte UPDATE).
pub fn encode_bgp_eor_ipv4() -> Vec<u8> {
    let mut frame = Vec::with_capacity(23);
    frame.extend_from_slice(&BGP_MARKER);
    frame.extend_from_slice(&23u16.to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&[0, 0, 0, 0]); // withdrawn=0, path_attr=0
    frame
}

/// RFC 4724 §2 End-of-RIB (EoR) marker for IPv6 Unicast (empty `MP_UNREACH_NLRI` AFI=2, SAFI=1).
pub fn encode_bgp_eor_ipv6() -> Vec<u8> {
    let pa = encode_mp_unreach_ipv6(&[]);
    let total = 19 + 4 + pa.len();
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&BGP_MARKER);
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes()); // withdrawn=0
    frame.extend_from_slice(&(pa.len() as u16).to_be_bytes());
    frame.extend_from_slice(&pa);
    frame
}

/// Return `true` if a BGP UPDATE body is an RFC 4724 IPv4 Unicast End-of-RIB marker.
pub fn is_bgp_eor_ipv4(body: &[u8]) -> bool {
    body.len() == 4 && body == [0, 0, 0, 0]
}

/// Return `true` if a BGP UPDATE body is an RFC 4724 IPv6 Unicast End-of-RIB marker.
pub fn is_bgp_eor_ipv6(body: &[u8]) -> bool {
    if body.len() < 4 {
        return false;
    }
    let w_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if w_len != 0 || 2 + 2 > body.len() {
        return false;
    }
    let pa_len = usize::from(u16::from_be_bytes([body[2], body[3]]));
    if 4 + pa_len != body.len() || pa_len == 0 {
        return false;
    }
    let mut cur = &body[4..];
    let mut saw_empty_v6_unreach = false;
    while cur.len() >= 3 {
        let flags = cur[0];
        let tc = cur[1];
        let ext = (flags & 0x10) != 0;
        let (alen, hdr) = if ext && cur.len() >= 4 {
            (usize::from(u16::from_be_bytes([cur[2], cur[3]])), 4)
        } else {
            (usize::from(cur[2]), 3)
        };
        if hdr + alen > cur.len() {
            return false;
        }
        let val = &cur[hdr..hdr + alen];
        if tc == 15 && val == [0, 2, 1] {
            saw_empty_v6_unreach = true;
        } else {
            return false;
        }
        cur = &cur[hdr + alen..];
    }
    saw_empty_v6_unreach
}

/// BGP TCP session authentication mode (RFC 2385 TCP MD5 or RFC 5925 TCP-AO).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BgpTcpAuth {
    None,
    Md5(String),
    TcpAo {
        key: String,
        send_id: u8,
        recv_id: u8,
        alg: bramble_config::schema::TcpAoAlgorithm,
    },
}

impl BgpTcpAuth {
    pub fn from_neighbor(nbr: &bramble_config::schema::BgpNeighborConfig) -> Self {
        if let Some(key) = &nbr.tcp_ao_key {
            Self::TcpAo {
                key: key.clone(),
                send_id: nbr.tcp_ao_send_id,
                recv_id: nbr.tcp_ao_recv_id,
                alg: nbr.tcp_ao_alg,
            }
        } else if let Some(pw) = &nbr.password {
            Self::Md5(pw.clone())
        } else {
            Self::None
        }
    }
}

/// Linux `<linux/tcp.h>` ABI constants for RFC 2385 (`TCP_MD5SIG`) and RFC 5925 (`TCP_AO_ADD_KEY`).
pub const LINUX_TCP_MD5SIG: i32 = 14;
pub const LINUX_TCP_AO_ADD_KEY: i32 = 38;
pub const LINUX_TCP_KEY_MAXLEN: usize = 80;

#[cfg(target_os = "linux")]
#[repr(C)]
struct LinuxTcpMd5Sig {
    tcpm_addr: libc::sockaddr_storage,
    tcpm_flags: u8,
    tcpm_prefixlen: u8,
    tcpm_keylen: u16,
    tcpm_ifindex: libc::c_int,
    tcpm_key: [u8; LINUX_TCP_KEY_MAXLEN],
}

#[cfg(target_os = "linux")]
#[repr(C, align(8))]
struct LinuxTcpAoAdd {
    addr: libc::sockaddr_storage,
    alg_name: [u8; 64],
    ifindex: i32,
    /// Bit 0 = `set_current`, Bit 1 = `set_rnext`, Bits 2..31 = reserved.
    flags: u32,
    reserved2: u16,
    prefix: u8,
    sndid: u8,
    rcvid: u8,
    maclen: u8,
    keyflags: u8,
    keylen: u8,
    key: [u8; LINUX_TCP_KEY_MAXLEN],
}

#[cfg(target_os = "linux")]
const _: () = {
    assert!(std::mem::size_of::<LinuxTcpMd5Sig>() == 216);
    assert!(std::mem::size_of::<LinuxTcpAoAdd>() == 288);
};

#[cfg(target_os = "linux")]
fn ip_to_sockaddr_storage(ip: IpAddr, scope_id: u32) -> libc::sockaddr_storage {
    let mut ss: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match ip {
        IpAddr::V4(v4) => {
            let sin = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = 0;
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
        }
        IpAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(&mut ss as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = 0;
            sin6.sin6_addr.s6_addr = v6.octets();
            sin6.sin6_scope_id = scope_id;
        }
    }
    ss
}

/// Apply RFC 2385 TCP MD5 (`TCP_MD5SIG`) or RFC 5925 TCP-AO (`TCP_AO_ADD_KEY`) to a Linux TCP socket
/// for `peer_ip` before `connect()` or on the listening socket.
#[cfg(target_os = "linux")]
fn apply_bgp_tcp_auth(
    fd: std::os::unix::io::RawFd,
    peer_ip: IpAddr,
    ifindex: u32,
    auth: &BgpTcpAuth,
) -> Result<(), String> {
    match auth {
        BgpTcpAuth::None => Ok(()),
        BgpTcpAuth::Md5(pw) => {
            let bytes = pw.as_bytes();
            if bytes.is_empty() || bytes.len() > LINUX_TCP_KEY_MAXLEN {
                return Err("TCP MD5 key length must be 1..=80 bytes".into());
            }
            let mut opt = LinuxTcpMd5Sig {
                tcpm_addr: ip_to_sockaddr_storage(peer_ip, ifindex),
                tcpm_flags: 0,
                tcpm_prefixlen: 0,
                tcpm_keylen: bytes.len() as u16,
                tcpm_ifindex: ifindex as libc::c_int,
                tcpm_key: [0u8; LINUX_TCP_KEY_MAXLEN],
            };
            opt.tcpm_key[..bytes.len()].copy_from_slice(bytes);
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    LINUX_TCP_MD5SIG,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of::<LinuxTcpMd5Sig>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "setsockopt(TCP_MD5SIG) for {peer_ip}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
        BgpTcpAuth::TcpAo {
            key,
            send_id,
            recv_id,
            alg,
        } => {
            let bytes = key.as_bytes();
            if bytes.is_empty() || bytes.len() > LINUX_TCP_KEY_MAXLEN {
                return Err("TCP-AO key length must be 1..=80 bytes".into());
            }
            let mut alg_name = [0u8; 64];
            let an = alg.kernel_alg_name().as_bytes();
            alg_name[..an.len()].copy_from_slice(an);
            let mut key_buf = [0u8; LINUX_TCP_KEY_MAXLEN];
            key_buf[..bytes.len()].copy_from_slice(bytes);
            let prefix = match peer_ip {
                IpAddr::V4(_) => 32,
                IpAddr::V6(_) => 128,
            };
            let opt = LinuxTcpAoAdd {
                addr: ip_to_sockaddr_storage(peer_ip, ifindex),
                alg_name,
                ifindex: ifindex as i32,
                flags: 0x03, // set_current=1, set_rnext=1
                reserved2: 0,
                prefix,
                sndid: *send_id,
                rcvid: *recv_id,
                maclen: 12, // RFC 5926 standard 96-bit (12-byte) MAC
                keyflags: 0,
                keylen: bytes.len() as u8,
                key: key_buf,
            };
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_TCP,
                    LINUX_TCP_AO_ADD_KEY,
                    &opt as *const _ as *const libc::c_void,
                    std::mem::size_of::<LinuxTcpAoAdd>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "setsockopt(TCP_AO_ADD_KEY, {}) for {peer_ip}: {}",
                    alg.kernel_alg_name(),
                    std::io::Error::last_os_error()
                ));
            }
            Ok(())
        }
    }
}

/// Encode a complete 19-byte-header BGP UPDATE frame advertising IPv6 unicast prefixes via RFC 4760 `MP_REACH_NLRI`.
pub fn encode_bgp_mp_ipv6_update(
    origin: u8,
    as_path: &[u32],
    next_hop: Ipv6Addr,
    prefixes: &[(Ipv6Addr, u8)],
    four_byte_as: bool,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len = 0
    let mut pa = Vec::new();
    pa.extend_from_slice(&[0x40, 1, 1, origin]);
    let as_width = if four_byte_as { 4 } else { 2 };
    let seg_len = if as_path.is_empty() { 0 } else { 2 + as_path.len() * as_width };
    pa.extend_from_slice(&[0x40, 2, seg_len as u8]);
    if !as_path.is_empty() {
        pa.push(2); // AS_SEQUENCE
        pa.push(as_path.len() as u8);
        for &asn in as_path {
            if four_byte_as {
                pa.extend_from_slice(&asn.to_be_bytes());
            } else {
                pa.extend_from_slice(&(asn.min(65535) as u16).to_be_bytes());
            }
        }
    }
    pa.extend_from_slice(&encode_mp_reach_ipv6(next_hop, prefixes));
    body.extend_from_slice(&(pa.len() as u16).to_be_bytes());
    body.extend_from_slice(&pa);
    let total = 19 + body.len();
    let mut frame = Vec::with_capacity(total);
    frame.extend_from_slice(&[0xffu8; 16]);
    frame.extend_from_slice(&(total as u16).to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&body);
    frame
}

impl BgpMessage {
    pub fn encode(&self) -> Vec<u8> {
        let mut body = Vec::new();
        let mtype = match self {
            Self::Open {
                version,
                my_as,
                hold_time,
                bgp_id,
            } => {
                body.push(*version);
                body.extend_from_slice(&my_as.to_be_bytes());
                body.extend_from_slice(&hold_time.to_be_bytes());
                body.extend_from_slice(&bgp_id.octets());
                body.push(0); // optional params len
                1u8
            }
            Self::Update {
                withdrawn,
                origin,
                as_path,
                next_hop,
                nlri,
            } => {
                let mut w_buf = Vec::new();
                encode_nlri(withdrawn, &mut w_buf);
                body.extend_from_slice(&(w_buf.len() as u16).to_be_bytes());
                body.extend_from_slice(&w_buf);

                let mut pa = Vec::new();
                if !nlri.is_empty() {
                    // ORIGIN (type 1)
                    pa.extend_from_slice(&[0x40, 1, 1, *origin]);
                    // AS_PATH (type 2, AS_SEQUENCE = 2)
                    let seg_len = 2 + as_path.len() * 2;
                    pa.extend_from_slice(&[0x40, 2, seg_len as u8, 2, as_path.len() as u8]);
                    for &asn in as_path {
                        pa.extend_from_slice(&asn.to_be_bytes());
                    }
                    // NEXT_HOP (type 3)
                    if let Some(nh) = next_hop {
                        pa.extend_from_slice(&[0x40, 3, 4]);
                        pa.extend_from_slice(&nh.octets());
                    }
                }
                body.extend_from_slice(&(pa.len() as u16).to_be_bytes());
                body.extend_from_slice(&pa);
                encode_nlri(nlri, &mut body);
                2u8
            }
            Self::Notification { code, subcode } => {
                body.push(*code);
                body.push(*subcode);
                3u8
            }
            Self::Keepalive => 4u8,
            Self::RouteRefresh { afi, safi } => {
                body.extend_from_slice(&afi.to_be_bytes());
                body.push(0); // reserved
                body.push(*safi);
                5u8
            }
        };
        let total_len = (19 + body.len()) as u16;
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&BGP_MARKER);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.push(mtype);
        out.extend_from_slice(&body);
        out
    }

    pub fn encode_open_with_caps(
        version: u8,
        my_as: u32,
        hold_time: u16,
        bgp_id: Ipv4Addr,
        caps: &BgpCapabilities,
    ) -> Vec<u8> {
        let opt_params = caps.encode_open_params();
        let my_as_16 = u16::try_from(my_as).unwrap_or(BGP_AS_TRANS);
        let mut body = Vec::with_capacity(10 + opt_params.len());
        body.push(version);
        body.extend_from_slice(&my_as_16.to_be_bytes());
        body.extend_from_slice(&hold_time.to_be_bytes());
        body.extend_from_slice(&bgp_id.octets());
        body.push(opt_params.len() as u8);
        body.extend_from_slice(&opt_params);
        let total_len = (19 + body.len()) as u16;
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&BGP_MARKER);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.push(1);
        out.extend_from_slice(&body);
        out
    }

    pub fn decode_open_caps(raw: &[u8]) -> Option<BgpCapabilities> {
        if raw.len() < 29 || raw[..16] != BGP_MARKER || raw[18] != 1 {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([raw[16], raw[17]]));
        if total < 29 || raw.len() < total {
            return None;
        }
        let body = &raw[19..total];
        let opt_len = usize::from(body[9]);
        if 10 + opt_len > body.len() {
            return None;
        }
        Some(BgpCapabilities::decode_open_params(&body[10..10 + opt_len]))
    }

    pub fn decode(raw: &[u8]) -> Option<(Self, usize)> {
        if raw.len() < 19 || raw[..16] != BGP_MARKER {
            return None;
        }
        let total = usize::from(u16::from_be_bytes([raw[16], raw[17]]));
        if total < 19 || raw.len() < total {
            return None;
        }
        let mtype = raw[18];
        let body = &raw[19..total];
        let msg = match mtype {
            1 if body.len() >= 10 => Self::Open {
                version: body[0],
                my_as: u16::from_be_bytes([body[1], body[2]]),
                hold_time: u16::from_be_bytes([body[3], body[4]]),
                bgp_id: Ipv4Addr::new(body[5], body[6], body[7], body[8]),
            },
            2 if body.len() >= 4 => {
                let upd = decode_bgp_update_body(body, false)?;
                Self::Update {
                    withdrawn: upd.withdrawn,
                    origin: upd.origin,
                    as_path: upd.as_path.into_iter().map(|a| a.min(65535) as u16).collect(),
                    next_hop: upd.next_hop,
                    nlri: upd.nlri,
                }
            }
            3 if body.len() >= 2 => Self::Notification {
                code: body[0],
                subcode: body[1],
            },
            4 => Self::Keepalive,
            5 if body.len() >= 4 => Self::RouteRefresh {
                afi: u16::from_be_bytes([body[0], body[1]]),
                safi: body[3],
            },
            _ => return None,
        };
        Some((msg, total))
    }
}

fn decode_bgp_update_body(body: &[u8], four_byte_as: bool) -> Option<BgpUpdateFull> {
    if body.len() < 4 {
        return None;
    }
    let w_len = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if 2 + w_len + 2 > body.len() {
        return None;
    }
    let withdrawn = decode_nlri(&body[2..2 + w_len]);
    let pa_off = 2 + w_len;
    let pa_len = usize::from(u16::from_be_bytes([body[pa_off], body[pa_off + 1]]));
    let nlri_off = pa_off + 2 + pa_len;
    if nlri_off > body.len() {
        return None;
    }
    let mut origin = 0u8;
    let mut as_path = Vec::new();
    let mut next_hop = None;
    let mut med = None;
    let mut local_pref = None;
    let mut communities = Vec::new();
    let mut cur = &body[pa_off + 2..nlri_off];
    let as_width = if four_byte_as { 4 } else { 2 };
    while cur.len() >= 3 {
        let flags = cur[0];
        let tc = cur[1];
        let ext = (flags & 0x10) != 0;
        let (alen, hdr) = if ext && cur.len() >= 4 {
            (usize::from(u16::from_be_bytes([cur[2], cur[3]])), 4)
        } else {
            (usize::from(cur[2]), 3)
        };
        if hdr + alen > cur.len() {
            break;
        }
        let val = &cur[hdr..hdr + alen];
        match tc {
            1 if !val.is_empty() => origin = val[0],
            2 if val.len() >= 2 => {
                let mut seg = val;
                while seg.len() >= 2 {
                    let count = usize::from(seg[1]);
                    let need = 2 + count * as_width;
                    if need > seg.len() {
                        break;
                    }
                    for i in 0..count {
                        let off = 2 + i * as_width;
                        let asn = if four_byte_as {
                            u32::from_be_bytes([seg[off], seg[off + 1], seg[off + 2], seg[off + 3]])
                        } else {
                            u32::from(u16::from_be_bytes([seg[off], seg[off + 1]]))
                        };
                        as_path.push(asn);
                    }
                    seg = &seg[need..];
                }
            }
            3 if val.len() == 4 => {
                next_hop = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
            }
            4 if val.len() == 4 => {
                med = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            5 if val.len() == 4 => {
                local_pref = Some(u32::from_be_bytes([val[0], val[1], val[2], val[3]]));
            }
            8 => {
                for chunk in val.chunks_exact(4) {
                    communities.push((
                        u16::from_be_bytes([chunk[0], chunk[1]]),
                        u16::from_be_bytes([chunk[2], chunk[3]]),
                    ));
                }
            }
            _ => {}
        }
        cur = &cur[hdr + alen..];
    }
    let nlri = decode_nlri(&body[nlri_off..]);
    Some(BgpUpdateFull {
        withdrawn,
        origin,
        as_path,
        next_hop,
        med,
        local_pref,
        communities,
        nlri,
    })
}

fn encode_bgp_update_full(upd: &BgpUpdateFull, four_byte_as: bool) -> Vec<u8> {
    let mut body = Vec::new();
    let mut w_buf = Vec::new();
    encode_nlri(&upd.withdrawn, &mut w_buf);
    body.extend_from_slice(&(w_buf.len() as u16).to_be_bytes());
    body.extend_from_slice(&w_buf);

    let mut pa = Vec::new();
    if !upd.nlri.is_empty() {
        pa.extend_from_slice(&[0x40, 1, 1, upd.origin]);
        let as_width = if four_byte_as { 4 } else { 2 };
        let seg_len = if upd.as_path.is_empty() {
            0
        } else {
            2 + upd.as_path.len() * as_width
        };
        pa.extend_from_slice(&[0x40, 2, seg_len as u8]);
        if !upd.as_path.is_empty() {
            pa.push(2); // AS_SEQUENCE
            pa.push(upd.as_path.len() as u8);
            for &asn in &upd.as_path {
                if four_byte_as {
                    pa.extend_from_slice(&asn.to_be_bytes());
                } else {
                    let a16 = u16::try_from(asn).unwrap_or(BGP_AS_TRANS);
                    pa.extend_from_slice(&a16.to_be_bytes());
                }
            }
        }
        if let Some(nh) = upd.next_hop {
            pa.extend_from_slice(&[0x40, 3, 4]);
            pa.extend_from_slice(&nh.octets());
        }
        if let Some(m) = upd.med {
            pa.extend_from_slice(&[0x80, 4, 4]);
            pa.extend_from_slice(&m.to_be_bytes());
        }
        if let Some(lp) = upd.local_pref {
            pa.extend_from_slice(&[0x40, 5, 4]);
            pa.extend_from_slice(&lp.to_be_bytes());
        }
        if !upd.communities.is_empty() {
            let clen = (upd.communities.len() * 4).min(255);
            pa.extend_from_slice(&[0xC0, 8, clen as u8]);
            for &(hi, lo) in upd.communities.iter().take(clen / 4) {
                pa.extend_from_slice(&hi.to_be_bytes());
                pa.extend_from_slice(&lo.to_be_bytes());
            }
        }
    }
    body.extend_from_slice(&(pa.len() as u16).to_be_bytes());
    body.extend_from_slice(&pa);
    encode_nlri(&upd.nlri, &mut body);

    let total_len = (19 + body.len()) as u16;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&BGP_MARKER);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.push(2);
    out.extend_from_slice(&body);
    out
}

/// A single BGP path entry in Adj-RIB-In / Loc-RIB.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BgpRoute {
    prefix: (Ipv4Addr, u8),
    origin: u8,
    as_path: Vec<u32>,
    next_hop: Ipv4Addr,
    local_pref: u32,
    med: Option<u32>,
    is_ebgp: bool,
    peer_ip: IpAddr,
    peer_bgp_id: Ipv4Addr,
}

/// RFC 4271 §9.1.2.2 BGP best-path comparator: returns `Ordering::Less` if `a` is preferred over `b`.
fn compare_bgp_paths(a: &BgpRoute, b: &BgpRoute) -> std::cmp::Ordering {
    // 1. Highest LOCAL_PREF
    b.local_pref
        .cmp(&a.local_pref)
        // 2. Shortest AS_PATH
        .then_with(|| a.as_path.len().cmp(&b.as_path.len()))
        // 3. Lowest ORIGIN (0=IGP < 1=EGP < 2=Incomplete)
        .then_with(|| a.origin.cmp(&b.origin))
        // 4. Lowest MED when both routes come from the same neighboring AS
        .then_with(|| {
            if a.as_path.first() == b.as_path.first() {
                a.med.unwrap_or(0).cmp(&b.med.unwrap_or(0))
            } else {
                std::cmp::Ordering::Equal
            }
        })
        // 5. eBGP preferred over iBGP
        .then_with(|| b.is_ebgp.cmp(&a.is_ebgp))
        // 6. Lowest BGP Identifier, then lowest peer IP
        .then_with(|| a.peer_bgp_id.cmp(&b.peer_bgp_id))
        .then_with(|| a.peer_ip.cmp(&b.peer_ip))
}

/// Shared BGP Adj-RIB-In and Loc-RIB implementing RFC 4271 §9.1.2 decision process
/// plus RFC 4724 Graceful Restart stale-route retention.
#[derive(Debug, Default)]
struct BgpRib {
    adj_rib_in: HashMap<IpAddr, HashMap<(Ipv4Addr, u8), BgpRoute>>,
    loc_rib: HashMap<(Ipv4Addr, u8), BgpRoute>,
    /// Prefixes from a peer currently marked stale during an RFC 4724 Graceful Restart window.
    stale_prefixes: HashMap<IpAddr, std::collections::HashSet<(Ipv4Addr, u8)>>,
}

impl BgpRib {
    fn apply_update(
        &mut self,
        my_as: u32,
        peer_ip: IpAddr,
        peer_bgp_id: Ipv4Addr,
        is_ebgp: bool,
        upd: &BgpUpdateFull,
    ) -> (Vec<((Ipv4Addr, u8), IpAddr)>, Vec<((Ipv4Addr, u8), IpAddr)>) {
        let mut affected = std::collections::HashSet::new();
        for pfx in &upd.withdrawn {
            if let Some(ss) = self.stale_prefixes.get_mut(&peer_ip) {
                ss.remove(pfx);
            }
            if let Some(peer_rib) = self.adj_rib_in.get_mut(&peer_ip)
                && peer_rib.remove(pfx).is_some()
            {
                affected.insert(*pfx);
            }
        }
        // RFC 4271 §9.1.2.2: reject routes containing our own ASN in AS_PATH (loop prevention).
        let has_loop = upd.as_path.contains(&my_as);
        if !has_loop {
            let nh = upd.next_hop.unwrap_or_else(|| match peer_ip {
                IpAddr::V4(v4) => v4,
                IpAddr::V6(_) => peer_bgp_id,
            });
            for &pfx in &upd.nlri {
                if let Some(ss) = self.stale_prefixes.get_mut(&peer_ip) {
                    ss.remove(&pfx);
                }
                let route = BgpRoute {
                    prefix: pfx,
                    origin: upd.origin,
                    as_path: upd.as_path.clone(),
                    next_hop: nh,
                    local_pref: upd.local_pref.unwrap_or(BGP_DEFAULT_LOCAL_PREF),
                    med: upd.med,
                    is_ebgp,
                    peer_ip,
                    peer_bgp_id,
                };
                self.adj_rib_in.entry(peer_ip).or_default().insert(pfx, route);
                affected.insert(pfx);
            }
        }
        self.recompute_prefixes(affected.into_iter())
    }

    /// RFC 4724 §4.2: retain a restarting peer's Adj-RIB-In entries as stale while awaiting
    /// reconnection and End-of-RIB.
    fn mark_peer_stale(&mut self, peer_ip: IpAddr) -> usize {
        let Some(routes) = self.adj_rib_in.get(&peer_ip) else {
            return 0;
        };
        let keys: std::collections::HashSet<(Ipv4Addr, u8)> = routes.keys().copied().collect();
        let count = keys.len();
        if count > 0 {
            self.stale_prefixes.insert(peer_ip, keys);
        }
        count
    }

    /// RFC 4724 §4.2: sweep any routes still marked stale for `peer_ip` (called on End-of-RIB
    /// receipt or Restart Timer expiry).
    fn sweep_peer_stale(
        &mut self,
        peer_ip: IpAddr,
    ) -> (Vec<((Ipv4Addr, u8), IpAddr)>, Vec<((Ipv4Addr, u8), IpAddr)>) {
        let Some(stale) = self.stale_prefixes.remove(&peer_ip) else {
            return (Vec::new(), Vec::new());
        };
        let mut removed = Vec::new();
        if let Some(peer_rib) = self.adj_rib_in.get_mut(&peer_ip) {
            for pfx in stale {
                if peer_rib.remove(&pfx).is_some() {
                    removed.push(pfx);
                }
            }
            if peer_rib.is_empty() {
                self.adj_rib_in.remove(&peer_ip);
            }
        }
        self.recompute_prefixes(removed.into_iter())
    }

    fn drop_peer(
        &mut self,
        peer_ip: IpAddr,
    ) -> (Vec<((Ipv4Addr, u8), IpAddr)>, Vec<((Ipv4Addr, u8), IpAddr)>) {
        self.stale_prefixes.remove(&peer_ip);
        let Some(removed) = self.adj_rib_in.remove(&peer_ip) else {
            return (Vec::new(), Vec::new());
        };
        self.recompute_prefixes(removed.into_keys())
    }

    fn recompute_prefixes(
        &mut self,
        prefixes: impl Iterator<Item = (Ipv4Addr, u8)>,
    ) -> (Vec<((Ipv4Addr, u8), IpAddr)>, Vec<((Ipv4Addr, u8), IpAddr)>) {
        let mut to_install = Vec::new();
        let mut to_withdraw = Vec::new();
        for pfx in prefixes {
            let best = self
                .adj_rib_in
                .values()
                .filter_map(|m| m.get(&pfx))
                .min_by(|a, b| compare_bgp_paths(a, b))
                .cloned();
            let prev = self.loc_rib.remove(&pfx);
            match (prev, best) {
                (Some(old), Some(new)) => {
                    let old_nh = IpAddr::V4(old.next_hop);
                    let new_nh = IpAddr::V4(new.next_hop);
                    if old_nh != new_nh {
                        to_withdraw.push((pfx, old_nh));
                        to_install.push((pfx, new_nh));
                    }
                    self.loc_rib.insert(pfx, new);
                }
                (None, Some(new)) => {
                    to_install.push((pfx, IpAddr::V4(new.next_hop)));
                    self.loc_rib.insert(pfx, new);
                }
                (Some(old), None) => {
                    to_withdraw.push((pfx, IpAddr::V4(old.next_hop)));
                }
                (None, None) => {}
            }
        }
        (to_install, to_withdraw)
    }

    /// Build outbound UPDATEs for `target_peer_ip` (`remote_as`), applying iBGP split-horizon
    /// and eBGP AS_PATH prepending (RFC 4271 §9.2).
    fn export_updates_for_peer(
        &self,
        my_as: u32,
        local_nh: Ipv4Addr,
        target_peer_ip: IpAddr,
        target_remote_as: u32,
    ) -> Vec<BgpUpdateFull> {
        let target_is_ebgp = target_remote_as != my_as;
        let mut out = Vec::new();
        for route in self.loc_rib.values() {
            if route.peer_ip == target_peer_ip {
                continue;
            }
            if !target_is_ebgp && !route.is_ebgp {
                // RFC 4271 §9.2: iBGP split-horizon — do not re-advertise iBGP routes to iBGP peers.
                continue;
            }
            if route.as_path.contains(&target_remote_as) {
                continue;
            }
            let mut as_path = route.as_path.clone();
            let (next_hop, local_pref) = if target_is_ebgp {
                as_path.insert(0, my_as);
                (Some(local_nh), None)
            } else {
                (Some(route.next_hop), Some(route.local_pref))
            };
            out.push(BgpUpdateFull {
                withdrawn: Vec::new(),
                origin: route.origin,
                as_path,
                next_hop,
                med: None,
                local_pref,
                communities: Vec::new(),
                nlri: vec![route.prefix],
            });
        }
        out
    }
}

async fn apply_bgp_fib_changes(
    to_install: Vec<((Ipv4Addr, u8), IpAddr)>,
    to_withdraw: Vec<((Ipv4Addr, u8), IpAddr)>,
    logger: &LogRingBuffer,
    peer_ip: &str,
) {
    for ((ip, pfx), gw) in to_withdraw {
        if let Err(e) = bramble_dataplane::withdraw_dynamic_route_async(
            &format!("{ip}/{pfx}"),
            gw,
            bramble_dataplane::RTPROT_BGP,
        )
        .await
        {
            logger.log(
                SyslogLevel::Warning,
                "bgp",
                format!("peer {peer_ip}: failed to withdraw {ip}/{pfx} via {gw}: {e}"),
            );
        }
    }
    for ((ip, pfx), gw) in to_install {
        if let Err(e) = bramble_dataplane::install_dynamic_route_async(
            &format!("{ip}/{pfx}"),
            gw,
            bramble_dataplane::RTPROT_BGP,
        )
        .await
        {
            logger.log(
                SyslogLevel::Warning,
                "bgp",
                format!("peer {peer_ip}: failed to install {ip}/{pfx} via {gw}: {e}"),
            );
        }
    }
}

/// Active BGP peer session entry for RFC 4271 §6.8 collision detection.
#[derive(Debug, Clone, Copy)]
struct ActiveBgpSession {
    session_id: u64,
    remote_bgp_id: Option<Ipv4Addr>,
}

type BgpSessionRegistry = Arc<std::sync::Mutex<HashMap<IpAddr, ActiveBgpSession>>>;

#[derive(Debug, Clone, Default)]
struct BgpPolicyContext {
    prefix_lists: std::collections::BTreeMap<String, bramble_config::schema::PrefixListConfig>,
    route_maps: std::collections::BTreeMap<String, bramble_config::schema::RouteMapConfig>,
    rpki_vrps: crate::rpki::RpkiVrpTable,
    evpn_table: Arc<tokio::sync::Mutex<crate::evpn::EvpnTable>>,
}

/// Encode a complete RFC 7432 / RFC 8365 BGP EVPN Type-3 (IMET) UPDATE frame for a single VNI.
pub fn encode_bgp_evpn_imet_update(
    as_path: &[u32],
    vtep_ip: Ipv4Addr,
    rd: [u8; 8],
    vni: u32,
    export_rts: &[String],
    four_byte_as: bool,
) -> Vec<u8> {
    let mut attrs = Vec::new();
    // 1. ORIGIN (IGP = 0)
    attrs.extend_from_slice(&[0x40, 1, 1, 0]);
    // 2. AS_PATH
    let mut as_val = Vec::new();
    if !as_path.is_empty() {
        as_val.push(2); // AS_SEQUENCE
        as_val.push(as_path.len() as u8);
        for &asn in as_path {
            if four_byte_as {
                as_val.extend_from_slice(&asn.to_be_bytes());
            } else {
                let a16 = u16::try_from(asn).unwrap_or(23456);
                as_val.extend_from_slice(&a16.to_be_bytes());
            }
        }
    }
    attrs.push(0x40);
    attrs.push(2);
    attrs.push(as_val.len() as u8);
    attrs.extend_from_slice(&as_val);
    // 3. EXTENDED_COMMUNITIES (Attr 16): Export RTs + VXLAN Encapsulation (RFC 8365 / RFC 9012)
    let mut ext_val = Vec::new();
    for rt in export_rts {
        if let Some(b) = crate::evpn::encode_rt_extcomm(rt) {
            ext_val.extend_from_slice(&b);
        }
    }
    // Tunnel Encapsulation Extended Community: Type 0x03 (Opaque Transitive), SubType 0x0c, Tunnel Type 8 (VXLAN)
    ext_val.extend_from_slice(&[0x03, 0x0c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x08]);
    attrs.push(0xc0);
    attrs.push(16);
    attrs.push(ext_val.len() as u8);
    attrs.extend_from_slice(&ext_val);
    // 4. PMSI_TUNNEL (Attr 22, RFC 6514): Flags=0, Tunnel Type=6 (Ingress Replication), 3-byte VNI, 4-byte VTEP
    let mut pmsi = Vec::with_capacity(9);
    pmsi.push(0x00); // Flags
    pmsi.push(0x06); // Ingress Replication
    pmsi.extend_from_slice(&crate::evpn::encode_vni_label(vni));
    pmsi.extend_from_slice(&vtep_ip.octets());
    attrs.push(0xc0);
    attrs.push(22);
    attrs.push(pmsi.len() as u8);
    attrs.extend_from_slice(&pmsi);
    // 5. MP_REACH_NLRI (Attr 14): AFI=25 (L2VPN), SAFI=70 (EVPN), NH=vtep_ip, Type-3 IMET NLRI
    let nlri_bytes = crate::evpn::encode_evpn_nlri(&crate::evpn::EvpnNlri::InclusiveMulticast {
        rd,
        eth_tag_id: 0,
        originator_ip: IpAddr::V4(vtep_ip),
    });
    let mut mp = Vec::with_capacity(9 + nlri_bytes.len());
    mp.extend_from_slice(&crate::evpn::AFI_L2VPN.to_be_bytes());
    mp.push(crate::evpn::SAFI_EVPN);
    mp.push(4); // NH length = 4 (IPv4 VTEP)
    mp.extend_from_slice(&vtep_ip.octets());
    mp.push(0); // Reserved
    mp.extend_from_slice(&nlri_bytes);
    attrs.push(0x90); // Optional + Extended Length
    attrs.push(14);
    attrs.extend_from_slice(&(mp.len() as u16).to_be_bytes());
    attrs.extend_from_slice(&mp);

    let mut body = Vec::with_capacity(4 + attrs.len());
    body.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len
    body.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
    body.extend_from_slice(&attrs);
    let total_len = (19 + body.len()) as u16;
    let mut frame = Vec::with_capacity(usize::from(total_len));
    frame.extend_from_slice(&[0xff; 16]);
    frame.extend_from_slice(&total_len.to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&body);
    frame
}

/// Decode EVPN (AFI=25, SAFI=70) `MP_REACH_NLRI`, `MP_UNREACH_NLRI`, and Route Target
/// Extended Communities from a BGP `UPDATE` body.
#[allow(clippy::type_complexity)]
pub fn decode_bgp_evpn_attrs(
    body: &[u8],
) -> (
    Option<(Ipv4Addr, Vec<crate::evpn::EvpnNlri>)>,
    Vec<crate::evpn::EvpnNlri>,
    Vec<String>,
) {
    if body.len() < 4 {
        return (None, Vec::new(), Vec::new());
    }
    let wlen = usize::from(u16::from_be_bytes([body[0], body[1]]));
    if 2 + wlen + 2 > body.len() {
        return (None, Vec::new(), Vec::new());
    }
    let alen_off = 2 + wlen;
    let alen = usize::from(u16::from_be_bytes([body[alen_off], body[alen_off + 1]]));
    let astart = alen_off + 2;
    let aend = (astart + alen).min(body.len());

    let mut reach: Option<(Ipv4Addr, Vec<crate::evpn::EvpnNlri>)> = None;
    let mut unreach: Vec<crate::evpn::EvpnNlri> = Vec::new();
    let mut rts: Vec<String> = Vec::new();

    let mut off = astart;
    while off + 2 <= aend {
        let flags = body[off];
        let code = body[off + 1];
        let ext_len = (flags & 0x10) != 0;
        let (vlen, hdr) = if ext_len {
            if off + 4 > aend {
                break;
            }
            (usize::from(u16::from_be_bytes([body[off + 2], body[off + 3]])), 4)
        } else {
            if off + 3 > aend {
                break;
            }
            (usize::from(body[off + 2]), 3)
        };
        let vstart = off + hdr;
        let vend = (vstart + vlen).min(aend);
        let val = &body[vstart..vend];
        match code {
            16 => {
                for chunk in val.chunks_exact(8) {
                    let mut arr = [0u8; 8];
                    arr.copy_from_slice(chunk);
                    if let Some(rt) = crate::evpn::decode_rt_extcomm(&arr) {
                        rts.push(rt);
                    }
                }
            }
            14 if val.len() >= 5 => {
                let afi = u16::from_be_bytes([val[0], val[1]]);
                let safi = val[2];
                if afi == crate::evpn::AFI_L2VPN && safi == crate::evpn::SAFI_EVPN {
                    let nh_len = usize::from(val[3]);
                    if 4 + nh_len + 1 <= val.len() {
                        let nh = if nh_len >= 4 {
                            Ipv4Addr::new(val[4], val[5], val[6], val[7])
                        } else {
                            Ipv4Addr::UNSPECIFIED
                        };
                        let mut noff = 4 + nh_len + 1; // +1 reserved
                        let mut list = Vec::new();
                        while noff < val.len() {
                            if let Some((nlri, used)) = crate::evpn::decode_evpn_nlri(&val[noff..]) {
                                list.push(nlri);
                                noff += used;
                            } else {
                                break;
                            }
                        }
                        reach = Some((nh, list));
                    }
                }
            }
            15 if val.len() >= 3 => {
                let afi = u16::from_be_bytes([val[0], val[1]]);
                let safi = val[2];
                if afi == crate::evpn::AFI_L2VPN && safi == crate::evpn::SAFI_EVPN {
                    let mut noff = 3;
                    while noff < val.len() {
                        if let Some((nlri, used)) = crate::evpn::decode_evpn_nlri(&val[noff..]) {
                            unreach.push(nlri);
                            noff += used;
                        } else {
                            break;
                        }
                    }
                }
            }
            _ => {}
        }
        off = vend;
    }
    (reach, unreach, rts)
}

/// Evaluate whether `ip/plen` matches a configured [`PrefixListConfig`] (first-match, implicit deny).
pub fn match_prefix_list(
    pl: &bramble_config::schema::PrefixListConfig,
    ip: Ipv4Addr,
    plen: u8,
) -> bool {
    for rule in pl.rule.values() {
        let Some((net_ip, net_len)) = parse_v4_cidr(&rule.prefix) else {
            continue;
        };
        let mask = if net_len == 0 {
            0
        } else {
            !0u32 << (32 - u32::from(net_len))
        };
        if (u32::from(ip) & mask) != (u32::from(net_ip) & mask) {
            continue;
        }
        let min_len = rule.ge.unwrap_or(net_len);
        let max_len = rule.le.unwrap_or(if rule.ge.is_some() { 32 } else { net_len });
        if plen >= min_len && plen <= max_len {
            return matches!(rule.action, bramble_config::schema::PolicyAction::Permit);
        }
    }
    false
}

/// Apply a named [`RouteMapConfig`] to a `BgpUpdateFull`, filtering `nlri` and mutating attributes.
fn apply_route_map_to_update(
    rm_name: Option<&str>,
    policy: &BgpPolicyContext,
    my_as: u32,
    upd: &mut BgpUpdateFull,
) {
    let Some(name) = rm_name else {
        return;
    };
    let Some(rm) = policy.route_maps.get(name) else {
        return;
    };
    let mut kept = Vec::with_capacity(upd.nlri.len());
    for &(ip, plen) in &upd.nlri {
        let mut permitted = false;
        for rule in rm.rule.values() {
            let pfx_ok = match &rule.match_prefix_list {
                Some(pl_name) => policy
                    .prefix_lists
                    .get(pl_name)
                    .is_some_and(|pl| match_prefix_list(pl, ip, plen)),
                None => true,
            };
            let comm_ok = match &rule.match_community {
                Some(cs) => bramble_config::schema::parse_bgp_community(cs)
                    .is_some_and(|c| upd.communities.contains(&c)),
                None => true,
            };
            let rpki_ok = match rule.match_rpki {
                Some(expected) => {
                    let origin_as = upd.as_path.last().copied().unwrap_or(my_as);
                    policy.rpki_vrps.validate_v4(ip, plen, origin_as) == expected
                }
                None => true,
            };
            if pfx_ok && comm_ok && rpki_ok {
                match rule.action {
                    bramble_config::schema::PolicyAction::Permit => {
                        if let Some(lp) = rule.set_local_pref {
                            upd.local_pref = Some(lp);
                        }
                        if let Some(m) = rule.set_med {
                            upd.med = Some(m);
                        }
                        if let Some(sc) = &rule.set_community
                            && let Some(c) = bramble_config::schema::parse_bgp_community(sc)
                            && !upd.communities.contains(&c)
                        {
                            upd.communities.push(c);
                        }
                        if let Some(cnt) = rule.set_as_path_prepend {
                            for _ in 0..cnt {
                                upd.as_path.insert(0, my_as);
                            }
                        }
                        permitted = true;
                    }
                    bramble_config::schema::PolicyAction::Deny => {
                        permitted = false;
                    }
                }
                break;
            }
        }
        if permitted {
            kept.push((ip, plen));
        }
    }
    upd.nlri = kept;
}

#[derive(Debug, Clone)]
struct BgpPeerSessionOpts {
    bfd_enabled: bool,
    extended_nexthop: bool,
    evpn: bool,
    oif_index: Option<u32>,
    graceful_restart: bool,
    graceful_restart_time: u16,
    route_map_in: Option<String>,
    route_map_out: Option<String>,
}

#[allow(clippy::too_many_arguments)]
async fn run_bgp_peer_session(
    mut stream: TcpStream,
    session_id: u64,
    is_inbound: bool,
    my_as: u32,
    router_id: Ipv4Addr,
    remote_as: u32,
    networks: Vec<(Ipv4Addr, u8)>,
    networks_v6: Vec<(Ipv6Addr, u8)>,
    peer_ip: String,
    peer_addr: IpAddr,
    rib: Arc<tokio::sync::Mutex<BgpRib>>,
    sessions: BgpSessionRegistry,
    status: DynamicRoutingStatus,
    policy: Arc<BgpPolicyContext>,
    opts: BgpPeerSessionOpts,
    logger: LogRingBuffer,
) {
    let bfd_enabled = opts.bfd_enabled;
    let route_map_in = opts.route_map_in;
    let route_map_out = opts.route_map_out;
    let local_nh = match stream.local_addr() {
        Ok(SocketAddr::V4(v4)) => *v4.ip(),
        _ => router_id,
    };
    let local_nh_v6 = match stream.local_addr() {
        Ok(SocketAddr::V6(v6)) => *v6.ip(),
        _ => Ipv6Addr::UNSPECIFIED,
    };
    let mut installed_v6_routes: HashMap<(Ipv6Addr, u8), Ipv6Addr> = HashMap::new();
    let mut installed_v4_via_v6_routes: HashMap<(Ipv4Addr, u8), Ipv6Addr> = HashMap::new();
    let is_ebgp = remote_as != my_as;
    let advertise_ext_nh = opts.extended_nexthop || peer_addr.is_ipv6();
    let local_caps = BgpCapabilities {
        mp_ipv4_unicast: true,
        mp_ipv6_unicast: true,
        mp_l2vpn_evpn: opts.evpn,
        route_refresh: true,
        extended_nexthop_v4_via_v6: advertise_ext_nh,
        graceful_restart: opts.graceful_restart.then(|| BgpGracefulRestartCap {
            restart_flags: 0,
            restart_time: opts.graceful_restart_time.min(4095),
            afis: vec![(1, 1, 0x80), (2, 1, 0x80)],
        }),
        four_byte_as: Some(my_as),
    };
    let open = BgpMessage::encode_open_with_caps(
        4,
        my_as,
        BGP_LOCAL_HOLD_TIME,
        router_id,
        &local_caps,
    );
    if stream.write_all(&open).await.is_err() {
        return;
    }

    let mut rx_buf: Vec<u8> = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let mut established = false;
    let started = Instant::now();
    let mut rx_count = 0u32;
    let mut tx_count = networks.len() as u32;
    let mut last_ka = Instant::now();
    let mut last_rx = Instant::now();
    let mut negotiated_hold = BGP_LOCAL_HOLD_TIME;
    let mut peer_bgp_id = match peer_addr {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
    };
    let mut four_byte_as_negotiated = false;
    let mut peer_gr_time: u16 = 0;
    let mut closed_gracefully_with_notification = false;

    let send_local_and_rib = |four_byte: bool, rib_snap: Vec<BgpUpdateFull>| {
        let mut frames = Vec::new();
        if !networks.is_empty() {
            let mut upd = BgpUpdateFull {
                withdrawn: Vec::new(),
                origin: 0,
                as_path: if is_ebgp { vec![my_as] } else { Vec::new() },
                next_hop: Some(local_nh),
                med: None,
                local_pref: if is_ebgp {
                    None
                } else {
                    Some(BGP_DEFAULT_LOCAL_PREF)
                },
                communities: Vec::new(),
                nlri: networks.clone(),
            };
            apply_route_map_to_update(route_map_out.as_deref(), &policy, my_as, &mut upd);
            if !upd.nlri.is_empty() {
                frames.push(encode_bgp_update_full(&upd, four_byte));
            }
        }
        for mut u in rib_snap {
            apply_route_map_to_update(route_map_out.as_deref(), &policy, my_as, &mut u);
            if !u.nlri.is_empty() {
                frames.push(encode_bgp_update_full(&u, four_byte));
            }
        }
        frames
    };

    loop {
        if bfd_enabled
            && established
            && status
                .snapshot()
                .bfd_peers
                .iter()
                .any(|b| b.peer == peer_ip && b.state == "Down")
        {
            logger.log(
                SyslogLevel::Warning,
                "bgp",
                format!("BGP neighbor {peer_ip}: BFD peer Down; tearing down session"),
            );
            break;
        }
        if negotiated_hold > 0 && last_rx.elapsed() >= Duration::from_secs(u64::from(negotiated_hold))
        {
            let _ = stream
                .write_all(&BgpMessage::Notification { code: 4, subcode: 0 }.encode())
                .await;
            logger.log(
                SyslogLevel::Warning,
                "bgp",
                format!("BGP neighbor {peer_ip}: Hold Timer expired ({negotiated_hold}s)"),
            );
            break;
        }
        let ka_interval = if negotiated_hold == 0 {
            u64::MAX
        } else {
            u64::from(negotiated_hold / 3).max(1)
        };
        if established && last_ka.elapsed() >= Duration::from_secs(ka_interval) {
            last_ka = Instant::now();
            if stream.write_all(&BgpMessage::Keepalive.encode()).await.is_err() {
                break;
            }
        }

        // Check if we lost a connection collision while running.
        let lost_collision = {
            let sguard = sessions.lock().expect("bgp session lock");
            sguard
                .get(&peer_addr)
                .is_some_and(|a| a.session_id != session_id && a.remote_bgp_id.is_some())
        };
        if lost_collision {
            let _ = stream
                .write_all(&BgpMessage::Notification { code: 6, subcode: 7 }.encode())
                .await;
            break;
        }

        let mut peer_notified = false;
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut tmp)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                last_rx = Instant::now();
                rx_buf.extend_from_slice(&tmp[..n]);
                let mut off = 0;
                while off < rx_buf.len() {
                    let slice = &rx_buf[off..];
                    let Some((msg, used)) = BgpMessage::decode(slice) else {
                        break;
                    };
                    let raw_frame = &slice[..used];
                    match msg {
                        BgpMessage::Open {
                            version,
                            my_as: peer_as16,
                            hold_time,
                            bgp_id,
                        } => {
                            if version != 4 {
                                let _ = stream
                                    .write_all(
                                        &BgpMessage::Notification { code: 2, subcode: 1 }.encode(),
                                    )
                                    .await;
                                peer_notified = true;
                                break;
                            }
                            if hold_time == 1 || hold_time == 2 {
                                let _ = stream
                                    .write_all(
                                        &BgpMessage::Notification { code: 2, subcode: 6 }.encode(),
                                    )
                                    .await;
                                peer_notified = true;
                                break;
                            }
                            let peer_caps = BgpMessage::decode_open_caps(raw_frame)
                                .unwrap_or_default();
                            let peer_as32 = peer_caps
                                .four_byte_as
                                .unwrap_or_else(|| u32::from(peer_as16));
                            if peer_as32 != remote_as {
                                let _ = stream
                                    .write_all(
                                        &BgpMessage::Notification { code: 2, subcode: 2 }.encode(),
                                    )
                                    .await;
                                logger.log(
                                    SyslogLevel::Warning,
                                    "bgp",
                                    format!(
                                        "BGP neighbor {peer_ip}: bad peer AS {peer_as32} (expected {remote_as})"
                                    ),
                                );
                                peer_notified = true;
                                break;
                            }

                            // RFC 4271 §6.8 Connection Collision Resolution.
                            let collision_lost = {
                                let mut sguard = sessions.lock().expect("bgp session lock");
                                if let Some(existing) = sguard.get(&peer_addr)
                                    && existing.session_id != session_id
                                    && existing.remote_bgp_id.is_some()
                                {
                                    // Higher BGP ID keeps its outbound-initiated (or existing) connection.
                                    let prefer_inbound = bgp_id > router_id;
                                    let keep_this = is_inbound == prefer_inbound;
                                    if keep_this {
                                        sguard.insert(
                                            peer_addr,
                                            ActiveBgpSession {
                                                session_id,
                                                remote_bgp_id: Some(bgp_id),
                                            },
                                        );
                                        false
                                    } else {
                                        true
                                    }
                                } else {
                                    sguard.insert(
                                        peer_addr,
                                        ActiveBgpSession {
                                            session_id,
                                            remote_bgp_id: Some(bgp_id),
                                        },
                                    );
                                    false
                                }
                            };
                            if collision_lost {
                                let _ = stream
                                    .write_all(
                                        &BgpMessage::Notification { code: 6, subcode: 7 }.encode(),
                                    )
                                    .await;
                                peer_notified = true;
                                break;
                            }

                            peer_bgp_id = bgp_id;
                            negotiated_hold = if hold_time == 0 {
                                0
                            } else {
                                BGP_LOCAL_HOLD_TIME.min(hold_time)
                            };
                            four_byte_as_negotiated = peer_caps.four_byte_as.is_some();
                            let ext_nh_negotiated =
                                advertise_ext_nh && peer_caps.extended_nexthop_v4_via_v6;
                            peer_gr_time = if opts.graceful_restart {
                                peer_caps
                                    .graceful_restart
                                    .as_ref()
                                    .map(|g| g.restart_time)
                                    .unwrap_or(0)
                            } else {
                                0
                            };

                            let _ = stream.write_all(&BgpMessage::Keepalive.encode()).await;
                            let exported = {
                                let rguard = rib.lock().await;
                                rguard.export_updates_for_peer(
                                    my_as,
                                    local_nh,
                                    peer_addr,
                                    remote_as,
                                )
                            };
                            tx_count = (networks.len() + networks_v6.len() + exported.len()) as u32;
                            if ext_nh_negotiated && peer_addr.is_ipv6() && !local_nh_v6.is_unspecified() {
                                if !networks.is_empty() {
                                    let as_path_v4: Vec<u32> =
                                        if is_ebgp { vec![my_as] } else { Vec::new() };
                                    let ext_frame = encode_bgp_mp_ipv4_via_ipv6_update(
                                        0,
                                        &as_path_v4,
                                        local_nh_v6,
                                        &networks,
                                        four_byte_as_negotiated,
                                    );
                                    let _ = stream.write_all(&ext_frame).await;
                                }
                            } else {
                                for frame in send_local_and_rib(four_byte_as_negotiated, exported) {
                                    let _ = stream.write_all(&frame).await;
                                }
                            }
                            if peer_caps.mp_ipv6_unicast && !networks_v6.is_empty() {
                                let as_path_v6: Vec<u32> = if is_ebgp { vec![my_as] } else { Vec::new() };
                                let v6_frame = encode_bgp_mp_ipv6_update(
                                    0,
                                    &as_path_v6,
                                    local_nh_v6,
                                    &networks_v6,
                                    four_byte_as_negotiated,
                                );
                                let _ = stream.write_all(&v6_frame).await;
                            }
                            // RFC 7432 / RFC 8365: advertise Type-3 IMET routes for configured EVPN VNIs.
                            if opts.evpn && peer_caps.mp_l2vpn_evpn {
                                let imet_frames: Vec<Vec<u8>> = {
                                    let tbl = policy.evpn_table.lock().await;
                                    let as_path_evpn: Vec<u32> =
                                        if is_ebgp { vec![my_as] } else { Vec::new() };
                                    tbl.vnis
                                        .values()
                                        .filter_map(|v| {
                                            let rd = crate::evpn::encode_rd(&v.rd)?;
                                            let vtep = v.local_vtep.unwrap_or(local_nh);
                                            let rts: Vec<String> =
                                                v.export_rts.iter().cloned().collect();
                                            Some(encode_bgp_evpn_imet_update(
                                                &as_path_evpn,
                                                vtep,
                                                rd,
                                                v.vni,
                                                &rts,
                                                four_byte_as_negotiated,
                                            ))
                                        })
                                        .collect()
                                };
                                for f in imet_frames {
                                    tx_count += 1;
                                    let _ = stream.write_all(&f).await;
                                }
                            }
                            // RFC 4724 §2: send End-of-RIB markers after initial Adj-RIB-Out dump.
                            if opts.graceful_restart || peer_caps.graceful_restart.is_some() {
                                let _ = stream.write_all(&encode_bgp_eor_ipv4()).await;
                                if peer_caps.mp_ipv6_unicast {
                                    let _ = stream.write_all(&encode_bgp_eor_ipv6()).await;
                                }
                            }
                            established = true;
                            logger.log(
                                LogLevelProxy::Notice,
                                "bgp",
                                format!(
                                    "BGP neighbor {peer_ip} (AS {remote_as}, id {peer_bgp_id}) Established (hold={negotiated_hold}s, 4byte-as={four_byte_as_negotiated}, ext-nh={ext_nh_negotiated}, gr={peer_gr_time}s)"
                                ),
                            );
                        }
                        BgpMessage::Keepalive => {
                            if !established {
                                established = true;
                            }
                        }
                        BgpMessage::Update { .. } => {
                            let body = &raw_frame[19..];
                            if is_bgp_eor_ipv4(body) {
                                // RFC 4724 §4.2: peer finished re-advertising IPv4 RIB; sweep unrefreshed stale routes.
                                let (to_install, to_withdraw) = {
                                    let mut rguard = rib.lock().await;
                                    rguard.sweep_peer_stale(peer_addr)
                                };
                                apply_bgp_fib_changes(to_install, to_withdraw, &logger, &peer_ip)
                                    .await;
                                off += used;
                                continue;
                            }
                            if is_bgp_eor_ipv6(body) {
                                off += used;
                                continue;
                            }
                            if let Some(mut upd) =
                                decode_bgp_update_body(body, four_byte_as_negotiated)
                            {
                                apply_route_map_to_update(
                                    route_map_in.as_deref(),
                                    &policy,
                                    my_as,
                                    &mut upd,
                                );
                                rx_count += upd.nlri.len() as u32;
                                let (to_install, to_withdraw) = {
                                    let mut rguard = rib.lock().await;
                                    rguard.apply_update(
                                        my_as,
                                        peer_addr,
                                        peer_bgp_id,
                                        is_ebgp,
                                        &upd,
                                    )
                                };
                                apply_bgp_fib_changes(to_install, to_withdraw, &logger, &peer_ip)
                                    .await;
                            }
                            // RFC 8950: IPv4 unicast routes carried in MP_REACH_NLRI with an IPv6 next-hop.
                            let (mp_v4_reach, mp_v4_unreach) = decode_bgp_mp_v4_ext_nh_attrs(body);
                            if let Some((nh_v6, v4_nlri)) = mp_v4_reach {
                                rx_count += v4_nlri.len() as u32;
                                for (ip4, plen) in v4_nlri {
                                    let pfx_str = format!("{ip4}/{plen}");
                                    if bramble_dataplane::install_dynamic_route_on_iface_async(
                                        &pfx_str,
                                        IpAddr::V6(nh_v6),
                                        bramble_dataplane::RTPROT_BGP,
                                        opts.oif_index,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        installed_v4_via_v6_routes.insert((ip4, plen), nh_v6);
                                    }
                                }
                            }
                            for (ip4, plen) in mp_v4_unreach {
                                if let Some(old_nh) = installed_v4_via_v6_routes.remove(&(ip4, plen)) {
                                    let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                        &format!("{ip4}/{plen}"),
                                        IpAddr::V6(old_nh),
                                        bramble_dataplane::RTPROT_BGP,
                                    )
                                    .await;
                                }
                            }
                            let (mp_reach, mp_unreach) = decode_bgp_mp_v6_attrs(body);
                            if let Some((nh_v6, v6_nlri)) = mp_reach {
                                rx_count += v6_nlri.len() as u32;
                                for (ip6, plen) in v6_nlri {
                                    let pfx_str = format!("{ip6}/{plen}");
                                    if bramble_dataplane::install_dynamic_route_on_iface_async(
                                        &pfx_str,
                                        IpAddr::V6(nh_v6),
                                        bramble_dataplane::RTPROT_BGP,
                                        opts.oif_index,
                                    )
                                    .await
                                    .is_ok()
                                    {
                                        installed_v6_routes.insert((ip6, plen), nh_v6);
                                    }
                                }
                            }
                            for (ip6, plen) in mp_unreach {
                                if let Some(old_nh) = installed_v6_routes.remove(&(ip6, plen)) {
                                    let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                        &format!("{ip6}/{plen}"),
                                        IpAddr::V6(old_nh),
                                        bramble_dataplane::RTPROT_BGP,
                                    )
                                    .await;
                                }
                            }
                            // RFC 7432 / RFC 8365: process incoming L2VPN EVPN NLRIs.
                            let (evpn_reach, evpn_unreach, evpn_rts) = decode_bgp_evpn_attrs(body);
                            if evpn_reach.is_some() || !evpn_unreach.is_empty() {
                                let mut fdb_ops = Vec::new();
                                let (vnis_snap, macs_snap) = {
                                    let mut tbl = policy.evpn_table.lock().await;
                                    if let Some((nh_v4, nlris)) = evpn_reach {
                                        rx_count += nlris.len() as u32;
                                        for nlri in nlris {
                                            fdb_ops.extend(tbl.import_nlri(
                                                &nlri, &evpn_rts, nh_v4, false,
                                            ));
                                        }
                                    }
                                    for nlri in evpn_unreach {
                                        fdb_ops.extend(tbl.import_nlri(
                                            &nlri,
                                            &evpn_rts,
                                            Ipv4Addr::UNSPECIFIED,
                                            true,
                                        ));
                                    }
                                    tbl.status_snapshots()
                                };
                                #[cfg(target_os = "linux")]
                                for (ifn, mac, vtep, add) in fdb_ops {
                                    let _ = crate::evpn::program_vxlan_fdb(&ifn, mac, vtep, add);
                                }
                                #[cfg(not(target_os = "linux"))]
                                let _ = fdb_ops;
                                status.set_evpn(vnis_snap, macs_snap);
                            }
                        }
                        BgpMessage::RouteRefresh { afi: 1, safi: 1 } if established => {
                            let exported = {
                                let rguard = rib.lock().await;
                                rguard.export_updates_for_peer(
                                    my_as,
                                    local_nh,
                                    peer_addr,
                                    remote_as,
                                )
                            };
                            for frame in send_local_and_rib(four_byte_as_negotiated, exported) {
                                let _ = stream.write_all(&frame).await;
                            }
                        }
                        BgpMessage::RouteRefresh { .. } => {}
                        BgpMessage::Notification { .. } => {
                            peer_notified = true;
                            closed_gracefully_with_notification = true;
                        }
                    }
                    off += used;
                }
                if off > 0 {
                    rx_buf.drain(..off);
                }
                if rx_buf.len() > 65536 {
                    rx_buf.clear();
                }
            }
            Err(_) => {}
        }
        if peer_notified {
            break;
        }

        let mut snap = status.snapshot().bgp_peers;
        snap.retain(|p| p.neighbor != peer_ip);
        snap.push(BgpPeerStatus {
            neighbor: peer_ip.clone(),
            remote_as,
            state: if established {
                "Established".into()
            } else {
                "OpenSent".into()
            },
            prefixes_rx: rx_count,
            prefixes_tx: tx_count,
            uptime_secs: if established {
                started.elapsed().as_secs()
            } else {
                0
            },
        });
        status.set_bgp(snap);
    }

    // Remove session registration if we are still the active session for this peer.
    {
        let mut sguard = sessions.lock().expect("bgp session lock");
        if sguard.get(&peer_addr).is_some_and(|s| s.session_id == session_id) {
            sguard.remove(&peer_addr);
        }
    }

    // Session dropped: if RFC 4724 Graceful Restart was negotiated and the peer did not send an
    // explicit NOTIFICATION, mark routes stale and start the Restart Timer instead of immediately
    // withdrawing them from the kernel FIB.
    if established && peer_gr_time > 0 && !closed_gracefully_with_notification {
        let stale_count = {
            let mut rguard = rib.lock().await;
            rguard.mark_peer_stale(peer_addr)
        };
        if stale_count > 0 {
            logger.log(
                SyslogLevel::Notice,
                "bgp",
                format!(
                    "BGP neighbor {peer_ip}: Graceful Restart retaining {stale_count} stale route(s) for up to {peer_gr_time}s"
                ),
            );
            let rib_t = rib.clone();
            let log_t = logger.clone();
            let pip_t = peer_ip.clone();
            let gr_secs = u64::from(peer_gr_time);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(gr_secs)).await;
                let (to_install, to_withdraw) = {
                    let mut rguard = rib_t.lock().await;
                    rguard.sweep_peer_stale(peer_addr)
                };
                if !to_withdraw.is_empty() || !to_install.is_empty() {
                    log_t.log(
                        SyslogLevel::Warning,
                        "bgp",
                        format!(
                            "BGP neighbor {pip_t}: Graceful Restart timer ({gr_secs}s) expired; sweeping {} stale route(s)",
                            to_withdraw.len()
                        ),
                    );
                    apply_bgp_fib_changes(to_install, to_withdraw, &log_t, &pip_t).await;
                }
            });
        }
    } else {
        let (to_install, to_withdraw) = {
            let mut rguard = rib.lock().await;
            rguard.drop_peer(peer_addr)
        };
        apply_bgp_fib_changes(to_install, to_withdraw, &logger, &peer_ip).await;
        for ((ip4, plen), nh) in installed_v4_via_v6_routes {
            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                &format!("{ip4}/{plen}"),
                IpAddr::V6(nh),
                bramble_dataplane::RTPROT_BGP,
            )
            .await;
        }
        for ((ip6, plen), nh) in installed_v6_routes {
            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                &format!("{ip6}/{plen}"),
                IpAddr::V6(nh),
                bramble_dataplane::RTPROT_BGP,
            )
            .await;
        }
    }

    let mut snap = status.snapshot().bgp_peers;
    snap.retain(|p| p.neighbor != peer_ip);
    status.set_bgp(snap);
    logger.log(
        SyslogLevel::Warning,
        "bgp",
        format!("BGP neighbor {peer_ip} (AS {remote_as}) session closed"),
    );
}

struct LogLevelProxy;
impl LogLevelProxy {
    #[allow(non_upper_case_globals)]
    const Notice: SyslogLevel = SyslogLevel::Notice;
}

/// Run the background BGP-4 daemon.
pub async fn run_bgp_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let Some((&my_as, bgp)) = config.routing.bgp.iter().next() else {
        return;
    };
    let router_id = bgp
        .router_id
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
    let networks: Vec<(Ipv4Addr, u8)> = bgp.network.iter().filter_map(|c| parse_v4_cidr(c)).collect();
    let networks_v6: Vec<(Ipv6Addr, u8)> = bgp.ipv6_network.iter().filter_map(|c| parse_v6_cidr(c)).collect();

    let mut initial = Vec::new();
    for (nip, nbr) in &bgp.neighbor {
        if nbr.disable {
            continue;
        }
        initial.push(BgpPeerStatus {
            neighbor: nip.clone(),
            remote_as: nbr.remote_as.unwrap_or(0),
            state: "Connect".into(),
            prefixes_rx: 0,
            prefixes_tx: 0,
            uptime_secs: 0,
        });
    }
    status.set_bgp(initial);

    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), BGP_PORT))
        .await
        .ok();
    #[cfg(target_os = "linux")]
    let listener_v6: Option<TcpListener> = {
        let s = socket2::Socket::new(
            socket2::Domain::IPV6,
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )
        .ok();
        s.and_then(|sock| {
            let _ = sock.set_only_v6(true);
            let _ = sock.set_reuse_address(true);
            let _ = sock.set_nonblocking(true);
            let addr: SocketAddr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), BGP_PORT);
            sock.bind(&addr.into()).ok()?;
            sock.listen(64).ok()?;
            TcpListener::from_std(sock.into()).ok()
        })
    };
    #[cfg(not(target_os = "linux"))]
    let listener_v6: Option<TcpListener> = None;

    // Install RFC 2385 TCP MD5 / RFC 5925 TCP-AO keys on the listening sockets for authenticated peers.
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::AsRawFd;
        for (nip, nbr) in &bgp.neighbor {
            if nbr.disable {
                continue;
            }
            let auth = BgpTcpAuth::from_neighbor(nbr);
            if auth == BgpTcpAuth::None {
                continue;
            }
            let Ok(ip) = nip.parse::<IpAddr>() else {
                continue;
            };
            let ifidx = nbr
                .interface
                .as_deref()
                .and_then(|ifn| std::ffi::CString::new(ifn).ok())
                .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                .unwrap_or(0);
            let target_fd = match ip {
                IpAddr::V4(_) => listener.as_ref().map(|l| l.as_raw_fd()),
                IpAddr::V6(_) => listener_v6.as_ref().map(|l| l.as_raw_fd()),
            };
            if let Some(fd) = target_fd
                && let Err(e) = apply_bgp_tcp_auth(fd, ip, ifidx, &auth)
            {
                logger.log(
                    SyslogLevel::Warning,
                    "bgp",
                    format!("listener TCP auth setup for {nip} failed: {e}"),
                );
            }
        }
    }

    let bgp_gr = bgp.graceful_restart;
    let bgp_gr_time = bgp.graceful_restart_time;
    let rib = Arc::new(tokio::sync::Mutex::new(BgpRib::default()));
    let sessions: BgpSessionRegistry = Arc::new(std::sync::Mutex::new(HashMap::new()));
    let next_sid = Arc::new(std::sync::atomic::AtomicU64::new(1));
    let bgp_evpn_enabled = bgp.evpn.enable;
    let evpn_table = Arc::new(tokio::sync::Mutex::new(crate::evpn::build_evpn_table(
        &config, my_as,
    )));
    let policy = Arc::new(BgpPolicyContext {
        prefix_lists: config.routing.prefix_list.clone(),
        route_maps: config.routing.route_map.clone(),
        rpki_vrps: status.rpki_vrps().clone(),
        evpn_table,
    });

    for (nip, nbr) in &bgp.neighbor {
        if nbr.disable {
            continue;
        }
        let Some(ras) = nbr.remote_as else {
            continue;
        };
        if nbr.evpn {
            logger.info(
                "bgp",
                format!("neighbor {nip}: L2VPN EVPN (AFI 25 / SAFI 70, RFC 7432) enabled"),
            );
        }
        if nbr.ipv6_unicast || !bgp.ipv6_network.is_empty() {
            logger.info(
                "bgp",
                format!(
                    "neighbor {nip}: MP-BGP IPv6 unicast (RFC 4760) enabled ({} local IPv6 networks)",
                    bgp.ipv6_network.len()
                ),
            );
        }
        let nip_c = nip.clone();
        let nets_c = networks.clone();
        let nets_v6_c = networks_v6.clone();
        let st = status.clone();
        let log = logger.clone();
        let rib_c = rib.clone();
        let sess_c = sessions.clone();
        let sid_gen = next_sid.clone();
        let pol_c = policy.clone();
        let bfd_en = nbr.bfd;
        let ext_nh = nbr.extended_nexthop;
        let evpn_en = nbr.evpn || bgp_evpn_enabled;
        let iface_name = nbr.interface.clone();
        let auth = BgpTcpAuth::from_neighbor(nbr);
        let rm_in = nbr.route_map_in.clone();
        let rm_out = nbr.route_map_out.clone();
        // eBGP peers default to TTL 1, so a session to a neighbour that is not directly connected
        // needs the hop count raised. Without this `ebgp-multihop` was accepted and ignored, and
        // a multihop peer simply never came up.
        let multihop_ttl = nbr.ebgp_multihop;
        tokio::spawn(async move {
            loop {
                if let Ok(ip) = nip_c.parse::<IpAddr>()
                    && !sess_c.lock().expect("bgp session lock").contains_key(&ip)
                {
                    #[cfg(target_os = "linux")]
                    let oif_index = iface_name
                        .as_deref()
                        .and_then(|ifn| std::ffi::CString::new(ifn).ok())
                        .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                        .filter(|&idx| idx > 0);
                    #[cfg(not(target_os = "linux"))]
                    let oif_index: Option<u32> = {
                        let _ = (&iface_name, &auth);
                        None
                    };

                    #[cfg(target_os = "linux")]
                    let connect_res: Option<TcpStream> = {
                        use std::os::unix::io::AsRawFd;
                        let dom = match ip {
                            IpAddr::V4(_) => socket2::Domain::IPV4,
                            IpAddr::V6(_) => socket2::Domain::IPV6,
                        };
                        match socket2::Socket::new(
                            dom,
                            socket2::Type::STREAM,
                            Some(socket2::Protocol::TCP),
                        ) {
                            Ok(sock) => {
                                if let Some(ttl) = multihop_ttl {
                                    let _ = match ip {
                                        IpAddr::V4(_) => sock.set_ttl(u32::from(ttl)),
                                        IpAddr::V6(_) => sock.set_unicast_hops_v6(u32::from(ttl)),
                                    };
                                }
                                let auth_ok = match apply_bgp_tcp_auth(
                                    sock.as_raw_fd(),
                                    ip,
                                    oif_index.unwrap_or(0),
                                    &auth,
                                ) {
                                    Ok(()) => true,
                                    Err(e) => {
                                        log.log(
                                            SyslogLevel::Warning,
                                            "bgp",
                                            format!("neighbor {nip_c}: TCP auth failed: {e}"),
                                        );
                                        false
                                    }
                                };
                                if auth_ok {
                                    let dst: SocketAddr = match ip {
                                        IpAddr::V4(v4) => {
                                            SocketAddr::V4(std::net::SocketAddrV4::new(v4, BGP_PORT))
                                        }
                                        IpAddr::V6(v6) => SocketAddr::V6(
                                            std::net::SocketAddrV6::new(
                                                v6,
                                                BGP_PORT,
                                                0,
                                                oif_index.unwrap_or(0),
                                            ),
                                        ),
                                    };
                                    let std_sock: std::net::TcpStream = sock.into();
                                    let connected = tokio::task::spawn_blocking(move || {
                                        let s2 = socket2::Socket::from(std_sock);
                                        s2.connect_timeout(&dst.into(), Duration::from_secs(5))
                                            .and_then(|()| {
                                                s2.set_nonblocking(true)?;
                                                Ok(std::net::TcpStream::from(s2))
                                            })
                                    })
                                    .await
                                    .ok()
                                    .and_then(|r| r.ok())
                                    .and_then(|s| TcpStream::from_std(s).ok());
                                    connected
                                } else {
                                    None
                                }
                            }
                            Err(_) => None,
                        }
                    };
                    #[cfg(not(target_os = "linux"))]
                    let connect_res: Option<TcpStream> = {
                        match TcpStream::connect(SocketAddr::new(ip, BGP_PORT)).await {
                            Ok(stream) => {
                                if let Some(ttl) = multihop_ttl
                                    && let Err(e) = stream.set_ttl(u32::from(ttl))
                                {
                                    log.log(
                                        SyslogLevel::Warning,
                                        "bgp",
                                        format!("neighbor {nip_c}: could not set multihop TTL {ttl}: {e}"),
                                    );
                                }
                                Some(stream)
                            }
                            Err(_) => None,
                        }
                    };

                    if let Some(stream) = connect_res {
                        let sid = sid_gen.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        run_bgp_peer_session(
                            stream,
                            sid,
                            false,
                            my_as,
                            router_id,
                            ras,
                            nets_c.clone(),
                            nets_v6_c.clone(),
                            nip_c.clone(),
                            ip,
                            rib_c.clone(),
                            sess_c.clone(),
                            st.clone(),
                            pol_c.clone(),
                            BgpPeerSessionOpts {
                                bfd_enabled: bfd_en,
                                extended_nexthop: ext_nh,
                                evpn: evpn_en,
                                oif_index,
                                graceful_restart: bgp_gr,
                                graceful_restart_time: bgp_gr_time,
                                route_map_in: rm_in.clone(),
                                route_map_out: rm_out.clone(),
                            },
                            log.clone(),
                        )
                        .await;
                    }
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }

    if let Some(l6) = listener_v6 {
        let bgp_n = bgp.neighbor.clone();
        let nets_v4_6 = networks.clone();
        let nets_v6_6 = networks_v6.clone();
        let rib6 = rib.clone();
        let sess6 = sessions.clone();
        let st6 = status.clone();
        let pol6 = policy.clone();
        let sid6 = next_sid.clone();
        let log6 = logger.clone();
        tokio::spawn(async move {
            while let Ok((stream, addr)) = l6.accept().await {
                let ip_s = addr.ip().to_string();
                if let Some(nbr) = bgp_n.get(&ip_s)
                    && !nbr.disable
                    && let Some(ras) = nbr.remote_as
                {
                    #[cfg(target_os = "linux")]
                    let oif_index = nbr
                        .interface
                        .as_deref()
                        .and_then(|ifn| std::ffi::CString::new(ifn).ok())
                        .map(|c| unsafe { libc::if_nametoindex(c.as_ptr()) })
                        .filter(|&idx| idx > 0);
                    #[cfg(not(target_os = "linux"))]
                    let oif_index: Option<u32> = None;
                    let sid = sid6.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    tokio::spawn(run_bgp_peer_session(
                        stream,
                        sid,
                        true,
                        my_as,
                        router_id,
                        ras,
                        nets_v4_6.clone(),
                        nets_v6_6.clone(),
                        ip_s,
                        addr.ip(),
                        rib6.clone(),
                        sess6.clone(),
                        st6.clone(),
                        pol6.clone(),
                        BgpPeerSessionOpts {
                            bfd_enabled: nbr.bfd,
                            extended_nexthop: nbr.extended_nexthop,
                            evpn: nbr.evpn || bgp_evpn_enabled,
                            oif_index,
                            graceful_restart: bgp_gr,
                            graceful_restart_time: bgp_gr_time,
                            route_map_in: nbr.route_map_in.clone(),
                            route_map_out: nbr.route_map_out.clone(),
                        },
                        log6.clone(),
                    ));
                }
            }
        });
    }

    if let Some(l) = listener {
        logger.log(
            SyslogLevel::Info,
            "bgp",
            format!("BGP-4 / MP-BGP daemon listening on TCP/{BGP_PORT} (AS {my_as})"),
        );
        while let Ok((stream, addr)) = l.accept().await {
            let ip_s = addr.ip().to_string();
            if let Some(nbr) = bgp.neighbor.get(&ip_s)
                && !nbr.disable
                && let Some(ras) = nbr.remote_as
            {
                let nets_c = networks.clone();
                let nets_v6_c = networks_v6.clone();
                let st = status.clone();
                let log = logger.clone();
                let sid = next_sid.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tokio::spawn(run_bgp_peer_session(
                    stream,
                    sid,
                    true,
                    my_as,
                    router_id,
                    ras,
                    nets_c,
                    nets_v6_c,
                    ip_s,
                    addr.ip(),
                    rib.clone(),
                    sessions.clone(),
                    st,
                    policy.clone(),
                    BgpPeerSessionOpts {
                        bfd_enabled: nbr.bfd,
                        extended_nexthop: nbr.extended_nexthop,
                        evpn: nbr.evpn || bgp_evpn_enabled,
                        oif_index: None,
                        graceful_restart: bgp_gr,
                        graceful_restart_time: bgp_gr_time,
                        route_map_in: nbr.route_map_in.clone(),
                        route_map_out: nbr.route_map_out.clone(),
                    },
                    log,
                ));
            }
        }
    }
}

pub fn format_bgp_summary(config: &Config, status: &DynamicRoutingStatus) -> String {
    if config.routing.bgp.is_empty() {
        return "BGP is not configured.\n".into();
    }
    let peers = status.snapshot().bgp_peers;
    let mut out = String::new();
    writeln!(
        out,
        "{:<18} {:>8} {:<13} {:>6} {:>6} {:>8}",
        "Neighbor", "AS", "State", "PfxRx", "PfxTx", "Uptime"
    )
    .ok();
    for p in peers {
        writeln!(
            out,
            "{:<18} {:>8} {:<13} {:>6} {:>6} {:>7}s",
            p.neighbor, p.remote_as, p.state, p.prefixes_rx, p.prefixes_tx, p.uptime_secs
        )
        .ok();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bgp_open_update_keepalive_roundtrip() {
        let open = BgpMessage::Open {
            version: 4,
            my_as: 65001,
            hold_time: 90,
            bgp_id: Ipv4Addr::new(10, 0, 0, 1),
        };
        let enc = open.encode();
        assert_eq!(BgpMessage::decode(&enc), Some((open, enc.len())));

        let upd = BgpMessage::Update {
            withdrawn: vec![],
            origin: 0,
            as_path: vec![65001],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
            nlri: vec![(Ipv4Addr::new(10, 10, 1, 0), 24)],
        };
        let uenc = upd.encode();
        assert_eq!(BgpMessage::decode(&uenc), Some((upd, uenc.len())));

        let ka = BgpMessage::Keepalive.encode();
        assert_eq!(BgpMessage::decode(&ka), Some((BgpMessage::Keepalive, 19)));

        let rr = BgpMessage::RouteRefresh { afi: 1, safi: 1 };
        let rrenc = rr.encode();
        assert_eq!(BgpMessage::decode(&rrenc), Some((rr, 23)));
    }

    #[test]
    fn bgp_capabilities_4byte_as_and_best_path_selection() {
        let caps = BgpCapabilities {
            mp_ipv4_unicast: true,
            mp_ipv6_unicast: false,
            route_refresh: true,
            four_byte_as: Some(4200000001),
            ..Default::default()
        };
        let open_bytes = BgpMessage::encode_open_with_caps(
            4,
            4200000001,
            90,
            Ipv4Addr::new(10, 0, 0, 1),
            &caps,
        );
        assert_eq!(BgpMessage::decode_open_caps(&open_bytes), Some(caps));
        let Some((BgpMessage::Open { my_as, .. }, _)) = BgpMessage::decode(&open_bytes) else {
            panic!("expected OPEN");
        };
        assert_eq!(my_as, BGP_AS_TRANS);

        // 4-byte AS_PATH + LOCAL_PREF + MED + COMMUNITY roundtrip
        let upd = BgpUpdateFull {
            withdrawn: Vec::new(),
            origin: 0,
            as_path: vec![4200000001, 65002],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 2)),
            med: Some(50),
            local_pref: Some(200),
            communities: vec![(65001, 100)],
            nlri: vec![(Ipv4Addr::new(172, 16, 10, 0), 24)],
        };
        let raw = encode_bgp_update_full(&upd, true);
        let decoded = decode_bgp_update_body(&raw[19..], true).unwrap();
        assert_eq!(decoded, upd);

        // Best-path selection & loop prevention
        let mut rib = BgpRib::default();
        let peer1: IpAddr = "10.0.0.1".parse().unwrap();
        let peer2: IpAddr = "10.0.0.2".parse().unwrap();
        let pfx = (Ipv4Addr::new(192, 168, 99, 0), 24);

        // Loop containing my_as (65000) is rejected.
        let (inst, _) = rib.apply_update(
            65000,
            peer1,
            Ipv4Addr::new(1, 1, 1, 1),
            true,
            &BgpUpdateFull {
                withdrawn: Vec::new(),
                origin: 0,
                as_path: vec![65001, 65000],
                next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
                med: None,
                local_pref: None,
                communities: Vec::new(),
                nlri: vec![pfx],
            },
        );
        assert!(inst.is_empty());

        // Long AS_PATH from peer1 installs first.
        let (inst, _) = rib.apply_update(
            65000,
            peer1,
            Ipv4Addr::new(1, 1, 1, 1),
            true,
            &BgpUpdateFull {
                withdrawn: Vec::new(),
                origin: 0,
                as_path: vec![65001, 65002, 65003],
                next_hop: Some(Ipv4Addr::new(10, 0, 0, 1)),
                med: None,
                local_pref: None,
                communities: Vec::new(),
                nlri: vec![pfx],
            },
        );
        assert_eq!(inst, vec![(pfx, peer1)]);

        // Shorter AS_PATH from peer2 wins and replaces peer1 in FIB.
        let (inst, wd) = rib.apply_update(
            65000,
            peer2,
            Ipv4Addr::new(2, 2, 2, 2),
            true,
            &BgpUpdateFull {
                withdrawn: Vec::new(),
                origin: 0,
                as_path: vec![65004],
                next_hop: Some(Ipv4Addr::new(10, 0, 0, 2)),
                med: None,
                local_pref: None,
                communities: Vec::new(),
                nlri: vec![pfx],
            },
        );
        assert_eq!(wd, vec![(pfx, peer1)]);
        assert_eq!(inst, vec![(pfx, peer2)]);

        // Prefix-list & route-map policy
        let mut pl = bramble_config::schema::PrefixListConfig::default();
        pl.rule.insert(
            10,
            bramble_config::schema::PrefixListRule {
                action: bramble_config::schema::PolicyAction::Permit,
                prefix: "10.0.0.0/8".into(),
                ge: Some(16),
                le: Some(24),
            },
        );
        assert!(match_prefix_list(&pl, Ipv4Addr::new(10, 20, 0, 0), 24));
        assert!(!match_prefix_list(&pl, Ipv4Addr::new(10, 0, 0, 0), 8));
        assert!(!match_prefix_list(&pl, Ipv4Addr::new(192, 168, 1, 0), 24));

        // Re-export to another eBGP peer prepends 65000; iBGP split-horizon blocks iBGP->iBGP.
        let peer3: IpAddr = "10.0.0.3".parse().unwrap();
        let exported = rib.export_updates_for_peer(65000, Ipv4Addr::new(10, 0, 0, 254), peer3, 65005);
        assert_eq!(exported.len(), 1);
        assert_eq!(exported[0].as_path, vec![65000, 65004]);
    }

    #[test]
    fn mp_bgp_ipv6_capability_and_mp_reach_unreach_roundtrip() {
        let caps = BgpCapabilities {
            mp_ipv4_unicast: true,
            mp_ipv6_unicast: true,
            route_refresh: true,
            four_byte_as: Some(65001),
            ..Default::default()
        };
        let encoded = caps.encode_open_params();
        let decoded = BgpCapabilities::decode_open_params(&encoded);
        assert!(decoded.mp_ipv4_unicast);
        assert!(decoded.mp_ipv6_unicast);
        assert!(decoded.route_refresh);
        assert_eq!(decoded.four_byte_as, Some(65001));

        let nh = Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 1);
        let pfxs = vec![
            (Ipv6Addr::new(0x2001, 0xdb8, 10, 0, 0, 0, 0, 0), 48),
            (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 0), 8),
        ];
        let reach_attr = encode_mp_reach_ipv6(nh, &pfxs);
        // Skip 4-byte attr header (flags, code 14, ext len u16)
        let (dec_nh, dec_pfxs) = decode_mp_reach_ipv6(&reach_attr[4..]).unwrap();
        assert_eq!(dec_nh, nh);
        assert_eq!(dec_pfxs, pfxs);

        let unreach_attr = encode_mp_unreach_ipv6(&pfxs);
        let dec_unreach = decode_mp_unreach_ipv6(&unreach_attr[4..]).unwrap();
        assert_eq!(dec_unreach, pfxs);

        let frame = encode_bgp_mp_ipv6_update(0, &[65001], nh, &pfxs, true);
        let (msg, used) = BgpMessage::decode(&frame).unwrap();
        assert_eq!(used, frame.len());
        assert!(matches!(msg, BgpMessage::Update { .. }));
        let (dec_r, dec_u) = decode_bgp_mp_v6_attrs(&frame[19..]);
        assert_eq!(dec_r, Some((nh, pfxs)));
        assert!(dec_u.is_empty());
    }

    #[test]
    fn bgp_rfc8950_ext_nh_rfc4724_graceful_restart_and_tcp_auth() {
        // RFC 8950 (Cap 5) + RFC 4724 (Cap 64) capability roundtrip.
        let caps = BgpCapabilities {
            mp_ipv4_unicast: true,
            mp_ipv6_unicast: true,
            mp_l2vpn_evpn: true,
            route_refresh: true,
            extended_nexthop_v4_via_v6: true,
            graceful_restart: Some(BgpGracefulRestartCap {
                restart_flags: 0x08,
                restart_time: 180,
                afis: vec![(1, 1, 0x80), (2, 1, 0x80)],
            }),
            four_byte_as: Some(65001),
        };
        let open = BgpMessage::encode_open_with_caps(
            4,
            65001,
            90,
            Ipv4Addr::new(10, 0, 0, 1),
            &caps,
        );
        let decoded = BgpMessage::decode_open_caps(&open).unwrap();
        assert!(decoded.extended_nexthop_v4_via_v6);
        assert_eq!(decoded.graceful_restart, caps.graceful_restart);

        // RFC 8950 IPv4 unicast via IPv6 next-hop UPDATE roundtrip.
        let nh6 = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 2);
        let v4_pfxs = vec![
            (Ipv4Addr::new(10, 100, 0, 0), 24),
            (Ipv4Addr::new(192, 168, 42, 0), 24),
        ];
        let ext_upd = encode_bgp_mp_ipv4_via_ipv6_update(0, &[65002], nh6, &v4_pfxs, true);
        let (msg, used) = BgpMessage::decode(&ext_upd).unwrap();
        assert_eq!(used, ext_upd.len());
        assert!(matches!(msg, BgpMessage::Update { .. }));
        let (dec_r, dec_u) = decode_bgp_mp_v4_ext_nh_attrs(&ext_upd[19..]);
        assert_eq!(dec_r, Some((nh6, v4_pfxs.clone())));
        assert!(dec_u.is_empty());

        // RFC 4724 End-of-RIB markers.
        let eor4 = encode_bgp_eor_ipv4();
        assert!(is_bgp_eor_ipv4(&eor4[19..]));
        assert!(!is_bgp_eor_ipv6(&eor4[19..]));
        let eor6 = encode_bgp_eor_ipv6();
        assert!(is_bgp_eor_ipv6(&eor6[19..]));
        assert!(!is_bgp_eor_ipv4(&eor6[19..]));

        // RFC 4724 stale-route retention and EoR sweep in BgpRib.
        let mut rib = BgpRib::default();
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let peer_id = Ipv4Addr::new(2, 2, 2, 2);
        let upd = BgpUpdateFull {
            withdrawn: Vec::new(),
            origin: 0,
            as_path: vec![65002],
            next_hop: Some(Ipv4Addr::new(10, 0, 0, 2)),
            med: None,
            local_pref: Some(100),
            communities: Vec::new(),
            nlri: v4_pfxs.clone(),
        };
        let (inst, wdr) = rib.apply_update(65001, peer, peer_id, true, &upd);
        assert_eq!(inst.len(), 2);
        assert!(wdr.is_empty());
        assert_eq!(rib.mark_peer_stale(peer), 2);
        // Peer reconnects and refreshes only the first prefix before sending EoR.
        let refresh = BgpUpdateFull {
            nlri: vec![v4_pfxs[0]],
            ..upd.clone()
        };
        rib.apply_update(65001, peer, peer_id, true, &refresh);
        let (inst2, wdr2) = rib.sweep_peer_stale(peer);
        assert!(inst2.is_empty());
        assert_eq!(wdr2, vec![(v4_pfxs[1], peer)]);

        // RFC 2385 / RFC 5925 auth extraction from neighbor config.
        let mut nbr = bramble_config::schema::BgpNeighborConfig::default();
        assert_eq!(BgpTcpAuth::from_neighbor(&nbr), BgpTcpAuth::None);
        nbr.password = Some("s3cr3t-md5".into());
        assert_eq!(
            BgpTcpAuth::from_neighbor(&nbr),
            BgpTcpAuth::Md5("s3cr3t-md5".into())
        );
        nbr.password = None;
        nbr.tcp_ao_key = Some("master-ao-key".into());
        nbr.tcp_ao_send_id = 7;
        nbr.tcp_ao_recv_id = 9;
        nbr.tcp_ao_alg = bramble_config::schema::TcpAoAlgorithm::Aes128Cmac;
        assert_eq!(
            BgpTcpAuth::from_neighbor(&nbr),
            BgpTcpAuth::TcpAo {
                key: "master-ao-key".into(),
                send_id: 7,
                recv_id: 9,
                alg: bramble_config::schema::TcpAoAlgorithm::Aes128Cmac,
            }
        );
    }
}
