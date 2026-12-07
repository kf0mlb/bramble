//! Pure-Rust BGP-4, OSPFv2, IPv6 Router Advertisement (RA), and DHCPv6-PD services.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::syslog::LogRingBuffer;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BgpPeerStatus {
    pub neighbor: String,
    pub remote_as: u32,
    pub state: String,
    pub prefixes_rx: u32,
    pub prefixes_tx: u32,
    pub uptime_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfNeighborStatus {
    pub router_id: String,
    pub neighbor_ip: String,
    pub area: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ipv6PdStatus {
    pub wan_interface: String,
    pub delegated_prefix: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipRouteStatus {
    pub prefix: String,
    pub next_hop: String,
    pub metric: u32,
    pub learned_from: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdPeerStatus {
    pub peer: String,
    pub state: String,
    pub local_disc: u32,
    pub remote_disc: u32,
    pub detect_ms: u32,
}

#[derive(Debug, Clone, Default)]
pub struct DynamicRoutingSnapshot {
    pub bgp_peers: Vec<BgpPeerStatus>,
    pub ospf_neighbors: Vec<OspfNeighborStatus>,
    pub rip_routes: Vec<RipRouteStatus>,
    pub ipv6_pd: Vec<Ipv6PdStatus>,
    pub bfd_peers: Vec<BfdPeerStatus>,
}

/// Thread-safe live status handle for `show bgp summary`, `show ospf neighbor`, and `show ipv6 dhcpv6-pd`.
#[derive(Debug, Clone, Default)]
pub struct DynamicRoutingStatus {
    inner: Arc<RwLock<DynamicRoutingSnapshot>>,
}

impl DynamicRoutingStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn snapshot(&self) -> DynamicRoutingSnapshot {
        self.inner.read().map(|g| g.clone()).unwrap_or_default()
    }

    pub fn set_bgp(&self, peers: Vec<BgpPeerStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.bgp_peers = peers;
        }
    }

    pub fn set_ospf(&self, neighbors: Vec<OspfNeighborStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.ospf_neighbors = neighbors;
        }
    }

    pub fn set_rip(&self, routes: Vec<RipRouteStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.rip_routes = routes;
        }
    }

    pub fn set_ipv6_pd(&self, pd: Vec<Ipv6PdStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.ipv6_pd = pd;
        }
    }

    pub fn set_bfd(&self, bfd: Vec<BfdPeerStatus>) {
        if let Ok(mut g) = self.inner.write() {
            g.bfd_peers = bfd;
        }
    }
}

// ============================================================================
// BGP-4 (RFC 4271)
// ============================================================================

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

fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    Some((ip_s.parse().ok()?, pfx_s.parse().ok()?))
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
            if pfx_ok && comm_ok {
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
    let mut ext_nh_negotiated = false;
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
                            ext_nh_negotiated =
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
    let policy = Arc::new(BgpPolicyContext {
        prefix_lists: config.routing.prefix_list.clone(),
        route_maps: config.routing.route_map.clone(),
    });

    for (nip, nbr) in &bgp.neighbor {
        if nbr.disable {
            continue;
        }
        let Some(ras) = nbr.remote_as else {
            continue;
        };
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

// ============================================================================
// BFD (RFC 5880 / RFC 5881)
// ============================================================================

pub const BFD_CONTROL_PORT: u16 = 3784;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum BfdState {
    AdminDown = 0,
    Down = 1,
    Init = 2,
    Up = 3,
}

impl BfdState {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::AdminDown),
            1 => Some(Self::Down),
            2 => Some(Self::Init),
            3 => Some(Self::Up),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::AdminDown => "AdminDown",
            Self::Down => "Down",
            Self::Init => "Init",
            Self::Up => "Up",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdControlPacket {
    pub version: u8,
    pub diag: u8,
    pub state: BfdState,
    pub detect_mult: u8,
    pub my_disc: u32,
    pub your_disc: u32,
    pub min_tx_us: u32,
    pub min_rx_us: u32,
    pub min_echo_rx_us: u32,
}

pub fn encode_bfd_control(pkt: &BfdControlPacket) -> [u8; 24] {
    let mut out = [0u8; 24];
    out[0] = ((pkt.version & 0x07) << 5) | (pkt.diag & 0x1F);
    out[1] = (pkt.state as u8) << 6;
    out[2] = pkt.detect_mult;
    out[3] = 24;
    out[4..8].copy_from_slice(&pkt.my_disc.to_be_bytes());
    out[8..12].copy_from_slice(&pkt.your_disc.to_be_bytes());
    out[12..16].copy_from_slice(&pkt.min_tx_us.to_be_bytes());
    out[16..20].copy_from_slice(&pkt.min_rx_us.to_be_bytes());
    out[20..24].copy_from_slice(&pkt.min_echo_rx_us.to_be_bytes());
    out
}

pub fn decode_bfd_control(buf: &[u8]) -> Option<BfdControlPacket> {
    if buf.len() < 24 {
        return None;
    }
    let version = (buf[0] >> 5) & 0x07;
    let diag = buf[0] & 0x1F;
    let state = BfdState::from_u8((buf[1] >> 6) & 0x03)?;
    let detect_mult = buf[2];
    let length = buf[3];
    if version != 1 || length < 24 || detect_mult == 0 {
        return None;
    }
    Some(BfdControlPacket {
        version,
        diag,
        state,
        detect_mult,
        my_disc: u32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]),
        your_disc: u32::from_be_bytes([buf[8], buf[9], buf[10], buf[11]]),
        min_tx_us: u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]),
        min_rx_us: u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]),
        min_echo_rx_us: u32::from_be_bytes([buf[20], buf[21], buf[22], buf[23]]),
    })
}

/// Pure-Rust RFC 5880 §6.2 BFD session state machine.
#[derive(Debug, Clone)]
pub struct BfdSessionFsm {
    pub state: BfdState,
    pub my_disc: u32,
    pub remote_disc: u32,
    pub local_min_tx_us: u32,
    pub local_min_rx_us: u32,
    pub detect_mult: u8,
    pub peer_min_tx_us: u32,
    pub peer_detect_mult: u8,
    pub last_rx: Option<Instant>,
}

impl BfdSessionFsm {
    pub fn new(my_disc: u32, min_tx_ms: u32, min_rx_ms: u32, multiplier: u8) -> Self {
        Self {
            state: BfdState::Down,
            my_disc,
            remote_disc: 0,
            local_min_tx_us: min_tx_ms.saturating_mul(1000),
            local_min_rx_us: min_rx_ms.saturating_mul(1000),
            detect_mult: multiplier.max(1),
            peer_min_tx_us: 1_000_000,
            peer_detect_mult: multiplier.max(1),
            last_rx: None,
        }
    }

    pub fn detect_time(&self) -> Duration {
        let interval_us = self.local_min_rx_us.max(self.peer_min_tx_us).max(50_000);
        Duration::from_micros(u64::from(interval_us) * u64::from(self.peer_detect_mult.max(1)))
    }

    pub fn on_rx(&mut self, pkt: &BfdControlPacket, now: Instant) -> Option<BfdState> {
        let prev = self.state;
        self.remote_disc = pkt.my_disc;
        self.peer_min_tx_us = pkt.min_tx_us;
        self.peer_detect_mult = pkt.detect_mult;
        self.last_rx = Some(now);

        match pkt.state {
            BfdState::AdminDown => self.state = BfdState::Down,
            BfdState::Down => match self.state {
                BfdState::Down => self.state = BfdState::Init,
                BfdState::Init | BfdState::Up => self.state = BfdState::Down,
                BfdState::AdminDown => {}
            },
            BfdState::Init => match self.state {
                BfdState::Down | BfdState::Init => self.state = BfdState::Up,
                BfdState::Up | BfdState::AdminDown => {}
            },
            BfdState::Up => {
                if matches!(self.state, BfdState::Init) {
                    self.state = BfdState::Up;
                }
            }
        }
        (self.state != prev).then_some(self.state)
    }

    pub fn on_tick(&mut self, now: Instant) -> Option<BfdState> {
        if matches!(self.state, BfdState::Init | BfdState::Up)
            && let Some(lrx) = self.last_rx
            && now.duration_since(lrx) > self.detect_time()
        {
            self.state = BfdState::Down;
            self.remote_disc = 0;
            return Some(BfdState::Down);
        }
        None
    }

    pub fn build_tx(&self) -> BfdControlPacket {
        BfdControlPacket {
            version: 1,
            diag: 0,
            state: self.state,
            detect_mult: self.detect_mult,
            my_disc: self.my_disc,
            your_disc: self.remote_disc,
            min_tx_us: self.local_min_tx_us,
            min_rx_us: self.local_min_rx_us,
            min_echo_rx_us: 0,
        }
    }
}

pub async fn run_bfd_daemon(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let peers: Vec<(IpAddr, bramble_config::schema::BfdPeerConfig)> = config
        .routing
        .bfd
        .peer
        .iter()
        .filter(|(_, p)| !p.disable)
        .filter_map(|(k, p)| k.parse::<IpAddr>().ok().map(|ip| (ip, p.clone())))
        .collect();
    if peers.is_empty() {
        return;
    }

    let Ok(sock) = tokio::net::UdpSocket::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        BFD_CONTROL_PORT,
    ))
    .await
    else {
        logger.log(
            SyslogLevel::Warning,
            "bfd",
            format!("failed to bind UDP/{BFD_CONTROL_PORT}"),
        );
        return;
    };
    let _ = sock.set_ttl(255); // RFC 5881 §5 GTSM TTL=255

    let mut sessions: HashMap<IpAddr, (BfdSessionFsm, Option<IpAddr>)> = HashMap::new();
    for (idx, (ip, cfg)) in peers.iter().enumerate() {
        let disc = 0x4246_0001u32 + idx as u32;
        let src = cfg.source_address.as_deref().and_then(|s| s.parse().ok());
        sessions.insert(
            *ip,
            (
                BfdSessionFsm::new(disc, cfg.min_tx_ms, cfg.min_rx_ms, cfg.multiplier),
                src,
            ),
        );
    }

    logger.log(
        SyslogLevel::Info,
        "bfd",
        format!("Started RFC 5880 BFD daemon on UDP/{BFD_CONTROL_PORT} ({} peer(s))", sessions.len()),
    );

    let mut buf = [0u8; 256];
    let mut next_tx = Instant::now();
    loop {
        let now = Instant::now();
        if now >= next_tx {
            let mut snap = Vec::with_capacity(sessions.len());
            for (&peer_ip, (fsm, src_opt)) in &mut sessions {
                let _ = src_opt;
                if let Some(new_st) = fsm.on_tick(now) {
                    logger.log(
                        SyslogLevel::Warning,
                        "bfd",
                        format!("BFD peer {peer_ip} transitioned to {}", new_st.as_str()),
                    );
                }
                let raw = encode_bfd_control(&fsm.build_tx());
                let _ = sock.send_to(&raw, SocketAddr::new(peer_ip, BFD_CONTROL_PORT)).await;
                snap.push(BfdPeerStatus {
                    peer: peer_ip.to_string(),
                    state: fsm.state.as_str().to_string(),
                    local_disc: fsm.my_disc,
                    remote_disc: fsm.remote_disc,
                    detect_ms: fsm.detect_time().as_millis() as u32,
                });
            }
            status.set_bfd(snap);
            next_tx = now + Duration::from_millis(100);
        }

        if let Ok(Ok((n, src))) =
            tokio::time::timeout(Duration::from_millis(50), sock.recv_from(&mut buf)).await
            && let Some(pkt) = decode_bfd_control(&buf[..n])
            && let Some((fsm, _)) = sessions.get_mut(&src.ip())
            && let Some(new_st) = fsm.on_rx(&pkt, Instant::now())
        {
            logger.log(
                SyslogLevel::Notice,
                "bfd",
                format!("BFD peer {} transitioned to {}", src.ip(), new_st.as_str()),
            );
        }
    }
}

// ============================================================================
// OSPFv2 (RFC 2328)
// ============================================================================

pub const OSPF_PROTO: i32 = 89;
pub const OSPF_ALL_SPF: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
pub const OSPF_ALL_DR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 6);
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_HELLO_INTERVAL: u64 = 10;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_DEAD_INTERVAL: u64 = 40;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_MAX_AGE: u16 = 3600;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const OSPF_INITIAL_SEQ: u32 = 0x8000_0001;
/// How often the daemon re-reads interface addresses and reconsiders which to run on.
///
/// An interface's address is not fixed at boot: a DHCP lease can arrive after the daemon has
/// started, and the routing daemons come up alongside the DHCP client rather than after it. One
/// evaluation at startup therefore loses a race it has no way to detect, and the interface stays
/// out until something restarts the daemon. Well under the dead interval so a late interface
/// joins before a peer would have given up on it.
const OSPF_IFACE_RESCAN_SECS: u64 = 15;

fn rfc1071_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        sum += u32::from(word);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 2328 Annex B / RFC 905 Fletcher-16 checksum over an LSA (excluding `ls_age` bytes `0..2`,
/// with checksum bytes `16..18` treated as zero). Returns the 2-byte checksum field `[c1, c2]`.
pub fn ospf_fletcher16(lsa: &[u8]) -> [u8; 2] {
    if lsa.len() < 20 {
        return [0, 0];
    }
    let mut c0: i32 = 0;
    let mut c1: i32 = 0;
    for (idx, &b) in lsa.iter().enumerate().skip(2) {
        let byte = if idx == 16 || idx == 17 { 0 } else { i32::from(b) };
        c0 = (c0 + byte) % 255;
        c1 = (c1 + c0) % 255;
    }
    // Checksum bytes sit at offset 16..17 (14..15 relative to the checksummed slice `[2..]`).
    let n = lsa.len() as i32;
    let x = ((n - 17) * c0 - c1).rem_euclid(255);
    let y = (255 - ((c0 + x) % 255)).rem_euclid(255);
    let b16 = if x == 0 { 255 } else { x } as u8;
    let b17 = if y == 0 { 255 } else { y } as u8;
    [b16, b17]
}

fn finalize_ospf_header(
    pkt_type: u8,
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    body: &[u8],
) -> Vec<u8> {
    let len = (24 + body.len()) as u16;
    let mut pkt = Vec::with_capacity(len as usize);
    pkt.push(2); // Version 2
    pkt.push(pkt_type);
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&router_id.octets());
    pkt.extend_from_slice(&area_id.octets());
    pkt.extend_from_slice(&[0u8; 2]); // checksum placeholder
    pkt.extend_from_slice(&0u16.to_be_bytes()); // AuType = 0
    pkt.extend_from_slice(&[0u8; 8]); // Auth
    pkt.extend_from_slice(body);
    let csum = rfc1071_checksum(&pkt);
    pkt[12..14].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Validate an OSPFv2 packet header (RFC 2328 §8.2): version 2, length, checksum, and area.
/// Returns `(pkt_type, router_id, area_id, body)` on success.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn validate_ospf_packet(pkt: &[u8], expected_area: Ipv4Addr) -> Option<(u8, Ipv4Addr, Ipv4Addr, &[u8])> {
    if pkt.len() < 24 || pkt[0] != 2 {
        return None;
    }
    let declared_len = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
    if declared_len < 24 || declared_len > pkt.len() {
        return None;
    }
    let slice = &pkt[..declared_len];
    let au_type = u16::from_be_bytes([slice[14], slice[15]]);
    if au_type == 0 && rfc1071_checksum(slice) != 0 {
        return None;
    }
    let rid = Ipv4Addr::new(slice[4], slice[5], slice[6], slice[7]);
    let aid = Ipv4Addr::new(slice[8], slice[9], slice[10], slice[11]);
    if aid != expected_area {
        return None;
    }
    Some((slice[1], rid, aid, &slice[24..]))
}

/// Encode an OSPFv2 Hello packet with DR and BDR (RFC 2328 Section A.3.2).
#[allow(clippy::too_many_arguments)]
pub fn encode_ospf_hello_full(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    dead_interval: u32,
    priority: u8,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
    neighbors: &[Ipv4Addr],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(20 + neighbors.len() * 4);
    body.extend_from_slice(&netmask.octets());
    body.extend_from_slice(&hello_interval.to_be_bytes());
    body.push(0x02); // Options: E-bit
    body.push(priority);
    body.extend_from_slice(&dead_interval.to_be_bytes());
    body.extend_from_slice(&dr.octets());
    body.extend_from_slice(&bdr.octets());
    for n in neighbors {
        body.extend_from_slice(&n.octets());
    }
    finalize_ospf_header(1, router_id, area_id, &body)
}

/// Encode an OSPFv2 Hello packet (RFC 2328 Section A.3.2).
pub fn encode_ospf_hello(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    dead_interval: u32,
    neighbors: &[Ipv4Addr],
) -> Vec<u8> {
    encode_ospf_hello_full(
        router_id,
        area_id,
        netmask,
        hello_interval,
        dead_interval,
        1,
        Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED,
        neighbors,
    )
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct OspfHelloParsed {
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    priority: u8,
    dead_interval: u32,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
    neighbors: Vec<Ipv4Addr>,
}

fn decode_ospf_hello_full(pkt: &[u8]) -> Option<OspfHelloParsed> {
    if pkt.len() < 44 || pkt[0] != 2 || pkt[1] != 1 {
        return None;
    }
    let router_id = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let area_id = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    let body = &pkt[24..];
    if body.len() < 20 {
        return None;
    }
    Some(OspfHelloParsed {
        router_id,
        area_id,
        netmask: Ipv4Addr::new(body[0], body[1], body[2], body[3]),
        hello_interval: u16::from_be_bytes([body[4], body[5]]),
        priority: body[7],
        dead_interval: u32::from_be_bytes([body[8], body[9], body[10], body[11]]),
        dr: Ipv4Addr::new(body[12], body[13], body[14], body[15]),
        bdr: Ipv4Addr::new(body[16], body[17], body[18], body[19]),
        neighbors: body[20..]
            .chunks_exact(4)
            .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
            .collect(),
    })
}

/// Decode an OSPFv2 header + Hello router_id & area_id.
pub fn decode_ospf_hello(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    let h = decode_ospf_hello_full(pkt)?;
    Some((h.router_id, h.area_id))
}

/// Parse the trailing list of active-neighbor Router IDs out of an OSPFv2 Hello (RFC 2328 A.3.2).
pub fn decode_ospf_hello_neighbors(pkt: &[u8]) -> Vec<Ipv4Addr> {
    decode_ospf_hello_full(pkt)
        .map(|h| h.neighbors)
        .unwrap_or_default()
}

/// RFC 2328 §A.4.1 20-byte LSA header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfLsaHeader {
    pub ls_age: u16,
    pub options: u8,
    pub ls_type: u8,
    pub ls_id: Ipv4Addr,
    pub adv_router: Ipv4Addr,
    pub ls_seq: u32,
    pub ls_checksum: [u8; 2],
    pub length: u16,
}

impl OspfLsaHeader {
    pub fn key(&self) -> (u8, Ipv4Addr, Ipv4Addr) {
        (self.ls_type, self.ls_id, self.adv_router)
    }

    pub fn encode(&self) -> [u8; 20] {
        let mut out = [0u8; 20];
        out[0..2].copy_from_slice(&self.ls_age.to_be_bytes());
        out[2] = self.options;
        out[3] = self.ls_type;
        out[4..8].copy_from_slice(&self.ls_id.octets());
        out[8..12].copy_from_slice(&self.adv_router.octets());
        out[12..16].copy_from_slice(&self.ls_seq.to_be_bytes());
        out[16..18].copy_from_slice(&self.ls_checksum);
        out[18..20].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 20 {
            return None;
        }
        Some(Self {
            ls_age: u16::from_be_bytes([raw[0], raw[1]]),
            options: raw[2],
            ls_type: raw[3],
            ls_id: Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]),
            adv_router: Ipv4Addr::new(raw[8], raw[9], raw[10], raw[11]),
            ls_seq: u32::from_be_bytes([raw[12], raw[13], raw[14], raw[15]]),
            ls_checksum: [raw[16], raw[17]],
            length: u16::from_be_bytes([raw[18], raw[19]]),
        })
    }
}

/// RFC 2328 §A.4.2 Router-LSA link entry (`link_type`: 1=P2P, 2=Transit(DR), 3=Stub).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfRouterLink {
    pub link_id: Ipv4Addr,
    pub link_data: Ipv4Addr,
    pub link_type: u8,
    pub metric: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OspfLsaBody {
    Router {
        flags: u8,
        links: Vec<OspfRouterLink>,
    },
    Network {
        netmask: Ipv4Addr,
        attached_routers: Vec<Ipv4Addr>,
    },
    AsExternal {
        netmask: Ipv4Addr,
        e_bit: bool,
        metric: u32,
        forwarding_addr: Ipv4Addr,
        external_tag: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfLsa {
    pub header: OspfLsaHeader,
    pub body: OspfLsaBody,
}

impl OspfLsa {
    pub fn build(
        ls_id: Ipv4Addr,
        adv_router: Ipv4Addr,
        ls_seq: u32,
        body: OspfLsaBody,
    ) -> Self {
        let ls_type = match &body {
            OspfLsaBody::Router { .. } => 1,
            OspfLsaBody::Network { .. } => 2,
            OspfLsaBody::AsExternal { .. } => 5,
        };
        let mut lsa = Self {
            header: OspfLsaHeader {
                ls_age: 0,
                options: 0x02,
                ls_type,
                ls_id,
                adv_router,
                ls_seq,
                ls_checksum: [0, 0],
                length: 0,
            },
            body,
        };
        let raw = lsa.encode();
        lsa.header.length = raw.len() as u16;
        lsa.header.ls_checksum = [raw[16], raw[17]];
        lsa
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut body_bytes = Vec::new();
        match &self.body {
            OspfLsaBody::Router { flags, links } => {
                body_bytes.push(*flags);
                body_bytes.push(0);
                body_bytes.extend_from_slice(&(links.len() as u16).to_be_bytes());
                for l in links {
                    body_bytes.extend_from_slice(&l.link_id.octets());
                    body_bytes.extend_from_slice(&l.link_data.octets());
                    body_bytes.push(l.link_type);
                    body_bytes.push(0); // # TOS
                    body_bytes.extend_from_slice(&l.metric.to_be_bytes());
                }
            }
            OspfLsaBody::Network {
                netmask,
                attached_routers,
            } => {
                body_bytes.extend_from_slice(&netmask.octets());
                for r in attached_routers {
                    body_bytes.extend_from_slice(&r.octets());
                }
            }
            OspfLsaBody::AsExternal {
                netmask,
                e_bit,
                metric,
                forwarding_addr,
                external_tag,
            } => {
                body_bytes.extend_from_slice(&netmask.octets());
                let m = (*metric & 0x00ff_ffff) | if *e_bit { 0x8000_0000 } else { 0 };
                body_bytes.extend_from_slice(&m.to_be_bytes());
                body_bytes.extend_from_slice(&forwarding_addr.octets());
                body_bytes.extend_from_slice(&external_tag.to_be_bytes());
            }
        }
        let mut hdr = self.header.clone();
        hdr.length = (20 + body_bytes.len()) as u16;
        hdr.ls_checksum = [0, 0];
        let mut raw = Vec::with_capacity(hdr.length as usize);
        raw.extend_from_slice(&hdr.encode());
        raw.extend_from_slice(&body_bytes);
        let csum = ospf_fletcher16(&raw);
        raw[16..18].copy_from_slice(&csum);
        raw
    }

    pub fn decode(raw: &[u8]) -> Option<(Self, usize)> {
        let hdr = OspfLsaHeader::decode(raw)?;
        let len = usize::from(hdr.length);
        if len < 20 || len > raw.len() {
            return None;
        }
        let body_raw = &raw[20..len];
        let body = match hdr.ls_type {
            1 if body_raw.len() >= 4 => {
                let flags = body_raw[0];
                let count = usize::from(u16::from_be_bytes([body_raw[2], body_raw[3]]));
                let mut links = Vec::new();
                let mut cur = &body_raw[4..];
                for _ in 0..count {
                    if cur.len() < 12 {
                        break;
                    }
                    let link_id = Ipv4Addr::new(cur[0], cur[1], cur[2], cur[3]);
                    let link_data = Ipv4Addr::new(cur[4], cur[5], cur[6], cur[7]);
                    let link_type = cur[8];
                    let tos_cnt = usize::from(cur[9]);
                    let metric = u16::from_be_bytes([cur[10], cur[11]]);
                    links.push(OspfRouterLink {
                        link_id,
                        link_data,
                        link_type,
                        metric,
                    });
                    let skip = 12 + tos_cnt * 4;
                    if skip > cur.len() {
                        break;
                    }
                    cur = &cur[skip..];
                }
                OspfLsaBody::Router { flags, links }
            }
            2 if body_raw.len() >= 4 => {
                let netmask = Ipv4Addr::new(body_raw[0], body_raw[1], body_raw[2], body_raw[3]);
                let attached_routers = body_raw[4..]
                    .chunks_exact(4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                    .collect();
                OspfLsaBody::Network {
                    netmask,
                    attached_routers,
                }
            }
            5 if body_raw.len() >= 16 => {
                let netmask = Ipv4Addr::new(body_raw[0], body_raw[1], body_raw[2], body_raw[3]);
                let m = u32::from_be_bytes([body_raw[4], body_raw[5], body_raw[6], body_raw[7]]);
                let e_bit = (m & 0x8000_0000) != 0;
                let metric = m & 0x00ff_ffff;
                let forwarding_addr =
                    Ipv4Addr::new(body_raw[8], body_raw[9], body_raw[10], body_raw[11]);
                let external_tag =
                    u32::from_be_bytes([body_raw[12], body_raw[13], body_raw[14], body_raw[15]]);
                OspfLsaBody::AsExternal {
                    netmask,
                    e_bit,
                    metric,
                    forwarding_addr,
                    external_tag,
                }
            }
            _ => return None,
        };
        Some((Self { header: hdr, body }, len))
    }
}

/// Encode an OSPFv2 Database Description packet (Type 2, RFC 2328 §A.3.3).
pub fn encode_ospf_dd(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    mtu: u16,
    flags: u8,
    seq: u32,
    headers: &[OspfLsaHeader],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(8 + headers.len() * 20);
    body.extend_from_slice(&mtu.to_be_bytes());
    body.push(0x02); // Options: E-bit
    body.push(flags); // I=0x04 | M=0x02 | MS=0x01
    body.extend_from_slice(&seq.to_be_bytes());
    for h in headers {
        body.extend_from_slice(&h.encode());
    }
    finalize_ospf_header(2, router_id, area_id, &body)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfDdParsed {
    flags: u8,
    seq: u32,
    headers: Vec<OspfLsaHeader>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn decode_ospf_dd_body(body: &[u8]) -> Option<OspfDdParsed> {
    if body.len() < 8 {
        return None;
    }
    let flags = body[3];
    let seq = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
    let headers = body[8..]
        .chunks_exact(20)
        .filter_map(OspfLsaHeader::decode)
        .collect();
    Some(OspfDdParsed {
        flags,
        seq,
        headers,
    })
}

/// Encode an OSPFv2 Link State Request packet (Type 3, RFC 2328 §A.3.4).
pub fn encode_ospf_lsr(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    requests: &[(u8, Ipv4Addr, Ipv4Addr)],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(requests.len() * 12);
    for &(ls_type, ls_id, adv_router) in requests {
        body.extend_from_slice(&u32::from(ls_type).to_be_bytes());
        body.extend_from_slice(&ls_id.octets());
        body.extend_from_slice(&adv_router.octets());
    }
    finalize_ospf_header(3, router_id, area_id, &body)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn decode_ospf_lsr_body(body: &[u8]) -> Vec<(u8, Ipv4Addr, Ipv4Addr)> {
    body.chunks_exact(12)
        .map(|c| {
            let ls_type = u32::from_be_bytes([c[0], c[1], c[2], c[3]]) as u8;
            let ls_id = Ipv4Addr::new(c[4], c[5], c[6], c[7]);
            let adv = Ipv4Addr::new(c[8], c[9], c[10], c[11]);
            (ls_type, ls_id, adv)
        })
        .collect()
}

/// Encode an OSPFv2 Link State Update packet (Type 4, RFC 2328 §A.3.5).
pub fn encode_ospf_lsu_lsas(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    lsas: &[OspfLsa],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&(lsas.len() as u32).to_be_bytes());
    for lsa in lsas {
        body.extend_from_slice(&lsa.encode());
    }
    finalize_ospf_header(4, router_id, area_id, &body)
}

/// Decode an RFC 2328 Type 4 Link State Update packet.
pub fn decode_ospf_lsu_lsas(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, Vec<OspfLsa>)> {
    if pkt.len() < 28 || pkt[0] != 2 || pkt[1] != 4 {
        return None;
    }
    let rid = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let aid = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    let count = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]) as usize;
    let mut cur = &pkt[28..];
    let mut lsas = Vec::with_capacity(count.min(256));
    for _ in 0..count {
        let Some((lsa, used)) = OspfLsa::decode(cur) else {
            break;
        };
        lsas.push(lsa);
        cur = &cur[used..];
    }
    Some((rid, aid, lsas))
}

/// Encode an OSPFv2 Link State Acknowledgment packet (Type 5, RFC 2328 §A.3.6).
pub fn encode_ospf_lsack(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    headers: &[OspfLsaHeader],
) -> Vec<u8> {
    let mut body = Vec::with_capacity(headers.len() * 20);
    for h in headers {
        body.extend_from_slice(&h.encode());
    }
    finalize_ospf_header(5, router_id, area_id, &body)
}

/// RFC 2328 §9.4 DR / BDR election on a broadcast segment (full two-pass algorithm).
/// `candidates` holds `(iface_ip, router_id, priority, claimed_dr, claimed_bdr)` with self at
/// index 0. Returns `(dr_ip, bdr_ip)`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn elect_dr_bdr(candidates: &[(Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)]) -> (Ipv4Addr, Ipv4Addr) {
    let mut table: Vec<(Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)> = candidates
        .iter()
        .copied()
        .filter(|c| c.2 > 0)
        .collect();
    if table.is_empty() {
        return (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED);
    }

    let self_id = candidates.first().map(|c| c.0).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_self_dr = candidates.first().map(|c| c.3).unwrap_or(Ipv4Addr::UNSPECIFIED);
    let orig_self_bdr = candidates.first().map(|c| c.4).unwrap_or(Ipv4Addr::UNSPECIFIED);

    let run_pass = |rows: &[(Ipv4Addr, Ipv4Addr, u8, Ipv4Addr, Ipv4Addr)]| -> (Ipv4Addr, Ipv4Addr) {
        // Step 2: Elect BDR among eligible routers NOT declaring themselves DR.
        // Prefer those declaring themselves BDR; break ties by highest (priority, router_id).
        let non_dr: Vec<_> = rows.iter().copied().filter(|c| c.3 != c.0).collect();
        let bdr = non_dr
            .iter()
            .copied()
            .filter(|c| c.4 == c.0)
            .max_by_key(|c| (c.2, c.1))
            .or_else(|| non_dr.iter().copied().max_by_key(|c| (c.2, c.1)))
            .map_or(Ipv4Addr::UNSPECIFIED, |c| c.0);

        // Step 3: Elect DR among eligible routers declaring themselves DR; otherwise promote BDR.
        let dr = rows
            .iter()
            .copied()
            .filter(|c| c.3 == c.0)
            .max_by_key(|c| (c.2, c.1))
            .map_or(bdr, |c| c.0);

        (dr, bdr)
    };

    let (dr1, bdr1) = run_pass(&table);

    // Step 4: If DR was promoted from BDR (so dr1 == bdr1) OR self newly became / ceased to be
    // DR or BDR, update the table with the pass-1 outcome and repeat steps 2 & 3 so BDR is
    // re-elected excluding the newly elected DR.
    let promoted = !dr1.is_unspecified() && dr1 == bdr1;
    let self_role_changed = (orig_self_dr == self_id) != (dr1 == self_id)
        || (orig_self_bdr == self_id) != (bdr1 == self_id);

    if promoted || self_role_changed {
        for row in &mut table {
            if row.0 == dr1 {
                row.3 = dr1;
                if row.4 == dr1 {
                    row.4 = Ipv4Addr::UNSPECIFIED;
                }
            } else if row.0 == self_id {
                row.3 = dr1;
                row.4 = bdr1;
            }
        }
        run_pass(&table)
    } else {
        (dr1, bdr1)
    }
}

/// RFC 2328 §10.4 adjacency eligibility on a multi-access broadcast segment:
/// an adjacency (`ExStart` -> `Full`) is formed iff either router is DR or BDR.
/// Two `DROther` routers remain in `2-Way`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn should_form_ospf_adjacency(
    self_id: Ipv4Addr,
    nbr_id: Ipv4Addr,
    dr: Ipv4Addr,
    bdr: Ipv4Addr,
) -> bool {
    !dr.is_unspecified() && (self_id == dr || self_id == bdr || nbr_id == dr || nbr_id == bdr)
}

/// RFC 2328 §13.1 LSA recency comparison: returns `true` if `candidate` is strictly newer than
/// `existing`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn lsa_is_newer(candidate: &OspfLsaHeader, existing: &OspfLsaHeader) -> bool {
    let c_seq = candidate.ls_seq as i32;
    let e_seq = existing.ls_seq as i32;
    if c_seq != e_seq {
        return c_seq > e_seq;
    }
    if candidate.ls_checksum != existing.ls_checksum {
        return candidate.ls_checksum > existing.ls_checksum;
    }
    if candidate.ls_age == OSPF_MAX_AGE && existing.ls_age != OSPF_MAX_AGE {
        return true;
    }
    false
}

/// Area Link State Database + RFC 2328 §16.1 Dijkstra SPF calculator.
#[derive(Debug, Default)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfLsdb {
    lsas: HashMap<(u8, Ipv4Addr, Ipv4Addr), OspfLsa>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
impl OspfLsdb {
    fn install(&mut self, lsa: OspfLsa) -> bool {
        let key = lsa.header.key();
        if let Some(existing) = self.lsas.get(&key)
            && !lsa_is_newer(&lsa.header, &existing.header)
        {
            return false;
        }
        self.lsas.insert(key, lsa);
        true
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    fn headers(&self) -> Vec<OspfLsaHeader> {
        self.lsas.values().map(|l| l.header.clone()).collect()
    }

    /// Run Dijkstra SPF (RFC 2328 §16.1) rooted at `self_rid`.
    /// `direct_nbrs` maps neighbor `router_id -> neighbor_iface_ip` for directly attached
    /// segments, and `local_subnets` lists `(net, len)` directly connected to this router so we
    /// never install an OSPF route over a local connected subnet.
    /// Returns `(network, prefix_len, next_hop_ip)` for all reachable remote prefixes.
    fn compute_spf(
        &self,
        self_rid: Ipv4Addr,
        direct_nbrs: &HashMap<Ipv4Addr, Ipv4Addr>,
        local_subnets: &[(Ipv4Addr, u8)],
    ) -> Vec<(Ipv4Addr, u8, Ipv4Addr)> {
        use std::cmp::Reverse;
        use std::collections::BinaryHeap;

        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        enum Vertex {
            Router(Ipv4Addr),
            Network(Ipv4Addr), // DR IP
        }

        let mut dist: HashMap<Vertex, u32> = HashMap::new();
        let mut first_hop: HashMap<Vertex, Ipv4Addr> = HashMap::new();
        let mut pq: BinaryHeap<(Reverse<u32>, Vertex)> = BinaryHeap::new();

        let root = Vertex::Router(self_rid);
        dist.insert(root, 0);
        pq.push((Reverse(0), root));

        while let Some((Reverse(cost), v)) = pq.pop() {
            if cost > dist.get(&v).copied().unwrap_or(u32::MAX) {
                continue;
            }
            match v {
                Vertex::Router(rid) => {
                    let Some(lsa) = self.lsas.get(&(1, rid, rid)) else {
                        continue;
                    };
                    let OspfLsaBody::Router { links, .. } = &lsa.body else {
                        continue;
                    };
                    for link in links {
                        let next_v = match link.link_type {
                            1 => Vertex::Router(link.link_id),
                            2 => Vertex::Network(link.link_id),
                            _ => continue,
                        };
                        let next_cost = cost.saturating_add(u32::from(link.metric));
                        if next_cost < dist.get(&next_v).copied().unwrap_or(u32::MAX) {
                            let hop = if v == root {
                                match next_v {
                                    Vertex::Router(nbr_rid) => direct_nbrs.get(&nbr_rid).copied(),
                                    Vertex::Network(_) => None,
                                }
                            } else {
                                first_hop.get(&v).copied()
                            };
                            dist.insert(next_v, next_cost);
                            if let Some(h) = hop {
                                first_hop.insert(next_v, h);
                            }
                            pq.push((Reverse(next_cost), next_v));
                        }
                    }
                }
                Vertex::Network(dr_ip) => {
                    // Find Network-LSA with ls_id == dr_ip.
                    let net_lsa = self
                        .lsas
                        .values()
                        .find(|l| l.header.ls_type == 2 && l.header.ls_id == dr_ip);
                    let Some(net_lsa) = net_lsa else {
                        continue;
                    };
                    let OspfLsaBody::Network {
                        attached_routers, ..
                    } = &net_lsa.body
                    else {
                        continue;
                    };
                    for &nbr_rid in attached_routers {
                        if nbr_rid == self_rid {
                            continue;
                        }
                        let next_v = Vertex::Router(nbr_rid);
                        if cost < dist.get(&next_v).copied().unwrap_or(u32::MAX) {
                            let hop = first_hop
                                .get(&v)
                                .copied()
                                .or_else(|| direct_nbrs.get(&nbr_rid).copied());
                            if let Some(h) = hop {
                                dist.insert(next_v, cost);
                                first_hop.insert(next_v, h);
                                pq.push((Reverse(cost), next_v));
                            }
                        }
                    }
                }
            }
        }

        // Extract reachable stub networks from every Router-LSA in the SPF tree, plus any
        // Type 5 AS-External LSAs (e.g. default-information originate).
        let mut best_routes: HashMap<(Ipv4Addr, u8), (u32, Ipv4Addr)> = HashMap::new();
        for (&v, &v_cost) in &dist {
            let Vertex::Router(rid) = v else {
                continue;
            };
            if rid == self_rid {
                continue;
            }
            let Some(hop) = first_hop.get(&v).copied() else {
                continue;
            };
            let Some(lsa) = self.lsas.get(&(1, rid, rid)) else {
                continue;
            };
            let OspfLsaBody::Router { links, .. } = &lsa.body else {
                continue;
            };
            for link in links {
                if link.link_type == 3 {
                    let pfx_len = mask_to_prefix_len(link.link_data);
                    let net = v4_network(link.link_id, pfx_len);
                    if local_subnets.contains(&(net, pfx_len)) {
                        continue;
                    }
                    let total = v_cost.saturating_add(u32::from(link.metric));
                    best_routes
                        .entry((net, pfx_len))
                        .and_modify(|cur| {
                            if total < cur.0 {
                                *cur = (total, hop);
                            }
                        })
                        .or_insert((total, hop));
                }
            }
        }

        for lsa in self.lsas.values() {
            if lsa.header.ls_type != 5 || lsa.header.adv_router == self_rid {
                continue;
            }
            let OspfLsaBody::AsExternal {
                netmask, metric, ..
            } = &lsa.body
            else {
                continue;
            };
            let Some(&asbr_cost) = dist.get(&Vertex::Router(lsa.header.adv_router)) else {
                continue;
            };
            let Some(hop) = first_hop.get(&Vertex::Router(lsa.header.adv_router)).copied() else {
                continue;
            };
            let pfx_len = mask_to_prefix_len(*netmask);
            let net = v4_network(lsa.header.ls_id, pfx_len);
            if local_subnets.contains(&(net, pfx_len)) {
                continue;
            }
            let total = asbr_cost.saturating_add(*metric);
            best_routes
                .entry((net, pfx_len))
                .and_modify(|cur| {
                    if total < cur.0 {
                        *cur = (total, hop);
                    }
                })
                .or_insert((total, hop));
        }

        let mut out: Vec<_> = best_routes
            .into_iter()
            .map(|((net, len), (_, hop))| (net, len, hop))
            .collect();
        out.sort();
        out
    }
}

fn v4_network(ip: Ipv4Addr, prefix_len: u8) -> Ipv4Addr {
    let mask = if prefix_len == 0 {
        0
    } else {
        u32::MAX << (32 - prefix_len.min(32))
    };
    Ipv4Addr::from(u32::from(ip) & mask)
}

fn v4_in_cidr(ip: Ipv4Addr, net: Ipv4Addr, prefix_len: u8) -> bool {
    v4_network(ip, prefix_len) == net
}

/// A local interface enabled for OSPF by an `area <id> network <cidr>` statement matching one of
/// its configured addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
struct OspfIface {
    ifname: String,
    local_ip: Ipv4Addr,
    prefix_len: u8,
    area_id: Ipv4Addr,
}

/// Every enabled interface that can carry an IPv4 address, with its configured addresses.
///
/// Covers ethernet and bonding interfaces, their `vif` VLAN sub-interfaces (named
/// `<parent>.<vid>`, matching what the dataplane creates), and bridges. WireGuard is left out on
/// purpose: a WireGuard link carries no multicast, so an OSPF socket there could never hear a
/// hello, and enabling one would only produce a neighbour that never comes up.
fn addressable_interfaces(config: &Config) -> Vec<(String, &Vec<String>)> {
    let mut out: Vec<(String, &Vec<String>)> = Vec::new();

    for (ifname, eth) in &config.interfaces.ethernet {
        if eth.disable {
            continue;
        }
        out.push((ifname.clone(), &eth.address));
        for (vid, vlan) in &eth.vif {
            if !vlan.disable {
                out.push((format!("{ifname}.{vid}"), &vlan.address));
            }
        }
    }
    for (ifname, bond) in &config.interfaces.bonding {
        if bond.disable {
            continue;
        }
        out.push((ifname.clone(), &bond.address));
        for (vid, vlan) in &bond.vif {
            if !vlan.disable {
                out.push((format!("{ifname}.{vid}"), &vlan.address));
            }
        }
    }
    for (ifname, br) in &config.interfaces.bridge {
        if !br.disable {
            out.push((ifname.clone(), &br.address));
        }
    }

    out
}

/// Parse the `a.b.c.d/len` entries of an address list, skipping anything that is not one.
///
/// `dhcp` lives in the same list as static addresses, so this is also what filters it out; the
/// address a DHCP interface actually holds comes from the running kernel instead.
fn parse_v4_addrs<'a>(addrs: impl IntoIterator<Item = &'a String>) -> Vec<(Ipv4Addr, u8)> {
    addrs
        .into_iter()
        .filter_map(|a| {
            let (ip_s, pfx_s) = a.split_once('/')?;
            Some((ip_s.parse::<Ipv4Addr>().ok()?, pfx_s.parse::<u8>().ok()?))
        })
        .collect()
}

/// Decide which interfaces OSPF runs on.
///
/// `runtime` maps interface name to the addresses the kernel currently holds, as
/// `query_interfaces` reports them; it is empty when that lookup is unavailable (non-Linux, or a
/// failed query), in which case this falls back to the configured addresses alone.
///
/// Both sources are consulted because neither is sufficient on its own. The configuration is the
/// only place a not-yet-created interface appears, but an interface configured `address dhcp`
/// has no address there at all — its lease is held by the kernel and never written back to the
/// config, so matching on configuration alone made a DHCP interface permanently invisible to
/// OSPF no matter which `network` statement was written.
fn ospf_enabled_interfaces(
    config: &Config,
    runtime: &HashMap<String, Vec<String>>,
) -> Vec<OspfIface> {
    let mut out: Vec<OspfIface> = Vec::new();
    let ifaces = addressable_interfaces(config);

    for (aid_s, area_cfg) in &config.routing.ospf.area {
        let area_id = aid_s.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
        for net_s in &area_cfg.network {
            let Some((net_ip, net_len)) = parse_v4_cidr(net_s) else {
                continue;
            };
            for (ifname, cfg_addrs) in &ifaces {
                let mut candidates = parse_v4_addrs(*cfg_addrs);
                if let Some(live) = runtime.get(ifname) {
                    candidates.extend(parse_v4_addrs(live));
                }
                for (ip, pfx) in candidates {
                    if !v4_in_cidr(ip, net_ip, net_len) {
                        continue;
                    }
                    // Two `network` statements can cover the same address, and a static address
                    // also shows up in the kernel's list. Either would otherwise open a second
                    // socket on the interface and double every hello.
                    if out
                        .iter()
                        .any(|o| &o.ifname == ifname && o.local_ip == ip && o.area_id == area_id)
                    {
                        continue;
                    }
                    out.push(OspfIface {
                        ifname: ifname.clone(),
                        local_ip: ip,
                        prefix_len: pfx,
                        area_id,
                    });
                }
            }
        }
    }
    out
}

/// Interface name -> live kernel addresses, for [`ospf_enabled_interfaces`].
///
/// An empty map means "ask the configuration instead", which is what happens off Linux and when
/// the query fails; OSPF then behaves as it did before runtime addresses were consulted.
#[cfg(target_os = "linux")]
async fn runtime_interface_addrs(logger: &LogRingBuffer) -> HashMap<String, Vec<String>> {
    match bramble_dataplane::linux::interfaces::query_interfaces_async().await {
        Ok(ifaces) => ifaces
            .into_iter()
            .map(|i| (i.name, i.addresses))
            .collect::<HashMap<_, _>>(),
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "ospf",
                format!(
                    "could not read live interface addresses ({e}); falling back to configured \
                     addresses only, so a `dhcp` interface will not be enabled"
                ),
            );
            HashMap::new()
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn runtime_interface_addrs(_logger: &LogRingBuffer) -> HashMap<String, Vec<String>> {
    HashMap::new()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum OspfNbrState {
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

impl OspfNbrState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Init => "Init",
            Self::TwoWay => "2-Way",
            Self::ExStart => "ExStart",
            Self::Exchange => "Exchange",
            Self::Loading => "Loading",
            Self::Full => "Full",
        }
    }
}

#[derive(Debug, Clone)]
struct OspfNeighborEntry {
    router_id: Ipv4Addr,
    area: Ipv4Addr,
    state: OspfNbrState,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    last_seen: Instant,
}

#[derive(Debug, Clone)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfNbrRfcState {
    priority: u8,
    claimed_dr: Ipv4Addr,
    claimed_bdr: Ipv4Addr,
    dd_seq: u32,
    is_master: bool,
}

impl Default for OspfNbrRfcState {
    fn default() -> Self {
        Self {
            priority: 1,
            claimed_dr: Ipv4Addr::UNSPECIFIED,
            claimed_bdr: Ipv4Addr::UNSPECIFIED,
            dd_seq: 0,
            is_master: false,
        }
    }
}

type OspfNeighborMap = Arc<Mutex<HashMap<(String, Ipv4Addr), OspfNeighborEntry>>>;
type OspfLearnedRoutes = Arc<Mutex<HashMap<(String, Ipv4Addr), Vec<(Ipv4Addr, u8)>>>>;

#[derive(Debug, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct OspfDdStepOutcome {
    need_lsr: Vec<(u8, Ipv4Addr, Ipv4Addr)>,
    send_dd_ack: Option<(u8, u32, Vec<OspfLsaHeader>)>,
    reached_full: bool,
}

/// Advance the OSPFv2 Database Description state machine for one received DD packet (RFC 2328 §10.6).
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn step_ospf_dd(
    router_id: Ipv4Addr,
    nbr_rid: Ipv4Addr,
    dd: &OspfDdParsed,
    db: &OspfLsdb,
    rfc_st: &mut OspfNbrRfcState,
    state: &mut OspfNbrState,
) -> OspfDdStepOutcome {
    let mut need_lsr: Vec<(u8, Ipv4Addr, Ipv4Addr)> = Vec::new();
    let mut send_dd_ack: Option<(u8, u32, Vec<OspfLsaHeader>)> = None;
    let mut reached_full = false;

    if (dd.flags & 0x04) != 0 && (dd.flags & 0x01) != 0 {
        // ExStart negotiation (I=1, MS=1).
        if nbr_rid > router_id {
            rfc_st.is_master = false;
            rfc_st.dd_seq = dd.seq;
            *state = OspfNbrState::Exchange;
            send_dd_ack = Some((0x00, dd.seq, db.headers()));
        } else {
            rfc_st.is_master = true;
            send_dd_ack = Some((0x07, rfc_st.dd_seq, Vec::new()));
        }
    } else {
        for h in &dd.headers {
            let need = db
                .lsas
                .get(&h.key())
                .is_none_or(|cur| lsa_is_newer(h, &cur.header));
            if need {
                need_lsr.push(h.key());
            }
        }
        let was_full = *state == OspfNbrState::Full;
        if (dd.flags & 0x02) == 0 && need_lsr.is_empty() {
            *state = OspfNbrState::Full;
            reached_full = !was_full;
        } else if !need_lsr.is_empty() {
            *state = OspfNbrState::Loading;
        } else {
            *state = OspfNbrState::Exchange;
        }

        if !rfc_st.is_master {
            // Per RFC 2328 §10.6, a Slave must acknowledge every Master DD packet
            // (including the final packet with M=0) by echoing dd.seq with I=0, M=0, MS=0.
            rfc_st.dd_seq = dd.seq;
            send_dd_ack = Some((0x00, dd.seq, Vec::new()));
        } else if (dd.flags & 0x02) != 0 {
            rfc_st.dd_seq = rfc_st.dd_seq.wrapping_add(1);
            send_dd_ack = Some((0x01, rfc_st.dd_seq, Vec::new()));
        }
    }

    OspfDdStepOutcome {
        need_lsr,
        send_dd_ack,
        reached_full,
    }
}

/// Forget every neighbour on `ifname` and withdraw the routes they taught us.
///
/// Called when an interface stops being OSPF-enabled — its address was removed, or a DHCP lease
/// expired into a different subnet. Without this the neighbours would sit in `show ospf` with a
/// dead timer nobody is running, and their routes would stay in the kernel forever: the
/// dead-interval aging that normally withdraws them lives in the per-interface task, which is
/// precisely what has just been stopped.
async fn drop_interface_state(
    ifname: &str,
    neighbors: &OspfNeighborMap,
    learned: &OspfLearnedRoutes,
    status: &DynamicRoutingStatus,
    logger: &LogRingBuffer,
) {
    let gone: Vec<Ipv4Addr> = {
        let mut guard = neighbors.lock().expect("ospf neighbor lock");
        let mut gone = Vec::new();
        guard.retain(|(n, nbr_ip), _| {
            if n == ifname {
                gone.push(*nbr_ip);
                false
            } else {
                true
            }
        });
        gone
    };

    for nbr_ip in &gone {
        let routes = learned
            .lock()
            .expect("ospf learned-routes lock")
            .remove(&(ifname.to_owned(), *nbr_ip));
        for (net, len) in routes.unwrap_or_default() {
            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                &format!("{net}/{len}"),
                IpAddr::V4(*nbr_ip),
                bramble_dataplane::RTPROT_OSPF,
            )
            .await;
        }
        logger.log(
            SyslogLevel::Warning,
            "ospf",
            format!("neighbor {nbr_ip} on `{ifname}` Down (interface left OSPF)"),
        );
    }

    if !gone.is_empty() {
        rebuild_ospf_status(neighbors, status);
    }
}

fn rebuild_ospf_status(neighbors: &OspfNeighborMap, status: &DynamicRoutingStatus) {
    let guard = neighbors.lock().expect("ospf neighbor lock");
    let snap: Vec<OspfNeighborStatus> = guard
        .iter()
        .map(|((_ifname, nbr_ip), entry)| OspfNeighborStatus {
            router_id: entry.router_id.to_string(),
            neighbor_ip: nbr_ip.to_string(),
            area: entry.area.to_string(),
            state: entry.state.as_str().to_string(),
        })
        .collect();
    drop(guard);
    status.set_ospf(snap);
}

/// Run the background OSPFv2 Hello daemon: real Hello exchange (RFC 2328 Section 10) over a raw
/// `IPPROTO_OSPF` socket joined to `224.0.0.5` on every interface an `area network` statement
/// matches, plus the simplified stub-network flood described on [`encode_ospf_lsu`].
pub async fn run_ospf_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let ospf = &config.routing.ospf;
    if ospf.area.is_empty() && ospf.router_id.is_none() {
        return;
    }
    let router_id = ospf
        .router_id
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(10, 0, 0, 1));
    let passive = ospf.passive_interface.clone();

    let neighbors: OspfNeighborMap = Arc::new(Mutex::new(HashMap::new()));
    let learned: OspfLearnedRoutes = Arc::new(Mutex::new(HashMap::new()));
    let lsdb: Arc<Mutex<OspfLsdb>> = Arc::new(Mutex::new(OspfLsdb::default()));
    let installed_spf: Arc<tokio::sync::Mutex<HashMap<(Ipv4Addr, u8), Ipv4Addr>>> =
        Arc::new(tokio::sync::Mutex::new(HashMap::new()));
    let default_orig = ospf.default_information_originate;

    let mut running: Vec<OspfIface> = Vec::new();
    let mut handles: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let mut warned_empty = false;
    let mut first_pass = true;

    loop {
        let runtime = runtime_interface_addrs(&logger).await;
        let enabled = ospf_enabled_interfaces(&config, &runtime);

        // `first_pass` forces one trip through here even when nothing is enabled, so a
        // configuration that matches no interface still says so once; after that only a real
        // change does anything.
        if first_pass || enabled != running {
            // Respawn the whole set rather than diffing it. `flood_networks` is derived from
            // every enabled interface, so an interface appearing changes what the others should
            // advertise; patching the set in place would leave the existing tasks flooding a
            // stale list. The set changes rarely — a lease arriving, an address removed — and an
            // adjacency re-forms within a hello interval, so the churn is cheap and the result
            // is always self-consistent.
            for h in handles.drain(..) {
                h.abort();
            }
            for old in &running {
                if !enabled.iter().any(|n| n.ifname == old.ifname) {
                    drop_interface_state(&old.ifname, &neighbors, &learned, &status, &logger).await;
                }
            }

            if enabled.is_empty() {
                // Only once per transition: this loop runs every few seconds and the condition
                // is usually a standing misconfiguration, not news.
                if !warned_empty {
                    logger.log(
                        SyslogLevel::Warning,
                        "ospf",
                        "OSPF configured but no local interface address matches any area network \
                         statement"
                            .to_string(),
                    );
                    warned_empty = true;
                }
            } else {
                warned_empty = false;
                // Name the interfaces, not just the count. Which interface OSPF chose is the
                // first thing worth knowing when no neighbour appears, and a count of 1 on a
                // two-NIC box says nothing about whether it picked the one that reaches a peer.
                let desc = enabled
                    .iter()
                    .map(|i| format!("{}({}/{})", i.ifname, i.local_ip, i.prefix_len))
                    .collect::<Vec<_>>()
                    .join(", ");
                logger.log(
                    SyslogLevel::Info,
                    "ospf",
                    if first_pass {
                        format!("OSPFv2 daemon started (router-id {router_id}) on {desc}")
                    } else {
                        format!("OSPFv2 interfaces changed (router-id {router_id}), now on {desc}")
                    },
                );

                let local_networks: Vec<(Ipv4Addr, u8)> = enabled
                    .iter()
                    .map(|i| (v4_network(i.local_ip, i.prefix_len), i.prefix_len))
                    .collect();

                for iface in enabled.iter().cloned() {
                    let is_passive = passive.iter().any(|p| p == &iface.ifname);
                    let iface_net = v4_network(iface.local_ip, iface.prefix_len);
                    let flood_networks: Vec<(Ipv4Addr, u8)> = local_networks
                        .iter()
                        .copied()
                        .filter(|&(n, l)| !(n == iface_net && l == iface.prefix_len))
                        .collect();
                    let nb = neighbors.clone();
                    let lr = learned.clone();
                    let st = status.clone();
                    let log = logger.clone();
                    let db = lsdb.clone();
                    let spf_fib = installed_spf.clone();
                    let local_nets_c = local_networks.clone();
                    #[cfg(target_os = "linux")]
                    handles.push(tokio::spawn(run_ospf_interface_linux(
                        iface,
                        router_id,
                        is_passive,
                        default_orig,
                        flood_networks,
                        local_nets_c,
                        nb,
                        lr,
                        db,
                        spf_fib,
                        st,
                        log,
                    )));
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (
                            iface,
                            is_passive,
                            default_orig,
                            flood_networks,
                            local_nets_c,
                            nb,
                            lr,
                            db,
                            spf_fib,
                            st,
                            log,
                        );
                    }
                }
            }

            running = enabled;
            first_pass = false;
        }

        tokio::time::sleep(Duration::from_secs(OSPF_IFACE_RESCAN_SECS)).await;
    }
}

    #[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_ospf_interface_linux(
    iface: OspfIface,
    router_id: Ipv4Addr,
    passive: bool,
    default_originate: bool,
    _flood_networks: Vec<(Ipv4Addr, u8)>,
    local_networks: Vec<(Ipv4Addr, u8)>,
    neighbors: OspfNeighborMap,
    _learned: OspfLearnedRoutes,
    lsdb: Arc<Mutex<OspfLsdb>>,
    installed_spf: Arc<tokio::sync::Mutex<HashMap<(Ipv4Addr, u8), Ipv4Addr>>>,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    use std::os::unix::io::RawFd;

    let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, OSPF_PROTO) };
    if sock < 0 {
        logger.log(
            SyslogLevel::Error,
            "ospf",
            format!(
                "`{}`: failed to open raw OSPF socket (need CAP_NET_RAW)",
                iface.ifname
            ),
        );
        return;
    }

    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = FdGuard(sock);

    unsafe {
        let c_if = std::ffi::CString::new(iface.ifname.as_str()).unwrap_or_default();
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            (iface.ifname.len() + 1) as libc::socklen_t,
        );
        let ttl: libc::c_int = 1;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_TTL,
            &ttl as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let loop_flag: libc::c_int = 0;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_LOOP,
            &loop_flag as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Join and transmit on *this* interface. `imr_interface` was INADDR_ANY, which leaves
        // the choice to the route for 224.0.0.5, so on a box with more than one OSPF interface
        // every join landed on whichever one that route picked.
        let local = libc::in_addr {
            s_addr: u32::from_ne_bytes(iface.local_ip.octets()),
        };
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_MULTICAST_IF,
            &local as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
        );
        let mreq = libc::ip_mreq {
            imr_multiaddr: libc::in_addr {
                s_addr: u32::from_ne_bytes(OSPF_ALL_SPF.octets()),
            },
            imr_interface: local,
        };
        libc::setsockopt(
            sock,
            libc::IPPROTO_IP,
            libc::IP_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ip_mreq>() as libc::socklen_t,
        );
        let flags = libc::fcntl(sock, libc::F_GETFL, 0);
        libc::fcntl(sock, libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    let netmask = prefix_len_to_mask(iface.prefix_len);
    let _dst = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(OSPF_ALL_SPF.octets()),
        },
        sin_zero: [0; 8],
    };

    let mut last_hello = Instant::now() - Duration::from_secs(OSPF_HELLO_INTERVAL);
    let mut last_lsa_refresh = Instant::now() - Duration::from_secs(OSPF_HELLO_INTERVAL * 3);
    let wait_started = Instant::now();
    let mut waiting = true;
    let mut joined_all_dr = false;
    let mut lsa_seq = OSPF_INITIAL_SEQ;
    let mut dr_ip = Ipv4Addr::UNSPECIFIED;
    let mut bdr_ip = Ipv4Addr::UNSPECIFIED;
    let mut nbr_rfc: HashMap<Ipv4Addr, OspfNbrRfcState> = HashMap::new();
    let mut buf = [0u8; 2048];
    let local_mcast_addr = libc::in_addr {
        s_addr: u32::from_ne_bytes(iface.local_ip.octets()),
    };

    let sync_all_dr_group = |want: bool, joined: &mut bool| {
        if want == *joined {
            return;
        }
        let mreq_dr = libc::ip_mreq {
            imr_multiaddr: libc::in_addr {
                s_addr: u32::from_ne_bytes(OSPF_ALL_DR.octets()),
            },
            imr_interface: local_mcast_addr,
        };
        let opt = if want {
            libc::IP_ADD_MEMBERSHIP
        } else {
            libc::IP_DROP_MEMBERSHIP
        };
        unsafe {
            libc::setsockopt(
                sock,
                libc::IPPROTO_IP,
                opt,
                &mreq_dr as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::ip_mreq>() as libc::socklen_t,
            );
        }
        *joined = want;
    };

    let send_pkt = |pkt: &[u8], dest_ip: Ipv4Addr| {
        let to = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(dest_ip.octets()),
            },
            sin_zero: [0; 8],
        };
        unsafe {
            libc::sendto(
                sock,
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &to as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            );
        }
    };

    let sync_spf_fib = || async {
        let direct_nbrs: HashMap<Ipv4Addr, Ipv4Addr> = {
            let guard = neighbors.lock().expect("ospf neighbor lock");
            guard
                .iter()
                .filter(|(_, e)| e.state == OspfNbrState::Full)
                .map(|((_, nip), e)| (e.router_id, *nip))
                .collect()
        };
        let desired_vec = {
            let db = lsdb.lock().expect("ospf lsdb lock");
            db.compute_spf(router_id, &direct_nbrs, &local_networks)
        };
        let desired: HashMap<(Ipv4Addr, u8), Ipv4Addr> = desired_vec
            .into_iter()
            .map(|(n, l, gw)| ((n, l), gw))
            .collect();
        let mut fib = installed_spf.lock().await;
        let to_withdraw: Vec<_> = fib
            .iter()
            .filter(|(k, gw)| desired.get(k) != Some(*gw))
            .map(|(k, gw)| (*k, *gw))
            .collect();
        for ((net, len), gw) in to_withdraw {
            let _ = bramble_dataplane::withdraw_dynamic_route_async(
                &format!("{net}/{len}"),
                IpAddr::V4(gw),
                bramble_dataplane::RTPROT_OSPF,
            )
            .await;
            fib.remove(&(net, len));
        }
        for ((net, len), gw) in &desired {
            if fib.get(&(*net, *len)) != Some(gw) {
                if let Err(e) = bramble_dataplane::install_dynamic_route_async(
                    &format!("{net}/{len}"),
                    IpAddr::V4(*gw),
                    bramble_dataplane::RTPROT_OSPF,
                )
                .await
                {
                    logger.log(
                        SyslogLevel::Warning,
                        "ospf",
                        format!("SPF route {net}/{len} via {gw}: {e}"),
                    );
                } else {
                    fib.insert((*net, *len), *gw);
                }
            }
        }
    };

    let originate_self_lsas = |seq: &mut u32, cur_dr: Ipv4Addr| -> Vec<OspfLsa> {
        let mut links = Vec::new();
        for &(net, len) in &local_networks {
            links.push(OspfRouterLink {
                link_id: net,
                link_data: prefix_len_to_mask(len),
                link_type: 3, // Stub network
                metric: 10,
            });
        }
        let has_full_on_dr = !cur_dr.is_unspecified() && {
            let guard = neighbors.lock().expect("ospf neighbor lock");
            guard
                .iter()
                .any(|((ifn, _), e)| ifn == &iface.ifname && e.state == OspfNbrState::Full)
        };
        if has_full_on_dr {
            links.push(OspfRouterLink {
                link_id: cur_dr,
                link_data: iface.local_ip,
                link_type: 2, // Transit link to DR
                metric: 10,
            });
        }
        let mut out = vec![OspfLsa::build(
            router_id,
            router_id,
            *seq,
            OspfLsaBody::Router { flags: 0, links },
        )];
        if cur_dr == iface.local_ip {
            let mut attached = vec![router_id];
            {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                for ((ifn, _), e) in guard.iter() {
                    if ifn == &iface.ifname
                        && e.state == OspfNbrState::Full
                        && !attached.contains(&e.router_id)
                    {
                        attached.push(e.router_id);
                    }
                }
            }
            out.push(OspfLsa::build(
                iface.local_ip,
                router_id,
                *seq,
                OspfLsaBody::Network {
                    netmask,
                    attached_routers: attached,
                },
            ));
        }
        if default_originate {
            out.push(OspfLsa::build(
                Ipv4Addr::UNSPECIFIED,
                router_id,
                *seq,
                OspfLsaBody::AsExternal {
                    netmask: Ipv4Addr::UNSPECIFIED,
                    e_bit: true,
                    metric: 1,
                    forwarding_addr: Ipv4Addr::UNSPECIFIED,
                    external_tag: 0,
                },
            ));
        }
        *seq = seq.wrapping_add(1);
        let mut db = lsdb.lock().expect("ospf lsdb lock");
        for lsa in &out {
            db.install(lsa.clone());
        }
        out
    };

    let _ = originate_self_lsas(&mut lsa_seq, dr_ip);

    loop {
        let mut dead: Vec<Ipv4Addr> = Vec::new();
        {
            let mut guard = neighbors.lock().expect("ospf neighbor lock");
            guard.retain(|(ifname, nbr_ip), entry| {
                if ifname != &iface.ifname {
                    return true;
                }
                let alive = entry.last_seen.elapsed() < Duration::from_secs(OSPF_DEAD_INTERVAL);
                if !alive {
                    dead.push(*nbr_ip);
                }
                alive
            });
        }
        for nbr_ip in &dead {
            nbr_rfc.remove(nbr_ip);
            logger.log(
                SyslogLevel::Warning,
                "ospf",
                format!(
                    "neighbor {nbr_ip} on `{}` Down (dead timer expired)",
                    iface.ifname
                ),
            );
        }
        if !dead.is_empty() {
            if !waiting {
                let mut candidates = vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
                {
                    let guard = neighbors.lock().expect("ospf neighbor lock");
                    for ((ifn, nip), entry) in guard.iter() {
                        if ifn != &iface.ifname {
                            continue;
                        }
                        if matches!(
                            entry.state,
                            OspfNbrState::TwoWay
                                | OspfNbrState::ExStart
                                | OspfNbrState::Exchange
                                | OspfNbrState::Loading
                                | OspfNbrState::Full
                        ) {
                            let st = nbr_rfc.get(nip).cloned().unwrap_or_default();
                            candidates.push((
                                *nip,
                                entry.router_id,
                                st.priority,
                                st.claimed_dr,
                                st.claimed_bdr,
                            ));
                        }
                    }
                }
                let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
                if (new_dr, new_bdr) != (dr_ip, bdr_ip) {
                    dr_ip = new_dr;
                    bdr_ip = new_bdr;
                    sync_all_dr_group(
                        dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                        &mut joined_all_dr,
                    );
                    logger.log(
                        SyslogLevel::Notice,
                        "ospf",
                        format!(
                            "DR/BDR re-elected on `{}` after neighbor loss: DR={dr_ip}, BDR={bdr_ip}",
                            iface.ifname
                        ),
                    );
                    let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
                    {
                        let mut guard = neighbors.lock().expect("ospf neighbor lock");
                        for ((ifn, nip), entry) in guard.iter_mut() {
                            if ifn != &iface.ifname {
                                continue;
                            }
                            let want_adj =
                                should_form_ospf_adjacency(iface.local_ip, *nip, dr_ip, bdr_ip);
                            if entry.state == OspfNbrState::TwoWay && want_adj {
                                entry.state = OspfNbrState::ExStart;
                                let st = nbr_rfc.entry(*nip).or_default();
                                if st.dd_seq == 0 {
                                    st.dd_seq = 1;
                                }
                                to_exstart.push((*nip, st.dd_seq));
                            } else if !want_adj
                                && matches!(
                                    entry.state,
                                    OspfNbrState::ExStart
                                        | OspfNbrState::Exchange
                                        | OspfNbrState::Loading
                                        | OspfNbrState::Full
                                )
                            {
                                entry.state = OspfNbrState::TwoWay;
                            }
                        }
                    }
                    if !passive {
                        for (nip, seq) in to_exstart {
                            let dd = encode_ospf_dd(router_id, iface.area_id, 1500, 0x07, seq, &[]);
                            send_pkt(&dd, nip);
                        }
                        let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                        let lsu_dst = if dr_ip == iface.local_ip || bdr_ip == iface.local_ip {
                            OSPF_ALL_SPF
                        } else {
                            OSPF_ALL_DR
                        };
                        let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                        send_pkt(&pkt, lsu_dst);
                    }
                }
            }
            rebuild_ospf_status(&neighbors, &status);
            sync_spf_fib().await;
        }

        // RFC 2328 §9.3 WaitTimer expiry exits Waiting state and runs initial DR/BDR election.
        if waiting && wait_started.elapsed() >= Duration::from_secs(OSPF_DEAD_INTERVAL) {
            waiting = false;
            let mut candidates = vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
            {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                for ((ifn, nip), entry) in guard.iter() {
                    if ifn != &iface.ifname {
                        continue;
                    }
                    if matches!(
                        entry.state,
                        OspfNbrState::TwoWay
                            | OspfNbrState::ExStart
                            | OspfNbrState::Exchange
                            | OspfNbrState::Loading
                            | OspfNbrState::Full
                    ) {
                        let st = nbr_rfc.get(nip).cloned().unwrap_or_default();
                        candidates.push((
                            *nip,
                            entry.router_id,
                            st.priority,
                            st.claimed_dr,
                            st.claimed_bdr,
                        ));
                    }
                }
            }
            let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
            dr_ip = new_dr;
            bdr_ip = new_bdr;
            sync_all_dr_group(
                dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                &mut joined_all_dr,
            );
            logger.log(
                SyslogLevel::Notice,
                "ospf",
                format!(
                    "WaitTimer expired on `{}`: elected DR={dr_ip}, BDR={bdr_ip}",
                    iface.ifname
                ),
            );
            let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
            {
                let mut guard = neighbors.lock().expect("ospf neighbor lock");
                for ((ifn, nip), entry) in guard.iter_mut() {
                    if ifn != &iface.ifname {
                        continue;
                    }
                    if entry.state == OspfNbrState::TwoWay
                        && should_form_ospf_adjacency(iface.local_ip, *nip, dr_ip, bdr_ip)
                    {
                        entry.state = OspfNbrState::ExStart;
                        let st = nbr_rfc.entry(*nip).or_default();
                        if st.dd_seq == 0 {
                            st.dd_seq = 1;
                        }
                        to_exstart.push((*nip, st.dd_seq));
                    }
                }
            }
            if !passive {
                for (nip, seq) in to_exstart {
                    let dd = encode_ospf_dd(router_id, iface.area_id, 1500, 0x07, seq, &[]);
                    send_pkt(&dd, nip);
                }
            }
            rebuild_ospf_status(&neighbors, &status);
        }

        if !passive && last_hello.elapsed() >= Duration::from_secs(OSPF_HELLO_INTERVAL) {
            let mut candidates = vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
            let known: Vec<Ipv4Addr> = {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                guard
                    .iter()
                    .filter(|(key, _)| key.0 == iface.ifname)
                    .map(|((_, nip), entry)| {
                        let st = nbr_rfc.get(nip).cloned().unwrap_or_default();
                        if matches!(
                            entry.state,
                            OspfNbrState::TwoWay
                                | OspfNbrState::ExStart
                                | OspfNbrState::Exchange
                                | OspfNbrState::Loading
                                | OspfNbrState::Full
                        ) {
                            candidates.push((
                                *nip,
                                entry.router_id,
                                st.priority,
                                st.claimed_dr,
                                st.claimed_bdr,
                            ));
                        }
                        entry.router_id
                    })
                    .collect()
            };
            if !waiting {
                let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
                if (new_dr, new_bdr) != (dr_ip, bdr_ip) {
                    dr_ip = new_dr;
                    bdr_ip = new_bdr;
                    sync_all_dr_group(
                        dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                        &mut joined_all_dr,
                    );
                    let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
                    {
                        let mut guard = neighbors.lock().expect("ospf neighbor lock");
                        for ((ifn, nip), entry) in guard.iter_mut() {
                            if ifn != &iface.ifname {
                                continue;
                            }
                            let want_adj =
                                should_form_ospf_adjacency(iface.local_ip, *nip, dr_ip, bdr_ip);
                            if entry.state == OspfNbrState::TwoWay && want_adj {
                                entry.state = OspfNbrState::ExStart;
                                let st = nbr_rfc.entry(*nip).or_default();
                                if st.dd_seq == 0 {
                                    st.dd_seq = 1;
                                }
                                to_exstart.push((*nip, st.dd_seq));
                            } else if !want_adj
                                && matches!(
                                    entry.state,
                                    OspfNbrState::ExStart
                                        | OspfNbrState::Exchange
                                        | OspfNbrState::Loading
                                        | OspfNbrState::Full
                                )
                            {
                                entry.state = OspfNbrState::TwoWay;
                            }
                        }
                    }
                    for (nip, seq) in to_exstart {
                        let dd = encode_ospf_dd(router_id, iface.area_id, 1500, 0x07, seq, &[]);
                        send_pkt(&dd, nip);
                    }
                    rebuild_ospf_status(&neighbors, &status);
                }
            }
            let pkt = encode_ospf_hello_full(
                router_id,
                iface.area_id,
                netmask,
                OSPF_HELLO_INTERVAL as u16,
                OSPF_DEAD_INTERVAL as u32,
                1,
                dr_ip,
                bdr_ip,
                &known,
            );
            send_pkt(&pkt, OSPF_ALL_SPF);
            last_hello = Instant::now();
        }

        if !passive && last_lsa_refresh.elapsed() >= Duration::from_secs(OSPF_HELLO_INTERVAL * 3) {
            let has_full = {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                guard
                    .iter()
                    .any(|(key, entry)| key.0 == iface.ifname && entry.state == OspfNbrState::Full)
            };
            if has_full {
                let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                let lsu_dst = if dr_ip == iface.local_ip || bdr_ip == iface.local_ip {
                    OSPF_ALL_SPF
                } else {
                    OSPF_ALL_DR
                };
                let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                send_pkt(&pkt, lsu_dst);
            }
            last_lsa_refresh = Instant::now();
        }

        let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut slen = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let n = unsafe {
            libc::recvfrom(
                sock,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
                &mut src as *mut _ as *mut libc::sockaddr,
                &mut slen,
            )
        };
        if n > 20 {
            let ihl = usize::from(buf[0] & 0x0F) * 4;
            if (n as usize) > ihl {
                let payload = &buf[ihl..n as usize];
                let src_ip = Ipv4Addr::from(src.sin_addr.s_addr.to_ne_bytes());
                if src_ip != iface.local_ip
                    && let Some((ptype, rid, aid, body)) =
                        validate_ospf_packet(payload, iface.area_id)
                {
                    let key = (iface.ifname.clone(), src_ip);
                    match ptype {
                        1 => {
                            if let Some(h) = decode_ospf_hello_full(payload)
                                && h.netmask == netmask
                                && h.hello_interval == OSPF_HELLO_INTERVAL as u16
                                && h.dead_interval == OSPF_DEAD_INTERVAL as u32
                            {
                                let saw_us = h.neighbors.contains(&router_id);
                                let (prev_claimed_dr, prev_claimed_bdr, dd_seq_for_nbr) = {
                                    let rfc_st = nbr_rfc.entry(src_ip).or_default();
                                    let prev_dr = rfc_st.claimed_dr;
                                    let prev_bdr = rfc_st.claimed_bdr;
                                    rfc_st.priority = h.priority;
                                    rfc_st.claimed_dr = h.dr;
                                    rfc_st.claimed_bdr = h.bdr;
                                    if rfc_st.dd_seq == 0 {
                                        rfc_st.dd_seq = 1;
                                    }
                                    (prev_dr, prev_bdr, rfc_st.dd_seq)
                                };

                                // RFC 2328 §9.3 BackupSeen triggers immediate DR/BDR election
                                // out of Waiting state when a neighbor already claims BDR, or
                                // claims DR with no BDR.
                                let backup_seen = waiting
                                    && saw_us
                                    && (h.bdr == src_ip
                                        || (h.dr == src_ip && h.bdr.is_unspecified()));
                                let nbr_dr_changed =
                                    prev_claimed_dr != h.dr || prev_claimed_bdr != h.bdr;

                                let mut start_exstart = false;
                                let prev_state = {
                                    let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                    let prev = guard.get(&key).map(|e| e.state);
                                    let want_adj = !waiting
                                        && should_form_ospf_adjacency(
                                            iface.local_ip,
                                            src_ip,
                                            dr_ip,
                                            bdr_ip,
                                        );
                                    let new_state = match (saw_us, prev) {
                                        (false, _) => OspfNbrState::Init,
                                        (
                                            true,
                                            None | Some(OspfNbrState::Init) | Some(OspfNbrState::TwoWay),
                                        ) if want_adj => {
                                            start_exstart = true;
                                            OspfNbrState::ExStart
                                        }
                                        (true, None | Some(OspfNbrState::Init)) => {
                                            OspfNbrState::TwoWay
                                        }
                                        (true, Some(s)) => s,
                                    };
                                    guard.insert(
                                        key.clone(),
                                        OspfNeighborEntry {
                                            router_id: rid,
                                            area: aid,
                                            state: new_state,
                                            last_seen: Instant::now(),
                                        },
                                    );
                                    (prev, new_state)
                                };
                                if prev_state.0 != Some(prev_state.1) {
                                    logger.log(
                                        SyslogLevel::Notice,
                                        "ospf",
                                        format!(
                                            "neighbor {rid} ({src_ip}) on `{}` -> {}",
                                            iface.ifname,
                                            prev_state.1.as_str()
                                        ),
                                    );
                                    rebuild_ospf_status(&neighbors, &status);
                                }
                                if backup_seen || (!waiting && saw_us && nbr_dr_changed) {
                                    if backup_seen {
                                        waiting = false;
                                    }
                                    let mut candidates =
                                        vec![(iface.local_ip, router_id, 1u8, dr_ip, bdr_ip)];
                                    {
                                        let guard = neighbors.lock().expect("ospf neighbor lock");
                                        for ((ifn, nip), entry) in guard.iter() {
                                            if ifn != &iface.ifname {
                                                continue;
                                            }
                                            if matches!(
                                                entry.state,
                                                OspfNbrState::TwoWay
                                                    | OspfNbrState::ExStart
                                                    | OspfNbrState::Exchange
                                                    | OspfNbrState::Loading
                                                    | OspfNbrState::Full
                                            ) {
                                                let st =
                                                    nbr_rfc.get(nip).cloned().unwrap_or_default();
                                                candidates.push((
                                                    *nip,
                                                    entry.router_id,
                                                    st.priority,
                                                    st.claimed_dr,
                                                    st.claimed_bdr,
                                                ));
                                            }
                                        }
                                    }
                                    let (new_dr, new_bdr) = elect_dr_bdr(&candidates);
                                    if (new_dr, new_bdr) != (dr_ip, bdr_ip) {
                                        dr_ip = new_dr;
                                        bdr_ip = new_bdr;
                                        sync_all_dr_group(
                                            dr_ip == iface.local_ip || bdr_ip == iface.local_ip,
                                            &mut joined_all_dr,
                                        );
                                        logger.log(
                                            SyslogLevel::Notice,
                                            "ospf",
                                            format!(
                                                "DR/BDR elected on `{}`: DR={dr_ip}, BDR={bdr_ip}",
                                                iface.ifname
                                            ),
                                        );
                                        let mut to_exstart: Vec<(Ipv4Addr, u32)> = Vec::new();
                                        {
                                            let mut guard =
                                                neighbors.lock().expect("ospf neighbor lock");
                                            for ((ifn, nip), entry) in guard.iter_mut() {
                                                if ifn != &iface.ifname {
                                                    continue;
                                                }
                                                let want_adj = should_form_ospf_adjacency(
                                                    iface.local_ip,
                                                    *nip,
                                                    dr_ip,
                                                    bdr_ip,
                                                );
                                                if entry.state == OspfNbrState::TwoWay && want_adj {
                                                    entry.state = OspfNbrState::ExStart;
                                                    let st = nbr_rfc.entry(*nip).or_default();
                                                    if st.dd_seq == 0 {
                                                        st.dd_seq = 1;
                                                    }
                                                    to_exstart.push((*nip, st.dd_seq));
                                                } else if !want_adj
                                                    && matches!(
                                                        entry.state,
                                                        OspfNbrState::ExStart
                                                            | OspfNbrState::Exchange
                                                            | OspfNbrState::Loading
                                                            | OspfNbrState::Full
                                                    )
                                                {
                                                    entry.state = OspfNbrState::TwoWay;
                                                }
                                            }
                                        }
                                        if !passive {
                                            for (nip, seq) in to_exstart {
                                                let dd = encode_ospf_dd(
                                                    router_id,
                                                    iface.area_id,
                                                    1500,
                                                    0x07,
                                                    seq,
                                                    &[],
                                                );
                                                send_pkt(&dd, nip);
                                            }
                                        }
                                        rebuild_ospf_status(&neighbors, &status);
                                    }
                                }
                                if start_exstart && !passive {
                                    let dd = encode_ospf_dd(
                                        router_id,
                                        iface.area_id,
                                        1500,
                                        0x07,
                                        dd_seq_for_nbr,
                                        &[],
                                    );
                                    send_pkt(&dd, src_ip);
                                }
                            }
                        }
                        2 => {
                            if let Some(dd) = decode_ospf_dd_body(body) {
                                let mut outcome = OspfDdStepOutcome {
                                    need_lsr: Vec::new(),
                                    send_dd_ack: None,
                                    reached_full: false,
                                };
                                {
                                    let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                    if let Some(entry) = guard.get_mut(&key) {
                                        entry.last_seen = Instant::now();
                                        let rfc_st = nbr_rfc.entry(src_ip).or_default();
                                        let db = lsdb.lock().expect("ospf lsdb lock");
                                        outcome = step_ospf_dd(
                                            router_id,
                                            rid,
                                            &dd,
                                            &db,
                                            rfc_st,
                                            &mut entry.state,
                                        );
                                    }
                                }
                                let OspfDdStepOutcome {
                                    need_lsr,
                                    send_dd_ack,
                                    reached_full,
                                } = outcome;
                                if !passive {
                                    if let Some((flags, seq, hdrs)) = send_dd_ack {
                                        let pkt = encode_ospf_dd(
                                            router_id,
                                            iface.area_id,
                                            1500,
                                            flags,
                                            seq,
                                            &hdrs,
                                        );
                                        send_pkt(&pkt, src_ip);
                                    }
                                    if !need_lsr.is_empty() {
                                        let pkt = encode_ospf_lsr(router_id, iface.area_id, &need_lsr);
                                        send_pkt(&pkt, src_ip);
                                    }
                                }
                                if reached_full {
                                    logger.log(
                                        SyslogLevel::Notice,
                                        "ospf",
                                        format!("neighbor {rid} ({src_ip}) on `{}` -> Full", iface.ifname),
                                    );
                                    rebuild_ospf_status(&neighbors, &status);
                                    let lsas = originate_self_lsas(&mut lsa_seq, dr_ip);
                                    if !passive {
                                        let lsu_dst = if dr_ip == iface.local_ip
                                            || bdr_ip == iface.local_ip
                                        {
                                            OSPF_ALL_SPF
                                        } else {
                                            OSPF_ALL_DR
                                        };
                                        let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                                        send_pkt(&pkt, lsu_dst);
                                    }
                                    sync_spf_fib().await;
                                }
                            }
                        }
                        3 => {
                            let reqs = decode_ospf_lsr_body(body);
                            let lsas: Vec<OspfLsa> = {
                                let db = lsdb.lock().expect("ospf lsdb lock");
                                reqs.into_iter()
                                    .filter_map(|k| db.lsas.get(&k).cloned())
                                    .collect()
                            };
                            if !lsas.is_empty() && !passive {
                                let pkt = encode_ospf_lsu_lsas(router_id, iface.area_id, &lsas);
                                send_pkt(&pkt, src_ip);
                            }
                        }
                        4 => {
                            if let Some((_, _, lsas)) = decode_ospf_lsu_lsas(payload) {
                                let mut ack_hdrs = Vec::new();
                                let mut any_new = false;
                                {
                                    let mut db = lsdb.lock().expect("ospf lsdb lock");
                                    for lsa in lsas {
                                        ack_hdrs.push(lsa.header.clone());
                                        if db.install(lsa) {
                                            any_new = true;
                                        }
                                    }
                                }
                                if !ack_hdrs.is_empty() && !passive {
                                    let ack_dst = if dr_ip == iface.local_ip
                                        || bdr_ip == iface.local_ip
                                    {
                                        OSPF_ALL_SPF
                                    } else {
                                        OSPF_ALL_DR
                                    };
                                    let ack = encode_ospf_lsack(router_id, iface.area_id, &ack_hdrs);
                                    send_pkt(&ack, ack_dst);
                                }
                                let mut reached_full = false;
                                {
                                    let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                    if let Some(e) = guard.get_mut(&key) {
                                        e.last_seen = Instant::now();
                                        if should_form_ospf_adjacency(
                                            iface.local_ip,
                                            src_ip,
                                            dr_ip,
                                            bdr_ip,
                                        ) && matches!(
                                            e.state,
                                            OspfNbrState::ExStart
                                                | OspfNbrState::Exchange
                                                | OspfNbrState::Loading
                                        ) {
                                            e.state = OspfNbrState::Full;
                                            reached_full = true;
                                        }
                                    }
                                }
                                if reached_full {
                                    logger.log(
                                        SyslogLevel::Notice,
                                        "ospf",
                                        format!("neighbor {rid} ({src_ip}) on `{}` -> Full", iface.ifname),
                                    );
                                    rebuild_ospf_status(&neighbors, &status);
                                }
                                if any_new || reached_full {
                                    sync_spf_fib().await;
                                }
                            }
                        }
                        5 => {
                            let mut guard = neighbors.lock().expect("ospf neighbor lock");
                            if let Some(e) = guard.get_mut(&key) {
                                e.last_seen = Instant::now();
                            }
                        }
                        _ => {}
                    }
                }
            }
        }

        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

// ============================================================================
// IPv6 Router Advertisement (RFC 4861) & DHCPv6-PD (RFC 8415)
// ============================================================================

/// Build an ICMPv6 Router Advertisement (Type 134) payload (RFC 4861).
pub fn build_ipv6_ra_packet(
    managed: bool,
    other_config: bool,
    prefixes: &[(Ipv6Addr, u8)],
    rdnss: &[Ipv6Addr],
) -> Vec<u8> {
    build_ipv6_ra_packet_with_sll(managed, other_config, prefixes, rdnss, None, 1800)
}

/// Build an ICMPv6 Router Advertisement (Type 134) payload with optional Source
/// Link-Layer Address option (Type 1, RFC 4861 §4.6.1) and configurable Router Lifetime.
pub fn build_ipv6_ra_packet_with_sll(
    managed: bool,
    other_config: bool,
    prefixes: &[(Ipv6Addr, u8)],
    rdnss: &[Ipv6Addr],
    src_mac: Option<[u8; 6]>,
    router_lifetime: u16,
) -> Vec<u8> {
    let sll_len = if src_mac.is_some() { 8 } else { 0 };
    let rdnss_len = if rdnss.is_empty() { 0 } else { 8 + rdnss.len() * 16 };
    let mut pkt = Vec::with_capacity(16 + sll_len + prefixes.len() * 32 + rdnss_len);
    pkt.push(134); // Type: Router Advertisement
    pkt.push(0); // Code
    pkt.extend_from_slice(&[0u8; 2]); // Checksum (computed by kernel for ICMPv6)
    pkt.push(64); // Cur Hop Limit
    let mut flags = 0u8;
    if managed {
        flags |= 0x80;
    }
    if other_config {
        flags |= 0x40;
    }
    pkt.push(flags);
    pkt.extend_from_slice(&router_lifetime.to_be_bytes()); // Router Lifetime
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer

    if let Some(mac) = src_mac {
        pkt.push(1); // Source Link-Layer Address Option (RFC 4861 §4.6.1)
        pkt.push(1); // Length = 1 * 8 = 8 bytes
        pkt.extend_from_slice(&mac);
    }

    for &(pfx_ip, pfx_len) in prefixes {
        pkt.push(3); // Prefix Information Option
        pkt.push(4); // Length = 4 * 8 = 32 bytes
        pkt.push(pfx_len);
        pkt.push(0xc0); // L=1, A=1 (on-link + autonomous SLAAC)
        pkt.extend_from_slice(&86400u32.to_be_bytes()); // Valid Lifetime
        pkt.extend_from_slice(&14400u32.to_be_bytes()); // Preferred Lifetime
        pkt.extend_from_slice(&[0u8; 4]); // Reserved
        pkt.extend_from_slice(&pfx_ip.octets());
    }

    if !rdnss.is_empty() {
        pkt.push(25); // RDNSS Option (RFC 8106)
        pkt.push((1 + rdnss.len() * 2) as u8);
        pkt.extend_from_slice(&[0u8; 2]); // Reserved
        pkt.extend_from_slice(&3600u32.to_be_bytes()); // Lifetime
        for dns in rdnss {
            pkt.extend_from_slice(&dns.octets());
        }
    }

    pkt
}

/// Validate an incoming ICMPv6 Router Solicitation (Type 133, Code 0, RFC 4861 §6.1.1).
pub fn parse_ipv6_rs_packet(pkt: &[u8]) -> bool {
    pkt.len() >= 8 && pkt[0] == 133 && pkt[1] == 0
}

/// Parse an IPv6 CIDR string like `2001:db8:1::/64`.
pub fn parse_cidr_v6(s: &str) -> Option<(Ipv6Addr, u8)> {
    let (addr_s, plen_s) = s.split_once('/')?;
    let addr: Ipv6Addr = addr_s.parse().ok()?;
    let plen: u8 = plen_s.parse().ok()?;
    if plen > 128 {
        return None;
    }
    Some((addr, plen))
}

/// DHCPv6 message types (RFC 8415 §7.3).
pub const DHCPV6_MSG_SOLICIT: u8 = 1;
pub const DHCPV6_MSG_ADVERTISE: u8 = 2;
pub const DHCPV6_MSG_REQUEST: u8 = 3;
pub const DHCPV6_MSG_RENEW: u8 = 5;
pub const DHCPV6_MSG_REBIND: u8 = 6;
pub const DHCPV6_MSG_REPLY: u8 = 7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcpv6IaPrefix {
    pub preferred_lifetime: u32,
    pub valid_lifetime: u32,
    pub prefix_len: u8,
    pub prefix: Ipv6Addr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dhcpv6ParsedMsg {
    pub msg_type: u8,
    pub xid: [u8; 3],
    pub client_id: Option<Vec<u8>>,
    pub server_id: Option<Vec<u8>>,
    pub iaid: u32,
    pub t1: u32,
    pub t2: u32,
    pub prefixes: Vec<Dhcpv6IaPrefix>,
    pub dns_servers: Vec<Ipv6Addr>,
    pub status_code: Option<u16>,
}

/// Build an RFC 8415 §11.4 DUID-LL (Type 3, Hardware Type 1 = Ethernet).
pub fn build_dhcpv6_duid_ll(mac: [u8; 6]) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    out.extend_from_slice(&3u16.to_be_bytes()); // DUID-LL
    out.extend_from_slice(&1u16.to_be_bytes()); // Hardware type Ethernet
    out.extend_from_slice(&mac);
    out
}

/// Build a DHCPv6 Solicit (MsgType = 1) requesting an `IA_PD` (Option 25).
pub fn build_dhcpv6_solicit_pd(xid: [u8; 3], duid: &[u8], prefix_len: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(DHCPV6_MSG_SOLICIT);
    out.extend_from_slice(&xid);
    // OPTION_CLIENTID (1)
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(duid.len() as u16).to_be_bytes());
    out.extend_from_slice(duid);
    // OPTION_ELAPSED_TIME (8)
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // OPTION_IA_PD (25) with nested OPTION_IAPREFIX (26)
    let mut iapd = Vec::with_capacity(41);
    iapd.extend_from_slice(&1u32.to_be_bytes()); // IAID = 1
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T1
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T2
    iapd.extend_from_slice(&26u16.to_be_bytes()); // OPTION_IAPREFIX
    iapd.extend_from_slice(&25u16.to_be_bytes());
    iapd.extend_from_slice(&0u32.to_be_bytes()); // preferred
    iapd.extend_from_slice(&0u32.to_be_bytes()); // valid
    iapd.push(prefix_len);
    iapd.extend_from_slice(&[0u8; 16]); // ::
    out.extend_from_slice(&25u16.to_be_bytes());
    out.extend_from_slice(&(iapd.len() as u16).to_be_bytes());
    out.extend_from_slice(&iapd);
    out
}

/// Build a DHCPv6 `REQUEST` (3), `RENEW` (5), or `REBIND` (6) packet for `IA_PD` (RFC 8415).
pub fn build_dhcpv6_request_pd(
    msg_type: u8,
    xid: [u8; 3],
    client_duid: &[u8],
    server_duid: Option<&[u8]>,
    iaid: u32,
    prefix: Ipv6Addr,
    prefix_len: u8,
    elapsed_cs: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(96);
    out.push(msg_type);
    out.extend_from_slice(&xid);
    // OPTION_CLIENTID (1)
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&(client_duid.len() as u16).to_be_bytes());
    out.extend_from_slice(client_duid);
    // OPTION_SERVERID (2) — required for REQUEST/RENEW, omitted for REBIND
    if let Some(sid) = server_duid {
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&(sid.len() as u16).to_be_bytes());
        out.extend_from_slice(sid);
    }
    // OPTION_ELAPSED_TIME (8)
    out.extend_from_slice(&8u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&elapsed_cs.to_be_bytes());
    // OPTION_IA_PD (25) with nested OPTION_IAPREFIX (26)
    let mut iapd = Vec::with_capacity(41);
    iapd.extend_from_slice(&iaid.to_be_bytes());
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T1
    iapd.extend_from_slice(&0u32.to_be_bytes()); // T2
    iapd.extend_from_slice(&26u16.to_be_bytes()); // OPTION_IAPREFIX
    iapd.extend_from_slice(&25u16.to_be_bytes());
    iapd.extend_from_slice(&0u32.to_be_bytes()); // preferred
    iapd.extend_from_slice(&0u32.to_be_bytes()); // valid
    iapd.push(prefix_len);
    iapd.extend_from_slice(&prefix.octets());
    out.extend_from_slice(&25u16.to_be_bytes());
    out.extend_from_slice(&(iapd.len() as u16).to_be_bytes());
    out.extend_from_slice(&iapd);
    out
}

/// Parse a full DHCPv6 message (RFC 8415) extracting DUIDs, `IA_PD` prefixes, DNS, and status.
pub fn parse_dhcpv6_message(pkt: &[u8]) -> Option<Dhcpv6ParsedMsg> {
    if pkt.len() < 4 {
        return None;
    }
    let msg_type = pkt[0];
    let xid = [pkt[1], pkt[2], pkt[3]];
    let mut client_id = None;
    let mut server_id = None;
    let mut iaid = 1u32;
    let mut t1 = 0u32;
    let mut t2 = 0u32;
    let mut prefixes = Vec::new();
    let mut dns_servers = Vec::new();
    let mut status_code = None;

    let mut off = 4;
    while off + 4 <= pkt.len() {
        let code = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let len = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
        if off + 4 + len > pkt.len() {
            break;
        }
        let body = &pkt[off + 4..off + 4 + len];
        match code {
            1 => client_id = Some(body.to_vec()),
            2 => server_id = Some(body.to_vec()),
            13 if body.len() >= 2 => {
                status_code = Some(u16::from_be_bytes([body[0], body[1]]));
            }
            23 => {
                for chunk in body.chunks_exact(16) {
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(chunk);
                    dns_servers.push(Ipv6Addr::from(oct));
                }
            }
            25 if body.len() >= 12 => {
                iaid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
                t1 = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                t2 = u32::from_be_bytes([body[8], body[9], body[10], body[11]]);
                let mut sub_off = 12;
                while sub_off + 4 <= body.len() {
                    let sc = u16::from_be_bytes([body[sub_off], body[sub_off + 1]]);
                    let sl = usize::from(u16::from_be_bytes([body[sub_off + 2], body[sub_off + 3]]));
                    if sub_off + 4 + sl > body.len() {
                        break;
                    }
                    let sbody = &body[sub_off + 4..sub_off + 4 + sl];
                    if sc == 26 && sbody.len() >= 25 {
                        let preferred_lifetime =
                            u32::from_be_bytes([sbody[0], sbody[1], sbody[2], sbody[3]]);
                        let valid_lifetime =
                            u32::from_be_bytes([sbody[4], sbody[5], sbody[6], sbody[7]]);
                        let prefix_len = sbody[8];
                        let mut oct = [0u8; 16];
                        oct.copy_from_slice(&sbody[9..25]);
                        prefixes.push(Dhcpv6IaPrefix {
                            preferred_lifetime,
                            valid_lifetime,
                            prefix_len,
                            prefix: Ipv6Addr::from(oct),
                        });
                    } else if sc == 13 && sbody.len() >= 2 && status_code.is_none() {
                        status_code = Some(u16::from_be_bytes([sbody[0], sbody[1]]));
                    }
                    sub_off += 4 + sl;
                }
            }
            _ => {}
        }
        off += 4 + len;
    }

    Some(Dhcpv6ParsedMsg {
        msg_type,
        xid,
        client_id,
        server_id,
        iaid,
        t1,
        t2,
        prefixes,
        dns_servers,
        status_code,
    })
}

/// Parse an `OPTION_IAPREFIX (26)` inside `OPTION_IA_PD (25)` from a DHCPv6 Advertise/Reply.
pub fn parse_dhcpv6_ia_pd(pkt: &[u8]) -> Option<(Ipv6Addr, u8)> {
    let parsed = parse_dhcpv6_message(pkt)?;
    let p = parsed.prefixes.first()?;
    Some((p.prefix, p.prefix_len))
}

/// Derive a `/64` LAN subnet from a delegated prefix (`delegated_len <= 64`) and `sla_id`.
pub fn derive_delegated_subnet(
    delegated_prefix: Ipv6Addr,
    delegated_len: u8,
    sla_id: u8,
) -> Option<(Ipv6Addr, u8)> {
    if delegated_len > 64 {
        return None;
    }
    let mask: u128 = if delegated_len == 0 {
        0
    } else {
        !0u128 << (128 - u32::from(delegated_len))
    };
    let base = u128::from(delegated_prefix) & mask;
    let host_bits = 64 - u32::from(delegated_len);
    if host_bits == 0 {
        if sla_id != 0 {
            return None;
        }
        return Some((Ipv6Addr::from(base), 64));
    }
    if host_bits < 8 && u32::from(sla_id) >= (1u32 << host_bits) {
        return None;
    }
    let subnet = base | (u128::from(sla_id) << 64);
    Some((Ipv6Addr::from(subnet), 64))
}

type SharedDelegatedPrefixes = Arc<RwLock<HashMap<String, Vec<(Ipv6Addr, u8)>>>>;

/// Run IPv6 Router Advertisement (RFC 4861 / RFC 8106) and DHCPv6-PD (RFC 8415) services.
pub async fn run_ipv6_services(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let v6 = &config.routing.ipv6;
    if v6.ra.is_empty() && v6.dhcpv6_pd.is_empty() {
        return;
    }

    let delegated_map: SharedDelegatedPrefixes = Arc::new(RwLock::new(HashMap::new()));
    let pd_notify = Arc::new(tokio::sync::Notify::new());

    let mut handles = Vec::new();
    for (wan_if, pd) in &v6.dhcpv6_pd {
        if pd.disable {
            continue;
        }
        let wan_if = wan_if.clone();
        let pd_cfg = pd.clone();
        let cfg_clone = config.clone();
        let status_clone = status.clone();
        let logger_clone = logger.clone();
        let map_clone = Arc::clone(&delegated_map);
        let notify_clone = Arc::clone(&pd_notify);
        handles.push(tokio::spawn(async move {
            run_dhcpv6_pd_iface(
                wan_if,
                pd_cfg,
                cfg_clone,
                status_clone,
                logger_clone,
                map_clone,
                notify_clone,
            )
            .await;
        }));
    }

    for (lan_if, ra) in &v6.ra {
        if ra.disable {
            continue;
        }
        let lan_if = lan_if.clone();
        let ra_cfg = ra.clone();
        let cfg_clone = config.clone();
        let logger_clone = logger.clone();
        let map_clone = Arc::clone(&delegated_map);
        let notify_clone = Arc::clone(&pd_notify);
        handles.push(tokio::spawn(async move {
            run_ipv6_ra_iface(
                lan_if,
                ra_cfg,
                cfg_clone,
                logger_clone,
                map_clone,
                notify_clone,
            )
            .await;
        }));
    }

    for h in handles {
        let _ = h.await;
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn interface_mac_from_config(config: &Config, ifname: &str) -> [u8; 6] {
    let mac_str = config
        .interfaces
        .ethernet
        .get(ifname)
        .and_then(|e| e.mac.as_deref().or(e.hw_id.as_deref()));
    if let Some(s) = mac_str {
        let parts: Vec<u8> = s
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if parts.len() == 6 {
            return [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]];
        }
    }
    let mut out = [0x02, 0x42, 0x52, 0x4D, 0x00, 0x01];
    let sum: u8 = ifname.bytes().fold(0u8, |a, b| a.wrapping_add(b));
    out[5] = sum.max(1);
    out
}

#[cfg(not(target_os = "linux"))]
async fn run_ipv6_ra_iface(
    lan_if: String,
    _ra: bramble_config::schema::Ipv6RaConfig,
    _config: Config,
    logger: LogRingBuffer,
    _delegated: SharedDelegatedPrefixes,
    _pd_notify: Arc<tokio::sync::Notify>,
) {
    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!("IPv6 RA listener on {lan_if} skipped (requires Linux AF_INET6/ICMPv6)"),
    );
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(target_os = "linux")]
async fn run_ipv6_ra_iface(
    lan_if: String,
    ra: bramble_config::schema::Ipv6RaConfig,
    config: Config,
    logger: LogRingBuffer,
    delegated: SharedDelegatedPrefixes,
    pd_notify: Arc<tokio::sync::Notify>,
) {
    use std::os::fd::RawFd;
    const SOL_ICMPV6: libc::c_int = 58;
    const ICMP6_FILTER: libc::c_int = 1;

    let c_if = std::ffi::CString::new(lan_if.as_str()).unwrap_or_default();
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex == 0 {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!("IPv6 RA on {lan_if}: interface index not found"),
        );
        return;
    }

    let sock = unsafe {
        libc::socket(
            libc::AF_INET6,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK,
            libc::IPPROTO_ICMPV6,
        )
    };
    if sock < 0 {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!("IPv6 RA on {lan_if}: failed to open ICMPv6 raw socket"),
        );
        return;
    }

    struct FdGuard(RawFd);
    impl Drop for FdGuard {
        fn drop(&mut self) {
            unsafe { libc::close(self.0) };
        }
    }
    let _guard = FdGuard(sock);

    unsafe {
        libc::setsockopt(
            sock,
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            (lan_if.len() + 1) as libc::socklen_t,
        );
        let hops: libc::c_int = 255;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_UNICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let ifidx_i32 = ifindex as libc::c_int;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_IF,
            &ifidx_i32 as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        let loop_flag: libc::c_int = 0;
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_LOOP,
            &loop_flag as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
        // Join All-Routers multicast (ff02::2) to receive Router Solicitations (Type 133).
        let all_routers: Ipv6Addr = "ff02::2".parse().expect("valid ff02::2");
        let mreq = libc::ipv6_mreq {
            ipv6mr_multiaddr: libc::in6_addr {
                s6_addr: all_routers.octets(),
            },
            ipv6mr_interface: ifindex,
        };
        libc::setsockopt(
            sock,
            libc::IPPROTO_IPV6,
            libc::IPV6_ADD_MEMBERSHIP,
            &mreq as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::ipv6_mreq>() as libc::socklen_t,
        );
        // Block all ICMPv6 except Router Solicitation (Type 133).
        let mut filter = [u32::MAX; 8];
        filter[133 >> 5] &= !(1u32 << (133 & 31));
        libc::setsockopt(
            sock,
            SOL_ICMPV6,
            ICMP6_FILTER,
            filter.as_ptr() as *const libc::c_void,
            std::mem::size_of::<[u32; 8]>() as libc::socklen_t,
        );
    }

    let mac = interface_mac_from_config(&config, &lan_if);
    let static_prefixes: Vec<(Ipv6Addr, u8)> =
        ra.prefix.iter().filter_map(|p| parse_cidr_v6(p)).collect();
    let rdnss: Vec<Ipv6Addr> = ra.rdnss.iter().filter_map(|s| s.parse().ok()).collect();
    let all_nodes: Ipv6Addr = "ff02::1".parse().expect("valid ff02::1");
    let dst = libc::sockaddr_in6 {
        sin6_family: libc::AF_INET6 as libc::sa_family_t,
        sin6_port: 0,
        sin6_flowinfo: 0,
        sin6_addr: libc::in6_addr {
            s6_addr: all_nodes.octets(),
        },
        sin6_scope_id: ifindex,
    };

    let build_current_ra = || {
        let mut prefixes = static_prefixes.clone();
        if let Ok(guard) = delegated.read()
            && let Some(dyn_pfxs) = guard.get(&lan_if)
        {
            for &p in dyn_pfxs {
                if !prefixes.contains(&p) {
                    prefixes.push(p);
                }
            }
        }
        build_ipv6_ra_packet_with_sll(
            ra.managed,
            ra.other_config,
            &prefixes,
            &rdnss,
            Some(mac),
            1800,
        )
    };

    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!("Started RFC 4861 Router Advertisement daemon on {lan_if}"),
    );

    let mut initial_remaining = 3u8;
    let mut next_ra = Instant::now();
    let mut last_sent = Instant::now() - Duration::from_secs(10);
    let mut rx_buf = [0u8; 1500];

    loop {
        let now = Instant::now();
        if now >= next_ra {
            let pkt = build_current_ra();
            unsafe {
                libc::sendto(
                    sock,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
            }
            last_sent = now;
            if initial_remaining > 1 {
                initial_remaining -= 1;
                next_ra = now + Duration::from_secs(16);
            } else {
                initial_remaining = 0;
                next_ra = now + Duration::from_secs(300);
            }
        }

        // Poll for incoming Router Solicitations (Type 133).
        let mut rs_received = false;
        loop {
            let n = unsafe {
                libc::recv(
                    sock,
                    rx_buf.as_mut_ptr() as *mut libc::c_void,
                    rx_buf.len(),
                    0,
                )
            };
            if n <= 0 {
                break;
            }
            if parse_ipv6_rs_packet(&rx_buf[..n as usize]) {
                rs_received = true;
            }
        }
        if rs_received && now.duration_since(last_sent) >= Duration::from_secs(3) {
            let pkt = build_current_ra();
            unsafe {
                libc::sendto(
                    sock,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                );
            }
            last_sent = Instant::now();
        }

        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            _ = pd_notify.notified() => {
                next_ra = Instant::now();
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
async fn run_dhcpv6_pd_iface(
    wan_if: String,
    _pd: bramble_config::schema::Dhcpv6PdConfig,
    _config: Config,
    _status: DynamicRoutingStatus,
    logger: LogRingBuffer,
    _delegated: SharedDelegatedPrefixes,
    _pd_notify: Arc<tokio::sync::Notify>,
) {
    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!("DHCPv6-PD client on {wan_if} skipped (requires Linux UDPv6/netlink)"),
    );
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

#[cfg(target_os = "linux")]
async fn run_dhcpv6_pd_iface(
    wan_if: String,
    pd: bramble_config::schema::Dhcpv6PdConfig,
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
    delegated: SharedDelegatedPrefixes,
    pd_notify: Arc<tokio::sync::Notify>,
) {
    use std::os::fd::AsRawFd;
    use tokio::net::UdpSocket;

    let mac = interface_mac_from_config(&config, &wan_if);
    let duid = build_dhcpv6_duid_ll(mac);

    let sock2 = match socket2::Socket::new(
        socket2::Domain::IPV6,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    ) {
        Ok(s) => s,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "ipv6",
                format!("DHCPv6-PD on {wan_if}: failed to create UDPv6 socket: {e}"),
            );
            return;
        }
    };
    let _ = sock2.set_reuse_address(true);
    let _ = sock2.set_nonblocking(true);
    unsafe {
        let c_if = std::ffi::CString::new(wan_if.as_str()).unwrap_or_default();
        let ifindex = libc::if_nametoindex(c_if.as_ptr());
        libc::setsockopt(
            sock2.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_BINDTODEVICE,
            c_if.as_ptr() as *const libc::c_void,
            (wan_if.len() + 1) as libc::socklen_t,
        );
        if ifindex > 0 {
            let ifidx_i32 = ifindex as libc::c_int;
            libc::setsockopt(
                sock2.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_MULTICAST_IF,
                &ifidx_i32 as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        let hops: libc::c_int = 1;
        libc::setsockopt(
            sock2.as_raw_fd(),
            libc::IPPROTO_IPV6,
            libc::IPV6_MULTICAST_HOPS,
            &hops as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        );
    }

    let bind_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 546);
    if let Err(e) = sock2.bind(&socket2::SockAddr::from(bind_addr)) {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!("DHCPv6-PD on {wan_if}: bind [::]:546 failed: {e}"),
        );
        return;
    }

    let std_sock: std::net::UdpSocket = sock2.into();
    let Ok(sock) = UdpSocket::from_std(std_sock) else {
        return;
    };
    let mcast_dst = SocketAddr::new(
        IpAddr::V6("ff02::1:2".parse().expect("valid ff02::1:2")),
        547,
    );

    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!(
            "Started RFC 8415 DHCPv6-PD client on {wan_if} (requesting /{})",
            pd.prefix_len
        ),
    );

    let mut rx_buf = [0u8; 1500];
    let mut xid_counter: u32 = 1;

    loop {
        let xid = [
            ((xid_counter >> 16) & 0xFF) as u8,
            ((xid_counter >> 8) & 0xFF) as u8,
            (xid_counter & 0xFF) as u8,
        ];
        xid_counter = xid_counter.wrapping_add(1);

        // 1. SOLICIT -> ADVERTISE
        let solicit = build_dhcpv6_solicit_pd(xid, &duid, pd.prefix_len);
        let mut backoff = Duration::from_secs(1);
        let adv = loop {
            let _ = sock.send_to(&solicit, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(backoff, sock.recv_from(&mut rx_buf)).await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_ADVERTISE
                && msg.xid == xid
                && msg.client_id.as_deref() == Some(duid.as_slice())
                && msg.server_id.is_some()
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                break msg;
            }
            backoff = (backoff * 2).min(Duration::from_secs(120));
        };

        let Some(server_duid) = adv.server_id else {
            continue;
        };
        let Some(offered) = adv.prefixes.first().cloned() else {
            continue;
        };

        // 2. REQUEST -> REPLY
        let req_xid = [
            ((xid_counter >> 16) & 0xFF) as u8,
            ((xid_counter >> 8) & 0xFF) as u8,
            (xid_counter & 0xFF) as u8,
        ];
        xid_counter = xid_counter.wrapping_add(1);
        let request = build_dhcpv6_request_pd(
            DHCPV6_MSG_REQUEST,
            req_xid,
            &duid,
            Some(&server_duid),
            adv.iaid,
            offered.prefix,
            offered.prefix_len,
            0,
        );
        let mut got_reply = None;
        for attempt in 0..4u32 {
            let _ = sock.send_to(&request, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(1 << attempt), sock.recv_from(&mut rx_buf))
                    .await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_REPLY
                && msg.xid == req_xid
                && msg.client_id.as_deref() == Some(duid.as_slice())
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                got_reply = Some(msg);
                break;
            }
        }

        let Some(mut lease) = got_reply else {
            continue;
        };

        loop {
            let Some(pfx) = lease.prefixes.first().cloned() else {
                break;
            };
            let delegated_str = format!("{}/{}", pfx.prefix, pfx.prefix_len);
            logger.log(
                SyslogLevel::Info,
                "ipv6",
                format!("DHCPv6-PD acquired prefix {delegated_str} on {wan_if}"),
            );
            status.set_ipv6_pd(vec![Ipv6PdStatus {
                wan_interface: wan_if.clone(),
                delegated_prefix: delegated_str,
            }]);

            // Install delegated /64 addresses on LAN interfaces and notify RA tasks.
            let mut next_map: HashMap<String, Vec<(Ipv6Addr, u8)>> = HashMap::new();
            for (lan_if, &sla_id) in &pd.delegate_to {
                if let Some((lan_pfx, lan_plen)) =
                    derive_delegated_subnet(pfx.prefix, pfx.prefix_len, sla_id)
                {
                    next_map.entry(lan_if.clone()).or_default().push((lan_pfx, lan_plen));
                    let router_ip = Ipv6Addr::from(u128::from(lan_pfx) | 1u128);
                    install_ipv6_addr_linux(lan_if, router_ip, lan_plen).await;
                }
            }
            if let Ok(mut guard) = delegated.write() {
                for (lan_if, pfxs) in next_map {
                    guard.insert(lan_if, pfxs);
                }
            }
            pd_notify.notify_waiters();

            let valid_secs = pfx.valid_lifetime.max(60) as u64;
            let t1_secs = if lease.t1 > 0 {
                lease.t1 as u64
            } else {
                valid_secs / 2
            };
            tokio::time::sleep(Duration::from_secs(t1_secs)).await;

            // 3. RENEW -> REPLY, fallback to REBIND -> REPLY
            let ren_xid = [
                ((xid_counter >> 16) & 0xFF) as u8,
                ((xid_counter >> 8) & 0xFF) as u8,
                (xid_counter & 0xFF) as u8,
            ];
            xid_counter = xid_counter.wrapping_add(1);
            let renew = build_dhcpv6_request_pd(
                DHCPV6_MSG_RENEW,
                ren_xid,
                &duid,
                Some(&server_duid),
                lease.iaid,
                pfx.prefix,
                pfx.prefix_len,
                0,
            );
            let _ = sock.send_to(&renew, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut rx_buf)).await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_REPLY
                && msg.xid == ren_xid
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                lease = msg;
                continue;
            }

            let reb_xid = [
                ((xid_counter >> 16) & 0xFF) as u8,
                ((xid_counter >> 8) & 0xFF) as u8,
                (xid_counter & 0xFF) as u8,
            ];
            xid_counter = xid_counter.wrapping_add(1);
            let rebind = build_dhcpv6_request_pd(
                DHCPV6_MSG_REBIND,
                reb_xid,
                &duid,
                None,
                lease.iaid,
                pfx.prefix,
                pfx.prefix_len,
                0,
            );
            let _ = sock.send_to(&rebind, mcast_dst).await;
            if let Ok(Ok((n, _))) =
                tokio::time::timeout(Duration::from_secs(4), sock.recv_from(&mut rx_buf)).await
                && let Some(msg) = parse_dhcpv6_message(&rx_buf[..n])
                && msg.msg_type == DHCPV6_MSG_REPLY
                && msg.xid == reb_xid
                && !msg.prefixes.is_empty()
                && msg.status_code.unwrap_or(0) == 0
            {
                lease = msg;
                continue;
            }
            break;
        }
    }
}

#[cfg(target_os = "linux")]
async fn install_ipv6_addr_linux(ifname: &str, ip: Ipv6Addr, prefix_len: u8) {
    let Ok((connection, handle, _)) = rtnetlink::new_connection() else {
        return;
    };
    tokio::spawn(connection);
    let c_if = std::ffi::CString::new(ifname).unwrap_or_default();
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex > 0 {
        let _ = handle
            .address()
            .add(ifindex, IpAddr::V6(ip), prefix_len)
            .replace()
            .execute()
            .await;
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

pub fn format_ospf_neighbors(config: &Config, status: &DynamicRoutingStatus) -> String {
    if config.routing.ospf.area.is_empty() && config.routing.ospf.router_id.is_none() {
        return "OSPF is not configured.\n".into();
    }
    let nbrs = status.snapshot().ospf_neighbors;
    if nbrs.is_empty() {
        return "No OSPF neighbors discovered.\n".into();
    }
    let mut out = String::new();
    writeln!(
        out,
        "{:<16} {:<16} {:<16} {}",
        "Router ID", "Address", "Area", "State"
    )
    .ok();
    for n in nbrs {
        writeln!(
            out,
            "{:<16} {:<16} {:<16} {}",
            n.router_id, n.neighbor_ip, n.area, n.state
        )
        .ok();
    }
    out
}

// ============================================================================
// RIPv2 (RFC 2453, UDP/520)
// ============================================================================

pub const RIP_PORT: u16 = 520;
pub const RIP_MCAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 9);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipRte {
    pub route_tag: u16,
    pub prefix: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub next_hop: Ipv4Addr,
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RipPacket {
    pub command: u8, // 1 = Request, 2 = Response
    pub version: u8, // 2
    pub entries: Vec<RipRte>,
}

impl RipPacket {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + self.entries.len() * 20);
        out.push(self.command);
        out.push(self.version);
        out.extend_from_slice(&0u16.to_be_bytes());
        for e in &self.entries {
            out.extend_from_slice(&2u16.to_be_bytes()); // AF_INET
            out.extend_from_slice(&e.route_tag.to_be_bytes());
            out.extend_from_slice(&e.prefix.octets());
            out.extend_from_slice(&e.mask.octets());
            out.extend_from_slice(&e.next_hop.octets());
            out.extend_from_slice(&e.metric.to_be_bytes());
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 4 || raw[1] != 2 {
            return None;
        }
        let command = raw[0];
        let version = raw[1];
        let mut entries = Vec::new();
        for chunk in raw[4..].chunks_exact(20) {
            let af = u16::from_be_bytes([chunk[0], chunk[1]]);
            if af != 2 && af != 0 {
                continue;
            }
            entries.push(RipRte {
                route_tag: u16::from_be_bytes([chunk[2], chunk[3]]),
                prefix: Ipv4Addr::new(chunk[4], chunk[5], chunk[6], chunk[7]),
                mask: Ipv4Addr::new(chunk[8], chunk[9], chunk[10], chunk[11]),
                next_hop: Ipv4Addr::new(chunk[12], chunk[13], chunk[14], chunk[15]),
                metric: u32::from_be_bytes([chunk[16], chunk[17], chunk[18], chunk[19]]),
            });
        }
        Some(Self {
            command,
            version,
            entries,
        })
    }
}

fn mask_to_prefix_len(mask: Ipv4Addr) -> u8 {
    u32::from(mask).leading_ones() as u8
}

fn prefix_len_to_mask(pfx: u8) -> Ipv4Addr {
    let m = if pfx == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(pfx))
    };
    Ipv4Addr::from(m)
}

/// Resolve the next-hop for a received RIP route entry (RFC 2453 Section 4.4).
///
/// A zero next-hop field means "route via whoever sent this packet"; any other value is a
/// third-party next-hop that must be on the same subnet as the sender.
fn rip_next_hop(advertised: Ipv4Addr, src: IpAddr) -> IpAddr {
    if advertised.is_unspecified() {
        src
    } else {
        IpAddr::V4(advertised)
    }
}

/// Apply the RIP hop-count increment, saturating at infinity (16).
fn rip_metric_after_hop(advertised: u32) -> u32 {
    advertised.saturating_add(1).min(16)
}

/// RFC 2453 §3.8: hold a timed-out / poisoned route at metric 16 for 120 seconds before deleting.
const RIP_GARBAGE_COLLECTION_SECS: u64 = 120;
/// RFC 2453 §3.1: maximum RTEs per RIPv2 UDP packet (4-byte header + 25 * 20 = 504 bytes).
const RIP_MAX_RTES_PER_PKT: usize = 25;

#[derive(Debug, Clone)]
struct RipRouteEntry {
    prefix_ip: Ipv4Addr,
    prefix_len: u8,
    prefix: String,
    next_hop: IpAddr,
    metric: u32,
    route_tag: u16,
    learned_from: IpAddr,
    last_updated: Instant,
    garbage_since: Option<Instant>,
    changed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum RipFibAction {
    None,
    Install { prefix: String, gateway: IpAddr },
    Withdraw { prefix: String },
}

/// RFC 2453 RIPv2 routing table with best-metric selection, 120s garbage-collection hold-down,
/// triggered-update tracking, and Split Horizon with Poison Reverse.
#[derive(Debug, Default)]
struct RipTable {
    entries: HashMap<String, RipRouteEntry>,
}

impl RipTable {
    fn process_rte(&mut self, rte: &RipRte, src_ip: IpAddr, now: Instant) -> RipFibAction {
        if rte.metric > 16 || rte.prefix.is_multicast() || rte.prefix.is_loopback() {
            return RipFibAction::None;
        }
        let pfx_len = mask_to_prefix_len(rte.mask);
        if prefix_len_to_mask(pfx_len) != rte.mask {
            return RipFibAction::None;
        }
        let net_ip = v4_network(rte.prefix, pfx_len);
        let pfx = format!("{net_ip}/{pfx_len}");
        let nh_addr = rip_next_hop(rte.next_hop, src_ip);
        let new_metric = rip_metric_after_hop(rte.metric);

        if let Some(entry) = self.entries.get_mut(&pfx) {
            if entry.learned_from == src_ip {
                entry.last_updated = now;
                if new_metric < 16 {
                    let was_poisoned = entry.garbage_since.is_some();
                    entry.garbage_since = None;
                    let moved = entry.next_hop != nh_addr || entry.metric != new_metric || was_poisoned;
                    entry.metric = new_metric;
                    entry.next_hop = nh_addr;
                    entry.route_tag = rte.route_tag;
                    if moved {
                        entry.changed = true;
                        return RipFibAction::Install {
                            prefix: pfx,
                            gateway: nh_addr,
                        };
                    }
                    return RipFibAction::None;
                } else if entry.garbage_since.is_none() {
                    // Peer poisoned this prefix (metric 16): start 120s garbage collection.
                    entry.metric = 16;
                    entry.garbage_since = Some(now);
                    entry.changed = true;
                    return RipFibAction::Withdraw { prefix: pfx };
                }
                return RipFibAction::None;
            }
            // Different neighbor: RFC 2453 §3.9.2 — only adopt if strictly better metric.
            if new_metric < entry.metric {
                entry.next_hop = nh_addr;
                entry.metric = new_metric;
                entry.route_tag = rte.route_tag;
                entry.learned_from = src_ip;
                entry.last_updated = now;
                entry.garbage_since = None;
                entry.changed = true;
                return RipFibAction::Install {
                    prefix: pfx,
                    gateway: nh_addr,
                };
            }
            return RipFibAction::None;
        }

        if new_metric < 16 {
            self.entries.insert(
                pfx.clone(),
                RipRouteEntry {
                    prefix_ip: net_ip,
                    prefix_len: pfx_len,
                    prefix: pfx.clone(),
                    next_hop: nh_addr,
                    metric: new_metric,
                    route_tag: rte.route_tag,
                    learned_from: src_ip,
                    last_updated: now,
                    garbage_since: None,
                    changed: true,
                },
            );
            return RipFibAction::Install {
                prefix: pfx,
                gateway: nh_addr,
            };
        }
        RipFibAction::None
    }

    /// Advance timeout and 120s garbage-collection timers.
    /// Returns prefixes that just timed out and must be withdrawn from the kernel FIB.
    fn tick_timers(&mut self, now: Instant, timeout_dur: Duration) -> Vec<String> {
        let mut newly_expired = Vec::new();
        let gc_dur = Duration::from_secs(RIP_GARBAGE_COLLECTION_SECS);
        for entry in self.entries.values_mut() {
            if entry.garbage_since.is_none() && now.duration_since(entry.last_updated) >= timeout_dur
            {
                entry.metric = 16;
                entry.garbage_since = Some(now);
                entry.changed = true;
                newly_expired.push(entry.prefix.clone());
            }
        }
        self.entries.retain(|_, entry| match entry.garbage_since {
            Some(gc) => now.duration_since(gc) < gc_dur,
            None => true,
        });
        newly_expired
    }

    fn has_changed(&self) -> bool {
        self.entries.values().any(|e| e.changed)
    }

    fn clear_changed(&mut self) {
        for entry in self.entries.values_mut() {
            entry.changed = false;
        }
    }

    /// Build outbound RTEs for a peer (or multicast when `peer_ip` is `None`),
    /// applying Split Horizon with Poison Reverse (RFC 2453 §3.4.3).
    fn build_response_rtes(
        &self,
        local_adv: &[RipRte],
        peer_ip: Option<IpAddr>,
        only_changed: bool,
    ) -> Vec<RipRte> {
        let mut out = Vec::new();
        if !only_changed {
            out.extend_from_slice(local_adv);
        }
        for entry in self.entries.values() {
            if only_changed && !entry.changed {
                continue;
            }
            // RFC 2453 §3.4.3 Split Horizon with Poison Reverse: if sending directly to the
            // neighbor that taught us this route, advertise metric 16 (unreachable).
            let metric = if peer_ip == Some(entry.learned_from) {
                16
            } else {
                entry.metric
            };
            out.push(RipRte {
                route_tag: entry.route_tag,
                prefix: entry.prefix_ip,
                mask: prefix_len_to_mask(entry.prefix_len),
                next_hop: Ipv4Addr::UNSPECIFIED,
                metric,
            });
        }
        out
    }

    fn status_snapshot(&self) -> Vec<RipRouteStatus> {
        let mut out: Vec<RipRouteStatus> = self
            .entries
            .values()
            .filter(|e| e.garbage_since.is_none() && e.metric < 16)
            .map(|e| RipRouteStatus {
                prefix: e.prefix.clone(),
                next_hop: e.next_hop.to_string(),
                metric: e.metric,
                learned_from: e.learned_from.to_string(),
            })
            .collect();
        out.sort_by(|a, b| a.prefix.cmp(&b.prefix));
        out
    }
}

/// Install a RIP-learned route into the kernel FIB, replacing it if the next-hop changed.
///
/// `installed` maps prefix -> the next-hop it is currently installed via, so a later withdrawal
/// targets the exact route this daemon created and never touches one owned by another protocol.
async fn rip_install_route(
    installed: &mut HashMap<String, IpAddr>,
    prefix: &str,
    gateway: IpAddr,
    logger: &LogRingBuffer,
) {
    // RIP re-advertises every update interval; skip the netlink round trip when nothing moved.
    if installed.get(prefix) == Some(&gateway) {
        return;
    }
    if let Some(old_gw) = installed.remove(prefix) {
        let _ = bramble_dataplane::withdraw_dynamic_route_async(
            prefix,
            old_gw,
            bramble_dataplane::RTPROT_RIP,
        )
        .await;
    }
    match bramble_dataplane::install_dynamic_route_async(
        prefix,
        gateway,
        bramble_dataplane::RTPROT_RIP,
    )
    .await
    {
        Ok(()) => {
            installed.insert(prefix.to_owned(), gateway);
        }
        Err(e) => logger.log(
            SyslogLevel::Warning,
            "rip",
            format!("failed to install {prefix} via {gateway}: {e}"),
        ),
    }
}

/// Withdraw a previously installed RIP route (metric 16 received, or the route timed out).
async fn rip_withdraw_route(
    installed: &mut HashMap<String, IpAddr>,
    prefix: &str,
    logger: &LogRingBuffer,
) {
    let Some(gw) = installed.remove(prefix) else {
        return;
    };
    if let Err(e) =
        bramble_dataplane::withdraw_dynamic_route_async(prefix, gw, bramble_dataplane::RTPROT_RIP)
            .await
    {
        logger.log(
            SyslogLevel::Warning,
            "rip",
            format!("failed to withdraw {prefix} via {gw}: {e}"),
        );
    }
}

async fn rip_send_chunked(
    sock: &tokio::net::UdpSocket,
    dest: SocketAddr,
    rtes: &[RipRte],
) {
    if rtes.is_empty() {
        return;
    }
    for chunk in rtes.chunks(RIP_MAX_RTES_PER_PKT) {
        let pkt = RipPacket {
            command: 2,
            version: 2,
            entries: chunk.to_vec(),
        }
        .encode();
        let _ = sock.send_to(&pkt, dest).await;
    }
}

/// Determine active (and non-passive) local IPv4 addresses for RIP based on `rip.interface`,
/// `rip.network`, and `rip.passive_interface`.
async fn rip_active_interface_ips(config: &Config, logger: &LogRingBuffer) -> (Vec<Ipv4Addr>, bool) {
    let rip = &config.routing.rip;
    let runtime = runtime_interface_addrs(logger).await;
    let nets: Vec<(Ipv4Addr, u8)> = rip.network.iter().filter_map(|c| parse_v4_cidr(c)).collect();
    let mut join_ips = Vec::new();
    let mut any_non_passive = false;

    for (ifname, cfg_addrs) in addressable_interfaces(config) {
        let is_passive = rip.passive_interface.iter().any(|p| p == &ifname);
        let iface_explicit = rip.interface.iter().any(|i| i == &ifname);
        let mut addrs = parse_v4_addrs(cfg_addrs);
        if let Some(rt) = runtime.get(&ifname) {
            for a in parse_v4_addrs(rt) {
                if !addrs.iter().any(|(ip, _)| *ip == a.0) {
                    addrs.push(a);
                }
            }
        }
        for (ip, _) in addrs {
            let in_network = nets.iter().any(|&(net, len)| v4_in_cidr(ip, net, len));
            if iface_explicit || in_network {
                join_ips.push(ip);
                if !is_passive {
                    any_non_passive = true;
                }
            }
        }
    }
    // If no interface matched (e.g. neighbor-only unicast config), allow sending unless all
    // configured interfaces were explicitly marked passive.
    if join_ips.is_empty() && rip.passive_interface.is_empty() {
        any_non_passive = true;
    }
    (join_ips, any_non_passive)
}

/// Run the background RIPv2 daemon on UDP/520 (RFC 2453).
pub async fn run_rip_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let rip = &config.routing.rip;
    if rip.network.is_empty() && rip.interface.is_empty() && rip.neighbor.is_empty() {
        return;
    }

    let sock = match tokio::net::UdpSocket::bind(SocketAddr::new(
        IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        RIP_PORT,
    ))
    .await
    {
        Ok(s) => s,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "rip",
                format!("failed to bind UDP/{RIP_PORT}: {e}"),
            );
            return;
        }
    };

    let (join_ips, can_multicast_tx) = rip_active_interface_ips(&config, &logger).await;
    if join_ips.is_empty() {
        let _ = sock.join_multicast_v4(RIP_MCAST_ADDR, Ipv4Addr::UNSPECIFIED);
    } else {
        for ip in &join_ips {
            let _ = sock.join_multicast_v4(RIP_MCAST_ADDR, *ip);
        }
    }

    logger.log(
        SyslogLevel::Info,
        "rip",
        format!(
            "RIPv2 daemon listening on UDP/{RIP_PORT} (update={}s, timeout={}s, gc={}s)",
            rip.update_interval, rip.route_timeout, RIP_GARBAGE_COLLECTION_SECS
        ),
    );

    let mut adv_entries: Vec<RipRte> = rip
        .network
        .iter()
        .filter_map(|c| parse_v4_cidr(c))
        .map(|(ip, pfx)| RipRte {
            route_tag: 0,
            prefix: v4_network(ip, pfx),
            mask: prefix_len_to_mask(pfx),
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 1,
        })
        .collect();
    if rip.default_information_originate {
        adv_entries.push(RipRte {
            route_tag: 0,
            prefix: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 1,
        });
    }

    let req_pkt = RipPacket {
        command: 1,
        version: 2,
        entries: vec![RipRte {
            route_tag: 0,
            prefix: Ipv4Addr::UNSPECIFIED,
            mask: Ipv4Addr::UNSPECIFIED,
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 16,
        }],
    }
    .encode();
    let mcast_dest = SocketAddr::new(IpAddr::V4(RIP_MCAST_ADDR), RIP_PORT);
    if can_multicast_tx {
        let _ = sock.send_to(&req_pkt, mcast_dest).await;
    }
    for nbr in &rip.neighbor {
        if let Ok(ip) = nbr.parse::<IpAddr>() {
            let _ = sock.send_to(&req_pkt, SocketAddr::new(ip, RIP_PORT)).await;
        }
    }

    let mut table = RipTable::default();
    // Prefix -> next-hop for every route this daemon put in the kernel FIB (RTPROT_RIP).
    let mut installed: HashMap<String, IpAddr> = HashMap::new();
    let mut last_update = Instant::now() - Duration::from_secs(u64::from(rip.update_interval));
    let update_dur = Duration::from_secs(u64::from(rip.update_interval).max(1));
    let timeout_dur = Duration::from_secs(u64::from(rip.route_timeout).max(10));
    let mut buf = [0u8; 1500];

    loop {
        let periodic_due = last_update.elapsed() >= update_dur;
        let triggered_due = !periodic_due && table.has_changed();
        if periodic_due || triggered_due {
            if periodic_due {
                last_update = Instant::now();
            }
            let only_changed = !periodic_due;
            if can_multicast_tx {
                let mcast_rtes = table.build_response_rtes(&adv_entries, None, only_changed);
                rip_send_chunked(&sock, mcast_dest, &mcast_rtes).await;
            }
            for nbr in &rip.neighbor {
                if let Ok(ip) = nbr.parse::<IpAddr>() {
                    let peer_rtes = table.build_response_rtes(&adv_entries, Some(ip), only_changed);
                    rip_send_chunked(&sock, SocketAddr::new(ip, RIP_PORT), &peer_rtes).await;
                }
            }
            table.clear_changed();
        }

        if let Ok(Ok((n, src))) =
            tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await
            && let Some(pkt) = RipPacket::decode(&buf[..n])
        {
            if pkt.command == 1 {
                let peer_rtes = table.build_response_rtes(&adv_entries, Some(src.ip()), false);
                rip_send_chunked(&sock, src, &peer_rtes).await;
            } else if pkt.command == 2 {
                let now = Instant::now();
                for rte in &pkt.entries {
                    match table.process_rte(rte, src.ip(), now) {
                        RipFibAction::Install { prefix, gateway } => {
                            rip_install_route(&mut installed, &prefix, gateway, &logger).await;
                        }
                        RipFibAction::Withdraw { prefix } => {
                            rip_withdraw_route(&mut installed, &prefix, &logger).await;
                        }
                        RipFibAction::None => {}
                    }
                }
            }
        }

        let now = Instant::now();
        let expired = table.tick_timers(now, timeout_dur);
        for pfx in &expired {
            rip_withdraw_route(&mut installed, pfx, &logger).await;
        }
        if !expired.is_empty() {
            logger.log(
                SyslogLevel::Notice,
                "rip",
                format!(
                    "{} route(s) timed out, withdrawn from FIB (120s garbage-collection started)",
                    expired.len()
                ),
            );
        }
        status.set_rip(table.status_snapshot());
    }
}

pub fn format_rip_routes(config: &Config, status: &DynamicRoutingStatus) -> String {
    let rip = &config.routing.rip;
    if rip.network.is_empty() && rip.interface.is_empty() && rip.neighbor.is_empty() {
        return "RIP is not configured.\n".into();
    }
    let routes = status.snapshot().rip_routes;
    if routes.is_empty() {
        return format!(
            "RIPv2 active (update={}s, timeout={}s); no remote routes learned.\n",
            rip.update_interval, rip.route_timeout
        );
    }
    let mut out = String::new();
    writeln!(
        out,
        "{:<20} {:<18} {:>6} {}",
        "Network", "Next Hop", "Metric", "From"
    )
    .ok();
    for r in routes {
        writeln!(
            out,
            "{:<20} {:<18} {:>6} {}",
            r.prefix, r.next_hop, r.metric, r.learned_from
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

        // BFD RFC 5880 codec + Down -> Init -> Up -> Down FSM
        let mut fsm = BfdSessionFsm::new(0x11223344, 100, 100, 3);
        let raw_bfd = encode_bfd_control(&fsm.build_tx());
        let dec_bfd = decode_bfd_control(&raw_bfd).expect("valid BFD");
        assert_eq!(dec_bfd.state, BfdState::Down);
        let t0 = Instant::now();
        let peer_down = BfdControlPacket {
            my_disc: 0xAABBCCDD,
            your_disc: 0,
            state: BfdState::Down,
            ..dec_bfd.clone()
        };
        assert_eq!(fsm.on_rx(&peer_down, t0), Some(BfdState::Init));
        let peer_init = BfdControlPacket {
            state: BfdState::Init,
            your_disc: fsm.my_disc,
            ..peer_down
        };
        assert_eq!(fsm.on_rx(&peer_init, t0), Some(BfdState::Up));
        assert_eq!(
            fsm.on_tick(t0 + fsm.detect_time() + Duration::from_millis(10)),
            Some(BfdState::Down)
        );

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
    fn ospf_hello_and_ipv6_ra_dhcpv6_pd_roundtrip() {
        let hello = encode_ospf_hello(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(0, 0, 0, 0),
            Ipv4Addr::new(255, 255, 255, 0),
            10,
            40,
            &[Ipv4Addr::new(2, 2, 2, 2)],
        );
        assert_eq!(rfc1071_checksum(&hello), 0);
        assert_eq!(
            decode_ospf_hello(&hello),
            Some((Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(0, 0, 0, 0)))
        );
        assert_eq!(
            decode_ospf_hello_neighbors(&hello),
            vec![Ipv4Addr::new(2, 2, 2, 2)]
        );

        let ra = build_ipv6_ra_packet(
            false,
            true,
            &[("2001:db8:1::".parse().unwrap(), 64)],
            &["2001:db8:1::1".parse().unwrap()],
        );
        assert_eq!(ra[0], 134);
        assert_eq!(ra.len(), 16 + 32 + 24);

        let sol = build_dhcpv6_solicit_pd([1, 2, 3], b"bramble-duid", 56);
        assert_eq!(sol[0], 1);
        assert_eq!(
            parse_dhcpv6_ia_pd(&sol),
            Some((Ipv6Addr::UNSPECIFIED, 56))
        );
    }

    #[test]
    fn ipv6_ra_sll_rs_and_dhcpv6_pd_state_machine_codecs() {
        let mac = [0x02, 0x42, 0x52, 0x4D, 0x00, 0x10];
        let ra = build_ipv6_ra_packet_with_sll(
            true,
            true,
            &[("2001:db8:abcd::".parse().unwrap(), 64)],
            &["2001:db8:abcd::1".parse().unwrap()],
            Some(mac),
            1800,
        );
        assert_eq!(ra[0], 134);
        assert_eq!(ra[5], 0xC0); // M=1, O=1
        assert_eq!(u16::from_be_bytes([ra[6], ra[7]]), 1800);
        // SLL option right after 16-byte RA header
        assert_eq!(ra[16], 1);
        assert_eq!(ra[17], 1);
        assert_eq!(&ra[18..24], &mac);
        assert_eq!(ra.len(), 16 + 8 + 32 + 24);

        // Router Solicitation validation
        let mut rs = vec![133u8, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_ipv6_rs_packet(&rs));
        rs[0] = 134;
        assert!(!parse_ipv6_rs_packet(&rs));
        assert!(!parse_ipv6_rs_packet(&[133, 0, 0]));

        // DUID-LL & REQUEST/RENEW/REBIND + parse_dhcpv6_message
        let duid = build_dhcpv6_duid_ll(mac);
        assert_eq!(&duid[..4], &[0, 3, 0, 1]);
        assert_eq!(&duid[4..10], &mac);

        let sid = b"isp-server-duid";
        let req = build_dhcpv6_request_pd(
            DHCPV6_MSG_REQUEST,
            [0xAA, 0xBB, 0xCC],
            &duid,
            Some(sid),
            42,
            "2001:db8:1200::".parse().unwrap(),
            56,
            100,
        );
        let parsed = parse_dhcpv6_message(&req).expect("parsed REQUEST");
        assert_eq!(parsed.msg_type, DHCPV6_MSG_REQUEST);
        assert_eq!(parsed.xid, [0xAA, 0xBB, 0xCC]);
        assert_eq!(parsed.client_id.as_deref(), Some(duid.as_slice()));
        assert_eq!(parsed.server_id.as_deref(), Some(sid.as_slice()));
        assert_eq!(parsed.iaid, 42);
        assert_eq!(parsed.prefixes.len(), 1);
        assert_eq!(parsed.prefixes[0].prefix_len, 56);
        assert_eq!(
            parsed.prefixes[0].prefix,
            "2001:db8:1200::".parse::<Ipv6Addr>().unwrap()
        );

        // REBIND omits SERVERID
        let reb = build_dhcpv6_request_pd(
            DHCPV6_MSG_REBIND,
            [1, 2, 3],
            &duid,
            None,
            42,
            "2001:db8:1200::".parse().unwrap(),
            56,
            0,
        );
        let parsed_reb = parse_dhcpv6_message(&reb).expect("parsed REBIND");
        assert_eq!(parsed_reb.msg_type, DHCPV6_MSG_REBIND);
        assert!(parsed_reb.server_id.is_none());

        // Subnet derivation from /56 and /64
        assert_eq!(
            derive_delegated_subnet("2001:db8:1200::".parse().unwrap(), 56, 5),
            Some(("2001:db8:1200:5::".parse().unwrap(), 64))
        );
        assert_eq!(
            derive_delegated_subnet("2001:db8:1200::".parse().unwrap(), 64, 0),
            Some(("2001:db8:1200::".parse().unwrap(), 64))
        );
        assert_eq!(
            derive_delegated_subnet("2001:db8:1200::".parse().unwrap(), 64, 1),
            None
        );
    }

    #[test]
    fn ripv2_packet_roundtrip() {
        let pkt = RipPacket {
            command: 2,
            version: 2,
            entries: vec![RipRte {
                route_tag: 0,
                prefix: Ipv4Addr::new(10, 20, 0, 0),
                mask: Ipv4Addr::new(255, 255, 0, 0),
                next_hop: Ipv4Addr::new(192, 0, 2, 1),
                metric: 2,
            }],
        };
        let raw = pkt.encode();
        assert_eq!(raw.len(), 24);
        assert_eq!(RipPacket::decode(&raw), Some(pkt));
    }

    #[test]
    fn rip_next_hop_and_metric_rules() {
        let src: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));

        // A zero next-hop means "via the sender".
        assert_eq!(rip_next_hop(Ipv4Addr::UNSPECIFIED, src), src);
        // A third-party next-hop is used verbatim.
        assert_eq!(
            rip_next_hop(Ipv4Addr::new(10, 0, 0, 9), src),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 9))
        );

        // Hop count increments...
        assert_eq!(rip_metric_after_hop(1), 2);
        assert_eq!(rip_metric_after_hop(14), 15);
        // ...and saturates at infinity rather than wrapping.
        assert_eq!(rip_metric_after_hop(15), 16);
        assert_eq!(rip_metric_after_hop(16), 16);
        assert_eq!(rip_metric_after_hop(u32::MAX), 16);
    }

    #[test]
    fn rip_table_best_metric_poison_reverse_and_garbage_collection() {
        let peer_a: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let peer_b: IpAddr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        let rte_m2 = RipRte {
            route_tag: 0,
            prefix: Ipv4Addr::new(192, 168, 50, 0),
            mask: Ipv4Addr::new(255, 255, 255, 0),
            next_hop: Ipv4Addr::UNSPECIFIED,
            metric: 1, // becomes 2 after hop
        };
        let rte_m5 = RipRte {
            metric: 4, // becomes 5 after hop
            ..rte_m2.clone()
        };

        let mut table = RipTable::default();
        let t0 = Instant::now();
        assert_eq!(
            table.process_rte(&rte_m2, peer_a, t0),
            RipFibAction::Install {
                prefix: "192.168.50.0/24".into(),
                gateway: peer_a,
            }
        );

        // Worse metric from peer_b must NOT overwrite peer_a's metric 2 route.
        assert_eq!(table.process_rte(&rte_m5, peer_b, t0), RipFibAction::None);
        assert_eq!(table.status_snapshot()[0].metric, 2);
        assert_eq!(table.status_snapshot()[0].learned_from, "10.0.0.1");

        // Split Horizon with Poison Reverse: peer_a gets metric 16; peer_b gets metric 2.
        let to_a = table.build_response_rtes(&[], Some(peer_a), false);
        assert_eq!(to_a.len(), 1);
        assert_eq!(to_a[0].metric, 16);
        let to_b = table.build_response_rtes(&[], Some(peer_b), false);
        assert_eq!(to_b.len(), 1);
        assert_eq!(to_b[0].metric, 2);

        // Triggered update flag clears on clear_changed.
        assert!(table.has_changed());
        table.clear_changed();
        assert!(!table.has_changed());

        // Timeout starts 120s garbage collection: withdraws from FIB, stays poisoned in table.
        let t1 = t0 + Duration::from_secs(180);
        let expired = table.tick_timers(t1, Duration::from_secs(180));
        assert_eq!(expired, vec!["192.168.50.0/24".to_owned()]);
        assert!(table.status_snapshot().is_empty());
        assert!(table.has_changed());
        let trig = table.build_response_rtes(&[], Some(peer_b), true);
        assert_eq!(trig.len(), 1);
        assert_eq!(trig[0].metric, 16);

        // After 120s garbage collection, entry is purged completely.
        let t2 = t1 + Duration::from_secs(RIP_GARBAGE_COLLECTION_SECS);
        let expired2 = table.tick_timers(t2, Duration::from_secs(180));
        assert!(expired2.is_empty());
        assert!(table.entries.is_empty());
    }

    #[test]
    fn ospf_lsu_roundtrip() {
        let lsa = OspfLsa::build(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::new(10, 10, 1, 1),
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(10, 10, 1, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: 3,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(172, 30, 19, 2),
                        link_data: Ipv4Addr::new(172, 30, 19, 1),
                        link_type: 2,
                        metric: 10,
                    },
                ],
            },
        );
        let pkt = encode_ospf_lsu_lsas(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            &[lsa.clone()],
        );
        assert_eq!(rfc1071_checksum(&pkt), 0);
        let (rid, aid, decoded) = decode_ospf_lsu_lsas(&pkt).unwrap();
        assert_eq!(rid, Ipv4Addr::new(10, 10, 1, 1));
        assert_eq!(aid, Ipv4Addr::UNSPECIFIED);
        assert_eq!(decoded, vec![lsa]);

        // A Hello packet must never be mistaken for an LSU.
        let hello = encode_ospf_hello(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(255, 255, 255, 0),
            10,
            40,
            &[],
        );
        assert_eq!(decode_ospf_lsu_lsas(&hello), None);
    }

    #[test]
    fn ospf_rfc2328_dr_election_dd_lsr_and_spf() {
        // DR/BDR election: highest priority/router-id wins.
        let (dr, bdr) = elect_dr_bdr(&[
            (
                Ipv4Addr::new(172, 30, 19, 1),
                Ipv4Addr::new(10, 10, 1, 1),
                1,
                Ipv4Addr::UNSPECIFIED,
                Ipv4Addr::UNSPECIFIED,
            ),
            (
                Ipv4Addr::new(172, 30, 19, 2),
                Ipv4Addr::new(10, 10, 2, 1),
                1,
                Ipv4Addr::new(172, 30, 19, 2),
                Ipv4Addr::UNSPECIFIED,
            ),
        ]);
        assert_eq!(dr, Ipv4Addr::new(172, 30, 19, 2));
        assert_eq!(bdr, Ipv4Addr::new(172, 30, 19, 1));

        // 3-router cold-start broadcast segment (none claiming DR/BDR yet):
        // RFC 2328 §9.4 step 4 second pass MUST produce distinct DR and BDR!
        let r1 = Ipv4Addr::new(10, 0, 0, 1);
        let r2 = Ipv4Addr::new(10, 0, 0, 2);
        let r3 = Ipv4Addr::new(10, 0, 0, 3);
        let (dr3, bdr3) = elect_dr_bdr(&[
            (r1, r1, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r2, r2, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r3, r3, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        ]);
        assert_eq!(dr3, r3);
        assert_eq!(bdr3, r2);
        // Two DROther routers (e.g. r1 and a 4th router r0) must stay 2-Way; DR/BDR form Full.
        let r0 = Ipv4Addr::new(10, 0, 0, 0);
        assert!(!should_form_ospf_adjacency(r1, r0, dr3, bdr3));
        assert!(should_form_ospf_adjacency(r1, dr3, dr3, bdr3));
        assert!(should_form_ospf_adjacency(r1, bdr3, dr3, bdr3));
        assert!(should_form_ospf_adjacency(dr3, bdr3, dr3, bdr3));
        assert!(!should_form_ospf_adjacency(
            r1,
            r2,
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::UNSPECIFIED
        ));

        // Lone router on a broadcast segment becomes DR with BDR = 0.0.0.0 (not self).
        let (dr_lone, bdr_lone) =
            elect_dr_bdr(&[(r1, r1, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)]);
        assert_eq!(dr_lone, r1);
        assert_eq!(bdr_lone, Ipv4Addr::UNSPECIFIED);

        // Priority-0 router is ineligible (always DROther).
        let (dr_p0, bdr_p0) = elect_dr_bdr(&[
            (r1, r1, 0, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r2, r2, 1, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
        ]);
        assert_eq!(dr_p0, r2);
        assert_eq!(bdr_p0, Ipv4Addr::UNSPECIFIED);

        // Non-preemption: higher-priority r3 joining an existing segment with r1=DR, r2=BDR.
        let (dr_np, bdr_np) = elect_dr_bdr(&[
            (r3, r3, 100, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED),
            (r1, r1, 1, r1, r2),
            (r2, r2, 1, r1, r2),
        ]);
        assert_eq!(dr_np, r1);
        assert_eq!(bdr_np, r2);

        // DR failover: r1 (DR) disappears; r2 (claiming BDR) promotes to DR and r3 becomes BDR.
        let (dr_fail, bdr_fail) = elect_dr_bdr(&[
            (r2, r2, 1, r1, r2),
            (r3, r3, 100, r1, r2),
        ]);
        assert_eq!(dr_fail, r2);
        assert_eq!(bdr_fail, r3);

        // DD and LSR roundtrips
        let hdr = OspfLsaHeader {
            ls_age: 1,
            options: 0x02,
            ls_type: 1,
            ls_id: Ipv4Addr::new(10, 10, 1, 1),
            adv_router: Ipv4Addr::new(10, 10, 1, 1),
            ls_seq: OSPF_INITIAL_SEQ,
            ls_checksum: [0x12, 0x34],
            length: 36,
        };
        let dd = encode_ospf_dd(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            1500,
            0x07,
            42,
            &[hdr.clone()],
        );
        let (_, _, _, dd_body) = validate_ospf_packet(&dd, Ipv4Addr::UNSPECIFIED).unwrap();
        let parsed_dd = decode_ospf_dd_body(dd_body).unwrap();
        assert_eq!(parsed_dd.seq, 42);
        assert_eq!(parsed_dd.headers, vec![hdr]);

        // Multi-hop SPF over Transit Network-LSA + R1 -> R2 -> R3:
        // R1 (10.10.1.1) <-> Transit DR (172.30.19.2, R2=10.10.2.1) <-> P2P R3 (10.10.3.1, stub 10.10.3.0/24)
        let mut db = OspfLsdb::default();
        let r1 = Ipv4Addr::new(10, 10, 1, 1);
        let r2 = Ipv4Addr::new(10, 10, 2, 1);
        let r3 = Ipv4Addr::new(10, 10, 3, 1);
        let dr_ip = Ipv4Addr::new(172, 30, 19, 2);

        db.install(OspfLsa::build(
            r1,
            r1,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![
                    OspfRouterLink {
                        link_id: dr_ip,
                        link_data: Ipv4Addr::new(172, 30, 19, 1),
                        link_type: 2,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(10, 10, 1, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: 3,
                        metric: 10,
                    },
                ],
            },
        ));
        db.install(OspfLsa::build(
            dr_ip,
            r2,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Network {
                netmask: Ipv4Addr::new(255, 255, 255, 0),
                attached_routers: vec![r1, r2],
            },
        ));
        db.install(OspfLsa::build(
            r2,
            r2,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![
                    OspfRouterLink {
                        link_id: dr_ip,
                        link_data: dr_ip,
                        link_type: 2,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: r3,
                        link_data: Ipv4Addr::new(10, 99, 0, 1),
                        link_type: 1,
                        metric: 10,
                    },
                    OspfRouterLink {
                        link_id: Ipv4Addr::new(10, 10, 2, 0),
                        link_data: Ipv4Addr::new(255, 255, 255, 0),
                        link_type: 3,
                        metric: 10,
                    },
                ],
            },
        ));
        db.install(OspfLsa::build(
            r3,
            r3,
            OSPF_INITIAL_SEQ,
            OspfLsaBody::Router {
                flags: 0,
                links: vec![OspfRouterLink {
                    link_id: Ipv4Addr::new(10, 10, 3, 0),
                    link_data: Ipv4Addr::new(255, 255, 255, 0),
                    link_type: 3,
                    metric: 10,
                }],
            },
        ));

        let direct = HashMap::from([(r2, dr_ip)]);
        let local = vec![
            (Ipv4Addr::new(172, 30, 19, 0), 24),
            (Ipv4Addr::new(10, 10, 1, 0), 24),
        ];
        let routes = db.compute_spf(r1, &direct, &local);
        assert_eq!(
            routes,
            vec![
                (Ipv4Addr::new(10, 10, 2, 0), 24, dr_ip),
                (Ipv4Addr::new(10, 10, 3, 0), 24, dr_ip),
            ]
        );
    }

    #[test]
    fn ospf_cidr_helpers() {
        assert_eq!(
            v4_network(Ipv4Addr::new(10, 10, 1, 1), 24),
            Ipv4Addr::new(10, 10, 1, 0)
        );
        assert!(v4_in_cidr(
            Ipv4Addr::new(10, 10, 1, 1),
            Ipv4Addr::new(10, 10, 1, 0),
            24
        ));
        assert!(!v4_in_cidr(
            Ipv4Addr::new(10, 10, 2, 1),
            Ipv4Addr::new(10, 10, 1, 0),
            24
        ));
        assert_eq!(
            v4_network(Ipv4Addr::new(172, 30, 19, 5), 0),
            Ipv4Addr::new(0, 0, 0, 0)
        );
    }

    #[test]
    fn ospf_slave_acks_final_master_dd_with_m_clear() {
        let our_rid = Ipv4Addr::new(10, 10, 1, 1);
        let master_rid = Ipv4Addr::new(10, 10, 3, 1);
        let db = OspfLsdb::default();
        let mut rfc_st = OspfNbrRfcState::default();
        let mut state = OspfNbrState::ExStart;

        // 1. Master sends ExStart (I=1, M=1, MS=1) with seq=100.
        let exstart = OspfDdParsed {
            flags: 0x07,
            seq: 100,
            headers: Vec::new(),
        };
        let out1 = step_ospf_dd(our_rid, master_rid, &exstart, &db, &mut rfc_st, &mut state);
        assert!(!rfc_st.is_master);
        assert_eq!(state, OspfNbrState::Exchange);
        assert_eq!(out1.send_dd_ack, Some((0x00, 100, Vec::new())));
        assert!(!out1.reached_full);

        // 2. Master sends final DD (I=0, M=0, MS=1) with seq=101.
        // Slave must still reply with DD ACK (flags=0x00, seq=101) so Master exits Exchange.
        let final_dd = OspfDdParsed {
            flags: 0x01,
            seq: 101,
            headers: Vec::new(),
        };
        let out2 = step_ospf_dd(our_rid, master_rid, &final_dd, &db, &mut rfc_st, &mut state);
        assert_eq!(state, OspfNbrState::Full);
        assert!(out2.reached_full);
        assert_eq!(rfc_st.dd_seq, 101);
        assert_eq!(out2.send_dd_ack, Some((0x00, 101, Vec::new())));

        // 3. Duplicate final DD retransmit still gets ACKed without re-triggering reached_full.
        let out3 = step_ospf_dd(our_rid, master_rid, &final_dd, &db, &mut rfc_st, &mut state);
        assert!(!out3.reached_full);
        assert_eq!(out3.send_dd_ack, Some((0x00, 101, Vec::new())));
    }

    /// Build a config with one OSPF area covering `network`, and the given interface addresses.
    fn ospf_config(network: &str, eth: &[(&str, &[&str])]) -> Config {
        let mut cfg = Config::default();
        cfg.routing.ospf.router_id = Some("10.0.0.1".into());
        cfg.routing
            .ospf
            .area
            .entry("0.0.0.0".into())
            .or_default()
            .network
            .push(network.to_owned());
        for (name, addrs) in eth {
            let e = cfg
                .interfaces
                .ethernet
                .entry((*name).to_owned())
                .or_default();
            e.address = addrs.iter().map(|a| (*a).to_owned()).collect();
        }
        cfg
    }

    fn names(ifaces: &[OspfIface]) -> Vec<String> {
        ifaces.iter().map(|i| i.ifname.clone()).collect()
    }

    #[test]
    fn a_static_address_inside_the_area_network_enables_the_interface() {
        let cfg = ospf_config("10.10.0.0/24", &[("eth1", &["10.10.0.4/24"])]);
        let got = ospf_enabled_interfaces(&cfg, &HashMap::new());
        assert_eq!(names(&got), vec!["eth1"]);
        assert_eq!(got[0].local_ip, Ipv4Addr::new(10, 10, 0, 4));
        assert_eq!(got[0].prefix_len, 24);
    }

    /// A `dhcp` interface has no address in the configuration at all -- its lease lives in the
    /// kernel and is never written back -- so matching on configuration alone left it
    /// permanently out of OSPF whatever `network` statement was written.
    #[test]
    fn a_dhcp_interface_is_enabled_from_its_runtime_address() {
        let cfg = ospf_config("192.0.2.0/24", &[("eth0", &["dhcp"])]);

        assert!(
            ospf_enabled_interfaces(&cfg, &HashMap::new()).is_empty(),
            "with no runtime addresses there is nothing to match"
        );

        let runtime = HashMap::from([("eth0".to_owned(), vec!["192.0.2.37/24".to_owned()])]);
        let got = ospf_enabled_interfaces(&cfg, &runtime);
        assert_eq!(names(&got), vec!["eth0"]);
        assert_eq!(got[0].local_ip, Ipv4Addr::new(192, 0, 2, 37));
    }

    #[test]
    fn a_runtime_address_outside_the_area_network_does_not_enable_the_interface() {
        let cfg = ospf_config("10.10.0.0/24", &[("eth0", &["dhcp"])]);
        let runtime = HashMap::from([("eth0".to_owned(), vec!["192.0.2.37/24".to_owned()])]);
        assert!(ospf_enabled_interfaces(&cfg, &runtime).is_empty());
    }

    #[test]
    fn vlan_bonding_and_bridge_interfaces_are_eligible() {
        let mut cfg = ospf_config("10.10.0.0/24", &[("eth0", &["10.10.0.1/24"])]);
        cfg.interfaces
            .ethernet
            .get_mut("eth0")
            .unwrap()
            .vif
            .entry(201)
            .or_default()
            .address = vec!["10.10.0.2/24".into()];
        cfg.interfaces
            .bonding
            .entry("bond0".into())
            .or_default()
            .address = vec!["10.10.0.3/24".into()];
        cfg.interfaces
            .bonding
            .get_mut("bond0")
            .unwrap()
            .vif
            .entry(10)
            .or_default()
            .address = vec!["10.10.0.4/24".into()];
        cfg.interfaces
            .bridge
            .entry("br0".into())
            .or_default()
            .address = vec!["10.10.0.5/24".into()];

        let got = names(&ospf_enabled_interfaces(&cfg, &HashMap::new()));
        for want in ["eth0", "eth0.201", "bond0", "bond0.10", "br0"] {
            assert!(got.contains(&want.to_owned()), "{want} missing from {got:?}");
        }
    }

    #[test]
    fn a_disabled_interface_or_vif_is_skipped() {
        let mut cfg = ospf_config("10.10.0.0/24", &[("eth0", &["10.10.0.1/24"])]);
        cfg.interfaces
            .ethernet
            .get_mut("eth0")
            .unwrap()
            .vif
            .entry(201)
            .or_default()
            .address = vec!["10.10.0.2/24".into()];
        cfg.interfaces
            .ethernet
            .get_mut("eth0")
            .unwrap()
            .vif
            .get_mut(&201)
            .unwrap()
            .disable = true;
        assert_eq!(
            names(&ospf_enabled_interfaces(&cfg, &HashMap::new())),
            vec!["eth0"]
        );

        cfg.interfaces.ethernet.get_mut("eth0").unwrap().disable = true;
        assert!(ospf_enabled_interfaces(&cfg, &HashMap::new()).is_empty());
    }

    /// A static address also appears in the kernel's list, and two `network` statements can
    /// cover the same address. Either would otherwise open a second socket and double the hellos.
    #[test]
    fn an_interface_is_enabled_once_even_when_matched_twice() {
        let mut cfg = ospf_config("10.10.0.0/24", &[("eth1", &["10.10.0.4/24"])]);
        cfg.routing
            .ospf
            .area
            .get_mut("0.0.0.0")
            .unwrap()
            .network
            .push("10.10.0.0/16".into());
        let runtime = HashMap::from([("eth1".to_owned(), vec!["10.10.0.4/24".to_owned()])]);
        assert_eq!(names(&ospf_enabled_interfaces(&cfg, &runtime)), vec!["eth1"]);
    }

    /// The daemon re-evaluates on a timer and acts only when the answer changes, so the
    /// comparison it makes has to notice a late DHCP lease and ignore a steady state.
    #[test]
    fn the_enabled_set_changes_only_when_an_address_appears_or_moves() {
        let cfg = ospf_config("192.0.2.0/24", &[("eth0", &["dhcp"])]);
        let none = HashMap::new();
        let leased = HashMap::from([("eth0".to_owned(), vec!["192.0.2.37/24".to_owned()])]);
        let renumbered = HashMap::from([("eth0".to_owned(), vec!["192.0.2.38/24".to_owned()])]);

        let before = ospf_enabled_interfaces(&cfg, &none);
        let after = ospf_enabled_interfaces(&cfg, &leased);
        assert_ne!(before, after, "a lease arriving must be seen as a change");
        assert_eq!(
            after,
            ospf_enabled_interfaces(&cfg, &leased),
            "a steady state must not look like a change, or the daemon respawns every tick"
        );
        assert_ne!(
            after,
            ospf_enabled_interfaces(&cfg, &renumbered),
            "the same interface on a new address must be seen as a change"
        );
    }

    #[tokio::test]
    async fn dropping_an_interface_forgets_its_neighbours_and_their_routes() {
        let neighbors: OspfNeighborMap = Arc::new(Mutex::new(HashMap::new()));
        let learned: OspfLearnedRoutes = Arc::new(Mutex::new(HashMap::new()));
        let status = DynamicRoutingStatus::default();
        let logger = LogRingBuffer::new(16);

        let gone_nbr = Ipv4Addr::new(192, 0, 2, 9);
        let kept_nbr = Ipv4Addr::new(10, 10, 0, 2);
        {
            let mut g = neighbors.lock().unwrap();
            for (ifname, ip) in [("eth0", gone_nbr), ("eth1", kept_nbr)] {
                g.insert(
                    (ifname.to_owned(), ip),
                    OspfNeighborEntry {
                        router_id: ip,
                        area: Ipv4Addr::UNSPECIFIED,
                        state: OspfNbrState::Full,
                        last_seen: Instant::now(),
                    },
                );
            }
            let mut l = learned.lock().unwrap();
            l.insert(
                ("eth0".to_owned(), gone_nbr),
                vec![(Ipv4Addr::new(10, 10, 9, 0), 24)],
            );
            l.insert(
                ("eth1".to_owned(), kept_nbr),
                vec![(Ipv4Addr::new(10, 10, 2, 0), 24)],
            );
        }

        drop_interface_state("eth0", &neighbors, &learned, &status, &logger).await;

        let n = neighbors.lock().unwrap();
        assert!(!n.contains_key(&("eth0".to_owned(), gone_nbr)));
        assert!(
            n.contains_key(&("eth1".to_owned(), kept_nbr)),
            "an unrelated interface must be left alone"
        );
        let l = learned.lock().unwrap();
        assert!(!l.contains_key(&("eth0".to_owned(), gone_nbr)));
        assert!(l.contains_key(&("eth1".to_owned(), kept_nbr)));
        assert_eq!(status.snapshot().ospf_neighbors.len(), 1);
    }

    /// WireGuard carries no multicast, so an OSPF socket there could never hear a hello.
    #[test]
    fn wireguard_interfaces_are_not_eligible() {
        let mut cfg = ospf_config("10.20.0.0/24", &[]);
        cfg.interfaces
            .wireguard
            .entry("wg0".into())
            .or_default()
            .address = vec!["10.20.0.1/24".into()];
        assert!(ospf_enabled_interfaces(&cfg, &HashMap::new()).is_empty());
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
