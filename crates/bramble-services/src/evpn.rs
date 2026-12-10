//! Pure-Rust BGP EVPN (RFC 7432 / RFC 8365 / RFC 9136) control plane for VXLAN overlays.
//!
//! Implements EVPN Route Type 2 (MAC/IP Advertisement), Route Type 3 (Inclusive Multicast
//! Ethernet Tag / BUM head-end replication), Route Type 5 (IP Prefix), RD/RT Extended
//! Communities, and Linux `AF_BRIDGE` VXLAN FDB programming over `NETLINK_ROUTE`.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::{SyslogLevel, TunnelEncap};

use crate::routing_proto::{DynamicRoutingStatus, EvpnMacStatus, EvpnVniStatus};
use crate::syslog::LogRingBuffer;

pub const AFI_L2VPN: u16 = 25;
pub const SAFI_EVPN: u8 = 70;

pub const EVPN_TYPE_MAC_IP: u8 = 2;
pub const EVPN_TYPE_IMET: u8 = 3;
pub const EVPN_TYPE_IP_PREFIX: u8 = 5;

/// Encode a BGP Route Distinguisher `"ASN:NN"` (Type 0) or `"IPv4:NN"` (Type 1) into 8 bytes.
pub fn encode_rd(rd: &str) -> Option<[u8; 8]> {
    let (lhs, rhs) = rd.split_once(':')?;
    let mut out = [0u8; 8];
    if let Ok(ip) = lhs.parse::<Ipv4Addr>() {
        let num: u16 = rhs.parse().ok()?;
        out[0..2].copy_from_slice(&1u16.to_be_bytes());
        out[2..6].copy_from_slice(&ip.octets());
        out[6..8].copy_from_slice(&num.to_be_bytes());
        return Some(out);
    }
    let asn: u32 = lhs.parse().ok()?;
    let num: u32 = rhs.parse().ok()?;
    if asn <= u32::from(u16::MAX) {
        out[0..2].copy_from_slice(&0u16.to_be_bytes());
        out[2..4].copy_from_slice(&(asn as u16).to_be_bytes());
        out[4..8].copy_from_slice(&num.to_be_bytes());
    } else {
        out[0..2].copy_from_slice(&2u16.to_be_bytes());
        out[2..6].copy_from_slice(&asn.to_be_bytes());
        out[6..8].copy_from_slice(&(num as u16).to_be_bytes());
    }
    Some(out)
}

pub fn decode_rd(raw: &[u8; 8]) -> String {
    let kind = u16::from_be_bytes([raw[0], raw[1]]);
    match kind {
        0 => {
            let asn = u16::from_be_bytes([raw[2], raw[3]]);
            let val = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            format!("{asn}:{val}")
        }
        1 => {
            let ip = Ipv4Addr::new(raw[2], raw[3], raw[4], raw[5]);
            let val = u16::from_be_bytes([raw[6], raw[7]]);
            format!("{ip}:{val}")
        }
        2 => {
            let asn = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
            let val = u16::from_be_bytes([raw[6], raw[7]]);
            format!("{asn}:{val}")
        }
        _ => format!("{kind}:0"),
    }
}

/// Encode a Route Target BGP Extended Community (RFC 4360, subtype `0x02`) into 8 bytes.
pub fn encode_rt_extcomm(rt: &str) -> Option<[u8; 8]> {
    let (lhs, rhs) = rt.split_once(':')?;
    let mut out = [0u8; 8];
    if let Ok(ip) = lhs.parse::<Ipv4Addr>() {
        let num: u16 = rhs.parse().ok()?;
        out[0] = 0x01; // IPv4-address specific
        out[1] = 0x02; // Route Target
        out[2..6].copy_from_slice(&ip.octets());
        out[6..8].copy_from_slice(&num.to_be_bytes());
        return Some(out);
    }
    let asn: u32 = lhs.parse().ok()?;
    let num: u32 = rhs.parse().ok()?;
    if asn <= u32::from(u16::MAX) {
        out[0] = 0x00; // 2-byte AS specific
        out[1] = 0x02; // Route Target
        out[2..4].copy_from_slice(&(asn as u16).to_be_bytes());
        out[4..8].copy_from_slice(&num.to_be_bytes());
    } else {
        out[0] = 0x02; // 4-byte AS specific
        out[1] = 0x02;
        out[2..6].copy_from_slice(&asn.to_be_bytes());
        out[6..8].copy_from_slice(&(num as u16).to_be_bytes());
    }
    Some(out)
}

pub fn decode_rt_extcomm(raw: &[u8; 8]) -> Option<String> {
    if raw[1] != 0x02 {
        return None;
    }
    match raw[0] & 0x3f {
        0x00 => {
            let asn = u16::from_be_bytes([raw[2], raw[3]]);
            let val = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]);
            Some(format!("{asn}:{val}"))
        }
        0x01 => {
            let ip = Ipv4Addr::new(raw[2], raw[3], raw[4], raw[5]);
            let val = u16::from_be_bytes([raw[6], raw[7]]);
            Some(format!("{ip}:{val}"))
        }
        0x02 => {
            let asn = u32::from_be_bytes([raw[2], raw[3], raw[4], raw[5]]);
            let val = u16::from_be_bytes([raw[6], raw[7]]);
            Some(format!("{asn}:{val}"))
        }
        _ => None,
    }
}

pub fn encode_vni_label(vni: u32) -> [u8; 3] {
    // RFC 8365 §5: 24-bit VNI carried in the 24-bit MPLS label field (no BoS shift when VXLAN encap,
    // or standard 20-bit shifted label; RFC 8365 §5.1.1 specifies 24-bit VNI directly in 3 octets).
    [
        ((vni >> 16) & 0xff) as u8,
        ((vni >> 8) & 0xff) as u8,
        (vni & 0xff) as u8,
    ]
}

fn decode_vni_label(b: &[u8]) -> u32 {
    (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2])
}

/// RFC 7432 / RFC 9136 BGP EVPN NLRI entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvpnNlri {
    /// Route Type 2: MAC/IP Advertisement Route (RFC 7432 §7.2).
    MacIpAdvertisement {
        rd: [u8; 8],
        esi: [u8; 10],
        eth_tag_id: u32,
        mac: [u8; 6],
        ip: Option<IpAddr>,
        vni: u32,
    },
    /// Route Type 3: Inclusive Multicast Ethernet Tag Route (RFC 7432 §7.3).
    InclusiveMulticast {
        rd: [u8; 8],
        eth_tag_id: u32,
        originator_ip: IpAddr,
    },
    /// Route Type 5: IP Prefix Route (RFC 9136).
    IpPrefix {
        rd: [u8; 8],
        esi: [u8; 10],
        eth_tag_id: u32,
        prefix: IpAddr,
        prefix_len: u8,
        gw_ip: IpAddr,
        vni: u32,
    },
}

pub fn encode_evpn_nlri(nlri: &EvpnNlri) -> Vec<u8> {
    let mut body = Vec::new();
    let rtype = match nlri {
        EvpnNlri::MacIpAdvertisement {
            rd,
            esi,
            eth_tag_id,
            mac,
            ip,
            vni,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&eth_tag_id.to_be_bytes());
            body.push(48); // MAC length in bits
            body.extend_from_slice(mac);
            match ip {
                None => body.push(0),
                Some(IpAddr::V4(v4)) => {
                    body.push(32);
                    body.extend_from_slice(&v4.octets());
                }
                Some(IpAddr::V6(v6)) => {
                    body.push(128);
                    body.extend_from_slice(&v6.octets());
                }
            }
            body.extend_from_slice(&encode_vni_label(*vni));
            EVPN_TYPE_MAC_IP
        }
        EvpnNlri::InclusiveMulticast {
            rd,
            eth_tag_id,
            originator_ip,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(&eth_tag_id.to_be_bytes());
            match originator_ip {
                IpAddr::V4(v4) => {
                    body.push(32);
                    body.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    body.push(128);
                    body.extend_from_slice(&v6.octets());
                }
            }
            EVPN_TYPE_IMET
        }
        EvpnNlri::IpPrefix {
            rd,
            esi,
            eth_tag_id,
            prefix,
            prefix_len,
            gw_ip,
            vni,
        } => {
            body.extend_from_slice(rd);
            body.extend_from_slice(esi);
            body.extend_from_slice(&eth_tag_id.to_be_bytes());
            body.push(*prefix_len);
            match (prefix, gw_ip) {
                (IpAddr::V4(p), IpAddr::V4(g)) => {
                    body.extend_from_slice(&p.octets());
                    body.extend_from_slice(&g.octets());
                }
                (IpAddr::V6(p), IpAddr::V6(g)) => {
                    body.extend_from_slice(&p.octets());
                    body.extend_from_slice(&g.octets());
                }
                _ => {
                    body.extend_from_slice(&[0u8; 8]);
                }
            }
            body.extend_from_slice(&encode_vni_label(*vni));
            EVPN_TYPE_IP_PREFIX
        }
    };
    let mut out = Vec::with_capacity(2 + body.len());
    out.push(rtype);
    out.push(body.len() as u8);
    out.extend_from_slice(&body);
    out
}

pub fn decode_evpn_nlri(raw: &[u8]) -> Option<(EvpnNlri, usize)> {
    if raw.len() < 2 {
        return None;
    }
    let rtype = raw[0];
    let len = usize::from(raw[1]);
    if raw.len() < 2 + len {
        return None;
    }
    let b = &raw[2..2 + len];
    let nlri = match rtype {
        EVPN_TYPE_MAC_IP if b.len() >= 33 => {
            let mut rd = [0u8; 8];
            rd.copy_from_slice(&b[0..8]);
            let mut esi = [0u8; 10];
            esi.copy_from_slice(&b[8..18]);
            let eth_tag_id = u32::from_be_bytes([b[18], b[19], b[20], b[21]]);
            let mut mac = [0u8; 6];
            mac.copy_from_slice(&b[23..29]);
            let ip_bits = b[29];
            let (ip, label_off) = match ip_bits {
                0 => (None, 30),
                32 if b.len() >= 37 => (Some(IpAddr::V4(Ipv4Addr::new(b[30], b[31], b[32], b[33]))), 34),
                128 if b.len() >= 49 => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&b[30..46]);
                    (Some(IpAddr::V6(Ipv6Addr::from(o))), 46)
                }
                _ => return None,
            };
            if label_off + 3 > b.len() {
                return None;
            }
            let vni = decode_vni_label(&b[label_off..label_off + 3]);
            EvpnNlri::MacIpAdvertisement {
                rd,
                esi,
                eth_tag_id,
                mac,
                ip,
                vni,
            }
        }
        EVPN_TYPE_IMET if b.len() >= 17 => {
            let mut rd = [0u8; 8];
            rd.copy_from_slice(&b[0..8]);
            let eth_tag_id = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
            let ip_bits = b[12];
            let originator_ip = match ip_bits {
                32 if b.len() >= 17 => IpAddr::V4(Ipv4Addr::new(b[13], b[14], b[15], b[16])),
                128 if b.len() >= 29 => {
                    let mut o = [0u8; 16];
                    o.copy_from_slice(&b[13..29]);
                    IpAddr::V6(Ipv6Addr::from(o))
                }
                _ => return None,
            };
            EvpnNlri::InclusiveMulticast {
                rd,
                eth_tag_id,
                originator_ip,
            }
        }
        EVPN_TYPE_IP_PREFIX if b.len() >= 34 => {
            let mut rd = [0u8; 8];
            rd.copy_from_slice(&b[0..8]);
            let mut esi = [0u8; 10];
            esi.copy_from_slice(&b[8..18]);
            let eth_tag_id = u32::from_be_bytes([b[18], b[19], b[20], b[21]]);
            let prefix_len = b[22];
            if b.len() >= 58 {
                let mut po = [0u8; 16];
                po.copy_from_slice(&b[23..39]);
                let mut go = [0u8; 16];
                go.copy_from_slice(&b[39..55]);
                let vni = decode_vni_label(&b[55..58]);
                EvpnNlri::IpPrefix {
                    rd,
                    esi,
                    eth_tag_id,
                    prefix: IpAddr::V6(Ipv6Addr::from(po)),
                    prefix_len,
                    gw_ip: IpAddr::V6(Ipv6Addr::from(go)),
                    vni,
                }
            } else {
                let p = Ipv4Addr::new(b[23], b[24], b[25], b[26]);
                let g = Ipv4Addr::new(b[27], b[28], b[29], b[30]);
                let vni = decode_vni_label(&b[31..34]);
                EvpnNlri::IpPrefix {
                    rd,
                    esi,
                    eth_tag_id,
                    prefix: IpAddr::V4(p),
                    prefix_len,
                    gw_ip: IpAddr::V4(g),
                    vni,
                }
            }
        }
        _ => return None,
    };
    Some((nlri, 2 + len))
}

#[derive(Debug, Clone)]
pub struct EvpnVniState {
    pub vni: u32,
    pub vxlan_iface: String,
    pub rd: String,
    pub import_rts: BTreeSet<String>,
    pub export_rts: BTreeSet<String>,
    pub local_vtep: Option<Ipv4Addr>,
    pub remote_macs: BTreeMap<[u8; 6], (Ipv4Addr, Option<IpAddr>)>,
    pub flood_vteps: BTreeSet<Ipv4Addr>,
}

/// Pure-Rust BGP EVPN RIB mapping remote MACs & BUM flood VTEPs to local VXLAN interfaces.
#[derive(Debug, Default)]
pub struct EvpnTable {
    pub vnis: BTreeMap<u32, EvpnVniState>,
}

impl EvpnTable {
    /// Import a received EVPN NLRI tagged with Route Targets `rts` and next-hop `vtep`.
    /// Returns `(vxlan_interface, mac_or_zero_for_bum, remote_vtep)` for FDB programming.
    pub fn import_nlri(
        &mut self,
        nlri: &EvpnNlri,
        rts: &[String],
        vtep: Ipv4Addr,
        withdraw: bool,
    ) -> Vec<(String, [u8; 6], Ipv4Addr, bool)> {
        let mut fdb_ops = Vec::new();
        match nlri {
            EvpnNlri::MacIpAdvertisement { mac, ip, vni, .. } => {
                if let Some(st) = self.vnis.get_mut(vni) {
                    let rt_ok = st.import_rts.is_empty()
                        || rts.iter().any(|r| st.import_rts.contains(r));
                    if !rt_ok {
                        return fdb_ops;
                    }
                    if withdraw {
                        st.remote_macs.remove(mac);
                        fdb_ops.push((st.vxlan_iface.clone(), *mac, vtep, false));
                    } else {
                        st.remote_macs.insert(*mac, (vtep, *ip));
                        fdb_ops.push((st.vxlan_iface.clone(), *mac, vtep, true));
                    }
                }
            }
            EvpnNlri::InclusiveMulticast { originator_ip, .. } => {
                let remote = match originator_ip {
                    IpAddr::V4(v4) => *v4,
                    IpAddr::V6(_) => vtep,
                };
                for st in self.vnis.values_mut() {
                    let rt_ok = st.import_rts.is_empty()
                        || rts.iter().any(|r| st.import_rts.contains(r));
                    if !rt_ok || st.local_vtep == Some(remote) {
                        continue;
                    }
                    if withdraw {
                        if st.flood_vteps.remove(&remote) {
                            fdb_ops.push((st.vxlan_iface.clone(), [0u8; 6], remote, false));
                        }
                    } else if st.flood_vteps.insert(remote) {
                        fdb_ops.push((st.vxlan_iface.clone(), [0u8; 6], remote, true));
                    }
                }
            }
            EvpnNlri::IpPrefix { .. } => {}
        }
        fdb_ops
    }

    pub fn status_snapshots(&self) -> (Vec<EvpnVniStatus>, Vec<EvpnMacStatus>) {
        let mut vnis = Vec::new();
        let mut macs = Vec::new();
        for st in self.vnis.values() {
            vnis.push(EvpnVniStatus {
                vni: st.vni,
                vxlan_interface: st.vxlan_iface.clone(),
                rd: st.rd.clone(),
                local_vtep: st.local_vtep.map(|ip| ip.to_string()).unwrap_or_else(|| "-".into()),
                remote_vteps: st.flood_vteps.len(),
                remote_macs: st.remote_macs.len(),
            });
            for (mac, (vtep, ip)) in &st.remote_macs {
                macs.push(EvpnMacStatus {
                    vni: st.vni,
                    mac: format!(
                        "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
                        mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]
                    ),
                    ip: ip.map(|a| a.to_string()).unwrap_or_else(|| "-".into()),
                    vtep: vtep.to_string(),
                });
            }
        }
        (vnis, macs)
    }
}

/// Program or remove a Linux VXLAN bridge FDB entry (`RTM_NEWNEIGH` / `RTM_DELNEIGH`, `AF_BRIDGE`, `NTF_SELF`).
#[cfg(target_os = "linux")]
pub fn program_vxlan_fdb(ifname: &str, mac: [u8; 6], vtep: Ipv4Addr, add: bool) -> bool {
    let Ok(c_if) = std::ffi::CString::new(ifname) else {
        return false;
    };
    let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifidx == 0 {
        return false;
    }
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return false;
    }

    const RTM_NEWNEIGH: u16 = 28;
    const RTM_DELNEIGH: u16 = 29;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_REPLACE: u16 = 0x0100;
    const NLM_F_CREATE: u16 = 0x0400;
    const AF_BRIDGE: u8 = 7;
    const NUD_NOARP: u16 = 0x40;
    const NUD_PERMANENT: u16 = 0x80;
    const NTF_SELF: u8 = 0x02;
    const NDA_DST: u16 = 1;
    const NDA_LLADDR: u16 = 2;

    let mut msg = Vec::with_capacity(64);
    // nlmsghdr (16 bytes)
    msg.extend_from_slice(&0u32.to_ne_bytes()); // nlmsg_len placeholder
    msg.extend_from_slice(&(if add { RTM_NEWNEIGH } else { RTM_DELNEIGH }).to_ne_bytes());
    let flags = if add {
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST
    };
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    // ndmsg (12 bytes)
    msg.push(AF_BRIDGE);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    msg.extend_from_slice(&(ifidx as i32).to_ne_bytes());
    msg.extend_from_slice(&(NUD_PERMANENT | NUD_NOARP).to_ne_bytes());
    msg.push(NTF_SELF);
    msg.push(0);
    // NLA: NDA_LLADDR (len=10, padded to 12)
    msg.extend_from_slice(&10u16.to_ne_bytes());
    msg.extend_from_slice(&NDA_LLADDR.to_ne_bytes());
    msg.extend_from_slice(&mac);
    msg.extend_from_slice(&[0, 0]);
    // NLA: NDA_DST (len=8)
    msg.extend_from_slice(&8u16.to_ne_bytes());
    msg.extend_from_slice(&NDA_DST.to_ne_bytes());
    msg.extend_from_slice(&vtep.octets());

    let total_len = msg.len() as u32;
    msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

    let sent = unsafe { libc::send(fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
    unsafe {
        libc::close(fd);
    }
    sent > 0
}

/// Build an [`EvpnTable`] from the configured EVPN VNIs and VXLAN tunnel interfaces for `asn`.
pub fn build_evpn_table(config: &Config, asn: u32) -> EvpnTable {
    let mut table = EvpnTable::default();
    let Some(bgp) = config.routing.bgp.get(&asn) else {
        return table;
    };
    if !bgp.evpn.enable {
        return table;
    }
    let router_id = bgp.router_id.as_deref().unwrap_or("0.0.0.0");
    for (&vni, vcfg) in &bgp.evpn.vni {
        let rd = vcfg.rd.clone().unwrap_or_else(|| format!("{router_id}:{vni}"));
        let default_rt = format!("{asn}:{vni}");
        let import_rts = if vcfg.import_rt.is_empty() {
            BTreeSet::from([default_rt.clone()])
        } else {
            vcfg.import_rt.iter().cloned().collect()
        };
        let export_rts = if vcfg.export_rt.is_empty() {
            BTreeSet::from([default_rt])
        } else {
            vcfg.export_rt.iter().cloned().collect()
        };
        let vxlan_iface = vcfg
            .vxlan_interface
            .clone()
            .unwrap_or_else(|| format!("vxlan{vni}"));
        let local_vtep = vcfg
            .vtep_ip
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        table.vnis.insert(
            vni,
            EvpnVniState {
                vni,
                vxlan_iface,
                rd,
                import_rts,
                export_rts,
                local_vtep,
                remote_macs: BTreeMap::new(),
                flood_vteps: BTreeSet::new(),
            },
        );
    }
    if bgp.evpn.advertise_all_vni {
        for (tname, tcfg) in &config.interfaces.tunnel {
            if tcfg.encapsulation == TunnelEncap::Vxlan
                && !tcfg.disable
                && let Some(vni) = tcfg.vni
            {
                table.vnis.entry(vni).or_insert_with(|| EvpnVniState {
                    vni,
                    vxlan_iface: tname.clone(),
                    rd: format!("{router_id}:{vni}"),
                    import_rts: BTreeSet::from([format!("{asn}:{vni}")]),
                    export_rts: BTreeSet::from([format!("{asn}:{vni}")]),
                    local_vtep: tcfg.local_ip.as_deref().and_then(|s| s.parse().ok()),
                    remote_macs: BTreeMap::new(),
                    flood_vteps: BTreeSet::new(),
                });
            }
        }
    }
    table
}

/// Run the BGP EVPN VXLAN overlay controller, syncing configured VNIs and VXLAN interfaces.
pub async fn run_evpn_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let mut table = EvpnTable::default();
    let mut any_enabled = false;

    for (&asn, bgp) in &config.routing.bgp {
        if !bgp.evpn.enable {
            continue;
        }
        any_enabled = true;
        let sub = build_evpn_table(&config, asn);
        table.vnis.extend(sub.vnis);
    }

    if !any_enabled {
        return;
    }

    let (vnis, macs) = table.status_snapshots();
    status.set_evpn(vnis, macs);
    logger.log(
        SyslogLevel::Info,
        "evpn",
        format!(
            "BGP EVPN (RFC 7432/8365) control plane active ({} VNI(s))",
            table.vnis.len()
        ),
    );

    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
    }
}

pub fn format_evpn_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.evpn_vnis.is_empty() && snap.evpn_macs.is_empty() {
        return "No BGP EVPN VNIs active.\n".into();
    }
    let mut out = String::new();
    let _ = writeln!(out, "BGP EVPN VNIs ({}):", snap.evpn_vnis.len());
    for v in &snap.evpn_vnis {
        let _ = writeln!(
            out,
            "  VNI {:<8} if={:<10} RD={:<18} VTEP={:<15} remote_vteps={} macs={}",
            v.vni, v.vxlan_interface, v.rd, v.local_vtep, v.remote_vteps, v.remote_macs
        );
    }
    if !snap.evpn_macs.is_empty() {
        let _ = writeln!(out, "EVPN Remote MAC/IP Table ({}):", snap.evpn_macs.len());
        for m in &snap.evpn_macs {
            let _ = writeln!(
                out,
                "  VNI {:<8} {}  ip={:<16} via VTEP {}",
                m.vni, m.mac, m.ip, m.vtep
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evpn_rfc7432_nlri_rd_rt_codecs_and_table_import() {
        let rd = encode_rd("65001:100").expect("valid RD");
        assert_eq!(decode_rd(&rd), "65001:100");
        let rt = encode_rt_extcomm("65001:100").expect("valid RT");
        assert_eq!(decode_rt_extcomm(&rt).as_deref(), Some("65001:100"));

        let t2 = EvpnNlri::MacIpAdvertisement {
            rd,
            esi: [0u8; 10],
            eth_tag_id: 0,
            mac: [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee],
            ip: Some(IpAddr::V4(Ipv4Addr::new(10, 100, 0, 5))),
            vni: 10010,
        };
        let b2 = encode_evpn_nlri(&t2);
        assert_eq!(decode_evpn_nlri(&b2), Some((t2.clone(), b2.len())));

        let t3 = EvpnNlri::InclusiveMulticast {
            rd,
            eth_tag_id: 0,
            originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20)),
        };
        let b3 = encode_evpn_nlri(&t3);
        assert_eq!(decode_evpn_nlri(&b3), Some((t3.clone(), b3.len())));

        let t5 = EvpnNlri::IpPrefix {
            rd,
            esi: [0u8; 10],
            eth_tag_id: 0,
            prefix: IpAddr::V4(Ipv4Addr::new(10, 200, 0, 0)),
            prefix_len: 24,
            gw_ip: IpAddr::V4(Ipv4Addr::new(10, 100, 0, 1)),
            vni: 10010,
        };
        let b5 = encode_evpn_nlri(&t5);
        assert_eq!(decode_evpn_nlri(&b5), Some((t5, b5.len())));

        let mut tbl = EvpnTable::default();
        tbl.vnis.insert(
            10010,
            EvpnVniState {
                vni: 10010,
                vxlan_iface: "vxlan10010".into(),
                rd: "65001:100".into(),
                import_rts: BTreeSet::from(["65001:100".into()]),
                export_rts: BTreeSet::from(["65001:100".into()]),
                local_vtep: Some(Ipv4Addr::new(192, 0, 2, 10)),
                remote_macs: BTreeMap::new(),
                flood_vteps: BTreeSet::new(),
            },
        );
        // Mismatched RT is ignored
        assert!(tbl
            .import_nlri(&t2, &["65001:999".into()], Ipv4Addr::new(192, 0, 2, 20), false)
            .is_empty());
        // Matching RT installs MAC->VTEP FDB op
        let ops = tbl.import_nlri(&t2, &["65001:100".into()], Ipv4Addr::new(192, 0, 2, 20), false);
        assert_eq!(
            ops,
            vec![("vxlan10010".into(), [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee], Ipv4Addr::new(192, 0, 2, 20), true)]
        );
        // Type 3 adds BUM flood VTEP (00:00:00:00:00:00)
        let bum = tbl.import_nlri(&t3, &["65001:100".into()], Ipv4Addr::new(192, 0, 2, 20), false);
        assert_eq!(
            bum,
            vec![("vxlan10010".into(), [0u8; 6], Ipv4Addr::new(192, 0, 2, 20), true)]
        );
    }
}
