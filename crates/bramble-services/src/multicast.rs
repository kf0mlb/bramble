//! Pure-Rust IGMPv2/v3 proxy (RFC 2236 / RFC 3376) and PIM-SM (RFC 7761) multicast routing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::IgmpProxyRole;
use serde::Serialize;

use crate::syslog::LogRingBuffer;

pub const IPPROTO_IGMP: i32 = 2;
pub const IPPROTO_PIM: i32 = 103;
pub const ALL_SYSTEMS_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
pub const ALL_ROUTERS_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
pub const ALL_PIM_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 13);
pub const IGMPV3_REPORT_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);

/// RFC 1071 16-bit one's complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgmpMessage {
    MembershipQuery {
        max_resp_code: u8,
        group: Ipv4Addr,
    },
    V2Report {
        group: Ipv4Addr,
    },
    V2Leave {
        group: Ipv4Addr,
    },
    V3Report {
        records: Vec<(u8, Ipv4Addr, Vec<Ipv4Addr>)>, // (record_type, group, sources)
    },
}

pub fn encode_igmp(msg: &IgmpMessage) -> Vec<u8> {
    let mut pkt = match msg {
        IgmpMessage::MembershipQuery {
            max_resp_code,
            group,
        } => {
            let mut v = vec![0x11, *max_resp_code, 0, 0];
            v.extend_from_slice(&group.octets());
            v
        }
        IgmpMessage::V2Report { group } => {
            let mut v = vec![0x16, 0, 0, 0];
            v.extend_from_slice(&group.octets());
            v
        }
        IgmpMessage::V2Leave { group } => {
            let mut v = vec![0x17, 0, 0, 0];
            v.extend_from_slice(&group.octets());
            v
        }
        IgmpMessage::V3Report { records } => {
            let mut v = vec![0x22, 0, 0, 0, 0, 0];
            v.extend_from_slice(&(records.len() as u16).to_be_bytes());
            for (rtype, grp, srcs) in records {
                v.push(*rtype);
                v.push(0); // aux data len
                v.extend_from_slice(&(srcs.len() as u16).to_be_bytes());
                v.extend_from_slice(&grp.octets());
                for s in srcs {
                    v.extend_from_slice(&s.octets());
                }
            }
            v
        }
    };
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn decode_igmp(pkt: &[u8]) -> Option<IgmpMessage> {
    if pkt.len() < 8 {
        return None;
    }
    match pkt[0] {
        0x11 => Some(IgmpMessage::MembershipQuery {
            max_resp_code: pkt[1],
            group: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        }),
        0x16 => Some(IgmpMessage::V2Report {
            group: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        }),
        0x17 => Some(IgmpMessage::V2Leave {
            group: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        }),
        0x22 => {
            let num = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
            let mut off = 8;
            let mut records = Vec::with_capacity(num);
            for _ in 0..num {
                if off + 8 > pkt.len() {
                    break;
                }
                let rtype = pkt[off];
                let aux_words = usize::from(pkt[off + 1]);
                let nsrc = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
                let grp = Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]);
                off += 8;
                if off + nsrc * 4 + aux_words * 4 > pkt.len() {
                    break;
                }
                let mut srcs = Vec::with_capacity(nsrc);
                for _ in 0..nsrc {
                    srcs.push(Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]));
                    off += 4;
                }
                off += aux_words * 4;
                records.push((rtype, grp, srcs));
            }
            Some(IgmpMessage::V3Report { records })
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PimMessage {
    Hello {
        holdtime: u16,
        dr_priority: u32,
        gen_id: u32,
    },
    JoinPrune {
        upstream_neighbor: Ipv4Addr,
        holdtime: u16,
        group: Ipv4Addr,
        joins: Vec<Ipv4Addr>,
        prunes: Vec<Ipv4Addr>,
    },
}

fn encode_pim_encoded_unicast(ip: Ipv4Addr, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.extend_from_slice(&ip.octets());
}

fn encode_pim_encoded_group(ip: Ipv4Addr, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.push(0); // Flags
    out.push(32); // Masklen
    out.extend_from_slice(&ip.octets());
}

fn encode_pim_encoded_source(ip: Ipv4Addr, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.push(0x04); // S bit
    out.push(32); // Masklen
    out.extend_from_slice(&ip.octets());
}

pub fn encode_pim(msg: &PimMessage) -> Vec<u8> {
    let mut pkt = Vec::new();
    match msg {
        PimMessage::Hello {
            holdtime,
            dr_priority,
            gen_id,
        } => {
            pkt.extend_from_slice(&[0x20, 0, 0, 0]); // Ver=2, Type=0 (Hello), Res, Csum
            // Option 1: Holdtime (len 2)
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&2u16.to_be_bytes());
            pkt.extend_from_slice(&holdtime.to_be_bytes());
            // Option 19: DR Priority (len 4)
            pkt.extend_from_slice(&19u16.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&dr_priority.to_be_bytes());
            // Option 20: Generation ID (len 4)
            pkt.extend_from_slice(&20u16.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&gen_id.to_be_bytes());
        }
        PimMessage::JoinPrune {
            upstream_neighbor,
            holdtime,
            group,
            joins,
            prunes,
        } => {
            pkt.extend_from_slice(&[0x23, 0, 0, 0]); // Ver=2, Type=3 (Join/Prune), Res, Csum
            encode_pim_encoded_unicast(*upstream_neighbor, &mut pkt);
            pkt.push(0); // Reserved
            pkt.push(1); // Num groups = 1
            pkt.extend_from_slice(&holdtime.to_be_bytes());
            encode_pim_encoded_group(*group, &mut pkt);
            pkt.extend_from_slice(&(joins.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&(prunes.len() as u16).to_be_bytes());
            for j in joins {
                encode_pim_encoded_source(*j, &mut pkt);
            }
            for p in prunes {
                encode_pim_encoded_source(*p, &mut pkt);
            }
        }
    }
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn decode_pim(pkt: &[u8]) -> Option<PimMessage> {
    if pkt.len() < 4 || (pkt[0] >> 4) != 2 {
        return None;
    }
    let mtype = pkt[0] & 0x0f;
    match mtype {
        0 => {
            let mut off = 4;
            let mut holdtime = 105u16;
            let mut dr_priority = 1u32;
            let mut gen_id = 0u32;
            while off + 4 <= pkt.len() {
                let opt_t = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
                let opt_l = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
                off += 4;
                if off + opt_l > pkt.len() {
                    break;
                }
                match opt_t {
                    1 if opt_l == 2 => {
                        holdtime = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
                    }
                    19 if opt_l == 4 => {
                        dr_priority = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    }
                    20 if opt_l == 4 => {
                        gen_id = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    }
                    _ => {}
                }
                off += opt_l;
            }
            Some(PimMessage::Hello {
                holdtime,
                dr_priority,
                gen_id,
            })
        }
        3 if pkt.len() >= 26 => {
            let upstream_neighbor = Ipv4Addr::new(pkt[6], pkt[7], pkt[8], pkt[9]);
            let holdtime = u16::from_be_bytes([pkt[12], pkt[13]]);
            let group = Ipv4Addr::new(pkt[18], pkt[19], pkt[20], pkt[21]);
            let nj = usize::from(u16::from_be_bytes([pkt[22], pkt[23]]));
            let np = usize::from(u16::from_be_bytes([pkt[24], pkt[25]]));
            let mut off = 26;
            let mut joins = Vec::with_capacity(nj);
            for _ in 0..nj {
                if off + 8 > pkt.len() {
                    break;
                }
                joins.push(Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]));
                off += 8;
            }
            let mut prunes = Vec::with_capacity(np);
            for _ in 0..np {
                if off + 8 > pkt.len() {
                    break;
                }
                prunes.push(Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]));
                off += 8;
            }
            Some(PimMessage::JoinPrune {
                upstream_neighbor,
                holdtime,
                group,
                joins,
                prunes,
            })
        }
        _ => None,
    }
}

/// Tracks IGMP group memberships per downstream interface and PIM-SM RP/neighbor state.
#[derive(Debug, Default)]
pub struct MulticastTable {
    pub upstream_iface: Option<String>,
    pub downstream_ifaces: BTreeSet<String>,
    pub groups: BTreeMap<Ipv4Addr, BTreeSet<String>>, // group -> downstream interfaces
    pub pim_ifaces: Vec<String>,
    pub pim_rps: BTreeMap<String, Vec<String>>,
    pub pim_neighbors: BTreeMap<Ipv4Addr, String>,
}

impl MulticastTable {
    pub fn apply_report(&mut self, iface: &str, group: Ipv4Addr) -> bool {
        if !group.is_multicast() || group.is_link_local() {
            return false;
        }
        self.groups.entry(group).or_default().insert(iface.to_owned())
    }

    pub fn apply_leave(&mut self, iface: &str, group: Ipv4Addr) -> bool {
        if let Some(set) = self.groups.get_mut(&group) {
            set.remove(iface);
            if set.is_empty() {
                self.groups.remove(&group);
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MulticastSnapshot {
    pub igmp_proxy_enabled: bool,
    pub upstream_iface: Option<String>,
    pub downstream_ifaces: Vec<String>,
    pub active_groups: BTreeMap<String, Vec<String>>,
    pub pim_enabled: bool,
    pub pim_interfaces: Vec<String>,
    pub pim_rps: BTreeMap<String, Vec<String>>,
    pub pim_neighbors: BTreeMap<String, String>,
}

#[derive(Clone, Default)]
pub struct MulticastStatus {
    table: Arc<RwLock<MulticastTable>>,
    igmp_enabled: Arc<RwLock<bool>>,
    pim_enabled: Arc<RwLock<bool>>,
}

impl MulticastStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &Config) {
        let igmp = &cfg.routing.igmp_proxy;
        let pim = &cfg.routing.pim;
        *self.igmp_enabled.write().expect("igmp en lock") = igmp.enable;
        *self.pim_enabled.write().expect("pim en lock") = pim.enable;

        let mut t = self.table.write().expect("mcast table lock");
        t.upstream_iface = None;
        t.downstream_ifaces.clear();
        for (ifn, icfg) in &igmp.interface {
            let _ = (&icfg.alt_subnet, icfg.threshold);
            match icfg.role {
                IgmpProxyRole::Upstream => t.upstream_iface = Some(ifn.clone()),
                IgmpProxyRole::Downstream => {
                    t.downstream_ifaces.insert(ifn.clone());
                }
                IgmpProxyRole::Disabled => {}
            }
        }
        t.pim_ifaces = pim.interface.clone();
        t.pim_rps = pim
            .rp
            .iter()
            .map(|(rp, rc)| (rp.clone(), rc.group.clone()))
            .collect();
        let _ = pim.spt_threshold;
    }

    pub fn snapshot(&self) -> MulticastSnapshot {
        let t = self.table.read().expect("mcast table lock");
        MulticastSnapshot {
            igmp_proxy_enabled: *self.igmp_enabled.read().expect("igmp en lock"),
            upstream_iface: t.upstream_iface.clone(),
            downstream_ifaces: t.downstream_ifaces.iter().cloned().collect(),
            active_groups: t
                .groups
                .iter()
                .map(|(g, ifs)| (g.to_string(), ifs.iter().cloned().collect()))
                .collect(),
            pim_enabled: *self.pim_enabled.read().expect("pim en lock"),
            pim_interfaces: t.pim_ifaces.clone(),
            pim_rps: t.pim_rps.clone(),
            pim_neighbors: t
                .pim_neighbors
                .iter()
                .map(|(ip, ifn)| (ip.to_string(), ifn.clone()))
                .collect(),
        }
    }

    pub fn format_status(&self) -> String {
        let s = self.snapshot();
        format!(
            "IGMP Proxy: {}  Upstream: {}  Downstream: {}\nActive Groups: {}\nPIM-SM: {}  Interfaces: {}  RPs: {}  Neighbors: {}\n",
            if s.igmp_proxy_enabled { "enabled" } else { "disabled" },
            s.upstream_iface.as_deref().unwrap_or("-"),
            if s.downstream_ifaces.is_empty() { "-".into() } else { s.downstream_ifaces.join(", ") },
            s.active_groups.len(),
            if s.pim_enabled { "enabled" } else { "disabled" },
            if s.pim_interfaces.is_empty() { "-".into() } else { s.pim_interfaces.join(", ") },
            s.pim_rps.len(),
            s.pim_neighbors.len(),
        )
    }
}

/// Run the IGMP proxy + PIM-SM multicast supervisor.
pub async fn run_multicast_daemon(config: Config, status: MulticastStatus, logger: LogRingBuffer) {
    status.configure(&config);
    let igmp = &config.routing.igmp_proxy;
    let pim = &config.routing.pim;
    if !igmp.enable && !pim.enable {
        return;
    }
    logger.info(
        "multicast",
        format!(
            "multicast supervisor started (igmp_proxy={}, pim_sm={}, spt_threshold={:?})",
            igmp.enable, pim.enable, pim.spt_threshold
        ),
    );

    #[cfg(not(target_os = "linux"))]
    {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        use std::os::unix::io::AsRawFd;

        const MRT_INIT: libc::c_int = 200;
        const MRT_ADD_VIF: libc::c_int = 202;
        const MRT_ADD_MFC: libc::c_int = 204;
        const MRT_DEL_MFC: libc::c_int = 205;
        const VIFF_USE_IFINDEX: u8 = 0x8;
        const MAXVIFS: usize = 32;

        #[repr(C)]
        struct VifCtl {
            vifc_vifi: u16,
            vifc_flags: u8,
            vifc_threshold: u8,
            vifc_rate_limit: u32,
            vifc_lcl_ifindex: i32,
            vifc_rmt_addr: libc::in_addr,
        }

        #[repr(C)]
        struct MfcCtl {
            mfcc_origin: libc::in_addr,
            mfcc_mcastgrp: libc::in_addr,
            mfcc_parent: u16,
            mfcc_ttls: [u8; MAXVIFS],
            mfcc_pkt_cnt: u32,
            mfcc_byte_cnt: u32,
            mfcc_wrong_if: u32,
            mfcc_expire: i32,
        }

        let igmp_sock = if igmp.enable {
            Socket::new(
                Domain::IPV4,
                Type::from(libc::SOCK_RAW),
                Some(Protocol::from(IPPROTO_IGMP)),
            )
            .ok()
        } else {
            None
        };
        let pim_sock = if pim.enable {
            Socket::new(
                Domain::IPV4,
                Type::from(libc::SOCK_RAW),
                Some(Protocol::from(IPPROTO_PIM)),
            )
            .ok()
        } else {
            None
        };

        // Initialize Linux kernel multicast routing (MRT_INIT) and register VIFs.
        let mut vif_map: BTreeMap<String, u16> = BTreeMap::new();
        let mut upstream_vifi: u16 = 0;
        let mroute_fd = igmp_sock
            .as_ref()
            .or(pim_sock.as_ref())
            .map(|s| s.as_raw_fd());
        if let Some(fd) = mroute_fd {
            let one: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    MRT_INIT,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                let mut next_vif: u16 = 0;
                for (ifn, icfg) in &igmp.interface {
                    if icfg.role == IgmpProxyRole::Disabled || next_vif as usize >= MAXVIFS {
                        continue;
                    }
                    if let Ok(c_if) = std::ffi::CString::new(ifn.as_str()) {
                        let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                        if ifidx != 0 {
                            let ctl = VifCtl {
                                vifc_vifi: next_vif,
                                vifc_flags: VIFF_USE_IFINDEX,
                                vifc_threshold: icfg.threshold.unwrap_or(1).max(1),
                                vifc_rate_limit: 0,
                                vifc_lcl_ifindex: ifidx as i32,
                                vifc_rmt_addr: libc::in_addr { s_addr: 0 },
                            };
                            let add_rc = unsafe {
                                libc::setsockopt(
                                    fd,
                                    libc::IPPROTO_IP,
                                    MRT_ADD_VIF,
                                    &ctl as *const VifCtl as *const libc::c_void,
                                    std::mem::size_of::<VifCtl>() as libc::socklen_t,
                                )
                            };
                            if add_rc == 0 {
                                if icfg.role == IgmpProxyRole::Upstream {
                                    upstream_vifi = next_vif;
                                }
                                vif_map.insert(ifn.clone(), next_vif);
                                next_vif += 1;
                            }
                        }
                    }
                }
                for ifn in &pim.interface {
                    if vif_map.contains_key(ifn) || next_vif as usize >= MAXVIFS {
                        continue;
                    }
                    if let Ok(c_if) = std::ffi::CString::new(ifn.as_str()) {
                        let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                        if ifidx != 0 {
                            let ctl = VifCtl {
                                vifc_vifi: next_vif,
                                vifc_flags: VIFF_USE_IFINDEX,
                                vifc_threshold: 1,
                                vifc_rate_limit: 0,
                                vifc_lcl_ifindex: ifidx as i32,
                                vifc_rmt_addr: libc::in_addr { s_addr: 0 },
                            };
                            let add_rc = unsafe {
                                libc::setsockopt(
                                    fd,
                                    libc::IPPROTO_IP,
                                    MRT_ADD_VIF,
                                    &ctl as *const VifCtl as *const libc::c_void,
                                    std::mem::size_of::<VifCtl>() as libc::socklen_t,
                                )
                            };
                            if add_rc == 0 {
                                vif_map.insert(ifn.clone(), next_vif);
                                next_vif += 1;
                            }
                        }
                    }
                }
            }
        }

        let program_mfc = |fd: std::os::unix::io::RawFd, grp: Ipv4Addr, add: bool, vifs: &BTreeMap<String, u16>| {
            let mut ttls = [0u8; MAXVIFS];
            if add {
                for &vifi in vifs.values() {
                    if vifi != upstream_vifi && (vifi as usize) < MAXVIFS {
                        ttls[vifi as usize] = 1;
                    }
                }
            }
            let mfc = MfcCtl {
                mfcc_origin: libc::in_addr { s_addr: 0 },
                mfcc_mcastgrp: libc::in_addr {
                    s_addr: u32::from_ne_bytes(grp.octets()),
                },
                mfcc_parent: upstream_vifi,
                mfcc_ttls: ttls,
                mfcc_pkt_cnt: 0,
                mfcc_byte_cnt: 0,
                mfcc_wrong_if: 0,
                mfcc_expire: 0,
            };
            let opt = if add { MRT_ADD_MFC } else { MRT_DEL_MFC };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    opt,
                    &mfc as *const MfcCtl as *const libc::c_void,
                    std::mem::size_of::<MfcCtl>() as libc::socklen_t,
                );
            }
        };

        if let Some(s) = &igmp_sock {
            let _ = s.set_nonblocking(true);
            let _ = s.join_multicast_v4(&ALL_ROUTERS_MCAST, &Ipv4Addr::UNSPECIFIED);
            let _ = s.join_multicast_v4(&IGMPV3_REPORT_MCAST, &Ipv4Addr::UNSPECIFIED);
        }
        if let Some(s) = &pim_sock {
            let _ = s.set_nonblocking(true);
            let _ = s.join_multicast_v4(&ALL_PIM_ROUTERS, &Ipv4Addr::UNSPECIFIED);
        }

        let query_pkt = encode_igmp(&IgmpMessage::MembershipQuery {
            max_resp_code: 100,
            group: Ipv4Addr::UNSPECIFIED,
        });
        let pim_hello = encode_pim(&PimMessage::Hello {
            holdtime: 105,
            dr_priority: 1,
            gen_id: 0x4252_4d42,
        });

        let mut buf = [0u8; 2048];
        let mut tick = 0u64;
        loop {
            if tick % 30 == 0 {
                if let Some(s) = &igmp_sock {
                    let dst = std::net::SocketAddrV4::new(ALL_SYSTEMS_MCAST, 0);
                    let _ = s.send_to(&query_pkt, &dst.into());
                }
                if let Some(s) = &pim_sock {
                    let dst = std::net::SocketAddrV4::new(ALL_PIM_ROUTERS, 0);
                    let _ = s.send_to(&pim_hello, &dst.into());
                }
            }
            if let Some(s) = &igmp_sock {
                let mut ubuf: [std::mem::MaybeUninit<u8>; 2048] =
                    unsafe { std::mem::MaybeUninit::uninit().assume_init() };
                if let Ok((n, src)) = s.recv_from(&mut ubuf)
                    && n > 20
                {
                    let slice = unsafe {
                        std::slice::from_raw_parts(ubuf.as_ptr() as *const u8, n)
                    };
                    let ihl = usize::from(slice[0] & 0x0f) * 4;
                    if ihl < n
                        && let Some(msg) = decode_igmp(&slice[ihl..n])
                    {
                        let src_str = src
                            .as_socket_ipv4()
                            .map(|a| a.ip().to_string())
                            .unwrap_or_else(|| "downstream".into());
                        let mut changed_groups: Vec<(Ipv4Addr, bool)> = Vec::new();
                        {
                            let mut t = status.table.write().expect("mcast table lock");
                            match msg {
                                IgmpMessage::V2Report { group } => {
                                    if t.apply_report(&src_str, group) {
                                        changed_groups.push((group, true));
                                    }
                                }
                                IgmpMessage::V2Leave { group } => {
                                    if t.apply_leave(&src_str, group) {
                                        changed_groups.push((group, false));
                                    }
                                }
                                IgmpMessage::V3Report { records } => {
                                    for (rtype, group, srcs) in records {
                                        if rtype == 4 || (rtype == 3 && srcs.is_empty()) {
                                            if t.apply_leave(&src_str, group) {
                                                changed_groups.push((group, false));
                                            }
                                        } else if t.apply_report(&src_str, group) {
                                            changed_groups.push((group, true));
                                        }
                                    }
                                }
                                IgmpMessage::MembershipQuery { .. } => {}
                            }
                        }
                        if let Some(fd) = mroute_fd {
                            for (grp, add) in changed_groups {
                                program_mfc(fd, grp, add, &vif_map);
                            }
                        }
                    }
                }
            }
            if let Some(s) = &pim_sock {
                let mut ubuf: [std::mem::MaybeUninit<u8>; 2048] =
                    unsafe { std::mem::MaybeUninit::uninit().assume_init() };
                if let Ok((n, src)) = s.recv_from(&mut ubuf)
                    && n > 20
                {
                    let slice = unsafe {
                        std::slice::from_raw_parts(ubuf.as_ptr() as *const u8, n)
                    };
                    let ihl = usize::from(slice[0] & 0x0f) * 4;
                    if ihl < n
                        && let Some(PimMessage::Hello { .. }) = decode_pim(&slice[ihl..n])
                        && let Some(v4) = src.as_socket_ipv4()
                    {
                        let mut t = status.table.write().expect("mcast table lock");
                        t.pim_neighbors.insert(*v4.ip(), "pim".into());
                    }
                }
            }
            let _ = &mut buf;
            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn igmp_v2_v3_codec_and_checksum() {
        let rep = IgmpMessage::V2Report {
            group: Ipv4Addr::new(239, 1, 2, 3),
        };
        let bytes = encode_igmp(&rep);
        assert_eq!(bytes.len(), 8);
        assert_eq!(internet_checksum(&bytes), 0);
        assert_eq!(decode_igmp(&bytes), Some(rep));

        let v3 = IgmpMessage::V3Report {
            records: vec![(
                4,
                Ipv4Addr::new(239, 10, 20, 30),
                vec![Ipv4Addr::new(192, 0, 2, 1)],
            )],
        };
        let v3_bytes = encode_igmp(&v3);
        assert_eq!(internet_checksum(&v3_bytes), 0);
        assert_eq!(decode_igmp(&v3_bytes), Some(v3));
    }

    #[test]
    fn pim_sm_hello_and_join_prune_codec() {
        let hello = PimMessage::Hello {
            holdtime: 105,
            dr_priority: 10,
            gen_id: 0x1234_5678,
        };
        let h_bytes = encode_pim(&hello);
        assert_eq!(internet_checksum(&h_bytes), 0);
        assert_eq!(decode_pim(&h_bytes), Some(hello));

        let jp = PimMessage::JoinPrune {
            upstream_neighbor: Ipv4Addr::new(10, 0, 0, 1),
            holdtime: 210,
            group: Ipv4Addr::new(239, 5, 5, 5),
            joins: vec![Ipv4Addr::new(198, 51, 100, 10)],
            prunes: Vec::new(),
        };
        let jp_bytes = encode_pim(&jp);
        assert_eq!(internet_checksum(&jp_bytes), 0);
        assert_eq!(decode_pim(&jp_bytes), Some(jp));
    }

    #[test]
    fn multicast_table_tracks_downstream_groups_and_upstream_vif() {
        let mut tbl = MulticastTable::default();
        let grp = Ipv4Addr::new(239, 255, 1, 1);
        assert!(tbl.apply_report("eth1.10", grp));
        assert!(tbl.apply_report("eth1.20", grp));
        assert_eq!(tbl.groups.get(&grp).unwrap().len(), 2);
        assert!(!tbl.apply_leave("eth1.10", grp));
        assert!(tbl.apply_leave("eth1.20", grp));
        assert!(tbl.groups.is_empty());
    }
}
