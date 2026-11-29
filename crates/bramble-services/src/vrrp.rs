//! Pure-Rust VRRPv2 (RFC 3768) active/passive high availability supervisor.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
#[cfg(target_os = "linux")]
use std::time::Instant;
use std::time::Duration;

use bramble_config::schema::VrrpGroupConfig;
use tokio::time::sleep;

use crate::syslog::LogRingBuffer;

pub const VRRP_MULTICAST_ADDR: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 18);
pub const VRRP_IP_PROTO: i32 = 112;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum VrrpState {
    #[default]
    Init,
    Backup,
    Master,
}

impl VrrpState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Init => "init",
            Self::Backup => "backup",
            Self::Master => "master",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrrpGroupSnapshot {
    pub name: String,
    pub interface: String,
    pub vrid: u8,
    pub priority: u8,
    pub state: VrrpState,
    pub virtual_addresses: Vec<String>,
    pub master_ip: Option<Ipv4Addr>,
    pub transitions: u64,
}

#[derive(Debug, Clone, Default)]
pub struct VrrpStatus {
    inner: Arc<Mutex<BTreeMap<String, VrrpGroupSnapshot>>>,
}

impl VrrpStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, groups: &BTreeMap<String, VrrpGroupConfig>) {
        let mut guard = self.inner.lock().expect("vrrp status lock");
        guard.retain(|k, g| {
            groups
                .get(k)
                .is_some_and(|cfg| !cfg.disable && cfg.interface.is_some() && cfg.vrid.is_some() && g.vrid == cfg.vrid.unwrap_or(0))
        });
        for (name, cfg) in groups {
            if cfg.disable {
                continue;
            }
            let (Some(iface), Some(vrid)) = (&cfg.interface, cfg.vrid) else {
                continue;
            };
            guard
                .entry(name.clone())
                .and_modify(|e| {
                    e.interface = iface.clone();
                    e.vrid = vrid;
                    e.priority = cfg.priority;
                    e.virtual_addresses = cfg.virtual_address.clone();
                })
                .or_insert_with(|| VrrpGroupSnapshot {
                    name: name.clone(),
                    interface: iface.clone(),
                    vrid,
                    priority: cfg.priority,
                    state: VrrpState::Init,
                    virtual_addresses: cfg.virtual_address.clone(),
                    master_ip: None,
                    transitions: 0,
                });
        }
    }

    pub fn snapshot(&self) -> Vec<VrrpGroupSnapshot> {
        self.inner
            .lock()
            .expect("vrrp status lock")
            .values()
            .cloned()
            .collect()
    }

    pub fn is_master(&self, group_name: &str) -> bool {
        self.inner
            .lock()
            .expect("vrrp status lock")
            .get(group_name)
            .is_some_and(|g| g.state == VrrpState::Master)
    }
}

/// RFC 3768 VRRPv2 Advertisement packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrrpPacket {
    pub vrid: u8,
    pub priority: u8,
    pub adver_int: u8,
    pub addresses: Vec<Ipv4Addr>,
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u32::from(u16::from_be_bytes([c[0], c[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

impl VrrpPacket {
    /// Encode a VRRPv2 advertisement packet with RFC 3768 checksum.
    pub fn encode(&self) -> Vec<u8> {
        let count = self.addresses.len().min(255) as u8;
        let mut buf = Vec::with_capacity(8 + usize::from(count) * 4 + 8);
        buf.push((2u8 << 4) | 1u8); // Version 2, Type 1 (Advertisement)
        buf.push(self.vrid);
        buf.push(self.priority);
        buf.push(count);
        buf.push(0); // Auth Type 0 (No Authentication)
        buf.push(self.adver_int);
        buf.push(0); // Checksum placeholder
        buf.push(0);
        for ip in self.addresses.iter().take(usize::from(count)) {
            buf.extend_from_slice(&ip.octets());
        }
        buf.extend_from_slice(&[0u8; 8]); // 2-word Auth Data
        let csum = internet_checksum(&buf);
        let csum_bytes = csum.to_be_bytes();
        buf[6] = csum_bytes[0];
        buf[7] = csum_bytes[1];
        buf
    }

    /// Decode and validate a VRRPv2 advertisement packet.
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 16 {
            return None;
        }
        let ver = raw[0] >> 4;
        let ptype = raw[0] & 0x0F;
        if ver != 2 || ptype != 1 {
            return None;
        }
        let count = usize::from(raw[3]);
        let expected_min = 8 + count * 4 + 8;
        if raw.len() < expected_min {
            return None;
        }
        if internet_checksum(&raw[..expected_min]) != 0 {
            return None;
        }
        let mut addresses = Vec::with_capacity(count);
        for i in 0..count {
            let off = 8 + i * 4;
            addresses.push(Ipv4Addr::new(
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
            ));
        }
        Some(Self {
            vrid: raw[1],
            priority: raw[2],
            adver_int: raw[5],
            addresses,
        })
    }
}

/// Returns `true` if local router wins VRRP Master election over peer.
pub fn wins_election(
    local_prio: u8,
    local_ip: Ipv4Addr,
    peer_prio: u8,
    peer_ip: Ipv4Addr,
) -> bool {
    local_prio > peer_prio || (local_prio == peer_prio && local_ip > peer_ip)
}

fn parse_vip_addrs(cidrs: &[String]) -> Vec<Ipv4Addr> {
    cidrs
        .iter()
        .filter_map(|c| c.split('/').next()?.parse::<Ipv4Addr>().ok())
        .collect()
}

#[cfg(target_os = "linux")]
async fn set_vips(ifname: &str, cidrs: &[String], add: bool) {
    use futures::stream::TryStreamExt;
    use std::net::IpAddr;

    let Ok((connection, handle, _)) = rtnetlink::new_connection() else {
        return;
    };
    tokio::spawn(connection);

    let mut links = handle.link().get().match_name(ifname.to_owned()).execute();
    let Ok(Some(link)) = links.try_next().await else {
        return;
    };
    let ifindex = link.header.index;

    for cidr in cidrs {
        let Some((ip_s, pfx_s)) = cidr.split_once('/') else {
            continue;
        };
        let (Ok(ip), Ok(pfx)) = (ip_s.parse::<IpAddr>(), pfx_s.parse::<u8>()) else {
            continue;
        };
        if add {
            let _ = handle.address().add(ifindex, ip, pfx).replace().execute().await;
        } else {
            let mut addrs = handle
                .address()
                .get()
                .set_link_index_filter(ifindex)
                .set_address_filter(ip)
                .execute();
            while let Ok(Some(addr_msg)) = addrs.try_next().await {
                if addr_msg.header.prefix_len == pfx {
                    let _ = handle.address().del(addr_msg).execute().await;
                }
            }
        }
    }
}

/// Run a single VRRPv2 active/passive group supervisor until aborted.
pub async fn run_vrrp_group(
    name: String,
    cfg: VrrpGroupConfig,
    status: VrrpStatus,
    logger: LogRingBuffer,
) {
    if cfg.disable {
        return;
    }
    let (Some(ifname), Some(vrid)) = (cfg.interface.clone(), cfg.vrid) else {
        return;
    };
    let vip_addrs = parse_vip_addrs(&cfg.virtual_address);
    if vip_addrs.is_empty() {
        return;
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (name, ifname, vrid, status, logger, vip_addrs);
        loop {
            sleep(Duration::from_secs(3600)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::RawFd;

        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, VRRP_IP_PROTO) };
        if sock < 0 {
            logger.error("vrrp", format!("group `{name}`: failed to open raw VRRP socket"));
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
            let c_if = std::ffi::CString::new(ifname.as_str()).unwrap_or_default();
            libc::setsockopt(
                sock,
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_if.as_ptr() as *const libc::c_void,
                (ifname.len() + 1) as libc::socklen_t,
            );
            let ttl: libc::c_int = 255;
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
            let mreq = libc::ip_mreq {
                imr_multiaddr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(VRRP_MULTICAST_ADDR.octets()),
                },
                imr_interface: libc::in_addr { s_addr: 0 },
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

        let local_ip = first_iface_ipv4(&ifname).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let adver = Duration::from_secs(u64::from(cfg.advertise_interval.max(1)));
        let skew_ms = ((256u64 - u64::from(cfg.priority)) * 1000) / 256;
        let master_down = adver * 3 + Duration::from_millis(skew_ms);

        let mut state = VrrpState::Backup;
        let mut last_master_seen = Instant::now();
        let mut last_adver_sent = Instant::now() - adver;

        let update_snap = |st: VrrpState, mip: Option<Ipv4Addr>, inc: bool| {
            let mut guard = status.inner.lock().expect("vrrp status lock");
            if let Some(s) = guard.get_mut(&name) {
                s.state = st;
                s.master_ip = mip;
                if inc {
                    s.transitions += 1;
                }
            }
        };
        update_snap(VrrpState::Backup, None, false);

        let send_adver = |prio: u8| {
            let pkt = VrrpPacket {
                vrid,
                priority: prio,
                adver_int: cfg.advertise_interval.max(1),
                addresses: vip_addrs.clone(),
            }
            .encode();
            let dst = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: 0,
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(VRRP_MULTICAST_ADDR.octets()),
                },
                sin_zero: [0; 8],
            };
            unsafe {
                libc::sendto(
                    sock,
                    pkt.as_ptr() as *const libc::c_void,
                    pkt.len(),
                    0,
                    &dst as *const _ as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                );
            }
        };

        let mut buf = [0u8; 512];
        loop {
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
                if (n as usize) > ihl
                    && let Some(pkt) = VrrpPacket::decode(&buf[ihl..n as usize])
                    && pkt.vrid == vrid
                {
                    let peer_ip = Ipv4Addr::from(src.sin_addr.s_addr.to_ne_bytes());
                    if pkt.priority == 0 {
                        // Peer resigned; take over immediately.
                        if state != VrrpState::Master {
                            state = VrrpState::Master;
                            set_vips(&ifname, &cfg.virtual_address, true).await;
                            send_adver(cfg.priority);
                            last_adver_sent = Instant::now();
                            update_snap(state, Some(local_ip), true);
                            logger.info("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): MASTER (peer resigned)"));
                        }
                    } else if wins_election(cfg.priority, local_ip, pkt.priority, peer_ip) {
                        if state == VrrpState::Backup && cfg.preempt {
                            state = VrrpState::Master;
                            set_vips(&ifname, &cfg.virtual_address, true).await;
                            send_adver(cfg.priority);
                            last_adver_sent = Instant::now();
                            update_snap(state, Some(local_ip), true);
                            logger.info("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): MASTER (preempted {peer_ip})"));
                        }
                    } else {
                        last_master_seen = Instant::now();
                        if state == VrrpState::Master {
                            state = VrrpState::Backup;
                            set_vips(&ifname, &cfg.virtual_address, false).await;
                            update_snap(state, Some(peer_ip), true);
                            logger.warn("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): BACKUP (higher-prio master {peer_ip})"));
                        } else {
                            update_snap(VrrpState::Backup, Some(peer_ip), false);
                        }
                    }
                }
            }

            match state {
                VrrpState::Backup => {
                    if last_master_seen.elapsed() >= master_down {
                        state = VrrpState::Master;
                        set_vips(&ifname, &cfg.virtual_address, true).await;
                        send_adver(cfg.priority);
                        last_adver_sent = Instant::now();
                        update_snap(state, Some(local_ip), true);
                        logger.info("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): MASTER (master-down timeout)"));
                    }
                }
                VrrpState::Master => {
                    if last_adver_sent.elapsed() >= adver {
                        send_adver(cfg.priority);
                        last_adver_sent = Instant::now();
                    }
                }
                VrrpState::Init => {}
            }

            sleep(Duration::from_millis(100)).await;
        }
    }
}

#[cfg(target_os = "linux")]
fn first_iface_ipv4(ifname: &str) -> Option<Ipv4Addr> {
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return None;
        }
        let mut found = None;
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null()
                && !ifa.ifa_addr.is_null()
                && let Ok(name) = std::ffi::CStr::from_ptr(ifa.ifa_name).to_str()
                && name == ifname
                && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET
            {
                let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                found = Some(Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes()));
                break;
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vrrp_packet_encode_decode_and_election() {
        let pkt = VrrpPacket {
            vrid: 51,
            priority: 150,
            adver_int: 1,
            addresses: vec![Ipv4Addr::new(10, 10, 1, 1), Ipv4Addr::new(10, 10, 1, 2)],
        };
        let raw = pkt.encode();
        let decoded = VrrpPacket::decode(&raw).expect("valid VRRP packet");
        assert_eq!(decoded, pkt);

        // Corrupt checksum -> must fail decode.
        let mut bad = raw.clone();
        bad[6] ^= 0xFF;
        assert!(VrrpPacket::decode(&bad).is_none());

        assert!(wins_election(
            150,
            Ipv4Addr::new(10, 10, 1, 2),
            100,
            Ipv4Addr::new(10, 10, 1, 3)
        ));
        assert!(wins_election(
            100,
            Ipv4Addr::new(10, 10, 1, 10),
            100,
            Ipv4Addr::new(10, 10, 1, 5)
        ));
        assert!(!wins_election(
            100,
            Ipv4Addr::new(10, 10, 1, 2),
            100,
            Ipv4Addr::new(10, 10, 1, 5)
        ));
    }
}
