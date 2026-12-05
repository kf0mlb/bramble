//! Pure-Rust VRRPv2 (RFC 3768) active/passive high availability supervisor.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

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

/// RFC 3768 §7.3 Virtual Router MAC address (`00-00-5E-00-01-{VRID}`).
pub fn vrrp_virtual_mac(vrid: u8) -> [u8; 6] {
    [0x00, 0x00, 0x5E, 0x00, 0x01, vrid]
}

/// Build an Ethernet + Gratuitous ARP Request frame (RFC 3768 §6.4.3 / RFC 5227)
/// announcing that `vip` is now reachable at `src_mac`.
pub fn build_gratuitous_arp(src_mac: [u8; 6], vip: Ipv4Addr) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    // Ethernet header (14 bytes)
    frame.extend_from_slice(&[0xff; 6]); // dst: broadcast
    frame.extend_from_slice(&src_mac); // src: interface MAC (or VRRP vMAC)
    frame.extend_from_slice(&0x0806u16.to_be_bytes()); // EtherType: ARP
    // ARP payload (28 bytes)
    frame.extend_from_slice(&1u16.to_be_bytes()); // HTYPE: Ethernet (1)
    frame.extend_from_slice(&0x0800u16.to_be_bytes()); // PTYPE: IPv4 (0x0800)
    frame.push(6); // HLEN
    frame.push(4); // PLEN
    frame.extend_from_slice(&1u16.to_be_bytes()); // OPER: Request (1)
    frame.extend_from_slice(&src_mac); // SHA
    frame.extend_from_slice(&vip.octets()); // SPA
    frame.extend_from_slice(&[0u8; 6]); // THA
    frame.extend_from_slice(&vip.octets()); // TPA
    frame
}

/// RFC 5798 VRRPv3 Advertisement packet (IPv4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VrrpV3Packet {
    pub vrid: u8,
    pub priority: u8,
    /// Maximum Advertisement Interval in centiseconds (1..=4095).
    pub max_adver_int_cs: u16,
    pub addresses: Vec<Ipv4Addr>,
}

fn vrrpv3_pseudo_checksum(src: Ipv4Addr, dst: Ipv4Addr, vrrp_payload: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(12 + vrrp_payload.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.push(0);
    buf.push(VRRP_IP_PROTO as u8);
    buf.extend_from_slice(&(vrrp_payload.len() as u16).to_be_bytes());
    buf.extend_from_slice(vrrp_payload);
    internet_checksum(&buf)
}

impl VrrpV3Packet {
    /// Encode a VRRPv3 IPv4 advertisement with RFC 5798 §5.2.8 IPv4 pseudo-header checksum.
    pub fn encode(&self, src_ip: Ipv4Addr) -> Vec<u8> {
        let count = self.addresses.len().min(255) as u8;
        let max_int = self.max_adver_int_cs.min(0x0FFF);
        let mut buf = Vec::with_capacity(8 + usize::from(count) * 4);
        buf.push((3u8 << 4) | 1u8); // Version 3, Type 1
        buf.push(self.vrid);
        buf.push(self.priority);
        buf.push(count);
        buf.extend_from_slice(&max_int.to_be_bytes());
        buf.push(0);
        buf.push(0);
        for ip in self.addresses.iter().take(usize::from(count)) {
            buf.extend_from_slice(&ip.octets());
        }
        let csum = vrrpv3_pseudo_checksum(src_ip, VRRP_MULTICAST_ADDR, &buf);
        buf[6..8].copy_from_slice(&csum.to_be_bytes());
        buf
    }

    /// Decode and verify a VRRPv3 IPv4 advertisement.
    pub fn decode(raw: &[u8], src_ip: Ipv4Addr) -> Option<Self> {
        if raw.len() < 12 || (raw[0] >> 4) != 3 || (raw[0] & 0x0F) != 1 {
            return None;
        }
        let count = usize::from(raw[3]);
        let expected_len = 8 + count * 4;
        if raw.len() < expected_len {
            return None;
        }
        if vrrpv3_pseudo_checksum(src_ip, VRRP_MULTICAST_ADDR, &raw[..expected_len]) != 0 {
            return None;
        }
        let max_adver_int_cs = u16::from_be_bytes([raw[4], raw[5]]) & 0x0FFF;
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
            max_adver_int_cs,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VrrpTransition {
    None,
    BecameMaster,
    BecameBackup(Ipv4Addr),
    StayBackup(Ipv4Addr),
}

/// Pure-logic RFC 3768 VRRPv2 state machine.
struct VrrpEngine {
    vrid: u8,
    effective_prio: u8,
    local_ip: Ipv4Addr,
    adver_int: u8,
    preempt: bool,
    vips: Vec<Ipv4Addr>,
    state: VrrpState,
    skew_time: Duration,
    master_down_interval: Duration,
    master_down_deadline: Instant,
}

impl VrrpEngine {
    fn new(
        vrid: u8,
        configured_prio: u8,
        local_ip: Ipv4Addr,
        adver_int: u8,
        preempt: bool,
        vips: Vec<Ipv4Addr>,
        now: Instant,
    ) -> Self {
        let adver_s = u64::from(adver_int.max(1));
        // RFC 3768 §5.3.4 / §6.4.1: IP Address Owner uses priority 255 and starts as Master.
        let is_owner = !local_ip.is_unspecified() && vips.contains(&local_ip);
        let effective_prio = if is_owner { 255 } else { configured_prio };
        let skew_ms = ((256u64 - u64::from(effective_prio)) * 1000) / 256;
        let skew_time = Duration::from_millis(skew_ms);
        let master_down_interval = Duration::from_secs(adver_s * 3) + skew_time;
        let state = if effective_prio == 255 {
            VrrpState::Master
        } else {
            VrrpState::Backup
        };
        Self {
            vrid,
            effective_prio,
            local_ip,
            adver_int: adver_int.max(1),
            preempt,
            vips,
            state,
            skew_time,
            master_down_interval,
            master_down_deadline: now + master_down_interval,
        }
    }

    /// Process a decoded VRRPv2 packet per RFC 3768 §7.1 / §6.4.2 / §6.4.3.
    fn on_packet(&mut self, pkt: &VrrpPacket, peer_ip: Ipv4Addr, now: Instant) -> VrrpTransition {
        if pkt.vrid != self.vrid || pkt.adver_int != self.adver_int || pkt.addresses.is_empty() {
            return VrrpTransition::None;
        }
        if pkt.addresses != self.vips {
            return VrrpTransition::None;
        }

        if pkt.priority == 0 {
            // RFC 3768 §6.4.2: Backup sets Master_Down_Timer = Skew_Time on priority-0 shutdown.
            if self.state == VrrpState::Backup {
                self.master_down_deadline = now + self.skew_time;
            }
            return VrrpTransition::None;
        }

        if wins_election(self.effective_prio, self.local_ip, pkt.priority, peer_ip) {
            if self.state == VrrpState::Backup {
                if self.preempt {
                    self.state = VrrpState::Master;
                    return VrrpTransition::BecameMaster;
                }
                // Non-preempting Backup: refresh deadline so Master_Down_Timer doesn't fire
                // while the lower-priority Master is still sending advertisements.
                self.master_down_deadline = now + self.master_down_interval;
                return VrrpTransition::StayBackup(peer_ip);
            }
            VrrpTransition::None
        } else {
            self.master_down_deadline = now + self.master_down_interval;
            if self.state == VrrpState::Master {
                self.state = VrrpState::Backup;
                VrrpTransition::BecameBackup(peer_ip)
            } else {
                VrrpTransition::StayBackup(peer_ip)
            }
        }
    }

    /// Advance Master_Down_Timer when in Backup state.
    fn on_tick(&mut self, now: Instant) -> VrrpTransition {
        if self.state == VrrpState::Backup && now >= self.master_down_deadline {
            self.state = VrrpState::Master;
            return VrrpTransition::BecameMaster;
        }
        VrrpTransition::None
    }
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

#[cfg(target_os = "linux")]
fn send_gratuitous_arps(ifname: &str, vrid: u8, vips: &[Ipv4Addr]) {
    let Ok(c_if) = std::ffi::CString::new(ifname) else {
        return;
    };
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex == 0 {
        return;
    }
    let psock = unsafe {
        libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            (libc::ETH_P_ARP as u16).to_be() as i32,
        )
    };
    if psock < 0 {
        return;
    }
    let vmac = vrrp_virtual_mac(vrid);
    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
    sll.sll_family = libc::AF_PACKET as u16;
    sll.sll_protocol = (libc::ETH_P_ARP as u16).to_be();
    sll.sll_ifindex = ifindex as i32;
    sll.sll_halen = 6;
    sll.sll_addr[..6].copy_from_slice(&[0xff; 6]);

    for &vip in vips {
        let frame = build_gratuitous_arp(vmac, vip);
        unsafe {
            libc::sendto(
                psock,
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            );
        }
    }
    unsafe { libc::close(psock) };
}

/// Run a single VRRPv2 active/passive group supervisor until aborted (RFC 3768).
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
        use std::sync::atomic::{AtomicBool, Ordering};

        let sock = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, VRRP_IP_PROTO) };
        if sock < 0 {
            logger.error("vrrp", format!("group `{name}`: failed to open raw VRRP socket"));
            return;
        }

        let local_ip = first_iface_ipv4(&ifname).unwrap_or(Ipv4Addr::UNSPECIFIED);
        let is_master_flag = Arc::new(AtomicBool::new(false));
        let adver_int = cfg.advertise_interval.max(1);

        struct VrrpGuard {
            fd: RawFd,
            vrid: u8,
            adver_int: u8,
            vips: Vec<Ipv4Addr>,
            is_master: Arc<AtomicBool>,
        }
        impl Drop for VrrpGuard {
            fn drop(&mut self) {
                if self.is_master.load(Ordering::Relaxed) {
                    // RFC 3768 §6.4.3: send priority-0 advertisement on Master shutdown.
                    let pkt = VrrpPacket {
                        vrid: self.vrid,
                        priority: 0,
                        adver_int: self.adver_int,
                        addresses: self.vips.clone(),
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
                            self.fd,
                            pkt.as_ptr() as *const libc::c_void,
                            pkt.len(),
                            0,
                            &dst as *const _ as *const libc::sockaddr,
                            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
                        );
                    }
                }
                unsafe { libc::close(self.fd) };
            }
        }
        let _guard = VrrpGuard {
            fd: sock,
            vrid,
            adver_int,
            vips: vip_addrs.clone(),
            is_master: is_master_flag.clone(),
        };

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
                &loop_flag as *const _ as *const libc::socklen_t,
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
            let local_in = libc::in_addr {
                s_addr: u32::from_ne_bytes(local_ip.octets()),
            };
            libc::setsockopt(
                sock,
                libc::IPPROTO_IP,
                libc::IP_MULTICAST_IF,
                &local_in as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::in_addr>() as libc::socklen_t,
            );
            let mreq = libc::ip_mreq {
                imr_multiaddr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(VRRP_MULTICAST_ADDR.octets()),
                },
                imr_interface: local_in,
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

        let adver = Duration::from_secs(u64::from(adver_int));
        let mut engine = VrrpEngine::new(
            vrid,
            cfg.priority,
            local_ip,
            adver_int,
            cfg.preempt,
            vip_addrs.clone(),
            Instant::now(),
        );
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

        let send_adver = |prio: u8| {
            let pkt = VrrpPacket {
                vrid,
                priority: prio,
                adver_int,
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

        if engine.state == VrrpState::Master {
            is_master_flag.store(true, Ordering::Relaxed);
            set_vips(&ifname, &cfg.virtual_address, true).await;
            send_adver(engine.effective_prio);
            send_gratuitous_arps(&ifname, vrid, &vip_addrs);
            last_adver_sent = Instant::now();
            update_snap(VrrpState::Master, Some(local_ip), true);
            logger.info("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): MASTER (address owner)"));
        } else {
            update_snap(VrrpState::Backup, None, false);
        }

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
                let ip_ttl = buf[8];
                let ihl = usize::from(buf[0] & 0x0F) * 4;
                let peer_ip = Ipv4Addr::from(src.sin_addr.s_addr.to_ne_bytes());
                // RFC 3768 §7.1: MUST verify IP TTL == 255 and ignore own packets.
                if ip_ttl == 255
                    && peer_ip != local_ip
                    && (n as usize) > ihl
                    && let Some(pkt) = VrrpPacket::decode(&buf[ihl..n as usize])
                {
                    match engine.on_packet(&pkt, peer_ip, Instant::now()) {
                        VrrpTransition::BecameMaster => {
                            is_master_flag.store(true, Ordering::Relaxed);
                            set_vips(&ifname, &cfg.virtual_address, true).await;
                            send_adver(engine.effective_prio);
                            send_gratuitous_arps(&ifname, vrid, &vip_addrs);
                            last_adver_sent = Instant::now();
                            update_snap(VrrpState::Master, Some(local_ip), true);
                            logger.info("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): MASTER (preempted {peer_ip})"));
                        }
                        VrrpTransition::BecameBackup(mip) => {
                            is_master_flag.store(false, Ordering::Relaxed);
                            set_vips(&ifname, &cfg.virtual_address, false).await;
                            update_snap(VrrpState::Backup, Some(mip), true);
                            logger.warn("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): BACKUP (higher-prio master {mip})"));
                        }
                        VrrpTransition::StayBackup(mip) => {
                            update_snap(VrrpState::Backup, Some(mip), false);
                        }
                        VrrpTransition::None => {}
                    }
                }
            }

            if engine.on_tick(Instant::now()) == VrrpTransition::BecameMaster {
                is_master_flag.store(true, Ordering::Relaxed);
                set_vips(&ifname, &cfg.virtual_address, true).await;
                send_adver(engine.effective_prio);
                send_gratuitous_arps(&ifname, vrid, &vip_addrs);
                last_adver_sent = Instant::now();
                update_snap(VrrpState::Master, Some(local_ip), true);
                logger.info("vrrp", format!("group `{name}` ({ifname} vrid={vrid}): MASTER (master-down timeout)"));
            }

            if engine.state == VrrpState::Master && last_adver_sent.elapsed() >= adver {
                send_adver(engine.effective_prio);
                last_adver_sent = Instant::now();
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

    #[test]
    fn vrrp_virtual_mac_and_gratuitous_arp_frame() {
        let vmac = vrrp_virtual_mac(51);
        assert_eq!(vmac, [0x00, 0x00, 0x5E, 0x00, 0x01, 51]);
        let vip = Ipv4Addr::new(10, 10, 1, 1);
        let frame = build_gratuitous_arp(vmac, vip);
        assert_eq!(frame.len(), 42);
        assert_eq!(&frame[0..6], &[0xff; 6]);
        assert_eq!(&frame[6..12], &vmac);
        assert_eq!(&frame[12..14], &[0x08, 0x06]); // ARP
        assert_eq!(&frame[28..32], &vip.octets()); // SPA
        assert_eq!(&frame[38..42], &vip.octets()); // TPA
    }

    #[test]
    fn vrrpv3_packet_encode_decode_with_pseudo_header_checksum() {
        let src = Ipv4Addr::new(10, 10, 1, 2);
        let pkt = VrrpV3Packet {
            vrid: 10,
            priority: 200,
            max_adver_int_cs: 100,
            addresses: vec![Ipv4Addr::new(10, 10, 1, 1)],
        };
        let raw = pkt.encode(src);
        assert_eq!(VrrpV3Packet::decode(&raw, src), Some(pkt.clone()));
        // Wrong source IP breaks pseudo-header checksum.
        assert_eq!(
            VrrpV3Packet::decode(&raw, Ipv4Addr::new(10, 10, 1, 3)),
            None
        );
    }

    #[test]
    fn vrrp_fsm_non_preempt_stays_backup_and_priority_zero_uses_skew_time() {
        let vip = Ipv4Addr::new(10, 10, 1, 1);
        let local_ip = Ipv4Addr::new(10, 10, 1, 2);
        let peer_ip = Ipv4Addr::new(10, 10, 1, 3);
        let t0 = Instant::now();
        let mut eng = VrrpEngine::new(51, 200, local_ip, 1, false, vec![vip], t0);
        assert_eq!(eng.state, VrrpState::Backup);

        // Lower-priority peer is Master while preempt=false: must stay Backup AND refresh timer.
        let lower_pkt = VrrpPacket {
            vrid: 51,
            priority: 100,
            adver_int: 1,
            addresses: vec![vip],
        };
        let t1 = t0 + Duration::from_secs(2);
        assert_eq!(
            eng.on_packet(&lower_pkt, peer_ip, t1),
            VrrpTransition::StayBackup(peer_ip)
        );
        // At t0 + 3.5s (past initial master_down), it must STILL be Backup because t1 refreshed it!
        assert_eq!(
            eng.on_tick(t0 + Duration::from_millis(3500)),
            VrrpTransition::None
        );

        // Mismatched adver_int or VIPs must be ignored per RFC 3768 §7.1.
        let bad_int = VrrpPacket {
            adver_int: 5,
            ..lower_pkt.clone()
        };
        assert_eq!(eng.on_packet(&bad_int, peer_ip, t1), VrrpTransition::None);

        // Priority-0 shutdown sets deadline to Skew_Time (~218ms for prio 200).
        let shut = VrrpPacket {
            priority: 0,
            ..lower_pkt
        };
        let t2 = t0 + Duration::from_secs(4);
        assert_eq!(eng.on_packet(&shut, peer_ip, t2), VrrpTransition::None);
        assert_eq!(
            eng.on_tick(t2 + eng.skew_time),
            VrrpTransition::BecameMaster
        );
    }
}
