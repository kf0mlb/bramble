//! Pure-Rust MikroTik-style staged port-knocking daemon (`firewall port-knocking`).
//!
//! Listens passively on a Linux `AF_PACKET` raw socket (pre-netfilter, so knock ports stay
//! stealth/dropped by the firewall), tracks per-source-IP staged knock progress, and pushes
//! active unlocked IPs into `nf_tables` `obj_pk_<name>_s` sets via `apply_edl_sets`.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bramble_config::schema::{PortKnockingConfig, parse_knock_spec};
use bramble_dataplane::{EdlDataplaneEntry, apply_edl_sets};
use serde::Serialize;

use crate::syslog::LogRingBuffer;

/// Transport protocol for a knock step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KnockProto {
    Tcp,
    Udp,
}

impl KnockProto {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
        }
    }
}

/// One step in a knock or close sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnockStep {
    pub port: u16,
    pub proto: KnockProto,
}

impl KnockStep {
    pub fn parse(spec: &str) -> Option<Self> {
        let (port, proto_s) = parse_knock_spec(spec)?;
        let proto = match proto_s {
            "tcp" => KnockProto::Tcp,
            "udp" => KnockProto::Udp,
            _ => return None,
        };
        Some(Self { port, proto })
    }
}

/// Decoded inbound knock candidate packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnockPacket {
    pub src_ip: IpAddr,
    pub proto: KnockProto,
    pub dst_port: u16,
}

/// Parse an Ethernet II frame (with optional 802.1Q / 802.1ad VLAN tags) into a [`KnockPacket`].
///
/// Matches IPv4/IPv6 TCP SYN-only packets (`SYN && !ACK`) and UDP datagrams.
pub fn parse_ethernet_knock(frame: &[u8]) -> Option<KnockPacket> {
    if frame.len() < 14 {
        return None;
    }
    let mut offset = 12usize;
    let mut ethertype = u16::from_be_bytes([frame[offset], frame[offset + 1]]);
    offset += 2;

    // Strip up to two 802.1Q / 802.1ad VLAN tags.
    for _ in 0..2 {
        if ethertype == 0x8100 || ethertype == 0x88a8 {
            if frame.len() < offset + 4 {
                return None;
            }
            ethertype = u16::from_be_bytes([frame[offset + 2], frame[offset + 3]]);
            offset += 4;
        } else {
            break;
        }
    }

    match ethertype {
        0x0800 => parse_ipv4_knock(&frame[offset..]),
        0x86dd => parse_ipv6_knock(&frame[offset..]),
        _ => None,
    }
}

fn parse_ipv4_knock(pkt: &[u8]) -> Option<KnockPacket> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return None;
    }
    // Skip non-initial fragments.
    let frag_off = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1fff;
    if frag_off != 0 {
        return None;
    }
    let proto = pkt[9];
    let src_ip = IpAddr::V4(std::net::Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]));
    parse_l4_knock(src_ip, proto, &pkt[ihl..])
}

fn parse_ipv6_knock(pkt: &[u8]) -> Option<KnockPacket> {
    if pkt.len() < 40 || (pkt[0] >> 4) != 6 {
        return None;
    }
    let next_hdr = pkt[6];
    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&pkt[8..24]);
    let src_ip = IpAddr::V6(std::net::Ipv6Addr::from(src_bytes));
    parse_l4_knock(src_ip, next_hdr, &pkt[40..])
}

fn parse_l4_knock(src_ip: IpAddr, proto: u8, l4: &[u8]) -> Option<KnockPacket> {
    match proto {
        // TCP: require SYN=1, ACK=0 so replies/established flows do not trigger knocks.
        6 => {
            if l4.len() < 14 {
                return None;
            }
            let flags = l4[13];
            if (flags & 0x12) != 0x02 {
                return None;
            }
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some(KnockPacket {
                src_ip,
                proto: KnockProto::Tcp,
                dst_port,
            })
        }
        // UDP
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            Some(KnockPacket {
                src_ip,
                proto: KnockProto::Udp,
                dst_port,
            })
        }
        _ => None,
    }
}

/// Event emitted when a profile's state changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KnockEvent {
    Unlocked {
        profile: String,
        ip: IpAddr,
        open_duration_secs: u64,
    },
    Closed {
        profile: String,
        ip: IpAddr,
    },
    Expired {
        profile: String,
        ip: IpAddr,
    },
}

impl KnockEvent {
    pub fn profile(&self) -> &str {
        match self {
            Self::Unlocked { profile, .. }
            | Self::Closed { profile, .. }
            | Self::Expired { profile, .. } => profile,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct StageProgress {
    stage: usize,
    expires_at: Instant,
}

#[derive(Debug, Clone)]
struct ProfileState {
    sequence: Vec<KnockStep>,
    close_sequence: Vec<KnockStep>,
    sequence_timeout: Duration,
    open_duration: Duration,
    interface: Option<String>,
    description: Option<String>,
    stages: HashMap<IpAddr, StageProgress>,
    close_stages: HashMap<IpAddr, StageProgress>,
    unlocked: BTreeMap<IpAddr, Instant>,
    total_unlocks: u64,
    total_closes: u64,
}

impl ProfileState {
    fn from_config(cfg: &PortKnockingConfig) -> Self {
        let sequence = cfg
            .sequence
            .iter()
            .filter_map(|s| KnockStep::parse(s))
            .collect();
        let close_sequence = cfg
            .close_sequence
            .iter()
            .filter_map(|s| KnockStep::parse(s))
            .collect();
        Self {
            sequence,
            close_sequence,
            sequence_timeout: Duration::from_secs(cfg.sequence_timeout.max(1)),
            open_duration: Duration::from_secs(cfg.open_duration.max(1)),
            interface: cfg.interface.clone(),
            description: cfg.description.clone(),
            stages: HashMap::new(),
            close_stages: HashMap::new(),
            unlocked: BTreeMap::new(),
            total_unlocks: 0,
            total_closes: 0,
        }
    }

    fn dataplane_entry(&self, name: &str) -> EdlDataplaneEntry {
        let mut host_ips = Vec::new();
        let mut cidrs = Vec::new();
        for ip in self.unlocked.keys() {
            match ip {
                IpAddr::V4(v4) => host_ips.push(*v4),
                IpAddr::V6(v6) => cidrs.push(format!("{v6}/128")),
            }
        }
        EdlDataplaneEntry {
            name: format!("pk_{name}"),
            host_ips,
            cidrs,
        }
    }
}

/// Serializable snapshot of one unlocked IP entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnlockedIpSnapshot {
    pub ip: String,
    pub remaining_secs: u64,
}

/// Serializable snapshot of one in-progress knock stage.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PendingStageSnapshot {
    pub ip: String,
    pub stage: usize,
    pub total_stages: usize,
    pub remaining_secs: u64,
}

/// Serializable status snapshot of a configured port-knocking profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PortKnockProfileSnapshot {
    pub name: String,
    pub sequence: Vec<String>,
    pub close_sequence: Vec<String>,
    pub sequence_timeout: u64,
    pub open_duration: u64,
    pub interface: Option<String>,
    pub description: Option<String>,
    pub unlocked: Vec<UnlockedIpSnapshot>,
    pub pending: Vec<PendingStageSnapshot>,
    pub total_unlocks: u64,
    pub total_closes: u64,
}

/// Pure-Rust staged port-knocking state machine across all profiles.
#[derive(Debug, Default)]
pub struct PortKnockEngine {
    profiles: BTreeMap<String, ProfileState>,
}

impl PortKnockEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconcile configured profiles while preserving still-valid unlocked IPs for surviving profiles.
    pub fn configure(&mut self, cfg: &BTreeMap<String, PortKnockingConfig>) {
        let mut next = BTreeMap::new();
        for (name, pcfg) in cfg {
            let mut state = ProfileState::from_config(pcfg);
            if let Some(old) = self.profiles.get(name) {
                state.unlocked = old.unlocked.clone();
                state.total_unlocks = old.total_unlocks;
                state.total_closes = old.total_closes;
            }
            next.insert(name.clone(), state);
        }
        self.profiles = next;
    }

    /// Process one decoded inbound packet and return any unlock/close events produced.
    pub fn process_packet(
        &mut self,
        iface_name: Option<&str>,
        pkt: KnockPacket,
        now: Instant,
    ) -> Vec<KnockEvent> {
        let mut events = Vec::new();
        let step = KnockStep {
            port: pkt.dst_port,
            proto: pkt.proto,
        };

        for (name, p) in &mut self.profiles {
            if let Some(expected_if) = p.interface.as_deref()
                && iface_name != Some(expected_if)
            {
                continue;
            }

            // 1. Check optional close-sequence if the source IP is currently unlocked.
            if !p.close_sequence.is_empty() && p.unlocked.contains_key(&pkt.src_ip) {
                let mut cstage = match p.close_stages.get(&pkt.src_ip) {
                    Some(pr) if now < pr.expires_at => pr.stage,
                    _ => 0,
                };
                if p.close_sequence.get(cstage) == Some(&step) {
                    cstage += 1;
                    if cstage == p.close_sequence.len() {
                        p.close_stages.remove(&pkt.src_ip);
                        p.stages.remove(&pkt.src_ip);
                        if p.unlocked.remove(&pkt.src_ip).is_some() {
                            p.total_closes += 1;
                            events.push(KnockEvent::Closed {
                                profile: name.clone(),
                                ip: pkt.src_ip,
                            });
                        }
                        continue;
                    } else {
                        p.close_stages.insert(
                            pkt.src_ip,
                            StageProgress {
                                stage: cstage,
                                expires_at: now + p.sequence_timeout,
                            },
                        );
                    }
                } else if cstage > 0 && p.close_sequence.first() == Some(&step) {
                    p.close_stages.insert(
                        pkt.src_ip,
                        StageProgress {
                            stage: 1,
                            expires_at: now + p.sequence_timeout,
                        },
                    );
                }
            }

            // 2. Check open sequence (MikroTik-style staged dynamic lists).
            if p.sequence.is_empty() {
                continue;
            }
            let mut stage = match p.stages.get(&pkt.src_ip) {
                Some(pr) if now < pr.expires_at => pr.stage,
                _ => 0,
            };

            if p.sequence.get(stage) == Some(&step) {
                stage += 1;
                if stage == p.sequence.len() {
                    p.stages.remove(&pkt.src_ip);
                    p.unlocked.insert(pkt.src_ip, now + p.open_duration);
                    p.total_unlocks += 1;
                    events.push(KnockEvent::Unlocked {
                        profile: name.clone(),
                        ip: pkt.src_ip,
                        open_duration_secs: p.open_duration.as_secs(),
                    });
                } else {
                    p.stages.insert(
                        pkt.src_ip,
                        StageProgress {
                            stage,
                            expires_at: now + p.sequence_timeout,
                        },
                    );
                }
            } else if stage > 0 && p.sequence.first() == Some(&step) {
                // Restart cleanly at stage 1 if the client restarts the sequence.
                p.stages.insert(
                    pkt.src_ip,
                    StageProgress {
                        stage: 1,
                        expires_at: now + p.sequence_timeout,
                    },
                );
            }
        }

        events
    }

    /// Expire timed-out stages and unlocked IPs, returning any revocation events.
    pub fn expire(&mut self, now: Instant) -> Vec<KnockEvent> {
        let mut events = Vec::new();
        for (name, p) in &mut self.profiles {
            p.stages.retain(|_, pr| now < pr.expires_at);
            p.close_stages.retain(|_, pr| now < pr.expires_at);
            let expired_ips: Vec<IpAddr> = p
                .unlocked
                .iter()
                .filter_map(|(ip, exp)| (now >= *exp).then_some(*ip))
                .collect();
            for ip in expired_ips {
                p.unlocked.remove(&ip);
                events.push(KnockEvent::Expired {
                    profile: name.clone(),
                    ip,
                });
            }
        }
        events
    }

    /// Clear unlocked IPs and in-progress stages for one profile (or all if `None`).
    pub fn clear(&mut self, profile: Option<&str>) -> (usize, Vec<String>) {
        let mut cleared = 0usize;
        let mut affected = Vec::new();
        for (name, p) in &mut self.profiles {
            if let Some(target) = profile
                && name != target
            {
                continue;
            }
            cleared += p.unlocked.len();
            p.unlocked.clear();
            p.stages.clear();
            p.close_stages.clear();
            affected.push(name.clone());
        }
        (cleared, affected)
    }

    /// Build `EdlDataplaneEntry` payloads for the named profiles (or all profiles if empty).
    pub fn dataplane_entries(&self, filter: Option<&[String]>) -> Vec<EdlDataplaneEntry> {
        self.profiles
            .iter()
            .filter(|(name, _)| match filter {
                Some(list) => list.iter().any(|n| n == *name),
                None => true,
            })
            .map(|(name, p)| p.dataplane_entry(name))
            .collect()
    }

    /// Return a point-in-time snapshot of all configured profiles for CLI/API/Web UI.
    pub fn snapshot(&self, now: Instant) -> Vec<PortKnockProfileSnapshot> {
        self.profiles
            .iter()
            .map(|(name, p)| {
                let unlocked = p
                    .unlocked
                    .iter()
                    .filter(|(_, exp)| **exp > now)
                    .map(|(ip, exp)| UnlockedIpSnapshot {
                        ip: ip.to_string(),
                        remaining_secs: exp.saturating_duration_since(now).as_secs(),
                    })
                    .collect();
                let mut pending: Vec<PendingStageSnapshot> = p
                    .stages
                    .iter()
                    .filter(|(_, pr)| pr.expires_at > now)
                    .map(|(ip, pr)| PendingStageSnapshot {
                        ip: ip.to_string(),
                        stage: pr.stage,
                        total_stages: p.sequence.len(),
                        remaining_secs: pr.expires_at.saturating_duration_since(now).as_secs(),
                    })
                    .collect();
                pending.sort_by(|a, b| a.ip.cmp(&b.ip));
                PortKnockProfileSnapshot {
                    name: name.clone(),
                    sequence: p
                        .sequence
                        .iter()
                        .map(|s| format!("{}/{}", s.port, s.proto.as_str()))
                        .collect(),
                    close_sequence: p
                        .close_sequence
                        .iter()
                        .map(|s| format!("{}/{}", s.port, s.proto.as_str()))
                        .collect(),
                    sequence_timeout: p.sequence_timeout.as_secs(),
                    open_duration: p.open_duration.as_secs(),
                    interface: p.interface.clone(),
                    description: p.description.clone(),
                    unlocked,
                    pending,
                    total_unlocks: p.total_unlocks,
                    total_closes: p.total_closes,
                }
            })
            .collect()
    }
}

/// Thread-safe handle shared between the port-knocking daemon, CLI `show`/`clear`, and REST API.
#[derive(Debug, Clone, Default)]
pub struct PortKnockStatus {
    inner: Arc<Mutex<PortKnockEngine>>,
}

impl PortKnockStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &BTreeMap<String, PortKnockingConfig>) {
        self.inner.lock().expect("port-knock lock").configure(cfg);
    }

    pub fn snapshot(&self) -> Vec<PortKnockProfileSnapshot> {
        self.inner
            .lock()
            .expect("port-knock lock")
            .snapshot(Instant::now())
    }

    /// Clear unlocked IPs for one profile (or all if `None`) and push updated sets to `nf_tables`.
    pub fn clear_and_sync(&self, profile: Option<&str>) -> usize {
        let (cleared, entries) = {
            let mut guard = self.inner.lock().expect("port-knock lock");
            let (cleared, affected) = guard.clear(profile);
            let entries = guard.dataplane_entries(Some(&affected));
            (cleared, entries)
        };
        if !entries.is_empty() {
            let _ = apply_edl_sets(&entries);
        }
        cleared
    }
}

/// Background port-knocking daemon supervised by [`crate::ServiceManager`].
pub async fn run_port_knock_daemon(status: PortKnockStatus, logger: LogRingBuffer) {
    // Sync initial sets immediately so surviving unlocked IPs persist across unrelated commits.
    let initial_entries = {
        let guard = status.inner.lock().expect("port-knock lock");
        guard.dataplane_entries(None)
    };
    if !initial_entries.is_empty() {
        let _ = tokio::task::spawn_blocking(move || apply_edl_sets(&initial_entries)).await;
    }

    #[cfg(target_os = "linux")]
    run_linux_packet_loop(status, logger).await;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = logger;
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tick.tick().await;
            let mut guard = status.inner.lock().expect("port-knock lock");
            let _ = guard.expire(Instant::now());
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_linux_packet_loop(status: PortKnockStatus, logger: LogRingBuffer) {
    use std::os::fd::{AsRawFd, RawFd};
    use tokio::io::unix::AsyncFd;

    struct RawPacketFd(RawFd);
    impl AsRawFd for RawPacketFd {
        fn as_raw_fd(&self) -> RawFd {
            self.0
        }
    }
    impl Drop for RawPacketFd {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.0);
            }
        }
    }

    let eth_p_all = (libc::ETH_P_ALL as u16).to_be() as libc::c_int;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, eth_p_all) };
    if fd < 0 {
        logger.warn(
            "port-knocking",
            format!(
                "failed to open AF_PACKET socket: {}",
                std::io::Error::last_os_error()
            ),
        );
        return;
    }
    let raw = RawPacketFd(fd);
    unsafe {
        let flags = libc::fcntl(raw.as_raw_fd(), libc::F_GETFL, 0);
        libc::fcntl(raw.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }

    let async_fd = match AsyncFd::new(raw) {
        Ok(afd) => afd,
        Err(e) => {
            logger.warn(
                "port-knocking",
                format!("failed to register AF_PACKET AsyncFd: {e}"),
            );
            return;
        }
    };

    logger.info("port-knocking", "AF_PACKET port-knocking listener active");

    let mut ifname_cache: HashMap<i32, String> = HashMap::new();
    let mut buf = [0u8; 2048];
    let mut expiry_tick = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            _ = expiry_tick.tick() => {
                let (events, entries) = {
                    let mut guard = status.inner.lock().expect("port-knock lock");
                    let events = guard.expire(Instant::now());
                    if events.is_empty() {
                        (events, Vec::new())
                    } else {
                        let mut names: Vec<String> = events.iter().map(|e| e.profile().to_owned()).collect();
                        names.sort();
                        names.dedup();
                        let entries = guard.dataplane_entries(Some(&names));
                        (events, entries)
                    }
                };
                if !entries.is_empty() {
                    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || apply_edl_sets(&entries)).await {
                        logger.warn("port-knocking", format!("failed updating nf_tables set on expiry: {e}"));
                    }
                    for ev in events {
                        if let KnockEvent::Expired { profile, ip } = ev {
                            logger.info("port-knocking", format!("profile `{profile}`: expired {ip}"));
                        }
                    }
                }
            }
            readable = async_fd.readable() => {
                let mut guard = match readable {
                    Ok(g) => g,
                    Err(e) => {
                        logger.warn("port-knocking", format!("AF_PACKET readable error: {e}"));
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                };

                let mut batch_events: Vec<KnockEvent> = Vec::new();
                loop {
                    let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                    let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                    let n = unsafe {
                        libc::recvfrom(
                            async_fd.get_ref().as_raw_fd(),
                            buf.as_mut_ptr() as *mut libc::c_void,
                            buf.len(),
                            0,
                            &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                            &mut slen,
                        )
                    };
                    if n < 0 {
                        let err = std::io::Error::last_os_error();
                        if err.kind() == std::io::ErrorKind::WouldBlock {
                            guard.clear_ready();
                            break;
                        }
                        guard.clear_ready();
                        break;
                    }
                    // Ignore router-originated outbound packets.
                    if sll.sll_pkttype == libc::PACKET_OUTGOING as u8 {
                        continue;
                    }
                    let Some(pkt) = parse_ethernet_knock(&buf[..n as usize]) else {
                        continue;
                    };
                    let ifidx = sll.sll_ifindex;
                    let ifname = ifname_cache.entry(ifidx).or_insert_with(|| {
                        let mut name_buf = [0 as libc::c_char; libc::IFNAMSIZ];
                        let ptr = unsafe {
                            libc::if_indextoname(ifidx as libc::c_uint, name_buf.as_mut_ptr())
                        };
                        if ptr.is_null() {
                            String::new()
                        } else {
                            unsafe { std::ffi::CStr::from_ptr(name_buf.as_ptr()) }
                                .to_string_lossy()
                                .into_owned()
                        }
                    });
                    let if_opt = (!ifname.is_empty()).then_some(ifname.as_str());
                    let mut eng = status.inner.lock().expect("port-knock lock");
                    let evs = eng.process_packet(if_opt, pkt, Instant::now());
                    batch_events.extend(evs);
                }

                if !batch_events.is_empty() {
                    let mut names: Vec<String> = batch_events.iter().map(|e| e.profile().to_owned()).collect();
                    names.sort();
                    names.dedup();
                    let entries = {
                        let eng = status.inner.lock().expect("port-knock lock");
                        eng.dataplane_entries(Some(&names))
                    };
                    if let Ok(Err(e)) = tokio::task::spawn_blocking(move || apply_edl_sets(&entries)).await {
                        logger.warn("port-knocking", format!("failed updating nf_tables set: {e}"));
                    }
                    for ev in batch_events {
                        match ev {
                            KnockEvent::Unlocked { profile, ip, open_duration_secs } => {
                                logger.info(
                                    "port-knocking",
                                    format!("profile `{profile}`: unlocked {ip} for {open_duration_secs}s"),
                                );
                            }
                            KnockEvent::Closed { profile, ip } => {
                                logger.info(
                                    "port-knocking",
                                    format!("profile `{profile}`: closed/revoked {ip}"),
                                );
                            }
                            KnockEvent::Expired { .. } => {}
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn build_ipv4_frame(src: [u8; 4], proto: u8, dport: u16, tcp_flags: u8, vlan: Option<u16>) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        if let Some(vid) = vlan {
            frame.extend_from_slice(&0x8100u16.to_be_bytes());
            frame.extend_from_slice(&vid.to_be_bytes());
        }
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        let mut ip = [0u8; 20];
        ip[0] = 0x45;
        ip[9] = proto;
        ip[12..16].copy_from_slice(&src);
        frame.extend_from_slice(&ip);
        if proto == 6 {
            let mut tcp = [0u8; 20];
            tcp[2..4].copy_from_slice(&dport.to_be_bytes());
            tcp[13] = tcp_flags;
            frame.extend_from_slice(&tcp);
        } else {
            let mut udp = [0u8; 8];
            udp[2..4].copy_from_slice(&dport.to_be_bytes());
            frame.extend_from_slice(&udp);
        }
        frame
    }

    fn build_ipv6_frame(src: Ipv6Addr, proto: u8, dport: u16, tcp_flags: u8) -> Vec<u8> {
        let mut frame = vec![0u8; 12];
        frame.extend_from_slice(&0x86ddu16.to_be_bytes());
        let mut ip = [0u8; 40];
        ip[0] = 0x60;
        ip[6] = proto;
        ip[8..24].copy_from_slice(&src.octets());
        frame.extend_from_slice(&ip);
        if proto == 6 {
            let mut tcp = [0u8; 20];
            tcp[2..4].copy_from_slice(&dport.to_be_bytes());
            tcp[13] = tcp_flags;
            frame.extend_from_slice(&tcp);
        } else {
            let mut udp = [0u8; 8];
            udp[2..4].copy_from_slice(&dport.to_be_bytes());
            frame.extend_from_slice(&udp);
        }
        frame
    }

    #[test]
    fn parses_ipv4_vlan_and_ipv6_knocks_and_ignores_syn_ack() {
        let f_syn = build_ipv4_frame([203, 0, 113, 10], 6, 7000, 0x02, None);
        assert_eq!(
            parse_ethernet_knock(&f_syn),
            Some(KnockPacket {
                src_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
                proto: KnockProto::Tcp,
                dst_port: 7000,
            })
        );

        let f_synack = build_ipv4_frame([203, 0, 113, 10], 6, 7000, 0x12, None);
        assert_eq!(parse_ethernet_knock(&f_synack), None);

        let f_vlan_udp = build_ipv4_frame([198, 51, 100, 5], 17, 8000, 0, Some(201));
        assert_eq!(
            parse_ethernet_knock(&f_vlan_udp),
            Some(KnockPacket {
                src_ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5)),
                proto: KnockProto::Udp,
                dst_port: 8000,
            })
        );

        let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x42);
        let f_v6 = build_ipv6_frame(v6, 6, 9000, 0x02);
        assert_eq!(
            parse_ethernet_knock(&f_v6),
            Some(KnockPacket {
                src_ip: IpAddr::V6(v6),
                proto: KnockProto::Tcp,
                dst_port: 9000,
            })
        );
    }

    #[test]
    fn mikrotik_staged_knock_sequence_unlock_close_and_expiry() {
        let mut cfg = BTreeMap::new();
        cfg.insert(
            "ssh-knock".into(),
            PortKnockingConfig {
                sequence: vec!["7000/tcp".into(), "8000/udp".into()],
                close_sequence: vec!["9000/tcp".into()],
                sequence_timeout: 10,
                open_duration: 60,
                interface: Some("eth0".into()),
                description: Some("SSH access".into()),
            },
        );

        let mut eng = PortKnockEngine::new();
        eng.configure(&cfg);

        let t0 = Instant::now();
        let src = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

        // Wrong interface is ignored.
        assert!(
            eng.process_packet(
                Some("eth1"),
                KnockPacket {
                    src_ip: src,
                    proto: KnockProto::Tcp,
                    dst_port: 7000
                },
                t0
            )
            .is_empty()
        );

        // Step 1 on eth0 advances to stage 1.
        assert!(
            eng.process_packet(
                Some("eth0"),
                KnockPacket {
                    src_ip: src,
                    proto: KnockProto::Tcp,
                    dst_port: 7000
                },
                t0
            )
            .is_empty()
        );
        let snap1 = eng.snapshot(t0);
        assert_eq!(snap1[0].pending.len(), 1);
        assert_eq!(snap1[0].pending[0].stage, 1);
        assert!(snap1[0].unlocked.is_empty());

        // Unrelated traffic does not reset stage 1.
        assert!(
            eng.process_packet(
                Some("eth0"),
                KnockPacket {
                    src_ip: src,
                    proto: KnockProto::Tcp,
                    dst_port: 443
                },
                t0 + Duration::from_secs(2)
            )
            .is_empty()
        );

        // Step 2 within sequence_timeout unlocks the IP.
        let evs = eng.process_packet(
            Some("eth0"),
            KnockPacket {
                src_ip: src,
                proto: KnockProto::Udp,
                dst_port: 8000,
            },
            t0 + Duration::from_secs(5),
        );
        assert_eq!(
            evs,
            vec![KnockEvent::Unlocked {
                profile: "ssh-knock".into(),
                ip: src,
                open_duration_secs: 60,
            }]
        );

        let dp = eng.dataplane_entries(None);
        assert_eq!(dp.len(), 1);
        assert_eq!(dp[0].name, "pk_ssh-knock");
        assert_eq!(dp[0].host_ips, vec![Ipv4Addr::new(203, 0, 113, 7)]);

        // Close sequence immediately revokes access.
        let close_evs = eng.process_packet(
            Some("eth0"),
            KnockPacket {
                src_ip: src,
                proto: KnockProto::Tcp,
                dst_port: 9000,
            },
            t0 + Duration::from_secs(10),
        );
        assert_eq!(
            close_evs,
            vec![KnockEvent::Closed {
                profile: "ssh-knock".into(),
                ip: src,
            }]
        );
        assert!(eng.dataplane_entries(None)[0].host_ips.is_empty());

        // Re-knock and test open_duration expiry.
        eng.process_packet(
            Some("eth0"),
            KnockPacket {
                src_ip: src,
                proto: KnockProto::Tcp,
                dst_port: 7000,
            },
            t0 + Duration::from_secs(20),
        );
        eng.process_packet(
            Some("eth0"),
            KnockPacket {
                src_ip: src,
                proto: KnockProto::Udp,
                dst_port: 8000,
            },
            t0 + Duration::from_secs(21),
        );
        assert!(eng.expire(t0 + Duration::from_secs(80)).is_empty());
        let exp = eng.expire(t0 + Duration::from_secs(82));
        assert_eq!(
            exp,
            vec![KnockEvent::Expired {
                profile: "ssh-knock".into(),
                ip: src,
            }]
        );
    }

    #[test]
    fn stage_timeout_resets_progress_and_ipv6_emits_cidr() {
        let mut cfg = BTreeMap::new();
        cfg.insert(
            "v6-knock".into(),
            PortKnockingConfig {
                sequence: vec!["5000/tcp".into(), "6000/tcp".into()],
                close_sequence: vec![],
                sequence_timeout: 5,
                open_duration: 120,
                interface: None,
                description: None,
            },
        );
        let mut eng = PortKnockEngine::new();
        eng.configure(&cfg);

        let t0 = Instant::now();
        let v6 = IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1));
        eng.process_packet(
            None,
            KnockPacket {
                src_ip: v6,
                proto: KnockProto::Tcp,
                dst_port: 5000,
            },
            t0,
        );
        // Step 2 arrives after sequence_timeout -> ignored.
        assert!(
            eng.process_packet(
                None,
                KnockPacket {
                    src_ip: v6,
                    proto: KnockProto::Tcp,
                    dst_port: 6000
                },
                t0 + Duration::from_secs(6)
            )
            .is_empty()
        );
        // Fresh step 1 + step 2 -> unlocks IPv6 as /128 CIDR.
        eng.process_packet(
            None,
            KnockPacket {
                src_ip: v6,
                proto: KnockProto::Tcp,
                dst_port: 5000,
            },
            t0 + Duration::from_secs(7),
        );
        let evs = eng.process_packet(
            None,
            KnockPacket {
                src_ip: v6,
                proto: KnockProto::Tcp,
                dst_port: 6000,
            },
            t0 + Duration::from_secs(8),
        );
        assert_eq!(evs.len(), 1);
        let dp = eng.dataplane_entries(None);
        assert_eq!(dp[0].cidrs, vec!["2001:db8::1/128".to_string()]);
    }
}
