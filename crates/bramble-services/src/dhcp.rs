//! Built-in RFC 2131 DHCPv4 server.

use std::collections::BTreeMap;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use bramble_config::Config;
use tokio::net::UdpSocket;

use crate::ServiceError;
use crate::lease::{LeaseSyncRecord, LeaseTable};
use crate::syslog::LogRingBuffer;
use crate::vrrp::VrrpStatus;

/// Optional HA settings for VRRP-aware DHCP serving and lease synchronization.
#[derive(Debug, Clone, Default)]
pub struct DhcpHaOptions {
    pub vrrp_group: Option<String>,
    pub vrrp_status: Option<VrrpStatus>,
    pub sync_target: Option<SocketAddr>,
}

const DHCP_MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const DEFAULT_LEASE_SECS: u32 = 3600;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DhcpMsgType {
    Discover = 1,
    Offer = 2,
    Request = 3,
    Decline = 4,
    Ack = 5,
    Nak = 6,
    Release = 7,
    Inform = 8,
}

impl DhcpMsgType {
    fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::Discover),
            2 => Some(Self::Offer),
            3 => Some(Self::Request),
            4 => Some(Self::Decline),
            5 => Some(Self::Ack),
            6 => Some(Self::Nak),
            7 => Some(Self::Release),
            8 => Some(Self::Inform),
            _ => None,
        }
    }
}

/// Parsed subset of an incoming DHCPv4 packet.
#[derive(Debug, Clone)]
pub struct DhcpPacket {
    pub op: u8,
    pub xid: u32,
    pub flags: u16,
    pub ciaddr: Ipv4Addr,
    pub giaddr: Ipv4Addr,
    pub chaddr: [u8; 6],
    pub msg_type: DhcpMsgType,
    pub requested_ip: Option<Ipv4Addr>,
    pub server_id: Option<Ipv4Addr>,
    pub client_id: Option<Vec<u8>>,
    pub hostname: Option<String>,
}

impl DhcpPacket {
    pub fn mac_string(&self) -> String {
        self.chaddr
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// Parse a raw UDP DHCPv4 payload.
    pub fn parse(buf: &[u8]) -> Option<Self> {
        if buf.len() < 240 || buf[236..240] != DHCP_MAGIC_COOKIE {
            return None;
        }
        let op = buf[0];
        let xid = u32::from_be_bytes(buf[4..8].try_into().ok()?);
        let flags = u16::from_be_bytes(buf[10..12].try_into().ok()?);
        let ciaddr = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
        let giaddr = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);
        let chaddr: [u8; 6] = buf[28..34].try_into().ok()?;

        let mut msg_type = None;
        let mut requested_ip = None;
        let mut server_id = None;
        let mut client_id = None;
        let mut hostname = None;

        let mut i = 240;
        while i < buf.len() {
            let opt = buf[i];
            if opt == 255 {
                break;
            }
            if opt == 0 {
                i += 1;
                continue;
            }
            if i + 1 >= buf.len() {
                break;
            }
            let len = buf[i + 1] as usize;
            if i + 2 + len > buf.len() {
                break;
            }
            let val = &buf[i + 2..i + 2 + len];
            match opt {
                53 if len == 1 => msg_type = DhcpMsgType::from_u8(val[0]),
                50 if len == 4 => requested_ip = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
                54 if len == 4 => server_id = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
                61 if !val.is_empty() => client_id = Some(val.to_vec()),
                12 if !val.is_empty() => {
                    hostname = String::from_utf8(val.to_vec()).ok();
                }
                _ => {}
            }
            i += 2 + len;
        }

        Some(Self {
            op,
            xid,
            flags,
            ciaddr,
            giaddr,
            chaddr,
            msg_type: msg_type?,
            requested_ip,
            server_id,
            client_id,
            hostname,
        })
    }
}

/// Subnet pool configuration compiled from [`Config`].
#[derive(Debug, Clone)]
pub struct SubnetPool {
    pub network: Ipv4Addr,
    pub mask: Ipv4Addr,
    pub server_ip: Ipv4Addr,
    pub range_start: Ipv4Addr,
    pub range_stop: Ipv4Addr,
    pub lease_secs: u32,
    pub router: Option<Ipv4Addr>,
    pub domain_name: Option<String>,
    pub vrrp_group: Option<String>,
    pub dns_servers: Vec<Ipv4Addr>,
    pub ntp_servers: Vec<Ipv4Addr>,
    pub custom_options: Vec<(u8, Vec<u8>)>,
    pub static_mappings: BTreeMap<String, Ipv4Addr>,
}

impl SubnetPool {
    /// Allocate or look up an IPv4 address for `mac`.
    pub fn allocate(&self, mac: &str, leases: &LeaseTable) -> Option<Ipv4Addr> {
        // 1. Static MAC reservation
        if let Some(&ip) = self.static_mappings.get(mac) {
            return Some(ip);
        }

        // 2. Existing active lease for this MAC
        if let Some(existing) = leases.list_active().into_iter().find(|l| l.mac == mac)
            && self.contains(existing.ip)
        {
            return Some(existing.ip);
        }

        // 3. First free IP in [range_start, range_stop]
        let start = u32::from(self.range_start);
        let stop = u32::from(self.range_stop);
        for raw in start..=stop {
            let candidate = Ipv4Addr::from(raw);
            if candidate == self.server_ip {
                continue;
            }
            if self.static_mappings.values().any(|&ip| ip == candidate) {
                continue;
            }
            if leases.find_by_ip(candidate).is_none() {
                return Some(candidate);
            }
        }
        None
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & u32::from(self.mask)) == (u32::from(self.network) & u32::from(self.mask))
    }
}

/// Build a DHCPv4 reply (`OFFER`, `ACK`, or `NAK`).
pub fn build_reply(
    req: &DhcpPacket,
    reply_type: DhcpMsgType,
    yiaddr: Ipv4Addr,
    pool: &SubnetPool,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 240];
    pkt[0] = 2; // BOOTREPLY
    pkt[1] = 1; // Ethernet
    pkt[2] = 6; // HLEN
    pkt[4..8].copy_from_slice(&req.xid.to_be_bytes());
    pkt[10..12].copy_from_slice(&req.flags.to_be_bytes());
    if reply_type == DhcpMsgType::Ack && req.msg_type == DhcpMsgType::Inform {
        pkt[12..16].copy_from_slice(&req.ciaddr.octets());
    }
    pkt[16..20].copy_from_slice(&yiaddr.octets());
    pkt[20..24].copy_from_slice(&pool.server_ip.octets());
    pkt[24..28].copy_from_slice(&req.giaddr.octets());
    pkt[28..34].copy_from_slice(&req.chaddr);
    pkt[236..240].copy_from_slice(&DHCP_MAGIC_COOKIE);

    // Option 53: DHCP Message Type
    pkt.extend_from_slice(&[53, 1, reply_type as u8]);
    // Option 54: Server Identifier
    pkt.extend_from_slice(&[54, 4]);
    pkt.extend_from_slice(&pool.server_ip.octets());

    if reply_type != DhcpMsgType::Nak {
        if req.msg_type != DhcpMsgType::Inform {
            // Option 51: Lease Time
            pkt.extend_from_slice(&[51, 4]);
            pkt.extend_from_slice(&pool.lease_secs.to_be_bytes());
            // Option 58: Renewal (T1 = 50% of lease)
            let t1 = pool.lease_secs / 2;
            pkt.extend_from_slice(&[58, 4]);
            pkt.extend_from_slice(&t1.to_be_bytes());
            // Option 59: Rebinding (T2 = 87.5% of lease)
            let t2 = (pool.lease_secs * 7) / 8;
            pkt.extend_from_slice(&[59, 4]);
            pkt.extend_from_slice(&t2.to_be_bytes());
        }
        // Option 1: Subnet Mask
        pkt.extend_from_slice(&[1, 4]);
        pkt.extend_from_slice(&pool.mask.octets());
        // Option 3: Router
        if let Some(gw) = pool.router {
            pkt.extend_from_slice(&[3, 4]);
            pkt.extend_from_slice(&gw.octets());
        }
        // Option 6: DNS Servers
        if !pool.dns_servers.is_empty() {
            pkt.push(6);
            pkt.push((pool.dns_servers.len() * 4) as u8);
            for dns in &pool.dns_servers {
                pkt.extend_from_slice(&dns.octets());
            }
        }
        // Option 15: Domain Name
        if let Some(domain) = &pool.domain_name
            && !domain.is_empty()
            && domain.len() <= 255
        {
            pkt.push(15);
            pkt.push(domain.len() as u8);
            pkt.extend_from_slice(domain.as_bytes());
        }
        // Option 42: NTP Servers
        if !pool.ntp_servers.is_empty() {
            pkt.push(42);
            pkt.push((pool.ntp_servers.len() * 4) as u8);
            for ntp in &pool.ntp_servers {
                pkt.extend_from_slice(&ntp.octets());
            }
        }
        // Custom DHCP options
        for (code, data) in &pool.custom_options {
            if !data.is_empty() && data.len() <= 255 {
                pkt.push(*code);
                pkt.push(data.len() as u8);
                pkt.extend_from_slice(data);
            }
        }
    }

    pkt.push(255); // End
    pkt
}

/// Compile [`SubnetPool`]s from [`Config`].
pub fn compile_pools(config: &Config) -> Vec<SubnetPool> {
    let mut pools = Vec::new();
    for (cidr, net) in &config.service.dhcp_server.network {
        let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
            continue;
        };
        let Ok(network) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        let Ok(prefix) = prefix_str.parse::<u8>() else {
            continue;
        };
        if prefix > 32 {
            continue;
        }
        let mask_u32 = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        let mask = Ipv4Addr::from(mask_u32);

        let router = net
            .default_router
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let server_ip = router.unwrap_or_else(|| Ipv4Addr::from(u32::from(network) + 1));

        let range_start = net
            .range_start
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or_else(|| Ipv4Addr::from(u32::from(network) + 100));
        let range_stop = net
            .range_stop
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .unwrap_or_else(|| Ipv4Addr::from(u32::from(network) + 200));

        let dns_servers = net
            .dns_server
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
        let ntp_servers = net
            .ntp_server
            .iter()
            .filter_map(|s| s.parse::<Ipv4Addr>().ok())
            .collect();
        let custom_options = net
            .option
            .iter()
            .filter_map(|(&code, val)| encode_custom_option(val).map(|bytes| (code, bytes)))
            .collect();

        let mut static_mappings = BTreeMap::new();
        for mapping in net.static_mapping.values() {
            if let (Some(mac), Some(ip_s)) = (&mapping.mac, &mapping.ip)
                && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
            {
                static_mappings.insert(mac.replace('-', ":").to_ascii_lowercase(), ip);
            }
        }

        pools.push(SubnetPool {
            network,
            mask,
            server_ip,
            range_start,
            range_stop,
            lease_secs: net.lease.unwrap_or(DEFAULT_LEASE_SECS),
            router,
            domain_name: net.domain_name.clone(),
            vrrp_group: net
                .vrrp_group
                .clone()
                .or_else(|| config.service.dhcp_server.vrrp_group.clone()),
            dns_servers,
            ntp_servers,
            custom_options,
            static_mappings,
        });
    }
    pools
}

fn encode_custom_option(val: &str) -> Option<Vec<u8>> {
    if let Some(hex_str) = val.strip_prefix("hex:") {
        let clean: String = hex_str.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
        if clean.len() % 2 != 0 {
            return None;
        }
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
            .collect()
    } else if let Ok(ip) = val.parse::<Ipv4Addr>() {
        Some(ip.octets().to_vec())
    } else {
        Some(val.as_bytes().to_vec())
    }
}

/// Select the matching [`SubnetPool`] for `req` (RFC 2131 §4.3: giaddr, ciaddr, requested_ip).
fn select_pool<'a>(req: &DhcpPacket, pools: &'a [SubnetPool]) -> Option<&'a SubnetPool> {
    if !req.giaddr.is_unspecified()
        && let Some(p) = pools.iter().find(|p| p.contains(req.giaddr))
    {
        return Some(p);
    }
    if !req.ciaddr.is_unspecified()
        && let Some(p) = pools.iter().find(|p| p.contains(req.ciaddr))
    {
        return Some(p);
    }
    if let Some(rip) = req.requested_ip
        && let Some(p) = pools.iter().find(|p| p.contains(rip))
    {
        return Some(p);
    }
    pools.first()
}

/// Process a single incoming DHCPv4 packet against `pools` and `leases` (RFC 2131 §4.3).
pub fn handle_dhcp_packet(
    req: &DhcpPacket,
    pools: &[SubnetPool],
    leases: &LeaseTable,
) -> Option<Vec<u8>> {
    if req.op != 1 {
        return None;
    }
    let pool = select_pool(req, pools)?;
    let mac = req.mac_string();

    match req.msg_type {
        DhcpMsgType::Discover => {
            let ip = pool.allocate(&mac, leases)?;
            Some(build_reply(req, DhcpMsgType::Offer, ip, pool))
        }
        DhcpMsgType::Request => {
            // RFC 2131 §4.3.2: if client selected a different Server Identifier, silently ignore.
            if let Some(sid) = req.server_id
                && sid != pool.server_ip
            {
                return None;
            }
            let target_ip = req
                .requested_ip
                .or_else(|| (!req.ciaddr.is_unspecified()).then_some(req.ciaddr));

            let ip = match target_ip {
                Some(rip) => {
                    if !pool.contains(rip) {
                        return Some(build_reply(req, DhcpMsgType::Nak, Ipv4Addr::UNSPECIFIED, pool));
                    }
                    // If leased to a *different* client MAC, send DHCPNAK.
                    if let Some(existing) = leases.find_by_ip(rip)
                        && existing.mac != mac
                    {
                        return Some(build_reply(req, DhcpMsgType::Nak, Ipv4Addr::UNSPECIFIED, pool));
                    }
                    // If this MAC has a static mapping to a different IP, send DHCPNAK.
                    if let Some(&static_ip) = pool.static_mappings.get(&mac)
                        && static_ip != rip
                    {
                        return Some(build_reply(req, DhcpMsgType::Nak, Ipv4Addr::UNSPECIFIED, pool));
                    }
                    rip
                }
                None => pool.allocate(&mac, leases)?,
            };
            leases.upsert(
                mac,
                ip,
                req.hostname.clone(),
                Duration::from_secs(u64::from(pool.lease_secs)),
            );
            Some(build_reply(req, DhcpMsgType::Ack, ip, pool))
        }
        DhcpMsgType::Decline => {
            // RFC 2131 §4.3.3: client detected address conflict; remove MAC's lease and mark IP
            // temporarily reserved so we don't immediately re-offer it.
            leases.remove_by_mac(&mac);
            if let Some(bad_ip) = req.requested_ip.filter(|&ip| pool.contains(ip)) {
                leases.upsert(
                    format!("conflict:{bad_ip}"),
                    bad_ip,
                    Some("declined".into()),
                    Duration::from_secs(300),
                );
            }
            None
        }
        DhcpMsgType::Release => {
            leases.remove_by_mac(&mac);
            None
        }
        DhcpMsgType::Inform => {
            // RFC 2131 §4.3.5: return configuration parameters with yiaddr = 0.0.0.0, no lease.
            Some(build_reply(req, DhcpMsgType::Ack, Ipv4Addr::UNSPECIFIED, pool))
        }
        _ => None,
    }
}

/// Run the DHCPv4 server loop, binding each pool to its matching LAN interface on Linux.
pub async fn run_dhcp_server(
    pools: Vec<SubnetPool>,
    leases: LeaseTable,
    logger: Option<LogRingBuffer>,
) -> Result<(), ServiceError> {
    run_dhcp_server_with_ha(pools, leases, logger, DhcpHaOptions::default()).await
}

pub async fn run_dhcp_server_with_ha(
    pools: Vec<SubnetPool>,
    leases: LeaseTable,
    logger: Option<LogRingBuffer>,
    ha: DhcpHaOptions,
) -> Result<(), ServiceError> {
    if pools.is_empty() {
        return Ok(());
    }

    #[cfg(target_os = "linux")]
    {
        let mut set = tokio::task::JoinSet::new();
        for pool in pools {
            let l = leases.clone();
            let log = logger.clone();
            let ha_c = ha.clone();
            set.spawn(async move {
                if let Err(err) = run_pool_server_linux(pool, l, log.as_ref(), ha_c).await
                    && let Some(log) = log
                {
                    log.error("dhcp-server", format!("pool error: {err}"));
                }
            });
        }
        while set.join_next().await.is_some() {}
        return Ok(());
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = logger;
        let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67)).await?;
        sock.set_broadcast(true)?;
        serve_dhcp_socket(sock, pools, leases, ha).await
    }
}

#[cfg(target_os = "linux")]
async fn run_pool_server_linux(
    pool: SubnetPool,
    leases: LeaseTable,
    logger: Option<&LogRingBuffer>,
    ha: DhcpHaOptions,
) -> Result<(), ServiceError> {
    use std::ffi::CString;
    use std::os::fd::AsRawFd;

    let ifname = find_pool_interface(&pool).await;
    let sock2 = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::DGRAM,
        Some(socket2::Protocol::UDP),
    )?;
    sock2.set_reuse_address(true)?;
    sock2.set_broadcast(true)?;
    sock2.set_nonblocking(true)?;

    if let Some(ref name) = ifname
        && let Ok(c_name) = CString::new(name.as_str())
    {
        unsafe {
            libc::setsockopt(
                sock2.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                c_name.as_ptr() as *const libc::c_void,
                (name.len() + 1) as libc::socklen_t,
            );
        }
        if let Some(log) = logger {
            log.info("dhcp-server", format!("bound pool {} to {name}", pool.network));
        }
    } else if let Some(log) = logger {
        log.warn(
            "dhcp-server",
            format!("no interface matched pool {}; binding 0.0.0.0:67", pool.network),
        );
    }

    let addr = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 67);
    let mut attempts = 0u8;
    loop {
        match sock2.bind(&socket2::SockAddr::from(addr)) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AddrInUse && attempts < 10 => {
                attempts += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let std_sock: std::net::UdpSocket = sock2.into();
    let sock = UdpSocket::from_std(std_sock)?;
    serve_dhcp_socket(sock, vec![pool], leases, ha).await
}

#[cfg(target_os = "linux")]
async fn find_pool_interface(pool: &SubnetPool) -> Option<String> {
    let ifaces = bramble_dataplane::linux::interfaces::query_interfaces_async()
        .await
        .ok()?;
    for iface in ifaces {
        for cidr in &iface.addresses {
            if let Some((ip_s, _)) = cidr.split_once('/')
                && let Ok(ip) = ip_s.parse::<Ipv4Addr>()
                && pool.contains(ip)
            {
                return Some(iface.name);
            }
        }
    }
    None
}

async fn serve_dhcp_socket(
    sock: UdpSocket,
    pools: Vec<SubnetPool>,
    leases: LeaseTable,
    ha: DhcpHaOptions,
) -> Result<(), ServiceError> {
    let mut buf = [0u8; 1500];
    let sync_sock = if ha.sync_target.is_some() {
        UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
            .await
            .ok()
    } else {
        None
    };

    loop {
        let (len, src) = sock.recv_from(&mut buf).await?;
        let active_pools: Vec<SubnetPool> = if let Some(vrrp_st) = &ha.vrrp_status {
            pools
                .iter()
                .filter(|p| {
                    p.vrrp_group
                        .as_ref()
                        .or(ha.vrrp_group.as_ref())
                        .is_none_or(|vg| vrrp_st.is_master(vg))
                })
                .cloned()
                .collect()
        } else {
            pools.clone()
        };
        if active_pools.is_empty() {
            continue;
        }
        if let Some(req) = DhcpPacket::parse(&buf[..len])
            && let Some(reply) = handle_dhcp_packet(&req, &active_pools, &leases)
        {
            let dst = if req.ciaddr != Ipv4Addr::UNSPECIFIED {
                SocketAddr::V4(SocketAddrV4::new(req.ciaddr, 68))
            } else {
                let _ = src;
                SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::BROADCAST, 68))
            };
            let _ = sock.send_to(&reply, dst).await;

            if req.msg_type == DhcpMsgType::Request
                && let (Some(target), Some(ss)) = (ha.sync_target, &sync_sock)
                && let Some(lease) = leases
                    .list_active()
                    .into_iter()
                    .find(|l| l.mac.eq_ignore_ascii_case(&req.mac_string()))
            {
                let rem = lease
                    .expires_at
                    .duration_since(std::time::SystemTime::now())
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                if rem > 0 {
                    let rec = vec![LeaseSyncRecord {
                        mac: lease.mac,
                        ip: lease.ip,
                        hostname: lease.hostname,
                        remaining_secs: rem,
                    }];
                    if let Ok(payload) = serde_json::to_vec(&rec) {
                        let _ = ss.send_to(&payload, target).await;
                    }
                }
            }
        }
    }
}

/// Listen for incoming UDP DHCP lease-sync batches and periodically push full lease state.
pub async fn run_dhcp_lease_sync(
    listen_port: u16,
    peer: Option<SocketAddr>,
    leases: LeaseTable,
    vrrp_gate: Option<(String, VrrpStatus)>,
    logger: Option<LogRingBuffer>,
) -> Result<(), ServiceError> {
    let sock = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, listen_port)).await?;
    if let Some(log) = &logger {
        log.info(
            "dhcp-sync",
            format!(
                "listening on udp/{listen_port} (peer={})",
                peer.map(|p| p.to_string()).unwrap_or_else(|| "none".into())
            ),
        );
    }
    let mut buf = [0u8; 65535];
    let mut ticker = tokio::time::interval(Duration::from_secs(30));
    loop {
        tokio::select! {
            res = sock.recv_from(&mut buf) => {
                if let Ok((n, _src)) = res {
                    let _ = leases.apply_sync_batch(&buf[..n]);
                }
            }
            _ = ticker.tick() => {
                if let Some(target) = peer {
                    let is_master = vrrp_gate
                        .as_ref()
                        .is_none_or(|(vg, st)| st.is_master(vg));
                    if is_master {
                        let payload = leases.encode_sync_batch();
                        if !payload.is_empty() && payload != b"[]" {
                            let _ = sock.send_to(&payload, target).await;
                        }
                    }
                }
            }
        }
    }
}
