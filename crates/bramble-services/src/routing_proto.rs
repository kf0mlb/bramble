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

#[derive(Debug, Clone, Default)]
pub struct DynamicRoutingSnapshot {
    pub bgp_peers: Vec<BgpPeerStatus>,
    pub ospf_neighbors: Vec<OspfNeighborStatus>,
    pub rip_routes: Vec<RipRouteStatus>,
    pub ipv6_pd: Vec<Ipv6PdStatus>,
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
}

// ============================================================================
// BGP-4 (RFC 4271)
// ============================================================================

pub const BGP_PORT: u16 = 179;
const BGP_MARKER: [u8; 16] = [0xff; 16];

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
        };
        let total_len = (19 + body.len()) as u16;
        let mut out = Vec::with_capacity(total_len as usize);
        out.extend_from_slice(&BGP_MARKER);
        out.extend_from_slice(&total_len.to_be_bytes());
        out.push(mtype);
        out.extend_from_slice(&body);
        out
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
                        1 if !val.is_empty() => origin = val[0],
                        2 if val.len() >= 2 => {
                            let count = usize::from(val[1]);
                            for i in 0..count {
                                if 2 + i * 2 + 2 <= val.len() {
                                    as_path.push(u16::from_be_bytes([
                                        val[2 + i * 2],
                                        val[2 + i * 2 + 1],
                                    ]));
                                }
                            }
                        }
                        3 if val.len() == 4 => {
                            next_hop = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3]));
                        }
                        _ => {}
                    }
                    cur = &cur[hdr + alen..];
                }
                let nlri = decode_nlri(&body[nlri_off..]);
                Self::Update {
                    withdrawn,
                    origin,
                    as_path,
                    next_hop,
                    nlri,
                }
            }
            3 if body.len() >= 2 => Self::Notification {
                code: body[0],
                subcode: body[1],
            },
            4 => Self::Keepalive,
            _ => return None,
        };
        Some((msg, total))
    }
}

fn parse_v4_cidr(cidr: &str) -> Option<(Ipv4Addr, u8)> {
    let (ip_s, pfx_s) = cidr.split_once('/')?;
    Some((ip_s.parse().ok()?, pfx_s.parse().ok()?))
}

async fn run_bgp_peer_session(
    mut stream: TcpStream,
    my_as: u32,
    router_id: Ipv4Addr,
    remote_as: u32,
    networks: Vec<(Ipv4Addr, u8)>,
    peer_ip: String,
    peer_addr: IpAddr,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    // Prefixes learned from this peer and installed into the kernel table (RTPROT_BGP), so they
    // can be withdrawn individually or all at once when the session drops.
    let mut installed: std::collections::HashSet<(Ipv4Addr, u8)> = std::collections::HashSet::new();
    let open = BgpMessage::Open {
        version: 4,
        my_as: my_as.min(65535) as u16,
        hold_time: 90,
        bgp_id: router_id,
    }
    .encode();
    if stream.write_all(&open).await.is_err() {
        return;
    }

    let mut rx_buf = [0u8; 4096];
    let mut established = false;
    let started = Instant::now();
    let mut rx_count = 0u32;
    let tx_count = networks.len() as u32;
    let mut last_ka = Instant::now();

    loop {
        if established && last_ka.elapsed() >= Duration::from_secs(30) {
            last_ka = Instant::now();
            if stream.write_all(&BgpMessage::Keepalive.encode()).await.is_err() {
                break;
            }
        }
        let mut peer_notified = false;
        match tokio::time::timeout(Duration::from_secs(2), stream.read(&mut rx_buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) => break,
            Ok(Ok(n)) => {
                let mut off = 0;
                while let Some((msg, used)) = BgpMessage::decode(&rx_buf[off..n]) {
                    off += used;
                    match msg {
                        BgpMessage::Open { .. } => {
                            let _ = stream.write_all(&BgpMessage::Keepalive.encode()).await;
                            if !networks.is_empty() {
                                let upd = BgpMessage::Update {
                                    withdrawn: Vec::new(),
                                    origin: 0,
                                    as_path: vec![my_as.min(65535) as u16],
                                    next_hop: Some(router_id),
                                    nlri: networks.clone(),
                                }
                                .encode();
                                let _ = stream.write_all(&upd).await;
                            }
                            established = true;
                            logger.log(
                                LogLevelProxy::Notice,
                                "bgp",
                                format!("BGP neighbor {peer_ip} (AS {remote_as}) Established"),
                            );
                        }
                        BgpMessage::Keepalive => {
                            if !established {
                                established = true;
                            }
                        }
                        BgpMessage::Update { withdrawn, nlri, .. } => {
                            rx_count += nlri.len() as u32;
                            for (ip, pfx) in &withdrawn {
                                if installed.remove(&(*ip, *pfx))
                                    && let Err(e) = bramble_dataplane::withdraw_dynamic_route_async(
                                        &format!("{ip}/{pfx}"),
                                        peer_addr,
                                        bramble_dataplane::RTPROT_BGP,
                                    )
                                    .await
                                {
                                    logger.log(
                                        SyslogLevel::Warning,
                                        "bgp",
                                        format!("peer {peer_ip}: failed to withdraw {ip}/{pfx}: {e}"),
                                    );
                                }
                            }
                            for (ip, pfx) in &nlri {
                                if let Err(e) = bramble_dataplane::install_dynamic_route_async(
                                    &format!("{ip}/{pfx}"),
                                    peer_addr,
                                    bramble_dataplane::RTPROT_BGP,
                                )
                                .await
                                {
                                    logger.log(
                                        SyslogLevel::Warning,
                                        "bgp",
                                        format!("peer {peer_ip}: failed to install {ip}/{pfx} via {peer_addr}: {e}"),
                                    );
                                } else {
                                    installed.insert((*ip, *pfx));
                                }
                            }
                        }
                        BgpMessage::Notification { .. } => peer_notified = true,
                    }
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

    // Session dropped: withdraw every route learned from this peer and drop it from the summary.
    for (ip, pfx) in installed.drain() {
        if let Err(e) = bramble_dataplane::withdraw_dynamic_route_async(
            &format!("{ip}/{pfx}"),
            peer_addr,
            bramble_dataplane::RTPROT_BGP,
        )
        .await
        {
            logger.log(
                SyslogLevel::Warning,
                "bgp",
                format!("peer {peer_ip}: failed to withdraw {ip}/{pfx} on session close: {e}"),
            );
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

    for (nip, nbr) in &bgp.neighbor {
        if nbr.disable {
            continue;
        }
        let Some(ras) = nbr.remote_as else {
            continue;
        };
        let nip_c = nip.clone();
        let nets_c = networks.clone();
        let st = status.clone();
        let log = logger.clone();
        // eBGP peers default to TTL 1, so a session to a neighbour that is not directly connected
        // needs the hop count raised. Without this `ebgp-multihop` was accepted and ignored, and
        // a multihop peer simply never came up.
        let multihop_ttl = nbr.ebgp_multihop;
        tokio::spawn(async move {
            loop {
                if let Ok(ip) = nip_c.parse::<IpAddr>()
                    && let Ok(stream) = TcpStream::connect(SocketAddr::new(ip, BGP_PORT)).await
                {
                    if let Some(ttl) = multihop_ttl
                        && let Err(e) = stream.set_ttl(u32::from(ttl))
                    {
                        log.log(
                            SyslogLevel::Warning,
                            "bgp",
                            format!("neighbor {nip_c}: could not set multihop TTL {ttl}: {e}"),
                        );
                    }
                    run_bgp_peer_session(
                        stream,
                        my_as,
                        router_id,
                        ras,
                        nets_c.clone(),
                        nip_c.clone(),
                        ip,
                        st.clone(),
                        log.clone(),
                    )
                    .await;
                }
                tokio::time::sleep(Duration::from_secs(10)).await;
            }
        });
    }

    if let Some(l) = listener {
        logger.log(
            SyslogLevel::Info,
            "bgp",
            format!("BGP-4 daemon listening on TCP/{BGP_PORT} (AS {my_as})"),
        );
        while let Ok((stream, addr)) = l.accept().await {
            let ip_s = addr.ip().to_string();
            if let Some(nbr) = bgp.neighbor.get(&ip_s)
                && !nbr.disable
                && let Some(ras) = nbr.remote_as
            {
                let nets_c = networks.clone();
                let st = status.clone();
                let log = logger.clone();
                tokio::spawn(run_bgp_peer_session(
                    stream,
                    my_as,
                    router_id,
                    ras,
                    nets_c,
                    ip_s,
                    addr.ip(),
                    st,
                    log,
                ));
            }
        }
    }
}

// ============================================================================
// OSPFv2 (RFC 2328)
// ============================================================================

pub const OSPF_PROTO: i32 = 89;
pub const OSPF_ALL_SPF: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 5);
const OSPF_HELLO_INTERVAL: u64 = 10;
const OSPF_DEAD_INTERVAL: u64 = 40;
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

/// Encode an OSPFv2 Hello packet (RFC 2328 Section A.3.2).
pub fn encode_ospf_hello(
    router_id: Ipv4Addr,
    area_id: Ipv4Addr,
    netmask: Ipv4Addr,
    hello_interval: u16,
    dead_interval: u32,
    neighbors: &[Ipv4Addr],
) -> Vec<u8> {
    let len = (24 + 20 + neighbors.len() * 4) as u16;
    let mut pkt = Vec::with_capacity(len as usize);
    pkt.push(2); // Version 2
    pkt.push(1); // Type 1 = Hello
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&router_id.octets());
    pkt.extend_from_slice(&area_id.octets());
    pkt.extend_from_slice(&[0u8; 2]); // checksum placeholder
    pkt.extend_from_slice(&0u16.to_be_bytes()); // AuType = 0
    pkt.extend_from_slice(&[0u8; 8]); // Auth
    pkt.extend_from_slice(&netmask.octets());
    pkt.extend_from_slice(&hello_interval.to_be_bytes());
    pkt.push(0x02); // Options: E-bit
    pkt.push(1); // Router Priority
    pkt.extend_from_slice(&dead_interval.to_be_bytes());
    pkt.extend_from_slice(&[0u8; 4]); // DR
    pkt.extend_from_slice(&[0u8; 4]); // BDR
    for n in neighbors {
        pkt.extend_from_slice(&n.octets());
    }
    let csum = rfc1071_checksum(&pkt);
    pkt[12..14].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Decode an OSPFv2 header + Hello router_id & area_id.
pub fn decode_ospf_hello(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if pkt.len() < 44 || pkt[0] != 2 || pkt[1] != 1 {
        return None;
    }
    let rid = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let aid = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    Some((rid, aid))
}

/// Parse the trailing list of active-neighbor Router IDs out of an OSPFv2 Hello (RFC 2328 A.3.2).
pub fn decode_ospf_hello_neighbors(pkt: &[u8]) -> Vec<Ipv4Addr> {
    if pkt.len() < 44 || pkt[0] != 2 || pkt[1] != 1 {
        return Vec::new();
    }
    pkt[44..]
        .chunks_exact(4)
        .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
        .collect()
}

/// Encode a simplified OSPF "Link State Update" (repurposing Type 4) carrying a flat list of stub
/// networks reachable via the sender. This is **not** an RFC 2328 Router-LSA / full link-state
/// database sync: there is no LS age/sequence number, acknowledgment, or SPF computation. It is a
/// small, self-contained reachability flood sufficient for a single-area network where every OSPF
/// router shares one broadcast segment (as in a hub-and-spoke or full-mesh lab), where the
/// shortest path to a neighbor's stub network is always directly via that neighbor.
pub fn encode_ospf_lsu(router_id: Ipv4Addr, area_id: Ipv4Addr, networks: &[(Ipv4Addr, u8)]) -> Vec<u8> {
    let mut body = Vec::new();
    encode_nlri(networks, &mut body);
    let len = (24 + body.len()) as u16;
    let mut pkt = Vec::with_capacity(len as usize);
    pkt.push(2); // Version 2
    pkt.push(4); // Type 4, repurposed here for the simplified stub-network flood
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&router_id.octets());
    pkt.extend_from_slice(&area_id.octets());
    pkt.extend_from_slice(&[0u8; 2]); // checksum placeholder
    pkt.extend_from_slice(&0u16.to_be_bytes()); // AuType = 0
    pkt.extend_from_slice(&[0u8; 8]); // Auth
    pkt.extend_from_slice(&body);
    let csum = rfc1071_checksum(&pkt);
    pkt[12..14].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Decode an `encode_ospf_lsu` packet.
pub fn decode_ospf_lsu(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, Vec<(Ipv4Addr, u8)>)> {
    if pkt.len() < 24 || pkt[0] != 2 || pkt[1] != 4 {
        return None;
    }
    let rid = Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]);
    let aid = Ipv4Addr::new(pkt[8], pkt[9], pkt[10], pkt[11]);
    Some((rid, aid, decode_nlri(&pkt[24..])))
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
enum OspfNbrState {
    Init,
    TwoWay,
    Full,
}

impl OspfNbrState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Init => "Init",
            Self::TwoWay => "2-Way",
            Self::Full => "Full",
        }
    }
}

#[derive(Debug, Clone)]
struct OspfNeighborEntry {
    router_id: Ipv4Addr,
    area: Ipv4Addr,
    state: OspfNbrState,
    last_seen: Instant,
}

type OspfNeighborMap = Arc<Mutex<HashMap<(String, Ipv4Addr), OspfNeighborEntry>>>;
type OspfLearnedRoutes = Arc<Mutex<HashMap<(String, Ipv4Addr), Vec<(Ipv4Addr, u8)>>>>;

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
                    #[cfg(target_os = "linux")]
                    handles.push(tokio::spawn(run_ospf_interface_linux(
                        iface,
                        router_id,
                        is_passive,
                        flood_networks,
                        nb,
                        lr,
                        st,
                        log,
                    )));
                    #[cfg(not(target_os = "linux"))]
                    {
                        let _ = (iface, is_passive, flood_networks, nb, lr, st, log);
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
async fn run_ospf_interface_linux(
    iface: OspfIface,
    router_id: Ipv4Addr,
    passive: bool,
    flood_networks: Vec<(Ipv4Addr, u8)>,
    neighbors: OspfNeighborMap,
    learned: OspfLearnedRoutes,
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
    let dst = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(OSPF_ALL_SPF.octets()),
        },
        sin_zero: [0; 8],
    };

    let send_hello = |known: &[Ipv4Addr]| {
        let pkt = encode_ospf_hello(
            router_id,
            iface.area_id,
            netmask,
            OSPF_HELLO_INTERVAL as u16,
            OSPF_DEAD_INTERVAL as u32,
            known,
        );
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
    let send_lsu = || {
        if flood_networks.is_empty() {
            return;
        }
        let pkt = encode_ospf_lsu(router_id, iface.area_id, &flood_networks);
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

    let mut last_hello = Instant::now() - Duration::from_secs(OSPF_HELLO_INTERVAL);
    let mut last_lsu = Instant::now() - Duration::from_secs(OSPF_HELLO_INTERVAL * 3);
    let mut buf = [0u8; 1500];

    loop {
        // Age out dead neighbors on this interface and withdraw whatever routes they taught us.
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
            let key = (iface.ifname.clone(), *nbr_ip);
            let routes = learned.lock().expect("ospf learned-routes lock").remove(&key);
            if let Some(routes) = routes {
                for (net, len) in routes {
                    let _ = bramble_dataplane::withdraw_dynamic_route_async(
                        &format!("{net}/{len}"),
                        IpAddr::V4(*nbr_ip),
                        bramble_dataplane::RTPROT_OSPF,
                    )
                    .await;
                }
            }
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
            rebuild_ospf_status(&neighbors, &status);
        }

        if !passive && last_hello.elapsed() >= Duration::from_secs(OSPF_HELLO_INTERVAL) {
            let known: Vec<Ipv4Addr> = {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                guard
                    .iter()
                    .filter(|(key, _)| key.0 == iface.ifname)
                    .map(|(_, entry)| entry.router_id)
                    .collect()
            };
            send_hello(&known);
            last_hello = Instant::now();
        }
        if !passive && last_lsu.elapsed() >= Duration::from_secs(OSPF_HELLO_INTERVAL * 3) {
            let has_adjacent = {
                let guard = neighbors.lock().expect("ospf neighbor lock");
                guard.iter().any(|(key, entry)| {
                    key.0 == iface.ifname
                        && matches!(entry.state, OspfNbrState::TwoWay | OspfNbrState::Full)
                })
            };
            if has_adjacent {
                send_lsu();
            }
            last_lsu = Instant::now();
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
                if src_ip != iface.local_ip {
                    if let Some((rid, aid)) = decode_ospf_hello(payload) {
                        if aid == iface.area_id {
                            let saw_us = decode_ospf_hello_neighbors(payload).contains(&router_id);
                            let key = (iface.ifname.clone(), src_ip);
                            let mut guard = neighbors.lock().expect("ospf neighbor lock");
                            let prev_state = guard.get(&key).map(|e| e.state);
                            // Full is only reached once we've exchanged an LSU with this neighbor
                            // (see the Link State Update branch below); a bare mutual Hello only
                            // proves 2-Way connectivity.
                            let new_state = match (saw_us, prev_state) {
                                (true, Some(OspfNbrState::Full)) => OspfNbrState::Full,
                                (true, _) => OspfNbrState::TwoWay,
                                (false, _) => OspfNbrState::Init,
                            };
                            guard.insert(
                                key,
                                OspfNeighborEntry {
                                    router_id: rid,
                                    area: aid,
                                    state: new_state,
                                    last_seen: Instant::now(),
                                },
                            );
                            drop(guard);
                            if prev_state != Some(new_state) {
                                logger.log(
                                    SyslogLevel::Notice,
                                    "ospf",
                                    format!(
                                        "neighbor {rid} ({src_ip}) on `{}` -> {}",
                                        iface.ifname,
                                        new_state.as_str()
                                    ),
                                );
                                rebuild_ospf_status(&neighbors, &status);
                            }
                        }
                    } else if let Some((rid, aid, nets)) = decode_ospf_lsu(payload) {
                        if aid == iface.area_id {
                            let key = (iface.ifname.clone(), src_ip);
                            let mut just_full = false;
                            let mut is_adjacent = false;
                            {
                                let mut guard = neighbors.lock().expect("ospf neighbor lock");
                                if let Some(e) = guard.get_mut(&key) {
                                    match e.state {
                                        OspfNbrState::TwoWay => {
                                            e.state = OspfNbrState::Full;
                                            e.last_seen = Instant::now();
                                            just_full = true;
                                            is_adjacent = true;
                                        }
                                        OspfNbrState::Full => {
                                            e.last_seen = Instant::now();
                                            is_adjacent = true;
                                        }
                                        OspfNbrState::Init => {}
                                    }
                                }
                            }
                            if just_full {
                                logger.log(
                                    SyslogLevel::Notice,
                                    "ospf",
                                    format!(
                                        "neighbor {rid} ({src_ip}) on `{}` -> Full",
                                        iface.ifname
                                    ),
                                );
                                rebuild_ospf_status(&neighbors, &status);
                            }
                            if is_adjacent {
                                let prev = {
                                    let mut lr = learned.lock().expect("ospf learned-routes lock");
                                    lr.insert(key, nets.clone())
                                }
                                .unwrap_or_default();
                                for (net, len) in &prev {
                                    if !nets.contains(&(*net, *len)) {
                                        let _ = bramble_dataplane::withdraw_dynamic_route_async(
                                            &format!("{net}/{len}"),
                                            IpAddr::V4(src_ip),
                                            bramble_dataplane::RTPROT_OSPF,
                                        )
                                        .await;
                                    }
                                }
                                for (net, len) in &nets {
                                    if let Err(e) = bramble_dataplane::install_dynamic_route_async(
                                        &format!("{net}/{len}"),
                                        IpAddr::V4(src_ip),
                                        bramble_dataplane::RTPROT_OSPF,
                                    )
                                    .await
                                    {
                                        logger.log(
                                            SyslogLevel::Warning,
                                            "ospf",
                                            format!(
                                                "failed to install {net}/{len} via {src_ip} (from router {rid}): {e}"
                                            ),
                                        );
                                    }
                                }
                            }
                        }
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
    let mut pkt = Vec::with_capacity(16 + prefixes.len() * 32 + if rdnss.is_empty() { 0 } else { 8 + rdnss.len() * 16 });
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
    pkt.extend_from_slice(&1800u16.to_be_bytes()); // Router Lifetime
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Reachable Time
    pkt.extend_from_slice(&0u32.to_be_bytes()); // Retrans Timer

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

/// Build a DHCPv6 Solicit (MsgType = 1) requesting an `IA_PD` (Option 25).
pub fn build_dhcpv6_solicit_pd(xid: [u8; 3], duid: &[u8], prefix_len: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.push(1); // SOLICIT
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

/// Parse an `OPTION_IAPREFIX (26)` inside `OPTION_IA_PD (25)` from a DHCPv6 Advertise/Reply.
pub fn parse_dhcpv6_ia_pd(pkt: &[u8]) -> Option<(Ipv6Addr, u8)> {
    if pkt.len() < 4 {
        return None;
    }
    let mut off = 4;
    while off + 4 <= pkt.len() {
        let code = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let len = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
        if off + 4 + len > pkt.len() {
            break;
        }
        let body = &pkt[off + 4..off + 4 + len];
        if code == 25 && body.len() >= 12 {
            let mut sub_off = 12;
            while sub_off + 4 <= body.len() {
                let sc = u16::from_be_bytes([body[sub_off], body[sub_off + 1]]);
                let sl = usize::from(u16::from_be_bytes([body[sub_off + 2], body[sub_off + 3]]));
                if sub_off + 4 + sl > body.len() {
                    break;
                }
                let sbody = &body[sub_off + 4..sub_off + 4 + sl];
                if sc == 26 && sbody.len() >= 25 {
                    let plen = sbody[8];
                    let mut oct = [0u8; 16];
                    oct.copy_from_slice(&sbody[9..25]);
                    return Some((Ipv6Addr::from(oct), plen));
                }
                sub_off += 4 + sl;
            }
        }
        off += 4 + len;
    }
    None
}

/// Warn that IPv6 RA and DHCPv6-PD are configured but not yet implemented.
///
/// **Neither feature sends or receives anything.** No ICMPv6 Router Advertisement is ever
/// transmitted, and no DHCPv6 Solicit is ever sent, so `routing ipv6 ra` and
/// `routing ipv6 dhcpv6-pd` currently have no effect on the wire. [`build_ipv6_ra_packet`],
/// [`build_dhcpv6_solicit_pd`], and [`parse_dhcpv6_ia_pd`] are complete and unit-tested, and are
/// the basis for the real implementation; what is missing is the socket plumbing (a raw ICMPv6
/// socket bound to `ff02::1` for RA, and a UDP client on 546→547 to `ff02::1:2` for PD).
///
/// This task exists only so the operator is told the configuration is inert, rather than being
/// left to infer it from traffic that never arrives.
pub async fn run_ipv6_services(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let v6 = &config.routing.ipv6;
    if v6.ra.is_empty() && v6.dhcpv6_pd.is_empty() {
        return;
    }

    let ra_ifaces: Vec<&str> = v6
        .ra
        .iter()
        .filter(|(_, ra)| !ra.disable)
        .map(|(iface, _)| iface.as_str())
        .collect();
    let pd_ifaces: Vec<&str> = v6
        .dhcpv6_pd
        .iter()
        .filter(|(_, pd)| !pd.disable)
        .map(|(iface, _)| iface.as_str())
        .collect();

    if !ra_ifaces.is_empty() {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!(
                "Router Advertisement is NOT IMPLEMENTED: no RA will be sent on {}. \
                 Clients on these interfaces will not receive SLAAC prefixes or RDNSS.",
                ra_ifaces.join(", ")
            ),
        );
    }
    if !pd_ifaces.is_empty() {
        logger.log(
            SyslogLevel::Warning,
            "ipv6",
            format!(
                "DHCPv6 Prefix Delegation is NOT IMPLEMENTED: no Solicit will be sent on {}. \
                 No prefix will be delegated and `show ipv6 dhcpv6-pd` stays empty.",
                pd_ifaces.join(", ")
            ),
        );
    }

    // Deliberately never calls `status.set_ipv6_pd`: operational output must not imply that a
    // delegation exists when none was ever requested.
    let _ = status;
    loop {
        tokio::time::sleep(Duration::from_secs(3600)).await;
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

/// Run the background RIPv2 daemon on UDP/520.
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
    let _ = sock.join_multicast_v4(RIP_MCAST_ADDR, Ipv4Addr::UNSPECIFIED);

    logger.log(
        SyslogLevel::Info,
        "rip",
        format!(
            "RIPv2 daemon listening on UDP/{RIP_PORT} (update={}s, timeout={}s)",
            rip.update_interval, rip.route_timeout
        ),
    );

    let mut adv_entries: Vec<RipRte> = rip
        .network
        .iter()
        .filter_map(|c| parse_v4_cidr(c))
        .map(|(ip, pfx)| RipRte {
            route_tag: 0,
            prefix: ip,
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
    let _ = sock.send_to(&req_pkt, mcast_dest).await;

    let mut learned: Vec<(RipRouteStatus, Instant)> = Vec::new();
    // Prefix -> next-hop for every route this daemon put in the kernel FIB (RTPROT_RIP).
    let mut installed: HashMap<String, IpAddr> = HashMap::new();
    let mut last_update = Instant::now() - Duration::from_secs(u64::from(rip.update_interval));
    let update_dur = Duration::from_secs(u64::from(rip.update_interval).max(1));
    let timeout_dur = Duration::from_secs(u64::from(rip.route_timeout).max(10));
    let mut buf = [0u8; 1500];

    loop {
        if last_update.elapsed() >= update_dur && !adv_entries.is_empty() {
            last_update = Instant::now();
            let resp = RipPacket {
                command: 2,
                version: 2,
                entries: adv_entries.clone(),
            }
            .encode();
            let _ = sock.send_to(&resp, mcast_dest).await;
            for nbr in &rip.neighbor {
                if let Ok(ip) = nbr.parse::<IpAddr>() {
                    let _ = sock.send_to(&resp, SocketAddr::new(ip, RIP_PORT)).await;
                }
            }
        }

        if let Ok(Ok((n, src))) =
            tokio::time::timeout(Duration::from_secs(1), sock.recv_from(&mut buf)).await
            && let Some(pkt) = RipPacket::decode(&buf[..n])
        {
            if pkt.command == 1 && !adv_entries.is_empty() {
                let resp = RipPacket {
                    command: 2,
                    version: 2,
                    entries: adv_entries.clone(),
                }
                .encode();
                let _ = sock.send_to(&resp, src).await;
            } else if pkt.command == 2 {
                let now = Instant::now();
                for rte in pkt.entries {
                    let pfx = format!("{}/{}", rte.prefix, mask_to_prefix_len(rte.mask));
                    let nh_addr = rip_next_hop(rte.next_hop, src.ip());
                    let metric = rip_metric_after_hop(rte.metric);
                    learned.retain(|(r, _)| r.prefix != pfx);
                    if metric < 16 {
                        learned.push((
                            RipRouteStatus {
                                prefix: pfx.clone(),
                                next_hop: nh_addr.to_string(),
                                metric,
                                learned_from: src.ip().to_string(),
                            },
                            now,
                        ));
                        rip_install_route(&mut installed, &pfx, nh_addr, &logger).await;
                    } else {
                        // Metric 16 is RIP infinity: the peer is withdrawing this prefix.
                        rip_withdraw_route(&mut installed, &pfx, &logger).await;
                    }
                }
            }
        }

        let now = Instant::now();
        let mut expired: Vec<String> = Vec::new();
        learned.retain(|(r, ts)| {
            let alive = now.duration_since(*ts) < timeout_dur;
            if !alive {
                expired.push(r.prefix.clone());
            }
            alive
        });
        for pfx in &expired {
            rip_withdraw_route(&mut installed, pfx, &logger).await;
        }
        if !expired.is_empty() {
            logger.log(
                SyslogLevel::Notice,
                "rip",
                format!("{} route(s) timed out and were withdrawn", expired.len()),
            );
        }
        status.set_rip(learned.iter().map(|(r, _)| r.clone()).collect());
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
    fn ospf_lsu_roundtrip() {
        let nets = vec![(Ipv4Addr::new(10, 10, 1, 0), 24), (Ipv4Addr::new(10, 10, 2, 0), 24)];
        let pkt = encode_ospf_lsu(Ipv4Addr::new(10, 10, 1, 1), Ipv4Addr::UNSPECIFIED, &nets);
        assert_eq!(rfc1071_checksum(&pkt), 0);
        assert_eq!(
            decode_ospf_lsu(&pkt),
            Some((Ipv4Addr::new(10, 10, 1, 1), Ipv4Addr::UNSPECIFIED, nets))
        );
        // A Hello packet must never be mistaken for an LSU, and vice versa.
        let hello = encode_ospf_hello(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(255, 255, 255, 0),
            10,
            40,
            &[],
        );
        assert_eq!(decode_ospf_lsu(&hello), None);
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
}
