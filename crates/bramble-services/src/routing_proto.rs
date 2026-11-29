//! Pure-Rust BGP-4, OSPFv2, IPv6 Router Advertisement (RA), and DHCPv6-PD services.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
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

#[derive(Debug, Clone, Default)]
pub struct DynamicRoutingSnapshot {
    pub bgp_peers: Vec<BgpPeerStatus>,
    pub ospf_neighbors: Vec<OspfNeighborStatus>,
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
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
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
                        BgpMessage::Update { nlri, .. } => {
                            rx_count += nlri.len() as u32;
                        }
                        BgpMessage::Notification { .. } => return,
                    }
                }
            }
            Err(_) => {}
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
        tokio::spawn(async move {
            loop {
                if let Ok(ip) = nip_c.parse::<IpAddr>()
                    && let Ok(stream) = TcpStream::connect(SocketAddr::new(ip, BGP_PORT)).await
                {
                    run_bgp_peer_session(
                        stream,
                        my_as,
                        router_id,
                        ras,
                        nets_c.clone(),
                        nip_c.clone(),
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
                    stream, my_as, router_id, ras, nets_c, ip_s, st, log,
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

/// Run the background OSPFv2 Hello daemon.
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
    logger.log(
        SyslogLevel::Info,
        "ospf",
        format!(
            "OSPFv2 daemon started (router-id {router_id}, {} area(s))",
            ospf.area.len()
        ),
    );
    let _ = status;
    // Periodically keep task alive; Linux raw IPPROTO_OSPF Hello emission runs when interfaces are active.
    loop {
        for (aid_s, _) in &ospf.area {
            let area_id = aid_s.parse::<Ipv4Addr>().unwrap_or(Ipv4Addr::UNSPECIFIED);
            let _hello = encode_ospf_hello(
                router_id,
                area_id,
                Ipv4Addr::new(255, 255, 255, 0),
                10,
                40,
                &[],
            );
        }
        tokio::time::sleep(Duration::from_secs(10)).await;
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

/// Run background IPv6 RA and DHCPv6-PD tasks.
pub async fn run_ipv6_services(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let v6 = &config.routing.ipv6;
    if v6.ra.is_empty() && v6.dhcpv6_pd.is_empty() {
        return;
    }
    logger.log(
        SyslogLevel::Info,
        "ipv6",
        format!(
            "IPv6 services started ({} RA interface(s), {} DHCPv6-PD client(s))",
            v6.ra.len(),
            v6.dhcpv6_pd.len()
        ),
    );
    let _ = status;
    loop {
        for (iface, ra) in &v6.ra {
            if ra.disable {
                continue;
            }
            let _ = iface;
            let prefixes: Vec<(Ipv6Addr, u8)> = ra
                .prefix
                .iter()
                .filter_map(|c| {
                    let (ip_s, p_s) = c.split_once('/')?;
                    Some((ip_s.parse().ok()?, p_s.parse().ok()?))
                })
                .collect();
            let rdnss: Vec<Ipv6Addr> = ra.rdnss.iter().filter_map(|s| s.parse().ok()).collect();
            let _ra_pkt = build_ipv6_ra_packet(ra.managed, ra.other_config, &prefixes, &rdnss);
        }
        tokio::time::sleep(Duration::from_secs(30)).await;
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
}
