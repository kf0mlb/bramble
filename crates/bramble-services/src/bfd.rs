//! Pure-Rust BFD (RFC 5880 / RFC 5881) fast-failover session daemon.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::routing_proto::{BfdPeerStatus, DynamicRoutingStatus};
use crate::syslog::LogRingBuffer;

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bfd_rfc5880_codec_and_fsm_transitions() {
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
    }
}
