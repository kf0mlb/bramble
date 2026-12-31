//! Native pure-Rust PPPoE client (RFC 2516 Discovery + LCP/PAP/CHAP-MD5/IPCP + kernel `AF_PPPOX`).

#[cfg(target_os = "linux")]
use std::net::Ipv4Addr;
use std::time::Duration;

use bramble_config::schema::{Config, PppoeConfig};
#[cfg(target_os = "linux")]
use bramble_config::schema::PppoeAuto;

use crate::ServiceError;
use crate::syslog::LogRingBuffer;

pub const ETH_P_PPP_DISC: u16 = 0x8863;
pub const PPP_LCP: u16 = 0xC021;
pub const PPP_PAP: u16 = 0xC023;
pub const PPP_CHAP: u16 = 0xC223;
pub const PPP_IPCP: u16 = 0x8021;
pub const PPP_IPV6CP: u16 = 0x8057;

pub const PPPOE_PADI: u8 = 0x09;
pub const PPPOE_PADO: u8 = 0x07;
pub const PPPOE_PADR: u8 = 0x19;
pub const PPPOE_PADS: u8 = 0x65;
pub const PPPOE_PADT: u8 = 0xA7;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppoeSession {
    pub unit: u16,
    pub parent_ifname: String,
    pub config: PppoeConfig,
}

/// Collect all enabled PPPoE sessions across ethernet, VLAN, and bonding interfaces.
pub fn collect_pppoe_sessions(config: &Config) -> Vec<PppoeSession> {
    let mut sessions = Vec::new();
    for (ifname, eth) in &config.interfaces.ethernet {
        if eth.disable {
            continue;
        }
        for (&unit, cfg) in &eth.pppoe {
            if !cfg.disable {
                sessions.push(PppoeSession {
                    unit,
                    parent_ifname: ifname.clone(),
                    config: cfg.clone(),
                });
            }
        }
        for (vid, vlan) in &eth.vif {
            if vlan.disable {
                continue;
            }
            for (&unit, cfg) in &vlan.pppoe {
                if !cfg.disable {
                    sessions.push(PppoeSession {
                        unit,
                        parent_ifname: format!("{ifname}.{vid}"),
                        config: cfg.clone(),
                    });
                }
            }
        }
    }
    for (bond_name, bond) in &config.interfaces.bonding {
        if bond.disable {
            continue;
        }
        for (&unit, cfg) in &bond.pppoe {
            if !cfg.disable {
                sessions.push(PppoeSession {
                    unit,
                    parent_ifname: bond_name.clone(),
                    config: cfg.clone(),
                });
            }
        }
        for (vid, vlan) in &bond.vif {
            if vlan.disable {
                continue;
            }
            for (&unit, cfg) in &vlan.pppoe {
                if !cfg.disable {
                    sessions.push(PppoeSession {
                        unit,
                        parent_ifname: format!("{bond_name}.{vid}"),
                        config: cfg.clone(),
                    });
                }
            }
        }
    }
    sessions
}

/// Pure-Rust RFC 2516 PPPoE Discovery payload (without Ethernet header).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppoeDiscovery {
    pub code: u8,
    pub session_id: u16,
    pub tags: Vec<(u16, Vec<u8>)>,
}

impl PppoeDiscovery {
    pub fn encode(&self) -> Vec<u8> {
        let mut payload = Vec::new();
        for (tag_type, val) in &self.tags {
            payload.extend_from_slice(&tag_type.to_be_bytes());
            payload.extend_from_slice(&(val.len() as u16).to_be_bytes());
            payload.extend_from_slice(val);
        }
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x11); // version 1, type 1
        out.push(self.code);
        out.extend_from_slice(&self.session_id.to_be_bytes());
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        out.extend_from_slice(&payload);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 6 || raw[0] != 0x11 {
            return None;
        }
        let code = raw[1];
        let session_id = u16::from_be_bytes([raw[2], raw[3]]);
        let len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
        if raw.len() < 6 + len {
            return None;
        }
        let mut tags = Vec::new();
        let mut pos = 6;
        while pos + 4 <= 6 + len {
            let t = u16::from_be_bytes([raw[pos], raw[pos + 1]]);
            let l = usize::from(u16::from_be_bytes([raw[pos + 2], raw[pos + 3]]));
            pos += 4;
            if pos + l > 6 + len {
                break;
            }
            tags.push((t, raw[pos..pos + l].to_vec()));
            pos += l;
        }
        Some(Self {
            code,
            session_id,
            tags,
        })
    }

    pub fn tag(&self, tag_type: u16) -> Option<&[u8]> {
        self.tags
            .iter()
            .find(|(t, _)| *t == tag_type)
            .map(|(_, v)| v.as_slice())
    }
}

/// Pure-Rust PPP control packet (LCP, PAP, CHAP, IPCP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PppControlPacket {
    pub proto: u16,
    pub code: u8,
    pub id: u8,
    pub data: Vec<u8>,
}

impl PppControlPacket {
    pub fn encode(&self) -> Vec<u8> {
        let len = (4 + self.data.len()) as u16;
        let mut out = Vec::with_capacity(2 + usize::from(len));
        out.extend_from_slice(&self.proto.to_be_bytes());
        out.push(self.code);
        out.push(self.id);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < 6 {
            return None;
        }
        let proto = u16::from_be_bytes([raw[0], raw[1]]);
        let code = raw[2];
        let id = raw[3];
        let len = usize::from(u16::from_be_bytes([raw[4], raw[5]]));
        if len < 4 || raw.len() < 2 + len {
            return None;
        }
        Some(Self {
            proto,
            code,
            id,
            data: raw[6..2 + len].to_vec(),
        })
    }
}

/// Pure-Rust RFC 1321 MD5 for CHAP-MD5 authentication.
pub fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0) = (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([chunk[i * 4], chunk[i * 4 + 1], chunk[i * 4 + 2], chunk[i * 4 + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            b = b.wrapping_add(a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]).rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

pub fn chap_md5_response(id: u8, secret: &str, challenge: &[u8]) -> [u8; 16] {
    let mut buf = Vec::with_capacity(1 + secret.len() + challenge.len());
    buf.push(id);
    buf.extend_from_slice(secret.as_bytes());
    buf.extend_from_slice(challenge);
    md5_digest(&buf)
}

/// Derive an RFC 5072 Modified EUI-64 8-byte Interface-Identifier from a 6-byte MAC address.
pub fn eui64_iface_id_from_mac(mac: [u8; 6]) -> [u8; 8] {
    [
        mac[0] ^ 0x02,
        mac[1],
        mac[2],
        0xFF,
        0xFE,
        mac[3],
        mac[4],
        mac[5],
    ]
}

/// Build an RFC 5072 IPv6CP `Configure-Request` (`code=1`) with Option 1 (`Interface-Identifier`).
pub fn encode_ipv6cp_iface_id(code: u8, id: u8, iface_id: [u8; 8]) -> PppControlPacket {
    let mut data = Vec::with_capacity(10);
    data.push(1); // Option 1: Interface-Identifier
    data.push(10); // Length = 10
    data.extend_from_slice(&iface_id);
    PppControlPacket {
        proto: PPP_IPV6CP,
        code,
        id,
        data,
    }
}

/// Extract Option 1 (`Interface-Identifier`, 8 bytes) from an IPv6CP packet (RFC 5072 §4.1).
pub fn decode_ipv6cp_iface_id(pkt: &PppControlPacket) -> Option<[u8; 8]> {
    if pkt.proto != PPP_IPV6CP {
        return None;
    }
    let mut pos = 0;
    while pos + 2 <= pkt.data.len() {
        let opt = pkt.data[pos];
        let olen = usize::from(pkt.data[pos + 1]);
        if olen < 2 || pos + olen > pkt.data.len() {
            return None;
        }
        if opt == 1 && olen == 10 {
            let mut iid = [0u8; 8];
            iid.copy_from_slice(&pkt.data[pos + 2..pos + 10]);
            return Some(iid);
        }
        pos += olen;
    }
    None
}

/// Construct `fe80::<iface_id>` link-local IPv6 address from an 8-byte IPv6CP Interface-Identifier.
pub fn link_local_from_iface_id(iface_id: [u8; 8]) -> std::net::Ipv6Addr {
    let mut octets = [0u8; 16];
    octets[0] = 0xFE;
    octets[1] = 0x80;
    octets[8..16].copy_from_slice(&iface_id);
    std::net::Ipv6Addr::from(octets)
}

/// Run a pure-Rust PPPoE client session over kernel `AF_PPPOX` + `/dev/ppp`.
pub async fn run_pppoe_session(
    session: PppoeSession,
    logger: Option<LogRingBuffer>,
) -> Result<(), ServiceError> {
    #[cfg(target_os = "linux")]
    {
        loop {
            match run_pppoe_once_linux(&session, logger.as_ref()).await {
                Ok(()) => {}
                Err(err) => {
                    if let Some(log) = &logger {
                        log.warn(
                            "pppoe",
                            format!("pppoe{} ({}) error: {err}; retrying in 5s", session.unit, session.parent_ifname),
                        );
                    }
                }
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (session, logger);
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_pppoe_once_linux(
    session: &PppoeSession,
    logger: Option<&LogRingBuffer>,
) -> Result<(), ServiceError> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const AF_PPPOX: i32 = 24;
    const PX_PROTO_OE: i32 = 0;
    #[cfg(target_env = "musl")]
    type IoctlReq = libc::c_int;
    #[cfg(not(target_env = "musl"))]
    type IoctlReq = libc::c_ulong;

    const PPPIOCGCHAN: IoctlReq = 0x8004_7437u32 as IoctlReq;
    const PPPIOCATTCHAN: IoctlReq = 0x4004_7438u32 as IoctlReq;
    const PPPIOCNEWUNIT: IoctlReq = 0xC004_743Eu32 as IoctlReq;
    const PPPIOCCONNECT: IoctlReq = 0x4004_743Au32 as IoctlReq;

    #[repr(C, packed)]
    struct SockaddrPppox {
        sa_family: libc::sa_family_t,
        sa_protocol: libc::c_uint,
        sid: u16,
        remote: [u8; 6],
        dev: [u8; 16],
    }

    let c_if = CString::new(session.parent_ifname.as_str())
        .map_err(|_| ServiceError::Config("invalid parent ifname".into()))?;
    let ifindex = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
    if ifindex == 0 {
        return Err(ServiceError::Io(std::io::Error::other(format!(
            "interface `{}` not present",
            session.parent_ifname
        ))));
    }

    // 1. PPPoE Discovery (PADI -> PADO -> PADR -> PADS) over AF_PACKET
    let disc_fd = unsafe {
        let raw = libc::socket(
            libc::AF_PACKET,
            libc::SOCK_RAW,
            ETH_P_PPP_DISC.to_be() as i32,
        );
        if raw < 0 {
            return Err(ServiceError::Io(std::io::Error::last_os_error()));
        }
        OwnedFd::from_raw_fd(raw)
    };
    let tv = libc::timeval {
        tv_sec: 4,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            disc_fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let src_mac = get_iface_mac(&session.parent_ifname).unwrap_or([0x02, 0x42, 0x52, 0x4D, 0, 1]);
    let host_uniq = (0x4252_0000u32 | u32::from(session.unit)).to_be_bytes().to_vec();
    let svc_tag = session
        .config
        .service_name
        .as_deref()
        .unwrap_or("")
        .as_bytes()
        .to_vec();

    let send_eth_disc = |dst_mac: [u8; 6], pkt: &PppoeDiscovery| -> Result<(), ServiceError> {
        let body = pkt.encode();
        let mut frame = Vec::with_capacity(14 + body.len());
        frame.extend_from_slice(&dst_mac);
        frame.extend_from_slice(&src_mac);
        frame.extend_from_slice(&ETH_P_PPP_DISC.to_be_bytes());
        frame.extend_from_slice(&body);
        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = ETH_P_PPP_DISC.to_be();
        sll.sll_ifindex = ifindex as i32;
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&dst_mac);
        let rc = unsafe {
            libc::sendto(
                disc_fd.as_raw_fd(),
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(ServiceError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    };

    let padi = PppoeDiscovery {
        code: PPPOE_PADI,
        session_id: 0,
        tags: vec![(0x0101, svc_tag.clone()), (0x0103, host_uniq.clone())],
    };
    send_eth_disc([0xFF; 6], &padi)?;

    let mut buf = [0u8; 1600];
    let mut ac_mac = [0u8; 6];
    let mut ac_cookie: Option<Vec<u8>> = None;
    let mut got_pado = false;
    for _ in 0..8 {
        let n = unsafe {
            libc::recv(
                disc_fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 14 {
            break;
        }
        if let Some(d) = PppoeDiscovery::decode(&buf[14..n as usize])
            && d.code == PPPOE_PADO
        {
            ac_mac.copy_from_slice(&buf[6..12]);
            ac_cookie = d.tag(0x0104).map(|v| v.to_vec());
            got_pado = true;
            break;
        }
    }
    if !got_pado {
        return Err(ServiceError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "no PPPoE PADO received",
        )));
    }

    let mut padr_tags = vec![(0x0101, svc_tag), (0x0103, host_uniq)];
    if let Some(c) = ac_cookie {
        padr_tags.push((0x0104, c));
    }
    let padr = PppoeDiscovery {
        code: PPPOE_PADR,
        session_id: 0,
        tags: padr_tags,
    };
    send_eth_disc(ac_mac, &padr)?;

    let mut session_id = 0u16;
    for _ in 0..8 {
        let n = unsafe {
            libc::recv(
                disc_fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                0,
            )
        };
        if n <= 14 {
            break;
        }
        if let Some(d) = PppoeDiscovery::decode(&buf[14..n as usize])
            && d.code == PPPOE_PADS
            && d.session_id != 0
        {
            session_id = d.session_id;
            break;
        }
    }
    if session_id == 0 {
        return Err(ServiceError::Io(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "no PPPoE PADS session_id received",
        )));
    }

    // 2. Bind kernel AF_PPPOX socket + /dev/ppp unit
    let pppox_fd = unsafe {
        let raw = libc::socket(AF_PPPOX, libc::SOCK_STREAM, PX_PROTO_OE);
        if raw < 0 {
            return Err(ServiceError::Io(std::io::Error::last_os_error()));
        }
        OwnedFd::from_raw_fd(raw)
    };
    let mut sa = SockaddrPppox {
        sa_family: AF_PPPOX as libc::sa_family_t,
        sa_protocol: PX_PROTO_OE as libc::c_uint,
        sid: session_id.to_be(),
        remote: ac_mac,
        dev: [0; 16],
    };
    let dev_bytes = session.parent_ifname.as_bytes();
    let copy_len = dev_bytes.len().min(15);
    sa.dev[..copy_len].copy_from_slice(&dev_bytes[..copy_len]);
    let rc = unsafe {
        libc::connect(
            pppox_fd.as_raw_fd(),
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<SockaddrPppox>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(ServiceError::Io(std::io::Error::last_os_error()));
    }

    let mut chan: libc::c_int = 0;
    if unsafe { libc::ioctl(pppox_fd.as_raw_fd(), PPPIOCGCHAN, &mut chan) } < 0 {
        return Err(ServiceError::Io(std::io::Error::last_os_error()));
    }

    let dev_ppp = CString::new("/dev/ppp").unwrap();
    let chan_fd = unsafe {
        let raw = libc::open(dev_ppp.as_ptr(), libc::O_RDWR);
        if raw < 0 {
            return Err(ServiceError::Io(std::io::Error::last_os_error()));
        }
        OwnedFd::from_raw_fd(raw)
    };
    if unsafe { libc::ioctl(chan_fd.as_raw_fd(), PPPIOCATTCHAN, &chan) } < 0 {
        return Err(ServiceError::Io(std::io::Error::last_os_error()));
    }

    let unit_fd = unsafe {
        let raw = libc::open(dev_ppp.as_ptr(), libc::O_RDWR);
        if raw < 0 {
            return Err(ServiceError::Io(std::io::Error::last_os_error()));
        }
        OwnedFd::from_raw_fd(raw)
    };
    let mut unit: libc::c_int = i32::from(session.unit);
    if unsafe { libc::ioctl(unit_fd.as_raw_fd(), PPPIOCNEWUNIT, &mut unit) } < 0 {
        return Err(ServiceError::Io(std::io::Error::last_os_error()));
    }
    if unsafe { libc::ioctl(chan_fd.as_raw_fd(), PPPIOCCONNECT, &unit) } < 0 {
        return Err(ServiceError::Io(std::io::Error::last_os_error()));
    }

    let ppp_ifname = format!("ppp{unit}");
    let mtu = session.config.mtu.unwrap_or(1492) as u16;

    // Set both chan_fd (LCP/PAP/CHAP) and unit_fd (IPCP/IPv6CP) non-blocking
    unsafe {
        let cflags = libc::fcntl(chan_fd.as_raw_fd(), libc::F_GETFL, 0);
        libc::fcntl(chan_fd.as_raw_fd(), libc::F_SETFL, cflags | libc::O_NONBLOCK);
        let uflags = libc::fcntl(unit_fd.as_raw_fd(), libc::F_GETFL, 0);
        libc::fcntl(unit_fd.as_raw_fd(), libc::F_SETFL, uflags | libc::O_NONBLOCK);
    }

    let write_ppp = |pkt: &PppControlPacket| {
        let bytes = pkt.encode();
        let target_fd = if pkt.proto >= 0xC000 {
            chan_fd.as_raw_fd()
        } else {
            unit_fd.as_raw_fd()
        };
        unsafe {
            libc::write(
                target_fd,
                bytes.as_ptr() as *const libc::c_void,
                bytes.len(),
            );
        }
    };

    // 3. LCP Configure-Request (MRU + Magic-Number)
    let magic = 0x4252_4D00u32 | u32::from(session.unit);
    let mut lcp_opts = vec![1, 4];
    lcp_opts.extend_from_slice(&mtu.to_be_bytes());
    lcp_opts.extend_from_slice(&[5, 6]);
    lcp_opts.extend_from_slice(&magic.to_be_bytes());
    write_ppp(&PppControlPacket {
        proto: PPP_LCP,
        code: 1, // Configure-Request
        id: 1,
        data: lcp_opts.clone(),
    });

    let user = session.config.user_id.as_deref().unwrap_or("");
    let pass = session.config.password.as_deref().unwrap_or("");
    let mut lcp_up = false;
    let mut peer_wants_pap = false;
    let mut pap_sent = false;
    let mut auth_done = false;
    let mut ipcp_sent = false;
    let mut local_ip = Ipv4Addr::UNSPECIFIED;
    let mut peer_ip = Ipv4Addr::UNSPECIFIED;
    let mut dns_servers: Vec<Ipv4Addr> = Vec::new();
    let mut ipcp_id = 1u8;
    let mut ipv6cp_id = 1u8;
    let mut local_iid = eui64_iface_id_from_mac(src_mac);
    let mut echo_id = 1u8;
    let mut echo_missed = 0u32;
    let mut last_echo = std::time::Instant::now();

    loop {
        let n_chan = unsafe {
            libc::read(
                chan_fd.as_raw_fd(),
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
            )
        };
        let n = if n_chan > 0 {
            n_chan
        } else {
            unsafe {
                libc::read(
                    unit_fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            }
        };
        if n > 0
            && let Some(pkt) = PppControlPacket::decode(&buf[..n as usize])
        {
            match pkt.proto {
                PPP_LCP => match pkt.code {
                    1 => {
                        // Peer Configure-Request -> send Configure-Ack
                        write_ppp(&PppControlPacket {
                            proto: PPP_LCP,
                            code: 2,
                            id: pkt.id,
                            data: pkt.data.clone(),
                        });
                        // Retransmit our LCP Configure-Request if peer hasn't acked it yet
                        // (e.g. pppd spawned slightly after PADS).
                        if !lcp_up {
                            write_ppp(&PppControlPacket {
                                proto: PPP_LCP,
                                code: 1,
                                id: 1,
                                data: lcp_opts.clone(),
                            });
                        }
                        // Detect whether the peer requested PAP (0xc023) vs CHAP (0xc223) vs no auth.
                        if pkt.data.windows(4).any(|w| w == [3, 4, 0xc0, 0x23]) {
                            peer_wants_pap = true;
                        } else if !auth_done
                            && !pkt.data.windows(2).any(|w| w == [3, 4] || w == [3, 5])
                        {
                            auth_done = true;
                        }
                    }
                    2 => {
                        lcp_up = true;
                    }
                    5 => {
                        // Terminate-Request -> Ack and exit
                        write_ppp(&PppControlPacket {
                            proto: PPP_LCP,
                            code: 6,
                            id: pkt.id,
                            data: Vec::new(),
                        });
                        break;
                    }
                    9 => {
                        // Echo-Request -> Echo-Reply
                        let mut reply = magic.to_be_bytes().to_vec();
                        if pkt.data.len() > 4 {
                            reply.extend_from_slice(&pkt.data[4..]);
                        }
                        write_ppp(&PppControlPacket {
                            proto: PPP_LCP,
                            code: 10,
                            id: pkt.id,
                            data: reply,
                        });
                    }
                    10 => {
                        echo_missed = 0;
                    }
                    _ => {}
                },
                PPP_PAP => match pkt.code {
                    2 => {
                        auth_done = true;
                    }
                    3 => {
                        return Err(ServiceError::Config("PPPoE PAP authentication failed".into()));
                    }
                    _ => {}
                },
                PPP_CHAP => match pkt.code {
                    1 if !pkt.data.is_empty() => {
                        let clen = usize::from(pkt.data[0]);
                        if pkt.data.len() > clen {
                            let resp = chap_md5_response(pkt.id, pass, &pkt.data[1..1 + clen]);
                            let mut payload = vec![16u8];
                            payload.extend_from_slice(&resp);
                            payload.extend_from_slice(user.as_bytes());
                            write_ppp(&PppControlPacket {
                                proto: PPP_CHAP,
                                code: 2,
                                id: pkt.id,
                                data: payload,
                            });
                        }
                    }
                    3 => {
                        auth_done = true;
                    }
                    4 => {
                        return Err(ServiceError::Config("PPPoE CHAP authentication failed".into()));
                    }
                    _ => {}
                },
                PPP_IPCP => match pkt.code {
                    1 => {
                        let mut pos = 0;
                        while pos + 2 <= pkt.data.len() {
                            let opt = pkt.data[pos];
                            let olen = usize::from(pkt.data[pos + 1]);
                            if olen < 2 || pos + olen > pkt.data.len() {
                                break;
                            }
                            if opt == 3 && olen == 6 {
                                peer_ip = Ipv4Addr::new(
                                    pkt.data[pos + 2],
                                    pkt.data[pos + 3],
                                    pkt.data[pos + 4],
                                    pkt.data[pos + 5],
                                );
                            }
                            pos += olen;
                        }
                        write_ppp(&PppControlPacket {
                            proto: PPP_IPCP,
                            code: 2,
                            id: pkt.id,
                            data: pkt.data.clone(),
                        });
                    }
                    3 => {
                        // Configure-Nak with ISP-assigned IP + DNS
                        let mut pos = 0;
                        while pos + 2 <= pkt.data.len() {
                            let opt = pkt.data[pos];
                            let olen = usize::from(pkt.data[pos + 1]);
                            if olen < 2 || pos + olen > pkt.data.len() {
                                break;
                            }
                            if opt == 3 && olen == 6 {
                                local_ip = Ipv4Addr::new(
                                    pkt.data[pos + 2],
                                    pkt.data[pos + 3],
                                    pkt.data[pos + 4],
                                    pkt.data[pos + 5],
                                );
                            } else if (opt == 129 || opt == 131) && olen == 6 {
                                let d = Ipv4Addr::new(
                                    pkt.data[pos + 2],
                                    pkt.data[pos + 3],
                                    pkt.data[pos + 4],
                                    pkt.data[pos + 5],
                                );
                                if d != Ipv4Addr::UNSPECIFIED && !dns_servers.contains(&d) {
                                    dns_servers.push(d);
                                }
                            }
                            pos += olen;
                        }
                        ipcp_id = ipcp_id.wrapping_add(1);
                        let mut req = vec![3, 6];
                        req.extend_from_slice(&local_ip.octets());
                        write_ppp(&PppControlPacket {
                            proto: PPP_IPCP,
                            code: 1,
                            id: ipcp_id,
                            data: req,
                        });
                    }
                    4 => {
                        // Configure-Reject (RFC 1661 §5.4): strip rejected DNS options and retry IP-Address only.
                        ipcp_id = ipcp_id.wrapping_add(1);
                        let mut req = vec![3, 6];
                        req.extend_from_slice(&local_ip.octets());
                        write_ppp(&PppControlPacket {
                            proto: PPP_IPCP,
                            code: 1,
                            id: ipcp_id,
                            data: req,
                        });
                    }
                    2 => {
                        // IPCP Configure-Ack -> bring interface UP & apply IP + peer route
                        if let Ok((conn, handle, _)) = rtnetlink::new_connection() {
                            tokio::spawn(conn);
                            let c_ppp =
                                std::ffi::CString::new(ppp_ifname.as_str()).unwrap_or_default();
                            let idx = unsafe { libc::if_nametoindex(c_ppp.as_ptr()) };
                            if idx > 0 {
                                let _ = handle
                                    .link()
                                    .set(idx)
                                    .mtu(session.config.mtu.unwrap_or(1492))
                                    .up()
                                    .execute()
                                    .await;
                                let _ = handle
                                    .address()
                                    .add(idx, std::net::IpAddr::V4(local_ip), 32)
                                    .replace()
                                    .execute()
                                    .await;
                                if !peer_ip.is_unspecified() {
                                    let _ = handle
                                        .route()
                                        .add()
                                        .v4()
                                        .destination_prefix(peer_ip, 32)
                                        .output_interface(idx)
                                        .replace()
                                        .execute()
                                        .await;
                                }
                                if session.config.default_route == PppoeAuto::Auto {
                                    let _ = handle
                                        .route()
                                        .add()
                                        .v4()
                                        .destination_prefix(Ipv4Addr::UNSPECIFIED, 0)
                                        .output_interface(idx)
                                        .replace()
                                        .execute()
                                        .await;
                                }
                            }
                        }
                        if session.config.name_server == PppoeAuto::Auto && !dns_servers.is_empty() {
                            crate::dhcp_client::write_resolv_conf(&dns_servers);
                        }
                        if let Some(log) = logger {
                            log.info(
                                "pppoe",
                                format!("pppoe{} ({ppp_ifname}) UP ip={local_ip}/32 peer={peer_ip} sid={session_id}", session.unit),
                            );
                        }
                    }
                    _ => {}
                },
                PPP_IPV6CP => match pkt.code {
                    1 => {
                        if let Some(peer_iid) = decode_ipv6cp_iface_id(&pkt) {
                            if peer_iid == local_iid {
                                let mut suggested = peer_iid;
                                suggested[7] ^= 0x01;
                                write_ppp(&encode_ipv6cp_iface_id(3, pkt.id, suggested));
                            } else {
                                write_ppp(&PppControlPacket {
                                    proto: PPP_IPV6CP,
                                    code: 2,
                                    id: pkt.id,
                                    data: pkt.data.clone(),
                                });
                            }
                        }
                    }
                    3 => {
                        if let Some(suggested) = decode_ipv6cp_iface_id(&pkt) {
                            local_iid = suggested;
                            ipv6cp_id = ipv6cp_id.wrapping_add(1);
                            write_ppp(&encode_ipv6cp_iface_id(1, ipv6cp_id, local_iid));
                        }
                    }
                    2 => {
                        let ll = link_local_from_iface_id(local_iid);
                        if let Ok((conn, handle, _)) = rtnetlink::new_connection() {
                            tokio::spawn(conn);
                            let c_ppp = std::ffi::CString::new(ppp_ifname.as_str()).unwrap_or_default();
                            let idx = unsafe { libc::if_nametoindex(c_ppp.as_ptr()) };
                            if idx > 0 {
                                let _ = handle
                                    .address()
                                    .add(idx, std::net::IpAddr::V6(ll), 64)
                                    .replace()
                                    .execute()
                                    .await;
                            }
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }

        if lcp_up && peer_wants_pap && !pap_sent && !auth_done {
            // Send PAP Authenticate-Request and wait for Authenticate-Ack (`PPP_PAP` code 2)
            // before starting IPCP/IPv6CP (CHAP is server-initiated via Challenge).
            let mut pap = vec![user.len() as u8];
            pap.extend_from_slice(user.as_bytes());
            pap.push(pass.len() as u8);
            pap.extend_from_slice(pass.as_bytes());
            write_ppp(&PppControlPacket {
                proto: PPP_PAP,
                code: 1,
                id: 1,
                data: pap,
            });
            pap_sent = true;
        }

        if lcp_up && auth_done && !ipcp_sent {
            ipcp_sent = true;
            let mut req = vec![3, 6, 0, 0, 0, 0, 129, 6, 0, 0, 0, 0, 131, 6, 0, 0, 0, 0];
            let _ = &mut req;
            write_ppp(&PppControlPacket {
                proto: PPP_IPCP,
                code: 1,
                id: ipcp_id,
                data: req,
            });
            write_ppp(&encode_ipv6cp_iface_id(1, ipv6cp_id, local_iid));
        }

        if last_echo.elapsed() >= Duration::from_secs(20) {
            if echo_missed >= 3 {
                let padt = PppoeDiscovery {
                    code: PPPOE_PADT,
                    session_id,
                    tags: Vec::new(),
                };
                let _ = send_eth_disc(ac_mac, &padt);
                break;
            }
            echo_id = echo_id.wrapping_add(1);
            echo_missed += 1;
            write_ppp(&PppControlPacket {
                proto: PPP_LCP,
                code: 9,
                id: echo_id,
                data: magic.to_be_bytes().to_vec(),
            });
            last_echo = std::time::Instant::now();
        }

        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    Ok(())
}

#[cfg(target_os = "linux")]
fn get_iface_mac(ifname: &str) -> Option<[u8; 6]> {
    let raw = std::fs::read_to_string(format!("/sys/class/net/{ifname}/address")).ok()?;
    let bytes: Vec<u8> = raw
        .trim()
        .split(':')
        .filter_map(|p| u8::from_str_radix(p, 16).ok())
        .collect();
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use bramble_config::ConfigStore;

    use super::*;

    fn tok(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_owned).collect()
    }

    #[test]
    fn collects_pppoe_and_roundtrips_discovery_and_ppp_frames() {
        let mut store = ConfigStore::default();
        store
            .set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 user-id user@isp.net"))
            .unwrap();
        store
            .set(&tok("interfaces ethernet eth0 vif 201 pppoe 0 password secret"))
            .unwrap();
        store.commit().unwrap();

        let sessions = collect_pppoe_sessions(store.running());
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].unit, 0);
        assert_eq!(sessions[0].parent_ifname, "eth0.201");

        let disc = PppoeDiscovery {
            code: PPPOE_PADS,
            session_id: 0x1234,
            tags: vec![(0x0101, b"fiber".to_vec()), (0x0104, vec![1, 2, 3, 4])],
        };
        let raw_disc = disc.encode();
        let dec_disc = PppoeDiscovery::decode(&raw_disc).unwrap();
        assert_eq!(dec_disc, disc);
        assert_eq!(dec_disc.tag(0x0104), Some(&[1, 2, 3, 4][..]));

        let lcp = PppControlPacket {
            proto: PPP_LCP,
            code: 1,
            id: 7,
            data: vec![1, 4, 0x05, 0xD4],
        };
        assert_eq!(PppControlPacket::decode(&lcp.encode()).unwrap(), lcp);

        // RFC 1321 MD5("") = d41d8cd98f00b204e9800998ecf8427e
        assert_eq!(
            md5_digest(b""),
            [
                0xd4, 0x1d, 0x8c, 0xd9, 0x8f, 0x00, 0xb2, 0x04, 0xe9, 0x80, 0x09, 0x98, 0xec, 0xf8,
                0x42, 0x7e
            ]
        );

        // RFC 5072 IPv6CP EUI-64 + Configure-Request roundtrip
        let iid = eui64_iface_id_from_mac([0x02, 0x11, 0x22, 0x33, 0x44, 0x55]);
        assert_eq!(iid, [0x00, 0x11, 0x22, 0xFF, 0xFE, 0x33, 0x44, 0x55]);
        let ipv6cp = encode_ipv6cp_iface_id(1, 9, iid);
        let decoded = PppControlPacket::decode(&ipv6cp.encode()).unwrap();
        assert_eq!(decode_ipv6cp_iface_id(&decoded), Some(iid));
        assert_eq!(
            link_local_from_iface_id(iid),
            "fe80::11:22ff:fe33:4455".parse::<std::net::Ipv6Addr>().unwrap()
        );
    }
}
