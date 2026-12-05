//! Live packet capture (`monitor traffic <interface> [filter]`) using Linux `AF_PACKET`.

use std::fmt::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Utc};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrafficFilter {
    pub proto: Option<String>,
    pub port: Option<u16>,
    pub host: Option<String>,
}

impl TrafficFilter {
    pub fn parse(tokens: &[String]) -> Result<Self, String> {
        let mut filter = Self::default();
        let mut i = 0;
        while i < tokens.len() {
            match tokens[i].to_ascii_lowercase().as_str() {
                "tcp" | "udp" | "icmp" | "arp" => {
                    filter.proto = Some(tokens[i].to_ascii_uppercase());
                    i += 1;
                }
                "port" => {
                    let Some(raw) = tokens.get(i + 1) else {
                        return Err("expected port number after `port`".into());
                    };
                    let p: u16 = raw
                        .parse()
                        .map_err(|_| format!("invalid filter port `{raw}`"))?;
                    filter.port = Some(p);
                    i += 2;
                }
                "host" => {
                    let Some(raw) = tokens.get(i + 1) else {
                        return Err("expected IP address after `host`".into());
                    };
                    filter.host = Some(raw.clone());
                    i += 2;
                }
                other => {
                    return Err(format!(
                        "unknown traffic filter `{other}` (supported: tcp, udp, icmp, arp, port <n>, host <ip>)"
                    ));
                }
            }
        }
        Ok(filter)
    }

    pub fn matches(&self, pkt: &DecodedPacket) -> bool {
        if let Some(p) = &self.proto
            && !pkt.proto.eq_ignore_ascii_case(p)
        {
            return false;
        }
        if let Some(port) = self.port
            && pkt.src_port != Some(port)
            && pkt.dst_port != Some(port)
        {
            return false;
        }
        if let Some(host) = &self.host
            && pkt.src != *host
            && pkt.dst != *host
        {
            return false;
        }
        true
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedPacket {
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub info: String,
    pub len: usize,
}

/// Decode a raw Ethernet frame into a human-readable summary.
pub fn decode_ethernet_frame(frame: &[u8]) -> Option<DecodedPacket> {
    if frame.len() < 14 {
        return None;
    }
    let mut ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    let mut offset = 14usize;
    // Handle single 802.1Q VLAN tag
    if ethertype == 0x8100 {
        if frame.len() < 18 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[16], frame[17]]);
        offset = 18;
    }
    let payload = &frame[offset..];

    match ethertype {
        0x0806 if payload.len() >= 28 => {
            let op = u16::from_be_bytes([payload[6], payload[7]]);
            let spa = Ipv4Addr::new(payload[14], payload[15], payload[16], payload[17]);
            let tpa = Ipv4Addr::new(payload[24], payload[25], payload[26], payload[27]);
            let info = match op {
                1 => "who-has".to_owned(),
                2 => "is-at".to_owned(),
                _ => format!("op={op}"),
            };
            Some(DecodedPacket {
                proto: "ARP".into(),
                src: spa.to_string(),
                dst: tpa.to_string(),
                src_port: None,
                dst_port: None,
                info,
                len: frame.len(),
            })
        }
        0x0800 if payload.len() >= 20 => {
            let ihl = ((payload[0] & 0x0F) as usize) * 4;
            if ihl < 20 || payload.len() < ihl {
                return None;
            }
            let ip_proto = payload[9];
            let src = Ipv4Addr::new(payload[12], payload[13], payload[14], payload[15]).to_string();
            let dst = Ipv4Addr::new(payload[16], payload[17], payload[18], payload[19]).to_string();
            decode_l4(ip_proto, &payload[ihl..], src, dst, frame.len())
        }
        0x86DD if payload.len() >= 40 => {
            let next_hdr = payload[6];
            let src = Ipv6Addr::from(<[u8; 16]>::try_from(&payload[8..24]).ok()?).to_string();
            let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&payload[24..40]).ok()?).to_string();
            decode_l4(next_hdr, &payload[40..], src, dst, frame.len())
        }
        _ => Some(DecodedPacket {
            proto: format!("0x{ethertype:04x}"),
            src: "-".into(),
            dst: "-".into(),
            src_port: None,
            dst_port: None,
            info: String::new(),
            len: frame.len(),
        }),
    }
}

fn decode_l4(
    ip_proto: u8,
    l4: &[u8],
    src: String,
    dst: String,
    frame_len: usize,
) -> Option<DecodedPacket> {
    match ip_proto {
        1 | 58 => {
            let info = if l4.len() >= 2 {
                format!("type={} code={}", l4[0], l4[1])
            } else {
                String::new()
            };
            Some(DecodedPacket {
                proto: "ICMP".into(),
                src,
                dst,
                src_port: None,
                dst_port: None,
                info,
                len: frame_len,
            })
        }
        6 if l4.len() >= 14 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            let flags = l4[13];
            let mut flag_names = Vec::new();
            if flags & 0x02 != 0 {
                flag_names.push("SYN");
            }
            if flags & 0x10 != 0 {
                flag_names.push("ACK");
            }
            if flags & 0x01 != 0 {
                flag_names.push("FIN");
            }
            if flags & 0x04 != 0 {
                flag_names.push("RST");
            }
            if flags & 0x08 != 0 {
                flag_names.push("PSH");
            }
            Some(DecodedPacket {
                proto: "TCP".into(),
                src,
                dst,
                src_port: Some(sport),
                dst_port: Some(dport),
                info: if flag_names.is_empty() {
                    String::new()
                } else {
                    format!("[{}]", flag_names.join(","))
                },
                len: frame_len,
            })
        }
        17 if l4.len() >= 8 => {
            let sport = u16::from_be_bytes([l4[0], l4[1]]);
            let dport = u16::from_be_bytes([l4[2], l4[3]]);
            Some(DecodedPacket {
                proto: "UDP".into(),
                src,
                dst,
                src_port: Some(sport),
                dst_port: Some(dport),
                info: String::new(),
                len: frame_len,
            })
        }
        other => Some(DecodedPacket {
            proto: format!("IP/{other}"),
            src,
            dst,
            src_port: None,
            dst_port: None,
            info: String::new(),
            len: frame_len,
        }),
    }
}

pub fn format_packet_line(pkt: &DecodedPacket) -> String {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| DateTime::<Utc>::from_timestamp(d.as_secs() as i64, d.subsec_nanos()))
        .map(|dt| dt.format("%H:%M:%S%.3f").to_string())
        .unwrap_or_else(|| "00:00:00.000".into());

    let src_ep = match pkt.src_port {
        Some(p) => format!("{}:{p}", pkt.src),
        None => pkt.src.clone(),
    };
    let dst_ep = match pkt.dst_port {
        Some(p) => format!("{}:{p}", pkt.dst),
        None => pkt.dst.clone(),
    };

    let mut line = format!("{ts} {:<5} {src_ep} -> {dst_ep} len={}", pkt.proto, pkt.len);
    if !pkt.info.is_empty() {
        let _ = write!(line, " {}", pkt.info);
    }
    line
}

#[cfg(target_os = "linux")]
pub struct RawPacketCapture {
    fd: libc::c_int,
}

#[cfg(target_os = "linux")]
impl RawPacketCapture {
    pub fn open(iface: &str) -> Result<Self, String> {
        use std::ffi::CString;

        let c_iface = CString::new(iface).map_err(|_| format!("invalid interface `{iface}`"))?;
        let ifindex = unsafe { libc::if_nametoindex(c_iface.as_ptr()) };
        if ifindex == 0 {
            return Err(format!("interface `{iface}` not found"));
        }

        let eth_p_all = (libc::ETH_P_ALL as u16).to_be() as libc::c_int;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, eth_p_all) };
        if fd < 0 {
            return Err(format!(
                "failed to open AF_PACKET socket: {}",
                std::io::Error::last_os_error()
            ));
        }

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 200_000,
        };
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
        sll.sll_family = libc::AF_PACKET as u16;
        sll.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        sll.sll_ifindex = ifindex as libc::c_int;
        let rc = unsafe {
            libc::bind(
                fd,
                &sll as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("failed to bind capture on `{iface}`: {err}"));
        }

        Ok(Self { fd })
    }

    pub fn next_packet(&self, buf: &mut [u8]) -> Option<usize> {
        let n = unsafe { libc::recv(self.fd, buf.as_mut_ptr() as *mut libc::c_void, buf.len(), 0) };
        if n > 0 { Some(n as usize) } else { None }
    }
}

#[cfg(target_os = "linux")]
impl Drop for RawPacketCapture {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}

pub fn run_console_traffic_monitor(iface: &str, filter_tokens: &[String]) -> Result<(), String> {
    let filter = TrafficFilter::parse(filter_tokens)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (iface, filter);
        return Err("live `monitor traffic` capture requires Linux".into());
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::{Read, Write};
        use std::os::unix::io::AsRawFd;

        let cap = RawPacketCapture::open(iface)?;
        let stdin_fd = std::io::stdin().as_raw_fd();
        let mut orig_termios: libc::termios = unsafe { std::mem::zeroed() };
        let has_tty = unsafe { libc::tcgetattr(stdin_fd, &mut orig_termios) } == 0;
        if has_tty {
            let mut raw = orig_termios;
            raw.c_lflag &= !(libc::ICANON | libc::ECHO);
            raw.c_cc[libc::VMIN] = 0;
            raw.c_cc[libc::VTIME] = 0;
            unsafe { libc::tcsetattr(stdin_fd, libc::TCSANOW, &raw) };
        }

        println!("Capturing on {iface} (press `q` or Ctrl-C to stop)...");
        let mut buf = [0u8; 2048];
        let mut key_buf = [0u8; 8];
        let mut stdin = std::io::stdin();

        loop {
            if let Ok(n) = stdin.read(&mut key_buf)
                && n > 0
                && key_buf[..n]
                    .iter()
                    .any(|&b| b == b'q' || b == b'Q' || b == 0x03)
            {
                break;
            }
            if let Some(len) = cap.next_packet(&mut buf)
                && let Some(pkt) = decode_ethernet_frame(&buf[..len])
                && filter.matches(&pkt)
            {
                println!("{}", format_packet_line(&pkt));
                let _ = std::io::stdout().flush();
            }
        }

        if has_tty {
            unsafe { libc::tcsetattr(stdin_fd, libc::TCSANOW, &orig_termios) };
        }
        Ok(())
    }
}

/// Standard 24-byte libpcap global header (little-endian, LINKTYPE_ETHERNET = 1).
pub fn build_pcap_header() -> [u8; 24] {
    let mut hdr = [0u8; 24];
    hdr[0..4].copy_from_slice(&0xa1b2_c3d4u32.to_le_bytes());
    hdr[4..6].copy_from_slice(&2u16.to_le_bytes()); // major
    hdr[6..8].copy_from_slice(&4u16.to_le_bytes()); // minor
    hdr[16..20].copy_from_slice(&65535u32.to_le_bytes()); // snaplen
    hdr[20..24].copy_from_slice(&1u32.to_le_bytes()); // LINKTYPE_ETHERNET
    hdr
}

/// Append one 16-byte libpcap packet record header + raw Ethernet frame.
pub fn append_pcap_packet(out: &mut Vec<u8>, ts_sec: u32, ts_usec: u32, raw_frame: &[u8]) {
    let len = raw_frame.len() as u32;
    out.extend_from_slice(&ts_sec.to_le_bytes());
    out.extend_from_slice(&ts_usec.to_le_bytes());
    out.extend_from_slice(&len.to_le_bytes()); // incl_len
    out.extend_from_slice(&len.to_le_bytes()); // orig_len
    out.extend_from_slice(raw_frame);
}

/// Capture up to `max_packets` matching `filter_expr` on `iface` for up to `duration_secs` and return `.pcap` bytes.
pub fn capture_pcap_bytes(
    iface: &str,
    filter_expr: &str,
    max_packets: usize,
    duration_secs: u64,
) -> Result<(Vec<u8>, usize), String> {
    let tokens: Vec<String> = filter_expr.split_whitespace().map(str::to_owned).collect();
    let filter = TrafficFilter::parse(&tokens)?;

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (iface, filter, max_packets, duration_secs);
        Err("live .pcap packet capture requires Linux".into())
    }

    #[cfg(target_os = "linux")]
    {
        use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

        let cap = RawPacketCapture::open(iface)?;
        let limit = max_packets.clamp(1, 2000);
        let deadline = Instant::now() + Duration::from_secs(duration_secs.clamp(1, 30));
        let mut out = Vec::with_capacity(4096);
        out.extend_from_slice(&build_pcap_header());
        let mut buf = [0u8; 65535];
        let mut captured = 0usize;

        while captured < limit && Instant::now() < deadline {
            if let Some(len) = cap.next_packet(&mut buf)
                && let Some(pkt) = decode_ethernet_frame(&buf[..len])
                && filter.matches(&pkt)
            {
                let d = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default();
                append_pcap_packet(
                    &mut out,
                    d.as_secs() as u32,
                    d.subsec_micros(),
                    &buf[..len],
                );
                captured += 1;
            }
        }
        Ok((out, captured))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ipv4_udp_and_matches_filters() {
        // Minimal Ethernet + IPv4 + UDP frame (14 + 20 + 8 = 42 bytes)
        let mut frame = vec![0u8; 42];
        frame[12] = 0x08;
        frame[13] = 0x00; // IPv4
        frame[14] = 0x45; // v4, IHL=5
        frame[23] = 17; // UDP
        frame[26..30].copy_from_slice(&[10, 10, 1, 100]);
        frame[30..34].copy_from_slice(&[10, 10, 1, 1]);
        frame[34..36].copy_from_slice(&51234u16.to_be_bytes());
        frame[36..38].copy_from_slice(&53u16.to_be_bytes());

        let pkt = decode_ethernet_frame(&frame).unwrap();
        assert_eq!(pkt.proto, "UDP");
        assert_eq!(pkt.src, "10.10.1.100");
        assert_eq!(pkt.dst, "10.10.1.1");
        assert_eq!(pkt.dst_port, Some(53));

        let f_match = TrafficFilter::parse(&["udp".into(), "port".into(), "53".into()]).unwrap();
        assert!(f_match.matches(&pkt));

        let f_miss = TrafficFilter::parse(&["tcp".into()]).unwrap();
        assert!(!f_miss.matches(&pkt));
    }

    #[test]
    fn pcap_writer_emits_valid_libpcap_header_and_packet_records() {
        let mut buf = Vec::new();
        buf.extend_from_slice(&build_pcap_header());
        let frame = [0xffu8; 42];
        append_pcap_packet(&mut buf, 1_700_000_000, 123_456, &frame);

        assert_eq!(buf.len(), 24 + 16 + 42);
        assert_eq!(&buf[0..4], &0xa1b2_c3d4u32.to_le_bytes());
        assert_eq!(&buf[20..24], &1u32.to_le_bytes()); // Ethernet
        assert_eq!(&buf[24..28], &1_700_000_000u32.to_le_bytes());
        assert_eq!(&buf[28..32], &123_456u32.to_le_bytes());
        assert_eq!(&buf[32..36], &42u32.to_le_bytes());
        assert_eq!(&buf[40..], &frame);
    }
}
