//! Native Rust ICMP `ping` and `traceroute` with live output and Ctrl-C handling.

use std::net::{IpAddr, Ipv4Addr, ToSocketAddrs};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

static INTERRUPTED: AtomicBool = AtomicBool::new(false);
static HANDLER_INIT: OnceLock<()> = OnceLock::new();

fn init_ctrlc_flag() {
    HANDLER_INIT.get_or_init(|| {
        let _ = ctrlc::set_handler(|| {
            INTERRUPTED.store(true, Ordering::SeqCst);
        });
    });
    INTERRUPTED.store(false, Ordering::SeqCst);
}

/// Resolve a hostname or IPv4 literal to an `Ipv4Addr`.
pub fn resolve_ipv4(host: &str) -> Result<Ipv4Addr, String> {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        return Ok(ip);
    }
    let addrs = (host, 0)
        .to_socket_addrs()
        .map_err(|e| format!("failed to resolve `{host}`: {e}"))?;
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            return Ok(v4);
        }
    }
    Err(format!("no IPv4 address found for `{host}`"))
}

/// Compute RFC 1071 Internet checksum.
pub fn icmp_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u32::from(rem) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Build an ICMPv4 Echo Request packet (8-byte header + 56-byte payload).
pub fn build_echo_request(id: u16, seq: u16) -> [u8; 64] {
    let mut pkt = [0u8; 64];
    pkt[0] = 8; // Echo Request
    pkt[1] = 0;
    pkt[4..6].copy_from_slice(&id.to_be_bytes());
    pkt[6..8].copy_from_slice(&seq.to_be_bytes());
    for (i, byte) in pkt[8..].iter_mut().enumerate() {
        *byte = i as u8;
    }
    let csum = icmp_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

/// Run `ping <host>` (live output, Ctrl-C safe).
pub fn run_ping(args: &[String]) -> Result<String, String> {
    if args.is_empty() {
        return Err("usage: ping <host> [-c <count>]".into());
    }
    let mut host = None;
    let mut count: Option<u32> = None;
    let mut i = 0;
    while i < args.len() {
        if (args[i] == "-c" || args[i] == "-n") && i + 1 < args.len() {
            count = Some(
                args[i + 1]
                    .parse()
                    .map_err(|_| format!("invalid count `{}`", args[i + 1]))?,
            );
            i += 2;
        } else {
            host = Some(args[i].as_str());
            i += 1;
        }
    }
    let _host = host.ok_or_else(|| "usage: ping <host> [-c <count>]".to_owned())?;

    #[cfg(target_os = "linux")]
    {
        linux::native_ping(_host, count.unwrap_or(4))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = count;
        fallback_cmd("ping", args)
    }
}

/// Run `traceroute <host>` (live output, Ctrl-C safe).
pub fn run_traceroute(args: &[String]) -> Result<String, String> {
    let Some(host) = args.first() else {
        return Err("usage: traceroute <host>".into());
    };

    #[cfg(target_os = "linux")]
    {
        linux::native_traceroute(host)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = host;
        fallback_cmd("traceroute", args)
    }
}

#[cfg(not(target_os = "linux"))]
fn fallback_cmd(tool: &str, args: &[String]) -> Result<String, String> {
    init_ctrlc_flag();
    let bin = if cfg!(windows) && tool == "traceroute" {
        "tracert"
    } else {
        tool
    };
    let mut cmd = std::process::Command::new(bin);
    if tool == "ping" && !args.iter().any(|a| a == "-c" || a == "-n") {
        cmd.arg(if cfg!(windows) { "-n" } else { "-c" });
        cmd.arg("4");
    }
    cmd.args(args);
    let _ = cmd
        .status()
        .map_err(|e| format!("failed to run `{bin}`: {e}"))?;
    Ok(String::new())
}

#[cfg(target_os = "linux")]
mod linux {
    use std::io::Write;
    use std::net::Ipv4Addr;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    use super::{INTERRUPTED, build_echo_request, init_ctrlc_flag, resolve_ipv4};

    fn open_icmp_socket(timeout_ms: i64) -> Result<OwnedFd, String> {
        let fd = unsafe {
            let raw = libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_ICMP);
            if raw < 0 {
                return Err(format!(
                    "failed to open raw ICMP socket: {}",
                    std::io::Error::last_os_error()
                ));
            }
            OwnedFd::from_raw_fd(raw)
        };
        let tv = libc::timeval {
            tv_sec: timeout_ms / 1000,
            tv_usec: ((timeout_ms % 1000) * 1000) as libc::suseconds_t,
        };
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const _ as *const libc::c_void,
                std::mem::size_of::<libc::timeval>() as libc::socklen_t,
            );
        }
        Ok(fd)
    }

    fn send_echo(fd: &OwnedFd, dst: Ipv4Addr, id: u16, seq: u16) -> Result<(), String> {
        let pkt = build_echo_request(id, seq);
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        sin.sin_family = libc::AF_INET as u16;
        sin.sin_addr.s_addr = u32::from_ne_bytes(dst.octets());

        let rc = unsafe {
            libc::sendto(
                fd.as_raw_fd(),
                pkt.as_ptr() as *const libc::c_void,
                pkt.len(),
                0,
                &sin as *const _ as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!(
                "send ICMP failed: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(())
    }

    enum IcmpReply {
        EchoReply { from: Ipv4Addr, ttl: u8, seq: u16 },
        TimeExceeded { from: Ipv4Addr },
    }

    fn recv_icmp(fd: &OwnedFd, expected_id: u16, deadline: Instant) -> Option<IcmpReply> {
        let mut buf = [0u8; 512];
        let mut src: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        while Instant::now() < deadline {
            if INTERRUPTED.load(Ordering::SeqCst) {
                return None;
            }
            let mut src_len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let n = unsafe {
                libc::recvfrom(
                    fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                    0,
                    &mut src as *mut _ as *mut libc::sockaddr,
                    &mut src_len,
                )
            };
            if n <= 0 {
                return None;
            }
            let pkt = &buf[..n as usize];
            if pkt.len() < 28 {
                continue;
            }
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if pkt.len() < ihl + 8 {
                continue;
            }
            let ttl = pkt[8];
            let from = Ipv4Addr::from(src.sin_addr.s_addr.to_ne_bytes());
            let icmp = &pkt[ihl..];
            match icmp[0] {
                0 => {
                    let id = u16::from_be_bytes([icmp[4], icmp[5]]);
                    let seq = u16::from_be_bytes([icmp[6], icmp[7]]);
                    if id == expected_id {
                        return Some(IcmpReply::EchoReply { from, ttl, seq });
                    }
                }
                11 if icmp.len() >= 8 + 20 + 8 => {
                    // Time Exceeded wraps original IP header + 8 bytes of original ICMP
                    let inner_ihl = ((icmp[8] & 0x0f) as usize) * 4;
                    let inner_off = 8 + inner_ihl;
                    if icmp.len() >= inner_off + 8 {
                        let id = u16::from_be_bytes([icmp[inner_off + 4], icmp[inner_off + 5]]);
                        if id == expected_id {
                            return Some(IcmpReply::TimeExceeded { from });
                        }
                    }
                }
                _ => {}
            }
        }
        None
    }

    pub fn native_ping(host: &str, count: u32) -> Result<String, String> {
        use std::fmt::Write as _;
        init_ctrlc_flag();
        let dst = resolve_ipv4(host)?;
        let fd = open_icmp_socket(1000)?;
        let id = (std::process::id() & 0xffff) as u16;

        let mut out = String::new();
        writeln!(out, "PING {host} ({dst}): 56 data bytes").ok();
        let mut sent = 0u32;
        let mut received = 0u32;

        for seq in 1..=count {
            if INTERRUPTED.load(Ordering::SeqCst) {
                break;
            }
            let start = Instant::now();
            send_echo(&fd, dst, id, seq as u16)?;
            sent += 1;

            let deadline = start + Duration::from_secs(1);
            match recv_icmp(&fd, id, deadline) {
                Some(IcmpReply::EchoReply {
                    from,
                    ttl,
                    seq: rseq,
                }) => {
                    received += 1;
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    writeln!(out, "64 bytes from {from}: icmp_seq={rseq} ttl={ttl} time={ms:.2} ms").ok();
                }
                _ if INTERRUPTED.load(Ordering::SeqCst) => break,
                _ => {
                    writeln!(out, "Request timeout for icmp_seq {seq}").ok();
                }
            }

            if seq < count && !INTERRUPTED.load(Ordering::SeqCst) {
                let remaining = Duration::from_secs(1).saturating_sub(start.elapsed());
                if !remaining.is_zero() {
                    std::thread::sleep(remaining.min(Duration::from_millis(250)));
                    let left = Duration::from_secs(1).saturating_sub(start.elapsed());
                    if !left.is_zero() && !INTERRUPTED.load(Ordering::SeqCst) {
                        std::thread::sleep(left);
                    }
                }
            }
        }

        let loss = if sent == 0 {
            0.0
        } else {
            ((sent - received) as f64 / sent as f64) * 100.0
        };
        writeln!(out, "--- {host} ping statistics ---").ok();
        writeln!(
            out,
            "{sent} packets transmitted, {received} received, {loss:.0}% packet loss"
        )
        .ok();
        Ok(out)
    }

    pub fn native_traceroute(host: &str) -> Result<String, String> {
        use std::fmt::Write as _;
        init_ctrlc_flag();
        let dst = resolve_ipv4(host)?;
        let fd = open_icmp_socket(1000)?;
        let id = ((std::process::id() ^ 0x55AA) & 0xffff) as u16;

        let mut out = String::new();
        writeln!(out, "traceroute to {host} ({dst}), 30 hops max").ok();
        for ttl in 1..=30u32 {
            if INTERRUPTED.load(Ordering::SeqCst) {
                break;
            }
            let rc = unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::IPPROTO_IP,
                    libc::IP_TTL,
                    &ttl as *const _ as *const libc::c_void,
                    std::mem::size_of::<u32>() as libc::socklen_t,
                )
            };
            if rc < 0 {
                return Err(format!(
                    "failed to set IP_TTL: {}",
                    std::io::Error::last_os_error()
                ));
            }

            let start = Instant::now();
            send_echo(&fd, dst, id, ttl as u16)?;
            let deadline = start + Duration::from_secs(1);
            match recv_icmp(&fd, id, deadline) {
                Some(IcmpReply::EchoReply { from, .. }) => {
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    writeln!(out, "{ttl:>2}  {from}  {ms:.2} ms").ok();
                    break;
                }
                Some(IcmpReply::TimeExceeded { from }) => {
                    let ms = start.elapsed().as_secs_f64() * 1000.0;
                    writeln!(out, "{ttl:>2}  {from}  {ms:.2} ms").ok();
                }
                None if INTERRUPTED.load(Ordering::SeqCst) => break,
                None => {
                    writeln!(out, "{ttl:>2}  *").ok();
                }
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn echo_request_has_valid_rfc1071_checksum() {
        let pkt = build_echo_request(0x1234, 1);
        assert_eq!(pkt[0], 8);
        assert_eq!(icmp_checksum(&pkt), 0);
    }

    #[test]
    fn resolve_ipv4_literal_succeeds() {
        assert_eq!(resolve_ipv4("1.1.1.1").unwrap(), Ipv4Addr::new(1, 1, 1, 1));
    }
}
