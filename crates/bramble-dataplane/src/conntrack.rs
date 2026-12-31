//! Pure-Rust kernel conntrack reader with `NETLINK_NETFILTER` (`ctnetlink`) fallback.
//!
//! Modern Linux distributions (including Ubuntu 24.04+) disable `CONFIG_NF_CONNTRACK_PROCFS`,
//! so `/proc/net/nf_conntrack` does not exist. This module reads `/proc/net/nf_conntrack` when
//! present and otherwise queries `NFNL_SUBSYS_CTNETLINK` (`IPCTNL_MSG_CT_GET | NLM_F_DUMP`),
//! formatting entries into the standard procfs line format expected by Bramble's parsers.

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::DataplaneError;

const CTA_TUPLE_ORIG: u16 = 1;
const CTA_TUPLE_REPLY: u16 = 2;
const CTA_PROTOINFO: u16 = 4;
const CTA_TIMEOUT: u16 = 7;
const CTA_COUNTERS_ORIG: u16 = 9;
const CTA_COUNTERS_REPLY: u16 = 10;

const CTA_TUPLE_IP: u16 = 1;
const CTA_TUPLE_PROTO: u16 = 2;

const CTA_IP_V4_SRC: u16 = 1;
const CTA_IP_V4_DST: u16 = 2;
const CTA_IP_V6_SRC: u16 = 3;
const CTA_IP_V6_DST: u16 = 4;

const CTA_PROTO_NUM: u16 = 1;
const CTA_PROTO_SRC_PORT: u16 = 2;
const CTA_PROTO_DST_PORT: u16 = 3;

const CTA_PROTOINFO_TCP: u16 = 1;
const CTA_PROTOINFO_TCP_STATE: u16 = 1;

const CTA_COUNTERS_PACKETS: u16 = 1;
const CTA_COUNTERS_BYTES: u16 = 2;

#[derive(Default)]
struct TupleInfo {
    src: Option<IpAddr>,
    dst: Option<IpAddr>,
    proto: Option<u8>,
    sport: Option<u16>,
    dport: Option<u16>,
}

#[derive(Default)]
struct CounterInfo {
    packets: u64,
    bytes: u64,
}

fn nla_align(len: usize) -> usize {
    (len + 3) & !3
}

fn iter_nlas(mut buf: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        if buf.len() < 4 {
            return None;
        }
        let nla_len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        // NLA_TYPE_MASK = 0x3FFF (clears NLA_F_NESTED 0x8000 and NLA_F_NET_BYTEORDER 0x4000).
        let nla_type = u16::from_ne_bytes([buf[2], buf[3]]) & 0x3FFF;
        if nla_len < 4 || nla_len > buf.len() {
            buf = &[];
            return None;
        }
        let payload = &buf[4..nla_len];
        let step = nla_align(nla_len).min(buf.len());
        buf = &buf[step..];
        Some((nla_type, payload))
    })
}

fn parse_tuple(buf: &[u8]) -> TupleInfo {
    let mut info = TupleInfo::default();
    for (ty, val) in iter_nlas(buf) {
        match ty {
            CTA_TUPLE_IP => {
                for (ity, ival) in iter_nlas(val) {
                    match ity {
                        CTA_IP_V4_SRC if ival.len() == 4 => {
                            info.src = Some(IpAddr::V4(Ipv4Addr::new(ival[0], ival[1], ival[2], ival[3])));
                        }
                        CTA_IP_V4_DST if ival.len() == 4 => {
                            info.dst = Some(IpAddr::V4(Ipv4Addr::new(ival[0], ival[1], ival[2], ival[3])));
                        }
                        CTA_IP_V6_SRC if ival.len() == 16 => {
                            let b: [u8; 16] = ival.try_into().unwrap();
                            info.src = Some(IpAddr::V6(Ipv6Addr::from(b)));
                        }
                        CTA_IP_V6_DST if ival.len() == 16 => {
                            let b: [u8; 16] = ival.try_into().unwrap();
                            info.dst = Some(IpAddr::V6(Ipv6Addr::from(b)));
                        }
                        _ => {}
                    }
                }
            }
            CTA_TUPLE_PROTO => {
                for (pty, pval) in iter_nlas(val) {
                    match pty {
                        CTA_PROTO_NUM if !pval.is_empty() => info.proto = Some(pval[0]),
                        CTA_PROTO_SRC_PORT if pval.len() >= 2 => {
                            info.sport = Some(u16::from_be_bytes([pval[0], pval[1]]));
                        }
                        CTA_PROTO_DST_PORT if pval.len() >= 2 => {
                            info.dport = Some(u16::from_be_bytes([pval[0], pval[1]]));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    info
}

fn parse_counters(buf: &[u8]) -> CounterInfo {
    let mut c = CounterInfo::default();
    for (ty, val) in iter_nlas(buf) {
        if val.len() >= 8 {
            let v = u64::from_be_bytes(val[..8].try_into().unwrap());
            match ty {
                CTA_COUNTERS_PACKETS => c.packets = v,
                CTA_COUNTERS_BYTES => c.bytes = v,
                _ => {}
            }
        }
    }
    c
}

fn tcp_state_name(state: u8) -> &'static str {
    match state {
        1 => "SYN_SENT",
        2 => "SYN_RECV",
        3 => "ESTABLISHED",
        4 => "FIN_WAIT",
        5 => "CLOSE_WAIT",
        6 => "LAST_ACK",
        7 => "TIME_WAIT",
        8 => "CLOSE",
        9 => "LISTEN",
        _ => "NONE",
    }
}

fn proto_name(proto: u8) -> &'static str {
    match proto {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        58 => "icmpv6",
        _ => "unknown",
    }
}

/// Parse a single `IPCTNL_MSG_CT_NEW` netlink payload (starting after `nfgenmsg`)
/// into a `/proc/net/nf_conntrack`-compatible line.
pub fn parse_ctnetlink_payload(payload: &[u8], l3_family: u8) -> Option<String> {
    let mut orig = TupleInfo::default();
    let mut reply = TupleInfo::default();
    let mut c_orig = CounterInfo::default();
    let mut c_reply = CounterInfo::default();
    let mut timeout: u32 = 0;
    let mut tcp_state: Option<&'static str> = None;

    for (ty, val) in iter_nlas(payload) {
        match ty {
            CTA_TUPLE_ORIG => orig = parse_tuple(val),
            CTA_TUPLE_REPLY => reply = parse_tuple(val),
            CTA_COUNTERS_ORIG => c_orig = parse_counters(val),
            CTA_COUNTERS_REPLY => c_reply = parse_counters(val),
            CTA_TIMEOUT if val.len() >= 4 => {
                timeout = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            CTA_PROTOINFO => {
                for (pty, pval) in iter_nlas(val) {
                    if pty == CTA_PROTOINFO_TCP {
                        for (sty, sval) in iter_nlas(pval) {
                            if sty == CTA_PROTOINFO_TCP_STATE && !sval.is_empty() {
                                tcp_state = Some(tcp_state_name(sval[0]));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }

    let (o_src, o_dst, proto) = (orig.src?, orig.dst?, orig.proto?);
    let (r_src, r_dst) = (reply.src.unwrap_or(o_dst), reply.dst.unwrap_or(o_src));
    let l3_name = match o_src {
        IpAddr::V4(_) => "ipv4",
        IpAddr::V6(_) => "ipv6",
    };

    let mut line = String::new();
    write!(
        line,
        "{l3_name:<8} {l3_family} {:<8} {proto} {timeout}",
        proto_name(proto)
    )
    .ok();
    if let Some(st) = tcp_state {
        write!(line, " {st}").ok();
    }
    write!(line, " src={o_src} dst={o_dst}").ok();
    if let (Some(sp), Some(dp)) = (orig.sport, orig.dport) {
        write!(line, " sport={sp} dport={dp}").ok();
    }
    write!(line, " packets={} bytes={}", c_orig.packets, c_orig.bytes).ok();
    write!(line, " src={r_src} dst={r_dst}").ok();
    if let (Some(sp), Some(dp)) = (reply.sport, reply.dport) {
        write!(line, " sport={sp} dport={dp}").ok();
    }
    write!(line, " packets={} bytes={}", c_reply.packets, c_reply.bytes).ok();
    Some(line)
}

#[cfg(target_os = "linux")]
fn dump_ctnetlink_proc_format() -> Result<String, DataplaneError> {
    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_NETFILTER) };
    if fd < 0 {
        return Err(DataplaneError::Netlink(format!(
            "ctnetlink socket: {}",
            std::io::Error::last_os_error()
        )));
    }

    let tv = libc::timeval {
        tv_sec: 3,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    // nlmsghdr (16 bytes) + nfgenmsg (4 bytes)
    // NFNL_SUBSYS_CTNETLINK (1) << 8 | IPCTNL_MSG_CT_GET (1) = 0x0101
    let mut req = [0u8; 20];
    req[0..4].copy_from_slice(&20u32.to_ne_bytes());
    req[4..6].copy_from_slice(&((1u16 << 8) | 1u16).to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    req[6..8].copy_from_slice(&flags.to_ne_bytes());
    req[8..12].copy_from_slice(&1u32.to_ne_bytes());
    // nfgenmsg: family=AF_UNSPEC (0), version=0, res_id=0

    let mut dst: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    dst.nl_family = libc::AF_NETLINK as libc::sa_family_t;

    let sent = unsafe {
        libc::sendto(
            fd,
            req.as_ptr().cast(),
            req.len(),
            0,
            (&dst as *const libc::sockaddr_nl).cast(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if sent < 0 {
        let err = std::io::Error::last_os_error();
        unsafe { libc::close(fd) };
        return Err(DataplaneError::Netlink(format!("ctnetlink send: {err}")));
    }

    let mut out = String::new();
    let mut buf = vec![0u8; 65536];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            unsafe { libc::close(fd) };
            return Err(DataplaneError::Netlink(format!("ctnetlink recv: {err}")));
        }
        if n == 0 {
            break;
        }
        let mut slice = &buf[..n as usize];
        let mut done = false;
        while slice.len() >= 16 {
            let msg_len = u32::from_ne_bytes(slice[0..4].try_into().unwrap()) as usize;
            let msg_type = u16::from_ne_bytes(slice[4..6].try_into().unwrap());
            if msg_len < 16 || msg_len > slice.len() {
                break;
            }
            if msg_type == libc::NLMSG_DONE as u16 {
                done = true;
                break;
            }
            if msg_type == libc::NLMSG_ERROR as u16 {
                if msg_len >= 20 {
                    let errno = i32::from_ne_bytes(slice[16..20].try_into().unwrap());
                    if errno < 0 {
                        unsafe { libc::close(fd) };
                        return Err(DataplaneError::Netlink(format!(
                            "ctnetlink dump: {}",
                            std::io::Error::from_raw_os_error(-errno)
                        )));
                    }
                }
            } else if msg_len > 20 {
                let l3_family = slice[16];
                if let Some(line) = parse_ctnetlink_payload(&slice[20..msg_len], l3_family) {
                    out.push_str(&line);
                    out.push('\n');
                }
            }
            let step = nla_align(msg_len).min(slice.len());
            slice = &slice[step..];
        }
        if done {
            break;
        }
    }

    unsafe { libc::close(fd) };
    Ok(out)
}

/// Read the active kernel conntrack table in `/proc/net/nf_conntrack` text format.
///
/// Uses `/proc/net/nf_conntrack` (or `/proc/net/ip_conntrack`) when available and falls back to
/// `NETLINK_NETFILTER` (`ctnetlink`) on kernels without `CONFIG_NF_CONNTRACK_PROCFS`.
pub fn read_conntrack_proc_format() -> Result<String, DataplaneError> {
    #[cfg(target_os = "linux")]
    {
        if let Ok(raw) = std::fs::read_to_string("/proc/net/nf_conntrack")
            .or_else(|_| std::fs::read_to_string("/proc/net/ip_conntrack"))
        {
            return Ok(raw);
        }
        dump_ctnetlink_proc_format()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(DataplaneError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nla(dst: &mut Vec<u8>, ty: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&ty.to_ne_bytes());
        dst.extend_from_slice(payload);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    }

    #[test]
    fn parses_ctnetlink_ipv4_tcp_payload_to_proc_format() {
        let mut ip_orig = Vec::new();
        push_nla(&mut ip_orig, CTA_IP_V4_SRC, &[10, 10, 1, 100]);
        push_nla(&mut ip_orig, CTA_IP_V4_DST, &[1, 1, 1, 1]);

        let mut proto_orig = Vec::new();
        push_nla(&mut proto_orig, CTA_PROTO_NUM, &[6]);
        push_nla(&mut proto_orig, CTA_PROTO_SRC_PORT, &54321u16.to_be_bytes());
        push_nla(&mut proto_orig, CTA_PROTO_DST_PORT, &443u16.to_be_bytes());

        let mut tuple_orig = Vec::new();
        push_nla(&mut tuple_orig, CTA_TUPLE_IP, &ip_orig);
        push_nla(&mut tuple_orig, CTA_TUPLE_PROTO, &proto_orig);

        let mut counters = Vec::new();
        push_nla(&mut counters, CTA_COUNTERS_PACKETS, &12u64.to_be_bytes());
        push_nla(&mut counters, CTA_COUNTERS_BYTES, &1500u64.to_be_bytes());

        let mut tcp_info = Vec::new();
        push_nla(&mut tcp_info, CTA_PROTOINFO_TCP_STATE, &[3]);
        let mut protoinfo = Vec::new();
        push_nla(&mut protoinfo, CTA_PROTOINFO_TCP, &tcp_info);

        let mut payload = Vec::new();
        push_nla(&mut payload, CTA_TUPLE_ORIG, &tuple_orig);
        push_nla(&mut payload, CTA_TIMEOUT, &300u32.to_be_bytes());
        push_nla(&mut payload, CTA_PROTOINFO, &protoinfo);
        push_nla(&mut payload, CTA_COUNTERS_ORIG, &counters);

        let line = parse_ctnetlink_payload(&payload, 2).expect("valid ctnetlink payload");
        assert!(line.contains("ipv4"));
        assert!(line.contains("tcp"));
        assert!(line.contains("ESTABLISHED"));
        assert!(line.contains("src=10.10.1.100 dst=1.1.1.1 sport=54321 dport=443"));
        assert!(line.contains("packets=12 bytes=1500"));
    }
}
