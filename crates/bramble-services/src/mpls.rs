//! Pure-Rust MPLS & LDP (RFC 5036, UDP/646 Hello + TCP/646 Label Distribution)
//! and Linux `AF_MPLS` / `LWTUNNEL_ENCAP_MPLS` `NETLINK_ROUTE` LFIB programming.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::routing_proto::{DynamicRoutingStatus, LdpPeerStatus, MplsLabelStatus, parse_v4_cidr};
use crate::syslog::LogRingBuffer;

pub const LDP_PORT: u16 = 646;
pub const LDP_ALL_ROUTERS_V4: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
pub const LDP_VERSION: u16 = 1;

pub const LDP_MSG_HELLO: u16 = 0x0100;
pub const LDP_MSG_INIT: u16 = 0x0200;
pub const LDP_MSG_KEEPALIVE: u16 = 0x0201;
pub const LDP_MSG_ADDRESS: u16 = 0x0300;
pub const LDP_MSG_LABEL_MAPPING: u16 = 0x0400;
pub const LDP_MSG_LABEL_WITHDRAW: u16 = 0x0402;

pub const LDP_TLV_FEC: u16 = 0x0100;
pub const LDP_TLV_ADDR_LIST: u16 = 0x0101;
pub const LDP_TLV_GENERIC_LABEL: u16 = 0x0200;
pub const LDP_TLV_COMMON_HELLO: u16 = 0x0400;
pub const LDP_TLV_IPV4_TRANSPORT: u16 = 0x0401;
pub const LDP_TLV_COMMON_SESSION: u16 = 0x0500;

/// RFC 3032 32-bit MPLS Label Stack Entry (20-bit label, 3-bit TC=0, 1-bit BoS, 8-bit TTL).
pub fn encode_mpls_lse(label: u32, bos: bool, ttl: u8) -> [u8; 4] {
    let word = ((label & 0x000f_ffff) << 12) | if bos { 1 << 8 } else { 0 } | u32::from(ttl);
    word.to_be_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LdpMessage {
    Hello {
        msg_id: u32,
        holdtime: u16,
        targeted: bool,
        transport_addr: Option<Ipv4Addr>,
    },
    Initialization {
        msg_id: u32,
        keepalive: u16,
        max_pdu_len: u16,
        receiver_lsr_id: Ipv4Addr,
    },
    KeepAlive {
        msg_id: u32,
    },
    Address {
        msg_id: u32,
        addrs: Vec<Ipv4Addr>,
    },
    LabelMapping {
        msg_id: u32,
        fec_prefixes: Vec<(Ipv4Addr, u8)>,
        label: u32,
    },
    LabelWithdraw {
        msg_id: u32,
        fec_prefixes: Vec<(Ipv4Addr, u8)>,
        label: Option<u32>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LdpPdu {
    pub lsr_id: Ipv4Addr,
    pub label_space: u16,
    pub messages: Vec<LdpMessage>,
}

fn push_tlv(t: u16, val: &[u8], out: &mut Vec<u8>) {
    out.extend_from_slice(&(t & 0x3fff).to_be_bytes());
    out.extend_from_slice(&(val.len() as u16).to_be_bytes());
    out.extend_from_slice(val);
}

fn encode_fec_tlv(prefixes: &[(Ipv4Addr, u8)]) -> Vec<u8> {
    let mut v = Vec::new();
    for &(ip, plen) in prefixes {
        v.push(2); // Prefix FEC Element (RFC 5036 §3.4.1)
        v.extend_from_slice(&1u16.to_be_bytes()); // AFI = IPv4
        v.push(plen.min(32));
        let nbytes = usize::from(plen.min(32)).div_ceil(8);
        v.extend_from_slice(&ip.octets()[..nbytes]);
    }
    v
}

fn decode_fec_tlv(raw: &[u8]) -> Vec<(Ipv4Addr, u8)> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + 4 <= raw.len() {
        let elem_type = raw[off];
        let afi = u16::from_be_bytes([raw[off + 1], raw[off + 2]]);
        let plen = raw[off + 3].min(32);
        off += 4;
        let nbytes = usize::from(plen).div_ceil(8);
        if off + nbytes > raw.len() {
            break;
        }
        if elem_type == 2 && afi == 1 {
            let mut oct = [0u8; 4];
            oct[..nbytes].copy_from_slice(&raw[off..off + nbytes]);
            out.push((Ipv4Addr::from(oct), plen));
        }
        off += nbytes;
    }
    out
}

pub fn encode_ldp_pdu(pdu: &LdpPdu) -> Vec<u8> {
    let mut body = Vec::new();
    for msg in &pdu.messages {
        let mut tlvs = Vec::new();
        let (mtype, msg_id) = match msg {
            LdpMessage::Hello {
                msg_id,
                holdtime,
                targeted,
                transport_addr,
            } => {
                let mut ch = Vec::with_capacity(4);
                ch.extend_from_slice(&holdtime.to_be_bytes());
                let flags: u16 = if *targeted { 0x8000 } else { 0 };
                ch.extend_from_slice(&flags.to_be_bytes());
                push_tlv(LDP_TLV_COMMON_HELLO, &ch, &mut tlvs);
                if let Some(ip) = transport_addr {
                    push_tlv(LDP_TLV_IPV4_TRANSPORT, &ip.octets(), &mut tlvs);
                }
                (LDP_MSG_HELLO, *msg_id)
            }
            LdpMessage::Initialization {
                msg_id,
                keepalive,
                max_pdu_len,
                receiver_lsr_id,
            } => {
                let mut cs = Vec::with_capacity(14);
                cs.extend_from_slice(&LDP_VERSION.to_be_bytes());
                cs.extend_from_slice(&keepalive.to_be_bytes());
                cs.push(0); // A=0, D=0
                cs.push(0); // PVLim=0
                cs.extend_from_slice(&max_pdu_len.to_be_bytes());
                cs.extend_from_slice(&receiver_lsr_id.octets());
                cs.extend_from_slice(&0u16.to_be_bytes()); // receiver label space
                push_tlv(LDP_TLV_COMMON_SESSION, &cs, &mut tlvs);
                (LDP_MSG_INIT, *msg_id)
            }
            LdpMessage::KeepAlive { msg_id } => (LDP_MSG_KEEPALIVE, *msg_id),
            LdpMessage::Address { msg_id, addrs } => {
                let mut al = Vec::with_capacity(2 + addrs.len() * 4);
                al.extend_from_slice(&1u16.to_be_bytes()); // AFI IPv4
                for ip in addrs {
                    al.extend_from_slice(&ip.octets());
                }
                push_tlv(LDP_TLV_ADDR_LIST, &al, &mut tlvs);
                (LDP_MSG_ADDRESS, *msg_id)
            }
            LdpMessage::LabelMapping {
                msg_id,
                fec_prefixes,
                label,
            } => {
                push_tlv(LDP_TLV_FEC, &encode_fec_tlv(fec_prefixes), &mut tlvs);
                push_tlv(
                    LDP_TLV_GENERIC_LABEL,
                    &(label & 0x000f_ffff).to_be_bytes(),
                    &mut tlvs,
                );
                (LDP_MSG_LABEL_MAPPING, *msg_id)
            }
            LdpMessage::LabelWithdraw {
                msg_id,
                fec_prefixes,
                label,
            } => {
                push_tlv(LDP_TLV_FEC, &encode_fec_tlv(fec_prefixes), &mut tlvs);
                if let Some(l) = label {
                    push_tlv(
                        LDP_TLV_GENERIC_LABEL,
                        &(l & 0x000f_ffff).to_be_bytes(),
                        &mut tlvs,
                    );
                }
                (LDP_MSG_LABEL_WITHDRAW, *msg_id)
            }
        };
        body.extend_from_slice(&(mtype & 0x7fff).to_be_bytes());
        body.extend_from_slice(&((4 + tlvs.len()) as u16).to_be_bytes());
        body.extend_from_slice(&msg_id.to_be_bytes());
        body.extend_from_slice(&tlvs);
    }

    let pdu_len = (6 + body.len()) as u16;
    let mut out = Vec::with_capacity(10 + body.len());
    out.extend_from_slice(&LDP_VERSION.to_be_bytes());
    out.extend_from_slice(&pdu_len.to_be_bytes());
    out.extend_from_slice(&pdu.lsr_id.octets());
    out.extend_from_slice(&pdu.label_space.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

pub fn decode_ldp_pdu(raw: &[u8]) -> Option<LdpPdu> {
    if raw.len() < 10 {
        return None;
    }
    let ver = u16::from_be_bytes([raw[0], raw[1]]);
    if ver != LDP_VERSION {
        return None;
    }
    let pdu_len = usize::from(u16::from_be_bytes([raw[2], raw[3]]));
    if pdu_len < 6 || 4 + pdu_len > raw.len() {
        return None;
    }
    let lsr_id = Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
    let label_space = u16::from_be_bytes([raw[8], raw[9]]);
    let mut off = 10;
    let end = 4 + pdu_len;
    let mut messages = Vec::new();
    while off + 8 <= end {
        let mtype = u16::from_be_bytes([raw[off], raw[off + 1]]) & 0x7fff;
        let mlen = usize::from(u16::from_be_bytes([raw[off + 2], raw[off + 3]]));
        if mlen < 4 || off + 4 + mlen > end {
            break;
        }
        let msg_id = u32::from_be_bytes([raw[off + 4], raw[off + 5], raw[off + 6], raw[off + 7]]);
        let mut toff = off + 8;
        let mend = off + 4 + mlen;
        let mut tlvs: Vec<(u16, &[u8])> = Vec::new();
        while toff + 4 <= mend {
            let tt = u16::from_be_bytes([raw[toff], raw[toff + 1]]) & 0x3fff;
            let tl = usize::from(u16::from_be_bytes([raw[toff + 2], raw[toff + 3]]));
            toff += 4;
            if toff + tl > mend {
                break;
            }
            tlvs.push((tt, &raw[toff..toff + tl]));
            toff += tl;
        }
        off = mend;

        match mtype {
            LDP_MSG_HELLO => {
                let mut holdtime = 15u16;
                let mut targeted = false;
                let mut transport_addr = None;
                for (tt, v) in tlvs {
                    match tt {
                        LDP_TLV_COMMON_HELLO if v.len() >= 4 => {
                            holdtime = u16::from_be_bytes([v[0], v[1]]);
                            targeted = (u16::from_be_bytes([v[2], v[3]]) & 0x8000) != 0;
                        }
                        LDP_TLV_IPV4_TRANSPORT if v.len() >= 4 => {
                            transport_addr = Some(Ipv4Addr::new(v[0], v[1], v[2], v[3]));
                        }
                        _ => {}
                    }
                }
                messages.push(LdpMessage::Hello {
                    msg_id,
                    holdtime,
                    targeted,
                    transport_addr,
                });
            }
            LDP_MSG_INIT => {
                let mut keepalive = 180u16;
                let mut max_pdu_len = 4096u16;
                let mut receiver_lsr_id = Ipv4Addr::UNSPECIFIED;
                for (tt, v) in tlvs {
                    if tt == LDP_TLV_COMMON_SESSION && v.len() >= 14 {
                        keepalive = u16::from_be_bytes([v[2], v[3]]);
                        max_pdu_len = u16::from_be_bytes([v[6], v[7]]);
                        receiver_lsr_id = Ipv4Addr::new(v[8], v[9], v[10], v[11]);
                    }
                }
                messages.push(LdpMessage::Initialization {
                    msg_id,
                    keepalive,
                    max_pdu_len,
                    receiver_lsr_id,
                });
            }
            LDP_MSG_KEEPALIVE => messages.push(LdpMessage::KeepAlive { msg_id }),
            LDP_MSG_ADDRESS => {
                let mut addrs = Vec::new();
                for (tt, v) in tlvs {
                    if tt == LDP_TLV_ADDR_LIST && v.len() >= 6 && u16::from_be_bytes([v[0], v[1]]) == 1 {
                        for c in v[2..].chunks_exact(4) {
                            addrs.push(Ipv4Addr::new(c[0], c[1], c[2], c[3]));
                        }
                    }
                }
                messages.push(LdpMessage::Address { msg_id, addrs });
            }
            LDP_MSG_LABEL_MAPPING => {
                let mut fec_prefixes = Vec::new();
                let mut label = 0u32;
                for (tt, v) in tlvs {
                    match tt {
                        LDP_TLV_FEC => fec_prefixes.extend(decode_fec_tlv(v)),
                        LDP_TLV_GENERIC_LABEL if v.len() >= 4 => {
                            label = u32::from_be_bytes([v[0], v[1], v[2], v[3]]) & 0x000f_ffff;
                        }
                        _ => {}
                    }
                }
                messages.push(LdpMessage::LabelMapping {
                    msg_id,
                    fec_prefixes,
                    label,
                });
            }
            LDP_MSG_LABEL_WITHDRAW => {
                let mut fec_prefixes = Vec::new();
                let mut label = None;
                for (tt, v) in tlvs {
                    match tt {
                        LDP_TLV_FEC => fec_prefixes.extend(decode_fec_tlv(v)),
                        LDP_TLV_GENERIC_LABEL if v.len() >= 4 => {
                            label = Some(u32::from_be_bytes([v[0], v[1], v[2], v[3]]) & 0x000f_ffff);
                        }
                        _ => {}
                    }
                }
                messages.push(LdpMessage::LabelWithdraw {
                    msg_id,
                    fec_prefixes,
                    label,
                });
            }
            _ => {}
        }
    }
    Some(LdpPdu {
        lsr_id,
        label_space,
        messages,
    })
}

/// Pure-Rust LDP Label Information Base (LIB) & local label allocator.
#[derive(Debug)]
pub struct LdpLib {
    next_label: u32,
    pub bindings: BTreeMap<String, MplsLabelStatus>,
}

impl Default for LdpLib {
    fn default() -> Self {
        Self {
            next_label: 16_000,
            bindings: BTreeMap::new(),
        }
    }
}

impl LdpLib {
    pub fn allocate_local_label(&mut self, fec: &str) -> u32 {
        if let Some(cur) = self.bindings.get(fec)
            && let Some(l) = cur.in_label
        {
            return l;
        }
        let lbl = self.next_label;
        self.next_label = (self.next_label + 1).min(1_048_575);
        self.bindings.insert(
            fec.to_owned(),
            MplsLabelStatus {
                fec: fec.to_owned(),
                in_label: Some(lbl),
                out_label: None,
                next_hop: "-".into(),
                owner: "ldp".into(),
            },
        );
        lbl
    }

    pub fn learn_remote_mapping(&mut self, fec: &str, remote_label: u32, peer: Ipv4Addr) {
        let local = self.allocate_local_label(fec);
        self.bindings.insert(
            fec.to_owned(),
            MplsLabelStatus {
                fec: fec.to_owned(),
                in_label: Some(local),
                out_label: Some(remote_label),
                next_hop: peer.to_string(),
                owner: "ldp".into(),
            },
        );
    }

    pub fn withdraw_remote_mapping(&mut self, fec: &str) {
        if let Some(entry) = self.bindings.get_mut(fec) {
            entry.out_label = None;
            entry.next_hop = "-".into();
        }
    }
}

#[cfg(target_os = "linux")]
fn push_nla(buf: &mut Vec<u8>, nla_type: u16, payload: &[u8]) {
    let nla_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&nla_len.to_ne_bytes());
    buf.extend_from_slice(&nla_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = (4 - (payload.len() % 4)) % 4;
    for _ in 0..pad {
        buf.push(0);
    }
}

/// Program a Linux kernel MPLS LFIB (`AF_MPLS = 28`) swap or pop route via `NETLINK_ROUTE`.
#[cfg(target_os = "linux")]
pub fn program_mpls_lfib_route(
    in_label: u32,
    out_label: Option<u32>,
    next_hop: Option<IpAddr>,
    ifname: Option<&str>,
    add: bool,
) -> bool {
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_REPLACE: u16 = 0x0100;
    const NLM_F_CREATE: u16 = 0x0400;
    const AF_MPLS: u8 = 28;
    const RT_TABLE_MAIN: u8 = 254;
    const RTPROT_STATIC: u8 = 4;
    const RT_SCOPE_UNIVERSE: u8 = 0;
    const RTN_UNICAST: u8 = 1;
    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_VIA: u16 = 18;
    const RTA_NEWDST: u16 = 19;

    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return false;
    }

    let mut msg = Vec::with_capacity(96);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&(if add { RTM_NEWROUTE } else { RTM_DELROUTE }).to_ne_bytes());
    let flags = if add {
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST
    };
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    // rtmsg (12 bytes)
    msg.extend_from_slice(&[
        AF_MPLS,
        20, // dst_len = 20-bit MPLS label
        0,
        0,
        RT_TABLE_MAIN,
        RTPROT_STATIC,
        RT_SCOPE_UNIVERSE,
        RTN_UNICAST,
    ]);
    msg.extend_from_slice(&0u32.to_ne_bytes()); // rtm_flags

    push_nla(&mut msg, RTA_DST, &encode_mpls_lse(in_label, true, 0));
    if let Some(ol) = out_label {
        push_nla(&mut msg, RTA_NEWDST, &encode_mpls_lse(ol, true, 0));
    }
    if let Some(nh) = next_hop {
        let mut via = Vec::with_capacity(18);
        match nh {
            IpAddr::V4(v4) => {
                via.extend_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
                via.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                via.extend_from_slice(&(libc::AF_INET6 as u16).to_ne_bytes());
                via.extend_from_slice(&v6.octets());
            }
        }
        push_nla(&mut msg, RTA_VIA, &via);
    }
    if let Some(ifn) = ifname
        && let Ok(c) = std::ffi::CString::new(ifn)
    {
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx != 0 {
            push_nla(&mut msg, RTA_OIF, &(idx as u32).to_ne_bytes());
        }
    }

    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    let rc = unsafe { libc::send(fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
    unsafe {
        libc::close(fd);
    }
    rc > 0
}

/// Program a Linux ingress IP -> MPLS push route (`LWTUNNEL_ENCAP_MPLS = 1`) via `NETLINK_ROUTE`.
#[cfg(target_os = "linux")]
pub fn program_mpls_push_route(
    prefix: &str,
    out_label: u32,
    next_hop: Option<IpAddr>,
    ifname: Option<&str>,
    add: bool,
) -> bool {
    let Some((ip_s, pfx_s)) = prefix.split_once('/') else {
        return false;
    };
    let Ok(dst_ip) = ip_s.parse::<IpAddr>() else {
        return false;
    };
    let Ok(plen) = pfx_s.parse::<u8>() else {
        return false;
    };

    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_REPLACE: u16 = 0x0100;
    const NLM_F_CREATE: u16 = 0x0400;
    const NLA_F_NESTED: u16 = 0x8000;
    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_GATEWAY: u16 = 5;
    const RTA_ENCAP_TYPE: u16 = 21;
    const RTA_ENCAP: u16 = 22;
    const LWTUNNEL_ENCAP_MPLS: u16 = 1;
    const MPLS_IPTUNNEL_DST: u16 = 1;

    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return false;
    }

    let family = match dst_ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    let mut msg = Vec::with_capacity(128);
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&(if add { RTM_NEWROUTE } else { RTM_DELROUTE }).to_ne_bytes());
    let flags = if add {
        NLM_F_REQUEST | NLM_F_CREATE | NLM_F_REPLACE
    } else {
        NLM_F_REQUEST
    };
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes());
    msg.extend_from_slice(&[family, plen, 0, 0, 254, 4, 0, 1]);
    msg.extend_from_slice(&0u32.to_ne_bytes());

    match dst_ip {
        IpAddr::V4(v4) => push_nla(&mut msg, RTA_DST, &v4.octets()),
        IpAddr::V6(v6) => push_nla(&mut msg, RTA_DST, &v6.octets()),
    }
    push_nla(&mut msg, RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_MPLS.to_ne_bytes());
    let mut encap_nested = Vec::new();
    push_nla(
        &mut encap_nested,
        MPLS_IPTUNNEL_DST,
        &encode_mpls_lse(out_label, true, 64),
    );
    push_nla(&mut msg, NLA_F_NESTED | RTA_ENCAP, &encap_nested);
    if let Some(nh) = next_hop {
        match (dst_ip, nh) {
            (IpAddr::V4(_), IpAddr::V4(v4)) => push_nla(&mut msg, RTA_GATEWAY, &v4.octets()),
            (IpAddr::V6(_), IpAddr::V6(v6)) => push_nla(&mut msg, RTA_GATEWAY, &v6.octets()),
            _ => {}
        }
    }
    if let Some(ifn) = ifname
        && let Ok(c) = std::ffi::CString::new(ifn)
    {
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx != 0 {
            push_nla(&mut msg, RTA_OIF, &(idx as u32).to_ne_bytes());
        }
    }

    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    let rc = unsafe { libc::send(fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
    unsafe {
        libc::close(fd);
    }
    rc > 0
}

/// Run the background MPLS & LDP (RFC 5036) supervisor.
pub async fn run_mpls_ldp_daemon(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let mpls = &config.routing.mpls;
    if !mpls.enable && !mpls.ldp.enable && mpls.static_lsp.is_empty() {
        return;
    }

    let ldp = &mpls.ldp;
    let lsr_id = ldp
        .router_id
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
    let transport_addr = ldp
        .transport_address
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .or(Some(lsr_id));
    let hello_holdtime = ldp.hello_holdtime.max(1);
    let _keepalive = ldp.keepalive_holdtime;

    #[cfg(target_os = "linux")]
    {
        let _ = std::fs::write(
            "/proc/sys/net/mpls/platform_labels",
            mpls.platform_labels.to_string(),
        );
        for ifn in &mpls.interface {
            let _ = std::fs::write(format!("/proc/sys/net/mpls/conf/{ifn}/input"), "1");
        }
    }

    let mut lib = LdpLib::default();
    for (lname, lsp) in &mpls.static_lsp {
        let nh = lsp.next_hop.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
        #[cfg(target_os = "linux")]
        {
            if let Some(in_l) = lsp.in_label {
                program_mpls_lfib_route(in_l, lsp.out_label, nh, lsp.interface.as_deref(), true);
            } else if let (Some(pfx), Some(out_l)) = (&lsp.prefix, lsp.out_label) {
                program_mpls_push_route(pfx, out_l, nh, lsp.interface.as_deref(), true);
            }
        }
        let fec = lsp.prefix.clone().unwrap_or_else(|| lname.clone());
        lib.bindings.insert(
            fec.clone(),
            MplsLabelStatus {
                fec,
                in_label: lsp.in_label,
                out_label: lsp.out_label,
                next_hop: nh.map(|a| a.to_string()).unwrap_or_else(|| "-".into()),
                owner: "static".into(),
            },
        );
    }

    let mut peers: BTreeMap<Ipv4Addr, LdpPeerStatus> = BTreeMap::new();
    status.set_mpls(
        peers.values().cloned().collect(),
        lib.bindings.values().cloned().collect(),
    );
    logger.log(
        SyslogLevel::Info,
        "mpls",
        format!(
            "MPLS/LDP (RFC 5036) started (lsr_id={lsr_id}, platform_labels={}, ifaces={}, static_lsps={}, ldp={})",
            mpls.platform_labels,
            mpls.interface.len(),
            mpls.static_lsp.len(),
            ldp.enable,
        ),
    );

    if !ldp.enable {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    let Ok(udp) = tokio::net::UdpSocket::bind(format!("0.0.0.0:{LDP_PORT}")).await else {
        logger.log(SyslogLevel::Warning, "mpls", "failed to bind LDP UDP/646");
        return;
    };
    let _ = udp.set_multicast_loop_v4(false);

    let mut mpls_if_ips: Vec<Ipv4Addr> = Vec::new();
    for ifn in &mpls.interface {
        if let Some(eth) = config.interfaces.ethernet.get(ifn) {
            for addr in &eth.address {
                if let Some((ip, _)) = parse_v4_cidr(addr)
                    && !mpls_if_ips.contains(&ip)
                {
                    mpls_if_ips.push(ip);
                }
            }
        }
    }
    if mpls_if_ips.is_empty()
        && let Some(ta) = transport_addr
    {
        mpls_if_ips.push(ta);
    }
    if mpls_if_ips.is_empty() {
        let _ = udp.join_multicast_v4(LDP_ALL_ROUTERS_V4, Ipv4Addr::UNSPECIFIED);
    } else {
        for &ip in &mpls_if_ips {
            let _ = udp.join_multicast_v4(LDP_ALL_ROUTERS_V4, ip);
        }
    }

    let mut msg_id = 1u32;
    let mut buf = [0u8; 2048];
    let mut tick = tokio::time::interval(Duration::from_secs(u64::from((hello_holdtime / 3).max(1))));

    loop {
        tokio::select! {
            _ = tick.tick() => {
                let hello = encode_ldp_pdu(&LdpPdu {
                    lsr_id,
                    label_space: 0,
                    messages: vec![LdpMessage::Hello {
                        msg_id,
                        holdtime: hello_holdtime,
                        targeted: false,
                        transport_addr,
                    }],
                });
                msg_id = msg_id.wrapping_add(1).max(1);
                #[cfg(target_os = "linux")]
                if !mpls_if_ips.is_empty() {
                    let sock_ref = socket2::SockRef::from(&udp);
                    for &if_ip in &mpls_if_ips {
                        let _ = sock_ref.set_multicast_if_v4(&if_ip);
                        let _ = udp.send_to(&hello, (LDP_ALL_ROUTERS_V4, LDP_PORT)).await;
                    }
                    continue;
                }
                let _ = udp.send_to(&hello, (LDP_ALL_ROUTERS_V4, LDP_PORT)).await;
            }
            recv = udp.recv_from(&mut buf) => {
                let Ok((n, src)) = recv else { continue; };
                let Some(pdu) = decode_ldp_pdu(&buf[..n]) else { continue; };
                if pdu.lsr_id == lsr_id {
                    continue;
                }
                for m in pdu.messages {
                    if let LdpMessage::Hello { holdtime, transport_addr, .. } = m {
                        let peer_ip = transport_addr.unwrap_or_else(|| match src.ip() {
                            IpAddr::V4(v4) => v4,
                            IpAddr::V6(_) => pdu.lsr_id,
                        });
                        peers.insert(
                            pdu.lsr_id,
                            LdpPeerStatus {
                                lsr_id: pdu.lsr_id.to_string(),
                                transport_addr: peer_ip.to_string(),
                                holdtime,
                                state: "Discovered".into(),
                            },
                        );
                        status.set_mpls(
                            peers.values().cloned().collect(),
                            lib.bindings.values().cloned().collect(),
                        );
                    }
                }
            }
        }
    }
}

pub fn format_mpls_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.ldp_peers.is_empty() && snap.mpls_labels.is_empty() {
        return "No MPLS/LDP peers or label bindings active.\n".into();
    }
    let mut out = String::new();
    let _ = writeln!(out, "LDP Peers ({}):", snap.ldp_peers.len());
    for p in &snap.ldp_peers {
        let _ = writeln!(
            out,
            "  LSR {:<16} transport={:<16} hold={}s state={}",
            p.lsr_id, p.transport_addr, p.holdtime, p.state
        );
    }
    let _ = writeln!(out, "MPLS Label Forwarding Table ({}):", snap.mpls_labels.len());
    for l in &snap.mpls_labels {
        let in_s = l.in_label.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let out_s = l.out_label.map(|v| v.to_string()).unwrap_or_else(|| "pop".into());
        let _ = writeln!(
            out,
            "  {:<24} in={:<8} out={:<8} via {:<16} [{}]",
            l.fec, in_s, out_s, l.next_hop, l.owner
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ldp_rfc5036_pdu_codec_and_lib_allocation() {
        let lsr = Ipv4Addr::new(10, 0, 0, 1);
        let pdu = LdpPdu {
            lsr_id: lsr,
            label_space: 0,
            messages: vec![
                LdpMessage::Hello {
                    msg_id: 1,
                    holdtime: 15,
                    targeted: false,
                    transport_addr: Some(lsr),
                },
                LdpMessage::Initialization {
                    msg_id: 2,
                    keepalive: 180,
                    max_pdu_len: 4096,
                    receiver_lsr_id: Ipv4Addr::new(10, 0, 0, 2),
                },
                LdpMessage::LabelMapping {
                    msg_id: 3,
                    fec_prefixes: vec![(Ipv4Addr::new(192, 0, 2, 0), 24)],
                    label: 16_042,
                },
            ],
        };
        let wire = encode_ldp_pdu(&pdu);
        let dec = decode_ldp_pdu(&wire).expect("valid LDP PDU");
        assert_eq!(dec, pdu);

        let mut lib = LdpLib::default();
        lib.learn_remote_mapping("192.0.2.0/24", 16_042, Ipv4Addr::new(10, 0, 0, 2));
        let b = lib.bindings.get("192.0.2.0/24").unwrap();
        assert_eq!(b.in_label, Some(16_000));
        assert_eq!(b.out_label, Some(16_042));
        lib.withdraw_remote_mapping("192.0.2.0/24");
        assert_eq!(lib.bindings["192.0.2.0/24"].out_label, None);

        // RFC 3032 label stack entry bit layout check
        let lse = encode_mpls_lse(16_042, true, 64);
        let word = u32::from_be_bytes(lse);
        assert_eq!(word >> 12, 16_042);
        assert_eq!((word >> 8) & 1, 1);
        assert_eq!(word & 0xff, 64);
    }
}
