//! Pure-Rust Segment Routing — SR-MPLS (RFC 8402) & SRv6 (RFC 8986 / RFC 8754 SRH)
//! with Linux `LWTUNNEL_ENCAP_SEG6` and `LWTUNNEL_ENCAP_SEG6_LOCAL` `NETLINK_ROUTE` programming.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::routing_proto::{
    DynamicRoutingStatus, SrPrefixSidStatus, Srv6LocalSidStatus, Srv6PolicyStatus,
};
use crate::syslog::LogRingBuffer;

pub const IPV6_ROUTING_TYPE_SRH: u8 = 4;

/// Compute the global SR-MPLS label for a Prefix-SID `index` within `[srgb_start, srgb_start + srgb_range)`.
pub fn srgb_label(srgb_start: u32, srgb_range: u32, index: u32) -> Option<u32> {
    if index >= srgb_range {
        return None;
    }
    let lbl = srgb_start.checked_add(index)?;
    (16..=1_048_575).contains(&lbl).then_some(lbl)
}

/// RFC 8754 IPv6 Segment Routing Header (SRH, Routing Type 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Srv6Srh {
    pub next_header: u8,
    pub segments_left: u8,
    pub flags: u8,
    pub tag: u16,
    /// Segments in transmission order (`segments[0]` = first hop; encoded in reverse per RFC 8754 §2).
    pub segments: Vec<Ipv6Addr>,
}

pub fn encode_srv6_srh(srh: &Srv6Srh) -> Vec<u8> {
    let n = srh.segments.len();
    let hdr_ext_len = (n * 2) as u8; // (total_bytes / 8) - 1 = (8 + 16*n)/8 - 1 = 2*n
    let last_entry = n.saturating_sub(1) as u8;
    let mut out = Vec::with_capacity(8 + n * 16);
    out.push(srh.next_header);
    out.push(hdr_ext_len);
    out.push(IPV6_ROUTING_TYPE_SRH);
    out.push(srh.segments_left);
    out.push(last_entry);
    out.push(srh.flags);
    out.extend_from_slice(&srh.tag.to_be_bytes());
    // RFC 8754 §2: Segment List[0] holds the LAST segment of the path (reverse order on wire).
    for seg in srh.segments.iter().rev() {
        out.extend_from_slice(&seg.octets());
    }
    out
}

pub fn decode_srv6_srh(raw: &[u8]) -> Option<Srv6Srh> {
    if raw.len() < 8 || raw[2] != IPV6_ROUTING_TYPE_SRH {
        return None;
    }
    let total = (usize::from(raw[1]) + 1) * 8;
    if total > raw.len() {
        return None;
    }
    let n = usize::from(raw[4]) + 1;
    if 8 + n * 16 > total {
        return None;
    }
    let mut wire_segs = Vec::with_capacity(n);
    for i in 0..n {
        let mut o = [0u8; 16];
        o.copy_from_slice(&raw[8 + i * 16..8 + (i + 1) * 16]);
        wire_segs.push(Ipv6Addr::from(o));
    }
    wire_segs.reverse();
    Some(Srv6Srh {
        next_header: raw[0],
        segments_left: raw[3],
        flags: raw[5],
        tag: u16::from_be_bytes([raw[6], raw[7]]),
        segments: wire_segs,
    })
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

/// Program a Linux SRv6 headend policy route (`LWTUNNEL_ENCAP_SEG6 = 4`) via `NETLINK_ROUTE`.
#[cfg(target_os = "linux")]
pub fn program_srv6_policy_route(
    prefix: &str,
    mode: &str,
    sids: &[Ipv6Addr],
    add: bool,
) -> bool {
    if sids.is_empty() {
        return false;
    }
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
    const RTA_ENCAP_TYPE: u16 = 21;
    const RTA_ENCAP: u16 = 22;
    const LWTUNNEL_ENCAP_SEG6: u16 = 4;
    const SEG6_IPTUNNEL_SRH: u16 = 1;
    const SEG6_IPTUN_MODE_INLINE: u32 = 0;
    const SEG6_IPTUN_MODE_ENCAP: u32 = 1;

    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return false;
    }

    let family = match dst_ip {
        IpAddr::V4(_) => libc::AF_INET as u8,
        IpAddr::V6(_) => libc::AF_INET6 as u8,
    };
    let mut msg = Vec::with_capacity(192);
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
    push_nla(&mut msg, RTA_ENCAP_TYPE, &LWTUNNEL_ENCAP_SEG6.to_ne_bytes());

    let mode_val = if mode == "inline" && matches!(dst_ip, IpAddr::V6(_)) {
        SEG6_IPTUN_MODE_INLINE
    } else {
        SEG6_IPTUN_MODE_ENCAP
    };
    let srh_bytes = encode_srv6_srh(&Srv6Srh {
        next_header: 0,
        segments_left: (sids.len() - 1) as u8,
        flags: 0,
        tag: 0,
        segments: sids.to_vec(),
    });
    let mut tun_info = Vec::with_capacity(4 + srh_bytes.len());
    tun_info.extend_from_slice(&mode_val.to_ne_bytes());
    tun_info.extend_from_slice(&srh_bytes);

    let mut encap = Vec::new();
    push_nla(&mut encap, SEG6_IPTUNNEL_SRH, &tun_info);
    push_nla(&mut msg, NLA_F_NESTED | RTA_ENCAP, &encap);

    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    let rc = unsafe { libc::send(fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
    unsafe {
        libc::close(fd);
    }
    rc > 0
}

/// Program a Linux SRv6 Local SID (`LWTUNNEL_ENCAP_SEG6_LOCAL = 7`: `End`, `End.DX4`, `End.DX6`,
/// `End.DT4`, `End.DT6`) via `NETLINK_ROUTE`.
#[cfg(target_os = "linux")]
pub fn program_srv6_local_sid(
    sid: Ipv6Addr,
    action: &str,
    next_hop: Option<IpAddr>,
    table: Option<u32>,
    ifname: Option<&str>,
    add: bool,
) -> bool {
    const RTM_NEWROUTE: u16 = 24;
    const RTM_DELROUTE: u16 = 25;
    const NLM_F_REQUEST: u16 = 0x0001;
    const NLM_F_REPLACE: u16 = 0x0100;
    const NLM_F_CREATE: u16 = 0x0400;
    const NLA_F_NESTED: u16 = 0x8000;
    const RTA_DST: u16 = 1;
    const RTA_OIF: u16 = 4;
    const RTA_ENCAP_TYPE: u16 = 21;
    const RTA_ENCAP: u16 = 22;
    const LWTUNNEL_ENCAP_SEG6_LOCAL: u16 = 7;

    const SEG6_LOCAL_ACTION: u16 = 1;
    const SEG6_LOCAL_TABLE: u16 = 3;
    const SEG6_LOCAL_NH4: u16 = 4;
    const SEG6_LOCAL_NH6: u16 = 5;
    const SEG6_LOCAL_OIF: u16 = 7;

    let act_code: u32 = match action {
        "end" => 1,
        "end-dx6" => 4,
        "end-dx4" => 5,
        "end-dt6" => 6,
        "end-dt4" => 16,
        _ => return false,
    };

    let fd = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, libc::NETLINK_ROUTE) };
    if fd < 0 {
        return false;
    }

    let mut msg = Vec::with_capacity(144);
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
    msg.extend_from_slice(&[libc::AF_INET6 as u8, 128, 0, 0, 254, 4, 0, 1]);
    msg.extend_from_slice(&0u32.to_ne_bytes());

    push_nla(&mut msg, RTA_DST, &sid.octets());
    push_nla(
        &mut msg,
        RTA_ENCAP_TYPE,
        &LWTUNNEL_ENCAP_SEG6_LOCAL.to_ne_bytes(),
    );

    let mut encap = Vec::new();
    push_nla(&mut encap, SEG6_LOCAL_ACTION, &act_code.to_ne_bytes());
    if let Some(tbl) = table {
        push_nla(&mut encap, SEG6_LOCAL_TABLE, &tbl.to_ne_bytes());
    }
    if let Some(nh) = next_hop {
        match nh {
            IpAddr::V4(v4) => push_nla(&mut encap, SEG6_LOCAL_NH4, &v4.octets()),
            IpAddr::V6(v6) => push_nla(&mut encap, SEG6_LOCAL_NH6, &v6.octets()),
        }
    }
    if let Some(ifn) = ifname
        && let Ok(c) = std::ffi::CString::new(ifn)
    {
        let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
        if idx != 0 {
            push_nla(&mut encap, SEG6_LOCAL_OIF, &(idx as u32).to_ne_bytes());
            push_nla(&mut msg, RTA_OIF, &(idx as u32).to_ne_bytes());
        }
    }
    push_nla(&mut msg, NLA_F_NESTED | RTA_ENCAP, &encap);

    let len = msg.len() as u32;
    msg[0..4].copy_from_slice(&len.to_ne_bytes());
    let rc = unsafe { libc::send(fd, msg.as_ptr() as *const libc::c_void, msg.len(), 0) };
    unsafe {
        libc::close(fd);
    }
    rc > 0
}

/// Run the Segment Routing (SR-MPLS & SRv6) controller, reconciling SRGB Prefix-SIDs and SRv6 routes.
pub async fn run_segment_routing_daemon(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let sr = &config.routing.segment_routing;
    if !sr.enable && !sr.srv6.enable {
        return;
    }

    let mut prefix_sids = Vec::new();
    for (pfx, &idx) in &sr.prefix_sid {
        if let Some(lbl) = srgb_label(sr.srgb_start, sr.srgb_range, idx) {
            prefix_sids.push(SrPrefixSidStatus {
                prefix: pfx.clone(),
                sid_index: idx,
                mpls_label: lbl,
            });
        }
    }

    let mut local_sids = Vec::new();
    let mut policies = Vec::new();
    if sr.srv6.enable {
        let _ = &sr.srv6.locator;
        for (sid_s, scfg) in &sr.srv6.local_sid {
            let nh = scfg.next_hop.as_deref().and_then(|s| s.parse::<IpAddr>().ok());
            #[cfg(target_os = "linux")]
            if let Ok(sid_ip) = sid_s.parse::<Ipv6Addr>() {
                program_srv6_local_sid(
                    sid_ip,
                    &scfg.action,
                    nh,
                    scfg.table,
                    scfg.interface.as_deref(),
                    true,
                );
            }
            local_sids.push(Srv6LocalSidStatus {
                sid: sid_s.clone(),
                action: scfg.action.clone(),
                target: nh
                    .map(|a| a.to_string())
                    .or_else(|| scfg.table.map(|t| format!("table {t}")))
                    .or_else(|| scfg.interface.clone())
                    .unwrap_or_else(|| "-".into()),
            });
        }
        for (pname, pcfg) in &sr.srv6.policy {
            #[cfg(target_os = "linux")]
            {
                let sids: Vec<Ipv6Addr> = pcfg
                    .sid_list
                    .iter()
                    .filter_map(|s| s.parse::<Ipv6Addr>().ok())
                    .collect();
                if let Some(pfx) = &pcfg.prefix {
                    program_srv6_policy_route(pfx, &pcfg.mode, &sids, true);
                }
            }
            policies.push(Srv6PolicyStatus {
                name: pname.clone(),
                prefix: pcfg.prefix.clone().unwrap_or_else(|| "-".into()),
                mode: pcfg.mode.clone(),
                sid_list: pcfg.sid_list.clone(),
            });
        }
    }

    status.set_segment_routing(prefix_sids, local_sids, policies);
    logger.log(
        SyslogLevel::Info,
        "segment-routing",
        format!(
            "Segment Routing active (SRGB={}..{}, prefix_sids={}, srv6={}, locator={})",
            sr.srgb_start,
            sr.srgb_start + sr.srgb_range,
            sr.prefix_sid.len(),
            sr.srv6.enable,
            sr.srv6.locator.as_deref().unwrap_or("-"),
        ),
    );

    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
    }
}

pub fn format_segment_routing_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.sr_prefix_sids.is_empty()
        && snap.srv6_local_sids.is_empty()
        && snap.srv6_policies.is_empty()
    {
        return "No Segment Routing (SR-MPLS / SRv6) entries active.\n".into();
    }
    let mut out = String::new();
    if !snap.sr_prefix_sids.is_empty() {
        let _ = writeln!(out, "SR-MPLS Prefix-SIDs ({}):", snap.sr_prefix_sids.len());
        for p in &snap.sr_prefix_sids {
            let _ = writeln!(
                out,
                "  {:<28} index={:<6} label={}",
                p.prefix, p.sid_index, p.mpls_label
            );
        }
    }
    if !snap.srv6_local_sids.is_empty() {
        let _ = writeln!(out, "SRv6 Local SIDs ({}):", snap.srv6_local_sids.len());
        for s in &snap.srv6_local_sids {
            let _ = writeln!(
                out,
                "  {:<36} action={:<10} target={}",
                s.sid, s.action, s.target
            );
        }
    }
    if !snap.srv6_policies.is_empty() {
        let _ = writeln!(out, "SRv6 Policies ({}):", snap.srv6_policies.len());
        for p in &snap.srv6_policies {
            let _ = writeln!(
                out,
                "  {:<16} prefix={:<24} mode={:<7} sids=[{}]",
                p.name,
                p.prefix,
                p.mode,
                p.sid_list.join(", ")
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segment_routing_srgb_and_rfc8754_srv6_srh_codec() {
        assert_eq!(srgb_label(16_000, 8_000, 0), Some(16_000));
        assert_eq!(srgb_label(16_000, 8_000, 42), Some(16_042));
        assert_eq!(srgb_label(16_000, 8_000, 8_000), None);

        let s1: Ipv6Addr = "fc00:1::1".parse().unwrap();
        let s2: Ipv6Addr = "fc00:2::1".parse().unwrap();
        let s3: Ipv6Addr = "fc00:3::d4".parse().unwrap();
        let srh = Srv6Srh {
            next_header: 4, // IPv4-in-IPv6
            segments_left: 2,
            flags: 0,
            tag: 0x0042,
            segments: vec![s1, s2, s3],
        };
        let wire = encode_srv6_srh(&srh);
        assert_eq!(wire.len(), 8 + 3 * 16);
        assert_eq!(wire[2], IPV6_ROUTING_TYPE_SRH);
        assert_eq!(wire[4], 2); // last_entry = n - 1
        // RFC 8754 §2: Segment List[0] on wire is the FINAL segment (s3).
        assert_eq!(&wire[8..24], &s3.octets());
        assert_eq!(decode_srv6_srh(&wire), Some(srh));
    }
}
