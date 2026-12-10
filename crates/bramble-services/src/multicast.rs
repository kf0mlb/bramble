//! Pure-Rust IGMPv2/v3 proxy (RFC 2236 / RFC 3376), MLDv2 proxy (RFC 3810 / RFC 4605),
//! and PIM-SM (RFC 7761) + BSR (RFC 5059) multicast routing.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::IgmpProxyRole;
use serde::Serialize;

use crate::syslog::LogRingBuffer;

pub const IPPROTO_IGMP: i32 = 2;
pub const IPPROTO_ICMPV6: i32 = 58;
pub const IPPROTO_PIM: i32 = 103;
pub const ALL_SYSTEMS_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 1);
pub const ALL_ROUTERS_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 2);
pub const ALL_PIM_ROUTERS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 13);
pub const IGMPV3_REPORT_MCAST: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 22);

pub const ICMPV6_MLD_QUERY: u8 = 130;
pub const ICMPV6_MLD_V1_REPORT: u8 = 131;
pub const ICMPV6_MLD_V1_DONE: u8 = 132;
pub const ICMPV6_MLD_V2_REPORT: u8 = 143;
pub const ALL_NODES_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
pub const ALL_ROUTERS_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 2);
pub const MLDV2_REPORT_MCAST_V6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0x16);

/// RFC 1071 16-bit one's complement Internet checksum.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u32::from(u16::from_be_bytes([data[i], data[i + 1]]));
        i += 2;
    }
    if i < data.len() {
        sum += u32::from(data[i]) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IgmpMessage {
    MembershipQuery {
        max_resp_code: u8,
        group: Ipv4Addr,
    },
    V2Report {
        group: Ipv4Addr,
    },
    V2Leave {
        group: Ipv4Addr,
    },
    V3Report {
        records: Vec<(u8, Ipv4Addr, Vec<Ipv4Addr>)>, // (record_type, group, sources)
    },
}

pub fn encode_igmp(msg: &IgmpMessage) -> Vec<u8> {
    let mut pkt = match msg {
        IgmpMessage::MembershipQuery {
            max_resp_code,
            group,
        } => {
            let mut v = vec![0x11, *max_resp_code, 0, 0];
            v.extend_from_slice(&group.octets());
            v
        }
        IgmpMessage::V2Report { group } => {
            let mut v = vec![0x16, 0, 0, 0];
            v.extend_from_slice(&group.octets());
            v
        }
        IgmpMessage::V2Leave { group } => {
            let mut v = vec![0x17, 0, 0, 0];
            v.extend_from_slice(&group.octets());
            v
        }
        IgmpMessage::V3Report { records } => {
            let mut v = vec![0x22, 0, 0, 0, 0, 0];
            v.extend_from_slice(&(records.len() as u16).to_be_bytes());
            for (rtype, grp, srcs) in records {
                v.push(*rtype);
                v.push(0); // aux data len
                v.extend_from_slice(&(srcs.len() as u16).to_be_bytes());
                v.extend_from_slice(&grp.octets());
                for s in srcs {
                    v.extend_from_slice(&s.octets());
                }
            }
            v
        }
    };
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn decode_igmp(pkt: &[u8]) -> Option<IgmpMessage> {
    if pkt.len() < 8 {
        return None;
    }
    match pkt[0] {
        0x11 => Some(IgmpMessage::MembershipQuery {
            max_resp_code: pkt[1],
            group: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        }),
        0x16 => Some(IgmpMessage::V2Report {
            group: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        }),
        0x17 => Some(IgmpMessage::V2Leave {
            group: Ipv4Addr::new(pkt[4], pkt[5], pkt[6], pkt[7]),
        }),
        0x22 => {
            let num = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
            let mut off = 8;
            let mut records = Vec::with_capacity(num);
            for _ in 0..num {
                if off + 8 > pkt.len() {
                    break;
                }
                let rtype = pkt[off];
                let aux_words = usize::from(pkt[off + 1]);
                let nsrc = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
                let grp = Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]);
                off += 8;
                if off + nsrc * 4 + aux_words * 4 > pkt.len() {
                    break;
                }
                let mut srcs = Vec::with_capacity(nsrc);
                for _ in 0..nsrc {
                    srcs.push(Ipv4Addr::new(pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]));
                    off += 4;
                }
                off += aux_words * 4;
                records.push((rtype, grp, srcs));
            }
            Some(IgmpMessage::V3Report { records })
        }
        _ => None,
    }
}

/// RFC 4443 / RFC 2460 ICMPv6 checksum over IPv6 pseudo-header + payload.
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut buf = Vec::with_capacity(40 + payload.len());
    buf.extend_from_slice(&src.octets());
    buf.extend_from_slice(&dst.octets());
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(&[0, 0, 0, IPPROTO_ICMPV6 as u8]);
    buf.extend_from_slice(payload);
    internet_checksum(&buf)
}

/// MLDv1 / MLDv2 (RFC 2710 / RFC 3810) ICMPv6 messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MldMessage {
    Query {
        max_resp_code: u16,
        group: Ipv6Addr,
        s_qrv: u8,
        qqic: u8,
        sources: Vec<Ipv6Addr>,
    },
    V1Report {
        group: Ipv6Addr,
    },
    V1Done {
        group: Ipv6Addr,
    },
    V2Report {
        records: Vec<(u8, Ipv6Addr, Vec<Ipv6Addr>)>,
    },
}

pub fn encode_mld(msg: &MldMessage, src: Ipv6Addr, dst: Ipv6Addr) -> Vec<u8> {
    let mut pkt = match msg {
        MldMessage::Query {
            max_resp_code,
            group,
            s_qrv,
            qqic,
            sources,
        } => {
            let mut v = Vec::with_capacity(28 + sources.len() * 16);
            v.extend_from_slice(&[ICMPV6_MLD_QUERY, 0, 0, 0]);
            v.extend_from_slice(&max_resp_code.to_be_bytes());
            v.extend_from_slice(&0u16.to_be_bytes());
            v.extend_from_slice(&group.octets());
            v.push(*s_qrv);
            v.push(*qqic);
            v.extend_from_slice(&(sources.len() as u16).to_be_bytes());
            for s in sources {
                v.extend_from_slice(&s.octets());
            }
            v
        }
        MldMessage::V1Report { group } => {
            let mut v = Vec::with_capacity(24);
            v.extend_from_slice(&[ICMPV6_MLD_V1_REPORT, 0, 0, 0, 0, 0, 0, 0]);
            v.extend_from_slice(&group.octets());
            v
        }
        MldMessage::V1Done { group } => {
            let mut v = Vec::with_capacity(24);
            v.extend_from_slice(&[ICMPV6_MLD_V1_DONE, 0, 0, 0, 0, 0, 0, 0]);
            v.extend_from_slice(&group.octets());
            v
        }
        MldMessage::V2Report { records } => {
            let mut v = vec![ICMPV6_MLD_V2_REPORT, 0, 0, 0, 0, 0];
            v.extend_from_slice(&(records.len() as u16).to_be_bytes());
            for (rtype, grp, srcs) in records {
                v.push(*rtype);
                v.push(0); // aux data len
                v.extend_from_slice(&(srcs.len() as u16).to_be_bytes());
                v.extend_from_slice(&grp.octets());
                for s in srcs {
                    v.extend_from_slice(&s.octets());
                }
            }
            v
        }
    };
    let csum = icmpv6_checksum(src, dst, &pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn decode_mld(pkt: &[u8]) -> Option<MldMessage> {
    if pkt.len() < 8 {
        return None;
    }
    let read_v6 = |slice: &[u8]| -> Ipv6Addr {
        let mut o = [0u8; 16];
        o.copy_from_slice(slice);
        Ipv6Addr::from(o)
    };
    match pkt[0] {
        ICMPV6_MLD_QUERY if pkt.len() >= 24 => {
            let max_resp_code = u16::from_be_bytes([pkt[4], pkt[5]]);
            let group = read_v6(&pkt[8..24]);
            if pkt.len() >= 28 {
                let s_qrv = pkt[24];
                let qqic = pkt[25];
                let nsrc = usize::from(u16::from_be_bytes([pkt[26], pkt[27]]));
                let mut sources = Vec::with_capacity(nsrc);
                let mut off = 28;
                for _ in 0..nsrc {
                    if off + 16 > pkt.len() {
                        break;
                    }
                    sources.push(read_v6(&pkt[off..off + 16]));
                    off += 16;
                }
                Some(MldMessage::Query {
                    max_resp_code,
                    group,
                    s_qrv,
                    qqic,
                    sources,
                })
            } else {
                Some(MldMessage::Query {
                    max_resp_code,
                    group,
                    s_qrv: 2,
                    qqic: 125,
                    sources: Vec::new(),
                })
            }
        }
        ICMPV6_MLD_V1_REPORT if pkt.len() >= 24 => Some(MldMessage::V1Report {
            group: read_v6(&pkt[8..24]),
        }),
        ICMPV6_MLD_V1_DONE if pkt.len() >= 24 => Some(MldMessage::V1Done {
            group: read_v6(&pkt[8..24]),
        }),
        ICMPV6_MLD_V2_REPORT => {
            let num = usize::from(u16::from_be_bytes([pkt[6], pkt[7]]));
            let mut off = 8;
            let mut records = Vec::with_capacity(num);
            for _ in 0..num {
                if off + 20 > pkt.len() {
                    break;
                }
                let rtype = pkt[off];
                let aux_words = usize::from(pkt[off + 1]);
                let nsrc = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
                let grp = read_v6(&pkt[off + 4..off + 20]);
                off += 20;
                if off + nsrc * 16 + aux_words * 4 > pkt.len() {
                    break;
                }
                let mut srcs = Vec::with_capacity(nsrc);
                for _ in 0..nsrc {
                    srcs.push(read_v6(&pkt[off..off + 16]));
                    off += 16;
                }
                off += aux_words * 4;
                records.push((rtype, grp, srcs));
            }
            Some(MldMessage::V2Report { records })
        }
        _ => None,
    }
}

/// RFC 4605: proxy only routable IPv6 multicast scopes (exclude interface-local `ff01::` and link-local `ff02::`).
pub fn mld_is_routable_group(group: Ipv6Addr) -> bool {
    group.is_multicast() && (group.segments()[0] & 0x000f) > 2
}

/// Candidate-RP entry carried inside a PIM-SM Bootstrap Message (RFC 5059 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PimBsrRpEntry {
    pub rp_address: Ipv4Addr,
    pub holdtime: u16,
    pub priority: u8,
}

/// Group-to-RP block carried inside a PIM-SM Bootstrap Message (RFC 5059 §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PimBsrGroupEntry {
    pub group_prefix: Ipv4Addr,
    pub mask_len: u8,
    pub rps: Vec<PimBsrRpEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PimMessage {
    Hello {
        holdtime: u16,
        dr_priority: u32,
        gen_id: u32,
    },
    JoinPrune {
        upstream_neighbor: Ipv4Addr,
        holdtime: u16,
        group: Ipv4Addr,
        joins: Vec<Ipv4Addr>,
        prunes: Vec<Ipv4Addr>,
    },
    /// PIM Type 4 Bootstrap Message (RFC 5059 §4.1).
    Bootstrap {
        fragment_tag: u16,
        hash_mask_len: u8,
        bsr_priority: u8,
        bsr_address: Ipv4Addr,
        groups: Vec<PimBsrGroupEntry>,
    },
    /// PIM Type 8 Candidate-RP Advertisement (RFC 5059 §4.2).
    CandidateRpAdv {
        priority: u8,
        holdtime: u16,
        rp_address: Ipv4Addr,
        groups: Vec<(Ipv4Addr, u8)>,
    },
}

fn encode_pim_encoded_unicast(ip: Ipv4Addr, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.extend_from_slice(&ip.octets());
}

fn encode_pim_encoded_group_prefix(ip: Ipv4Addr, mask_len: u8, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.push(0); // Flags
    out.push(mask_len.min(32));
    out.extend_from_slice(&ip.octets());
}

fn encode_pim_encoded_group(ip: Ipv4Addr, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.push(0); // Flags
    out.push(32); // Masklen
    out.extend_from_slice(&ip.octets());
}

fn encode_pim_encoded_source(ip: Ipv4Addr, out: &mut Vec<u8>) {
    out.push(1); // Addr Family = IPv4
    out.push(0); // Encoding = Native
    out.push(0x04); // S bit
    out.push(32); // Masklen
    out.extend_from_slice(&ip.octets());
}

pub fn encode_pim(msg: &PimMessage) -> Vec<u8> {
    let mut pkt = Vec::new();
    match msg {
        PimMessage::Hello {
            holdtime,
            dr_priority,
            gen_id,
        } => {
            pkt.extend_from_slice(&[0x20, 0, 0, 0]); // Ver=2, Type=0 (Hello), Res, Csum
            // Option 1: Holdtime (len 2)
            pkt.extend_from_slice(&1u16.to_be_bytes());
            pkt.extend_from_slice(&2u16.to_be_bytes());
            pkt.extend_from_slice(&holdtime.to_be_bytes());
            // Option 19: DR Priority (len 4)
            pkt.extend_from_slice(&19u16.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&dr_priority.to_be_bytes());
            // Option 20: Generation ID (len 4)
            pkt.extend_from_slice(&20u16.to_be_bytes());
            pkt.extend_from_slice(&4u16.to_be_bytes());
            pkt.extend_from_slice(&gen_id.to_be_bytes());
        }
        PimMessage::JoinPrune {
            upstream_neighbor,
            holdtime,
            group,
            joins,
            prunes,
        } => {
            pkt.extend_from_slice(&[0x23, 0, 0, 0]); // Ver=2, Type=3 (Join/Prune), Res, Csum
            encode_pim_encoded_unicast(*upstream_neighbor, &mut pkt);
            pkt.push(0); // Reserved
            pkt.push(1); // Num groups = 1
            pkt.extend_from_slice(&holdtime.to_be_bytes());
            encode_pim_encoded_group(*group, &mut pkt);
            pkt.extend_from_slice(&(joins.len() as u16).to_be_bytes());
            pkt.extend_from_slice(&(prunes.len() as u16).to_be_bytes());
            for j in joins {
                encode_pim_encoded_source(*j, &mut pkt);
            }
            for p in prunes {
                encode_pim_encoded_source(*p, &mut pkt);
            }
        }
        PimMessage::Bootstrap {
            fragment_tag,
            hash_mask_len,
            bsr_priority,
            bsr_address,
            groups,
        } => {
            pkt.extend_from_slice(&[0x24, 0, 0, 0]); // Ver=2, Type=4 (Bootstrap)
            pkt.extend_from_slice(&fragment_tag.to_be_bytes());
            pkt.push(*hash_mask_len);
            pkt.push(*bsr_priority);
            encode_pim_encoded_unicast(*bsr_address, &mut pkt);
            for grp in groups {
                encode_pim_encoded_group_prefix(grp.group_prefix, grp.mask_len, &mut pkt);
                let cnt = grp.rps.len().min(255) as u8;
                pkt.push(cnt); // RP Count
                pkt.push(cnt); // Frag RP Count
                pkt.extend_from_slice(&0u16.to_be_bytes());
                for rp in grp.rps.iter().take(usize::from(cnt)) {
                    encode_pim_encoded_unicast(rp.rp_address, &mut pkt);
                    pkt.extend_from_slice(&rp.holdtime.to_be_bytes());
                    pkt.push(rp.priority);
                    pkt.push(0);
                }
            }
        }
        PimMessage::CandidateRpAdv {
            priority,
            holdtime,
            rp_address,
            groups,
        } => {
            pkt.extend_from_slice(&[0x28, 0, 0, 0]); // Ver=2, Type=8 (Candidate-RP-Adv)
            let cnt = groups.len().min(255) as u8;
            pkt.push(cnt);
            pkt.push(*priority);
            pkt.extend_from_slice(&holdtime.to_be_bytes());
            encode_pim_encoded_unicast(*rp_address, &mut pkt);
            for (gip, mlen) in groups.iter().take(usize::from(cnt)) {
                encode_pim_encoded_group_prefix(*gip, *mlen, &mut pkt);
            }
        }
    }
    let csum = internet_checksum(&pkt);
    pkt[2..4].copy_from_slice(&csum.to_be_bytes());
    pkt
}

pub fn decode_pim(pkt: &[u8]) -> Option<PimMessage> {
    if pkt.len() < 4 || (pkt[0] >> 4) != 2 {
        return None;
    }
    let mtype = pkt[0] & 0x0f;
    match mtype {
        0 => {
            let mut off = 4;
            let mut holdtime = 105u16;
            let mut dr_priority = 1u32;
            let mut gen_id = 0u32;
            while off + 4 <= pkt.len() {
                let opt_t = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
                let opt_l = usize::from(u16::from_be_bytes([pkt[off + 2], pkt[off + 3]]));
                off += 4;
                if off + opt_l > pkt.len() {
                    break;
                }
                match opt_t {
                    1 if opt_l == 2 => {
                        holdtime = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
                    }
                    19 if opt_l == 4 => {
                        dr_priority = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    }
                    20 if opt_l == 4 => {
                        gen_id = u32::from_be_bytes([pkt[off], pkt[off + 1], pkt[off + 2], pkt[off + 3]]);
                    }
                    _ => {}
                }
                off += opt_l;
            }
            Some(PimMessage::Hello {
                holdtime,
                dr_priority,
                gen_id,
            })
        }
        3 if pkt.len() >= 26 => {
            let upstream_neighbor = Ipv4Addr::new(pkt[6], pkt[7], pkt[8], pkt[9]);
            let holdtime = u16::from_be_bytes([pkt[12], pkt[13]]);
            let group = Ipv4Addr::new(pkt[18], pkt[19], pkt[20], pkt[21]);
            let nj = usize::from(u16::from_be_bytes([pkt[22], pkt[23]]));
            let np = usize::from(u16::from_be_bytes([pkt[24], pkt[25]]));
            let mut off = 26;
            let mut joins = Vec::with_capacity(nj);
            for _ in 0..nj {
                if off + 8 > pkt.len() {
                    break;
                }
                joins.push(Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]));
                off += 8;
            }
            let mut prunes = Vec::with_capacity(np);
            for _ in 0..np {
                if off + 8 > pkt.len() {
                    break;
                }
                prunes.push(Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]));
                off += 8;
            }
            Some(PimMessage::JoinPrune {
                upstream_neighbor,
                holdtime,
                group,
                joins,
                prunes,
            })
        }
        4 if pkt.len() >= 14 => {
            let fragment_tag = u16::from_be_bytes([pkt[4], pkt[5]]);
            let hash_mask_len = pkt[6];
            let bsr_priority = pkt[7];
            let bsr_address = Ipv4Addr::new(pkt[10], pkt[11], pkt[12], pkt[13]);
            let mut off = 14;
            let mut groups = Vec::new();
            while off + 12 <= pkt.len() {
                let mask_len = pkt[off + 3];
                let group_prefix =
                    Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]);
                let frag_rp_cnt = usize::from(pkt[off + 9]);
                off += 12;
                let mut rps = Vec::with_capacity(frag_rp_cnt);
                for _ in 0..frag_rp_cnt {
                    if off + 10 > pkt.len() {
                        break;
                    }
                    let rp_address =
                        Ipv4Addr::new(pkt[off + 2], pkt[off + 3], pkt[off + 4], pkt[off + 5]);
                    let holdtime = u16::from_be_bytes([pkt[off + 6], pkt[off + 7]]);
                    let priority = pkt[off + 8];
                    off += 10;
                    rps.push(PimBsrRpEntry {
                        rp_address,
                        holdtime,
                        priority,
                    });
                }
                groups.push(PimBsrGroupEntry {
                    group_prefix,
                    mask_len,
                    rps,
                });
            }
            Some(PimMessage::Bootstrap {
                fragment_tag,
                hash_mask_len,
                bsr_priority,
                bsr_address,
                groups,
            })
        }
        8 if pkt.len() >= 14 => {
            let prefix_cnt = usize::from(pkt[4]);
            let priority = pkt[5];
            let holdtime = u16::from_be_bytes([pkt[6], pkt[7]]);
            let rp_address = Ipv4Addr::new(pkt[10], pkt[11], pkt[12], pkt[13]);
            let mut off = 14;
            let mut groups = Vec::with_capacity(prefix_cnt);
            for _ in 0..prefix_cnt {
                if off + 8 > pkt.len() {
                    break;
                }
                let mask_len = pkt[off + 3];
                let gip = Ipv4Addr::new(pkt[off + 4], pkt[off + 5], pkt[off + 6], pkt[off + 7]);
                off += 8;
                groups.push((gip, mask_len));
            }
            Some(PimMessage::CandidateRpAdv {
                priority,
                holdtime,
                rp_address,
                groups,
            })
        }
        _ => None,
    }
}

/// RFC 5059 §4.7.2 group-to-RP hash function:
/// `Value(G, M, C(i)) = (1103515245 * ((1103515245 * (G & M) + 12345) ^ C(i)) + 12345) mod 2^31`.
pub fn pim_bsr_hash(group: Ipv4Addr, hash_mask_len: u8, rp: Ipv4Addr) -> u32 {
    let g = u32::from(group);
    let m = if hash_mask_len == 0 {
        0
    } else {
        !0u32 << (32 - u32::from(hash_mask_len.min(32)))
    };
    let c = u32::from(rp);
    let step1 = 1_103_515_245u32
        .wrapping_mul(g & m)
        .wrapping_add(12_345);
    let step2 = 1_103_515_245u32
        .wrapping_mul(step1 ^ c)
        .wrapping_add(12_345);
    step2 & 0x7fff_ffff
}

/// RFC 5059 PIM-SM Bootstrap Router election and dynamic RP-set engine.
#[derive(Debug, Default, Clone)]
pub struct PimBsrState {
    pub elected_bsr: Option<Ipv4Addr>,
    pub elected_priority: u8,
    pub hash_mask_len: u8,
    pub rp_set: BTreeMap<(Ipv4Addr, u8), Vec<PimBsrRpEntry>>,
}

impl PimBsrState {
    /// Apply an inbound Bootstrap Message per RFC 5059 §3.1.2 (higher priority wins; higher IP tie-breaks).
    pub fn on_bootstrap(
        &mut self,
        bsr_address: Ipv4Addr,
        bsr_priority: u8,
        hash_mask_len: u8,
        groups: &[PimBsrGroupEntry],
    ) -> bool {
        let preferred = match self.elected_bsr {
            None => true,
            Some(cur) if cur == bsr_address => true,
            Some(cur) => (bsr_priority, bsr_address) > (self.elected_priority, cur),
        };
        if !preferred {
            return false;
        }
        self.elected_bsr = Some(bsr_address);
        self.elected_priority = bsr_priority;
        self.hash_mask_len = hash_mask_len.min(32);
        self.rp_set.clear();
        for g in groups {
            let active: Vec<PimBsrRpEntry> = g
                .rps
                .iter()
                .filter(|r| r.holdtime > 0)
                .cloned()
                .collect();
            if !active.is_empty() {
                self.rp_set.insert((g.group_prefix, g.mask_len), active);
            }
        }
        true
    }

    /// Merge a Candidate-RP Advertisement (RFC 5059 §3.3) into the BSR's RP-set.
    pub fn on_candidate_rp_adv(
        &mut self,
        rp_address: Ipv4Addr,
        priority: u8,
        holdtime: u16,
        groups: &[(Ipv4Addr, u8)],
    ) {
        let targets: Vec<(Ipv4Addr, u8)> = if groups.is_empty() {
            vec![(Ipv4Addr::new(224, 0, 0, 0), 4)]
        } else {
            groups.to_vec()
        };
        for key in targets {
            let list = self.rp_set.entry(key).or_default();
            list.retain(|e| e.rp_address != rp_address);
            if holdtime > 0 {
                list.push(PimBsrRpEntry {
                    rp_address,
                    holdtime,
                    priority,
                });
            }
            if list.is_empty() {
                self.rp_set.remove(&key);
            }
        }
    }

    /// Select the Rendezvous Point for `group` per RFC 5059 §4.7.1:
    /// longest prefix match -> lowest RP priority -> highest hash -> highest IP.
    pub fn select_rp_for_group(&self, group: Ipv4Addr) -> Option<Ipv4Addr> {
        let g_u32 = u32::from(group);
        let mut best_mask: Option<u8> = None;
        let mut candidates: Vec<&PimBsrRpEntry> = Vec::new();
        for ((pfx, mlen), rps) in &self.rp_set {
            let mask = if *mlen == 0 {
                0
            } else {
                !0u32 << (32 - u32::from((*mlen).min(32)))
            };
            if (g_u32 & mask) != (u32::from(*pfx) & mask) {
                continue;
            }
            match best_mask {
                None => {
                    best_mask = Some(*mlen);
                    candidates.clear();
                    candidates.extend(rps.iter());
                }
                Some(bm) if *mlen > bm => {
                    best_mask = Some(*mlen);
                    candidates.clear();
                    candidates.extend(rps.iter());
                }
                Some(bm) if *mlen == bm => {
                    candidates.extend(rps.iter());
                }
                _ => {}
            }
        }
        let min_prio = candidates.iter().map(|r| r.priority).min()?;
        candidates
            .into_iter()
            .filter(|r| r.priority == min_prio)
            .max_by_key(|r| (pim_bsr_hash(group, self.hash_mask_len, r.rp_address), r.rp_address))
            .map(|r| r.rp_address)
    }

    pub fn build_bootstrap_groups(&self) -> Vec<PimBsrGroupEntry> {
        self.rp_set
            .iter()
            .map(|(&(group_prefix, mask_len), rps)| PimBsrGroupEntry {
                group_prefix,
                mask_len,
                rps: rps.clone(),
            })
            .collect()
    }
}

/// Tracks IGMP/MLDv2 group memberships per downstream interface and PIM-SM + BSR state.
#[derive(Debug, Default)]
pub struct MulticastTable {
    pub upstream_iface: Option<String>,
    pub downstream_ifaces: BTreeSet<String>,
    pub groups: BTreeMap<Ipv4Addr, BTreeSet<String>>, // group -> downstream interfaces
    pub mld_upstream_iface: Option<String>,
    pub mld_downstream_ifaces: BTreeSet<String>,
    pub mld_groups: BTreeMap<Ipv6Addr, BTreeSet<String>>,
    pub pim_ifaces: Vec<String>,
    pub pim_rps: BTreeMap<String, Vec<String>>,
    pub pim_neighbors: BTreeMap<Ipv4Addr, String>,
    pub pim_bsr: PimBsrState,
}

impl MulticastTable {
    pub fn apply_report(&mut self, iface: &str, group: Ipv4Addr) -> bool {
        if !group.is_multicast() || group.is_link_local() {
            return false;
        }
        self.groups.entry(group).or_default().insert(iface.to_owned())
    }

    pub fn apply_leave(&mut self, iface: &str, group: Ipv4Addr) -> bool {
        if let Some(set) = self.groups.get_mut(&group) {
            set.remove(iface);
            if set.is_empty() {
                self.groups.remove(&group);
                return true;
            }
        }
        false
    }

    pub fn apply_mld_report(&mut self, iface: &str, group: Ipv6Addr) -> bool {
        if !mld_is_routable_group(group) {
            return false;
        }
        self.mld_groups.entry(group).or_default().insert(iface.to_owned())
    }

    pub fn apply_mld_leave(&mut self, iface: &str, group: Ipv6Addr) -> bool {
        if let Some(set) = self.mld_groups.get_mut(&group) {
            set.remove(iface);
            if set.is_empty() {
                self.mld_groups.remove(&group);
                return true;
            }
        }
        false
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct MulticastSnapshot {
    pub igmp_proxy_enabled: bool,
    pub upstream_iface: Option<String>,
    pub downstream_ifaces: Vec<String>,
    pub active_groups: BTreeMap<String, Vec<String>>,
    pub mld_proxy_enabled: bool,
    pub mld_upstream_iface: Option<String>,
    pub mld_downstream_ifaces: Vec<String>,
    pub mld_active_groups: BTreeMap<String, Vec<String>>,
    pub pim_enabled: bool,
    pub pim_interfaces: Vec<String>,
    pub pim_rps: BTreeMap<String, Vec<String>>,
    pub pim_neighbors: BTreeMap<String, String>,
    pub pim_bsr_enabled: bool,
    pub pim_bsr_elected: Option<String>,
    pub pim_bsr_priority: u8,
    pub pim_bsr_rp_set: BTreeMap<String, Vec<PimBsrRpEntry>>,
}

#[derive(Clone, Default)]
pub struct MulticastStatus {
    table: Arc<RwLock<MulticastTable>>,
    igmp_enabled: Arc<RwLock<bool>>,
    mld_enabled: Arc<RwLock<bool>>,
    pim_enabled: Arc<RwLock<bool>>,
    pim_bsr_enabled: Arc<RwLock<bool>>,
}

impl MulticastStatus {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn configure(&self, cfg: &Config) {
        let igmp = &cfg.routing.igmp_proxy;
        let mld = &cfg.routing.mld_proxy;
        let pim = &cfg.routing.pim;
        let bsr = &pim.bsr;
        *self.igmp_enabled.write().expect("igmp en lock") = igmp.enable;
        *self.mld_enabled.write().expect("mld en lock") = mld.enable;
        *self.pim_enabled.write().expect("pim en lock") = pim.enable;
        *self.pim_bsr_enabled.write().expect("pim bsr en lock") = bsr.enable;

        let mut t = self.table.write().expect("mcast table lock");
        t.upstream_iface = None;
        t.downstream_ifaces.clear();
        for (ifn, icfg) in &igmp.interface {
            let _ = (&icfg.alt_subnet, icfg.threshold);
            match icfg.role {
                IgmpProxyRole::Upstream => t.upstream_iface = Some(ifn.clone()),
                IgmpProxyRole::Downstream => {
                    t.downstream_ifaces.insert(ifn.clone());
                }
                IgmpProxyRole::Disabled => {}
            }
        }
        t.mld_upstream_iface = None;
        t.mld_downstream_ifaces.clear();
        for (ifn, icfg) in &mld.interface {
            let _ = (&icfg.alt_subnet, icfg.threshold);
            match icfg.role {
                IgmpProxyRole::Upstream => t.mld_upstream_iface = Some(ifn.clone()),
                IgmpProxyRole::Downstream => {
                    t.mld_downstream_ifaces.insert(ifn.clone());
                }
                IgmpProxyRole::Disabled => {}
            }
        }
        t.pim_ifaces = pim.interface.clone();
        t.pim_rps = pim
            .rp
            .iter()
            .map(|(rp, rc)| (rp.clone(), rc.group.clone()))
            .collect();
        let _ = pim.spt_threshold;

        // Seed local C-BSR / C-RP entries into BSR state so local election & RP-set are live immediately.
        if bsr.enable {
            if bsr.candidate_bsr
                && let Some(addr_s) = &bsr.bsr_address
                && let Ok(addr) = addr_s.parse::<Ipv4Addr>()
            {
                let cur_groups = t.pim_bsr.build_bootstrap_groups();
                t.pim_bsr
                    .on_bootstrap(addr, bsr.bsr_priority, bsr.hash_mask_len, &cur_groups);
            }
            if bsr.candidate_rp
                && let Some(rp_s) = &bsr.rp_address
                && let Ok(rp_ip) = rp_s.parse::<Ipv4Addr>()
            {
                let grps: Vec<(Ipv4Addr, u8)> = bsr
                    .rp_group
                    .iter()
                    .filter_map(|s| {
                        let (ip_s, pfx_s) = s.split_once('/')?;
                        Some((ip_s.parse().ok()?, pfx_s.parse().ok()?))
                    })
                    .collect();
                t.pim_bsr
                    .on_candidate_rp_adv(rp_ip, bsr.rp_priority, bsr.rp_holdtime, &grps);
            }
        }
    }

    pub fn snapshot(&self) -> MulticastSnapshot {
        let t = self.table.read().expect("mcast table lock");
        MulticastSnapshot {
            igmp_proxy_enabled: *self.igmp_enabled.read().expect("igmp en lock"),
            upstream_iface: t.upstream_iface.clone(),
            downstream_ifaces: t.downstream_ifaces.iter().cloned().collect(),
            active_groups: t
                .groups
                .iter()
                .map(|(g, ifs)| (g.to_string(), ifs.iter().cloned().collect()))
                .collect(),
            mld_proxy_enabled: *self.mld_enabled.read().expect("mld en lock"),
            mld_upstream_iface: t.mld_upstream_iface.clone(),
            mld_downstream_ifaces: t.mld_downstream_ifaces.iter().cloned().collect(),
            mld_active_groups: t
                .mld_groups
                .iter()
                .map(|(g, ifs)| (g.to_string(), ifs.iter().cloned().collect()))
                .collect(),
            pim_enabled: *self.pim_enabled.read().expect("pim en lock"),
            pim_interfaces: t.pim_ifaces.clone(),
            pim_rps: t.pim_rps.clone(),
            pim_neighbors: t
                .pim_neighbors
                .iter()
                .map(|(ip, ifn)| (ip.to_string(), ifn.clone()))
                .collect(),
            pim_bsr_enabled: *self.pim_bsr_enabled.read().expect("pim bsr en lock"),
            pim_bsr_elected: t.pim_bsr.elected_bsr.map(|ip| ip.to_string()),
            pim_bsr_priority: t.pim_bsr.elected_priority,
            pim_bsr_rp_set: t
                .pim_bsr
                .rp_set
                .iter()
                .map(|((pfx, mlen), rps)| (format!("{pfx}/{mlen}"), rps.clone()))
                .collect(),
        }
    }

    pub fn format_status(&self) -> String {
        let s = self.snapshot();
        let mut out = format!(
            "IGMP Proxy: {}  Upstream: {}  Downstream: {}\nActive IPv4 Groups: {}\nMLDv2 Proxy: {}  Upstream: {}  Downstream: {}\nActive IPv6 Groups: {}\nPIM-SM: {}  Interfaces: {}  Static RPs: {}  Neighbors: {}\nPIM-SM BSR: {}  Elected BSR: {} (prio {})  Dynamic RP Prefixes: {}\n",
            if s.igmp_proxy_enabled { "enabled" } else { "disabled" },
            s.upstream_iface.as_deref().unwrap_or("-"),
            if s.downstream_ifaces.is_empty() { "-".into() } else { s.downstream_ifaces.join(", ") },
            s.active_groups.len(),
            if s.mld_proxy_enabled { "enabled" } else { "disabled" },
            s.mld_upstream_iface.as_deref().unwrap_or("-"),
            if s.mld_downstream_ifaces.is_empty() { "-".into() } else { s.mld_downstream_ifaces.join(", ") },
            s.mld_active_groups.len(),
            if s.pim_enabled { "enabled" } else { "disabled" },
            if s.pim_interfaces.is_empty() { "-".into() } else { s.pim_interfaces.join(", ") },
            s.pim_rps.len(),
            s.pim_neighbors.len(),
            if s.pim_bsr_enabled { "enabled" } else { "disabled" },
            s.pim_bsr_elected.as_deref().unwrap_or("-"),
            s.pim_bsr_priority,
            s.pim_bsr_rp_set.len(),
        );
        if !s.mld_active_groups.is_empty() {
            let grps: Vec<String> = s.mld_active_groups.keys().cloned().collect();
            out.push_str("  IPv6 Groups: ");
            out.push_str(&grps.join(", "));
            out.push('\n');
        }
        if !s.pim_neighbors.is_empty() {
            let nbrs: Vec<String> = s
                .pim_neighbors
                .iter()
                .map(|(ip, ifn)| format!("{ip} ({ifn})"))
                .collect();
            out.push_str("  PIM Neighbors: ");
            out.push_str(&nbrs.join(", "));
            out.push('\n');
        }
        out
    }
}

/// Run the IGMPv2/v3 proxy + MLDv2 proxy + PIM-SM / BSR multicast supervisor.
pub async fn run_multicast_daemon(config: Config, status: MulticastStatus, logger: LogRingBuffer) {
    status.configure(&config);
    let igmp = &config.routing.igmp_proxy;
    let mld = &config.routing.mld_proxy;
    let pim = &config.routing.pim;
    let bsr = &pim.bsr;
    if !igmp.enable && !mld.enable && !pim.enable && !bsr.enable {
        return;
    }
    logger.info(
        "multicast",
        format!(
            "multicast supervisor started (igmp_proxy={}, mld_proxy={}, pim_sm={}, pim_bsr={}, spt_threshold={:?})",
            igmp.enable, mld.enable, pim.enable, bsr.enable, pim.spt_threshold
        ),
    );

    #[cfg(not(target_os = "linux"))]
    {
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        use socket2::{Domain, Protocol, Socket, Type};
        use std::os::unix::io::AsRawFd;

        const MRT_INIT: libc::c_int = 200;
        const MRT_ADD_VIF: libc::c_int = 202;
        const MRT_ADD_MFC: libc::c_int = 204;
        const MRT_DEL_MFC: libc::c_int = 205;
        const VIFF_USE_IFINDEX: u8 = 0x8;
        const MAXVIFS: usize = 32;

        #[repr(C)]
        struct VifCtl {
            vifc_vifi: u16,
            vifc_flags: u8,
            vifc_threshold: u8,
            vifc_rate_limit: u32,
            vifc_lcl_ifindex: i32,
            vifc_rmt_addr: libc::in_addr,
        }

        #[repr(C)]
        struct MfcCtl {
            mfcc_origin: libc::in_addr,
            mfcc_mcastgrp: libc::in_addr,
            mfcc_parent: u16,
            mfcc_ttls: [u8; MAXVIFS],
            mfcc_pkt_cnt: u32,
            mfcc_byte_cnt: u32,
            mfcc_wrong_if: u32,
            mfcc_expire: i32,
        }

        let igmp_sock = if igmp.enable {
            Socket::new(
                Domain::IPV4,
                Type::from(libc::SOCK_RAW),
                Some(Protocol::from(IPPROTO_IGMP)),
            )
            .ok()
        } else {
            None
        };
        let pim_sock = if pim.enable || bsr.enable {
            Socket::new(
                Domain::IPV4,
                Type::from(libc::SOCK_RAW),
                Some(Protocol::from(IPPROTO_PIM)),
            )
            .ok()
        } else {
            None
        };
        let mld_sock = if mld.enable {
            Socket::new(
                Domain::IPV6,
                Type::from(libc::SOCK_RAW),
                Some(Protocol::from(IPPROTO_ICMPV6)),
            )
            .ok()
        } else {
            None
        };

        // Initialize Linux IPv6 kernel multicast routing (MRT6_INIT) and register MIFs.
        const MRT6_INIT: libc::c_int = 200;
        const MRT6_ADD_MIF: libc::c_int = 202;
        const MRT6_ADD_MFC: libc::c_int = 204;
        const MRT6_DEL_MFC: libc::c_int = 205;
        const MAXMIFS: usize = 32;

        #[repr(C)]
        struct Mif6Ctl {
            mif6c_mifi: u16,
            mif6c_flags: u8,
            vifc_threshold: u8,
            mif6c_pifi: u16,
            vifc_rate_limit: u32,
        }

        #[repr(C)]
        struct Mf6cCtl {
            mf6cc_origin: libc::sockaddr_in6,
            mf6cc_mcastgrp: libc::sockaddr_in6,
            mf6cc_parent: u16,
            mf6cc_ifset: [u32; 8],
        }

        let mut mif_map: BTreeMap<String, u16> = BTreeMap::new();
        let mut mld_upstream_mifi: u16 = 0;
        let mut mld_iface_indices: Vec<u32> = Vec::new();
        for (ifn, icfg) in &mld.interface {
            if icfg.role == IgmpProxyRole::Disabled {
                continue;
            }
            if let Ok(c_if) = std::ffi::CString::new(ifn.as_str()) {
                let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                if ifidx != 0 {
                    mld_iface_indices.push(ifidx);
                }
            }
        }
        let mroute6_fd = mld_sock.as_ref().map(|s| s.as_raw_fd());
        if let Some(fd6) = mroute6_fd {
            let one: libc::c_int = 1;
            let rc6 = unsafe {
                libc::setsockopt(
                    fd6,
                    libc::IPPROTO_IPV6,
                    MRT6_INIT,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc6 == 0 {
                let mut next_mif: u16 = 0;
                for (ifn, icfg) in &mld.interface {
                    if icfg.role == IgmpProxyRole::Disabled || next_mif as usize >= MAXMIFS {
                        continue;
                    }
                    if let Ok(c_if) = std::ffi::CString::new(ifn.as_str()) {
                        let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                        if ifidx != 0 {
                            let ctl = Mif6Ctl {
                                mif6c_mifi: next_mif,
                                mif6c_flags: 0,
                                vifc_threshold: icfg.threshold.unwrap_or(1).max(1),
                                mif6c_pifi: ifidx as u16,
                                vifc_rate_limit: 0,
                            };
                            let add_rc = unsafe {
                                libc::setsockopt(
                                    fd6,
                                    libc::IPPROTO_IPV6,
                                    MRT6_ADD_MIF,
                                    &ctl as *const Mif6Ctl as *const libc::c_void,
                                    std::mem::size_of::<Mif6Ctl>() as libc::socklen_t,
                                )
                            };
                            if add_rc == 0 {
                                if icfg.role == IgmpProxyRole::Upstream {
                                    mld_upstream_mifi = next_mif;
                                }
                                mif_map.insert(ifn.clone(), next_mif);
                                next_mif += 1;
                            }
                        }
                    }
                }
            }
        }

        let program_mfc6 = |fd6: std::os::unix::io::RawFd, grp: Ipv6Addr, add: bool, mifs: &BTreeMap<String, u16>| {
            let mut origin: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            origin.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            let mut mcastgrp: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
            mcastgrp.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            mcastgrp.sin6_addr = libc::in6_addr {
                s6_addr: grp.octets(),
            };
            let mut ifset = [0u32; 8];
            if add {
                for &mifi in mifs.values() {
                    if mifi != mld_upstream_mifi && (mifi as usize) < MAXMIFS {
                        let idx = (mifi as usize) / 32;
                        let bit = (mifi as usize) % 32;
                        ifset[idx] |= 1u32 << bit;
                    }
                }
            }
            let ctl = Mf6cCtl {
                mf6cc_origin: origin,
                mf6cc_mcastgrp: mcastgrp,
                mf6cc_parent: mld_upstream_mifi,
                mf6cc_ifset: ifset,
            };
            let opt = if add { MRT6_ADD_MFC } else { MRT6_DEL_MFC };
            unsafe {
                libc::setsockopt(
                    fd6,
                    libc::IPPROTO_IPV6,
                    opt,
                    &ctl as *const Mf6cCtl as *const libc::c_void,
                    std::mem::size_of::<Mf6cCtl>() as libc::socklen_t,
                );
            }
        };

        // Initialize Linux kernel multicast routing (MRT_INIT) and register VIFs.
        let mut vif_map: BTreeMap<String, u16> = BTreeMap::new();
        let mut upstream_vifi: u16 = 0;
        let mroute_fd = igmp_sock
            .as_ref()
            .or(pim_sock.as_ref())
            .map(|s| s.as_raw_fd());
        if let Some(fd) = mroute_fd {
            let one: libc::c_int = 1;
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    MRT_INIT,
                    &one as *const libc::c_int as *const libc::c_void,
                    std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                )
            };
            if rc == 0 {
                let mut next_vif: u16 = 0;
                for (ifn, icfg) in &igmp.interface {
                    if icfg.role == IgmpProxyRole::Disabled || next_vif as usize >= MAXVIFS {
                        continue;
                    }
                    if let Ok(c_if) = std::ffi::CString::new(ifn.as_str()) {
                        let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                        if ifidx != 0 {
                            let ctl = VifCtl {
                                vifc_vifi: next_vif,
                                vifc_flags: VIFF_USE_IFINDEX,
                                vifc_threshold: icfg.threshold.unwrap_or(1).max(1),
                                vifc_rate_limit: 0,
                                vifc_lcl_ifindex: ifidx as i32,
                                vifc_rmt_addr: libc::in_addr { s_addr: 0 },
                            };
                            let add_rc = unsafe {
                                libc::setsockopt(
                                    fd,
                                    libc::IPPROTO_IP,
                                    MRT_ADD_VIF,
                                    &ctl as *const VifCtl as *const libc::c_void,
                                    std::mem::size_of::<VifCtl>() as libc::socklen_t,
                                )
                            };
                            if add_rc == 0 {
                                if icfg.role == IgmpProxyRole::Upstream {
                                    upstream_vifi = next_vif;
                                }
                                vif_map.insert(ifn.clone(), next_vif);
                                next_vif += 1;
                            }
                        }
                    }
                }
                for ifn in &pim.interface {
                    if vif_map.contains_key(ifn) || next_vif as usize >= MAXVIFS {
                        continue;
                    }
                    if let Ok(c_if) = std::ffi::CString::new(ifn.as_str()) {
                        let ifidx = unsafe { libc::if_nametoindex(c_if.as_ptr()) };
                        if ifidx != 0 {
                            let ctl = VifCtl {
                                vifc_vifi: next_vif,
                                vifc_flags: VIFF_USE_IFINDEX,
                                vifc_threshold: 1,
                                vifc_rate_limit: 0,
                                vifc_lcl_ifindex: ifidx as i32,
                                vifc_rmt_addr: libc::in_addr { s_addr: 0 },
                            };
                            let add_rc = unsafe {
                                libc::setsockopt(
                                    fd,
                                    libc::IPPROTO_IP,
                                    MRT_ADD_VIF,
                                    &ctl as *const VifCtl as *const libc::c_void,
                                    std::mem::size_of::<VifCtl>() as libc::socklen_t,
                                )
                            };
                            if add_rc == 0 {
                                vif_map.insert(ifn.clone(), next_vif);
                                next_vif += 1;
                            }
                        }
                    }
                }
            }
        }

        let program_mfc = |fd: std::os::unix::io::RawFd, grp: Ipv4Addr, add: bool, vifs: &BTreeMap<String, u16>| {
            let mut ttls = [0u8; MAXVIFS];
            if add {
                for &vifi in vifs.values() {
                    if vifi != upstream_vifi && (vifi as usize) < MAXVIFS {
                        ttls[vifi as usize] = 1;
                    }
                }
            }
            let mfc = MfcCtl {
                mfcc_origin: libc::in_addr { s_addr: 0 },
                mfcc_mcastgrp: libc::in_addr {
                    s_addr: u32::from_ne_bytes(grp.octets()),
                },
                mfcc_parent: upstream_vifi,
                mfcc_ttls: ttls,
                mfcc_pkt_cnt: 0,
                mfcc_byte_cnt: 0,
                mfcc_wrong_if: 0,
                mfcc_expire: 0,
            };
            let opt = if add { MRT_ADD_MFC } else { MRT_DEL_MFC };
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    opt,
                    &mfc as *const MfcCtl as *const libc::c_void,
                    std::mem::size_of::<MfcCtl>() as libc::socklen_t,
                );
            }
        };

        let resolve_iface_v4 = |ifn: &str| -> Option<Ipv4Addr> {
            let addrs: Option<&[String]> = config
                .interfaces
                .ethernet
                .get(ifn)
                .map(|c| c.address.as_slice())
                .or_else(|| config.interfaces.bridge.get(ifn).map(|c| c.address.as_slice()))
                .or_else(|| config.interfaces.bonding.get(ifn).map(|c| c.address.as_slice()))
                .or_else(|| config.interfaces.tunnel.get(ifn).map(|c| c.address.as_slice()));
            addrs.and_then(|list| {
                list.iter()
                    .find_map(|a| a.split('/').next().and_then(|ip| ip.parse::<Ipv4Addr>().ok()))
            })
        };
        let igmp_iface_ips: Vec<Ipv4Addr> = igmp
            .interface
            .iter()
            .filter(|(_, c)| c.role != IgmpProxyRole::Disabled)
            .filter_map(|(ifn, _)| resolve_iface_v4(ifn))
            .collect();
        let pim_iface_ips: Vec<Ipv4Addr> = pim
            .interface
            .iter()
            .filter_map(|ifn| resolve_iface_v4(ifn))
            .collect();

        if let Some(s) = &igmp_sock {
            let _ = s.set_nonblocking(true);
            let _ = s.set_multicast_loop_v4(false);
            if igmp_iface_ips.is_empty() {
                let _ = s.join_multicast_v4(&ALL_ROUTERS_MCAST, &Ipv4Addr::UNSPECIFIED);
                let _ = s.join_multicast_v4(&IGMPV3_REPORT_MCAST, &Ipv4Addr::UNSPECIFIED);
            } else {
                for &ip in &igmp_iface_ips {
                    let _ = s.join_multicast_v4(&ALL_ROUTERS_MCAST, &ip);
                    let _ = s.join_multicast_v4(&IGMPV3_REPORT_MCAST, &ip);
                }
            }
        }
        if let Some(s) = &pim_sock {
            let _ = s.set_nonblocking(true);
            let _ = s.set_multicast_loop_v4(false);
            let _ = s.set_multicast_ttl_v4(1);
            if pim_iface_ips.is_empty() {
                let _ = s.join_multicast_v4(&ALL_PIM_ROUTERS, &Ipv4Addr::UNSPECIFIED);
            } else {
                for &ip in &pim_iface_ips {
                    let _ = s.join_multicast_v4(&ALL_PIM_ROUTERS, &ip);
                }
            }
        }
        if let Some(s) = &mld_sock {
            let _ = s.set_nonblocking(true);
            let _ = s.set_multicast_loop_v6(false);
            let _ = s.set_multicast_hops_v6(1);
            // RFC 3810 §5.1 / RFC 2711: MLDv2 Queries require IPv6 Hop-by-Hop Router Alert (0x0000).
            const IPV6_HOPOPTS: libc::c_int = 54;
            let hopopts_ra: [u8; 8] = [0, 0, 5, 2, 0, 0, 1, 0];
            unsafe {
                libc::setsockopt(
                    s.as_raw_fd(),
                    libc::IPPROTO_IPV6,
                    IPV6_HOPOPTS,
                    hopopts_ra.as_ptr() as *const libc::c_void,
                    hopopts_ra.len() as libc::socklen_t,
                );
            }
            for &ifidx in &mld_iface_indices {
                let _ = s.join_multicast_v6(&ALL_ROUTERS_MCAST_V6, ifidx);
                let _ = s.join_multicast_v6(&MLDV2_REPORT_MCAST_V6, ifidx);
            }
        }

        let query_pkt = encode_igmp(&IgmpMessage::MembershipQuery {
            max_resp_code: 100,
            group: Ipv4Addr::UNSPECIFIED,
        });
        let mld_query_pkt = encode_mld(
            &MldMessage::Query {
                max_resp_code: 10_000,
                group: Ipv6Addr::UNSPECIFIED,
                s_qrv: 2,
                qqic: 125,
                sources: Vec::new(),
            },
            Ipv6Addr::UNSPECIFIED,
            ALL_NODES_MCAST_V6,
        );
        let pim_hello = encode_pim(&PimMessage::Hello {
            holdtime: 105,
            dr_priority: 1,
            gen_id: 0x4252_4d42,
        });
        let local_bsr_addr = bsr
            .bsr_address
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let local_rp_addr = bsr
            .rp_address
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok());
        let local_rp_groups: Vec<(Ipv4Addr, u8)> = bsr
            .rp_group
            .iter()
            .filter_map(|s| {
                let (ip_s, pfx_s) = s.split_once('/')?;
                Some((ip_s.parse().ok()?, pfx_s.parse().ok()?))
            })
            .collect();

        let mut buf = [0u8; 2048];
        let mut tick = 0u64;
        let mut bsr_frag_tag = 1u16;
        loop {
            if tick % 30 == 0 {
                if let Some(s) = &igmp_sock {
                    let dst = std::net::SocketAddrV4::new(ALL_SYSTEMS_MCAST, 0);
                    if igmp_iface_ips.is_empty() {
                        let _ = s.send_to(&query_pkt, &dst.into());
                    } else {
                        for &ip in &igmp_iface_ips {
                            let _ = s.set_multicast_if_v4(&ip);
                            let _ = s.send_to(&query_pkt, &dst.into());
                        }
                    }
                }
                if let Some(s) = &mld_sock {
                    for &ifidx in &mld_iface_indices {
                        let _ = s.set_multicast_if_v6(ifidx);
                        let dst = std::net::SocketAddrV6::new(ALL_NODES_MCAST_V6, 0, 0, ifidx);
                        let _ = s.send_to(&mld_query_pkt, &dst.into());
                    }
                }
                if let Some(s) = &pim_sock {
                    let dst = std::net::SocketAddrV4::new(ALL_PIM_ROUTERS, 0);
                    if pim_iface_ips.is_empty() {
                        let _ = s.send_to(&pim_hello, &dst.into());
                    } else {
                        for &ip in &pim_iface_ips {
                            let _ = s.set_multicast_if_v4(&ip);
                            let _ = s.send_to(&pim_hello, &dst.into());
                        }
                    }
                }
            }
            if tick % 60 == 0
                && bsr.enable
                && let Some(s) = &pim_sock
            {
                if bsr.candidate_bsr
                    && let Some(bsr_ip) = local_bsr_addr
                {
                    let (is_elected, groups) = {
                        let t = status.table.read().expect("mcast table lock");
                        (
                            t.pim_bsr.elected_bsr == Some(bsr_ip),
                            t.pim_bsr.build_bootstrap_groups(),
                        )
                    };
                    if is_elected {
                        let bsm = encode_pim(&PimMessage::Bootstrap {
                            fragment_tag: bsr_frag_tag,
                            hash_mask_len: bsr.hash_mask_len,
                            bsr_priority: bsr.bsr_priority,
                            bsr_address: bsr_ip,
                            groups,
                        });
                        bsr_frag_tag = bsr_frag_tag.wrapping_add(1).max(1);
                        let dst = std::net::SocketAddrV4::new(ALL_PIM_ROUTERS, 0);
                        if pim_iface_ips.is_empty() {
                            let _ = s.send_to(&bsm, &dst.into());
                        } else {
                            for &ip in &pim_iface_ips {
                                let _ = s.set_multicast_if_v4(&ip);
                                let _ = s.send_to(&bsm, &dst.into());
                            }
                        }
                    }
                }
                if bsr.candidate_rp
                    && let Some(rp_ip) = local_rp_addr
                {
                    let elected = status.table.read().expect("mcast table lock").pim_bsr.elected_bsr;
                    if let Some(bsr_ip) = elected {
                        let grps = if local_rp_groups.is_empty() {
                            vec![(Ipv4Addr::new(224, 0, 0, 0), 4)]
                        } else {
                            local_rp_groups.clone()
                        };
                        let adv = encode_pim(&PimMessage::CandidateRpAdv {
                            priority: bsr.rp_priority,
                            holdtime: bsr.rp_holdtime,
                            rp_address: rp_ip,
                            groups: grps,
                        });
                        let dst = std::net::SocketAddrV4::new(bsr_ip, 0);
                        let _ = s.send_to(&adv, &dst.into());
                    }
                }
            }
            if let Some(s) = &igmp_sock {
                let mut ubuf: [std::mem::MaybeUninit<u8>; 2048] =
                    unsafe { std::mem::MaybeUninit::uninit().assume_init() };
                if let Ok((n, src)) = s.recv_from(&mut ubuf)
                    && n > 20
                {
                    let slice = unsafe {
                        std::slice::from_raw_parts(ubuf.as_ptr() as *const u8, n)
                    };
                    let ihl = usize::from(slice[0] & 0x0f) * 4;
                    if ihl < n
                        && let Some(msg) = decode_igmp(&slice[ihl..n])
                    {
                        let src_str = src
                            .as_socket_ipv4()
                            .map(|a| a.ip().to_string())
                            .unwrap_or_else(|| "downstream".into());
                        let mut changed_groups: Vec<(Ipv4Addr, bool)> = Vec::new();
                        {
                            let mut t = status.table.write().expect("mcast table lock");
                            match msg {
                                IgmpMessage::V2Report { group } => {
                                    if t.apply_report(&src_str, group) {
                                        changed_groups.push((group, true));
                                    }
                                }
                                IgmpMessage::V2Leave { group } => {
                                    if t.apply_leave(&src_str, group) {
                                        changed_groups.push((group, false));
                                    }
                                }
                                IgmpMessage::V3Report { records } => {
                                    for (rtype, group, srcs) in records {
                                        if rtype == 4 || (rtype == 3 && srcs.is_empty()) {
                                            if t.apply_leave(&src_str, group) {
                                                changed_groups.push((group, false));
                                            }
                                        } else if t.apply_report(&src_str, group) {
                                            changed_groups.push((group, true));
                                        }
                                    }
                                }
                                IgmpMessage::MembershipQuery { .. } => {}
                            }
                        }
                        if let Some(fd) = mroute_fd {
                            for (grp, add) in changed_groups {
                                program_mfc(fd, grp, add, &vif_map);
                            }
                        }
                    }
                }
            }
            if let Some(s) = &mld_sock {
                for _ in 0..64 {
                    let mut ubuf: [std::mem::MaybeUninit<u8>; 2048] =
                        unsafe { std::mem::MaybeUninit::uninit().assume_init() };
                    let Ok((n, src)) = s.recv_from(&mut ubuf) else {
                        break;
                    };
                    if n < 8 {
                        continue;
                    }
                    let slice = unsafe {
                        std::slice::from_raw_parts(ubuf.as_ptr() as *const u8, n)
                    };
                    if let Some(msg) = decode_mld(slice) {
                        let src_str = src
                            .as_socket_ipv6()
                            .map(|a| a.ip().to_string())
                            .unwrap_or_else(|| "downstream-v6".into());
                        let mut changed_v6: Vec<(Ipv6Addr, bool)> = Vec::new();
                        {
                            let mut t = status.table.write().expect("mcast table lock");
                            match msg {
                                MldMessage::V1Report { group } => {
                                    if t.apply_mld_report(&src_str, group) {
                                        changed_v6.push((group, true));
                                    }
                                }
                                MldMessage::V1Done { group } => {
                                    if t.apply_mld_leave(&src_str, group) {
                                        changed_v6.push((group, false));
                                    }
                                }
                                MldMessage::V2Report { records } => {
                                    for (rtype, group, srcs) in records {
                                        if rtype == 4 || (rtype == 3 && srcs.is_empty()) {
                                            if t.apply_mld_leave(&src_str, group) {
                                                changed_v6.push((group, false));
                                            }
                                        } else if t.apply_mld_report(&src_str, group) {
                                            changed_v6.push((group, true));
                                        }
                                    }
                                }
                                MldMessage::Query { .. } => {}
                            }
                        }
                        if let Some(fd6) = mroute6_fd {
                            for (grp, add) in changed_v6 {
                                program_mfc6(fd6, grp, add, &mif_map);
                            }
                        }
                    }
                }
            }
            if let Some(s) = &pim_sock {
                let mut ubuf: [std::mem::MaybeUninit<u8>; 2048] =
                    unsafe { std::mem::MaybeUninit::uninit().assume_init() };
                if let Ok((n, src)) = s.recv_from(&mut ubuf)
                    && n > 20
                {
                    let slice = unsafe {
                        std::slice::from_raw_parts(ubuf.as_ptr() as *const u8, n)
                    };
                    let ihl = usize::from(slice[0] & 0x0f) * 4;
                    if ihl < n
                        && let Some(msg) = decode_pim(&slice[ihl..n])
                    {
                        match msg {
                            PimMessage::Hello { .. } => {
                                if let Some(v4) = src.as_socket_ipv4() {
                                    let mut t = status.table.write().expect("mcast table lock");
                                    t.pim_neighbors.insert(*v4.ip(), "pim".into());
                                }
                            }
                            PimMessage::Bootstrap {
                                hash_mask_len,
                                bsr_priority,
                                bsr_address,
                                groups,
                                ..
                            } if bsr.enable => {
                                let mut t = status.table.write().expect("mcast table lock");
                                t.pim_bsr.on_bootstrap(
                                    bsr_address,
                                    bsr_priority,
                                    hash_mask_len,
                                    &groups,
                                );
                            }
                            PimMessage::CandidateRpAdv {
                                priority,
                                holdtime,
                                rp_address,
                                groups,
                            } if bsr.enable && bsr.candidate_bsr => {
                                let mut t = status.table.write().expect("mcast table lock");
                                t.pim_bsr.on_candidate_rp_adv(
                                    rp_address,
                                    priority,
                                    holdtime,
                                    &groups,
                                );
                            }
                            _ => {}
                        }
                    }
                }
            }
            let _ = &mut buf;
            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn igmp_v2_v3_codec_and_checksum() {
        let rep = IgmpMessage::V2Report {
            group: Ipv4Addr::new(239, 1, 2, 3),
        };
        let bytes = encode_igmp(&rep);
        assert_eq!(bytes.len(), 8);
        assert_eq!(internet_checksum(&bytes), 0);
        assert_eq!(decode_igmp(&bytes), Some(rep));

        let v3 = IgmpMessage::V3Report {
            records: vec![(
                4,
                Ipv4Addr::new(239, 10, 20, 30),
                vec![Ipv4Addr::new(192, 0, 2, 1)],
            )],
        };
        let v3_bytes = encode_igmp(&v3);
        assert_eq!(internet_checksum(&v3_bytes), 0);
        assert_eq!(decode_igmp(&v3_bytes), Some(v3));
    }

    #[test]
    fn pim_sm_hello_and_join_prune_codec() {
        let hello = PimMessage::Hello {
            holdtime: 105,
            dr_priority: 10,
            gen_id: 0x1234_5678,
        };
        let h_bytes = encode_pim(&hello);
        assert_eq!(internet_checksum(&h_bytes), 0);
        assert_eq!(decode_pim(&h_bytes), Some(hello));

        let jp = PimMessage::JoinPrune {
            upstream_neighbor: Ipv4Addr::new(10, 0, 0, 1),
            holdtime: 210,
            group: Ipv4Addr::new(239, 5, 5, 5),
            joins: vec![Ipv4Addr::new(198, 51, 100, 10)],
            prunes: Vec::new(),
        };
        let jp_bytes = encode_pim(&jp);
        assert_eq!(internet_checksum(&jp_bytes), 0);
        assert_eq!(decode_pim(&jp_bytes), Some(jp));
    }

    #[test]
    fn multicast_table_tracks_downstream_groups_and_upstream_vif() {
        let mut tbl = MulticastTable::default();
        let grp = Ipv4Addr::new(239, 255, 1, 1);
        assert!(tbl.apply_report("eth1.10", grp));
        assert!(tbl.apply_report("eth1.20", grp));
        assert_eq!(tbl.groups.get(&grp).unwrap().len(), 2);
        assert!(!tbl.apply_leave("eth1.10", grp));
        assert!(tbl.apply_leave("eth1.20", grp));
        assert!(tbl.groups.is_empty());
    }

    #[test]
    fn mldv2_codec_checksum_and_proxy_table() {
        let src: Ipv6Addr = "fe80::1".parse().unwrap();
        let grp: Ipv6Addr = "ff0e::1:2:3".parse().unwrap();
        let src_ip: Ipv6Addr = "2001:db8::10".parse().unwrap();

        let query = MldMessage::Query {
            max_resp_code: 10_000,
            group: Ipv6Addr::UNSPECIFIED,
            s_qrv: 2,
            qqic: 125,
            sources: Vec::new(),
        };
        let q_bytes = encode_mld(&query, src, ALL_NODES_MCAST_V6);
        assert_eq!(q_bytes.len(), 28);
        assert_eq!(icmpv6_checksum(src, ALL_NODES_MCAST_V6, &q_bytes), 0);
        assert_eq!(decode_mld(&q_bytes), Some(query));

        let rep = MldMessage::V2Report {
            records: vec![(4, grp, vec![src_ip])],
        };
        let r_bytes = encode_mld(&rep, src, MLDV2_REPORT_MCAST_V6);
        assert_eq!(icmpv6_checksum(src, MLDV2_REPORT_MCAST_V6, &r_bytes), 0);
        assert_eq!(decode_mld(&r_bytes), Some(rep));

        let mut tbl = MulticastTable::default();
        // Link-local multicast (ff02::) must not be proxied per RFC 4605.
        assert!(!tbl.apply_mld_report("eth1", ALL_NODES_MCAST_V6));
        assert!(tbl.apply_mld_report("eth1", grp));
        assert!(tbl.apply_mld_report("eth2", grp));
        assert!(!tbl.apply_mld_leave("eth1", grp));
        assert!(tbl.apply_mld_leave("eth2", grp));
        assert!(tbl.mld_groups.is_empty());
    }

    #[test]
    fn pim_sm_bsr_rfc5059_codec_election_and_rp_hash() {
        let rp1 = Ipv4Addr::new(10, 0, 0, 1);
        let rp2 = Ipv4Addr::new(10, 0, 0, 2);
        let bsm = PimMessage::Bootstrap {
            fragment_tag: 0x1020,
            hash_mask_len: 30,
            bsr_priority: 120,
            bsr_address: Ipv4Addr::new(10, 0, 0, 10),
            groups: vec![PimBsrGroupEntry {
                group_prefix: Ipv4Addr::new(239, 0, 0, 0),
                mask_len: 8,
                rps: vec![
                    PimBsrRpEntry {
                        rp_address: rp1,
                        holdtime: 150,
                        priority: 100,
                    },
                    PimBsrRpEntry {
                        rp_address: rp2,
                        holdtime: 150,
                        priority: 100,
                    },
                ],
            }],
        };
        let raw_bsm = encode_pim(&bsm);
        assert_eq!(internet_checksum(&raw_bsm), 0);
        assert_eq!(decode_pim(&raw_bsm), Some(bsm));

        let adv = PimMessage::CandidateRpAdv {
            priority: 192,
            holdtime: 150,
            rp_address: rp1,
            groups: vec![(Ipv4Addr::new(224, 0, 0, 0), 4)],
        };
        let raw_adv = encode_pim(&adv);
        assert_eq!(internet_checksum(&raw_adv), 0);
        assert_eq!(decode_pim(&raw_adv), Some(adv));

        // BSR election: higher priority wins, lower priority is rejected.
        let mut st = PimBsrState::default();
        assert!(st.on_bootstrap(Ipv4Addr::new(10, 0, 0, 10), 100, 30, &[]));
        assert!(!st.on_bootstrap(Ipv4Addr::new(10, 0, 0, 99), 50, 30, &[]));
        assert_eq!(st.elected_bsr, Some(Ipv4Addr::new(10, 0, 0, 10)));
        // Equal priority -> higher IP wins.
        assert!(st.on_bootstrap(Ipv4Addr::new(10, 0, 0, 20), 100, 30, &[]));
        assert_eq!(st.elected_bsr, Some(Ipv4Addr::new(10, 0, 0, 20)));

        // Dynamic RP-set via Candidate-RP Advertisement + longest-prefix / priority selection.
        st.on_candidate_rp_adv(rp1, 192, 150, &[(Ipv4Addr::new(224, 0, 0, 0), 4)]);
        st.on_candidate_rp_adv(rp2, 100, 150, &[(Ipv4Addr::new(239, 1, 0, 0), 16)]);
        assert_eq!(st.select_rp_for_group(Ipv4Addr::new(239, 1, 2, 3)), Some(rp2));
        assert_eq!(st.select_rp_for_group(Ipv4Addr::new(239, 9, 9, 9)), Some(rp1));
        // Holdtime 0 withdraws the C-RP per RFC 5059 §3.3.
        st.on_candidate_rp_adv(rp2, 100, 0, &[(Ipv4Addr::new(239, 1, 0, 0), 16)]);
        assert_eq!(st.select_rp_for_group(Ipv4Addr::new(239, 1, 2, 3)), Some(rp1));
    }
}
