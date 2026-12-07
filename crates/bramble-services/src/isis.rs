//! Pure-Rust IS-IS (ISO/IEC 10589, RFC 1195, RFC 5305, RFC 5308 IPv6, RFC 5120 Multi-Topology)
//! link-state routing daemon over Ethernet 802.3 + LLC (`0xFE/0xFE/0x03`).

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
#[cfg(target_os = "linux")]
use std::collections::HashMap;
use std::fmt::Write as _;
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Duration;
#[cfg(target_os = "linux")]
use std::time::Instant;

use bramble_config::Config;
#[cfg(target_os = "linux")]
use bramble_config::schema::{IsisLevel, SyslogLevel};

#[cfg(target_os = "linux")]
use crate::ripng::{parse_v6_cidr, v6_network};
use crate::routing_proto::DynamicRoutingStatus;
#[cfg(target_os = "linux")]
use crate::routing_proto::{
    IsisAdjacencyStatus, IsisRouteStatus, addressable_interfaces, parse_v4_cidr,
    runtime_interface_addrs, v4_network,
};
use crate::syslog::LogRingBuffer;

pub const ISIS_IRPD: u8 = 0x83;
pub const ISIS_VERSION: u8 = 1;
pub const LLC_ISIS: [u8; 3] = [0xfe, 0xfe, 0x03];
pub const ALL_L1_IS_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x14];
pub const ALL_L2_IS_MAC: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15];

pub const PDU_L1_LAN_IIH: u8 = 15;
pub const PDU_L2_LAN_IIH: u8 = 16;
pub const PDU_P2P_IIH: u8 = 17;
pub const PDU_L1_LSP: u8 = 18;
pub const PDU_L2_LSP: u8 = 20;
pub const PDU_L1_CSNP: u8 = 24;
pub const PDU_L2_CSNP: u8 = 25;
pub const PDU_L1_PSNP: u8 = 26;
pub const PDU_L2_PSNP: u8 = 27;

pub const TLV_AREA_ADDRESSES: u8 = 1;
pub const TLV_IS_NEIGHBORS: u8 = 6;
pub const TLV_LSP_ENTRIES: u8 = 9;
pub const TLV_AUTHENTICATION: u8 = 10;
pub const TLV_EXT_IS_REACH: u8 = 22;
pub const TLV_PROTOCOLS_SUPPORTED: u8 = 129;
pub const TLV_IPV4_IF_ADDR: u8 = 132;
pub const TLV_EXT_IPV4_REACH: u8 = 135;
pub const TLV_MT_IS_NEIGHBORS: u8 = 222;
pub const TLV_MULTI_TOPOLOGY: u8 = 229;
pub const TLV_IPV6_IF_ADDR: u8 = 232;
pub const TLV_IPV6_REACH: u8 = 236;
pub const TLV_MT_IPV6_REACH: u8 = 237;

pub const NLPID_IPV4: u8 = 0xcc;
pub const NLPID_IPV6: u8 = 0x8e;
pub const MT_IPV4_UNICAST: u16 = 0;
pub const MT_IPV6_UNICAST: u16 = 2;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsisNet {
    pub area_addr: Vec<u8>,
    pub system_id: [u8; 6],
    pub nsel: u8,
}

/// Parse an ISO Network Entity Title such as `49.0001.1921.6800.1001.00`.
pub fn parse_isis_net(net: &str) -> Option<IsisNet> {
    let hex: String = net.chars().filter(|&c| c != '.').collect();
    if hex.len() < 16 || hex.len() > 40 || hex.len() % 2 != 0 {
        return None;
    }
    let mut bytes = Vec::with_capacity(hex.len() / 2);
    for i in (0..hex.len()).step_by(2) {
        bytes.push(u8::from_str_radix(&hex[i..i + 2], 16).ok()?);
    }
    let len = bytes.len();
    let nsel = bytes[len - 1];
    let mut system_id = [0u8; 6];
    system_id.copy_from_slice(&bytes[len - 7..len - 1]);
    let area_addr = bytes[..len - 7].to_vec();
    Some(IsisNet {
        area_addr,
        system_id,
        nsel,
    })
}

pub fn format_system_id(id: &[u8; 6]) -> String {
    format!(
        "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}",
        id[0], id[1], id[2], id[3], id[4], id[5]
    )
}

/// ISO/IEC 10589 Annex C.4 / ISO 8473 Fletcher-16 checksum over LSP bytes starting at `lsp_id`
/// (with the 2 checksum bytes at `checksum_offset..checksum_offset+2` zeroed before summing).
pub fn isis_fletcher16_checksum(lsp_tail: &[u8], checksum_offset: usize) -> [u8; 2] {
    let mut c0: i32 = 0;
    let mut c1: i32 = 0;
    for (idx, &b) in lsp_tail.iter().enumerate() {
        let val = if idx == checksum_offset || idx == checksum_offset + 1 {
            0
        } else {
            i32::from(b)
        };
        c0 = (c0 + val) % 255;
        c1 = (c1 + c0) % 255;
    }
    let n = lsp_tail.len() as i32;
    let pos = (checksum_offset as i32) + 1;
    let mut x = ((n - pos) * c0 - c1) % 255;
    if x <= 0 {
        x += 255;
    }
    let mut y = 510 - c0 - x;
    if y > 255 {
        y -= 255;
    }
    [x as u8, y as u8]
}

/// Verify an ISO 10589 Fletcher-16 checksum over the LSP tail (bytes from `lsp_id` onward).
pub fn verify_isis_fletcher16(lsp_tail: &[u8]) -> bool {
    let mut c0: u32 = 0;
    let mut c1: u32 = 0;
    for &b in lsp_tail {
        c0 = (c0 + u32::from(b)) % 255;
        c1 = (c1 + c0) % 255;
    }
    c0 == 0 && c1 == 0
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsisLspEntry {
    pub remaining_lifetime: u16,
    pub lsp_id: [u8; 8],
    pub seq_num: u32,
    pub checksum: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsisExtNeighbor {
    pub neighbor_id: [u8; 7],
    pub metric: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsisExtIpv4Prefix {
    pub metric: u32,
    pub prefix: Ipv4Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsisIpv6Prefix {
    pub metric: u32,
    pub prefix: Ipv6Addr,
    pub prefix_len: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsisTlv {
    AreaAddresses(Vec<Vec<u8>>),
    IsNeighbors(Vec<[u8; 6]>),
    LspEntries(Vec<IsisLspEntry>),
    Authentication { auth_type: u8, data: Vec<u8> },
    ExtendedIsReach(Vec<IsisExtNeighbor>),
    ProtocolsSupported(Vec<u8>),
    Ipv4InterfaceAddr(Vec<Ipv4Addr>),
    ExtendedIpv4Reach(Vec<IsisExtIpv4Prefix>),
    MtIsNeighbors(Vec<(u16, IsisExtNeighbor)>),
    MultiTopology(Vec<u16>),
    Ipv6InterfaceAddr(Vec<Ipv6Addr>),
    Ipv6Reach(Vec<IsisIpv6Prefix>),
    MtIpv6Reach(Vec<(u16, IsisIpv6Prefix)>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IsisPdu {
    LanIih {
        level: u8,
        circuit_type: u8,
        source_id: [u8; 6],
        hold_time: u16,
        priority: u8,
        lan_id: [u8; 7],
        tlvs: Vec<IsisTlv>,
    },
    P2pIih {
        circuit_type: u8,
        source_id: [u8; 6],
        hold_time: u16,
        local_circuit_id: u8,
        tlvs: Vec<IsisTlv>,
    },
    Lsp {
        level: u8,
        remaining_lifetime: u16,
        lsp_id: [u8; 8],
        seq_num: u32,
        checksum: u16,
        type_block: u8,
        tlvs: Vec<IsisTlv>,
    },
    Csnp {
        level: u8,
        source_id: [u8; 7],
        start_lsp_id: [u8; 8],
        end_lsp_id: [u8; 8],
        tlvs: Vec<IsisTlv>,
    },
    Psnp {
        level: u8,
        source_id: [u8; 7],
        tlvs: Vec<IsisTlv>,
    },
}

fn encode_tlvs(tlvs: &[IsisTlv], out: &mut Vec<u8>) {
    for tlv in tlvs {
        let mut val = Vec::new();
        let code = match tlv {
            IsisTlv::AreaAddresses(areas) => {
                for a in areas {
                    val.push(a.len() as u8);
                    val.extend_from_slice(a);
                }
                TLV_AREA_ADDRESSES
            }
            IsisTlv::IsNeighbors(macs) => {
                for m in macs {
                    val.extend_from_slice(m);
                }
                TLV_IS_NEIGHBORS
            }
            IsisTlv::LspEntries(entries) => {
                for e in entries {
                    val.extend_from_slice(&e.remaining_lifetime.to_be_bytes());
                    val.extend_from_slice(&e.lsp_id);
                    val.extend_from_slice(&e.seq_num.to_be_bytes());
                    val.extend_from_slice(&e.checksum.to_be_bytes());
                }
                TLV_LSP_ENTRIES
            }
            IsisTlv::Authentication { auth_type, data } => {
                val.push(*auth_type);
                val.extend_from_slice(data);
                TLV_AUTHENTICATION
            }
            IsisTlv::ExtendedIsReach(nbrs) => {
                for n in nbrs {
                    val.extend_from_slice(&n.neighbor_id);
                    let m = n.metric.min(0x00ff_ffff);
                    val.push(((m >> 16) & 0xff) as u8);
                    val.push(((m >> 8) & 0xff) as u8);
                    val.push((m & 0xff) as u8);
                    val.push(0); // sub-TLV len = 0
                }
                TLV_EXT_IS_REACH
            }
            IsisTlv::ProtocolsSupported(protos) => {
                val.extend_from_slice(protos);
                TLV_PROTOCOLS_SUPPORTED
            }
            IsisTlv::Ipv4InterfaceAddr(addrs) => {
                for ip in addrs {
                    val.extend_from_slice(&ip.octets());
                }
                TLV_IPV4_IF_ADDR
            }
            IsisTlv::ExtendedIpv4Reach(pfxs) => {
                for p in pfxs {
                    val.extend_from_slice(&p.metric.to_be_bytes());
                    let plen = p.prefix_len.min(32);
                    val.push(plen);
                    let nbytes = usize::from(plen).div_ceil(8);
                    val.extend_from_slice(&p.prefix.octets()[..nbytes]);
                }
                TLV_EXT_IPV4_REACH
            }
            IsisTlv::MtIsNeighbors(items) => {
                for (mt_id, n) in items {
                    val.extend_from_slice(&(mt_id & 0x0fff).to_be_bytes());
                    val.extend_from_slice(&n.neighbor_id);
                    let m = n.metric.min(0x00ff_ffff);
                    val.push(((m >> 16) & 0xff) as u8);
                    val.push(((m >> 8) & 0xff) as u8);
                    val.push((m & 0xff) as u8);
                    val.push(0);
                }
                TLV_MT_IS_NEIGHBORS
            }
            IsisTlv::MultiTopology(ids) => {
                for mt in ids {
                    val.extend_from_slice(&(mt & 0x0fff).to_be_bytes());
                }
                TLV_MULTI_TOPOLOGY
            }
            IsisTlv::Ipv6InterfaceAddr(addrs) => {
                for ip in addrs {
                    val.extend_from_slice(&ip.octets());
                }
                TLV_IPV6_IF_ADDR
            }
            IsisTlv::Ipv6Reach(pfxs) => {
                for p in pfxs {
                    val.extend_from_slice(&p.metric.to_be_bytes());
                    val.push(0); // control flags (U=0, X=0, S=0)
                    let plen = p.prefix_len.min(128);
                    val.push(plen);
                    let nbytes = usize::from(plen).div_ceil(8);
                    val.extend_from_slice(&p.prefix.octets()[..nbytes]);
                }
                TLV_IPV6_REACH
            }
            IsisTlv::MtIpv6Reach(items) => {
                for (mt_id, p) in items {
                    val.extend_from_slice(&(mt_id & 0x0fff).to_be_bytes());
                    val.extend_from_slice(&p.metric.to_be_bytes());
                    val.push(0);
                    let plen = p.prefix_len.min(128);
                    val.push(plen);
                    let nbytes = usize::from(plen).div_ceil(8);
                    val.extend_from_slice(&p.prefix.octets()[..nbytes]);
                }
                TLV_MT_IPV6_REACH
            }
        };
        if val.len() <= 255 {
            out.push(code);
            out.push(val.len() as u8);
            out.extend_from_slice(&val);
        }
    }
}

fn decode_tlvs(mut raw: &[u8]) -> Vec<IsisTlv> {
    let mut out = Vec::new();
    while raw.len() >= 2 {
        let code = raw[0];
        let len = usize::from(raw[1]);
        if raw.len() < 2 + len {
            break;
        }
        let val = &raw[2..2 + len];
        raw = &raw[2 + len..];
        match code {
            TLV_AREA_ADDRESSES => {
                let mut areas = Vec::new();
                let mut off = 0;
                while off < val.len() {
                    let al = usize::from(val[off]);
                    off += 1;
                    if off + al > val.len() {
                        break;
                    }
                    areas.push(val[off..off + al].to_vec());
                    off += al;
                }
                out.push(IsisTlv::AreaAddresses(areas));
            }
            TLV_IS_NEIGHBORS => {
                let macs = val
                    .chunks_exact(6)
                    .map(|c| [c[0], c[1], c[2], c[3], c[4], c[5]])
                    .collect();
                out.push(IsisTlv::IsNeighbors(macs));
            }
            TLV_LSP_ENTRIES => {
                let mut entries = Vec::new();
                for c in val.chunks_exact(16) {
                    let mut id = [0u8; 8];
                    id.copy_from_slice(&c[2..10]);
                    entries.push(IsisLspEntry {
                        remaining_lifetime: u16::from_be_bytes([c[0], c[1]]),
                        lsp_id: id,
                        seq_num: u32::from_be_bytes([c[10], c[11], c[12], c[13]]),
                        checksum: u16::from_be_bytes([c[14], c[15]]),
                    });
                }
                out.push(IsisTlv::LspEntries(entries));
            }
            TLV_AUTHENTICATION if !val.is_empty() => {
                out.push(IsisTlv::Authentication {
                    auth_type: val[0],
                    data: val[1..].to_vec(),
                });
            }
            TLV_EXT_IS_REACH => {
                let mut nbrs = Vec::new();
                let mut off = 0;
                while off + 11 <= val.len() {
                    let mut nid = [0u8; 7];
                    nid.copy_from_slice(&val[off..off + 7]);
                    let metric = (u32::from(val[off + 7]) << 16)
                        | (u32::from(val[off + 8]) << 8)
                        | u32::from(val[off + 9]);
                    let sub_len = usize::from(val[off + 10]);
                    off += 11 + sub_len;
                    if off <= val.len() {
                        nbrs.push(IsisExtNeighbor {
                            neighbor_id: nid,
                            metric,
                        });
                    }
                }
                out.push(IsisTlv::ExtendedIsReach(nbrs));
            }
            TLV_PROTOCOLS_SUPPORTED => {
                out.push(IsisTlv::ProtocolsSupported(val.to_vec()));
            }
            TLV_IPV4_IF_ADDR => {
                let addrs = val
                    .chunks_exact(4)
                    .map(|c| Ipv4Addr::new(c[0], c[1], c[2], c[3]))
                    .collect();
                out.push(IsisTlv::Ipv4InterfaceAddr(addrs));
            }
            TLV_EXT_IPV4_REACH => {
                let mut pfxs = Vec::new();
                let mut off = 0;
                while off + 5 <= val.len() {
                    let metric = u32::from_be_bytes([val[off], val[off + 1], val[off + 2], val[off + 3]]);
                    let ctrl = val[off + 4];
                    let plen = ctrl & 0x3f;
                    let has_sub = (ctrl & 0x40) != 0;
                    off += 5;
                    let nbytes = usize::from(plen).div_ceil(8).min(4);
                    if off + nbytes > val.len() {
                        break;
                    }
                    let mut oct = [0u8; 4];
                    oct[..nbytes].copy_from_slice(&val[off..off + nbytes]);
                    off += nbytes;
                    if has_sub && off < val.len() {
                        let sl = usize::from(val[off]);
                        off += 1 + sl;
                    }
                    pfxs.push(IsisExtIpv4Prefix {
                        metric,
                        prefix: Ipv4Addr::from(oct),
                        prefix_len: plen,
                    });
                }
                out.push(IsisTlv::ExtendedIpv4Reach(pfxs));
            }
            TLV_MT_IS_NEIGHBORS => {
                let mut items = Vec::new();
                let mut off = 0;
                while off + 13 <= val.len() {
                    let mt_id = u16::from_be_bytes([val[off], val[off + 1]]) & 0x0fff;
                    let mut nid = [0u8; 7];
                    nid.copy_from_slice(&val[off + 2..off + 9]);
                    let metric = (u32::from(val[off + 9]) << 16)
                        | (u32::from(val[off + 10]) << 8)
                        | u32::from(val[off + 11]);
                    let sub_len = usize::from(val[off + 12]);
                    off += 13 + sub_len;
                    if off <= val.len() {
                        items.push((
                            mt_id,
                            IsisExtNeighbor {
                                neighbor_id: nid,
                                metric,
                            },
                        ));
                    }
                }
                out.push(IsisTlv::MtIsNeighbors(items));
            }
            TLV_MULTI_TOPOLOGY => {
                let ids = val
                    .chunks_exact(2)
                    .map(|c| u16::from_be_bytes([c[0], c[1]]) & 0x0fff)
                    .collect();
                out.push(IsisTlv::MultiTopology(ids));
            }
            TLV_IPV6_IF_ADDR => {
                let addrs = val
                    .chunks_exact(16)
                    .map(|c| {
                        let mut o = [0u8; 16];
                        o.copy_from_slice(c);
                        Ipv6Addr::from(o)
                    })
                    .collect();
                out.push(IsisTlv::Ipv6InterfaceAddr(addrs));
            }
            TLV_IPV6_REACH => {
                let mut pfxs = Vec::new();
                let mut off = 0;
                while off + 6 <= val.len() {
                    let metric = u32::from_be_bytes([val[off], val[off + 1], val[off + 2], val[off + 3]]);
                    let ctrl = val[off + 4];
                    let plen = val[off + 5].min(128);
                    off += 6;
                    let nbytes = usize::from(plen).div_ceil(8).min(16);
                    if off + nbytes > val.len() {
                        break;
                    }
                    let mut oct = [0u8; 16];
                    oct[..nbytes].copy_from_slice(&val[off..off + nbytes]);
                    off += nbytes;
                    if (ctrl & 0x20) != 0 && off < val.len() {
                        let sl = usize::from(val[off]);
                        off += 1 + sl;
                    }
                    pfxs.push(IsisIpv6Prefix {
                        metric,
                        prefix: Ipv6Addr::from(oct),
                        prefix_len: plen,
                    });
                }
                out.push(IsisTlv::Ipv6Reach(pfxs));
            }
            TLV_MT_IPV6_REACH => {
                let mut items = Vec::new();
                let mut off = 0;
                while off + 8 <= val.len() {
                    let mt_id = u16::from_be_bytes([val[off], val[off + 1]]) & 0x0fff;
                    let metric = u32::from_be_bytes([val[off + 2], val[off + 3], val[off + 4], val[off + 5]]);
                    let ctrl = val[off + 6];
                    let plen = val[off + 7].min(128);
                    off += 8;
                    let nbytes = usize::from(plen).div_ceil(8).min(16);
                    if off + nbytes > val.len() {
                        break;
                    }
                    let mut oct = [0u8; 16];
                    oct[..nbytes].copy_from_slice(&val[off..off + nbytes]);
                    off += nbytes;
                    if (ctrl & 0x20) != 0 && off < val.len() {
                        let sl = usize::from(val[off]);
                        off += 1 + sl;
                    }
                    items.push((
                        mt_id,
                        IsisIpv6Prefix {
                            metric,
                            prefix: Ipv6Addr::from(oct),
                            prefix_len: plen,
                        },
                    ));
                }
                out.push(IsisTlv::MtIpv6Reach(items));
            }
            _ => {}
        }
    }
    out
}

pub fn encode_isis_pdu(pdu: &IsisPdu) -> Vec<u8> {
    let mut out = Vec::new();
    match pdu {
        IsisPdu::LanIih {
            level,
            circuit_type,
            source_id,
            hold_time,
            priority,
            lan_id,
            tlvs,
        } => {
            let ptype = if *level == 1 { PDU_L1_LAN_IIH } else { PDU_L2_LAN_IIH };
            out.extend_from_slice(&[ISIS_IRPD, 27, ISIS_VERSION, 0, ptype, ISIS_VERSION, 0, 3]);
            out.push(*circuit_type);
            out.extend_from_slice(source_id);
            out.extend_from_slice(&hold_time.to_be_bytes());
            let len_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            out.push(*priority & 0x7f);
            out.extend_from_slice(lan_id);
            encode_tlvs(tlvs, &mut out);
            let pdu_len = out.len() as u16;
            out[len_pos..len_pos + 2].copy_from_slice(&pdu_len.to_be_bytes());
        }
        IsisPdu::P2pIih {
            circuit_type,
            source_id,
            hold_time,
            local_circuit_id,
            tlvs,
        } => {
            out.extend_from_slice(&[ISIS_IRPD, 20, ISIS_VERSION, 0, PDU_P2P_IIH, ISIS_VERSION, 0, 3]);
            out.push(*circuit_type);
            out.extend_from_slice(source_id);
            out.extend_from_slice(&hold_time.to_be_bytes());
            let len_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            out.push(*local_circuit_id);
            encode_tlvs(tlvs, &mut out);
            let pdu_len = out.len() as u16;
            out[len_pos..len_pos + 2].copy_from_slice(&pdu_len.to_be_bytes());
        }
        IsisPdu::Lsp {
            level,
            remaining_lifetime,
            lsp_id,
            seq_num,
            type_block,
            tlvs,
            ..
        } => {
            let ptype = if *level == 1 { PDU_L1_LSP } else { PDU_L2_LSP };
            out.extend_from_slice(&[ISIS_IRPD, 27, ISIS_VERSION, 0, ptype, ISIS_VERSION, 0, 3]);
            let len_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(&remaining_lifetime.to_be_bytes());
            out.extend_from_slice(lsp_id); // byte 12..20
            out.extend_from_slice(&seq_num.to_be_bytes()); // byte 20..24
            out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder byte 24..26
            out.push(*type_block); // byte 26
            encode_tlvs(tlvs, &mut out);
            let pdu_len = out.len() as u16;
            out[len_pos..len_pos + 2].copy_from_slice(&pdu_len.to_be_bytes());
            // Fletcher-16 covers byte 12 onward; checksum sits at offset 12 within &out[12..].
            let csum = isis_fletcher16_checksum(&out[12..], 12);
            out[24..26].copy_from_slice(&csum);
        }
        IsisPdu::Csnp {
            level,
            source_id,
            start_lsp_id,
            end_lsp_id,
            tlvs,
        } => {
            let ptype = if *level == 1 { PDU_L1_CSNP } else { PDU_L2_CSNP };
            out.extend_from_slice(&[ISIS_IRPD, 33, ISIS_VERSION, 0, ptype, ISIS_VERSION, 0, 3]);
            let len_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(source_id);
            out.extend_from_slice(start_lsp_id);
            out.extend_from_slice(end_lsp_id);
            encode_tlvs(tlvs, &mut out);
            let pdu_len = out.len() as u16;
            out[len_pos..len_pos + 2].copy_from_slice(&pdu_len.to_be_bytes());
        }
        IsisPdu::Psnp {
            level,
            source_id,
            tlvs,
        } => {
            let ptype = if *level == 1 { PDU_L1_PSNP } else { PDU_L2_PSNP };
            out.extend_from_slice(&[ISIS_IRPD, 17, ISIS_VERSION, 0, ptype, ISIS_VERSION, 0, 3]);
            let len_pos = out.len();
            out.extend_from_slice(&0u16.to_be_bytes());
            out.extend_from_slice(source_id);
            encode_tlvs(tlvs, &mut out);
            let pdu_len = out.len() as u16;
            out[len_pos..len_pos + 2].copy_from_slice(&pdu_len.to_be_bytes());
        }
    }
    out
}

pub fn decode_isis_pdu(raw: &[u8]) -> Option<IsisPdu> {
    if raw.len() < 8 || raw[0] != ISIS_IRPD || raw[2] != ISIS_VERSION {
        return None;
    }
    let hdr_len = usize::from(raw[1]);
    let ptype = raw[4] & 0x1f;
    if hdr_len > raw.len() {
        return None;
    }
    match ptype {
        PDU_L1_LAN_IIH | PDU_L2_LAN_IIH if raw.len() >= 27 => {
            let pdu_len = usize::from(u16::from_be_bytes([raw[17], raw[18]])).min(raw.len());
            if pdu_len < 27 {
                return None;
            }
            let mut source_id = [0u8; 6];
            source_id.copy_from_slice(&raw[9..15]);
            let mut lan_id = [0u8; 7];
            lan_id.copy_from_slice(&raw[20..27]);
            Some(IsisPdu::LanIih {
                level: if ptype == PDU_L1_LAN_IIH { 1 } else { 2 },
                circuit_type: raw[8] & 0x03,
                source_id,
                hold_time: u16::from_be_bytes([raw[15], raw[16]]),
                priority: raw[19] & 0x7f,
                lan_id,
                tlvs: decode_tlvs(&raw[27..pdu_len]),
            })
        }
        PDU_P2P_IIH if raw.len() >= 20 => {
            let pdu_len = usize::from(u16::from_be_bytes([raw[17], raw[18]])).min(raw.len());
            if pdu_len < 20 {
                return None;
            }
            let mut source_id = [0u8; 6];
            source_id.copy_from_slice(&raw[9..15]);
            Some(IsisPdu::P2pIih {
                circuit_type: raw[8] & 0x03,
                source_id,
                hold_time: u16::from_be_bytes([raw[15], raw[16]]),
                local_circuit_id: raw[19],
                tlvs: decode_tlvs(&raw[20..pdu_len]),
            })
        }
        PDU_L1_LSP | PDU_L2_LSP if raw.len() >= 27 => {
            let pdu_len = usize::from(u16::from_be_bytes([raw[8], raw[9]])).min(raw.len());
            if pdu_len < 27 {
                return None;
            }
            let mut lsp_id = [0u8; 8];
            lsp_id.copy_from_slice(&raw[12..20]);
            Some(IsisPdu::Lsp {
                level: if ptype == PDU_L1_LSP { 1 } else { 2 },
                remaining_lifetime: u16::from_be_bytes([raw[10], raw[11]]),
                lsp_id,
                seq_num: u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]),
                checksum: u16::from_be_bytes([raw[24], raw[25]]),
                type_block: raw[26],
                tlvs: decode_tlvs(&raw[27..pdu_len]),
            })
        }
        PDU_L1_CSNP | PDU_L2_CSNP if raw.len() >= 33 => {
            let pdu_len = usize::from(u16::from_be_bytes([raw[8], raw[9]])).min(raw.len());
            if pdu_len < 33 {
                return None;
            }
            let mut source_id = [0u8; 7];
            source_id.copy_from_slice(&raw[10..17]);
            let mut start_lsp_id = [0u8; 8];
            start_lsp_id.copy_from_slice(&raw[17..25]);
            let mut end_lsp_id = [0u8; 8];
            end_lsp_id.copy_from_slice(&raw[25..33]);
            Some(IsisPdu::Csnp {
                level: if ptype == PDU_L1_CSNP { 1 } else { 2 },
                source_id,
                start_lsp_id,
                end_lsp_id,
                tlvs: decode_tlvs(&raw[33..pdu_len]),
            })
        }
        PDU_L1_PSNP | PDU_L2_PSNP if raw.len() >= 17 => {
            let pdu_len = usize::from(u16::from_be_bytes([raw[8], raw[9]])).min(raw.len());
            if pdu_len < 17 {
                return None;
            }
            let mut source_id = [0u8; 7];
            source_id.copy_from_slice(&raw[10..17]);
            Some(IsisPdu::Psnp {
                level: if ptype == PDU_L1_PSNP { 1 } else { 2 },
                source_id,
                tlvs: decode_tlvs(&raw[17..pdu_len]),
            })
        }
        _ => None,
    }
}

/// Wrap an IS-IS PDU inside an IEEE 802.3 Ethernet + LLC (`0xFE/0xFE/0x03`) frame.
pub fn wrap_isis_llc_frame(dst_mac: [u8; 6], src_mac: [u8; 6], pdu: &[u8]) -> Vec<u8> {
    let llc_len = (LLC_ISIS.len() + pdu.len()) as u16;
    let mut frame = Vec::with_capacity(14 + LLC_ISIS.len() + pdu.len());
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&llc_len.to_be_bytes());
    frame.extend_from_slice(&LLC_ISIS);
    frame.extend_from_slice(pdu);
    frame
}

/// Unwrap an IEEE 802.3 + LLC IS-IS frame, returning `(src_mac, isis_pdu_bytes)`.
pub fn unwrap_isis_llc_frame(frame: &[u8]) -> Option<([u8; 6], &[u8])> {
    if frame.len() < 17 + 8 {
        return None;
    }
    let eth_len = usize::from(u16::from_be_bytes([frame[12], frame[13]]));
    if eth_len > 1500 || eth_len < 11 || 14 + eth_len > frame.len() {
        return None;
    }
    if frame[14..17] != LLC_ISIS || frame[17] != ISIS_IRPD {
        return None;
    }
    let mut src_mac = [0u8; 6];
    src_mac.copy_from_slice(&frame[6..12]);
    Some((src_mac, &frame[17..14 + eth_len]))
}

/// ISO/IEC 10589 §8.4.5 DIS election (preemptive: highest priority 0..=127, then highest MAC).
/// Candidates are `(priority, mac, system_id)`.
pub fn elect_isis_dis(candidates: &[(u8, [u8; 6], [u8; 6])]) -> Option<[u8; 6]> {
    candidates
        .iter()
        .max_by_key(|(prio, mac, _)| (prio & 0x7f, *mac))
        .map(|(_, _, sysid)| *sysid)
}

#[derive(Debug, Clone, Default)]
pub struct IsisLspRecord {
    pub seq_num: u32,
    pub remaining_lifetime: u16,
    pub ext_neighbors: Vec<IsisExtNeighbor>,
    pub mt_neighbors: Vec<(u16, IsisExtNeighbor)>,
    pub ipv4_prefixes: Vec<IsisExtIpv4Prefix>,
    pub ipv6_prefixes: Vec<IsisIpv6Prefix>,
    pub mt_ipv6_prefixes: Vec<(u16, IsisIpv6Prefix)>,
    pub ipv4_addrs: Vec<Ipv4Addr>,
    pub ipv6_addrs: Vec<Ipv6Addr>,
}

/// Pure-Rust IS-IS Link-State Database & dual-stack / Multi-Topology (RFC 5120) Dijkstra SPF.
#[derive(Debug, Default)]
pub struct IsisLsdb {
    pub lsps: BTreeMap<(u8, [u8; 8]), IsisLspRecord>,
}

impl IsisLsdb {
    pub fn install_lsp(
        &mut self,
        level: u8,
        lsp_id: [u8; 8],
        seq_num: u32,
        remaining_lifetime: u16,
        tlvs: &[IsisTlv],
    ) -> bool {
        if let Some(cur) = self.lsps.get(&(level, lsp_id))
            && seq_num <= cur.seq_num
            && remaining_lifetime > 0
        {
            return false;
        }
        if remaining_lifetime == 0 {
            self.lsps.remove(&(level, lsp_id));
            return true;
        }
        let mut rec = IsisLspRecord {
            seq_num,
            remaining_lifetime,
            ..Default::default()
        };
        for tlv in tlvs {
            match tlv {
                IsisTlv::ExtendedIsReach(v) => rec.ext_neighbors.extend_from_slice(v),
                IsisTlv::MtIsNeighbors(v) => rec.mt_neighbors.extend_from_slice(v),
                IsisTlv::ExtendedIpv4Reach(v) => rec.ipv4_prefixes.extend_from_slice(v),
                IsisTlv::Ipv6Reach(v) => rec.ipv6_prefixes.extend_from_slice(v),
                IsisTlv::MtIpv6Reach(v) => rec.mt_ipv6_prefixes.extend_from_slice(v),
                IsisTlv::Ipv4InterfaceAddr(v) => rec.ipv4_addrs.extend_from_slice(v),
                IsisTlv::Ipv6InterfaceAddr(v) => rec.ipv6_addrs.extend_from_slice(v),
                _ => {}
            }
        }
        self.lsps.insert((level, lsp_id), rec);
        true
    }

    fn run_dijkstra(&self, level: u8, root: [u8; 6], mt_id: Option<u16>) -> BTreeMap<[u8; 6], (u32, [u8; 6])> {
        let mut adj: BTreeMap<[u8; 6], Vec<([u8; 6], u32)>> = BTreeMap::new();
        for (&(lvl, lsp_id), rec) in &self.lsps {
            if lvl != level {
                continue;
            }
            let mut u = [0u8; 6];
            u.copy_from_slice(&lsp_id[0..6]);
            let list = adj.entry(u).or_default();
            if let Some(mt) = mt_id {
                let mut had_mt = false;
                for (id, n) in &rec.mt_neighbors {
                    if *id == mt {
                        had_mt = true;
                        let mut v = [0u8; 6];
                        v.copy_from_slice(&n.neighbor_id[0..6]);
                        list.push((v, n.metric));
                    }
                }
                if !had_mt {
                    for n in &rec.ext_neighbors {
                        let mut v = [0u8; 6];
                        v.copy_from_slice(&n.neighbor_id[0..6]);
                        list.push((v, n.metric));
                    }
                }
            } else {
                for n in &rec.ext_neighbors {
                    let mut v = [0u8; 6];
                    v.copy_from_slice(&n.neighbor_id[0..6]);
                    list.push((v, n.metric));
                }
            }
        }

        let mut dist: BTreeMap<[u8; 6], u32> = BTreeMap::new();
        let mut first_hop: BTreeMap<[u8; 6], [u8; 6]> = BTreeMap::new();
        let mut pq: BinaryHeap<Reverse<(u32, [u8; 6])>> = BinaryHeap::new();
        dist.insert(root, 0);
        pq.push(Reverse((0, root)));

        while let Some(Reverse((d, u))) = pq.pop() {
            if d > *dist.get(&u).unwrap_or(&u32::MAX) {
                continue;
            }
            if let Some(edges) = adj.get(&u) {
                for &(v, w) in edges {
                    let nd = d.saturating_add(w);
                    if nd < *dist.get(&v).unwrap_or(&u32::MAX) {
                        dist.insert(v, nd);
                        let hop = if u == root {
                            v
                        } else {
                            *first_hop.get(&u).unwrap_or(&v)
                        };
                        first_hop.insert(v, hop);
                        pq.push(Reverse((nd, v)));
                    }
                }
            }
        }

        let mut out = BTreeMap::new();
        for (node, hop) in first_hop {
            if let Some(&d) = dist.get(&node) {
                out.insert(node, (d, hop));
            }
        }
        out
    }

    /// Compute IPv4 shortest-path routes `(prefix, plen) -> (total_metric, next_hop_sysid)`.
    pub fn compute_spf_v4(&self, level: u8, root: [u8; 6]) -> BTreeMap<(Ipv4Addr, u8), (u32, [u8; 6])> {
        let spt = self.run_dijkstra(level, root, None);
        let mut routes: BTreeMap<(Ipv4Addr, u8), (u32, [u8; 6])> = BTreeMap::new();
        for (&(lvl, lsp_id), rec) in &self.lsps {
            if lvl != level {
                continue;
            }
            let mut node = [0u8; 6];
            node.copy_from_slice(&lsp_id[0..6]);
            let Some(&(node_cost, hop)) = spt.get(&node) else {
                continue;
            };
            for p in &rec.ipv4_prefixes {
                let total = node_cost.saturating_add(p.metric);
                let key = (p.prefix, p.prefix_len);
                match routes.get(&key) {
                    Some(&(cur_m, _)) if cur_m <= total => {}
                    _ => {
                        routes.insert(key, (total, hop));
                    }
                }
            }
        }
        routes
    }

    /// Compute IPv6 shortest-path routes `(prefix, plen) -> (total_metric, next_hop_sysid)`.
    /// Uses RFC 5120 Multi-Topology (MT-ID 2) when `multi_topology` is enabled, plus RFC 5308 TLV 236.
    pub fn compute_spf_v6(
        &self,
        level: u8,
        root: [u8; 6],
        multi_topology: bool,
    ) -> BTreeMap<(Ipv6Addr, u8), (u32, [u8; 6])> {
        let mt = multi_topology.then_some(MT_IPV6_UNICAST);
        let spt = self.run_dijkstra(level, root, mt);
        let mut routes: BTreeMap<(Ipv6Addr, u8), (u32, [u8; 6])> = BTreeMap::new();
        for (&(lvl, lsp_id), rec) in &self.lsps {
            if lvl != level {
                continue;
            }
            let mut node = [0u8; 6];
            node.copy_from_slice(&lsp_id[0..6]);
            let Some(&(node_cost, hop)) = spt.get(&node) else {
                continue;
            };
            for p in &rec.ipv6_prefixes {
                let total = node_cost.saturating_add(p.metric);
                let key = (p.prefix, p.prefix_len);
                match routes.get(&key) {
                    Some(&(cur_m, _)) if cur_m <= total => {}
                    _ => {
                        routes.insert(key, (total, hop));
                    }
                }
            }
            if multi_topology {
                for (mt_id, p) in &rec.mt_ipv6_prefixes {
                    if *mt_id != MT_IPV6_UNICAST {
                        continue;
                    }
                    let total = node_cost.saturating_add(p.metric);
                    let key = (p.prefix, p.prefix_len);
                    match routes.get(&key) {
                        Some(&(cur_m, _)) if cur_m <= total => {}
                        _ => {
                            routes.insert(key, (total, hop));
                        }
                    }
                }
            }
        }
        routes
    }
}

/// Run the background IS-IS (ISO/IEC 10589 / RFC 1195 / RFC 5308 / RFC 5120) daemon.
pub async fn run_isis_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let isis = &config.routing.isis;
    if !isis.enable {
        return;
    }
    let Some(net) = isis.net.as_deref().and_then(parse_isis_net) else {
        return;
    };
    let level = isis.level;
    let metric_style = isis.metric_style.clone();
    let multi_topology = isis.multi_topology;
    let password = isis.password.clone();
    let min_hello_secs = isis
        .interface
        .values()
        .map(|ic| {
            let _ = (ic.passive, ic.metric, ic.priority, ic.hello_multiplier, ic.point_to_point);
            ic.hello_interval
        })
        .min()
        .unwrap_or(10)
        .max(1);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            net,
            level,
            metric_style,
            multi_topology,
            password,
            min_hello_secs,
            status,
            logger,
        );
        loop {
            tokio::time::sleep(Duration::from_secs(60)).await;
        }
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::io::RawFd;

        const SOL_PACKET: libc::c_int = 263;
        const PACKET_ADD_MEMBERSHIP: libc::c_int = 1;
        const PACKET_MR_MULTICAST: u16 = 0;

        #[repr(C)]
        struct PacketMreq {
            mr_ifindex: libc::c_int,
            mr_type: u16,
            mr_alen: u16,
            mr_address: [u8; 8],
        }

        let eth_p_all = (0x0003u16).to_be() as libc::c_int;
        let fd: RawFd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, eth_p_all) };
        if fd < 0 {
            logger.log(
                SyslogLevel::Warning,
                "isis",
                "failed to open AF_PACKET raw socket for IS-IS (requires CAP_NET_RAW)",
            );
            return;
        }
        unsafe {
            let flags = libc::fcntl(fd, libc::F_GETFL, 0);
            libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }

        let mut iface_meta: HashMap<u32, (String, [u8; 6])> = HashMap::new();
        for ifn in isis.interface.keys() {
            let Ok(c) = std::ffi::CString::new(ifn.as_str()) else {
                continue;
            };
            let idx = unsafe { libc::if_nametoindex(c.as_ptr()) };
            if idx == 0 {
                continue;
            }
            let mac = std::fs::read_to_string(format!("/sys/class/net/{ifn}/address"))
                .ok()
                .and_then(|s| {
                    let parts: Vec<u8> = s
                        .trim()
                        .split(':')
                        .filter_map(|h| u8::from_str_radix(h, 16).ok())
                        .collect();
                    (parts.len() == 6).then(|| [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]])
                })
                .unwrap_or([0x02, 0x00, 0x00, 0x00, 0x00, (idx & 0xff) as u8]);
            for mcast in [ALL_L1_IS_MAC, ALL_L2_IS_MAC] {
                let mut mreq = PacketMreq {
                    mr_ifindex: idx as libc::c_int,
                    mr_type: PACKET_MR_MULTICAST,
                    mr_alen: 6,
                    mr_address: [mcast[0], mcast[1], mcast[2], mcast[3], mcast[4], mcast[5], 0, 0],
                };
                unsafe {
                    libc::setsockopt(
                        fd,
                        SOL_PACKET,
                        PACKET_ADD_MEMBERSHIP,
                        &mut mreq as *mut PacketMreq as *const libc::c_void,
                        std::mem::size_of::<PacketMreq>() as libc::socklen_t,
                    );
                }
            }
            iface_meta.insert(idx, (ifn.clone(), mac));
        }

        let send_frame = |ifidx: u32, frame: &[u8]| {
            let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
            sll.sll_family = libc::AF_PACKET as u16;
            sll.sll_ifindex = ifidx as i32;
            sll.sll_halen = 6;
            sll.sll_addr[..6].copy_from_slice(&frame[..6]);
            unsafe {
                libc::sendto(
                    fd,
                    frame.as_ptr() as *const libc::c_void,
                    frame.len(),
                    0,
                    &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                    std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
                );
            }
        };

        let levels: Vec<u8> = match level {
            IsisLevel::Level1 => vec![1],
            IsisLevel::Level2 => vec![2],
            IsisLevel::Level12 => vec![1, 2],
        };
        let circuit_type: u8 = match level {
            IsisLevel::Level1 => 1,
            IsisLevel::Level2 => 2,
            IsisLevel::Level12 => 3,
        };
        logger.log(
            SyslogLevel::Info,
            "isis",
            format!(
                "IS-IS started (sysid={}, level={}, metric_style={}, mt_ipv6={}, ifaces={})",
                format_system_id(&net.system_id),
                level.as_str(),
                metric_style,
                multi_topology,
                iface_meta.len()
            ),
        );

        let mut lsdb = IsisLsdb::default();
        // Keyed by (level, neighbor_sysid) -> (iface, ifidx, priority, mac, v4_addr, v6_addr, last_seen, hold_secs)
        let mut adjacencies: HashMap<(u8, [u8; 6]), (String, u32, u8, [u8; 6], Option<Ipv4Addr>, Option<Ipv6Addr>, Instant, u16)> =
            HashMap::new();
        let mut installed_v4: HashMap<String, Ipv4Addr> = HashMap::new();
        let mut installed_v6: HashMap<String, (Ipv6Addr, u32)> = HashMap::new();
        let mut lsp_seq = 1u32;
        let mut tick = 0u64;
        let mut rx_buf = [0u8; 2048];

        loop {
            let now = Instant::now();
            if tick % u64::from(min_hello_secs) == 0 {
                adjacencies.retain(|_, (_, _, _, _, _, _, seen, hold)| {
                    now.duration_since(*seen) < Duration::from_secs(u64::from(*hold).max(10))
                });

                // Gather local connected prefixes + interface addresses.
                let runtime = runtime_interface_addrs(&logger).await;
                let mut v4_pfxs = Vec::new();
                let mut v6_pfxs = Vec::new();
                let mut if_v4: HashMap<String, Vec<Ipv4Addr>> = HashMap::new();
                let mut if_v6: HashMap<String, Vec<Ipv6Addr>> = HashMap::new();
                for (ifn, cfg_addrs) in addressable_interfaces(&config) {
                    let metric = isis.interface.get(&ifn).map(|c| c.metric).unwrap_or(10);
                    for raw in cfg_addrs.iter().chain(runtime.get(&ifn).into_iter().flatten()) {
                        if let Some((ip, plen)) = parse_v4_cidr(raw) {
                            if_v4.entry(ifn.clone()).or_default().push(ip);
                            if isis.interface.contains_key(&ifn) {
                                v4_pfxs.push(IsisExtIpv4Prefix {
                                    metric,
                                    prefix: v4_network(ip, plen),
                                    prefix_len: plen,
                                });
                            }
                        } else if let Some((ip, plen)) = parse_v6_cidr(raw) {
                            if_v6.entry(ifn.clone()).or_default().push(ip);
                            if isis.interface.contains_key(&ifn)
                                && !ip.is_loopback()
                                && (ip.segments()[0] & 0xffc0) != 0xfe80
                            {
                                v6_pfxs.push(IsisIpv6Prefix {
                                    metric,
                                    prefix: v6_network(ip, plen),
                                    prefix_len: plen,
                                });
                            }
                        }
                    }
                }

                // Send IIH on non-passive interfaces.
                for (&ifidx, (ifn, mac)) in &iface_meta {
                    let Some(icfg) = isis.interface.get(ifn) else {
                        continue;
                    };
                    if icfg.passive {
                        continue;
                    }
                    let hold_time = icfg.hello_interval.saturating_mul(icfg.hello_multiplier).max(3);
                    let mut common_tlvs = vec![
                        IsisTlv::AreaAddresses(vec![net.area_addr.clone()]),
                        IsisTlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                    ];
                    if multi_topology {
                        common_tlvs.push(IsisTlv::MultiTopology(vec![MT_IPV4_UNICAST, MT_IPV6_UNICAST]));
                    }
                    if let Some(v4s) = if_v4.get(ifn) {
                        common_tlvs.push(IsisTlv::Ipv4InterfaceAddr(v4s.clone()));
                    }
                    if let Some(v6s) = if_v6.get(ifn) {
                        common_tlvs.push(IsisTlv::Ipv6InterfaceAddr(v6s.clone()));
                    }
                    if let Some(pw) = &password {
                        common_tlvs.push(IsisTlv::Authentication {
                            auth_type: 1,
                            data: pw.as_bytes().to_vec(),
                        });
                    }

                    if icfg.point_to_point {
                        let pdu = encode_isis_pdu(&IsisPdu::P2pIih {
                            circuit_type,
                            source_id: net.system_id,
                            hold_time,
                            local_circuit_id: (ifidx & 0xff) as u8,
                            tlvs: common_tlvs,
                        });
                        let frame = wrap_isis_llc_frame(ALL_L2_IS_MAC, *mac, &pdu);
                        send_frame(ifidx, &frame);
                    } else {
                        for &lvl in &levels {
                            let mut cands = vec![(icfg.priority, *mac, net.system_id)];
                            let mut seen_macs = Vec::new();
                            for (&(alvl, nsys), (_, aidx, aprio, amac, _, _, _, _)) in &adjacencies {
                                if alvl == lvl && *aidx == ifidx {
                                    cands.push((*aprio, *amac, nsys));
                                    seen_macs.push(*amac);
                                }
                            }
                            let dis = elect_isis_dis(&cands).unwrap_or(net.system_id);
                            let mut lan_id = [0u8; 7];
                            lan_id[..6].copy_from_slice(&dis);
                            lan_id[6] = (ifidx & 0xff).max(1) as u8;
                            let mut tlvs = common_tlvs.clone();
                            if !seen_macs.is_empty() {
                                tlvs.push(IsisTlv::IsNeighbors(seen_macs));
                            }
                            let pdu = encode_isis_pdu(&IsisPdu::LanIih {
                                level: lvl,
                                circuit_type,
                                source_id: net.system_id,
                                hold_time,
                                priority: icfg.priority,
                                lan_id,
                                tlvs,
                            });
                            let dst_mac = if lvl == 1 { ALL_L1_IS_MAC } else { ALL_L2_IS_MAC };
                            let frame = wrap_isis_llc_frame(dst_mac, *mac, &pdu);
                            send_frame(ifidx, &frame);
                        }
                    }
                }

                // Originate L1/L2 LSPs every 30s.
                if tick % 30 == 0 {
                    lsp_seq = lsp_seq.wrapping_add(1).max(1);
                    let mut local_lsp_id = [0u8; 8];
                    local_lsp_id[..6].copy_from_slice(&net.system_id);
                    for &lvl in &levels {
                        let mut ext_nbrs = Vec::new();
                        let mut mt_nbrs = Vec::new();
                        for (&(alvl, nsys), (aifn, _, _, _, _, _, _, _)) in &adjacencies {
                            if alvl == lvl {
                                let m = isis.interface.get(aifn).map(|c| c.metric).unwrap_or(10);
                                let mut nid = [0u8; 7];
                                nid[..6].copy_from_slice(&nsys);
                                let en = IsisExtNeighbor {
                                    neighbor_id: nid,
                                    metric: m,
                                };
                                ext_nbrs.push(en.clone());
                                if multi_topology {
                                    mt_nbrs.push((MT_IPV6_UNICAST, en));
                                }
                            }
                        }
                        let mut lsp_tlvs = vec![
                            IsisTlv::AreaAddresses(vec![net.area_addr.clone()]),
                            IsisTlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                        ];
                        if multi_topology {
                            lsp_tlvs.push(IsisTlv::MultiTopology(vec![MT_IPV4_UNICAST, MT_IPV6_UNICAST]));
                        }
                        if !ext_nbrs.is_empty() {
                            lsp_tlvs.push(IsisTlv::ExtendedIsReach(ext_nbrs));
                        }
                        if !mt_nbrs.is_empty() {
                            lsp_tlvs.push(IsisTlv::MtIsNeighbors(mt_nbrs));
                        }
                        if !v4_pfxs.is_empty() {
                            lsp_tlvs.push(IsisTlv::ExtendedIpv4Reach(v4_pfxs.clone()));
                        }
                        if !v6_pfxs.is_empty() {
                            lsp_tlvs.push(IsisTlv::Ipv6Reach(v6_pfxs.clone()));
                            if multi_topology {
                                lsp_tlvs.push(IsisTlv::MtIpv6Reach(
                                    v6_pfxs.iter().cloned().map(|p| (MT_IPV6_UNICAST, p)).collect(),
                                ));
                            }
                        }
                        if let Some(pw) = &password {
                            lsp_tlvs.push(IsisTlv::Authentication {
                                auth_type: 1,
                                data: pw.as_bytes().to_vec(),
                            });
                        }
                        lsdb.install_lsp(lvl, local_lsp_id, lsp_seq, 1200, &lsp_tlvs);
                        let pdu = encode_isis_pdu(&IsisPdu::Lsp {
                            level: lvl,
                            remaining_lifetime: 1200,
                            lsp_id: local_lsp_id,
                            seq_num: lsp_seq,
                            checksum: 0,
                            type_block: circuit_type,
                            tlvs: lsp_tlvs,
                        });
                        let dst_mac = if lvl == 1 { ALL_L1_IS_MAC } else { ALL_L2_IS_MAC };
                        for (&ifidx, (ifn, mac)) in &iface_meta {
                            if isis.interface.get(ifn).is_some_and(|c| !c.passive) {
                                let frame = wrap_isis_llc_frame(dst_mac, *mac, &pdu);
                                send_frame(ifidx, &frame);
                            }
                        }
                    }
                }
            }

            // Drain inbound Ethernet frames.
            let mut spf_dirty = false;
            for _ in 0..32 {
                let mut sll: libc::sockaddr_ll = unsafe { std::mem::zeroed() };
                let mut slen = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                let n = unsafe {
                    libc::recvfrom(
                        fd,
                        rx_buf.as_mut_ptr() as *mut libc::c_void,
                        rx_buf.len(),
                        0,
                        &mut sll as *mut libc::sockaddr_ll as *mut libc::sockaddr,
                        &mut slen,
                    )
                };
                if n <= 0 {
                    break;
                }
                let ifidx = sll.sll_ifindex as u32;
                let Some((ifn, _local_mac)) = iface_meta.get(&ifidx).cloned() else {
                    continue;
                };
                let Some((src_mac, pdu_bytes)) = unwrap_isis_llc_frame(&rx_buf[..n as usize]) else {
                    continue;
                };
                let Some(pdu) = decode_isis_pdu(pdu_bytes) else {
                    continue;
                };
                // Optional TLV 10 password check.
                if let Some(pw) = &password {
                    let tlvs = match &pdu {
                        IsisPdu::LanIih { tlvs, .. }
                        | IsisPdu::P2pIih { tlvs, .. }
                        | IsisPdu::Lsp { tlvs, .. }
                        | IsisPdu::Csnp { tlvs, .. }
                        | IsisPdu::Psnp { tlvs, .. } => tlvs,
                    };
                    let authed = tlvs.iter().any(|t| {
                        matches!(t, IsisTlv::Authentication { data, .. } if data == pw.as_bytes())
                    });
                    if !authed {
                        continue;
                    }
                }
                match pdu {
                    IsisPdu::LanIih {
                        level: lvl,
                        source_id,
                        hold_time,
                        priority,
                        tlvs,
                        ..
                    } => {
                        if source_id == net.system_id {
                            continue;
                        }
                        let v4 = tlvs.iter().find_map(|t| match t {
                            IsisTlv::Ipv4InterfaceAddr(v) => v.first().copied(),
                            _ => None,
                        });
                        let v6 = tlvs.iter().find_map(|t| match t {
                            IsisTlv::Ipv6InterfaceAddr(v) => v.first().copied(),
                            _ => None,
                        });
                        adjacencies.insert(
                            (lvl, source_id),
                            (ifn, ifidx, priority, src_mac, v4, v6, now, hold_time),
                        );
                    }
                    IsisPdu::P2pIih {
                        source_id,
                        hold_time,
                        tlvs,
                        ..
                    } => {
                        if source_id == net.system_id {
                            continue;
                        }
                        let v4 = tlvs.iter().find_map(|t| match t {
                            IsisTlv::Ipv4InterfaceAddr(v) => v.first().copied(),
                            _ => None,
                        });
                        let v6 = tlvs.iter().find_map(|t| match t {
                            IsisTlv::Ipv6InterfaceAddr(v) => v.first().copied(),
                            _ => None,
                        });
                        for &lvl in &levels {
                            adjacencies.insert(
                                (lvl, source_id),
                                (ifn.clone(), ifidx, 64, src_mac, v4, v6, now, hold_time),
                            );
                        }
                    }
                    IsisPdu::Lsp {
                        level: lvl,
                        remaining_lifetime,
                        lsp_id,
                        seq_num,
                        tlvs,
                        ..
                    } => {
                        if lsdb.install_lsp(lvl, lsp_id, seq_num, remaining_lifetime, &tlvs) {
                            spf_dirty = true;
                        }
                    }
                    _ => {}
                }
            }

            if spf_dirty || tick % 15 == 0 {
                let mut desired_v4: HashMap<String, Ipv4Addr> = HashMap::new();
                let mut desired_v6: HashMap<String, (Ipv6Addr, u32)> = HashMap::new();
                let mut route_statuses = Vec::new();
                for &lvl in &levels {
                    for ((pfx, plen), (metric, hop_sys)) in lsdb.compute_spf_v4(lvl, net.system_id) {
                        if let Some((_, _, _, _, Some(gw), _, _, _)) = adjacencies.get(&(lvl, hop_sys)) {
                            let pfx_s = format!("{pfx}/{plen}");
                            desired_v4.insert(pfx_s.clone(), *gw);
                            route_statuses.push(IsisRouteStatus {
                                prefix: pfx_s,
                                next_hop: gw.to_string(),
                                level: lvl,
                                metric,
                            });
                        }
                    }
                    for ((pfx, plen), (metric, hop_sys)) in
                        lsdb.compute_spf_v6(lvl, net.system_id, multi_topology)
                    {
                        if let Some((_, aidx, _, _, _, Some(gw6), _, _)) = adjacencies.get(&(lvl, hop_sys)) {
                            let pfx_s = format!("{pfx}/{plen}");
                            desired_v6.insert(pfx_s.clone(), (*gw6, *aidx));
                            route_statuses.push(IsisRouteStatus {
                                prefix: pfx_s,
                                next_hop: gw6.to_string(),
                                level: lvl,
                                metric,
                            });
                        }
                    }
                }
                for (pfx, gw) in &installed_v4 {
                    if desired_v4.get(pfx) != Some(gw) {
                        let _ = bramble_dataplane::withdraw_dynamic_route_async(
                            pfx,
                            IpAddr::V4(*gw),
                            bramble_dataplane::RTPROT_ISIS,
                        )
                        .await;
                    }
                }
                for (pfx, gw) in &desired_v4 {
                    if installed_v4.get(pfx) != Some(gw) {
                        let _ = bramble_dataplane::install_dynamic_route_async(
                            pfx,
                            IpAddr::V4(*gw),
                            bramble_dataplane::RTPROT_ISIS,
                        )
                        .await;
                    }
                }
                installed_v4 = desired_v4;

                for (pfx, (gw6, _)) in &installed_v6 {
                    if desired_v6.get(pfx).map(|(g, _)| g) != Some(gw6) {
                        let _ = bramble_dataplane::withdraw_dynamic_route_async(
                            pfx,
                            IpAddr::V6(*gw6),
                            bramble_dataplane::RTPROT_ISIS,
                        )
                        .await;
                    }
                }
                for (pfx, (gw6, oif)) in &desired_v6 {
                    if installed_v6.get(pfx) != Some(&(*gw6, *oif)) {
                        let _ = bramble_dataplane::install_dynamic_route_on_iface_async(
                            pfx,
                            IpAddr::V6(*gw6),
                            bramble_dataplane::RTPROT_ISIS,
                            Some(*oif),
                        )
                        .await;
                    }
                }
                installed_v6 = desired_v6;

                let mut adj_statuses: Vec<IsisAdjacencyStatus> = adjacencies
                    .iter()
                    .map(|(&(lvl, sys), (ifn, _, prio, _, _, _, _, _))| IsisAdjacencyStatus {
                        system_id: format_system_id(&sys),
                        interface: ifn.clone(),
                        level: lvl,
                        state: "Up".into(),
                        priority: *prio,
                    })
                    .collect();
                adj_statuses.sort_by(|a, b| a.system_id.cmp(&b.system_id));
                route_statuses.sort_by(|a, b| a.prefix.cmp(&b.prefix));
                status.set_isis(adj_statuses, route_statuses);
            }

            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

pub fn format_isis_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.isis_adjacencies.is_empty() && snap.isis_routes.is_empty() {
        return "No IS-IS adjacencies or learned routes.\n".into();
    }
    let mut out = String::new();
    let _ = writeln!(out, "IS-IS Adjacencies ({}):", snap.isis_adjacencies.len());
    for a in &snap.isis_adjacencies {
        let _ = writeln!(
            out,
            "  {:<16} if={:<10} L{}  state={:<6} prio={}",
            a.system_id, a.interface, a.level, a.state, a.priority
        );
    }
    let _ = writeln!(out, "IS-IS Routes ({}):", snap.isis_routes.len());
    for r in &snap.isis_routes {
        let _ = writeln!(
            out,
            "  {:<34} via {:<30} L{} metric={}",
            r.prefix, r.next_hop, r.level, r.metric
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn isis_net_parse_pdu_codec_fletcher16_and_llc_frame() {
        let net = parse_isis_net("49.0001.1921.6800.1001.00").expect("valid ISO NET");
        assert_eq!(net.area_addr, vec![0x49, 0x00, 0x01]);
        assert_eq!(net.system_id, [0x19, 0x21, 0x68, 0x00, 0x10, 0x01]);
        assert_eq!(net.nsel, 0x00);
        assert_eq!(format_system_id(&net.system_id), "1921.6800.1001");

        let mut lsp_id = [0u8; 8];
        lsp_id[..6].copy_from_slice(&net.system_id);
        let lsp = IsisPdu::Lsp {
            level: 2,
            remaining_lifetime: 1200,
            lsp_id,
            seq_num: 5,
            checksum: 0,
            type_block: 3,
            tlvs: vec![
                IsisTlv::AreaAddresses(vec![net.area_addr.clone()]),
                IsisTlv::ProtocolsSupported(vec![NLPID_IPV4, NLPID_IPV6]),
                IsisTlv::MultiTopology(vec![MT_IPV4_UNICAST, MT_IPV6_UNICAST]),
                IsisTlv::ExtendedIpv4Reach(vec![IsisExtIpv4Prefix {
                    metric: 10,
                    prefix: Ipv4Addr::new(10, 50, 0, 0),
                    prefix_len: 16,
                }]),
                IsisTlv::MtIpv6Reach(vec![(
                    MT_IPV6_UNICAST,
                    IsisIpv6Prefix {
                        metric: 10,
                        prefix: "2001:db8:50::".parse().unwrap(),
                        prefix_len: 48,
                    },
                )]),
            ],
        };
        let raw = encode_isis_pdu(&lsp);
        assert!(verify_isis_fletcher16(&raw[12..]), "ISO 10589 Fletcher-16 must verify");

        let frame = wrap_isis_llc_frame(ALL_L2_IS_MAC, [0x02, 1, 2, 3, 4, 5], &raw);
        let (src_mac, inner) = unwrap_isis_llc_frame(&frame).expect("valid 802.3 LLC IS-IS frame");
        assert_eq!(src_mac, [0x02, 1, 2, 3, 4, 5]);
        let dec = decode_isis_pdu(inner).expect("valid IS-IS LSP");
        match dec {
            IsisPdu::Lsp { level, seq_num, tlvs, .. } => {
                assert_eq!(level, 2);
                assert_eq!(seq_num, 5);
                assert_eq!(tlvs.len(), 5);
            }
            other => panic!("expected Lsp, got {other:?}"),
        }
    }

    #[test]
    fn isis_dis_election_and_multi_topology_dual_stack_spf() {
        let r1 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
        let r2 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x02];
        let r3 = [0x00, 0x00, 0x00, 0x00, 0x00, 0x03];

        // DIS election: priority wins, MAC tie-breaks.
        assert_eq!(
            elect_isis_dis(&[
                (64, [0, 0, 0, 0, 0, 1], r1),
                (100, [0, 0, 0, 0, 0, 2], r2),
                (100, [0, 0, 0, 0, 0, 9], r3),
            ]),
            Some(r3)
        );

        let mut lsdb = IsisLsdb::default();
        let make_lsp_id = |s: [u8; 6]| [s[0], s[1], s[2], s[3], s[4], s[5], 0, 0];
        let make_nid = |s: [u8; 6]| [s[0], s[1], s[2], s[3], s[4], s[5], 0];

        // Topology: R1 --(10)--> R2 --(10)--> R3, and R1 --(50)--> R3 (direct slow link).
        // For MT-ID=2 (IPv6), R1 --(5)--> R3 is preferred directly!
        lsdb.install_lsp(
            2,
            make_lsp_id(r1),
            1,
            1200,
            &[
                IsisTlv::ExtendedIsReach(vec![
                    IsisExtNeighbor { neighbor_id: make_nid(r2), metric: 10 },
                    IsisExtNeighbor { neighbor_id: make_nid(r3), metric: 50 },
                ]),
                IsisTlv::MtIsNeighbors(vec![
                    (MT_IPV6_UNICAST, IsisExtNeighbor { neighbor_id: make_nid(r2), metric: 100 }),
                    (MT_IPV6_UNICAST, IsisExtNeighbor { neighbor_id: make_nid(r3), metric: 5 }),
                ]),
            ],
        );
        lsdb.install_lsp(
            2,
            make_lsp_id(r2),
            1,
            1200,
            &[IsisTlv::ExtendedIsReach(vec![
                IsisExtNeighbor { neighbor_id: make_nid(r3), metric: 10 },
            ])],
        );
        lsdb.install_lsp(
            2,
            make_lsp_id(r3),
            1,
            1200,
            &[
                IsisTlv::ExtendedIpv4Reach(vec![IsisExtIpv4Prefix {
                    metric: 10,
                    prefix: Ipv4Addr::new(10, 99, 0, 0),
                    prefix_len: 24,
                }]),
                IsisTlv::MtIpv6Reach(vec![(
                    MT_IPV6_UNICAST,
                    IsisIpv6Prefix {
                        metric: 10,
                        prefix: "2001:db8:99::".parse().unwrap(),
                        prefix_len: 48,
                    },
                )]),
            ],
        );

        let v4 = lsdb.compute_spf_v4(2, r1);
        assert_eq!(
            v4.get(&(Ipv4Addr::new(10, 99, 0, 0), 24)),
            Some(&(30, r2)),
            "IPv4 SPF should route via R2 (cost 10+10+10=30 < 60)"
        );

        let v6 = lsdb.compute_spf_v6(2, r1, true);
        assert_eq!(
            v6.get(&("2001:db8:99::".parse().unwrap(), 48)),
            Some(&(15, r3)),
            "RFC 5120 MT-ID=2 IPv6 SPF should route directly via R3 (cost 5+10=15)"
        );
    }
}
