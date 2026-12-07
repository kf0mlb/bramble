//! Pure-Rust NHRP (RFC 2332, IP protocol 54) Next Hop Resolution Protocol daemon
//! for dynamic multipoint GRE/IPsec overlays (DMVPN-style hub-and-spoke & spoke-to-spoke shortcuts).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::multicast::internet_checksum;
use crate::routing_proto::{DynamicRoutingStatus, NhrpEntryStatus};
use crate::syslog::LogRingBuffer;

pub const IPPROTO_NHRP: i32 = 54;
pub const NHRP_VERSION: u8 = 1;
pub const NHRP_AFN_IPV4: u16 = 1;
pub const NHRP_PROTO_IPV4: u16 = 0x0800;

pub const NHRP_TYPE_RES_REQ: u8 = 1;
pub const NHRP_TYPE_RES_REP: u8 = 2;
pub const NHRP_TYPE_REG_REQ: u8 = 3;
pub const NHRP_TYPE_REG_REP: u8 = 4;
pub const NHRP_TYPE_PURGE_REQ: u8 = 5;
pub const NHRP_TYPE_PURGE_REP: u8 = 6;
pub const NHRP_TYPE_ERR_IND: u8 = 7;
pub const NHRP_TYPE_TRAFFIC_IND: u8 = 8;

pub const NHRP_EXT_END: u16 = 0x0000;
pub const NHRP_EXT_AUTH: u16 = 0x0007;

pub const NHRP_CIE_SUCCESS: u8 = 0;
pub const NHRP_CIE_NO_BINDING: u8 = 12;

/// RFC 2332 Client Information Entry (CIE).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NhrpCie {
    pub code: u8,
    pub prefix_len: u8,
    pub mtu: u16,
    pub holdtime: u16,
    pub client_nbma: Option<Ipv4Addr>,
    pub client_proto: Option<Ipv4Addr>,
}

/// RFC 2332 NHRP Packet (Fixed Header + Mandatory Part + CIEs + optional Auth Extension).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NhrpPacket {
    pub ptype: u8,
    pub hop_count: u8,
    pub request_id: u32,
    pub flags: u16,
    pub src_nbma: Ipv4Addr,
    pub src_proto: Ipv4Addr,
    pub dst_proto: Ipv4Addr,
    pub cies: Vec<NhrpCie>,
    pub auth_key: Option<Vec<u8>>,
}

pub fn encode_nhrp_packet(pkt: &NhrpPacket) -> Vec<u8> {
    let mut mandatory = Vec::new();
    mandatory.extend_from_slice(&pkt.request_id.to_be_bytes());
    mandatory.extend_from_slice(&pkt.flags.to_be_bytes());
    // Mandatory addresses (IPv4 4+4+4)
    mandatory.extend_from_slice(&pkt.src_nbma.octets());
    mandatory.extend_from_slice(&pkt.src_proto.octets());
    mandatory.extend_from_slice(&pkt.dst_proto.octets());
    for cie in &pkt.cies {
        mandatory.push(cie.code);
        mandatory.push(cie.prefix_len);
        mandatory.extend_from_slice(&0u16.to_be_bytes()); // unused
        mandatory.extend_from_slice(&cie.mtu.to_be_bytes());
        mandatory.extend_from_slice(&cie.holdtime.to_be_bytes());
        mandatory.push(if cie.client_nbma.is_some() { 4 } else { 0 });
        mandatory.push(0); // subaddr len
        mandatory.push(if cie.client_proto.is_some() { 4 } else { 0 });
        mandatory.push(0); // preference
        if let Some(nbma) = cie.client_nbma {
            mandatory.extend_from_slice(&nbma.octets());
        }
        if let Some(proto) = cie.client_proto {
            mandatory.extend_from_slice(&proto.octets());
        }
    }

    let mut exts = Vec::new();
    if let Some(key) = &pkt.auth_key {
        let ext_type: u16 = 0x8000 | NHRP_EXT_AUTH; // Compulsory bit set
        exts.extend_from_slice(&ext_type.to_be_bytes());
        let payload_len = (4 + key.len()) as u16;
        exts.extend_from_slice(&payload_len.to_be_bytes());
        exts.extend_from_slice(&0u32.to_be_bytes()); // SPI / reserved
        exts.extend_from_slice(key);
        // End-of-extensions marker
        exts.extend_from_slice(&(0x8000u16 | NHRP_EXT_END).to_be_bytes());
        exts.extend_from_slice(&0u16.to_be_bytes());
    }

    let ext_offset: u16 = if exts.is_empty() {
        0
    } else {
        (20 + mandatory.len()) as u16
    };
    let total_len = (20 + mandatory.len() + exts.len()) as u16;

    let mut out = Vec::with_capacity(usize::from(total_len));
    // Fixed header (20 bytes, RFC 2332 §5.1)
    out.extend_from_slice(&NHRP_AFN_IPV4.to_be_bytes());
    out.extend_from_slice(&NHRP_PROTO_IPV4.to_be_bytes());
    out.extend_from_slice(&[0u8; 5]); // SNAP
    out.push(pkt.hop_count);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder at [12..14]
    out.extend_from_slice(&ext_offset.to_be_bytes());
    out.push(NHRP_VERSION);
    out.push(pkt.ptype);
    out.push(4); // src NBMA addr len
    out.push(0); // src NBMA subaddr len
    out.extend_from_slice(&mandatory);
    out.extend_from_slice(&exts);

    let csum = internet_checksum(&out);
    out[12..14].copy_from_slice(&csum.to_be_bytes());
    out
}

pub fn decode_nhrp_packet(raw: &[u8]) -> Option<NhrpPacket> {
    if raw.len() < 38 || raw[16] != NHRP_VERSION {
        return None;
    }
    let total_len = usize::from(u16::from_be_bytes([raw[10], raw[11]])).min(raw.len());
    if total_len < 38 {
        return None;
    }
    let ext_offset = usize::from(u16::from_be_bytes([raw[14], raw[15]]));
    let hop_count = raw[9];
    let ptype = raw[17];
    let request_id = u32::from_be_bytes([raw[20], raw[21], raw[22], raw[23]]);
    let flags = u16::from_be_bytes([raw[24], raw[25]]);
    let src_nbma = Ipv4Addr::new(raw[26], raw[27], raw[28], raw[29]);
    let src_proto = Ipv4Addr::new(raw[30], raw[31], raw[32], raw[33]);
    let dst_proto = Ipv4Addr::new(raw[34], raw[35], raw[36], raw[37]);

    let mand_end = if ext_offset >= 38 && ext_offset <= total_len {
        ext_offset
    } else {
        total_len
    };
    let mut off = 38;
    let mut cies = Vec::new();
    while off + 12 <= mand_end {
        let code = raw[off];
        let prefix_len = raw[off + 1];
        let mtu = u16::from_be_bytes([raw[off + 4], raw[off + 5]]);
        let holdtime = u16::from_be_bytes([raw[off + 6], raw[off + 7]]);
        let nbma_len = usize::from(raw[off + 8]);
        let sub_len = usize::from(raw[off + 9]);
        let proto_len = usize::from(raw[off + 10]);
        off += 12;
        if off + nbma_len + sub_len + proto_len > mand_end {
            break;
        }
        let client_nbma = if nbma_len == 4 {
            Some(Ipv4Addr::new(raw[off], raw[off + 1], raw[off + 2], raw[off + 3]))
        } else {
            None
        };
        off += nbma_len + sub_len;
        let client_proto = if proto_len == 4 {
            Some(Ipv4Addr::new(raw[off], raw[off + 1], raw[off + 2], raw[off + 3]))
        } else {
            None
        };
        off += proto_len;
        cies.push(NhrpCie {
            code,
            prefix_len,
            mtu,
            holdtime,
            client_nbma,
            client_proto,
        });
    }

    let mut auth_key = None;
    if ext_offset >= 38 && ext_offset < total_len {
        let mut eoff = ext_offset;
        while eoff + 4 <= total_len {
            let etype = u16::from_be_bytes([raw[eoff], raw[eoff + 1]]) & 0x3fff;
            let elen = usize::from(u16::from_be_bytes([raw[eoff + 2], raw[eoff + 3]]));
            eoff += 4;
            if etype == NHRP_EXT_END || eoff + elen > total_len {
                break;
            }
            if etype == NHRP_EXT_AUTH && elen >= 4 {
                auth_key = Some(raw[eoff + 4..eoff + elen].to_vec());
            }
            eoff += elen;
        }
    }

    Some(NhrpPacket {
        ptype,
        hop_count,
        request_id,
        flags,
        src_nbma,
        src_proto,
        dst_proto,
        cies,
        auth_key,
    })
}

#[derive(Debug, Clone)]
pub struct NhrpBinding {
    pub interface: String,
    pub network_id: u32,
    pub protocol_ip: Ipv4Addr,
    pub nbma_ip: Ipv4Addr,
    pub is_static: bool,
    pub expires_at: Option<Instant>,
}

/// Pure-Rust NHRP (RFC 2332) NHS & spoke resolution cache.
#[derive(Debug, Default)]
pub struct NhrpCache {
    pub bindings: BTreeMap<(u32, Ipv4Addr), NhrpBinding>,
}

impl NhrpCache {
    pub fn insert_static(&mut self, iface: &str, network_id: u32, proto: Ipv4Addr, nbma: Ipv4Addr) {
        self.bindings.insert(
            (network_id, proto),
            NhrpBinding {
                interface: iface.to_owned(),
                network_id,
                protocol_ip: proto,
                nbma_ip: nbma,
                is_static: true,
                expires_at: None,
            },
        );
    }

    /// Handle an inbound NHRP Registration, Resolution, or Purge Request and build the reply PDU.
    pub fn handle_request(
        &mut self,
        iface: &str,
        network_id: u32,
        default_holdtime: u16,
        expected_auth: Option<&[u8]>,
        req: &NhrpPacket,
        now: Instant,
    ) -> Option<NhrpPacket> {
        if let Some(exp) = expected_auth
            && req.auth_key.as_deref() != Some(exp)
        {
            return None;
        }
        match req.ptype {
            NHRP_TYPE_REG_REQ => {
                let hold = req
                    .cies
                    .first()
                    .map(|c| c.holdtime)
                    .filter(|&h| h > 0)
                    .unwrap_or(default_holdtime);
                let client_proto = req
                    .cies
                    .first()
                    .and_then(|c| c.client_proto)
                    .unwrap_or(req.src_proto);
                let client_nbma = req
                    .cies
                    .first()
                    .and_then(|c| c.client_nbma)
                    .unwrap_or(req.src_nbma);
                self.bindings.insert(
                    (network_id, client_proto),
                    NhrpBinding {
                        interface: iface.to_owned(),
                        network_id,
                        protocol_ip: client_proto,
                        nbma_ip: client_nbma,
                        is_static: false,
                        expires_at: Some(now + Duration::from_secs(u64::from(hold))),
                    },
                );
                Some(NhrpPacket {
                    ptype: NHRP_TYPE_REG_REP,
                    hop_count: 16,
                    request_id: req.request_id,
                    flags: req.flags,
                    src_nbma: req.src_nbma,
                    src_proto: req.src_proto,
                    dst_proto: req.dst_proto,
                    cies: vec![NhrpCie {
                        code: NHRP_CIE_SUCCESS,
                        prefix_len: 32,
                        mtu: 1400,
                        holdtime: hold,
                        client_nbma: Some(client_nbma),
                        client_proto: Some(client_proto),
                    }],
                    auth_key: expected_auth.map(|a| a.to_vec()),
                })
            }
            NHRP_TYPE_RES_REQ => {
                let cie = if let Some(b) = self.bindings.get(&(network_id, req.dst_proto)) {
                    NhrpCie {
                        code: NHRP_CIE_SUCCESS,
                        prefix_len: 32,
                        mtu: 1400,
                        holdtime: default_holdtime,
                        client_nbma: Some(b.nbma_ip),
                        client_proto: Some(b.protocol_ip),
                    }
                } else {
                    NhrpCie {
                        code: NHRP_CIE_NO_BINDING,
                        prefix_len: 32,
                        mtu: 0,
                        holdtime: 0,
                        client_nbma: None,
                        client_proto: None,
                    }
                };
                Some(NhrpPacket {
                    ptype: NHRP_TYPE_RES_REP,
                    hop_count: 16,
                    request_id: req.request_id,
                    flags: req.flags,
                    src_nbma: req.src_nbma,
                    src_proto: req.src_proto,
                    dst_proto: req.dst_proto,
                    cies: vec![cie],
                    auth_key: expected_auth.map(|a| a.to_vec()),
                })
            }
            NHRP_TYPE_PURGE_REQ => {
                self.bindings.remove(&(network_id, req.src_proto));
                Some(NhrpPacket {
                    ptype: NHRP_TYPE_PURGE_REP,
                    hop_count: 16,
                    request_id: req.request_id,
                    flags: req.flags,
                    src_nbma: req.src_nbma,
                    src_proto: req.src_proto,
                    dst_proto: req.dst_proto,
                    cies: vec![NhrpCie {
                        code: NHRP_CIE_SUCCESS,
                        prefix_len: 32,
                        mtu: 0,
                        holdtime: 0,
                        client_nbma: None,
                        client_proto: Some(req.src_proto),
                    }],
                    auth_key: expected_auth.map(|a| a.to_vec()),
                })
            }
            _ => None,
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.bindings.retain(|_, b| match b.expires_at {
            Some(exp) => now < exp,
            None => true,
        });
    }

    pub fn status_snapshot(&self) -> Vec<NhrpEntryStatus> {
        self.bindings
            .values()
            .map(|b| NhrpEntryStatus {
                interface: b.interface.clone(),
                network_id: b.network_id,
                protocol_ip: b.protocol_ip.to_string(),
                nbma_ip: b.nbma_ip.to_string(),
                entry_type: if b.is_static { "static".into() } else { "dynamic".into() },
            })
            .collect()
    }
}

/// Run the background NHRP (RFC 2332, IP proto 54) daemon.
pub async fn run_nhrp_daemon(config: Config, status: DynamicRoutingStatus, logger: LogRingBuffer) {
    let nhrp = &config.routing.nhrp;
    if !nhrp.enable || nhrp.interface.is_empty() {
        return;
    }

    let mut cache = NhrpCache::default();
    for (ifn, ncfg) in &nhrp.interface {
        let _ = (ncfg.holdtime, &ncfg.nhs, &ncfg.authentication, ncfg.redirect, ncfg.shortcut);
        for (proto_s, nbma_s) in &ncfg.map {
            if let (Ok(p), Ok(n)) = (proto_s.parse::<Ipv4Addr>(), nbma_s.parse::<Ipv4Addr>()) {
                cache.insert_static(ifn, ncfg.network_id, p, n);
            }
        }
    }
    status.set_nhrp(cache.status_snapshot());
    logger.log(
        SyslogLevel::Info,
        "nhrp",
        format!(
            "NHRP (RFC 2332) started on {} interface(s) ({} static mappings)",
            nhrp.interface.len(),
            cache.bindings.len()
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

        let sock = match Socket::new(
            Domain::IPV4,
            Type::from(libc::SOCK_RAW),
            Some(Protocol::from(IPPROTO_NHRP)),
        ) {
            Ok(s) => {
                let _ = s.set_nonblocking(true);
                s
            }
            Err(e) => {
                logger.log(
                    SyslogLevel::Warning,
                    "nhrp",
                    format!("failed to open IPPROTO_NHRP raw socket: {e}"),
                );
                return;
            }
        };

        let mut req_id = 1u32;
        let mut tick = 0u64;
        loop {
            let now = Instant::now();
            cache.expire(now);

            // Spoke periodic Registration Requests to configured NHS peers.
            if tick % 30 == 0 {
                for (ifn, ncfg) in &nhrp.interface {
                    let local_nbma = config
                        .interfaces
                        .tunnel
                        .get(ifn)
                        .and_then(|t| t.local_ip.as_deref())
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    let local_proto = config
                        .interfaces
                        .tunnel
                        .get(ifn)
                        .and_then(|t| t.address.first())
                        .and_then(|a| a.split('/').next())
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                        .unwrap_or(Ipv4Addr::UNSPECIFIED);
                    for nhs_s in &ncfg.nhs {
                        if let Ok(nhs_proto) = nhs_s.parse::<Ipv4Addr>() {
                            let target_nbma = ncfg
                                .map
                                .get(nhs_s)
                                .and_then(|s| s.parse::<Ipv4Addr>().ok())
                                .unwrap_or(nhs_proto);
                            let reg = NhrpPacket {
                                ptype: NHRP_TYPE_REG_REQ,
                                hop_count: 16,
                                request_id: req_id,
                                flags: 0x8000, // Unique bit
                                src_nbma: local_nbma,
                                src_proto: local_proto,
                                dst_proto: nhs_proto,
                                cies: vec![NhrpCie {
                                    code: 0,
                                    prefix_len: 32,
                                    mtu: 1400,
                                    holdtime: ncfg.holdtime,
                                    client_nbma: Some(local_nbma),
                                    client_proto: Some(local_proto),
                                }],
                                auth_key: ncfg.authentication.as_ref().map(|a| a.as_bytes().to_vec()),
                            };
                            req_id = req_id.wrapping_add(1).max(1);
                            let raw = encode_nhrp_packet(&reg);
                            let dst = std::net::SocketAddrV4::new(target_nbma, 0);
                            let _ = sock.send_to(&raw, &dst.into());
                        }
                    }
                }
            }

            let mut ubuf: [std::mem::MaybeUninit<u8>; 2048] =
                unsafe { std::mem::MaybeUninit::uninit().assume_init() };
            if let Ok((n, src)) = sock.recv_from(&mut ubuf)
                && n > 20
            {
                let slice = unsafe { std::slice::from_raw_parts(ubuf.as_ptr() as *const u8, n) };
                let ihl = usize::from(slice[0] & 0x0f) * 4;
                if ihl < n
                    && let Some(pkt) = decode_nhrp_packet(&slice[ihl..n])
                {
                    if let Some((ifn, ncfg)) = nhrp.interface.iter().next() {
                        if let Some(reply) = cache.handle_request(
                            ifn,
                            ncfg.network_id,
                            ncfg.holdtime,
                            ncfg.authentication.as_deref().map(str::as_bytes),
                            &pkt,
                            now,
                        ) {
                            let bytes = encode_nhrp_packet(&reply);
                            let _ = sock.send_to(&bytes, &src);
                            status.set_nhrp(cache.status_snapshot());
                        }
                    }
                }
            }

            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

pub fn format_nhrp_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.nhrp_entries.is_empty() {
        return "No NHRP cache entries.\n".into();
    }
    let mut out = format!(
        "{:<12} {:<8} {:<16} {:<16} {}\n",
        "Interface", "Net-ID", "Overlay IP", "NBMA IP", "Type"
    );
    for e in &snap.nhrp_entries {
        let _ = writeln!(
            out,
            "{:<12} {:<8} {:<16} {:<16} {}",
            e.interface, e.network_id, e.protocol_ip, e.nbma_ip, e.entry_type
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nhrp_rfc2332_codec_checksum_and_nhs_registration_resolution_purge() {
        let spoke_nbma = Ipv4Addr::new(198, 51, 100, 22);
        let spoke_proto = Ipv4Addr::new(10, 255, 0, 22);
        let hub_proto = Ipv4Addr::new(10, 255, 0, 1);

        let reg = NhrpPacket {
            ptype: NHRP_TYPE_REG_REQ,
            hop_count: 16,
            request_id: 77,
            flags: 0x8000,
            src_nbma: spoke_nbma,
            src_proto: spoke_proto,
            dst_proto: hub_proto,
            cies: vec![NhrpCie {
                code: 0,
                prefix_len: 32,
                mtu: 1400,
                holdtime: 300,
                client_nbma: Some(spoke_nbma),
                client_proto: Some(spoke_proto),
            }],
            auth_key: Some(b"dmvpn-secret".to_vec()),
        };
        let wire = encode_nhrp_packet(&reg);
        assert_eq!(internet_checksum(&wire), 0, "NHRP RFC 1071 checksum must verify");
        let dec = decode_nhrp_packet(&wire).expect("valid NHRP packet");
        assert_eq!(dec, reg);

        let mut cache = NhrpCache::default();
        let t0 = Instant::now();
        // Wrong auth key must be rejected.
        assert!(cache.handle_request("gre0", 1, 300, Some(b"wrong"), &dec, t0).is_none());
        // Valid auth registers spoke and returns Registration Reply (code 0).
        let rep = cache
            .handle_request("gre0", 1, 300, Some(b"dmvpn-secret"), &dec, t0)
            .expect("registration reply");
        assert_eq!(rep.ptype, NHRP_TYPE_REG_REP);
        assert_eq!(rep.cies[0].code, NHRP_CIE_SUCCESS);

        // Resolution Request from another spoke resolves spoke_proto -> spoke_nbma.
        let res_req = NhrpPacket {
            ptype: NHRP_TYPE_RES_REQ,
            hop_count: 16,
            request_id: 78,
            flags: 0,
            src_nbma: Ipv4Addr::new(198, 51, 100, 33),
            src_proto: Ipv4Addr::new(10, 255, 0, 33),
            dst_proto: spoke_proto,
            cies: Vec::new(),
            auth_key: Some(b"dmvpn-secret".to_vec()),
        };
        let res_rep = cache
            .handle_request("gre0", 1, 300, Some(b"dmvpn-secret"), &res_req, t0)
            .expect("resolution reply");
        assert_eq!(res_rep.ptype, NHRP_TYPE_RES_REP);
        assert_eq!(res_rep.cies[0].client_nbma, Some(spoke_nbma));

        // Purge removes the dynamic binding.
        let purge = NhrpPacket {
            ptype: NHRP_TYPE_PURGE_REQ,
            ..reg
        };
        let p_rep = cache
            .handle_request("gre0", 1, 300, Some(b"dmvpn-secret"), &purge, t0)
            .expect("purge reply");
        assert_eq!(p_rep.ptype, NHRP_TYPE_PURGE_REP);
        assert!(cache.bindings.is_empty());
    }
}
