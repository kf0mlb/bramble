//! Pure-Rust RSVP-TE (RFC 3209 / RFC 2205, IP protocol 46) MPLS Traffic Engineering
//! signaling daemon (Path, Resv, PathTear, ResvTear, PathErr, ERO, RRO, Label Request/Label).

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::Ipv4Addr;
use std::time::Duration;

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;

use crate::multicast::internet_checksum;
use crate::routing_proto::{DynamicRoutingStatus, RsvpLspStatus};
use crate::syslog::LogRingBuffer;

pub const IPPROTO_RSVP: i32 = 46;
pub const RSVP_VERSION: u8 = 1;

pub const RSVP_TYPE_PATH: u8 = 1;
pub const RSVP_TYPE_RESV: u8 = 2;
pub const RSVP_TYPE_PATH_ERR: u8 = 3;
pub const RSVP_TYPE_PATH_TEAR: u8 = 5;
pub const RSVP_TYPE_RESV_TEAR: u8 = 6;

pub const CLASS_SESSION: u8 = 1;
pub const CLASS_RSVP_HOP: u8 = 3;
pub const CLASS_TIME_VALUES: u8 = 5;
pub const CLASS_SENDER_TEMPLATE: u8 = 11;
pub const CLASS_LABEL: u8 = 16;
pub const CLASS_LABEL_REQUEST: u8 = 19;
pub const CLASS_ERO: u8 = 20;
pub const CLASS_RRO: u8 = 21;
pub const CLASS_SESSION_ATTR: u8 = 207;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RsvpObject {
    /// RFC 3209 §4.6.1.1 LSP_TUNNEL_IPv4 SESSION (Class 1, C-Type 7).
    Session {
        dest: Ipv4Addr,
        tunnel_id: u16,
        ext_tunnel_id: Ipv4Addr,
    },
    RsvpHop {
        hop_ip: Ipv4Addr,
        lih: u32,
    },
    TimeValues {
        refresh_ms: u32,
    },
    /// RFC 3209 §4.6.2.1 LSP_TUNNEL_IPv4 SENDER_TEMPLATE (Class 11, C-Type 7).
    SenderTemplate {
        sender_ip: Ipv4Addr,
        lsp_id: u16,
    },
    /// RFC 3209 §4.1 LABEL (Class 16, C-Type 1).
    Label(u32),
    /// RFC 3209 §4.2 LABEL_REQUEST (Class 19, C-Type 1).
    LabelRequest {
        l3pid: u16,
    },
    /// RFC 3209 §4.3 EXPLICIT_ROUTE (Class 20, C-Type 1): `(hop_ip, prefix_len, loose)`.
    ExplicitRoute(Vec<(Ipv4Addr, u8, bool)>),
    /// RFC 3209 §4.4 RECORD_ROUTE (Class 21, C-Type 1): `(hop_ip, prefix_len)`.
    RecordRoute(Vec<(Ipv4Addr, u8)>),
    /// RFC 3209 §4.7.1 SESSION_ATTRIBUTE (Class 207, C-Type 7).
    SessionAttribute {
        setup_prio: u8,
        hold_prio: u8,
        flags: u8,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsvpMessage {
    pub msg_type: u8,
    pub send_ttl: u8,
    pub objects: Vec<RsvpObject>,
}

fn push_obj(class: u8, ctype: u8, body: &[u8], out: &mut Vec<u8>) {
    let total = (4 + body.len()) as u16;
    out.extend_from_slice(&total.to_be_bytes());
    out.push(class);
    out.push(ctype);
    out.extend_from_slice(body);
}

pub fn encode_rsvp_message(msg: &RsvpMessage) -> Vec<u8> {
    let mut body = Vec::new();
    for obj in &msg.objects {
        match obj {
            RsvpObject::Session {
                dest,
                tunnel_id,
                ext_tunnel_id,
            } => {
                let mut v = Vec::with_capacity(12);
                v.extend_from_slice(&dest.octets());
                v.extend_from_slice(&0u16.to_be_bytes());
                v.extend_from_slice(&tunnel_id.to_be_bytes());
                v.extend_from_slice(&ext_tunnel_id.octets());
                push_obj(CLASS_SESSION, 7, &v, &mut body);
            }
            RsvpObject::RsvpHop { hop_ip, lih } => {
                let mut v = Vec::with_capacity(8);
                v.extend_from_slice(&hop_ip.octets());
                v.extend_from_slice(&lih.to_be_bytes());
                push_obj(CLASS_RSVP_HOP, 1, &v, &mut body);
            }
            RsvpObject::TimeValues { refresh_ms } => {
                push_obj(CLASS_TIME_VALUES, 1, &refresh_ms.to_be_bytes(), &mut body);
            }
            RsvpObject::SenderTemplate { sender_ip, lsp_id } => {
                let mut v = Vec::with_capacity(8);
                v.extend_from_slice(&sender_ip.octets());
                v.extend_from_slice(&0u16.to_be_bytes());
                v.extend_from_slice(&lsp_id.to_be_bytes());
                push_obj(CLASS_SENDER_TEMPLATE, 7, &v, &mut body);
            }
            RsvpObject::Label(lbl) => {
                push_obj(CLASS_LABEL, 1, &(lbl & 0x000f_ffff).to_be_bytes(), &mut body);
            }
            RsvpObject::LabelRequest { l3pid } => {
                let mut v = [0u8; 4];
                v[2..4].copy_from_slice(&l3pid.to_be_bytes());
                push_obj(CLASS_LABEL_REQUEST, 1, &v, &mut body);
            }
            RsvpObject::ExplicitRoute(hops) => {
                let mut v = Vec::with_capacity(hops.len() * 8);
                for &(ip, plen, loose) in hops {
                    v.push(if loose { 0x81 } else { 0x01 }); // Type 1 = IPv4 prefix
                    v.push(8);
                    v.extend_from_slice(&ip.octets());
                    v.push(plen);
                    v.push(0);
                }
                push_obj(CLASS_ERO, 1, &v, &mut body);
            }
            RsvpObject::RecordRoute(hops) => {
                let mut v = Vec::with_capacity(hops.len() * 8);
                for &(ip, plen) in hops {
                    v.push(1);
                    v.push(8);
                    v.extend_from_slice(&ip.octets());
                    v.push(plen);
                    v.push(0);
                }
                push_obj(CLASS_RRO, 1, &v, &mut body);
            }
            RsvpObject::SessionAttribute {
                setup_prio,
                hold_prio,
                flags,
                name,
            } => {
                let nb = name.as_bytes();
                let mut v = Vec::with_capacity(4 + nb.len() + 3);
                v.push(*setup_prio);
                v.push(*hold_prio);
                v.push(*flags);
                v.push(nb.len().min(255) as u8);
                v.extend_from_slice(&nb[..nb.len().min(255)]);
                while v.len() % 4 != 0 {
                    v.push(0);
                }
                push_obj(CLASS_SESSION_ATTR, 7, &v, &mut body);
            }
        }
    }

    let total_len = (8 + body.len()) as u16;
    let mut out = Vec::with_capacity(usize::from(total_len));
    out.push(RSVP_VERSION << 4);
    out.push(msg.msg_type);
    out.extend_from_slice(&0u16.to_be_bytes()); // checksum placeholder
    out.push(msg.send_ttl);
    out.push(0);
    out.extend_from_slice(&total_len.to_be_bytes());
    out.extend_from_slice(&body);

    let csum = internet_checksum(&out);
    out[2..4].copy_from_slice(&csum.to_be_bytes());
    out
}

pub fn decode_rsvp_message(raw: &[u8]) -> Option<RsvpMessage> {
    if raw.len() < 8 || (raw[0] >> 4) != RSVP_VERSION {
        return None;
    }
    let msg_type = raw[1];
    let send_ttl = raw[4];
    let total_len = usize::from(u16::from_be_bytes([raw[6], raw[7]])).min(raw.len());
    if total_len < 8 {
        return None;
    }
    let mut off = 8;
    let mut objects = Vec::new();
    while off + 4 <= total_len {
        let olen = usize::from(u16::from_be_bytes([raw[off], raw[off + 1]]));
        if olen < 4 || off + olen > total_len {
            break;
        }
        let class = raw[off + 2];
        let ctype = raw[off + 3];
        let val = &raw[off + 4..off + olen];
        off += olen;

        match (class, ctype) {
            (CLASS_SESSION, 7) if val.len() >= 12 => {
                objects.push(RsvpObject::Session {
                    dest: Ipv4Addr::new(val[0], val[1], val[2], val[3]),
                    tunnel_id: u16::from_be_bytes([val[6], val[7]]),
                    ext_tunnel_id: Ipv4Addr::new(val[8], val[9], val[10], val[11]),
                });
            }
            (CLASS_RSVP_HOP, 1) if val.len() >= 8 => {
                objects.push(RsvpObject::RsvpHop {
                    hop_ip: Ipv4Addr::new(val[0], val[1], val[2], val[3]),
                    lih: u32::from_be_bytes([val[4], val[5], val[6], val[7]]),
                });
            }
            (CLASS_TIME_VALUES, 1) if val.len() >= 4 => {
                objects.push(RsvpObject::TimeValues {
                    refresh_ms: u32::from_be_bytes([val[0], val[1], val[2], val[3]]),
                });
            }
            (CLASS_SENDER_TEMPLATE, 7) if val.len() >= 8 => {
                objects.push(RsvpObject::SenderTemplate {
                    sender_ip: Ipv4Addr::new(val[0], val[1], val[2], val[3]),
                    lsp_id: u16::from_be_bytes([val[6], val[7]]),
                });
            }
            (CLASS_LABEL, 1) if val.len() >= 4 => {
                objects.push(RsvpObject::Label(
                    u32::from_be_bytes([val[0], val[1], val[2], val[3]]) & 0x000f_ffff,
                ));
            }
            (CLASS_LABEL_REQUEST, 1) if val.len() >= 4 => {
                objects.push(RsvpObject::LabelRequest {
                    l3pid: u16::from_be_bytes([val[2], val[3]]),
                });
            }
            (CLASS_ERO, 1) => {
                let mut hops = Vec::new();
                for c in val.chunks_exact(8) {
                    if (c[0] & 0x7f) == 1 {
                        hops.push((
                            Ipv4Addr::new(c[2], c[3], c[4], c[5]),
                            c[6],
                            (c[0] & 0x80) != 0,
                        ));
                    }
                }
                objects.push(RsvpObject::ExplicitRoute(hops));
            }
            (CLASS_RRO, 1) => {
                let mut hops = Vec::new();
                for c in val.chunks_exact(8) {
                    if c[0] == 1 {
                        hops.push((Ipv4Addr::new(c[2], c[3], c[4], c[5]), c[6]));
                    }
                }
                objects.push(RsvpObject::RecordRoute(hops));
            }
            (CLASS_SESSION_ATTR, 7) if val.len() >= 4 => {
                let nlen = usize::from(val[3]).min(val.len() - 4);
                let name = String::from_utf8_lossy(&val[4..4 + nlen]).into_owned();
                objects.push(RsvpObject::SessionAttribute {
                    setup_prio: val[0],
                    hold_prio: val[1],
                    flags: val[2],
                    name,
                });
            }
            _ => {}
        }
    }
    Some(RsvpMessage {
        msg_type,
        send_ttl,
        objects,
    })
}

/// Pure-Rust RSVP-TE LSP signaling state machine (ingress, transit, egress).
#[derive(Debug)]
pub struct RsvpTeEngine {
    pub local_router_id: Ipv4Addr,
    next_label: u32,
    pub lsps: BTreeMap<(Ipv4Addr, u16), RsvpLspStatus>,
}

impl RsvpTeEngine {
    pub fn new(local_router_id: Ipv4Addr) -> Self {
        Self {
            local_router_id,
            next_label: 24_000,
            lsps: BTreeMap::new(),
        }
    }

    /// Process an inbound RSVP-TE Path, Resv, or PathTear message; returns an optional reply message.
    pub fn handle_message(&mut self, msg: &RsvpMessage) -> Option<RsvpMessage> {
        let session = msg.objects.iter().find_map(|o| match o {
            RsvpObject::Session {
                dest,
                tunnel_id,
                ext_tunnel_id,
            } => Some((*dest, *tunnel_id, *ext_tunnel_id)),
            _ => None,
        })?;
        let (dest, tunnel_id, ext_tunnel_id) = session;
        let name = msg
            .objects
            .iter()
            .find_map(|o| match o {
                RsvpObject::SessionAttribute { name, .. } => Some(name.clone()),
                _ => None,
            })
            .unwrap_or_else(|| format!("lsp-{tunnel_id}"));

        match msg.msg_type {
            RSVP_TYPE_PATH => {
                let in_label = if dest == self.local_router_id {
                    3 // Implicit Null (PHP) at egress LER
                } else {
                    let l = self.next_label;
                    self.next_label = (self.next_label + 1).min(1_048_575);
                    l
                };
                self.lsps.insert(
                    (dest, tunnel_id),
                    RsvpLspStatus {
                        name,
                        tunnel_id,
                        destination: dest.to_string(),
                        role: if dest == self.local_router_id {
                            "egress".into()
                        } else {
                            "transit".into()
                        },
                        state: "Up".into(),
                        in_label: Some(in_label),
                        out_label: None,
                    },
                );
                Some(RsvpMessage {
                    msg_type: RSVP_TYPE_RESV,
                    send_ttl: 255,
                    objects: vec![
                        RsvpObject::Session {
                            dest,
                            tunnel_id,
                            ext_tunnel_id,
                        },
                        RsvpObject::RsvpHop {
                            hop_ip: self.local_router_id,
                            lih: 1,
                        },
                        RsvpObject::TimeValues { refresh_ms: 30_000 },
                        RsvpObject::Label(in_label),
                        RsvpObject::RecordRoute(vec![(self.local_router_id, 32)]),
                    ],
                })
            }
            RSVP_TYPE_RESV => {
                let assigned_label = msg.objects.iter().find_map(|o| match o {
                    RsvpObject::Label(l) => Some(*l),
                    _ => None,
                });
                if let Some(st) = self.lsps.get_mut(&(dest, tunnel_id)) {
                    st.state = "Up".into();
                    st.out_label = assigned_label;
                }
                None
            }
            RSVP_TYPE_PATH_TEAR | RSVP_TYPE_RESV_TEAR => {
                self.lsps.remove(&(dest, tunnel_id));
                None
            }
            _ => None,
        }
    }
}

/// Run the background RSVP-TE (RFC 3209, IP proto 46) daemon.
pub async fn run_rsvp_te_daemon(
    config: Config,
    status: DynamicRoutingStatus,
    logger: LogRingBuffer,
) {
    let rsvp = &config.routing.rsvp_te;
    if !rsvp.enable && rsvp.tunnel.is_empty() {
        return;
    }
    let router_id = rsvp
        .router_id
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
    let mut engine = RsvpTeEngine::new(router_id);

    for (tname, tcfg) in &rsvp.tunnel {
        let _ = (&tcfg.source, tcfg.bandwidth_kbps, tcfg.setup_priority, tcfg.hold_priority, &tcfg.explicit_path, tcfg.record_route);
        if let Ok(dest) = tcfg.destination.parse::<Ipv4Addr>() {
            engine.lsps.insert(
                (dest, tcfg.tunnel_id),
                RsvpLspStatus {
                    name: tname.clone(),
                    tunnel_id: tcfg.tunnel_id,
                    destination: dest.to_string(),
                    role: "ingress".into(),
                    state: "Signaling".into(),
                    in_label: None,
                    out_label: None,
                },
            );
        }
    }
    status.set_rsvp(engine.lsps.values().cloned().collect());
    let refresh_secs = u64::from(rsvp.refresh_interval.max(1));
    logger.log(
        SyslogLevel::Info,
        "rsvp-te",
        format!(
            "RSVP-TE (RFC 3209) started (router_id={router_id}, ifaces={}, tunnels={}, refresh={refresh_secs}s)",
            rsvp.interface.len(),
            rsvp.tunnel.len(),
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
            Some(Protocol::from(IPPROTO_RSVP)),
        ) {
            Ok(s) => {
                let _ = s.set_nonblocking(true);
                s
            }
            Err(e) => {
                logger.log(
                    SyslogLevel::Warning,
                    "rsvp-te",
                    format!("failed to open IPPROTO_RSVP raw socket: {e}"),
                );
                return;
            }
        };

        let mut tick = 0u64;
        loop {
            if tick % refresh_secs == 0 {
                for (tname, tcfg) in &rsvp.tunnel {
                    let Ok(dest) = tcfg.destination.parse::<Ipv4Addr>() else {
                        continue;
                    };
                    let src_ip = tcfg
                        .source
                        .as_deref()
                        .and_then(|s| s.parse::<Ipv4Addr>().ok())
                        .unwrap_or(router_id);
                    let mut objects = vec![
                        RsvpObject::Session {
                            dest,
                            tunnel_id: tcfg.tunnel_id,
                            ext_tunnel_id: src_ip,
                        },
                        RsvpObject::RsvpHop {
                            hop_ip: src_ip,
                            lih: 1,
                        },
                        RsvpObject::TimeValues {
                            refresh_ms: (refresh_secs as u32).saturating_mul(1000),
                        },
                        RsvpObject::LabelRequest { l3pid: 0x0800 },
                        RsvpObject::SenderTemplate {
                            sender_ip: src_ip,
                            lsp_id: 1,
                        },
                        RsvpObject::SessionAttribute {
                            setup_prio: tcfg.setup_priority,
                            hold_prio: tcfg.hold_priority,
                            flags: if tcfg.record_route { 0x02 } else { 0x00 },
                            name: tname.clone(),
                        },
                    ];
                    if !tcfg.explicit_path.is_empty() {
                        let hops = tcfg
                            .explicit_path
                            .iter()
                            .filter_map(|h| h.parse::<Ipv4Addr>().ok().map(|ip| (ip, 32, false)))
                            .collect();
                        objects.push(RsvpObject::ExplicitRoute(hops));
                    }
                    if tcfg.record_route {
                        objects.push(RsvpObject::RecordRoute(vec![(src_ip, 32)]));
                    }
                    let path_bytes = encode_rsvp_message(&RsvpMessage {
                        msg_type: RSVP_TYPE_PATH,
                        send_ttl: 255,
                        objects,
                    });
                    let next_hop = tcfg
                        .explicit_path
                        .first()
                        .and_then(|h| h.parse::<Ipv4Addr>().ok())
                        .unwrap_or(dest);
                    let dst = std::net::SocketAddrV4::new(next_hop, 0);
                    let _ = sock.send_to(&path_bytes, &dst.into());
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
                    && let Some(msg) = decode_rsvp_message(&slice[ihl..n])
                {
                    if let Some(reply) = engine.handle_message(&msg) {
                        let wire = encode_rsvp_message(&reply);
                        let _ = sock.send_to(&wire, &src);
                    }
                    status.set_rsvp(engine.lsps.values().cloned().collect());
                }
            }

            tick = tick.wrapping_add(1);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

pub fn format_rsvp_status(status: &DynamicRoutingStatus) -> String {
    let snap = status.snapshot();
    if snap.rsvp_lsps.is_empty() {
        return "No RSVP-TE LSPs active.\n".into();
    }
    let mut out = format!(
        "{:<18} {:<6} {:<16} {:<9} {:<10} {:<8} {}\n",
        "Tunnel", "ID", "Destination", "Role", "State", "In-Lbl", "Out-Lbl"
    );
    for l in &snap.rsvp_lsps {
        let in_s = l.in_label.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let out_s = l.out_label.map(|v| v.to_string()).unwrap_or_else(|| "-".into());
        let _ = writeln!(
            out,
            "{:<18} {:<6} {:<16} {:<9} {:<10} {:<8} {}",
            l.name, l.tunnel_id, l.destination, l.role, l.state, in_s, out_s
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rsvp_te_rfc3209_path_resv_ero_rro_and_signaling() {
        let ingress = Ipv4Addr::new(10, 0, 0, 1);
        let egress = Ipv4Addr::new(10, 0, 0, 3);
        let path_msg = RsvpMessage {
            msg_type: RSVP_TYPE_PATH,
            send_ttl: 255,
            objects: vec![
                RsvpObject::Session {
                    dest: egress,
                    tunnel_id: 100,
                    ext_tunnel_id: ingress,
                },
                RsvpObject::RsvpHop {
                    hop_ip: ingress,
                    lih: 1,
                },
                RsvpObject::TimeValues { refresh_ms: 30_000 },
                RsvpObject::LabelRequest { l3pid: 0x0800 },
                RsvpObject::SenderTemplate {
                    sender_ip: ingress,
                    lsp_id: 1,
                },
                RsvpObject::ExplicitRoute(vec![
                    (Ipv4Addr::new(10, 0, 0, 2), 32, false),
                    (egress, 32, false),
                ]),
                RsvpObject::RecordRoute(vec![(ingress, 32)]),
                RsvpObject::SessionAttribute {
                    setup_prio: 4,
                    hold_prio: 4,
                    flags: 0x02,
                    name: "core-te-1".into(),
                },
            ],
        };
        let wire = encode_rsvp_message(&path_msg);
        assert_eq!(internet_checksum(&wire), 0, "RSVP RFC 1071 checksum must verify");
        let dec = decode_rsvp_message(&wire).expect("valid RSVP-TE Path");
        assert_eq!(dec, path_msg);

        // Egress LER processes Path -> replies with Resv carrying Implicit Null label (3).
        let mut eg = RsvpTeEngine::new(egress);
        let resv = eg.handle_message(&dec).expect("egress must emit Resv");
        assert_eq!(resv.msg_type, RSVP_TYPE_RESV);
        assert!(resv.objects.contains(&RsvpObject::Label(3)));

        // Ingress LER receives Resv -> transitions LSP to Up with out_label = 3.
        let mut ing = RsvpTeEngine::new(ingress);
        ing.lsps.insert(
            (egress, 100),
            RsvpLspStatus {
                name: "core-te-1".into(),
                tunnel_id: 100,
                destination: egress.to_string(),
                role: "ingress".into(),
                state: "Signaling".into(),
                in_label: None,
                out_label: None,
            },
        );
        ing.handle_message(&resv);
        let st = &ing.lsps[&(egress, 100)];
        assert_eq!(st.state, "Up");
        assert_eq!(st.out_label, Some(3));
    }
}
