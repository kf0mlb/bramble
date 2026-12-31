//! Native-Rust `rtnetlink` SQM / CAKE & HTB+FQ-CoDel traffic shaping and bandwidth accounting.

use std::collections::BTreeMap;

use bramble_config::{Config, QosInterfaceConfig};

use crate::DataplaneError;

fn push_tc_nla(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

/// Build raw `TCA_OPTIONS` NLA payload for `sch_cake`.
pub fn build_cake_options_nla(mbps: u32, cfg: &QosInterfaceConfig, ingress: bool) -> Vec<u8> {
    // `<linux/pkt_sched.h>` `enum { TCA_CAKE_UNSPEC, ... }`
    const TCA_CAKE_BASE_RATE64: u16 = 2;
    const TCA_CAKE_DIFFSERV_MODE: u16 = 3;
    const TCA_CAKE_OVERHEAD: u16 = 6;
    const TCA_CAKE_RAW: u16 = 12;
    const TCA_CAKE_INGRESS: u16 = 15;
    const TCA_CAKE_ACK_FILTER: u16 = 16;

    let mut opts = Vec::new();
    let bytes_per_sec = u64::from(mbps) * 125_000; // mbps * 1_000_000 / 8
    push_tc_nla(&mut opts, TCA_CAKE_BASE_RATE64, &bytes_per_sec.to_ne_bytes());
    push_tc_nla(&mut opts, TCA_CAKE_DIFFSERV_MODE, &1u32.to_ne_bytes()); // diffserv4
    if ingress {
        push_tc_nla(&mut opts, TCA_CAKE_INGRESS, &1u32.to_ne_bytes());
    }
    if cfg.ack_filter {
        push_tc_nla(&mut opts, TCA_CAKE_ACK_FILTER, &1u32.to_ne_bytes());
    }
    if let Some(oh) = cfg.overhead {
        push_tc_nla(&mut opts, TCA_CAKE_OVERHEAD, &(i32::from(oh)).to_ne_bytes());
    } else {
        push_tc_nla(&mut opts, TCA_CAKE_RAW, &1u32.to_ne_bytes());
    }
    opts
}

/// Build `TCA_HTB_INIT` (`struct tc_htb_glob`, 20 bytes) payload for `sch_htb`.
pub fn build_htb_init_nla(default_minor: u32) -> Vec<u8> {
    const HTB_VER: u32 = 0x0003_0011; // `net/sched/sch_htb.c`: major version 3 in upper 16 bits
    let mut g = Vec::with_capacity(20);
    g.extend_from_slice(&HTB_VER.to_ne_bytes()); // version
    g.extend_from_slice(&10u32.to_ne_bytes()); // rate2quantum = 10
    g.extend_from_slice(&default_minor.to_ne_bytes()); // defcls
    g.extend_from_slice(&0u32.to_ne_bytes()); // debug
    g.extend_from_slice(&0u32.to_ne_bytes()); // direct_pkts
    g
}

fn push_tc_ratespec(buf: &mut Vec<u8>, rate_bps: u32) {
    buf.push(3); // cell_log = 3 (8-byte cells)
    buf.push(1); // linklayer = TC_LINKLAYER_ETHERNET
    buf.extend_from_slice(&0u16.to_ne_bytes()); // overhead
    buf.extend_from_slice(&(-1i16).to_ne_bytes()); // cell_align
    buf.extend_from_slice(&0u16.to_ne_bytes()); // mpu
    buf.extend_from_slice(&rate_bps.to_ne_bytes()); // rate (bytes/sec)
}

/// Build `TCA_HTB_PARMS` (`struct tc_htb_opt`, 44 bytes) + 64-bit rates for an HTB class.
pub fn build_htb_class_parms(rate_mbps: u32, ceil_mbps: u32) -> (Vec<u8>, u64, u64) {
    let rate_bps = u64::from(rate_mbps.max(1)) * 125_000;
    let ceil_bps = u64::from(ceil_mbps.max(rate_mbps.max(1))) * 125_000;
    let burst_bytes = (rate_bps / 250).max(1600);
    let cburst_bytes = (ceil_bps / 250).max(1600);
    // psched ticks = 15_625_000 ticks/sec (1 tick = 64ns)
    let buffer_ticks = ((burst_bytes * 15_625_000) / rate_bps).clamp(1, u32::MAX as u64) as u32;
    let cbuffer_ticks = ((cburst_bytes * 15_625_000) / ceil_bps).clamp(1, u32::MAX as u64) as u32;

    let mut opt = Vec::with_capacity(44);
    push_tc_ratespec(&mut opt, rate_bps.min(u32::MAX as u64) as u32);
    push_tc_ratespec(&mut opt, ceil_bps.min(u32::MAX as u64) as u32);
    opt.extend_from_slice(&buffer_ticks.to_ne_bytes());
    opt.extend_from_slice(&cbuffer_ticks.to_ne_bytes());
    opt.extend_from_slice(&1514u32.to_ne_bytes()); // quantum
    opt.extend_from_slice(&0u32.to_ne_bytes()); // level
    opt.extend_from_slice(&0u32.to_ne_bytes()); // prio
    (opt, rate_bps, ceil_bps)
}

/// Apply configured SQM/CAKE or HTB+FQ-CoDel shaping qdiscs directly via `rtnetlink`.
pub fn reconcile_qos(config: &Config) -> Result<(), DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
        rt.block_on(reconcile_qos_async(config))
    }
}

#[cfg(target_os = "linux")]
async fn tc_request(
    handle: &mut rtnetlink::Handle,
    msg: netlink_packet_route::RouteNetlinkMessage,
    flags: u16,
) -> Result<(), DataplaneError> {
    use futures::StreamExt;
    use netlink_packet_core::{NLM_F_ACK, NLM_F_REQUEST, NetlinkMessage, NetlinkPayload};

    let mut req = NetlinkMessage::from(msg);
    req.header.flags = NLM_F_REQUEST | NLM_F_ACK | flags;
    let mut resp = handle
        .request(req)
        .map_err(|e| DataplaneError::Netlink(format!("tc netlink request: {e}")))?;
    while let Some(pkt) = resp.next().await {
        if let NetlinkPayload::Error(err) = pkt.payload
            && let Some(code) = err.code
        {
            return Err(DataplaneError::Netlink(format!(
                "tc netlink error: {} (code {code})",
                err
            )));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
async fn del_qdisc_best_effort(handle: &mut rtnetlink::Handle, ifindex: i32, parent: u32, h: u32) {
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::tc::TcMessage;

    let mut msg = TcMessage::with_index(ifindex);
    msg.header.parent = parent.into();
    msg.header.handle = h.into();
    let _ = tc_request(handle, RouteNetlinkMessage::DelQueueDiscipline(msg), 0).await;
}

#[cfg(target_os = "linux")]
async fn apply_cake_qdisc(
    handle: &mut rtnetlink::Handle,
    ifindex: i32,
    mbps: u32,
    cfg: &QosInterfaceConfig,
    ingress: bool,
) -> Result<(), DataplaneError> {
    use netlink_packet_core::{NLM_F_CREATE, NLM_F_REPLACE};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::tc::{TcAttribute, TcHandle, TcMessage};
    use netlink_packet_utils::nla::DefaultNla;

    let mut msg = TcMessage::with_index(ifindex);
    msg.header.parent = TcHandle::ROOT;
    msg.header.handle = TcHandle { major: 0x8001, minor: 0 };
    let opts = build_cake_options_nla(mbps, cfg, ingress);
    msg.attributes = vec![
        TcAttribute::Kind("cake".into()),
        TcAttribute::Other(DefaultNla::new(2 /* TCA_OPTIONS */, opts)),
    ];
    tc_request(
        handle,
        RouteNetlinkMessage::NewQueueDiscipline(msg),
        NLM_F_CREATE | NLM_F_REPLACE,
    )
    .await
}

#[cfg(target_os = "linux")]
async fn apply_htb_tree(
    handle: &mut rtnetlink::Handle,
    ifindex: i32,
    total_mbps: u32,
    cfg: &QosInterfaceConfig,
    ingress: bool,
) -> Result<(), DataplaneError> {
    use netlink_packet_core::{NLM_F_CREATE, NLM_F_REPLACE};
    use netlink_packet_route::RouteNetlinkMessage;
    use netlink_packet_route::tc::{
        TcAttribute, TcFilterU32Option, TcHandle, TcMessage, TcOption, TcU32Key, TcU32Selector,
        TcU32SelectorFlag,
    };
    use netlink_packet_utils::nla::DefaultNla;

    // `<linux/pkt_sched.h>` `enum { TCA_HTB_UNSPEC, ... }`
    const TCA_HTB_PARMS: u16 = 1;
    const TCA_HTB_INIT: u16 = 2;
    const TCA_HTB_RATE64: u16 = 6;
    const TCA_HTB_CEIL64: u16 = 7;

    // 1. Root qdisc 1:0 htb default 0x999
    del_qdisc_best_effort(handle, ifindex, u32::from(TcHandle::ROOT), 0).await;
    let mut root_q = TcMessage::with_index(ifindex);
    root_q.header.parent = TcHandle::ROOT;
    root_q.header.handle = TcHandle { major: 1, minor: 0 };
    let mut init_opts = Vec::new();
    push_tc_nla(&mut init_opts, TCA_HTB_INIT, &build_htb_init_nla(0x999));
    root_q.attributes = vec![
        TcAttribute::Kind("htb".into()),
        TcAttribute::Other(DefaultNla::new(2, init_opts)),
    ];
    tc_request(
        handle,
        RouteNetlinkMessage::NewQueueDiscipline(root_q),
        NLM_F_CREATE | NLM_F_REPLACE,
    )
    .await?;

    let add_htb_class = |minor: u16, parent_minor: u16, rate: u32, ceil: u32| -> TcMessage {
        let (parms, r64, c64) = build_htb_class_parms(rate, ceil);
        let mut opts = Vec::new();
        push_tc_nla(&mut opts, TCA_HTB_PARMS, &parms);
        push_tc_nla(&mut opts, TCA_HTB_RATE64, &r64.to_ne_bytes());
        push_tc_nla(&mut opts, TCA_HTB_CEIL64, &c64.to_ne_bytes());
        let mut cm = TcMessage::with_index(ifindex);
        cm.header.parent = TcHandle {
            major: 1,
            minor: parent_minor,
        };
        cm.header.handle = TcHandle { major: 1, minor };
        cm.attributes = vec![
            TcAttribute::Kind("htb".into()),
            TcAttribute::Other(DefaultNla::new(2, opts)),
        ];
        cm
    };

    // 2. Root class 1:1 and default class 1:0x999
    tc_request(
        handle,
        RouteNetlinkMessage::NewTrafficClass(add_htb_class(1, 0, total_mbps, total_mbps)),
        NLM_F_CREATE | NLM_F_REPLACE,
    )
    .await?;
    tc_request(
        handle,
        RouteNetlinkMessage::NewTrafficClass(add_htb_class(0x999, 1, total_mbps, total_mbps)),
        NLM_F_CREATE | NLM_F_REPLACE,
    )
    .await?;

    let mut def_fq = TcMessage::with_index(ifindex);
    def_fq.header.parent = TcHandle {
        major: 1,
        minor: 0x999,
    };
    def_fq.header.handle = TcHandle {
        major: 0x999,
        minor: 0,
    };
    def_fq.attributes = vec![TcAttribute::Kind("fq_codel".into())];
    tc_request(
        handle,
        RouteNetlinkMessage::NewQueueDiscipline(def_fq),
        NLM_F_CREATE | NLM_F_REPLACE,
    )
    .await?;

    // 3. Per-host HTB classes + fq_codel leaves + u32 IPv4 filters
    let offset = if ingress { 16i32 } else { 12i32 }; // IPv4 dst=16, src=12
    for (idx, (ip_str, h)) in cfg.host.iter().enumerate() {
        let rate = if ingress { h.download_mbps } else { h.upload_mbps };
        let Some(rate) = rate else { continue };
        let ceil = if ingress {
            h.ceil_download_mbps.unwrap_or(rate)
        } else {
            h.ceil_upload_mbps.unwrap_or(rate)
        }
        .max(rate);

        let minor = (10 + idx) as u16;
        tc_request(
            handle,
            RouteNetlinkMessage::NewTrafficClass(add_htb_class(minor, 1, rate, ceil)),
            NLM_F_CREATE | NLM_F_REPLACE,
        )
        .await?;

        let mut leaf = TcMessage::with_index(ifindex);
        leaf.header.parent = TcHandle { major: 1, minor };
        leaf.header.handle = TcHandle {
            major: minor,
            minor: 0,
        };
        leaf.attributes = vec![TcAttribute::Kind("fq_codel".into())];
        tc_request(
            handle,
            RouteNetlinkMessage::NewQueueDiscipline(leaf),
            NLM_F_CREATE | NLM_F_REPLACE,
        )
        .await?;

        if let Ok(net) = ip_str.parse::<ipnetwork::IpNetwork>()
            && let ipnetwork::IpNetwork::V4(v4) = net
        {
            let mut key = TcU32Key::default();
            key.off = offset;
            key.val = u32::from(v4.network()).to_be();
            key.mask = u32::from(v4.mask()).to_be();
            let mut sel = TcU32Selector::default();
            sel.flags = vec![TcU32SelectorFlag::Terminal];
            sel.nkeys = 1;
            sel.keys = vec![key];
            let mut f = TcMessage::with_index(ifindex);
            f.header.parent = TcHandle { major: 1, minor: 0 };
            f.header.info = u32::from(TcHandle {
                major: 1,
                minor: (libc::ETH_P_IP as u16).to_be(),
            });
            f.attributes = vec![
                TcAttribute::Kind("u32".into()),
                TcAttribute::Options(vec![
                    TcOption::U32(TcFilterU32Option::ClassId(TcHandle {
                        major: 1,
                        minor,
                    })),
                    TcOption::U32(TcFilterU32Option::Selector(sel)),
                ]),
            ];
            tc_request(
                handle,
                RouteNetlinkMessage::NewTrafficFilter(f),
                NLM_F_CREATE | NLM_F_REPLACE,
            )
            .await?;
        }
    }

    Ok(())
}

#[cfg(target_os = "linux")]
async fn ensure_ifb_link(handle: &rtnetlink::Handle, ifb_name: &str) -> Result<u32, DataplaneError> {
    use futures::TryStreamExt;
    use netlink_packet_route::link::{InfoKind, LinkAttribute, LinkInfo, LinkMessage};

    let links: Vec<LinkMessage> = handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

    let find_idx = |list: &[LinkMessage]| -> Option<u32> {
        list.iter().find_map(|l| {
            let matches = l.attributes.iter().any(|a| {
                matches!(a, LinkAttribute::IfName(n) if n == ifb_name)
            });
            matches.then_some(l.header.index)
        })
    };

    let idx = if let Some(existing) = find_idx(&links) {
        existing
    } else {
        let mut msg = LinkMessage::default();
        msg.attributes.push(LinkAttribute::IfName(ifb_name.to_owned()));
        msg.attributes
            .push(LinkAttribute::LinkInfo(vec![LinkInfo::Kind(InfoKind::Ifb)]));
        let mut add_req = handle.link().add();
        *add_req.message_mut() = msg;
        add_req
            .execute()
            .await
            .map_err(|e| DataplaneError::Netlink(format!("create ifb {ifb_name}: {e}")))?;
        let after: Vec<LinkMessage> = handle
            .link()
            .get()
            .execute()
            .try_collect()
            .await
            .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
        find_idx(&after).ok_or_else(|| {
            DataplaneError::Netlink(format!("ifb `{ifb_name}` missing after add"))
        })?
    };

    handle
        .link()
        .set(idx)
        .up()
        .execute()
        .await
        .map_err(|e| DataplaneError::Netlink(format!("up {ifb_name}: {e}")))?;
    Ok(idx)
}

#[cfg(target_os = "linux")]
async fn reconcile_qos_async(config: &Config) -> Result<(), DataplaneError> {
    use futures::TryStreamExt;
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};
    use netlink_packet_route::tc::TcHandle;

    let (connection, mut handle, _) =
        rtnetlink::new_connection().map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    tokio::spawn(connection);

    let links: Vec<LinkMessage> = handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

    for (ifname, q) in &config.service.qos {
        let Some(ifindex) = links.iter().find_map(|l| {
            l.attributes
                .iter()
                .any(|a| matches!(a, LinkAttribute::IfName(n) if n == ifname))
                .then_some(l.header.index as i32)
        }) else {
            return Err(DataplaneError::Netlink(format!(
                "qos interface `{ifname}` not found"
            )));
        };

        let has_host_ul = q.host.values().any(|h| h.upload_mbps.is_some());
        let has_host_dl = q.host.values().any(|h| h.download_mbps.is_some());

        if has_host_ul {
            let total_ul = q.upload_mbps.unwrap_or(1000);
            apply_htb_tree(&mut handle, ifindex, total_ul, q, false).await?;
        } else if let Some(ul) = q.upload_mbps {
            apply_cake_qdisc(&mut handle, ifindex, ul, q, false).await?;
        } else {
            del_qdisc_best_effort(&mut handle, ifindex, u32::from(TcHandle::ROOT), 0).await;
        }

        let ifb_name = format!("ifb_{ifname}");
        if q.download_mbps.is_some() || has_host_dl {
            let ifb_idx = ensure_ifb_link(&handle, &ifb_name).await?;
            let ingress_parent = u32::from(TcHandle {
                major: 0xffff,
                minor: TcHandle::MIN_INGRESS,
            });
            del_qdisc_best_effort(&mut handle, ifindex, ingress_parent, 0xffff_0000).await;
            handle
                .qdisc()
                .add(ifindex)
                .ingress()
                .execute()
                .await
                .map_err(|e| DataplaneError::Netlink(format!("add ingress on {ifname}: {e}")))?;
            handle
                .traffic_filter(ifindex)
                .add()
                .ingress()
                .protocol((libc::ETH_P_ALL as u16).to_be())
                .redirect(ifb_idx)
                .map_err(|e| DataplaneError::Netlink(format!("build redirect: {e}")))?
                .execute()
                .await
                .map_err(|e| {
                    DataplaneError::Netlink(format!("redirect {ifname} -> {ifb_name}: {e}"))
                })?;

            if has_host_dl {
                let total_dl = q.download_mbps.unwrap_or(1000);
                apply_htb_tree(&mut handle, ifb_idx as i32, total_dl, q, true).await?;
            } else if let Some(dl) = q.download_mbps {
                apply_cake_qdisc(&mut handle, ifb_idx as i32, dl, q, true).await?;
            }
        } else {
            let ingress_parent = u32::from(TcHandle {
                major: 0xffff,
                minor: TcHandle::MIN_INGRESS,
            });
            del_qdisc_best_effort(&mut handle, ifindex, ingress_parent, 0xffff_0000).await;
            if let Some(ifb_idx) = links.iter().find_map(|l| {
                l.attributes
                    .iter()
                    .any(|a| matches!(a, LinkAttribute::IfName(n) if n == &ifb_name))
                    .then_some(l.header.index)
            }) {
                let _ = handle.link().del(ifb_idx).execute().await;
            }
        }
    }

    Ok(())
}

/// Query live `rtnetlink` qdisc and class statistics for configured QoS interfaces.
pub fn query_qos_status(config: &Config) -> Result<String, DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
        rt.block_on(query_qos_status_async(config))
    }
}

#[cfg(target_os = "linux")]
async fn query_qos_status_async(config: &Config) -> Result<String, DataplaneError> {
    use std::fmt::Write as _;

    use futures::TryStreamExt;
    use netlink_packet_route::link::{LinkAttribute, LinkMessage};
    use netlink_packet_route::tc::{TcAttribute, TcMessage, TcStats2};

    if config.service.qos.is_empty() {
        return Ok("No QoS interfaces configured.\n".into());
    }

    let (connection, handle, _) =
        rtnetlink::new_connection().map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    tokio::spawn(connection);

    let links: Vec<LinkMessage> = handle
        .link()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;
    let qdiscs: Vec<TcMessage> = handle
        .qdisc()
        .get()
        .execute()
        .try_collect()
        .await
        .map_err(|e| DataplaneError::Netlink(e.to_string()))?;

    let format_tc_row = |out: &mut String, label: &str, m: &TcMessage| {
        let kind = m
            .attributes
            .iter()
            .find_map(|a| match a {
                TcAttribute::Kind(k) => Some(k.as_str()),
                _ => None,
            })
            .unwrap_or("?");
        let mut bytes = 0u64;
        let mut pkts = 0u32;
        let mut drops = 0u32;
        let mut over = 0u32;
        for a in &m.attributes {
            match a {
                TcAttribute::Stats(s) => {
                    bytes = s.bytes;
                    pkts = s.packets;
                    drops = s.drops;
                    over = s.overlimits;
                }
                TcAttribute::Stats2(list) => {
                    for s2 in list {
                        match s2 {
                            TcStats2::Basic(b) => {
                                bytes = b.bytes;
                                pkts = b.packets;
                            }
                            TcStats2::Queue(q) => {
                                drops = q.drops;
                                over = q.overlimits;
                            }
                            _ => {}
                        }
                    }
                }
                _ => {}
            }
        }
        writeln!(
            out,
            "  {label} {kind:<8} handle={:x}:{:x} parent={:x}:{:x} sent {} ({pkts} pkts, {drops} drops, {over} overlimits)",
            m.header.handle.major,
            m.header.handle.minor,
            m.header.parent.major,
            m.header.parent.minor,
            format_bytes(bytes),
        )
        .ok();
    };

    let mut out = String::new();
    for ifname in config.service.qos.keys() {
        let ifb_name = format!("ifb_{ifname}");
        for (tag, dev_name) in [("egress", ifname.as_str()), ("ingress", ifb_name.as_str())] {
            let Some(idx) = links.iter().find_map(|l| {
                l.attributes
                    .iter()
                    .any(|a| matches!(a, LinkAttribute::IfName(n) if n == dev_name))
                    .then_some(l.header.index as i32)
            }) else {
                continue;
            };
            writeln!(out, "=== {dev_name} ({tag}) ===").ok();
            for qm in qdiscs.iter().filter(|m| m.header.index == idx) {
                format_tc_row(&mut out, "qdisc", qm);
            }
            if let Ok(classes) = handle
                .traffic_class(idx)
                .get()
                .execute()
                .try_collect::<Vec<TcMessage>>()
                .await
            {
                for cm in &classes {
                    format_tc_row(&mut out, "class", cm);
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceBandwidth {
    pub name: String,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_drops: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_drops: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HostBandwidth {
    pub ip: String,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub tx_packets: u64,
    pub rx_packets: u64,
    pub flows: usize,
}

/// Parse `/proc/net/dev` into per-interface RX/TX byte and packet counters.
pub fn parse_proc_net_dev(contents: &str) -> Vec<InterfaceBandwidth> {
    let mut out = Vec::new();
    for line in contents.lines().skip(2) {
        let Some((iface_raw, rest)) = line.split_once(':') else {
            continue;
        };
        let name = iface_raw.trim();
        if name.is_empty() || name == "lo" {
            continue;
        }
        let cols: Vec<u64> = rest
            .split_whitespace()
            .filter_map(|s| s.parse::<u64>().ok())
            .collect();
        if cols.len() >= 12 {
            out.push(InterfaceBandwidth {
                name: name.to_owned(),
                rx_bytes: cols[0],
                rx_packets: cols[1],
                rx_drops: cols[3],
                tx_bytes: cols[8],
                tx_packets: cols[9],
                tx_drops: cols[11],
            });
        }
    }
    out
}

/// Aggregate per-host RX/TX bytes and packets from `/proc/net/nf_conntrack`.
pub fn parse_conntrack_accounting(contents: &str) -> Vec<HostBandwidth> {
    let mut by_ip: BTreeMap<String, HostBandwidth> = BTreeMap::new();
    for line in contents.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let mut srcs = Vec::new();
        let mut pkts = Vec::new();
        let mut bytes = Vec::new();
        for tok in &tokens {
            if let Some(v) = tok.strip_prefix("src=") {
                srcs.push(v);
            } else if let Some(v) = tok.strip_prefix("packets=")
                && let Ok(n) = v.parse::<u64>()
            {
                pkts.push(n);
            } else if let Some(v) = tok.strip_prefix("bytes=")
                && let Ok(n) = v.parse::<u64>()
            {
                bytes.push(n);
            }
        }
        if let Some(&orig_src) = srcs.first() {
            let entry = by_ip
                .entry(orig_src.to_owned())
                .or_insert_with(|| HostBandwidth {
                    ip: orig_src.to_owned(),
                    ..Default::default()
                });
            entry.flows += 1;
            if let Some(&b) = bytes.first() {
                entry.tx_bytes = entry.tx_bytes.saturating_add(b);
            }
            if let Some(&p) = pkts.first() {
                entry.tx_packets = entry.tx_packets.saturating_add(p);
            }
            if let Some(&b) = bytes.get(1) {
                entry.rx_bytes = entry.rx_bytes.saturating_add(b);
            }
            if let Some(&p) = pkts.get(1) {
                entry.rx_packets = entry.rx_packets.saturating_add(p);
            }
        }
    }
    let mut list: Vec<HostBandwidth> = by_ip.into_values().collect();
    list.sort_by(|a, b| (b.rx_bytes + b.tx_bytes).cmp(&(a.rx_bytes + a.tx_bytes)));
    list
}

#[cfg(target_os = "linux")]
fn format_bytes(b: u64) -> String {
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    if b as f64 >= GIB {
        format!("{:.2} GiB", b as f64 / GIB)
    } else if b as f64 >= MIB {
        format!("{:.2} MiB", b as f64 / MIB)
    } else if b >= 1024 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

/// Format live per-interface and/or per-host bandwidth accounting tables.
pub fn query_bandwidth_report(section: Option<&str>) -> Result<String, DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = section;
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        use std::fmt::Write as _;

        let show_ifaces = matches!(section, None | Some("interfaces"));
        let show_hosts = matches!(section, None | Some("hosts"));
        let mut out = String::new();

        if show_ifaces {
            let raw = std::fs::read_to_string("/proc/net/dev")
                .map_err(|e| DataplaneError::Command(format!("read /proc/net/dev: {e}")))?;
            let ifaces = parse_proc_net_dev(&raw);
            writeln!(out, "Interface Bandwidth Accounting:").ok();
            writeln!(
                out,
                "  {:<12} {:>12} {:>10} {:>12} {:>10} {:>8}",
                "Interface", "RX Bytes", "RX Pkts", "TX Bytes", "TX Pkts", "Drops"
            )
            .ok();
            for i in ifaces {
                writeln!(
                    out,
                    "  {:<12} {:>12} {:>10} {:>12} {:>10} {:>8}",
                    i.name,
                    format_bytes(i.rx_bytes),
                    i.rx_packets,
                    format_bytes(i.tx_bytes),
                    i.tx_packets,
                    i.rx_drops + i.tx_drops
                )
                .ok();
            }
        }

        if show_hosts {
            if show_ifaces {
                out.push('\n');
            }
            let raw = crate::read_conntrack_proc_format().unwrap_or_default();
            let hosts = parse_conntrack_accounting(&raw);
            writeln!(out, "Per-Host Bandwidth Accounting (active conntrack flows):").ok();
            if hosts.is_empty() {
                writeln!(out, "  (no active conntrack flows recorded)").ok();
            } else {
                writeln!(
                    out,
                    "  {:<18} {:>12} {:>12} {:>10} {:>10} {:>6}",
                    "Host IP", "RX Bytes", "TX Bytes", "RX Pkts", "TX Pkts", "Flows"
                )
                .ok();
                for h in hosts {
                    writeln!(
                        out,
                        "  {:<18} {:>12} {:>12} {:>10} {:>10} {:>6}",
                        h.ip,
                        format_bytes(h.rx_bytes),
                        format_bytes(h.tx_bytes),
                        h.rx_packets,
                        h.tx_packets,
                        h.flows
                    )
                    .ok();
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
    fn builds_cake_and_htb_netlink_payloads() {
        let cfg = QosInterfaceConfig {
            download_mbps: Some(300),
            upload_mbps: Some(50),
            overhead: Some(18),
            ack_filter: true,
            ..Default::default()
        };
        let cake = build_cake_options_nla(50, &cfg, false);
        assert!(!cake.is_empty());
        assert_eq!(cake.len() % 4, 0);
        // Verify UAPI attribute types: BASE_RATE64(2), DIFFSERV_MODE(3), ACK_FILTER(16), OVERHEAD(6).
        let mut attr_types = Vec::new();
        let mut off = 0;
        while off + 4 <= cake.len() {
            let nlen = u16::from_ne_bytes([cake[off], cake[off + 1]]) as usize;
            let ntype = u16::from_ne_bytes([cake[off + 2], cake[off + 3]]);
            attr_types.push(ntype);
            off += (nlen + 3) & !3;
        }
        assert_eq!(attr_types, vec![2, 3, 16, 6]);

        let init = build_htb_init_nla(0x999);
        assert_eq!(init.len(), 20);
        let ver = u32::from_ne_bytes(init[0..4].try_into().unwrap());
        assert_eq!(ver >> 16, 3);

        let (parms, r64, c64) = build_htb_class_parms(100, 200);
        assert_eq!(parms.len(), 44);
        assert_eq!(r64, 12_500_000);
        assert_eq!(c64, 25_000_000);
    }

    #[test]
    fn parses_proc_net_dev_and_conntrack_accounting() {
        let net_dev = "\
Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 2048000 1500 0 2 0 0 0 0 512000 800 0 1 0 0 0 0
";
        let ifaces = parse_proc_net_dev(net_dev);
        assert_eq!(ifaces.len(), 1);
        assert_eq!(ifaces[0].name, "eth0");
        assert_eq!(ifaces[0].rx_bytes, 2048000);
        assert_eq!(ifaces[0].tx_bytes, 512000);
        assert_eq!(ifaces[0].rx_drops, 2);
        assert_eq!(ifaces[0].tx_drops, 1);

        let ct = "\
ipv4     2 tcp      6 43199 ESTABLISHED src=10.10.1.50 dst=1.1.1.1 sport=51234 dport=443 packets=12 bytes=1500 src=1.1.1.1 dst=203.0.113.5 sport=443 dport=51234 packets=20 bytes=18000 [ASSURED]
ipv4     2 udp      17 179 ASSURED src=10.10.1.50 dst=8.8.8.8 sport=40000 dport=53 packets=2 bytes=140 src=8.8.8.8 dst=203.0.113.5 sport=53 dport=40000 packets=2 bytes=260 [ASSURED]
";
        let hosts = parse_conntrack_accounting(ct);
        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].ip, "10.10.1.50");
        assert_eq!(hosts[0].tx_bytes, 1640);
        assert_eq!(hosts[0].rx_bytes, 18260);
        assert_eq!(hosts[0].flows, 2);
    }
}
