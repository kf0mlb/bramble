//! Atomic `nf_tables` netlink compiler for Bramble's `inet bramble` table.

use std::ffi::CString;
use std::net::IpAddr;

use bramble_config::FirewallAction;
use bramble_config::schema::FirewallRule;
use ipnetwork::IpNetwork;
use nftnl::expr::{
    Cmp, CmpOp, Conntrack, CtState, Immediate, Masquerade, Meta, MetaType, Nat, NatType, Payload,
    PayloadBase, Verdict,
};
use nftnl::{Batch, Chain, ChainType, FinalizedBatch, Hook, MsgType, Policy, Priority, ProtoFamily, Rule, Table};

use crate::DataplaneError;
use crate::plan::{FirewallPlan, ZoneChain};

const TABLE_NAME: &str = "bramble";
const IFNAMSIZ: usize = 16;

fn cstr(s: &str) -> Result<CString, DataplaneError> {
    CString::new(s).map_err(|e| DataplaneError::Nftables(format!("invalid name `{s}`: {e}")))
}

fn pad_ifname(name: &str) -> Result<[u8; IFNAMSIZ], DataplaneError> {
    let bytes = name.as_bytes();
    if bytes.len() >= IFNAMSIZ {
        return Err(DataplaneError::Nftables(format!(
            "interface name `{name}` exceeds {IFNAMSIZ} bytes"
        )));
    }
    let mut buf = [0u8; IFNAMSIZ];
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok(buf)
}

fn send_batch(batch: FinalizedBatch) -> Result<(), DataplaneError> {
    let sock = mnl::Socket::new(mnl::Bus::Netfilter)
        .map_err(|e| DataplaneError::Nftables(format!("open netfilter socket: {e}")))?;
    let portid = sock.portid();

    sock.send_all(&batch)
        .map_err(|e| DataplaneError::Nftables(format!("send nftnl batch: {e}")))?;

    let mut buf = vec![0u8; nftnl::nft_nlmsg_maxsize() as usize];
    let mut seq = 0u32;
    for msg in &batch {
        seq = msg.seq();
    }
    let _ = (portid, seq);

    while let Some(len) = sock
        .recv(&mut buf)
        .ok()
        .filter(|&n| n > 0)
    {
        match mnl::cb_run(&buf[..len], 0, sock.portid()) {
            Ok(mnl::CbResult::Stop) => break,
            Ok(mnl::CbResult::Ok) => continue,
            Err(e) => return Err(DataplaneError::Nftables(format!("kernel rejected batch: {e}"))),
        }
    }

    Ok(())
}

fn action_to_verdict(action: FirewallAction) -> Verdict {
    match action {
        FirewallAction::Accept => Verdict::Accept,
        FirewallAction::Drop | FirewallAction::Reject => Verdict::Drop,
    }
}

fn proto_number(proto: &str) -> Result<u8, DataplaneError> {
    match proto {
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "icmp" => Ok(1),
        "icmpv6" => Ok(58),
        other => Err(DataplaneError::Nftables(format!(
            "unsupported protocol `{other}`"
        ))),
    }
}

/// Apply a compiled [`FirewallPlan`] atomically to the `inet bramble` `nf_tables` table.
pub fn apply_firewall_plan(plan: &FirewallPlan) -> Result<(), DataplaneError> {
    let table_name = cstr(TABLE_NAME)?;
    let table = Table::new(&table_name, ProtoFamily::Inet);

    // Step 1: Ensure `inet bramble` exists so the delete+recreate batch below is always atomic.
    let mut init_batch = Batch::new();
    init_batch.add(&table, MsgType::Add);
    send_batch(init_batch.finalize())?;

    // Step 2: Atomically delete and recreate `inet bramble` with all chains & rules.
    let mut batch = Batch::new();
    batch.add(&table, MsgType::Del);
    batch.add(&table, MsgType::Add);

    // Create all zone-pair chains first so base chains can jump to them.
    let mut chain_objs: Vec<(Chain<'_>, &ZoneChain)> = Vec::with_capacity(plan.zone_chains.len());
    for zc in &plan.zone_chains {
        let cname = cstr(&zc.chain_name)?;
        let chain = Chain::new(&cname, &table);
        batch.add(&chain, MsgType::Add);
        chain_objs.push((chain, zc));
    }

    // Populate each zone-pair chain with its rules + default action.
    for (chain, zc) in &chain_objs {
        for (_id, rule_cfg) in &zc.rules {
            let mut rule = Rule::new(chain);
            build_rule_exprs(&mut rule, rule_cfg)?;
            batch.add(&rule, MsgType::Add);
        }
        let mut default_rule = Rule::new(chain);
        default_rule.add_expr(&action_to_verdict(zc.default_action));
        batch.add(&default_rule, MsgType::Add);
    }

    // Base chains: input, forward, output.
    let input_name = cstr("input")?;
    let mut input_chain = Chain::new(&input_name, &table);
    input_chain.set_hook(Hook::In, Priority::Filter);
    input_chain.set_type(ChainType::Filter);
    input_chain.set_policy(Policy::Drop);
    batch.add(&input_chain, MsgType::Add);
    add_lo_accept(&mut batch, &input_chain, MetaType::IifName)?;
    add_conntrack_rules(&mut batch, &input_chain)?;
    for (ifname, zone) in &plan.iface_to_zone {
        let target = cstr(&format!("zone_{zone}_to_local"))?;
        let mut r = Rule::new(&input_chain);
        r.add_expr(&Meta::new(MetaType::IifName));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(ifname)?.as_slice()));
        r.add_expr(&Verdict::Jump { chain: target });
        batch.add(&r, MsgType::Add);
    }

    let forward_name = cstr("forward")?;
    let mut forward_chain = Chain::new(&forward_name, &table);
    forward_chain.set_hook(Hook::Forward, Priority::Filter);
    forward_chain.set_type(ChainType::Filter);
    forward_chain.set_policy(Policy::Drop);
    batch.add(&forward_chain, MsgType::Add);
    add_conntrack_rules(&mut batch, &forward_chain)?;
    for (iif, from_z) in &plan.iface_to_zone {
        for (oif, to_z) in &plan.iface_to_zone {
            if from_z == to_z {
                continue;
            }
            let target = cstr(&format!("zone_{from_z}_to_{to_z}"))?;
            let mut r = Rule::new(&forward_chain);
            r.add_expr(&Meta::new(MetaType::IifName));
            r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(iif)?.as_slice()));
            r.add_expr(&Meta::new(MetaType::OifName));
            r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(oif)?.as_slice()));
            r.add_expr(&Verdict::Jump { chain: target });
            batch.add(&r, MsgType::Add);
        }
    }

    let output_name = cstr("output")?;
    let mut output_chain = Chain::new(&output_name, &table);
    output_chain.set_hook(Hook::Out, Priority::Filter);
    output_chain.set_type(ChainType::Filter);
    output_chain.set_policy(Policy::Accept);
    batch.add(&output_chain, MsgType::Add);
    add_lo_accept(&mut batch, &output_chain, MetaType::OifName)?;
    add_conntrack_rules(&mut batch, &output_chain)?;
    for (ifname, zone) in &plan.iface_to_zone {
        let target = cstr(&format!("zone_local_to_{zone}"))?;
        let mut r = Rule::new(&output_chain);
        r.add_expr(&Meta::new(MetaType::OifName));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(ifname)?.as_slice()));
        r.add_expr(&Verdict::Jump { chain: target });
        batch.add(&r, MsgType::Add);
    }

    // NAT chains (if any SNAT or DNAT rules exist).
    if !plan.snat_rules.is_empty() {
        let post_name = cstr("postrouting")?;
        let mut post_chain = Chain::new(&post_name, &table);
        post_chain.set_hook(Hook::PostRouting, Priority::SrcNat);
        post_chain.set_type(ChainType::Nat);
        post_chain.set_policy(Policy::Accept);
        batch.add(&post_chain, MsgType::Add);

        for (_id, snat) in &plan.snat_rules {
            let mut r = Rule::new(&post_chain);
            if let Some(oif) = &snat.outbound_interface {
                r.add_expr(&Meta::new(MetaType::OifName));
                r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(oif)?.as_slice()));
            }
            if let Some(src) = &snat.source_address {
                add_cidr_match(&mut r, src, true)?;
            }
            match snat.translation_address.as_deref() {
                Some("masquerade") => {
                    r.add_expr(&Masquerade);
                }
                Some(ip_str) => {
                    let ip: IpAddr = ip_str
                        .parse()
                        .map_err(|e| DataplaneError::Nftables(format!("snat ip {ip_str}: {e}")))?;
                    match ip {
                        IpAddr::V4(v4) => {
                            r.add_expr(&Immediate::new(&v4.octets()[..]));
                            r.add_expr(&Nat {
                                nat_type: NatType::SNat,
                                family: ProtoFamily::Ipv4,
                                ip_register: nftnl::expr::Register::Reg1,
                                port_register: None,
                            });
                        }
                        IpAddr::V6(v6) => {
                            r.add_expr(&Immediate::new(&v6.octets()[..]));
                            r.add_expr(&Nat {
                                nat_type: NatType::SNat,
                                family: ProtoFamily::Ipv6,
                                ip_register: nftnl::expr::Register::Reg1,
                                port_register: None,
                            });
                        }
                    }
                }
                None => continue,
            }
            batch.add(&r, MsgType::Add);
        }
    }

    if !plan.dnat_rules.is_empty() {
        let pre_name = cstr("prerouting")?;
        let mut pre_chain = Chain::new(&pre_name, &table);
        pre_chain.set_hook(Hook::PreRouting, Priority::DstNat);
        pre_chain.set_type(ChainType::Nat);
        pre_chain.set_policy(Policy::Accept);
        batch.add(&pre_chain, MsgType::Add);

        for (_id, dnat) in &plan.dnat_rules {
            let mut r = Rule::new(&pre_chain);
            if let Some(iif) = &dnat.inbound_interface {
                r.add_expr(&Meta::new(MetaType::IifName));
                r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(iif)?.as_slice()));
            }
            if let Some(proto) = &dnat.protocol {
                let pnum = proto_number(proto)?;
                r.add_expr(&Meta::new(MetaType::L4Proto));
                r.add_expr(&Cmp::new(CmpOp::Eq, &[pnum][..]));
            }
            if let Some(dp) = &dnat.destination_port {
                let port: u16 = dp
                    .parse()
                    .map_err(|_| DataplaneError::Nftables(format!("invalid dnat port `{dp}`")))?;
                r.add_expr(&Payload::new(PayloadBase::TransportHeader, 2, 2));
                r.add_expr(&Cmp::new(CmpOp::Eq, &port.to_be_bytes()[..]));
            }
            if let Some(addr) = &dnat.translation_address {
                let ip: IpAddr = addr
                    .parse()
                    .map_err(|e| DataplaneError::Nftables(format!("dnat ip {addr}: {e}")))?;
                let port_reg = if let Some(tp) = &dnat.translation_port {
                    let port: u16 = tp.parse().map_err(|_| {
                        DataplaneError::Nftables(format!("invalid dnat translation port `{tp}`"))
                    })?;
                    r.add_expr(&Immediate::new(&port.to_be_bytes()[..]));
                    Some(nftnl::expr::Register::Reg1)
                } else {
                    None
                };
                match ip {
                    IpAddr::V4(v4) => {
                        r.add_expr(&Immediate::new(&v4.octets()[..]));
                        r.add_expr(&Nat {
                            nat_type: NatType::DNat,
                            family: ProtoFamily::Ipv4,
                            ip_register: nftnl::expr::Register::Reg1,
                            port_register: port_reg,
                        });
                    }
                    IpAddr::V6(v6) => {
                        r.add_expr(&Immediate::new(&v6.octets()[..]));
                        r.add_expr(&Nat {
                            nat_type: NatType::DNat,
                            family: ProtoFamily::Ipv6,
                            ip_register: nftnl::expr::Register::Reg1,
                            port_register: port_reg,
                        });
                    }
                }
            }
            batch.add(&r, MsgType::Add);
        }
    }

    send_batch(batch.finalize())
}

fn add_lo_accept<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
    meta_type: MetaType,
) -> Result<(), DataplaneError> {
    let mut r = Rule::new(chain);
    r.add_expr(&Meta::new(meta_type));
    r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname("lo")?.as_slice()));
    r.add_expr(&Verdict::Accept);
    batch.add(&r, MsgType::Add);
    Ok(())
}

fn add_conntrack_rules<'a>(batch: &mut Batch, chain: &'a Chain<'a>) -> Result<(), DataplaneError> {
    let mut est = Rule::new(chain);
    est.add_expr(&Conntrack::State);
    est.add_expr(&Cmp::new(
        CmpOp::Eq,
        (CtState::ESTABLISHED | CtState::RELATED).bits().to_ne_bytes().as_slice(),
    ));
    est.add_expr(&Verdict::Accept);
    batch.add(&est, MsgType::Add);

    let mut inv = Rule::new(chain);
    inv.add_expr(&Conntrack::State);
    inv.add_expr(&Cmp::new(
        CmpOp::Eq,
        CtState::INVALID.bits().to_ne_bytes().as_slice(),
    ));
    inv.add_expr(&Verdict::Drop);
    batch.add(&inv, MsgType::Add);
    Ok(())
}

fn build_rule_exprs(rule: &mut Rule<'_>, cfg: &FirewallRule) -> Result<(), DataplaneError> {
    if let Some(proto) = &cfg.protocol
        && proto != "all"
    {
        let pnum = proto_number(proto)?;
        rule.add_expr(&Meta::new(MetaType::L4Proto));
        rule.add_expr(&Cmp::new(CmpOp::Eq, &[pnum][..]));
    }
    if let Some(src) = &cfg.source.address {
        add_cidr_match(rule, src, true)?;
    }
    if let Some(dst) = &cfg.destination.address {
        add_cidr_match(rule, dst, false)?;
    }
    if let Some(port_str) = cfg.destination.port.first() {
        let port: u16 = port_str.parse().map_err(|_| {
            DataplaneError::Nftables(format!("invalid destination port `{port_str}`"))
        })?;
        rule.add_expr(&Payload::new(PayloadBase::TransportHeader, 2, 2));
        rule.add_expr(&Cmp::new(CmpOp::Eq, &port.to_be_bytes()[..]));
    }
    rule.add_expr(&action_to_verdict(cfg.action));
    Ok(())
}

fn add_cidr_match(rule: &mut Rule<'_>, cidr: &str, is_src: bool) -> Result<(), DataplaneError> {
    let net: IpNetwork = cidr
        .parse()
        .map_err(|e| DataplaneError::Nftables(format!("invalid CIDR `{cidr}`: {e}")))?;
    match net {
        IpNetwork::V4(v4) => {
            let offset = if is_src { 12 } else { 16 };
            rule.add_expr(&Meta::new(MetaType::NfProto));
            rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV4 as u8][..]));
            rule.add_expr(&Payload::new(PayloadBase::NetworkHeader, offset, 4));
            let mask = v4.mask().octets();
            let masked_ip: Vec<u8> = v4
                .network()
                .octets()
                .iter()
                .zip(mask.iter())
                .map(|(a, m)| a & m)
                .collect();
            rule.add_expr(&nftnl::expr::Bitwise::new(&mask[..], &[0u8; 4][..]));
            rule.add_expr(&Cmp::new(CmpOp::Eq, masked_ip.as_slice()));
        }
        IpNetwork::V6(v6) => {
            let offset = if is_src { 8 } else { 24 };
            rule.add_expr(&Meta::new(MetaType::NfProto));
            rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV6 as u8][..]));
            rule.add_expr(&Payload::new(PayloadBase::NetworkHeader, offset, 16));
            let mask = v6.mask().octets();
            let masked_ip: Vec<u8> = v6
                .network()
                .octets()
                .iter()
                .zip(mask.iter())
                .map(|(a, m)| a & m)
                .collect();
            rule.add_expr(&nftnl::expr::Bitwise::new(&mask[..], &[0u8; 16][..]));
            rule.add_expr(&Cmp::new(CmpOp::Eq, masked_ip.as_slice()));
        }
    }
    Ok(())
}
