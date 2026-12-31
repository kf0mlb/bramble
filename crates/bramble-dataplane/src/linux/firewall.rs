//! Atomic `nf_tables` netlink compiler for Bramble's `inet bramble` table.

use std::ffi::CString;
use std::net::IpAddr;

use bramble_config::FirewallAction;
use bramble_config::schema::{FirewallRule, SynFloodScope};
use ipnetwork::IpNetwork;
use nftnl::expr::{
    Bitwise, Cmp, CmpOp, ConntrackStatus, Counter, Expression, IcmpCode, Immediate, Lookup,
    Masquerade, Nat, NatType, Payload, Register, RejectionType, States, TransportHeaderField,
    Verdict,
};
use nftnl::set::Set;
use nftnl::{
    Batch, Chain, ChainType, FinalizedBatch, Hook, MsgType, Policy, ProtoFamily, Rule, Table,
    nft_expr,
};

use crate::DataplaneError;
use crate::plan::{FirewallPlan, ZoneChain};

const TABLE_NAME: &str = "bramble";
const IFNAMSIZ: usize = 16;

const PRI_NAT_DST: i32 = -100;
const PRI_FILTER: i32 = 0;
const PRI_NAT_SRC: i32 = 100;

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

fn open_netfilter_socket() -> Result<mnl::Socket, DataplaneError> {
    use std::os::unix::io::AsRawFd;

    let sock = mnl::Socket::new(mnl::Bus::Netfilter)
        .map_err(|e| DataplaneError::Nftables(format!("open netfilter socket: {e}")))?;
    let tv = libc::timeval {
        tv_sec: 5,
        tv_usec: 0,
    };
    unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            (&tv as *const libc::timeval).cast(),
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }
    Ok(sock)
}

fn send_batch(batch: FinalizedBatch) -> Result<(), DataplaneError> {
    let sock = open_netfilter_socket()?;
    let portid = sock.portid();

    sock.send_all(&batch)
        .map_err(|e| DataplaneError::Nftables(format!("send nftnl batch: {e}")))?;

    let mut buf = vec![0u8; nftnl::nft_nlmsg_maxsize() as usize];
    while let Some(len) = sock.recv(&mut buf).ok().filter(|&n| n > 0) {
        match mnl::cb_run(&buf[..len], 0, portid) {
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
        FirewallAction::Drop => Verdict::Drop,
        FirewallAction::Reject => Verdict::Reject(RejectionType::Icmp(IcmpCode::AdminProhibited)),
    }
}

fn proto_number(proto: &str) -> Result<u8, DataplaneError> {
    match proto.to_ascii_lowercase().as_str() {
        "icmp" => Ok(1),
        "igmp" => Ok(2),
        "ipip" => Ok(4),
        "tcp" => Ok(6),
        "udp" => Ok(17),
        "sit" | "ipv6" => Ok(41),
        "gre" => Ok(47),
        "esp" => Ok(50),
        "ah" => Ok(51),
        "icmpv6" => Ok(58),
        "ospf" => Ok(89),
        "pim" => Ok(103),
        "vrrp" => Ok(112),
        "sctp" => Ok(132),
        other => other.parse::<u8>().map_err(|_| {
            DataplaneError::Nftables(format!("unsupported protocol `{proto}`"))
        }),
    }
}

/// Apply a compiled [`FirewallPlan`] to the `inet bramble` `nf_tables` table.
///
/// # Atomicity
///
/// Without flowtable offload the whole apply is one `nf_tables` transaction - `add table`,
/// `delete table`, `add table`, then every chain and rule - so the kernel either swaps in the new
/// ruleset wholesale or rejects it and leaves the previous one untouched. There is no window in
/// which the box is unfiltered.
///
/// With flowtable offload enabled, `create_flowtable` has to send its own netlink message, and
/// the flowtable it creates would be destroyed by a `delete table` in a later batch. That path
/// therefore still tears the table down, creates the flowtable, and sends the rules in a second
/// transaction. Two things narrow the risk: the batch is built (and so the plan fully validated)
/// before anything is torn down, and if the second transaction is rejected the table is left empty
/// - fail *open* - so [`install_emergency_deny_all`] replaces it with a deny-all ruleset instead.
pub fn apply_firewall_plan(plan: &FirewallPlan) -> Result<(), DataplaneError> {
    let table_name = cstr(TABLE_NAME)?;
    let table = Table::new(&table_name, ProtoFamily::Inet);

    let want_flowtable = plan.flowtable_offload != bramble_config::FlowtableOffloadMode::Off
        && !plan.iface_to_zone.is_empty();

    if !want_flowtable {
        // One transaction. Every `?` below fires while the batch is still being assembled in
        // userspace, so a malformed plan is rejected without the kernel being touched at all.
        let batch = build_ruleset_batch(plan, &table, true, false)?;
        return send_batch(batch.finalize());
    }

    // Validate the plan by building the batch and discarding it. A bad CIDR or port must not be
    // discovered after the table has already been flushed.
    let _ = build_ruleset_batch(plan, &table, false, true)?;

    // Ensure `inet bramble` exists, then delete and recreate it.
    let mut init_batch = Batch::new();
    init_batch.add(&table, MsgType::Add);
    send_batch(init_batch.finalize())?;

    let mut reset_batch = Batch::new();
    reset_batch.add(&table, MsgType::Del);
    reset_batch.add(&table, MsgType::Add);
    send_batch(reset_batch.finalize())?;

    // From here the table is empty: any failure leaves the box unfiltered unless we fail closed.
    // Only register existing Ethernet-like devices (ARPHRD_ETHER == 1, excluding VXLAN overlays)
    // in the flowtable so virtual L3 tunnels (`wg*`, `gre*`, `vti*`, `ppp*`) or not-yet-up links
    // do not cause `NFT_MSG_NEWFLOWTABLE` to fail.
    let devs: Vec<&str> = plan
        .iface_to_zone
        .keys()
        .map(String::as_str)
        .filter(|dev| {
            !dev.starts_with("vxlan")
                && std::fs::read_to_string(format!("/sys/class/net/{dev}/type"))
                    .map(|t| t.trim() == "1")
                    .unwrap_or(false)
        })
        .collect();
    let hw = plan.flowtable_offload == bramble_config::FlowtableOffloadMode::Hardware;
    let flowtable_ready = !devs.is_empty()
        && (create_flowtable(&devs, hw).is_ok() || (hw && create_flowtable(&devs, false).is_ok()));

    let result = build_ruleset_batch(plan, &table, false, flowtable_ready)
        .and_then(|batch| send_batch(batch.finalize()));

    match result {
        Ok(()) => Ok(()),
        Err(e) => match install_emergency_deny_all() {
            Ok(()) => Err(DataplaneError::Nftables(format!(
                "firewall apply failed ({e}); an emergency deny-all ruleset was installed in its place"
            ))),
            Err(fallback) => Err(DataplaneError::Nftables(format!(
                "firewall apply failed ({e}) and the emergency deny-all fallback also failed ({fallback}); the system may be unfiltered"
            ))),
        },
    }
}

/// Build the full chain/rule transaction for `plan`.
///
/// `reset_table` prepends `add`/`delete`/`add` of the table itself, which makes the returned batch
/// a complete self-contained replacement of the ruleset. `flowtable_ready` says whether a
/// `flow offload @ft_fastpath` rule may be emitted into the forward chain.
fn build_ruleset_batch<'a>(
    plan: &FirewallPlan,
    table: &'a Table,
    reset_table: bool,
    flowtable_ready: bool,
) -> Result<Batch, DataplaneError> {
    let mut batch = Batch::new();

    if reset_table {
        // `add` first so the `delete` cannot fail on a table that does not exist yet; the trailing
        // `add` recreates it empty. All three are part of the same transaction.
        batch.add(table, MsgType::Add);
        batch.add(table, MsgType::Del);
        batch.add(table, MsgType::Add);
    }

    // Create object chains (`obj_<name>_s` / `_d`) before zone-pair chains so rules can jump to them.
    for obj_name in &plan.object_names {
        for suffix in ["s", "d"] {
            let cname = cstr(&format!("obj_{obj_name}_{suffix}"))?;
            let chain = Chain::new(&cname, table);
            batch.add(&chain, MsgType::Add);
        }
    }

    // Create all zone-pair chains first so base chains can jump to them.
    let mut chain_objs: Vec<(Chain<'_>, &ZoneChain)> = Vec::with_capacity(plan.zone_chains.len());
    for zc in &plan.zone_chains {
        let cname = cstr(&zc.chain_name)?;
        let chain = Chain::new(&cname, table);
        batch.add(&chain, MsgType::Add);
        chain_objs.push((chain, zc));
    }

    // Populate each zone-pair chain with its rules + default action (all rules and default
    // actions emit a kernel `bramble:<from>-<to>:<rule>:<action> ` log event for new flows).
    for (chain, zc) in &chain_objs {
        for (id, rule_cfg) in &zc.rules {
            let prefix = format!(
                "bramble:{}-{}:{id}:{} ",
                zc.from_zone, zc.to_zone, rule_cfg.action
            );
            add_policy_rule(&mut batch, chain, rule_cfg, &prefix)?;
        }
        let def_prefix = format!(
            "bramble:{}-{}:default:{} ",
            zc.from_zone, zc.to_zone, zc.default_action
        );
        let mut default_rule = Rule::new(chain);
        default_rule.add_expr(&Counter);
        default_rule.add_expr(&NftLog {
            prefix: cstr(&def_prefix)?,
        });
        default_rule.add_expr(&action_to_verdict(zc.default_action));
        batch.add(&default_rule, MsgType::Add);
    }

    // Base chains: input, forward, output.
    let input_name = cstr("input")?;
    let mut input_chain = Chain::new(&input_name, table);
    input_chain.set_hook(Hook::In, PRI_FILTER);
    input_chain.set_type(ChainType::Filter);
    input_chain.set_policy(Policy::Drop);
    batch.add(&input_chain, MsgType::Add);
    add_lo_accept(&mut batch, &input_chain, true)?;
    add_conntrack_rules(&mut batch, &input_chain)?;
    for vrrp_if in &plan.vrrp_interfaces {
        let mut r = Rule::new(&input_chain);
        r.add_expr(&nft_expr!(meta iifname));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(vrrp_if)?.as_slice()));
        r.add_expr(&nft_expr!(meta l4proto));
        r.add_expr(&Cmp::new(CmpOp::Eq, &[112u8][..]));
        r.add_expr(&Verdict::Accept);
        batch.add(&r, MsgType::Add);
    }
    if plan.syn_flood_protection {
        add_syn_flood_protection(&mut batch, &input_chain, plan)?;
    }
    if plan.wan_bogon_protection {
        add_wan_bogon_protection(&mut batch, &input_chain, plan)?;
    }
    for (ifname, zone) in &plan.iface_to_zone {
        let target = cstr(&format!("zone_{zone}_to_local"))?;
        let mut r = Rule::new(&input_chain);
        r.add_expr(&nft_expr!(meta iifname));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(ifname)?.as_slice()));
        r.add_expr(&Verdict::Jump { chain: target });
        batch.add(&r, MsgType::Add);
    }

    let forward_name = cstr("forward")?;
    let mut forward_chain = Chain::new(&forward_name, table);
    forward_chain.set_hook(Hook::Forward, PRI_FILTER);
    forward_chain.set_type(ChainType::Filter);
    forward_chain.set_policy(Policy::Drop);
    batch.add(&forward_chain, MsgType::Add);
    if flowtable_ready {
        // Keep established/related IPsec tunnel flows out of the software/hardware flowtable
        // fastpath so packets still traverse Linux XFRM policy lookup and ESP encryption.
        for (local_pfx, remote_pfx) in &plan.ipsec_bypass_pairs {
            for (src_pfx, dst_pfx) in [(local_pfx, remote_pfx), (remote_pfx, local_pfx)] {
                let mut r = Rule::new(&forward_chain);
                r.add_expr(&nft_expr!(ct state));
                r.add_expr(&Bitwise::new(
                    &(States::ESTABLISHED | States::RELATED)
                        .bits()
                        .to_ne_bytes()[..],
                    &[0u8; 4][..],
                ));
                r.add_expr(&Cmp::new(CmpOp::Neq, &[0u8; 4][..]));
                add_cidr_match(&mut r, src_pfx, true)?;
                add_cidr_match(&mut r, dst_pfx, false)?;
                r.add_expr(&Verdict::Accept);
                batch.add(&r, MsgType::Add);
            }
        }
        add_flowtable_offload_rule(&mut batch, &forward_chain)?;
    }
    add_conntrack_rules(&mut batch, &forward_chain)?;
    if plan.syn_flood_protection {
        add_syn_flood_protection(&mut batch, &forward_chain, plan)?;
    }
    if plan.wan_bogon_protection {
        add_wan_bogon_protection(&mut batch, &forward_chain, plan)?;
    }
    for lan_iface in &plan.hairpin_lan_interfaces {
        let mut r = Rule::new(&forward_chain);
        r.add_expr(&nft_expr!(meta iifname));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(lan_iface)?.as_slice()));
        r.add_expr(&nft_expr!(meta oifname));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(lan_iface)?.as_slice()));
        r.add_expr(&nft_expr!(ct status));
        r.add_expr(&Bitwise::new(
            &ConntrackStatus::DST_NAT.bits().to_ne_bytes()[..],
            &[0u8; 4][..],
        ));
        r.add_expr(&Cmp::new(CmpOp::Neq, &[0u8; 4][..]));
        r.add_expr(&Verdict::Accept);
        batch.add(&r, MsgType::Add);
    }
    let defined_chains: std::collections::HashSet<&str> = plan
        .zone_chains
        .iter()
        .map(|zc| zc.chain_name.as_str())
        .collect();
    for (iif, from_z) in &plan.iface_to_zone {
        for (oif, to_z) in &plan.iface_to_zone {
            let cname = format!("zone_{from_z}_to_{to_z}");
            if from_z == to_z && !defined_chains.contains(cname.as_str()) {
                continue;
            }
            let target = cstr(&cname)?;
            let mut r = Rule::new(&forward_chain);
            r.add_expr(&nft_expr!(meta iifname));
            r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(iif)?.as_slice()));
            r.add_expr(&nft_expr!(meta oifname));
            r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(oif)?.as_slice()));
            r.add_expr(&Verdict::Jump { chain: target });
            batch.add(&r, MsgType::Add);
        }
    }

    let output_name = cstr("output")?;
    let mut output_chain = Chain::new(&output_name, table);
    output_chain.set_hook(Hook::Out, PRI_FILTER);
    output_chain.set_type(ChainType::Filter);
    output_chain.set_policy(Policy::Accept);
    batch.add(&output_chain, MsgType::Add);
    add_lo_accept(&mut batch, &output_chain, false)?;
    add_conntrack_rules(&mut batch, &output_chain)?;
    for (ifname, zone) in &plan.iface_to_zone {
        let target = cstr(&format!("zone_local_to_{zone}"))?;
        let mut r = Rule::new(&output_chain);
        r.add_expr(&nft_expr!(meta oifname));
        r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(ifname)?.as_slice()));
        r.add_expr(&Verdict::Jump { chain: target });
        batch.add(&r, MsgType::Add);
    }

    // NAT chains: in Linux nf_tables, `type nat` only registers a netfilter NAT hook on base
    // chains that actually exist. Reverse-SNAT (un-masquerading returning replies) runs in
    // `prerouting`, and reverse-DNAT runs in `postrouting`, so whenever ANY NAT rule is
    // configured we MUST create BOTH `prerouting` and `postrouting` `type nat` base chains.
    let has_nat = !plan.snat_rules.is_empty()
        || !plan.dnat_rules.is_empty()
        || !plan.hairpin_lan_interfaces.is_empty();
    if has_nat {
        let post_name = cstr("postrouting")?;
        let mut post_chain = Chain::new(&post_name, table);
        post_chain.set_hook(Hook::PostRouting, PRI_NAT_SRC);
        post_chain.set_type(ChainType::Nat);
        post_chain.set_policy(Policy::Accept);
        batch.add(&post_chain, MsgType::Add);

        // Bypass SNAT/masquerade for traffic matching enabled policy-based IPsec selectors
        // so packets preserve their `local_prefix` source IP for kernel XFRM encryption.
        for (local_pfx, remote_pfx) in &plan.ipsec_bypass_pairs {
            let mut r = Rule::new(&post_chain);
            add_cidr_match(&mut r, local_pfx, true)?;
            add_cidr_match(&mut r, remote_pfx, false)?;
            r.add_expr(&Verdict::Accept);
            batch.add(&r, MsgType::Add);
        }

        for (_id, snat) in &plan.snat_rules {
            let mut r = Rule::new(&post_chain);
            if let Some(oif) = &snat.outbound_interface {
                r.add_expr(&nft_expr!(meta oifname));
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
                            r.add_expr(&nft_expr!(meta nfproto));
                            r.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV4 as u8][..]));
                            r.add_expr(&Immediate::new(v4.octets(), Register::Reg1));
                            r.add_expr(&Nat {
                                nat_type: NatType::SNat,
                                family: ProtoFamily::Ipv4,
                                ip_register: Register::Reg1,
                                port_register: None,
                            });
                        }
                        IpAddr::V6(v6) => {
                            r.add_expr(&nft_expr!(meta nfproto));
                            r.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV6 as u8][..]));
                            r.add_expr(&Immediate::new(v6.octets(), Register::Reg1));
                            r.add_expr(&Nat {
                                nat_type: NatType::SNat,
                                family: ProtoFamily::Ipv6,
                                ip_register: Register::Reg1,
                                port_register: None,
                            });
                        }
                    }
                }
                None => continue,
            }
            batch.add(&r, MsgType::Add);
        }

        // Hairpin NAT: masquerade DNAT'd traffic egressing back onto a LAN interface.
        for lan_iface in &plan.hairpin_lan_interfaces {
            let mut r = Rule::new(&post_chain);
            r.add_expr(&nft_expr!(meta oifname));
            r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(lan_iface)?.as_slice()));
            r.add_expr(&nft_expr!(ct status));
            r.add_expr(&Bitwise::new(
                &ConntrackStatus::DST_NAT.bits().to_ne_bytes()[..],
                &[0u8; 4][..],
            ));
            r.add_expr(&Cmp::new(CmpOp::Neq, &[0u8; 4][..]));
            r.add_expr(&Masquerade);
            batch.add(&r, MsgType::Add);
        }
    }

    if has_nat {
        let pre_name = cstr("prerouting")?;
        let mut pre_chain = Chain::new(&pre_name, table);
        pre_chain.set_hook(Hook::PreRouting, PRI_NAT_DST);
        pre_chain.set_type(ChainType::Nat);
        pre_chain.set_policy(Policy::Accept);
        batch.add(&pre_chain, MsgType::Add);

        for (_id, dnat) in &plan.dnat_rules {
            let Some(addr) = &dnat.translation_address else {
                continue;
            };
            let target_ip: IpAddr = addr
                .parse()
                .map_err(|e| DataplaneError::Nftables(format!("dnat ip {addr}: {e}")))?;

            for pnum in expand_protocols(dnat.protocol.as_deref())? {
                // 1. Standard inbound DNAT rule.
                let mut r = Rule::new(&pre_chain);
                if let Some(iif) = &dnat.inbound_interface {
                    r.add_expr(&nft_expr!(meta iifname));
                    r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(iif)?.as_slice()));
                }
                if let Some(da) = &dnat.destination_address {
                    let da_ip: IpAddr = da.parse().map_err(|e| {
                        DataplaneError::Nftables(format!("dnat dest ip {da}: {e}"))
                    })?;
                    add_ip_match(&mut r, da_ip, false);
                }
                add_dnat_l4_and_action(
                    &mut r,
                    pnum,
                    dnat.destination_port.as_deref(),
                    target_ip,
                    dnat.translation_port.as_deref(),
                )?;
                batch.add(&r, MsgType::Add);

                // 2. Hairpin NAT reflection rules on LAN interfaces.
                if dnat.hairpin && !plan.hairpin_lan_interfaces.is_empty() {
                    let wan_ips: Vec<IpAddr> = if let Some(da) = &dnat.destination_address {
                        vec![da.parse().map_err(|e| {
                            DataplaneError::Nftables(format!("dnat dest ip {da}: {e}"))
                        })?]
                    } else if let Some(iif) = &dnat.inbound_interface {
                        get_interface_ips(iif)
                    } else {
                        Vec::new()
                    };
                    for lan_iface in &plan.hairpin_lan_interfaces {
                        for &wan_ip in &wan_ips {
                            if wan_ip.is_ipv4() != target_ip.is_ipv4() {
                                continue;
                            }
                            let mut hr = Rule::new(&pre_chain);
                            hr.add_expr(&nft_expr!(meta iifname));
                            hr.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname(lan_iface)?.as_slice()));
                            add_ip_match(&mut hr, wan_ip, false);
                            add_dnat_l4_and_action(
                                &mut hr,
                                pnum,
                                dnat.destination_port.as_deref(),
                                target_ip,
                                dnat.translation_port.as_deref(),
                            )?;
                            batch.add(&hr, MsgType::Add);
                        }
                    }
                }
            }
        }
    }

    Ok(batch)
}

/// Replace the `inet bramble` table with a minimal deny-all ruleset.
///
/// Used only when a firewall apply has already torn the real table down and then failed, which
/// would otherwise leave the box forwarding and accepting everything. Loopback and
/// established/related traffic are still accepted so an in-flight console or SSH session survives
/// long enough for an operator to fix the configuration; forwarding is dropped outright.
pub fn install_emergency_deny_all() -> Result<(), DataplaneError> {
    let table_name = cstr(TABLE_NAME)?;
    let table = Table::new(&table_name, ProtoFamily::Inet);

    let mut batch = Batch::new();
    batch.add(&table, MsgType::Add);
    batch.add(&table, MsgType::Del);
    batch.add(&table, MsgType::Add);

    let input_name = cstr("input")?;
    let mut input_chain = Chain::new(&input_name, &table);
    input_chain.set_hook(Hook::In, PRI_FILTER);
    input_chain.set_type(ChainType::Filter);
    input_chain.set_policy(Policy::Drop);
    batch.add(&input_chain, MsgType::Add);
    add_lo_accept(&mut batch, &input_chain, true)?;
    add_conntrack_rules(&mut batch, &input_chain)?;

    let forward_name = cstr("forward")?;
    let mut forward_chain = Chain::new(&forward_name, &table);
    forward_chain.set_hook(Hook::Forward, PRI_FILTER);
    forward_chain.set_type(ChainType::Filter);
    forward_chain.set_policy(Policy::Drop);
    batch.add(&forward_chain, MsgType::Add);

    let output_name = cstr("output")?;
    let mut output_chain = Chain::new(&output_name, &table);
    output_chain.set_hook(Hook::Out, PRI_FILTER);
    output_chain.set_type(ChainType::Filter);
    output_chain.set_policy(Policy::Accept);
    batch.add(&output_chain, MsgType::Add);

    send_batch(batch.finalize())
}

fn expand_protocols(proto: Option<&str>) -> Result<Vec<Option<u8>>, DataplaneError> {
    match proto {
        None => Ok(vec![None]),
        // `all` is the schema's "do not constrain the protocol" value, same as leaving it unset.
        Some(p) if p.eq_ignore_ascii_case("all") => Ok(vec![None]),
        Some(p) if p.eq_ignore_ascii_case("tcp_udp") || p.eq_ignore_ascii_case("tcp/udp") => {
            Ok(vec![Some(6), Some(17)])
        }
        Some(p) => Ok(vec![Some(proto_number(p)?)]),
    }
}

fn add_ip_match(rule: &mut Rule<'_>, ip: IpAddr, is_src: bool) {
    let _ = add_cidr_match(rule, &ip.to_string(), is_src);
}

/// Emit a transport-layer port match for `port_spec`, which is either `<port>` or `<start>-<end>`.
///
/// The L4 header is selected from `pnum` so that a UDP rule matches `udp sport`/`udp dport` rather
/// than silently comparing TCP header offsets.
fn add_l4_port_match(
    rule: &mut Rule<'_>,
    pnum: Option<u8>,
    port_spec: &str,
    is_src: bool,
) -> Result<(), DataplaneError> {
    // ICMP and friends have no port numbers; reading the TCP header offsets there would match
    // arbitrary payload bytes.
    if let Some(p) = pnum
        && p != 6
        && p != 17
    {
        return Err(DataplaneError::Nftables(format!(
            "protocol number {p} has no ports, but port `{port_spec}` was configured"
        )));
    }
    let push_port = |r: &mut Rule<'_>| match (pnum, is_src) {
        (Some(17), true) => r.add_expr(&nft_expr!(payload udp sport)),
        (Some(17), false) => r.add_expr(&nft_expr!(payload udp dport)),
        (_, true) => r.add_expr(&nft_expr!(payload tcp sport)),
        (_, false) => r.add_expr(&nft_expr!(payload tcp dport)),
    };
    if let Some((start_s, end_s)) = port_spec.split_once('-') {
        let start: u16 = start_s
            .trim()
            .parse()
            .map_err(|_| DataplaneError::Nftables(format!("invalid port range `{port_spec}`")))?;
        let end: u16 = end_s
            .trim()
            .parse()
            .map_err(|_| DataplaneError::Nftables(format!("invalid port range `{port_spec}`")))?;
        if start > end {
            return Err(DataplaneError::Nftables(format!(
                "invalid port range `{port_spec}`: start is greater than end"
            )));
        }
        push_port(rule);
        rule.add_expr(&Cmp::new(CmpOp::Gte, &start.to_be_bytes()[..]));
        push_port(rule);
        rule.add_expr(&Cmp::new(CmpOp::Lte, &end.to_be_bytes()[..]));
    } else {
        let port: u16 = port_spec
            .trim()
            .parse()
            .map_err(|_| DataplaneError::Nftables(format!("invalid port `{port_spec}`")))?;
        push_port(rule);
        rule.add_expr(&Cmp::new(CmpOp::Eq, &port.to_be_bytes()[..]));
    }
    Ok(())
}

fn add_l4_dport_match(
    rule: &mut Rule<'_>,
    pnum: Option<u8>,
    port_spec: &str,
) -> Result<(), DataplaneError> {
    add_l4_port_match(rule, pnum, port_spec, false)
}

fn add_dnat_l4_and_action(
    rule: &mut Rule<'_>,
    pnum: Option<u8>,
    dest_port: Option<&str>,
    target_ip: IpAddr,
    trans_port: Option<&str>,
) -> Result<(), DataplaneError> {
    if let Some(p) = pnum {
        rule.add_expr(&nft_expr!(meta l4proto));
        rule.add_expr(&Cmp::new(CmpOp::Eq, &[p][..]));
    }
    if let Some(dp) = dest_port {
        add_l4_dport_match(rule, pnum, dp)?;
    }
    let port_reg = if let Some(tp) = trans_port {
        let port: u16 = tp
            .parse()
            .map_err(|_| DataplaneError::Nftables(format!("invalid dnat translation port `{tp}`")))?;
        rule.add_expr(&Immediate::new(port.to_be_bytes(), Register::Reg2));
        Some(Register::Reg2)
    } else {
        None
    };
    match target_ip {
        IpAddr::V4(v4) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV4 as u8][..]));
            rule.add_expr(&Immediate::new(v4.octets(), Register::Reg1));
            rule.add_expr(&Nat {
                nat_type: NatType::DNat,
                family: ProtoFamily::Ipv4,
                ip_register: Register::Reg1,
                port_register: port_reg,
            });
        }
        IpAddr::V6(v6) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV6 as u8][..]));
            rule.add_expr(&Immediate::new(v6.octets(), Register::Reg1));
            rule.add_expr(&Nat {
                nat_type: NatType::DNat,
                family: ProtoFamily::Ipv6,
                ip_register: Register::Reg1,
                port_register: port_reg,
            });
        }
    }
    Ok(())
}

fn get_interface_ips(ifname: &str) -> Vec<IpAddr> {
    let mut ips = Vec::new();
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    unsafe {
        if libc::getifaddrs(&mut ifap) != 0 || ifap.is_null() {
            return ips;
        }
        let mut cur = ifap;
        while !cur.is_null() {
            let ifa = &*cur;
            if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                if let Ok(name) = std::ffi::CStr::from_ptr(ifa.ifa_name).to_str()
                    && name == ifname
                {
                    let family = (*ifa.ifa_addr).sa_family as i32;
                    if family == libc::AF_INET {
                        let sin = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                        let octets = sin.sin_addr.s_addr.to_ne_bytes();
                        ips.push(IpAddr::V4(std::net::Ipv4Addr::from(octets)));
                    } else if family == libc::AF_INET6 {
                        let sin6 = &*(ifa.ifa_addr as *const libc::sockaddr_in6);
                        let ip6 = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
                        if !ip6.is_unicast_link_local() {
                            ips.push(IpAddr::V6(ip6));
                        }
                    }
                }
            }
            cur = ifa.ifa_next;
        }
        libc::freeifaddrs(ifap);
    }
    ips
}

struct NftFlowOffload {
    name: CString,
}

impl Expression for NftFlowOffload {
    fn to_expr(&self, _rule: &Rule) -> *mut nftnl_sys::nftnl_expr {
        unsafe {
            let expr = nftnl_sys::nftnl_expr_alloc(c"flow_offload".as_ptr());
            assert!(!expr.is_null(), "failed to allocate nftnl flow_offload expr");
            nftnl_sys::nftnl_expr_set_str(expr, 0, self.name.as_ptr());
            expr
        }
    }
}

fn add_flowtable_offload_rule<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
) -> Result<(), DataplaneError> {
    let mut r = Rule::new(chain);
    r.add_expr(&nft_expr!(ct state));
    r.add_expr(&Bitwise::new(
        &States::ESTABLISHED.bits().to_ne_bytes()[..],
        &[0u8; 4][..],
    ));
    r.add_expr(&Cmp::new(CmpOp::Neq, &[0u8; 4][..]));
    r.add_expr(&NftFlowOffload {
        name: cstr("ft_fastpath")?,
    });
    batch.add(&r, MsgType::Add);
    Ok(())
}

fn push_nla(buf: &mut Vec<u8>, attr_type: u16, payload: &[u8]) {
    let len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&len.to_ne_bytes());
    buf.extend_from_slice(&attr_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    while buf.len() % 4 != 0 {
        buf.push(0);
    }
}

fn batch_ctrl_msg(msg_type: u16, seq: u32) -> [u8; 20] {
    let mut m = [0u8; 20];
    m[0..4].copy_from_slice(&20u32.to_ne_bytes());
    m[4..6].copy_from_slice(&msg_type.to_ne_bytes());
    m[6..8].copy_from_slice(&(libc::NLM_F_REQUEST as u16).to_ne_bytes());
    m[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nfgenmsg: nfgen_family = 0, version = 0, res_id = NFNL_SUBSYS_NFTABLES (10) in BE
    m[18..20].copy_from_slice(&10u16.to_be_bytes());
    m
}

fn create_flowtable(devices: &[&str], hw_offload: bool) -> Result<(), DataplaneError> {
    const NFNL_SUBSYS_NFTABLES: u16 = 10;
    const NFNL_MSG_BATCH_BEGIN: u16 = 0x0010;
    const NFNL_MSG_BATCH_END: u16 = 0x0011;
    const NFT_MSG_NEWFLOWTABLE: u16 = 23;
    const NFTA_FLOWTABLE_TABLE: u16 = 1;
    const NFTA_FLOWTABLE_NAME: u16 = 2;
    const NFTA_FLOWTABLE_HOOK: u16 = 3;
    const NFTA_FLOWTABLE_FLAGS: u16 = 5;
    const NFTA_FLOWTABLE_HOOK_NUM: u16 = 1;
    const NFTA_FLOWTABLE_HOOK_PRIORITY: u16 = 2;
    const NFTA_FLOWTABLE_HOOK_DEVS: u16 = 3;
    const NFTA_DEVICE_NAME: u16 = 1;
    const NLA_F_NESTED: u16 = 1 << 15;

    let mut devs_payload = Vec::new();
    for dev in devices {
        let mut s = dev.as_bytes().to_vec();
        s.push(0);
        push_nla(&mut devs_payload, NFTA_DEVICE_NAME, &s);
    }
    let mut hook_payload = Vec::new();
    push_nla(&mut hook_payload, NFTA_FLOWTABLE_HOOK_NUM, &0u32.to_be_bytes());
    push_nla(
        &mut hook_payload,
        NFTA_FLOWTABLE_HOOK_PRIORITY,
        &0i32.to_be_bytes(),
    );
    push_nla(
        &mut hook_payload,
        NFTA_FLOWTABLE_HOOK_DEVS | NLA_F_NESTED,
        &devs_payload,
    );

    let mut attrs = Vec::new();
    push_nla(&mut attrs, NFTA_FLOWTABLE_TABLE, b"bramble\0");
    push_nla(&mut attrs, NFTA_FLOWTABLE_NAME, b"ft_fastpath\0");
    push_nla(&mut attrs, NFTA_FLOWTABLE_HOOK | NLA_F_NESTED, &hook_payload);
    if hw_offload {
        push_nla(&mut attrs, NFTA_FLOWTABLE_FLAGS, &1u32.to_be_bytes());
    }

    let ft_len = (16 + 4 + attrs.len()) as u32;
    let mut ft_msg = Vec::with_capacity(ft_len as usize);
    ft_msg.extend_from_slice(&ft_len.to_ne_bytes());
    ft_msg.extend_from_slice(&((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWFLOWTABLE).to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_CREATE | libc::NLM_F_ACK) as u16;
    ft_msg.extend_from_slice(&flags.to_ne_bytes());
    ft_msg.extend_from_slice(&1u32.to_ne_bytes());
    ft_msg.extend_from_slice(&0u32.to_ne_bytes());
    ft_msg.push(1); // NFPROTO_INET
    ft_msg.push(0);
    ft_msg.extend_from_slice(&0u16.to_ne_bytes());
    ft_msg.extend_from_slice(&attrs);

    let mut batch_buf = Vec::with_capacity(20 + ft_msg.len() + 20);
    batch_buf.extend_from_slice(&batch_ctrl_msg(NFNL_MSG_BATCH_BEGIN, 0));
    batch_buf.extend_from_slice(&ft_msg);
    batch_buf.extend_from_slice(&batch_ctrl_msg(NFNL_MSG_BATCH_END, 2));

    let sock = open_netfilter_socket()?;
    let portid = sock.portid();
    sock.send(&batch_buf)
        .map_err(|e| DataplaneError::Nftables(format!("send NEWFLOWTABLE batch: {e}")))?;
    let mut buf = vec![0u8; 4096];
    while let Some(len) = sock.recv(&mut buf).ok().filter(|&n| n > 0) {
        match mnl::cb_run(&buf[..len], 0, portid) {
            Ok(mnl::CbResult::Stop) => break,
            Ok(mnl::CbResult::Ok) => continue,
            Err(e) => {
                return Err(DataplaneError::Nftables(format!(
                    "kernel rejected flowtable: {e}"
                )));
            }
        }
    }
    Ok(())
}

fn add_lo_accept<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
    is_input: bool,
) -> Result<(), DataplaneError> {
    let mut r = Rule::new(chain);
    if is_input {
        r.add_expr(&nft_expr!(meta iifname));
    } else {
        r.add_expr(&nft_expr!(meta oifname));
    }
    r.add_expr(&Cmp::new(CmpOp::Eq, pad_ifname("lo")?.as_slice()));
    r.add_expr(&Verdict::Accept);
    batch.add(&r, MsgType::Add);
    Ok(())
}

fn add_conntrack_rules<'a>(batch: &mut Batch, chain: &'a Chain<'a>) -> Result<(), DataplaneError> {
    let mut est = Rule::new(chain);
    est.add_expr(&nft_expr!(ct state));
    est.add_expr(&Bitwise::new(
        &(States::ESTABLISHED | States::RELATED).bits().to_ne_bytes()[..],
        &[0u8; 4][..],
    ));
    est.add_expr(&Cmp::new(CmpOp::Neq, &[0u8; 4][..]));
    est.add_expr(&Verdict::Accept);
    batch.add(&est, MsgType::Add);

    let mut inv = Rule::new(chain);
    inv.add_expr(&nft_expr!(ct state));
    inv.add_expr(&Bitwise::new(
        &States::INVALID.bits().to_ne_bytes()[..],
        &[0u8; 4][..],
    ));
    inv.add_expr(&Cmp::new(CmpOp::Neq, &[0u8; 4][..]));
    inv.add_expr(&Verdict::Drop);
    batch.add(&inv, MsgType::Add);
    Ok(())
}

const IPV4_BOGONS: &[&str] = &[
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
];

fn add_syn_flood_protection<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
    plan: &FirewallPlan,
) -> Result<(), DataplaneError> {
    let rate = plan.syn_flood_rate.max(1);
    let burst = plan.syn_flood_burst.max(1);
    let push_rule = |batch: &mut Batch, iif: Option<[u8; IFNAMSIZ]>| {
        let mut r = Rule::new(chain);
        if let Some(padded) = iif {
            r.add_expr(&nft_expr!(meta iifname));
            r.add_expr(&Cmp::new(CmpOp::Eq, padded.as_slice()));
        }
        r.add_expr(&nft_expr!(meta l4proto));
        r.add_expr(&Cmp::new(CmpOp::Eq, &[libc::IPPROTO_TCP as u8][..]));
        r.add_expr(&Payload::Transport(TransportHeaderField::Raw {
            offset_bits: 13,
            length_bits: 1,
        }));
        r.add_expr(&Bitwise::new(&[0x02u8][..], &[0x00u8][..]));
        r.add_expr(&Cmp::new(CmpOp::Neq, &[0x00u8][..]));
        r.add_expr(&NftLimit {
            rate,
            unit: 1,
            burst,
            invert: true,
        });
        r.add_expr(&Counter);
        r.add_expr(&Verdict::Drop);
        batch.add(&r, MsgType::Add);
    };

    match plan.syn_flood_scope {
        SynFloodScope::Global => {
            push_rule(batch, None);
        }
        SynFloodScope::WanOnly => {
            let wan_ifaces: Vec<&str> = plan
                .iface_to_zone
                .iter()
                .filter(|(_, z)| z.eq_ignore_ascii_case("wan"))
                .map(|(iface, _)| iface.as_str())
                .collect();
            for ifname in wan_ifaces {
                let padded = pad_ifname(ifname)?;
                push_rule(batch, Some(padded));
            }
        }
    }
    Ok(())
}

fn add_wan_bogon_protection<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
    plan: &FirewallPlan,
) -> Result<(), DataplaneError> {
    let wan_ifaces: Vec<&str> = plan
        .iface_to_zone
        .iter()
        .filter(|(_, z)| z.eq_ignore_ascii_case("wan"))
        .map(|(iface, _)| iface.as_str())
        .collect();
    for ifname in wan_ifaces {
        let padded = pad_ifname(ifname)?;
        for cidr in IPV4_BOGONS {
            let mut r = Rule::new(chain);
            r.add_expr(&nft_expr!(meta iifname));
            r.add_expr(&Cmp::new(CmpOp::Eq, padded.as_slice()));
            add_cidr_match(&mut r, cidr, true)?;
            r.add_expr(&Counter);
            r.add_expr(&Verdict::Drop);
            batch.add(&r, MsgType::Add);
        }
    }
    Ok(())
}

struct NftLog {
    prefix: CString,
}

impl Expression for NftLog {
    fn to_expr(&self, _rule: &Rule) -> *mut nftnl_sys::nftnl_expr {
        unsafe {
            let expr = nftnl_sys::nftnl_expr_alloc(c"log".as_ptr());
            assert!(!expr.is_null(), "failed to allocate nftnl log expr");
            nftnl_sys::nftnl_expr_set_str(
                expr,
                nftnl_sys::NFTNL_EXPR_LOG_PREFIX as u16,
                self.prefix.as_ptr(),
            );
            expr
        }
    }
}

struct NftLimit {
    rate: u64,
    unit: u64,
    burst: u32,
    invert: bool,
}

impl Expression for NftLimit {
    fn to_expr(&self, _rule: &Rule) -> *mut nftnl_sys::nftnl_expr {
        unsafe {
            let expr = nftnl_sys::nftnl_expr_alloc(c"limit".as_ptr());
            assert!(!expr.is_null(), "failed to allocate nftnl limit expr");
            nftnl_sys::nftnl_expr_set_u64(
                expr,
                nftnl_sys::NFTNL_EXPR_LIMIT_RATE as u16,
                self.rate,
            );
            nftnl_sys::nftnl_expr_set_u64(
                expr,
                nftnl_sys::NFTNL_EXPR_LIMIT_UNIT as u16,
                self.unit,
            );
            nftnl_sys::nftnl_expr_set_u32(
                expr,
                nftnl_sys::NFTNL_EXPR_LIMIT_BURST as u16,
                self.burst,
            );
            nftnl_sys::nftnl_expr_set_u32(
                expr,
                nftnl_sys::NFTNL_EXPR_LIMIT_TYPE as u16,
                0, // NFT_LIMIT_PKTS
            );
            nftnl_sys::nftnl_expr_set_u32(
                expr,
                nftnl_sys::NFTNL_EXPR_LIMIT_FLAGS as u16,
                u32::from(self.invert), // NFT_LIMIT_F_INV = 1
            );
            expr
        }
    }
}

/// Emit the match expressions for one (protocol, source-port, destination-port) combination of a
/// policy rule. A rule listing several ports, or `protocol tcp_udp`, expands into one `nf_tables`
/// rule per combination - see [`add_policy_rule`].
fn add_static_match_exprs(
    rule: &mut Rule<'_>,
    cfg: &FirewallRule,
    pnum: Option<u8>,
    sport: Option<&str>,
    dport: Option<&str>,
) -> Result<(), DataplaneError> {
    if let Some(p) = pnum {
        rule.add_expr(&nft_expr!(meta l4proto));
        rule.add_expr(&Cmp::new(CmpOp::Eq, &[p][..]));
    }
    if let Some(src) = &cfg.source.address {
        add_cidr_match(rule, src, true)?;
    }
    if let Some(dst) = &cfg.destination.address {
        add_cidr_match(rule, dst, false)?;
    }
    if let Some(sp) = sport {
        add_l4_port_match(rule, pnum, sp, true)?;
    }
    if let Some(dp) = dport {
        add_l4_port_match(rule, pnum, dp, false)?;
    }
    Ok(())
}

/// One `None` entry when no ports are configured, otherwise one entry per configured port.
fn port_variants(ports: &[String]) -> Vec<Option<&str>> {
    if ports.is_empty() {
        vec![None]
    } else {
        ports.iter().map(|p| Some(p.as_str())).collect()
    }
}

/// Compile one configured policy rule into `nf_tables` rules.
///
/// A single configured rule can name several protocols (`tcp_udp`) and several source and
/// destination ports. `nf_tables` has no "match any of these" form for a bare `Cmp`, so the rule is
/// expanded into the cartesian product: one emitted rule per (protocol, source port, destination
/// port) combination. With no protocol and no ports that product is a single combination, which is
/// the common case.
fn add_policy_rule<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
    cfg: &FirewallRule,
    log_prefix: &str,
) -> Result<(), DataplaneError> {
    let mut obj_chains = Vec::new();
    if let Some(edl) = &cfg.source.edl {
        obj_chains.push(format!("obj_edl_{edl}_s"));
    }
    if let Some(geo) = &cfg.source.geoip {
        obj_chains.push(format!("obj_geo_{geo}_s"));
    }
    if let Some(fq) = &cfg.source.fqdn {
        obj_chains.push(format!("obj_fqdn_{fq}_s"));
    }
    if let Some(pk) = &cfg.source.port_knock {
        obj_chains.push(format!("obj_pk_{pk}_s"));
    }
    if let Some(edl) = &cfg.destination.edl {
        obj_chains.push(format!("obj_edl_{edl}_d"));
    }
    if let Some(geo) = &cfg.destination.geoip {
        obj_chains.push(format!("obj_geo_{geo}_d"));
    }
    if let Some(fq) = &cfg.destination.fqdn {
        obj_chains.push(format!("obj_fqdn_{fq}_d"));
    }
    if let Some(pk) = &cfg.destination.port_knock {
        obj_chains.push(format!("obj_pk_{pk}_d"));
    }

    let protos = expand_protocols(cfg.protocol.as_deref())?;
    let sports = port_variants(&cfg.source.port);
    let dports = port_variants(&cfg.destination.port);

    // A port match has to read a TCP or UDP header, so it needs a protocol to read it from.
    // Silently emitting a TCP match for a rule with no protocol is how the shipped default
    // `lan -> local` DNS rule (udp/53) ended up never matching, so refuse it loudly instead.
    if protos == vec![None] && (sports != vec![None] || dports != vec![None]) {
        return Err(DataplaneError::Nftables(
            "firewall rule matches a port but sets no protocol; set `protocol tcp`, `udp`, or `tcp_udp`"
                .to_string(),
        ));
    }

    for pnum in &protos {
        for sport in &sports {
            for dport in &dports {
                emit_policy_variant(
                    batch,
                    chain,
                    cfg,
                    log_prefix,
                    &obj_chains,
                    *pnum,
                    *sport,
                    *dport,
                )?;
            }
        }
    }
    Ok(())
}

/// Emit the `nf_tables` rule(s) for one combination produced by [`add_policy_rule`].
///
/// Without EDL/GeoIP objects this is a single rule. With them it is a jump chain: a first rule that
/// clears the packet mark and jumps to the first object chain, one relay rule per further object
/// chain, and a final rule carrying the counter, log and verdict.
#[allow(clippy::too_many_arguments)]
fn emit_policy_variant<'a>(
    batch: &mut Batch,
    chain: &'a Chain<'a>,
    cfg: &FirewallRule,
    log_prefix: &str,
    obj_chains: &[String],
    pnum: Option<u8>,
    sport: Option<&str>,
    dport: Option<&str>,
) -> Result<(), DataplaneError> {
    if obj_chains.is_empty() {
        let mut rule = Rule::new(chain);
        add_static_match_exprs(&mut rule, cfg, pnum, sport, dport)?;
        if let Some(pps) = cfg.rate_limit_per_sec {
            rule.add_expr(&NftLimit {
                rate: u64::from(pps),
                unit: 1,
                burst: pps.saturating_mul(2).max(5),
                invert: false,
            });
        }
        rule.add_expr(&Counter);
        rule.add_expr(&NftLog {
            prefix: cstr(log_prefix)?,
        });
        rule.add_expr(&action_to_verdict(cfg.action));
        batch.add(&rule, MsgType::Add);
        return Ok(());
    }

    let mut first = Rule::new(chain);
    add_static_match_exprs(&mut first, cfg, pnum, sport, dport)?;
    first.add_expr(&Immediate::new(0u32.to_ne_bytes(), Register::Reg1));
    first.add_expr(&nft_expr!(meta mark set));
    first.add_expr(&Verdict::Jump {
        chain: cstr(&obj_chains[0])?,
    });
    batch.add(&first, MsgType::Add);

    for next_chain in &obj_chains[1..] {
        let mut step = Rule::new(chain);
        step.add_expr(&nft_expr!(meta mark));
        step.add_expr(&Cmp::new(CmpOp::Eq, &1u32.to_ne_bytes()[..]));
        step.add_expr(&Immediate::new(0u32.to_ne_bytes(), Register::Reg1));
        step.add_expr(&nft_expr!(meta mark set));
        step.add_expr(&Verdict::Jump {
            chain: cstr(next_chain)?,
        });
        batch.add(&step, MsgType::Add);
    }

    let mut final_rule = Rule::new(chain);
    final_rule.add_expr(&nft_expr!(meta mark));
    final_rule.add_expr(&Cmp::new(CmpOp::Eq, &1u32.to_ne_bytes()[..]));
    if let Some(pps) = cfg.rate_limit_per_sec {
        final_rule.add_expr(&NftLimit {
            rate: u64::from(pps),
            unit: 1,
            burst: pps.saturating_mul(2).max(5),
            invert: false,
        });
    }
    final_rule.add_expr(&Counter);
    final_rule.add_expr(&NftLog {
        prefix: cstr(log_prefix)?,
    });
    final_rule.add_expr(&action_to_verdict(cfg.action));
    batch.add(&final_rule, MsgType::Add);
    Ok(())
}

/// Dump all rule counters from the kernel `inet bramble` table via `NFT_MSG_GETRULE`.
pub fn query_rule_counters() -> Result<Vec<crate::stats::RawChainCounter>, DataplaneError> {
    let sock = mnl::Socket::new(mnl::Bus::Netfilter)
        .map_err(|e| DataplaneError::Nftables(format!("open netfilter socket: {e}")))?;

    // Build nlmsghdr (16B) + nfgenmsg (4B) + NFTA_RULE_TABLE ("bramble\0")
    const NFNL_SUBSYS_NFTABLES: u16 = 10;
    const NFT_MSG_GETRULE: u16 = 7;
    const NFTA_RULE_TABLE: u16 = 1;
    let table_bytes = b"bramble\0";
    let nla_len = (4 + table_bytes.len()) as u16;
    let padded_nla = (nla_len as usize + 3) & !3;
    let total_len = (16 + 4 + padded_nla) as u32;

    let mut msg = Vec::with_capacity(total_len as usize);
    // nlmsghdr
    msg.extend_from_slice(&total_len.to_ne_bytes());
    msg.extend_from_slice(&((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETRULE).to_ne_bytes());
    let flags = (libc::NLM_F_REQUEST | libc::NLM_F_DUMP) as u16;
    msg.extend_from_slice(&flags.to_ne_bytes());
    msg.extend_from_slice(&1u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    // nfgenmsg (NFPROTO_INET = 1)
    msg.push(1);
    msg.push(0);
    msg.extend_from_slice(&0u16.to_ne_bytes());
    // NFTA_RULE_TABLE
    msg.extend_from_slice(&nla_len.to_ne_bytes());
    msg.extend_from_slice(&NFTA_RULE_TABLE.to_ne_bytes());
    msg.extend_from_slice(table_bytes);
    while msg.len() < total_len as usize {
        msg.push(0);
    }

    sock.send(&msg)
        .map_err(|e| DataplaneError::Nftables(format!("send GETRULE dump: {e}")))?;

    let mut out = Vec::new();
    let mut buf = vec![0u8; 65536];
    while let Ok(len) = sock.recv(&mut buf) {
        if len == 0 {
            break;
        }
        let chunk = crate::stats::parse_nlmsg_rule_counters(&buf[..len]);
        let done = has_nlmsg_done(&buf[..len]);
        out.extend(chunk);
        if done {
            break;
        }
    }
    Ok(out)
}

fn has_nlmsg_done(mut buf: &[u8]) -> bool {
    while buf.len() >= 16 {
        let len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let kind = u16::from_ne_bytes([buf[4], buf[5]]);
        if kind == 3 || kind == 2 {
            return true;
        }
        if len < 16 || len > buf.len() {
            break;
        }
        let step = (len + 3) & !3;
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    false
}

/// Atomically replace `obj_<name>_s`/`_d` chains and `set_<name>` `nf_tables` sets.
pub fn apply_edl_sets(entries: &[crate::EdlDataplaneEntry]) -> Result<(), DataplaneError> {
    let table_name = cstr(TABLE_NAME)?;
    let table = Table::new(&table_name, ProtoFamily::Inet);

    let mut chain_names: Vec<CString> = Vec::with_capacity(entries.len() * 2);
    for entry in entries {
        chain_names.push(cstr(&format!("obj_{}_s", entry.name))?);
        chain_names.push(cstr(&format!("obj_{}_d", entry.name))?);
    }

    // 1. Ensure object chains exist and flush their existing rules so referenced sets can be replaced cleanly.
    let mut flush_batch = Batch::new();
    for cname in &chain_names {
        let chain = Chain::new(cname, &table);
        flush_batch.add(&chain, MsgType::Add);
        flush_batch.add(&Rule::new(&chain), MsgType::Del);
    }
    let _ = send_batch(flush_batch.finalize());

    // 2. Create chunked sets, populate elements, and add `obj_<name>_s`/`_d` mark+return rules in bounded batches.
    //    Large EDLs (e.g. 200k+ IPs) exceed netlink batch/socket limits if sent in a single batch.
    const EDL_SET_CHUNK_SIZE: usize = 4096;
    let mut batch = Batch::new();
    let mut batch_rules = 0usize;
    for (i, entry) in entries.iter().enumerate() {
        let src_chain = Chain::new(&chain_names[i * 2], &table);
        let dst_chain = Chain::new(&chain_names[i * 2 + 1], &table);

        for (chunk_idx, ip_chunk) in entry.host_ips.chunks(EDL_SET_CHUNK_SIZE).enumerate() {
            // Linux nf_tables rejects referencing a single NFT_SET_ANONYMOUS set from
            // multiple rules with EBUSY, so emit a dedicated anonymous set for each of
            // the `_s` (source) and `_d` (destination) object chains.
            for (dir_idx, (chain, is_src, dir_tag)) in [
                (&src_chain, true, "s"),
                (&dst_chain, false, "d"),
            ]
            .into_iter()
            .enumerate()
            {
                let sname = cstr(&format!("set_{}_{dir_tag}_{chunk_idx}", entry.name))?;
                let set_id = ((chunk_idx * 2 + dir_idx) + 1) as u32;
                let mut set = Set::new(&sname, set_id, &table, ProtoFamily::Inet);
                for ip in ip_chunk {
                    set.add(ip);
                }
                let mut set_batch = Batch::new();
                set_batch.add(&set, MsgType::Add);
                for elem in set.elems_iter() {
                    set_batch.add(&elem, MsgType::Add);
                }
                let mut rule = Rule::new(chain);
                rule.add_expr(&nft_expr!(meta nfproto));
                rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV4 as u8][..]));
                if is_src {
                    rule.add_expr(&nft_expr!(payload ipv4 saddr));
                } else {
                    rule.add_expr(&nft_expr!(payload ipv4 daddr));
                }
                rule.add_expr(&Lookup::new(&set));
                rule.add_expr(&Immediate::new(1u32.to_ne_bytes(), Register::Reg1));
                rule.add_expr(&nft_expr!(meta mark set));
                rule.add_expr(&Verdict::Return);
                set_batch.add(&rule, MsgType::Add);
                send_batch(set_batch.finalize())?;
            }
        }

        for cidr in &entry.cidrs {
            for (chain, is_src) in [(&src_chain, true), (&dst_chain, false)] {
                let mut rule = Rule::new(chain);
                add_cidr_match(&mut rule, cidr, is_src)?;
                rule.add_expr(&Immediate::new(1u32.to_ne_bytes(), Register::Reg1));
                rule.add_expr(&nft_expr!(meta mark set));
                rule.add_expr(&Verdict::Return);
                batch.add(&rule, MsgType::Add);
                batch_rules += 1;
                if batch_rules >= 200 {
                    send_batch(batch.finalize())?;
                    batch = Batch::new();
                    batch_rules = 0;
                }
            }
        }
    }

    if batch_rules > 0 {
        send_batch(batch.finalize())?;
    }
    Ok(())
}

fn add_cidr_match(rule: &mut Rule<'_>, cidr: &str, is_src: bool) -> Result<(), DataplaneError> {
    let net: IpNetwork = cidr
        .parse()
        .map_err(|e| DataplaneError::Nftables(format!("invalid CIDR `{cidr}`: {e}")))?;
    match net {
        IpNetwork::V4(v4) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV4 as u8][..]));
            if is_src {
                rule.add_expr(&nft_expr!(payload ipv4 saddr));
            } else {
                rule.add_expr(&nft_expr!(payload ipv4 daddr));
            }
            let mask = v4.mask().octets();
            let masked_ip: Vec<u8> = v4
                .network()
                .octets()
                .iter()
                .zip(mask.iter())
                .map(|(a, m)| a & m)
                .collect();
            rule.add_expr(&Bitwise::new(&mask[..], &[0u8; 4][..]));
            rule.add_expr(&Cmp::new(CmpOp::Eq, masked_ip.as_slice()));
        }
        IpNetwork::V6(v6) => {
            rule.add_expr(&nft_expr!(meta nfproto));
            rule.add_expr(&Cmp::new(CmpOp::Eq, &[libc::NFPROTO_IPV6 as u8][..]));
            if is_src {
                rule.add_expr(&nft_expr!(payload ipv6 saddr));
            } else {
                rule.add_expr(&nft_expr!(payload ipv6 daddr));
            }
            let mask = v6.mask().octets();
            let masked_ip: Vec<u8> = v6
                .network()
                .octets()
                .iter()
                .zip(mask.iter())
                .map(|(a, m)| a & m)
                .collect();
            rule.add_expr(&Bitwise::new(&mask[..], &[0u8; 16][..]));
            rule.add_expr(&Cmp::new(CmpOp::Eq, masked_ip.as_slice()));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expand_protocols_covers_schema_values() {
        assert_eq!(expand_protocols(None).unwrap(), vec![None]);
        assert_eq!(expand_protocols(Some("all")).unwrap(), vec![None]);
        assert_eq!(expand_protocols(Some("tcp")).unwrap(), vec![Some(6)]);
        assert_eq!(expand_protocols(Some("udp")).unwrap(), vec![Some(17)]);
        assert_eq!(expand_protocols(Some("icmp")).unwrap(), vec![Some(1)]);
        assert_eq!(
            expand_protocols(Some("tcp_udp")).unwrap(),
            vec![Some(6), Some(17)]
        );
        assert_eq!(
            expand_protocols(Some("tcp/udp")).unwrap(),
            vec![Some(6), Some(17)]
        );
        assert_eq!(expand_protocols(Some("esp")).unwrap(), vec![Some(50)]);
        assert_eq!(expand_protocols(Some("ah")).unwrap(), vec![Some(51)]);
        assert_eq!(expand_protocols(Some("gre")).unwrap(), vec![Some(47)]);
        assert_eq!(expand_protocols(Some("ospf")).unwrap(), vec![Some(89)]);
        assert_eq!(expand_protocols(Some("igmp")).unwrap(), vec![Some(2)]);
        assert_eq!(expand_protocols(Some("pim")).unwrap(), vec![Some(103)]);
        assert_eq!(expand_protocols(Some("vrrp")).unwrap(), vec![Some(112)]);
        assert_eq!(expand_protocols(Some("ipip")).unwrap(), vec![Some(4)]);
        assert_eq!(expand_protocols(Some("sit")).unwrap(), vec![Some(41)]);
        assert_eq!(expand_protocols(Some("50")).unwrap(), vec![Some(50)]);
        assert!(expand_protocols(Some("bogus")).is_err());
    }

    #[test]
    fn port_variants_yields_one_none_when_empty() {
        let empty: Vec<String> = Vec::new();
        assert_eq!(port_variants(&empty), vec![None]);

        let ports = vec!["53".to_string(), "5353".to_string()];
        assert_eq!(port_variants(&ports), vec![Some("53"), Some("5353")]);
    }

    /// `tcp_udp` with two destination ports has to become four `nf_tables` rules.
    #[test]
    fn protocol_and_port_product_is_the_rule_count() {
        let protos = expand_protocols(Some("tcp_udp")).unwrap();
        let src: Vec<String> = Vec::new();
        let dst = vec!["53".to_string(), "853".to_string()];
        let sports = port_variants(&src);
        let dports = port_variants(&dst);
        assert_eq!(protos.len() * sports.len() * dports.len(), 4);
    }
}
