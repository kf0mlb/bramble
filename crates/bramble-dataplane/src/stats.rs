//! `nf_tables` rule counter netlink parser and statistics correlation.

use std::collections::BTreeMap;

use bramble_config::{Config, FirewallAction};

use crate::plan::compile_firewall_plan;

/// Raw `(chain, packets, bytes)` extracted from a kernel `NFT_MSG_NEWRULE` netlink message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawChainCounter {
    pub chain: String,
    pub packets: u64,
    pub bytes: u64,
}

/// Correlated firewall rule hit counters for `show firewall statistics`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallRuleStats {
    pub from_zone: String,
    pub to_zone: String,
    pub rule_label: String,
    pub action: FirewallAction,
    pub packets: u64,
    pub bytes: u64,
    pub log: bool,
    pub description: Option<String>,
}

const NLMSG_HDRLEN: usize = 16;
const NFGENMSG_LEN: usize = 4;

const NFTA_RULE_CHAIN: u16 = 2;
const NFTA_RULE_EXPRESSIONS: u16 = 4;
const NFTA_LIST_ELEM: u16 = 1;
const NFTA_EXPR_NAME: u16 = 1;
const NFTA_EXPR_DATA: u16 = 2;
const NFTA_COUNTER_BYTES: u16 = 1;
const NFTA_COUNTER_PACKETS: u16 = 2;
const NLA_TYPE_MASK: u16 = 0x3FFF;

fn align4(n: usize) -> usize {
    (n + 3) & !3
}

fn iter_nlattrs(mut buf: &[u8]) -> Vec<(u16, &[u8])> {
    let mut out = Vec::new();
    while buf.len() >= 4 {
        let len = u16::from_ne_bytes([buf[0], buf[1]]) as usize;
        let kind = u16::from_ne_bytes([buf[2], buf[3]]) & NLA_TYPE_MASK;
        if len < 4 || len > buf.len() {
            break;
        }
        out.push((kind, &buf[4..len]));
        let step = align4(len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

/// Parse a single `NFT_MSG_NEWRULE` netlink message (starting at `nlmsghdr` or payload after `nlmsghdr`)
/// and return `(chain, packets, bytes)` if the rule contains a `counter` expression.
pub fn parse_rule_counter_from_attrs(attrs_bytes: &[u8]) -> Option<RawChainCounter> {
    let mut chain: Option<String> = None;
    let mut counter: Option<(u64, u64)> = None;

    for (kind, val) in iter_nlattrs(attrs_bytes) {
        match kind {
            NFTA_RULE_CHAIN => {
                let s = std::str::from_utf8(val).ok()?.trim_end_matches('\0');
                chain = Some(s.to_owned());
            }
            NFTA_RULE_EXPRESSIONS => {
                for (ekind, eval) in iter_nlattrs(val) {
                    if ekind != NFTA_LIST_ELEM {
                        continue;
                    }
                    let mut expr_name = None;
                    let mut expr_data = None;
                    for (fkind, fval) in iter_nlattrs(eval) {
                        match fkind {
                            NFTA_EXPR_NAME => {
                                expr_name = std::str::from_utf8(fval)
                                    .ok()
                                    .map(|s| s.trim_end_matches('\0'));
                            }
                            NFTA_EXPR_DATA => expr_data = Some(fval),
                            _ => {}
                        }
                    }
                    if expr_name == Some("counter")
                        && let Some(data) = expr_data
                    {
                        let mut bytes = 0u64;
                        let mut packets = 0u64;
                        for (ckind, cval) in iter_nlattrs(data) {
                            if cval.len() == 8 {
                                let v = u64::from_be_bytes(cval.try_into().ok()?);
                                match ckind {
                                    NFTA_COUNTER_BYTES => bytes = v,
                                    NFTA_COUNTER_PACKETS => packets = v,
                                    _ => {}
                                }
                            }
                        }
                        counter = Some((packets, bytes));
                    }
                }
            }
            _ => {}
        }
    }

    let (packets, bytes) = counter?;
    Some(RawChainCounter {
        chain: chain?,
        packets,
        bytes,
    })
}

/// Walk a buffer of concatenated netlink messages and extract all rule counters.
pub fn parse_nlmsg_rule_counters(mut buf: &[u8]) -> Vec<RawChainCounter> {
    let mut out = Vec::new();
    while buf.len() >= NLMSG_HDRLEN {
        let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > buf.len() {
            break;
        }
        // NLMSG_DONE = 3, NLMSG_ERROR = 2
        if nlmsg_type == 3 {
            break;
        }
        if nlmsg_type != 2 && nlmsg_len >= NLMSG_HDRLEN + NFGENMSG_LEN {
            let attrs = &buf[NLMSG_HDRLEN + NFGENMSG_LEN..nlmsg_len];
            if let Some(rc) = parse_rule_counter_from_attrs(attrs) {
                out.push(rc);
            }
        }
        let step = align4(nlmsg_len);
        if step >= buf.len() {
            break;
        }
        buf = &buf[step..];
    }
    out
}

/// Correlate per-chain ordered kernel counters with the compiled [`FirewallPlan`].
pub fn correlate_firewall_stats(
    config: &Config,
    raw_counters: &[RawChainCounter],
) -> Vec<FirewallRuleStats> {
    let plan = compile_firewall_plan(config);
    let mut by_chain: BTreeMap<&str, Vec<(u64, u64)>> = BTreeMap::new();
    for rc in raw_counters {
        by_chain
            .entry(rc.chain.as_str())
            .or_default()
            .push((rc.packets, rc.bytes));
    }

    let mut out = Vec::new();
    for zc in plan.zone_chains {
        let counters = by_chain.get(zc.chain_name.as_str());
        for (idx, (id, rule)) in zc.rules.iter().enumerate() {
            let (packets, bytes) = counters
                .and_then(|v| v.get(idx).copied())
                .unwrap_or((0, 0));
            out.push(FirewallRuleStats {
                from_zone: zc.from_zone.clone(),
                to_zone: zc.to_zone.clone(),
                rule_label: id.to_string(),
                action: rule.action,
                packets,
                bytes,
                log: rule.log,
                description: rule.description.clone(),
            });
        }
        let def_idx = zc.rules.len();
        let (packets, bytes) = counters
            .and_then(|v| v.get(def_idx).copied())
            .unwrap_or((0, 0));
        out.push(FirewallRuleStats {
            from_zone: zc.from_zone,
            to_zone: zc.to_zone,
            rule_label: "default".into(),
            action: zc.default_action,
            packets,
            bytes,
            log: false,
            description: Some("Default policy action".into()),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_nlattr(dst: &mut Vec<u8>, kind: u16, payload: &[u8]) {
        let len = (4 + payload.len()) as u16;
        dst.extend_from_slice(&len.to_ne_bytes());
        dst.extend_from_slice(&kind.to_ne_bytes());
        dst.extend_from_slice(payload);
        while dst.len() % 4 != 0 {
            dst.push(0);
        }
    }

    #[test]
    fn parses_nft_rule_counter_and_correlates_plan() {
        let mut cdata = Vec::new();
        push_nlattr(&mut cdata, NFTA_COUNTER_BYTES, &4096u64.to_be_bytes());
        push_nlattr(&mut cdata, NFTA_COUNTER_PACKETS, &42u64.to_be_bytes());

        let mut expr_elem = Vec::new();
        push_nlattr(&mut expr_elem, NFTA_EXPR_NAME, b"counter\0");
        push_nlattr(&mut expr_elem, NFTA_EXPR_DATA, &cdata);

        let mut exprs = Vec::new();
        push_nlattr(&mut exprs, NFTA_LIST_ELEM, &expr_elem);

        let mut attrs = Vec::new();
        push_nlattr(&mut attrs, NFTA_RULE_CHAIN, b"zone_lan_to_local\0");
        push_nlattr(&mut attrs, NFTA_RULE_EXPRESSIONS, &exprs);

        let parsed = parse_rule_counter_from_attrs(&attrs).unwrap();
        assert_eq!(parsed.chain, "zone_lan_to_local");
        assert_eq!(parsed.packets, 42);
        assert_eq!(parsed.bytes, 4096);

        let mut cfg = Config::default();
        cfg.firewall
            .zones
            .insert("lan".into(), Default::default());
        let stats = correlate_firewall_stats(&cfg, &[parsed]);
        assert_eq!(stats[0].from_zone, "lan");
        assert_eq!(stats[0].to_zone, "local");
        assert_eq!(stats[0].rule_label, "default");
        assert_eq!(stats[0].packets, 42);
        assert_eq!(stats[0].bytes, 4096);
    }
}
