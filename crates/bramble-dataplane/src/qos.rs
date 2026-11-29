//! SQM / CAKE & HTB+FQ-CoDel traffic shaping (`tc` + `ifb`) and bandwidth accounting.

use std::collections::BTreeMap;

use bramble_config::{Config, QosInterfaceConfig};

use crate::DataplaneError;

/// Build `tc qdisc replace dev <dev> root cake ...` arguments for a CAKE instance.
pub fn build_cake_args(dev: &str, mbps: u32, cfg: &QosInterfaceConfig, ingress: bool) -> Vec<String> {
    let mut args = vec![
        "qdisc".into(),
        "replace".into(),
        "dev".into(),
        dev.into(),
        "root".into(),
        "cake".into(),
        "bandwidth".into(),
        format!("{mbps}mbit"),
        "diffserv4".into(),
    ];
    if ingress {
        args.push("ingress".into());
    }
    if let Some(oh) = cfg.overhead {
        args.push("overhead".into());
        args.push(oh.to_string());
    }
    if cfg.ack_filter {
        args.push("ack-filter".into());
    }
    args
}

/// Build `tc` HTB + `fq_codel` command list for per-host traffic shaping on `dev`.
pub fn build_htb_commands(
    dev: &str,
    total_mbps: u32,
    cfg: &QosInterfaceConfig,
    ingress: bool,
) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    let total = format!("{total_mbps}mbit");

    cmds.push(vec![
        "qdisc".into(),
        "replace".into(),
        "dev".into(),
        dev.into(),
        "root".into(),
        "handle".into(),
        "1:".into(),
        "htb".into(),
        "default".into(),
        "999".into(),
    ]);
    cmds.push(vec![
        "class".into(),
        "replace".into(),
        "dev".into(),
        dev.into(),
        "parent".into(),
        "1:".into(),
        "classid".into(),
        "1:1".into(),
        "htb".into(),
        "rate".into(),
        total.clone(),
        "ceil".into(),
        total.clone(),
    ]);
    cmds.push(vec![
        "class".into(),
        "replace".into(),
        "dev".into(),
        dev.into(),
        "parent".into(),
        "1:1".into(),
        "classid".into(),
        "1:999".into(),
        "htb".into(),
        "rate".into(),
        total.clone(),
        "ceil".into(),
        total,
    ]);
    cmds.push(vec![
        "qdisc".into(),
        "replace".into(),
        "dev".into(),
        dev.into(),
        "parent".into(),
        "1:999".into(),
        "handle".into(),
        "999:".into(),
        "fq_codel".into(),
    ]);

    let match_dir = if ingress { "dst" } else { "src" };
    for (idx, (ip, h)) in cfg.host.iter().enumerate() {
        let rate_mbps = if ingress {
            h.download_mbps
        } else {
            h.upload_mbps
        };
        let Some(rate_mbps) = rate_mbps else {
            continue;
        };
        let ceil_mbps = if ingress {
            h.ceil_download_mbps.unwrap_or(rate_mbps)
        } else {
            h.ceil_upload_mbps.unwrap_or(rate_mbps)
        }
        .max(rate_mbps);

        let cid_num = 10 + idx;
        let classid = format!("1:{cid_num}");
        let leaf_handle = format!("{cid_num}:");
        cmds.push(vec![
            "class".into(),
            "replace".into(),
            "dev".into(),
            dev.into(),
            "parent".into(),
            "1:1".into(),
            "classid".into(),
            classid.clone(),
            "htb".into(),
            "rate".into(),
            format!("{rate_mbps}mbit"),
            "ceil".into(),
            format!("{ceil_mbps}mbit"),
        ]);
        cmds.push(vec![
            "qdisc".into(),
            "replace".into(),
            "dev".into(),
            dev.into(),
            "parent".into(),
            classid.clone(),
            "handle".into(),
            leaf_handle,
            "fq_codel".into(),
        ]);
        cmds.push(vec![
            "filter".into(),
            "replace".into(),
            "dev".into(),
            dev.into(),
            "protocol".into(),
            "ip".into(),
            "parent".into(),
            "1:".into(),
            "prio".into(),
            "1".into(),
            "u32".into(),
            "match".into(),
            "ip".into(),
            match_dir.into(),
            ip.clone(),
            "flowid".into(),
            classid,
        ]);
    }
    cmds
}

/// Apply configured SQM/CAKE or HTB+FQ-CoDel shaping qdiscs on Linux.
pub fn reconcile_qos(config: &Config) -> Result<(), DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        use std::process::Command;

        for (ifname, q) in &config.service.qos {
            let has_host_ul = q.host.values().any(|h| h.upload_mbps.is_some());
            let has_host_dl = q.host.values().any(|h| h.download_mbps.is_some());

            if has_host_ul {
                let total_ul = q.upload_mbps.unwrap_or(1000);
                for cmd in build_htb_commands(ifname, total_ul, q, false) {
                    run_tc(&cmd)?;
                }
            } else if let Some(ul) = q.upload_mbps {
                let args = build_cake_args(ifname, ul, q, false);
                run_tc(&args)?;
            } else {
                let _ = Command::new("tc")
                    .args(["qdisc", "del", "dev", ifname, "root"])
                    .output();
            }

            let ifb = format!("ifb_{ifname}");
            if q.download_mbps.is_some() || has_host_dl {
                let _ = Command::new("ip")
                    .args(["link", "add", &ifb, "type", "ifb"])
                    .output();
                let _ = Command::new("ip")
                    .args(["link", "set", &ifb, "up"])
                    .output();
                run_tc(&[
                    "qdisc".into(),
                    "replace".into(),
                    "dev".into(),
                    ifname.clone(),
                    "handle".into(),
                    "ffff:".into(),
                    "ingress".into(),
                ])?;
                run_tc(&[
                    "filter".into(),
                    "replace".into(),
                    "dev".into(),
                    ifname.clone(),
                    "parent".into(),
                    "ffff:".into(),
                    "protocol".into(),
                    "all".into(),
                    "matchall".into(),
                    "action".into(),
                    "mirred".into(),
                    "egress".into(),
                    "redirect".into(),
                    "dev".into(),
                    ifb.clone(),
                ])?;
                if has_host_dl {
                    let total_dl = q.download_mbps.unwrap_or(1000);
                    for cmd in build_htb_commands(&ifb, total_dl, q, true) {
                        run_tc(&cmd)?;
                    }
                } else if let Some(dl) = q.download_mbps {
                    let args = build_cake_args(&ifb, dl, q, true);
                    run_tc(&args)?;
                }
            } else {
                let _ = Command::new("tc")
                    .args(["qdisc", "del", "dev", ifname, "ingress"])
                    .output();
                let _ = Command::new("ip").args(["link", "del", &ifb]).output();
            }
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn run_tc(args: &[String]) -> Result<(), DataplaneError> {
    let out = std::process::Command::new("tc")
        .args(args)
        .output()
        .map_err(|e| DataplaneError::Command(format!("failed to run `tc`: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(DataplaneError::Command(format!(
            "`tc {}` failed: {}",
            args.join(" "),
            stderr.trim()
        )));
    }
    Ok(())
}

/// Query live `tc -s qdisc/class show` output for configured QoS interfaces.
pub fn query_qos_status(config: &Config) -> Result<String, DataplaneError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = config;
        Err(DataplaneError::UnsupportedPlatform)
    }

    #[cfg(target_os = "linux")]
    {
        use std::fmt::Write as _;
        if config.service.qos.is_empty() {
            return Ok("No QoS interfaces configured.\n".into());
        }
        let mut out = String::new();
        for (ifname, q) in &config.service.qos {
            writeln!(out, "=== {ifname} (egress) ===").ok();
            if let Ok(res) = std::process::Command::new("tc")
                .args(["-s", "qdisc", "show", "dev", ifname])
                .output()
            {
                out.push_str(&String::from_utf8_lossy(&res.stdout));
            }
            if !q.host.is_empty()
                && let Ok(res) = std::process::Command::new("tc")
                    .args(["-s", "class", "show", "dev", ifname])
                    .output()
                && !res.stdout.is_empty()
            {
                out.push_str(&String::from_utf8_lossy(&res.stdout));
            }
            let ifb = format!("ifb_{ifname}");
            if let Ok(res) = std::process::Command::new("tc")
                .args(["-s", "qdisc", "show", "dev", &ifb])
                .output()
                && !res.stdout.is_empty()
            {
                writeln!(out, "=== {ifname} -> {ifb} (ingress) ===").ok();
                out.push_str(&String::from_utf8_lossy(&res.stdout));
                if !q.host.is_empty()
                    && let Ok(cls) = std::process::Command::new("tc")
                        .args(["-s", "class", "show", "dev", &ifb])
                        .output()
                    && !cls.stdout.is_empty()
                {
                    out.push_str(&String::from_utf8_lossy(&cls.stdout));
                }
            }
        }
        Ok(out)
    }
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
        // Each conntrack line has original tuple (first src=/dst=/packets=/bytes=)
        // and reply tuple (second src=/dst=/packets=/bytes=).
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
            let raw = std::fs::read_to_string("/proc/net/nf_conntrack").unwrap_or_default();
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
    use bramble_config::schema::QosHostConfig;

    use super::*;

    #[test]
    fn builds_cake_egress_and_ingress_args() {
        let cfg = QosInterfaceConfig {
            download_mbps: Some(300),
            upload_mbps: Some(50),
            overhead: Some(18),
            ack_filter: true,
            ..Default::default()
        };
        let up = build_cake_args("eth0", 50, &cfg, false);
        assert_eq!(
            up,
            vec![
                "qdisc", "replace", "dev", "eth0", "root", "cake", "bandwidth", "50mbit",
                "diffserv4", "overhead", "18", "ack-filter"
            ]
        );
        let down = build_cake_args("ifb_eth0", 300, &cfg, true);
        assert!(down.contains(&"ingress".to_owned()));
        assert!(down.contains(&"300mbit".to_owned()));
    }

    #[test]
    fn builds_htb_fq_codel_per_host_commands() {
        let mut cfg = QosInterfaceConfig {
            download_mbps: Some(500),
            upload_mbps: Some(100),
            ..Default::default()
        };
        cfg.host.insert(
            "10.10.1.50".into(),
            QosHostConfig {
                download_mbps: Some(50),
                upload_mbps: Some(25),
                ceil_download_mbps: Some(100),
                ..Default::default()
            },
        );
        let dl_cmds = build_htb_commands("ifb_eth1", 500, &cfg, true);
        assert!(dl_cmds.iter().any(|c| c.contains(&"htb".to_owned())));
        assert!(dl_cmds.iter().any(|c| c.contains(&"fq_codel".to_owned())));
        assert!(
            dl_cmds
                .iter()
                .any(|c| c.contains(&"dst".to_owned()) && c.contains(&"10.10.1.50".to_owned()))
        );
        assert!(dl_cmds.iter().any(|c| c.contains(&"100mbit".to_owned())));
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
