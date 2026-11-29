//! SQM / CAKE QoS traffic shaping (`tc` + `ifb` ingress/egress).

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

/// Apply configured SQM/CAKE shaping qdiscs on Linux.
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
            if let Some(ul) = q.upload_mbps {
                let args = build_cake_args(ifname, ul, q, false);
                run_tc(&args)?;
            } else {
                let _ = Command::new("tc")
                    .args(["qdisc", "del", "dev", ifname, "root"])
                    .output();
            }

            let ifb = format!("ifb_{ifname}");
            if let Some(dl) = q.download_mbps {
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
                let args = build_cake_args(&ifb, dl, q, true);
                run_tc(&args)?;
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

/// Query live `tc -s qdisc show` output for configured QoS interfaces.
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
        for ifname in config.service.qos.keys() {
            writeln!(out, "=== {ifname} (egress) ===").ok();
            if let Ok(res) = std::process::Command::new("tc")
                .args(["-s", "qdisc", "show", "dev", ifname])
                .output()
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
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_cake_egress_and_ingress_args() {
        let cfg = QosInterfaceConfig {
            download_mbps: Some(300),
            upload_mbps: Some(50),
            overhead: Some(18),
            ack_filter: true,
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
}
