//! Pure-Rust Prometheus `/metrics` HTTP/1.1 exposition endpoint.

use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::Ordering;
use std::time::Instant;

use bramble_config::Config;
use bramble_config::schema::SyslogLevel;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::dns::DnsBlocklist;
use crate::ipsec::IpsecStatus;
use crate::lease::LeaseTable;
use crate::snmp::SnmpStatus;
use crate::syslog::LogRingBuffer;

/// Shared service handles read by the Prometheus `/metrics` exporter.
#[derive(Clone)]
pub struct MetricsDeps {
    pub hostname: String,
    pub started_at: Instant,
    pub leases: LeaseTable,
    pub dns_blocklist: DnsBlocklist,
    pub ipsec_status: IpsecStatus,
    pub snmp_status: SnmpStatus,
}

fn read_proc_mem_bytes() -> (u64, u64) {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/meminfo") else {
            return (0, 0);
        };
        let mut total = 0u64;
        let mut avail = 0u64;
        for line in raw.lines() {
            if let Some(rest) = line.strip_prefix("MemTotal:") {
                total = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
                    * 1024;
            } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
                avail = rest
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
                    * 1024;
            }
        }
        (total, avail)
    }
    #[cfg(not(target_os = "linux"))]
    {
        (0, 0)
    }
}

fn read_proc_net_dev() -> Vec<(String, u64, u64, u64, u64)> {
    #[cfg(target_os = "linux")]
    {
        let Ok(raw) = std::fs::read_to_string("/proc/net/dev") else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for line in raw.lines().skip(2) {
            let Some((iface, rest)) = line.split_once(':') else {
                continue;
            };
            let cols: Vec<u64> = rest
                .split_whitespace()
                .filter_map(|s| s.parse().ok())
                .collect();
            if cols.len() >= 10 {
                out.push((iface.trim().to_string(), cols[0], cols[1], cols[8], cols[9]));
            }
        }
        out
    }
    #[cfg(not(target_os = "linux"))]
    {
        Vec::new()
    }
}

fn read_conntrack_count() -> usize {
    #[cfg(target_os = "linux")]
    {
        std::fs::read_to_string("/proc/net/nf_conntrack")
            .map(|s| s.lines().count())
            .unwrap_or(0)
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Render all Bramble telemetry in Prometheus 0.0.4 text exposition format.
pub fn render_prometheus_metrics(deps: &MetricsDeps) -> String {
    let mut out = String::with_capacity(2048);

    writeln!(out, "# HELP bramble_info Bramble RouterOS build metadata.").ok();
    writeln!(out, "# TYPE bramble_info gauge").ok();
    writeln!(
        out,
        "bramble_info{{version=\"{}\",hostname=\"{}\"}} 1",
        env!("CARGO_PKG_VERSION"),
        deps.hostname
    )
    .ok();

    writeln!(out, "# HELP bramble_uptime_seconds Process uptime in seconds.").ok();
    writeln!(out, "# TYPE bramble_uptime_seconds counter").ok();
    writeln!(
        out,
        "bramble_uptime_seconds {}",
        deps.started_at.elapsed().as_secs()
    )
    .ok();

    let (mem_total, mem_avail) = read_proc_mem_bytes();
    writeln!(out, "# HELP bramble_memory_total_bytes Total physical memory in bytes.").ok();
    writeln!(out, "# TYPE bramble_memory_total_bytes gauge").ok();
    writeln!(out, "bramble_memory_total_bytes {mem_total}").ok();
    writeln!(out, "# HELP bramble_memory_available_bytes Available physical memory in bytes.").ok();
    writeln!(out, "# TYPE bramble_memory_available_bytes gauge").ok();
    writeln!(out, "bramble_memory_available_bytes {mem_avail}").ok();

    let ifaces = read_proc_net_dev();
    if !ifaces.is_empty() {
        writeln!(out, "# HELP bramble_interface_rx_bytes_total Interface received bytes.").ok();
        writeln!(out, "# TYPE bramble_interface_rx_bytes_total counter").ok();
        for (name, rx_b, _, _, _) in &ifaces {
            writeln!(out, "bramble_interface_rx_bytes_total{{interface=\"{name}\"}} {rx_b}").ok();
        }
        writeln!(out, "# HELP bramble_interface_tx_bytes_total Interface transmitted bytes.").ok();
        writeln!(out, "# TYPE bramble_interface_tx_bytes_total counter").ok();
        for (name, _, _, tx_b, _) in &ifaces {
            writeln!(out, "bramble_interface_tx_bytes_total{{interface=\"{name}\"}} {tx_b}").ok();
        }
        writeln!(out, "# HELP bramble_interface_rx_packets_total Interface received packets.").ok();
        writeln!(out, "# TYPE bramble_interface_rx_packets_total counter").ok();
        for (name, _, rx_p, _, _) in &ifaces {
            writeln!(out, "bramble_interface_rx_packets_total{{interface=\"{name}\"}} {rx_p}").ok();
        }
        writeln!(out, "# HELP bramble_interface_tx_packets_total Interface transmitted packets.").ok();
        writeln!(out, "# TYPE bramble_interface_tx_packets_total counter").ok();
        for (name, _, _, _, tx_p) in &ifaces {
            writeln!(out, "bramble_interface_tx_packets_total{{interface=\"{name}\"}} {tx_p}").ok();
        }
    }

    writeln!(out, "# HELP bramble_conntrack_entries Active nf_conntrack sessions.").ok();
    writeln!(out, "# TYPE bramble_conntrack_entries gauge").ok();
    writeln!(out, "bramble_conntrack_entries {}", read_conntrack_count()).ok();

    writeln!(out, "# HELP bramble_dhcp_active_leases Active DHCPv4 leases.").ok();
    writeln!(out, "# TYPE bramble_dhcp_active_leases gauge").ok();
    writeln!(out, "bramble_dhcp_active_leases {}", deps.leases.list_active().len()).ok();

    let dns_snap = deps.dns_blocklist.snapshot();
    writeln!(out, "# HELP bramble_dns_blocklist_domains Domains loaded in DNS blocklist.").ok();
    writeln!(out, "# TYPE bramble_dns_blocklist_domains gauge").ok();
    writeln!(out, "bramble_dns_blocklist_domains {}", dns_snap.domain_count).ok();
    writeln!(out, "# HELP bramble_dns_blocked_queries_total Blocked DNS queries (sinkholed).").ok();
    writeln!(out, "# TYPE bramble_dns_blocked_queries_total counter").ok();
    writeln!(out, "bramble_dns_blocked_queries_total {}", dns_snap.blocked_queries).ok();

    let ipsec_up = deps
        .ipsec_status
        .snapshot()
        .iter()
        .filter(|t| t.state == "up")
        .count();
    writeln!(out, "# HELP bramble_ipsec_tunnels_up Active IPsec tunnels in up state.").ok();
    writeln!(out, "# TYPE bramble_ipsec_tunnels_up gauge").ok();
    writeln!(out, "bramble_ipsec_tunnels_up {ipsec_up}").ok();

    writeln!(out, "# HELP bramble_snmp_requests_total Total SNMP requests served.").ok();
    writeln!(out, "# TYPE bramble_snmp_requests_total counter").ok();
    writeln!(
        out,
        "bramble_snmp_requests_total {}",
        deps.snmp_status.requests_served.load(Ordering::Relaxed)
    )
    .ok();
    writeln!(out, "# HELP bramble_snmp_auth_failures_total SNMP authentication failures.").ok();
    writeln!(out, "# TYPE bramble_snmp_auth_failures_total counter").ok();
    writeln!(
        out,
        "bramble_snmp_auth_failures_total {}",
        deps.snmp_status.auth_failures.load(Ordering::Relaxed)
    )
    .ok();

    out
}

/// Run the background Prometheus `/metrics` HTTP server.
pub async fn run_metrics_server(config: Config, deps: MetricsDeps, logger: LogRingBuffer) {
    let bind_ip: IpAddr = config
        .service
        .metrics
        .listen_address
        .as_deref()
        .and_then(|s| s.parse().ok())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let addr = SocketAddr::new(bind_ip, config.service.metrics.port);
    let listener = match TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            logger.log(
                SyslogLevel::Warning,
                "metrics",
                format!("failed to bind {addr}: {e}"),
            );
            return;
        }
    };
    logger.log(
        SyslogLevel::Info,
        "metrics",
        format!("Prometheus /metrics exporter listening on http://{addr}/metrics"),
    );

    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            continue;
        };
        let deps = deps.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let Ok(n) = stream.read(&mut buf).await else {
                return;
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let first_line = req.lines().next().unwrap_or("");
            if first_line.starts_with("GET /metrics") {
                let body = render_prometheus_metrics(&deps);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain; version=0.0.4; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            } else {
                let _ = stream
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_prometheus_exposition() {
        let deps = MetricsDeps {
            hostname: "bramble-gw".into(),
            started_at: Instant::now(),
            leases: LeaseTable::new(),
            dns_blocklist: DnsBlocklist::new(),
            ipsec_status: IpsecStatus::new(),
            snmp_status: SnmpStatus::new(),
        };
        let txt = render_prometheus_metrics(&deps);
        assert!(txt.contains("bramble_info{version=\""));
        assert!(txt.contains("hostname=\"bramble-gw\""));
        assert!(txt.contains("bramble_uptime_seconds "));
        assert!(txt.contains("bramble_dhcp_active_leases 0"));
        assert!(txt.contains("bramble_snmp_requests_total 0"));
    }
}
