//! Lifecycle manager for Bramble's built-in async network services.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bramble_config::Config;
use tokio::runtime::Runtime;
use tokio::task::JoinHandle;

use crate::ServiceError;
use crate::acme::{AcmeStatus, run_acme_manager};
use crate::audit::AuditLog;
use crate::auth_limit::AuthLimiter;
use crate::conntrack_sync::{ConntrackSyncStatus, run_conntrack_sync};
use crate::ddns::{DdnsStatus, run_ddns_updater};
use crate::dhcp::{DhcpHaOptions, compile_pools, run_dhcp_lease_sync, run_dhcp_server_with_ha};
use crate::dhcp_client::run_dhcp_client;
use crate::dns::{DnsBlocklist, run_blocklist_refresher, run_dns_forwarder};
use crate::edl::{EdlStatus, GeoIpStatus, run_edl_and_geoip_refresher, run_fqdn_and_schedule_refresher};
use crate::failover::{WanFailoverStatus, run_wan_failover};
use crate::ipsec::{IpsecStatus, run_ipsec_daemon};
use crate::lease::LeaseTable;
use crate::metrics::{MetricsDeps, run_metrics_server};
use crate::multicast::{MulticastStatus, run_multicast_daemon};
use crate::netflow::{NetflowStatus, run_netflow_exporter};
use crate::netwatch::{NetwatchStatus, run_netwatch_host};
use crate::ntp::{NtpStatus, run_ntp_sync};
use crate::ospfv3::{Ospfv3Status, run_ospfv3_daemon};
use crate::port_knock::{PortKnockStatus, run_port_knock_daemon};
use crate::pppoe::{collect_pppoe_sessions, run_pppoe_session};
use crate::reflector::{
    MDNS_MCAST_ADDR, MDNS_PORT, ReflectorStatus, SSDP_MCAST_ADDR, SSDP_PORT,
    run_multicast_reflector,
};
use crate::routing_proto::{
    DynamicRoutingStatus, run_babel_daemon, run_bfd_daemon, run_bgp_daemon, run_evpn_daemon,
    run_ipv6_services, run_isis_daemon, run_mpls_ldp_daemon, run_nhrp_daemon, run_ospf_daemon,
    run_rip_daemon, run_ripng_daemon, run_rpki_daemon, run_rsvp_te_daemon,
    run_segment_routing_daemon,
};
use crate::snmp::{SnmpStatus, run_snmp_agent};
use crate::syslog::{LogRingBuffer, run_firewall_kmsg_syslog_forwarder, run_syslog_forwarder};
use crate::vrrp::{VrrpStatus, run_vrrp_group};
use crate::wireguard::{reconcile_wireguard, validate_wireguard};

/// Snapshot of an armed `commit-confirm` rollback timer shared across console, SSH, and API sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingConfirm {
    pub deadline: Instant,
    pub revision: usize,
    pub seq: u64,
}

#[derive(Debug, Default)]
struct ConfirmInner {
    pending: Option<PendingConfirm>,
    next_seq: u64,
}

/// Thread-safe handle for cross-session `commit-confirm` state.
///
/// Held by [`ServiceManager`] and cloned into every console/SSH [`ShellState`] and the REST/WS API
/// so an operator whose session drops during a risky network change can reconnect over any channel
/// and issue `confirm` before the daemon's rollback timer fires.
#[derive(Debug, Clone, Default)]
pub struct ConfirmTracker {
    inner: Arc<Mutex<ConfirmInner>>,
}

impl ConfirmTracker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Arm (or replace) the pending rollback timer for `revision` expiring after `dur`.
    pub fn arm(&self, dur: Duration, revision: usize) -> PendingConfirm {
        let mut guard = self.inner.lock().expect("confirm lock");
        guard.next_seq = guard.next_seq.wrapping_add(1);
        let entry = PendingConfirm {
            deadline: Instant::now() + dur,
            revision,
            seq: guard.next_seq,
        };
        guard.pending = Some(entry);
        entry
    }

    /// Confirm and cancel any pending rollback timer, returning it if one was armed.
    pub fn confirm(&self) -> Option<PendingConfirm> {
        self.inner.lock().expect("confirm lock").pending.take()
    }

    /// Atomically consume the pending timer only if its sequence matches `seq` (called by the
    /// background timer task on wakeup).
    pub fn take_if_seq(&self, seq: u64) -> Option<PendingConfirm> {
        let mut guard = self.inner.lock().expect("confirm lock");
        if matches!(guard.pending, Some(p) if p.seq == seq) {
            guard.pending.take()
        } else {
            None
        }
    }

    /// Atomically consume the pending timer if `now >= deadline`.
    pub fn take_if_expired(&self, now: Instant) -> Option<PendingConfirm> {
        let mut guard = self.inner.lock().expect("confirm lock");
        if matches!(guard.pending, Some(p) if now >= p.deadline) {
            guard.pending.take()
        } else {
            None
        }
    }

    /// Return the currently armed timer, if any.
    pub fn status(&self) -> Option<PendingConfirm> {
        self.inner.lock().expect("confirm lock").pending
    }

    /// Overwrite the pending timer (intended for unit tests simulating expiry).
    pub fn set_for_test(&self, pending: Option<PendingConfirm>) {
        self.inner.lock().expect("confirm lock").pending = pending;
    }
}

/// Owns the background `tokio` runtime, live [`LeaseTable`], [`NtpStatus`], [`LogRingBuffer`], and active service tasks.
pub struct ServiceManager {
    runtime: Runtime,
    leases: LeaseTable,
    ntp_status: NtpStatus,
    netwatch_status: NetwatchStatus,
    dns_blocklist: DnsBlocklist,
    edl_status: EdlStatus,
    geoip_status: GeoIpStatus,
    port_knock_status: PortKnockStatus,
    auth_limiter: AuthLimiter,
    audit_log: AuditLog,
    ddns_status: DdnsStatus,
    acme_status: AcmeStatus,
    netflow_status: NetflowStatus,
    wan_failover_status: WanFailoverStatus,
    vrrp_status: VrrpStatus,
    conntrack_sync_status: ConntrackSyncStatus,
    ipsec_status: IpsecStatus,
    snmp_status: SnmpStatus,
    reflector_status: ReflectorStatus,
    routing_status: DynamicRoutingStatus,
    ospfv3_status: Ospfv3Status,
    multicast_status: MulticastStatus,
    confirm_tracker: ConfirmTracker,
    started_at: std::time::Instant,
    logger: LogRingBuffer,
    tasks: Mutex<Vec<JoinHandle<()>>>,
}

impl ServiceManager {
    pub fn new() -> Result<Self, ServiceError> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()?;
        Ok(Self {
            runtime,
            leases: LeaseTable::new(),
            ntp_status: NtpStatus::new(),
            netwatch_status: NetwatchStatus::new(),
            dns_blocklist: DnsBlocklist::new(),
            edl_status: EdlStatus::new(),
            geoip_status: GeoIpStatus::new(),
            port_knock_status: PortKnockStatus::new(),
            auth_limiter: AuthLimiter::new(),
            audit_log: AuditLog::new(),
            ddns_status: DdnsStatus::new(),
            acme_status: AcmeStatus::new(),
            netflow_status: NetflowStatus::new(),
            wan_failover_status: WanFailoverStatus::new(),
            vrrp_status: VrrpStatus::new(),
            conntrack_sync_status: ConntrackSyncStatus::new(),
            ipsec_status: IpsecStatus::new(),
            snmp_status: SnmpStatus::new(),
            reflector_status: ReflectorStatus::new(),
            routing_status: DynamicRoutingStatus::new(),
            ospfv3_status: Ospfv3Status::new(),
            multicast_status: MulticastStatus::new(),
            confirm_tracker: ConfirmTracker::new(),
            started_at: std::time::Instant::now(),
            logger: LogRingBuffer::default(),
            tasks: Mutex::new(Vec::new()),
        })
    }

    pub fn leases(&self) -> &LeaseTable {
        &self.leases
    }

    pub fn ntp_status(&self) -> &NtpStatus {
        &self.ntp_status
    }

    pub fn netwatch_status(&self) -> &NetwatchStatus {
        &self.netwatch_status
    }

    pub fn dns_blocklist(&self) -> &DnsBlocklist {
        &self.dns_blocklist
    }

    pub fn edl_status(&self) -> &EdlStatus {
        &self.edl_status
    }

    pub fn port_knock_status(&self) -> &PortKnockStatus {
        &self.port_knock_status
    }

    pub fn auth_limiter(&self) -> &AuthLimiter {
        &self.auth_limiter
    }

    pub fn audit_log(&self) -> &AuditLog {
        &self.audit_log
    }

    pub fn wan_failover_status(&self) -> &WanFailoverStatus {
        &self.wan_failover_status
    }

    pub fn vrrp_status(&self) -> &VrrpStatus {
        &self.vrrp_status
    }

    pub fn conntrack_sync_status(&self) -> &ConntrackSyncStatus {
        &self.conntrack_sync_status
    }

    pub fn geoip_status(&self) -> &GeoIpStatus {
        &self.geoip_status
    }

    pub fn ddns_status(&self) -> &DdnsStatus {
        &self.ddns_status
    }

    pub fn acme_status(&self) -> &AcmeStatus {
        &self.acme_status
    }

    pub fn netflow_status(&self) -> &NetflowStatus {
        &self.netflow_status
    }

    pub fn logger(&self) -> &LogRingBuffer {
        &self.logger
    }

    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }

    pub fn ipsec_status(&self) -> &IpsecStatus {
        &self.ipsec_status
    }

    pub fn snmp_status(&self) -> &SnmpStatus {
        &self.snmp_status
    }

    pub fn reflector_status(&self) -> &ReflectorStatus {
        &self.reflector_status
    }

    pub fn routing_status(&self) -> &DynamicRoutingStatus {
        &self.routing_status
    }

    pub fn ospfv3_status(&self) -> &Ospfv3Status {
        &self.ospfv3_status
    }

    pub fn multicast_status(&self) -> &MulticastStatus {
        &self.multicast_status
    }

    pub fn confirm_tracker(&self) -> &ConfirmTracker {
        &self.confirm_tracker
    }

    /// Stop previous service tasks and start tasks for the newly committed `config`.
    pub fn reconcile(&self, config: &Config) -> Result<(), ServiceError> {
        validate_wireguard(config)?;

        let old_tasks: Vec<JoinHandle<()>> = {
            let mut tasks = self.tasks.lock().expect("service tasks lock");
            for handle in tasks.iter() {
                handle.abort();
            }
            tasks.drain(..).collect()
        };
        if !old_tasks.is_empty() {
            self.runtime.block_on(async {
                for handle in old_tasks {
                    let _ = handle.await;
                }
            });
        }

        let mut tasks = self.tasks.lock().expect("service tasks lock");

        // 0. Remote syslog forwarder (spawned first so subsequent service events can be forwarded)
        if !config.system.syslog.host.is_empty() {
            let rx = self.logger.subscribe();
            let hostname = config.system.host_name.clone();
            let hosts: Vec<_> = config
                .system
                .syslog
                .host
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            let fw_hostname = hostname.clone();
            let fw_hosts = hosts.clone();
            tasks.push(self.runtime.spawn(async move {
                run_syslog_forwarder(rx, hostname, hosts).await;
            }));
            tasks.push(self.runtime.spawn(async move {
                run_firewall_kmsg_syslog_forwarder(fw_hostname, fw_hosts).await;
            }));
        }

        self.logger.info("brambled", "reconciling network services");

        // 1. WireGuard netlink reconciliation
        if !config.interfaces.wireguard.is_empty() {
            let cfg = config.clone();
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = reconcile_wireguard(&cfg).await {
                    eprintln!("wireguard error: {err}");
                }
            }));
        }

        // 2. WAN DHCPv4 clients for any active interface (ethernet, vif, bonding, bridge) with `address dhcp`
        let mut dhcp_clients: Vec<(String, [u8; 6])> = Vec::new();
        for (ifname, eth) in &config.interfaces.ethernet {
            if eth.disable {
                continue;
            }
            let mac = parse_mac_or_default(eth.hw_id.as_deref().or(eth.mac.as_deref()));
            if eth.address.iter().any(|a| a == "dhcp") {
                dhcp_clients.push((ifname.clone(), mac));
            }
            for (vid, vlan) in &eth.vif {
                if !vlan.disable && vlan.address.iter().any(|a| a == "dhcp") {
                    dhcp_clients.push((format!("{ifname}.{vid}"), mac));
                }
            }
        }
        for (bond_name, bond) in &config.interfaces.bonding {
            if bond.disable {
                continue;
            }
            let mac = parse_mac_or_default(bond.mac.as_deref());
            if bond.address.iter().any(|a| a == "dhcp") {
                dhcp_clients.push((bond_name.clone(), mac));
            }
            for (vid, vlan) in &bond.vif {
                if !vlan.disable && vlan.address.iter().any(|a| a == "dhcp") {
                    dhcp_clients.push((format!("{bond_name}.{vid}"), mac));
                }
            }
        }
        for (br_name, br) in &config.interfaces.bridge {
            if !br.disable && br.address.iter().any(|a| a == "dhcp") {
                let mac = parse_mac_or_default(br.mac.as_deref());
                dhcp_clients.push((br_name.clone(), mac));
            }
        }
        for (name, mac) in dhcp_clients {
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_dhcp_client(name, mac).await {
                    eprintln!("dhcp-client error: {err}");
                }
            }));
        }

        // 2b. PPPoE client sessions (pure-Rust PPPoE discovery/session + PPP LCP/PAP/CHAP/IPCP)
        for session in collect_pppoe_sessions(config) {
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_pppoe_session(session, Some(logger.clone())).await {
                    logger.error("pppoe", format!("session error: {err}"));
                }
            }));
        }

        // 3. Built-in DHCPv4 server (with optional VRRP-Master gating & UDP lease sync)
        let sync_peer_addr: Option<std::net::SocketAddr> = config
            .service
            .dhcp_server
            .sync_peer
            .as_deref()
            .and_then(|ip| format!("{ip}:{}", config.service.dhcp_server.sync_port).parse().ok());
        let pools = compile_pools(config);
        if !pools.is_empty() {
            let leases = self.leases.clone();
            let logger = self.logger.clone();
            let any_vrrp = config.service.dhcp_server.vrrp_group.is_some()
                || pools.iter().any(|p| p.vrrp_group.is_some());
            let ha = DhcpHaOptions {
                vrrp_group: config.service.dhcp_server.vrrp_group.clone(),
                vrrp_status: any_vrrp.then(|| self.vrrp_status.clone()),
                sync_target: sync_peer_addr,
            };
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_dhcp_server_with_ha(pools, leases, Some(logger.clone()), ha).await {
                    logger.error("dhcp-server", format!("server error: {err}"));
                }
            }));
        }
        if sync_peer_addr.is_some() {
            let port = config.service.dhcp_server.sync_port;
            let leases = self.leases.clone();
            let logger = self.logger.clone();
            let vrrp_gate = config
                .service
                .dhcp_server
                .vrrp_group
                .as_ref()
                .map(|vg| (vg.clone(), self.vrrp_status.clone()));
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_dhcp_lease_sync(port, sync_peer_addr, leases, vrrp_gate, Some(logger.clone())).await {
                    logger.error("dhcp-sync", format!("lease sync error: {err}"));
                }
            }));
        }

        // 4. Built-in DNS forwarder, blocklist refresher & /etc/resolv.conf
        let dns = &config.service.dns_forwarder;
        {
            let static_doms = dns.block_domains.clone();
            let urls = dns.blocklist_urls.clone();
            let refresh_hrs = dns.blocklist_refresh_hours;
            let bl = self.dns_blocklist.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                if !urls.is_empty() {
                    wait_for_wan_ready(Duration::from_secs(30)).await;
                }
                run_blocklist_refresher(static_doms, urls, refresh_hrs, bl, logger).await;
            }));
        }
        if !dns.upstream.is_empty() {
            let v4_upstreams: Vec<std::net::Ipv4Addr> = dns
                .upstream
                .iter()
                .filter_map(|s| s.parse().ok())
                .collect();
            if !v4_upstreams.is_empty() {
                crate::dhcp_client::write_resolv_conf(&v4_upstreams);
            }
        }
        if (!dns.listen_address.is_empty() || !dns.listen_interface.is_empty())
            && !dns.upstream.is_empty()
        {
            let cfg = config.clone();
            let leases = self.leases.clone();
            let bl = self.dns_blocklist.clone();
            tasks.push(self.runtime.spawn(async move {
                if let Err(err) = run_dns_forwarder(&cfg, leases, bl).await {
                    eprintln!("dns-forwarder error: {err}");
                }
            }));
        }

        // 5. SNTP time sync & timezone
        apply_timezone_file(config.system.time_zone.as_deref());
        self.ntp_status
            .set_servers(config.system.ntp.servers.clone());
        if !config.system.ntp.servers.is_empty() {
            let servers = config.system.ntp.servers.clone();
            let status = self.ntp_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                wait_for_wan_ready(Duration::from_secs(30)).await;
                run_ntp_sync(servers, status, Some(logger)).await;
            }));
        }

        // 6. Netwatch link watchdog
        self.netwatch_status
            .configure(&config.service.netwatch.host);
        for (target, host_cfg) in &config.service.netwatch.host {
            let target = target.clone();
            let host_cfg = host_cfg.clone();
            let status = self.netwatch_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_netwatch_host(target, host_cfg, status, logger).await;
            }));
        }

        // 7. External Dynamic Lists (EDLs) & GeoIP/ASN -> nf_tables sets
        self.edl_status.configure(&config.firewall.edl);
        self.geoip_status.configure(&config.firewall.geoip);
        if !config.firewall.edl.is_empty() || !config.firewall.geoip.is_empty() {
            let edls = config.firewall.edl.clone();
            let edl_status = self.edl_status.clone();
            let geoips = config.firewall.geoip.clone();
            let geoip_status = self.geoip_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                wait_for_wan_ready(Duration::from_secs(30)).await;
                run_edl_and_geoip_refresher(edls, edl_status, geoips, geoip_status, logger).await;
            }));
        }
        if !config.firewall.fqdn.is_empty() || !config.firewall.schedule.is_empty() {
            let cfg_clone = config.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                if !cfg_clone.firewall.fqdn.is_empty() {
                    wait_for_wan_ready(Duration::from_secs(30)).await;
                }
                run_fqdn_and_schedule_refresher(cfg_clone, logger).await;
            }));
        }
        self.port_knock_status
            .configure(&config.firewall.port_knocking);
        if !config.firewall.port_knocking.is_empty() {
            let status = self.port_knock_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_port_knock_daemon(status, logger).await;
            }));
        }

        // 8. Dynamic DNS (DDNS) updater
        self.ddns_status.configure(&config.service.ddns);
        if !config.service.ddns.is_empty() {
            let entries = config.service.ddns.clone();
            let status = self.ddns_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                wait_for_wan_ready(Duration::from_secs(30)).await;
                run_ddns_updater(entries, status, logger).await;
            }));
        }

        // 8b. ACME / Let's Encrypt automatic TLS certificate manager
        self.acme_status.configure(&config.service.api.acme);
        if config.service.api.acme.enable && !config.service.api.acme.domain.is_empty() {
            let acme_cfg = config.service.api.acme.clone();
            let status = self.acme_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                wait_for_wan_ready(Duration::from_secs(30)).await;
                run_acme_manager(acme_cfg, status, logger).await;
            }));
        }

        // 9. NetFlow / IPFIX flow export
        self.netflow_status.configure(&config.service.netflow);
        if !config.service.netflow.collectors.is_empty() {
            let nf_cfg = config.service.netflow.clone();
            let status = self.netflow_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_netflow_exporter(nf_cfg, status, logger).await;
            }));
        }

        // 10. Dual-WAN failover health probe supervisor
        self.wan_failover_status.configure(&config.routing.wan_failover);
        if config.routing.wan_failover.enable && !config.routing.wan_failover.interface.is_empty() {
            let wf_cfg = config.routing.wan_failover.clone();
            let status = self.wan_failover_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_wan_failover(wf_cfg, status, logger).await;
            }));
        }

        // 11. VRRP active/passive high availability groups
        self.vrrp_status.configure(&config.service.vrrp.group);
        for (gname, grp) in &config.service.vrrp.group {
            if grp.disable {
                continue;
            }
            let name = gname.clone();
            let cfg = grp.clone();
            let status = self.vrrp_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_vrrp_group(name, cfg, status, logger).await;
            }));
        }

        // 11b. Stateful conntrack synchronization across VRRP HA peers
        {
            let cfg_clone = config.clone();
            let status = self.conntrack_sync_status.clone();
            let vrrp = self.vrrp_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_conntrack_sync(cfg_clone, status, vrrp, logger).await;
            }));
        }

        // 12. IPsec IKEv2 / IKEv1 site-to-site VPN daemon
        if !config.vpn.ipsec.site_to_site.peer.is_empty() {
            let ipsec_cfg = config.clone();
            let status = self.ipsec_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_ipsec_daemon(ipsec_cfg, status, logger).await;
            }));
        }

        // 13. SNMPv2c / SNMPv3 read-only agent
        if !config.service.snmp.community.is_empty() || !config.service.snmp.v3.user.is_empty() {
            let snmp_cfg = config.clone();
            let status = self.snmp_status.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_snmp_agent(snmp_cfg, status, logger).await;
            }));
        }

        // 13b. OSPFv3 (RFC 5340) IPv6 dynamic routing daemon
        self.ospfv3_status.configure(config);
        if !config.routing.ospfv3.area.is_empty() || config.routing.ospfv3.router_id.is_some() {
            let cfg_c = config.clone();
            let st_c = self.ospfv3_status.clone();
            let log_c = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_ospfv3_daemon(cfg_c, st_c, log_c).await;
            }));
        }

        // 13c. IGMP proxy, MLDv2 proxy & PIM-SM / BSR multicast routing supervisor
        self.multicast_status.configure(config);
        if config.routing.igmp_proxy.enable
            || config.routing.mld_proxy.enable
            || config.routing.pim.enable
            || config.routing.pim.bsr.enable
        {
            let cfg_c = config.clone();
            let st_c = self.multicast_status.clone();
            let log_c = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_multicast_daemon(cfg_c, st_c, log_c).await;
            }));
        }

        // 14. Prometheus /metrics HTTP exporter
        if config.service.metrics.enable {
            let metrics_cfg = config.clone();
            let deps = MetricsDeps {
                hostname: config.system.host_name.clone(),
                started_at: self.started_at,
                leases: self.leases.clone(),
                dns_blocklist: self.dns_blocklist.clone(),
                ipsec_status: self.ipsec_status.clone(),
                snmp_status: self.snmp_status.clone(),
            };
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_metrics_server(metrics_cfg, deps, logger).await;
            }));
        }

        // 15. mDNS & SSDP multicast reflectors across VLANs/zones
        let mdns = &config.service.mdns.repeater;
        if !mdns.disable && !mdns.interface.is_empty() {
            let cfg_clone = config.clone();
            let ifaces = mdns.interface.clone();
            let counter = self.reflector_status.mdns_relayed.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_multicast_reflector(
                    "mdns",
                    MDNS_MCAST_ADDR,
                    MDNS_PORT,
                    cfg_clone,
                    ifaces,
                    counter,
                    logger,
                )
                .await;
            }));
        }
        let ssdp = &config.service.ssdp_relay;
        if !ssdp.disable && !ssdp.interface.is_empty() {
            let cfg_clone = config.clone();
            let ifaces = ssdp.interface.clone();
            let counter = self.reflector_status.ssdp_relayed.clone();
            let logger = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_multicast_reflector(
                    "ssdp",
                    SSDP_MCAST_ADDR,
                    SSDP_PORT,
                    cfg_clone,
                    ifaces,
                    counter,
                    logger,
                )
                .await;
            }));
        }

        // 16. Dynamic routing (BGP-4, OSPFv2) and IPv6 RA / DHCPv6-PD
        if !config.routing.bgp.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_bgp_daemon(cfg_clone, st, log).await;
            }));
        }
        if !config.routing.ospf.area.is_empty() || config.routing.ospf.router_id.is_some() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_ospf_daemon(cfg_clone, st, log).await;
            }));
        }
        if !config.routing.rip.network.is_empty()
            || !config.routing.rip.interface.is_empty()
            || !config.routing.rip.neighbor.is_empty()
        {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_rip_daemon(cfg_clone, st, log).await;
            }));
        }
        if !config.routing.ripng.network.is_empty()
            || !config.routing.ripng.interface.is_empty()
            || config.routing.ripng.default_information_originate
        {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_ripng_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.babel.enable && !config.routing.babel.interface.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_babel_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.isis.enable && config.routing.isis.net.is_some() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_isis_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.rpki.enable && !config.routing.rpki.cache.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_rpki_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.bgp.values().any(|b| b.evpn.enable) {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_evpn_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.nhrp.enable && !config.routing.nhrp.interface.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_nhrp_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.mpls.enable
            || config.routing.mpls.ldp.enable
            || !config.routing.mpls.static_lsp.is_empty()
        {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_mpls_ldp_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.rsvp_te.enable || !config.routing.rsvp_te.tunnel.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_rsvp_te_daemon(cfg_clone, st, log).await;
            }));
        }
        if config.routing.segment_routing.enable || config.routing.segment_routing.srv6.enable {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_segment_routing_daemon(cfg_clone, st, log).await;
            }));
        }
        if !config.routing.bfd.peer.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_bfd_daemon(cfg_clone, st, log).await;
            }));
        }
        if !config.routing.ipv6.ra.is_empty() || !config.routing.ipv6.dhcpv6_pd.is_empty() {
            let cfg_clone = config.clone();
            let st = self.routing_status.clone();
            let log = self.logger.clone();
            tasks.push(self.runtime.spawn(async move {
                run_ipv6_services(cfg_clone, st, log).await;
            }));
        }

        Ok(())
    }
}

fn parse_mac_or_default(mac: Option<&str>) -> [u8; 6] {
    if let Some(s) = mac {
        let parts: Vec<u8> = s
            .split(':')
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect();
        if parts.len() == 6 {
            return [parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]];
        }
    }
    [0x02, 0x42, 0x52, 0x4D, 0x00, 0x01]
}

/// Best-effort sync of `/etc/TZ` on Linux so BusyBox/musl child processes see the timezone.
fn apply_timezone_file(tz: Option<&str>) {
    #[cfg(target_os = "linux")]
    {
        let value = tz.unwrap_or("UTC");
        let _ = std::fs::write("/etc/TZ", format!("{value}\n"));
    }
    #[cfg(not(target_os = "linux"))]
    let _ = tz;
}

/// Returns `true` when the Linux kernel routing table has at least one active IPv4 or IPv6
/// default route (or always `true` on non-Linux hosts).
fn has_default_route() -> bool {
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(content) = std::fs::read_to_string("/proc/net/route") {
            for line in content.lines().skip(1) {
                let mut cols = line.split_whitespace();
                let (_iface, dest, _gw, flags, _r, _u, _m, mask) = match (
                    cols.next(),
                    cols.next(),
                    cols.next(),
                    cols.next(),
                    cols.next(),
                    cols.next(),
                    cols.next(),
                    cols.next(),
                ) {
                    (Some(a), Some(b), Some(c), Some(d), Some(e), Some(f), Some(g), Some(h)) => {
                        (a, b, c, d, e, f, g, h)
                    }
                    _ => continue,
                };
                let up = u32::from_str_radix(flags, 16).is_ok_and(|f| (f & 0x1) != 0);
                if up && dest == "00000000" && mask == "00000000" {
                    return true;
                }
            }
        }
        if let Ok(content) = std::fs::read_to_string("/proc/net/ipv6_route") {
            for line in content.lines() {
                let mut cols = line.split_whitespace();
                if let (Some(dest), Some(plen)) = (cols.next(), cols.next())
                    && dest == "00000000000000000000000000000000"
                    && plen == "00"
                {
                    return true;
                }
            }
        }
        false
    }
}

/// Wait until a default route is installed in the kernel (e.g. after WAN DHCP/PPPoE comes up
/// during boot), bounded by `max_wait` so offline routers still start their background loops.
async fn wait_for_wan_ready(max_wait: Duration) {
    if has_default_route() {
        return;
    }
    let deadline = tokio::time::Instant::now() + max_wait;
    while tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if has_default_route() {
            // Brief settle so /etc/resolv.conf and interface link state are ready.
            tokio::time::sleep(Duration::from_secs(1)).await;
            return;
        }
    }
}
