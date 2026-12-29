<p align="center">
  <img src="../assets/mascot-default.png" alt="Otis Bramble" width="140" />
</p>

# Bramble CLI Wiki

Welcome to the **Bramble CLI Documentation**. Bramble is a vertically integrated routing and firewall OS built in Rust that pairs the Linux kernel data plane (`rtnetlink`, `nf_tables`, `NETLINK_XFRM`, WireGuard, `tc`) with a single unified userspace control plane (`brambled`) and a transactional CLI inspired by VyOS and JunOS.

This wiki goes beyond a bare command reference: each page explains **how each feature works**, **what every option and parameter controls**, **real CLI examples with expected outputs**, and **complete end-to-end configurations** you can adapt to your network.

---

## Table of Contents

1. **[CLI Basics & Operations](01-cli-basics-and-operations.md)**
   - Operational (`bramble>`) vs. Configuration (`bramble#`) modes
   - Transactional workflow: `configure`, `set`, `delete`, `edit`, `compare`, `commit`, `commit-confirm`, `confirm`, `discard`, `rollback`, `save`, `load`
   - Inline `?` help, tab completion, RouterOS-style live syntax highlighting, keyboard shortcuts, pipe filters (`| include`, `| exclude`, `| count`), and the `-- More --` pager
   - Diagnostics & maintenance: `ping`, `traceroute`, `speedtest`, `monitor system`, `monitor traffic`, `show`, `clear`, `backup`/`restore`, `update system image`
2. **[System & Interfaces](02-system-and-interfaces.md)**
   - `system`: Hostname, domain, IANA timezone, local users, Argon2id passwords, SSH public keys, login banners, NTP, SSH port, RFC 5424 syslog
   - `interfaces`: Ethernet & `hw-id` MAC pinning, 802.1Q VLANs (`vif`), PPPoE client, LACP bonding (`802.3ad` & other modes), Layer-2 bridging (STP), and WireGuard interfaces
   - Overlay tunnel interfaces: GRE, VTI, and VXLAN
3. **[Firewall & NAT](03-firewall-and-nat.md)**
   - Zone-based firewall model (`local` built-in zone, implicit `established,related` + `invalid` drop, `nf_tables` verdict maps)
   - Address groups, port groups, per-rule logging, hit counters, and rate limiting
   - Security presets: configurable SYN-flood protection (`rate`/`burst`/`scope`), WAN bogon/martian protection, `nf_tables` flowtable offload
   - External Dynamic Lists (EDLs) & GeoIP/ASN prefix sets
   - FQDN address objects, time-based rule schedules, and MikroTik-style staged port knocking (`firewall port-knocking`)
   - Source NAT (masquerade / SNAT), Destination NAT (port forwarding), and Hairpin NAT
4. **[Routing & High Availability](04-routing-and-ha.md)**
   - Static routes and administrative distance
   - Policy-Based Routing (PBR) for IPv4 & IPv6 and custom routing tables
   - Dual-WAN failover with ICMP/TCP health probes and conntrack flushing
   - ECMP weighted multipath load balancing
   - Dynamic routing: BGP-4/MP-BGP (RFC 8950, Graceful Restart, TCP MD5/AO, EVPN, RPKI/RTR), OSPFv2/OSPFv3 (DR/BDR), RIPv2/RIPng, Babel, IS-IS, MPLS/LDP, RSVP-TE, SR-MPLS/SRv6, NHRP
   - BFD sub-second liveness, prefix-lists, route-maps, and BGP communities
   - Multicast routing: IGMP/MLDv2 proxy and PIM-SM with BSR dynamic RP discovery
   - IPv6 Router Advertisements (RA) and DHCPv6 Prefix Delegation (DHCPv6-PD)
   - VRRP active/passive High Availability and conntrack synchronisation
5. **[Services & VPN](05-services-and-vpn.md)**
   - Built-in DHCPv4 server (pools, static mappings, custom DHCP options, VRRP lease sync)
   - Built-in DNS forwarder (ordered upstream failover, DHCP hostname registration, DNS blocklists / RPZ sinkhole)
   - QoS traffic shaping (SQM/CAKE & per-host HTB/FQ-CoDel bandwidth accounting)
   - Dynamic DNS (Cloudflare, DuckDNS, generic HTTPS), Netwatch, NetFlow/IPFIX
   - mDNS & SSDP cross-VLAN reflectors
   - SNMPv2c/v3, Prometheus `/metrics`, REST/WebSocket API (1:1 Web UI), and ACMEv2 TLS (`http-01`/`dns-01`/`tls-alpn-01`)
   - VPNs: WireGuard (`generate wireguard keypair`) and IPsec IKEv2 site-to-site tunnels
6. **[Sample Full Configurations](06-sample-configurations.md)**
   - **Setup 1:** Simple Home / Homelab Router (DHCP WAN + LAN + Ad-blocking DNS)
   - **Setup 2:** VLAN-Segmented Prosumer Edge (PPPoE/VLAN WAN, LAN/Guest/IoT VLANs, SQM/CAKE, Hairpin NAT, WireGuard, mDNS, DDNS)
   - **Setup 3:** Dual-WAN Failover + Policy-Based Routing (Multi-ISP SMB Edge with EDL/GeoIP, NetFlow, Prometheus)
   - **Setup 4:** High-Availability Active/Passive Pair + Site-to-Site VPN (LACP `bond0`, VRRP, DHCP sync, IPsec IKEv2, OSPF)
7. **[Architecture & Internals](07-architecture-and-internals.md)**
   - Crate layout and the dependency graph; the pure-Rust, no-shelling-out design rule
   - Boot sequence from `/init` to a reconciled dataplane
   - The configuration pipeline: candidate vs. running, the path engine, renderers, the revision store
   - `nf_tables` table and chain structure, and the single-transaction firewall apply
   - Service lifecycle, the Tokio concurrency rules, A/B slots, and where state lives
8. **[Installation & Hardware Requirements](08-installation-and-hardware.md)**
   - Minimum hardware, reference platforms (ZimaBoard, QEMU, Hyper-V), NIC driver list
   - Disk layout, building the image, flashing, first boot, default credentials
9. **[Upgrades & Recovery](09-upgrades-and-recovery.md)**
   - The A/B slot model, `update system image` (with digest pinning), and Web UI `.tar.gz` firmware upload & reboot controls
   - What bundle verification does and does not prove
   - The boot watchdog, configuration backup/restore, and every recovery path
10. **[REST & WebSocket API Reference](10-api-reference.md)**
    - Enabling the listener, bearer-token authentication, per-route privilege levels
    - Configuration, operational state, tools, and the live telemetry WebSocket
11. **[Development & Testing](11-development-and-testing.md)**
    - Building, static musl binaries, the cross-platform `#[cfg(target_os = "linux")]` trap
    - What the tests cover, the netns, QEMU, and 22-lab VirtualBox RFC interop harnesses, CI
    - The checklist every new configuration feature has to satisfy
12. **[Feature Status & Known Limitations](12-feature-status-and-limitations.md)**
    - Complete / partial / stub status for every feature, with the gaps spelled out
13. **[Security & Hardening](13-security-and-hardening.md)**
    - Current posture, privilege levels, a deployment hardening checklist
    - Threat model (in scope and out), the hardening roadmap, and the bar for 1.0

---

> [!IMPORTANT]
> Bramble **`v0.15.1`** is a pre-1.0 release candidate — all Milestone 15 security controls (default HTTPS management, Ed25519-signed A/B upgrades, forced first-login password rotation, SSH/API IP lockout, persistent audit log, and encrypted conntrack sync) are implemented and undergoing hardware verification ahead of `v1.0.0`. Read [Security & Hardening](13-security-and-hardening.md) and [Feature Status & Known Limitations](12-feature-status-and-limitations.md) for the full threat model and post-1.0 physical-access items.

---

## Lab Walkthroughs

Step-by-step builds against real topologies live in [`docs/labs/`](../labs/): 22 labs covering OSPF/BGP (including 3-router DR/BDR and RFC 8950), VRRP, IPsec and WireGuard, overlay tunnels, multi-WAN, advanced routing policy, firewall, IPv6, RIPng, Babel, IS-IS, MPLS/LDP, EVPN, RPKI, NHRP, PIM-BSR/MLDv2, RSVP-TE/SRv6, and third-party interop with MikroTik RouterOS 7 and FRR 10.3. [`lab_notes.md`](../labs/lab_notes.md) holds the shared topology and the running observations.

---

## Two Modes at a Glance

| Mode | Prompt | Purpose |
| :--- | :--- | :--- |
| **Operational** | `bramble>` | Inspect live kernel/service state (`show`), run diagnostics (`ping`, `traceroute`, `speedtest`, `monitor`), clear counters/leases (`clear`), manage backups/upgrades. |
| **Configuration** | `bramble#` | Stage changes in a **candidate** configuration (`set`, `delete`, `edit`, `load`), inspect diffs (`compare`, `show`), validate and apply atomically (`commit`, `commit-confirm`), and persist to `/config/running.json` (`save`). |

> [!TIP]
> You can run any operational command without leaving configuration mode by prefixing it with `do`, for example: `bramble# do show interfaces` or `bramble# do ping 1.1.1.1`.
