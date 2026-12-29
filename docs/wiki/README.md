<p align="center">
  <img src="../assets/mascot-default.png" alt="Otis Bramble" width="140" />
</p>

# Bramble Documentation Wiki

Welcome to the **Bramble Wiki**. Bramble is a vertically integrated routing and firewall OS built in pure Rust that pairs the Linux kernel data plane (`rtnetlink`, `nf_tables`, `NETLINK_XFRM`, WireGuard, `tc`) with a single unified control plane (`brambled`), a transactional CLI inspired by VyOS and JunOS, and a self-contained HTTPS Web UI.

Each topic below has its own focused guide covering **how the feature works**, **parameter references**, **working configurations**, and **verification & troubleshooting**.

---

## Quick Jump

| I want to… | Start here |
| :--- | :--- |
| Flash Bramble onto hardware or a VM | [Installation & Hardware Requirements](01-getting-started/installation-and-hardware.md) |
| Upgrade an existing router or recover from a bad commit | [Upgrades & Recovery](01-getting-started/upgrades-and-recovery.md) |
| Turn a freshly flashed box into a home/homelab router | [Home / Homelab Router Recipe](08-sample-configurations/home-homelab-router.md) |
| Configure firewall zones, port knocking, or port forwarding | [Zone-Based Firewall](03-firewall-and-nat/zone-based-firewall.md) · [NAT](03-firewall-and-nat/nat.md) |
| Set up BGP, OSPF, RPKI, or dual-WAN failover | [BGP](04-routing/bgp.md) · [OSPF](04-routing/ospf.md) · [WAN Failover & ECMP](04-routing/wan-failover-and-ecmp.md) |
| Build a WireGuard or IPsec VPN | [WireGuard](05-vpn-and-tunnels/wireguard.md) · [IPsec (IKEv2)](05-vpn-and-tunnels/ipsec.md) |
| Build an active/passive HA router pair | [VRRP](06-high-availability/vrrp.md) · [Conntrack Sync](06-high-availability/conntrack-sync.md) |

---

## 1. Getting Started

- **[Overview & Design Philosophy](01-getting-started/overview-and-philosophy.md)** — Introduction to Bramble: Linux data plane vs. single Rust control plane, why no daemon-wrapping or DPDK, open RFC standards, and core design principles
- **[Installation & Hardware Requirements](01-getting-started/installation-and-hardware.md)** — Minimum specs, reference platforms (ZimaBoard, QEMU, Hyper-V), NIC drivers, A/B disk layout, building/flashing images, first boot & forced password rotation
- **[Upgrades & Recovery](01-getting-started/upgrades-and-recovery.md)** — A/B slot model, Ed25519-signed upgrades via CLI & Web UI, automatic boot watchdog, encrypted config backups, and recovery procedures
- **[CLI & Web UI Basics](01-getting-started/cli-and-webui-basics.md)** — Operational (`bramble>`) vs. Configuration (`bramble#`) modes, transactional commits, cross-session `commit-confirm`, rollback, `?` help, tab completion, live syntax highlighting, pipe filters, Web UI overview, and diagnostics

## 2. System & Interfaces

- **[System Administration](02-system-and-interfaces/system-administration.md)** — Hostname, IANA timezone, Argon2id users & SSH keys, RBAC privilege levels (`admin`/`operator`/`read-only`), auth lockout, persistent audit log, NTP, SSH port, and RFC 5424 syslog
- **[Interfaces](02-system-and-interfaces/interfaces.md)** — Ethernet & `hw-id` MAC pinning, 802.1Q VLANs (`vif`), PPPoE client, LACP bonding (`802.3ad`), and Layer-2 bridging (STP)

## 3. Firewall & NAT

- **[Zone-Based Firewall](03-firewall-and-nat/zone-based-firewall.md)** — Packet flow through `inet bramble`, `local` zone semantics, stateful conntrack, address/port groups, `drop` vs. `reject`, SYN-flood/bogon presets, flowtable offload tradeoffs, EDLs, GeoIP/ASN sets, FQDN objects, time-based schedules, staged port knocking, and troubleshooting
- **[Network Address Translation (NAT)](03-firewall-and-nat/nat.md)** — Netfilter hook order, SNAT & Masquerade, static 1:1 SNAT, multi-WAN NAT, DNAT port forwarding + required firewall pairing, Hairpin NAT (NAT loopback), and troubleshooting

## 4. Routing

- **[Static Routing](04-routing/static-routing.md)** — IPv4/IPv6 static routes, administrative distance, and floating backups
- **[Policy-Based Routing (PBR)](04-routing/policy-based-routing.md)** — Dual-stack custom routing tables (`ip -4/-6 rule`) by source, destination, or ingress interface
- **[Dual-WAN Failover & ECMP Multipath](04-routing/wan-failover-and-ecmp.md)** — ICMP/TCP health-probed WAN failover with conntrack flushing, plus weighted ECMP load balancing
- **[BGP-4 & MP-BGP](04-routing/bgp.md)** — eBGP/iBGP, MP-BGP IPv6 unicast, RFC 8950 Extended Next Hop (BGP Unnumbered), Graceful Restart, TCP MD5/AO, prefix-lists, route-maps, communities, and BFD integration
- **[OSPF (OSPFv2 & OSPFv3)](04-routing/ospf.md)** — RFC 2328 & RFC 5340 link-state routing, areas, DR/BDR election, DHCP interface rescan, passive interfaces, default origination, and adjacency troubleshooting
- **[IS-IS](04-routing/isis.md)** — ISO/IEC 10589, RFC 1195/5308/5120 Multi-Topology Level-1/Level-2 routing over 802.3 LLC
- **[RIP (RIPv2 & RIPng)](04-routing/rip.md)** — IPv4 RIPv2 (RFC 2453) and IPv6 RIPng (RFC 2080)
- **[Babel](04-routing/babel.md)** — RFC 8966 loop-avoiding distance-vector routing with RFC 8967 HMAC-SHA256 and RFC 9229 IPv4-via-IPv6
- **[BFD](04-routing/bfd.md)** — RFC 5880 sub-second forwarding-path liveness detection for BGP
- **[RPKI / RTR Origin Validation](04-routing/rpki.md)** — RFC 8210 RTR client and RFC 6811 BGP origin validation (`match rpki invalid`)
- **[BGP EVPN](04-routing/evpn.md)** — RFC 7432 / RFC 8365 L2VPN EVPN VXLAN control plane (`AFI=25, SAFI=70`)
- **[MPLS & LDP](04-routing/mpls-and-ldp.md)** — Linux kernel MPLS forwarding and RFC 5036 LDP label distribution
- **[RSVP-TE](04-routing/rsvp-te.md)** — RFC 3209 explicit-path MPLS Traffic Engineering LSPs
- **[Segment Routing (SR-MPLS & SRv6)](04-routing/segment-routing.md)** — RFC 8402/8754/8986 SRGB Prefix-SIDs, SRv6 Local SIDs (`End`, `End.DT4`), and headend encapsulation policies
- **[NHRP](04-routing/nhrp.md)** — RFC 2332 dynamic multipoint GRE hub-and-spoke overlays
- **[IPv6 RA & DHCPv6-PD](04-routing/ipv6-ra-and-dhcpv6-pd.md)** — RFC 4861/8106 Router Advertisements (SLAAC + RDNSS) and RFC 8415 ISP Prefix Delegation
- **[Multicast Routing](04-routing/multicast.md)** — IGMPv2/v3 & MLDv2 proxy, plus PIM-SM with static RP and RFC 5059 BSR dynamic RP discovery

## 5. VPN & Overlay Tunnels

- **[WireGuard VPN](05-vpn-and-tunnels/wireguard.md)** — Key generation, road-warrior remote access, site-to-site tunnels, cryptokey routing, firewall zones, and MTU
- **[IPsec Site-to-Site VPN (IKEv2)](05-vpn-and-tunnels/ipsec.md)** — RFC 7296 IKEv2 + kernel XFRM, DH groups 19/20/31, PFS, soft-rekeying, `remote-id`, and troubleshooting
- **[GRE Overlay Tunnels](05-vpn-and-tunnels/gre.md)** — Point-to-point Layer-3 GRE encapsulation (IP protocol 47)
- **[VTI (Virtual Tunnel Interface)](05-vpn-and-tunnels/vti.md)** — Route-based IPsec tunnels (`ip_vti`) for running BGP/OSPF over IPsec
- **[VXLAN Overlay Tunnels](05-vpn-and-tunnels/vxlan.md)** — RFC 7348 Layer-2 over UDP/4789 overlays (static unicast or BGP EVPN)

## 6. High Availability

- **[VRRP High Availability](06-high-availability/vrrp.md)** — Active/passive floating gateway VIPs, priority, preemption, and split-brain troubleshooting
- **[Conntrack Synchronisation](06-high-availability/conntrack-sync.md)** — v3 ChaCha20-Poly1305 encrypted stateful firewall/NAT session replication across HA pairs

## 7. Services

- **[DHCPv4 Server](07-services/dhcp.md)** — Dynamic pools, static MAC reservations, custom options, and VRRP active-only lease sync
- **[DNS Forwarder & Blocklists](07-services/dns.md)** — Ordered multi-upstream failover, DHCP hostname registration, and ad/malware RPZ sinkholing
- **[QoS Traffic Shaping & Bandwidth Accounting](07-services/qos.md)** — WAN SQM/CAKE bufferbloat elimination and per-host LAN HTB/FQ-CoDel shaping
- **[Dynamic DNS (DDNS)](07-services/dynamic-dns.md)** — Cloudflare, DuckDNS, and generic HTTPS public-IP updates
- **[Multicast Discovery Reflectors (mDNS & SSDP)](07-services/multicast-discovery.md)** — Cross-VLAN AirPlay/Bonjour and Chromecast/UPnP discovery
- **[Telemetry & Monitoring](07-services/telemetry-and-monitoring.md)** — Read-only SNMPv2c/v3, Prometheus `/metrics`, NetFlow/IPFIX export, and Netwatch probes
- **[Web UI & Management API](07-services/webui-and-api.md)** — HTTPS-by-default WinBox-style Web UI and REST/WebSocket listener setup
- **[ACME / Let's Encrypt Automatic TLS](07-services/acme-tls.md)** — Automatic certificate provisioning and renewal (`http-01`, `dns-01` Cloudflare/DuckDNS/Webhook + wildcards, `tls-alpn-01`)

## 8. Sample Configurations

Complete, ready-to-adapt `set`-command configurations:

- **[Simple Home / Homelab Router](08-sample-configurations/home-homelab-router.md)** — DHCP WAN + LAN + ad-blocking DNS + Web UI
- **[VLAN-Segmented Prosumer Edge](08-sample-configurations/prosumer-vlan-edge.md)** — Fiber PPPoE/VLAN 201 + LAN/IoT/Guest VLANs + WireGuard + SQM/CAKE + Hairpin NAT + mDNS/SSDP + DDNS
- **[Dual-WAN SMB Edge](08-sample-configurations/dual-wan-smb-edge.md)** — Dual-WAN failover + Guest PBR + EDL/GeoIP threat feeds + NetFlow + Prometheus
- **[HA Active/Passive Pair + LACP + IPsec + OSPF](08-sample-configurations/ha-pair-with-ipsec-and-ospf.md)** — `bond0` LACP + VRRP + v3 encrypted Conntrack Sync + DHCP lease sync + IPsec IKEv2 + OSPFv2
- **[BGP ISP / Transit Edge with RPKI & BFD](08-sample-configurations/bgp-isp-edge-with-rpki-and-bfd.md)** — Dual-stack eBGP + TCP MD5 + Graceful Restart + BFD + RPKI/RTR origin validation + route-maps
- **[IPv6 Dual-Stack + WireGuard + Staged Port Knocking](08-sample-configurations/ipv6-dual-stack-wireguard-portknock.md)** — DHCPv6-PD + RA/RDNSS + WireGuard + stealth WAN SSH port knocking + ACMEv2 `dns-01` HTTPS

## 9. Reference & Internals

- **[Security & Hardening](09-reference/security-and-hardening.md)** — Current posture, RBAC, deployment hardening checklist, threat model, and the bar for 1.0
- **[Feature Status & Known Limitations](09-reference/feature-status-and-limitations.md)** — Complete / Partial / Stub matrix for every feature, with caveats spelled out
- **[REST & WebSocket API Reference](09-reference/api-reference.md)** — Bearer-token auth, per-route privilege levels, configuration/operational endpoints, and live telemetry WebSocket
- **[Architecture & Internals](09-reference/architecture-and-internals.md)** — Crate layout, pure-Rust boundary, boot sequence, config pipeline, `nf_tables` transactions, and persistent state
- **[Development & Testing](09-reference/development-and-testing.md)** — Static musl builds, cross-platform Linux gating, netns/QEMU/VirtualBox interop harnesses, and the new-feature checklist

---

## Automated Interop Labs

Step-by-step topologies verified automatically against **FRR 10.3**, **MikroTik RouterOS 7**, and **strongSwan** live in [`docs/labs/`](../labs/) (22 labs covering OSPF/BGP DR/BDR & RFC 8950, VRRP, IPsec/WireGuard, GRE/VTI/VXLAN, multi-WAN, firewall, IPv6, RIPng, Babel, IS-IS, MPLS/LDP, EVPN, RPKI, NHRP, PIM-BSR/MLDv2, and RSVP-TE/SRv6). Start with [`lab_notes.md`](../labs/lab_notes.md) for the shared topology.

> [!IMPORTANT]
> Bramble **`v0.15.1`** is a pre-1.0 release candidate — all Milestone 15 security controls (default HTTPS management, Ed25519-signed A/B upgrades, forced first-login password rotation, SSH/API IP lockout, persistent audit log, and encrypted conntrack sync) are implemented and undergoing hardware verification ahead of `v1.0.0`. See [Security & Hardening](09-reference/security-and-hardening.md) and [Feature Status & Known Limitations](09-reference/feature-status-and-limitations.md).
