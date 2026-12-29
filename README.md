<p align="center">
  <img src="docs/assets/mascot-default.png" alt="Otis Bramble, the Bramble mascot" width="180" /><br />
  <sub><em>Otis Bramble</em></sub>
</p>

# Bramble

**Bramble** is a vertically integrated routing and firewall OS built in Rust for reliable homelab edge hardware.

It pairs the **Linux kernel data plane** (`rtnetlink`, `nf_tables`, `NETLINK_XFRM`, WireGuard, `tc` CAKE/HTB, mainline NIC drivers) with a **single, cohesive userspace control plane** and a transactional CLI inspired by VyOS and JunOS.

## Design Goals

* **One unified system:** A single static Rust binary (`brambled`) owns the configuration store, kernel state reconciliation, SSH & REST/WebSocket management, and every built-in network service. No `strongswan`, no `frr`, no `wg`, no `radvd`, no `snmpd` — the protocols are implemented in Rust against the kernel's own interfaces.
* **Transactional CLI & 1:1 Web UI:** Candidate vs. running configuration (`set` / `delete` / `edit` / `compare` / `commit` / cross-session `commit-confirm` / `rollback`), RouterOS-style live syntax highlighting on console and SSH, tab-completion, operational `show` / `monitor` commands, and a self-contained Web UI with 1:1 form/modal parity, A/B firmware upload, and an interactive Firewall Zone Matrix.
* **Zone-based firewall & NAT:** Explicit zones (including a built-in `local` zone for router-self traffic) compiled directly to `nf_tables` verdict maps (`vmap`), with SNAT/DNAT/Hairpin NAT, flowtable offload, address/port groups, FQDN objects, time-based schedules, EDLs, and GeoIP/ASN sets.
* **Dual-stack throughout:** One `inet` table filters both families, with static IPv6, OSPFv3, MP-BGP IPv6 unicast, Router Advertisement (RFC 4861/8106) and DHCPv6 prefix delegation (RFC 8415).
* **SBC & appliance friendly:** Small memory footprint with A/B bootable disk images (`image/build_image.sh`), targeting x86_64 (ZimaBoard 1 232/832, Protectli) first and multi-NIC ARM64 routers next.

## What's Built In

| | |
| :--- | :--- |
| **Routing** | Static routes, dual-stack IPv4/IPv6 PBR, weighted ECMP, dual-WAN failover, BGP-4/MP-BGP (RFC 8950, Graceful Restart, TCP MD5/AO, EVPN, RPKI/RTR), OSPFv2/OSPFv3 (DR/BDR), RIPv2/RIPng, Babel, IS-IS, MPLS/LDP, RSVP-TE, SR-MPLS/SRv6, NHRP, BFD, IGMP/MLDv2 proxy & PIM-SM BSR |
| **VPN & tunnels** | WireGuard, IPsec site-to-site (IKEv2), GRE / VTI / VXLAN overlays |
| **High availability** | VRRP, ChaCha20-Poly1305 encrypted conntrack synchronisation (v3) |
| **Addressing & naming** | DHCPv4 server & client, DHCPv6-PD, IPv6 RA, PPPoE, DNS forwarder with blocklists, dynamic DNS, NTP/SNTP, mDNS & SSDP reflectors |
| **Traffic management** | QoS (CAKE / HTB / FQ-CoDel), per-host shaping, flowtable offload |
| **Management & telemetry** | SSH CLI (with live syntax highlighting), HTTPS-by-default REST + WebSocket API, embedded Web UI (with Ed25519-signed A/B firmware upload), ACME/Let's Encrypt TLS (`http-01` / `dns-01` / `tls-alpn-01`), auth rate limiting & lockout, persistent config audit log, SNMPv2c/v3, Prometheus `/metrics`, NetFlow/IPFIX, remote syslog, Netwatch |

Maturity varies by feature, and the differences are documented rather than glossed over — [Feature Status & Known Limitations](docs/wiki/09-reference/feature-status-and-limitations.md) marks each area **Complete**, **Partial**, or **Stub**, and lists the gaps.

## Project Status

Currently at **`v0.15.0` (pre-1.0 release candidate)** — all Milestone 15 production-readiness items (default REST API HTTPS, Ed25519-signed A/B upgrade bundles, forced first-login password rotation, SSH/API IP lockout + console delay, persistent configuration audit log, and conntrack-sync v3 encryption) are implemented and undergoing live hardware verification ahead of `v1.0.0`. See [Security & Hardening](docs/wiki/09-reference/security-and-hardening.md) for the threat model (physical-access items like Secure Boot and `/config` encryption at rest remain post-1.0).

Unit tests cover the configuration engine, protocol codecs, and plan compilation; kernel programming is exercised by an `ip netns` CI harness, an automated VirtualBox third-party RFC interop suite (22 labs against MikroTik RouterOS 7, FRR 10.3, and strongSwan), and 173/173 live command verifications on ZimaBoard hardware. CI builds `x86_64` and `aarch64` static `musl` binaries.

## Workspace Layout

```text
crates/
├── bramble-config/     # Typed config schema, validation, path engine, renderers, rollback store
├── bramble-cli/        # Interactive CLI/SSH server, REST/WebSocket API, and embedded Web UI
├── bramble-dataplane/  # Linux kernel reconciler (rtnetlink, nf_tables, XFRM, WireGuard, tc)
├── bramble-services/   # Built-in services (DHCPv4, DNS, IPsec, BGP/OSPF/RIP, VRRP, SNMP, etc.)
└── brambled/           # Unified daemon and CLI entrypoint
```

## Quick Start

`bramble-config` and `bramble-cli` compile and run natively on Windows, macOS, and Linux:

```sh
cargo test --workspace
cargo run -p brambled
```

Note that on Windows and macOS `cargo test --workspace` skips every `#[cfg(target_os = "linux")]` module, so a green run there does not mean the dataplane compiles.

For building static `musl` binaries and bootable A/B disk images on Linux, see [image/README.md](image/README.md) (`scripts/build_musl.sh` and `image/build_image.sh`).

Example interactive session:

```text
bramble> configure
bramble# set system host-name router
bramble# set interfaces ethernet eth0 address dhcp
bramble# set firewall zone wan interface eth0
bramble# compare
bramble# commit
bramble# save
```

## Documentation

* **[CLI Wiki](docs/wiki/README.md)** — topic-organized guides, parameter references, and sample configurations
* **[ACME / Let's Encrypt Guide](docs/wiki/07-services/acme-tls.md)** — `http-01`, `dns-01` (Cloudflare, DuckDNS, Webhook), and `tls-alpn-01` automatic TLS setup
* **[Feature Status & Known Limitations](docs/wiki/09-reference/feature-status-and-limitations.md)** — what works, what is partial, what is inert
* **[Security & Hardening](docs/wiki/09-reference/security-and-hardening.md)** — threat model and the bar for 1.0
* **[Architecture & Internals](docs/wiki/09-reference/architecture-and-internals.md)**, **[docs/ROADMAP.md](docs/ROADMAP.md)**, and **[docs/COMMAND_VERIFICATION.md](docs/COMMAND_VERIFICATION.md)**
