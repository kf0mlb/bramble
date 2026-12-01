<p align="center">
  <img src="docs/assets/mascot-default.png" alt="Otis Bramble, the Bramble mascot" width="180" /><br />
  <sub><em>Otis Bramble</em></sub>
</p>

# Bramble

**Bramble** is a vertically integrated routing and firewall OS built in Rust for reliable homelab edge hardware.

It pairs the **Linux kernel data plane** (`rtnetlink`, `nf_tables`, `NETLINK_XFRM`, WireGuard, `tc` CAKE/HTB, mainline NIC drivers) with a **single, cohesive userspace control plane** and a transactional CLI inspired by VyOS and JunOS.

## Design Goals

* **One unified system:** A single static Rust binary (`brambled`) owns the configuration store, kernel state reconciliation, SSH & REST/WebSocket management, and built-in network services (DHCPv4, DNS forwarder & blocklists, WireGuard, IPsec IKEv2, BGP/OSPF/RIP, VRRP, SNMPv2c/v3, Prometheus metrics, NetFlow/IPFIX, DDNS, Netwatch, mDNS/SSDP, and NTP).
* **Transactional CLI & 1:1 Web UI:** Candidate vs. running configuration (`set` / `delete` / `edit` / `compare` / `commit` / `commit-confirm` / `rollback`), tab-completion, operational `show` / `monitor` commands, and a self-contained WinBox-style Web UI with 1:1 form/modal parity and an interactive Firewall Zone Matrix.
* **Zone-based firewall & NAT:** Explicit zones (including a built-in `local` zone for router-self traffic) compiled directly to `nf_tables` verdict maps (`vmap`), with SNAT/DNAT/Hairpin NAT, flowtable offload, EDLs, and GeoIP/ASN sets.
* **SBC & appliance friendly:** Small memory footprint with A/B bootable disk images (`image/build_image.sh`), targeting x86_64 (ZimaBoard 1 232/832, Protectli) first and multi-NIC ARM64 routers next.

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

See the [CLI Wiki](docs/wiki/README.md) for feature guides, parameter references, examples, and sample full configurations, as well as [docs/ROADMAP.md](docs/ROADMAP.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
