<p align="center">
  <img src="../../assets/mascot-default.png" alt="Otis Bramble" width="140" />
</p>

# Overview & Design Philosophy

**Bramble** is a vertically integrated routing and firewall OS written in Rust for reliable homelab, SMB, and edge hardware. It pairs the **Linux kernel data plane** with a **single, unified userspace control plane (`brambled`)**, a transactional CLI inspired by VyOS and JunOS, and a self-contained HTTPS Web UI.

---

## Core Design Boundary

Bramble splits responsibilities cleanly along one line:

| Layer | Owner | Responsibilities |
| :--- | :--- | :--- |
| **Data plane** | Linux kernel | NIC drivers, `rtnetlink` FIB & policy rules, `nf_tables`, `conntrack`/`ctnetlink`, WireGuard, `NETLINK_XFRM` IPsec, `tc` CAKE/HTB/FQ-CoDel, 802.1Q VLANs, LACP bonding, bridging, GRE/VTI/VXLAN, multicast forwarding (`MRT`), MPLS/SRv6, `TCP_MD5SIG`/`TCP_AO` |
| **Control plane** | `brambled` (single static Rust binary) | Config store & validation, CLI/SSH/REST API/Web UI, firewall compiler, DHCP/DNS/NTP/routing/VPN/HA/telemetry daemons |

---

## Guiding Principles

### 1. One Unified Binary — No Daemon-Wrapping Sprawl
Traditional Linux router distributions glue together a dozen independent daemons (`frr`, `strongswan`, `kea`, `dnsmasq`, `radvd`, `avahi-daemon`, `snmpd`, `openssh`, `nginx`) with generated `/etc/*.conf` files and shell wrappers. Bramble replaces that stack with a **single static Rust binary (`brambled`)** that talks directly to Linux kernel APIs (`rtnetlink`, `nftnl`/`libmnl`, `NETLINK_XFRM`, `wireguard-uapi`, raw sockets). Every feature shares one configuration store, one validation pass, one RBAC model, and one logging/audit pipeline.

### 2. Mainline Linux Kernel — No DPDK or Custom Kernel Forks
On low-power x86_64 appliances (ZimaBoard, Protectli) and ARM64/RISC-V SBCs, mainline Linux NIC driver coverage and kernel fast-paths (`nf_tables` flowtables) outperform polling-mode frameworks like DPDK/VPP in power draw, hardware compatibility, and long-term maintainability.

### 3. Open IETF & ISO RFC Standards Only
Dynamic routing, VPN, and network protocols target published open standards so Bramble interoperates cleanly with FRR, BIRD, VyOS, MikroTik RouterOS, Juniper, Cisco, strongSwan, and standard OS clients. Vendor lock-in protocols (`EIGRP`, `HSRP`) and ad-hoc IoT mesh protocols (`RPL`, `OLSRv2`) are intentionally out of scope.

### 4. Immutable OS + Atomic Transactions
- **Immutable runtime root:** Bramble boots an initramfs unpacked into RAM (`tmpfs`). Only the dedicated `/config` partition (`BRAMBLE_CFG`) persists across reboots, keeping the OS clean and making A/B firmware rollbacks trivial.
- **Transactional configuration:** Edits stage in a candidate config, validate atomically at `commit`, support cross-session `commit-confirm` auto-rollback, and retain 50 rollback revisions.
- **No silent dead config:** Every configuration schema leaf must have a runtime reader outside `bramble-config` (enforced in CI), and intentionally omitted legacy options (such as IKEv1 or MODP DH14) are rejected explicitly at `commit`.

### 5. Secure by Default
- **Zone-based firewall (`inet bramble`):** Implicit `established,related` allow + `invalid` drop; `* → local` and inter-zone traffic default to `drop`.
- **Hardened management plane:** HTTPS by default on the REST API & Web UI, Ed25519-signed A/B firmware bundles, forced first-login password rotation on seeded images, SSH/API IP lockouts, persistent audit logging (`/config/audit.jsonl`), ChaCha20-Poly1305 encrypted Conntrack Sync, and mandatory secret redaction on all read paths.

---

## Key Architectural Choices at a Glance

| Area | Choice | Why |
| :--- | :--- | :--- |
| **Language & Packaging** | Rust (Edition 2024), static `musl` binary (~10–20 MB RAM) | Memory safety, tiny footprint, portable across host kernels |
| **Hardware Targets** | UEFI `x86_64` (ZimaBoard 1, Protectli, VMs); ARM64 & RISC-V next | Fast bring-up on standard UEFI hardware while enforcing low-power discipline |
| **Image & Upgrades** | UEFI GPT + A/B slots (`BRAMBLE_EFI`) + separate `/config` (`BRAMBLE_CFG`) | Upgrades write to the inactive slot; `/init` watchdog auto-reverts failed boots |
| **CLI & Web UI** | VyOS/JunOS-style CLI + Cisco pipe filters + embedded WinBox-style Web UI | 1:1 parity across console, SSH, and browser with zero external CDNs |
| **MPLS & SRv6** | Kernel modules bundled in the default image | Enterprise/ISP topologies work out of the box without custom builds |

---

## Where to Go Next

- **Ready to deploy?** Continue to [Installation & Hardware Requirements](installation-and-hardware.md).
- **Want to learn the CLI & Web UI?** Read [CLI & Web UI Basics](cli-and-webui-basics.md).
- **Looking for a starter config?** Try the [Simple Home / Homelab Router](../08-sample-configurations/home-homelab-router.md) recipe.
- **Want the deep technical internals?** See [Architecture & Internals](../09-reference/architecture-and-internals.md) for the crate layout, boot sequence, commit pipeline, `nf_tables` table structure, and Tokio concurrency rules.
