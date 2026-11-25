# Bramble Architecture & Design Decisions

This document records the architectural decisions made so far and the open questions still to resolve.

---

## Core Philosophy

* **Boundary:** Linux kernel as the **data plane** (NIC drivers, `rtnetlink`, `nf_tables`, `conntrack`, WireGuard, `8021q`) + a **custom, vertically integrated Rust userspace control plane** (`brambled`).
* **No daemon-wrapping sprawl:** Unlike VyOS, Bramble does not generate `/etc/*.conf` files for external third-party daemons (`FRR`, `Kea`, `dnsmasq`, `nft` CLI). All core services and kernel programming live in one unified system.
* **No custom kernel/DPDK:** On low-power SBCs, Linux's driver support (RTL8111H, ARM SoCs, DSA switches) and kernel fast-path (`nf_tables` flowtables) are far better suited than polling-mode frameworks like DPDK/VPP.

---

## Decided

| Area | Decision | Rationale |
| :--- | :--- | :--- |
| **Language** | **Rust** (Edition 2024) | Small memory footprint (~10–20 MB), no GC, memory safety, clean static `musl` cross-compilation for both `x86_64` and future `aarch64` SBCs. |
| **Initial Hardware** | **ZimaBoard 1 (232 & 832)** | x86_64 Intel Celeron (N3350/N3450), 2–8 GB RAM, dual Realtek RTL8111H (`r8169`), standard UEFI. Avoids early ARM64 bootloader/Device Tree friction while keeping low-power discipline. |
| **Future Hardware** | **Multi-NIC ARM64 SBCs, then RISC-V** | Near-term SBC target: Banana Pi R3/R4 (ARM64) for gigabit+ routing. Far-future experimental/testing target: RISC-V (`riscv64`), e.g., Orange Pi R2S (SpacemiT K1, dual 2.5GbE RTL8125BG + dual 1GbE YT8531C-CA) once mainline kernel/crypto support matures. |
| **Storage Layout** | **Standard GPT (SATA/NVMe/eMMC)** | Primary development uses SATA SSD on ZimaBoard; GPT layout (EFI + Root A + Root B + `/config`) works identically across SATA, NVMe, and eMMC. |
| **Firewall Model** | **Zone-based (`inet bramble`)** | Cleaner to reason about and audit than raw chain-based rules. Includes a built-in `local` zone for traffic to/from the router itself. Compiles to a single dual-stack `inet` `nf_tables` table using verdict maps (`vmap`) for $O(1)$ zone lookup. |
| **Stateful Behavior** | **Implicit `established,related` + `invalid` drop** | Eliminates boilerplate state rules on every policy while keeping behavior explicit in documentation. Inter-zone default is `drop`; `* -> local` default is `drop`; `local -> *` (router-originated outbound) default is `accept`. |
| **CLI Ergonomics** | **VyOS-style + Cisco touches** | Hierarchical `set` / `delete` / `edit` / `compare` / `commit` / `commit-confirm` / `rollback`, tab-completion, `do <op-cmd>`, and `| include` / `| exclude` / `| count` pipe filters. |
| **Config Persistence** | **Canonical JSON + Multi-View Export** | Persisted on disk as deterministic pretty-printed JSON (`/config/running.json`) for 1:1 `serde` mapping, clean diffs, and APIs. Rendered on demand as VyOS curly-brace, flat `set` commands, or JSON. |
| **Interface Naming** | **Predictable (`eth0`, `eth1`, ...)** | Auto-pin physical NICs on first boot using their factory permanent MAC (`hw-id`), keeping configs portable while allowing optional `mac` spoofing on top. |

---

## Open Questions

### Answered Recently
* **Implicit firewall states vs. explicit rules:** Implicit `established,related` + `invalid` drop is accepted, provided it is clearly documented.
* **Raw Linux NIC names vs. predictable `ethX`:** Auto-pin factory permanent MAC (`hw-id`) to `eth0`/`eth1` at boot; support optional `mac` spoofing separately.
* **`local` zone defaults:** `local -> *` defaults to `accept`; `* -> local` defaults to `drop` (both can be overridden by explicit `firewall policy` rules).
* **`nf_tables` table & dual-stack:** Single `inet bramble` table for dual-stack IPv4 + IPv6 in Milestone 2.

### Unanswered / To Decide Later
1. **Dynamic routing (OSPF / BGP):** Build a minimal native implementation in Rust for homelab/SMB edge use cases, or integrate an external engine behind a strict internal adapter if full RFC/EVPN coverage is ever needed?
2. **Remote CLI transport:** Embed an SSH server directly inside `brambled` (e.g., `russh`) or rely on a minimal `dropbear`/`openssh` invoking `bramble-cli` over a local Unix socket?
3. **Commit-confirm daemonization:** When `brambled` runs as a background daemon with multiple CLI sessions, `commit-confirm` timers should live in the daemon's async runtime rather than a single REPL session.
4. **WAN DHCPv4 client:** Write a lean native DHCPv4 client in `bramble-services` (preferred for 1-system control) vs. minimal external hook.
5. **OS image builder:** Buildroot vs. Alpine-based initramfs/SquashFS vs. custom minimal Debian image for the ZimaBoard A/B rootfs.
