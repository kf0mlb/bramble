# Bramble Architecture & Design Decisions

This document records Bramble's architectural boundaries, settled design decisions across the codebase, and the open questions remaining for Milestones 15–16. For operational internals (boot flow, `nf_tables` object layout, and commit pipeline walkthroughs), see [Architecture & Internals](wiki/07-architecture-and-internals.md) and [Security & Hardening](wiki/13-security-and-hardening.md).

---

## Core Philosophy

* **Data plane / control plane boundary:** The Linux kernel owns the **data plane** (NIC drivers, `rtnetlink` FIB & policy rules, `nf_tables`, `conntrack`/`ctnetlink`, WireGuard, `NETLINK_XFRM` IPsec, `tc` CAKE/HTB/FQ-CoDel, `8021q`/bonding/bridging, GRE/VTI/VXLAN, `MRT` multicast forwarding, `TCP_MD5SIG`/`TCP_AO`). A single static Rust binary (`brambled`) owns the entire **control plane**.
* **No daemon-wrapping sprawl:** Unlike VyOS, Bramble does not generate `/etc/*.conf` files or shell out to external user-space daemons (`frr`, `strongswan`, `kea`, `dnsmasq`, `radvd`, `avahi-daemon`, `snmpd`, `wg`, `nft`). Every protocol and kernel reconciler is implemented directly in pure Rust against kernel APIs (`rtnetlink`, `nftnl`/`libmnl`, `NETLINK_XFRM`, `wireguard-uapi`, raw sockets). *(Current exception: A/B upgrade ESP mounting invokes BusyBox `mount`/`umount`/`blkid`.)*
* **No custom kernel/DPDK:** On low-power x86_64 appliances and ARM64/RISC-V SBCs, mainline Linux driver coverage and kernel fast-paths (`nf_tables` flowtables) outperform polling-mode frameworks like DPDK/VPP in power, maintainability, and hardware reach.
* **Open IETF/ISO RFC standards only:** Routing and network protocols target published open RFCs for clean third-party interoperability (FRR, Bird, VyOS, MikroTik, Juniper, Cisco, standard OS clients). Vendor-origin / lock-in protocols (`EIGRP` RFC 7868, `HSRP` RFC 2281) and IoT/ad-hoc wireless mesh protocols (`RPL` RFC 6550, `OLSRv2` RFC 7181) are intentionally out of scope.
* **No silent dead config:** Every configuration schema leaf must have a runtime reader outside `bramble-config` (enforced in CI by `scripts/check_schema_readers.py`), and unimplemented legacy options (such as IKEv1 or MODP DH14) are refused at `commit`.

---

## Workspace & Module Structure

Dependencies flow strictly downward in one direction:

```text
brambled ──► bramble-cli ──► bramble-services ──► bramble-dataplane ──► bramble-config
```

| Crate | Role | Key Modules |
| :--- | :--- | :--- |
| **`bramble-config`** | Zero-workspace-dependency config engine (host-OS testable) | `schema.rs` (typed tree, validation, redaction), `path.rs` (`set`/`delete`/completion), `render.rs` (curly, `set`, JSON, diff), `store.rs` (candidate/running + 50-revision rollback) |
| **`bramble-dataplane`** | Platform-neutral plan compilation + `#[cfg(target_os = "linux")]` kernel reconcilers | `plan.rs`, `linux/firewall.rs` (`nftnl`), `linux/interfaces.rs` (`rtnetlink`, `RTA_VIA`, overlays), `pbr.rs` (dual-stack `ip -4/-6 rule`), `qos.rs`, `xfrm.rs`, `conntrack.rs`, `stats.rs` |
| **`bramble-services`** | Pure-Rust async protocol daemons supervised by `ServiceManager` | One file per protocol/service: `bgp.rs`, `bfd.rs`, `ospfv2.rs`, `ospfv3.rs`, `rip.rs`, `ripng.rs`, `babel.rs`, `isis.rs`, `rpki.rs`, `evpn.rs`, `nhrp.rs`, `mpls.rs`, `rsvp_te.rs`, `segment_routing.rs`, `ipv6_ra.rs`, `multicast.rs`, `routing_proto.rs` (shared status & helpers), `dhcp.rs`, `dhcp_client.rs`, `dns.rs`, `pppoe.rs`, `wireguard.rs`, `ipsec.rs`, `ipsec_crypto.rs`, `vrrp.rs`, `conntrack_sync.rs`, `acme.rs`, `ddns.rs`, `edl.rs`, `failover.rs`, `netflow.rs`, `netwatch.rs`, `ntp.rs`, `reflector.rs`, `snmp.rs`, `metrics.rs`, `syslog.rs`, `upgrade.rs` |
| **`bramble-cli`** | All operator surfaces with 1:1 config parity | `lib.rs` (REPL + `commit-confirm`), `highlight.rs` (RouterOS-style live syntax highlighting), `ssh.rs` (`russh`), `api.rs` (REST + WebSocket + `rustls` + A/B firmware upload/reboot), `webui.html` (self-contained WinBox-style UI with Bramble Orchid Light/Dark themes), `diag.rs`, `sysmon.rs`, `traffic.rs`, `speedtest.rs`, `backup.rs` |
| **`brambled`** | Single static binary entrypoint | `main.rs` (config load, NIC MAC pinning, initial reconcile, boot-OK watchdog, service/SSH/API spawn, console REPL) |

---

## Decided Architecture & Design Decisions

| Area | Decision | Rationale |
| :--- | :--- | :--- |
| **Language & Build** | **Rust (Edition 2024)**, static `musl` binaries | Low RAM footprint (~10–20 MB), memory safety, single portable static binary cross-compiled for `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl`. |
| **Initial Hardware** | **ZimaBoard 1 (232 & 832)** & x86_64 appliances | Standard UEFI x86_64 (Intel Celeron N3350/N3450, 2–8 GB RAM, dual RTL8111H) avoids early ARM64 bootloader/DTB friction while enforcing low-power discipline. |
| **Future Hardware (M16)** | **Multi-NIC ARM64 SBCs, then RISC-V** | Next target: ARM64 (`aarch64`, e.g., Banana Pi R3/R4) for gigabit+ routing. Experimental target: RISC-V (`riscv64gc`, e.g., Orange Pi R2S) once mainline kernel/crypto matures. |
| **OS Image & Storage** | **UEFI GPT + Immutable RAM Initramfs + A/B Slots** | `image/build_image.sh` builds a GPT disk with `BRAMBLE_EFI` (GRUB2 + Slot A / Slot B `vmlinuz` + `initramfs.cpio.gz`) and persistent ext4 `BRAMBLE_CFG` (`/config`). Runtime root is immutable tmpfs; `/init` supervises `brambled`, and `confirm_boot_ok` clears the upgrade rollback watchdog only after config load, dataplane reconcile, and service startup succeed. |
| **Firewall Model** | **Zone-based (`inet bramble`), atomic apply** | Built-in `local` zone for router-self traffic; compiles to a single dual-stack `inet` `nf_tables` transaction with `vmap` zone dispatch and fail-closed emergency deny-all fallback when two-transaction flowtable offload fails. Includes configurable SYN flood rate/burst/scope (`global` vs. `wan-only`), WAN bogon filtering, EDL/GeoIP/FQDN dual-stack sets, and time schedules. |
| **Stateful Defaults** | **Implicit `established,related` + `invalid` drop** | Eliminates per-policy boilerplate. Inter-zone and `* -> local` default to `drop`; `local -> *` defaults to `accept` (all overridable via `firewall policy`). |
| **Dynamic Routing** | **Pure-Rust native daemons, one file per protocol** | Implemented natively in `bramble-services` (`bgp.rs`, `ospfv2.rs`, `ospfv3.rs`, `rip.rs`, `ripng.rs`, `babel.rs`, `isis.rs`, `rpki.rs`, `evpn.rs`, `nhrp.rs`, `mpls.rs`, `rsvp_te.rs`, `segment_routing.rs`, `bfd.rs`, `ipv6_ra.rs`, `multicast.rs`) with kernel `rtnetlink` route/rule programming (including `RTA_VIA` for RFC 8950 IPv4-via-IPv6 and dual-stack IPv4/IPv6 PBR). |
| **WAN Access Clients** | **Native pure-Rust clients** | Built-in DHCPv4 client (`dhcp_client.rs`), PPPoE client (`pppoe.rs`, IPCP/IPv6CP), and DHCPv6-PD client (`ipv6_ra.rs`) keep WAN bring-up, lease renewals, and DNS/route updates inside one control plane. |
| **Remote Management** | **Embedded SSH (`russh`) + REST/WS API + Self-Contained Web UI** | Eliminates external `openssh`/`dropbear`/nginx dependencies. Console, SSH, and API share the same command/config engine, server-side RBAC (`admin` / `operator` / `read-only`), and structured `{ path: [...] }` mutations. `webui.html` is embedded directly in the binary with zero external CDNs. |
| **CLI & Transactional Config** | **VyOS-style hierarchy + Cisco pipe ergonomics** | `set` / `delete` / `edit` / `compare` / `commit` / `commit-confirm` / `rollback`, tab completion tested against `?` help, `do <op-cmd>`, and `| include` / `exclude` / `count`. `commit-confirm` timers run on `ServiceManager`'s Tokio runtime so rollbacks fire even if an SSH session drops, and `pending_confirm` state is shared across daemon sessions so an operator whose session resets during a network/protocol change can reconnect (SSH, console, or Web UI) and `confirm` before rollback. |
| **Milestone 14 Kernel Modules** | **Include MPLS / SRv6 modules in the default image** | Bundle `mpls_router`, `mpls_iptunnel`, `mpls_gso`, and `CONFIG_IPV6_SEG6_LWTUNNEL` in `image/build_image.sh` by default (no separate feature-gated build profile) so ISP/enterprise engineers replicating lab topologies get full MPLS/SRv6 out of the box without gatekeeping. |
| **Config Persistence & Secrets** | **Canonical JSON + Multi-View Render + Mandatory Redaction** | Stored atomically at `/config/running.json` with 50 rollback revisions. Rendered on demand as curly-brace, flat `set`, or JSON. Argon2id password hashing; credentials are redacted across REST API, `show configuration`, and `compare`. |
| **Interface Naming** | **Predictable `eth0`, `eth1`, … via permanent MAC (`hw-id`)** | Auto-pinned on first boot (ignoring virtual and zero-MAC links), with optional software `mac` spoofing on top. |
| **Verification & CI** | **Linux CI + `ip netns` + 22-lab VirtualBox RFC interop** | GitHub Actions runs workspace tests + `check_schema_readers.py`, isolated `ip netns` kernel dataplane tests, static `x86_64-unknown-linux-musl` builds, and `aarch64-unknown-linux-musl` cross-checks (all with 20-minute timeouts) on every push. `tests/vbox/test_suite.py` automates 22 interop labs against MikroTik RouterOS 7, FRR 10.3, and strongSwan, alongside 173/173 live command verification on ZimaBoard hardware. |

---

## Open Architectural Questions (Milestones 15–16)

1. **Milestone 15 (`1.0.0`) upgrade bundle signing:** Preferred signing primitive and key-management policy — e.g., Ed25519 via `ring` with a release public key embedded in `brambled` (plus an optional secondary key slot in `/config` or embedded rotation list for key rollover).
2. **Milestone 15 (`1.0.0`) default REST API TLS precedence:** Confirm exact fallback order between ACMEv2 (`RFC 8555`), user-configured static cert/key, and an auto-generated persistent self-signed ECDSA certificate under `/config/tls/`.
3. **Milestone 15 (`1.0.0`) first-boot credentials & audit log:**
   * Should forced first-login password rotation apply only to the seeded `admin` account (locking out API/SSH config writes until rotated), or should the image generator also support a randomized console-printed initial password?
   * Should the per-commit configuration audit log persist to an append-only rotated file under `/config/` (e.g., `/config/audit.jsonl`), emit structured RFC 5424 syslog records, or both?
4. **Conntrack-sync transport encryption:** Conntrack sync (`v2`) authenticates batches with HMAC-SHA256 + 30s replay window, but payloads remain unencrypted on the wire — should we add ChaCha20-Poly1305 encryption (`v3`, using the existing workspace `chacha20poly1305` crate) ahead of `1.0.0`?
5. **Milestone 16 (`1.1.0`) ARM64 & RISC-V boot/switch model:** Target EBBR (UEFI on U-Boot so GRUB2 + A/B EFI slots stay uniform across x86_64 and ARM64) vs. board-specific U-Boot `extlinux.conf`/FIT images, and how to model DSA switch ports (e.g., Banana Pi R3/R4 MT7531) cleanly in `interfaces ethernet` / `interfaces bridge`.
