<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Architecture & Internals

This reference documents how Bramble works under the hood: workspace crate layout, boot sequence, configuration commit pipeline, `nf_tables` object model, async service lifecycle, A/B slot mechanics, persistent state, and open Milestone 16 architectural questions.

For the high-level project introduction and design philosophy, see [Overview & Design Philosophy](../01-getting-started/overview-and-philosophy.md).

---

## Workspace & Crate Layout

```text
bramble/
├── crates/
│   ├── bramble-config/      # Schema, path engine, renderers, transactional store
│   ├── bramble-dataplane/   # Kernel programming: netlink, nftables, tc, XFRM
│   ├── bramble-services/    # Async userspace daemons + ServiceManager
│   ├── bramble-cli/         # REPL, SSH server, REST/WS API, Web UI, diagnostics
│   └── brambled/            # Single static binary entrypoint
├── image/                   # UEFI A/B image builder, initramfs /init, QEMU harness
├── tests/
│   ├── netns/               # Network-namespace integration smoke test
│   └── vbox/                # Automated VirtualBox third-party RFC interop suite (Labs 1–22)
└── docs/                    # Wiki, roadmap, command verification, 22 lab walkthroughs
```

Dependencies flow strictly downward in one direction:

```text
brambled ──► bramble-cli ──► bramble-services ──► bramble-dataplane ──► bramble-config
```

| Crate | Key Modules | Responsibility |
| :--- | :--- | :--- |
| **`bramble-config`** | `schema.rs`, `path.rs`, `render.rs`, `store.rs` | Zero-workspace-dependency config engine (host-OS testable): typed `Config` tree, validation, redaction, `set`/`delete`/completion path engine, multi-format renderers, candidate/running store + 50-revision rollback |
| **`bramble-dataplane`** | `plan.rs`, `linux/interfaces.rs`, `linux/firewall.rs`, `pbr.rs`, `qos.rs`, `xfrm.rs`, `conntrack.rs`, `stats.rs` | Platform-neutral `FirewallPlan` compilation + `#[cfg(target_os = "linux")]` kernel reconcilers (`rtnetlink`, `nftnl`, `tc`, `NETLINK_XFRM`) |
| **`bramble-services`** | `manager.rs` + one file per daemon (`bgp.rs`, `ospfv2.rs`, `ospfv3.rs`, `rip.rs`, `ripng.rs`, `babel.rs`, `isis.rs`, `rpki.rs`, `evpn.rs`, `nhrp.rs`, `mpls.rs`, `rsvp_te.rs`, `segment_routing.rs`, `bfd.rs`, `ipv6_ra.rs`, `multicast.rs`, `dhcp.rs`, `dhcp_client.rs`, `dns.rs`, `pppoe.rs`, `wireguard.rs`, `ipsec.rs`, `vrrp.rs`, `conntrack_sync.rs`, `port_knock.rs`, `acme.rs`, `ddns.rs`, `edl.rs`, `failover.rs`, `netflow.rs`, `netwatch.rs`, `ntp.rs`, `reflector.rs`, `snmp.rs`, `metrics.rs`, `syslog.rs`, `audit.rs`, `auth_limit.rs`, `upgrade.rs`) | Long-lived async protocol/service tasks supervised by `ServiceManager` and their live status snapshots |
| **`bramble-cli`** | `lib.rs`, `highlight.rs`, `ssh.rs`, `api.rs`, `webui.html`, `diag.rs`, `sysmon.rs`, `traffic.rs`, `speedtest.rs`, `backup.rs` | All operator surfaces with 1:1 parity: console REPL with live syntax highlighting, embedded SSH (`russh`), HTTPS REST/WebSocket API (`rustls`), embedded WinBox-style Web UI |
| **`brambled`** | `main.rs` | CLI arg parsing (`--config`, `--hash-password`), NIC MAC pinning, initial reconcile, boot-OK watchdog, service/SSH/API spawn, console REPL |

### Cross-Platform Gating

Every kernel-facing module is gated with `#[cfg(target_os = "linux")]`, while public APIs keep stable signatures on Windows/macOS (returning `DataplaneError::UnsupportedPlatform`). Because `cargo test --workspace` off Linux skips Linux-gated modules, always verify kernel changes on Linux or CI. See [Development & Testing](development-and-testing.md).

---

## Boot Sequence

```text
UEFI firmware
   └─► GRUB2 (EFI System Partition, BRAMBLE_EFI)
         └─► vmlinuz + initramfs.cpio.gz  (slot A or slot B, via `bramble_slot=` cmdline)
               └─► /init  (BusyBox sh, PID 1)
                     ├─ mount /proc /sys /dev /dev/pts /run /tmp
                     ├─ modprobe storage, filesystem, NIC, netfilter, qdisc, PPP, WireGuard, overlay, MPLS modules
                     ├─ blkid -L BRAMBLE_CFG → mount ext4 on /config   (up to 5s retry)
                     ├─ A/B rollback watchdog check
                     └─ while true; do /usr/bin/brambled --config /config/running.json; sleep 2; done
```

- **Immutable runtime root:** The rootfs is unpacked into RAM (`tmpfs`) on every boot; nothing written outside `/config` persists across reboots.
- **Supervised daemon:** `brambled` is not PID 1 — if it exits or panics, `/init` restarts it after 2 seconds.

### `brambled` Startup Order (`crates/brambled/src/main.rs`)

1. Handle `--hash-password <pw>` utility mode and exit if passed.
2. Quiet kernel console logging (`/proc/sys/kernel/printk`).
3. Load `/config/running.json` into `ConfigStore` *(on load/validation error, warns and falls back to `ConfigStore::default()`)*.
4. Pin permanent NIC MACs to `eth0`, `eth1`, … (`hw-id`).
5. Run `bramble_dataplane::reconcile_all(running)` (interfaces/routes → PBR → firewall/NAT → QoS).
6. Start `ServiceManager` (multi-threaded Tokio runtime) and reconcile all services.
7. Call `confirm_boot_ok` to clear the A/B upgrade watchdog markers.
8. Spawn the embedded SSH server and HTTPS REST/WebSocket API.
9. Enter the console REPL loop.

> [!WARNING]
> If `/config/running.json` is corrupt or fails validation after an upgrade, `brambled` boots with `Config::default()` (no zones → `input`/`forward` default `drop`), which fails safe for traffic but makes SSH/Web UI unreachable — recovery is via local console. Always validate configs against release notes before upgrading.

---

## Configuration Pipeline

```text
  set / delete / load          commit
        │                        │
        ▼                        ▼
   ┌──────────┐  validate   ┌──────────┐   reconcile   ┌────────────┐
   │ candidate│ ──────────► │ running  │ ────────────► │  kernel +  │
   │  Config  │             │  Config  │               │  services  │
   └──────────┘             └──────────┘               └────────────┘
        │                        │
     compare                   save
        │                        ▼
        ▼                 /config/running.json
   unified diff
```

- **Validation runs at `commit`**, not at `set`, so interdependent edits can be staged in any order and reviewed via `compare` before applying.
- **`commit-confirm`** timers and `pending_confirm` state live on `ServiceManager`'s Tokio runtime, so rollbacks still fire if an SSH session drops, and operators can reconnect over SSH, console, or Web UI to run `confirm`.

---

## Dataplane Reconciliation & `inet bramble`

`reconcile_all` runs four declarative phases in fixed order:

| # | Phase | Function | Programs |
| :--- | :--- | :--- | :--- |
| 1 | Interfaces & routes | `reconcile_interfaces_and_routes` | `ip_forward` sysctls, link naming/MTU/state, addresses, VLAN `vif`, bonding, bridging, WireGuard, GRE/VTI/VXLAN, static routes, ECMP |
| 2 | Policy routing | `pbr::reconcile_pbr_rules` | Dual-stack `ip -4/-6 rule` (priority band `1000–32000`) and custom routing tables |
| 3 | Firewall & NAT | `reconcile_firewall` | The complete `inet bramble` `nf_tables` table |
| 4 | QoS | `qos::reconcile_qos` | Linux `tc` qdiscs — SQM/CAKE, HTB, FQ-CoDel, `ifb` ingress shaping |

### The `inet bramble` Table

```text
table inet bramble {
    flowtable ft_fastpath { ... }              # optional hardware/software fastpath

    chain input      { type filter hook input      priority 0; policy drop;   }
    chain forward    { type filter hook forward    priority 0; policy drop;   }
    chain output     { type filter hook output     priority 0; policy accept; }
    chain prerouting { type nat    hook prerouting priority -100;             }  # DNAT
    chain postrouting{ type nat    hook postrouting priority 100;             }  # SNAT/masquerade & Hairpin

    chain zone_<from>_to_<to>   { ... }        # one per configured zone pair
    chain zone_<zone>_to_local  { ... }        # traffic to the router itself
    chain zone_local_to_<zone>  { ... }        # router-originated traffic

    set obj_edl_<name>_s / _d   { ... }        # External Dynamic List dual-stack sets
    set obj_geo_<name>_s / _d   { ... }        # GeoIP/ASN prefix sets
    set obj_fqdn_<name>_s / _d  { ... }        # Dynamically resolved FQDN sets
    set obj_pk_<name>_s         { ... }        # Staged port-knocking dynamic allowlists
}
```

### Atomic Transaction Behavior

`apply_firewall_plan` builds the entire ruleset into a **single** `nf_tables` netlink batch (`add table`, `delete table`, `add table`, all chains, sets, and rules), so the kernel applies or rejects it wholesale with no unfiltered gap. The sole exception is `flowtable-offload`, which requires a second transaction; if that second transaction fails, `install_emergency_deny_all` installs a fail-closed fallback (loopback + `established,related` on `input`, all `forward` dropped).

---

## Service Lifecycle & Concurrency Rules

`ServiceManager` owns one multi-threaded Tokio runtime and starts/aborts `JoinHandle`s on `reconcile()` to match the running config. Each service writes live telemetry into a shared `Arc<RwLock<…>>` status snapshot read by `show` commands and logs to the shared RFC 5424 `LogRingBuffer`.

Two strict concurrency rules apply across `bramble-services`:
1. **Always call `*_async` dataplane functions** from service tasks (calling blocking wrappers that create a nested runtime panics).
2. **Never hold a `std::sync::MutexGuard` across `.await`** — scope lock guards inside blocks that drop before any `.await`.

---

## A/B Slots & Where State Lives

See [Upgrades & Recovery](../01-getting-started/upgrades-and-recovery.md) for the full A/B slot layout, Ed25519 `manifest.sig` verification, and `/init` rollback watchdog flow. *(The A/B upgrade path is the one place Bramble shells out to BusyBox `mount`/`umount`/`blkid` to access the EFI System Partition.)*

| State | Location | Survives Reboot? |
| :--- | :--- | :--- |
| Running & saved configuration | `/config/running.json` (`BRAMBLE_CFG` ext4) | Yes |
| Rollback revisions (50) | `/config/` | Yes |
| Configuration audit log | `/config/audit.jsonl` | Yes |
| API TLS & ACME state | `/config/tls/`, `/config/acme/` | Yes |
| SSH host keys | `/config/` | Yes |
| Pending-upgrade watchdog markers | `/config/upgrade_pending.json`, `/config/.upgrade_boot_tried` | Yes |
| Kernel + initramfs (Slots A & B) | `BRAMBLE_EFI` (FAT32 ESP) | Yes |
| DHCP leases, syslog ring buffer, `nf_tables` counters | In memory / kernel | **No** |
| Everything else in `/` | tmpfs from initramfs | **No** |

---

## Open Architectural Questions (Milestone 16 / `v1.1.0`)

- **ARM64 & RISC-V boot/switch model:** Target EBBR (UEFI on U-Boot so GRUB2 + A/B EFI slots stay uniform across x86_64 and ARM64) vs. board-specific U-Boot `extlinux.conf`/FIT images, and how to model DSA switch ports (e.g., Banana Pi R3/R4 MT7531) cleanly in `interfaces ethernet` / `interfaces bridge`.

---

## Further Reading

- [Overview & Design Philosophy](../01-getting-started/overview-and-philosophy.md) — high-level project introduction and design choices
- [Installation & Hardware Requirements](../01-getting-started/installation-and-hardware.md)
- [Upgrades & Recovery](../01-getting-started/upgrades-and-recovery.md)
- [Security & Hardening](security-and-hardening.md)
- [Feature Status & Known Limitations](feature-status-and-limitations.md)
- [Development & Testing](development-and-testing.md)
- [`docs/ROADMAP.md`](../../ROADMAP.md)
