<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 7. Architecture & Internals

This page documents how Bramble is built internally: the crate layout, the boot sequence, the configuration commit pipeline, the `nf_tables` object model that the firewall compiler emits, and the async service lifecycle.

It is aimed at contributors and at operators who want to reason about failure modes rather than just drive the CLI. For day-to-day operation start with [CLI Basics & Operations](01-cli-basics-and-operations.md).

---

## 7.1 Design Boundary

Bramble splits cleanly along one line:

| Layer | Owner | Examples |
| :--- | :--- | :--- |
| **Data plane** | Linux kernel | NIC drivers, `nf_tables`, `conntrack`, `rtnetlink` FIB, WireGuard, XFRM, `tc` qdiscs, 802.1Q, bonding, bridging |
| **Control plane** | `brambled` (Rust) | Config store, validation, CLI/SSH/API, firewall compiler, DHCP/DNS/NTP/routing protocol daemons, telemetry |

The deliberate consequence is that Bramble **does not wrap third-party daemons**. There is no `frr`, `strongswan`, `dnsmasq`, `kea`, `radvd`, `avahi-daemon`, `snmpd`, or `nft` binary on the image, and no generated `/etc/*.conf` files. Every protocol is implemented in Rust against kernel interfaces directly (`rtnetlink`, `NETLINK_XFRM`, `nftnl`/`libmnl`, `wireguard-uapi`, raw sockets).

> [!NOTE]
> The one current exception is the A/B upgrade path, which shells out to `mount`, `umount`, and `blkid` from BusyBox/util-linux to manipulate the EFI System Partition. See [Upgrades & Recovery](09-upgrades-and-recovery.md).

---

## 7.2 Crate Layout

```
bramble/
├── crates/
│   ├── bramble-config/      # Schema, path engine, renderers, transactional store
│   ├── bramble-dataplane/   # Kernel programming: netlink, nftables, tc, XFRM
│   ├── bramble-services/    # Async userspace daemons + ServiceManager
│   ├── bramble-cli/         # REPL, SSH server, REST/WS API, Web UI, diagnostics
│   └── brambled/            # Binary entrypoint that wires it all together
├── image/                   # UEFI A/B image builder, initramfs init, QEMU harness
├── tests/
│   ├── netns/               # Network-namespace integration smoke test
│   └── vbox/                # Automated VirtualBox third-party RFC interop suite (Labs 1–22)
└── docs/                    # Architecture, roadmap, ACME guide, command verification, wiki, labs
```

Dependencies flow in one direction only:

```
brambled ──► bramble-cli ──► bramble-services ──► bramble-dataplane ──► bramble-config
     └──────────────┴──────────────────┴──────────────────┘
```

`bramble-config` depends on nothing in the workspace, which keeps the schema and validation logic unit-testable on any host OS.

### Per-crate responsibilities

| Crate | Key modules | Responsibility |
| :--- | :--- | :--- |
| **bramble-config** | `schema.rs`, `path.rs`, `render.rs`, `store.rs` | Typed `Config` struct tree, `set`/`delete` path engine with tab completion, multi-format renderers, candidate/running store with rollback history |
| **bramble-dataplane** | `linux/interfaces.rs`, `linux/firewall.rs`, `plan.rs`, `pbr.rs`, `qos.rs`, `xfrm.rs`, `stats.rs` | All kernel mutation. `plan.rs` compiles config into a platform-neutral `FirewallPlan`; `linux/firewall.rs` emits `nftnl` batches |
| **bramble-services** | `manager.rs` + one module per service | Long-lived async tasks (DHCP, DNS, routing protocols, VRRP, IPsec IKE, telemetry) and their live status snapshots |
| **bramble-cli** | `lib.rs` (REPL), `highlight.rs`, `ssh.rs`, `api.rs`, `webui.html`, `diag.rs`, `sysmon.rs` | Operator surfaces: console REPL with live syntax highlighting, embedded SSH, REST/WebSocket API, self-contained Web UI |
| **brambled** | `main.rs` | Argument parsing, config load, initial reconcile, task spawning, REPL supervision |

### Cross-platform gating

Bramble is developed on Windows and macOS but only *runs* on Linux. Every kernel-facing module is gated:

```rust
#[cfg(target_os = "linux")]
pub mod linux;
```

Public functions keep a stable signature on all platforms and return `DataplaneError::UnsupportedPlatform` off Linux, so `cargo test --workspace` compiles and passes on a developer laptop while skipping kernel code paths.

> [!WARNING]
> Because `cargo test --workspace` on Windows/macOS silently skips every `#[cfg(target_os = "linux")]` module, a green local test run proves nothing about kernel code. Linux-gated changes must be verified in CI or on a Linux host. See [Development & Testing](11-development-and-testing.md).

---

## 7.3 Boot Sequence

Bramble boots from a UEFI GPT image whose root filesystem is an initramfs held entirely in RAM.

```
UEFI firmware
   └─► GRUB2 (EFI System Partition, BRAMBLE_EFI)
         └─► vmlinuz + initramfs.cpio.gz  (slot A or slot B, per `bramble_slot=` on the kernel cmdline)
               └─► /init  (BusyBox sh, PID 1)
                     ├─ mount /proc /sys /dev /dev/pts /run /tmp
                     ├─ modprobe storage, filesystem, NIC, netfilter, qdisc, PPP, WireGuard modules
                     ├─ blkid -L BRAMBLE_CFG → mount ext4 on /config   (up to 5s retry)
                     ├─ A/B rollback watchdog (see §7.7)
                     └─ while true; do /usr/bin/brambled --config /config/running.json; sleep 2; done
```

Two properties follow from this design:

- **The OS is immutable at runtime.** The rootfs is a tmpfs unpacked from the initramfs on every boot. Nothing written outside `/config` survives a reboot, which bounds the blast radius of a runtime compromise and makes rollback trivial.
- **`brambled` is supervised, not PID 1.** If it exits for any reason, `/init` restarts it after two seconds. A fatal REPL error or a panic is therefore self-healing rather than a kernel panic.

### `brambled` startup

`crates/brambled/src/main.rs`:

1. Handle the `--hash-password <pw>` utility mode and exit.
2. Quiet the kernel console (`/proc/sys/kernel/printk`) so driver messages don't overwrite the login prompt.
3. Load `/config/running.json` into a `ConfigStore`. **On any load failure the daemon logs a warning and continues with `ConfigStore::default()`.**
4. If running on Linux, auto-discover permanent NIC MACs and pin them to `eth0`, `eth1`, … (`hw-id`).
5. `bramble_dataplane::reconcile_all(running)` — interfaces and routes, then PBR, then firewall, then QoS.
6. Start the `ServiceManager` (its own multi-threaded Tokio runtime) and reconcile services against config.
7. Confirm the A/B boot watchdog (`confirm_boot_ok`), clearing the pending-upgrade marker.
8. Spawn the SSH server and the REST/WebSocket API onto the service runtime.
9. Enter the console REPL loop.

> [!WARNING]
> **Step 3 fails safe for traffic but bricks management access.** A corrupt or truncated `/config/running.json` boots the router with `Config::default()`, which has no zones. That compiles to `input` and `forward` base chains with policy `drop`, so the box does not forward or accept anything — but no zone grants `→ local` either, so SSH and the Web UI are unreachable and only the physical console can recover it. The daemon keeps running, so a later `save` will overwrite the still-recoverable original file with defaults.
>
> **Step 5 fails open.** A failed dataplane reconcile logs `warning:` and proceeds to start services anyway. `reconcile_all` enables `net.ipv4.ip_forward` and `net.ipv6.conf.all.forwarding` in phase 1, *before* the firewall is programmed in phase 3, so a firewall apply failure leaves a forwarding router with no filtering at all until the next successful `commit`.

---

## 7.4 Configuration Pipeline

Bramble is transactional. Every change passes through the same path:

```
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

| Stage | Module | Notes |
| :--- | :--- | :--- |
| **Path mutation** | `path.rs` → `apply_set` / `apply_delete` | Converts `set firewall policy from lan to wan rule 10 action accept` into typed struct mutation. Also drives tab completion via `complete_path_options`. |
| **Validation** | `schema.rs` → `Config::validate` | Semantic checks: no `local` zone redefinition, an interface in at most one zone, policy zones must exist, IP/CIDR well-formedness. Runs at `commit`, not at `set`. |
| **Rendering** | `render.rs` | `render_curly` (VyOS-style, **with secret redaction**), `render_commands` (flat `set` lines), pretty JSON, and `compare` diffs. |
| **Persistence** | `store.rs` | Candidate vs. running separation, atomic JSON write, 50-revision rollback history. |
| **Kernel apply** | `bramble-dataplane` | `reconcile_all` — see §7.5. |
| **Service apply** | `bramble-services::ServiceManager::reconcile` | Starts, stops, and restarts async tasks to match config. |

`commit-confirm` arms a timer that rolls back to the previous revision unless `confirm` is issued, which protects against locking yourself out over SSH.

> [!IMPORTANT]
> Validation runs at `commit`, so an invalid `set` is accepted into the candidate and only rejected later. Use `compare` before `commit` to review staged changes.

---

## 7.5 Dataplane Reconciliation

`reconcile_all` runs four phases in a fixed order:

| # | Phase | Function | What it programs |
| :--- | :--- | :--- | :--- |
| 1 | Interfaces & routes | `reconcile_interfaces_and_routes` | `ip_forward` sysctls, link naming/MTU/up-down, addresses, VLAN `vif`, bonding, bridging, WireGuard links, static routes, ECMP multipath |
| 2 | Policy routing | `pbr::reconcile_pbr_rules` | `ip rule` entries and custom table IDs |
| 3 | Firewall & NAT | `reconcile_firewall` | The whole `inet bramble` `nf_tables` table |
| 4 | QoS | `qos::reconcile_qos` | `tc` qdiscs — CAKE/SQM, HTB, FQ-CoDel, `ifb` ingress shaping |

Reconciliation is declarative across managed object classes: VLANs, WireGuard links, interface addresses, static routes, custom-table routes, and the ECMP default route are diffed against desired state so deleted entries are withdrawn from the kernel on `commit`.

### The `inet bramble` table

The firewall compiler emits a single dual-stack table. Zone lookup is done with verdict maps so cost is O(1) in the number of zones.

```
table inet bramble {
    flowtable ft_fastpath { ... }              # optional hardware/software fastpath

    chain input      { type filter hook input      priority 0; policy drop;   }
    chain forward    { type filter hook forward    priority 0; policy drop;   }
    chain output     { type filter hook output     priority 0; policy accept; }
    chain prerouting { type nat    hook prerouting priority -100;             }  # DNAT
    chain postrouting{ type nat    hook postrouting priority 100;             }  # SNAT/masquerade

    chain zone_<from>_to_<to>   { ... }        # one per configured zone pair
    chain zone_<zone>_to_local  { ... }        # traffic to the router itself
    chain zone_local_to_<zone>  { ... }        # router-originated traffic

    chain obj_edl_<name>_s / _d { ... }        # External Dynamic List prefix sets
    chain obj_geo_<name>_s / _d { ... }        # GeoIP/ASN prefix sets
}
```

Every zone chain begins with the implicit stateful preamble — `ct state established,related accept` and `ct state invalid drop` — so individual policies never need to restate it. Defaults are: inter-zone `drop`, `* → local` `drop`, `local → *` `accept`.

### Transaction behaviour

`apply_firewall_plan` builds the whole ruleset — `add table`, `delete table`, `add table`, every chain and every rule — into a **single** `nf_tables` transaction. The kernel applies it wholesale or rejects it wholesale, so a bad plan leaves the previous ruleset in place and there is no window in which the box is unfiltered. Because the batch is assembled in userspace first, a malformed CIDR or port fails before the kernel is touched at all.

> [!WARNING]
> Flowtable offload is the exception. `create_flowtable` sends its own netlink message, and a `delete table` in a later batch would destroy the flowtable it just created, so that path still tears the table down, creates the flowtable, and sends the rules in a second transaction. Two things limit the exposure: the batch is built (and the plan fully validated) **before** anything is torn down, and if the second transaction is rejected, `install_emergency_deny_all` replaces the empty table with a deny-all ruleset — loopback and `established,related` accepted on `input` so an in-flight session survives, `forward` dropped outright. The commit then reports the failure and that the fallback was installed. Enable flowtable offload only on a box you can reach from the console.

---

## 7.6 Service Lifecycle

`ServiceManager` owns one multi-threaded Tokio runtime for the life of the daemon. `reconcile()` compares desired config against running tasks and starts or aborts `JoinHandle`s accordingly.

Each service follows the same shape:

```rust
pub async fn run_<service>(config: Config, status: <Service>Status, logger: LogRingBuffer) { … }
```

- **`status`** is an `Arc<RwLock<…>>` or `Arc<Mutex<…>>` snapshot that operational `show` commands read. A service that never writes its status produces a permanently empty `show`.
- **`logger`** is the in-memory RFC 5424 ring buffer behind `show log`, also forwarded to a remote syslog collector when configured.

Services spawned by `manager.rs` include: DHCPv4 server and client, DNS forwarder (+ blocklist refresher), NTP, WireGuard reconciliation, IPsec IKEv2, dynamic routing daemons (BGP/EVPN, OSPFv2/v3, RIPv2/RIPng, Babel, IS-IS, RPKI/RTR, NHRP, MPLS/LDP, RSVP-TE, SR-MPLS/SRv6, BFD, IGMP/MLDv2 proxy & PIM-SM BSR), IPv6 RA & DHCPv6-PD, VRRP, conntrack sync, ACMEv2, PPPoE, WAN failover, Netwatch, NetFlow/IPFIX, SNMP, Prometheus metrics, DDNS, EDL/GeoIP refresh, mDNS/SSDP reflector, and syslog forwarding.

Two services deliberately live outside the manager: **QoS**, applied synchronously by the dataplane at commit time, and the **REST/WebSocket API**, spawned directly by `brambled` because it needs the `ConfigStore` handle.

### Concurrency rules

The dataplane exposes both `*_async` functions and blocking wrappers that build their own current-thread runtime. **Service code must always call the `_async` variants** — invoking a blocking wrapper from inside the service runtime panics with "cannot start a runtime from within a runtime".

Service code must also never hold a `std::sync::MutexGuard` across an `.await`, because `tokio::spawn` requires `Send` futures. The established pattern is to scope every lock acquisition in a block that ends before any await point.

---

## 7.7 A/B Slots & the Boot Watchdog

The EFI System Partition holds two complete `vmlinuz` + `initramfs.cpio.gz` pairs (slot A and slot B) plus `grub.cfg`. `/config` is a separate ext4 partition that upgrades never touch.

An upgrade writes the new kernel and initramfs into the **inactive** slot, points GRUB's `default` at it, and records `upgrade_pending.json` in `/config`. On the next boot:

1. `/init` sees `upgrade_pending.json` with no `.upgrade_boot_tried` marker, creates the marker, and continues booting the new slot.
2. If `brambled` starts successfully, `confirm_boot_ok` deletes both files — the upgrade is committed.
3. If the box fails to reach that point and reboots, `/init` now finds *both* files, rewrites `grub.cfg` back to the previous slot, removes the markers, and reboots into the known-good image.

This gives automatic rollback from a kernel or initramfs that boots but hangs, and from one that panics early.

> [!CAUTION]
> Update bundles are **not signed**. A bundle must now carry `manifest.json` with both `vmlinuz_sha256` and `initramfs_sha256`, and a missing manifest or a missing digest is rejected rather than flashed — but the manifest travels inside the tarball it attests to, so this proves internal consistency, not authenticity. An attacker who substitutes the bundle substitutes the manifest with it.
>
> The one check that does detect substitution is an out-of-band digest you pin yourself: `update system image <url> sha256 <digest>`, using the digest the build publishes alongside the bundle (`bramble-update-x86_64.tar.gz.sha256`). Plaintext `http://` sources are refused unless you add `allow-insecure-transport`. Treat the upgrade channel as trusted-network-only until image signing lands — see [Security & Hardening](13-security-and-hardening.md).

---

## 7.8 Where State Lives

| State | Location | Survives reboot? |
| :--- | :--- | :--- |
| Running & saved configuration | `/config/running.json` (ext4, `BRAMBLE_CFG`) | Yes |
| Rollback revisions (50) | `/config` | Yes |
| SSH host keys | `/config` (alongside the config file) | Yes |
| Pending-upgrade markers | `/config/upgrade_pending.json`, `/config/.upgrade_boot_tried` | Yes |
| Kernel + initramfs, slots A/B | EFI System Partition (`BRAMBLE_EFI`) | Yes |
| DHCP leases | In-memory `LeaseTable` | **No** |
| Syslog ring buffer (`show log`) | In memory | **No** |
| Firewall hit counters | Kernel `nf_tables` counters | **No** |
| Everything else in `/` | tmpfs from initramfs | **No** |

> [!NOTE]
> If the `BRAMBLE_CFG` partition is missing or fails to mount, `/init` prints a warning and continues with an **ephemeral tmpfs `/config`**. The router works, and `save` appears to succeed, but the configuration is lost on reboot. Check for `warning: BRAMBLE_CFG partition not found` in the console output after a flash.

---

## 7.9 Further Reading

- [Installation & Hardware Requirements](08-installation-and-hardware.md) — image layout, supported platforms, flashing
- [Upgrades & Recovery](09-upgrades-and-recovery.md) — A/B mechanics, rollback, backup/restore
- [REST & WebSocket API Reference](10-api-reference.md)
- [Development & Testing](11-development-and-testing.md) — building, cross-compiling, the netns and QEMU harnesses
- [Feature Status & Known Limitations](12-feature-status-and-limitations.md) — what is complete, partial, or not yet implemented
- [Security & Hardening](13-security-and-hardening.md) — threat model, privilege levels, and the bar for 1.0
- `docs/ARCHITECTURE.md` — the original design-decision record
