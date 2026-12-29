<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Development & Testing

How to build Bramble, what the test suite does and does not cover, and the one trap that catches everyone who develops on a non-Linux host.

---

## 11.1 Workspace Layout

Five crates, Rust edition 2024:

| Crate | Responsibility |
| :--- | :--- |
| `bramble-config` | Schema, validation, the `set`/`delete` path engine, renderers, transactional store |
| `bramble-dataplane` | Kernel programming: `rtnetlink`, `nf_tables` via `nftnl`/`libmnl`, `NETLINK_XFRM`, WireGuard, `tc` |
| `bramble-services` | Userspace protocol implementations: DHCP, DNS, NTP, BGP/OSPF/RIP, VRRP, IPsec IKE, SNMP, upgrades |
| `bramble-cli` | Shell, SSH server, REST API, Web UI |
| `brambled` | The daemon: boot, reconcile, serve |

Dependencies run strictly downward: `brambled` → `bramble-cli` → `bramble-services` / `bramble-dataplane` → `bramble-config`.

### The purity rule

Bramble does not shell out to user-space network daemons or CLI tools. No `wg`, `strongswan`, `frr`, `snmpd`, `avahi-daemon`, `radvd`, `iptables`, or `nft`. Protocols are implemented in Rust and the kernel is programmed over netlink directly. The single exception is the A/B upgrade path, which calls `mount`, `umount`, and `blkid` to manipulate the EFI System Partition.

If you find yourself reaching for `Command::new("nft")`, that is the signal to go read the netlink crate instead.

---

## 11.2 Building

```sh
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
cargo fmt --all
```

Linux hosts need the netfilter development libraries:

```sh
sudo apt install -y libmnl-dev libnftnl-dev pkg-config
```

### Static binary

```sh
./scripts/build_musl.sh x86_64-unknown-linux-musl
```

The script builds a musl sysroot under `target/musl-sysroot/`, compiles `libmnl` and `libnftnl` into it, and links a fully static `brambled`. It also accepts `aarch64-unknown-linux-musl` and `riscv64gc-unknown-linux-musl`.

### Full image

See [Installation & Hardware Requirements](../01-getting-started/installation-and-hardware.md#83-building-the-image).

---

## 11.3 The Cross-Platform Trap

> [!CAUTION]
> **On Windows and macOS, `cargo test --workspace` passes without compiling most of the dataplane.** Everything kernel-facing is behind `#[cfg(target_os = "linux")]`, so a green local run says nothing about whether the Linux code even parses. A change to `crates/bramble-dataplane/src/linux/` that does not compile will look completely fine locally and fail in CI.

When you must edit Linux-gated code from a non-Linux host:

1. Verify the exact dependency API against the vendored source under `~/.cargo/registry/src/` — struct names, enum variants, method signatures. Guessing `wireguard_uapi::DeviceInterface::from_name` costs a CI round trip.
2. Reuse a call pattern that already exists elsewhere in the repo rather than inventing one.
3. Push and let CI compile it. There is no substitute.

### Feature unification hides missing features

`cargo test --workspace` unifies Cargo features across the whole workspace, so a missing feature in one crate's `Cargo.toml` can be masked by another crate enabling it. After adding a `tokio` feature or a shared trait import (`AsyncReadExt`, `AsyncWriteExt`) in `bramble-services` or `bramble-dataplane`:

```sh
cargo test -p bramble-services
cargo test --workspace
```

Run both. The per-crate run is the one that catches it.

---

## 11.4 What the Tests Cover

| Layer | Coverage | Where |
| :--- | :--- | :--- |
| Config schema, paths, renderers, store | Good — this is where most tests live | `crates/bramble-config/src/lib.rs` |
| Protocol encoders/decoders | Good — round-trip tests for DHCP, DNS, BGP, OSPF, RIP, IPsec, SNMP wire formats | `crates/bramble-services/src/*.rs` |
| Firewall plan compilation | Partial — plan structure is tested, `nf_tables` emission is not | `crates/bramble-dataplane/` |
| Privilege enforcement | Good — level ladder, CLI gating, API route classification | `bramble-config`, `bramble-cli` |
| Kernel programming | **None in unit tests.** Netlink calls need a live kernel and `CAP_NET_ADMIN`. | — |
| Service orchestration | **None.** Reconciliation and task lifecycle are untested. | — |

The honest summary: encode/decode and configuration handling are covered by unit tests; kernel programming and multi-router protocol behavior are exercised by the `ip netns` CI smoke test, an automated VirtualBox third-party RFC interop suite, and live ZimaBoard hardware verification.

### The netns harness

```sh
sudo ./tests/netns/smoke_test.sh
```

Builds network namespaces with veth pairs and runs `brambled` inside them, which exercises real netlink calls without a VM. Requires root and a Linux host.

### VirtualBox third-party RFC interop suite

`tests/vbox/test_suite.py` (with `tests/vbox/vbox_lab.py`) automates 22 multi-router lab topologies against MikroTik RouterOS 7, FRR 10.3, strongSwan, and Debian clients — verifying BGP (including RFC 8950, Graceful Restart, TCP MD5/AO, EVPN, RPKI), OSPFv2/OSPFv3 (3-router DR/BDR), RIPv2/RIPng, Babel, IS-IS, MPLS/LDP, RSVP-TE/SRv6, NHRP, PIM-BSR/MLDv2, IPsec/WireGuard, VRRP, NAT/Hairpin, L2 bridging, PPPoE, and RBAC/API redaction. See [`docs/labs/`](../../labs/) and [`docs/COMMAND_VERIFICATION.md`](../../COMMAND_VERIFICATION.md) (173/173 live command verifications on ZimaBoard).

### QEMU

```sh
./image/run_qemu.sh      # Ctrl-A then X to exit
```

Boots the built image with OVMF and two `virtio-net-pci` NICs. This is the closest thing to an end-to-end test and the right place to check boot ordering, `/init` behaviour, and the A/B watchdog.

---

## 11.5 Continuous Integration

`.github/workflows/ci.yml` runs on push and PR to `master` (all jobs carry a 20-minute timeout):

| Job | What it does |
| :--- | :--- |
| `test-workspace` | `cargo test --workspace`, `python3 scripts/check_schema_readers.py`, and a release build of `brambled` on `ubuntu-latest` — this is the run that actually compiles the Linux-gated code |
| `netns-kernel-tests` | Builds `brambled` and runs `sudo ./tests/netns/smoke_test.sh` inside isolated Linux network namespaces |
| `musl-cross-check` | Static musl build for `x86_64-unknown-linux-musl`, and `cargo check` for `aarch64-unknown-linux-musl` |

`release.yml` builds the full OS image and attaches `bramble-x86_64.img` and the A/B update bundle to the release.

---

## 11.6 Adding a Configuration Feature

A configuration feature is not done until it exists in all of these. Skipping one produces a setting you can `set` but not see, or see but not complete, or configure in the CLI but not the Web UI.

| File | What to add |
| :--- | :--- |
| `crates/bramble-config/src/schema.rs` | Struct fields, `Default`, and any cross-section rule in `Config::validate` |
| `crates/bramble-config/src/path.rs` | `apply_set`, `apply_delete`, and `complete_path_options` for tab completion |
| `crates/bramble-config/src/render.rs` | `render_curly` (redacting secrets) and `render_commands` |
| `crates/bramble-cli/src/lib.rs`, `ssh.rs` | Operational `show` output, `?` help text, completion |
| `crates/bramble-cli/src/webui.html` | 1:1 form/modal parity with the CLI |
| `docs/ROADMAP.md`, `docs/COMMAND_VERIFICATION.md` | Status and the command list |
| Unit tests | `bramble-config` for the schema path, `bramble-services`/`bramble-dataplane` for behaviour |

A new secret-bearing field needs one more step: add it to `Config::redacted()` in `schema.rs`, and its leaf keyword to `SECRET_LEAF_TOKENS` in `render.rs`. Otherwise it leaks through the REST API and `show configuration commands`.

### Editing the large files

`path.rs` and `render.rs` contain long runs of near-identical code. When making a targeted edit, include three to five unique preceding context lines in the match target so a replacement cannot land in the wrong branch.

---

## 11.7 Concurrency Rules

Two mistakes account for most of the runtime failures in service code.

**Never hold a `std::sync::MutexGuard` across an `.await`.** `tokio::spawn` requires a `Send` future and a guard is not `Send`, so the code stops compiling with a message that points at the spawn, not at the lock. Scope every lock in a block that ends before the await:

```rust
let snapshot = {
    let guard = store.lock().expect("config store lock");
    guard.running().clone()
};                                  // guard dropped here
do_something(&snapshot).await;
```

**Never call a blocking dataplane wrapper from service code.** The sync wrappers build their own current-thread runtime, and starting a runtime inside a runtime panics. Service code calls the `*_async` variant:

```rust
bramble_dataplane::install_dynamic_route_async(&prefix, gw, RTPROT_BGP).await
```

---

## 11.8 Shell Notes

In PowerShell, chain commands with `; if ($?) { … }` — `&&` is a parser error in Windows PowerShell 5.1:

```powershell
cargo test -p bramble-config; if ($?) { cargo test --workspace }
```

---

## 11.9 Further Reading

- [Architecture & Internals](architecture-and-internals.md) — crate boundaries and the reconcile pipeline
- [Feature Status & Known Limitations](feature-status-and-limitations.md) — what is unfinished and where
- [Installation & Hardware Requirements](../01-getting-started/installation-and-hardware.md) — image build dependencies
