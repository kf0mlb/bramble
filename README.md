<p align="center">
  <img src="docs/assets/mascot-default.png" alt="Otis Bramble, the Bramble mascot" width="180" /><br />
  <sub><em>Otis Bramble</em></sub>
</p>

# Bramble

**Bramble** is a vertically integrated routing and firewall OS built in Rust for reliable homelab edge hardware.

It pairs the **Linux kernel data plane** (`rtnetlink`, `nf_tables`, WireGuard, mainline NIC drivers) with a **single, cohesive userspace control plane**—avoiding VyOS-style config-file generation and multi-daemon sprawl while keeping a familiar, transactional VyOS/JunOS-inspired CLI.

## Design Goals

* **One unified system:** A single static Rust binary (`brambled`) owns the configuration store, state reconciliation, kernel programming, and built-in network services (DHCP, DNS, WireGuard).
* **Transactional CLI:** Candidate vs. running configuration, `set` / `delete` / `edit` / `compare` / `commit` / `commit-confirm` / `rollback`, tab-completion, and Cisco-style operational shortcuts.
* **Zone-based firewall:** Explicit zones (including a built-in `local` zone for router-self traffic) compiled directly to `nf_tables` verdict maps (`vmap`).
* **SBC & low-power friendly:** Small memory footprint, targeting x86_64 (ZimaBoard 1 232/832) first and multi-NIC ARM64 routers (e.g., Banana Pi) next.

## Workspace Layout

```text
crates/
├── bramble-config/     # Typed config schema, validation, path engine, renderers, rollback store
├── bramble-cli/        # Interactive VyOS-style REPL with tab-completion and pipe filters
├── bramble-dataplane/  # Linux kernel reconciler (rtnetlink + nf_tables) [Linux-only]
├── bramble-services/   # Built-in services (DHCPv4, DNS forwarder, WireGuard)
└── brambled/           # Unified daemon and CLI entrypoint
```

## Quick Start

`bramble-config` and `bramble-cli` compile and run natively on Windows, macOS, and Linux:

```sh
cargo test --workspace
cargo run -p brambled
```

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

See [docs/ROADMAP.md](docs/ROADMAP.md) for current progress and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for design decisions.
