# Bramble Roadmap

## Milestone 0 — Workspace & Tooling
- [x] Initialize Cargo workspace (`bramble-config`, `bramble-cli`, `bramble-dataplane`, `bramble-services`, `brambled`)
- [x] Gate Linux-only dataplane code so non-Linux dev machines compile and test cleanly
- [x] Verify `cargo test --workspace` and `cargo build -p brambled`
- [ ] Add `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` cross-compilation CI/checks

## Milestone 1 — Config Engine & Interactive CLI
- [x] Typed configuration schema (`system`, `interfaces`, `firewall`, `nat`, `routing`, `service`)
- [x] Semantic validation (no `local` zone redefinition, no interface in multiple zones, policy zone checks, IP/CIDR checks)
- [x] Path-based `set` / `delete` engine and tab-completion tree (`complete_path`)
- [x] Multi-format renderers (VyOS curly-brace, flat `set` commands, pretty JSON, `compare` diff)
- [x] Transactional `ConfigStore` (candidate vs. running, atomic JSON save/load, 50-revision rollback history)
- [x] Interactive `rustyline` REPL (`configure`, `set`, `delete`, `edit`, `up`, `top`, `show`, `compare`, `commit`, `commit-confirm`, `confirm`, `discard`, `rollback`, `save`, `do`, pipe filters)
- [x] Scoped `show` inside `edit` subtrees
- [x] Import/load configuration from flat `set`-command scripts
- [x] Expand `complete_path` for all nested rule/service properties

## Milestone 2 — Linux Kernel Dataplane (`bramble-dataplane`)
- [x] Deterministic interface naming (`eth0`, `eth1`, ...) pinned by MAC address at boot (`hw-id` / `mac`)
- [x] `rtnetlink` reconciler (links, up/down, IPv4/IPv6 addresses, 802.1Q VLAN `vif`, static routes)
- [x] Zone-based `nf_tables` compiler (atomic batch updates, built-in `local` zone, implicit `established,related` + `invalid` drop, SNAT/masquerade, DNAT/port forwarding)
- [x] Operational state queries (`show interfaces`, `show ip route`)
- [ ] Operational firewall counters (`show firewall statistics`)
- [x] Integration test suite running inside isolated Linux network namespaces (`ip netns`)

## Milestone 3 — Built-in Network Services (`bramble-services`)
- [x] Built-in DHCPv4 server (leases stored in live state, static MAC-to-IP mappings, `show dhcp leases`)
- [x] Built-in DNS forwarder (upstream forwarding + automatic DHCP lease hostname registration)
- [ ] WireGuard interface & peer management via kernel netlink (key validation implemented; netlink UAPI pending)
- [ ] Built-in DHCPv4 client for WAN (`address dhcp`)
- [ ] NTP client / system time sync

## Milestone 4 — ZimaBoard OS Image & Upgrades
- [ ] Minimal x86_64 Linux kernel config (`r8169` for RTL8111H, `nf_tables`, `wireguard`, `8021q`)
- [ ] Minimal `musl` + BusyBox rootfs with `brambled`
- [ ] Standard GPT layout (EFI + Root A + Root B + persistent `/config`) for SATA/NVMe/eMMC
- [ ] QEMU boot & routing test harness
- [ ] First boot & soak test on ZimaBoard 1 (232 / 832)

## Future / Post-MVP
- [ ] ARM64 (`aarch64-unknown-linux-musl`) support for multi-NIC SBCs (e.g., Banana Pi R3/R4)
- [ ] `nf_tables` hardware flowtable offloading & SQM/CAKE QoS
- [ ] SSH server embedded in `brambled` for remote CLI access
- [ ] Dynamic routing (OSPF / BGP) and IPv6 RA / DHCPv6-PD
