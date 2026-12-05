# Bramble Roadmap

> **Milestones are scope, not release numbers.** Milestones 5–9 happen to name the versions they
> shipped as, because that is what happened; the remaining ones do not. A release number says
> whether an upgrade is safe — a minor bump for a breaking change, a patch for a safe one — and
> breaking changes do not wait for a milestone boundary. `0.10.0` is a case in point: it shipped
> a security and correctness pass, not Milestone 10. Only 1.0.0 is a milestone, because it is a
> quality bar rather than a position in a sequence; see [§13.6](wiki/13-security-and-hardening.md).

## Milestone 0 — Workspace & Tooling
- [x] Initialize Cargo workspace (`bramble-config`, `bramble-cli`, `bramble-dataplane`, `bramble-services`, `brambled`)
- [x] Gate Linux-only dataplane code so non-Linux dev machines compile and test cleanly
- [x] Verify `cargo test --workspace` and `cargo build -p brambled`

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
- [x] Integration test suite running inside isolated Linux network namespaces (`ip netns`)

## Milestone 3 — Built-in Network Services (`bramble-services`)
- [x] Built-in DHCPv4 server (leases stored in live state, static MAC-to-IP mappings, `show dhcp leases`)
- [x] Built-in DNS forwarder (upstream forwarding + automatic DHCP lease hostname registration)
- [x] WireGuard interface & peer management via kernel netlink
- [x] Built-in DHCPv4 client for WAN (`address dhcp`)
- [x] NTP client / system time sync

## Milestone 4 — ZimaBoard OS Image & Upgrades
- [x] Minimal x86_64 initramfs + BusyBox rootfs with `brambled` (`image/init`)
- [x] UEFI GPT A/B disk image builder (`image/build_image.sh`) with persistent `BRAMBLE_CFG` partition
- [x] QEMU 2-NIC UEFI boot test harness (`image/run_qemu.sh`)
- [x] First hardware boot, persistent config, `reboot`, and WAN DHCP on ZimaBoard
- [x] End-to-end LAN → WAN routing, NAT, DHCP server, and DNS soak test on ZimaBoard

## Milestone 5 (0.5.0) — Operations & Upgradeability
- [x] In-place A/B OS image upgrades from CLI (`update system image <url|file>`) without reflashing storage or overwriting `BRAMBLE_CFG`
- [x] Automatic A/B boot rollback (`boot-ok` watchdog) on failed post-upgrade startup
- [x] NTP client & timezone configuration (`system ntp`, `system time-zone`)
- [x] Ordered multi-upstream DNS forwarder failover (try `service dns-forwarder upstream` entries in priority order)
- [x] SSH public-key authentication (`system login user <name> authentication public-keys`)
- [x] Syslog forwarding (RFC 5424) + in-memory ring-buffer viewer (`show log`)
- [x] System & interface monitoring (`show system status` / live `htop`-style TUI for CPU, memory, disk usage, and interface throughput/speeds)
- [x] Live diagnostics (`monitor traffic`, Netwatch link watchdog)
- [x] Built-in speed / throughput test tool for CLI & SSH benchmarking
- [x] Config commit history (`show system commit`) & rollback (`rollback <n>`, `commit-confirm`)
- [x] Remote config backup/restore over HTTPS / WebDAV (with optional passphrase encryption)

## Milestone 6 (0.6.0) — Security & Filtering
- [x] Firewall hit counters (`show firewall statistics`) & per-rule `nf_tables` logging (`log enable`)
- [x] DNS-level blocklists / RPZ sinkhole in built-in DNS forwarder
- [x] External Dynamic Lists (EDLs) for periodic IP/CIDR blocklist/allowlist updates into `nf_tables` sets
- [x] GeoIP / ASN-based `nf_tables` prefix sets
- [x] Rate-limiting, SYN-flood, and WAN bogon/martian protection presets (per-rule `limit`, `syn-flood-protection`, `wan-bogon-protection`)
- [x] Dynamic DNS (DDNS) client (Cloudflare, DuckDNS, generic HTTPS)
- [x] NetFlow / IPFIX flow export

## Milestone 7 (0.7.0) — Performance & Multi-WAN
- [x] `nf_tables` hardware flowtable offloading & SQM/CAKE QoS traffic shaping
- [x] 802.1Q VLANs / VIFs (WAN & LAN, e.g. `eth0 vif 201`), Link Aggregation (LACP / 802.3ad), and bridging (`interfaces bonding`, `interfaces bridge`)
- [x] PPPoE client support on WAN / VIF interfaces
- [x] Port forwarding (DNAT) & Hairpin NAT
- [x] Per-interface / per-host bandwidth accounting & traffic shaping (`tc` HTB/FQ-CoDel)
- [x] Dual-WAN failover & Policy-Based Routing (PBR) with link health probes
- [x] VRRP active/passive high availability

## Milestone 8 (0.8.0) — VPN, Dynamic Routing & Telemetry
- [x] WireGuard (`interfaces wireguard`) for site-to-site and road-warrior VPNs
- [x] IPsec site-to-site tunnels (kernel XFRM) — IKEv2 (RFC 7296: `IKE_SA_INIT`, `IKE_AUTH` PSK verification, `CREATE_CHILD_SA` IKE/ESP rekeying, PFS via DH groups 19/20/31, multi-proposal negotiation, encrypted `INFORMATIONAL`)
- [x] ECMP / weighted multipath WAN load balancing
- [x] Dynamic routing — BGP-4 (RFC 4271/5492/6793/2918), RIPv2 (RFC 2453), and OSPFv2 (RFC 2328: Hello validation, DR/BDR election, DD/LSR/LSU/LSAck, Router/Network/AS-External LSAs, LSDB, Dijkstra SPF). See [Feature Status](wiki/12-feature-status-and-limitations.md).
- [x] IPv6 RA / DHCPv6-PD — RFC 4861/8106 Router Advertisement (`ff02::1`/`ff02::2` RS handling, SLL, PIO, RDNSS) and RFC 8415 DHCPv6-PD client (`SOLICIT`→`ADVERTISE`→`REQUEST`→`REPLY`→`RENEW`/`REBIND`) with `/64` LAN prefix delegation via `rtnetlink`
- [x] mDNS / SSDP reflector across VLANs/zones
- [x] SNMPv2c/v3 read-only agent & Prometheus `/metrics` endpoint

## Milestone 9 (0.9.0) — API & Management UI
- [x] REST/WebSocket API for a future Web UI or WinBox-style desktop client

## Milestone 10 — New Hardware Platforms
- [x] Add `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` cross-compilation CI/checks
- [ ] ARM64 (`aarch64-unknown-linux-musl`) support for multi-NIC SBCs (e.g., Banana Pi R3/R4)
- [ ] RISC-V (`riscv64gc-unknown-linux-gnu` / `musl`) experimental/testing target (e.g., Orange Pi R2S with SpacemiT K1 + dual RTL8125BG 2.5GbE)

## Completed Post-MVP Additions
- [x] Operational diagnostics (`ping`, `traceroute`, `show firewall`, `show conntrack`, `reboot`/`poweroff`)
- [x] SSH server embedded in `brambled` (`russh`) for remote CLI access
- [x] Local user accounts & authentication (`system login user`) to protect console and SSH access
- [x] Privilege levels (`admin` / `operator` / `read-only`) enforced on the console, SSH, and every REST route
- [x] Secret redaction on every read path (REST API, `show configuration commands`, `compare`)
- [x] Single-transaction firewall apply with a fail-closed emergency deny-all fallback
- [x] Protocol-aware firewall port matching (UDP/TCP headers, port ranges, source ports, `tcp_udp` expansion)
- [x] Mandatory upgrade-bundle manifest digests, `https://`-only by default, out-of-band digest pinning
- [x] One tab-completion table shared by the console and SSH front-ends, with a test asserting every completion candidate is also described by `?` at the same level

## Milestone 11 (1.0.0) — Production Readiness
See [Security & Hardening §13.6](wiki/13-security-and-hardening.md) for the full bar and rationale.

- [ ] TLS on the REST API (self-signed by default, configurable cert/key)
- [ ] Signed upgrade bundles verified against a release key embedded in the image
- [ ] Forced password change on first login for the seeded `admin` account
- [ ] Authentication rate limiting and lockout on SSH, console, and the API
- [ ] Configuration audit log recording account, source, and timestamp per commit
- [x] Kernel-path test coverage in CI (netns harness on every push)
- [x] Static route and ECMP withdrawal on delete; honour `static route distance`
- [x] Real `action reject` (`nf_tables` reject verdict instead of a silent `drop`)
- [x] Full RFC 2328 OSPFv2: LSDB, DR/BDR election, DD exchange, Dijkstra SPF
- [x] OSPF Hello validation per RFC 2328 §10.5 — reject a Hello whose network mask, HelloInterval or RouterDeadInterval disagrees with the receiving interface, instead of forming a 2-Way adjacency whose routes cannot install
- [x] Ship or remove IPv6 RA / DHCPv6-PD — no stubs in a 1.0 schema
- [x] IKEv2 `CREATE_CHILD_SA`: rekey before lifetime expiry, PFS as a real option
- [x] CI check that every schema leaf has a reader outside `bramble-config`, so a setting cannot be accepted and then ignored
- [x] **`boot-ok` must mean the box is usable, not just that `brambled` started.** (`confirm_boot_ok` is gated on config load + dataplane + service reconcile, and `update system image` pre-validates running & saved config before flashing.)

## Milestone 12 — Enterprise Routing, HA & Observability (Post-1.0)
- [x] Stateful Conntrack Sync (`ctnetlink` session replication across VRRP HA pairs)
- [x] ACME / Let's Encrypt automatic certificate provisioning for REST API & Web UI
- [x] FQDN-based firewall address objects & time-based firewall schedules
- [ ] IPv6 dynamic routing (OSPFv3 RFC 5340 & MP-BGP IPv6 unicast RFC 4760)
- [x] BFD (RFC 5880) fast failover & BGP route-maps / prefix-lists / community policies
- [x] Overlay tunnel interfaces (`gre`, `vti`, `vxlan`) for route-based VPNs & dynamic routing
- [ ] Web UI `.pcap` packet capture export & historical time-series traffic graphs
- [ ] IGMP proxy / PIM-SM multicast routing across VLANs/zones

## RFC Compliance Goal (System-Wide)
Every protocol and service implemented in Bramble must conform to its governing IETF RFCs so Bramble interoperates cleanly with standard third-party routers and clients (FRR, Bird, Cisco, MikroTik, standard OS clients):

### Dynamic Routing
- [x] **OSPFv2 (RFC 2328):** Header/Hello parameter validation (§10.5), DR/BDR election (§9.4), full neighbor FSM (`Down`→`Init`→`2-Way`→`ExStart`→`Exchange`→`Loading`→`Full`), DD/LSR/LSU/LSAck exchange, Router-LSA (Type 1), Network-LSA (Type 2), and AS-External-LSA (Type 5) with Fletcher-16 checksums, LSDB flooding, and Dijkstra SPF calculation (§16.1)
- [x] **BGP-4 (RFC 4271, RFC 5492, RFC 6793, RFC 2918):** TCP stream reassembly, `OPEN` validation & Capabilities negotiation (Route Refresh, 4-byte ASN), Hold Timer enforcement, collision detection (§6.8), `AS_PATH` loop prevention & prepending, `Adj-RIB-In` / `Loc-RIB` best-path selection (§9.1.2), and iBGP split-horizon / eBGP re-advertisement
- [x] **RIPv2 (RFC 2453):** Split Horizon with Poison Reverse (§3.4.3), best-metric route selection, triggered updates & 120s garbage-collection hold-down (§3.8/§3.9), 25-RTE packet chunking, and `interface` / `passive-interface` enforcement
- [x] **IPv6 RA & DHCPv6-PD (RFC 4861, RFC 8106, RFC 8415):** Real Router Advertisement transmission (`ff02::1`, Hop Limit 255, RS response on `ff02::2`, SLL, PIO, RDNSS) and DHCPv6 Prefix Delegation client (`SOLICIT`/`ADVERTISE`/`REQUEST`/`REPLY`/`RENEW`/`REBIND`, `/64` SLA-ID subnetting via `rtnetlink`, live `show ipv6 dhcpv6-pd` status)

### Other Protocols (Tracked for Subsequent Passes)
- [x] **IKEv2 / IPsec (RFC 7296):** `CREATE_CHILD_SA` rekeying (IKE_SA & CHILD_SA), PFS (DH groups 19/20/31), and multi-proposal negotiation (IKEv1 omitted per RFC 9395 deprecation; DH14/MODP omitted in favor of `ring` ECC/X25519)
- [x] **VRRP (RFC 3768 / RFC 5798):** IP TTL=255 & interval/VIP validation (§7.1), `IP_MULTICAST_IF` binding, Gratuitous ARP on Master transition (§6.4.3), Address-Owner priority 255, `preempt=false` timer refresh, `priority=0` shutdown & `Skew_Time` failover, and VRRPv3 pseudo-header codec
- [x] **DHCPv4 (RFC 2131 / RFC 2132):** Server `DHCPNAK`, `DHCPDECLINE`, `DHCPINFORM`, `server-id`/`giaddr`/multi-pool selection, T1/T2 options (58/59), Client ID (61), and client `BOUND → RENEWING → REBINDING → INIT` state machine
- [x] **SNMPv2c / SNMPv3 (RFC 3414 / RFC 3416 / RFC 3826):** USM 150s timeliness window & `Report` PDUs (`notInTimeWindows`, `unknownEngineIDs`, `unknownUserNames`, `wrongDigests`), fresh per-reply AES-CFB salt, constant-time HMAC verification, `GetBulk` termination, and `SetRequest` `notWritable`
- [x] **Syslog (RFC 5424 / RFC 5426):** PRI clamping (0..=191), PRINTUSASCII `HOSTNAME` (255) & `APP-NAME` (48) sanitization, CRLF log-injection protection, 2048-byte UTF-8-safe UDP truncation, and dual-stack IPv4/IPv6 forwarding
- [x] **DNS (RFC 1035 / RFC 5625 / RFC 6891 / RFC 7766):** `QR=0`/opcode/QCLASS/label (`<=63`)/QNAME (`<=255`) validation with `FORMERR`/`NOTIMP` responses, `ARCOUNT`/`NSCOUNT` header sanitization on EDNS0 queries, local-lease `NODATA` (RFC 4074) & case-insensitive suffix matching, 4096-byte EDNS0 UDP buffers, and TCP/53 listener + `TC=1` TCP failover
- [x] **SNTPv4 / NTP (RFC 4330 / RFC 5905):** 64-bit Transmit/Originate Timestamp matching, `LI=3` alarm & Stratum 0 Kiss-o'-Death (`RATE`/`DENY`/`RSTR`) rejection, symmetric offset/RTT calculation, and IPv4/IPv6 server resolution
- [x] **mDNS / SSDP Reflector (RFC 6762 / UPnP DA):** `SO_REUSEPORT` binding, RFC 6762 §18 header validation (`OPCODE=0`, `RCODE=0`, non-zero counts) with `TTL=255` for mDNS, and `M-SEARCH`/`NOTIFY` validation with `TTL=4` for SSDP
- [x] **PPPoE (RFC 2516 / RFC 1661 / RFC 5072):** PADI/PADO/PADR/PADS/PADT, LCP/PAP/CHAP-MD5/IPCP (with `Configure-Reject` DNS fallback), and IPv6CP (`0x8057`) Modified EUI-64 link-local negotiation over `AF_PPPOX`
- [x] **NetFlow v5 / IPFIX (RFC 7011):** MTU-safe chunked export, Template ID 256 (IPv4) & Template ID 257 (IPv6 with 64-bit `packetDeltaCount`/`octetDeltaCount`), and IPv4/IPv6 collector sockets

### Known hazard: a failed config load still confirms an A/B upgrade

`ConfigStore::load_json_file` runs `Config::validate` as part of the load
(`crates/bramble-config/src/store.rs`). On any error — including a validation failure on a
configuration that parses perfectly well — `brambled` prints a warning and continues with
`ConfigStore::default()` (`crates/brambled/src/main.rs`, the `Err` arm of the load). It then
calls `upgrade::confirm_boot_ok` unconditionally during startup, which deletes
`/config/upgrade_pending.json` and marks the new slot good.

So the sequence after an A/B upgrade whose image rejects the saved configuration is: boot the
new slot → reject `/config/running.json` → come up with **no interface addresses, no users
beyond the seeded account, and no route back** → confirm the upgrade as successful. There is no
automatic rollback, because nothing distinguishes this from a clean boot. Recovery is console
only.

This is not hypothetical: tightening validation is a normal and desirable thing to do, and each
time it happens it converts some previously-valid saved configuration into one that the next
image refuses. The December 2026 pass did exactly that for `dh-group 14`, `pfs dh-group14`,
`key-exchange ikev1`, multi-proposal IKE/ESP groups, empty firewall groups, and dangling
`@group` references.

Work to do, roughly in order of value:

- Do not call `confirm_boot_ok` when the configuration failed to load. A boot that fell back to
  defaults is not a clean boot, so the watchdog should let the slot revert.
- Treat a validation failure differently from a parse failure. A file that deserializes is
  recoverable: loading it with warnings and refusing `commit` until the offending settings are
  corrected keeps the operator reachable, which falling back to defaults does not.
- Validate the running configuration against the *incoming* image before flashing, and refuse
  the upgrade — naming the settings — rather than discovering the problem after the reboot.
- Document the pre-flight check in [Upgrades & Recovery](wiki/09-upgrades-and-recovery.md) until
  the above lands.

---

## Releases

| Version | Covers |
| :--- | :--- |
| 0.5.0 – 0.9.x | Milestones 5–9, one release per milestone |
| **0.10.0** | Security and correctness pass: IPsec and SNMPv3 authentication, privilege levels, secret redaction, single-transaction firewall apply, firewall groups, OSPF/BGP route installation. **Breaks saved configurations** — see the release notes. |
| **0.10.1** | System-wide RFC compliance pass (IKEv2 DH20/31, VRRP/VRRPv3, DHCPv4, SNMPv2c/v3, Syslog, DNS, IPv6 RA & DHCPv6-PD, SNTPv4, mDNS/SSDP, PPPoE/IPv6CP, NetFlow/IPFIX) and Web UI dynamic routing editing. |

A minor bump means a saved configuration may not load, or behaviour an existing deployment
relies on has changed. A patch bump means neither. `0.10.0` is minor because validation now
refuses settings that earlier releases accepted and silently ignored.
