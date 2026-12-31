# Bramble Roadmap

> Milestones map to their target releases (`0.13.0`, `0.14.0`, `1.0.0`, `1.1.0`). Patch releases (`0.x.y`) carry bugfixes and incremental additions, while `1.0.0` remains gated on the quality bar in [Security & Hardening — The Bar for 1.0](wiki/09-reference/security-and-hardening.md#the-bar-for-10).

---

## Remaining Work (Priority Order)

### Milestone 16 (1.1.0) — New Hardware Platforms
- [x] Add `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` cross-compilation CI/checks
- [ ] ARM64 (`aarch64-unknown-linux-musl`) support for multi-NIC SBCs (e.g., Banana Pi R3/R4)
- [ ] RISC-V (`riscv64gc-unknown-linux-gnu` / `musl`) experimental/testing target (e.g., Orange Pi R2S with SpacemiT K1 + dual RTL8125BG 2.5GbE)

---

## Completed Milestones & Passes

### Milestone 15 (1.0.0) — Production Readiness
See [Security & Hardening — The Bar for 1.0](wiki/09-reference/security-and-hardening.md#the-bar-for-10) for the full bar and rationale.
- [x] TLS on the REST API by default (self-signed fallback under `/config/tls/` + configurable static `tls cert`/`key` alongside ACMEv2, plus `allow-insecure-http` opt-in)
- [x] Signed upgrade bundles verified against an embedded Ed25519 release public key (`manifest.sig`, with `allow-unsigned` dev override and `scripts/sign_manifest.py`)
- [x] Forced password change on first login for the seeded `admin` account (`must_change_password` across console, SSH `passwd`, REST API `/api/v1/auth/change-password`, and Web UI modal)
- [x] Authentication rate limiting and lockout (progressive 1–5s delay on physical console without hard lockout; IP lockout on SSH and REST API; `show/clear system auth-lockouts`)
- [x] Configuration audit log recording account, source, revision, and redacted diff per commit/rollback (`/config/audit.jsonl` + RFC 5424 syslog; `show system audit`, `GET /api/v1/system/audit`)
- [x] Conntrack-sync v3 wire encryption (`ChaCha20-Poly1305` default-on; optional `service conntrack-sync encryption enable|disable`)

### Milestone 14 (0.14.0) — Extended Open-Standard (RFC) Routing Suite
> **Scope boundary:** Published, open IETF/ISO routing standards only. IoT/wireless mesh protocols (`RPL` RFC 6550, `OLSRv2` RFC 7181) are outside Bramble's wired edge/appliance scope, and vendor-origin protocols (`EIGRP` RFC 7868, `HSRP` RFC 2281) are excluded to avoid vendor lock-in.
- [x] **Babel** (`RFC 8966`, HMAC authentication `RFC 8967`, IPv4-over-IPv6 next-hops `RFC 9229`)
- [x] **IS-IS** (`ISO/IEC 10589`, `RFC 1195`, IPv6 `RFC 5308`, Multi-Topology `RFC 5120`)
- [x] **RPKI-to-Router (RTR)** (`RFC 8210`) for BGP route-origin validation (`ROA`) in route-maps
- [x] **BGP EVPN** (`RFC 7432`, `RFC 8365`) control plane for VXLAN overlays
- [x] **RIPng** (`RFC 2080`) for IPv6 RIP parity
- [x] **MLDv2 Proxy** (`RFC 3810`, `RFC 4605`) & **PIM-SM BSR** (`RFC 5059`) dynamic RP discovery
- [x] **MPLS / LDP** (`RFC 5036`) label distribution (with `mpls_router`/`mpls_iptunnel`/`mpls_gso` bundled in the default image)
- [x] **RSVP-TE** (`RFC 3209`) traffic engineering
- [x] **Segment Routing — SR-MPLS & SRv6** (`RFC 8402`, `RFC 8986`, `RFC 8754`)
- [x] **NHRP** (`RFC 2332`) for dynamic multipoint GRE/IPsec overlays

### Milestone 13 (0.13.0) — Protocol Hardening, RFC Upgrades & Firewall Tuning
- [x] Configurable SYN flood protection thresholds (adjustable `rate`/`burst` and optional `wan-only` vs. `global` chain scope instead of fixed `25/s` `burst 50`)
- [x] OSPFv2 & OSPFv3 DR/BDR election on multi-router broadcast segments (`RFC 2328 §9.4`, `RFC 5340`) — full two-pass election, WaitTimer/BackupSeen, `AllDRouters` (`224.0.0.6` / `ff02::6`), `DROther` `2-Way` adjacency enforcement, and OSPFv3 Network-LSA (`0x2002`) + Transit SPF
- [x] BGP Unnumbered / Extended Next Hop Encoding (`RFC 8950`) — Capability 5, IPv4-via-IPv6 `MP_REACH_NLRI`/`MP_UNREACH_NLRI`, link-local interface binding, and Linux `RTA_VIA` route installation/withdrawal
- [x] BGP Graceful Restart (`RFC 4724`) — Capability 64, IPv4/IPv6 End-of-RIB markers, and stale-route retention with Restart Timer & EoR sweep
- [x] BGP TCP session authentication — TCP MD5 (`RFC 2385`, `TCP_MD5SIG`) and TCP-AO (`RFC 5925`, `TCP_AO_ADD_KEY`) with secret redaction and mutual-exclusion validation
- [x] IPv6 Policy-Based Routing (`ip -6 rule` and IPv6 custom routing tables via `rtnetlink`)
- [x] Cross-session `commit-confirm` — shared daemon rollback timer on `ServiceManager` confirmable from any console, SSH (Operational or Configuration mode), or Web UI session (`POST /api/v1/config/commit-confirm`, `POST /api/v1/config/confirm`, live header countdown)

### Milestone 12 (0.12.0) — Hardening, Correctness & Runtime/Kernel Wiring
- [x] Kernel-path test coverage in CI (isolated `ip netns` harness on every push)
- [x] Static route and ECMP withdrawal on delete; honour `static route distance`
- [x] Real `action reject` (`nf_tables` reject verdict instead of a silent `drop`)
- [x] Full RFC 2328 OSPFv2: LSDB, DR/BDR election, DD exchange, Dijkstra SPF, and Hello parameter validation (§10.5)
- [x] Ship IPv6 RA (`RFC 4861`/`8106`) & DHCPv6-PD (`RFC 8415`) — no stubs in a 1.0 schema
- [x] IKEv2 `CREATE_CHILD_SA`: rekey before lifetime expiry, PFS as a real option
- [x] CI check (`scripts/check_schema_readers.py`) that every schema leaf has a reader outside `bramble-config`. Struct-aware since 0.12.0: a leaf `S.f` counts as read only when one reader file mentions both `.f` and a field name holding an `S`, so three structs sharing a field name each need their own reader. Covers 286 leaf fields. It still cannot tell which branch of a module handling two structs does the reading, and fields pinned by `apply_set` to one value are listed in `ALLOW_PINNED_FIELDS` with a reason.
- [x] **`boot-ok` gated on usability:** `confirm_boot_ok` runs only after config load + dataplane + service reconcile, and `update system image` pre-validates running & saved config before flashing
- [x] **Milestone 11 runtime/kernel wiring:** OSPFv3 DD/LSR/LSU/LSAck FSM + `rtnetlink` IPv6 routes, MP-BGP `[::]:179` + `MP_REACH_NLRI` IPv6 routes, and Linux `MRT_INIT`/`MRT_ADD_VIF`/`MRT_ADD_MFC` kernel multicast forwarding

### Defects found reviewing 0.10.1 → 0.11.6 — all fixed in 0.12.0

Detail and verification steps in [`docs/COMMAND_VERIFICATION.md` §17](COMMAND_VERIFICATION.md) and [Feature Status — Known Defects](wiki/09-reference/feature-status-and-limitations.md#known-defects). Every item below needs lab verification on real hardware; the unit tests named here cover only what can be checked off-box.

- [x] `render_curly` emitted the `bfd`, `prefix-list` and `route-map` blocks four times, three of them nested inside `firewall`, `service` and `vpn`; the routing section gate also ignored all three, so a config holding only those objects rendered no `routing` block at all. Both fixed, with `routing_policy_blocks_render_exactly_once` guarding them
- [x] Per-tunnel `vpn ipsec site-to-site peer <ip> tunnel <id> esp-group` was accepted, rendered, completed and described as an override — and ignored, because all of a peer's tunnels share one CHILD_SA and so one cipher suite. `Config::validate` refuses it and names `default-esp-group`; completion no longer offers it. Fixing it exposed a larger defect: the CHILD_SA proposed only `tunnel 1` as a traffic selector and installed an XFRM policy only for that pair, so every later tunnel carried nothing. TS payloads now carry every selector (RFC 7296 §3.13) and policies are installed per tunnel
- [x] `routing ospfv3 default-information originate` was accepted and never read. It originates an AS-External-LSA (RFC 5340 §A.4.7) for `::/0` now, and a receiving Bramble installs the default toward the lowest-metric originator, router ID breaking ties
- [x] OSPFv3 bound interfaces once at daemon start with no re-scan, and hard-coded the Hello Interface ID to `1`. The `ff02::5` join is re-checked every hello tick, and the Interface ID is the kernel ifindex, unique per interface as RFC 5340 §A.3.2 wants; neighbour Interface IDs are echoed from their hellos instead of assumed
- [x] ACME `state_dir` defaulted to tmpfs, so the account key and certificate were discarded every reboot and re-issued — about five reboots exhausts Let's Encrypt's duplicate-certificate allowance. It defaults to `/config/acme` now
- [x] ACME wrote the account key and `key.pem` world-readable. Both are created `0600` inside a `0700` directory, and the mode is reset on every write so a key from an older build is repaired
- [x] Conntrack sync had no authentication and injected state straight into the receiving kernel — a forged `ESTABLISHED` entry walks through a stateful policy. The wire format carries an HMAC-SHA256 and a timestamp (v2); batches are dropped unless they come from the configured peer, verify, and fall inside a 30-second window. `Config::validate` refuses to enable sync without `secret` and `peer-address`, and the daemon refuses to bind without a secret
- [x] FQDN firewall objects kept `A` records only, so a rule naming a dual-stack host left its v6 path unmatched. `AAAA` records are kept now, as `/128` entries. The same parser fix covers external dynamic lists, which discarded every IPv6 line in a downloaded list
- [x] `scripts/check_schema_readers.py` matched field names across the whole codebase, so a field declared on three structs and read on two passed — which is why none of the above was caught. It is struct-aware now and covers 286 leaf fields

### Milestone 11 (0.11.0) — Enterprise Routing, HA & Observability
- [x] Stateful Conntrack Sync (`ctnetlink` session replication across VRRP HA pairs)
- [x] ACME / Let's Encrypt automatic certificate provisioning (`RFC 8555` `http-01` & `dns-01`, `RFC 8737` `tls-alpn-01`, `rustls` HTTPS termination; see `docs/wiki/07-services/acme-tls.md`) for REST API & Web UI
- [x] FQDN-based firewall address objects & time-based firewall schedules
- [x] IPv6 dynamic routing (OSPFv3 `RFC 5340` codec/LSDB/SPF/daemon & MP-BGP IPv6 unicast `RFC 4760` codecs/capabilities)
- [x] BFD (`RFC 5880`) fast failover & BGP route-maps / prefix-lists / community policies
- [x] Overlay tunnel interfaces (`gre`, `vti`, `vxlan`) for route-based VPNs & dynamic routing
- [x] Web UI `.pcap` packet capture export & historical time-series traffic graphs
- [x] IGMP proxy (`RFC 2236`/`3376`) / PIM-SM (`RFC 7761`) multicast routing codecs, state & daemon

### Milestone 10 (0.10.0 / 0.10.1) — Security, Correctness & Post-MVP Hardening
- [x] Operational diagnostics (`ping`, `traceroute`, `show firewall`, `show conntrack`, `reboot`/`poweroff`)
- [x] SSH server embedded in `brambled` (`russh`) for remote CLI access
- [x] Local user accounts & privilege levels (`admin` / `operator` / `read-only`) enforced on console, SSH, and every REST route
- [x] Secret redaction on every read path (REST API, `show configuration commands`, `compare`)
- [x] Single-transaction firewall apply with fail-closed emergency deny-all fallback & protocol-aware port matching (`tcp_udp`, port ranges, source ports)
- [x] Mandatory upgrade-bundle manifest digests, `https://`-only by default, out-of-band digest pinning
- [x] Shared console/SSH tab-completion table tested against `?` contextual help

### Milestone 9 (0.9.0) — API & Management UI
- [x] REST/WebSocket API & self-contained Web UI (`webui.html`)

### Milestone 8 (0.8.0) — VPN, Dynamic Routing & Telemetry
- [x] WireGuard (`interfaces wireguard`) for site-to-site and road-warrior VPNs
- [x] IPsec site-to-site tunnels (kernel XFRM) — IKEv2 (`RFC 7296`: `IKE_SA_INIT`, `IKE_AUTH` PSK, `CREATE_CHILD_SA`, PFS DH 19/20/31, `INFORMATIONAL`)
- [x] ECMP / weighted multipath WAN load balancing
- [x] Dynamic routing — BGP-4 (`RFC 4271`/`5492`/`6793`/`2918`), RIPv2 (`RFC 2453`), OSPFv2 (`RFC 2328`). See [Feature Status](wiki/09-reference/feature-status-and-limitations.md).
- [x] IPv6 RA / DHCPv6-PD (`RFC 4861`/`8106`/`8415`) with `/64` SLA-ID subnetting via `rtnetlink`
- [x] mDNS / SSDP reflector across VLANs/zones (`RFC 6762` / UPnP DA)
- [x] SNMPv2c/v3 read-only agent & Prometheus `/metrics` endpoint

### Milestone 7 (0.7.0) — Performance & Multi-WAN
- [x] `nf_tables` hardware flowtable offloading & SQM/CAKE QoS traffic shaping
- [x] 802.1Q VLANs / VIFs, Link Aggregation (LACP / 802.3ad), and bridging (`interfaces bonding`, `interfaces bridge`)
- [x] PPPoE client support on WAN / VIF interfaces (`RFC 2516`/`1661`/`5072`)
- [x] Port forwarding (DNAT) & Hairpin NAT
- [x] Per-interface / per-host bandwidth accounting & traffic shaping (`tc` HTB/FQ-CoDel)
- [x] Dual-WAN failover & Policy-Based Routing (PBR) with link health probes
- [x] VRRP active/passive high availability (`RFC 3768`/`5798`)

### Milestone 6 (0.6.0) — Security & Filtering
- [x] Firewall hit counters (`show firewall statistics`) & per-rule `nf_tables` logging (`log enable`)
- [x] DNS-level blocklists / RPZ sinkhole in built-in DNS forwarder
- [x] External Dynamic Lists (EDLs) & GeoIP/ASN `nf_tables` prefix sets
- [x] Rate-limiting, SYN-flood, and WAN bogon/martian protection presets
- [x] Dynamic DNS (DDNS) client (Cloudflare, DuckDNS, generic HTTPS) & NetFlow/IPFIX export (`RFC 7011`)

### Milestone 5 (0.5.0) — Operations & Upgradeability
- [x] In-place A/B OS image upgrades (`update system image`), automatic rollback watchdog, commit history & `commit-confirm`
- [x] NTP client & timezone (`system ntp`, `system time-zone`), multi-upstream DNS failover, SSH pubkey auth, Syslog (`RFC 5424`), `htop`-style TUI, `monitor traffic`, `speedtest`, encrypted WebDAV/HTTPS config backup

### Milestones 0–4 — Foundation & ZimaBoard Bring-Up
- [x] **Milestone 0:** Cargo workspace & cross-platform Linux-gated dataplane builds
- [x] **Milestone 1:** Typed schema, semantic validation, path engine, renderers, transactional `ConfigStore`, interactive CLI
- [x] **Milestone 2:** `bramble-dataplane` (`rtnetlink`, `nf_tables`, MAC pinning, `ip netns` smoke tests)
- [x] **Milestone 3:** `bramble-services` (DHCPv4 server/client, DNS forwarder, WireGuard, NTP)
- [x] **Milestone 4:** ZimaBoard x86_64 initramfs, UEFI GPT A/B disk image, QEMU harness, hardware soak tests

---

## RFC Compliance Goal (System-Wide)
Every protocol and service implemented in Bramble must conform to its governing IETF RFCs so Bramble interoperates cleanly with standard third-party routers and clients (FRR, Bird, Cisco, MikroTik, standard OS clients):

### Dynamic Routing
- [x] **OSPFv2 (RFC 2328):** Header/Hello validation (§10.5), DR/BDR election (§9.4), full neighbor FSM, DD/LSR/LSU/LSAck exchange, Type 1/2/5 LSAs with Fletcher-16 checksums, LSDB flooding, Dijkstra SPF (§16.1)
- [x] **BGP-4 / MP-BGP (RFC 4271, RFC 5492, RFC 6793, RFC 2918, RFC 4760):** TCP reassembly, `OPEN` Capabilities (Route Refresh, 4-byte ASN, MP-BGP IPv4/IPv6 unicast), Hold Timer, collision detection (§6.8), `AS_PATH` loop prevention/prepending, best-path selection (§9.1.2), prefix-lists, route-maps, communities
- [x] **BFD (RFC 5880):** Control packet codec, Async/Demand timers, multiplier detection, BGP peer integration
- [x] **OSPFv3 (RFC 5340):** Header, IPv6 pseudo-header checksum, Hello/DD/LSR/LSU/LSAck codecs, Fletcher-16 LSA checksum, IPv6 prefix codec, LSDB/SPF, full adjacency FSM & `rtnetlink` IPv6 route installation
- [x] **RIPv2 (RFC 2453):** Split Horizon with Poison Reverse (§3.4.3), triggered updates, 120s hold-down, 25-RTE chunking, `passive-interface`
- [x] **IPv6 RA & DHCPv6-PD (RFC 4861, RFC 8106, RFC 8415):** RA (`ff02::1`, Hop Limit 255, RS response, SLL, PIO, RDNSS) & DHCPv6-PD client with `/64` SLA-ID subnetting via `rtnetlink`
- [x] **Multicast (RFC 2236, RFC 3376, RFC 7761):** IGMPv2/v3 & PIM-SM wire codecs, RFC 1071 checksums, membership/RP tracking, and Linux `MRT_INIT`/`MRT_ADD_VIF`/`MRT_ADD_MFC` kernel forwarding

### Other Protocols & Services
- [x] **IKEv2 / IPsec (RFC 7296):** `CREATE_CHILD_SA` rekeying, PFS (DH groups 19/20/31), multi-proposal negotiation (IKEv1 omitted per RFC 9395; DH14 omitted in favor of `ring` ECC/X25519)
- [x] **VRRP (RFC 3768 / RFC 5798):** TTL=255, `IP_MULTICAST_IF`, Gratuitous ARP, priority 255/0, `Skew_Time`, VRRPv3 pseudo-header
- [x] **ACMEv2 (RFC 8555 / RFC 8737):** Directory, `Replay-Nonce`, ES256 JWS, `newAccount`, `newOrder`, `http-01` responder, `dns-01` (Cloudflare, DuckDNS, Webhook + wildcards), `tls-alpn-01` (`acme-tls/1`), PKCS#10 SAN CSR, `finalize`, `rustls` HTTPS termination (see `docs/wiki/07-services/acme-tls.md`)
- [x] **DHCPv4 (RFC 2131 / RFC 2132):** `DHCPNAK`/`DHCPDECLINE`/`DHCPINFORM`, T1/T2, Client ID (61), client `BOUND → RENEWING → REBINDING → INIT`
- [x] **SNMPv2c / SNMPv3 (RFC 3414 / RFC 3416 / RFC 3826):** USM 150s window & `Report` PDUs, fresh AES-CFB salt, constant-time HMAC, `GetBulk`
- [x] **Syslog (RFC 5424 / RFC 5426):** PRI clamping, header sanitization, CRLF protection, 2048-byte UTF-8 truncation, IPv4/IPv6
- [x] **DNS (RFC 1035 / RFC 5625 / RFC 6891 / RFC 7766):** Header validation, `NODATA` (RFC 4074), 4096-byte EDNS0, TCP/53 failover
- [x] **SNTPv4 / NTP (RFC 4330 / RFC 5905):** Timestamp matching, KoD rejection, symmetric offset/RTT, IPv4/IPv6
- [x] **mDNS / SSDP Reflector (RFC 6762 / UPnP DA):** `SO_REUSEPORT`, `TTL=255` mDNS & `TTL=4` SSDP validation
- [x] **PPPoE (RFC 2516 / RFC 1661 / RFC 5072):** PADI/PADO/PADR/PADS/PADT, LCP/PAP/CHAP-MD5/IPCP, IPv6CP EUI-64
- [x] **NetFlow v5 / IPFIX (RFC 7011):** MTU-safe chunked export, Template IDs 256/257, IPv4/IPv6 collectors

---

## Releases

| Version | Covers |
| :--- | :--- |
| 0.5.0 – 0.9.x | Milestones 5–9, one release per milestone |
| **0.10.0** | Milestone 10: Security and correctness pass (IPsec and SNMPv3 authentication, privilege levels, secret redaction, single-transaction firewall apply, firewall groups, OSPF/BGP route installation). **Breaks saved configurations.** |
| **0.10.1** | Milestone 10: System-wide RFC compliance pass (IKEv2 DH20/31, VRRP/VRRPv3, DHCPv4, SNMPv2c/v3, Syslog, DNS, IPv6 RA & DHCPv6-PD, SNTPv4, mDNS/SSDP, PPPoE/IPv6CP, NetFlow/IPFIX) and Web UI dynamic routing editing. |
| **0.11.0** | Milestone 11 (Conntrack Sync, ACMEv2 TLS, FQDN/schedule firewall, BFD & BGP policy, GRE/VTI/VXLAN tunnels, `.pcap`/traffic graphs, OSPFv3/MP-BGP IPv6, IGMP proxy/PIM-SM) + Milestone 12 hardening & runtime/kernel wiring items. |
| **0.11.1** | Large EDL `nf_tables` batch chunking, `spawn_blocking` offload, EDL deduplication, and Web UI navigation/page reorganization with collapsible sidebar sections. |
| **0.11.2** | 1s live CPU/memory System Monitor on Dashboard, Web UI candidate-config/modal-clear/commit-history diff fixes, and CI `smoke_test.sh` `SIGPIPE` fix. |
| **0.11.3** | Pure-Rust `ctnetlink` conntrack reader fallback (`show conntrack`, `conntrack-sync`, `netflow`, `metrics`, `qos`), `IP_FREEBIND` on `dns-forwarder` for VRRP VIPs, and automatic VRRP (`ip proto 112`) `input` rules. |
| **0.11.4** | OSPF DD slave final-ACK fix and OSPF area CLI completion. |
| **0.11.5** | GRE/VTI/VXLAN kernel modules bundled into the image; first pass at the duplicate `render_curly` blocks. |
| **0.11.6** | Virtual and zero-MAC links ignored during interface discovery; `IFLA_GRE_*` netlink attribute IDs corrected. |
| **0.12.0** | Fixes for the seven defects found reviewing 0.10.1 → 0.11.6: `render_curly` duplication, per-tunnel `esp-group` plus multi-tunnel IPsec traffic selectors, OSPFv3 default origination / interface re-scan / Interface IDs, persistent and `0600` ACME state, authenticated conntrack sync, dual-stack FQDN and EDL objects, and a struct-aware schema-reader check. **Breaks saved configurations:** `service conntrack-sync` will not commit without `secret` and `peer-address`, and a per-tunnel `esp-group` is refused. |
| **0.13.0** | Milestone 13: configurable SYN flood protection (`rate`/`burst`/`scope`), OSPFv2 & OSPFv3 two-pass DR/BDR election (`RFC 2328 §9.4`, `RFC 5340` + Network-LSA Transit SPF), BGP Unnumbered / Extended Next Hop (`RFC 8950`), BGP Graceful Restart (`RFC 4724`), BGP TCP MD5 (`RFC 2385`) & TCP-AO (`RFC 5925`), dual-stack IPv6 PBR (`ip -6 rule`), cross-session `commit-confirm` across CLI/SSH/API/Web UI, per-protocol `bramble-services` module split, and Web UI Bramble Orchid palette + Light/Dark theme switcher. |
| **0.14.0** | Milestone 14: Extended Open-Standard (RFC) Routing Suite — RIPng (`RFC 2080`), MLDv2 Proxy (`RFC 3810`/`4605`), PIM-SM BSR (`RFC 5059`), Babel (`RFC 8966`/`8967`/`9229`), IS-IS (`ISO 10589`/`RFC 1195`/`5308`/`5120`), RPKI-to-Router (`RFC 8210`/`6811`), BGP EVPN (`RFC 7432`/`8365`/`9136`), NHRP (`RFC 2332`), MPLS/LDP (`RFC 5036` + default image `mpls_*` kernel modules), RSVP-TE (`RFC 3209`), and Segment Routing SR-MPLS & SRv6 (`RFC 8402`/`8986`/`8754`) with full CLI/SSH, REST API, and Web UI parity. |
| **0.14.13 – 0.14.21** | Automated VirtualBox third-party RFC interop suite (`tests/vbox/test_suite.py`) covering Labs 1–22 against MikroTik RouterOS 7, FRR 10.3, and Debian clients; fixes across OSPFv2/OSPFv3 (`IPV6_CHECKSUM=12`, Master DD, staggered WaitTimer), RIPv2, VXLAN port 4789, Hairpin NAT, Babel HMAC, MPLS/LDP multicast, EVPN, RPKI, NHRP, PIM-BSR/MLDv2, RSVP-TE/SRv6, BGP MD5/GR/RFC 8950, and IPsec XFRM. |
| **0.14.26 – 0.14.31** | RouterOS-style live CLI syntax highlighting for console and SSH (`highlight.rs`), Web UI A/B `.tar.gz` firmware upload and reboot controls (`/api/v1/system/image`, `/api/v1/system/upgrade`, `/api/v1/system/reboot`), CI job timeouts, SNMPv3 SHA-256 and PPPoE client fixes, conntrack-sync rate-limit fix, OSPFv3 Link-LSA/default-originate fix, EDL `nf_tables` sets, and L2 bridge sysctls. |
| **0.14.33 – 0.14.34** | ACME `dns-01` (Cloudflare, DuckDNS, Generic Webhook + wildcard support) and `tls-alpn-01` (`RFC 8737`, `acme-tls/1`) with `docs/wiki/07-services/acme-tls.md`, ACME tokenless challenge and `TlsStream` large upload fixes, and 173/173 live command verification completed on ZimaBoard hardware (plus strongSwan multi-TS/rekey, legacy DH14 refusal, and L2 bridge verification). |
| **0.15.0** | Pre-1.0 Milestone 15 release: MikroTik-style staged port knocking (`AF_PACKET` stealth listener + `nf_tables` dynamic sets + DNAT/WAN-to-LAN support), default REST API HTTPS (ACME → static cert/key → persistent `/config/tls/` self-signed + `allow-insecure-http`), Ed25519 signed A/B upgrade bundles (`manifest.sig` + `scripts/sign_manifest.py`), forced first-login password rotation on seeded `admin`, auth rate limiting (console progressive delay + SSH/API IP lockout), persistent configuration audit log (`/config/audit.jsonl` + syslog), and conntrack-sync v3 ChaCha20-Poly1305 wire encryption. |
| **0.15.1** | Security & polish patch: SNMP community redaction in `show configuration commands` and audit diffs (`<redacted>`), persistent `/config/tls/` directory creation on first self-signed TLS generation, per-token random `jti` nonce (preventing same-second logout/re-login token collision), UTF-8-safe audit diff truncation, and `show conntrack-sync` v3 encryption status label. |
| **0.15.2** | Password-bound API tokens + `POST /api/v1/auth/logout` revocation, HTTP security headers (`nosniff`, `DENY`, `no-referrer`), SNMP v1/v2c community string redaction, multi-key Ed25519 rotation (`RELEASE_SIGNING_PUBKEYS`), and `v0.15.0` documentation audit. |
| **0.15.3** | Web UI 2-column modal grid CSS fix (`minmax(0, 1fr)` / `560px`) preventing horizontal overflow in the ACME TLS modal. |
| **0.15.4** | Web UI EDL / GeoIP / FQDN in-place edit fixes (delete old entry on rename/edit) and GeoIP `Refresh Hours` column + modal field. |
| **0.15.5** | Console (`rustyline`) and SSH `Tab` completion now displays aligned, syntax-highlighted option descriptions matching `?` help. |
| **0.15.6** | Fix `CompletionOption` owned description type for Console & SSH `Tab` completion build (`acb425b`). |
| **0.15.7** | Fix Web UI `openUserModal` `ReferenceError: cand is not defined` (Add/Edit User) and add `Force Password Change on Next Login` toggle. |
| **0.15.8** | Clean up Web UI IPsec ESP Group PFS dropdown (`disable`, `dh-group19 (ECP-256)`, `dh-group20 (ECP-384)`, `dh-group31 (X25519)`). |
| **0.15.9** | Dashboard Interface Traffic History defaults to `eth0`, places CPU/Memory & Traffic charts side-by-side, and scales SVGs full-width (`preserveAspectRatio="none"`). |
| **0.15.10** | Web UI: fix duplicate `Slot Slot A/B` labels on Firmware Update card/modal, fix checkbox stretching in modals, and redesign Firewall Rule modal into a `720px` side-by-side `Source → Destination` layout with collapsible advanced matchers. |
| **0.15.11** | CLI & Config: always render service `port` fields (`api`, `metrics`, `snmp`, `conntrack-sync`) in `show` / `show commands` even when matching defaults, and redact secrets in `show configuration json` and configure-mode `show json`. |
| **0.15.12** | Web UI: refine `720px` Firewall Policy Rule modal layout (`Rule #` next to `Description`, `From Zone`/`To Zone` inside Source/Destination cards, and `Action`/`Protocol`/`Schedule`/`Rate Limit`/`Log` inline along the bottom). |
| **0.15.13** | Web UI: add `Allow Insecure HTTP` option and HTTPS/HTTP status badge to Web UI / REST API settings modal and System summary card, and fix default port placeholder to `8080`. |
| **0.15.14** | Services: cache downloaded EDL, GeoIP/ASN, and DNS blocklist payloads across unrelated commits, honor per-entry `refresh_hours` timers and per-source retry backoff, and serialize `nf_tables` EDL/GeoIP set pushes. |
| **0.15.15** | Firewall & Web UI: cascade-delete referencing firewall policies when deleting a zone, prune empty policy maps on delete/validate, fix unchecking zone interfaces in edit modal, and move `.toast` out of the header into a floating bottom-right notification. |
| **0.15.16** | Web UI & API: group Firewall Policy Rules by zone pair with live `Packets`/`Bytes` stat columns and default-action counters, and add **Monitor > Live Traffic** (`GET /api/v1/traffic/live`) with live firewall log events, conntrack NAT/flow monitor, search, protocol filter, and pause/resume. |
| **0.15.17** | Firewall: add `disable` / `enable` support to firewall policy rules across config schema/CLI/render, dataplane plan compilation, and Web UI (one-click pause/play toggle + modal checkbox). |
| **0.15.18** | Firewall & Web UI: add VyOS-style CLI `rename firewall policy from <z> to <z> rule <old> to <new>`, `POST /api/v1/firewall/policy/reorder`, and drag-and-drop rule reordering within zone pairs in the Web UI. |
| **0.15.19** | Live Traffic & Syslog: load `nf_log_syslog` in OS image/init, enable always-on `NftLog` on all explicit and default-action firewall rules (removing per-rule `log enable|disable`), add colored Action pills to **Monitor > Live Traffic**, and tail `/dev/kmsg` firewall traffic events to configured remote syslog hosts in RFC 5424 `logfmt` (`app=firewall`). |
| **0.15.20** | Dataplane NAT fix: always create both `prerouting` and `postrouting` `type nat` base chains whenever any SNAT/DNAT/Hairpin rule is configured so Linux `nf_tables` registers the `NF_INET_PRE_ROUTING` NAT hook needed for reverse-SNAT (un-masquerading returning LAN→WAN replies). |
| **0.15.21** | DNS Blocklists: add per-URL entry counts, last updated timestamps, summary stats, and a **Force Update** button (`GET /api/v1/dns/blocklist`, `POST /api/v1/dns/blocklist/refresh`). |
| **0.15.22** | DNS Forwarder: add interface-based listening (`listen-interface <ifname>`) binding all assigned IPs on the interface, optional `note` labels on listen interfaces/addresses and upstream servers, CLI `show dns`, and separate **+ Listen Interface** / **+ Upstream** modals in the Web UI. |
| **0.15.23** | DNS Forwarder fix: offload `bramble_dataplane::query_interfaces` to `tokio::task::spawn_blocking` inside `run_dns_forwarder` so `listen-interface` resolution never panics with `Cannot start a runtime from within a runtime`. |
| **0.15.24** | Firewall protocols: add `esp` (50), `ah` (51), `gre` (47), `ospf` (89), `igmp` (2), `pim` (103), `vrrp` (112), `ipip` (4), `sit` (41), `sctp` (132), and numeric `0–255` IANA protocol support across dataplane, CLI validation/completion, Firewall Rule modal, and Live Traffic filter. |
| **0.15.25** | Config diff fix: include firewall policy rule and zone `description` lines in `render_commands()` so they appear in `show configuration commands` and Web UI **Uncommitted Diff**. |
| **0.15.26** | Web UI & Docs: add `@group` live autocomplete dropdown (with member previews and keyboard navigation) to Address and Port inputs in the Firewall Rule modal, and document Web UI `@group` usage in `docs/wiki/03-firewall-and-nat/zone-based-firewall.md`. |
| **0.15.27** | Web UI: fix DHCP pool and static mapping edit modals leaving duplicate entries on CIDR/name change and properly replace modified/cleared `dns-server`, `ntp-server`, `domain-name`, and `option` fields. |
| **0.15.28** | IPsec & NAT fixes: fix IKEv2 `IKE_AUTH` ESP PFS DH mismatch (which left the initiator stuck in `connecting` while responder was `up`), retry stale `connecting` SAs after 10s, and auto-bypass SNAT/masquerade in `postrouting` for enabled policy-based IPsec `(local_prefix → remote_prefix)` selectors. |
| **0.15.29** | IPsec XFRM & Web UI: fix Linux `xfrm.h` constants (`XFRM_MSG_FLUSHSA=28`, `XFRM_MSG_FLUSHPOLICY=29`, `XFRMA_ENCAP=4`), add kernel XFRM SA/policy dump (`Bytes In`/`Bytes Out` + live kernel SAs & policies) to `show vpn ipsec sa`, and add multi-tunnel `+ Add Tunnel` support to the Web UI **Edit IPsec Peer** modal. |
| **0.15.30** | Web UI: redesign **Edit IPsec Peer** modal into a `720px` side-by-side **Local ↔ Remote Peer** layout with aligned Local ↔ Remote multi-tunnel rows, Connection Type, and Description. |
| **0.15.31** | IPsec XFRM & Web UI: harden `NETLINK_XFRM` ACK/dump error handling (reject non-`NLMSG_ERROR` replies and surface `recv`/`NLMSG_ERROR` errors), log XFRM SA/policy installs, always show `Kernel XFRM SAs`/`Policies` counts or errors in `show vpn ipsec sa`, and add **Description** column to Web UI IPsec Site-to-Site Peers table. |
| **0.15.32** | IPsec XFRM fix: encode `0` (disabled) instead of `XFRM_INF` (`u64::MAX`, signed `-1`) for unused `*_expires_seconds` fields in `xfrm_lifetime_cfg`, fixing instant kernel timer expiration/deletion of newly installed XFRM SAs and policies. |
| **0.15.33** | Boot startup polish: wait for an active IPv4/IPv6 default route in `/proc/net/route` (up to 30s) before starting internet-dependent fetchers (DNS blocklists, NTP, EDL, GeoIP, FQDN, DDNS, ACME) to eliminate transient boot-time DNS lookup warnings while WAN DHCP settles. |
| **0.15.34** | Dataplane UAPI & firewall fixes: exclude IPsec tunnel traffic from `flowtable-offload` and filter flowtable devices to existing Ethernet links; fix hairpin DNAT `forward` rule missing `iifname` check; fix QoS `TCA_CAKE_*` / `TCA_HTB_RATE64`/`CEIL64` / `HTB_VER` UAPI constants; emit `IFLA_GRE_IFLAGS`/`OFLAGS` (`GRE_KEY`) for keyed GRE tunnels; fix `conntrack.rs` `0x3FFF` NLA mask & `recv` error handling; and flush both IPv4+IPv6 with timeout in `pbr::flush_conntrack`. |
| **0.15.35** | Tunnel & routing fixes: complete IPsec NAT-T (`UDP_ENCAP_ESPINUDP` sockopt, RFC 3948 Non-ESP marker on UDP 4500 sends, swapped inbound encap ports, NAT-T rekeys), unique per-peer XFRM `reqid`, mismatched IKE/ESP hash derivation & RFC 7296 §2.18 IKE rekey PRF fix; PPPoE kernel MTU & PAP/CHAP auth ordering; WireGuard `allowed-ips` kernel device routes & async endpoint DNS; and loose `rp_filter=2` + VTI `disable_policy=1` sysctls. |
| **0.15.36** | CI build/test fixes for `v0.15.34`–`v0.15.35`: update GRE NLA count unit test (`7` NLAs with `IFLAGS`/`OFLAGS`) and unwrap `Option<u32>` PPPoE MTU (`unwrap_or(1492)`). |
| **0.15.37** | Route-based IPsec VTI: add `vpn ipsec site-to-site peer <peer> vti bind <vtiN>` (schema, CLI/completion, render, Web UI selector & badge), emit `XFRMA_MARK` (`21`) on XFRM SAs/policies with wildcard `0.0.0.0/0 ↔ 0.0.0.0/0` selectors when VTI-bound, and include `interfaces.tunnel` in `addressable_interfaces` for OSPF/RIP over VTI/GRE/VXLAN. |
| **0.15.38** | CI build fix for `v0.15.37`: qualify `bramble_config::schema::TunnelEncap::Vti` in `bramble-services/src/ipsec.rs`. |
