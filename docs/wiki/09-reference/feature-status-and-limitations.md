<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# Feature Status & Known Limitations

What actually works, what works partially, and what is configurable but inert. This page exists so you can tell the difference before a feature matters to you, not after.

**Status key**

| | Meaning |
| :--- | :--- |
| **Complete** | Implemented and exercised. Behaves as documented. |
| **Partial** | Works for the common case. The gaps are listed. |
| **Stub** | Configurable, validates, renders — and does nothing on the wire. |

---

## Summary Table

| Area | Status | Notes |
| :--- | :--- | :--- |
| Transactional config (`set`/`commit`/`rollback`/`commit-confirm`) | Complete | 50 revisions retained; cross-session `commit-confirm` across CLI, SSH, and Web UI; RouterOS-style live syntax highlighting |
| Privilege levels (`admin` / `operator` / `read-only`) | Complete | Enforced in CLI, SSH, and API |
| Zone-based firewall | Complete | Single-transaction apply; see [Firewall](#firewall) for `reject` |
| Source NAT / masquerade | Complete | |
| Destination NAT + hairpin | Complete | |
| EDL / GeoIP prefix sets | Complete | Dual-stack IPv4/IPv6 sets; per-rule counters attach to the final verdict rule |
| Firewall address / port groups | Complete | Expanded at plan time; see [Firewall](#firewall) |
| DHCPv4 server & client | Complete | |
| DNS forwarder + blocklists | Complete | |
| WireGuard | Complete | |
| IPsec site-to-site | Complete (IKEv2) | IKEv2 (RFC 7296) with `CREATE_CHILD_SA` rekeying, PFS, multi-proposal, multiple tunnels per peer; DH groups 19, 20, 31 only; see [IPsec](#ipsec) |
| Static routes | Complete | `distance` is programmed; routes are withdrawn on delete |
| Policy-Based Routing | Complete | Dual-stack IPv4 (`ip rule`) and IPv6 (`ip -6 rule`) since 0.13.0 |
| ECMP weighted multipath | Complete | Withdrawn on delete |
| Dual-WAN failover | Complete | |
| BGP-4 / MP-BGP | Complete | Prefix-lists, route-maps, communities, BFD, IPv4 + IPv6 unicast, RFC 8950 Extended Next Hop, RFC 4724 Graceful Restart, RFC 2385 TCP MD5 & RFC 5925 TCP-AO, EVPN (RFC 7432/8365), RPKI/RTR (RFC 8210) |
| OSPFv2 | Complete | RFC 2328 LSDB, two-pass DR/BDR election (§9.4), WaitTimer/BackupSeen, DD exchange, and SPF |
| RIPv2 / RIPng | Complete | RIPv2 (RFC 2453) and RIPng (RFC 2080) verified against RouterOS 7 & FRR 10.3 |
| Babel / IS-IS | Complete | Babel (RFC 8966/8967/9229) and IS-IS (ISO 10589/RFC 1195/5308/5120) |
| MPLS / LDP / RSVP-TE / SR | Complete | MPLS/LDP (RFC 5036), RSVP-TE (RFC 3209), SR-MPLS & SRv6 (RFC 8402/8986/8754); `mpls_*` modules bundled in default image |
| NHRP | Complete | RFC 2332 dynamic multipoint GRE/IPsec overlays |
| VRRP | Complete | |
| IPv6 Router Advertisement | Complete | RFC 4861 + RFC 8106 RDNSS |
| DHCPv6 Prefix Delegation | Complete | RFC 8415 client with sub-prefix delegation |
| A/B image upgrades | Complete | CLI & Web UI `.tar.gz` upload + reboot; Ed25519 `manifest.sig` verified against embedded `RELEASE_SIGNING_PUBKEYS` (`allow-unsigned` dev override) |
| QoS (CAKE / HTB / FQ-CoDel) | Complete | |
| SNMPv2c / v3 | Complete (read-only) | Read-only agent (`SetRequest` answered `notWritable`); v1/v2c community strings redacted in `Config::redacted()` and `render_curly` |
| Prometheus `/metrics` | Complete | |
| REST + WebSocket API | Complete | HTTPS by default (ACME → static cert/key → persistent `/config/tls/` self-signed; `allow-insecure-http` opt-in), password-bound tokens + `/api/v1/auth/logout`, defensive HTTP headers |
| OSPFv3 | Complete | RFC 5340 LSDB, two-pass DR/BDR election, Network-LSA (`0x2002`) + Transit SPF, default-route origination, per-interface IDs, and interface re-scan |
| BFD | Complete | Tears down BGP only when the neighbour also sets `bfd` |
| Multicast (IGMP/MLDv2 proxy, PIM-SM) | Complete | IGMPv2/v3 & MLDv2 proxy (`RFC 3810`/`4605`), PIM-SM with static RP and BSR dynamic RP discovery (`RFC 5059`) |
| Overlay tunnels (GRE / VTI / VXLAN) | Complete | Plaintext on the wire unless bound to IPsec |
| FQDN firewall objects | Complete | `A` and `AAAA` since 0.12.0 |
| Firewall schedules | Complete | Re-evaluated on a 15-second tick |
| Staged port knocking | Complete | Pure-Rust `AF_PACKET` stealth listener + `nf_tables` dynamic allowlist (`IPv4`/`IPv6`, TCP SYN & UDP, optional close-sequence) |
| Conntrack synchronisation | Complete | v3 ChaCha20-Poly1305 wire encryption + authentication by default (`encryption enable\|disable`); v2 HMAC-only optional |
| ACME / Let's Encrypt TLS | Complete | `http-01`, `dns-01` (Cloudflare, DuckDNS, Webhook + wildcards), and `tls-alpn-01` (`RFC 8737`); state persists under `/config/acme` with `0600` keys; see [ACME TLS Guide](../07-services/acme-tls.md) |
| mDNS / SSDP reflectors | Complete | |
| NetFlow / IPFIX | Complete | |
| Dynamic DNS | Complete | |

---

## Firewall

### Port matching now requires a protocol

A rule that matches a port must set `protocol`. The compiler reads the UDP header for `protocol udp`, the TCP header for `protocol tcp`, and expands `protocol tcp_udp` plus multiple ports into one `nf_tables` rule per combination. Source ports, destination ports, and `<start>-<end>` ranges are all honoured.

```
set firewall policies lan local rule 30 protocol udp
set firewall policies lan local rule 30 destination port 53
set firewall policies lan local rule 30 action accept
```

A rule that sets a port with no protocol is **rejected at commit** with a message saying so, rather than being silently compiled as a TCP match.

> [!NOTE]
> This was previously wrong: every policy rule emitted a TCP port match regardless of `protocol`, only the first configured port was used, source ports were ignored, and a port range aborted the whole apply. If you worked around it by setting `protocol tcp` on a UDP rule, undo that.

### `action reject` now sends ICMP

`action reject` compiles to the `nf_tables` reject verdict with ICMP *admin-prohibited*, not to a silent drop. `action drop` still discards without reply. If you previously worked around this by using `drop` where you meant `reject`, the configuration will now behave as written.

### `wan` is a special zone name

Two behaviours key off the literal zone name `wan`, case-insensitively:

- **Bogon/martian protection** applies to interfaces in a zone named `wan`.
- **Hairpin NAT** masquerades back onto interfaces in zones *not* named `wan`.

Name your internet-facing zone `wan`. A zone called `internet` or `uplink` will not get bogon filtering, and hairpin NAT will treat it as a LAN.

### Flowtable offload weakens the apply guarantee

Normally the whole ruleset is one `nf_tables` transaction — applied wholesale or rejected wholesale, with no unfiltered window. Flowtable offload cannot be done inside that transaction, so enabling it reintroduces a two-transaction apply. If the second transaction fails, a deny-all fallback is installed and the commit reports it. See [Architecture & Internals](architecture-and-internals.md#dataplane-reconciliation--inet-bramble).

---

## IPv6

Router Advertisement (RFC 4861, RFC 8106 RDNSS) and the DHCPv6-PD client (RFC 8415) are implemented and transmit: RAs are sent on configured interfaces, and the PD client runs Solicit / Request / Renew / Rebind and delegates sub-prefixes to LAN interfaces. `show ipv6 dhcpv6-pd` populates once a lease is held.

> [!NOTE]
> Earlier releases accepted `routing ipv6 ra` and `routing ipv6 dhcpv6-pd`, rendered them, and never transmitted a packet. If you are reading this against a build older than 0.11.0, that caveat still applies.

Static IPv6 addressing, IPv6 firewall rules (the `inet` table is dual-stack), IPv6 static routes, IPv6 PBR (`ip -6 rule`, since 0.13.0), OSPFv3, MP-BGP IPv6 unicast, RIPng, Babel, IS-IS IPv6, MLDv2 proxy, SRv6, and dual-stack `A`/`AAAA` FQDN firewall objects all work.

---

## Routing

### OSPFv2

OSPFv2 implements RFC 2328: a link-state database, two-pass DR/BDR election (§9.4) with WaitTimer/BackupSeen on multi-router broadcast segments, Database Description exchange, LSA aging and refresh, and Dijkstra SPF. Hello validation rejects a mismatched network mask, HelloInterval or RouterDeadInterval rather than forming an adjacency that cannot install routes.

Enabled interfaces are re-evaluated every 15 seconds against both configuration and live kernel addresses, so an interface that gets its address from DHCP after boot is picked up without a restart, and one that loses its address has its neighbours and their routes withdrawn.

### OSPFv3

OSPFv3 implements RFC 5340: LSDB, two-pass DR/BDR election, Network-LSA (`0x2002`) + Transit SPF, Link-LSA, `default-information originate` (`::/0` AS-External-LSA), per-interface kernel ifindex Interface IDs, and periodic `ff02::5` interface re-scans. Verified in 3-router DR/BDR interop against FRR 10.3 and RouterOS 7 ([Lab 22](../../labs/lab_22_ospf_3router_dr_bdr.md)).

### BGP-4 / MP-BGP

Sessions, OPEN/UPDATE/KEEPALIVE/NOTIFICATION, 4-byte ASNs, Route Refresh, prefix-lists, route-maps (local-pref, MED, AS-path prepend, communities), BFD peer integration, IPv4 route installation (`RTPROT_BGP`, 186), and MP-BGP IPv6 unicast (`AFI=2, SAFI=1`, `[::]:179`, `MP_REACH_NLRI` / `MP_UNREACH_NLRI`) with IPv6 route installation/withdrawal work.

### RIPv2

Routes are learned, metric-incremented, installed (tagged `RTPROT_RIP`, 189), and withdrawn on metric 16 or expiry. Split horizon with poison reverse is simplified.

### Static routes and ECMP

Route reconciliation now diffs: a static route or ECMP group removed from the configuration is removed from the kernel on commit, not left until reboot. `set routing static route <prefix> distance <n>` is programmed as the route metric.

### Policy-Based Routing

Dual-stack IPv4 (`ip -4 rule`) and IPv6 (`ip -6 rule`) since 0.13.0; mixed-family rules are rejected at commit. PBR manages `ip rule` priorities in the 1000–32000 band in both families and removes rules it finds there that it did not create, so another daemon's policy rules in that range will be deleted.

---

## IPsec

Bramble implements RFC 7296 **IKEv2** with `IKE_SA_INIT`, `IKE_AUTH` PSK verification,
multi-proposal negotiation, `CREATE_CHILD_SA` soft-rekeying (at 80% of `lifetime` for both
IKE_SA and CHILD_SA), PFS (`enable`, `dh-group19`, `dh-group20`, `dh-group31`), and encrypted
`INFORMATIONAL` DPD replies.

Two legacy capabilities are intentionally omitted and refused at `commit`:

| Setting | What happens & why |
| :--- | :--- |
| `key-exchange ikev1` | **Refused.** IKEv1 (RFC 2408 / RFC 2409) was formally deprecated by the IETF in RFC 9395 and carries legacy state-machine and PSK-exposure weaknesses. Bramble is IKEv2-only. |
| `dh-group 14` / `pfs dh-group14` | **Refused.** Bramble's pure-Rust cryptographic primitives are built on `ring`, which provides constant-time `ECDH_P256` (group 19), `ECDH_P384` (group 20), and `X25519` (group 31). `ring` does not provide finite-field MODP Diffie-Hellman (DH14 / 2048-bit MODP), which also requires much larger keys for equivalent security. |

Two defaults changed with this: a new IKE proposal defaults to `dh-group 19` (was `14`) and a
new ESP group to `pfs disable` (was `dh-group14`). **A saved configuration that set the old
values will fail to commit after upgrading** — change the two lines and re-commit.

Per-tunnel `esp-group` overrides are also refused at `commit` (all tunnels of a peer share one
CHILD_SA and use `default-esp-group`; all configured tunnels are carried in the traffic-selector
payloads and installed into XFRM).

### Soft-rekeying & lifetimes

`lifetime` on an IKE or ESP group triggers `CREATE_CHILD_SA` soft-rekeying at 80% of the
configured lifetime and deletes superseded kernel XFRM SAs after replacement.

### Peer authentication

The peer's `AUTH` payload is verified against the configured pre-shared secret before any SA is
installed, and `authentication remote-id`, when set, must match the identity the peer presents.
This was not previously the case — see [Security](#security).

---

## Security

Covered in full in [Security & Hardening](security-and-hardening.md). Since **`v0.15.0`**, all Milestone 15 production-readiness controls are in place:

- **HTTPS by default on the REST API & Web UI:** Uses ACMEv2 → static `tls cert`/`key` → auto-generated persistent self-signed ECDSA P-256 cert under `/config/tls/`. Plain HTTP requires explicit `allow-insecure-http true`. Bearer tokens are bound to the user's password hash (invalidated on password change) and revocable via `POST /api/v1/auth/logout`.
- **Ed25519-signed A/B upgrade bundles:** Verified via `manifest.sig` against embedded `RELEASE_SIGNING_PUBKEYS`; unsigned bundles require explicit `allow-unsigned`.
- **Forced first-login password rotation:** Seeded `admin` / `bramble` images require password change across console, SSH (`passwd`), REST API (`/api/v1/auth/change-password`), and Web UI before other commands or routes work.
- **Auth rate limiting & lockout + audit log:** Progressive 1–5s delay on physical console (no permanent lockout), IP lockout on SSH and REST API (`show/clear system auth-lockouts`), and persistent per-commit/rollback attribution in `/config/audit.jsonl` + RFC 5424 syslog (`show system audit`).
- **Conntrack sync v3 encryption:** Encrypted and authenticated with ChaCha20-Poly1305 by default (`service conntrack-sync encryption enable|disable`).
- **All stored credentials redacted** on read paths, including SNMP v1/v2c community strings (`<redacted-N>`).
- **Physical-access items (post-1.0):** Secure Boot and `/config` encryption at rest remain out of scope for 1.0 (see [Threat Model](security-and-hardening.md#threat-model)).

Two authentication bypasses were found and fixed while writing this page. Both are worth knowing
about if you ran an earlier build:

- **IPsec peers were never authenticated.** The IKE_AUTH handler read the peer's SA payload for an SPI and ignored the `AUTH` payload entirely. IKEv2 does not mix the pre-shared key into SKEYSEED (RFC 7296 §2.14) — it is derived from the nonces and the Diffie-Hellman secret alone — so decrypting the peer's `SK` payload proved only that they completed the key exchange, which anyone who can reach UDP/500 can do. **Any host that could reach the port could get an SA installed into kernel XFRM state without knowing the PSK.** The AUTH payload is now recomputed and compared in constant time, and `remote-id` is checked, before anything is installed.
- **SNMPv3 security levels were taken from the request.** The agent acted on the message's auth and privacy flags rather than on the user's configured level, so a user configured for authPriv was also reachable at noAuthNoPriv by anyone who knew the user name: clearing both flags skipped the HMAC check and the decryption. The configured level is now the floor, per RFC 3414 §3.1.

---

## Known Defects

Each is a setting the CLI accepts, renders and completes, or output the box produces, that does
not match what actually happens. The 0.11.6 list was cleared in 0.12.0; what follows is what is
still open.

### Multicast and conntrack-sync interact badly on a shared segment

`service conntrack-sync` defaults to the multicast group `225.0.0.50` when `peer-address` is
unset, but a commit now requires `peer-address` (the receiver drops anything from another
source). The multicast default is therefore unreachable in practice. It is kept only so an
existing `running.json` still parses; set `peer-address` explicitly.

---

## Fixed in 0.12.0

Listed here because the previous release documented them as current behaviour.

- **`show configuration` repeated BFD, prefix-lists and route-maps.** `render_curly` emitted
  each block four times. Fixed, along with a second defect it was masking: the `routing`
  section gate never tested those three objects, so a config holding only them rendered no
  `routing` block at all.
- **Per-tunnel `esp-group` was ignored.** Every tunnel of a peer rides one CHILD_SA and so one
  ESP cipher suite; the override could never have worked. `Config::validate` now refuses it and
  points at `default-esp-group`, and it is gone from tab completion. Fixing it surfaced a
  larger one: a peer's CHILD_SA proposed only `tunnel 1` as its traffic selector and installed
  an XFRM policy only for that pair, so every tunnel after the first was accepted, rendered and
  listed by `show vpn ipsec` while carrying nothing. All tunnels now reach both.
- **`routing ospfv3 default-information originate` was ignored.** It now originates an
  AS-External-LSA (RFC 5340 §A.4.7) for `::/0`, and a receiving Bramble installs the default
  toward the lowest-metric originator.
- **OSPFv3 bound interfaces once at start-up.** An interface appearing later never joined
  `ff02::5`, so its neighbour's hellos never arrived. The join is now re-checked every hello
  tick. The Interface ID in hellos was also hard-coded to `1`; it is the kernel ifindex now, so
  it is unique per interface as RFC 5340 §A.3.2 requires, and neighbour IDs are echoed rather
  than assumed.
- **ACME state did not survive a reboot.** `state_dir` now defaults to `/config/acme`, the only
  partition that persists. The account key and `key.pem` are written `0600` into a `0700`
  directory instead of world-readable.
- **Conntrack sync accepted entries from anyone.** See [Security & Hardening](security-and-hardening.md) — it is now authenticated.
- **FQDN address objects kept only `A` records**, so a dual-stack host matched a rule over IPv4
  and walked past it over IPv6. `AAAA` records are now kept. The same fix covers external
  dynamic lists, whose parser discarded every IPv6 line.
- **The schema-reader CI check could not catch any of this.** It matched field names across the
  whole codebase, so a field declared on three structs and read on two passed. It is
  struct-aware now; see [Testing Gaps](#testing-gaps).

---

## Testing Gaps

`scripts/check_schema_readers.py` runs in CI and fails the build when a field in
`schema.rs` has no reader outside `bramble-config` — the guard against settings that are
accepted, stored and rendered, and then quietly ignored.

It is struct-aware: a leaf `S.f` counts as read only when one reader file mentions both `.f`
and a field name that *holds* an `S`, so `OspfConfig`, `Ospfv3Config` and `RipConfig` each need
their own reader for `default_information_originate`. The earlier name-only version reported
every field covered while OSPFv3 read none of it.

Know what it does not prove. It cannot tell which branch of a module that handles two structs
does the reading, and a field pinned by `apply_set` to a single value has no reader by
construction — those are listed in `ALLOW_PINNED_FIELDS` with the reason. A green run means no
setting is wired to nothing; it does not mean a setting behaves as documented.

No unit test touches the kernel. Netlink programming, firewall emission, and service orchestration are exercised by the `ip netns` CI smoke harness, the 22-lab VirtualBox third-party RFC interop suite (`tests/vbox/test_suite.py` against RouterOS 7, FRR 10.3, and strongSwan), and 173/173 live command verifications on ZimaBoard hardware. On Windows and macOS, `cargo test --workspace` skips every Linux-gated module entirely, so a green local run does not mean the dataplane compiles. See [Development & Testing](development-and-testing.md).

---

## Further Reading

- [Security & Hardening](security-and-hardening.md) — threat model and the bar for 1.0
- [Architecture & Internals](architecture-and-internals.md)
- [Development & Testing](development-and-testing.md)
- [`docs/ROADMAP.md`](../../ROADMAP.md) — planned work
