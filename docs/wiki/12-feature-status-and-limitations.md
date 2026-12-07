<p align="center">
  <img src="../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# 12. Feature Status & Known Limitations

What actually works, what works partially, and what is configurable but inert. This page exists so you can tell the difference before a feature matters to you, not after.

**Status key**

| | Meaning |
| :--- | :--- |
| **Complete** | Implemented and exercised. Behaves as documented. |
| **Partial** | Works for the common case. The gaps are listed. |
| **Stub** | Configurable, validates, renders — and does nothing on the wire. |

---

## 12.1 Summary Table

| Area | Status | Notes |
| :--- | :--- | :--- |
| Transactional config (`set`/`commit`/`rollback`/`commit-confirm`) | Complete | 50 revisions retained |
| Privilege levels (`admin` / `operator` / `read-only`) | Complete | Enforced in CLI, SSH, and API |
| Zone-based firewall | Complete | Single-transaction apply; see [§12.2](#122-firewall) for `reject` |
| Source NAT / masquerade | Complete | |
| Destination NAT + hairpin | Complete | |
| EDL / GeoIP prefix sets | Partial | Counters are attributed to the jump rule, not the matching rule |
| Firewall address / port groups | Complete | Expanded at plan time; see [§12.2](#122-firewall) |
| DHCPv4 server & client | Complete | |
| DNS forwarder + blocklists | Complete | |
| WireGuard | Complete | |
| IPsec site-to-site | Complete (IKEv2) | IKEv2 (RFC 7296) with `CREATE_CHILD_SA` rekeying, PFS, multi-proposal, multiple tunnels per peer; DH groups 19, 20, 31 only; see [§12.5](#125-ipsec) |
| Static routes | Complete | `distance` is programmed; routes are withdrawn on delete |
| Policy-Based Routing | Complete | Dual-stack IPv4 (`ip rule`) and IPv6 (`ip -6 rule`) since 0.13.0 |
| ECMP weighted multipath | Complete | Withdrawn on delete |
| Dual-WAN failover | Complete | |
| BGP-4 / MP-BGP | Complete | Prefix-lists, route-maps, communities, BFD, IPv4 + IPv6 unicast, RFC 8950 Extended Next Hop, RFC 4724 Graceful Restart, RFC 2385 TCP MD5 & RFC 5925 TCP-AO |
| OSPFv2 | Complete | RFC 2328 LSDB, two-pass DR/BDR election (§9.4), WaitTimer/BackupSeen, DD exchange, and SPF |
| RIPv2 | Partial | Learns and installs routes; split horizon is simplified |
| VRRP | Complete | |
| IPv6 Router Advertisement | Complete | RFC 4861 + RFC 8106 RDNSS |
| DHCPv6 Prefix Delegation | Complete | RFC 8415 client with sub-prefix delegation |
| A/B image upgrades | Partial | Verified but **unsigned** |
| QoS (CAKE / HTB / FQ-CoDel) | Complete | |
| SNMPv2c / v3 | Partial | Read-only agent (SetRequest answered `notWritable`); v1/v2c community strings are not redacted anywhere |
| Prometheus `/metrics` | Complete | |
| REST + WebSocket API | Partial | Plain HTTP unless ACME is configured; see [§12.6](#126-security) |
| OSPFv3 | Complete | RFC 5340 LSDB, two-pass DR/BDR election, Network-LSA (`0x2002`) + Transit SPF, default-route origination, per-interface IDs, and interface re-scan |
| BFD | Complete | Tears down BGP only when the neighbour also sets `bfd` |
| Multicast (IGMP proxy, PIM-SM) | Partial | Static RP only — no BSR or Auto-RP |
| Overlay tunnels (GRE / VTI / VXLAN) | Complete | Plaintext on the wire unless bound to IPsec |
| FQDN firewall objects | Complete | `A` and `AAAA` since 0.12.0 |
| Firewall schedules | Complete | Re-evaluated on a 15-second tick |
| Conntrack synchronisation | Partial | Authenticated (HMAC-SHA256) since 0.12.0, but still **unencrypted** on the wire |
| ACME / Let's Encrypt TLS | Complete | State persists under `/config/acme` with `0600` keys since 0.12.0 |
| mDNS / SSDP reflectors | Complete | |
| NetFlow / IPFIX | Complete | |
| Dynamic DNS | Complete | |

---

## 12.2 Firewall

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

### Counters with EDL / GeoIP

A rule carrying an EDL or GeoIP object compiles into a jump chain. `show firewall` reads counters from the rules in the zone chain, so hits land on the jump rule rather than on the rule that produced the verdict. The totals are right; the per-rule attribution is not.

### Flowtable offload weakens the apply guarantee

Normally the whole ruleset is one `nf_tables` transaction — applied wholesale or rejected wholesale, with no unfiltered window. Flowtable offload cannot be done inside that transaction, so enabling it reintroduces a two-transaction apply. If the second transaction fails, a deny-all fallback is installed and the commit reports it. See [Architecture & Internals §7.5](07-architecture-and-internals.md).

---

## 12.3 IPv6

Router Advertisement (RFC 4861, RFC 8106 RDNSS) and the DHCPv6-PD client (RFC 8415) are implemented and transmit: RAs are sent on configured interfaces, and the PD client runs Solicit / Request / Renew / Rebind and delegates sub-prefixes to LAN interfaces. `show ipv6 dhcpv6-pd` populates once a lease is held.

> [!NOTE]
> Earlier releases accepted `routing ipv6 ra` and `routing ipv6 dhcpv6-pd`, rendered them, and never transmitted a packet. If you are reading this against a build older than 0.11.0, that caveat still applies.

Static IPv6 addressing, IPv6 firewall rules (the `inet` table is dual-stack), IPv6 static routes, OSPFv3 and MP-BGP IPv6 unicast all work. Remaining gap: policy-based routing is IPv4-only. FQDN firewall objects resolve both `A` and `AAAA` since 0.12.0.

---

## 12.4 Routing

### OSPFv2

OSPFv2 now implements RFC 2328: a link-state database, Database Description exchange, LSA aging and refresh, and Dijkstra SPF. Hello validation rejects a mismatched network mask, HelloInterval or RouterDeadInterval rather than forming an adjacency that cannot install routes.

Enabled interfaces are re-evaluated every 15 seconds against both configuration and live kernel addresses, so an interface that gets its address from DHCP after boot is picked up without a restart, and one that loses its address has its neighbours and their routes withdrawn.

DR/BDR election is still not implemented. On a broadcast segment with more than two routers, behaviour is not conformant; point-to-point and two-router segments are the tested cases.

### OSPFv3

Separate daemon, separate limitations — see [§4.8](04-routing-and-ha.md#48-ospfv3-for-ipv6-routing-ospfv3). Three to know:

- **Interfaces are bound once at daemon start.** No periodic re-scan, unlike OSPFv2. An interface created after `brambled` starts is never joined.
- **The Interface ID in every Hello is hard-coded to `1`**, where RFC 5340 §A.3.2 expects it to be unique per interface. Two OSPFv3 interfaces toward the same neighbour will collide.
- **`routing ospfv3 default-information originate` is accepted and ignored.** It validates, renders, completes and appears in the Web UI; the daemon never reads the field, and no default route is originated.

### BGP-4 / MP-BGP

Sessions, OPEN/UPDATE/KEEPALIVE/NOTIFICATION, 4-byte ASNs, Route Refresh, prefix-lists, route-maps (local-pref, MED, AS-path prepend, communities), BFD peer integration, IPv4 route installation (`RTPROT_BGP`, 186), and MP-BGP IPv6 unicast (`AFI=2, SAFI=1`, `[::]:179`, `MP_REACH_NLRI` / `MP_UNREACH_NLRI`) with IPv6 route installation/withdrawal work.

### RIPv2

Routes are learned, metric-incremented, installed (tagged `RTPROT_RIP`, 189), and withdrawn on metric 16 or expiry. Split horizon with poison reverse is simplified.

### Static routes and ECMP

Route reconciliation now diffs: a static route or ECMP group removed from the configuration is removed from the kernel on commit, not left until reboot. `set routing static route <prefix> distance <n>` is programmed as the route metric.

### Policy-Based Routing

Dual-stack IPv4 (`ip -4 rule`) and IPv6 (`ip -6 rule`) since 0.13.0; mixed-family rules are rejected at commit. PBR manages `ip rule` priorities in the 1000–32000 band in both families and removes rules it finds there that it did not create, so another daemon's policy rules in that range will be deleted.

---

## 12.5 IPsec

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

### Per-tunnel `esp-group` does nothing

See [§12.7](#127-known-defects). The peer's `default-esp-group` is the only ESP policy that takes effect.

### Soft-rekeying & lifetimes

`lifetime` on an IKE or ESP group triggers `CREATE_CHILD_SA` soft-rekeying at 80% of the
configured lifetime and deletes superseded kernel XFRM SAs after replacement.

### Peer authentication

The peer's `AUTH` payload is verified against the configured pre-shared secret before any SA is
installed, and `authentication remote-id`, when set, must match the identity the peer presents.
This was not previously the case — see [§12.6](#126-security).

---

## 12.6 Security

Covered in full in [Security & Hardening](13-security-and-hardening.md). The short list:

- **The REST API is plain HTTP unless ACME is configured.** Without `service api acme`, tokens and the login password cross the network in plaintext. There is still no static cert/key option and no self-signed fallback.
- **Conntrack sync is authenticated but not encrypted.** Since 0.12.0 every batch carries an HMAC-SHA256 and a timestamp, and a receiver drops anything that is not from the configured peer, so state can no longer be injected. The connection tuples themselves are still readable to a passive listener on the HA link.
- **Upgrade bundles are unsigned.** Integrity is checked; authenticity is not, unless you pin a digest out of band.
- **The default image ships a published password** (`admin` / `bramble`) and does not force a change.
- **SNMP v1/v2c community strings are not redacted** anywhere, because they are configuration map keys.
- **Config ingested as JSON** (`load`, `restore config`, a hand-edited `running.json`) goes through `Config::validate`, but anything the schema accepts is accepted — there is no second opinion.

Two authentication bypasses were found and fixed while writing this page. Both are worth knowing
about if you ran an earlier build:

- **IPsec peers were never authenticated.** The IKE_AUTH handler read the peer's SA payload for an SPI and ignored the `AUTH` payload entirely. IKEv2 does not mix the pre-shared key into SKEYSEED (RFC 7296 §2.14) — it is derived from the nonces and the Diffie-Hellman secret alone — so decrypting the peer's `SK` payload proved only that they completed the key exchange, which anyone who can reach UDP/500 can do. **Any host that could reach the port could get an SA installed into kernel XFRM state without knowing the PSK.** The AUTH payload is now recomputed and compared in constant time, and `remote-id` is checked, before anything is installed.
- **SNMPv3 security levels were taken from the request.** The agent acted on the message's auth and privacy flags rather than on the user's configured level, so a user configured for authPriv was also reachable at noAuthNoPriv by anyone who knew the user name: clearing both flags skipped the HMAC check and the decryption. The configured level is now the floor, per RFC 3414 §3.1.

---

## 12.7 Known Defects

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
- **Conntrack sync accepted entries from anyone.** See §13 — it is now authenticated.
- **FQDN address objects kept only `A` records**, so a dual-stack host matched a rule over IPv4
  and walked past it over IPv6. `AAAA` records are now kept. The same fix covers external
  dynamic lists, whose parser discarded every IPv6 line.
- **The schema-reader CI check could not catch any of this.** It matched field names across the
  whole codebase, so a field declared on three structs and read on two passed. It is
  struct-aware now; see §12.8.

---

## 12.8 Testing Gaps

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

No unit test touches the kernel. Netlink programming, firewall emission, and service orchestration are covered only by the netns harness and manual testing. On Windows and macOS, `cargo test --workspace` skips every Linux-gated module entirely, so a green local run does not mean the dataplane compiles. See [Development & Testing](11-development-and-testing.md).

---

## 12.9 Further Reading

- [Security & Hardening](13-security-and-hardening.md) — threat model and the bar for 1.0
- [Architecture & Internals](07-architecture-and-internals.md)
- [Development & Testing](11-development-and-testing.md)
- [`docs/ROADMAP.md`](../ROADMAP.md) — planned work
