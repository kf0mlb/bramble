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
| IPsec site-to-site | Complete (IKEv2) | IKEv2 (RFC 7296) with `CREATE_CHILD_SA` rekeying, PFS, multi-proposal; DH groups 19, 20, 31 only; see [§12.5](#125-ipsec) |
| Static routes | Partial | `distance` is accepted and ignored; routes are not withdrawn on delete |
| Policy-Based Routing | Partial | IPv4 only; see [§12.4](#124-routing) |
| ECMP weighted multipath | Partial | Not withdrawn on delete |
| Dual-WAN failover | Complete | |
| BGP-4 | Partial | Sessions and route installation work; no policy engine |
| OSPFv2 | Partial | Hello/adjacency and a simplified flood; **not** RFC 2328 |
| RIPv2 | Partial | Learns and installs routes; split horizon is simplified |
| VRRP | Complete | |
| IPv6 Router Advertisement | **Stub** | Nothing is sent |
| DHCPv6 Prefix Delegation | **Stub** | Nothing is sent |
| A/B image upgrades | Partial | Verified but **unsigned** |
| QoS (CAKE / HTB / FQ-CoDel) | Complete | |
| SNMPv2c / v3 | Partial | Read-only agent; v1/v2c community strings are not redacted anywhere |
| Prometheus `/metrics` | Complete | |
| REST + WebSocket API | Partial | **Plain HTTP only** |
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

### `action reject` behaves as `drop`

The compiler maps both `drop` and `reject` to the `nf_tables` `drop` verdict. A rejected packet is silently discarded; no ICMP unreachable or TCP RST is generated. Configuration using `reject` is accepted and does block traffic — it just does not announce the block. Use `drop` until this is implemented, so the configuration says what happens.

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

> [!CAUTION]
> **Router Advertisement and DHCPv6 Prefix Delegation are not implemented.** `routing ipv6 ra` and `routing ipv6 dhcpv6-pd` validate, render, and complete, and the encoders exist — but no packet is ever transmitted. Clients on an interface configured for RA receive no SLAAC prefix and no RDNSS; no prefix is ever delegated, and `show ipv6 dhcpv6-pd` stays empty.
>
> `brambled` now logs a `warning` naming the configured interfaces at startup rather than a success banner. If you configured IPv6 and saw "IPv6 services started", that was an older build telling you something untrue.

Static IPv6 addressing, IPv6 firewall rules (the `inet` table is dual-stack), and IPv6 static routes all work. It is autoconfiguration that is missing.

---

## 12.4 Routing

### OSPFv2 is not RFC 2328

What works: raw `IPPROTO_OSPF` sockets, `224.0.0.5` multicast, Hello exchange, the Init → 2-Way neighbour state machine, dead-interval aging, and a simplified flood that installs learned stub networks.

What does not exist: a proper link-state database, DR/BDR election, Database Description exchange, LSA aging and refresh, and Dijkstra SPF. Adjacencies reach a state labelled `Full` after a flood is received, which is not the RFC's definition of Full.

Consequences: Bramble will form adjacencies with another Bramble and exchange reachability. It will **not** interoperate correctly with a conformant OSPF speaker in a non-trivial topology, and it will not converge correctly around a failure that requires recomputing a shortest-path tree. Treat OSPF as a lab feature. A full RFC 2328 implementation is the goal — see [the roadmap](../ROADMAP.md).

One part of that gap bites earlier than the rest. RFC 2328 §10.5 requires a received Hello to be rejected when its network mask, HelloInterval or RouterDeadInterval disagree with the receiving interface's; Bramble checks only the area ID. Two routers on one wire in different subnets will therefore reach 2-Way and then fail to install each other's routes, because the next hop is not on a connected subnet — a more confusing failure than refusing the adjacency outright would be. Keep every router on a segment in the same subnet.

### BGP-4 / MP-BGP

Sessions, OPEN/UPDATE/KEEPALIVE/NOTIFICATION, 4-byte ASNs, Route Refresh, prefix-lists, route-maps (local-pref, MED, AS-path prepend, communities), BFD peer integration, and IPv4 route installation (tagged `RTPROT_BGP`, 186) with withdrawal on teardown work. MP-BGP IPv6 unicast (`AFI=2, SAFI=1`, `MP_REACH_NLRI` / `MP_UNREACH_NLRI`) codecs and capability negotiation are implemented; end-to-end IPv6 NLRI session installation is tracked for runtime completion.

### RIPv2

Routes are learned, metric-incremented, installed (tagged `RTPROT_RIP`, 189), and withdrawn on metric 16 or expiry. Split horizon with poison reverse is simplified.

### Static routes and ECMP are not withdrawn

Deleting a static route or an ECMP group from the configuration removes it from the candidate and from `show configuration`, but the kernel route stays until reboot. Reconciliation adds and replaces; it does not diff and delete. **Deleting a route does not stop traffic following it.** Reboot to clear, or add the route back and change it rather than deleting it.

`set protocols static route <prefix> distance <n>` is accepted and stored but never programmed; every static route lands at the kernel default metric.

### Policy-Based Routing

IPv4 only — an IPv6 PBR rule is accepted and never programmed. PBR also manages `ip rule` priorities in the 1000–32000 band and removes rules it finds there that it did not create, so another daemon's policy rules in that range will be deleted.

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

- **No TLS on the REST API.** Tokens and the login password cross the network in plaintext.
- **Upgrade bundles are unsigned.** Integrity is checked; authenticity is not, unless you pin a digest out of band.
- **The default image ships a published password** (`admin` / `bramble`) and does not force a change.
- **SNMP v1/v2c community strings are not redacted** anywhere, because they are configuration map keys.
- **Config ingested as JSON** (`load`, `restore config`, a hand-edited `running.json`) goes through `Config::validate`, but anything the schema accepts is accepted — there is no second opinion.

Two authentication bypasses were found and fixed while writing this page. Both are worth knowing
about if you ran an earlier build:

- **IPsec peers were never authenticated.** The IKE_AUTH handler read the peer's SA payload for an SPI and ignored the `AUTH` payload entirely. IKEv2 does not mix the pre-shared key into SKEYSEED (RFC 7296 §2.14) — it is derived from the nonces and the Diffie-Hellman secret alone — so decrypting the peer's `SK` payload proved only that they completed the key exchange, which anyone who can reach UDP/500 can do. **Any host that could reach the port could get an SA installed into kernel XFRM state without knowing the PSK.** The AUTH payload is now recomputed and compared in constant time, and `remote-id` is checked, before anything is installed.
- **SNMPv3 security levels were taken from the request.** The agent acted on the message's auth and privacy flags rather than on the user's configured level, so a user configured for authPriv was also reachable at noAuthNoPriv by anyone who knew the user name: clearing both flags skipped the HMAC check and the decryption. The configured level is now the floor, per RFC 3414 §3.1.

---

## 12.7 Testing Gaps

No unit test touches the kernel. Netlink programming, firewall emission, and service orchestration are covered only by the netns harness and manual testing. On Windows and macOS, `cargo test --workspace` skips every Linux-gated module entirely, so a green local run does not mean the dataplane compiles. See [Development & Testing](11-development-and-testing.md).

---

## 12.8 Further Reading

- [Security & Hardening](13-security-and-hardening.md) — threat model and the bar for 1.0
- [Architecture & Internals](07-architecture-and-internals.md)
- [Development & Testing](11-development-and-testing.md)
- [`docs/ROADMAP.md`](../ROADMAP.md) — planned work
