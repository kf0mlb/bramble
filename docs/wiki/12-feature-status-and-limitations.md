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
| DHCPv4 server & client | Complete | |
| DNS forwarder + blocklists | Complete | |
| WireGuard | Complete | |
| IPsec IKEv1/IKEv2 site-to-site | Partial | |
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
| SNMPv2c / v3 | Partial | v1/v2c community strings are not redacted anywhere |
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

### BGP-4

Sessions, OPEN/UPDATE/KEEPALIVE/NOTIFICATION, and route installation (tagged `RTPROT_BGP`, 186) with withdrawal on teardown all work. There is no route-map or policy engine: no prefix lists, no AS-path filtering, no local-pref or MED manipulation. Everything received is accepted; everything configured as a network is advertised.

### RIPv2

Routes are learned, metric-incremented, installed (tagged `RTPROT_RIP`, 189), and withdrawn on metric 16 or expiry. Split horizon with poison reverse is simplified.

### Static routes and ECMP are not withdrawn

Deleting a static route or an ECMP group from the configuration removes it from the candidate and from `show configuration`, but the kernel route stays until reboot. Reconciliation adds and replaces; it does not diff and delete. **Deleting a route does not stop traffic following it.** Reboot to clear, or add the route back and change it rather than deleting it.

`set protocols static route <prefix> distance <n>` is accepted and stored but never programmed; every static route lands at the kernel default metric.

### Policy-Based Routing

IPv4 only — an IPv6 PBR rule is accepted and never programmed. PBR also manages `ip rule` priorities in the 1000–32000 band and removes rules it finds there that it did not create, so another daemon's policy rules in that range will be deleted.

---

## 12.5 Security

Covered in full in [Security & Hardening](13-security-and-hardening.md). The short list:

- **No TLS on the REST API.** Tokens and the login password cross the network in plaintext.
- **Upgrade bundles are unsigned.** Integrity is checked; authenticity is not, unless you pin a digest out of band.
- **The default image ships a published password** (`admin` / `bramble`) and does not force a change.
- **SNMP v1/v2c community strings are not redacted** anywhere, because they are configuration map keys.
- **Config ingested as JSON** (`load`, `restore config`, a hand-edited `running.json`) goes through `Config::validate`, but anything the schema accepts is accepted — there is no second opinion.

---

## 12.6 Testing Gaps

No unit test touches the kernel. Netlink programming, firewall emission, and service orchestration are covered only by the netns harness and manual testing. On Windows and macOS, `cargo test --workspace` skips every Linux-gated module entirely, so a green local run does not mean the dataplane compiles. See [Development & Testing](11-development-and-testing.md).

---

## 12.7 Further Reading

- [Security & Hardening](13-security-and-hardening.md) — threat model and the bar for 1.0
- [Architecture & Internals](07-architecture-and-internals.md)
- [Development & Testing](11-development-and-testing.md)
- [`docs/ROADMAP.md`](../ROADMAP.md) — planned work
