<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# Zone-Based Firewall

Bramble implements a stateful, **dual-stack Zone-Based Firewall (ZBF)** compiled directly to a single Linux `nf_tables` table (`inet bramble`) using verdict maps (`vmap`) for $O(1)$ zone dispatch. Because the table uses the `inet` family, IPv4 and IPv6 traffic share one unified policy model.

---

## How the Zone-Based Model Works

Traditional interface-based firewalls force you to attach separate `in` and `out` ACLs to every interface, making multi-VLAN topologies error-prone. A zone-based firewall abstracts interfaces into **security zones** (`wan`, `lan`, `iot`, `dmz`, `vpn`, etc.) and expresses policy as directional rules between zone pairs (`from <src_zone> to <dst_zone>`).

### Packet Flow Through `inet bramble`

```text
                    ┌──────────────────────────────────────────┐
   Packet arrives   │  prerouting (DNAT / conntrack lookup)    │
   on ingress NIC ──┴────────────────────┬─────────────────────┘
                                         ▼
                                 [Routing Lookup]
                         ┌───────────────┴───────────────┐
                         ▼ (destined for router)         ▼ (routed to another NIC)
              ┌────────────────────┐           ┌────────────────────┐
              │   input hook       │           │   forward hook     │
              │ 1. loopback accept │           │ 1. ct state:       │
              │ 2. ct state:       │           │    est/rel → accept│
              │    est/rel → accept│           │    invalid → drop  │
              │    invalid → drop  │           │ 2. flowtable check │
              │ 3. SYN-flood/bogon │           │ 3. SYN-flood/bogon │
              │ 4. vmap dispatch:  │           │ 4. vmap dispatch:  │
              │    <src> → local   │           │    <src> → <dst>   │
              └────────────────────┘           └─────────┬──────────┘
                                                         ▼
                                               ┌────────────────────┐
                                               │  postrouting hook  │
                                               │  (SNAT/Masquerade  │
                                               │   & Hairpin NAT)   │
                                               └────────────────────┘
```

### Core Architectural Rules

1. **Built-in `local` zone:** `local` represents the router itself (packets terminating on `brambled` — SSH, Web UI, DNS, DHCP, BGP, OSPF, WireGuard, IPsec — or originating from it). You **cannot** define `firewall zone local`; it always exists.
2. **Implicit Stateful Tracking:** Before any zone-pair chain runs, Bramble automatically accepts `ct state established,related` return traffic and drops `ct state invalid` packets. You only write rules for **new** connection initiations; return packets are permitted automatically.
3. **Default Inter-Zone Actions:**
   - `zoneA → zoneB`: **drop** unless a policy sets `default-action accept` or a numbered rule matches.
   - `* → local`: **drop** (protects router management and services from untrusted zones by default).
   - `local → *`: **accept** (allows the router itself to query upstream DNS, NTP, ACME, EDLs, and routing peers).
4. **Intra-Zone Traffic:** Interfaces placed in the **same** zone (for example, `eth1.10` and `eth1.11` both in `lan`) can communicate freely unless you separate them into distinct zones.
5. **One Zone per Interface:** An interface can belong to at most **one** zone. Interfaces not assigned to any zone do not match zone-pair chains.
6. **Atomic Single-Transaction Apply:** The entire `inet bramble` table is flushed and rebuilt in a single `nf_tables` netlink transaction — there is no unfiltered window during `commit`. If a commit fails to apply, a deny-all fallback protects the box (loopback and established sessions survive; console stays accessible). *(See [Flowtable Offload](#security-presets--flowtable-offload) for the one exception.)*

> [!IMPORTANT]
> **Name your internet-facing zone `wan` (exact name, case-insensitive).** Two built-in features key off that literal name:
> - **WAN bogon/martian protection** applies only to interfaces in the `wan` zone.
> - **Hairpin NAT** masquerades loopback flows back onto interfaces in zones *not* named `wan`.
>
> Naming your uplink zone `internet` or `isp` disables both behaviors.

---

## Defining Zones (`firewall zone <name>`)

```text
bramble# set firewall zone wan description "Untrusted Internet"
bramble# set firewall zone wan interface eth0
bramble# set firewall zone lan description "Trusted Internal Network"
bramble# set firewall zone lan interface eth1.10
bramble# set firewall zone iot description "Isolated IoT Devices"
bramble# set firewall zone iot interface eth1.20
bramble# set firewall zone dmz description "Public-Facing Servers"
bramble# set firewall zone dmz interface eth1.50
```

> [!TIP]
> For PPPoE WANs, assign `pppoe0` (not the underlying Ethernet/VLAN interface) to `firewall zone wan`. For WireGuard or GRE/VTI tunnels, assign `wg0` or `tun0` to a dedicated `vpn` zone (or `lan` if fully trusted).

---

## Address Groups & Port Groups (`firewall group`)

Groups let you define reusable sets of IP addresses/CIDRs or TCP/UDP ports and reference them across multiple policies with the `@<name>` syntax.

```text
bramble# set firewall group address-group web_servers address 10.10.50.20
bramble# set firewall group address-group web_servers address 10.10.50.21
bramble# set firewall group port-group web_ports port 80
bramble# set firewall group port-group web_ports port 443

bramble# set firewall policy from wan to dmz rule 10 description "Allow HTTP/HTTPS to web tier"
bramble# set firewall policy from wan to dmz rule 10 action accept
bramble# set firewall policy from wan to dmz rule 10 protocol tcp
bramble# set firewall policy from wan to dmz rule 10 destination address @web_servers
bramble# set firewall policy from wan to dmz rule 10 destination port @web_ports
```

### Using Groups in the Web UI

1. Create **Address Groups** and **Port Groups** under **Firewall → Objects**.
2. Open **Firewall → Policies** and add or edit a policy rule.
3. In **Address / @Group** or **Port(s) / @Group**, type `@` to open the live group autocomplete dropdown (showing each group's name and member preview; navigate with `↑`/`↓`/`Enter` or click to insert).
   - **Address Groups:** e.g. `@web_servers` or `@rfc1918`.
   - **Port Groups:** e.g. `@web_ports`, or combine with individual ports like `@web_ports,8443` (requires `Protocol` set to `tcp`, `udp`, or `tcp_udp`).

### How Groups Compile

- Groups are expanded at plan-build time before `nf_tables` rules are emitted.
- An address group duplicates the rule once per member (e.g., 2 source addresses × 3 destination addresses = 6 `nf_tables` rules), all tagged with the same rule number so `show firewall statistics` aggregates their counters cleanly under one row.
- Port groups fold into the rule's port list and expand one rule per port.
- **Validation:** Nested groups (`@other` inside a group), undefined groups, empty groups, and `@group` references inside NAT rules are all rejected at `commit`.

---

## Zone-Pair Policies (`firewall policy from <src> to <dst>`)

Rules inside a zone-pair policy are evaluated in **ascending numeric order** (`rule 10`, `rule 20`, ...). First match wins; if no rule matches, `default-action` applies. Leave gaps of 10 between rule numbers so you can insert rules later without renumbering.

| Parameter | Allowed Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `default-action <action>` | `accept`, `drop`, `reject` | `drop` | Verdict when no numbered rule matches. |
| `rule <num> action <action>` | `accept`, `drop`, `reject` | `drop` | `accept` permits; `drop` discards silently; `reject` sends ICMP *admin-prohibited*. |
| `rule <num> description <text>` | String | Unset | Human-readable label shown in `show firewall statistics` and the Web UI. |
| `rule <num> protocol <proto>` | `tcp`, `udp`, `tcp_udp`, `icmp`, `icmpv6`, `all` | Any | Layer-4 protocol. **Required** whenever `source port` or `destination port` is set. |
| `rule <num> log <enable\|disable>` | `enable`, `disable` | `disable` | Logs matching packets to the kernel log (viewable via `show log` and remote syslog). |
| `rule <num> limit <n\|n/sec>` | Positive integer (e.g. `50/sec`) | Unset | Token-bucket packet rate limit per second. |
| `rule <num> source address <addr>` | IP, CIDR, or `@group` | Any | Match source IPv4/IPv6 address, subnet, or address-group. |
| `rule <num> source port <port>` | Port, `start-end` range, or `@group` | Any | Match source TCP/UDP port(s). |
| `rule <num> source edl <name>` | EDL name | Unset | Match source IP against an External Dynamic List set. |
| `rule <num> source geoip <name>` | GeoIP name | Unset | Match source IP against a GeoIP/ASN prefix set. |
| `rule <num> source fqdn <name>` | FQDN object name | Unset | Match source IP against a dynamically resolved hostname set. |
| `rule <num> source port-knock <name>` | Port-knock profile | Unset | Require source IP to have completed the named knock sequence. |
| `rule <num> destination ...` | Same matchers as `source` (except `port-knock`) | Any | Match destination address, port, EDL, GeoIP, or FQDN. |
| `rule <num> schedule <name>` | Schedule name | Unset | Only compile this rule into `nf_tables` while `<name>`'s time window is open. |

### `drop` vs. `reject`

- Use **`drop`** on internet-facing boundaries (`wan → local`, `wan → *`) so scanners receive no response and cannot easily map active hosts or ports.
- Use **`reject`** on internal boundaries (`iot → lan`, `guest → local`) so internal clients fail immediately with an ICMP *admin-prohibited* error instead of hanging until TCP connect timeouts expire.

### Port Matching & Protocol Compilation

Because `nf_tables` reads transport-header offsets based on Layer-4 protocol, any rule with `source port` or `destination port` **must** specify `protocol tcp`, `protocol udp`, or `protocol tcp_udp`. Omitting `protocol` (or combining a port with `icmp`/`icmpv6`) is rejected at `commit`.

- Port ranges use `<start>-<end>` (e.g. `8000-8010`).
- `protocol tcp_udp` with multiple ports expands into one `nf_tables` rule per `(protocol, port)` combination.

### Practical Example: LAN/IoT/Local Policies

```text
# Permit LAN to Internet and LAN to IoT (return traffic allowed implicitly via conntrack)
bramble# set firewall policy from lan to wan default-action accept
bramble# set firewall policy from lan to iot default-action accept

# Block IoT from initiating connections to LAN, but allow IoT out to WAN
bramble# set firewall policy from iot to lan default-action reject
bramble# set firewall policy from iot to wan default-action accept

# Protect router (`local`) from LAN except explicitly allowed management/services
bramble# set firewall policy from lan to local default-action drop
bramble# set firewall policy from lan to local rule 10 description "Allow ICMP ping"
bramble# set firewall policy from lan to local rule 10 action accept
bramble# set firewall policy from lan to local rule 10 protocol icmp
bramble# set firewall policy from lan to local rule 20 description "Allow SSH (rate-limited)"
bramble# set firewall policy from lan to local rule 20 action accept
bramble# set firewall policy from lan to local rule 20 protocol tcp
bramble# set firewall policy from lan to local rule 20 destination port 22
bramble# set firewall policy from lan to local rule 20 log enable
bramble# set firewall policy from lan to local rule 20 limit 50/sec
bramble# set firewall policy from lan to local rule 30 description "Allow DNS & DHCP"
bramble# set firewall policy from lan to local rule 30 action accept
bramble# set firewall policy from lan to local rule 30 protocol udp
bramble# set firewall policy from lan to local rule 30 destination port 53
bramble# set firewall policy from lan to local rule 30 destination port 67
bramble# commit
```

---

## Security Presets & Flowtable Offload

| Command | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set firewall syn-flood-protection <enable\|disable>` | `enable`, `disable` | `disable` | Rate-limits incoming TCP SYN packets in `nf_tables`. |
| `set firewall syn-flood-protection rate <n>` | `>= 1` (pkt/s) | `25` | Sustained SYN packet rate allowed per second. |
| `set firewall syn-flood-protection burst <n>` | `>= 1` (packets) | `50` | Burst allowance before SYN rate-limiting engages. |
| `set firewall syn-flood-protection scope <mode>` | `global`, `wan-only` | `global` | Apply across all interfaces or restrict to `wan` zone interfaces (recommended so high-rate LAN services aren't throttled). |
| `set firewall wan-bogon-protection <enable\|disable>` | `enable`, `disable` | `disable` | Drops RFC 1918, loopback, link-local, and martian source IPs arriving on `wan` interfaces. **Keep disabled** if your WAN sits behind another RFC 1918 lab router or CGNAT (`100.64.0.0/10` if applicable). |
| `set firewall flowtable-offload <mode>` | `off`, `software`, `hardware` | `off` | Offloads established TCP/UDP flows to the Linux `nf_tables` flowtable fast-path (`software` works on any NIC; `hardware` requires NIC/switchdev offload support). |

```text
bramble# set firewall syn-flood-protection enable
bramble# set firewall syn-flood-protection rate 100
bramble# set firewall syn-flood-protection burst 200
bramble# set firewall syn-flood-protection scope wan-only
bramble# set firewall wan-bogon-protection enable
bramble# set firewall flowtable-offload software
bramble# commit
```

> [!WARNING]
> **Flowtable offload trade-offs:**
> 1. Flowtable creation cannot run inside the same netlink transaction as the main table rebuild, so enabling it uses a two-transaction apply (with a deny-all fallback if the second transaction fails).
> 2. Offloaded established flows bypass the classic Linux `tc` ingress/egress path — if you rely on **SQM/CAKE QoS** or per-host HTB accounting on an interface, keep `flowtable-offload off` so traffic passes through `tc`.

---

## External Dynamic Lists (EDLs) & GeoIP / ASN Sets

Bramble periodically downloads IP/CIDR threat feeds (EDLs) and country/ASN prefix sets (GeoIP) in the background and populates dual-stack (`IPv4` + `IPv6`) `nf_tables` sets for $O(\log n)$ lookups.

### External Dynamic Lists (`firewall edl <name>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `url <http(s)://...>` | HTTP/HTTPS URL | Required | Feed URL (supports plain IP/CIDR lists and Spamhaus DROP format, IPv4 and IPv6). |
| `refresh <hours>` | `>= 1` | `24` | Background refresh interval in hours. |
| `description <text>` | String | Unset | Optional description. |

```text
bramble# set firewall edl spamhaus url https://www.spamhaus.org/drop/drop.txt
bramble# set firewall edl spamhaus refresh 24
bramble# set firewall policy from wan to local rule 10 description "Drop Spamhaus DROP"
bramble# set firewall policy from wan to local rule 10 action drop
bramble# set firewall policy from wan to local rule 10 source edl spamhaus
bramble# commit
```

Verify with `do show firewall edl`:

```text
Name     | IPs | CIDRs | Last Refresh
spamhaus | 0   | 1042  | 2026-11-30 22:35:00 UTC
```

### GeoIP / ASN Sets (`firewall geoip <name>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `country <CC>` | 2-letter ISO code (e.g. `US`, `KP`) | `[]` | Adds all prefixes for the country (auto-uppercased). Repeatable. |
| `asn <ASn\|n>` | ASN (e.g. `AS13335` or `13335`) | `[]` | Adds all announced prefixes for the ASN (normalized to `AS<n>`). Repeatable. |
| `refresh <hours>` | `>= 1` | `168` | Refresh interval in hours (default 7 days). |
| `description <text>` | String | Unset | Optional description. |

```text
bramble# set firewall geoip blocked_countries country KP
bramble# set firewall policy from wan to local rule 20 description "Drop blocked countries"
bramble# set firewall policy from wan to local rule 20 action drop
bramble# set firewall policy from wan to local rule 20 source geoip blocked_countries
bramble# commit
```

Verify with `do show firewall geoip`.

---

## FQDN Address Objects & Time-Based Schedules

### FQDN Objects (`firewall fqdn <name>`)

Resolves one or more DNS hostnames periodically in `brambled` and populates a dual-stack (`A` + `AAAA`) `nf_tables` set. If a hostname fails to resolve, the set stays empty and the rule never matches (fails closed).

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `hostname <fqdn>` | DNS hostname (repeatable) | Required | Hostnames to resolve into the set. |
| `refresh <seconds>` | `>= 30` | `300` | Re-resolution interval in seconds. |
| `description <text>` | String | Unset | Optional label. |

```text
bramble# set firewall fqdn updates hostname updates.example.net
bramble# set firewall fqdn updates refresh 600
bramble# set firewall policy from iot to wan rule 10 description "Allow firmware updates"
bramble# set firewall policy from iot to wan rule 10 destination fqdn updates
bramble# set firewall policy from iot to wan rule 10 action accept
bramble# commit
```

> [!NOTE]
> FQDN matching is only as consistent as DNS itself — CDN-backed hostnames can return different IPs to the router than to a LAN client. Use FQDN objects for convenience against cooperative endpoints (such as update servers), not as a hard security boundary against an adversary.

### Time-Based Schedules (`firewall schedule <name>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `days <day>` | `mon` `tue` `wed` `thu` `fri` `sat` `sun` (repeatable) | Active days. Empty means every day. |
| `start-time <HH:MM>` | 24-hour local time | Window start (`system time-zone`). |
| `stop-time <HH:MM>` | 24-hour local time | Window end (`system time-zone`). |
| `description <text>` | String | Optional label. |

```text
bramble# set firewall schedule workday days mon
bramble# set firewall schedule workday days tue
bramble# set firewall schedule workday days wed
bramble# set firewall schedule workday days thu
bramble# set firewall schedule workday days fri
bramble# set firewall schedule workday start-time 09:00
bramble# set firewall schedule workday stop-time 17:00
bramble# set firewall policy from lan to wan rule 50 schedule workday
bramble# set firewall policy from lan to wan rule 50 action accept
bramble# commit
```

**How schedules work internally:** Rather than emitting kernel time expressions, `brambled` evaluates schedules on a **15-second tick** and compiles closed-window rules **out of `nf_tables` completely**, logging `reconciled firewall rules on schedule transition`. Two practical consequences:
- Transitions take effect up to 15 seconds after the minute boundary.
- A scheduled rule does not appear in `show firewall statistics` while its window is closed — that is expected.
- Always configure `system time-zone` accurately so windows open at local time rather than UTC.

---

## Staged Port Knocking (`firewall port-knocking`)

Bramble includes a pure-Rust, MikroTik-style staged port-knocking daemon (`bramble-services::port_knock`). A passive `AF_PACKET` listener observes inbound TCP SYN and UDP packets **before** `nf_tables` drops them — keeping every knock port completely stealth to port scanners — tracks per-source-IP stage timers, and inserts clients that complete the sequence into a dynamic `nf_tables` allowlist (`obj_pk_<name>_s`) for `open-duration` seconds.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `sequence <port>[/tcp\|/udp]` | Ordered list (`1..65535`) | Required | Knock sequence in order (defaults to `tcp`). Each step must arrive within `sequence-timeout` of the previous step. |
| `close-sequence <port>[/tcp\|/udp]` | Ordered list | Unset | Optional sequence that immediately revokes an unlocked IP. |
| `sequence-timeout <seconds>` | `>= 1` | `15` | Max seconds between consecutive knock steps before progress resets. |
| `open-duration <seconds>` | `>= 1` | `300` | Seconds the unlocked IP remains allowed for new connections (existing `established,related` sessions stay open after expiry). |
| `interface <ifname>` | Interface name | Any | Optional ingress interface restriction (e.g. `eth0`). |
| `description <text>` | String | Unset | Optional description. |

### Example 1: Stealth Router SSH (`wan → local`)

```text
bramble# set firewall port-knocking ssh-knock interface eth0
bramble# set firewall port-knocking ssh-knock sequence 7000/tcp
bramble# set firewall port-knocking ssh-knock sequence 8000/udp
bramble# set firewall port-knocking ssh-knock sequence-timeout 15
bramble# set firewall port-knocking ssh-knock open-duration 300
bramble# set firewall port-knocking ssh-knock close-sequence 9000/tcp

bramble# set firewall policy from wan to local rule 10 description "Allow SSH after knock"
bramble# set firewall policy from wan to local rule 10 action accept
bramble# set firewall policy from wan to local rule 10 protocol tcp
bramble# set firewall policy from wan to local rule 10 destination port 22
bramble# set firewall policy from wan to local rule 10 source port-knock ssh-knock
bramble# commit
```

### Example 2: Port-Knocked DNAT to an Internal LAN Server (`wan → lan`)

Because DNAT translates the packet in `prerouting` before the `wan → lan` forward policy runs, attach `source port-knock` to the `wan → lan` rule matching the **post-DNAT** internal IP and port:

```text
bramble# set firewall port-knocking lan-srv-knock interface eth0
bramble# set firewall port-knocking lan-srv-knock sequence 7100/tcp
bramble# set firewall port-knocking lan-srv-knock sequence 8200/udp
bramble# set firewall port-knocking lan-srv-knock open-duration 60

bramble# set nat destination rule 20 inbound-interface eth0
bramble# set nat destination rule 20 protocol tcp
bramble# set nat destination rule 20 destination port 2222
bramble# set nat destination rule 20 translation address 10.10.1.50
bramble# set nat destination rule 20 translation port 22

bramble# set firewall policy from wan to lan rule 20 action accept
bramble# set firewall policy from wan to lan rule 20 protocol tcp
bramble# set firewall policy from wan to lan rule 20 destination address 10.10.1.50
bramble# set firewall policy from wan to lan rule 20 destination port 22
bramble# set firewall policy from wan to lan rule 20 source port-knock lan-srv-knock
bramble# commit
```

From a remote client:

```sh
nc -z -w 1 <wan-ip> 7100
nc -u -z -w 1 <wan-ip> 8200
ssh -p 2222 user@<wan-ip>
```

Inspect active entries with `show firewall port-knocking` and revoke immediately with `clear firewall port-knocking [profile]`.

---

## Verification & Troubleshooting

| Command | What to Check |
| :--- | :--- |
| `show firewall` | Confirm every expected zone pair has a policy and verify its `Default` action. |
| `show firewall statistics` | Check `Packets` and `Bytes` per rule to confirm whether traffic is hitting the expected rule or falling through to `default-action`. |
| `clear firewall statistics` | Zero counters before reproducing a blocked flow so you can isolate new hits. |
| `show log` | Enable `log enable` on a rule to see exact source/destination IPs and ports in the kernel log. |
| `show conntrack` | Verify whether a flow is already tracked as `ESTABLISHED` (remember: changing a rule does not kill already-established sessions until they close or conntrack is flushed). |
| `monitor traffic <ifname>` | Confirm packets are arriving on the expected ingress interface and leaving the expected egress interface. |

### Common Pitfalls

1. **Forgot `wan → lan` rule for a port forward:** A `nat destination` rule translates the IP/port, but traffic is still dropped unless `firewall policy from wan to lan` permits the **post-DNAT** internal IP and port. See [Network Address Translation (NAT)](nat.md).
2. **Matching pre-DNAT port in `wan → lan`:** If external `2222` forwards to internal `22`, the firewall rule must match `destination port 22`, not `2222`.
3. **Bogon protection enabled in a lab:** If `eth0` receives an RFC 1918 WAN IP (e.g. `192.168.1.x` behind an upstream router), `wan-bogon-protection enable` will drop inbound WAN traffic from that subnet.
4. **Testing a new drop rule with an existing connection:** Stateful `established,related` is evaluated first. Always test with a **new** connection.

---

## Further Reading

- [Network Address Translation (NAT)](nat.md) — SNAT, DNAT, Hairpin NAT, and how NAT interacts with firewall hooks
- [Lab 7: Firewall Policies & Security](../../labs/lab_7_firewall.md) — hands-on verification lab
- [Architecture & Internals](../09-reference/architecture-and-internals.md) — `inet bramble` table layout and transaction model
