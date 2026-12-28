<p align="center">
  <img src="../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# 3. Firewall & NAT

Bramble uses a **zone-based firewall** compiled directly to a single dual-stack `inet bramble` `nf_tables` table using verdict maps (`vmap`) for $O(1)$ zone lookup.

---

## 3.1 How the Zone-Based Firewall Works

Instead of attaching ACLs to individual interfaces, you group interfaces into **security zones** (`wan`, `lan`, `iot`, `vpn`, etc.) and define **policies** for traffic crossing between zone pairs (`from <src_zone> to <dst_zone>`).

### Key Architectural Behaviors
1. **Built-in `local` zone:** `local` represents the router itself (traffic terminating at or originating from Bramble). You **cannot** define `firewall zone local`—it always exists.
2. **Implicit Stateful Tracking:** Bramble automatically permits `established,related` return traffic and drops `invalid` packets before evaluating zone-pair rules. You never need boilerplate state rules.
3. **Default Inter-Zone Actions:**
   - `zoneA -> zoneB`: **drop** (unless a policy sets `default-action accept` or a rule matches)
   - `* -> local`: **drop** (protects the router from WAN/untrusted zones by default)
   - `local -> *`: **accept** (allows the router itself to reach DNS, NTP, OS updates, etc.)
4. **One Zone per Interface:** An interface can belong to at most **one** zone.

---

## 3.2 Zones, Groups & Policies

### Defining Zones (`firewall zone <name>`)

```text
bramble# set firewall zone wan description "Untrusted Internet"
bramble# set firewall zone wan interface eth0
bramble# set firewall zone lan description "Trusted Internal Network"
bramble# set firewall zone lan interface eth1
```

### Address Groups & Port Groups (`firewall group`)

Groups let you reuse sets of IPs/CIDRs or ports across multiple firewall rules:

```text
bramble# set firewall group address-group web_servers address 10.10.1.20
bramble# set firewall group address-group web_servers address 10.10.1.21
bramble# set firewall group port-group web_ports port 80
bramble# set firewall group port-group web_ports port 443
```

Reference a group from a rule by prefixing its name with `@`:

```text
bramble# set firewall policy from wan to dmz rule 10 action accept
bramble# set firewall policy from wan to dmz rule 10 protocol tcp
bramble# set firewall policy from wan to dmz rule 10 destination address @web_servers
bramble# set firewall policy from wan to dmz rule 10 destination port @web_ports
```

**How a group compiles.** Groups are expanded when the plan is built, before any `nf_tables`
rule is emitted. An address group duplicates the rule once per member, so a rule with a
two-member source group and a three-member destination group becomes six rules; a port group
is folded into the rule's port list instead, which the backend already expands one rule per
port. Every copy keeps the configured rule number, so `show firewall statistics` reports them
together under that one rule.

Groups cannot be nested — a member that is itself `@something` is refused at `commit`. A
reference to a group that does not exist, or to one with no members, is refused too, naming
the group. NAT rules take a literal address or CIDR and do not expand groups; using `@name`
there is likewise refused at `commit`.

### Zone-Pair Policies (`firewall policy from <src> to <dst>`)

Rules are evaluated in ascending numeric order (`rule 10`, `rule 20`, ...). The first matching rule wins; if none match, `default-action` applies.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `default-action <action>` | `accept`, `drop`, `reject` | `drop` | Action taken when no numbered rule matches. |
| `rule <num> action <action>` | `accept`, `drop`, `reject` | `drop` | Verdict for packets matching this rule. |
| `rule <num> description <text>` | String | Unset | Human-readable rule label shown in `show firewall statistics`. |
| `rule <num> protocol <proto>` | `tcp`, `udp`, `tcp_udp`, `icmp`, `icmpv6`, `all` | Any | Layer-4 protocol filter. Required when the rule matches a port. |
| `rule <num> log <enable\|disable>` | `enable`, `disable` | `disable` | Enables per-rule `nf_tables` kernel logging (viewable in `show log`). |
| `rule <num> limit <n\|n/sec>` | Positive integer (e.g. `50/sec`) | Unset | Token-bucket rate limit in packets per second. |
| `rule <num> source address <addr>` | IP, CIDR, or `@group` | Any | Match source IP/CIDR or address-group. |
| `rule <num> source port <port>` | Port, range, or `@group` | Any | Match source port(s). |
| `rule <num> source edl <name>` | EDL name | Unset | Match source IP against an External Dynamic List set. |
| `rule <num> source geoip <name>` | GeoIP name | Unset | Match source IP against a GeoIP/ASN prefix set. |
| `rule <num> destination ...` | Same as `source` | Any | Match destination `address`, `port`, `edl`, or `geoip`. |

### How ports compile

A port match has to read a TCP or UDP header, so a rule that sets `source port` or `destination port` **must** also set `protocol`. The compiler reads the UDP header for `protocol udp` and the TCP header for `protocol tcp`. A port set without a protocol is rejected at `commit` rather than silently compiled as a TCP match.

A rule listing several ports, or using `protocol tcp_udp`, expands into one `nf_tables` rule per combination — `tcp_udp` with two destination ports becomes four rules. Ranges are written `<start>-<end>` (for example `8000-8010`) and compile to a `>=` / `<=` pair. `protocol icmp` or `icmpv6` with a port is rejected, since neither has port numbers.

> [!WARNING]
> **`action reject` currently behaves as `drop`.** The compiler maps both to the `nf_tables` drop verdict, so a rejected packet is silently discarded with no ICMP unreachable or TCP RST. Traffic *is* blocked — the block is just not announced. Use `drop` so the configuration says what the box does. Tracked in [Feature Status](12-feature-status-and-limitations.md).

> [!IMPORTANT]
> Name your internet-facing zone **`wan`**, exactly. Bogon/martian protection applies to interfaces in a zone with that literal name, and hairpin NAT masquerades back onto interfaces in zones *not* named `wan`. A zone called `internet` or `uplink` gets neither behaviour.

**Example (Allow LAN -> WAN, Allow SSH/Web UI from LAN -> Local):**

```text
bramble# set firewall policy from lan to wan default-action accept

bramble# set firewall policy from lan to local default-action drop
bramble# set firewall policy from lan to local rule 10 description "Allow ICMP ping"
bramble# set firewall policy from lan to local rule 10 action accept
bramble# set firewall policy from lan to local rule 10 protocol icmp
bramble# set firewall policy from lan to local rule 20 description "Allow SSH"
bramble# set firewall policy from lan to local rule 20 action accept
bramble# set firewall policy from lan to local rule 20 protocol tcp
bramble# set firewall policy from lan to local rule 20 destination port 22
bramble# set firewall policy from lan to local rule 20 log enable
bramble# set firewall policy from lan to local rule 20 limit 50/sec
bramble# commit
```

**Expected outcome (`do show firewall` and `do show firewall statistics`):**

```text
bramble> show firewall
From | To  | Default | Rules
lan  | loc | drop    | 2
lan  | wan | accept  | 0

bramble> show firewall statistics
From | To  | Rule | Action | Packets | Bytes | Log | Description
lan  | loc | 10   | accept | 4       | 336   | off | Allow ICMP ping
lan  | loc | 20   | accept | 128     | 11420 | on  | Allow SSH
```

---

## 3.3 Security Presets & Flowtable Offload

| Command | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set firewall syn-flood-protection <enable\|disable>` | `enable`, `disable` | `disable` | Enforces SYN-rate limiting in `nf_tables` to mitigate TCP SYN floods. |
| `set firewall syn-flood-protection rate <n>` | `>= 1` (packets/sec) | `25` | Sustained SYN packet rate limit per second. |
| `set firewall syn-flood-protection burst <n>` | `>= 1` (packets) | `50` | Maximum SYN burst allowed before rate-limiting kicks in. |
| `set firewall syn-flood-protection scope <mode>` | `global`, `wan-only` | `global` | Apply SYN-flood limiting globally across all interfaces or only on `wan` zone interfaces. |
| `set firewall wan-bogon-protection <enable\|disable>` | `enable`, `disable` | `disable` | Drops RFC 1918 / bogon / martian source packets arriving on `wan` interfaces. *(Keep disabled if your WAN sits behind another RFC 1918 lab router.)* |
| `set firewall flowtable-offload <mode>` | `off`, `software`, `hardware` | `off` | Offloads established flows to the Linux `nf_tables` flowtable fast-path (`software` for any NIC, `hardware` when supported by NIC/switch drivers). |

**Example:**

```text
bramble# set firewall syn-flood-protection enable
bramble# set firewall syn-flood-protection rate 100
bramble# set firewall syn-flood-protection burst 200
bramble# set firewall syn-flood-protection scope wan-only
bramble# set firewall wan-bogon-protection enable
bramble# set firewall flowtable-offload software
bramble# commit
```

---

## 3.4 External Dynamic Lists (EDLs) & GeoIP / ASN Sets

Bramble periodically fetches IP/CIDR threat feeds (EDLs) and country/ASN prefix lists (GeoIP) and compiles them into high-speed `nf_tables` sets.

### External Dynamic Lists (`firewall edl <name>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `url <http(s)://...>` | HTTP/HTTPS URL | Required | Feed URL (supports plain IP/CIDR lists and Spamhaus DROP format). |
| `refresh <hours>` | `>= 1` | `24` | Refresh interval in hours. |
| `description <text>` | String | Unset | Optional note. |

**Example (Drop Spamhaus DROP IPs hitting the router):**

```text
bramble# set firewall edl spamhaus url https://www.spamhaus.org/drop/drop.txt
bramble# set firewall edl spamhaus refresh 24
bramble# set firewall policy from wan to local rule 10 action drop
bramble# set firewall policy from wan to local rule 10 source edl spamhaus
bramble# set firewall policy from wan to local rule 10 description "Drop Spamhaus DROP"
bramble# commit
```

**Expected outcome (`do show firewall edl`):**

```text
Name     | IPs | CIDRs | Last Refresh
spamhaus | 0   | 1042  | 2026-11-30 22:35:00 UTC
```

### GeoIP / ASN Sets (`firewall geoip <name>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `country <CC>` | 2-letter ISO code (e.g. `US`, `KP`) | `[]` | Adds all prefixes for the country (automatically uppercased). |
| `asn <ASn\|n>` | ASN (e.g. `AS13335` or `13335`) | `[]` | Adds all announced prefixes for the ASN (normalized to `AS<n>`). |
| `refresh <hours>` | `>= 1` | `168` | Refresh interval in hours (default 7 days). |
| `description <text>` | String | Unset | Optional note. |

**Example:**

```text
bramble# set firewall geoip blocked_countries country KP
bramble# set firewall policy from wan to local rule 20 action drop
bramble# set firewall policy from wan to local rule 20 source geoip blocked_countries
bramble# commit
```

**Expected outcome (`do show firewall geoip`):**

```text
Name              | Prefixes | Targets | Last Refresh
blocked_countries | 4        | KP      | 2026-11-30 22:36:00 UTC
```

---

## 3.5 FQDN Address Objects & Time-Based Schedules

Two object types let a rule match something other than a fixed address: a hostname that resolves to changing addresses, and a time window.

### FQDN objects (`firewall fqdn <name>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `hostname` | DNS name, repeatable | Names to resolve into the set. |
| `refresh` | seconds | How often to re-resolve. Floored at 30 s; the default is 300 s. |
| `description` | text | Free-form label. |

The object is referenced from a policy rule as a source or destination:

```
bramble# set firewall fqdn updates hostname updates.example.net
bramble# set firewall fqdn updates refresh 600
bramble# set firewall policy from lan to wan rule 40 destination fqdn updates
bramble# set firewall policy from lan to wan rule 40 action accept
bramble# commit
```

Resolution runs in `brambled`, not at commit, and writes the addresses into an `nf_tables` set. A name that does not resolve yields an empty set, and a rule matching an empty set never matches — it does not fail open.

> [!WARNING]
> **FQDN objects resolve both families.** `A` records populate a packed `nf_tables` set; `AAAA` records become `/128` entries alongside it, so a rule naming a dual-stack host matches over IPv6 as well. Before 0.12.0 the resolver discarded `AAAA` entirely, which left the v6 path of such a rule unfiltered on an `inet` table.

> [!NOTE]
> Matching by name is only as trustworthy as the DNS answer. A host whose name resolves differently for the router than for the client will be filtered on addresses the client never uses. Do not rely on FQDN objects to block traffic an adversary controls — use them for convenience against cooperative endpoints.

### Schedules (`firewall schedule <name>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `days` | `mon` `tue` `wed` `thu` `fri` `sat` `sun`, repeatable | Days the window applies to. Empty means every day. |
| `start-time` | `HH:MM` | Start of the window, router local time (`system time-zone`). |
| `stop-time` | `HH:MM` | End of the window. |
| `description` | text | Free-form label. |

```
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

A rule carrying a schedule is **compiled out of the ruleset entirely** while the window is closed, rather than being present with a time match. `brambled` re-evaluates every schedule on a 15-second tick and re-applies the firewall when any of them changes state, logging `reconciled firewall rules on schedule transition`.

Two consequences follow from that design:

- A transition takes effect up to 15 seconds late. Do not use schedules where the boundary must be exact.
- `show firewall` and `show firewall statistics` do not list a scheduled rule while its window is closed, because the rule genuinely is not installed. That is not a display bug.

Schedules read the router's local time, so `system time-zone` must be right. A box left on UTC will open its windows at the wrong hour.

---

---

## 3.6 Network Address Translation (`nat`)

### Source NAT (`nat source rule <num>`)

Translates private LAN source addresses to your WAN IP (masquerade or static SNAT).

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `description <text>` | String | Rule label. |
| `outbound-interface <ifname>` | Interface name (e.g. `eth0`, `pppoe0`) | Egress WAN interface. |
| `source address <cidr>` | CIDR (e.g. `10.10.1.0/24`) | Source subnet to translate. |
| `translation address <ip\|masquerade>` | `masquerade` or static IP | `masquerade` uses the egress interface's dynamic IP. |

**Example (Standard LAN Masquerade):**

```text
bramble# set nat source rule 100 description "Masquerade LAN to WAN"
bramble# set nat source rule 100 outbound-interface eth0
bramble# set nat source rule 100 source address 10.10.1.0/24
bramble# set nat source rule 100 translation address masquerade
bramble# commit
```

### Destination NAT / Port Forwarding & Hairpin NAT (`nat destination rule <num>`)

Forwards incoming WAN ports to an internal host. Remember that **both** a DNAT rule and a `firewall policy from wan to lan` accept rule are required!

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Rule label. |
| `inbound-interface <ifname>` | Interface name | Unset | Ingress WAN interface. |
| `protocol <proto>` | `tcp`, `udp`, `tcp_udp` | Unset | Transport protocol(s) to forward. |
| `destination address <ip>` | IP address | Unset | Optional destination WAN IP match. |
| `destination port <port>` | Port or range | Unset | External port(s) on the router. |
| `translation address <ip>` | IP address | Required | Internal server IP. |
| `translation port <port>` | Port or range | Unset | Internal server port (defaults to `destination port` if omitted). |
| `hairpin [true\|false]` | Boolean | `false` | Enables **Hairpin NAT** (NAT loopback) so LAN clients can reach the forwarded server using the router's public WAN IP. |
| `disable [true\|false]` | Boolean | `false` | Temporarily disables the rule. |

**Example (Forward HTTPS 443 to `10.10.1.50` with Hairpin NAT):**

```text
bramble# set nat destination rule 10 description "HTTPS to reverse proxy"
bramble# set nat destination rule 10 inbound-interface eth0
bramble# set nat destination rule 10 protocol tcp
bramble# set nat destination rule 10 destination port 443
bramble# set nat destination rule 10 translation address 10.10.1.50
bramble# set nat destination rule 10 translation port 443
bramble# set nat destination rule 10 hairpin true

bramble# set firewall policy from wan to lan rule 10 description "Allow HTTPS DNAT"
bramble# set firewall policy from wan to lan rule 10 action accept
bramble# set firewall policy from wan to lan rule 10 protocol tcp
bramble# set firewall policy from wan to lan rule 10 destination address 10.10.1.50
bramble# set firewall policy from wan to lan rule 10 destination port 443
bramble# commit
```

---

## 3.7 Staged Port Knocking (`firewall port-knocking`)

Bramble implements MikroTik-style staged port knocking directly in Rust (`bramble-services::port_knock`). A passive `AF_PACKET` listener inspects inbound TCP SYN and UDP packets *before* `nf_tables` drops them — so knock ports remain completely stealth/closed to scanners — advances per-source-IP stage timers, and promotes IPs that complete the full sequence into a dynamic `nf_tables` allowlist (`obj_pk_<name>_s`) for `open-duration` seconds.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `sequence <port>[/tcp\|/udp]` | Ordered list (`1..65535`) | Required | Knock sequence steps in order (protocol defaults to `tcp`). Each step must arrive within `sequence-timeout` of the previous step. |
| `close-sequence <port>[/tcp\|/udp]` | Ordered list | Unset | Optional knock sequence that immediately revokes an unlocked IP. |
| `sequence-timeout <seconds>` | `>= 1` | `15` | Seconds allowed between consecutive knock steps before stage progress expires. |
| `open-duration <seconds>` | `>= 1` | `300` | Seconds an unlocked IP remains in the dynamic allowlist (`established,related` sessions stay open after expiry). |
| `interface <ifname>` | Interface name | Any | Optional ingress interface restriction (e.g. `eth0`). |
| `description <text>` | String | Unset | Optional description. |

**Example 1 (2-knock router SSH unlock on WAN — `wan -> local`):**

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

**Example 2 (Port-Forward / DNAT to an internal LAN server behind port knocking — `wan -> lan`):**

Because `nat destination` translates the packet in `prerouting` and the `wan -> lan` forward policy enforces access control afterward, attaching `source port-knock <profile>` to the `wan -> lan` allow rule keeps the forwarded port completely stealth until the client completes the knock sequence against the router's WAN IP:

```text
# 1. Define the 2-knock profile on WAN
bramble# set firewall port-knocking lan-srv-knock interface eth0
bramble# set firewall port-knocking lan-srv-knock sequence 7100/tcp
bramble# set firewall port-knocking lan-srv-knock sequence 8200/udp
bramble# set firewall port-knocking lan-srv-knock sequence-timeout 15
bramble# set firewall port-knocking lan-srv-knock open-duration 60
bramble# set firewall port-knocking lan-srv-knock description "Unlock internal server 10.10.1.50"

# 2. Port-forward (DNAT) external TCP/2222 to internal server 10.10.1.50:22
bramble# set nat destination rule 20 description "Port-knocked SSH to internal server"
bramble# set nat destination rule 20 inbound-interface eth0
bramble# set nat destination rule 20 protocol tcp
bramble# set nat destination rule 20 destination port 2222
bramble# set nat destination rule 20 translation address 10.10.1.50
bramble# set nat destination rule 20 translation port 22

# 3. Gate the forwarded traffic in `wan -> lan` using the post-DNAT destination IP/port + port-knock profile
bramble# set firewall policy from wan to lan rule 20 description "Allow SSH to 10.10.1.50 after knock"
bramble# set firewall policy from wan to lan rule 20 action accept
bramble# set firewall policy from wan to lan rule 20 protocol tcp
bramble# set firewall policy from wan to lan rule 20 destination address 10.10.1.50
bramble# set firewall policy from wan to lan rule 20 destination port 22
bramble# set firewall policy from wan to lan rule 20 source port-knock lan-srv-knock
bramble# commit
```

From a remote client, knock the two ports on the router's WAN IP (`<wan-ip>`), then connect to the forwarded port within `open-duration` seconds (once established, the session stays open via `established,related` even after the 60-second window closes):

```sh
nc -z -w 1 <wan-ip> 7100
nc -u -z -w 1 <wan-ip> 8200
ssh -p 2222 user@<wan-ip>
```

> [!NOTE]
> In the `wan -> lan` firewall rule, match the **post-DNAT** internal server IP and port (`10.10.1.50` / `22`), not the external WAN port (`2222`).

Inspect active unlocked IPs and in-progress knock stages with `show firewall port-knocking`, and revoke active entries immediately with `clear firewall port-knocking [profile]`. Also configurable under **Firewall → Objects & Lists → Port Knocking Profiles** in the Web UI.
