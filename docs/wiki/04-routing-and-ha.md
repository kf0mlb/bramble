<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 4. Routing & High Availability

Bramble implements static routing, dual-stack IPv4/IPv6 Policy-Based Routing (PBR), Dual-WAN failover, ECMP multipath, native BGP-4/MP-BGP (with RFC 8950, Graceful Restart, TCP MD5/AO, EVPN, and RPKI), OSPFv2/OSPFv3 (with DR/BDR), RIPv2/RIPng, Babel, IS-IS, MPLS/LDP, RSVP-TE, SR-MPLS/SRv6, NHRP, IGMP/MLDv2 proxy & PIM-SM BSR, IPv6 RA/DHCPv6-PD, and VRRP active/passive HA directly in Rust using Linux `rtnetlink`.

---

## 4.1 Static Routes (`routing static`)

Static routes install entries into the main Linux routing table.

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `set routing static route <cidr> next-hop <ip>` | IPv4/IPv6 address | Next-hop gateway IP. |
| `set routing static route <cidr> distance <0-255>` | `u8` | Administrative distance / metric. |
| `set routing static route <cidr> description <text>` | String | Optional route description. |

**Example:**

```text
bramble# set routing static route 0.0.0.0/0 next-hop 203.0.113.1
bramble# set routing static route 192.168.50.0/24 next-hop 10.10.1.254
bramble# set routing static route 192.168.50.0/24 distance 10
bramble# set routing static route 192.168.50.0/24 description "Lab subnet via core switch"
bramble# commit
```

**Expected outcome (`do show routes`):**

```text
Prefix          | Next-Hop    | Interface | Source
0.0.0.0/0       | 203.0.113.1 | eth0      | static
10.10.1.0/24    | -           | eth1      | kernel
192.168.50.0/24 | 10.10.1.254 | eth1      | static
```

---

## 4.2 Policy-Based Routing (`routing table` & `routing policy`)

Policy-Based Routing (PBR) steers specific traffic (by source subnet, destination subnet, or ingress interface) into a dedicated Linux routing table instead of the main table.

- **Reserved Table IDs:** Linux reserves tables `0` (unspec), `253` (default), `254` (main), and `255` (local). Bramble rejects these IDs in `routing table <id>`.
- Enabled `routing policy rule <num>` entries require `table <id>`.

| Command | Values | Explanation |
| :--- | :--- | :--- |
| `set routing table <id> description <text>` | String | Label for custom routing table `<id>`. |
| `set routing table <id> route <cidr> next-hop <ip>` | IP | Gateway inside table `<id>`. |
| `set routing policy rule <num> source <cidr>` | CIDR | Match source subnet. |
| `set routing policy rule <num> destination <cidr>` | CIDR | Match destination subnet. |
| `set routing policy rule <num> inbound-interface <ifname>` | Interface | Match ingress interface. |
| `set routing policy rule <num> table <id>` | `u32` (not 0, 253–255) | Target routing table ID. |
| `set routing policy rule <num> disable [true\|false]` | Boolean (`false`) | Temporarily disable rule. |

**Example (Pin Guest VLAN `10.10.30.0/24` to Backup WAN `eth2`):**

```text
bramble# set routing table 20 description "Backup LTE WAN"
bramble# set routing table 20 route 0.0.0.0/0 next-hop 192.0.2.1
bramble# set routing policy rule 10 description "Guest VLAN via LTE"
bramble# set routing policy rule 10 source 10.10.30.0/24
bramble# set routing policy rule 10 table 20
bramble# commit
```

---

## 4.3 Dual-WAN Failover (`routing wan-failover`)

`routing wan-failover` continuously probes each WAN link using ICMP or TCP health checks. When the active primary WAN fails `fall-count` consecutive probes, Bramble switches the default route to the next highest-priority healthy WAN (lowest `priority` number wins) and optionally flushes `conntrack` so existing NAT sessions re-establish on the backup link.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Enables the WAN failover state machine. |
| `flush-conntrack [true\|false]` | Boolean | `true` | Flushes `nf_conntrack` entries on failover so stale NAT flows don't blackhole. |
| `interface <ifname> next-hop <ip>` | IP | Unset | Gateway IP for this WAN (optional if DHCP-learned). |
| `interface <ifname> priority <n>` | `u32` | `10` | Lower value = higher preference (e.g. `1` = primary, `10` = backup). |
| `interface <ifname> probe-target <host\|ip>` | IP or host | Unset | Target to probe through this WAN (e.g. `1.1.1.1`). |
| `interface <ifname> probe-mode <icmp\|tcp>` | `icmp`, `tcp` | `icmp` | Probe protocol. |
| `interface <ifname> probe-port <port>` | `u16` | Unset | TCP port when `probe-mode tcp` is used (e.g. `443`). |
| `interface <ifname> interval <sec>` | `>= 1` | `5` | Seconds between probes. |
| `interface <ifname> fall-count <n>` | `u32` | `3` | Consecutive failures before marking WAN down. |
| `interface <ifname> rise-count <n>` | `u32` | `2` | Consecutive successes before marking WAN healthy. |

**Example:**

```text
bramble# set routing wan-failover enable true
bramble# set routing wan-failover flush-conntrack true
bramble# set routing wan-failover interface eth0 priority 1
bramble# set routing wan-failover interface eth0 probe-target 1.1.1.1
bramble# set routing wan-failover interface eth0 interval 5
bramble# set routing wan-failover interface eth2 priority 10
bramble# set routing wan-failover interface eth2 next-hop 192.0.2.1
bramble# set routing wan-failover interface eth2 probe-target 8.8.8.8
bramble# commit
```

**Expected outcome (`do show wan-failover`):**

```text
Interface | Prio | State | Active | Probe Target | RTT   | Next-Hop
eth0      | 1    | up    | yes    | 1.1.1.1      | 11 ms | 203.0.113.1
eth2      | 10   | up    | no     | 8.8.8.8      | 38 ms | 192.0.2.1
```

---

## 4.4 ECMP Weighted Multipath (`routing ecmp`)

Equal-Cost Multi-Path (ECMP) distributes flows across multiple WAN gateways using per-next-hop weights.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Installs a multipath default route in Linux `rtnetlink`. |
| `next-hop <ip> weight <1-255>` | `u8` (`>= 1`) | `1` | Relative traffic weight (e.g. `weight 3` vs `weight 1` = 75%/25% split). |
| `next-hop <ip> interface <ifname>` | Interface | Unset | Optional egress interface constraint. |
| `next-hop <ip> disable [true\|false]` | Boolean | `false` | Excludes this next-hop without deleting it. |

**Example:**

```text
bramble# set routing ecmp enable true
bramble# set routing ecmp next-hop 203.0.113.1 weight 3
bramble# set routing ecmp next-hop 203.0.113.1 interface eth0
bramble# set routing ecmp next-hop 192.0.2.1 weight 1
bramble# set routing ecmp next-hop 192.0.2.1 interface eth2
bramble# commit
```

**Expected outcome (`do show ecmp`):**

```text
ECMP multipath (enabled):
  via 203.0.113.1 weight 3 dev eth0
  via 192.0.2.1 weight 1 dev eth2
```

---

## 4.5 Dynamic Routing (`bgp`, `ospf`, `rip`)

Bramble includes native pure-Rust implementations of **BGP-4**, **OSPFv2**, and **RIPv2**—no external FRR/Quagga daemons required.

### BGP-4 (`routing bgp <asn>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `router-id <ipv4>` | IPv4 address | BGP router identifier (cannot be `0`). |
| `network <cidr>` | CIDR | Prefix to originate into BGP. |
| `neighbor <ip> remote-as <asn>` | `u32` (required if enabled) | Peer's Autonomous System Number. |
| `neighbor <ip> description <text>` | String | Peer label. |
| `neighbor <ip> ebgp-multihop <1-255>` | `u8` | TTL for non-directly-connected eBGP peers. |
| `neighbor <ip> disable [true\|false]` | Boolean (`false`) | Administratively shuts down the neighbor. |

**Example:**

```text
bramble# set routing bgp 65001 router-id 10.10.1.1
bramble# set routing bgp 65001 network 10.10.0.0/16
bramble# set routing bgp 65001 neighbor 10.99.0.2 remote-as 65002
bramble# set routing bgp 65001 neighbor 10.99.0.2 description "Branch WireGuard Peer"
bramble# commit
```

Verify with `show bgp`.

### OSPFv2 (`routing ospf`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `router-id <ipv4>` | IPv4 address | OSPF router ID. |
| `area <area_id> network <cidr>` | Area ID (e.g. `0.0.0.0`) + CIDR | Enables OSPF on interfaces matching `<cidr>` in `<area_id>`. |
| `passive-interface <ifname>` | Interface | Advertises the interface's subnet without sending Hello packets. |
| `default-information originate` | Flag | Advertises a default route (`0.0.0.0/0`) into OSPF. |

**Which interfaces OSPF runs on.** A `network` statement is matched against every address an
interface holds — both the statically configured ones and the addresses the kernel currently
has, so an interface set to `address dhcp` is enabled once its lease is in range. Ethernet and
bonding interfaces, their `vif` VLAN sub-interfaces (`eth0.201`), and bridges are all eligible.
WireGuard is not: the link carries no multicast, so a hello sent there would never be heard.

This is re-evaluated every 15 seconds, not just at startup. A DHCP lease often arrives after the
routing daemons are already up, so a one-time check at boot would lose that race and leave the
interface out until something restarted the daemon. An interface that gains a matching address
later is picked up; one that loses its address is dropped, its neighbours forgotten and the
routes they taught withdrawn.

The daemon names its choices, which is the first thing to check when no neighbour
appears — `show log | match ospf` gives either

```text
ospf: OSPFv2 daemon started (router-id 10.0.0.1) on eth0(192.0.2.37/24), eth1(10.10.0.4/24)
```

or, when nothing matched,

```text
ospf: OSPF configured but no local interface address matches any area network statement
```

and, when the set changes later,

```text
ospf: OSPFv2 interfaces changed (router-id 10.0.0.1), now on eth0(192.0.2.37/24), eth1(10.10.0.4/24)
```

Verify with `show ospf`.

> **Adjacency needs a shared segment, and shared subnets.** Hellos go to `224.0.0.5` with
> TTL 1, so neighbours must sit on the same layer-2 network — a per-router isolated switch or
> port group will never form an adjacency however the `network` statements are written. The
> hello handler currently compares only the area ID, not the netmask or the timers, so routers
> on *different* subnets over one wire will reach 2-Way and then fail to install each other's
> routes, because the next hop is not on a connected subnet. Put every router on the segment in
> one subnet.

### RIPv2 (`routing rip`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `network <cidr>` / `interface <ifname>` | CIDR / Interface | `[]` | Enables RIPv2 on matching networks/interfaces. |
| `passive-interface <ifname>` | Interface | `[]` | Suppresses RIP broadcasts on `<ifname>`. |
| `neighbor <ipv4>` | IPv4 | `[]` | Unicast RIP neighbor. |
| `default-information originate` | Flag | `false` | Originates `0.0.0.0/0` into RIP. |
| `timers update <sec>` / `timers timeout <sec>` | `u16` | `30` / `180` | Update and route-expiration timers. |

Verify with `show rip`.

---

## 4.6 IPv6 Router Advertisements & DHCPv6-PD (`routing ipv6`)

### Router Advertisements (`routing ipv6 ra <ifname>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `prefix <cidr>` | IPv6 CIDR | `[]` | Prefix advertised for SLAAC on `<ifname>`. |
| `managed [true\|false]` | Boolean | `false` | Sets the `M` flag (use DHCPv6 for addresses). |
| `other-config [true\|false]` | Boolean | `false` | Sets the `O` flag (use DHCPv6 for DNS/options). |
| `rdnss <ipv6>` | IPv6 address | `[]` | Recursive DNS server advertised in RA. |
| `disable [true\|false]` | Boolean | `false` | Disables RA on `<ifname>`. |

### DHCPv6 Prefix Delegation (`routing ipv6 dhcpv6-pd <wan_ifname>`)

Requests an IPv6 prefix (e.g. `/56`) from your ISP on `<wan_ifname>` and delegates `/64` slices to LAN interfaces using `sla-id`.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `prefix-length <48-64>` | `48`–`64` | `56` | Requested prefix length hint. |
| `interface <lan_ifname> [sla-id <0-255>]` | Interface + `u8` | `sla-id 0` | Assigns subnet `<sla-id>` from the delegated prefix to `<lan_ifname>`. |
| `disable [true\|false]` | Boolean | `false` | Disables DHCPv6-PD client. |

**Example:**

```text
bramble# set routing ipv6 dhcpv6-pd eth0 prefix-length 56
bramble# set routing ipv6 dhcpv6-pd eth0 interface eth1.10 sla-id 1
bramble# set routing ipv6 dhcpv6-pd eth0 interface eth1.20 sla-id 2
bramble# set routing ipv6 ra eth1.10 rdnss 2606:4700:4700::1111
bramble# commit
```

---

## 4.7 VRRP High Availability (`service vrrp`)

VRRP provides active/passive gateway failover between two Bramble routers sharing a Virtual IP (VIP). Each enabled group requires `interface`, `vrid` (`1–255`), `priority >= 1`, and at least one `virtual-address`. `(interface, vrid)` pairs must be unique.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Group label. |
| `interface <ifname>` | Interface | Required | L2 interface for VRRP multicast advertisements. |
| `vrid <1-255>` | `1`–`255` | Required | Virtual Router ID (must match on both peers). |
| `priority <1-255>` | `1`–`255` | `100` | Highest priority becomes **MASTER** (e.g. `200` on primary, `100` on backup). |
| `advertise-interval <1-255>` | Seconds | `1` | VRRP advertisement interval. |
| `preempt [true\|false]` | Boolean | `true` | Higher-priority router reclaims MASTER when it recovers. |
| `virtual-address <cidr>` | CIDR | Required | Shared VIP(s) floating between MASTER and BACKUP. |
| `disable [true\|false]` | Boolean | `false` | Disables the VRRP group. |

**Example (Primary Router):**

```text
bramble# set service vrrp group lan1 description "LAN Gateway VIP"
bramble# set service vrrp group lan1 interface eth1
bramble# set service vrrp group lan1 vrid 10
bramble# set service vrrp group lan1 priority 200
bramble# set service vrrp group lan1 virtual-address 10.10.1.1/24
bramble# commit
```

**Expected outcome (`do show vrrp`):**

```text
Group | Interface | VRID | Prio | State  | Master IP  | Trans | VIPs
lan1  | eth1      | 10   | 200  | MASTER | 10.10.1.2  | 1     | 10.10.1.1/24
```

---

## 4.8 OSPFv3 for IPv6 (`routing ospfv3`)

A separate daemon from OSPFv2, speaking OSPFv3 (RFC 5340) over raw IPv6 to `ff02::5`.

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `router-id` | IPv4-format ID | 32-bit router ID. Defaults to `0.0.0.1` if unset — set it explicitly. |
| `area <id> interface <ifname>` | interface name, repeatable | Interfaces to run OSPFv3 on. Unlike OSPFv2 there is no `network` statement; membership is named directly. |
| `passive-interface <ifname>` | interface name, repeatable | Advertise the interface but send no Hellos on it. |

```
bramble# set routing ospfv3 router-id 10.10.1.1
bramble# set routing ospfv3 area 0.0.0.0 interface eth1
bramble# set routing ospfv3 passive-interface eth2
bramble# commit
```

Check with `show ospfv3`.

> [!IMPORTANT]
> **Interfaces are bound once, at daemon start.** The multicast group is joined for each configured interface when `brambled` starts; an interface that does not exist yet at that moment is never picked up. Create tunnels, VLANs and bonds before enabling OSPFv3 on them, and restart `brambled` (or reboot) after adding one. OSPFv2 re-scans every 15 seconds; OSPFv3 does not.

> [!WARNING]
> Two gaps worth knowing before you build a topology on it:
>
> - The Interface ID in every Hello is hard-coded to `1`. RFC 5340 §A.3.2 expects it to be unique per interface, and neighbours key on Router-ID plus Interface ID. Running OSPFv3 on **two interfaces toward the same neighbour** will collide. One interface per neighbour pair is safe.
> - DR/BDR election is not implemented — Hellos carry priority 1 and an unspecified DR and BDR. On a broadcast segment with more than two routers, behaviour is not RFC-conformant.
>
> `set routing ospfv3 default-information originate` is accepted, rendered and completed, but the daemon never reads it. No default route is originated. See [Feature Status §12.4](12-feature-status-and-limitations.md).

---

## 4.9 BFD (`routing bfd`)

Bidirectional Forwarding Detection (RFC 5880) gives sub-second liveness detection to BGP peers, far faster than BGP's own hold timer.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `peer <ip> min-tx` | milliseconds | 300 | Desired minimum transmit interval. |
| `peer <ip> min-rx` | milliseconds | 300 | Required minimum receive interval. |
| `peer <ip> multiplier` | integer | 3 | Detect-multiplier; the session drops after this many missed intervals. |
| `peer <ip> source-address` | IP address | — | Source for control packets, when the route to the peer would pick the wrong one. |
| `peer <ip> disable` | — | — | Keep the configuration, stop the session. |

```
bramble# set routing bfd peer 172.30.19.148 min-tx 200
bramble# set routing bfd peer 172.30.19.148 min-rx 200
bramble# set routing bfd peer 172.30.19.148 multiplier 3
bramble# commit
```

Check with `show bfd`.

A BFD peer on its own only produces a session and a status line. To make BGP act on it, enable BFD on the neighbour as well, and give the BFD peer the **same address** as the BGP neighbour:

```
bramble# set routing bfd peer 172.30.19.148 min-tx 200
bramble# set routing bgp 65001 neighbor 172.30.19.148 bfd
bramble# commit
```

With both in place, an established BGP session is torn down as soon as its BFD peer reports `Down`, logged as `BGP neighbor <ip>: BFD peer Down; tearing down session`, instead of waiting out the BGP hold timer. Without `neighbor <ip> bfd`, the BFD session runs and is displayed but influences nothing.

---

## 4.10 Route Policy (`routing prefix-list`, `routing route-map`)

Prefix-lists filter by prefix; route-maps act on what survives. Both are attached to a BGP neighbour.

### Prefix-lists

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `rule <n> action` | `permit` \| `deny` | Verdict for a matching prefix. Rules are evaluated in ascending numeric order. |
| `rule <n> prefix` | `<network>/<len>` | The prefix to match. |
| `rule <n> ge` | prefix length | Match prefixes at least this long. |
| `rule <n> le` | prefix length | Match prefixes at most this long. |

### Route-maps

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `rule <n> action` | `permit` \| `deny` | Whether a matching route is accepted. |
| `rule <n> match prefix-list` | prefix-list name | Match routes the named prefix-list permits. |
| `rule <n> match community` | `<asn>:<value>` | Match a BGP community. |
| `rule <n> set local-preference` | integer | Set LOCAL_PREF on accepted routes. |
| `rule <n> set metric` | integer | Set MED. |
| `rule <n> set as-path-prepend` | count | Prepend the local ASN this many times. |
| `rule <n> set community` | `<asn>:<value>` | Attach a community. |

```
bramble# set routing prefix-list customer rule 10 action permit
bramble# set routing prefix-list customer rule 10 prefix 10.10.0.0/16
bramble# set routing prefix-list customer rule 10 le 24
bramble# set routing route-map from-customer rule 10 action permit
bramble# set routing route-map from-customer rule 10 match prefix-list customer
bramble# set routing route-map from-customer rule 10 set local-preference 200
bramble# set routing bgp 65001 neighbor 172.30.19.148 route-map-in from-customer
bramble# commit
```

`route-map-out` applies the same way to advertisements. For IPv6, add `ipv6-unicast` to the neighbour and advertise with `ipv6-network`:

```
bramble# set routing bgp 65001 neighbor 2001:db8::1 ipv6-unicast
bramble# set routing bgp 65001 ipv6-network 2001:db8:10::/48
```

---

## 4.11 Multicast Routing (`routing igmp-proxy`, `routing mld-proxy`, `routing pim`)

Use IGMP/MLDv2 proxy for simple upstream/downstream topologies without a multicast routing protocol, or PIM-SM (with static RP or RFC 5059 BSR dynamic RP discovery) for routed multicast domains. Do not enable both on the same interfaces.

### IGMP / MLDv2 proxy

The simple case: one upstream, one or more downstreams, no multicast routing protocol on the wire. `routing mld-proxy` provides the IPv6 MLDv2 (`RFC 3810`/`4605`) counterpart to `routing igmp-proxy`.

```
bramble# set routing igmp-proxy enable true
bramble# set routing igmp-proxy interface eth0 role upstream
bramble# set routing igmp-proxy interface eth1 role downstream
bramble# set routing igmp-proxy interface eth1 alt-subnet 10.10.1.0/24
bramble# commit
```

`role` is `upstream` or `downstream`; `alt-subnet` whitelists additional source subnets; `threshold` sets the minimum TTL a packet needs to be forwarded.

### PIM-SM & BSR (`RFC 7761` / `RFC 5059`)

```
bramble# set routing pim enable true
bramble# set routing pim interface eth1
bramble# set routing pim rp 10.10.1.1
bramble# set routing pim rp 10.10.1.1 group 239.0.0.0/8
bramble# set routing pim spt-threshold 0
bramble# commit
```

In addition to static RPs, `routing pim bsr` supports RFC 5059 Candidate-BSR and Candidate-RP dynamic RP discovery. Check multicast state with `show multicast` (and see [Lab 16: PIM-BSR & MLDv2](../labs/lab_16_multicast_pim_mld.md)).

---

## 4.12 Conntrack Synchronisation (`service conntrack-sync`)

VRRP moves the address; conntrack sync moves the connection state behind it, so established sessions survive a failover instead of being dropped by the new master's `ct state` rules.

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `enable` | `true` \| `false` | Turn the service on. |
| `interface` | interface name | Interface carrying sync traffic. Use a dedicated link or a trusted LAN. |
| `peer-address` | IP address | The other node. **Required** when enabled: batches from any other source are dropped. |
| `port` | `1`–`65535` | UDP port for the sync stream. |
| `sync-interval` | seconds | How often state is pushed. |
| `secret` | 16+ characters | Shared secret, identical on both nodes. **Required** when enabled. |
| `disable` | — | Keep the configuration, stop the service. |

```
bramble# set service conntrack-sync enable true
bramble# set service conntrack-sync interface eth2
bramble# set service conntrack-sync peer-address 10.10.254.2
bramble# set service conntrack-sync port 3780
bramble# set service conntrack-sync sync-interval 1
bramble# set service conntrack-sync secret <same-on-both-nodes>
bramble# commit
```

Check with `show conntrack-sync`. Its `auth` line reads `ChaCha20-Poly1305 AEAD (v3 encrypted)` when a shared `secret` is configured.

Each batch carries a timestamp and an HMAC-SHA256 over its contents. A receiver drops anything that
does not come from `peer-address`, does not verify against the secret, or is more than 30 seconds
from its own clock — so the two nodes need roughly agreeing time, which `service ntp` already
provides. Dropped batches are logged at most once a minute per reason, naming whether the cause was
the secret, the clock or the format.

> [!NOTE]
> Before 0.12.0 the stream was unauthenticated: anything that could reach the port could inject
> conntrack entries and walk through `ct state new` rules. A configuration that enables sync without
> a `secret` is now refused at `commit`, so upgrading a 0.11.6 HA pair needs the secret added to both
> nodes. The daemon will not bind the port without one.

> [!NOTE]
> Since **`0.15.0`**, conntrack sync defaults to **v3 ChaCha20-Poly1305 wire encryption** (`set service conntrack-sync encryption enable`, default on) using a key derived from `secret`, protecting connection tuples from passive listeners on the HA link. Set `encryption disable` only when interoperating with an older v2 node. Keep sync on a dedicated point-to-point link or inside WireGuard, and do not permit the sync port from untrusted zones.

---

## 4.13 Extended RFC Routing Suite (Milestone 14)

In addition to BGP-4/MP-BGP, OSPFv2/OSPFv3, and RIPv2, Bramble implements a suite of open IETF/ISO routing protocols directly in Rust (all with CLI/SSH, REST API, and Web UI parity, and verified against FRR 10.3 / RouterOS 7 in [`docs/labs/`](../labs/)):

| Protocol | Config Path | `show` Command | RFCs & Lab Guide |
| :--- | :--- | :--- | :--- |
| **RIPng** | `routing ripng` | `show ripng` | RFC 2080 — [Lab 9](../labs/lab_9_ripng.md) |
| **Babel** | `routing babel` | `show babel` | RFC 8966, HMAC RFC 8967, v4-over-v6 RFC 9229 — [Lab 10](../labs/lab_10_babel.md) |
| **IS-IS** | `routing isis` | `show isis` | ISO/IEC 10589, RFC 1195, IPv6 RFC 5308, MT RFC 5120 — [Lab 11](../labs/lab_11_isis.md) |
| **MPLS / LDP** | `routing mpls` / `routing ldp` | `show mpls` / `show ldp` | RFC 5036 (`mpls_router`/`mpls_iptunnel`/`mpls_gso` bundled) — [Lab 12](../labs/lab_12_mpls_ldp.md) |
| **BGP EVPN** | `routing evpn` | `show evpn` | RFC 7432, RFC 8365 (VXLAN control plane) — [Lab 13](../labs/lab_13_evpn.md) |
| **RPKI / RTR** | `routing rpki` | `show rpki` | RFC 8210, RFC 6811 (ROA origin validation in route-maps) — [Lab 14](../labs/lab_14_rpki.md) |
| **NHRP** | `routing nhrp` | `show nhrp` | RFC 2332 (dynamic multipoint GRE/IPsec overlays) — [Lab 15](../labs/lab_15_nhrp.md) |
| **RSVP-TE** | `routing rsvp-te` | `show rsvp-te` | RFC 3209 (traffic engineering tunnels) — [Lab 17](../labs/lab_17_rsvp_te_srv6.md) |
| **Segment Routing** | `routing segment-routing` | `show segment-routing` | SR-MPLS & SRv6 RFC 8402 / 8986 / 8754 — [Lab 17](../labs/lab_17_rsvp_te_srv6.md) |

BGP-4/MP-BGP also supports **Extended Next Hop / BGP Unnumbered** (`RFC 8950`, [Lab 21](../labs/lab_21_bgp_unnumbered_rfc8950.md)), **Graceful Restart** (`RFC 4724`), and **TCP MD5 (`RFC 2385`) / TCP-AO (`RFC 5925`)** session authentication ([Lab 18](../labs/lab_18_bgp_advanced.md)).
