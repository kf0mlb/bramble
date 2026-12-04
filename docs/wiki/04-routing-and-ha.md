<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 4. Routing & High Availability

Bramble implements static routing, Policy-Based Routing (PBR), Dual-WAN failover, ECMP multipath, native BGP-4/OSPFv2/RIPv2, IPv6 RA/DHCPv6-PD, and VRRP active/passive HA directly in Rust using Linux `rtnetlink`.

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
