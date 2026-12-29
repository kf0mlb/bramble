<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Dual-WAN Failover & ECMP Multipath

Bramble supports two complementary multi-WAN strategies:
- **Dual-WAN Failover (`routing wan-failover`):** Active/standby redundancy with continuous ICMP or TCP health probing and automatic conntrack flushing on switchover.
- **ECMP Weighted Multipath (`routing ecmp`):** Active/active per-flow load balancing across multiple WAN gateways using relative weights.

---

## Dual-WAN Failover (`routing wan-failover`)

### How the State Machine Works

1. Bramble sends periodic **ICMP** or **TCP** probes out each configured WAN interface toward its `probe-target`.
2. A link transitions from `up` → `down` after `fall-count` consecutive missed probes, and returns `down` → `up` after `rise-count` consecutive successful probes (hysteresis prevents flapping).
3. Among all `up` WANs, Bramble selects the interface with the **lowest `priority` number** (`1` beats `10`) and programs it as the active default route in the Linux `main` table.
4. When `flush-conntrack true` is set (default), switching WANs flushes `nf_conntrack` so NATed LAN sessions immediately re-establish over the new WAN IP instead of timing out against a dead NAT mapping.

### Configuration Parameters

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Enables the WAN failover supervisor. |
| `flush-conntrack [true\|false]` | Boolean | `true` | Flushes `nf_conntrack` on active-WAN change so stale NAT flows don't blackhole. |
| `interface <ifname> next-hop <ip>` | IPv4/IPv6 address | Unset | Gateway IP for this WAN (optional if learned via DHCP). |
| `interface <ifname> priority <n>` | `u32` | `10` | Lower number = higher preference (`1` = primary, `10` = backup). |
| `interface <ifname> probe-target <host\|ip>` | IP or hostname | Unset | External target probed through this WAN (use distinct targets per WAN, e.g. `1.1.1.1` and `8.8.8.8`). |
| `interface <ifname> probe-mode <icmp\|tcp>` | `icmp`, `tcp` | `icmp` | Probe protocol. Use `tcp` (e.g. port `443`) if an ISP deprioritizes or drops ICMP. |
| `interface <ifname> probe-port <port>` | `u16` | Unset | Destination TCP port when `probe-mode tcp` is used. |
| `interface <ifname> interval <sec>` | `>= 1` | `5` | Seconds between probes. |
| `interface <ifname> fall-count <n>` | `u32` | `3` | Consecutive failures required to mark WAN `down`. |
| `interface <ifname> rise-count <n>` | `u32` | `2` | Consecutive successes required to mark WAN `up`. |

### Example: Primary Fiber (`eth0`) + Backup LTE (`eth2`)

```text
bramble# set routing wan-failover enable true
bramble# set routing wan-failover flush-conntrack true

bramble# set routing wan-failover interface eth0 priority 1
bramble# set routing wan-failover interface eth0 probe-target 1.1.1.1
bramble# set routing wan-failover interface eth0 probe-mode icmp
bramble# set routing wan-failover interface eth0 interval 5
bramble# set routing wan-failover interface eth0 fall-count 3
bramble# set routing wan-failover interface eth0 rise-count 2

bramble# set routing wan-failover interface eth2 priority 10
bramble# set routing wan-failover interface eth2 next-hop 192.0.2.1
bramble# set routing wan-failover interface eth2 probe-target 8.8.8.8
bramble# set routing wan-failover interface eth2 probe-mode tcp
bramble# set routing wan-failover interface eth2 probe-port 443
bramble# commit
```

> [!IMPORTANT]
> Make sure **both** `eth0` and `eth2` are in `firewall zone wan` and **both** have `nat source` masquerade rules! See [Multi-WAN Source NAT](../03-firewall-and-nat/nat.md#multi-wan-source-nat).

Verify with `show wan-failover`:

```text
Interface | Prio | State | Active | Probe Target | RTT   | Next-Hop
eth0      | 1    | up    | yes    | 1.1.1.1      | 11 ms | 203.0.113.1
eth2      | 10   | up    | no     | 8.8.8.8      | 38 ms | 192.0.2.1
```

---

## ECMP Weighted Multipath (`routing ecmp`)

Equal-Cost Multi-Path (ECMP) installs a single Linux `rtnetlink` multipath default route with per-next-hop weights. The kernel hashes flows (source/destination IP + L4 ports) across the next-hops proportionally to their weights, keeping all packets of a single TCP/UDP flow on the same link to avoid out-of-order delivery.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Installs the multipath default route. Deleting/disabling withdraws it cleanly on `commit`. |
| `next-hop <ip> weight <1-255>` | `u8` (`>= 1`) | `1` | Relative traffic weight (`weight 3` + `weight 1` ≈ 75% / 25% flow split). |
| `next-hop <ip> interface <ifname>` | Interface name | Unset | Optional egress interface constraint. |
| `next-hop <ip> disable [true\|false]` | Boolean | `false` | Temporarily excludes this next-hop without deleting it. |

### Example: 75% / 25% Weighted Split Across Two Uplinks

```text
bramble# set routing ecmp enable true
bramble# set routing ecmp next-hop 203.0.113.1 weight 3
bramble# set routing ecmp next-hop 203.0.113.1 interface eth0
bramble# set routing ecmp next-hop 192.0.2.1 weight 1
bramble# set routing ecmp next-hop 192.0.2.1 interface eth2
bramble# commit
```

Verify with `show ecmp`:

```text
ECMP multipath (enabled):
  via 203.0.113.1 weight 3 dev eth0
  via 192.0.2.1 weight 1 dev eth2
```

> [!NOTE]
> ECMP distributes **flows**, not individual packets of a single connection. A single-stream download will run at the speed of whichever WAN it hashed onto, while multiple concurrent connections/users aggregate across both links.

---

## Further Reading

- [Policy-Based Routing (PBR)](policy-based-routing.md) — pin specific VLANs or servers to one WAN
- [Dual-WAN SMB Edge Recipe](../08-sample-configurations/dual-wan-smb-edge.md) — full working configuration
- [Lab 5: Multi-WAN & Failover](../../labs/lab_5_multi-wan.md)
