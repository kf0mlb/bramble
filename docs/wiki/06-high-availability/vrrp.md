<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# VRRP High Availability

**VRRP (Virtual Router Redundancy Protocol)** provides active/passive gateway failover between two (or more) Bramble routers sharing one or more **Virtual IP (VIP)** addresses. If the `MASTER` router powers off, reboots, or loses link, the `BACKUP` router takes over the VIP and sends gratuitous ARPs so LAN clients keep their default gateway without any reconfiguration.

---

## How VRRP Works in an HA Pair

1. Both routers hold unique **real interface IPs** on the shared segment (for example, `10.10.1.2/24` on Primary and `10.10.1.3/24` on Standby).
2. Both routers join the same VRRP `vrid` (e.g. `10`) with the same `virtual-address` (`10.10.1.1/24`), which is the default gateway advertised to LAN clients.
3. The router with the **highest `priority`** (e.g. `200` vs `100`) becomes **`MASTER`**, installs `10.10.1.1/24` on its interface, and sends periodic VRRP advertisements (IP protocol `112` to multicast `224.0.0.18`).
4. If the backup misses 3 consecutive advertisements (`3 × advertise-interval` + skew time), it promotes itself to `MASTER` and claims the VIP.
5. With `preempt true` (default), when the higher-priority primary recovers, it automatically reclaims `MASTER`. Set `preempt false` if you prefer the backup to remain active until manually failed back.

> [!TIP]
> VRRP moves the **IP address**, not **stateful firewall connections** or **DHCP leases**. For seamless stateful failover across a two-node HA pair, pair VRRP with:
> - [Conntrack Synchronisation](conntrack-sync.md) so active TCP/NAT sessions survive failover.
> - [DHCPv4 VRRP Binding & Lease Sync](../07-services/dhcp.md#high-availability-vrrp-binding--lease-sync) so only the active `MASTER` hands out leases and both nodes share the lease table.

---

## Validation Rules

- Every enabled VRRP group requires `interface`, `vrid` (`1`–`255`), `priority >= 1`, and at least one `virtual-address`.
- Every `(interface, vrid)` pair must be globally unique on the router.

---

## Configuration (`service vrrp group <name>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Human-readable group label. |
| `interface <ifname>` | Interface name | Required | L2 interface carrying VRRP advertisements and the VIP. |
| `vrid <1-255>` | `1`–`255` | Required | Virtual Router ID (must match across all peers in the group). |
| `priority <1-255>` | `1`–`255` | `100` | Election priority; highest value becomes `MASTER` (e.g. `200` primary, `100` standby). |
| `advertise-interval <1-255>` | Seconds | `1` | Advertisement interval (must match across peers). |
| `preempt [true\|false]` | Boolean | `true` | Allows a recovering higher-priority node to reclaim `MASTER`. |
| `virtual-address <cidr>` | IPv4/IPv6 CIDR (repeatable) | Required | Shared VIP(s) floating between `MASTER` and `BACKUP`. |
| `disable [true\|false]` | Boolean | `false` | Disables the VRRP group without deleting it. |

### Example: Primary Router (`priority 200`)

```text
bramble# set interfaces ethernet eth1 address 10.10.1.2/24
bramble# set service vrrp group lan1 description "LAN Gateway VIP"
bramble# set service vrrp group lan1 interface eth1
bramble# set service vrrp group lan1 vrid 10
bramble# set service vrrp group lan1 priority 200
bramble# set service vrrp group lan1 advertise-interval 1
bramble# set service vrrp group lan1 preempt true
bramble# set service vrrp group lan1 virtual-address 10.10.1.1/24
bramble# commit
```

On the **Standby Router**, configure the exact same `vrid 10` and `virtual-address 10.10.1.1/24`, but give it `eth1 address 10.10.1.3/24` and `priority 100`.

---

## Verification & Troubleshooting

```text
bramble> show vrrp
Group | Interface | VRID | Prio | State  | Master IP  | Trans | VIPs
lan1  | eth1      | 10   | 200  | MASTER | 10.10.1.2  | 1     | 10.10.1.1/24
```

- **Split-brain (both routers show `MASTER`):** Almost always caused by either a firewall blocking VRRP (IP protocol `112` to `224.0.0.18`) toward `local`, or a switch/VLAN mismatch preventing L2 multicast between the two routers.
- **High `Trans` (transition) count:** Indicates flapping — check link stability, CPU load, or mismatched `advertise-interval`.

---

## Further Reading

- [Conntrack Synchronisation](conntrack-sync.md) — replicate stateful firewall/NAT flows across HA peers
- [DHCPv4 Server](../07-services/dhcp.md) — bind DHCP to VRRP `MASTER` and replicate leases
- [HA Pair + LACP + IPsec + OSPF Recipe](../08-sample-configurations/ha-pair-with-ipsec-and-ospf.md)
- [Lab 2: VRRP High Availability](../../labs/lab_2_vrrp.md)
