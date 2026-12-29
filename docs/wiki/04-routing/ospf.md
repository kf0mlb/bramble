<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# OSPF (OSPFv2 & OSPFv3)

Bramble implements both **OSPFv2 (RFC 2328, IPv4)** and **OSPFv3 (RFC 5340, IPv6)** directly in pure Rust (`bramble-services`). Both daemons maintain full Link-State Databases (LSDB), run two-pass **DR/BDR election** on multi-access broadcast segments (WaitTimer / BackupSeen, Network-LSA + Transit SPF), exchange Database Descriptions (DD), age/refresh LSAs, and compute shortest paths via Dijkstra SPF.

---

## How OSPF Works in Bramble

### Firewall Requirements
OSPF runs directly over IP (IP protocol **89**) to multicast addresses `224.0.0.5` / `224.0.0.6` (OSPFv2) and `ff02::5` / `ff02::6` (OSPFv3). Ensure your firewall permits protocol `89` (or `default-action accept` on trusted internal/p2p zones) toward `local`.

### Interface Discovery & DHCP Rescan
- **OSPFv2** matches `area <area_id> network <cidr>` statements against both statically configured and **live kernel** interface addresses, re-evaluating every **15 seconds**. Interfaces that obtain a DHCP lease after boot are automatically picked up; interfaces that lose their address are cleanly removed and their learned routes withdrawn.
- **OSPFv3** binds explicitly named interfaces (`area <area_id> interface <ifname>`), assigns unique kernel `ifindex` Interface IDs per RFC 5340 §A.3.2, and periodically re-checks `ff02::5` multicast membership on every hello tick so late-appearing VLANs/tunnels join automatically.
- **Eligible interfaces:** Ethernet, VLAN sub-interfaces (`vif`), LACP bonds, bridges, and GRE/VTI tunnels. **WireGuard is not eligible** for multicast OSPF Hellos because WireGuard interfaces do not support link-local multicast.

---

## OSPFv2 (`routing ospf`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `router-id <ipv4>` | IPv4 address | 32-bit OSPF Router ID (set explicitly so it remains stable across interface changes). |
| `area <area_id> network <cidr>` | Area ID (e.g. `0.0.0.0`) + IPv4 CIDR | Enables OSPFv2 on any eligible interface holding an address within `<cidr>`. |
| `passive-interface <ifname>` | Interface name | Advertises the interface's connected subnet into OSPF without sending or accepting Hello packets on it (best practice for client LANs). |
| `default-information originate` | Flag | Originates a default route (`0.0.0.0/0`) into the OSPF domain. |

### Example: OSPFv2 Backbone Router

```text
bramble# set routing ospf router-id 10.10.1.1
bramble# set routing ospf area 0.0.0.0 network 10.99.0.0/30
bramble# set routing ospf area 0.0.0.0 network 10.10.1.0/24
bramble# set routing ospf passive-interface eth1
bramble# set routing ospf default-information originate
bramble# commit
```

---

## OSPFv3 (`routing ospfv3`)

OSPFv3 is configured per interface rather than by `network` prefix statement, reflecting RFC 5340's link-local adjacency model.

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `router-id <ipv4>` | 32-bit IPv4-format ID | Router ID (defaults to `0.0.0.1` if unset — always set explicitly to a unique ID per router). |
| `area <area_id> interface <ifname>` | Area ID + interface name | Runs OSPFv3 on `<ifname>` in `<area_id>`. Repeatable. |
| `passive-interface <ifname>` | Interface name | Advertises the interface's IPv6 prefixes without sending Hellos on `<ifname>`. |
| `default-information originate` | Flag | Originates an IPv6 default route (`::/0` AS-External-LSA, RFC 5340 §A.4.7). |

### Example: OSPFv3 Backbone Router

```text
bramble# set routing ospfv3 router-id 10.10.1.1
bramble# set routing ospfv3 area 0.0.0.0 interface eth1
bramble# set routing ospfv3 area 0.0.0.0 interface eth2
bramble# set routing ospfv3 passive-interface eth2
bramble# set routing ospfv3 default-information originate
bramble# commit
```

---

## Verification & Troubleshooting

| Command | What to Check |
| :--- | :--- |
| `show ospf` / `show ospfv3` | Neighbor Router IDs, state (`Full` / `2-Way`), DR/BDR roles, LSDB entries, and SPF-computed routes. |
| `show routes` | Confirm OSPF-learned routes appear in the Linux FIB. |
| `show log \| include ospf` | Check which interfaces the daemon matched on startup or rescan: `ospf: OSPFv2 daemon started (router-id 10.0.0.1) on eth0(...), eth1(...)`. |

### Common Adjacency Pitfalls

1. **No matching interface:** If `show log | include ospf` prints `OSPF configured but no local interface address matches any area network statement`, verify your `area <id> network <cidr>` covers the interface's actual IP.
2. **Mismatched subnet mask, Area ID, or timers:** OSPFv2 validates network mask, Area ID, HelloInterval, and RouterDeadInterval on incoming Hellos and rejects mismatched peers. All routers on a shared L2 segment must share the exact same subnet and Area ID.
3. **Stuck in `2-Way`:** On a multi-router broadcast segment, two DROTHER routers intentionally stay in `2-Way` with each other while forming `Full` adjacencies with the **DR** and **BDR**. That is normal RFC 2328/5340 behavior.
4. **Firewall blocking IP protocol 89:** Remember `* → local` defaults to `drop`. Permit traffic from your transit/LAN zone to `local`.

---

## Further Reading

- [BGP-4 & MP-BGP](bgp.md) — exterior routing and route policy
- [IS-IS](isis.md) — alternative link-state IGP operating directly over Layer 2
- Automated Interop Labs: [Lab 1: OSPF & BGP](../../labs/lab_1_ospf_bgp.md) · [Lab 22: 3-Router OSPF DR/BDR Interop (FRR & RouterOS)](../../labs/lab_22_ospf_3router_dr_bdr.md)
