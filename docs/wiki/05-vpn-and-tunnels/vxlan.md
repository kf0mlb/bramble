<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# VXLAN Overlay Tunnels

**VXLAN (Virtual Extensible LAN, RFC 7348)** encapsulates Layer-2 Ethernet frames inside Layer-3 UDP packets (IANA port **`4789`**), letting you stretch a Layer-2 broadcast domain across routed Layer-3 networks. Each virtual segment is identified by a 24-bit **VNI (VXLAN Network Identifier)** (`0`–`16,777,215`).

Bramble supports both **static unicast VXLAN** (point-to-point VTEPs) and **dynamic control-plane VXLAN** driven by [BGP EVPN](../04-routing/evpn.md).

> [!WARNING]
> **VXLAN is plaintext on the wire.** Run VXLAN only over trusted private underlays, or tunnel it inside IPsec/WireGuard across untrusted networks.

---

## Configuration (`interfaces tunnel <ifname>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `encapsulation vxlan` | `vxlan` | Required | Selects the kernel `vxlan` driver (bundled in the default image). |
| `local-ip <ipv4>` | IPv4 address | Required | Local VTEP underlay IP. |
| `remote-ip <ipv4>` | IPv4 address | Unset | Remote VTEP underlay IP for static unicast VXLAN. |
| `vni <0-16777215>` | 24-bit VNI | Required | VXLAN Network Identifier (must match on all VTEPs in the segment). |
| `port <1-65535>` | `u16` | `4789` | UDP destination port (IANA standard is `4789`). |
| `address <cidr>` | IPv4/IPv6 CIDR | `[]` | Optional L3 IP directly on the VXLAN link (or omit and enslave `vxlan0` into a [bridge](../02-system-and-interfaces/interfaces.md#layer-2-bridging-interfaces-bridge-ifname)). |
| `mtu <bytes>` | Integer | `1450` | Leave 50 bytes for outer IPv4 (20 B) + UDP (8 B) + VXLAN (8 B) + inner Ethernet (14 B) headers on a 1500-byte underlay. |
| `ttl <1-255>` | `u8` | Kernel default | Outer IPv4 TTL. |
| `disable` | Flag | Enabled | Keeps config while leaving the interface down. |

### Example 1: Point-to-Point Routed VXLAN Link

```text
bramble# set interfaces tunnel vxlan0 encapsulation vxlan
bramble# set interfaces tunnel vxlan0 local-ip 10.10.1.1
bramble# set interfaces tunnel vxlan0 remote-ip 10.10.2.1
bramble# set interfaces tunnel vxlan0 vni 100
bramble# set interfaces tunnel vxlan0 port 4789
bramble# set interfaces tunnel vxlan0 address 172.16.100.1/30
bramble# set interfaces tunnel vxlan0 mtu 1450
bramble# commit
```

### Example 2: Bridging a Local Ethernet Port Across VXLAN

Omit `address` on both `eth2` and `vxlan0`, and bridge them together:

```text
bramble# set interfaces tunnel vxlan0 encapsulation vxlan
bramble# set interfaces tunnel vxlan0 local-ip 10.10.1.1
bramble# set interfaces tunnel vxlan0 remote-ip 10.10.2.1
bramble# set interfaces tunnel vxlan0 vni 100
bramble# set interfaces tunnel vxlan0 port 4789

bramble# set interfaces bridge br100 member eth2
bramble# set interfaces bridge br100 member vxlan0
bramble# set interfaces bridge br100 address 192.168.100.1/24
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show interfaces
```

- **Firewall:** Permit **UDP port `4789`** between VTEP underlay IPs on `local`.
- **MTU:** On a 1500-byte underlay, inner frames should not exceed `1450` bytes unless jumbo frames (e.g. MTU `1550`–`9000`) are enabled across the entire underlay path.

---

## Further Reading

- [BGP EVPN](../04-routing/evpn.md) — dynamically discover VTEPs and program VXLAN FDB entries with MP-BGP
- [GRE](gre.md) · [VTI](vti.md)
- Automated Interop Labs: [Lab 4: Overlay Tunnels](../../labs/lab_4_overlay_tunnels.md) · [Lab 13: BGP EVPN VXLAN](../../labs/lab_13_evpn.md)
