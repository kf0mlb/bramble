<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# GRE Overlay Tunnels

**Generic Routing Encapsulation (GRE, IP protocol 47)** creates a point-to-point Layer-3 tunnel over an IPv4 underlay. Unlike policy-based IPsec, a GRE interface (`interfaces tunnel <name> encapsulation gre`) is a real Linux network link — it holds its own IPv4/IPv6 overlay address, can join a firewall zone, and carries multicast packets for dynamic routing protocols (**OSPF, RIP, PIM, NHRP**).

> [!WARNING]
> **GRE is plaintext on the wire.** Never run sensitive traffic over raw GRE across the public Internet — wrap GRE inside [IPsec](ipsec.md) or use [WireGuard](wireguard.md) / [VTI](vti.md) on untrusted underlays.

---

## Configuration (`interfaces tunnel <ifname>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `encapsulation gre` | `gre` | Selects the kernel `ip_gre` driver (bundled in the default image). |
| `local-ip <ipv4>` | IPv4 address | Local underlay source IP (must be an address held by this router). |
| `remote-ip <ipv4>` | IPv4 address | Remote peer's underlay IP. |
| `address <cidr>` | IPv4/IPv6 CIDR (repeatable) | Overlay IP address(es) on the tunnel link (e.g. `10.255.0.1/30`). |
| `key <0-4294967295>` | Optional 32-bit key | GRE tunnel key (both ends must match if set). |
| `ttl <1-255>` | `u8` | Outer IPv4 header TTL. |
| `mtu <bytes>` | Integer (recommended `1476`) | Leave 24 bytes for the outer IPv4 (20 B) + GRE (4 B) headers on a 1500-byte underlay (use `1472` if `key` is set). |
| `disable` | Flag | Keeps config while leaving the tunnel link down. |

### Example: GRE Point-to-Point Link

```text
bramble# set interfaces tunnel tun0 encapsulation gre
bramble# set interfaces tunnel tun0 local-ip 203.0.113.10
bramble# set interfaces tunnel tun0 remote-ip 198.51.100.20
bramble# set interfaces tunnel tun0 address 10.255.0.1/30
bramble# set interfaces tunnel tun0 key 100
bramble# set interfaces tunnel tun0 ttl 64
bramble# set interfaces tunnel tun0 mtu 1472

bramble# set firewall zone tunnel interface tun0
bramble# set firewall policy from tunnel to lan default-action accept
bramble# set firewall policy from lan to tunnel default-action accept
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show interfaces
bramble> ping 10.255.0.2
```

- **Firewall:** Underlay firewalls between the two endpoints must allow **IP protocol 47 (GRE)**.
- **MTU / Fragmentation:** If small pings succeed over GRE but large HTTPS/SSH transfers stall, lower `mtu` (e.g. `1476` → `1400` if also traversing PPPoE or IPsec).

---

## Further Reading

- [NHRP](../04-routing/nhrp.md) — dynamic multipoint GRE overlays (DMVPN-style hub-and-spoke)
- [VTI](vti.md) · [VXLAN](vxlan.md)
- [Lab 4: Overlay Tunnels](../../labs/lab_4_overlay_tunnels.md)
