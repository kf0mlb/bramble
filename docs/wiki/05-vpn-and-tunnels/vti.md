<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# VTI (Virtual Tunnel Interface)

A **Virtual Tunnel Interface (`encapsulation vti`)** is a Linux `ip_vti` interface bound to kernel XFRM / [IPsec](ipsec.md) using a numeric `key` (XFRM mark). It turns policy-based IPsec into a **route-based VPN interface**, making it easy to:
- Assign the tunnel to a dedicated firewall zone (`firewall zone vpn interface vti0`).
- Run dynamic routing protocols (**BGP** or **OSPF**) over IPsec instead of maintaining static traffic selectors for every new subnet.
- Use ECMP or Policy-Based Routing across redundant IPsec tunnels.

---

## Configuration (`interfaces tunnel <ifname>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `encapsulation vti` | `vti` | Selects the kernel `ip_vti` driver (bundled in the default image). |
| `local-ip <ipv4>` | IPv4 address | Local underlay IP (matches IPsec `local-address`). |
| `remote-ip <ipv4>` | IPv4 address | Remote peer underlay IP (matches IPsec `peer`). |
| `key <0-4294967295>` | 32-bit mark | XFRM key/mark tying this VTI link to its IPsec SA. Both ends must configure matching tunnel endpoints. |
| `address <cidr>` | IPv4/IPv6 CIDR | Point-to-point overlay IP (e.g. `10.255.1.1/30`). |
| `mtu <bytes>` | Integer (recommended `1436` or `1400`) | Accounts for IPsec ESP + outer IP header overhead. |
| `ttl <1-255>` | `u8` | Outer IPv4 TTL. |
| `disable` | Flag | Leaves the link down while retaining configuration. |

### Example: Route-Based VTI Interface

```text
bramble# set interfaces tunnel vti0 encapsulation vti
bramble# set interfaces tunnel vti0 local-ip 203.0.113.10
bramble# set interfaces tunnel vti0 remote-ip 198.51.100.20
bramble# set interfaces tunnel vti0 key 10
bramble# set interfaces tunnel vti0 address 10.255.1.1/30
bramble# set interfaces tunnel vti0 mtu 1400

bramble# set firewall zone vpn interface vti0
bramble# set firewall policy from vpn to lan default-action accept
bramble# set firewall policy from lan to vpn default-action accept
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show interfaces
bramble> show vpn ipsec sa
bramble> ping 10.255.1.2
```

- Confirm the underlying IPsec SA is established (`show vpn ipsec sa`) before troubleshooting routing across `vti0`.
- Lower `mtu` to `1380`–`1400` if the underlay uses PPPoE (`1492`) or NAT-T (`UDP/4500`).

---

## Further Reading

- [IPsec Site-to-Site VPN (IKEv2)](ipsec.md)
- [GRE](gre.md) · [VXLAN](vxlan.md)
- [Lab 4: Overlay Tunnels](../../labs/lab_4_overlay_tunnels.md)
