<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Static Routing

Static routes install explicit IPv4 and IPv6 prefixes directly into the Linux `main` routing table via `rtnetlink`. Because Bramble's dataplane reconciler diffs static routes on every `commit`, deleting a static route withdraws it from the kernel immediately without a reboot.

---

## When to Use Static Routing

- **Simple edge networks** with a static ISP gateway (`0.0.0.0/0` or `::/0`).
- **Stub downstream subnets** behind a Layer-3 core switch or lab router where running OSPF or BGP is unnecessary.
- **Floating backup routes** using a higher `distance` (metric) than a primary static or dynamic route.

---

## Configuration (`routing static`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set routing static route <cidr> next-hop <ip>` | IPv4 or IPv6 address | Required | Next-hop gateway IP (must match the address family of `<cidr>`). |
| `set routing static route <cidr> distance <0-255>` | `u8` (`0`–`255`) | Kernel default | Administrative distance / route metric. Lower values are preferred when multiple routes exist for the same prefix. |
| `set routing static route <cidr> description <text>` | String | Unset | Optional human-readable note. |

### Example: Default Gateway + Downstream Lab Subnet + Floating Backup

```text
bramble# set routing static route 0.0.0.0/0 next-hop 203.0.113.1
bramble# set routing static route 0.0.0.0/0 distance 10
bramble# set routing static route 0.0.0.0/0 description "Primary ISP default gateway"

bramble# set routing static route 192.168.50.0/24 next-hop 10.10.1.254
bramble# set routing static route 192.168.50.0/24 distance 10
bramble# set routing static route 192.168.50.0/24 description "Lab subnet via core switch"

bramble# set routing static route 2001:db8:50::/48 next-hop 2001:db8:1::254
bramble# set routing static route 2001:db8:50::/48 description "IPv6 lab subnet"
bramble# commit
```

---

## Verification & Troubleshooting

Inspect the live kernel routing table with `show routes` (or `show ip route`):

```text
bramble> show routes
Prefix          | Next-Hop    | Interface | Source
0.0.0.0/0       | 203.0.113.1 | eth0      | static
10.10.1.0/24    | -           | eth1      | kernel
192.168.50.0/24 | 10.10.1.254 | eth1      | static
```

- **Next-hop unreachable:** Linux refuses to install a static route if `next-hop` is not reachable via a connected interface subnet. Confirm the egress interface is `up` and holds an IP in the same subnet as `next-hop`.
- **Route shadowing:** Remember longest-prefix match always wins over `distance` — a `/24` beats a `/16` regardless of metric.

---

## Further Reading

- [Policy-Based Routing (PBR)](policy-based-routing.md) — steering traffic into custom routing tables by source, destination, or ingress interface
- [WAN Failover & ECMP](wan-failover-and-ecmp.md) — health-checked dual-WAN default route failover and weighted multipath
