<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Policy-Based Routing (PBR)

Standard destination-based routing looks only at the packet's destination IP in the `main` routing table. **Policy-Based Routing (PBR)** lets you match packets by **source subnet**, **destination subnet**, or **ingress interface** and steer them into a separate Linux routing table (`ip -4 rule` / `ip -6 rule`) with its own default gateway and routes.

---

## How PBR Works in Bramble

1. You define one or more **custom routing tables** (`routing table <id>`) containing routes for an alternate path (for example, a backup LTE WAN, a WireGuard exit tunnel, or an isolated VRF-like guest egress).
2. You define ordered **policy rules** (`routing policy rule <num>`) that select matching packets and send them to `table <id>`.
3. On `commit`, Bramble programs Linux `rtnetlink` policy rules for both IPv4 and IPv6 in the priority band **`1000–32000`**.

### Constraints & Validation Rules

- **Reserved Linux Table IDs:** Tables `0` (`unspec`), `253` (`default`), `254` (`main`), and `255` (`local`) are reserved by Linux and rejected at `commit`. Use IDs like `10`, `20`, `100`, etc.
- **Address-Family Purity:** A single rule cannot mix an IPv4 `source` with an IPv6 `destination`. Mixed-family rules are rejected at `commit`.
- **Priority Band Ownership:** Bramble owns `ip rule` priorities `1000–32000` in both families and reconciles them declaratively (removing unmanaged rules in that band).
- **Local Subnets Still Need Reachability:** If a custom table only contains `0.0.0.0/0`, traffic matching the policy rule will go straight to that gateway even if it was destined for another local VLAN. Either add the local VLAN prefixes to the custom table or insert a higher-priority rule matching internal RFC 1918 traffic to `table 254` (or use `destination` scoping).

---

## Configuration (`routing table` & `routing policy`)

### Custom Routing Tables

| Command | Values | Explanation |
| :--- | :--- | :--- |
| `set routing table <id> description <text>` | String | Human-readable label for custom table `<id>`. |
| `set routing table <id> route <cidr> next-hop <ip>` | IPv4/IPv6 CIDR + IP | Route installed inside table `<id>`. |

### Policy Rules

| Command | Values | Explanation |
| :--- | :--- | :--- |
| `set routing policy rule <num> description <text>` | String | Rule label. |
| `set routing policy rule <num> source <cidr>` | IPv4/IPv6 CIDR | Match source address/subnet. |
| `set routing policy rule <num> destination <cidr>` | IPv4/IPv6 CIDR | Match destination address/subnet. |
| `set routing policy rule <num> inbound-interface <ifname>` | Interface name | Match ingress interface (e.g. `eth1.30`). |
| `set routing policy rule <num> table <id>` | `u32` (not `0`, `253–255`) | Target custom routing table (required when enabled). |
| `set routing policy rule <num> disable [true\|false]` | Boolean (`false`) | Temporarily disables the rule without deleting it. |

---

## Example: Pin Guest VLAN (`10.10.30.0/24`) to Backup LTE WAN (`eth2`)

```text
# 1. Create custom routing table 20 pointing out Backup LTE WAN
bramble# set routing table 20 description "Backup LTE WAN"
bramble# set routing table 20 route 0.0.0.0/0 next-hop 192.0.2.1

# 2. Steer Guest VLAN (10.10.30.0/24) into table 20
bramble# set routing policy rule 10 description "Guest VLAN via LTE"
bramble# set routing policy rule 10 source 10.10.30.0/24
bramble# set routing policy rule 10 table 20

# 3. Ensure NAT masquerade exists on eth2 so Guest traffic translates properly
bramble# set nat source rule 110 outbound-interface eth2
bramble# set nat source rule 110 source address 10.10.30.0/24
bramble# set nat source rule 110 translation address masquerade
bramble# commit
```

### Example: IPv6 Policy-Based Routing

```text
bramble# set routing table 26 description "Secondary IPv6 Transit"
bramble# set routing table 26 route ::/0 next-hop 2001:db8:2::1
bramble# set routing policy rule 20 description "Lab IPv6 subnet via secondary transit"
bramble# set routing policy rule 20 source 2001:db8:30::/64
bramble# set routing policy rule 20 table 26
bramble# commit
```

---

## Verification & Troubleshooting

- Verify routes with `show routes` and test path selection from a client on the matched subnet with `traceroute 1.1.1.1`.
- **Packets blackholed after enabling PBR:** Confirm `nat source` exists for the alternate egress interface (`eth2`) and that `firewall policy from <lan-zone> to wan` permits the egress zone (`eth2` must belong to `wan` or a zone permitted by policy).

---

## Further Reading

- [WAN Failover & ECMP](wan-failover-and-ecmp.md) — active health-checked failover and multipath load balancing
- [Network Address Translation (NAT)](../03-firewall-and-nat/nat.md) — multi-WAN source NAT
- [Lab 5: Multi-WAN & PBR](../../labs/lab_5_multi-wan.md)
