<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# IPv6 Router Advertisements & DHCPv6-PD

Bramble implements native pure-Rust **IPv6 Router Advertisements (RFC 4861 / RFC 8106 RDNSS)** and a **DHCPv6 Prefix Delegation (DHCPv6-PD, RFC 8415)** client — no `radvd` or `dhcp6c` required.

---

## How Dual-Stack Residential & Business IPv6 Works

1. Your ISP assigns your WAN interface (`eth0` or `pppoe0`) a dynamic routed prefix (typically a `/56` or `/60`) via **DHCPv6-PD** (`Solicit → Advertise → Request → Reply`, with automatic `Renew`/`Rebind`).
2. Bramble carves `/64` sub-prefixes out of that delegated block using each LAN interface's **`sla-id`** (e.g. `sla-id 1` → `...:01::/64` on `eth1.10`, `sla-id 2` → `...:02::/64` on `eth1.20`) and assigns `::1/64` to each LAN interface.
3. **Router Advertisements (RA)** periodically broadcast those `/64` prefixes and DNS servers (`rdnss`) on each LAN segment so clients automatically configure global IPv6 addresses via **SLAAC** (Stateless Address Autoconfiguration).

---

## DHCPv6 Prefix Delegation (`routing ipv6 dhcpv6-pd <wan_ifname>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `prefix-length <48-64>` | `48`–`64` | `56` | Prefix length hint requested from your ISP (commonly `56` or `60`). |
| `interface <lan_ifname> sla-id <0-255>` | Interface + `u8` | `0` | Assigns `/64` subnet `<sla-id>` from the delegated block to `<lan_ifname>`. |
| `disable [true\|false]` | Boolean | `false` | Disables the DHCPv6-PD client on `<wan_ifname>`. |

---

## Router Advertisements (`routing ipv6 ra <lan_ifname>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `prefix <cidr>` | IPv6 CIDR (repeatable) | `[]` | Static IPv6 `/64` prefix(es) advertised for SLAAC (not needed for prefixes automatically delegated by DHCPv6-PD). |
| `managed [true\|false]` | Boolean | `false` | Sets the `M` flag (tells clients to request addresses from a DHCPv6 server). |
| `other-config [true\|false]` | Boolean | `false` | Sets the `O` flag (tells clients to fetch DNS/options via DHCPv6). |
| `rdnss <ipv6>` | IPv6 address (repeatable) | `[]` | Recursive DNS server advertised directly in RA (RFC 8106). |
| `disable [true\|false]` | Boolean | `false` | Stops sending RAs on `<lan_ifname>`. |

### Example: ISP `/56` Delegation Across Two LAN VLANs

```text
# 1. Request a /56 from ISP on eth0 and assign /64 slices to VLAN 10 and VLAN 20
bramble# set routing ipv6 dhcpv6-pd eth0 prefix-length 56
bramble# set routing ipv6 dhcpv6-pd eth0 interface eth1.10 sla-id 1
bramble# set routing ipv6 dhcpv6-pd eth0 interface eth1.20 sla-id 2

# 2. Advertise DNS servers via RDNSS in Router Advertisements
bramble# set routing ipv6 ra eth1.10 rdnss 2606:4700:4700::1111
bramble# set routing ipv6 ra eth1.10 rdnss 2606:4700:4700::1001
bramble# set routing ipv6 ra eth1.20 rdnss 2606:4700:4700::1111

# 3. Allow DHCPv6 replies (UDP/546) and ICMPv6 on WAN → local
bramble# set firewall policy from wan to local rule 5 description "Allow ICMPv6"
bramble# set firewall policy from wan to local rule 5 action accept
bramble# set firewall policy from wan to local rule 5 protocol icmpv6
bramble# set firewall policy from wan to local rule 6 description "Allow DHCPv6-PD"
bramble# set firewall policy from wan to local rule 6 action accept
bramble# set firewall policy from wan to local rule 6 protocol udp
bramble# set firewall policy from wan to local rule 6 destination port 546
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show ipv6 dhcpv6-pd
bramble> show ipv6 ra
bramble> show interfaces
```

- **No prefix delegated:** Confirm `wan → local` allows **UDP port 546** (DHCPv6 client port) and **ICMPv6** (for Router Solicitation/Advertisement on WAN).
- **Firewalling IPv6:** Because `inet bramble` is dual-stack, `lan → wan default-action accept` allows outbound IPv6 automatically, while `* → lan` drops unsolicited inbound IPv6 by default (even though there is no NAT!).

---

## Further Reading

- [IPv6 Dual-Stack + WireGuard + Port Knocking Recipe](../08-sample-configurations/ipv6-dual-stack-wireguard-portknock.md)
- [Lab 8: IPv6 RA & DHCPv6-PD](../../labs/lab_8_ipv6.md)
