<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Interfaces

Bramble programs Linux kernel links, addresses, 802.1Q VLANs, PPPoE sessions, LACP link aggregates, and Layer-2 bridges directly over `rtnetlink` — no `iproute2`, `ifupdown`, or `pppd` wrapper scripts.

> [!NOTE]
> VPN and overlay tunnel interfaces live in their own dedicated guides under **VPN & Tunnels**:
> [WireGuard](../05-vpn-and-tunnels/wireguard.md) · [GRE](../05-vpn-and-tunnels/gre.md) · [VTI](../05-vpn-and-tunnels/vti.md) · [VXLAN](../05-vpn-and-tunnels/vxlan.md)

---

## Common Interface Concepts

- **Predictable Naming & `hw-id` MAC Pinning:** On first boot, Bramble pins physical NICs to `eth0`, `eth1`, ... using their factory permanent MAC address (`hw-id`). Even if PCI enumeration order shifts after a BIOS update or card swap, interfaces keep their logical names. Use `mac <aa:bb:cc:dd:ee:ff>` when you intentionally want to spoof a runtime MAC (for example, to satisfy an ISP's MAC lock).
- **Addresses:** `address` accepts `dhcp` (Bramble's built-in IPv4 DHCP client) or any valid IPv4/IPv6 CIDR (`10.10.1.1/24`, `2001:db8:1::1/64`). Multiple addresses can be assigned to the same interface.
- **MTU:** Configurable from `68` to `9216` bytes (jumbo frames). PPPoE interfaces are capped at `1492` bytes to accommodate the 8-byte PPPoE/PPP header.
- **Boolean Flags:** `disable` and `stp` accept `true`/`enable` or `false`/`disable` (omitting the value defaults to `true`).

---

## Ethernet (`interfaces ethernet <ifname>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Human-readable label shown in config and UI. |
| `hw-id <mac>` | MAC (`aa:bb:cc:dd:ee:ff`) | Auto-detected | Permanent hardware MAC used to pin `ethX` at boot. |
| `mac <mac>` | MAC | Unset | Runtime MAC address override (spoofing). |
| `mtu <68-9216>` | `u32` | Kernel default (`1500`) | Maximum Transmission Unit. |
| `disable [true\|false]` | Boolean | `false` | Administratively brings the link down when `true`. |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | Static IPv4/IPv6 CIDR(s) or DHCPv4 client. |

```text
bramble# set interfaces ethernet eth0 description "ISP WAN"
bramble# set interfaces ethernet eth0 address dhcp
bramble# set interfaces ethernet eth1 description "Primary LAN"
bramble# set interfaces ethernet eth1 address 10.10.1.1/24
bramble# set interfaces ethernet eth1 address 2001:db8:1::1/64
bramble# commit
```

Verify with `do show interfaces`:

```text
Interface | State | MAC               | Addresses
eth0      | up    | 00:e0:4c:68:01:10 | 203.0.113.45/24
eth1      | up    | 00:e0:4c:68:01:11 | 10.10.1.1/24, 2001:db8:1::1/64
```

---

## 802.1Q VLANs (`vif <1-4094>`)

Virtual Interfaces (`vif`) create 802.1Q tagged sub-interfaces (`eth1.10`, `bond0.20`, etc.) on top of `ethernet` or `bonding` parents. Use `vif` to connect Bramble to a managed switch trunk port and segment LAN, IoT, Guest, and Management networks into separate firewall zones.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Label for the VLAN sub-interface. |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | Static IPv4/IPv6 address(es) or DHCPv4 client. |
| `mtu <68-9216>` | `u32` | Parent MTU | VLAN interface MTU (cannot exceed parent MTU). |
| `disable [true\|false]` | Boolean | `false` | Administratively disables the VLAN sub-interface. |

```text
bramble# set interfaces ethernet eth1 description "Managed Switch Trunk"
bramble# set interfaces ethernet eth1 vif 10 description "Trusted LAN"
bramble# set interfaces ethernet eth1 vif 10 address 10.10.10.1/24
bramble# set interfaces ethernet eth1 vif 20 description "IoT VLAN"
bramble# set interfaces ethernet eth1 vif 20 address 10.10.20.1/24
bramble# set interfaces ethernet eth1 vif 30 description "Guest Wi-Fi"
bramble# set interfaces ethernet eth1 vif 30 address 10.10.30.1/24
bramble# commit
```

> [!TIP]
> When attaching a VLAN to a firewall zone, NAT rule, or DHCP/RA config, reference its kernel name `<parent>.<vlan-id>` (e.g. `eth1.10`, `bond0.20`).

---

## PPPoE Client (`pppoe <unit>`)

Bramble's pure-Rust PPPoE client runs directly on an `ethernet` or `bonding` interface, or inside a `vif` (common on fiber ISPs that tag WAN frames on VLAN 201 or 35). Unit numbers (`0..=65535`) must be globally unique across all interfaces, and enabled PPPoE sessions require both `user-id` and `password`.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `user-id <username>` | String | Required | ISP PPPoE username. |
| `password <secret>` | String | Required | ISP PPPoE password (redacted on all read paths). |
| `service-name <name>` | String | Unset | Optional PPPoE Access Concentrator service name. |
| `mtu <68-1492>` | `u32` | `1492` | PPPoE MTU (1500 minus 8-byte PPPoE/PPP overhead). |
| `default-route <auto\|none>` | `auto`, `none` | `auto` | Installs the ISP-assigned default route automatically. Set `none` if managing routes via Dual-WAN Failover or PBR. |
| `name-server <auto\|none>` | `auto`, `none` | `auto` | Accepts ISP-pushed DNS resolvers. |
| `disable [true\|false]` | Boolean | `false` | Disables the session without deleting credentials. |

**Example (Fiber ISP on VLAN 201 + PPPoE):**

```text
bramble# set interfaces ethernet eth0 vif 201 description "ISP Fiber VLAN"
bramble# set interfaces ethernet eth0 vif 201 pppoe 0 user-id "subscriber@isp.net"
bramble# set interfaces ethernet eth0 vif 201 pppoe 0 password "isp-secret"
bramble# set interfaces ethernet eth0 vif 201 pppoe 0 mtu 1492
bramble# commit
```

> [!IMPORTANT]
> In `firewall zone wan interface`, `nat source rule ... outbound-interface`, and `service qos interface`, reference **`pppoe0`** (the PPPoE unit interface), **not** `eth0.201`.

---

## Link Aggregation / Bonding (`interfaces bonding <ifname>`)

Combines multiple physical NICs into one logical link for switch/cable redundancy or aggregate multi-flow bandwidth.

**Validation rules:**
- Member interfaces must **not** have their own `address` configured.
- A physical interface can belong to at most one bond or bridge.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `mode <mode>` | `802.3ad` (`lacp`), `active-backup`, `balance-rr`, `balance-xor`, `broadcast`, `balance-tlb`, `balance-alb` | `802.3ad` | Linux bonding mode. Use `802.3ad` with an LACP-capable switch, or `active-backup` for unmanaged/dual-switch failover. |
| `hash-policy <policy>` | `layer2`, `layer2+3`, `layer3+4`, `encap2+3`, `encap3+4` | `layer2+3` | Transmit flow-hashing algorithm (`layer3+4` gives the best distribution across TCP/UDP flows). |
| `lacp-rate <rate>` | `slow` (30s), `fast` (1s) | `slow` | LACPDU transmission interval in `802.3ad` mode (`fast` detects dead links in ~3 seconds). |
| `miimon <ms>` | `u32` | Kernel default | MII carrier check interval in milliseconds (e.g. `100`). |
| `member <ifname>` | Physical interface | `[]` | Adds a slave NIC (e.g. `eth1`, `eth2`). |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | IP address(es) on the bond itself (or attach `vif` VLANs underneath). |

```text
bramble# set interfaces bonding bond0 mode 802.3ad
bramble# set interfaces bonding bond0 hash-policy layer3+4
bramble# set interfaces bonding bond0 lacp-rate fast
bramble# set interfaces bonding bond0 miimon 100
bramble# set interfaces bonding bond0 member eth1
bramble# set interfaces bonding bond0 member eth2
bramble# set interfaces bonding bond0 vif 10 address 10.10.10.1/24
bramble# commit
```

---

## Layer-2 Bridging (`interfaces bridge <ifname>`)

Joins multiple interfaces into a single Layer-2 broadcast domain (a software switch). Useful on 4-port or 6-port router appliances where you want several ports to share one LAN subnet.

**Validation rules:** Member interfaces must not have their own IP `address` — assign the routed gateway IP directly to `br0` instead.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `stp [true\|false]` | Boolean | `false` | Enables Spanning Tree Protocol (STP) to prevent L2 switching loops. |
| `member <ifname>` | Interface name | `[]` | Enslaves an interface (e.g. `eth1`, `eth2`, `eth3`, or a `vxlan0` overlay) to the bridge. |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | Routed L3 gateway IP(s) on the bridge interface. |
| `mtu <68-9216>` | `u32` | `1500` | Bridge MTU. |
| `disable [true\|false]` | Boolean | `false` | Administratively disables the bridge. |

```text
bramble# set interfaces bridge br0 description "3-Port LAN Switch"
bramble# set interfaces bridge br0 stp true
bramble# set interfaces bridge br0 member eth1
bramble# set interfaces bridge br0 member eth2
bramble# set interfaces bridge br0 member eth3
bramble# set interfaces bridge br0 address 192.168.10.1/24
bramble# commit
```

> [!TIP]
> Software bridging runs in CPU. For multi-gigabit east-west switching between LAN devices, prefer a dedicated hardware switch connected to a single `eth1` or LACP `bond0` trunk.

---

## Further Reading

- [Zone-Based Firewall](../03-firewall-and-nat/zone-based-firewall.md) — assigning interfaces and VLANs to security zones
- [WireGuard](../05-vpn-and-tunnels/wireguard.md) — kernel WireGuard tunnel interfaces
- [VXLAN](../05-vpn-and-tunnels/vxlan.md) — bridging Layer-2 segments over Layer-3 networks
