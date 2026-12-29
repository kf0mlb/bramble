<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# RIP (RIPv2 & RIPng)

Bramble implements both **RIPv2 (RFC 2453, IPv4 over UDP/520)** and **RIPng (RFC 2080, IPv6 over `ff02::9` UDP/521)** in pure Rust.

---

## When to Use RIP

RIP is a simple distance-vector protocol using **hop count** as its metric (maximum `15` hops; `16` = unreachable). While OSPF, IS-IS, or BGP are preferred for large or multi-path networks, RIPv2 and RIPng remain useful for:
- Small homelab or branch topologies where zero-overhead configuration is desired.
- Interoperating with legacy routers, switches, or appliances that only speak RIP.

Learned routes are installed into the Linux FIB (`RTPROT_RIP`, protocol `189`) and withdrawn on metric `16` or route-timeout expiry.

---

## RIPv2 for IPv4 (`routing rip`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `network <cidr>` | IPv4 CIDR (repeatable) | `[]` | Enables RIPv2 on interfaces matching `<cidr>`. |
| `interface <ifname>` | Interface name (repeatable) | `[]` | Enables RIPv2 directly on `<ifname>`. |
| `passive-interface <ifname>` | Interface name | `[]` | Advertises the interface's subnet without sending RIP updates out `<ifname>`. |
| `neighbor <ipv4>` | IPv4 address | `[]` | Sends unicast RIPv2 updates to `<ipv4>` (for non-multicast links). |
| `default-information originate` | Flag | `false` | Originates `0.0.0.0/0` into RIPv2. |
| `timers update <sec>` | `u16` | `30` | Periodic routing update interval in seconds. |
| `timers timeout <sec>` | `u16` | `180` | Route expiration timeout in seconds. |

### Example: RIPv2

```text
bramble# set routing rip network 10.99.0.0/30
bramble# set routing rip network 10.10.1.0/24
bramble# set routing rip passive-interface eth1
bramble# set routing rip default-information originate
bramble# set routing rip timers update 15
bramble# commit
```

Verify with `show rip` and `show routes`.

---

## RIPng for IPv6 (`routing ripng`)

RIPng exchanges IPv6 prefixes over link-local multicast (`ff02::9`, UDP port `521`) and installs learned routes via each neighbor's `fe80::` link-local next-hop.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `interface <ifname>` | Interface name (repeatable) | `[]` | Enables RIPng on `<ifname>`. |
| `network <ipv6-cidr>` | IPv6 CIDR (repeatable) | `[]` | IPv6 stub/connected prefix to advertise. |
| `passive-interface <ifname>` | Interface name | `[]` | Suppresses RIPng packets on `<ifname>` while still advertising its prefix. |
| `timers update <sec>` | `u16` | `30` | Periodic update interval in seconds. |

### Example: RIPng (Interoperable with MikroTik RouterOS 7)

```text
bramble# set routing ripng interface eth1
bramble# set routing ripng network fd00:111::/64
bramble# set routing ripng passive-interface eth3
bramble# set routing ripng timers update 5
bramble# commit
```

Verify with `show ripng` and `show routes`.

---

## Verification & Troubleshooting

- Ensure the firewall permits UDP/520 (RIPv2) or UDP/521 (RIPng) to `local` on active routing interfaces.
- Confirm both peers share the same Layer-2 segment (or use `neighbor <ipv4>` for unicast RIPv2).
- Routes with hop count `>= 16` are treated as unreachable.

---

## Further Reading

- Automated Interop Labs: [Lab 9: RIPng with RouterOS 7](../../labs/lab_9_ripng.md) · [Lab 19: RIPv2 with RouterOS 7](../../labs/lab_19_ripv2_routeros.md)
