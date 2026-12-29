<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Babel

Bramble implements the **Babel** loop-avoiding distance-vector routing protocol (**RFC 8966**) in pure Rust, including **HMAC-SHA256 packet authentication (RFC 8967)** and **IPv4-via-IPv6 next-hop routing (RFC 9229)**.

---

## Why Use Babel

Babel excels on **dynamic mesh networks, overlay tunnels (WireGuard/GRE), and lossy wireless links** where traditional IGPs like OSPF struggle:
- Uses feasibility conditions (similar to EIGRP/DSDV) to guarantee **loop-free** fast convergence without flooding a full LSDB.
- Carries **both IPv4 and IPv6** prefixes in a single daemon over IPv6 link-local multicast (`ff02::1:6`, UDP port `6696`).
- With **RFC 9229 (`ipv4-via-ipv6`)**, you can route IPv4 subnets across links that only have IPv6 link-local addresses — no IPv4 transit numbering required.
- Built-in **connected-subnet guard** prevents Babel from ever overwriting directly connected kernel interface routes (such as out-of-band management links).

---

## Configuration (`routing babel`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Enables the Babel daemon. |
| `redistribute-connected [true\|false]` | Boolean | `false` | Announces connected interface subnets into Babel. |
| `ipv4-via-ipv6 [true\|false]` | Boolean | `false` | Enables RFC 9229 IPv4 prefixes with IPv6 next-hops. |
| `hmac-key <secret>` | String | Unset | Enables RFC 8967 HMAC-SHA256 authentication on Babel packets (redacted in `show configuration`). |
| `interface <ifname> wired [true\|false]` | Boolean | `true` | Optimizes link cost calculation for wired (fixed cost) vs. wireless (loss-based ETX) links. |
| `interface <ifname> hello-interval-ms <ms>` | Milliseconds | `4000` | Interval between Babel Hellos (e.g. `1000` for fast failover). |
| `interface <ifname> update-interval-ms <ms>` | Milliseconds | `16000` | Interval between full routing table updates (typically 4× Hello interval). |

### Example: Dual-Stack Babel with RFC 9229 & Optional HMAC

```text
bramble# set routing babel enable true
bramble# set routing babel redistribute-connected true
bramble# set routing babel ipv4-via-ipv6 true
bramble# set routing babel hmac-key "BrambleBabelSecret"
bramble# set routing babel interface eth3 wired true
bramble# set routing babel interface eth3 hello-interval-ms 1000
bramble# set routing babel interface eth3 update-interval-ms 4000
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show babel
bramble> show routes
```

- **Firewall:** Permit UDP port `6696` (IPv6 `ff02::1:6`) toward `local` on Babel interfaces.
- **HMAC mismatch:** If `hmac-key` is configured, both peers must use the exact same key; mismatched packets are silently dropped.
- **Link-local IPv6 required:** Babel runs over IPv6 link-local addresses (`fe80::`), so IPv6 must not be disabled on participating interfaces.

---

## Further Reading

- [Lab 10: Babel Interop with FRR 10.3 `babeld`](../../labs/lab_10_babel.md)
