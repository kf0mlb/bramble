<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# MPLS & LDP

Bramble implements **MPLS label forwarding** (using the Linux kernel `mpls_router`, `mpls_iptunnel`, and `mpls_gso` modules bundled in the default image) paired with a pure-Rust **Label Distribution Protocol (LDP, RFC 5036)** daemon.

---

## How MPLS & LDP Work

1. Enabling `routing mpls` enables MPLS label input on each listed interface (`sysctl net.mpls.conf.<if>.input=1`) and configures the kernel MPLS label table.
2. Enabling `routing mpls ldp` starts Bramble's LDP discovery engine:
   - Sends and listens for LDP Link Hellos on **`224.0.0.2` UDP port `646`** per configured MPLS interface.
   - Establishes TCP/646 LDP sessions between discovered Label Switch Routers (LSRs) using `transport-address` to exchange FEC-to-label bindings.

---

## Configuration (`routing mpls`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `enable [true\|false]` | Boolean (`false`) | Enables MPLS dataplane programming in the Linux kernel. |
| `interface <ifname>` | Interface name (repeatable) | Enables MPLS label switching and LDP discovery on `<ifname>`. |
| `ldp enable [true\|false]` | Boolean (`false`) | Enables the RFC 5036 LDP control plane. |
| `ldp router-id <ipv4>` | IPv4 address | 32-bit LSR ID (e.g. `1.1.1.1`). |
| `ldp transport-address <ipv4>` | IPv4 address | Local IPv4 address advertised for LDP TCP/646 session establishment. |

### Example: MPLS / LDP Between Bramble and RouterOS 7

```text
bramble# set interfaces ethernet eth1 address 10.99.0.1/30
bramble# set firewall policy from lan to local default-action accept

bramble# set routing mpls enable true
bramble# set routing mpls interface eth1
bramble# set routing mpls ldp enable true
bramble# set routing mpls ldp router-id 1.1.1.1
bramble# set routing mpls ldp transport-address 10.99.0.1
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show mpls
bramble> show ldp
```

- **Firewall:** Ensure UDP/646 (multicast `224.0.0.2`) and TCP/646 are permitted to `local` on MPLS interfaces.
- **MTU:** Each MPLS label adds 4 bytes to the frame; raise interface MTU (e.g. `1508`–`1520` or jumbo frames) across your MPLS core if carrying full 1500-byte customer payloads.

---

## Further Reading

- [RSVP-TE](rsvp-te.md) — explicit-path MPLS Traffic Engineering tunnels
- [Segment Routing (SR-MPLS & SRv6)](segment-routing.md) — label-stack routing without LDP signaling
- [Lab 12: MPLS / LDP Interop with MikroTik RouterOS 7](../../labs/lab_12_mpls_ldp.md)
