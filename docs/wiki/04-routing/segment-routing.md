<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Segment Routing (SR-MPLS & SRv6)

Bramble implements **Segment Routing (RFC 8402)** for both **SR-MPLS** (Prefix-SIDs mapped onto a Segment Routing Global Block) and **SRv6 (RFC 8754 / RFC 8986)** using the Linux kernel's native `LWTUNNEL_ENCAP_SEG6` and `SEG6_LOCAL` dataplane hooks.

---

## Why Segment Routing?

Segment Routing encodes the forwarding path directly inside the packet header (either as an MPLS label stack in **SR-MPLS**, or as an IPv6 Segment Routing Header [SRH] in **SRv6**). Transit routers hold **zero per-tunnel state**, eliminating LDP and RSVP-TE signaling overhead while still supporting explicit-path traffic engineering and L3VPN/VRF steering (`End.DT4`).

---

## SR-MPLS Configuration (`routing segment-routing`)

Each Prefix-SID index is added to `srgb-start` to compute the node's MPLS label (for example, `srgb-start 16000` + index `10` = label `16010`).

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `enable [true\|false]` | Boolean (`false`) | Enables Segment Routing dataplane programming. |
| `srgb-start <label>` | MPLS label (e.g. `16000`) | Starting label of the Segment Routing Global Block. |
| `srgb-range <size>` | Label count (e.g. `8000`) | Size of the SRGB block. |
| `prefix-sid <cidr> <index>` | Prefix + SID index | Maps `<cidr>` to label `srgb-start + index`. |

---

## SRv6 Configuration (`routing segment-routing srv6`)

SRv6 assigns IPv6 addresses from a **locator** prefix as **Local SIDs** (endpoint behaviors like `end` or `end-dt4` VRF decap) and defines **headend policies** that encapsulate traffic into an IPv6 SRH (`mode encap`) directed through an ordered list of SIDs.

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `srv6 enable [true\|false]` | Boolean (`false`) | Enables SRv6 kernel dataplane (`seg6_enabled`). |
| `srv6 locator <ipv6-cidr>` | IPv6 prefix (e.g. `fd00:88:1::/48`) | Local node's SRv6 locator block. |
| `srv6 local-sid <ipv6> action <act>` | `end`, `end-dt4`, etc. | Installs a `SEG6_LOCAL` behavior for `<ipv6>`. |
| `srv6 local-sid <ipv6> table <id>` | Linux routing table ID (e.g. `254`) | Target lookup table for `end-dt4` decapsulation. |
| `srv6 policy <name> prefix <cidr>` | Destination prefix | Traffic steered into this SRv6 headend policy. |
| `srv6 policy <name> mode <encap\|inline>` | `encap` (recommended) | SRv6 encapsulation mode (`H.Encaps`). |
| `srv6 policy <name> sid <ipv6>` | IPv6 SID (repeatable) | Ordered segment list traversed by matching packets. |

### Example: Combined SR-MPLS + SRv6 Node

```text
bramble# set routing segment-routing enable true
bramble# set routing segment-routing srgb-start 16000
bramble# set routing segment-routing srgb-range 8000
bramble# set routing segment-routing prefix-sid 10.88.0.0/24 10

bramble# set routing segment-routing srv6 enable true
bramble# set routing segment-routing srv6 locator fd00:88:1::/48
bramble# set routing segment-routing srv6 local-sid fd00:88:1::1 action end
bramble# set routing segment-routing srv6 local-sid fd00:88:1::4 action end-dt4
bramble# set routing segment-routing srv6 local-sid fd00:88:1::4 table 254
bramble# set routing segment-routing srv6 policy pol1 prefix fd00:200::/64
bramble# set routing segment-routing srv6 policy pol1 mode encap
bramble# set routing segment-routing srv6 policy pol1 sid fd00:88::2
bramble# commit
```

---

## Verification

```text
bramble> show segment-routing
```

Confirm SR-MPLS label allocations (`label=16010`), SRv6 Local SIDs (`end`, `end-dt4`), and active SRv6 headend policies.

---

## Further Reading

- [MPLS & LDP](mpls-and-ldp.md) · [RSVP-TE](rsvp-te.md)
- [Lab 17: RSVP-TE & SRv6](../../labs/lab_17_rsvp_te_srv6.md)
