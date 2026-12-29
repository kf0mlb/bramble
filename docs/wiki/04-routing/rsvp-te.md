<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# RSVP-TE (MPLS Traffic Engineering)

Bramble implements **RSVP-TE (RFC 3209)** over raw **IP protocol 46** in pure Rust. While LDP simply follows the IGP shortest path, RSVP-TE lets an ingress Label Edge Router (LER) signal explicit-path Label Switched Paths (LSPs) with bandwidth reservations, Explicit Route Objects (ERO), and Record Route Objects (RRO).

---

## How RSVP-TE Signaling Works

1. The **ingress** router sends an IP protocol 46 `Path` message along the configured `explicit-path` hops, carrying the tunnel ID, requested `bandwidth-kbps`, ERO, and optional RRO.
2. The **egress** router allocates a downstream MPLS label and returns a `Resv` message back along the reverse path.
3. Upon receiving `Resv`, Bramble transitions the LSP to `Up` and records the outbound MPLS label (`Out-Lbl`), refreshing `Path` state every `refresh-interval` seconds.

---

## Configuration (`routing rsvp-te`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `enable [true\|false]` | Boolean (`false`) | Enables the RSVP-TE daemon. |
| `router-id <ipv4>` | IPv4 address | Local TE Router ID. |
| `interface <ifname>` | Interface name (repeatable) | Enables RSVP-TE signaling on `<ifname>`. |
| `refresh-interval <sec>` | Seconds | Periodic `Path`/`Resv` soft-state refresh interval. |
| `tunnel <name> tunnel-id <u16>` | Integer | Numeric RSVP Session Tunnel ID. |
| `tunnel <name> source <ipv4>` | IPv4 address | Ingress LER source address. |
| `tunnel <name> destination <ipv4>` | IPv4 address | Egress LER destination address. |
| `tunnel <name> bandwidth-kbps <n>` | kbps | Requested traffic-engineering bandwidth reservation. |
| `tunnel <name> explicit-path <ipv4>` | IPv4 hop (repeatable) | Ordered list of strict/loose hops in the ERO. |
| `tunnel <name> record-route [true\|false]` | Boolean | Includes an RRO to record the actual traversed hops. |

### Example: Ingress RSVP-TE LSP

```text
bramble# set routing rsvp-te enable true
bramble# set routing rsvp-te router-id 10.88.0.1
bramble# set routing rsvp-te interface eth3
bramble# set routing rsvp-te refresh-interval 5
bramble# set routing rsvp-te tunnel lsp1 tunnel-id 101
bramble# set routing rsvp-te tunnel lsp1 source 10.88.0.1
bramble# set routing rsvp-te tunnel lsp1 destination 10.88.0.2
bramble# set routing rsvp-te tunnel lsp1 bandwidth-kbps 100000
bramble# set routing rsvp-te tunnel lsp1 explicit-path 10.88.0.2
bramble# set routing rsvp-te tunnel lsp1 record-route true
bramble# commit
```

---

## Verification

```text
bramble> show rsvp-te
# Expected: lsp1 (ID 101) destination 10.88.0.2 role=ingress state=Up Out-Lbl=30001
```

Ensure firewall policies allow IP protocol `46` to `local` on RSVP-TE transit interfaces.

---

## Further Reading

- [MPLS & LDP](mpls-and-ldp.md) — hop-by-hop MPLS label distribution
- [Segment Routing (SR-MPLS & SRv6)](segment-routing.md) — stateless source-routed traffic engineering
- [Lab 17: RSVP-TE & SRv6](../../labs/lab_17_rsvp_te_srv6.md)
