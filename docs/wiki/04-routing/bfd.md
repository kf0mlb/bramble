<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# BFD (Bidirectional Forwarding Detection)

**BFD (RFC 5880)** provides lightweight, sub-second forwarding-path liveness detection (UDP port `3784`), allowing routing protocols like **BGP** to detect a silent link failure in hundreds of milliseconds instead of waiting for a 90–180 second BGP hold timer to expire.

---

## How BFD Works

Two peers exchange small UDP control packets at the negotiated interval (`max(local_min_tx, remote_min_rx)`). If `multiplier` consecutive packets are missed, the BFD session transitions to `Down` and immediately notifies bound protocol clients.

For example, `min-tx 200`, `min-rx 200`, `multiplier 3` detects a dead path in **600 ms**.

---

## Configuration (`routing bfd`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `peer <ip> min-tx <ms>` | Milliseconds | `300` | Desired minimum transmit interval. |
| `peer <ip> min-rx <ms>` | Milliseconds | `300` | Required minimum receive interval. |
| `peer <ip> multiplier <n>` | Integer | `3` | Number of missed packets before declaring the peer `Down`. |
| `peer <ip> source-address <ip>` | IP address | Auto | Explicit source IP for BFD control packets (useful on multi-homed or loopback sessions). |
| `peer <ip> disable` | Flag | Enabled | Retains configuration while stopping the BFD session. |

### Pairing BFD with BGP

A BFD peer configured on its own runs and reports state in `show bfd`, but **does not tear down BGP** unless the BGP neighbor explicitly opts in with `bfd` using the **exact same IP address**:

```text
bramble# set routing bfd peer 172.30.19.148 min-tx 200
bramble# set routing bfd peer 172.30.19.148 min-rx 200
bramble# set routing bfd peer 172.30.19.148 multiplier 3

bramble# set routing bgp 65001 neighbor 172.30.19.148 remote-as 65002
bramble# set routing bgp 65001 neighbor 172.30.19.148 bfd true
bramble# commit
```

When BFD drops, Bramble logs `BGP neighbor 172.30.19.148: BFD peer Down; tearing down session` and immediately withdraws routes learned from that peer.

---

## Verification & Troubleshooting

```text
bramble> show bfd
```

- **Firewall:** Permit UDP `3784` (and `4784` for multihop if used) to `local` from the peer's zone.
- **Session stays `Init` or `Down`:** Verify the remote router has BFD enabled for Bramble's IP and that `source-address` matches what the peer expects.

---

## Further Reading

- [BGP-4 & MP-BGP](bgp.md) — binding BFD to BGP neighbors
- [Lab 6: Advanced Routing (BGP + BFD + Route Policy)](../../labs/lab_6_advanced_routing.md)
