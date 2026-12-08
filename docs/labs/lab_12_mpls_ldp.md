### Lab 12: MPLS / LDP (RFC 5036) — Bramble ↔ MikroTik RouterOS 7

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`ros_mpls_ldp` against MikroTik RouterOS 7.24.7 + `m14_mpls_ldp` Bramble ↔ Bramble).

Standalone MPLS / LDP discovery lab over `224.0.0.2` UDP/646 between `bramble-r1` and `routeros-r1` (MikroTik RouterOS 7.24.7).

- **VMs:** `bramble-r1` + `routeros-r1` (MikroTik RouterOS 7.24.7)
- **Wiring:**
  - `eth1` / `ether2` → `bramble-p2p` (`10.99.0.1/30` ↔ `10.99.0.2/30`)
  - `eth2` / `ether3` → Host-Only management (`10.100.0.11` / `10.100.0.13`)

```mermaid
flowchart LR
    r1["bramble-r1<br/>LSR ID: 1.1.1.1<br/>eth1: 10.99.0.1/30"] --- p2p["bramble-p2p<br/>224.0.0.2 UDP/646"]
    p2p --- ros["routeros-r1 (RouterOS 7.24.7)<br/>LSR ID: 2.2.2.2<br/>ether2: 10.99.0.2/30"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py ros_mpls_ldp m14_mpls_ldp
```

#### bramble-r1 (Fresh VM)
```
configure
delete interfaces ethernet eth1 address
set interfaces ethernet eth1 address 10.99.0.1/30
set firewall policy from lan to local default-action accept
set routing mpls enable true
set routing mpls interface eth1
set routing mpls ldp enable true
set routing mpls ldp router-id 1.1.1.1
set routing mpls ldp transport-address 10.99.0.1
commit
```

#### routeros-r1 (MikroTik RouterOS 7.24.7)
```routeros
/ip address add address=10.99.0.2/30 interface=ether2
/mpls ldp add lsr-id=2.2.2.2 transport-addresses=10.99.0.2 disabled=no
/mpls ldp interface add interface=ether2 transport-addresses=10.99.0.2 disabled=no
```

#### Verify Lab 12
```
# On bramble-r1:
show mpls
# Expected: LDP Peers (1): LSR 2.2.2.2 transport=10.99.0.2 hold=15s state=Discovered

# On routeros-r1:
/mpls ldp neighbor print
```

#### Fixes Made During Automated Verification
- **LDP multicast interface binding (`crates/bramble-services/src/mpls.rs`):** LDP previously joined `224.0.0.2` on `0.0.0.0` and transmitted UDP/646 Hellos without `IP_MULTICAST_IF`, causing Hellos to egress only the default-route interface (`eth0`) instead of configured MPLS interfaces (`eth1`). Fixed to join `224.0.0.2` and transmit with `IP_MULTICAST_IF` per configured MPLS interface IPv4 address.
