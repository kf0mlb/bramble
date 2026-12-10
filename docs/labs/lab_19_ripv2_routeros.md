### Lab 19: RIPv2 Routing (RFC 2453) — Bramble ↔ MikroTik RouterOS 7

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`ros_rip` against MikroTik RouterOS 7.24.7 + `rip` Bramble ↔ Bramble).

Standalone RIPv2 (RFC 2453, `224.0.0.9` UDP/520) interoperability lab between `bramble-r1` and **MikroTik RouterOS 7.24.7**, verifying bidirectional route exchange and `default-information originate`.

- **VMs:** `bramble-r1` + `routeros-r1` (MikroTik RouterOS 7.24.7)
- **Wiring:**
  - `eth1` / `ether2` → `bramble-p2p` (`10.99.0.1/30` ↔ `10.99.0.2/30`)
  - `eth3` (Bramble) → `10.151.0.1/24`; `lo-rip` (RouterOS) → `10.152.0.1/24`

```mermaid
flowchart LR
    r1["bramble-r1<br/>eth1: 10.99.0.1/30<br/>eth3: 10.151.0.1/24 + default-originate"] --- p2p["bramble-p2p<br/>224.0.0.9 UDP/520"]
    p2p --- ros["routeros-r1 (RouterOS 7.24.7)<br/>ether2: 10.99.0.2/30<br/>lo-rip: 10.152.0.1/24"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py ros_rip rip
```

#### bramble-r1 (Fresh VM)
```
configure
delete interfaces ethernet eth1 address
set interfaces ethernet eth1 address 10.99.0.1/30
set interfaces ethernet eth3 address 10.151.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing rip interface eth1
set routing rip network 10.151.0.0/24
set routing rip default-information originate true
commit
```

#### routeros-r1 (MikroTik RouterOS 7.24.7)
```routeros
/interface bridge add name=lo-rip
/ip address add address=10.99.0.2/30 interface=ether2
/ip address add address=10.152.0.1/24 interface=lo-rip
/routing rip instance add name=rip-v2 redistribute=connected
/routing rip interface-template add instance=rip-v2 interfaces=ether2,lo-rip
```

#### Verify Lab 19
```
# On bramble-r1:
show rip
show routes
# Expected: 10.152.0.0/24 via 10.99.0.2 (metric 2) learned and installed.

# On routeros-r1:
/ip route print terse where rip
# Expected: DAr 0.0.0.0/0 and DAr 10.151.0.0/24 via 10.99.0.1%ether2.
```

#### Verification & Interop Notes
- Verified cleanly against RouterOS 7.24.7 (`ros_rip`, 60.7s): bidirectional RIPv2 routes + default route origination (`0.0.0.0/0`) confirmed on both sides.
