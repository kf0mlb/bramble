### Lab 9: RIPng IPv6 Dynamic Routing (RFC 2080) — Bramble ↔ MikroTik RouterOS 7

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`m14_ripng` + `ros_ripng` against MikroTik RouterOS 7.24.7).

Standalone IPv6 RIPng interop lab over `ff02::9` UDP/521 between a fresh `bramble-r1` VM and `routeros-r1` (MikroTik RouterOS 7.24.7).

- **VMs:** `bramble-r1` + `routeros-r1` (MikroTik RouterOS 7.24.7)
- **Wiring:**
  - `eth1` / `ether2` → `bramble-p2p` (`fd00:99::1/64` ↔ `fd00:99::2/64`)
  - `eth3` → `bramble-lan` (`fd00:111::1/64`, passive stub)
  - `br-rip6` (RouterOS bridge) → `fd00:112::1/64` (connected stub redistributed into RIPng)
  - `eth2` / `ether3` → Host-Only management (`10.100.0.11` / `10.100.0.13`)

```mermaid
flowchart LR
    r1["bramble-r1<br/>eth1: fd00:99::1/64<br/>eth3: fd00:111::1/64"] --- p2p["bramble-p2p<br/>ff02::9 UDP/521"]
    p2p --- ros["routeros-r1 (RouterOS 7.24.7)<br/>ether2: fd00:99::2/64<br/>br-rip6: fd00:112::1/64"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py ros_ripng m14_ripng
```

#### bramble-r1 (Fresh VM)
```
configure
delete interfaces ethernet eth1 address
set interfaces ethernet eth1 address fd00:99::1/64
set interfaces ethernet eth3 address fd00:111::1/64
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing ripng interface eth1
set routing ripng network fd00:111::/64
set routing ripng passive-interface eth3
set routing ripng timers update 5
commit
```

#### routeros-r1 (MikroTik RouterOS 7.24.7)
```routeros
/interface bridge add name=br-rip6
/ipv6 address add address=fd00:99::2/64 interface=ether2 advertise=no
/ipv6 address add address=fd00:112::1/64 interface=br-rip6 advertise=no
/routing rip instance add name=rip6 afi=ipv6 redistribute=connected
/routing rip interface-template add instance=rip6 interfaces=ether2
```

#### Verify Lab 9
```
# On bramble-r1:
show ripng
show routes
# Expected: fd00:112::/64 learned via RouterOS link-local fe80::... (metric 2) and installed in IPv6 FIB.
```

#### Verification & Interop Notes
- Verified cleanly against MikroTik RouterOS 7.24.7 (`ros_ripng`, 28.9s) and Bramble ↔ Bramble (`m14_ripng`, 30.2s) with no Bramble code fixes required.
- Note RouterOS 7.24 uses singular `afi=ipv6` on `/routing rip instance add`.
