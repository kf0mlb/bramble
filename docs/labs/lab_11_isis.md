### Lab 11: IS-IS Routing (ISO/IEC 10589 / RFC 5308 / RFC 5120) — Bramble ↔ FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_isis` against FRR 10.3 `isisd` + `m14_isis` Bramble ↔ Bramble).

Standalone IS-IS lab over raw 802.3 LLC (`01:80:C2:00:00:14/15`) between `bramble-r1` and **FRR 10.3 `isisd`** on `Debian Client` (MikroTik RouterOS 7 does not implement IS-IS).

- **VMs:** `bramble-r1` + `Debian Client` (FRR 10.3 `isisd`)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` ↔ `10.88.0.2/24`)
  - `lo` (Debian/FRR) → `10.188.0.1/24` (passive IS-IS stub)

```mermaid
flowchart LR
    r1["bramble-r1<br/>NET: 49.0001.0000.0000.0001.00<br/>eth3: 10.88.0.1/24"] --- lan["bramble-lan<br/>802.3 LLC 01:80:C2:00:00:14/15"]
    lan --- frr["Debian Client (FRR 10.3 isisd)<br/>NET: 49.0001.0000.0000.0002.00<br/>enp0s8: 10.88.0.2/24, lo: 10.188.0.1/24"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_isis m14_isis
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing isis enable true
set routing isis net 49.0001.0000.0000.0001.00
set routing isis level level-1-2
set routing isis multi-topology true
set routing isis interface eth3 metric 10
commit
```

#### Debian Client (FRR 10.3 `isisd`)
```sh
ip link set enp0s8 up
ip addr replace 10.88.0.2/24 dev enp0s8
ip addr replace 10.188.0.1/24 dev lo
sed -i 's/^isisd=no/isisd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-lab
interface enp0s8
 ip router isis LAB
 isis circuit-type level-1-2
!
interface lo
 ip router isis LAB
 isis passive
!
router isis LAB
 net 49.0001.0000.0000.0002.00
 is-type level-1-2
 metric-style wide
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 11
```
# On bramble-r1:
show isis
# Expected: 0000.0000.0002 on eth3 L1 state=Up and L2 state=Up.

# On Debian Client (FRR):
vtysh -c "show isis neighbor"
# Expected: 0000.0000.0001 on enp0s8 Level 1 Up and Level 2 Up.
```

#### Verification & Interop Notes
- Verified cleanly on the first run against FRR 10.3 `isisd` (`frr_isis`, 60.0s, both L1 and L2 adjacencies `Up` on both Bramble and FRR) and Bramble ↔ Bramble (`m14_isis`, 27.3s).
