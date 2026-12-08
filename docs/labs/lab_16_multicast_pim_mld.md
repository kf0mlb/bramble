### Lab 16: PIM-SM BSR (RFC 5059) & MLDv2 Proxy (RFC 3810 / 4605) — Bramble ↔ FRR 10.3 & Linux IPv6

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_pim_bsr_mld` against FRR 10.3 `pimd` + Linux IPv6 host on `Debian Client`).

Standalone IPv4/IPv6 multicast lab verifying PIM-SM neighbor discovery (RFC 7761), Candidate-BSR / Candidate-RP election and Bootstrap Message flooding (RFC 5059) against **FRR 10.3 `pimd`**, alongside MLDv2 Proxy General Queries (with RFC 2711 IPv6 Hop-by-Hop Router Alert) and downstream IPv6 multicast group tracking against a Linux IPv6 host.

- **VMs:** `bramble-r1` + `Debian Client` (FRR 10.3 `pimd` + Linux IPv6 `IPV6_JOIN_GROUP` listener for `ff05::1234`)
- **Wiring:**
  - `eth1` → `bramble-p2p` (`10.99.0.1/30`, `fd00:99::1/64` — MLDv2 upstream)
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` + `fd00:88::1/64` ↔ `10.88.0.2/24` + `fd00:88::2/64` — PIM-SM + MLDv2 downstream)

```mermaid
flowchart LR
    r1["bramble-r1<br/>PIM-SM C-BSR (prio 200) & C-RP (239.0.0.0/8)<br/>MLDv2 Proxy (up=eth1, down=eth3)"] --- lan["bramble-lan<br/>224.0.0.13 (PIM) + ff02::1/ff02::16 (MLDv2)"]
    lan --- frr["Debian Client<br/>FRR 10.3 pimd (enp0s8)<br/>Linux IPv6 listener (ff05::1234)"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_pim_bsr_mld
```

#### bramble-r1 (Fresh VM)
```
configure
delete interfaces ethernet eth1 address
set interfaces ethernet eth1 address 10.99.0.1/30
set interfaces ethernet eth1 address fd00:99::1/64
set interfaces ethernet eth3 address 10.88.0.1/24
set interfaces ethernet eth3 address fd00:88::1/64
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing pim enable true
set routing pim interface eth3
set routing pim bsr enable true
set routing pim bsr candidate-bsr true
set routing pim bsr bsr-address 10.88.0.1
set routing pim bsr bsr-priority 200
set routing pim bsr candidate-rp true
set routing pim bsr rp-address 10.88.0.1
set routing pim bsr rp-priority 100
set routing pim bsr rp-group 239.0.0.0/8
set routing mld-proxy enable true
set routing mld-proxy interface eth1 role upstream
set routing mld-proxy interface eth3 role downstream
commit
```

#### Debian Client (FRR 10.3 `pimd` + IPv6 Multicast Listener)
```sh
ip link set enp0s8 up
ip addr replace 10.88.0.2/24 dev enp0s8
ip -6 addr replace fd00:88::2/64 dev enp0s8
sed -i 's/^pimd=no/pimd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-pim
interface enp0s8
 ip pim
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 16
```
# On bramble-r1:
show multicast
# Expected:
#   MLDv2 Proxy: enabled  Upstream: eth1  Downstream: eth3
#   Active IPv6 Groups: 2 (IPv6 Groups: ff05::1234, ff05::2)
#   PIM-SM: enabled  Interfaces: eth3  Neighbors: 1 (10.88.0.2)
#   PIM-SM BSR: enabled  Elected BSR: 10.88.0.1 (prio 200)  Dynamic RP Prefixes: 1

# On Debian Client (FRR):
vtysh -c "show ip pim neighbor"
vtysh -c "show ip pim rp-info"
# Expected: Neighbor 10.88.0.1 Up on enp0s8; RP 10.88.0.1 for 239.0.0.0/8 with Source=BSR.
```

#### Verification & Interop Fixes Made
- **Caught by FRR 10.3 `pimd`:** `crates/bramble-services/src/multicast.rs` originally joined `224.0.0.13` (`ALL_PIM_ROUTERS`) and `224.0.0.2`/`224.0.0.22` (IGMP) using `Ipv4Addr::UNSPECIFIED` and sent Hellos/BSMs without `IP_MULTICAST_IF`, causing Linux to transmit out `eth0` instead of `eth3`. Fixed to join and set `IP_MULTICAST_IF` per configured PIM/IGMP interface IP with `set_multicast_loop_v4(false)`.
- **Caught by Linux IPv6 MLDv2 stack:**
  1. `mld_iface_indices` was only populated inside `if rc6 == 0` (`MRT6_INIT`), leaving MLDv2 unjoined if `MRT6_INIT` failed. Fixed to populate unconditionally for all active MLDv2 interfaces.
  2. MLDv2 General Queries lacked the RFC 2711 / RFC 3810 §5.1 IPv6 Hop-by-Hop Router Alert option (`IPV6_HOPOPTS = 54`, `[0, 0, 5, 2, 0, 0, 1, 0]`), causing Linux hosts to silently drop Bramble's queries. Added `IPV6_HOPOPTS` Router Alert, drained queued ICMPv6 packets per tick, and added IPv6 group and PIM neighbor listings to `show multicast`. Re-verified (`frr_pim_bsr_mld`, 49.4s).
