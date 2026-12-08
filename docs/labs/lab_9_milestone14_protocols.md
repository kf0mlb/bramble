### Lab 9: Milestone 14 Extended Routing Protocols (RIPng, Babel, IS-IS, MPLS/LDP)

Standalone 2-router lab exercising Bramble `0.14.0` Milestone 14 open-standard routing protocols between two fresh Bramble VMs (`bramble-r1` ↔ `bramble-r2`).

- **VMs:** `bramble-r1` + `bramble-r2`
- **Wiring:**
  - `eth1` ↔ `eth1` on `bramble-p2p` (`10.99.0.1/30` ↔ `10.99.0.2/30`, `fd00:99::1/64` ↔ `fd00:99::2/64`)
  - `eth3` on `bramble-lan` (stub LAN prefixes on each router)
  - `eth2` on Host-Only (`10.100.0.11` / `10.100.0.12`, out-of-band management)

```mermaid
flowchart LR
    r1["bramble-r1<br/>eth1: 10.99.0.1/30, fd00:99::1/64<br/>eth3: stub LAN"] --- p2p["bramble-p2p"]
    p2p --- r2["bramble-r2<br/>eth1: 10.99.0.2/30, fd00:99::2/64<br/>eth3: stub LAN"]
```

#### Automated Runner
All four Milestone 14 scenarios below are automated in [`tests/vbox/test_suite.py`](../../tests/vbox/test_suite.py) — both Bramble↔Bramble and against third-party peers (**MikroTik RouterOS 7.24.7** and **FRR 10.3** on Debian 13):
```powershell
# Third-party interop (RouterOS 7.24.7 + FRR 10.3)
python -u tests/vbox/test_suite.py ros_ripng ros_mpls_ldp ros_ospfv3 ros_bfd ros_vxlan ros_wireguard frr_isis frr_babel

# Bramble <-> Bramble
python -u tests/vbox/test_suite.py m14_ripng m14_babel m14_isis m14_mpls_ldp
```

---

#### Part A: RIPng (RFC 2080 — IPv6 UDP/521)
On `bramble-r1` (mirror on `bramble-r2` with `fd00:99::2/64` and `fd00:112::1/64`):
```
configure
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
Verify: `show ripng` and `show routes` (confirm `fd00:112::/64` installed via link-local next-hop).

---

#### Part B: Babel (RFC 8966 / RFC 8967 HMAC-SHA256 / RFC 9229 IPv4-via-IPv6)
On `bramble-r1` (mirror on `bramble-r2` with `10.99.0.2/30`, `fd00:99::2/64`, `10.132.0.1/24`):
```
configure
set interfaces ethernet eth1 address 10.99.0.1/30
set interfaces ethernet eth1 address fd00:99::1/64
set interfaces ethernet eth3 address 10.131.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing babel enable true
set routing babel redistribute-connected true
set routing babel hmac-key BrambleBabelSecret
set routing babel ipv4-via-ipv6 true
set routing babel interface eth1 wired true
set routing babel interface eth1 hello-interval-ms 1000
set routing babel interface eth1 update-interval-ms 4000
commit
```
Verify: `show babel` (link-local neighbor + `10.132.0.0/24` learned) and `show configuration commands` (confirm `hmac-key` is redacted).

---

#### Part C: IS-IS (ISO/IEC 10589 / RFC 5308 / RFC 5120 Multi-Topology)
On `bramble-r1` (mirror on `bramble-r2` with NET `49.0001.0000.0000.0002.00` and `10.142.0.1/24`):
```
configure
set interfaces ethernet eth1 address 10.99.0.1/30
set interfaces ethernet eth3 address 10.141.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing isis enable true
set routing isis net 49.0001.0000.0000.0001.00
set routing isis level level-1-2
set routing isis multi-topology true
set routing isis interface eth1 metric 10
set routing isis interface eth3 passive true
commit
```
Verify: `show isis` (confirm adjacency `Up` with `0000.0000.0002`).

---

#### Part D: MPLS / LDP (RFC 5036)
On `bramble-r1` (mirror on `bramble-r2` with `router-id 2.2.2.2`, `transport-address 10.99.0.2`):
```
configure
set interfaces ethernet eth1 address 10.99.0.1/30
set firewall policy from lan to local default-action accept
set routing mpls enable true
set routing mpls interface eth1
set routing mpls ldp enable true
set routing mpls ldp router-id 1.1.1.1
set routing mpls ldp transport-address 10.99.0.1
commit
```
Verify: `show mpls` (confirm LDP neighbor discovery and session/LIB entries).
