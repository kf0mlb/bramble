### Lab 13: BGP EVPN VXLAN Control Plane (RFC 7432 / RFC 8365) — Bramble ↔ FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_evpn` against FRR 10.3 `bgpd`).

Standalone BGP EVPN control plane lab verifying L2VPN EVPN (`AFI=25, SAFI=70`) multiprotocol capability negotiation, Route Type 3 (Inclusive Multicast Ethernet Tag / IMET) advertisement with Route Target and VXLAN Tunnel Encapsulation (`ET:8`) extended communities + PMSI Tunnel Attribute (Ingress Replication), and incoming EVPN NLRI processing against FRR 10.3 `bgpd`.

- **VMs:** `bramble-r1` + `Debian Client` (FRR 10.3 `bgpd` + Linux VXLAN bridge `br100` / `vxlan100`)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` ↔ `10.88.0.2/24`, VTEP underlay)
  - `tun1` / `vxlan100` → VNI `100`, UDP `4789`

```mermaid
flowchart LR
    r1["bramble-r1 (AS 65001)<br/>VTEP: 10.88.0.1, tun1 VNI 100<br/>RD 65001:100, RT 65001:100"] --- lan["bramble-lan<br/>TCP/179 L2VPN EVPN (AFI 25 / SAFI 70)"]
    lan --- frr["Debian Client (FRR 10.3 bgpd, AS 65002)<br/>VTEP: 10.88.0.2, br100 + vxlan100 VNI 100<br/>advertise-all-vni"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_evpn
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set interfaces tunnel tun1 encapsulation vxlan
set interfaces tunnel tun1 local-ip 10.88.0.1
set interfaces tunnel tun1 remote-ip 10.88.0.2
set interfaces tunnel tun1 vni 100
set interfaces tunnel tun1 address 172.16.100.1/30
set firewall zone lan interface tun1
set routing bgp 65001 router-id 1.1.1.1
set routing bgp 65001 evpn enable true
set routing bgp 65001 evpn advertise-all-vni true
set routing bgp 65001 evpn vni 100 vxlan-interface tun1
set routing bgp 65001 evpn vni 100 rd 65001:100
set routing bgp 65001 evpn vni 100 import-rt 65001:100
set routing bgp 65001 evpn vni 100 export-rt 65001:100
set routing bgp 65001 evpn vni 100 vtep-ip 10.88.0.1
set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002
set routing bgp 65001 neighbor 10.88.0.2 evpn true
commit
```

#### Debian Client (FRR 10.3 `bgpd` + Linux VXLAN)
```sh
ip link set enp0s8 up
ip addr replace 10.88.0.2/24 dev enp0s8
ip link add br100 type bridge
ip link add vxlan100 type vxlan id 100 dstport 4789 local 10.88.0.2 nolearning
ip link set vxlan100 master br100
ip link set br100 up && ip link set vxlan100 up
sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-evpn
router bgp 65002
 bgp router-id 2.2.2.2
 no bgp ebgp-requires-policy
 neighbor 10.88.0.1 remote-as 65001
 address-family l2vpn evpn
  neighbor 10.88.0.1 activate
  advertise-all-vni
 exit-address-family
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 13
```
# On bramble-r1:
show bgp
show evpn
# Expected: 10.88.0.2 Established (PfxTx >= 1); VNI 100 RD=65001:100 VTEP=10.88.0.1 active.

# On Debian Client (FRR):
vtysh -c "show bgp l2vpn evpn summary"
vtysh -c "show bgp l2vpn evpn"
# Expected: 10.88.0.1 negotiated (PfxRcd=1); RD 65001:100 *> [3]:[0]:[32]:[10.88.0.1] RT:65001:100 ET:8.
```

#### Verification & Interop Fixes Made
- **Caught by FRR 10.3 (`NoNeg`):** `BgpCapabilities` in `crates/bramble-services/src/bgp.rs` originally did not advertise `AFI=25, SAFI=70` (`L2VPN EVPN`) in BGP `OPEN`, and did not send/receive EVPN `MP_REACH_NLRI` / `MP_UNREACH_NLRI` updates. Wired `mp_l2vpn_evpn` capability negotiation, Type-3 IMET advertisement (`ORIGIN`, `AS_PATH`, `EXTENDED_COMMUNITIES` with Export RT + VXLAN `ET:8`, `PMSI_TUNNEL` Ingress Replication, `MP_REACH_NLRI`), and incoming EVPN NLRI decoding + Linux VXLAN FDB programming (`program_vxlan_fdb`). Re-verified against FRR 10.3 (`frr_evpn`, 46.3s): FRR installed `*> [3]:[0]:[32]:[10.88.0.1] RT:65001:100 ET:8`.
