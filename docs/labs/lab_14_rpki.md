### Lab 14: RPKI-to-Router (RFC 8210) & BGP Origin Validation (RFC 6811) — Bramble ↔ RTR Cache + FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`rtr_rpki` against an RFC 8210 v1 RTR TCP cache server + FRR 10.3 `bgpd`).

Standalone RPKI origin validation lab verifying Bramble's pure-Rust RTR client (RFC 8210 v0/v1) syncing VRPs over TCP/8282 and applying RFC 6811 `match rpki invalid` BGP route-map filtering against live eBGP routes from FRR 10.3 `bgpd`.

- **VMs:** `bramble-r1` + `Debian Client` (RFC 8210 RTR cache server on TCP/8282 + FRR 10.3 `bgpd` AS 65002)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` ↔ `10.88.0.2/24`)
  - `lo` (FRR) → `10.188.0.1/24` (ROA-valid for AS 65002) and `10.189.0.1/24` (ROA-invalid: authorized for AS 65999)

```mermaid
flowchart LR
    r1["bramble-r1 (AS 65001)<br/>eth3: 10.88.0.1/24<br/>RTR client + route-map RPKI_IN"] --- lan["bramble-lan<br/>TCP/8282 RTR + TCP/179 eBGP"]
    lan --- frr["Debian Client (AS 65002)<br/>enp0s8: 10.88.0.2/24<br/>RTR server (2 VRPs) + FRR bgpd"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py rtr_rpki
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing rpki enable true
set routing rpki poll-interval 10
set routing rpki cache lab host 10.88.0.2
set routing rpki cache lab port 8282
set routing route-map RPKI_IN rule 10 action deny
set routing route-map RPKI_IN rule 10 match rpki invalid
set routing route-map RPKI_IN rule 20 action permit
set routing bgp 65001 router-id 1.1.1.1
set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002
set routing bgp 65001 neighbor 10.88.0.2 route-map-in RPKI_IN
commit
```

#### Debian Client (RFC 8210 RTR Cache + FRR 10.3 `bgpd`)
Run an RFC 8210 v1 RTR cache server on `0.0.0.0:8282` (or Routinator/StayRTR) serving:
- `10.188.0.0/24` maxLen 24 → **AS 65002** (Valid)
- `10.189.0.0/24` maxLen 24 → **AS 65999** (Invalid for AS 65002)

And configure FRR 10.3 `bgpd`:
```sh
ip link set enp0s8 up
ip addr replace 10.88.0.2/24 dev enp0s8
ip addr replace 10.188.0.1/24 dev lo
ip addr replace 10.189.0.1/24 dev lo
sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-rpki
router bgp 65002
 bgp router-id 2.2.2.2
 no bgp ebgp-requires-policy
 neighbor 10.88.0.1 remote-as 65001
 address-family ipv4 unicast
  network 10.188.0.0/24
  network 10.189.0.0/24
 exit-address-family
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 14
```
# On bramble-r1:
show rpki
# Expected: cache `lab` 10.88.0.2:8282 state=Connected serial=1 VRPs: v4=2 v6=0

show bgp
show routes
# Expected: 10.188.0.0/24 (RPKI Valid) installed; 10.189.0.0/24 (RPKI Invalid) denied by RPKI_IN.
```

#### Verification & Interop Notes
- Verified cleanly on the first run (`rtr_rpki`, 47.7s): Bramble synced both IPv4 VRPs over RFC 8210 v1 (`Cache Response`, `IPv4 Prefix`, `End of Data`), installed `10.188.0.0/24` (valid), and rejected `10.189.0.0/24` (invalid) via `route-map RPKI_IN`.
- Note: `routing rpki poll-interval` enforces a minimum of `10` seconds in `Config::validate`.
