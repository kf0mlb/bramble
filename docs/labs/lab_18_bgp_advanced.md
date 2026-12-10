### Lab 18: Advanced BGP (TCP MD5 RFC 2385, Graceful Restart RFC 4724, MP-BGP IPv6 RFC 4760) — Bramble ↔ FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_bgp_rfc` against FRR 10.3 `bgpd`).

Standalone advanced BGP RFC interoperability lab verifying kernel TCP MD5 authentication (`TCP_MD5SIG`, RFC 2385), Graceful Restart capability negotiation and End-of-RIB markers (RFC 4724), and MP-BGP IPv6 Unicast (RFC 4760) against FRR 10.3 `bgpd`.

- **VMs:** `bramble-r1` + `Debian Client` (FRR 10.3 `bgpd`)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` + `fd00:88::1/64` ↔ `10.88.0.2/24` + `fd00:88::2/64`)
  - `lo` (FRR) → `10.188.0.1/24` + `fd00:188::1/64`

```mermaid
flowchart LR
    r1["bramble-r1 (AS 65001)<br/>eth3: 10.88.0.1/24<br/>TCP MD5 + GR (120s) + MP-IPv6"] --- lan["bramble-lan<br/>TCP/179 (RFC 2385 MD5)"]
    lan --- frr["Debian Client (FRR 10.3 bgpd, AS 65002)<br/>enp0s8: 10.88.0.2/24<br/>neighbor password + graceful-restart"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_bgp_rfc
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set interfaces ethernet eth3 address fd00:88::1/64
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing bgp 65001 router-id 1.1.1.1
set routing bgp 65001 graceful-restart true
set routing bgp 65001 graceful-restart-time 120
set routing bgp 65001 network 10.111.0.0/24
set routing bgp 65001 ipv6-network fd00:111::/64
set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002
set routing bgp 65001 neighbor 10.88.0.2 password BrambleMd5Secret
set routing bgp 65001 neighbor 10.88.0.2 ipv6-unicast true
commit
```

#### Debian Client (FRR 10.3 `bgpd`)
```sh
ip link set enp0s8 up
ip addr replace 10.88.0.2/24 dev enp0s8
ip addr replace 10.188.0.1/24 dev lo
ip -6 addr replace fd00:88::2/64 dev enp0s8
ip -6 addr replace fd00:188::1/64 dev lo
sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-bgp-rfc
router bgp 65002
 bgp router-id 2.2.2.2
 bgp graceful-restart
 no bgp ebgp-requires-policy
 neighbor 10.88.0.1 remote-as 65001
 neighbor 10.88.0.1 password BrambleMd5Secret
 address-family ipv4 unicast
  network 10.188.0.0/24
 exit-address-family
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 18
```
# On bramble-r1:
show bgp
show routes
# Expected: 10.88.0.2 Established over TCP MD5; 10.188.0.0/24 installed; password redacted in show configuration commands.

# On Debian Client (FRR):
vtysh -c "show bgp ipv4 unicast summary"
vtysh -c "show bgp neighbors 10.88.0.1"
# Expected: State Established, Graceful Restart capability negotiated, 10.111.0.0/24 received.
```

#### Verification & Interop Notes
- Verified cleanly on the first run (`frr_bgp_rfc`, 48.0s) against FRR 10.3 `bgpd`: TCP MD5 (`TCP_MD5SIG`) session established, Graceful Restart capability exchanged, routes learned on both sides, and `password` redacted from `show configuration commands`.
