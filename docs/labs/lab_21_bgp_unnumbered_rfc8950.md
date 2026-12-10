### Lab 21: BGP Unnumbered / Extended Next Hop (RFC 8950) & eBGP Multihop — Bramble ↔ FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_bgp_unnumbered` against FRR 10.3 `bgpd`).

Standalone RFC 8950 Extended Next Hop (IPv4 unicast prefixes carried over an IPv6 BGP transport session with IPv6 next-hops installed via `RTA_VIA`) and `ebgp-multihop` TTL lab between `bramble-r1` and **FRR 10.3 `bgpd`**.

- **VMs:** `bramble-r1` + `Debian Client` (FRR 10.3 `bgpd`)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`fd00:88::1/64` ↔ `fd00:88::2/64`)
  - IPv4 stub networks: `10.161.0.0/24` (Bramble) ↔ `10.162.0.0/24` (FRR `lo`)

```mermaid
flowchart LR
    r1["bramble-r1 (AS 65001)<br/>eth3: fd00:88::1/64, 10.161.0.1/24<br/>extended-nexthop + ebgp-multihop 4"] --- lan["bramble-lan<br/>IPv6 TCP/179 (RFC 8950 Cap 5)"]
    lan --- frr["Debian Client (FRR 10.3 bgpd, AS 65002)<br/>enp0s8: fd00:88::2/64, lo: 10.162.0.1/24<br/>capability extended-nexthop"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_bgp_unnumbered
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address fd00:88::1/64
set interfaces ethernet eth3 address 10.161.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing bgp 65001 router-id 1.1.1.1
set routing bgp 65001 network 10.161.0.0/24
set routing bgp 65001 neighbor fd00:88::2 remote-as 65002
set routing bgp 65001 neighbor fd00:88::2 extended-nexthop true
set routing bgp 65001 neighbor fd00:88::2 ebgp-multihop 4
commit
```

#### Debian Client (FRR 10.3 `bgpd`)
```sh
ip link set enp0s8 up
ip -6 addr replace fd00:88::2/64 dev enp0s8
ip addr replace 10.162.0.1/24 dev lo
sed -i 's/^bgpd=no/bgpd=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-rfc8950
router bgp 65002
 bgp router-id 2.2.2.2
 no bgp ebgp-requires-policy
 neighbor fd00:88::1 remote-as 65001
 neighbor fd00:88::1 ebgp-multihop 4
 neighbor fd00:88::1 capability extended-nexthop
 address-family ipv4 unicast
  network 10.162.0.0/24
  neighbor fd00:88::1 activate
 exit-address-family
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 21
```
# On bramble-r1:
show bgp
show routes
# Expected: fd00:88::2 Established; 10.162.0.0/24 installed via BGP on eth3.

# On Debian Client (FRR):
vtysh -c "show bgp ipv4 unicast"
# Expected: *> 10.161.0.0/24 Next Hop fd00:88::1 AS Path 65001.
```

#### Verification & Interop Notes
- Verified cleanly on the first run (`frr_bgp_unnumbered`, 52.8s): RFC 8950 Cap 5 negotiated over IPv6 TCP/179 with `ebgp-multihop 4`, exchanging IPv4 prefixes with IPv6 next-hops in both directions.
