### Lab 10: Babel Routing (RFC 8966 / RFC 8967 HMAC / RFC 9229 v4-via-v6) — Bramble ↔ FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_babel` against FRR 10.3 `babeld` + `m14_babel` with RFC 8967 HMAC-SHA256 & RFC 9229 IPv4-via-IPv6).

Standalone Babel lab over `ff02::1:6` UDP/6696 between `bramble-r1` and **FRR 10.3 `babeld`** on `Debian Client` (MikroTik RouterOS 7 does not implement Babel).

- **VMs:** `bramble-r1` + `Debian Client` (FRR 10.3 `babeld`)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` + `fd00:88::1/64` ↔ `10.88.0.2/24` + `fd00:88::2/64`)
  - `lo` (Debian/FRR) → `10.188.0.1/24` (redistributed into Babel)

```mermaid
flowchart LR
    r1["bramble-r1<br/>eth3: 10.88.0.1/24, fd00:88::1/64"] --- lan["bramble-lan<br/>ff02::1:6 UDP/6696"]
    lan --- frr["Debian Client (FRR 10.3 babeld)<br/>enp0s8: 10.88.0.2/24, fd00:88::2/64<br/>lo: 10.188.0.1/24"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_babel m14_babel
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set interfaces ethernet eth3 address fd00:88::1/64
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing babel enable true
set routing babel redistribute-connected true
set routing babel ipv4-via-ipv6 true
set routing babel interface eth3 wired true
set routing babel interface eth3 hello-interval-ms 1000
set routing babel interface eth3 update-interval-ms 4000
# Optional RFC 8967 HMAC-SHA256 (verified in m14_babel):
# set routing babel hmac-key BrambleBabelSecret
commit
```

#### Debian Client (FRR 10.3 `babeld`)
```sh
ip link set enp0s8 up
ip addr replace 10.88.0.2/24 dev enp0s8
ip -6 addr replace fd00:88::2/64 dev enp0s8
ip addr replace 10.188.0.1/24 dev lo
sed -i 's/^babeld=no/babeld=yes/' /etc/frr/daemons
cat > /etc/frr/frr.conf <<'EOF'
frr defaults traditional
hostname frr-lab
interface enp0s8
 babel wired
 babel hello-interval 1000
 babel update-interval 4000
!
router babel
 network enp0s8
 redistribute ipv4 connected
!
EOF
chown frr:frr /etc/frr/frr.conf && systemctl restart frr
```

#### Verify Lab 10
```
# On bramble-r1:
show babel
show routes
show configuration commands  # verify hmac-key is redacted when configured

# On Debian Client (FRR):
vtysh -c "show babel neighbor"
vtysh -c "show babel route"
```

#### Fixes Made During Automated Verification
- **RFC 8967 HMAC pseudo-header (`crates/bramble-services/src/babel.rs`):** Sender previously signed outgoing Babel packets with `src_ip = ::` (`Ipv6Addr::UNSPECIFIED`) while receivers verified against the actual link-local `fe80::...` source IP, dropping every HMAC-authenticated packet. Fixed to sign with the interface's actual link-local IPv6 address from `runtime_interface_addrs`.
- **Connected-subnet route guard (`crates/bramble-services/src/babel.rs`):** Added a `local_subnets` guard so Babel never installs a learned route over a directly connected kernel interface route (e.g., out-of-band management `eth2`).
