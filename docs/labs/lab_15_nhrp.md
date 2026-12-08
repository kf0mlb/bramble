### Lab 15: NHRP Dynamic Multipoint Overlay (RFC 2332) — Bramble ↔ RFC 2332 NHS Peer

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`rfc_nhrp` against an independent RFC 2332 IP protocol 54 NHS/Spoke verifier on `Debian Client`).

Standalone NHRP (RFC 2332, IP protocol 54) lab verifying Spoke-to-NHS Registration Requests/Replies, dynamic spoke-to-NBMA binding installation, Resolution Requests/Replies, and `authentication` secret redaction.

- **VMs:** `bramble-r1` + `Debian Client` (independent RFC 2332 IP proto 54 peer)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` ↔ `10.88.0.2/24`, NBMA underlay)
  - `tun1` (GRE) → `172.16.54.1/24` (overlay)

```mermaid
flowchart LR
    r1["bramble-r1<br/>NBMA: 10.88.0.1<br/>tun1: 172.16.54.1/24 (NHRP net-id 1)"] --- lan["bramble-lan<br/>IP Protocol 54 (NHRP RFC 2332)"]
    lan --- peer["Debian Client (RFC 2332 NHS/Spoke)<br/>NBMA: 10.88.0.2<br/>Overlay: 172.16.54.2 + Spoke-2 172.16.54.3"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py rfc_nhrp
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set interfaces tunnel tun1 encapsulation gre
set interfaces tunnel tun1 local-ip 10.88.0.1
set interfaces tunnel tun1 remote-ip 10.88.0.2
set interfaces tunnel tun1 address 172.16.54.1/24
set firewall zone lan interface tun1
set routing nhrp enable true
set routing nhrp interface tun1 network-id 1
set routing nhrp interface tun1 holdtime 300
set routing nhrp interface tun1 authentication BrambleNhrpKey
set routing nhrp interface tun1 nhs 172.16.54.2
set routing nhrp interface tun1 map 172.16.54.2 10.88.0.2
set routing nhrp interface tun1 redirect true
set routing nhrp interface tun1 shortcut true
commit
```

#### Verify Lab 15
```
# On bramble-r1:
show nhrp
# Expected: static mapping 172.16.54.2 -> 10.88.0.2 AND dynamic mapping 172.16.54.3 -> 10.88.0.33.

show configuration commands
# Expected: NHRP authentication key is redacted (<redacted>).
```

#### Verification & Interop Notes
- Verified cleanly on the first run (`rfc_nhrp`, 49.3s): independent RFC 2332 raw IP proto 54 verifier validated Bramble's NHRP fixed header, 16-bit checksum, Registration Request (`ptype=3`), Registration Reply (`ptype=4`), and Resolution Reply (`ptype=2`) for dynamic spoke `172.16.54.3 -> 10.88.0.33`.
- Verified `routing nhrp interface tun1 authentication` is redacted from `show configuration commands`.
- Note: FRR `nhrpd` encapsulates NHRP inside GRE (EtherType `0x2001`), whereas Bramble implements RFC 2332 IP-protocol-54 NHRP directly.
