### Lab 17: RSVP-TE (RFC 3209) & Segment Routing SR-MPLS / SRv6 (RFC 8402 / 8986) — Bramble ↔ RFC 3209 Peer & Linux SRv6

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`rfc_rsvp_srv6` against an independent RFC 3209 IP proto 46 egress responder + Linux kernel `seg6` on `Debian Client`).

Standalone MPLS Traffic Engineering and Segment Routing lab verifying RSVP-TE Path/Resv signaling (IP protocol 46, ERO, RRO, Session Attribute, Label assignment) alongside SR-MPLS SRGB Prefix-SID allocation and SRv6 Local SIDs (`End`, `End.DT4`) / Headend Policies (`encap`).

- **VMs:** `bramble-r1` + `Debian Client` (RFC 3209 RSVP-TE egress responder + Linux `seg6_enabled=1`)
- **Wiring:**
  - `eth3` / `enp0s8` → `bramble-lan` (`10.88.0.1/24` + `fd00:88::1/64` ↔ `10.88.0.2/24` + `fd00:88::2/64`)

```mermaid
flowchart LR
    r1["bramble-r1<br/>RSVP-TE ingress lsp1 (id 101)<br/>SRGB 16000..24000, SRv6 fd00:88:1::/48"] --- lan["bramble-lan<br/>IP Proto 46 (RSVP) + IPv6 SRH"]
    lan --- peer["Debian Client<br/>RFC 3209 Egress (label 30001)<br/>Linux seg6_enabled=1"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py rfc_rsvp_srv6
```

#### bramble-r1 (Fresh VM)
```
configure
set interfaces ethernet eth3 address 10.88.0.1/24
set interfaces ethernet eth3 address fd00:88::1/64
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set routing rsvp-te enable true
set routing rsvp-te router-id 10.88.0.1
set routing rsvp-te interface eth3
set routing rsvp-te refresh-interval 5
set routing rsvp-te tunnel lsp1 tunnel-id 101
set routing rsvp-te tunnel lsp1 destination 10.88.0.2
set routing rsvp-te tunnel lsp1 source 10.88.0.1
set routing rsvp-te tunnel lsp1 bandwidth-kbps 100000
set routing rsvp-te tunnel lsp1 explicit-path 10.88.0.2
set routing rsvp-te tunnel lsp1 record-route true
set routing segment-routing enable true
set routing segment-routing srgb-start 16000
set routing segment-routing srgb-range 8000
set routing segment-routing prefix-sid 10.88.0.0/24 10
set routing segment-routing srv6 enable true
set routing segment-routing srv6 locator fd00:88:1::/48
set routing segment-routing srv6 local-sid fd00:88:1::1 action end
set routing segment-routing srv6 local-sid fd00:88:1::4 action end-dt4
set routing segment-routing srv6 local-sid fd00:88:1::4 table 254
set routing segment-routing srv6 policy pol1 prefix fd00:200::/64
set routing segment-routing srv6 policy pol1 mode encap
set routing segment-routing srv6 policy pol1 sid fd00:88::2
commit
```

#### Verify Lab 17
```
# On bramble-r1:
show rsvp-te
# Expected: lsp1 (ID 101) destination 10.88.0.2 role=ingress state=Up Out-Lbl=30001

show segment-routing
# Expected: SR-MPLS Prefix-SID 10.88.0.0/24 index=10 label=16010
#           SRv6 Local SIDs fd00:88:1::1 (end), fd00:88:1::4 (end-dt4, table 254)
#           SRv6 Policy pol1 prefix=fd00:200::/64 mode=encap sids=[fd00:88::2]
```

#### Verification & Interop Notes
- Verified cleanly on the first run (`rfc_rsvp_srv6`, 42.2s): independent RFC 3209 egress validated Bramble's IP proto 46 `Path` message (`len=100`, valid checksum, Session C-Type 7, ERO, RRO) and returned `Resv` with label `30001`; Bramble transitioned `lsp1` to `Up` (`Out-Lbl=30001`), programmed SR-MPLS label `16010` and SRv6 `LWTUNNEL_ENCAP_SEG6` / `SEG6_LOCAL` entries, and passed IPv6 reachability with Linux `seg6_enabled=1`.
