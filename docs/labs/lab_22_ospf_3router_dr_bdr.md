### Lab 22: 3-Router OSPFv2 & OSPFv3 Broadcast DR/BDR Election + Default Originate — Bramble ↔ FRR 10.3

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`frr_ospf_3router` with `bramble-r1` + `bramble-r2` + FRR 10.3 `ospfd`/`ospf6d`).

Standalone 3-router broadcast LAN lab verifying RFC 2328 §9.4 (OSPFv2) and RFC 5340 (OSPFv3) DR/BDR/DROther election, multi-router Full adjacencies, and OSPFv3 `default-information originate` (`0x4005` AS-External `::/0` LSA with Router-LSA ASBR `E`-bit).

- **VMs:** `bramble-r1` (`1.1.1.1`) + `bramble-r2` (`3.3.3.3`) + `Debian Client` (FRR 10.3 `ospfd` + `ospf6d`, `2.2.2.2`)
- **Wiring:** All 3 routers share `bramble-lan` (`10.88.0.1`, `.2`, `.3` /24 and `fd00:88::1`, `::2`, `::3` /64)

```mermaid
flowchart LR
    r1["bramble-r1 (RID 1.1.1.1, DROther)<br/>eth3: 10.88.0.1, fd00:88::1<br/>ospfv3 default-information originate"] --- lan["bramble-lan (Broadcast Multi-Access)"]
    r2["bramble-r2 (RID 3.3.3.3, DR)<br/>eth3: 10.88.0.3, fd00:88::3"] --- lan
    frr["Debian Client (FRR 10.3, RID 2.2.2.2, BDR)<br/>enp0s8: 10.88.0.2, fd00:88::2"] --- lan
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py frr_ospf_3router
```

#### Verification & Interop Fixes Made
- **Caught by FRR 10.3 `ospf6d`:**
  1. `crates/bramble-services/src/ospfv3.rs` originally replied to DD packets with `flags=0x00`, unchanged `dd_seq`, and empty LSA headers regardless of Master/Slave role, stalling FRR `ospf6d` in `ExChange/DR`. Implemented full RFC 5340 §4.2.2.2 Master (`MS=1`, `seq+1`) / Slave (`MS=0`, `seq=peer_seq`) DD exchange with local LSA headers.
  2. `crates/bramble-services/src/ospfv3.rs` originated `0x4005` AS-External `::/0` LSAs without setting the ASBR `E` bit (`flags = 0x02`) on its Router-LSA. Set `flags: if o3.default_information_originate { 0x02 } else { 0 }`.
- Re-verified (`frr_ospf_3router`, 97.7s): FRR `ospfd` and `ospf6d` both reached `Full/DR` (`3.3.3.3`) and `Full/DROther` (`1.1.1.1`) as `BDR` (`2.2.2.2`), and `show ipv6 ospf6 database as-external` showed Bramble's `ASE 0.0.0.0 1.1.1.1 ::` LSA accepted cleanly.
