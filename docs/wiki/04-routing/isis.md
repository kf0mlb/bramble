<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# IS-IS (Intermediate System to Intermediate System)

Bramble implements **IS-IS (ISO/IEC 10589)** with Integrated IPv4 (RFC 1195), IPv6 (RFC 5308), and Multi-Topology Routing (RFC 5120) directly in pure Rust.

---

## How IS-IS Differs from OSPF

Unlike OSPF (which runs over IP protocol 89), IS-IS runs **directly over Layer-2 802.3 LLC frames** (`01:80:C2:00:00:14` for Level-1, `01:80:C2:00:00:15` for Level-2). That makes IS-IS independent of IPv4/IPv6 addressing on transit links, naturally dual-stack via Multi-Topology TLVs, and immune to IP-layer spoofing from off-link attackers.

### Key Concepts

- **NET (Network Entity Title):** Every IS-IS router is identified by an ISO NSAP address in the format `<AFI>.<AreaID>.<SystemID>.<NSEL>`, e.g. `49.0001.0000.0000.0001.00`:
  - `49` = Private/local AFI (analogous to RFC 1918)
  - `0001` = Area ID (routers in the same Level-1 area must share this)
  - `0000.0000.0001` = Unique 6-byte System ID per router
  - `00` = NSEL selector (always `00` for a router NET)
- **Levels:**
  - `level-1`: Intra-area routing only (peers must share the same Area ID).
  - `level-2`: Inter-area backbone routing across areas.
  - `level-1-2`: Forms both L1 and L2 adjacencies (default for area border routers).

---

## Configuration (`routing isis`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `enable [true\|false]` | Boolean (`false`) | Enables the IS-IS daemon. |
| `net <iso-net>` | ISO NET (e.g. `49.0001.0000.0000.0001.00`) | Router's unique Network Entity Title (required). |
| `level <lvl>` | `level-1`, `level-2`, `level-1-2` | IS-IS router level. |
| `multi-topology [true\|false]` | Boolean | Enables RFC 5120 Multi-Topology (separate IPv4/IPv6 topologies). |
| `interface <ifname> metric <n>` | Interface + metric | Enables IS-IS on `<ifname>` with the given wide metric (e.g. `10`). |
| `interface <ifname> passive [true\|false]` | Boolean | Advertises the interface's subnet without sending IIH Hellos. |

### Example: Dual-Level IS-IS Router (Interoperable with FRR `isisd`)

```text
bramble# set routing isis enable true
bramble# set routing isis net 49.0001.0000.0000.0001.00
bramble# set routing isis level level-1-2
bramble# set routing isis multi-topology true
bramble# set routing isis interface eth3 metric 10
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show isis
bramble> show routes
```

- Confirm neighbors appear as `state=Up` for `L1` and/or `L2` on the expected interface.
- **No adjacency:** Verify both routers have **unique System IDs** in their NET, matching Area IDs for Level-1, and that the link is Layer-2 contiguous (802.3 LLC multicast frames are not routed across L3 hops).

---

## Further Reading

- [OSPF (OSPFv2 & OSPFv3)](ospf.md) — IP-layer link-state IGP alternative
- [Lab 11: IS-IS Interop with FRR 10.3](../../labs/lab_11_isis.md)
