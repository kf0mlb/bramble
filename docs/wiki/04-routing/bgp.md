<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# BGP-4 & MP-BGP

Bramble implements **BGP-4 (RFC 4271)** and **Multiprotocol BGP (RFC 4760)** directly in pure Rust (`bramble-services`) — no FRR, BIRD, or Quagga daemon required. Learned routes are programmed directly into the Linux FIB via `rtnetlink` (`RTPROT_BGP`, protocol `186`).

### Supported Capabilities

- **eBGP and iBGP** with 4-byte ASNs (RFC 6793) and Route Refresh (RFC 2918)
- **MP-BGP IPv6 Unicast** (`AFI=2, SAFI=1`) over IPv4 or IPv6 TCP/179 transport
- **RFC 8950 Extended Next Hop (BGP Unnumbered):** Carry IPv4 unicast prefixes over an IPv6 BGP session using IPv6 next-hops (`RTA_VIA`)
- **Graceful Restart (RFC 4724):** Capability negotiation and End-of-RIB (EoR) markers
- **Session Security:** Kernel **TCP MD5** (`TCP_MD5SIG`, RFC 2385) and **TCP-AO** (RFC 5925)
- **Route Policy Engine:** Prefix-lists, route-maps (`local-preference`, `metric`/MED, `as-path-prepend`, standard BGP communities), and **RPKI origin validation** (`match rpki valid|invalid|not-found`)
- **Sub-Second Failover:** Native **BFD (RFC 5880)** peer integration
- **BGP EVPN (`AFI=25, SAFI=70`):** VXLAN control plane (see dedicated [BGP EVPN](evpn.md) guide)

---

## Firewall Requirement for BGP

Because BGP runs on the router itself (`local` zone) over **TCP port 179**, the zone facing your BGP peer must allow TCP/179 to `local` (for example, `firewall policy from wan to local` or `from lan to local` accepting `protocol tcp destination port 179`).

---

## Core Configuration (`routing bgp <asn>`)

### Router-Level Parameters

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `router-id <ipv4>` | IPv4 address (non-zero) | 32-bit BGP identifier (typically a loopback or primary interface IP). |
| `network <ipv4-cidr>` | IPv4 CIDR (repeatable) | IPv4 prefix originated into BGP. |
| `ipv6-network <ipv6-cidr>` | IPv6 CIDR (repeatable) | IPv6 prefix originated into MP-BGP. |
| `graceful-restart [true\|false]` | Boolean (`false`) | Advertises RFC 4724 Graceful Restart capability and sends End-of-RIB markers. |
| `graceful-restart-time <sec>` | `u16` (e.g. `120`) | Restart time advertised to peers in seconds. |

### Neighbor Parameters (`routing bgp <asn> neighbor <ip>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `remote-as <asn>` | `u32` (2-byte or 4-byte ASN) | Peer's Autonomous System Number (required if enabled). |
| `description <text>` | String | Human-readable peer label. |
| `ebgp-multihop <1-255>` | `u8` | IP TTL for eBGP peers not on a directly connected subnet (e.g. loopback peering or over WireGuard/GRE). |
| `ipv6-unicast [true\|false]` | Boolean (`false`) | Negotiates MP-BGP IPv6 unicast (`AFI=2, SAFI=1`). |
| `extended-nexthop [true\|false]` | Boolean (`false`) | Negotiates RFC 8950 Extended Next Hop (IPv4 prefixes over an IPv6 BGP session). |
| `evpn [true\|false]` | Boolean (`false`) | Negotiates L2VPN EVPN (`AFI=25, SAFI=70`). See [BGP EVPN](evpn.md). |
| `password <secret>` | String | Enables kernel TCP MD5 (`RFC 2385`) session authentication (redacted on all read paths). |
| `bfd [true\|false]` | Boolean (`false`) | Binds the neighbor to a matching [BFD](bfd.md) peer for sub-second session teardown. |
| `route-map-in <name>` | Route-map name | Filters/modifies prefixes received from this neighbor. |
| `route-map-out <name>` | Route-map name | Filters/modifies prefixes advertised to this neighbor. |
| `disable [true\|false]` | Boolean (`false`) | Administratively shuts down the BGP session without deleting config. |

---

## Route Policy: Prefix-Lists & Route-Maps

Prefix-lists match prefixes by network and prefix-length range (`ge`/`le`). Route-maps combine match criteria (`prefix-list`, `community`, `rpki`) with attribute mutations (`local-preference`, `metric`, `as-path-prepend`, `community`).

### Prefix-Lists (`routing prefix-list <name>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `rule <n> action` | `permit` \| `deny` | Verdict evaluated in ascending rule order (implicit deny at end). |
| `rule <n> prefix` | `<network>/<len>` | Base prefix to match. |
| `rule <n> ge` | Prefix length | Minimum prefix length (inclusive). |
| `rule <n> le` | Prefix length | Maximum prefix length (inclusive). |

### Route-Maps (`routing route-map <name>`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `rule <n> action` | `permit` \| `deny` | Whether matched routes are accepted or dropped. |
| `rule <n> match prefix-list` | Prefix-list name | Match routes permitted by the named prefix-list. |
| `rule <n> match community` | `<asn>:<value>` | Match a standard BGP community. |
| `rule <n> match rpki` | `valid` \| `invalid` \| `not-found` | Match RFC 6811 RPKI origin validation state (requires [RPKI](rpki.md)). |
| `rule <n> set local-preference` | `u32` | Sets `LOCAL_PREF` (higher = preferred outbound exit inside your AS). |
| `rule <n> set metric` | `u32` | Sets `MED` (lower = preferred inbound entry from a peer AS). |
| `rule <n> set as-path-prepend` | Count | Prepends your local ASN this many times on outbound advertisements (makes a path less preferred inbound). |
| `rule <n> set community` | `<asn>:<value>` | Attaches a standard BGP community. |

---

## Practical Examples

### 1. Dual-Stack eBGP with TCP MD5, Graceful Restart, BFD & Route Policy

```text
# Prefix-list: accept customer /16 through /24
bramble# set routing prefix-list customer rule 10 action permit
bramble# set routing prefix-list customer rule 10 prefix 10.10.0.0/16
bramble# set routing prefix-list customer rule 10 le 24

# Route-map: prefer customer routes with LOCAL_PREF 200
bramble# set routing route-map from-customer rule 10 action permit
bramble# set routing route-map from-customer rule 10 match prefix-list customer
bramble# set routing route-map from-customer rule 10 set local-preference 200

# BFD for sub-second failover
bramble# set routing bfd peer 10.88.0.2 min-tx 200
bramble# set routing bfd peer 10.88.0.2 min-rx 200
bramble# set routing bfd peer 10.88.0.2 multiplier 3

# BGP-4 / MP-BGP instance
bramble# set routing bgp 65001 router-id 1.1.1.1
bramble# set routing bgp 65001 graceful-restart true
bramble# set routing bgp 65001 graceful-restart-time 120
bramble# set routing bgp 65001 network 10.111.0.0/24
bramble# set routing bgp 65001 ipv6-network fd00:111::/64
bramble# set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002
bramble# set routing bgp 65001 neighbor 10.88.0.2 description "Upstream Peer"
bramble# set routing bgp 65001 neighbor 10.88.0.2 password "BrambleMd5Secret"
bramble# set routing bgp 65001 neighbor 10.88.0.2 ipv6-unicast true
bramble# set routing bgp 65001 neighbor 10.88.0.2 bfd true
bramble# set routing bgp 65001 neighbor 10.88.0.2 route-map-in from-customer
bramble# commit
```

### 2. RFC 8950 Extended Next Hop (IPv4 Prefixes Over an IPv6 BGP Session)

Ideal for modern IPv6-only transit fabrics where you don't want to allocate IPv4 `/30` or `/31` transit addresses:

```text
bramble# set routing bgp 65001 router-id 1.1.1.1
bramble# set routing bgp 65001 network 10.161.0.0/24
bramble# set routing bgp 65001 neighbor fd00:88::2 remote-as 65002
bramble# set routing bgp 65001 neighbor fd00:88::2 extended-nexthop true
bramble# set routing bgp 65001 neighbor fd00:88::2 ebgp-multihop 4
bramble# commit
```

---

## Verification & Troubleshooting

| Command | What to Inspect |
| :--- | :--- |
| `show bgp` | Neighbor state (`Idle`, `Connect`, `Active`, `OpenSent`, `OpenConfirm`, `Established`), received/transmitted prefix counts, negotiated capabilities. |
| `show routes` | Confirm BGP-learned prefixes are installed in the Linux FIB. |
| `show bfd` | Verify linked BFD peer is `Up` (if BFD reports `Down`, BGP tears down the session immediately and logs `BGP neighbor <ip>: BFD peer Down; tearing down session`). |
| `show log \| include bgp` | Inspect `NOTIFICATION` error codes (e.g. bad ASN, hold timer expiry, capability mismatch). |

### Common Pitfalls

- **Stuck in `Connect` / `Active`:** Check that `firewall policy from <zone> to local` permits TCP/179, that `password` matches on both sides if TCP MD5 is enabled, and that `ebgp-multihop` is set if peering over non-directly-connected loopbacks.
- **Session `Established` but zero routes installed:** Check `route-map-in` (remember prefix-lists and route-maps have an implicit deny at the end) and confirm RPKI isn't rejecting routes as `invalid`.
- **BFD configured but BGP still waits for hold timer:** You must enable **both** `routing bfd peer <ip>` AND `routing bgp <asn> neighbor <ip> bfd true` with the exact same IP.

---

## Further Reading

- [RPKI / RTR Origin Validation](rpki.md) — drop RPKI-invalid routes in `route-map-in`
- [BGP EVPN](evpn.md) — VXLAN L2VPN control plane over BGP
- [BFD](bfd.md) — sub-second liveness detection
- [BGP ISP Edge Recipe](../08-sample-configurations/bgp-isp-edge-with-rpki-and-bfd.md)
- Automated Interop Labs: [Lab 1: OSPF & BGP](../../labs/lab_1_ospf_bgp.md) · [Lab 6: Advanced Routing](../../labs/lab_6_advanced_routing.md) · [Lab 18: Advanced BGP](../../labs/lab_18_bgp_advanced.md) · [Lab 21: BGP Unnumbered RFC 8950](../../labs/lab_21_bgp_unnumbered_rfc8950.md)
