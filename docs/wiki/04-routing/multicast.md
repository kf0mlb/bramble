<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Multicast Routing (IGMP / MLDv2 Proxy & PIM-SM)

Bramble supports two multicast forwarding models directly in pure Rust:
- **IGMPv2/v3 & MLDv2 Proxy (`routing igmp-proxy` / `routing mld-proxy`):** Simple tree topologies with one upstream interface (e.g. ISP IPTV WAN) and one or more downstream LANs — no multicast routing protocol needed on the upstream network.
- **PIM-SM with Static RP or RFC 5059 BSR (`routing pim`):** Full routed multicast domains with neighbor discovery (RFC 7761), Rendezvous Points (RPs), and dynamic Candidate-BSR / Candidate-RP election (RFC 5059).

> [!IMPORTANT]
> Do **not** enable IGMP/MLD proxy and PIM-SM on the same interfaces — pick one model per routing domain.

---

## IGMP Proxy (IPv4) & MLDv2 Proxy (IPv6)

Proxies listen for downstream host joins (IGMPv2/v3 or MLDv2 with RFC 2711 Hop-by-Hop Router Alert), aggregate group memberships, and issue upstream joins on the `upstream` interface while programming kernel multicast forwarding (`MRT_ADD_MFC` / `MRT6_ADD_MFC`).

### IPv4 IGMP Proxy (`routing igmp-proxy`)

```text
bramble# set routing igmp-proxy enable true
bramble# set routing igmp-proxy interface eth0 role upstream
bramble# set routing igmp-proxy interface eth1 role downstream
bramble# set routing igmp-proxy interface eth1 alt-subnet 10.10.1.0/24
bramble# commit
```

- `role`: `upstream` (exactly one) or `downstream` (one or more).
- `alt-subnet`: Whitelists additional multicast source subnets arriving on that interface.
- `threshold`: Minimum packet TTL required to forward across the router.

### IPv6 MLDv2 Proxy (`routing mld-proxy`, RFC 3810 / 4605)

```text
bramble# set routing mld-proxy enable true
bramble# set routing mld-proxy interface eth0 role upstream
bramble# set routing mld-proxy interface eth1 role downstream
bramble# commit
```

---

## PIM-SM & Dynamic BSR (`routing pim`, RFC 7761 / RFC 5059)

Protocol Independent Multicast — Sparse Mode (PIM-SM) sends Hellos on `224.0.0.13` (IP protocol `103`), builds shared trees (`*,G`) rooted at a Rendezvous Point (RP), and optionally switches to Shortest-Path Trees (`S,G`) based on `spt-threshold`.

### Static RP Example

```text
bramble# set routing pim enable true
bramble# set routing pim interface eth1
bramble# set routing pim interface eth2
bramble# set routing pim rp 10.10.1.1
bramble# set routing pim rp 10.10.1.1 group 239.0.0.0/8
bramble# set routing pim spt-threshold 0
bramble# commit
```

### Dynamic RP Discovery with BSR (RFC 5059)

Instead of configuring static RPs on every router, designate one or more routers as Candidate-BSR (`candidate-bsr`) and Candidate-RP (`candidate-rp`):

```text
bramble# set routing pim enable true
bramble# set routing pim interface eth3
bramble# set routing pim bsr enable true
bramble# set routing pim bsr candidate-bsr true
bramble# set routing pim bsr bsr-address 10.88.0.1
bramble# set routing pim bsr bsr-priority 200
bramble# set routing pim bsr candidate-rp true
bramble# set routing pim bsr rp-address 10.88.0.1
bramble# set routing pim bsr rp-priority 100
bramble# set routing pim bsr rp-group 239.0.0.0/8
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show multicast
```

Inspect active IGMP/MLDv2 groups, upstream/downstream interfaces, PIM neighbors, elected BSR, and dynamic/static RP mappings.

- **Firewall:** Permit IGMP (IP protocol `2`), PIM (IP protocol `103`), and ICMPv6 (for MLDv2) to `local` on participating interfaces, plus the multicast data stream between zones.
- **Unicast RPF check:** PIM-SM relies on your unicast routing table (OSPF, BGP, or static) to locate the Reverse Path Forwarding (RPF) interface toward the RP and multicast source.

---

## Further Reading

- [Multicast Discovery Reflectors (mDNS & SSDP)](../07-services/multicast-discovery.md) — for link-local Chromecast/AirPlay discovery across VLANs (which does not cross routers via PIM/IGMP)
- [Lab 16: PIM-SM BSR & MLDv2 Proxy Interop with FRR 10.3](../../labs/lab_16_multicast_pim_mld.md)
