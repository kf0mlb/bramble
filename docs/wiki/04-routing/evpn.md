<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# BGP EVPN (VXLAN Control Plane)

Bramble implements **BGP L2VPN EVPN (RFC 7432 & RFC 8365)** directly inside its pure-Rust BGP engine (`AFI=25, SAFI=70`). Instead of relying on static VXLAN flood lists or multicast underlay networks, EVPN uses MP-BGP to dynamically discover remote VTEPs (Route Type 3 IMET) and program Linux kernel VXLAN FDB entries automatically.

---

## How BGP EVPN Works

1. You create a [VXLAN tunnel interface](../05-vpn-and-tunnels/vxlan.md) (`interfaces tunnel tun1 encapsulation vxlan`) bound to a VNI (e.g. `100`).
2. You enable `routing bgp <asn> evpn` and map each VNI to its VXLAN interface, Route Distinguisher (`rd`), Import/Export Route Targets (`import-rt`, `export-rt`), and local `vtep-ip`.
3. On each BGP neighbor carrying EVPN, enable `evpn true`. Bramble negotiates `AFI=25, SAFI=70`, advertises Route Type 3 (Inclusive Multicast Ethernet Tag) with `ET:8` (VXLAN) extended communities and Ingress Replication PMSI attributes, and installs remote VTEPs learned from peers into the Linux kernel VXLAN FDB.

---

## Configuration (`routing bgp <asn> evpn`)

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `evpn enable [true\|false]` | Boolean | Enables the EVPN address family on this BGP instance. |
| `evpn advertise-all-vni [true\|false]` | Boolean | Advertises all configured VNIs to EVPN-enabled peers. |
| `evpn vni <id> vxlan-interface <ifname>` | Tunnel name (e.g. `tun1`) | Links VNI `<id>` to its Linux VXLAN interface. |
| `evpn vni <id> rd <asn:num>` | Route Distinguisher (e.g. `65001:100`) | Makes EVPN prefixes globally unique across tenants. |
| `evpn vni <id> import-rt <asn:num>` | Route Target (e.g. `65001:100`) | Imports remote EVPN routes carrying this Route Target. |
| `evpn vni <id> export-rt <asn:num>` | Route Target (e.g. `65001:100`) | Tags locally originated EVPN routes with this Route Target. |
| `evpn vni <id> vtep-ip <ipv4>` | IPv4 address | Local VTEP underlay IP advertised in Type-3 IMET routes. |
| `neighbor <ip> evpn [true\|false]` | Boolean | Activates the `l2vpn evpn` address family on `<ip>`. |

### Example: EVPN VNI 100 Interoperating with FRR `bgpd`

```text
# 1. Underlay & VXLAN interface
bramble# set interfaces ethernet eth3 address 10.88.0.1/24
bramble# set interfaces tunnel tun1 encapsulation vxlan
bramble# set interfaces tunnel tun1 local-ip 10.88.0.1
bramble# set interfaces tunnel tun1 remote-ip 10.88.0.2
bramble# set interfaces tunnel tun1 vni 100
bramble# set interfaces tunnel tun1 address 172.16.100.1/30

# 2. BGP EVPN control plane
bramble# set routing bgp 65001 router-id 1.1.1.1
bramble# set routing bgp 65001 evpn enable true
bramble# set routing bgp 65001 evpn advertise-all-vni true
bramble# set routing bgp 65001 evpn vni 100 vxlan-interface tun1
bramble# set routing bgp 65001 evpn vni 100 rd 65001:100
bramble# set routing bgp 65001 evpn vni 100 import-rt 65001:100
bramble# set routing bgp 65001 evpn vni 100 export-rt 65001:100
bramble# set routing bgp 65001 evpn vni 100 vtep-ip 10.88.0.1
bramble# set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002
bramble# set routing bgp 65001 neighbor 10.88.0.2 evpn true
bramble# commit
```

---

## Verification

```text
bramble> show bgp
bramble> show evpn
```

Verify the peer is `Established` with `PfxTx >= 1` and that `VNI 100` shows the configured `RD`, `VTEP`, and active remote VTEPs.

---

## Further Reading

- [VXLAN Overlay Tunnels](../05-vpn-and-tunnels/vxlan.md) — VXLAN interface setup and MTU sizing
- [BGP-4 & MP-BGP](bgp.md) — BGP neighbor fundamentals
- [Lab 13: BGP EVPN Interop with FRR 10.3](../../labs/lab_13_evpn.md)
