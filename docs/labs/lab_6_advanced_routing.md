### Lab 6: Advanced Routing Interop (BGP Policy, BFD, OSPFv3, MP-BGP IPv6, RIPv2) (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`lab6_bfd_bgp_policy_ospfv3`, `rip`, `ros_bfd`, `ros_ospfv3`) — verified BFD `state=Up` (Bramble ↔ Bramble & RouterOS 7.24.7), BGP prefix-list/route-map filtering, OSPFv3 `Full` (Bramble ↔ Bramble & RouterOS 7.24.7), and RIPv2 route exchange.
> **Fixes Made During Automation:**
> - **OSPFv3 (`crates/bramble-services/src/ospfv3.rs`):** Set `IPV6_CHECKSUM = 12` (RFC 5340 §A.3.1) and `set_multicast_loop_v6(false)` on the raw IPv6 OSPF socket so the kernel computes valid IPv6 pseudo-header checksums (caught by RouterOS 7.24.7).
> - **RIPv2 (`crates/bramble-services/src/rip.rs`):** Added `IP_MULTICAST_IF` per active interface, disabled multicast loopback / ignored self-sourced packets, and skipped directly connected subnets so RIPv2 never clobbers kernel connected routes.

Standalone multi-protocol routing interop lab from fresh VMs (`bramble-1` ↔ `mikrotik-1`).

- **VMs:** `bramble-1` (`AS 65001`) + `mikrotik-1` (`AS 65010`)
- **Wiring:**
  - `eth0` / `ether1` → `hyperv_external` (`Bridged` / `bramble_wan`)
  - `eth1` → `hyperv_private1` (`vb_private1`, `10.10.1.1/24` + `fd00:10:10:1::1/64`)
  - `ether2` → `hyperv_private2` (`vb_private2`, `10.20.0.1/24` + `fd00:10:20:1::1/64`)

```mermaid
flowchart LR
    b1["bramble-1 (AS 65001)<br/>LAN 10.10.1.0/24"] --- hyperv_external
    mt["mikrotik-1 (AS 65010)<br/>LAN 10.20.0.0/24"] --- hyperv_external
```

#### bramble-1 (Fresh VM)
```
configure
set system host-name bramble-1
set interfaces ethernet eth0 address fd00:172:30::1/64
set interfaces ethernet eth1 address fd00:10:10:1::1/64
set firewall policy from wan to local rule 30 action accept
set firewall policy from wan to local rule 30 source address <WAN_SUBNET>
set firewall policy from wan to lan rule 20 action accept
set firewall policy from wan to lan rule 20 source address <WAN_SUBNET>
set firewall policy from wan to lan rule 30 action accept
set firewall policy from wan to lan rule 30 source address 10.20.0.0/24

# BFD fast liveness
set routing bfd peer <MIKROTIK_WAN_IP> min-tx 300
set routing bfd peer <MIKROTIK_WAN_IP> min-rx 300
set routing bfd peer <MIKROTIK_WAN_IP> multiplier 3

# BGP Prefix-List, Route-Map & MP-BGP IPv6
set routing prefix-list ALLOW-LAB rule 10 action permit
set routing prefix-list ALLOW-LAB rule 10 prefix 10.20.0.0/16
set routing prefix-list ALLOW-LAB rule 10 le 24
set routing route-map IN-PEER rule 10 action permit
set routing route-map IN-PEER rule 10 match prefix-list ALLOW-LAB
set routing route-map IN-PEER rule 10 set local-preference 200
set routing bgp 65001 router-id 10.10.1.1
set routing bgp 65001 network 10.10.1.0/24
set routing bgp 65001 neighbor <MIKROTIK_WAN_IP> remote-as 65010
set routing bgp 65001 neighbor <MIKROTIK_WAN_IP> bfd enable
set routing bgp 65001 neighbor <MIKROTIK_WAN_IP> route-map-in IN-PEER
set routing bgp 65001 neighbor <MIKROTIK_WAN_IP> ipv6-unicast true

# OSPFv3 (IPv6) & RIPv2
set routing ospfv3 router-id 10.10.1.1
set routing ospfv3 area 0.0.0.0 interface eth0
set routing ospfv3 passive-interface eth1
set routing rip network 10.10.1.0/24
set routing rip interface eth0
commit
```

#### mikrotik-1 (Blank RouterOS v7 VM)
```routeros
/system/identity/set name=mikrotik-1
/ip/dhcp-client/add interface=ether1 disabled=no
/ip/address/add address=10.20.0.1/24 interface=ether2
/ipv6/address/add address=fd00:172:30::2/64 interface=ether1 advertise=no
/ipv6/address/add address=fd00:10:20:1::1/64 interface=ether2 advertise=no

# BGP + BFD (RouterOS 7.20+)
/ip/firewall/address-list/add list=bgp-nets address=10.20.0.0/24
/routing/bgp/instance/add name=bgp-default as=65010 router-id=10.20.0.1
/routing/bgp/connection/add name=to-bramble instance=bgp-default remote.address=<BRAMBLE_WAN_IP> remote.as=65001 local.role=ebgp use-bfd=yes output.network=bgp-nets

# OSPFv3
/routing/ospf/instance/add name=ospf-v3 version=3 router-id=10.20.0.1
/routing/ospf/area/add name=backbone-v3 instance=ospf-v3 area-id=0.0.0.0
/routing/ospf/interface-template/add area=backbone-v3 interfaces=ether1
```

#### Verify Lab 6
```
show bgp
show bfd
show ospfv3
show rip
show ip route
```
