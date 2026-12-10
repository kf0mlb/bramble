### Lab 1: Core Dynamic Routing (OSPFv2 + eBGP — Bramble ↔ Bramble ↔ MikroTik) (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`ospf`, `bgp`, `ros_ospf`, `ros_bgp`) — **Bramble ↔ Bramble ↔ MikroTik RouterOS 7.24.7** (`Full` OSPFv2 adjacencies, `Established` eBGP sessions, kernel routes installed, and 0% loss ICMP reachability).
> **Fixes Made During Automation (`crates/bramble-services/src/ospfv2.rs`):** (1) Master now sends its Exchange DD (`I=0, M=0, MS=1, seq+1, db.headers()`) after Slave ExStart reply; (2) Master transitions `TwoWay → ExStart` on staggered WaitTimer expiry; (3) `LSU → Full` now re-originates and floods `type=transit` Router LSA + Type 2 Network LSA for RouterOS 7 SPF interop.

Standalone 3-router triangle testing OSPFv2 (`RFC 2328`) and eBGP (`RFC 4271`) between two fresh Bramble VMs and one blank MikroTik RouterOS v7 VM.

- **VMs:** `bramble-1` (`AS 65001`), `bramble-2` (`AS 65002`), `mikrotik-1` (`AS 65003`)
- **Wiring:**
  - All `eth0` / `ether1` → `hyperv_external` (or `Bridged` / `bramble_wan` — note each router's assigned `<WAN_SUBNET>` & `<*_WAN_IP>`)
  - `bramble-1 eth1` → `hyperv_private1` (`vb_private1`, `10.10.1.1/24`)
  - `bramble-2 eth1` → `hyperv_private2` (`vb_private2`, `10.10.2.1/24`)
  - `mikrotik-1 ether2` → `hyperv_private3` (`vb_private3`, `10.10.3.1/24`)

```mermaid
flowchart TD
    subgraph bramble-1["bramble-1 (AS 65001)"]
        b1_e0["eth0 (WAN)"]
        b1_e1["eth1 (10.10.1.1/24)"]
    end
    subgraph bramble-2["bramble-2 (AS 65002)"]
        b2_e0["eth0 (WAN)"]
        b2_e1["eth1 (10.10.2.1/24)"]
    end
    subgraph mikrotik-1["mikrotik-1 (AS 65003)"]
        mt_e1["ether1 (WAN)"]
        mt_e2["ether2 (10.10.3.1/24)"]
    end

    b1_e0 --- hyperv_external
    b2_e0 --- hyperv_external
    mt_e1 --- hyperv_external
    b1_e1 --- hyperv_private1
    b2_e1 --- hyperv_private2
    mt_e2 --- hyperv_private3
```

#### bramble-1 (Fresh VM)
```
configure
set system host-name bramble-1
set interfaces ethernet eth1 description "VM1-LAN"
set interfaces ethernet eth1 address 10.10.1.1/24
delete service dhcp-server network 10.10.1.0/24
set service dhcp-server network 10.10.1.0/24 range start 10.10.1.100
set service dhcp-server network 10.10.1.0/24 range stop 10.10.1.199
set service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1
set service dhcp-server network 10.10.1.0/24 dns-server 10.10.1.1
set service dns-forwarder listen-address 10.10.1.1
set service api enable true
delete nat source rule 10
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol tcp
set firewall policy from wan to local rule 10 destination port 22
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol tcp
set firewall policy from wan to local rule 20 destination port 8443
set firewall policy from wan to local rule 30 action accept
set firewall policy from wan to local rule 30 source address <WAN_SUBNET>
set firewall policy from wan to lan rule 10 action accept
set firewall policy from wan to lan rule 10 source address 10.10.0.0/16
set firewall policy from wan to lan rule 20 action accept
set firewall policy from wan to lan rule 20 source address <WAN_SUBNET>
set routing ospf router-id 10.10.1.1
set routing ospf area 0.0.0.0 network <WAN_SUBNET>
set routing ospf area 0.0.0.0 network 10.10.1.0/24
set routing bgp 65001 router-id 10.10.1.1
set routing bgp 65001 network 10.10.1.0/24
set routing bgp 65001 neighbor <BRAMBLE2_WAN_IP> remote-as 65002
set routing bgp 65001 neighbor <MIKROTIK_WAN_IP> remote-as 65003
commit
```

#### bramble-2 (Fresh VM)
```
configure
set system host-name bramble-2
set interfaces ethernet eth1 description "VM2-LAN"
delete interfaces ethernet eth1 address 10.10.1.1/24
set interfaces ethernet eth1 address 10.10.2.1/24
delete service dhcp-server network 10.10.1.0/24
set service dhcp-server network 10.10.2.0/24 range start 10.10.2.100
set service dhcp-server network 10.10.2.0/24 range stop 10.10.2.199
set service dhcp-server network 10.10.2.0/24 default-router 10.10.2.1
set service dhcp-server network 10.10.2.0/24 dns-server 10.10.2.1
delete service dns-forwarder listen-address 10.10.1.1
set service dns-forwarder listen-address 10.10.2.1
set service api enable true
delete nat source rule 10
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol tcp
set firewall policy from wan to local rule 10 destination port 22
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol tcp
set firewall policy from wan to local rule 20 destination port 8443
set firewall policy from wan to local rule 30 action accept
set firewall policy from wan to local rule 30 source address <WAN_SUBNET>
set firewall policy from wan to lan rule 10 action accept
set firewall policy from wan to lan rule 10 source address 10.10.0.0/16
set firewall policy from wan to lan rule 20 action accept
set firewall policy from wan to lan rule 20 source address <WAN_SUBNET>
set routing ospf router-id 10.10.2.1
set routing ospf area 0.0.0.0 network <WAN_SUBNET>
set routing ospf area 0.0.0.0 network 10.10.2.0/24
set routing bgp 65002 router-id 10.10.2.1
set routing bgp 65002 network 10.10.2.0/24
set routing bgp 65002 neighbor <BRAMBLE1_WAN_IP> remote-as 65001
set routing bgp 65002 neighbor <MIKROTIK_WAN_IP> remote-as 65003
commit
```

#### mikrotik-1 (Blank RouterOS v7 VM)
```routeros
/system/identity/set name=mikrotik-1
/ip/dhcp-client/add interface=ether1 disabled=no
/ip/address/add address=10.10.3.1/24 interface=ether2

# OSPFv2
/routing/ospf/instance/add name=ospf-v2 version=2 router-id=10.10.3.1
/routing/ospf/area/add name=backbone instance=ospf-v2 area-id=0.0.0.0
/routing/ospf/interface-template/add area=backbone interfaces=ether1
/routing/ospf/interface-template/add area=backbone interfaces=ether2 passive

# eBGP (RouterOS 7.20+)
/ip/firewall/address-list/add list=bgp-nets address=10.10.3.0/24
/routing/bgp/instance/add name=bgp-default as=65003 router-id=10.10.3.1
/routing/bgp/connection/add name=to-bramble1 instance=bgp-default remote.address=<BRAMBLE1_WAN_IP> remote.as=65001 local.role=ebgp output.network=bgp-nets
/routing/bgp/connection/add name=to-bramble2 instance=bgp-default remote.address=<BRAMBLE2_WAN_IP> remote.as=65002 local.role=ebgp output.network=bgp-nets
```

#### Verify Lab 1
```
# On Bramble:
show bgp
show ospf
show ip route
ping 10.10.2.1
ping 10.10.3.1

# On MikroTik:
/routing/ospf/neighbor/print
/routing/bgp/session/print
/ip/route/print
```
