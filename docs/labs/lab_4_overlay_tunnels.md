### Lab 4: Overlay Tunnels (GRE, VXLAN) & L2 (Bridges, Bonding, VLANs) (Verified)

> **Status:** Verified **Bramble ↔ MikroTik RouterOS 7.24.7** (`br0` + `eth2.10` bridge, `tun0` GRE `10.255.2.1/30` ↔ `10.255.2.2/30`, and `vx0` VXLAN VNI 1000 `10.255.3.1/30` ↔ `10.255.3.2/30`, all passing ICMP with 0% loss after reboot).

Standalone overlay + L2 lab from fresh VMs.

- **VMs:** `bramble-1` + `mikrotik-1` (or `bramble-2`)
- **Wiring:**
  - `eth0` / `ether1` → `hyperv_external` (`Bridged` / `bramble_wan`)
  - `eth1` → `hyperv_private1` (`vb_private1`)
  - `eth2` → `hyperv_private2` (`vb_private2`, Promiscuous Mode `Allow All` + Trunk if testing VLANs)

```mermaid
flowchart LR
    subgraph bramble-1
        b1_e0["eth0 (<BRAMBLE1_WAN_IP>)"]
        b1_gre["tun0 (GRE 10.255.2.1/30)"]
        b1_vx["vx0 (VXLAN VNI 1000)"]
        b1_br["br0 (eth1 + eth2.10)"]
    end
    subgraph peer["mikrotik-1 (Blank RouterOS v7)"]
        p_e0["ether1 (<PEER_WAN_IP>)"]
        p_gre["gre1 (10.255.2.2/30)"]
        p_vx["vxlan1 (VNI 1000)"]
    end

    b1_e0 --- hyperv_external
    p_e0 --- hyperv_external
    b1_gre -. "GRE (proto 47)" .- p_gre
    b1_vx -. "UDP 4789" .- p_vx
```

#### bramble-1 (Fresh VM)
```
configure
set system host-name bramble-1
delete interfaces ethernet eth1 address 10.10.1.1/24
set interfaces ethernet eth2 vif 10 description "Trunk-VLAN10"
set interfaces bridge br0 description "LAN-Bridge"
set interfaces bridge br0 address 10.10.1.1/24
set interfaces bridge br0 member eth1
set interfaces bridge br0 member eth2.10
set interfaces bridge br0 stp true

set interfaces tunnel tun0 encapsulation gre
set interfaces tunnel tun0 local-ip <BRAMBLE1_WAN_IP>
set interfaces tunnel tun0 remote-ip <PEER_WAN_IP>
set interfaces tunnel tun0 address 10.255.2.1/30
set interfaces tunnel tun0 mtu 1476

set interfaces tunnel vx0 encapsulation vxlan
set interfaces tunnel vx0 local-ip <BRAMBLE1_WAN_IP>
set interfaces tunnel vx0 remote-ip <PEER_WAN_IP>
set interfaces tunnel vx0 vni 1000
set interfaces tunnel vx0 port 4789
set interfaces tunnel vx0 address 10.255.3.1/30

set firewall zone lan interface br0
set firewall zone lan interface tun0
set firewall zone lan interface vx0
set firewall policy from wan to local rule 45 action accept
set firewall policy from wan to local rule 45 protocol udp
set firewall policy from wan to local rule 45 destination port 4789
set firewall policy from wan to local rule 46 action accept
set firewall policy from wan to local rule 46 source address <PEER_WAN_IP>/32
commit
```

#### mikrotik-1 (Blank RouterOS v7 VM)
```routeros
/system/identity/set name=mikrotik-1
/ip/dhcp-client/add interface=ether1 disabled=no
/interface/gre/add name=gre-bramble local-address=<PEER_WAN_IP> remote-address=<BRAMBLE1_WAN_IP>
/ip/address/add address=10.255.2.2/30 interface=gre-bramble
/interface/vxlan/add name=vxlan-bramble vni=1000 port=4789
/interface/vxlan/vteps/add interface=vxlan-bramble remote-ip=<BRAMBLE1_WAN_IP>
/ip/address/add address=10.255.3.2/30 interface=vxlan-bramble
```

#### Verify Lab 4
```
show interfaces
ping 10.255.2.2
ping 10.255.3.2
```
