### Lab 2: High Availability — VRRP + Stateful Conntrack Sync (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`vrrp`, `client_vrrp`, `ros_vrrp`) — **Bramble ↔ Bramble** (failover + preemption with `Debian Client` reaching VIP `10.88.0.1`) and **Bramble ↔ MikroTik RouterOS 7.24.7** (`B` → `RM`), `RFC 3768` compliant.

- **VMs:** `bramble-1` + `bramble-2` (or `mikrotik-2`), plus `client1` (Debian VM on DHCP)
- **Wiring:**
  - `eth0` / `ether1` → `hyperv_external` (`Bridged` / `bramble_wan`)
  - `eth1` / `ether2` + `client1` → `hyperv_private1` (`vb_private1`, Promiscuous Mode `Allow All`)
  - `eth2` (Bramble-to-Bramble HA Sync) → `hyperv_private_ha` (`vb_private_ha`)

```mermaid
flowchart TD
    subgraph bramble-1["bramble-1 (Master, prio 150)"]
        b1_e0["eth0 (WAN)"]
        b1_e1["eth1 (LAN 10.10.1.2/24)"]
        b1_e2["eth2 (HA 10.254.0.1/30)"]
    end
    subgraph bramble-2["bramble-2 / mikrotik-2 (Backup, prio 100)"]
        b2_e0["eth0 / ether1 (WAN)"]
        b2_e1["eth1 / ether2 (LAN 10.10.1.3/24)"]
        b2_e2["eth2 (HA 10.254.0.2/30)"]
    end
    subgraph client1["client1 (Debian VM)"]
        c1_e0["eth0 (DHCP / GW 10.10.1.1)"]
    end

    b1_e0 --- hyperv_external
    b2_e0 --- hyperv_external
    b1_e1 --- hyperv_private1
    b2_e1 --- hyperv_private1
    c1_e0 --- hyperv_private1
    b1_e2 --- hyperv_private_ha
    b2_e2 --- hyperv_private_ha
```

#### bramble-1 (Fresh VM — Master)
```
configure
set system host-name bramble-1
delete interfaces ethernet eth1 address 10.10.1.1/24
set interfaces ethernet eth1 address 10.10.1.2/24
set interfaces ethernet eth2 description "HA-SYNC"
set interfaces ethernet eth2 address 10.254.0.1/30
set firewall zone lan interface eth1
set firewall zone lan interface eth2
set firewall policy from lan to local rule 35 action accept
set firewall policy from lan to local rule 35 protocol udp
set firewall policy from lan to local rule 35 destination port 3780
set service vrrp group lan-gw interface eth1
set service vrrp group lan-gw vrid 10
set service vrrp group lan-gw priority 150
set service vrrp group lan-gw preempt true
set service vrrp group lan-gw virtual-address 10.10.1.1/24
set service conntrack-sync enable true
set service conntrack-sync interface eth2
set service conntrack-sync peer-address 10.254.0.2
set service conntrack-sync port 3780
set service conntrack-sync sync-interval 1
commit
```

#### bramble-2 (Fresh VM — Standby)
```
configure
set system host-name bramble-2
delete interfaces ethernet eth1 address 10.10.1.1/24
set interfaces ethernet eth1 address 10.10.1.3/24
set interfaces ethernet eth2 description "HA-SYNC"
set interfaces ethernet eth2 address 10.254.0.2/30
set firewall zone lan interface eth1
set firewall zone lan interface eth2
set firewall policy from lan to local rule 35 action accept
set firewall policy from lan to local rule 35 protocol udp
set firewall policy from lan to local rule 35 destination port 3780
set service vrrp group lan-gw interface eth1
set service vrrp group lan-gw vrid 10
set service vrrp group lan-gw priority 100
set service vrrp group lan-gw preempt true
set service vrrp group lan-gw virtual-address 10.10.1.1/24
set service conntrack-sync enable true
set service conntrack-sync interface eth2
set service conntrack-sync peer-address 10.254.0.1
set service conntrack-sync port 3780
set service conntrack-sync sync-interval 1
commit
```

#### MikroTik Interop Alternative (`mikrotik-2`, Blank RouterOS v7 VM)
```routeros
/system/identity/set name=mikrotik-2
/ip/dhcp-client/add interface=ether1 disabled=no
/ip/address/add address=10.10.1.3/24 interface=ether2
/interface/vrrp/add name=vrrp-lan interface=ether2 vrid=10 priority=100 version=2 preemption-mode=yes
/ip/address/add address=10.10.1.1/32 interface=vrrp-lan
/ip/firewall/nat/add chain=srcnat out-interface=ether1 src-address=10.10.1.0/24 action=masquerade
/interface/vrrp/print detail
```

#### Verify Lab 2
```
show vrrp
show conntrack
```
