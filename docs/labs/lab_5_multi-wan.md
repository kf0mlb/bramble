### Lab 5: Multi-WAN Failover, ECMP & Policy-Based Routing (PBR) (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`lab5_multiwan_pbr`) — verified dual-WAN failover probes (`show wan-failover`), Netwatch ICMP monitoring (`show netwatch`), and PBR table 100 steering `Debian Client` traffic to `10.222.0.1` via WAN2.

Standalone dual-WAN failover + Netwatch + PBR lab from a fresh `bramble-1` VM + `client1` VM.

- **VMs:** `bramble-1` + `client1` (Debian VM on `10.10.1.100`)
- **Wiring:**
  - `eth0` → `hyperv_external` (`Bridged` / `bramble_wan`, DHCP)
  - `eth1` + `client1` → `hyperv_private1` (`vb_private1`, `10.10.1.1/24`)
  - `eth2` → `hyperv_wan2` (VirtualBox **Host-Only Adapter**, `172.31.19.2/24`, GW `172.31.19.1`)

```mermaid
flowchart TD
    subgraph bramble-1
        e0["eth0 (WAN1 - hyperv_external)"]
        e2["eth2 (WAN2 - 172.31.19.2/24)"]
        e1["eth1 (LAN - 10.10.1.1/24)"]
    end
    c1["client1 (10.10.1.100)"]

    e0 --- hyperv_external
    e2 --- hyperv_wan2
    e1 --- hyperv_private1
    c1 --- hyperv_private1
```

#### bramble-1 (Fresh VM)
```
configure
set system host-name bramble-1
set interfaces ethernet eth2 description "WAN2"
set interfaces ethernet eth2 address 172.31.19.2/24
set firewall zone wan interface eth2
set nat source rule 20 outbound-interface eth2
set nat source rule 20 source address 10.10.1.0/24
set nat source rule 20 translation address masquerade

# Dual-WAN active/backup failover with ICMP/TCP probes
set routing wan-failover enable true
set routing wan-failover flush-conntrack true
set routing wan-failover interface eth0 priority 10
set routing wan-failover interface eth0 next-hop <WAN1_GW>
set routing wan-failover interface eth0 probe-mode icmp
set routing wan-failover interface eth0 probe-target 1.1.1.1
set routing wan-failover interface eth0 interval 3
set routing wan-failover interface eth0 fall-count 3
set routing wan-failover interface eth2 priority 20
set routing wan-failover interface eth2 next-hop 172.31.19.1
set routing wan-failover interface eth2 probe-mode tcp
set routing wan-failover interface eth2 probe-port 443
set routing wan-failover interface eth2 probe-target 172.31.19.1

# Netwatch probe
set service netwatch host 1.1.1.1 mode icmp
set service netwatch host 1.1.1.1 interval 5

# Optional PBR: pin client1 (10.10.1.100) to WAN2 via table 100
set routing table 100 route 0.0.0.0/0 next-hop 172.31.19.1
set routing policy rule 10 source 10.10.1.100/32
set routing policy rule 10 inbound-interface eth1
set routing policy rule 10 table 100
commit
```

#### Verify Lab 5
```
show wan-failover
show netwatch
show routes
# Simulate WAN1 failure:
configure
set interfaces ethernet eth0 disable true
commit
```
