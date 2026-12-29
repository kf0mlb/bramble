<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Sample Configuration: Dual-WAN SMB Edge

A small-business edge router combining automatic primary/backup ISP failover, Policy-Based Routing for Guest Wi-Fi, EDL & GeoIP threat filtering, NetFlow/IPFIX flow export, and Prometheus metrics.

---

## Topology & Features

- **`eth0`:** Primary Fiber WAN (DHCP, priority `1`)
- **`eth2`:** Backup LTE/Cable WAN (`192.0.2.2/24`, gateway `192.0.2.1`, priority `10`)
- **`eth1`:** Corporate LAN (`10.20.1.1/24`) + **`eth1.30`:** Guest Wi-Fi (`10.20.30.1/24`)
- **Features:** [Dual-WAN Failover](../04-routing/wan-failover-and-ecmp.md) with conntrack flushing, [PBR](../04-routing/policy-based-routing.md) pinning Guest traffic to `eth2` (table `20`), Spamhaus [EDL & GeoIP](../03-firewall-and-nat/zone-based-firewall.md#external-dynamic-lists-edls--geoip--asn-sets) threat blocking, multi-WAN SNAT, and [NetFlow/IPFIX + Prometheus](../07-services/telemetry-and-monitoring.md).

---

## Full Configuration

```text
# System
set system host-name smb-edge
set system time-zone UTC
set system login user netops password "ChangeMeBeforeCommit!"
set system ntp server pool.ntp.org

# Interfaces
set interfaces ethernet eth0 description "Primary Fiber WAN"
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth2 description "Backup LTE WAN"
set interfaces ethernet eth2 address 192.0.2.2/24
set interfaces ethernet eth1 description "LAN Trunk"
set interfaces ethernet eth1 address 10.20.1.1/24
set interfaces ethernet eth1 vif 30 description "Guest Network"
set interfaces ethernet eth1 vif 30 address 10.20.30.1/24

# Routing: Dual-WAN Failover & PBR
set routing wan-failover enable true
set routing wan-failover flush-conntrack true
set routing wan-failover interface eth0 priority 1
set routing wan-failover interface eth0 probe-target 1.1.1.1
set routing wan-failover interface eth0 interval 5
set routing wan-failover interface eth0 fall-count 3
set routing wan-failover interface eth0 rise-count 2
set routing wan-failover interface eth2 next-hop 192.0.2.1
set routing wan-failover interface eth2 priority 10
set routing wan-failover interface eth2 probe-target 8.8.8.8
set routing wan-failover interface eth2 interval 5

set routing table 20 description "Pin to Backup LTE"
set routing table 20 route 0.0.0.0/0 next-hop 192.0.2.1
set routing policy rule 10 description "Guest Subnet via LTE"
set routing policy rule 10 source 10.20.30.0/24
set routing policy rule 10 table 20

# Firewall Zones, EDL & GeoIP
set firewall syn-flood-protection enable
set firewall syn-flood-protection scope wan-only
set firewall edl spamhaus url https://www.spamhaus.org/drop/drop.txt
set firewall edl spamhaus refresh 24
set firewall geoip high_risk country KP

set firewall zone wan interface eth0
set firewall zone wan interface eth2
set firewall zone lan interface eth1
set firewall zone guest interface eth1.30

set firewall policy from lan to wan default-action accept
set firewall policy from lan to local default-action accept
set firewall policy from guest to wan default-action accept
set firewall policy from guest to local default-action drop

set firewall policy from wan to local default-action drop
set firewall policy from wan to local rule 10 description "Drop Spamhaus EDL"
set firewall policy from wan to local rule 10 action drop
set firewall policy from wan to local rule 10 source edl spamhaus
set firewall policy from wan to local rule 20 description "Drop GeoIP"
set firewall policy from wan to local rule 20 action drop
set firewall policy from wan to local rule 20 source geoip high_risk

# NAT on Both WANs
set nat source rule 100 outbound-interface eth0
set nat source rule 100 source address 10.20.0.0/16
set nat source rule 100 translation address masquerade
set nat source rule 110 outbound-interface eth2
set nat source rule 110 source address 10.20.0.0/16
set nat source rule 110 translation address masquerade

# DHCP & DNS
set service dhcp-server network 10.20.1.0/24 range start 10.20.1.50
set service dhcp-server network 10.20.1.0/24 range stop 10.20.1.250
set service dhcp-server network 10.20.1.0/24 default-router 10.20.1.1
set service dhcp-server network 10.20.1.0/24 dns-server 10.20.1.1

set service dhcp-server network 10.20.30.0/24 range start 10.20.30.50
set service dhcp-server network 10.20.30.0/24 range stop 10.20.30.250
set service dhcp-server network 10.20.30.0/24 default-router 10.20.30.1
set service dhcp-server network 10.20.30.0/24 dns-server 1.1.1.1

set service dns-forwarder listen-address 10.20.1.1
set service dns-forwarder upstream 1.1.1.1
set service dns-forwarder upstream 8.8.8.8
set service dns-forwarder register-dhcp-leases enable

# Telemetry: NetFlow & Prometheus
set service netflow collector 10.20.1.10:2055
set service netflow version ipfix
set service netflow interval 30
set service metrics enable true
set service metrics listen-address 10.20.1.1
set service metrics port 9100
```
