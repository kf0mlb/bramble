<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Sample Configuration: HA Active/Passive Pair + LACP + IPsec + OSPF

Primary node (`ha-fw-01`) of an active/passive High-Availability router pair with LACP switch bonding, VRRP floating gateway VIP, v3 ChaCha20-Poly1305 encrypted Conntrack Synchronisation, VRRP-bound DHCP lease sync, OSPFv2, and an IKEv2 IPsec branch VPN.

---

## Topology & Features

- **`eth0`:** Static WAN (`203.0.113.10/24`)
- **`bond0`:** LACP (`802.3ad`) trunk (`eth1` + `eth2`) with real IP `10.10.1.2/24` and [VRRP](../06-high-availability/vrrp.md) VIP `10.10.1.1/24` (`priority 200`)
- **`eth3`:** Dedicated HA sync link (`10.10.254.1/30` ↔ `10.10.254.2/30`) for [Conntrack Sync](../06-high-availability/conntrack-sync.md)
- **Standby Node (`ha-fw-02`):** Mirror this configuration with `bond0` = `10.10.1.3/24`, `eth3` = `10.10.254.2/30`, VRRP `priority 100`, `conntrack-sync peer-address 10.10.254.1`, and `dhcp-server sync-peer 10.10.1.2`.

---

## Full Configuration (`ha-fw-01`)

```text
# System
set system host-name ha-fw-01
set system time-zone UTC
set system login user admin password "ChangeMeBeforeCommit!"
set system ntp server pool.ntp.org

# Interfaces
set interfaces ethernet eth0 description "WAN Uplink"
set interfaces ethernet eth0 address 203.0.113.10/24

set interfaces bonding bond0 description "LACP Core Trunk"
set interfaces bonding bond0 mode 802.3ad
set interfaces bonding bond0 hash-policy layer3+4
set interfaces bonding bond0 lacp-rate fast
set interfaces bonding bond0 member eth1
set interfaces bonding bond0 member eth2
set interfaces bonding bond0 address 10.10.1.2/24

set interfaces ethernet eth3 description "Dedicated HA Sync Link"
set interfaces ethernet eth3 address 10.10.254.1/30

# Static Default Route
set routing static route 0.0.0.0/0 next-hop 203.0.113.1

# OSPFv2
set routing ospf router-id 10.10.1.2
set routing ospf area 0.0.0.0 network 10.10.1.0/24
set routing ospf passive-interface bond0

# VRRP High Availability
set service vrrp group lan1 description "LAN Gateway VIP"
set service vrrp group lan1 interface bond0
set service vrrp group lan1 vrid 10
set service vrrp group lan1 priority 200
set service vrrp group lan1 advertise-interval 1
set service vrrp group lan1 preempt true
set service vrrp group lan1 virtual-address 10.10.1.1/24

# Encrypted Conntrack Sync (v3 ChaCha20-Poly1305)
set service conntrack-sync enable true
set service conntrack-sync interface eth3
set service conntrack-sync peer-address 10.10.254.2
set service conntrack-sync port 3780
set service conntrack-sync sync-interval 1
set service conntrack-sync secret "Replace-With-Shared-HA-Secret-16+"
set service conntrack-sync encryption enable

# DHCPv4 with VRRP Binding & Lease Sync
set service dhcp-server vrrp-group lan1
set service dhcp-server sync-peer 10.10.1.3
set service dhcp-server sync-port 6470
set service dhcp-server network 10.10.1.0/24 range start 10.10.1.100
set service dhcp-server network 10.10.1.0/24 range stop 10.10.1.200
set service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1
set service dhcp-server network 10.10.1.0/24 dns-server 10.10.1.1

# DNS Forwarder
set service dns-forwarder listen-address 10.10.1.2
set service dns-forwarder upstream 1.1.1.1
set service dns-forwarder register-dhcp-leases enable

# Firewall & NAT
set firewall zone wan interface eth0
set firewall zone lan interface bond0
set firewall zone ha interface eth3
set firewall policy from lan to wan default-action accept
set firewall policy from lan to local default-action accept
set firewall policy from ha to local default-action accept
set firewall policy from wan to local default-action drop
set firewall policy from wan to local rule 10 description "Allow IKE"
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol udp
set firewall policy from wan to local rule 10 destination port 500
set firewall policy from wan to local rule 20 description "Allow NAT-T"
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol udp
set firewall policy from wan to local rule 20 destination port 4500

set nat source rule 100 outbound-interface eth0
set nat source rule 100 source address 10.10.1.0/24
set nat source rule 100 translation address masquerade

# IPsec Site-to-Site VPN (IKEv2 + ECDH P-256)
set vpn ipsec ike-group IKE-BRANCH key-exchange ikev2
set vpn ipsec ike-group IKE-BRANCH lifetime 28800
set vpn ipsec ike-group IKE-BRANCH proposal 1 encryption aes256
set vpn ipsec ike-group IKE-BRANCH proposal 1 hash sha256
set vpn ipsec ike-group IKE-BRANCH proposal 1 dh-group 19

set vpn ipsec esp-group ESP-BRANCH lifetime 3600
set vpn ipsec esp-group ESP-BRANCH pfs dh-group19
set vpn ipsec esp-group ESP-BRANCH proposal 1 encryption aes256
set vpn ipsec esp-group ESP-BRANCH proposal 1 hash sha256

set vpn ipsec site-to-site peer 198.51.100.2 description "Branch Office"
set vpn ipsec site-to-site peer 198.51.100.2 local-address 203.0.113.10
set vpn ipsec site-to-site peer 198.51.100.2 connection-type initiate
set vpn ipsec site-to-site peer 198.51.100.2 ike-group IKE-BRANCH
set vpn ipsec site-to-site peer 198.51.100.2 default-esp-group ESP-BRANCH
set vpn ipsec site-to-site peer 198.51.100.2 authentication mode pre-shared-secret
set vpn ipsec site-to-site peer 198.51.100.2 authentication pre-shared-secret "ReplaceWithStrongPSK!"
set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 local prefix 10.10.1.0/24
set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 remote prefix 10.30.1.0/24
```
