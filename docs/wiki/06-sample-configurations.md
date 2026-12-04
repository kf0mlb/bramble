<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 6. Sample Full Configurations

Each configuration below is a complete, valid Bramble setup using flat `set` commands. You can paste them into `configure` mode (or save them to a file and run `load <path>`), inspect with `compare`, apply with `commit-confirm`, and persist with `confirm` / `save`.

---

## Setup 1: Simple Home / Homelab Router

**Topology:**
- `eth0`: ISP WAN via DHCP
- `eth1`: Single LAN (`10.10.1.1/24`)
- Features: Zone firewall (`wan`, `lan`, `local`), SYN-flood & bogon protection, software flowtable offload, SNAT masquerade, DHCPv4 server with static NAS mapping, DNS forwarder with local lease registration and ad-blocking, NTP, SSH, and Web UI.

```text
# System
set system host-name home-gw
set system domain-name home.arpa
set system time-zone America/Chicago
set system login user admin password "ChangeMeBeforeCommit!"
set system ntp server pool.ntp.org
set system ntp server time.cloudflare.com
set system ssh port 22

# Interfaces
set interfaces ethernet eth0 description "ISP WAN"
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth1 description "Home LAN"
set interfaces ethernet eth1 address 10.10.1.1/24

# Firewall Zones & Presets
set firewall syn-flood-protection enable
set firewall wan-bogon-protection enable
set firewall flowtable-offload software
set firewall zone wan interface eth0
set firewall zone lan interface eth1

# Firewall Policies
set firewall policy from lan to wan default-action accept
set firewall policy from lan to local default-action accept
set firewall policy from wan to local default-action drop
set firewall policy from wan to lan default-action drop

# NAT
set nat source rule 100 description "LAN Masquerade"
set nat source rule 100 outbound-interface eth0
set nat source rule 100 source address 10.10.1.0/24
set nat source rule 100 translation address masquerade

# DHCPv4 Server
set service dhcp-server network 10.10.1.0/24 range start 10.10.1.100
set service dhcp-server network 10.10.1.0/24 range stop 10.10.1.250
set service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1
set service dhcp-server network 10.10.1.0/24 dns-server 10.10.1.1
set service dhcp-server network 10.10.1.0/24 domain-name home.arpa
set service dhcp-server network 10.10.1.0/24 lease 86400
set service dhcp-server network 10.10.1.0/24 static-mapping nas mac aa:bb:cc:dd:ee:01
set service dhcp-server network 10.10.1.0/24 static-mapping nas ip 10.10.1.10

# DNS Forwarder + Blocklist
set service dns-forwarder listen-address 10.10.1.1
set service dns-forwarder upstream 1.1.1.1
set service dns-forwarder upstream 9.9.9.9
set service dns-forwarder register-dhcp-leases enable
set service dns-forwarder blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
set service dns-forwarder blocklist-refresh 24

# Web UI / REST API
set service api enable true
set service api listen-address 10.10.1.1
set service api port 8080
```

**Expected Verification:**
- `show interfaces` shows `eth0` with an ISP DHCP address and `eth1` with `10.10.1.1/24`.
- `show dns blocklist` shows loaded blocked domains and `0.0.0.0` sinkholing for ad domains.
- `https://10.10.1.1:8080` (or `http://10.10.1.1:8080`) serves the Bramble Web UI.

---

## Setup 2: VLAN-Segmented Prosumer Edge (PPPoE + WireGuard + SQM + Hairpin NAT)

**Topology:**
- `eth0.201`: Fiber ISP using PPPoE (`pppoe0`)
- `eth1`: Managed switch trunk with VLAN 10 (Trusted LAN `10.10.10.1/24`), VLAN 20 (IoT `10.10.20.1/24`), VLAN 30 (Guest `10.10.30.1/24`)
- `wg0`: Road-warrior WireGuard VPN (`10.99.0.1/24`, UDP `51820`)
- Features: Strict inter-VLAN isolation (LAN can reach IoT, IoT cannot initiate to LAN, Guest is internet-only), mDNS/SSDP reflection between LAN & IoT, SQM/CAKE QoS on `pppoe0`, HTTPS port forward with Hairpin NAT, Cloudflare DDNS.

```text
# System
set system host-name pro-edge
set system domain-name lab.internal
set system time-zone America/New_York
set system login user admin password "ChangeMeBeforeCommit!"
set system ntp server pool.ntp.org

# WAN: Fiber VLAN 201 + PPPoE
set interfaces ethernet eth0 description "Fiber ONT"
set interfaces ethernet eth0 vif 201 description "ISP VLAN 201"
set interfaces ethernet eth0 vif 201 pppoe 0 user-id "user@isp.net"
set interfaces ethernet eth0 vif 201 pppoe 0 password "isp-password"
set interfaces ethernet eth0 vif 201 pppoe 0 mtu 1492
set interfaces ethernet eth0 vif 201 pppoe 0 default-route auto
set interfaces ethernet eth0 vif 201 pppoe 0 name-server auto

# LAN Trunk VLANs
set interfaces ethernet eth1 description "Core Switch Trunk"
set interfaces ethernet eth1 vif 10 description "Trusted LAN"
set interfaces ethernet eth1 vif 10 address 10.10.10.1/24
set interfaces ethernet eth1 vif 20 description "IoT Network"
set interfaces ethernet eth1 vif 20 address 10.10.20.1/24
set interfaces ethernet eth1 vif 30 description "Guest Wi-Fi"
set interfaces ethernet eth1 vif 30 address 10.10.30.1/24

# WireGuard Road-Warrior VPN (replace keys with `generate wireguard keypair`)
set interfaces wireguard wg0 description "Remote Access VPN"
set interfaces wireguard wg0 address 10.99.0.1/24
set interfaces wireguard wg0 listen-port 51820
set interfaces wireguard wg0 mtu 1420
set interfaces wireguard wg0 private-key "REPLACE_WITH_GENERATED_PRIVATE_KEY="
set interfaces wireguard wg0 peer phone public-key "REPLACE_WITH_PHONE_PUBLIC_KEY="
set interfaces wireguard wg0 peer phone allowed-ips 10.99.0.2/32

# Firewall Zones
set firewall syn-flood-protection enable
set firewall wan-bogon-protection enable
set firewall flowtable-offload software
set firewall zone wan interface pppoe0
set firewall zone lan interface eth1.10
set firewall zone iot interface eth1.20
set firewall zone guest interface eth1.30
set firewall zone vpn interface wg0

# Firewall Policies
set firewall policy from lan to wan default-action accept
set firewall policy from lan to iot default-action accept
set firewall policy from lan to local default-action accept

set firewall policy from iot to wan default-action accept
set firewall policy from iot to local default-action drop
set firewall policy from iot to local rule 10 action accept
set firewall policy from iot to local rule 10 protocol udp
set firewall policy from iot to local rule 10 destination port 53

set firewall policy from guest to wan default-action accept
set firewall policy from guest to local default-action drop
set firewall policy from guest to local rule 10 action accept
set firewall policy from guest to local rule 10 protocol udp
set firewall policy from guest to local rule 10 destination port 53

set firewall policy from vpn to lan default-action accept
set firewall policy from vpn to wan default-action accept
set firewall policy from vpn to local default-action accept

set firewall policy from wan to local default-action drop
set firewall policy from wan to local rule 10 description "Allow WireGuard"
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol udp
set firewall policy from wan to local rule 10 destination port 51820

set firewall policy from wan to lan default-action drop
set firewall policy from wan to lan rule 10 description "Allow HTTPS DNAT"
set firewall policy from wan to lan rule 10 action accept
set firewall policy from wan to lan rule 10 protocol tcp
set firewall policy from wan to lan rule 10 destination address 10.10.10.50
set firewall policy from wan to lan rule 10 destination port 443

# NAT & Hairpin NAT
set nat source rule 100 outbound-interface pppoe0
set nat source rule 100 source address 10.10.0.0/16
set nat source rule 100 translation address masquerade
set nat source rule 110 outbound-interface pppoe0
set nat source rule 110 source address 10.99.0.0/24
set nat source rule 110 translation address masquerade

set nat destination rule 10 description "Reverse Proxy HTTPS"
set nat destination rule 10 inbound-interface pppoe0
set nat destination rule 10 protocol tcp
set nat destination rule 10 destination port 443
set nat destination rule 10 translation address 10.10.10.50
set nat destination rule 10 translation port 443
set nat destination rule 10 hairpin true

# DHCPv4 per VLAN
set service dhcp-server network 10.10.10.0/24 range start 10.10.10.100
set service dhcp-server network 10.10.10.0/24 range stop 10.10.10.200
set service dhcp-server network 10.10.10.0/24 default-router 10.10.10.1
set service dhcp-server network 10.10.10.0/24 dns-server 10.10.10.1
set service dhcp-server network 10.10.10.0/24 lease 86400

set service dhcp-server network 10.10.20.0/24 range start 10.10.20.100
set service dhcp-server network 10.10.20.0/24 range stop 10.10.20.200
set service dhcp-server network 10.10.20.0/24 default-router 10.10.20.1
set service dhcp-server network 10.10.20.0/24 dns-server 10.10.20.1
set service dhcp-server network 10.10.20.0/24 lease 43200

set service dhcp-server network 10.10.30.0/24 range start 10.10.30.100
set service dhcp-server network 10.10.30.0/24 range stop 10.10.30.200
set service dhcp-server network 10.10.30.0/24 default-router 10.10.30.1
set service dhcp-server network 10.10.30.0/24 dns-server 10.10.30.1
set service dhcp-server network 10.10.30.0/24 lease 7200

# DNS Forwarder
set service dns-forwarder listen-address 10.10.10.1
set service dns-forwarder listen-address 10.10.20.1
set service dns-forwarder listen-address 10.10.30.1
set service dns-forwarder upstream 1.1.1.1
set service dns-forwarder upstream 9.9.9.9
set service dns-forwarder register-dhcp-leases enable

# mDNS & SSDP Reflection (LAN <-> IoT)
set service mdns repeater interface eth1.10
set service mdns repeater interface eth1.20
set service ssdp-relay interface eth1.10
set service ssdp-relay interface eth1.20

# SQM/CAKE QoS on PPPoE WAN (500/100 Mbps)
set service qos interface pppoe0 download 500
set service qos interface pppoe0 upload 100
set service qos interface pppoe0 overhead 44
set service qos interface pppoe0 ack-filter enable

# Dynamic DNS
set service ddns home provider cloudflare
set service ddns home hostname gw.example.com
set service ddns home token "CLOUDFLARE_API_TOKEN"
set service ddns home zone example.com
set service ddns home interface pppoe0
```

---

## Setup 3: Dual-WAN Failover + Policy-Based Routing + Threat Feeds

**Topology:**
- `eth0`: Primary Fiber WAN (DHCP, priority `1`)
- `eth2`: Backup LTE/Cable WAN (`192.0.2.2/24`, gateway `192.0.2.1`, priority `10`)
- `eth1`: Corporate LAN (`10.20.1.1/24`), `eth1.30`: Guest (`10.20.30.1/24`)
- Features: Automatic WAN failover with conntrack flush, PBR pinning Guest traffic to `eth2` (table `20`), Spamhaus EDL + GeoIP blocking, NetFlow/IPFIX export, and Prometheus `/metrics`.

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

---

## Setup 4: High-Availability (HA) Primary Router + LACP + IPsec + OSPF

**Topology:**
- `eth0`: Static WAN (`203.0.113.10/24`)
- `bond0`: LACP (`802.3ad`) trunk (`eth1` + `eth2`) with IP `10.10.1.2/24`
- VRRP `lan1` floating VIP `10.10.1.1/24` (priority `200` on primary; configure `priority 100` and `10.10.1.3/24` on the secondary router)
- Features: DHCP server bound to VRRP `lan1` with lease sync to `10.10.1.3`, IPsec IKEv2 site-to-site VPN to branch (`198.51.100.2`), and OSPFv2.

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
set firewall policy from lan to wan default-action accept
set firewall policy from lan to local default-action accept
set firewall policy from wan to local default-action drop
set firewall policy from wan to local rule 10 description "Allow IKE/NAT-T"
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol udp
set firewall policy from wan to local rule 10 destination port 500
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol udp
set firewall policy from wan to local rule 20 destination port 4500

set nat source rule 100 outbound-interface eth0
set nat source rule 100 source address 10.10.1.0/24
set nat source rule 100 translation address masquerade

# IPsec Site-to-Site VPN
set vpn ipsec ike-group IKE-BRANCH key-exchange ikev2
set vpn ipsec ike-group IKE-BRANCH lifetime 28800
set vpn ipsec ike-group IKE-BRANCH proposal 1 encryption aes256
set vpn ipsec ike-group IKE-BRANCH proposal 1 hash sha256
set vpn ipsec ike-group IKE-BRANCH proposal 1 dh-group 14

set vpn ipsec esp-group ESP-BRANCH lifetime 3600
set vpn ipsec esp-group ESP-BRANCH pfs dh-group14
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
