<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Sample Configuration: VLAN-Segmented Prosumer Edge

A segmented home/prosumer edge router with fiber PPPoE over VLAN 201, three isolated LAN VLANs, WireGuard road-warrior VPN, mDNS/SSDP reflection for smart-home casting, SQM/CAKE bufferbloat control, HTTPS port forwarding with Hairpin NAT, and Cloudflare DDNS.

---

## Topology & Features

- **`eth0.201` / `pppoe0`:** Fiber ISP using 802.1Q VLAN 201 + [PPPoE](../02-system-and-interfaces/interfaces.md#pppoe-client-pppoe-unit)
- **`eth1`:** Managed switch trunk with VLAN 10 (Trusted LAN `10.10.10.1/24`), VLAN 20 (IoT `10.10.20.1/24`), VLAN 30 (Guest `10.10.30.1/24`)
- **`wg0`:** Road-warrior [WireGuard VPN](../05-vpn-and-tunnels/wireguard.md) (`10.99.0.1/24`, UDP `51820`)
- **Features:** Strict inter-VLAN isolation (`lan → iot` allowed, `iot → lan` dropped, `guest` internet-only), [mDNS & SSDP reflectors](../07-services/multicast-discovery.md) between LAN & IoT, [SQM/CAKE QoS](../07-services/qos.md) on `pppoe0` *(with `flowtable-offload` left `off` so `tc` sees all flows)*, HTTPS DNAT + [Hairpin NAT](../03-firewall-and-nat/nat.md#hairpin-nat-nat-loopback), and [Cloudflare DDNS](../07-services/dynamic-dns.md).

---

## Full Configuration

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

# WireGuard Road-Warrior VPN (generate keys with `do generate wireguard keypair`)
set interfaces wireguard wg0 description "Remote Access VPN"
set interfaces wireguard wg0 address 10.99.0.1/24
set interfaces wireguard wg0 listen-port 51820
set interfaces wireguard wg0 mtu 1412
set interfaces wireguard wg0 private-key "REPLACE_WITH_GENERATED_PRIVATE_KEY="
set interfaces wireguard wg0 peer phone public-key "REPLACE_WITH_PHONE_PUBLIC_KEY="
set interfaces wireguard wg0 peer phone allowed-ips 10.99.0.2/32

# Firewall Zones (flowtable-offload stays off so SQM/CAKE tc shaping applies)
set firewall syn-flood-protection enable
set firewall syn-flood-protection scope wan-only
set firewall wan-bogon-protection enable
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
set firewall policy from iot to lan default-action reject
set firewall policy from iot to local default-action drop
set firewall policy from iot to local rule 10 action accept
set firewall policy from iot to local rule 10 protocol udp
set firewall policy from iot to local rule 10 destination port 53
set firewall policy from iot to local rule 20 action accept
set firewall policy from iot to local rule 20 protocol udp
set firewall policy from iot to local rule 20 destination port 67

set firewall policy from guest to wan default-action accept
set firewall policy from guest to local default-action drop
set firewall policy from guest to local rule 10 action accept
set firewall policy from guest to local rule 10 protocol udp
set firewall policy from guest to local rule 10 destination port 53
set firewall policy from guest to local rule 20 action accept
set firewall policy from guest to local rule 20 protocol udp
set firewall policy from guest to local rule 20 destination port 67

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

# SQM/CAKE QoS on PPPoE WAN (500/100 Mbps line shaped to ~95%)
set service qos interface pppoe0 download 475
set service qos interface pppoe0 upload 95
set service qos interface pppoe0 overhead 44
set service qos interface pppoe0 ack-filter enable

# Dynamic DNS
set service ddns home provider cloudflare
set service ddns home hostname gw.example.com
set service ddns home token "CLOUDFLARE_API_TOKEN"
set service ddns home zone example.com
set service ddns home interface pppoe0
```
