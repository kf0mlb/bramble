<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Sample Configuration: IPv6 Dual-Stack + WireGuard + Staged Port Knocking

A modern dual-stack homelab/edge router featuring ISP DHCPv6 Prefix Delegation across VLANs, IPv6 Router Advertisements with RDNSS, WireGuard remote access, stealth staged port knocking for emergency SSH access, and automatic ACMEv2 `dns-01` HTTPS certificates for the Web UI.

---

## Topology & Features

- **`eth0`:** Dual-stack ISP WAN (DHCPv4 + [DHCPv6-PD](../04-routing/ipv6-ra-and-dhcpv6-pd.md) `/56`)
- **`eth1.10` / `eth1.20`:** Trusted LAN (`10.10.10.1/24` + delegated `/64` `sla-id 1`) & IoT (`10.10.20.1/24` + delegated `/64` `sla-id 2`)
- **`wg0`:** Road-warrior [WireGuard](../05-vpn-and-tunnels/wireguard.md) (`10.99.0.1/24`)
- **Features:** [Staged Port Knocking](../03-firewall-and-nat/zone-based-firewall.md#staged-port-knocking-firewall-port-knocking) keeping WAN SSH completely stealth until a 2-step TCP/UDP knock sequence arrives, [ACMEv2 `dns-01`](../07-services/acme-tls.md) automatic Let's Encrypt TLS (no public port 80/443 needed), and DNS ad-blocking.

---

## Full Configuration

```text
# System
set system host-name dualstack-gw
set system domain-name home.arpa
set system time-zone America/Chicago
set system login user admin password "ChangeMeBeforeCommit!"
set system ntp server pool.ntp.org

# Interfaces
set interfaces ethernet eth0 description "Dual-Stack ISP WAN"
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth1 description "Switch Trunk"
set interfaces ethernet eth1 vif 10 address 10.10.10.1/24
set interfaces ethernet eth1 vif 20 address 10.10.20.1/24

set interfaces wireguard wg0 address 10.99.0.1/24
set interfaces wireguard wg0 listen-port 51820
set interfaces wireguard wg0 private-key "REPLACE_WITH_GENERATED_PRIVATE_KEY="
set interfaces wireguard wg0 peer laptop public-key "REPLACE_WITH_LAPTOP_PUBLIC_KEY="
set interfaces wireguard wg0 peer laptop allowed-ips 10.99.0.2/32

# IPv6 DHCPv6-PD & Router Advertisements
set routing ipv6 dhcpv6-pd eth0 prefix-length 56
set routing ipv6 dhcpv6-pd eth0 interface eth1.10 sla-id 1
set routing ipv6 dhcpv6-pd eth0 interface eth1.20 sla-id 2
set routing ipv6 ra eth1.10 rdnss 2606:4700:4700::1111
set routing ipv6 ra eth1.20 rdnss 2606:4700:4700::1111

# Staged Port Knocking (Emergency Stealth WAN SSH)
set firewall port-knocking wan-ssh interface eth0
set firewall port-knocking wan-ssh sequence 7000/tcp
set firewall port-knocking wan-ssh sequence 8000/udp
set firewall port-knocking wan-ssh sequence-timeout 15
set firewall port-knocking wan-ssh open-duration 120
set firewall port-knocking wan-ssh close-sequence 9000/tcp

# Firewall Zones & Policies
set firewall syn-flood-protection enable
set firewall syn-flood-protection scope wan-only
set firewall wan-bogon-protection enable
set firewall flowtable-offload software
set firewall zone wan interface eth0
set firewall zone lan interface eth1.10
set firewall zone iot interface eth1.20
set firewall zone vpn interface wg0

set firewall policy from lan to wan default-action accept
set firewall policy from lan to iot default-action accept
set firewall policy from lan to local default-action accept
set firewall policy from iot to wan default-action accept
set firewall policy from iot to lan default-action reject
set firewall policy from vpn to lan default-action accept
set firewall policy from vpn to wan default-action accept
set firewall policy from vpn to local default-action accept

set firewall policy from wan to local default-action drop
set firewall policy from wan to local rule 5 description "Allow ICMPv6"
set firewall policy from wan to local rule 5 action accept
set firewall policy from wan to local rule 5 protocol icmpv6
set firewall policy from wan to local rule 6 description "Allow DHCPv6-PD"
set firewall policy from wan to local rule 6 action accept
set firewall policy from wan to local rule 6 protocol udp
set firewall policy from wan to local rule 6 destination port 546
set firewall policy from wan to local rule 10 description "Allow WireGuard"
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol udp
set firewall policy from wan to local rule 10 destination port 51820
set firewall policy from wan to local rule 20 description "Stealth SSH after knock"
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol tcp
set firewall policy from wan to local rule 20 destination port 22
set firewall policy from wan to local rule 20 source port-knock wan-ssh

# IPv4 Source NAT (IPv6 routes globally without NAT)
set nat source rule 100 outbound-interface eth0
set nat source rule 100 source address 10.10.0.0/16
set nat source rule 100 translation address masquerade
set nat source rule 110 outbound-interface eth0
set nat source rule 110 source address 10.99.0.0/24
set nat source rule 110 translation address masquerade

# DHCPv4 & DNS
set service dhcp-server network 10.10.10.0/24 range start 10.10.10.100
set service dhcp-server network 10.10.10.0/24 range stop 10.10.10.200
set service dhcp-server network 10.10.10.0/24 default-router 10.10.10.1
set service dhcp-server network 10.10.10.0/24 dns-server 10.10.10.1

set service dhcp-server network 10.10.20.0/24 range start 10.10.20.100
set service dhcp-server network 10.10.20.0/24 range stop 10.10.20.200
set service dhcp-server network 10.10.20.0/24 default-router 10.10.20.1
set service dhcp-server network 10.10.20.0/24 dns-server 10.10.20.1

set service dns-forwarder listen-address 10.10.10.1
set service dns-forwarder listen-address 10.10.20.1
set service dns-forwarder upstream 1.1.1.1
set service dns-forwarder upstream 9.9.9.9
set service dns-forwarder register-dhcp-leases enable

# HTTPS Web UI with Automatic Cloudflare dns-01 ACME TLS
set service api enable true
set service api listen-address 10.10.10.1
set service api port 8443
set service api acme enable true
set service api acme email admin@example.com
set service api acme domain router.example.com
set service api acme challenge dns-01
set service api acme dns provider cloudflare
set service api acme dns api-token "CLOUDFLARE_API_TOKEN"
```
