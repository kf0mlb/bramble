<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Sample Configuration: BGP ISP / Transit Edge with RPKI & BFD

A dual-stack eBGP border router (`AS 65001`) peering with an upstream transit provider (`AS 65002`) using TCP MD5 authentication, Graceful Restart, sub-second BFD failover, RPKI/RTR origin validation to reject hijacked prefixes, and outbound prefix-list filtering.

---

## Topology & Features

- **`eth0`:** Dual-stack transit link (`198.51.100.1/30`, `2001:db8:ff::1/64`) to upstream `AS 65002`
- **`eth1`:** Internal core / datacenter LAN (`203.0.113.1/24`, `2001:db8:10::1/64`)
- **Features:** [BGP-4 / MP-BGP](../04-routing/bgp.md) (TCP MD5 + Graceful Restart + IPv6 Unicast), [RPKI / RTR](../04-routing/rpki.md) origin validation (`match rpki invalid` deny), [BFD](../04-routing/bfd.md) 600ms liveness detection, strict inbound/outbound route-maps, SNMPv3, and syslog.

---

## Full Configuration

```text
# System
set system host-name bgp-edge-01
set system time-zone UTC
set system login user admin password "ChangeMeBeforeCommit!"
set system login user noc password "NocOperatorPassword!"
set system login user noc level operator
set system ntp server pool.ntp.org
set system syslog host 203.0.113.50 port 514
set system syslog host 203.0.113.50 level notice

# Interfaces
set interfaces ethernet eth0 description "Upstream Transit AS65002"
set interfaces ethernet eth0 address 198.51.100.1/30
set interfaces ethernet eth0 address 2001:db8:ff::1/64

set interfaces ethernet eth1 description "Core LAN"
set interfaces ethernet eth1 address 203.0.113.1/24
set interfaces ethernet eth1 address 2001:db8:10::1/64

# RPKI / RTR Cache (e.g. local Routinator)
set routing rpki enable true
set routing rpki poll-interval 60
set routing rpki cache routinator host 203.0.113.50
set routing rpki cache routinator port 3323

# Prefix-Lists & Route-Maps
set routing prefix-list OUR_PREFIXES rule 10 action permit
set routing prefix-list OUR_PREFIXES rule 10 prefix 203.0.113.0/24

set routing route-map UPSTREAM_IN rule 10 action deny
set routing route-map UPSTREAM_IN rule 10 match rpki invalid
set routing route-map UPSTREAM_IN rule 20 action permit
set routing route-map UPSTREAM_IN rule 20 set local-preference 150

set routing route-map UPSTREAM_OUT rule 10 action permit
set routing route-map UPSTREAM_OUT rule 10 match prefix-list OUR_PREFIXES

# BFD Sub-Second Failover (600 ms detect)
set routing bfd peer 198.51.100.2 min-tx 200
set routing bfd peer 198.51.100.2 min-rx 200
set routing bfd peer 198.51.100.2 multiplier 3

# BGP-4 / MP-BGP
set routing bgp 65001 router-id 203.0.113.1
set routing bgp 65001 graceful-restart true
set routing bgp 65001 graceful-restart-time 120
set routing bgp 65001 network 203.0.113.0/24
set routing bgp 65001 ipv6-network 2001:db8:10::/48

set routing bgp 65001 neighbor 198.51.100.2 remote-as 65002
set routing bgp 65001 neighbor 198.51.100.2 description "Primary Transit"
set routing bgp 65001 neighbor 198.51.100.2 password "ReplaceWithBgpMd5Secret"
set routing bgp 65001 neighbor 198.51.100.2 ipv6-unicast true
set routing bgp 65001 neighbor 198.51.100.2 bfd true
set routing bgp 65001 neighbor 198.51.100.2 route-map-in UPSTREAM_IN
set routing bgp 65001 neighbor 198.51.100.2 route-map-out UPSTREAM_OUT

# Firewall (allow BGP TCP/179 and BFD UDP/3784 only from upstream peer)
set firewall syn-flood-protection enable
set firewall syn-flood-protection scope wan-only
set firewall zone wan interface eth0
set firewall zone lan interface eth1

set firewall policy from lan to wan default-action accept
set firewall policy from lan to local default-action accept
set firewall policy from wan to lan default-action drop

set firewall policy from wan to local default-action drop
set firewall policy from wan to local rule 10 description "Allow BGP from peer"
set firewall policy from wan to local rule 10 action accept
set firewall policy from wan to local rule 10 protocol tcp
set firewall policy from wan to local rule 10 source address 198.51.100.2/32
set firewall policy from wan to local rule 10 destination port 179
set firewall policy from wan to local rule 20 description "Allow BFD from peer"
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol udp
set firewall policy from wan to local rule 20 source address 198.51.100.2/32
set firewall policy from wan to local rule 20 destination port 3784
```

---

## Verification

- `show rpki` — RTR cache `Connected` with IPv4/IPv6 VRP counts.
- `show bfd` — `198.51.100.2` state `Up`.
- `show bgp` — `198.51.100.2` `Established`; RPKI-invalid prefixes rejected by `UPSTREAM_IN`.
- `show routes` — learned prefixes installed in the Linux FIB.
