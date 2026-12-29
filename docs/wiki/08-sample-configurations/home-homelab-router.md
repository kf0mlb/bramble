<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Sample Configuration: Simple Home / Homelab Router

A clean, single-LAN router setup for a freshly flashed Bramble appliance. Paste into `configure` mode (or save to a file and run `load <path>`), inspect with `compare`, apply safely with `commit-confirm 5`, and persist with `confirm` / `save`.

---

## Topology & Features

- **`eth0`:** ISP WAN via DHCPv4
- **`eth1`:** Single Home LAN (`10.10.1.1/24`)
- **Features:** [Zone-Based Firewall](../03-firewall-and-nat/zone-based-firewall.md) (`wan`, `lan`, `local`), SYN-flood & bogon protection, software flowtable offload, [Source NAT](../03-firewall-and-nat/nat.md) masquerade, [DHCPv4 server](../07-services/dhcp.md) with static NAS reservation, [DNS forwarder](../07-services/dns.md) with local lease registration and ad-blocking, NTP, SSH, and HTTPS [Web UI](../07-services/webui-and-api.md).

---

## Full Configuration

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
set firewall syn-flood-protection scope wan-only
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

# Web UI / REST API (HTTPS by default)
set service api enable true
set service api listen-address 10.10.1.1
set service api port 8080
```

---

## Verification

- `show interfaces` — `eth0` holds an ISP DHCP address; `eth1` holds `10.10.1.1/24`.
- `show dhcp leases` — LAN devices receive `10.10.1.100–250` (and `nas` receives `10.10.1.10`).
- `show dns blocklist` — remote hosts blocklist loaded and sinkholing ad domains to `0.0.0.0`.
- Open `https://10.10.1.1:8080` in a browser on the LAN to access the Web UI.
