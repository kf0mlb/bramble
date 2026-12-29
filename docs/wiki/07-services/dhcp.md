<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# DHCPv4 Server

Bramble includes a native pure-Rust **DHCPv4 server (`service dhcp-server`)** embedded directly in `brambled` — no `kea` or `dnsmasq` process required. It supports multiple VLAN subnets, dynamic pools, MAC-to-IP static reservations, arbitrary DHCP options (`1`–`254`), automatic hostname registration into Bramble's [DNS Forwarder](dns.md), and **VRRP active-only HA lease synchronization**.

---

## Firewall Requirement

DHCPv4 uses UDP port `67` (server) and `68` (client). Ensure your LAN/VLAN zones allow UDP/67 toward `local` (e.g. `firewall policy from lan to local rule 30 protocol udp destination port 67 action accept`).

---

## Per-Subnet Configuration (`service dhcp-server network <cidr>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `range start <ip>` / `range stop <ip>` | IPv4 addresses | Unset | Dynamic address pool boundaries inside `<cidr>`. |
| `default-router <ip>` | IPv4 address | Unset | Default gateway (Option 3) handed to clients. |
| `dns-server <ip>` | IPv4 address (repeatable) | `[]` | DNS server(s) (Option 6). Point to the router's LAN IP to use Bramble's [DNS Forwarder](dns.md). |
| `ntp-server <ip>` | IPv4 address (repeatable) | `[]` | NTP server(s) (Option 42). |
| `domain-name <domain>` | String | Unset | Client DNS search domain (Option 15, e.g. `home.arpa`). |
| `lease <seconds>` | `u32` | Default | Lease lifetime in seconds (e.g. `86400` = 24 hours). |
| `vrrp-group <name>` | VRRP group name | Unset | Per-subnet active-only binding (serves leases only when this VRRP group is `MASTER`). |
| `option <1-254> <value>` | Option code + value | `{}` | Custom DHCP option (codes `0` and `255` are rejected). Useful for PXE (`66`/`67`), UniFi inform (`43`), or WPAD. |
| `static-mapping <name> mac <mac>` | MAC address | Unset | Reserves a fixed IP for `<mac>`. |
| `static-mapping <name> ip <ip>` | IPv4 address | Unset | Fixed IPv4 address assigned to `<name>`. |

### Example: LAN Subnet with Dynamic Pool & Static Reservation

```text
bramble# set service dhcp-server network 10.10.1.0/24 range start 10.10.1.100
bramble# set service dhcp-server network 10.10.1.0/24 range stop 10.10.1.200
bramble# set service dhcp-server network 10.10.1.0/24 default-router 10.10.1.1
bramble# set service dhcp-server network 10.10.1.0/24 dns-server 10.10.1.1
bramble# set service dhcp-server network 10.10.1.0/24 domain-name home.arpa
bramble# set service dhcp-server network 10.10.1.0/24 lease 86400
bramble# set service dhcp-server network 10.10.1.0/24 static-mapping nas mac aa:bb:cc:dd:ee:01
bramble# set service dhcp-server network 10.10.1.0/24 static-mapping nas ip 10.10.1.10
bramble# commit
```

---

## High Availability: VRRP Binding & Lease Sync

In a two-router [VRRP](../06-high-availability/vrrp.md) pair, configure `vrrp-group` so only the `MASTER` answers `DHCPDISCOVER` / `DHCPREQUEST` packets, and `sync-peer` so active leases replicate continuously to the standby node:

| Global Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `vrrp-group <name>` | VRRP group name | Unset | Only serves DHCP globally when `<name>` is `MASTER`. |
| `sync-peer <ip>` | Standby router IP | Unset | Replicates lease allocations and renewals to `<ip>`. |
| `sync-port <port>` | `u16` | `6470` | Port used for DHCP lease state replication. |

```text
bramble# set service dhcp-server vrrp-group lan1
bramble# set service dhcp-server sync-peer 10.10.1.3
bramble# set service dhcp-server sync-port 6470
bramble# commit
```

---

## Verification & Lease Management

```text
bramble> show dhcp leases
IP          | MAC               | Hostname
10.10.1.10  | aa:bb:cc:dd:ee:01 | nas
10.10.1.101 | 52:54:00:12:34:56 | workstation
```

Evict stale or reassigned leases without restarting the daemon:

```text
bramble> clear dhcp leases 10.10.1.101
bramble> clear dhcp leases all
```

---

## Further Reading

- [DNS Forwarder & Blocklists](dns.md) — enable `register-dhcp-leases` so DHCP clients resolve by hostname
- [VRRP High Availability](../06-high-availability/vrrp.md) — active/passive gateway failover
