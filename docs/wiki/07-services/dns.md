<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# DNS Forwarder & Blocklists

Bramble embeds a pure-Rust **DNS forwarder (`service dns-forwarder`)** directly inside `brambled`. It serves LAN/VLAN clients on UDP/TCP port `53`, supports ordered multi-upstream failover, automatically resolves local [DHCPv4](dhcp.md) client hostnames, and provides built-in **ad, tracker, and malware DNS sinkholing** (`0.0.0.0`) from local rules or remote hosts/adblock/RPZ blocklists.

---

## How Resolution Order Works

When a client queries Bramble on port `53`:
1. **Blocklist / Sinkhole Check:** If the domain matches `block-domain` or a loaded `blocklist` feed, Bramble immediately returns `0.0.0.0` (sinkhole) and increments `Blocked queries`.
2. **Local DHCP Lease Lookup:** If `register-dhcp-leases enable` is set and the query matches an active DHCP lease `<hostname>` or `<hostname>.<domain-name>`, Bramble answers authoritatively with the client's LAN IP.
3. **Ordered Upstream Forwarding:** Otherwise, Bramble forwards the query to the configured `upstream` servers in priority order, failing over automatically if the first upstream times out.

---

## Firewall Requirement

Ensure each internal zone using Bramble as its DNS server allows **UDP and TCP port `53`** toward `local`. Do **not** permit `wan → local` on port `53` (never run an open resolver on the Internet).

---

## Configuration (`service dns-forwarder`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `listen-address <ip>` | Local interface IP (repeatable) | `[]` | Router IP(s) to bind port `53` on (e.g. `10.10.1.1`, `10.10.10.1`). |
| `upstream <ip...>` | Upstream resolver IP (repeatable) | `[]` | Upstream DNS servers tried in configured order (e.g. `1.1.1.1`, `9.9.9.9`). |
| `register-dhcp-leases <enable\|disable>` | Boolean | `false` | Automatically resolves DHCP client hostnames locally. |
| `block-domain <domain>` | Domain name (repeatable) | `[]` | Individually sinkholes `<domain>` to `0.0.0.0`. |
| `blocklist <http(s)://...>` | URL (repeatable) | `[]` | Downloads hosts-file, adblock, or RPZ blocklists in the background. |
| `blocklist-refresh <hours>` | `>= 1` | `24` | Refresh interval in hours for remote blocklists. |

### Example: LAN DNS Forwarder with DHCP Registration & Ad-Blocking

```text
bramble# set service dns-forwarder listen-address 10.10.1.1
bramble# set service dns-forwarder upstream 1.1.1.1
bramble# set service dns-forwarder upstream 9.9.9.9
bramble# set service dns-forwarder register-dhcp-leases enable
bramble# set service dns-forwarder block-domain ads.example.com
bramble# set service dns-forwarder blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
bramble# set service dns-forwarder blocklist-refresh 24
bramble# commit
```

---

## Verification

```text
bramble> show dns blocklist
Blocked domains: 142815
Blocked queries: 23
Blocklist URLs:  1
Last refresh:    2026-11-30 22:40:00 UTC
```

---

## Further Reading

- [DHCPv4 Server](dhcp.md) — point `dns-server` to Bramble's `listen-address`
- [IPv6 RA & DHCPv6-PD](../04-routing/ipv6-ra-and-dhcpv6-pd.md) — advertising DNS via `rdnss`
