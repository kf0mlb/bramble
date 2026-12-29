<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 5. Services & VPN

Bramble embeds all core network services directly in `brambled`—eliminating external `kea`, `dnsmasq`, `strongswan`, `snmpd`, or `avahi-daemon` processes.

---

## 5.1 DHCPv4 Server (`service dhcp-server`)

Serves dynamic IPv4 leases, static MAC-to-IP reservations, custom DHCP options, and optional active/passive VRRP lease synchronization.

### Global HA Sync Options

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `vrrp-group <name>` | Existing VRRP group | Unset | Only serves DHCP when this VRRP group is `MASTER`. |
| `sync-peer <ip>` | Peer router IP | Unset | Replicates active leases to the standby router. |
| `sync-port <port>` | `u16` | `6470` | TCP/UDP port for lease state replication. |

### Per-Subnet Options (`service dhcp-server network <cidr>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `range start <ip>` / `range stop <ip>` | IPv4 addresses | Unset | Dynamic pool start and end IPs. |
| `default-router <ip>` | IPv4 address | Unset | Default gateway (Option 3) advertised to clients. |
| `dns-server <ip>` | IPv4 address | `[]` | DNS server(s) (Option 6). |
| `ntp-server <ip>` | IPv4 address | `[]` | NTP server(s) (Option 42). |
| `domain-name <domain>` | String | Unset | Client DNS search domain (Option 15). |
| `lease <seconds>` | `u32` | Default | Lease duration in seconds (e.g. `86400`). |
| `vrrp-group <name>` | Existing VRRP group | Unset | Per-subnet VRRP active-only binding. |
| `option <1-254> <value>` | Code `1–254` + value | `{}` | Arbitrary DHCP option (`0` and `255` rejected). |
| `static-mapping <name> mac <mac>` | MAC address | Unset | Reserves a fixed IP for `<mac>`. |
| `static-mapping <name> ip <ip>` | IPv4 address | Unset | Fixed IP assigned to `<name>`. |

**Example:**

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

**Expected outcome (`do show dhcp leases`):**

```text
IP          | MAC               | Hostname
10.10.1.10  | aa:bb:cc:dd:ee:01 | nas
10.10.1.101 | 52:54:00:12:34:56 | workstation
```

---

## 5.2 DNS Forwarder & Blocklists (`service dns-forwarder`)

Bramble's built-in DNS forwarder supports ordered multi-upstream failover, automatic local hostname registration from DHCP leases, and DNS-level ad/malware sinkholing (`0.0.0.0`).

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `listen-address <ip>` | IP address | `[]` | Local interface IP(s) to listen on (port 53). |
| `upstream <ip...>` | One or more IPs | `[]` | Upstream resolvers tried in priority order. |
| `register-dhcp-leases <enable\|disable>` | Boolean | `false` | Resolves `<lease-hostname>` (and `<hostname>.<domain>`) locally. |
| `block-domain <domain>` | Domain name | `[]` | Individually sinkholes `<domain>` to `0.0.0.0`. |
| `blocklist <http(s)://...>` | URL | `[]` | Fetches hosts, adblock, or RPZ blocklists. |
| `blocklist-refresh <hours>` | `>= 1` | `24` | Refresh interval for remote blocklists. |

**Example:**

```text
bramble# set service dns-forwarder listen-address 10.10.1.1
bramble# set service dns-forwarder upstream 1.1.1.1
bramble# set service dns-forwarder upstream 9.9.9.9
bramble# set service dns-forwarder register-dhcp-leases enable
bramble# set service dns-forwarder block-domain ads.example.com
bramble# set service dns-forwarder blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts
bramble# commit
```

**Expected outcome (`do show dns blocklist`):**

```text
Blocked domains: 142815
Blocked queries: 23
Blocklist URLs:  1
Last refresh:    2026-11-30 22:40:00 UTC
```

---

## 5.3 QoS Traffic Shaping & Bandwidth Accounting (`service qos`)

Uses Linux `tc` **CAKE** (SQM) to eliminate bufferbloat on WAN links, and **HTB / FQ-CoDel** for per-host rate limits and bandwidth accounting on LAN interfaces.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `interface <ifname> download <mbps>` | `>= 1` | Unset | Ingress shaping rate in Mbps (uses `ifb` redirect). |
| `interface <ifname> upload <mbps>` | `>= 1` | Unset | Egress shaping rate in Mbps. |
| `interface <ifname> overhead <bytes>` | `u16` | Unset | Link-layer framing overhead (e.g. `44` for Ethernet/VLAN, `32` for DOCSIS). |
| `interface <ifname> ack-filter <enable\|disable>` | Boolean | `false` | Drops redundant TCP ACKs on asymmetric links. |
| `interface <ifname> host <ip\|cidr> download <mbps>` | `>= 1` | Unset | Guaranteed/base download rate for a LAN host/subnet. |
| `interface <ifname> host <ip\|cidr> ceil-download <mbps>` | `>= 1` | Unset | Burst ceiling download rate for the host. |
| `interface <ifname> host <ip\|cidr> upload <mbps>` | `>= 1` | Unset | Guaranteed/base upload rate. |
| `interface <ifname> host <ip\|cidr> ceil-upload <mbps>` | `>= 1` | Unset | Burst ceiling upload rate. |
| `interface <ifname> host <ip\|cidr> description <text>` | String | Unset | Host label in `show bandwidth`. |

**Example (300/50 Mbps WAN SQM + Guest Host Cap):**

```text
bramble# set service qos interface eth0 download 300
bramble# set service qos interface eth0 upload 50
bramble# set service qos interface eth0 overhead 44
bramble# set service qos interface eth0 ack-filter enable

bramble# set service qos interface eth1 host 10.10.1.99/32 description "Media Box"
bramble# set service qos interface eth1 host 10.10.1.99/32 download 25
bramble# set service qos interface eth1 host 10.10.1.99/32 ceil-download 50
bramble# commit
```

Verify with `show qos` and `show bandwidth`.

---

## 5.4 Dynamic DNS, Netwatch & NetFlow

### Dynamic DNS (`service ddns <name>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `provider <p>` | `cloudflare`, `duckdns`, `generic` | `generic` | DDNS API provider. |
| `hostname <fqdn>` | FQDN | Required (Cloudflare/DuckDNS) | Record to update (e.g. `gw.example.com`). |
| `token <secret>` | API token | Required (Cloudflare/DuckDNS) | Bearer token / DuckDNS token (redacted on `show`). |
| `zone <zone>` | DNS zone | Unset | Zone name (used by Cloudflare if needed). |
| `url <http(s)://...>` | URL | Required (`generic`) | Custom update URL for `generic` provider. |
| `interface <ifname>` | Interface | Unset | Optional interface to read public IP from. |
| `interval <sec>` | `>= 30` | `300` | Check/update interval in seconds. |

Verify with `show ddns`.

### Netwatch (`service netwatch host <target>`)

Monitors reachability and RTT of arbitrary hosts for operational visibility:

```text
bramble# set service netwatch host 1.1.1.1 mode icmp
bramble# set service netwatch host 1.1.1.1 interval 10
bramble# set service netwatch host 1.1.1.1 timeout 2
bramble# set service netwatch host 1.1.1.1 description "Cloudflare Anycast"
bramble# commit
```

Verify with `show netwatch`.

### NetFlow / IPFIX (`service netflow`)

Exports `nf_conntrack` flow telemetry to a collector (e.g., Elastiflow, ntopng):

```text
bramble# set service netflow collector 10.10.1.50:2055
bramble# set service netflow version ipfix
bramble# set service netflow interval 30
bramble# set service netflow engine-id 1
bramble# commit
```

Verify with `show netflow`.

---

## 5.5 mDNS & SSDP Reflectors (`service mdns`, `service ssdp-relay`)

Relays multicast discovery packets across VLANs (e.g., allowing phones on Trusted LAN to cast to Chromecast/AirPlay devices on IoT VLAN):

```text
bramble# set service mdns repeater interface eth1.10
bramble# set service mdns repeater interface eth1.20
bramble# set service ssdp-relay interface eth1.10
bramble# set service ssdp-relay interface eth1.20
bramble# commit
```

Verify with `show mdns` and `show ssdp`.

---

## 5.6 Telemetry & Management API (`snmp`, `metrics`, `api`)

- **SNMPv2c/v3 (`service snmp`):** Read-only (`ro`) agent on UDP `161`. Supports `community <name> network <cidr>` and `v3 user <name>` with `auth type <sha256|sha1>` + `privacy type <aes128|none>` (passwords must be >= 8 characters). Community strings and v3 credentials are redacted on all read paths (`show configuration`, `show configuration commands`, audit logs, and REST API). Verify with `show snmp`.
- **Prometheus (`service metrics`):** Exposes `/metrics` on `listen-address` (optional) and `port` (default `9100`). Enable with `set service metrics enable true`. Verify with `show metrics`.
- **REST/WebSocket API & Web UI (`service api`):** Serves the Web UI (including 1:1 config modals, Firewall Zone Matrix, `.pcap` capture, and A/B `.tar.gz` firmware upload/reboot controls) and `/api/v1` + `/api/v1/ws` on `port` (default `8080`). Serves **HTTPS by default** (ACMEv2 → static `tls cert`/`key` → persistent `/config/tls/` self-signed ECDSA P-256 cert; pass `set service api allow-insecure-http true` for plain HTTP). Enable with `set service api enable true`. Verify with `show api`.
- **ACME / Let's Encrypt TLS (`service api acme`):** Pure-Rust ACMEv2 client (`RFC 8555` / `RFC 8737`) supporting `http-01`, `dns-01` (Cloudflare, DuckDNS, and generic webhook, with wildcard certificate support), and `tls-alpn-01` (`acme-tls/1`). Certificates and keys persist under `/config/acme` (`0700`/`0600`). Verify with `show acme`, and see the full [ACME Guide](../ACME.md).

---

## 5.7 IPsec Site-to-Site VPN (`vpn ipsec`)

Uses Linux kernel `NETLINK_XFRM` with Bramble's pure-Rust IKEv2 daemon.

> **Scope & Design Rationale.** The daemon implements **IKEv2 only** (RFC 7296), including
> `IKE_SA_INIT`, `IKE_AUTH` PSK verification, `CREATE_CHILD_SA` rekeying (IKE_SA & CHILD_SA),
> Perfect Forward Secrecy (PFS), and multi-proposal negotiation.
> - **Why IKEv1 is not implemented:** IKEv1 (RFC 2408 / RFC 2409) was formally deprecated by the
>   IETF in RFC 9395 due to legacy cryptographic weaknesses, Aggressive Mode PSK exposure, and
>   state-machine complexity. `key-exchange ikev1` is refused at `commit`.
> - **Why Diffie-Hellman groups are limited to 19, 20, and 31:** Bramble's pure-Rust crypto
>   engine relies on `ring`, which provides constant-time `ECDH_P256` (group 19), `ECDH_P384`
>   (group 20), and `X25519` / Curve25519 (group 31). Legacy finite-field MODP groups such as
>   `dh-group 14` (MODP-2048) are not provided by `ring` and are slower/larger for equivalent
>   security, so `dh-group 14` and `pfs dh-group14` are refused at `commit`.

1. Define an **IKE Group** (Phase 1): `lifetime` (default `28800`), `key-exchange` (`ikev2`), and ordered `proposal <n>` entries (`encryption`: `aes256`/`aes128`/`aes256gcm16`, `hash`: `sha256`/`sha512`/`sha1`, `dh-group`: `19`/`20`/`31`).
2. Define an **ESP Group** (Phase 2): `lifetime` (default `3600`), `pfs` (`disable`, `enable`, `dh-group19`, `dh-group20`, or `dh-group31`), and ordered `proposal <n>` entries.
3. Define a **Site-to-Site Peer** (`vpn ipsec site-to-site peer <remote_ip>`) referencing `ike-group`, `default-esp-group`, `local-address`, `connection-type` (`initiate`/`respond`), `authentication pre-shared-secret`, and `tunnel <n>` (`local prefix`, `remote prefix`).

**Example:**

```text
bramble# set vpn ipsec ike-group IKE-MAIN key-exchange ikev2
bramble# set vpn ipsec ike-group IKE-MAIN proposal 1 encryption aes256
bramble# set vpn ipsec ike-group IKE-MAIN proposal 1 hash sha256
bramble# set vpn ipsec ike-group IKE-MAIN proposal 1 dh-group 19

bramble# set vpn ipsec esp-group ESP-MAIN pfs disable
bramble# set vpn ipsec esp-group ESP-MAIN proposal 1 encryption aes256
bramble# set vpn ipsec esp-group ESP-MAIN proposal 1 hash sha256

bramble# set vpn ipsec site-to-site peer 198.51.100.2 local-address 203.0.113.45
bramble# set vpn ipsec site-to-site peer 198.51.100.2 connection-type initiate
bramble# set vpn ipsec site-to-site peer 198.51.100.2 ike-group IKE-MAIN
bramble# set vpn ipsec site-to-site peer 198.51.100.2 default-esp-group ESP-MAIN
bramble# set vpn ipsec site-to-site peer 198.51.100.2 authentication mode pre-shared-secret
bramble# set vpn ipsec site-to-site peer 198.51.100.2 authentication pre-shared-secret "SuperSecretPSK!"
bramble# set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 local prefix 10.10.1.0/24
bramble# set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 remote prefix 10.20.1.0/24
bramble# commit
```

Optionally pin the peer's identity with `authentication remote-id <id>`. When it is set, the
peer's IKE ID payload must match it exactly in addition to proving knowledge of the PSK; when
it is unset, any identity that signs correctly with the configured PSK is accepted.

Verify with `show vpn ipsec status` and `show vpn ipsec sa`.
