<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 2. System & Interfaces

This guide covers router identity, user authentication, time/logging (`system`), and physical/virtual network interfaces (`interfaces`).

---

## 2.1 System Configuration (`system`)

### Hostname, Domain & Time Zone

| Command | Type / Allowed Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set system host-name <name>` | Non-empty string | `"bramble"` | Sets the router's hostname and CLI prompt prefix. Cannot be deleted. |
| `set system domain-name <domain>` | String | Unset | Sets the local DNS search domain for the appliance. |
| `set system time-zone <tz>` | IANA timezone (e.g. `America/Chicago`, `UTC`) | Unset | Validated against `chrono_tz::Tz`. Controls local timestamps in `show date` and `show log`. |

**Example:**

```text
bramble# set system host-name edge-gw
bramble# set system domain-name home.arpa
bramble# set system time-zone America/Chicago
bramble# commit
```

**Expected outcome (`do show date`):**

```text
Local time: 2026-11-30 22:30:00 CST
UTC time:   2026-12-01 04:30:00 UTC
Time zone:  America/Chicago
```

---

### Local Users, SSH Keys & Login Banners (`system login`)

Bramble's embedded SSH server (`russh`) and console login authenticate against `system login user` accounts. Passwords set via `password` are immediately hashed with **Argon2id** before being stored in the candidate config (and redacted when rendered with `show configuration`).

| Command | Type / Allowed Values | Explanation |
| :--- | :--- | :--- |
| `set system login user <name> password <plaintext>` | String | Hashes `<plaintext>` with Argon2id and stores the hash. |
| `set system login user <name> encrypted-password <hash>` | Argon2id PHC string | Stores a pre-hashed password verbatim (useful when importing configs). |
| `set system login user <name> ssh-key "<openssh-key>"` | `ssh-ed25519 ...`, `ssh-rsa ...`, `ecdsa-sha2-...`, `sk-ssh-...` | Adds an authorized OpenSSH public key for key-based SSH login. |
| `set system login user <name> level <level>` | `admin`, `operator`, `read-only` | Privilege level. Defaults to `admin` when unset. |
| `set system login banner pre-login "<text>"` | String (`\n` supported) | Displayed before the authentication prompt. |
| `set system login banner motd "<text>"` | String (`\n` supported) | Message of the Day displayed after login. |
| `set system login banner post-login "<text>"` | String (`\n` supported) | Displayed immediately after successful authentication. |

**Example:**

```text
bramble# set system login user admin password "Correct-Horse-Battery!"
bramble# set system login user admin ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey admin@workstation"
bramble# set system login user noc password "Monitoring-Only-Please"
bramble# set system login user noc level operator
bramble# set system login banner motd "Authorized access only.\nManaged by Bramble."
bramble# commit
```

**Expected outcome (`show configuration`):**

```text
system {
    login {
        banner {
            motd "Authorized access only.\nManaged by Bramble."
        }
        user admin {
            encrypted-password <redacted>
            level admin
            ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey admin@workstation"
        }
        user noc {
            encrypted-password <redacted>
            level operator
        }
    }
}
```

### Privilege levels

| Level | Can | Cannot |
| :--- | :--- | :--- |
| `read-only` | Operational `show`, `monitor`, `ping`, `traceroute`, `speedtest`; every API `GET` | Change anything, clear anything |
| `operator` | All of the above, plus `clear`, `generate`, `backup config`, and diagnostic API routes | Enter configuration mode, upgrade, restore, reboot |
| `admin` | Everything | — |

The levels are a ladder: each includes everything below it. Enforcement is server-side on the console, SSH, and every API route.

> [!IMPORTANT]
> **An account with no `level` is `admin`.** That keeps configurations written before levels existed working unchanged, but it means a new account you forget to classify has full control. Set it explicitly.
>
> `commit` refuses a configuration in which no account is `admin` — demoting the last one would make configuration mode unreachable.

See [Security & Hardening](13-security-and-hardening.md) for the full capability breakdown and a deployment checklist.

---

### NTP, SSH Port & Remote Syslog

| Command | Type / Allowed Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set system ntp server <host\|ip>` | Hostname or IP | `[]` | Adds an upstream NTP server for Bramble's built-in SNTP/NTP client. |
| `set system ssh port <1-65535>` | `u16` (`0-65535`) | `22` | Listening TCP port for the embedded SSH server. Cannot be deleted. |
| `set system syslog host <target> port <port>` | `u16` (`0-65535`) | `514` | UDP/TCP destination port for RFC 5424 syslog forwarding. |
| `set system syslog host <target> level <lvl>` | `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug` | `info` | Minimum severity level forwarded to `<target>`. |

**Example:**

```text
bramble# set system ntp server pool.ntp.org
bramble# set system ntp server time.cloudflare.com
bramble# set system ssh port 2222
bramble# set system syslog host 10.10.1.50 port 514
bramble# set system syslog host 10.10.1.50 level notice
bramble# commit
```

**Expected outcome (`do show ntp`):**

```text
NTP servers: pool.ntp.org, time.cloudflare.com
Status:      synchronized
Active:      pool.ntp.org
Last sync:   12s ago
Last offset: +0.002s
```

---

## 2.2 Interfaces (`interfaces`)

Bramble configures Linux kernel links, addresses, VLANs, bonds, bridges, PPPoE, and WireGuard directly via `rtnetlink` and kernel UAPI.

### Common Interface Rules
- **Predictable Naming & MAC Pinning:** On first boot, Bramble pins physical NICs to `eth0`, `eth1`, ... using their factory permanent MAC (`hw-id`). You can optionally spoof a different runtime MAC with `mac <aa:bb:cc:dd:ee:ff>`.
- **Address Formats:** `address` accepts `dhcp` (for IPv4 DHCP client) or any valid IPv4/IPv6 CIDR (e.g., `10.10.1.1/24`, `2001:db8:1::1/64`). WireGuard interfaces only accept CIDR addresses (not `dhcp`).
- **MTU Range:** `68` to `9216` bytes (jumbo frames). PPPoE interfaces are capped at `1492` bytes.
- **Boolean Flags:** `disable` and `stp` accept `true`/`enable` or `false`/`disable` (omitting the value defaults to `true`).

---

### Ethernet (`interfaces ethernet <ifname>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Human-readable interface label. |
| `hw-id <mac>` | MAC (`aa:bb:cc:dd:ee:ff`) | Auto-detected | Permanent hardware MAC used to pin `ethX` at boot. |
| `mac <mac>` | MAC | Unset | Runtime MAC address override (MAC spoofing). |
| `mtu <68-9216>` | `u32` | Kernel default (`1500`) | Maximum Transmission Unit. |
| `disable [true\|false]` | Boolean | `false` | Administratively brings the link down when `true`. |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | Assigns one or more static IPs or enables the built-in DHCPv4 client. |

**Example (WAN DHCP + Static LAN):**

```text
bramble# set interfaces ethernet eth0 description "ISP WAN"
bramble# set interfaces ethernet eth0 address dhcp
bramble# set interfaces ethernet eth1 description "Primary LAN"
bramble# set interfaces ethernet eth1 address 10.10.1.1/24
bramble# commit
```

**Expected outcome (`do show interfaces`):**

```text
Interface | State | MAC               | Addresses
eth0      | up    | 00:e0:4c:68:01:10 | 203.0.113.45/24
eth1      | up    | 00:e0:4c:68:01:11 | 10.10.1.1/24
```

---

### 802.1Q VLANs (`vif <1-4094>`)

Virtual Interfaces (`vif`) create 802.1Q VLAN sub-interfaces (`eth1.10`, `bond0.20`, etc.) on top of `ethernet` or `bonding` interfaces.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Label for the VLAN interface. |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | IPv4/IPv6 address(es) or DHCP client on the VLAN. |
| `mtu <68-9216>` | `u32` | Parent MTU | VLAN interface MTU. |
| `disable [true\|false]` | Boolean | `false` | Administratively disables the VLAN sub-interface. |

**Example (Trunking LAN + IoT + Guest on `eth1`):**

```text
bramble# set interfaces ethernet eth1 vif 10 description "Trusted LAN"
bramble# set interfaces ethernet eth1 vif 10 address 10.10.10.1/24
bramble# set interfaces ethernet eth1 vif 20 description "IoT VLAN"
bramble# set interfaces ethernet eth1 vif 20 address 10.10.20.1/24
bramble# set interfaces ethernet eth1 vif 30 description "Guest Wi-Fi"
bramble# set interfaces ethernet eth1 vif 30 address 10.10.30.1/24
bramble# commit
```

**Expected outcome (`do show interfaces`):**

```text
Interface | State | MAC               | Addresses
eth1      | up    | 00:e0:4c:68:01:11 | -
eth1.10   | up    | 00:e0:4c:68:01:11 | 10.10.10.1/24
eth1.20   | up    | 00:e0:4c:68:01:11 | 10.10.20.1/24
eth1.30   | up    | 00:e0:4c:68:01:11 | 10.10.30.1/24
```

---

### PPPoE Client (`pppoe <unit>`)

Bramble includes a pure-Rust PPPoE client that can run directly on an `ethernet` or `bonding` interface, or inside a `vif` (common for fiber ISPs that tag WAN traffic on VLAN 201 or 35). Unit numbers (`0..=65535`) must be globally unique across all interfaces, and enabled PPPoE instances require both `user-id` and `password`.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `user-id <username>` | String | Required | ISP PPPoE username. |
| `password <secret>` | String | Required | ISP PPPoE password (redacted in `show configuration`). |
| `service-name <name>` | String | Unset | Optional PPPoE AC service name. |
| `mtu <68-1492>` | `u32` | `1492` | PPPoE MTU (8 bytes less than 1500 for PPPoE/PPP header). |
| `default-route <auto\|none>` | `auto`, `none` | `auto` | Automatically installs the ISP-assigned default route. |
| `name-server <auto\|none>` | `auto`, `none` | `auto` | Accepts ISP-pushed DNS servers. |
| `disable [true\|false]` | Boolean | `false` | Disables the PPPoE session without deleting credentials. |

**Example (Fiber ISP requiring VLAN 201 + PPPoE):**

```text
bramble# set interfaces ethernet eth0 vif 201 description "ISP Fiber VLAN"
bramble# set interfaces ethernet eth0 vif 201 pppoe 0 user-id "subscriber@isp.net"
bramble# set interfaces ethernet eth0 vif 201 pppoe 0 password "isp-secret"
bramble# set interfaces ethernet eth0 vif 201 pppoe 0 mtu 1492
bramble# commit
```

> [!NOTE]
> When referencing a PPPoE interface in `firewall zone wan interface` or `nat source rule ... outbound-interface`, use `pppoe0` (matching the unit number).

---

### Link Aggregation / Bonding (`interfaces bonding <ifname>`)

Combines multiple physical NICs into a single logical interface for redundancy or aggregated throughput. Member interfaces must not have their own `address` configured and cannot belong to more than one bond or bridge.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `mode <mode>` | `802.3ad` (`lacp`), `active-backup`, `balance-rr`, `balance-xor`, `broadcast`, `balance-tlb`, `balance-alb` | `802.3ad` | Linux bonding mode. `802.3ad` requires an LACP-capable switch. |
| `hash-policy <policy>` | `layer2`, `layer2+3`, `layer3+4`, `encap2+3`, `encap3+4` | `layer2+3` | Transmit hash algorithm for `802.3ad` / `balance-xor`. |
| `lacp-rate <rate>` | `slow` (30s), `fast` (1s) | `slow` | LACPDU transmission interval in `802.3ad` mode. |
| `miimon <ms>` | `u32` | Kernel default | MII link monitoring interval in milliseconds. |
| `member <ifname>` | Physical interface name | `[]` | Adds a slave interface (e.g. `eth1`, `eth2`). |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | IP address(es) on the bond itself (or use `vif` for VLANs). |

**Example (LACP `bond0` with `eth1` + `eth2` and VLAN 10):**

```text
bramble# set interfaces bonding bond0 mode 802.3ad
bramble# set interfaces bonding bond0 hash-policy layer3+4
bramble# set interfaces bonding bond0 lacp-rate fast
bramble# set interfaces bonding bond0 member eth1
bramble# set interfaces bonding bond0 member eth2
bramble# set interfaces bonding bond0 vif 10 address 10.10.10.1/24
bramble# commit
```

---

### Layer-2 Bridging (`interfaces bridge <ifname>`)

Connects multiple interfaces into a single Layer-2 broadcast domain (like a built-in software switch). Member interfaces must not have their own IP `address`.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `stp [true\|false]` | Boolean | `false` | Enables Spanning Tree Protocol (STP) to prevent L2 loops. |
| `member <ifname>` | Interface name | `[]` | Enslaves an interface (e.g. `eth1`, `eth2`, `eth3`) to the bridge. |
| `address <cidr\|dhcp>` | CIDR or `dhcp` | `[]` | Assigns the routed L3 gateway IP directly to `br0`. |
| `mtu <68-9216>` | `u32` | `1500` | Bridge MTU. |
| `disable [true\|false]` | Boolean | `false` | Administratively disables the bridge. |

**Example (3-Port LAN Switch Bridge):**

```text
bramble# set interfaces bridge br0 stp true
bramble# set interfaces bridge br0 member eth1
bramble# set interfaces bridge br0 member eth2
bramble# set interfaces bridge br0 member eth3
bramble# set interfaces bridge br0 address 192.168.10.1/24
bramble# commit
```

---

### WireGuard Interfaces (`interfaces wireguard <ifname>`)

Creates kernel WireGuard interfaces via `wireguard-uapi`. Generate keys first using `generate wireguard keypair` in operational mode (or `do generate wireguard keypair`).

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `address <cidr>` | Static IPv4/IPv6 CIDR | `[]` | Local tunnel IP (does **not** accept `dhcp`). |
| `listen-port <1-65535>` | `u16` | Random/ephemeral | UDP port for incoming WireGuard handshakes (e.g. `51820`). |
| `private-key <base64>` | X25519 private key | Unset | Interface private key (redacted in `show configuration`). |
| `mtu <68-9216>` | `u32` | `1420` | Tunnel MTU (typically `1420` over IPv4 Ethernet). |
| `peer <name> public-key <key>` | X25519 public key | Unset | Peer's public key. |
| `peer <name> preshared-key <key>` | Base64 PSK | Unset | Optional post-quantum symmetric pre-shared key. |
| `peer <name> endpoint <host:port>` | `IP:port` or `host:port` | Unset | Remote endpoint (required for outbound initiation; omit for road-warrior clients). |
| `peer <name> persistent-keepalive <sec>` | `u16` | Unset | Keepalive interval (e.g. `25`) to keep NAT mappings open. |
| `peer <name> allowed-ips <cidr>` | CIDR | `[]` | Cryptokey-routed CIDRs permitted from/to this peer. |

**Example (Road-Warrior WireGuard Server on `wg0`):**

```text
bramble# do generate wireguard keypair
Private key: cExamplePrivateKey...=
Public key:  pExampleServerPublicKey...=

bramble# set interfaces wireguard wg0 address 10.99.0.1/24
bramble# set interfaces wireguard wg0 listen-port 51820
bramble# set interfaces wireguard wg0 private-key "cExamplePrivateKey...="
bramble# set interfaces wireguard wg0 peer laptop public-key "pExampleLaptopPubKey...="
bramble# set interfaces wireguard wg0 peer laptop allowed-ips 10.99.0.2/32
bramble# commit
```

**Expected outcome (`do show wireguard`):**

```text
interface: wg0
  public key: pExampleServerPublicKey...=
  listening port: 51820

peer: pExampleLaptopPubKey...= (laptop)
  allowed ips: 10.99.0.2/32
```

---

### Overlay Tunnels (`interfaces tunnel <ifname>`)

One interface type covers three encapsulations, selected by `encapsulation`. The tunnel is created through `rtnetlink` like any other link, so it appears in `show interfaces`, can join a firewall zone, and can carry addresses and routes.

| Parameter | Values | Applies to | Explanation |
| :--- | :--- | :--- | :--- |
| `encapsulation` | `gre` \| `vti` \| `vxlan` | all | Required. `gre` is a plain IP-in-IP GRE tunnel, `vti` is an IPsec-bound virtual tunnel interface, `vxlan` is a layer-2 overlay. |
| `local-ip` | IPv4 address | all | The underlay source address. Must be an address this router actually holds. |
| `remote-ip` | IPv4 address | GRE, VTI, unicast VXLAN | The underlay peer. |
| `address` | `<ip>/<len>` | all | Overlay address, repeatable. |
| `key` | `0`–`4294967295` | GRE, VTI | GRE key / VTI mark. Both ends must agree. |
| `vni` | `0`–`16777215` | VXLAN | VXLAN network identifier. |
| `port` | `1`–`65535` | VXLAN | UDP destination port (4789 is the IANA assignment). |
| `ttl` | `1`–`255` | all | Outer header TTL. |
| `mtu` | integer | all | Overlay MTU. Leave room for the outer header — 1476 for GRE over a 1500-byte underlay, 1450 for VXLAN. |
| `disable` | — | all | Keep the configuration, leave the link down. |

```
bramble# set interfaces tunnel tun0 encapsulation gre
bramble# set interfaces tunnel tun0 local-ip 203.0.113.10
bramble# set interfaces tunnel tun0 remote-ip 198.51.100.20
bramble# set interfaces tunnel tun0 address 10.255.0.1/30
bramble# set interfaces tunnel tun0 mtu 1476
bramble# commit
```

A VXLAN segment instead:

```
bramble# set interfaces tunnel vxlan0 encapsulation vxlan
bramble# set interfaces tunnel vxlan0 local-ip 10.10.1.1
bramble# set interfaces tunnel vxlan0 remote-ip 10.10.2.1
bramble# set interfaces tunnel vxlan0 vni 100
bramble# set interfaces tunnel vxlan0 port 4789
bramble# commit
```

> [!NOTE]
> The kernel modules (`ip_gre`, `ip_vti`, `vxlan`) are bundled in the image from 0.11.5. An image older than that cannot create these links, and the commit fails with a netlink error naming the missing kind.

> [!WARNING]
> A tunnel carries no security of its own. GRE and VXLAN are plaintext on the wire. Use `vti` bound to an IPsec SA, or run the tunnel inside WireGuard, when the underlay is not trusted.
