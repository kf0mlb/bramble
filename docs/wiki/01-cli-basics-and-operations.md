<p align="center">
  <img src="../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# 1. CLI Basics & Operations

Bramble's CLI is available on the local console and over the embedded SSH server (`brambled`). It separates **viewing live state** (Operational Mode) from **editing and applying configuration** (Configuration Mode) using a transactional candidate-vs-running model.

---

## 1.1 Operational Mode (`bramble>`) vs. Configuration Mode (`bramble#`)

When you log in, you start in **Operational Mode** (`bramble>`). Operational commands are read-only or trigger one-off actions (diagnostics, clearing counters, backups, upgrades) without modifying the configuration.

To modify the router's configuration, enter **Configuration Mode** with `configure` (alias `conf`):

```text
bramble> configure
Entering configuration mode.
bramble#
```

### The Transactional Workflow

Every `set`, `delete`, or `load` command edits an isolated **candidate** configuration in memory—never the live **running** configuration. Nothing affects the Linux kernel or running services until you `commit`.

1. **Stage changes:** `set ...` / `delete ...`
2. **Review changes:** `compare` (unified `+`/`-` diff against running) or `show`
3. **Apply atomically:** `commit` (or `commit-confirm [minutes]` for auto-rollback safety)
4. **Persist across reboots:** `save` (writes canonical JSON to `/config/running.json`)

#### Example: Safe Configuration Change with `compare` and `commit-confirm`

```text
bramble# set system host-name edge-gw
bramble# set interfaces ethernet eth1 description "Core LAN"
bramble# compare
[edit system]
- host-name "bramble"
+ host-name "edge-gw"
[edit interfaces ethernet eth1]
+ description "Core LAN"

bramble# commit-confirm 5
Commit confirmed timer set for 5 minute(s). Type `confirm` to keep changes.
bramble# confirm
Commit confirmed. Configuration saved.
```

- **`commit`**: Validates `Config::validate()`, atomically swaps `candidate -> running`, reconciles the Linux kernel dataplane (`rtnetlink`, `nf_tables`, `tc`, XFRM, WireGuard), and reconciles all userspace services.
- **`commit-confirm [minutes]`**: Same as `commit`, but starts a background timer on `ServiceManager` (default **5 minutes**, minimum **1 minute**). If you lock yourself out (for example, by breaking a WAN firewall rule or SSH access) and do not run `confirm` before the timer expires, Bramble automatically rolls back to the previous running configuration and re-reconciles the kernel. Because the timer and pending state are shared across the daemon, if an SSH session drops mid-change you can reconnect via SSH, console, or Web UI and run `confirm` (in Operational or Configuration mode) before rollback.
- **`confirm`**: Cancels the active `commit-confirm` timer (from any console, SSH, or Web UI session) and saves the running config to disk.
- **`discard`**: Drops all uncommitted changes in the candidate config, resetting it to match `running`.
- **`save [path]`**: Writes the **running** configuration as deterministic pretty-printed JSON (defaults to `/config/running.json`).
- **`load <path>`**: Loads either a JSON config file or a flat `set`-command script into the **candidate** configuration (you must still `compare` and `commit`).
- **`rollback <revision>`**: Reverts to an earlier committed revision (up to 50 revisions are retained). Use `do show system commit` or `show system commit` to list revision numbers and timestamps.
- **`exit [discard]`**: Leaves configuration mode. If uncommitted changes exist, Bramble refuses to exit unless you pass `exit discard` (or `commit`/`discard` first).

### Navigating the Hierarchy (`edit`, `up`, `top`)

When editing a deep subtree (such as a firewall policy or BGP neighbor), use `edit` to set your working path:

```text
bramble# edit firewall policy from lan to wan
bramble# [edit firewall policy from lan to wan] set default-action accept
bramble# [edit firewall policy from lan to wan] set rule 10 action accept
bramble# [edit firewall policy from lan to wan] show
+ default-action accept
+ rule 10 {
+     action accept
+ }
bramble# [edit firewall policy from lan to wan] up
bramble# [edit firewall policy from lan] top
bramble#
```

- `show` inside `edit` only displays the current subtree, with `+` (green) for added lines and `-` (red) for removed lines relative to `running`.
- `show <path> commands` prints the flat `set ...` commands for that subtree.
- `show json` prints the entire candidate configuration in JSON.

---

## 1.2 Interactive Help, Tab Completion & Shortcuts

### Contextual `?` Help and `help`

Type `?` at the end of any partial command (or `help <prefix...>`) to see valid next tokens and their descriptions:

```text
bramble# set system ?
  host-name    System hostname
  domain-name  System domain name
  time-zone    IANA time zone (e.g. America/Chicago)
  login        Local user accounts and login banners
  ntp          NTP time synchronization servers
  ssh          SSH server configuration
  syslog       Remote syslog forwarding
```

`?` works at every level of an operational command too, including past a free-form argument:

```text
bramble> update system image https://releases.example.net/bramble.tar.gz ?
  <cr>                      Flash the bundle with no extra verification
  sha256                    Pin the bundle to a 64-char hex digest obtained out of band
  allow-insecure-transport  Permit a plaintext http:// source (refused by default)
```

In configuration mode, `do <operational-cmd> ?` gives the same help as it would in operational mode.

### Tab Completion

- **Console (`rustyline`):** Pressing `Tab` completes unambiguous tokens and appends a trailing space. When multiple options match, it lists them. Placeholder arguments (like `<hostname>` or `<cidr>`) display a hint without inserting literal `<...>` brackets.
- **SSH (`brambled`):** Pressing `Tab` completes single matches inline or prints matching options below the prompt and redraws your current line.
- Both front-ends read the same table, so the console and SSH always offer the same candidates. Free-form arguments — a URL, a host, an interface name, a SHA-256 digest — have no candidates by design; `?` describes them instead.

### Live Syntax Highlighting

Both the local console (`rustyline`) and embedded SSH server highlight commands as you type in a RouterOS-inspired palette: valid command keywords, configuration paths, placeholders/values (IPs, CIDRs, numbers, quoted strings), and unrecognized tokens are colored inline as you edit. Set `NO_COLOR=1` in the environment to disable ANSI colorization.

### Keyboard Shortcuts (SSH & Console)

| Shortcut | Action |
| :--- | :--- |
| `Tab` | Auto-complete command or config path |
| `Up` / `Down` | Cycle through command history |
| `Left` / `Right` | Move cursor one character |
| `Ctrl+Left` / `Ctrl+Right` (or `Alt+b` / `Alt+f`) | Jump cursor one word left/right |
| `Home` / `End` (or `Ctrl+A` / `Ctrl+E`) | Jump to start/end of line |
| `Ctrl+C` | Cancel current line (or stop active `monitor system` / `monitor traffic`) |
| `Ctrl+D` | Log out (when line buffer is empty) |

---

## 1.3 Pipe Filters & Pager

Any operational command (including `do <cmd>` in config mode) supports Unix-style output filtering after a `|` character outside quotes:

| Filter | Aliases | Behavior |
| :--- | :--- | :--- |
| `\| include <pattern>` | `\| inc`, `\| match` | Keep only lines containing `<pattern>` (case-sensitive substring). |
| `\| exclude <pattern>` | `\| exc` | Remove lines containing `<pattern>`. |
| `\| count` | — | Print the total number of output lines. |

**Examples:**

```text
bramble> show configuration commands | include "firewall zone"
set firewall zone lan interface eth1
set firewall zone wan interface eth0

bramble> show interfaces | exclude down
Interface | State | MAC               | Addresses
eth0      | up    | 00:e0:4c:68:01:10 | 203.0.113.45/24
eth1      | up    | 00:e0:4c:68:01:11 | 10.10.1.1/24

bramble> show dhcp leases | count
14
```

On the local console, long output automatically pauses at `-- More -- (Space: page, Enter: line, q: quit)` based on terminal height (`TIOCGWINSZ`, fallback 22 lines). Set `NO_COLOR=1` in the environment to disable ANSI colorization.

---

## 1.4 Operational Commands Reference

### `show` Commands

| Command | Alias | Description & Expected Output |
| :--- | :--- | :--- |
| `show version` | `ver` | Prints `Bramble <version> (<git_hash>)`. |
| `show date` | `time` | Prints `Local time`, `UTC time`, and configured `Time zone`. |
| `show ntp` | — | Shows configured NTP servers, sync status (`synchronized` / `not yet synchronized`), active server, last sync time, and offset. |
| `show log [n]` | — | Prints the last `n` entries (default `100`) from the in-memory ring buffer: `<timestamp> [<level>] <app>: <message>`. |
| `show system status` | — | Snapshot of CPU usage, memory, disk usage, and per-interface RX/TX counters. |
| `show system image` | — | Shows active A/B boot slot, running OS version, and whether a pending upgrade is armed. |
| `show system commit` | `commits` | Lists rollback revision IDs (`Rev`) and `Committed At` timestamps. |
| `show system audit [n]` | — | Prints the last `n` entries from `/config/audit.jsonl` (user, source, action, revision, redacted diff). |
| `show system auth-lockouts` | — | Lists active SSH/API authentication IP lockouts and failure counts. |
| `show interfaces` | `int` | Table of live kernel interfaces: `Interface \| State \| MAC \| Addresses`. |
| `show ip address` | `addr` | Same live interface address table as `show interfaces`. |
| `show routes` / `show ip route` | `route` / `ro` | Live kernel routing table: `Prefix \| Next-Hop \| Interface \| Source`. |
| `show firewall` | `fw` | Zone-pair policy matrix: `From \| To \| Default \| Rules`. |
| `show firewall statistics` | `stats` | Per-rule `nf_tables` hit counters: `From \| To \| Rule \| Action \| Packets \| Bytes \| Log \| Description`. |
| `show firewall edl` | `edls` | Loaded External Dynamic Lists: `Name \| IPs \| CIDRs \| Last Refresh`. |
| `show firewall geoip` | — | Loaded GeoIP/ASN sets: `Name \| Prefixes \| Targets \| Last Refresh`. |
| `show firewall port-knocking` | — | Staged port-knocking profiles, in-progress stages, and active unlocked IPs. |
| `show conntrack` | `ct` | Active kernel connection tracking sessions (`/proc/net/nf_conntrack`, Linux-only). |
| `show conntrack-sync` | — | VRRP conntrack state replication interface, peer, v3 encryption status, and TX/RX counters. |
| `show dhcp leases` | — | Active DHCPv4 leases: `IP \| MAC \| Hostname`. |
| `show dns blocklist` | — | DNS sinkhole stats: `Blocked domains`, `Blocked queries`, `Blocklist URLs`, `Last refresh`. |
| `show qos` | — | SQM/CAKE QoS shaping status per interface. |
| `show bandwidth [interfaces \| hosts]` | — | Per-interface and per-host HTB/FQ-CoDel throughput accounting. |
| `show wan-failover` | — | Dual-WAN health table: `Interface \| Prio \| State \| Active \| Probe Target \| RTT \| Next-Hop`. |
| `show vrrp` | — | VRRP group states: `Group \| Interface \| VRID \| Prio \| State \| Master IP \| Trans \| VIPs`. |
| `show wireguard` | — | WireGuard interface public keys, listen ports, peer endpoints, handshakes, and transfer bytes. |
| `show vpn ipsec [sa \| status]` | — | IPsec IKE/ESP Security Associations and tunnel state. |
| `show bgp` / `show ospf` / `show ospfv3` / `show rip` / `show bfd` / `show ecmp` / `show multicast` | — | Dynamic routing neighbor tables, learned routes, BFD sessions, ECMP weighted next-hops, and IGMP/PIM multicast state. |
| `show netwatch` | — | Link watchdog targets: `Target \| Mode \| State \| RTT \| Up/Down \| Description`. |
| `show ddns` | — | Dynamic DNS profiles: `Profile \| Provider \| Hostname \| Last IP \| Last Update`. |
| `show netflow` | — | NetFlow/IPFIX exporter stats (`Version`, `Collectors`, `Flows exported`, `Packets sent`). |
| `show mdns` / `show ssdp` | — | Reflector interfaces and relayed packet counts. |
| `show snmp` / `show metrics` / `show api` / `show acme` | — | SNMPv2c/v3 counters, Prometheus `/metrics` URL, REST/WebSocket API URL, and ACME TLS certificate status. |
| `show configuration [commands \| json]` | `config` / `conf` | Running config in curly-brace format (default), flat `set` commands, or canonical JSON. |

### Diagnostics (`ping`, `traceroute`, `speedtest`, `monitor`)

#### `ping <host>`
Sends ICMPv4 echo requests to an IP address or hostname.

```text
bramble> ping 1.1.1.1
PING 1.1.1.1 (1.1.1.1): 56 data bytes
64 bytes from 1.1.1.1: icmp_seq=1 ttl=58 time=11.42 ms
64 bytes from 1.1.1.1: icmp_seq=2 ttl=58 time=11.18 ms
64 bytes from 1.1.1.1: icmp_seq=3 ttl=58 time=11.31 ms
64 bytes from 1.1.1.1: icmp_seq=4 ttl=58 time=11.25 ms
--- 1.1.1.1 ping statistics ---
4 packets transmitted, 4 packets received, 0.0% packet loss
```

#### `traceroute <host>`
Traces up to 30 hops to `<host>`:

```text
bramble> traceroute 1.1.1.1
traceroute to 1.1.1.1 (1.1.1.1), 30 hops max
 1  172.27.255.1  0.84 ms
 2  10.44.0.1  5.12 ms
 3  1.1.1.1  11.39 ms
```

#### `speedtest`
Tests either **WAN** throughput (via HTTPS) or **LAN** TCP throughput between two hosts:

- `speedtest` or `speedtest wan [size <MB>] [parallel <n>]`: Measures WAN latency, download, and upload. Defaults: `40` MB, `4` parallel streams (allowed `1`–`16`).
- `speedtest server [port <port>]`: Starts a TCP speedtest listener (default port `5201`).
- `speedtest client <host> [port <p>] [seconds <s>] [parallel <n>]`: Streams TCP traffic to a `speedtest server` (defaults: port `5201`, `5` seconds, `1` stream).

```text
bramble> speedtest wan size 25 parallel 4
Running WAN speedtest (Cloudflare, 4 parallel stream(s))...
  Probing latency (1 warm-up + 5 samples)...
  Latency:  avg 11.8 ms (min 11.2 ms, max 12.9 ms), connect 143.6 ms
  Testing download (24 MB across 4 stream(s))...
  Download: 912.44 Mbps (24.0 MB in 0.21s)
  Testing upload (12 MB across 4 stream(s))...
  Upload:   38.17 Mbps (12.0 MB in 2.52s)
```

`size` is the **download** total; it is divided across the streams and rounded down, so `size 25 parallel 4` transfers 6 MB per stream (24 MB), and each stream uploads half what it downloaded. Per-stream size is capped at 95 MB.

What the numbers mean:

| Figure | Covers | Excludes |
| :--- | :--- | :--- |
| `connect` | DNS, TCP handshake, TLS handshake — a cold connection, measured once | — |
| `Latency` | Round trips on an already-open connection | Connection setup (reported as `connect`) |
| `Download` | Bytes read from the response body, from first byte to last, across all streams | DNS, handshakes, time to first byte |
| `Upload` | Bytes handed to the connection, from first chunk to last, across all streams | Handshakes, the server's processing, the response |

Throughput is bytes moved divided by the window from the earliest stream start to the latest stream end, so it is marginally conservative when stream handshakes finish at different moments. Downloads request `accept-encoding: identity`, so the byte count is what crossed the link rather than what a compressed body expanded to.

#### `monitor system` & `monitor traffic`
- `monitor system`: Opens an `htop`-style live TUI on the console (or 1-second streaming status updates over SSH) showing CPU, memory, disk, and per-interface RX/TX rates. Press `q` or `Ctrl+C` to exit.
- `monitor traffic <interface> [tcp|udp|icmp|arp|port <n>|host <ip>]`: Captures live packets on `<interface>` (Linux-only raw socket capture) with optional protocol, port, or host filters.

```text
bramble> monitor traffic eth0 port 443
```

### Maintenance (`clear`, `backup`, `restore`, `update`, `generate`, `reboot`, `poweroff`)

- **`clear dhcp leases [all | <ip|mac>]`**: Evicts all or matching active DHCPv4 leases (`Cleared <n> DHCP lease(s).`).
- **`clear firewall statistics`** (aliases `fw`, `stats`): Resets `nf_tables` per-rule packet/byte counters (`Cleared firewall statistics.`).
- **`clear firewall port-knocking [profile]`**: Immediately revokes active unlocked IPs across all or a specific port-knocking profile.
- **`clear system auth-lockouts [<ip>]`**: Clears active SSH/API authentication IP lockouts (all IPs or a specific `<ip>`).
- **`clear log`**: Empties the in-memory syslog ring buffer (`Cleared <n> log entry(ies).`).
- **`passwd <new-password>`**: Rotates the current user's password (minimum 8 characters); required on first login when `must_change_password` is set on a seeded account.
- **`backup config <url|file> [passphrase <secret>] [username <user> password <pass> | token <bearer>]`**: Exports running config JSON to a local file or HTTPS/WebDAV URL. Passing `passphrase` encrypts the payload with Argon2 + ChaCha20-Poly1305.
- **`restore config <url|file> [passphrase <secret>] [username <user> password <pass> | token <bearer>]`**: Downloads/reads a backup, commits it, reconciles the dataplane and services, and saves to `/config/running.json`.
- **`update system image <url|file> [sha256 <digest>] [allow-insecure-transport] [allow-unsigned]`**: Flashes a `.tar.gz` OS upgrade bundle to the inactive A/B slot without touching `/config`. Verifies the bundle's Ed25519 `manifest.sig` against embedded release keys by default (`allow-unsigned` overrides for local dev builds); `sha256` pins the whole archive against an out-of-band digest; `allow-insecure-transport` permits plaintext `http://`. On next `reboot`, an automatic rollback watchdog verifies boot health. See [Upgrades & Recovery](09-upgrades-and-recovery.md).
- **`generate wireguard keypair`**: Generates a fresh X25519 private/public keypair for WireGuard interfaces.
- **`reboot`** / **`poweroff`**: Syncs filesystems and reboots or powers off the appliance (Linux-only).
