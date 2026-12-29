<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# CLI & Web UI Basics

Bramble is managed through three synchronized interfaces backed by a single daemon (`brambled`): the **local console**, the **embedded SSH server**, and the **embedded HTTPS Web UI / REST API**. All three share the same candidate/running configuration engine, privilege levels, and cross-session `commit-confirm` safety timer.

---

## Operational Mode (`bramble>`) vs. Configuration Mode (`bramble#`)

When you log in on console or SSH, you start in **Operational Mode** (`bramble>`). Operational commands inspect live kernel and service state (`show`), run diagnostics (`ping`, `traceroute`, `speedtest`, `monitor`), or perform maintenance (`clear`, `backup`, `restore`, `update`).

Enter **Configuration Mode** with `configure` (alias `conf`):

```text
bramble> configure
Entering configuration mode.
bramble#
```

> [!TIP]
> Run any operational command without leaving configuration mode by prefixing it with `do`, e.g. `bramble# do show interfaces` or `bramble# do ping 1.1.1.1`.

### The Transactional Workflow

Every `set`, `delete`, or `load` command edits an isolated **candidate** configuration in memory — never the live **running** configuration. Nothing touches the Linux kernel or running services until you `commit`.

1. **Stage changes:** `set ...` / `delete ...`
2. **Review diff:** `compare` (unified `+`/`-` diff against running) or `show`
3. **Apply atomically:** `commit` (or `commit-confirm [minutes]` for auto-rollback safety)
4. **Persist across reboots:** `save` (writes canonical JSON to `/config/running.json`)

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

| Command | Behavior |
| :--- | :--- |
| `commit` | Runs `Config::validate()`, atomically swaps `candidate -> running`, reconciles the Linux kernel (`rtnetlink`, `nf_tables`, `tc`, XFRM, WireGuard) and all userspace services, and logs the change to `/config/audit.jsonl`. |
| `commit-confirm [min]` | Same as `commit`, plus starts a daemon-wide rollback timer (default **5 min**, minimum **1 min**). If `confirm` is not run before expiry, Bramble automatically reverts to the previous running config and re-reconciles. Because state is shared in `brambled`, if SSH drops you can reconnect via SSH, console, or Web UI and run `confirm` from either mode. |
| `confirm` | Cancels the active `commit-confirm` timer and saves the running config to disk. |
| `discard` | Drops all uncommitted candidate edits, resetting `candidate` to match `running`. |
| `save [path]` | Writes the **running** config as deterministic pretty-printed JSON (default `/config/running.json`). |
| `load <path>` | Loads a JSON config file or flat `set`-command script into **candidate** (still requires `compare` + `commit`). |
| `rollback <rev>` | Reverts to a previous committed revision (up to 50 revisions retained; inspect with `show system commit`). |
| `exit [discard]` | Leaves configuration mode. Refuses if uncommitted changes exist unless you pass `exit discard`. |

### Navigating the Hierarchy (`edit`, `up`, `top`)

When working inside a deep subtree, use `edit` to scope your prompt:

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
```

- `show` inside `edit` displays only the current subtree, highlighting additions (`+`) and removals (`-`) relative to `running`.
- `show <path> commands` prints flat `set ...` commands for that subtree.
- `show json` prints the entire candidate configuration in JSON.

---

## Interactive Help, Tab Completion & Shortcuts

### Contextual `?` Help

Append `?` to any partial command (or run `help <prefix...>`) to inspect valid next tokens and descriptions. This works in both modes, including after free-form arguments and inside `do <operational-cmd> ?`:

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

### Tab Completion & Live Syntax Highlighting

- **Console (`rustyline`) and SSH (`brambled`)** read the exact same completion table. Pressing `Tab` completes unambiguous tokens or lists candidates without inserting literal `<placeholder>` brackets.
- Both front-ends apply **RouterOS-style live syntax highlighting** as you type (keywords, paths, values/CIDRs/numbers, and invalid tokens). Set `NO_COLOR=1` in the environment to disable ANSI colorization.

### Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Tab` | Auto-complete command or config path |
| `Up` / `Down` | Cycle command history |
| `Left` / `Right` | Move cursor one character |
| `Ctrl+Left` / `Ctrl+Right` (or `Alt+b` / `Alt+f`) | Jump one word left/right |
| `Home` / `End` (or `Ctrl+A` / `Ctrl+E`) | Jump to start/end of line |
| `Ctrl+C` | Cancel current line or stop `monitor system` / `monitor traffic` |
| `Ctrl+D` | Log out (when line buffer is empty) |

---

## Pipe Filters & Pager

Any operational command (including `do <cmd>`) supports output filters after `|` outside quotes:

| Filter | Aliases | Behavior |
| :--- | :--- | :--- |
| `\| include <pattern>` | `\| inc`, `\| match` | Keep only lines containing `<pattern>` (case-sensitive substring). |
| `\| exclude <pattern>` | `\| exc` | Remove lines containing `<pattern>`. |
| `\| count` | — | Print total matching line count. |

```text
bramble> show configuration commands | include "firewall zone"
set firewall zone lan interface eth1
set firewall zone wan interface eth0

bramble> show dhcp leases | count
14
```

On the local console, long output automatically pages at `-- More -- (Space: page, Enter: line, q: quit)` based on terminal height (`TIOCGWINSZ`, fallback 22 lines).

---

## Embedded Web UI Overview

When `service api` is enabled (`set service api enable true`), Bramble serves a self-contained, WinBox-style Web UI over HTTPS (default port `8080`) with **1:1 configuration parity**:

- Every configuration section is managed through structured forms and modals (`+` in card headers to add, `✎` to edit, `✕` to delete) — no raw shell string tokenization.
- Top bar tracks uncommitted candidate changes (`Compare`, `Commit`, `Commit-Confirm`, `Confirm`, `Discard`, `Save`) synchronized with CLI/SSH sessions.
- Includes interactive operational views: live WebSocket dashboard, **Firewall Zone Matrix**, live `.pcap` packet capture, and **A/B Firmware Upload & Reboot**.

See [Web UI & Management API](../07-services/webui-and-api.md), [ACME / Let's Encrypt TLS](../07-services/acme-tls.md), and [REST & WebSocket API Reference](../09-reference/api-reference.md) for setup and API endpoints.

---

## Operational Commands Reference

### `show` Commands

| Command | Alias | Description |
| :--- | :--- | :--- |
| `show version` | `ver` | `Bramble <version> (<git_hash>)` |
| `show date` | `time` | Local time, UTC time, and configured IANA timezone |
| `show ntp` | — | NTP servers, sync status, active peer, last sync, and offset |
| `show log [n]` | — | Last `n` entries (default `100`) from the in-memory log ring buffer |
| `show system status` | — | CPU, memory, disk usage, and per-interface RX/TX counters |
| `show system image` | — | Active A/B boot slot, running version, and pending upgrade state |
| `show system commit` | `commits` | Rollback revision IDs and commit timestamps |
| `show system audit [n]` | — | Last `n` entries from `/config/audit.jsonl` (user, source, action, redacted diff) |
| `show system auth-lockouts` | — | Active SSH/API IP lockouts and failure counts |
| `show interfaces` / `show ip address` | `int` / `addr` | Live kernel interfaces, link state, MACs, and IP addresses |
| `show routes` / `show ip route` | `route` / `ro` | Live kernel routing table (`Prefix \| Next-Hop \| Interface \| Source`) |
| `show firewall` | `fw` | Zone-pair policy summary matrix |
| `show firewall statistics` | `stats` | Per-rule `nf_tables` packet/byte hit counters |
| `show firewall edl` / `geoip` / `port-knocking` | `edls` | Loaded threat feeds, GeoIP/ASN sets, and port-knocking states |
| `show conntrack` / `show conntrack-sync` | `ct` | Active kernel conntrack sessions and HA conntrack-sync counters |
| `show dhcp leases` / `show dns blocklist` | — | Active DHCPv4 leases and DNS sinkhole stats |
| `show qos` / `show bandwidth [interfaces\|hosts]` | — | SQM/CAKE status and per-interface/per-host throughput accounting |
| `show wan-failover` / `show ecmp` | — | Dual-WAN probe state/RTT and ECMP weighted next-hops |
| `show vrrp` | — | VRRP group states (`MASTER`/`BACKUP`), priorities, transitions, VIPs |
| `show wireguard` / `show vpn ipsec [sa\|status]` | — | WireGuard peer handshakes/transfer and IPsec IKE/ESP SAs |
| `show bgp` / `ospf` / `ospfv3` / `isis` / `rip` / `ripng` / `babel` / `bfd` / `rpki` / `evpn` / `mpls` / `ldp` / `rsvp-te` / `segment-routing` / `nhrp` / `multicast` | — | Dynamic routing protocol tables, adjacencies, and learned routes |
| `show ipv6 ra` / `show ipv6 dhcpv6-pd` | — | IPv6 Router Advertisement status and delegated ISP prefixes |
| `show netwatch` / `ddns` / `netflow` / `mdns` / `ssdp` | — | Service status and counters |
| `show snmp` / `metrics` / `api` / `acme` | — | Telemetry and management service endpoints and certificate status |
| `show configuration [commands\|json]` | `config` | Running config in curly-brace, flat `set` commands, or JSON format |

### Diagnostics (`ping`, `traceroute`, `speedtest`, `monitor`)

- **`ping <host>`**: Sends ICMP echo requests and prints per-packet RTT and loss statistics.
- **`traceroute <host>`**: Traces up to 30 hops to `<host>`.
- **`speedtest`**:
  - `speedtest wan [size <MB>] [parallel <n>]`: Measures WAN connect time, warm-connection latency, download, and upload throughput (defaults: `40` MB download across `4` streams, `1`–`16` allowed; upload transfers half of download).
  - `speedtest server [port <port>]` / `speedtest client <host> [port <p>] [seconds <s>] [parallel <n>]`: Point-to-point LAN TCP throughput test (default port `5201`).
- **`monitor system`**: Live `htop`-style TUI on console (or 1-second streaming updates over SSH) showing CPU, RAM, disk, and interface rates. Press `q` or `Ctrl+C` to exit.
- **`monitor traffic <interface> [tcp|udp|icmp|arp|port <n>|host <ip>]`**: Live raw-socket packet capture on `<interface>` (Linux-only).

### Maintenance Commands

| Command | Purpose |
| :--- | :--- |
| `clear dhcp leases [all \| <ip\|mac>]` | Evicts all or matching DHCPv4 leases |
| `clear firewall statistics` | Resets `nf_tables` per-rule packet and byte counters |
| `clear firewall port-knocking [profile]` | Immediately revokes active port-knocking allowlist entries |
| `clear system auth-lockouts [<ip>]` | Clears SSH/API authentication IP lockouts |
| `clear log` | Empties the in-memory syslog ring buffer |
| `passwd <new-password>` | Rotates the current user's password (minimum 8 characters) |
| `backup config <url\|file> [passphrase ...]` | Exports running config locally or to HTTPS/WebDAV (encrypted when `passphrase` is given) |
| `restore config <url\|file> [passphrase ...]` | Restores, commits, reconciles, and saves a config backup |
| `update system image <url\|file> [...]` | Flashes a signed A/B `.tar.gz` OS upgrade bundle to the inactive slot |
| `generate wireguard keypair` | Generates a fresh X25519 private/public keypair |
| `reboot` / `poweroff` | Syncs filesystems and reboots or powers off the router |
