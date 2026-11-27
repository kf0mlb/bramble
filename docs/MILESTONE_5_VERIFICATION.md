# Milestone 5 (`0.5.0`) Verification Checklist

Tracks automated test coverage and live ZimaBoard / SSH hardware verification for every Milestone 5 feature and command before tagging `v0.5.0`.

## 1. NTP Client & Timezone (`system ntp`, `system time-zone`)
- **Unit Tests:** `[x]` `system_time_zone_validates_and_renders_commands`, `show_date_and_show_ntp_reflect_config`, `sntp_request_and_reply_parsing`
- **Hardware / Live Commands:**
  - [ ] `set system time-zone America/<Tab>` (verify IANA `<Tab>` completion in console & SSH)
  - [ ] `set system time-zone America/Chicago` + `commit`
  - [ ] `set system ntp server pool.ntp.org` + `commit`
  - [ ] `show date` (verify local time matches `America/Chicago` and UTC is accurate)
  - [ ] `show ntp` (verify `Status: synchronized`, `Active server`, `Last sync`, `Last offset`)
  - [ ] `show configuration commands` (verify `set system time-zone` and `set system ntp server` appear)
  - [ ] `delete system time-zone` + `commit` -> `show date` falls back to `UTC (default)`

## 2. Ordered Multi-Upstream DNS Forwarder Failover
- **Unit Tests:** `[x]` `dns_forwarder_upstream_supports_comma_and_space_lists_in_order`, `dns_forwarder_fails_over_in_priority_order`
- **Hardware / Live Commands:**
  - [ ] `set service dns-forwarder upstream 192.0.2.1,1.1.1.1` (or `192.0.2.1 1.1.1.1`) + `commit` (unreachable primary followed by working secondary)
  - [ ] From LAN client: `nslookup example.com 10.10.1.1` (verify resolution succeeds via failover to `1.1.1.1`)
  - [ ] `delete service dns-forwarder upstream 192.0.2.1` + `commit`
  - [ ] Verify DHCP-registered local hostname still resolves directly without hitting upstream

## 3. Syslog Forwarding (RFC 5424) & Ring-Buffer Viewer (`show log`)
- **Unit Tests:** `[x]` `system_syslog_config_and_render`, `syslog_ring_buffer_evicts_oldest_and_formats_rfc5424`
- **Hardware / Live Commands:**
  - [ ] `show log` (verify startup/reconcile/NTP entries appear with local timezone timestamps)
  - [ ] `show log 5` (verify line-count limiting)
  - [ ] `set system syslog host <lan-client-ip> port 514` + `set system syslog host <lan-client-ip> level info` + `commit`
  - [ ] Trigger a log event (e.g. `commit` or NTP sync) and verify RFC 5424 UDP packet arrives on `<lan-client-ip>:514`
  - [ ] `delete system syslog host <lan-client-ip>` + `commit`

## 4. SSH Public-Key Authentication (`system login user <name> ssh-key`)
- **Unit Tests:** `[x]` `system_login_user_hashes_and_verifies_password`, `public_key_matches_authorized_openssh_entry`
- **Hardware / Live Commands:**
  - [ ] `set system login user admin ssh-key ssh-ed25519 <base64> [comment]` (unquoted paste) + `commit`
  - [ ] `show configuration commands` (verify full quoted `ssh-key` line)
  - [ ] From LAN client: `ssh -i ~/.ssh/id_ed25519 admin@10.10.1.1` (connects without password prompt)
  - [ ] `show log` (verify `accepted publickey for user admin` entry)
  - [ ] `delete system login user admin ssh-key ssh-ed25519 <base64> [comment]` + `commit` (verify key login is rejected)

## 5. Upcoming Milestone 5 Features (Pending Implementation)
- [ ] In-place A/B OS image upgrades (`update system image <url|file>`) + automatic rollback (`boot-ok`)
- [ ] System & interface monitoring (`show system status` / live TUI)
- [ ] Live diagnostics (`monitor traffic`, Netwatch link watchdog)
- [ ] Built-in speed / throughput test tool
- [ ] Remote config backup/restore over HTTPS / WebDAV
- [ ] Config commit history & rollback (`show system commit`, `rollback <n>`, `commit-confirm`) — verify/extend existing support

## 5. Past Milestones (0–4) Regression & Unverified Commands
Already verified on ZimaBoard in `0.4.0`:
- [x] UEFI GPT boot, `BRAMBLE_CFG` persistence across `reboot`, `hw-id` MAC pinning
- [x] `show configuration`, `show configuration commands`, `show conntrack`, `ping`
- [x] SSH login (`system login user`), `<Tab>` completion, Up/Down history
- [x] WAN DHCP client, LAN DHCP server, DNS forwarder, `nf_tables` zone firewall + masquerade NAT

Unverified / regression commands to test before `v0.5.0`:
- [ ] `show version`
- [ ] `show interfaces` / `show ip address`
- [ ] `show routes` / `show ip route`
- [ ] `show firewall`
- [ ] `show dhcp leases`
- [ ] `show configuration json`
- [ ] `traceroute <host>`
- [ ] Config workflow: `edit <path>`, `up`, `top`, `compare`, `discard`, `do <cmd> | include <pat>`
- [ ] Safety/rollback workflow: `commit-confirm 1` + `confirm`, `commit-confirm 1` (let expire & verify auto-rollback), `rollback <rev>`
- [ ] File operations: `save <path>`, `load <path>`
- [ ] DHCP static mapping (`set service dhcp-server network ... static-mapping <name> mac/ip`)
- [ ] `poweroff` (clean halt)
