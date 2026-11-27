# Milestone 5 (`0.5.0`) Verification Checklist

Tracks automated test coverage and live ZimaBoard / SSH hardware verification for every Milestone 5 feature and command before tagging `v0.5.0`.

## 1. NTP Client & Timezone (`system ntp`, `system time-zone`)
- **Unit Tests:** `[x]` `system_time_zone_validates_and_renders_commands`, `show_date_and_show_ntp_reflect_config`, `sntp_request_and_reply_parsing`
- **Hardware / Live Commands:**
  - [x] `set system time-zone America/<Tab>` (verified `America/Chicago` & `America/Chihuahua` completion)
  - [x] `set system time-zone America/Chicago` + `commit`
  - [ ] `set system ntp server pool.ntp.org` + `commit`
  - [x] `show date` (verified `2026-11-26 23:01:24 CST (America/Chicago)`)
  - [x] `show ntp` (verified `Status: synchronized`, `Active server: pool.ntp.org`, `Last sync`, `Last offset`)
  - [ ] `show configuration commands` (verify `set system time-zone` and `set system ntp server` appear)
  - [ ] `delete system time-zone` + `commit` -> `show date` falls back to `UTC (default)`

## 2. Ordered Multi-Upstream DNS Forwarder Failover
- **Unit Tests:** `[x]` `dns_forwarder_upstream_supports_comma_and_space_lists_in_order`, `dns_forwarder_fails_over_in_priority_order`
- **Hardware / Live Commands:**
  - [x] `set service dns-forwarder upstream 192.0.2.1 1.1.1.1` + `commit` (unreachable primary followed by working secondary)
  - [x] From LAN client: `nslookup example.com 10.10.1.1` (verified failover resolution)
  - [x] `delete service dns-forwarder upstream` + `set service dns-forwarder upstream 1.1.1.1 8.8.8.8 9.9.9.9` + `commit`
  - [ ] Verify DHCP-registered local hostname still resolves directly without hitting upstream

## 3. Syslog Forwarding (RFC 5424) & Ring-Buffer Viewer (`show log`)
- **Unit Tests:** `[x]` `system_syslog_config_and_render`, `syslog_ring_buffer_evicts_oldest_and_formats_rfc5424`
- **Hardware / Live Commands:**
  - [x] `show log` (verified startup/reconcile/NTP/Netwatch entries with CST timestamps)
  - [x] `show log 5` / `show log 20` (verified line-count limiting)
  - [x] `set system syslog host 10.10.1.100 port 514` + `set system syslog host 10.10.1.100 level info` + `commit`
  - [x] Trigger a log event (`commit` / NTP sync / Netwatch) and verify RFC 5424 UDP packet arrives on `10.10.1.100:514` (verified in Tftpd64)
  - [ ] `delete system syslog host 10.10.1.100` + `commit`

## 4. SSH Public-Key Authentication (`system login user <name> ssh-key`)
- **Unit Tests:** `[x]` `system_login_user_hashes_and_verifies_password`, `public_key_matches_authorized_openssh_entry`
- **Hardware / Live Commands:**
  - [x] `set system login user admin ssh-key ssh-ed25519 <base64>` (unquoted paste) + `commit`
  - [x] `show configuration commands` (verify full quoted `ssh-key` line)
  - [x] From LAN client: `ssh admin@10.10.1.1` (authenticated with public key without password prompt)
  - [ ] `show log` (verify `accepted publickey for user admin` entry)
  - [ ] `delete system login user admin ssh-key ssh-ed25519 <base64> [comment]` + `commit` (verify key login is rejected)

## 5. In-Place A/B OS Image Upgrades (`update system image`) & Boot-OK Rollback
- **Unit Tests:** `[x]` `upgrade_bundle_verifies_sha256_and_renders_grub`, `show_date_and_show_ntp_reflect_config` (`show system image`)
- **Hardware / Live Commands:**
  - [x] `show system image` (verified `Active slot: Slot A (slot_a)` on ZimaBoard)
  - [x] Build bundle via `./image/build_image.sh` (`target/image/bramble-update-x86_64.tar.gz`) and serve over HTTP on LAN
  - [x] `update system image http://10.10.1.100:8000/bramble-update-x86_64.tar.gz` (verified SHA-256 + `Slot B` flash + syslog event)
  - [x] `reboot` -> `show system image` (verified `Active slot: Slot B (slot_b)` and `BRAMBLE_CFG` preserved)
  - [x] `show log` (verify `A/B upgrade confirmed (boot-ok) on Slot B`)

## 6. System & Interface Monitoring (`show system status` & `monitor system`)
- **Unit Tests:** `[x]` `parses_proc_stat_meminfo_and_net_dev`, `renders_status_and_tui_rates`, `show_date_and_show_ntp_reflect_config` (`show system status`)
- **Hardware / Live Commands:**
  - [x] `show system status` (verified CPU%, memory, `/config` + `/` disk usage, 1000M link speed, RX/TX counters)
  - [x] `monitor system` over SSH (verified 1s live refresh, per-core CPU bars, live RX/TX Kbps rates, and clean exit on `q`)

## 7. Live Diagnostics (`monitor traffic` & Netwatch Link Watchdog)
- **Unit Tests:** `[x]` `decodes_ipv4_udp_and_matches_filters`, `service_netwatch_config_and_render`, `netwatch_tracks_up_down_transitions`
- **Hardware / Live Commands:**
  - [x] `monitor traffic eth1 udp port 53` over SSH (verified live DNS packets and clean `q` stop)
  - [x] `set service netwatch host 1.1.1.1 mode icmp interval 5` + `set service netwatch host 1.1.1.1 description Cloudflare` + `commit`
  - [x] `show netwatch` (verified `up`, `12ms` RTT, `3/1`)
  - [x] `show log` (verified `netwatch: host 1.1.1.1 transitioned down -> up (12 ms)`)

## 8. Built-In Speed / Throughput Test Tool (`speedtest`)
- **Unit Tests:** `[x]` `tcp_client_and_server_measure_loopback_throughput`
- **Hardware / Live Commands:**
  - [x] `speedtest wan 10` & `speedtest wan 80 4` from SSH (verified latency, 779.76 Mbps download, 238.38 Mbps single-stream upload)
  - [ ] `speedtest server 5201` on ZimaBoard + `speedtest client 10.10.1.1 5201 5` (or from another host) to verify LAN TCP throughput

## 9. Remote Config Backup & Restore (`backup config` / `restore config`)
- **Unit Tests:** `[x]` `encrypts_and_decrypts_config_backup_roundtrip`, `extracts_url_credentials_and_formats_auth_headers`, `show_date_and_show_ntp_reflect_config` (`backup config` / `restore config`)
- **Hardware / Live Commands:**
  - [x] `backup config /tmp/test-bak.json passphrase mysecret`
  - [x] `restore config /tmp/test-bak.json passphrase wrongsecret` (verified decryption error)
  - [x] `restore config /tmp/test-bak.json passphrase mysecret` (verified clean restore)
  - [x] `backup config https://files.kf0mlb.xyz/home/drowland/config.json username drowland password ...` (verified WebDAV/HTTPS upload)
  - [ ] `restore config https://files.kf0mlb.xyz/...`

## 10. Config Commit History (`show system commit`)
- **Unit Tests:** `[x]` `show_date_and_show_ntp_reflect_config` (`show system commit`)
- **Hardware / Live Commands:**
  - [x] Make a change + `commit` -> `show system commit` (verified revision `1` & CST timestamp)
  - [ ] `rollback <rev>` -> `show system commit` (verify rollback revision recorded)

## 5. Past Milestones (0–4) Regression & Unverified Commands
Already verified on ZimaBoard in `0.4.0`:
- [x] UEFI GPT boot, `BRAMBLE_CFG` persistence across `reboot`, `hw-id` MAC pinning
- [x] `show configuration`, `show configuration commands`, `show conntrack`, `ping`
- [x] SSH login (`system login user`), `<Tab>` completion, Up/Down history
- [x] WAN DHCP client, LAN DHCP server, DNS forwarder, `nf_tables` zone firewall + masquerade NAT

Unverified / regression commands to test before `v0.5.0`:
- [x] `show version`
- [x] `show interfaces` / `show ip address`
- [x] `show routes` / `show ip route`
- [x] `show firewall`
- [x] `show dhcp leases`
- [x] `show configuration json` (`| include host_name`)
- [x] `traceroute 1.1.1.1` (verified 13-hop output in SSH session)
- [x] Config workflow: `edit <path>`, `up`, `top`, `compare`, `discard`, `do <cmd>` (`| include` verified in Batch 1)
- [x] Safety/rollback workflow: `commit-confirm 1` + `confirm`, `commit-confirm 1` (let expire & verified auto-rollback from `name-test#` back to `bramble#`)
- [x] File operations: `save /tmp/saved.json`, `load /tmp/saved.json`
- [ ] DHCP static mapping (`set service dhcp-server network ... static-mapping <name> mac/ip`)
- [x] `poweroff` (clean halt, verified on ZimaBoard)
