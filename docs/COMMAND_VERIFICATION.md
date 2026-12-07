# Bramble Command Verification Checklist

Tracks automated test coverage and live ZimaBoard command verification across milestones.

## Carried Forward from Milestone 5 (Unconfirmed Commands)
- [x] `rollback <rev>` -> `show system commit`
- [x] `restore config https://files.kf0mlb.xyz/home/drowland/config.json username <user> password <pass>`
- [ ] `speedtest server port 5201` + `speedtest client 10.10.1.1 port 5201 seconds 5`
- [x] DHCP static mapping (`set service dhcp-server network ... static-mapping <name> mac/ip`)
- [x] Local DHCP hostname DNS lookup (`nslookup <lease-hostname> 10.10.1.1`)
- [x] Deletion/cleanup paths (`delete firewall geoip`, `delete firewall policy ... rule ...`)

## 1. Firewall Hit Counters (`show firewall statistics`) & Per-Rule Logging (`log enable`)
- [x] `set firewall policy from lan to local rule 40 log enable` + `commit`
- [x] `show firewall statistics` (verify packet/byte counters increment on matching traffic)
- [x] `show log` / syslog (verified `show log` output; `nf_tables` `log enable` kernel `kmsg` forwarding optional)

## 2. DNS-Level Blocklists / RPZ Sinkhole
- **Unit Tests:** `[x]` `dns_blocklist_config_and_render`, `dns_blocklist_parses_hosts_adblock_rpz_and_sinkholes`
- **Hardware / Live Commands:**
  - [x] `set service dns-forwarder block-domain ads.example.com` + `commit`
  - [x] `show dns blocklist` (verify domain count)
  - [x] From LAN client: `nslookup ads.example.com 10.10.1.1` (verify `0.0.0.0` sinkhole response & `Blocked queries` increment)
  - [ ] Optional: `set service dns-forwarder blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` + `commit`

## 3. External Dynamic Lists (EDLs) as Policy Objects
- **Unit Tests:** `[x]` `firewall_edl_config_and_render`, `edl_parses_spamhaus_and_host_lists`
- **Hardware / Live Commands:**
  - [x] `set firewall edl spamhaus url https://www.spamhaus.org/drop/drop.txt`
  - [x] `set firewall policy from wan to local rule 10 action drop` + `set firewall policy from wan to local rule 10 source edl spamhaus` + `commit`
  - [x] `show firewall edl` (verify loaded CIDR/IP counts and refresh timestamp)

## 4. GeoIP / ASN-Based Policy Objects
- **Unit Tests:** `[x]` `firewall_geoip_config_and_render`, `geoip_parses_ripe_asn_json`
- **Hardware / Live Commands:**
  - [x] `set firewall geoip block_kp country KP`
  - [x] `set firewall policy from wan to local rule 20 action drop` + `set firewall policy from wan to local rule 20 source geoip block_kp` + `commit`
  - [x] `show firewall geoip` (verify loaded prefix count and refresh timestamp)

## 5. Rate-Limiting, SYN-Flood & WAN Bogon/Martian Protection Presets
- **Unit Tests:** `[x]` `firewall_presets_and_rate_limit_config_render`
- **Hardware / Live Commands:**
  - [x] `set firewall syn-flood-protection enable` + `commit`
  - [x] `set firewall policy from lan to local rule 40 limit 50/sec` + `commit`
  - [x] Verify with `show firewall statistics` (and note: keep `wan-bogon-protection` disabled on lab `172.27.255.x` WAN, or test temporarily on a non-RFC1918 WAN)

## 6. Dynamic DNS (DDNS) Client
- **Unit Tests:** `[x]` `service_ddns_config_and_render`, `formats_generic_ddns_urls`
- **Hardware / Live Commands:**
  - [ ] `set service ddns <name> provider <cloudflare|duckdns|generic>` + `hostname` + `token` + `commit`
  - [ ] `show ddns` (verify detected public IP and update timestamp)

## 7. NetFlow / IPFIX Flow Export
- **Unit Tests:** `[x]` `service_netflow_config_and_render`, `parses_conntrack_and_encodes_v5_and_ipfix`
- **Hardware / Live Commands:**
  - [ ] `set service netflow collector <lan-host>:2055` + `set service netflow version ipfix` + `commit`
  - [ ] `show netflow` (verify exported flow and packet counts increment)

## 8. Operational CLI & UX
- [x] `clear log`
- [x] `clear firewall statistics`
- [x] `clear dhcp leases` & `clear dhcp leases <ip>`
- [x] Console `-- More --` pager (`show configuration`)
- [x] Console operational `exit` (screen clear + logout to `bramble login:`)
- [ ] `?` parameter help (`speedtest ?`, `speedtest wan ?`, `clear ?`, `ping ?`, `rollback ?`)
- [ ] Scoped `delete` on DHCP static-mapping field (`delete mac` preserves network)
- [ ] Login banners (`set system login banner pre-login | motd | post-login <text>`)

## 9. Milestone 7 (`0.7.0`) — Performance & Multi-WAN
- [x] `nf_tables` flowtable offload (`set firewall flowtable-offload software|hardware`)
- [x] SQM/CAKE QoS (`set service qos interface eth0 download 300` / `upload 50` + `show qos`)
- [x] 802.1Q VLANs (`set interfaces ethernet eth0 vif 201 address dhcp`)
- [ ] LACP bonding (`set interfaces bonding bond0 mode 802.3ad` + `member` + `lacp-rate` + `vif`)
- [ ] Layer-2 bridging (`set interfaces bridge br0 stp true` + `member` + `address`)
- [ ] PPPoE client (`set interfaces ethernet eth0 vif 201 pppoe 0 user-id ... password ...`)
- [ ] DNAT & Hairpin NAT (`set nat destination rule ... hairpin true` + `set firewall policy from wan to lan ...`)
- [x] Per-host HTB/FQ-CoDel & bandwidth accounting (`set service qos interface eth1 host ...` + `show bandwidth`)
- [ ] Dual-WAN failover & PBR (`set routing table 20 ...`, `set routing policy rule 10 ...`, `set routing wan-failover ...`, `show wan-failover`)
- [ ] VRRP HA (`set service vrrp group lan1 ...`, `show vrrp`)

## 10. Milestone 8 (`0.8.0`) — VPN, Dynamic Routing & Telemetry
- [ ] WireGuard (`generate wireguard keypair`, `set interfaces wireguard wg0 ...`, `show wireguard`)
- [ ] IPsec (`set vpn ipsec ...`, `show vpn ipsec sa`, `show vpn ipsec status`)
- [ ] SNMPv2c/v3 & Prometheus (`set service snmp ...`, `set service metrics enable true`, `show snmp`, `show metrics`)
- [ ] mDNS / SSDP reflector (`set service mdns repeater interface ...`, `set service ssdp-relay interface ...`, `show mdns`, `show ssdp`)
- [ ] Dynamic routing, ECMP & IPv6 (`set routing bgp ...`, `set routing ospf ...`, `set routing rip ...`, `set routing ecmp ...`, `set routing ipv6 ...`, `show bgp`, `show ospf`, `show rip`, `show ecmp`)

## 11. Milestone 9 (`0.9.0`) — REST & WebSocket API
- [ ] Management API (`set service api enable true`, `show api`, `POST /api/v1/auth/login`, `GET /api/v1/config`, `GET /api/v1/ws`)

## 12. Security Hardening Pass
- **Unit Tests:** `[x]` `expand_protocols_covers_schema_values`, `port_variants_yields_one_none_when_empty`, `protocol_and_port_product_is_the_rule_count`, `redacted_config_drops_every_stored_credential`, `diff_reports_credential_changes_without_printing_them`, `show_commands_redacts_but_keeps_structure`, `user_levels_round_trip_and_keep_an_admin`, `commit_rejects_a_config_with_no_admin_user`, `read_only_shell_can_show_but_not_configure`, `operator_shell_can_clear_but_not_configure`, `admin_shell_is_unrestricted`, `api_route_levels_default_to_admin_for_writes`, `rip_next_hop_and_metric_rules`, upgrade-bundle verification cases
- **Hardware / Live Commands:**
  - [ ] UDP port matching: `set firewall policy from lan to local rule 30 protocol udp` + `destination port 53` + `commit`, then `nslookup example.com 10.10.1.1` from a LAN client
  - [ ] Port range: `set firewall policy from lan to wan rule 40 protocol tcp` + `destination port 8000-8010` + `commit`, verify `nft list ruleset` shows a `>=`/`<=` pair
  - [ ] `tcp_udp` expansion: `set ... protocol tcp_udp` + two destination ports, verify four rules are emitted
  - [ ] Port with no protocol is refused: `set ... destination port 53` with no `protocol` + `commit` must fail with a clear message
  - [ ] Privilege levels: `set system login user noc level operator` + `commit`, SSH in as `noc`, confirm `configure` is denied and `show`/`clear` work
  - [ ] Read-only: `set system login user viewer level read-only`, confirm `clear log` and `reboot` are denied
  - [ ] Last-admin guard: `set system login user admin level read-only` + `commit` must fail
  - [ ] API 403: log in as `viewer`, `POST /api/v1/config/set` must return `403`
  - [ ] Redaction: `GET /api/v1/config` must contain no WireGuard private key or password hash; `show configuration commands` must show `password "<redacted>"`
  - [ ] Upgrade pinning: `update system image <url> sha256 <wrong-digest>` must fail; with the correct digest must succeed
  - [ ] Insecure transport: `update system image http://...` must be refused without `allow-insecure-transport`
  - [ ] Bundle without a manifest digest must be refused
  - [ ] RIP installation: `show routes` must list RIP-learned prefixes with proto `rip` after a neighbour advertises them
  - [ ] IPv6 stub honesty: configure `routing ipv6 ra`, confirm `show log` carries a `warning` naming the interface and no success banner

## 13. Silent No-Op Sweep (configuration that was accepted and ignored)
- **Unit Tests:** `[x]` `a_rule_without_group_references_is_passed_through_unchanged`, `an_address_group_becomes_one_rule_per_member`, `groups_on_both_endpoints_yield_the_cartesian_product`, `a_port_group_lengthens_the_port_list_instead_of_duplicating_the_rule`, `an_unknown_group_keeps_the_literal_so_the_backend_fails_loudly`, `firewall_groups_commit_and_render`, `commit_rejects_a_reference_to_an_undefined_firewall_group`, `commit_rejects_an_empty_or_nested_firewall_group`, `commit_rejects_ipsec_settings_that_are_not_implemented`, `ipsec_defaults_describe_the_implementation`, `peer_auth_accepts_a_correctly_signed_psk`, `peer_auth_rejects_a_peer_that_does_not_know_the_psk`, `peer_auth_rejects_an_identity_that_is_not_the_configured_remote_id`, `peer_auth_accepts_the_configured_remote_id`, `peer_auth_rejects_a_message_with_no_auth_payload`, `constant_time_eq_agrees_with_slice_equality`, `ike_sa_proposal_carries_the_group_the_key_exchange_performs`
- **Hardware / Live Commands:**
  - [ ] Address group: `set firewall group address-group servers address 10.10.1.20` (×2 members) + a rule with `destination address @servers` + `commit`, then `nft list ruleset` must show one rule per member under the same counter
  - [ ] Port group: `set firewall group port-group web port 80` / `port 443` + a rule with `destination port @web`, verify two rules and that traffic to both ports matches
  - [ ] Undefined group: a rule referencing `@nosuchgroup` must fail at `commit` naming the group, and the running ruleset must be untouched
  - [ ] Nested group: `set firewall group address-group outer address @inner` + `commit` must fail
  - [ ] NAT group reference: `set nat source rule 100 source address @servers` + `commit` must fail
  - [ ] IPsec peer AUTH: point a peer at this box with the **wrong** PSK; `show vpn ipsec sa` must stay empty and `show log` must carry an auth-failure line. With the correct PSK the SA must appear
  - [ ] IPsec `remote-id`: set `authentication remote-id` to an identity the peer does not present; the tunnel must not establish
  - [ ] IPsec refusals: `dh-group 14`, `key-exchange ikev1`, `pfs dh-group14`, and a second `proposal` must each be refused, the first three at `set` and the last at `commit`
  - [ ] Existing config upgrade: a saved configuration using `dh-group 14` / `pfs dh-group14` must fail to load with a message naming the setting
  - [ ] eBGP multihop: `set routing bgp <asn> neighbor <ip> ebgp-multihop 4` to a neighbour two hops away; the session must establish, and `ss -tn` / a capture must show TTL 4 on the outgoing SYN
  - [ ] SNMPv3 level enforcement: with a user configured `auth` + `privacy`, an `snmpget -l noAuthNoPriv -u <user>` must get no response and increment the auth-failure counter; `-l authPriv` with the right keys must succeed

## 14. OSPF Interface Selection
- **Unit Tests:** `[x]` `a_static_address_inside_the_area_network_enables_the_interface`, `a_dhcp_interface_is_enabled_from_its_runtime_address`, `a_runtime_address_outside_the_area_network_does_not_enable_the_interface`, `vlan_bonding_and_bridge_interfaces_are_eligible`, `a_disabled_interface_or_vif_is_skipped`, `an_interface_is_enabled_once_even_when_matched_twice`, `wireguard_interfaces_are_not_eligible`, `the_enabled_set_changes_only_when_an_address_appears_or_moves`, `dropping_an_interface_forgets_its_neighbours_and_their_routes`
- **Hardware / Live Commands:**
  - [ ] Startup line names the interfaces: `show log | match ospf` must read `OSPFv2 daemon started (router-id <id>) on <if>(<ip>/<len>)...`, not just a count
  - [ ] DHCP interface: with `set interfaces ethernet eth0 address dhcp` and an `area 0.0.0.0 network <lease subnet>`, eth0 must appear in that startup line once the lease is held
  - [ ] VLAN interface: `set interfaces ethernet eth0 vif 201 address <ip>/<len>` + a matching network statement must enable `eth0.201`
  - [x] Adjacency on a shared segment: four VMs on one switch in one subnet, `show ospf` must list the other three as neighbours on each — confirmed 2026-12-04, all three `Full` in area 0.0.0.0
  - [x] Routes install: `show routes` must list the other routers' stub networks with proto `ospf` — confirmed 2026-12-04, `10.10.{1,2,4}.0/24` learned via eth0
  - [ ] Multicast binding: with two OSPF interfaces, `tcpdump -i <each> proto 89` must show hellos egressing **both**, not only the one the 224.0.0.5 route selects
  - [ ] No duplicate hellos: with a static address also present in the kernel, `tcpdump` must show one hello per interval per interface, not two
  - [ ] Late DHCP lease: boot with the DHCP server unavailable, confirm the "no local interface address matches" warning, then start the server — within ~15s `show log` must carry `OSPFv2 interfaces changed ... now on <if>` and `show ospf` must populate, with no restart
  - [ ] Address removed: `delete interfaces ethernet <if> address <ip>/<len>` + `commit` — the neighbours on that interface must leave `show ospf` and their routes must leave `show routes`
  - [ ] No churn in steady state: `show log | match ospf` must not repeat the interface line every 15 seconds

## 15. Operational `?` Help and Tab Completion
The console completer and the SSH line editor each carried their own copy of the completion table
and had drifted apart; both now read one table (`static_completions`), and `?` was brought back
into step with what the `exec_*` handlers actually accept.

- **Unit Tests:** `[x]` `every_completion_candidate_is_described_by_contextual_help`,
  `update_image_help_and_completion_list_the_optional_modifiers`,
  `monitor_traffic_completes_its_filter_keywords`,
  `do_prefix_reuses_operational_contextual_help`,
  `operational_help_matches_what_the_handlers_accept`
- **Hardware / Live Commands:** run each pair on the console **and** over SSH; the two must agree.
  - [ ] `update system image <url> ?` must list `sha256` and `allow-insecure-transport`; `<TAB>` in the same position must offer both
  - [ ] `update system image <url> sha256 ?` must ask for `<digest>` only, and `<TAB>` must offer nothing
  - [ ] `show ?` must list `bandwidth`, `wan-failover`, `vrrp`, `dns` and `vpn`, and `<TAB>` must complete each
  - [ ] `show vpn ipsec ?` and `show bandwidth ?` must list their sub-options
  - [ ] `monitor traffic eth0 ?` must list `tcp`, `udp`, `icmp`, `arp`, `port`, `host`
  - [ ] `generate ?` and `generate wireguard ?` must list `wireguard` / `keypair`
  - [ ] `ping <host> ?` must list `-c`
  - [ ] In configuration mode, `do show system ?` must give the same output as `show system ?` in operational mode
  - [ ] Over SSH, `speedtest wan <TAB>` must offer `size` and `parallel`, and `clear dhcp leases <TAB>` must offer `all` (both previously completed on the console only)
  - [ ] `clear bandwidth <TAB>` must offer nothing — `clear` has no `bandwidth` sub-command
  - [ ] `help` must list every `show` sub-command the handler accepts, and must not claim `curly` is a `show configuration` format

## 16. `speedtest wan` Measurement
The download clock used to start in the parent thread the moment the barrier released, so DNS,
the TCP handshake and the TLS handshake were all billed to the transfer. The upload figure was
the constant the worker had been handed, not bytes anyone observed, and its clock ran until the
server had replied. Each stream now times only its own body transfer, and the upload body goes
through a counting reader.

- **Unit Tests:** `[x]` `parallel_spans_aggregate_over_the_whole_transfer_window`,
  `a_span_covers_only_the_marked_window`,
  `spans_that_never_moved_report_no_time_instead_of_dividing_by_zero`,
  `the_upload_payload_counts_and_times_what_was_actually_read`,
  `the_upload_payload_sends_exactly_the_requested_bytes`
- **Hardware / Live Commands:**
  - [ ] Download figure rises: on the same link, `speedtest wan` must report a higher download than 0.10.0 did, by roughly the handshake time as a fraction of the run — the gap should widen as `size` shrinks
  - [ ] Sanity against a known link: on a connection whose rate is known from the ISP or a second tool, download must land within ~10% rather than consistently low
  - [ ] Latency line: must carry a separate `connect` figure, and `avg`/`min`/`max` must now sit close together instead of `max` being an outlier
  - [ ] Upload figure rises and the byte count matches: `Upload: … (N MB …)` must equal `per_stream_up_mb × streams`, and the rate must exceed what 0.10.0 reported on the same link
  - [ ] Upload against a slow uplink: on a link slower than ~10 Mbps, the reported upload must not collapse toward zero the way it did when the server's response was inside the window
  - [ ] Memory: `speedtest wan size 1520 parallel 16` must not grow RSS by hundreds of MB — the payload is now a 64 KB chunk a stream, not the whole body
  - [ ] `tcpdump`/counter cross-check: bytes on the WAN interface during the download phase must be close to the reported MB, not ~1000× smaller (which would mean a compressed body was being counted after decompression)

## 17. Milestone 12 — Enterprise Routing, HA & Observability
- **Unit Tests:** `[x]` `tunnel_set_validate_render_and_delete`, `acme_set_validate_render_and_delete`, `jwk_thumbprint_and_jws_es256_sign_verify`, `csr_der_encodes_san_domains_and_verifies_signature`, `pcap_writer_emits_valid_libpcap_header_and_packet_records`, `traffic_history_computes_rx_tx_bps_and_bounds_samples`, `ospfv3_and_mpbgp_v6_set_validate_render_and_delete`, `ospfv3_hello_codec_and_ipv6_pseudo_checksum`, `ospfv3_intra_area_prefix_and_spf_computes_v6_routes`, `mp_bgp_ipv6_capability_and_mp_reach_unreach_roundtrip`, `multicast_set_validate_render_and_delete`, `igmp_v2_v3_codec_and_checksum`, `pim_sm_hello_and_join_prune_codec`, `multicast_table_tracks_downstream_groups_and_upstream_vif`
- **Hardware / Live Commands:**
  - [ ] Conntrack sync (`set service conntrack-sync ...`, `show conntrack-sync`)
  - [ ] ACME TLS (`set service api acme enable true`, `set service api acme domain ...`, `show acme`, `GET /api/v1/acme`, `POST /api/v1/acme/renew`)
  - [ ] FQDN & Schedule firewall objects (`set firewall group fqdn-group ...`, `set firewall schedule ...`)
  - [ ] BFD & BGP policy (`set routing bfd peer ...`, `set routing prefix-list ...`, `set routing route-map ...`, `show bfd`)
  - [ ] Overlay tunnels (`set interfaces tunnel tun0 encapsulation gre|vti|vxlan ...`)
  - [ ] Web UI `.pcap` export & time-series graphs (`GET /api/v1/traffic/history`, `POST /api/v1/diag/pcap`)
  - [ ] IPv6 dynamic routing (`set routing ospfv3 ...`, `set routing bgp <asn> ipv6-network ...`, `show ospfv3`)
  - [ ] Multicast routing (`set routing igmp-proxy ...`, `set routing pim ...`, `show multicast`)

## 17. Defects Found Reviewing 0.10.1 → 0.11.6
Each item below is a current defect, not a regression test for a fix. Re-run these after the fix lands.

### 17.1 `render_curly` repeats BFD / prefix-list / route-map blocks — FIXED
`render_curly` emitted the `bfd`, `prefix-list` and `route-map` blocks four times — inside `firewall { }`,
`routing { }`, `service { }` and `vpn { }`. Only the `routing` copy belonged. `render_commands` and
`render_json` were always correct. `7bf1bd8` removed one of five copies; the remaining three strays are
now gone. Removing them exposed a second defect in the same gate: `has_dyn` never tested
`routing.bfd.peer`, `routing.prefix_list` or `routing.route_map`, so a config carrying only those objects
rendered no `routing` block at all. Both are covered by
`bramble-config::tests::routing_policy_blocks_render_exactly_once`.

- [ ] With one BFD peer, one prefix-list and one route-map configured, `show configuration` prints each block exactly once, under `routing`
- [ ] The same blocks do not appear under `firewall`, `service` or `vpn`
- [ ] `compare` after changing an unrelated setting does not show the duplicated blocks
- [ ] `show configuration commands | match "bfd peer"` prints one line per peer (was already correct — confirm it stays so)
- [ ] With a BFD peer and no other routing config, `show configuration` still prints a `routing { }` block containing it

### 17.2 Per-tunnel `esp-group` is accepted and ignored
`ipsec.rs` resolves the ESP group once per peer from `default-esp-group`, before iterating tunnels, so
`vpn ipsec site-to-site peer <ip> tunnel <id> esp-group <name>` changes nothing.

- [ ] Configure a peer whose `default-esp-group` uses `aes128`/`sha1` and a tunnel overriding it to `aes256`/`sha256`; the installed SA must use the tunnel's group
- [ ] `show vpn ipsec sa` must report the per-tunnel algorithms, not the peer default
- [ ] Two tunnels to one peer with different `esp-group` values must install two SAs with different algorithms
- [ ] Unit test to add: assert the resolved ESP proposal for a tunnel with an override differs from the peer default

### 17.3 `routing ospfv3 default-information originate` is accepted and ignored
Declared on `Ospfv3Config`, never read by `ospfv3.rs`.

- [ ] With the flag set and a default route present, an OSPFv3 neighbour must receive a default route
- [ ] Unit test to add: assert `Ospfv3Config::default_information_originate` is read on the OSPFv3 path

### 17.4 `scripts/check_schema_readers.py` does not deliver its guarantee
The check matches field **names** across the whole reader corpus rather than fields on a given struct, and
counts any `name,` or `name}` as a read. `default_information_originate` is declared on three structs and
read on two, and the check still reports all 256 fields covered.

- [ ] Make the check struct-aware, or at minimum fail when a field name is declared on more structs than it has distinct reader receivers
- [ ] After tightening it, re-run against 0.11.6 and triage every new failure before merging the stricter version
- [ ] Confirm it fails on a deliberately orphaned field added to one struct whose name exists elsewhere

### 17.5 OSPFv3 interface binding and Interface ID
- [ ] Interfaces are joined once before the main loop; add an interface after `brambled` starts and confirm it is never used, then confirm the fix picks it up within one re-scan interval
- [ ] Every Hello carries `interface_id: 1`; with two OSPFv3 interfaces toward one neighbour, confirm the collision, then confirm unique IDs after the fix
- [ ] OSPFv2's 15-second re-scan is the model to follow

### 17.6 ACME state is not persistent and keys are world-readable
`state_dir` defaults to `/var/lib/bramble/acme` on the initramfs tmpfs; only `/config` persists.

- [ ] Issue a staging certificate, reboot, and confirm a *new* account key and certificate are created rather than the cached pair being loaded
- [ ] Set `state-dir /config/acme`, reboot, and confirm `loaded cached ACME certificate` appears in the log
- [ ] `ls -l` the state directory: `account.pkcs8` and `key.pem` must not be world-readable
- [ ] Count issuances against Let's Encrypt's 5-per-week duplicate-certificate limit before testing on a real domain; use `staging true`

### 17.7 Conntrack sync is unauthenticated
No HMAC, no encryption, and received entries are injected into the kernel conntrack table.

- [ ] From a third host on the sync interface, send a crafted update and confirm it is accepted (demonstrates the exposure)
- [ ] Confirm the documented mitigation works: sync on a dedicated point-to-point link with a firewall rule permitting the port only from the peer address

### 17.8 FQDN objects are IPv4-only
The resolver keeps `A` records and discards `AAAA`.

- [ ] A rule naming an IPv6-only host must be confirmed never to match
- [ ] A dual-stack host must be confirmed to match on IPv4 only, leaving the v6 path of that rule unfiltered
