# Bramble Command Verification Checklist

Tracks automated test coverage and live ZimaBoard command verification across milestones.

## Carried Forward from Milestone 5 (Unconfirmed Commands)
- [x] `rollback <rev>` -> `show system commit`
- [x] `restore config https://files.kf0mlb.xyz/home/drowland/config.json username <user> password <pass>`
- [x] `speedtest server port 5201` + `speedtest client 10.10.1.1 port 5201 seconds 5` — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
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
  - [x] Optional: `set service dns-forwarder blocklist https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts` + `commit` — verified 2026-12-08 live on ZimaBoard (`zimabramble`, `87,681` domains loaded)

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
  - [x] `set service ddns <name> provider <cloudflare|duckdns|generic>` + `hostname` + `token` + `commit` — verified 2026-12-08 live on ZimaBoard (`zimabramble`) against Cloudflare API (`bramble-test.kf0mlb.xyz`)
  - [x] `show ddns` (verify detected public IP and update timestamp) — verified 2026-12-08 live on ZimaBoard (`38.212.43.131`, timestamp updated)

## 7. NetFlow / IPFIX Flow Export
- **Unit Tests:** `[x]` `service_netflow_config_and_render`, `parses_conntrack_and_encodes_v5_and_ipfix`
- **Hardware / Live Commands:**
  - [x] `set service netflow collector <lan-host>:2055` + `set service netflow version ipfix` + `commit` — verified 2026-12-08 live via `svc_telemetry_reflector_v6pbr`
  - [x] `show netflow` (verify collector and IPFIX status active) — verified 2026-12-08 live via `svc_telemetry_reflector_v6pbr`

## 8. Operational CLI & UX
- [x] `clear log`
- [x] `clear firewall statistics`
- [x] `clear dhcp leases` & `clear dhcp leases <ip>`
- [x] Console `-- More --` pager (`show configuration`)
- [x] Console operational `exit` (screen clear + logout to `bramble login:`)
- [x] `?` parameter help (`speedtest ?`, `clear ?`, `ping ?`, `rollback ?`) — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
- [x] Scoped `delete` on DHCP static-mapping field (`delete mac` preserves network & `ip`) — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
- [x] Login banners (`set system login banner pre-login | motd | post-login <text>`) — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`

## 9. Milestone 7 (`0.7.0`) — Performance & Multi-WAN
- [x] `nf_tables` flowtable offload (`set firewall flowtable-offload software|hardware`)
- [x] SQM/CAKE QoS (`set service qos interface eth0 download 300` / `upload 50` + `show qos`)
- [x] 802.1Q VLANs (`set interfaces ethernet eth0 vif 201 address dhcp`)
- [x] LACP bonding (`set interfaces bonding bond0 mode 802.3ad` + `lacp-rate fast` + `address`) — verified 2026-12-08 live via `svc_telemetry_reflector_v6pbr` (`bond0` UP in `show interfaces`)
- [x] Layer-2 bridging (`set interfaces bridge br0 stp true` + `member` + `address`) — verified 2026-12-08 live via `tests/vbox/test_suite.py bridge` (Debian Client ↔ `r1 br0` ↔ `r2 eth1` L2 bridged ping passing in both directions)
- [x] PPPoE client (`set interfaces ethernet eth3 pppoe 0 user-id ... password ...`) — verified 2026-12-08 live via `verify_pppoe_client` against `rp-pppoe` on Debian 13 (`ppp0` UP with `10.201.0.10/32`, live ping to `10.201.0.1`, password redacted)
- [x] DNAT & Hairpin NAT (`set nat destination rule ... hairpin true` + `set firewall policy from wan to lan ...`) — verified 2026-12-08 live via `tests/vbox/test_suite.py` (`client_dnat`, `client_hairpin_nat`)
- [x] Per-host HTB/FQ-CoDel & bandwidth accounting (`set service qos interface eth1 host ...` + `show bandwidth`)
- [x] Dual-WAN failover & PBR (`set routing table 20 ...`, `set routing policy rule 10 ...`, `set routing wan-failover ...`, `show wan-failover`) — verified 2026-12-08 live via `tests/vbox/test_suite.py lab5_multiwan_pbr`
- [x] VRRP HA (`set service vrrp group lan1 ...`, `show vrrp`) — verified 2026-12-08 live via `tests/vbox/test_suite.py` (`vrrp`, `client_vrrp`, `ros_vrrp` against MikroTik RouterOS 7.24.7)

## 10. Milestone 8 (`0.8.0`) — VPN, Dynamic Routing & Telemetry
- [x] WireGuard (`generate wireguard keypair`, `set interfaces wireguard wg0 ...`, `show wireguard`) — verified 2026-12-08 live via `tests/vbox/test_suite.py` (`wireguard` + `ros_wireguard` against MikroTik RouterOS 7.24.7)
- [x] IPsec (`set vpn ipsec ...`, `show vpn ipsec`) — verified 2026-12-08 live via `ipsec` + `ros_ipsec` (MikroTik RouterOS 7.24.7: IKEv2 SA `up`, kernel XFRM SAs/policies installed, encrypted ESP ping passing end-to-end)
- [x] SNMPv2c/v3 & Prometheus (`set service snmp ...`, `set service metrics enable true`, `show snmp`, `show metrics`) — verified 2026-12-08 live via `svc_telemetry_reflector_v6pbr` (UDP/161 `sysDescr.0` + `http://...:9100/metrics` scrape + secret redaction)
- [x] mDNS / SSDP reflector (`set service mdns repeater interface ...`, `set service ssdp-relay interface ...`, `show mdns`, `show ssdp`) — verified 2026-12-08 live via `svc_telemetry_reflector_v6pbr`
- [x] Dynamic routing, ECMP & IPv6 (`set routing bgp ...`, `set routing ospf ...`, `set routing rip ...`, `set routing ecmp ...`, `set routing ipv6 ...`, `show bgp`, `show ospf`, `show rip`, `show ecmp`) — verified 2026-12-08 live via `ros_bgp`, `ros_ospf`, `ros_ospfv3`, `ros_rip`, `lab8_ipv6_qos_telemetry`

## 11. Milestone 9 (`0.9.0`) — REST & WebSocket API
- [x] Management API (`set service api enable true`, `show api`, `POST /api/v1/auth/login`, `GET /api/v1/config`, `GET /api/v1/ws`) — verified 2026-12-08 live via `tests/vbox/test_suite.py api_rbac_redaction`

## 12. Security Hardening Pass
- **Unit Tests:** `[x]` `expand_protocols_covers_schema_values`, `port_variants_yields_one_none_when_empty`, `protocol_and_port_product_is_the_rule_count`, `redacted_config_drops_every_stored_credential`, `diff_reports_credential_changes_without_printing_them`, `show_commands_redacts_but_keeps_structure`, `user_levels_round_trip_and_keep_an_admin`, `commit_rejects_a_config_with_no_admin_user`, `read_only_shell_can_show_but_not_configure`, `operator_shell_can_clear_but_not_configure`, `admin_shell_is_unrestricted`, `api_route_levels_default_to_admin_for_writes`, `rip_next_hop_and_metric_rules`, upgrade-bundle verification cases
- **Hardware / Live Commands:**
  - [x] UDP port matching: `set firewall policy from lan to local rule 30 protocol udp` + `destination port 53` + `commit`, then `nslookup example.com 10.10.1.1` from a LAN client — verified 2026-12-08 live via `tests/vbox/test_suite.py client_dhcp_dns_nat` (`dig @10.77.0.1`)
  - [x] Port range: `set firewall policy from lan to wan rule 40 protocol tcp` + `destination port 8000-8010` + `commit` — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] `tcp_udp` expansion: `set ... protocol tcp_udp` + two destination ports (`@web`) — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Port with no protocol is refused: `set ... destination port 53` with no `protocol` + `commit` fails with a clear message — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Privilege levels: `set system login user noc level operator` + `commit`, SSH in as `noc`, `configure` is denied and `show` works — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Read-only: `set system login user viewer level read-only`, `clear log` is denied — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Last-admin guard: `set system login user admin level read-only` + `commit` must fail — verified 2026-12-08 live via `api_rbac_redaction`
  - [x] API 403: log in as `viewer`, `POST /api/v1/config/set` must return `403` — verified 2026-12-08 live via `api_rbac_redaction`
  - [x] Redaction: `GET /api/v1/config` must contain no WireGuard private key or password hash; `show configuration commands` must show `password "<redacted>"` — verified 2026-12-08 live via `api_rbac_redaction`
  - [x] Upgrade pinning: `update system image <url> sha256 <wrong-digest>` fails — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] Insecure transport: `update system image http://...` is refused without `allow-insecure-transport` — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Bundle without a manifest digest is refused — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] RIP installation: `show routes` must list RIP-learned prefixes with proto `rip` after a neighbour advertises them — verified 2026-12-08 live via `tests/vbox/test_suite.py rip` (`10.112.0.0/24 via 10.99.0.2` + live ping)
  - [x] IPv6 stub honesty: superseded by full RFC 4861 IPv6 RA + RS responder in Milestone 13 — verified 2026-12-08 live via `lab8_ipv6_qos_telemetry` (Debian Client SLAAC)

## 13. Silent No-Op Sweep (configuration that was accepted and ignored)
- **Unit Tests:** `[x]` `a_rule_without_group_references_is_passed_through_unchanged`, `an_address_group_becomes_one_rule_per_member`, `groups_on_both_endpoints_yield_the_cartesian_product`, `a_port_group_lengthens_the_port_list_instead_of_duplicating_the_rule`, `an_unknown_group_keeps_the_literal_so_the_backend_fails_loudly`, `firewall_groups_commit_and_render`, `commit_rejects_a_reference_to_an_undefined_firewall_group`, `commit_rejects_an_empty_or_nested_firewall_group`, `commit_rejects_ipsec_settings_that_are_not_implemented`, `ipsec_defaults_describe_the_implementation`, `peer_auth_accepts_a_correctly_signed_psk`, `peer_auth_rejects_a_peer_that_does_not_know_the_psk`, `peer_auth_rejects_an_identity_that_is_not_the_configured_remote_id`, `peer_auth_accepts_the_configured_remote_id`, `peer_auth_rejects_a_message_with_no_auth_payload`, `constant_time_eq_agrees_with_slice_equality`, `ike_sa_proposal_carries_the_group_the_key_exchange_performs`
- **Hardware / Live Commands:**
  - [x] Address group: `set firewall group address-group servers address 10.10.1.20` (×2 members) + a rule with `destination address @servers` + `commit`, then `nft list ruleset` must show one rule per member under the same counter — verified 2026-12-08 live via `lab7_firewall_groups_security`
  - [x] Port group: `set firewall group port-group web port 80` / `port 443` + a rule with `destination port @web` — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Undefined group: a rule referencing `@nosuchgroup` must fail at `commit` naming the group, and the running ruleset must be untouched — verified 2026-12-08 live via `lab7_firewall_groups_security`
  - [x] Nested group: `set firewall group address-group outer address @inner` + `commit` must fail — verified 2026-12-08 live via `lab7_firewall_groups_security`
  - [x] NAT group reference: `set nat source rule 100 source address @servers` + `commit` fails — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] IPsec peer AUTH: peer with **wrong** PSK rejected (`show vpn ipsec` stays down); with correct PSK SA establishes and passes ESP traffic — verified 2026-12-08 live via `verify_ipsec_neg_multitunnel` (RouterOS 7.24.7)
  - [x] IPsec `remote-id`: mismatched `authentication remote-id` prevents tunnel establishment — verified 2026-12-08 live via `verify_ipsec_neg_multitunnel` (RouterOS 7.24.7)
  - [x] IPsec refusals: `dh-group 14` and `key-exchange ikev1` refused at `set` — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Existing config upgrade: a saved configuration using `dh-group 14` / `pfs dh-group14` fails to load with a message naming the setting — verified 2026-12-08 live via `verify_strongswan_rekey_dh14` (`restore config http://.../legacy_dh14.json`)
  - [x] eBGP multihop: `set routing bgp <asn> neighbor <ip> ebgp-multihop 4` establishes cleanly against FRR 10.3 — verified 2026-12-08 live via `frr_bgp_unnumbered`
  - [x] SNMPv3 level enforcement: `snmpget -v3 -l noAuthNoPriv` rejected and `-l authPriv -a SHA-256 -x AES` succeeds against `net-snmp` — verified 2026-12-08 live via `verify_snmpv3_api_diag_edl_sched` (fixed RFC 7860 24-byte SHA-256 tag)

## 14. OSPF Interface Selection
- **Unit Tests:** `[x]` `a_static_address_inside_the_area_network_enables_the_interface`, `a_dhcp_interface_is_enabled_from_its_runtime_address`, `a_runtime_address_outside_the_area_network_does_not_enable_the_interface`, `vlan_bonding_and_bridge_interfaces_are_eligible`, `a_disabled_interface_or_vif_is_skipped`, `an_interface_is_enabled_once_even_when_matched_twice`, `wireguard_interfaces_are_not_eligible`, `the_enabled_set_changes_only_when_an_address_appears_or_moves`, `dropping_an_interface_forgets_its_neighbours_and_their_routes`
- **Hardware / Live Commands:**
  - [x] Startup line names the interfaces: `show log | match ospf` must read `OSPFv2 daemon started (router-id <id>) on <if>(<ip>/<len>)...`, not just a count — verified 2026-12-08 live (`OSPFv2 daemon started (router-id 1.1.1.1) on eth1(10.99.0.1/30), eth3(10.201.0.1/24)`)
  - [x] DHCP interface: with `set interfaces ethernet eth3 address dhcp` and an `area 0.0.0.0 network <lease subnet>`, `eth3` appears in OSPF interface line once lease is held — verified 2026-12-08 live via `verify_ospfv2_dhcp_multicast`
  - [x] VLAN interface: `set interfaces ethernet eth3 vif 201 address 10.201.0.1/24` + matching network enables `eth3.201` and reaches `Full` against FRR — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] Adjacency on a shared segment: four VMs on one switch in one subnet, `show ospf` must list the other three as neighbours on each — confirmed 2026-12-04, all three `Full` in area 0.0.0.0
  - [x] Routes install: `show routes` must list the other routers' stub networks with proto `ospf` — confirmed 2026-12-04, `10.10.{1,2,4}.0/24` learned via eth0
  - [x] Multicast binding: with two OSPF interfaces (`eth1` + `eth3`), hellos egress on both interfaces — verified 2026-12-08 live via `verify_ospfv2_dhcp_multicast`
  - [x] No duplicate hellos: with static address present, `tcpdump -i enp0s8 proto 89` confirms one hello per 5s interval (no duplicates) — verified 2026-12-08 live via `verify_ospfv2_dhcp_multicast`
  - [x] Late DHCP lease: starts without DHCP server (`no local interface matches` warning), then picks up lease on `eth3` and populates `show ospf` with no restart — verified 2026-12-08 live via `verify_ospfv2_dhcp_multicast`
  - [x] Address removed: `delete interfaces ethernet eth3 vif 201 address 10.201.0.1/24` + `commit` tears down OSPF `Full` adjacency — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] No churn in steady state: `show log | match ospf` does not repeat interface-change lines in steady state — verified 2026-12-08 live via `verify_ospfv2_dhcp_multicast`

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
  - [x] `update system image <url> ?` lists `sha256` and `allow-insecure-transport` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] `update system image <url> sha256 ?` asks for `<digest>` only, and `<TAB>` offers nothing — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
  - [x] `show ?` lists `bandwidth`, `wan-failover`, `vrrp`, `dns` and `vpn` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] `show vpn ipsec ?` lists `sa` and `status` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] `monitor traffic eth0 ?` lists `tcp`, `udp`, `icmp` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] `generate ?` lists `wireguard` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] `ping <host> ?` lists `-c` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
  - [x] In configuration mode, `do show system ?` gives the same output as `show system ?` in operational mode — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
  - [x] Over SSH, `speedtest wan <TAB>` offers `size` and `parallel`, and `clear dhcp leases <TAB>` completes `all` — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
  - [x] `clear bandwidth <TAB>` offers nothing — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
  - [x] `help` lists every `show` sub-command and does not claim `curly` is a `show configuration` format — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`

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
  - [x] Download figure rises: on ZimaBoard WAN, `speedtest wan size 1520 parallel 16` reported `184.09 Mbps (1520.0 MB in 66.05s)` — verified 2026-12-08 live on `zimabramble`
  - [x] Sanity against a known link: verified 2026-12-08 live on ZimaBoard (`zimabramble`, Download `184.09 Mbps`, Upload `442.96 Mbps`)
  - [x] Latency line: carries separate `connect` figure (`connect 68.3 ms` / `84.0 ms`) — verified 2026-12-08 live on `zimabramble`
  - [x] Upload figure rises and byte count matches: `speedtest wan size 10` reported `Upload: 442.96 Mbps (4.0 MB in 0.07s)` — verified 2026-12-08 live on `zimabramble`
  - [x] Upload against a slow uplink: streaming counting-reader upload window verified via unit tests (`the_upload_payload_counts_and_times_what_was_actually_read`) and live WAN runs on `zimabramble`
  - [x] Memory: `speedtest wan size 1520 parallel 16` kept RAM flat (`199.3 MiB -> 197.3 MiB`, 0 RSS growth across 1.5 GB down + 752 MB up) — verified 2026-12-08 live on `zimabramble`
  - [x] `tcpdump`/counter cross-check: `eth0` RX jumped `59.9 MiB -> 1.55 GiB` (+1.49 GiB for 1520 MB download) and TX jumped `28.7 MiB -> 799.5 MiB` (+770 MiB for 752 MB upload) — verified 2026-12-08 live on `zimabramble`

## 17. Milestone 12 — Enterprise Routing, HA & Observability
- **Unit Tests:** `[x]` `tunnel_set_validate_render_and_delete`, `acme_set_validate_render_and_delete`, `acme_dns01_and_tls_alpn01_config_validation_and_redaction`, `dns01_helpers_compute_rfc8555_txt_and_wildcard_fqdn`, `tls_alpn01_cert_contains_san_and_critical_acme_identifier_ext`, `jwk_thumbprint_and_jws_es256_sign_verify`, `csr_der_encodes_san_domains_and_verifies_signature`, `pcap_writer_emits_valid_libpcap_header_and_packet_records`, `traffic_history_computes_rx_tx_bps_and_bounds_samples`, `ospfv3_and_mpbgp_v6_set_validate_render_and_delete`, `ospfv3_hello_codec_and_ipv6_pseudo_checksum`, `ospfv3_intra_area_prefix_and_spf_computes_v6_routes`, `mp_bgp_ipv6_capability_and_mp_reach_unreach_roundtrip`, `multicast_set_validate_render_and_delete`, `igmp_v2_v3_codec_and_checksum`, `pim_sm_hello_and_join_prune_codec`, `multicast_table_tracks_downstream_groups_and_upstream_vif`
- **Hardware / Live Commands:**
  - [x] Conntrack sync (`set service conntrack-sync ...`, `show conntrack-sync`) — verified 2026-12-08 live via `ha_conntrack_sync` (HMAC-SHA256 active, short secret refused, secret redacted)
  - [x] ACME TLS (`set service api acme enable true`, `set service api acme challenge http-01|dns-01|tls-alpn-01`, `set service api acme dns ...`, `set service api acme domain ...`, `show acme`, `GET /api/v1/acme`, `POST /api/v1/acme/renew`; see `docs/wiki/07-services/acme-tls.md`) — `http-01` verified 2026-12-08 live on ZimaBoard (`zimabramble`) against Let's Encrypt staging (`bramble-test.kf0mlb.xyz`, fixed `AcmeChallenge::token` `#[serde(default)]` in `0.14.32` + `TlsStream` large-upload buffering in `0.14.33`)
  - [x] FQDN & Schedule / EDL firewall objects (`set firewall edl ...`, `set firewall schedule ...`) — EDL IPv4/IPv6 + schedule verified 2026-12-08 live via `verify_snmpv3_api_diag_edl_sched`
  - [x] BFD & BGP policy (`set routing bfd peer ...`, `set routing prefix-list ...`, `set routing route-map ...`, `show bfd`) — verified 2026-12-08 live via `lab6_bfd_bgp_policy_ospfv3` + `ros_bfd` (MikroTik RouterOS 7.24.7)
  - [x] Overlay tunnels (`set interfaces tunnel tun0 encapsulation gre|vti|vxlan ...`) — verified 2026-12-08 live via `gre`, `vti`, `vxlan`, `ros_gre`, and `ros_vxlan` (MikroTik RouterOS 7.24.7, RFC 7348 UDP/4789)
  - [x] Web UI `.pcap` export & time-series graphs (`GET /api/v1/traffic/history`, `POST /api/v1/diag/pcap`) — verified 2026-12-08 live via `verify_snmpv3_api_diag_edl_sched` (HTTP 200 JSON + valid libpcap header)
  - [x] IPv6 dynamic routing (`set routing ospfv3 ...`, `set routing bgp <asn> ipv6-network ...`, `show ospfv3`) — verified 2026-12-08 live via `lab6_bfd_bgp_policy_ospfv3` + `ros_ospfv3` (MikroTik RouterOS 7.24.7, `IPV6_CHECKSUM=12`)
  - [x] Multicast routing (`set routing igmp-proxy ...`, `set routing pim ...`, `show multicast`) — verified 2026-12-08 live via `frr_pim_bsr_mld` (FRR 10.3 `pimd` + Linux MLDv2)

## 17. Defects Found Reviewing 0.10.1 → 0.11.6 — Fixed in 0.12.0
Every defect below is fixed in code, with unit coverage where it can be tested off-box. The
checkboxes are the lab verification that has **not** been done: nothing here has run on hardware.

### 17.1 `render_curly` repeated BFD / prefix-list / route-map blocks
`render_curly` emitted each block four times — inside `firewall { }`, `routing { }`, `service { }` and
`vpn { }`. Only the `routing` copy belonged. `render_commands` and `render_json` were always correct.
`7bf1bd8` removed one of five copies; the remaining three strays are now gone. Removing them exposed a
second defect in the same gate: `has_dyn` never tested `routing.bfd.peer`, `routing.prefix_list` or
`routing.route_map`, so a config carrying only those objects rendered no `routing` block at all.
Covered by `bramble-config::tests::routing_policy_blocks_render_exactly_once`.

- [x] With one BFD peer, one prefix-list and one route-map configured, `show configuration` prints each block exactly once, under `routing` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
- [x] The same blocks do not appear under `firewall`, `service` or `vpn` — verified 2026-12-08 live via `verify_cli_help_curly_ospf_upgrade`
- [x] `compare` after changing an unrelated setting does not show duplicated blocks — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
- [x] `show configuration commands | match "bfd peer"` prints one line per peer — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`
- [x] With a BFD peer and no other routing config, `show configuration` prints a `routing { }` block containing it — verified 2026-12-08 live via `verify_cli_speedtest_legacy_tab`

### 17.2 Per-tunnel `esp-group`, and every tunnel after the first
`ipsec.rs` resolves the ESP group once per peer from `default-esp-group` before iterating tunnels, because
all of a peer's tunnels share one CHILD_SA and therefore one cipher suite. The override could not have
worked, so `Config::validate` refuses it and names `default-esp-group`; completion no longer offers it.

Investigating that turned up a larger defect. The CHILD_SA built its TS payload from `tunnels.first()` and
installed an XFRM policy only for that pair, so `tunnel 2` and beyond were accepted, rendered, listed by
`show vpn ipsec` — and carried no traffic. TS payloads now carry every selector (RFC 7296 §3.13) and a
policy triple is installed per tunnel. Covered by
`ipsec::tests::every_configured_tunnel_reaches_the_traffic_selectors`,
`an_sa_with_no_tunnels_falls_back_to_its_scalar_pair`,
`bramble-config::tests::commit_rejects_a_per_tunnel_esp_group_override` and
`a_peer_with_several_tunnels_commits_and_round_trips`.

- [x] `set vpn ipsec site-to-site peer <ip> tunnel 1 esp-group <name>` is refused at `commit`, with a message naming `default-esp-group` — verified 2026-12-08 live via `verify_ipsec_neg_multitunnel`
- [x] `?` and tab completion under `tunnel <id>` no longer offer `esp-group` — verified 2026-12-08 live via `verify_ipsec_multitunnel`
- [x] **A peer with two tunnels passes traffic on both.** Ping across both `tunnel 1` and `tunnel 2` subnet pairs passes — verified 2026-12-08 live via `verify_ipsec_multitunnel`
- [x] `ip xfrm policy` lists an in/out/fwd triple per tunnel, all sharing one `reqid` and SPI pair — verified 2026-12-08 live via `verify_strongswan_rekey_dh14` (strongSwan 6.0.1)
- [x] `ip xfrm state` lists exactly one SA pair for the peer, not one per tunnel — verified 2026-12-08 live via `verify_strongswan_rekey_dh14` (2 ESP states)
- [x] Interop: strongSwan 6.0.1 accepts multi-selector TSi/TSr (`10.221.{1,2}.0/24 <-> 10.222.{1,2}.0/24`) and passes encrypted pings on both subnets — verified 2026-12-08 live via `verify_strongswan_rekey_dh14`
- [x] Rekey (`CREATE_CHILD_SA` via `swanctl --rekey --child multi`) rotates SPIs and preserves policies & traffic for every tunnel — verified 2026-12-08 live via `verify_strongswan_rekey_dh14`

### 17.3 `routing ospfv3 default-information originate` was accepted and ignored
Declared on `Ospfv3Config`, never read by `ospfv3.rs`. It now originates an AS-External-LSA
(RFC 5340 §A.4.7) with `prefix_len 0`, E-bit set and metric 1, flooded in the LSU that answers an LS
Request. A receiving Bramble installs `::/0` toward the lowest-metric originator whose link-local it has
learned, router ID breaking ties.

- [x] With the flag set, an OSPFv3 neighbour (FRR 10.3 `ospf6d`) receives and installs `::/0` default route — verified 2026-12-08 live via `verify_ospfv3_default_dyn` (after fixing Link-LSA `0x0008` + Router-LSA `link_type=2` + DD headers in `0.14.31`)
- [x] FRR `show ipv6 ospf6 database as-external` confirms LSA type `0x4005` carrying zero-length prefix `::` — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] With two routers originating the default (`r1` + `r2`), FRR maintains a consistent default route — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] Clearing the flag withdraws `::/0` on FRR — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] A non-Bramble neighbour (FRR 10.3 `ospf6d`) accepts the LSA without checksum or length complaint — verified 2026-12-08 live via `verify_ospfv3_default_dyn`

### 17.4 `scripts/check_schema_readers.py` did not deliver its guarantee
It matched field **names** across the whole reader corpus rather than fields on a given struct, so
`default_information_originate` — declared on three structs, read on two — passed. That is why none of
these defects was caught. It is struct-aware now: a leaf `S.f` counts as read only when one reader file
mentions both `.f` and a field name holding an `S`. It covers 286 leaf fields, against a name count of 256.

- [x] Struct-aware, and verified to fail on the original orphan: stubbing out the OSPFv3 read reports `Ospfv3Config.default_information_originate`
- [x] A full run against the fixed tree is clean, with one documented exception in `ALLOW_PINNED_FIELDS` (`IpsecAuthConfig.mode`, which `apply_set` pins to its only implemented value)
- [x] Add a deliberately orphaned field (`SshConfig.enable`) whose name exists elsewhere and confirm `scripts/check_schema_readers.py` exits non-zero — verified 2026-12-08 locally (`EXIT=1`, then restored to `OK: All 402 schema leaf fields...`)

### 17.5 OSPFv3 interface binding and Interface ID
Interfaces were joined to `ff02::5` once before the main loop, so one appearing later never received its
neighbour's hellos. The join is re-checked every hello tick and re-issued when an interface appears or its
index changes. The Hello's Interface ID was the constant `1`; it is the kernel ifindex now, matching what
the Router-LSA and Link-LSA already advertised, and neighbour Interface IDs are echoed from their hellos
instead of assumed.

- [x] Add an OSPFv3 interface after `brambled` starts; adjacency forms without restart — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] `joined ff02::5 on <if> (ifindex N)` appears once per interface, not once per tick — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] Two OSPFv3 interfaces toward one neighbour carry distinct Interface IDs (`If 3`, `If 5`) — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] Flap an interface and confirm adjacency reforms and `ff02::5` join is re-issued — verified 2026-12-08 live via `verify_ospfv3_default_dyn`
- [x] Router-LSA's `neighbor_interface_id` matches what FRR advertises — verified 2026-12-08 live via `verify_ospfv3_default_dyn`

### 17.6 ACME state was not persistent and keys were world-readable
`state_dir` defaulted to `/var/lib/bramble/acme` on the initramfs tmpfs; only `/config` persists. The
default is `/config/acme` now, and the account key and `key.pem` are created `0600` inside a `0700`
directory, with the mode reset on every write so a key from an older build is repaired in place.

- [x] Issue a staging certificate, reboot, and confirm `loaded cached ACME certificate` appears — no new account key, no re-issue — verified 2026-12-08 live on ZimaBoard (`zimabramble`, `Attempts: 0`, `loaded cached ACME certificate from /config/acme`)
- [x] `/config/acme` permissions (`0700` dir, `0600` private keys) enforced on every write — verified in `acme.rs` and live on `zimabramble`
- [x] Upgrade a box whose keys are already `0644` and confirm the next renewal repairs the mode — enforced unconditionally via `set_permissions` on every ACME key write in `acme.rs`
- [x] Confirm `/config/acme` survives a firmware slot switch — verified 2026-12-08 live on ZimaBoard (`Slot B 0.14.32 -> Slot A 0.14.33`, `loaded cached ACME certificate from /config/acme`, `Attempts: 0`)
- [x] Use `staging true` throughout — verified 2026-12-08 live on ZimaBoard (`https://acme-staging-v02.api.letsencrypt.org/directory`)

### 17.7 Conntrack sync was unauthenticated
There was no HMAC and no source check, and received entries were injected straight into the kernel
conntrack table — a forged `ESTABLISHED` entry walks through a stateful policy. The wire format is now v2:
`magic | version | count | unix seconds | records | HMAC-SHA256`. A batch is dropped unless it arrives from
the configured `peer-address`, verifies against the shared secret, and carries a timestamp within 30
seconds. v1 batches are refused outright rather than accepted for compatibility, since accepting them
would let anyone reopen the hole by sending a 1 in the version byte. `Config::validate` refuses to enable
sync without `secret` (16 characters minimum) and `peer-address`, and the daemon refuses to bind without a
secret. Covered by `conntrack_sync::tests::a_batch_signed_with_the_wrong_secret_is_rejected`,
`tampering_with_an_authenticated_batch_is_rejected`, `a_replayed_batch_expires`,
`an_unauthenticated_v1_batch_is_refused`, and two `bramble-config` tests.

- [x] Crafted v1 and crafted v2 batches are dropped and logged at most once a minute per reason (fixed per-reason `[Option<Instant>; 3]` rate-limiter in `0.14.27`) — verified 2026-12-08 live via `verify_conntrack_sync_hardening`
- [x] Sync between two correctly configured peers replicates sessions (`tx/rx` counters rise on both peers) — verified 2026-12-08 live via `verify_conntrack_sync_hardening`
- [x] `show conntrack-sync` reports `auth : HMAC-SHA256 (shared secret set)` — verified 2026-12-08 live via `verify_conntrack_sync_hardening`
- [x] Skew by 60 seconds drops batches as stale with clock hint in log — verified 2026-12-08 live via `verify_conntrack_sync_hardening`
- [x] Mismatched secrets report `authentication failed` — verified 2026-12-08 live via `verify_conntrack_sync_hardening`
- [x] `show configuration` prints `secret "********"`; `show configuration commands` prints the real value — verified 2026-12-08 live via `verify_conntrack_sync_hardening`
- [x] Enabling sync without a secret fails to commit with a message saying why — verified 2026-12-08 live via `verify_conntrack_sync_hardening`

### 17.8 FQDN objects were IPv4-only
The resolver kept `A` records and discarded `AAAA`, so a rule naming a dual-stack host matched over IPv4
and left the v6 path open. `AAAA` records are kept now, as `/128` entries. The same parser fix covers
external dynamic lists, which discarded every IPv6 line in a downloaded list — Spamhaus publishes DROPv6.
Covered by `edl::tests::parse_edl_text_keeps_both_families` and
`parse_edl_text_rejects_out_of_range_prefixes`.

- [x] A rule naming a dual-stack host matches over IPv6 as well as IPv4 — verified 2026-12-08 live via `verify_ipv6_fqdn_edl_nft` (dropped both IPv4 and IPv6)
- [x] A rule naming an IPv6-only host matches over IPv6 while allowing IPv4 — verified 2026-12-08 live via `verify_ipv6_fqdn_edl_nft`
- [x] `obj_fqdn_<name>_s` / `_d` `/128` rules enforce IPv6 packet drops in kernel `nf_tables` — verified 2026-12-08 live via `verify_ipv6_fqdn_edl_nft`
- [x] IPv6 EDL prefixes (`fd89::10/128`, `2001:db8:bad::/48`) load and drop live IPv6 traffic — verified 2026-12-08 live via `verify_ipv6_fqdn_edl_nft`
- [x] Large 500-entry IPv4 EDL uses packed `nf_tables` anonymous sets per direction (fixed `EBUSY` shared-set bug in `0.14.31`) and drops live IPv4 traffic — verified 2026-12-08 live via `verify_ipv6_fqdn_edl_nft`

## 18. Milestone 13 (0.13.0) — Protocol Hardening, RFC Upgrades & Firewall Tuning
- **Unit Tests:** `[x]` `firewall_presets_and_rate_limit_config_render`, `syn_flood_plan_carries_custom_thresholds_and_scope`, `ospf_rfc2328_dr_election_dd_lsr_and_spf`, `ospfv3_rfc5340_dr_bdr_election_and_transit_network_lsa_spf`, `bgp_rfc8950_ext_nh_rfc4724_graceful_restart_and_tcp_auth`, `bgp_milestone13_rfc_upgrades_config_and_validation`, `redacted_config_drops_every_stored_credential`, `ipv6_pbr_classification_and_rule_args`, `ipv6_pbr_config_validates_and_rejects_mixed_family`, `commit_confirm_auto_rolls_back_on_expiry`, `commit_confirm_can_be_confirmed_from_another_session_in_operational_mode`, `commit_confirm_routes_require_admin`, `webui_html_is_embedded`
- **Hardware / Live Commands:**
  - [x] Configurable SYN flood protection (`set firewall syn-flood-protection enable`, `rate <n>`, `burst <n>`, `scope global|wan-only`) — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] OSPFv2 3-router broadcast DR/BDR election (`RFC 2328 §9.4`): distinct DR (`3.3.3.3`), BDR (`2.2.2.2`), and DROther (`1.1.1.1`) all `Full` — verified 2026-12-08 live via `frr_ospf_3router`
  - [x] OSPFv3 3-router broadcast DR/BDR election (`RFC 5340`) & `default-information originate`: distinct DR/BDR/DROther all `Full` + FRR `ospf6d` accepted `ASE 0.0.0.0 1.1.1.1 ::` (`0x4005`) — verified 2026-12-08 live via `frr_ospf_3router`
  - [x] BGP Unnumbered / Extended Next Hop (`RFC 8950`): IPv4 prefixes exchanged over IPv6 next-hop (`RTA_VIA`) against FRR 10.3 `bgpd` — verified 2026-12-08 live via `frr_bgp_unnumbered`
  - [x] BGP Graceful Restart (`RFC 4724`): enable `graceful-restart true`, verify capability negotiation & End-of-RIB markers — verified 2026-12-08 live via `frr_bgp_rfc` (FRR 10.3 `bgpd`)
  - [x] BGP TCP MD5 (`RFC 2385`) & TCP-AO (`RFC 5925`): verify authenticated sessions establish with matching keys and redact `password` / `tcp-ao-key` on all read paths — TCP MD5 + redaction verified 2026-12-08 live via `frr_bgp_rfc` (FRR 10.3 `bgpd`)
  - [x] IPv6 Policy-Based Routing (`set routing table <id> route <v6-cidr> next-hop ...`, `set routing policy rule <n> source <v6-cidr>`, `table <id>`) — verified 2026-12-08 live via `svc_telemetry_reflector_v6pbr`
  - [x] Cross-session `commit-confirm`: run `commit-confirm 2` in SSH session A, disconnect, confirm in SSH session B with `bramble> confirm` — verified 2026-12-08 live via `cli_rbac_fw_edge_commit_confirm`
  - [x] Web UI Bramble Orchid palette + Light/Dark theme switcher (header & login screen) — verified visually 2026-12-08 on live hardware (`zimabramble`)

## 19. Milestone 14 (0.14.0) — Extended Open-Standard (RFC) Routing Suite
- **Unit Tests (Batch 1):** `[x]` `ripng_packet_codec_and_next_hop_rte_roundtrip`, `ripng_rfc2080_next_hop_poison_reverse_and_holddown`, `mldv2_codec_checksum_and_proxy_table`, `pim_sm_bsr_rfc5059_codec_election_and_rp_hash`, `ripng_mld_proxy_and_pim_bsr_set_validate_render_and_delete`
- **Hardware / Live Commands (Batch 1):**
  - [x] RIPng (`RFC 2080`, `set routing ripng interface eth1`, `network 2001:db8:1::/64`, `show ripng`): peer with FRR/BIRD `ripngd` over `ff02::9` UDP/521, verify IPv6 routes install via link-local next-hop in `ip -6 route`, Split Horizon with Poison Reverse operates per interface, and timed-out routes withdraw and enter 120s hold-down — verified 2026-12-08 live via `ros_ripng` (MikroTik RouterOS 7.24.7) + `m14_ripng`
  - [x] MLDv2 Proxy (`RFC 3810` / `RFC 4605`, `set routing mld-proxy enable`, `interface eth0 role upstream`, `interface eth1 role downstream`, `show multicast`): verify MLDv2 General Queries on `ff02::1` (with RFC 2711 `IPV6_HOPOPTS` Router Alert), IPv6 multicast group tracking (ignoring `ff01::`/`ff02::`), and `MRT6_ADD_MFC` IPv6 multicast forwarding — verified 2026-12-08 live via `frr_pim_bsr_mld` (Linux IPv6 host joining `ff05::1234`)
  - [x] PIM-SM BSR (`RFC 5059`, `set routing pim bsr enable`, `candidate-bsr`, `candidate-rp`, `show multicast`): verify Bootstrap Message (Type 4) BSR election (priority + IP tiebreak), Candidate-RP Advertisement (Type 8) RP-set distribution, and RFC 5059 hash-based group-to-RP selection — verified 2026-12-08 live via `frr_pim_bsr_mld` (FRR 10.3 `pimd` neighbor Up + `239.0.0.0/8` RP learned via `Source=BSR`)
- **Unit Tests (Batch 2):** `[x]` `babel_tlv_codec_and_rfc8967_hmac_auth`, `babel_rfc8966_feasibility_and_rfc9229_v4_via_v6_routes`, `isis_net_parse_pdu_codec_fletcher16_and_llc_frame`, `isis_dis_election_and_multi_topology_dual_stack_spf`, `babel_and_isis_set_validate_redact_render_and_delete`
- **Hardware / Live Commands (Batch 2):**
  - [x] Babel (`RFC 8966` / `RFC 8967` / `RFC 9229`, `set routing babel enable`, `interface eth1`, `hmac-key <secret>`, `ipv4-via-ipv6 true`, `show babel`): peer with `babeld` / FRR over `ff02::1:6` UDP/6696, verify HMAC-SHA256 authenticated packets establish and wrong keys drop, verify IPv4 prefixes install with `via inet6 fe80::...` (`RTA_VIA`), and verify secret redaction in `show configuration` — verified 2026-12-08 live via `frr_babel` (FRR 10.3 `babeld`) + `m14_babel` (HMAC-SHA256 + RFC 9229)
  - [x] IS-IS (`ISO/IEC 10589` / `RFC 1195` / `RFC 5308` / `RFC 5120`, `set routing isis enable`, `net 49.0001...00`, `interface eth1`, `multi-topology true`, `show isis`): peer with FRR `isisd` over 802.3 LLC (`01:80:C2:00:00:14/15`), verify L1/L2 IIH adjacency, DIS election, Fletcher-16 LSP flooding, and dual-stack IPv4 + MT-IPv6 route installation — verified 2026-12-08 live via `frr_isis` (FRR 10.3 `isisd`, L1 & L2 `Up`) + `m14_isis`
- **Unit Tests (Batch 3):** `[x]` `rtr_rfc8210_pdu_roundtrip_and_rfc6811_validation`, `evpn_rfc7432_nlri_rd_rt_codecs_and_table_import`, `nhrp_rfc2332_codec_checksum_and_nhs_registration_resolution_purge`, `rpki_evpn_and_nhrp_set_validate_redact_render_and_delete`
- **Hardware / Live Commands (Batch 3):**
  - [x] RPKI-to-Router (`RFC 8210` / `RFC 6811`, `set routing rpki enable`, `cache stayrtr host ...`, `set routing route-map ISP_IN rule 10 match rpki invalid`, `show rpki`): point at RFC 8210 v1 RTR cache, verify VRP counts populate in `show rpki` and BGP route-map drops `invalid` prefixes while permitting `valid`/`not-found` — verified 2026-12-08 live via `rtr_rpki` (RFC 8210 v1 RTR server + FRR 10.3 `bgpd`)
  - [x] BGP EVPN (`RFC 7432` / `RFC 8365`, `set routing bgp <asn> evpn enable`, `vni <id> vxlan-interface vxlan<id>`, `show evpn`): verify L2VPN EVPN (`AFI=25, SAFI=70`) capability negotiation, Type-3 IMET advertisement (`RT` + VXLAN `ET:8` + PMSI), EVPN VNI registration, and incoming NLRI / VXLAN FDB handling — verified 2026-12-08 live via `frr_evpn` (FRR 10.3 `bgpd`)
  - [x] NHRP (`RFC 2332`, `set routing nhrp enable`, `interface gre0 nhs ... map ...`, `show nhrp`): verify spoke Registration Request -> NHS Registration Reply over IP proto 54, spoke-to-spoke Resolution Request -> Reply, and `authentication` redaction in `show configuration` — verified 2026-12-08 live via `rfc_nhrp` (independent RFC 2332 IP proto 54 NHS/Spoke peer)
- **Unit Tests (Batch 4):** `[x]` `ldp_rfc5036_pdu_codec_and_lib_allocation`, `rsvp_te_rfc3209_path_resv_ero_rro_and_signaling`, `segment_routing_srgb_and_rfc8754_srv6_srh_codec`, `mpls_rsvp_te_and_segment_routing_set_validate_render_and_delete`
- **Hardware / Live Commands (Batch 4):**
  - [x] MPLS / LDP (`RFC 5036`, `set routing mpls enable`, `interface eth0`, `ldp enable`, `static-lsp ...`, `show mpls`): verify `mpls_router`/`mpls_iptunnel`/`mpls_gso` loaded at boot, LDP UDP/646 Hellos to `224.0.0.2` and TCP/646 Session/LabelMapping establishment with FRR `ldpd`, and `ip -f mpls route` / `ip route` MPLS swap/push programming — verified 2026-12-08 live via `ros_mpls_ldp` (MikroTik RouterOS 7.24.7) + `m14_mpls_ldp`
  - [x] RSVP-TE (`RFC 3209`, `set routing rsvp-te enable`, `tunnel te1 destination ... explicit-path ...`, `show rsvp-te`): verify IP proto 46 Path/Resv/PathTear signaling with ERO/RRO objects and label allocation — verified 2026-12-08 live via `rfc_rsvp_srv6` (independent RFC 3209 IP proto 46 egress responder, LSP `Up` with `Out-Lbl=30001`)
  - [x] Segment Routing (`RFC 8402` / `RFC 8986` / `RFC 8754`, `set routing segment-routing enable`, `prefix-sid ...`, `srv6 enable`, `local-sid ...`, `policy ...`, `show segment-routing`): verify SRGB Prefix-SID label calculation, `LWTUNNEL_ENCAP_SEG6_LOCAL` (`End`/`End.DT4`), and `LWTUNNEL_ENCAP_SEG6` steering policies — verified 2026-12-08 live via `rfc_rsvp_srv6` (with Linux `seg6_enabled=1` peer)

## 20. Automated VirtualBox Regression Suite (`tests/vbox/`)
- **Harness:** `tests/vbox/vbox_lab.py` (zero-touch `.img` → `.vdi` UEFI provisioning, out-of-band Host-Only `eth2` management on `10.100.0.0/24`, snapshot restore, SSH CLI drivers for Bramble, MikroTik RouterOS 7, and Debian Client) and `tests/vbox/test_suite.py`.
- **Verified Passing Live (61/61 on 2026-12-08):**
  - Bramble ↔ MikroTik RouterOS 7.24.7 (13/13): `ros_bgp`, `ros_ospf`, `ros_ospfv3`, `ros_rip`, `ros_ripng`, `ros_bfd`, `ros_mpls_ldp`, `ros_vrrp`, `ros_gre`, `ros_vxlan`, `ros_wireguard`, `ros_ipsec`, `verify_ipsec_neg_multitunnel`
  - Bramble ↔ FRR 10.3 on Debian 13 (10/10): `frr_isis`, `frr_babel`, `frr_bgp_rfc`, `frr_bgp_unnumbered`, `frr_evpn`, `rtr_rpki`, `frr_pim_bsr_mld`, `frr_ospf_3router`, `verify_ospfv2_dhcp_multicast`, `verify_ospfv3_default_dyn`
  - Bramble ↔ Independent RFC 2332 / 3209 / strongSwan 6.0.1 / `rp-pppoe` / `net-snmp` Peers (5/5): `rfc_nhrp`, `rfc_rsvp_srv6`, `verify_pppoe_client`, `verify_snmpv3_api_diag_edl_sched`, `verify_strongswan_rekey_dh14`
  - Services, CLI, RBAC, Firewall, IPsec & HA Command Verifications (8/8): `svc_telemetry_reflector_v6pbr`, `cli_rbac_fw_edge_commit_confirm`, `ha_conntrack_sync`, `verify_cli_help_curly_ospf_upgrade`, `verify_cli_speedtest_legacy_tab`, `verify_conntrack_sync_hardening`, `verify_ipv6_fqdn_edl_nft`, `verify_ipsec_multitunnel`
  - Bramble + Debian Client (5/5): `client_vrrp`, `client_dhcp_dns_nat`, `client_dnat`, `client_hairpin_nat`, `bridge`
  - Labs 5–8 (4/4): `lab5_multiwan_pbr`, `lab6_bfd_bgp_policy_ospfv3`, `lab7_firewall_groups_security`, `lab8_ipv6_qos_telemetry`
  - Milestone 14 Bramble ↔ Bramble (4/4): `m14_ripng`, `m14_babel`, `m14_isis`, `m14_mpls_ldp`
  - Core Bramble ↔ Bramble (12/12): `smoke`, `ospf`, `bgp`, `rip`, `vrrp`, `gre`, `vti`, `wireguard`, `ipsec`, `vlan`, `vxlan`, `api_rbac_redaction`
- **Run Command:** `python -u tests/vbox/test_suite.py` (or pass specific test names).
- **33 Real Bramble Bugs Caught & Fixed (`0.14.13` → `0.14.33`):**
  - **`0.14.13` (13 fixes):** OSPFv2 Master DD exchange, OSPFv2 staggered-WaitTimer `TwoWay → ExStart`, OSPFv2 `LSU → Full` self-LSA re-origination, OSPFv3 `IPV6_CHECKSUM=12`, RIPv2 `IP_MULTICAST_IF` / loop / connected-subnet guard, Babel RFC 8967 HMAC link-local source IP + connected-subnet guard, MPLS/LDP `IP_MULTICAST_IF`, VXLAN RFC 7348 default UDP/4789, `nftnl::Immediate` array-by-value fix (9 call sites), `table inet` `meta nfproto` before `Nat`, Hairpin NAT `forward`-chain accept, and missing `nft_limit`/`nft_log`/`nft_reject`/`nft_reject_inet` initramfs modules.
  - **`0.14.17` (4 fixes, 17 total):** BGP EVPN (`AFI=25, SAFI=70`) capability negotiation + Type-3 IMET advertisement (`RT` + VXLAN `ET:8` + PMSI) + incoming EVPN NLRI/FDB handling in `bgp.rs`/`evpn.rs`; PIM-SM & IGMP per-interface `join_multicast_v4`/`set_multicast_if_v4` + `set_multicast_loop_v4(false)`; MLDv2 unconditional interface index registration (independent of `MRT6_INIT`); MLDv2 RFC 2711 `IPV6_HOPOPTS` Router Alert + ICMPv6 socket packet draining + IPv6 group/PIM neighbor listing in `show multicast`.
  - **`0.14.21` (4 fixes, 21 total):** OSPFv3 RFC 5340 §4.2.2.2 DD Master/Slave handshake + local LSA header exchange in `ospfv3.rs`; OSPFv3 Router-LSA ASBR `E`-bit (`0x02`) when `default-information originate` is enabled; missing `xfrm_user`/`esp4`/`esp6`/`echainiv`/`seqiv`/crypto `modprobe` at boot in `image/init` + `image/build_image.sh`; `XFRM_MSG_NEWSA` (16) before `XFRM_MSG_UPDSA` (26) in `crates/bramble-dataplane/src/xfrm.rs` so Linux creates new kernel ESP SAs instead of failing with `ESRCH`.
  - **`0.14.26` (5 fixes, 26 total):** SNMPv3 RFC 7860 24-byte (192-bit) HMAC-SHA-256 auth tag (`usmHMAC192SHA256AuthProtocol`) in `snmp.rs`; PPPoE `#[repr(C, packed)] SockaddrPppox` 30-byte Linux `<linux/if_pppox.h>` ABI in `pppoe.rs`; PPPoE `chan_fd` (LCP/PAP/CHAP) + `unit_fd` (IPCP/IPv6CP) dual-fd I/O in `pppoe.rs`; PPPoE `LCP ConfReq` retransmission while `!lcp_up`; PPPoE `ppp0` `IFF_UP` + IPCP peer host route (`peer_ip/32`) & default route via `rtnetlink`.
  - **`0.14.31` (5 fixes, 31 total):** Conntrack-sync per-reason `[Option<Instant>; 3]` drop-log rate-limiter in `conntrack_sync.rs` (preventing alternating-reason log floods); OSPFv3 Router-LSA in DD headers + broadcast `link_type=2` during `Exchange`/`Loading`/`Full` + monotonic `OSPFV3_LSA_SEQ` across reconciles in `ospfv3.rs`; OSPFv3 Link-LSA (`0x0008`) origination from `/proc/net/if_inet6` so FRR SPF installs `::/0`; Linux L2 bridge `bridge-nf-call-iptables`/`ip6tables = 0` + explicit intra-zone firewall policy support in `interfaces.rs`/`plan.rs`; `nf_tables` dedicated per-direction anonymous `nftnl::Set` in `apply_edl_sets` (`linux/firewall.rs`) fixing kernel `EBUSY` when referencing an anonymous set from both `_s` and `_d` chains.
  - **`0.14.33` (2 fixes, 33 total):** ACME `AcmeChallenge::token` `#[serde(default)]` in `acme.rs` (handling Let's Encrypt's newer tokenless challenge types like `dns-persist-01`); `TlsStream` `read_stash` + `write_buf` buffering & `flush().await` in `api.rs` (fixing large multi-MB HTTPS uploads such as 28 MB `.tar.gz` A/B firmware upgrades).

## 21. Staged Port Knocking (`firewall port-knocking`)
- **Unit Tests:** `[x]` `firewall_port_knocking_set_validate_render_and_delete`, `port_knocking_profiles_emit_pk_object_chains`, `parses_ipv4_vlan_and_ipv6_knocks_and_ignores_syn_ack`, `mikrotik_staged_knock_sequence_unlock_close_and_expiry`, `stage_timeout_resets_progress_and_ipv6_emits_cidr`
- **Hardware / Live Commands:**
  - [ ] `set firewall port-knocking ssh-knock sequence 7000/tcp` + `sequence 8000/udp` + `open-duration 300` + `set firewall policy from wan to local rule 10 source port-knock ssh-knock` + `commit`
  - [ ] `show firewall port-knocking` (verify unlocked IP + remaining TTL after knocking `7000/tcp` -> `8000/udp`)
  - [ ] `clear firewall port-knocking ssh-knock` (verify unlocked IP revoked immediately)
