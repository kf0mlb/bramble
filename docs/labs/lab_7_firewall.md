### Lab 7: Firewall (EDL, GeoIP, FQDN, Schedules, DNAT/Hairpin) & DNS Filtering (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`lab7_firewall_groups_security`, `client_dnat`, `client_hairpin_nat`, `client_dhcp_dns_nat`) — verified `flowtable-offload`, `syn-flood-protection`, `wan-bogon-protection`, `@address-group` drop/recovery, undefined/nested group commit refusals, DNAT, Hairpin NAT, and DNS sinkhole (`0.0.0.0`).
> **Fixes Made During Automation:**
> - **DNAT/SNAT/EDL `nftnl::Immediate` (`crates/bramble-dataplane/src/linux/firewall.rs`):** Fixed all 9 `Immediate::new(...)` call sites to pass fixed-size `[u8; N]` arrays by value instead of `&[u8]` fat-pointer slices, and added missing `meta nfproto ipv4/ipv6` before `Nat` in `table inet bramble`.
> - **Hairpin NAT `forward` chain (`crates/bramble-dataplane/src/linux/firewall.rs`):** Added `ct status & DST_NAT != 0` accept rules for `hairpin_lan_interfaces` and explicit intra-zone `zone_X_to_X` jumps in `forward`.
> - **Missing initramfs modules (`image/build_image.sh`, `image/init`):** Added `nft_limit`, `nft_log`, `nft_reject`, and `nft_reject_inet` so `syn-flood-protection`, `log enable`, and `action reject` load cleanly in the kernel.

Standalone security & NAT lab from a fresh `bramble-1` VM + `client1` LAN VM.

- **VMs:** `bramble-1` + `client1` (Debian VM on `10.10.1.100`, plus optional LAN server on `10.10.1.50`)
- **Wiring:**
  - `eth0` → `hyperv_external` (`Bridged` / `bramble_wan`)
  - `eth1` + `client1` → `hyperv_private1` (`vb_private1`)

```mermaid
flowchart TD
    wan["WAN / Internet (hyperv_external)"] --- b1_e0["eth0 (WAN)"]
    subgraph bramble-1
        b1_e0
        b1_e1["eth1 (LAN 10.10.1.1/24)"]
    end
    srv["LAN Web Server (10.10.1.50:80)"] --- hyperv_private1
    cli["client1 (10.10.1.100)"] --- hyperv_private1
    b1_e1 --- hyperv_private1
```

#### bramble-1 (Fresh VM)
```
configure
set system host-name bramble-1
set firewall flowtable-offload software
set firewall syn-flood-protection enable
set firewall wan-bogon-protection enable

set firewall edl threathive url https://threathive.net/hiveblocklist.txt
set firewall edl threathive refresh 24
set firewall geoip blocked_countries country CN
set firewall geoip blocked_countries country RU
set firewall fqdn github_api hostname api.github.com
set firewall fqdn github_api refresh 300
set firewall schedule work_hours days mon
set firewall schedule work_hours days tue
set firewall schedule work_hours days wed
set firewall schedule work_hours days thu
set firewall schedule work_hours days fri
set firewall schedule work_hours start-time 08:00
set firewall schedule work_hours stop-time 18:00

set firewall policy from lan to wan rule 10 action reject
set firewall policy from lan to wan rule 10 destination edl threathive
set firewall policy from lan to wan rule 10 log enable
set firewall policy from lan to wan rule 15 action reject
set firewall policy from lan to wan rule 15 destination geoip blocked_countries
set firewall policy from lan to wan rule 15 schedule work_hours
set firewall policy from wan to local rule 12 action drop
set firewall policy from wan to local rule 12 source edl threathive

# DNAT + Hairpin NAT
set nat destination rule 10 inbound-interface eth0
set nat destination rule 10 protocol tcp
set nat destination rule 10 destination port 8080
set nat destination rule 10 translation address 10.10.1.50
set nat destination rule 10 translation port 80
set nat destination rule 10 hairpin true

# DNS Adblock / Sinkhole
set service dns-forwarder upstream 1.1.1.1
set service dns-forwarder upstream 9.9.9.9
set service dns-forwarder register-dhcp-leases enable
set service dns-forwarder block-domain ads.example.test
commit
```

#### Verify Lab 7
```
show firewall
show firewall statistics
show firewall edl
show firewall geoip
show dns blocklist
show conntrack
```
