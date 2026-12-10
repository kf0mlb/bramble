## Lab Infrastructure Setup

Every lab below assumes **fresh/blank VMs** (`bramble-x86_64.img` with default `eth0=dhcp`, `eth1=10.10.1.1/24`, `admin`/`bramble`; blank MikroTik RouterOS x86; fresh VyOS / pfSense / OPNsense / Debian client VMs). Each lab is **100% standalone**.

### Hyper-V Switch Setup (PowerShell)

Run in an elevated PowerShell prompt on the Hyper-V host to create the reusable lab switches:

```powershell
# Shared WAN / External lab switch
New-VMSwitch -Name "hyperv_external" -NetAdapterName "Ethernet" -AllowManagementOS $true

# Private switches for isolated LANs, transit, DMZ, and HA sync links
New-VMSwitch -Name "hyperv_private1" -SwitchType Private
New-VMSwitch -Name "hyperv_private2" -SwitchType Private
New-VMSwitch -Name "hyperv_private3" -SwitchType Private
New-VMSwitch -Name "hyperv_private_ha" -SwitchType Private
New-VMSwitch -Name "hyperv_private_dmz" -SwitchType Private

# Internal switch when you want the Windows host to act as WAN2 / telemetry collector
New-VMSwitch -Name "hyperv_wan2" -SwitchType Internal
New-NetIPAddress -InterfaceAlias "vEthernet (hyperv_wan2)" -IPAddress 172.31.19.1 -PrefixLength 24

# Enable MAC spoofing on any VM NIC participating in VRRP, Bridging, or Bonding
Get-VMNetworkAdapter -VMName "bramble-*" | Set-VMNetworkAdapter -MacAddressSpoofing On
```

```mermaid
flowchart LR
    subgraph Host["Hyper-V Host"]
        ext["hyperv_external (External)<br/>WAN / Transit"]
        wan2["hyperv_wan2 (Internal)<br/>172.31.19.0/24"]
        p1["hyperv_private1 (Private)<br/>LAN1 10.10.1.0/24"]
        p2["hyperv_private2 (Private)<br/>LAN2 10.10.2.0/24"]
        p3["hyperv_private3 (Private)<br/>LAN3 10.10.3.0/24"]
        pha["hyperv_private_ha (Private)<br/>HA Sync 10.254.0.0/30"]
        pdmz["hyperv_private_dmz (Private)<br/>DMZ 10.20.0.0/24"]
    end
```

> **Tip:** Enable **MAC Address Spoofing** on Hyper-V VM NICs for VRRP (`00:00:5e:00:01:xx`), Bridges, and Bonding labs, and allow **VLAN Trunking** (`Set-VMNetworkAdapterVlan -Trunk`) for 802.1Q `vif` labs.

---

### VirtualBox Setup (`VBoxManage` / Laptop Lab)

VirtualBox maps 1:1 to the Hyper-V switches used in every lab:

| Lab Switch Name | Hyper-V Mode | VirtualBox Equivalent |
| :--- | :--- | :--- |
| `hyperv_external` | External Switch | **Bridged Adapter** (or **NAT Network** `bramble_wan` on Wi-Fi) |
| `hyperv_wan2` | Internal (`172.31.19.1/24`) | **Host-Only Adapter** (`VirtualBox Host-Only Ethernet Adapter`) |
| `hyperv_private1` | Private Switch | **Internal Network** (`intnet`: `vb_private1`) |
| `hyperv_private2` | Private Switch | **Internal Network** (`intnet`: `vb_private2`) |
| `hyperv_private3` | Private Switch | **Internal Network** (`intnet`: `vb_private3`) |
| `hyperv_private_ha` | Private Switch | **Internal Network** (`intnet`: `vb_private_ha`) |
| `hyperv_private_dmz` | Private Switch | **Internal Network** (`intnet`: `vb_private_dmz`) |

```mermaid
flowchart LR
    subgraph Laptop["VirtualBox Host"]
        ext["Bridged / NAT Network<br/>(replaces hyperv_external)"]
        wan2["Host-Only Adapter<br/>172.31.19.1/24 (replaces hyperv_wan2)"]
        p1["Internal Network: vb_private1<br/>LAN1 10.10.1.0/24"]
        p2["Internal Network: vb_private2<br/>LAN2 10.10.2.0/24"]
        p3["Internal Network: vb_private3<br/>LAN3 10.10.3.0/24"]
        pha["Internal Network: vb_private_ha<br/>HA Sync 10.254.0.0/30"]
        pdmz["Internal Network: vb_private_dmz<br/>DMZ 10.20.0.0/24"]
    end
```

#### Convert Image & Create a Fresh Bramble VM (PowerShell)
```powershell
$VBox = "C:\Program Files\Oracle\VirtualBox\VBoxManage.exe"

# 1. Convert raw UEFI GPT image to a VDI disk (create one copy per VM: bramble-1, bramble-2, ...)
& $VBox convertfromraw .\bramble-x86_64.img .\bramble-1.vdi --format VDI

# 2. Create Host-Only network for WAN2 / host-side testing (if not already present)
& $VBox hostonlyif create
& $VBox hostonlyif ipconfig "VirtualBox Host-Only Ethernet Adapter" --ip 172.31.19.1 --netmask 255.255.255.0

# 3. Create UEFI x86_64 VM with SATA AHCI + 3 NICs (eth0=WAN, eth1=LAN, eth2=HA/WAN2)
& $VBox createvm --name "bramble-1" --ostype "Linux_64" --register
& $VBox modifyvm "bramble-1" --memory 1024 --cpus 2 --firmware efi --uart1 0x3F8 4 --uartmode1 disconnected
& $VBox storagectl "bramble-1" --name "SATA" --add sata --controller IntelAhci
& $VBox storageattach "bramble-1" --storagectl "SATA" --port 0 --device 0 --type hdd --medium .\bramble-1.vdi

# NIC1 (eth0): Bridged (or --nic1 natnetwork --nat-network1 "bramble_wan" on Wi-Fi)
& $VBox modifyvm "bramble-1" --nic1 bridged --bridgeadapter1 "Realtek PCIe GbE Family Controller" --nictype1 virtio --nicpromisc1 allow-all
# NIC2 (eth1): Internal Network vb_private1
& $VBox modifyvm "bramble-1" --nic2 intnet --intnet2 "vb_private1" --nictype2 virtio --nicpromisc2 allow-all
# NIC3 (eth2): Internal Network vb_private_ha (or hostonly for Lab 5 WAN2)
& $VBox modifyvm "bramble-1" --nic3 intnet --intnet3 "vb_private_ha" --nictype3 virtio --nicpromisc3 allow-all
```

> **VirtualBox Tips:**
> - **`--firmware efi` is required** because `bramble-x86_64.img` uses a GPT + UEFI GRUB2 bootloader.
> - **`--nicpromiscX allow-all`** is required for VRRP, bridges, bonding, and VLAN trunking.
> - **On laptop Wi-Fi:** If Bridged mode drops ARP/DHCP on Wi-Fi, create a VirtualBox **NAT Network** (`& $VBox natnetwork add --netname bramble_wan --network "172.30.19.0/24" --enable --dhcp on`) and attach `--nic1 natnetwork --nat-network1 bramble_wan` to all lab routers.

---

### Automated VirtualBox Test Harness (`tests/vbox/`)

Labs 1–22 (including third-party interop against **MikroTik RouterOS 7.24.7**, **FRR 10.3** on Debian 13, and independent RFC 8210 / 2332 / 3209 peers, plus live Services/CLI/RBAC/HA command verifications) are automated in [`tests/vbox/vbox_lab.py`](../../tests/vbox/vbox_lab.py) and [`tests/vbox/test_suite.py`](../../tests/vbox/test_suite.py):

| Lab | Scope | Automated Tests | Status |
| :--- | :--- | :--- | :--- |
| [Lab 1](lab_1_ospf_bgp.md) | OSPFv2 + eBGP (Bramble + RouterOS 7) | `ospf`, `bgp`, `ros_ospf`, `ros_bgp` | `[x]` Verified |
| [Lab 2](lab_2_vrrp.md) | VRRP HA + Client Failover (Bramble + RouterOS 7) | `vrrp`, `client_vrrp`, `ros_vrrp` | `[x]` Verified |
| [Lab 3](lab_3_ipsec_wireguard.md) | IPsec IKEv2 & WireGuard (Bramble + RouterOS 7) | `ipsec`, `wireguard`, `ros_wireguard`, `ros_ipsec` | `[x]` Verified |
| [Lab 4](lab_4_overlay_tunnels.md) | GRE, VTI, VXLAN & 802.1Q VLANs (Bramble + RouterOS 7) | `gre`, `vti`, `vxlan`, `vlan`, `ros_gre`, `ros_vxlan` | `[x]` Verified |
| [Lab 5](lab_5_multi-wan.md) | Multi-WAN Failover, Netwatch & PBR | `lab5_multiwan_pbr` | `[x]` Verified |
| [Lab 6](lab_6_advanced_routing.md) | BFD, BGP Policy, OSPFv3 & RIPv2 (Bramble + RouterOS 7) | `lab6_bfd_bgp_policy_ospfv3`, `rip`, `ros_bfd`, `ros_ospfv3`, `ros_rip` | `[x]` Verified |
| [Lab 7](lab_7_firewall.md) | Firewall Groups, Security, DNAT/Hairpin & DNS | `lab7_firewall_groups_security`, `client_dnat`, `client_hairpin_nat`, `client_dhcp_dns_nat` | `[x]` Verified |
| [Lab 8](lab_8_ipv6.md) | IPv6 RA, QoS (HTB/FQ-CoDel/IFB) & Telemetry | `lab8_ipv6_qos_telemetry`, `api_rbac_redaction`, `svc_telemetry_reflector_v6pbr` | `[x]` Verified |
| [Lab 9](lab_9_ripng.md) | RIPng IPv6 (Bramble ↔ RouterOS 7) | `ros_ripng`, `m14_ripng` | `[x]` Verified |
| [Lab 10](lab_10_babel.md) | Babel + HMAC + v4-via-v6 (Bramble ↔ FRR 10.3) | `frr_babel`, `m14_babel` | `[x]` Verified |
| [Lab 11](lab_11_isis.md) | IS-IS L1/L2 over 802.3 LLC (Bramble ↔ FRR 10.3) | `frr_isis`, `m14_isis` | `[x]` Verified |
| [Lab 12](lab_12_mpls_ldp.md) | MPLS / LDP (Bramble ↔ RouterOS 7) | `ros_mpls_ldp`, `m14_mpls_ldp` | `[x]` Verified |
| [Lab 13](lab_13_evpn.md) | BGP EVPN + VXLAN (Bramble ↔ FRR 10.3) | `frr_evpn` | `[x]` Verified |
| [Lab 14](lab_14_rpki.md) | RPKI-to-Router + BGP Origin Validation (Bramble ↔ RTR + FRR 10.3) | `rtr_rpki` | `[x]` Verified |
| [Lab 15](lab_15_nhrp.md) | NHRP Dynamic Multipoint Overlay (Bramble ↔ RFC 2332 Peer) | `rfc_nhrp` | `[x]` Verified |
| [Lab 16](lab_16_multicast_pim_mld.md) | PIM-SM BSR + MLDv2 Proxy (Bramble ↔ FRR 10.3 + Linux) | `frr_pim_bsr_mld` | `[x]` Verified |
| [Lab 17](lab_17_rsvp_te_srv6.md) | RSVP-TE + Segment Routing SR-MPLS/SRv6 (Bramble ↔ RFC 3209 + Linux) | `rfc_rsvp_srv6` | `[x]` Verified |
| [Lab 18](lab_18_bgp_advanced.md) | BGP TCP MD5, Graceful Restart & MP-BGP IPv6 (Bramble ↔ FRR 10.3) | `frr_bgp_rfc` | `[x]` Verified |
| [Lab 19](lab_19_ripv2_routeros.md) | RIPv2 + Default Originate (Bramble ↔ RouterOS 7) | `ros_rip`, `rip` | `[x]` Verified |
| [Lab 20](lab_20_ipsec_routeros.md) | IPsec IKEv2 + Kernel XFRM ESP Data Plane (Bramble ↔ RouterOS 7) | `ros_ipsec`, `ipsec` | `[x]` Verified |
| [Lab 21](lab_21_bgp_unnumbered_rfc8950.md) | BGP Extended Next Hop (RFC 8950) & eBGP Multihop (Bramble ↔ FRR 10.3) | `frr_bgp_unnumbered` | `[x]` Verified |
| [Lab 22](lab_22_ospf_3router_dr_bdr.md) | 3-Router OSPFv2/OSPFv3 Broadcast DR/BDR + `::/0` AS-External (Bramble ↔ FRR 10.3) | `frr_ospf_3router` | `[x]` Verified |
| Services / CLI / HA / PPPoE | SNMPv2c/v3 (`net-snmp`), Prometheus, NetFlow/IPFIX, mDNS/SSDP, IPv6 PBR, 802.3ad, API `.pcap`/history, EDL/Schedule, RBAC, `commit-confirm`, Conntrack-Sync, PPPoE (`rp-pppoe`), IPsec neg-auth | `svc_telemetry_reflector_v6pbr`, `cli_rbac_fw_edge_commit_confirm`, `ha_conntrack_sync`, `verify_ipsec_neg_multitunnel`, `verify_snmpv3_api_diag_edl_sched`, `verify_cli_help_curly_ospf_upgrade`, `verify_pppoe_client` | `[x]` Verified |

- **Out-of-band management:** Each Bramble VM uses `eth2` on the Host-Only adapter (`10.100.0.11`, `10.100.0.12`), RouterOS uses `ether3` (`10.100.0.13`, with a fast `baseline-live` snapshot), and `Debian Client` (with **FRR 10.3** pre-installed) uses NAT port-forward `127.0.0.1:2221 -> 22` (`enp0s3`) with `enp0s8` on `bramble-lan`.
- **Provision fresh Bramble VMs from `Downloads/bramble-x86_64.img`:**
  ```powershell
  python -u tests/vbox/vbox_lab.py provision bramble-r1 10.100.0.11 --eth1-intnet bramble-p2p --eth3-intnet bramble-lan --recreate
  python -u tests/vbox/vbox_lab.py provision bramble-r2 10.100.0.12 --eth1-intnet bramble-p2p --eth3-intnet bramble-lan --recreate
  ```
- **Run the automated suite (restores clean `baseline` snapshots before every test):**
  ```powershell
  python -u tests/vbox/test_suite.py
  ```
