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

Labs 1–4 (and MikroTik RouterOS 7 interop) are automated in [`tests/vbox/vbox_lab.py`](../../tests/vbox/vbox_lab.py) and [`tests/vbox/test_suite.py`](../../tests/vbox/test_suite.py):

- **Out-of-band management:** Each Bramble VM uses `eth2` on the Host-Only adapter (`10.100.0.11`, `10.100.0.12`), RouterOS uses `ether3` (`10.100.0.13`, with a fast `baseline-live` snapshot), and `Debian Client` uses NAT port-forward `127.0.0.1:2221 -> 22` (`enp0s3`) with `enp0s8` on `bramble-lan`.
- **Provision fresh Bramble VMs from `Downloads/bramble-x86_64.img`:**
  ```powershell
  python -u tests/vbox/vbox_lab.py provision bramble-r1 10.100.0.11 --eth1-intnet bramble-p2p --eth3-intnet bramble-lan --recreate
  python -u tests/vbox/vbox_lab.py provision bramble-r2 10.100.0.12 --eth1-intnet bramble-p2p --eth3-intnet bramble-lan --recreate
  ```
- **Run the automated suite (restores clean `baseline` snapshots before every test):**
  ```powershell
  python -u tests/vbox/test_suite.py
  ```
