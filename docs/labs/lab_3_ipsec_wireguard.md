### Lab 3: Site-to-Site VPN & Interop (IPsec IKEv2 & WireGuard) (Verified)

> **Status:** Verified & Automated (2026-12-08) via `tests/vbox/test_suite.py` (`ipsec`, `wireguard`, `ros_wireguard`) — **Bramble ↔ Bramble** IPsec IKEv2 (`up` with live kernel XFRM SPIs) and **Bramble ↔ Bramble / MikroTik RouterOS 7.24.7** WireGuard (handshake + cross-tunnel ping).

Standalone site-to-site VPN lab from fresh VMs. Pick **3A** (IPsec IKEv2) or **3B** (WireGuard).

- **VMs:** `bramble-1` (LAN `10.10.1.0/24`) + one peer VM: `mikrotik-1`, `vyos-1`, `pfsense-1`, or `opnsense-1` (LAN `10.20.0.0/24`)
- **Wiring:**
  - Both WAN NICs (`eth0` / `ether1`) → `hyperv_external` (`Bridged` / `bramble_wan`)
  - `bramble-1 eth1` → `hyperv_private1` (`vb_private1`, `10.10.1.1/24`)
  - Peer LAN NIC → `hyperv_private2` (`vb_private2`, `10.20.0.1/24`)

```mermaid
flowchart LR
    subgraph bramble-1["bramble-1 (LAN 10.10.1.1/24)"]
        b1_e0["eth0 (<BRAMBLE_WAN_IP>)"]
        b1_e1["eth1 (10.10.1.1/24)"]
    end
    subgraph peer["Peer: MikroTik / VyOS / pfSense / OPNsense (LAN 10.20.0.1/24)"]
        p_e0["WAN (<PEER_WAN_IP>)"]
        p_e1["LAN (10.20.0.1/24)"]
    end

    b1_e0 --- hyperv_external
    p_e0 --- hyperv_external
    b1_e1 --- hyperv_private1
    p_e1 --- hyperv_private2
    b1_e0 -. "IPsec IKEv2 or WireGuard" .- p_e0
```

#### 3A. IPsec IKEv2 (Fresh `bramble-1` ↔ Blank `mikrotik-1`)

**bramble-1 (Fresh VM):**
```
configure
set system host-name bramble-1
set vpn ipsec ike-group IKE-INTEROP key-exchange ikev2
set vpn ipsec ike-group IKE-INTEROP lifetime 28800
set vpn ipsec ike-group IKE-INTEROP proposal 1 encryption aes256
set vpn ipsec ike-group IKE-INTEROP proposal 1 hash sha256
set vpn ipsec ike-group IKE-INTEROP proposal 1 dh-group 19
set vpn ipsec esp-group ESP-INTEROP lifetime 3600
set vpn ipsec esp-group ESP-INTEROP pfs disable
set vpn ipsec esp-group ESP-INTEROP proposal 1 encryption aes256
set vpn ipsec esp-group ESP-INTEROP proposal 1 hash sha256
set vpn ipsec site-to-site peer <PEER_WAN_IP> local-address <BRAMBLE_WAN_IP>
set vpn ipsec site-to-site peer <PEER_WAN_IP> ike-group IKE-INTEROP
set vpn ipsec site-to-site peer <PEER_WAN_IP> default-esp-group ESP-INTEROP
set vpn ipsec site-to-site peer <PEER_WAN_IP> authentication pre-shared-secret "LabSecret123!"
set vpn ipsec site-to-site peer <PEER_WAN_IP> tunnel 1 local prefix 10.10.1.0/24
set vpn ipsec site-to-site peer <PEER_WAN_IP> tunnel 1 remote prefix 10.20.0.0/24
set firewall policy from wan to local rule 40 action accept
set firewall policy from wan to local rule 40 protocol udp
set firewall policy from wan to local rule 40 destination port 500
set firewall policy from wan to local rule 41 action accept
set firewall policy from wan to local rule 41 protocol udp
set firewall policy from wan to local rule 41 destination port 4500
set firewall policy from wan to lan rule 10 action accept
set firewall policy from wan to lan rule 10 source address 10.20.0.0/24
commit
```

**mikrotik-1 (Blank RouterOS v7 VM):**
```routeros
/system/identity/set name=mikrotik-1
/ip/dhcp-client/add interface=ether1 disabled=no
/ip/address/add address=10.20.0.1/24 interface=ether2
/ip/ipsec/profile/add name=prof-bramble enc-algorithm=aes-256 hash-algorithm=sha256 dh-group=ecp256 lifetime=8h
/ip/ipsec/proposal/add name=prop-bramble auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=none lifetime=1h
/ip/ipsec/peer/add name=peer-bramble address=<BRAMBLE_WAN_IP>/32 local-address=<PEER_WAN_IP> exchange-mode=ike2 profile=prof-bramble
/ip/ipsec/identity/add peer=peer-bramble auth-method=pre-shared-key secret="LabSecret123!"
/ip/ipsec/policy/add peer=peer-bramble tunnel=yes src-address=10.20.0.0/24 dst-address=10.10.1.0/24 proposal=prop-bramble
/ip/firewall/nat/add chain=srcnat place-before=0 src-address=10.20.0.0/24 dst-address=10.10.1.0/24 action=accept
/ip/firewall/nat/add chain=srcnat out-interface=ether1 src-address=10.20.0.0/24 action=masquerade
```

#### 3B. WireGuard (Fresh `bramble-1` ↔ VyOS / MikroTik / pfSense / OPNsense)

**bramble-1 (Fresh VM):**
```
# Operational mode: generate keypair first
generate wireguard keypair

configure
set system host-name bramble-1
set interfaces wireguard wg0 address 10.255.1.1/30
set interfaces wireguard wg0 listen-port 51820
set interfaces wireguard wg0 private-key "<BRAMBLE_WG_PRIVKEY>"
set interfaces wireguard wg0 peer peer1 public-key "<PEER_WG_PUBKEY>"
set interfaces wireguard wg0 peer peer1 endpoint <PEER_WAN_IP>:51820
set interfaces wireguard wg0 peer peer1 allowed-ips 10.255.1.2/32
set interfaces wireguard wg0 peer peer1 allowed-ips 10.20.0.0/24
set interfaces wireguard wg0 peer peer1 persistent-keepalive 25
set firewall zone lan interface wg0
set firewall policy from wan to local rule 50 action accept
set firewall policy from wan to local rule 50 protocol udp
set firewall policy from wan to local rule 50 destination port 51820
set routing static route 10.20.0.0/24 next-hop 10.255.1.2
commit
```

**VyOS (Fresh VM):**
```
configure
set system host-name vyos-1
set interfaces ethernet eth0 address dhcp
set interfaces ethernet eth1 address 10.20.0.1/24
set interfaces wireguard wg0 address 10.255.1.2/30
set interfaces wireguard wg0 port 51820
set interfaces wireguard wg0 private-key '<VYOS_WG_PRIVKEY>'
set interfaces wireguard wg0 peer bramble address <BRAMBLE_WAN_IP>
set interfaces wireguard wg0 peer bramble port 51820
set interfaces wireguard wg0 peer bramble public-key '<BRAMBLE_WG_PUBKEY>'
set interfaces wireguard wg0 peer bramble allowed-ips 10.255.1.1/32
set interfaces wireguard wg0 peer bramble allowed-ips 10.10.1.0/24
set interfaces wireguard wg0 peer bramble persistent-keepalive 25
set protocols static route 10.10.1.0/24 next-hop 10.255.1.1
commit
```

**MikroTik (Blank RouterOS v7 VM):**
```routeros
/system/identity/set name=mikrotik-1
/ip/dhcp-client/add interface=ether1 disabled=no
/ip/address/add address=10.20.0.1/24 interface=ether2
/interface/wireguard/add name=wg0 listen-port=51820
/ip/address/add address=10.255.1.2/30 interface=wg0
/interface/wireguard/peers/add interface=wg0 public-key="<BRAMBLE_WG_PUBKEY>" endpoint-address=<BRAMBLE_WAN_IP> endpoint-port=51820 allowed-address=10.255.1.1/32,10.10.1.0/24 persistent-keepalive=25
/ip/route/add dst-address=10.10.1.0/24 gateway=10.255.1.1
/interface/wireguard/print
```

**pfSense / OPNsense (Fresh VM):**
- Configure WAN = DHCP, LAN = `10.20.0.1/24`.
- **pfSense** (*VPN → WireGuard → Tunnels*): Listen Port `51820`, Interface `tun_wg0` `10.255.1.2/30`, Peer Public Key `<BRAMBLE_WG_PUBKEY>`, Endpoint `<BRAMBLE_WAN_IP>:51820`, Allowed IPs `10.255.1.1/32, 10.10.1.0/24`, Keepalive `25`. Allow UDP `51820` on WAN and add static route `10.10.1.0/24` via `10.255.1.1`.
- **OPNsense** (*VPN → WireGuard → Instances / Peers*): Instance Listen Port `51820`, Tunnel Address `10.255.1.2/30`, Peer Public Key `<BRAMBLE_WG_PUBKEY>`, Endpoint `<BRAMBLE_WAN_IP>:51820`, Allowed IPs `10.255.1.1/32, 10.10.1.0/24`, Keepalive `25`. Assign interface, allow UDP `51820` on WAN, and add pass rule on the WG interface.

#### Verify Lab 3
```
show vpn ipsec sa
show wireguard
ping 10.255.1.2
ping 10.20.0.1
```
