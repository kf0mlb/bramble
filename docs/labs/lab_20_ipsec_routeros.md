### Lab 20: IPsec IKEv2 + Kernel ESP Data Plane (RFC 7296 / 4868) — Bramble ↔ MikroTik RouterOS 7

> **Status:** `[x]` **Verified & Automated** (2026-12-08) via `tests/vbox/test_suite.py` (`ros_ipsec` against MikroTik RouterOS 7.24.7 + `ipsec` Bramble ↔ Bramble).

Standalone site-to-site IPsec IKEv2 (AES-256-CBC / HMAC-SHA256-128 / DH Group 19 ECP-256) and kernel XFRM ESP data-plane lab between `bramble-r1` and **MikroTik RouterOS 7.24.7**, verifying both IKEv2/Child SA establishment and encrypted ICMP traffic (`10.122.0.1 ↔ 10.121.0.1`) across the ESP tunnel.

- **VMs:** `bramble-r1` + `routeros-r1` (MikroTik RouterOS 7.24.7)
- **Wiring:**
  - `eth1` / `ether2` → `bramble-p2p` (`10.99.0.1/30` ↔ `10.99.0.2/30`)
  - Protected subnets: `10.121.0.0/24` (`eth3` on Bramble) ↔ `10.122.0.0/24` (`lo-ipsec` on RouterOS)

```mermaid
flowchart LR
    r1["bramble-r1 (Initiator)<br/>eth1: 10.99.0.1/30<br/>eth3: 10.121.0.1/24"] ===|"IKEv2 UDP/500 + ESP (AES256/SHA256/DH19)"| ros["routeros-r1 (Responder, RouterOS 7.24.7)<br/>ether2: 10.99.0.2/30<br/>lo-ipsec: 10.122.0.1/24"]
```

#### Automated Runner
```powershell
python -u tests/vbox/test_suite.py ros_ipsec ipsec
```

#### bramble-r1 (Fresh VM)
```
configure
delete interfaces ethernet eth1 address
set interfaces ethernet eth1 address 10.99.0.1/30
set interfaces ethernet eth3 address 10.121.0.1/24
set firewall zone lan interface eth3
set firewall policy from lan to local default-action accept
set vpn ipsec ike-group IKE-ROS key-exchange ikev2
set vpn ipsec ike-group IKE-ROS proposal 1 encryption aes256
set vpn ipsec ike-group IKE-ROS proposal 1 hash sha256
set vpn ipsec ike-group IKE-ROS proposal 1 dh-group 19
set vpn ipsec esp-group ESP-ROS proposal 1 encryption aes256
set vpn ipsec esp-group ESP-ROS proposal 1 hash sha256
set vpn ipsec site-to-site peer 10.99.0.2 local-address 10.99.0.1
set vpn ipsec site-to-site peer 10.99.0.2 connection-type initiate
set vpn ipsec site-to-site peer 10.99.0.2 ike-group IKE-ROS
set vpn ipsec site-to-site peer 10.99.0.2 default-esp-group ESP-ROS
set vpn ipsec site-to-site peer 10.99.0.2 authentication mode pre-shared-secret
set vpn ipsec site-to-site peer 10.99.0.2 authentication pre-shared-secret BrambleRosIpsec123
set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 local prefix 10.121.0.0/24
set vpn ipsec site-to-site peer 10.99.0.2 tunnel 1 remote prefix 10.122.0.0/24
set routing static route 10.122.0.0/24 next-hop 10.99.0.2
commit
```

#### routeros-r1 (MikroTik RouterOS 7.24.7)
```routeros
/interface bridge add name=lo-ipsec
/ip address add address=10.99.0.2/30 interface=ether2
/ip address add address=10.122.0.1/24 interface=lo-ipsec
/ip route add dst-address=10.121.0.0/24 gateway=10.99.0.1
/ip ipsec profile add name=prof-bramble enc-algorithm=aes-256 hash-algorithm=sha256 dh-group=ecp256
/ip ipsec proposal add name=prop-bramble auth-algorithms=sha256 enc-algorithms=aes-256-cbc pfs-group=none
/ip ipsec peer add name=peer-bramble address=10.99.0.1/32 local-address=10.99.0.2 profile=prof-bramble exchange-mode=ike2 passive=yes
/ip ipsec identity add peer=peer-bramble auth-method=pre-shared-key secret=BrambleRosIpsec123
/ip ipsec policy add peer=peer-bramble tunnel=yes src-address=10.122.0.0/24 dst-address=10.121.0.0/24 proposal=prop-bramble
```

#### Verify Lab 20
```
# On bramble-r1:
show vpn ipsec
# Expected: 10.99.0.2 ikev2 up 10.121.0.0/24 <-> 10.122.0.0/24 with matching SPIs.

# On routeros-r1:
/ip ipsec active-peers print terse
/ip ipsec installed-sa print terse
/ping 10.121.0.1 src-address=10.122.0.1 count=2
# Expected: state=established, 2 mature ESP SAs, and 2/2 encrypted ICMP replies.
```

#### Verification & Interop Fixes Made
- **Caught by RouterOS 7 ESP data-plane verification (`0.14.20`–`0.14.21`):**
  1. `image/init` did not `modprobe` `xfrm_user`, `esp4`, `esp6`, or crypto modules (`echainiv`, `seqiv`, `cbc`, `hmac`, `sha256_generic`, `sha512_generic`, `aes_generic`, `gcm`, `authenc`) at boot, causing `NETLINK_XFRM` to fail with `EPROTONOSUPPORT` (os error 93) and then `ENOENT` (os error 2) for `echainiv`. Added all XFRM/ESP/crypto modules to `image/init` and `image/build_image.sh`.
  2. `crates/bramble-dataplane/src/xfrm.rs` sent `XFRM_MSG_UPDSA` (26) to install new SAs, which Linux rejects with `ESRCH` (os error 3) when no SA exists yet. Fixed `upsert_sa` to send `XFRM_MSG_NEWSA` (16) first and fall back to `XFRM_MSG_UPDSA` on `EEXIST`.
- Re-verified (`ros_ipsec`, 27.4s): IKEv2 established in <1s, kernel XFRM SAs and policies installed cleanly, and RouterOS ↔ Bramble encrypted ESP pings succeeded end-to-end.
