<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# WireGuard VPN

Bramble configures Linux kernel WireGuard interfaces directly via `wireguard-uapi` — no `wg` CLI or `wg-quick` scripts. WireGuard uses modern Noise protocol cryptography (Curve25519, ChaCha20-Poly1305, BLAKE2s), runs silently on UDP (responding only to authenticated peers), and works seamlessly for both **road-warrior remote access** and **site-to-site VPNs**.

---

## How WireGuard Routing & Zones Work

1. **Cryptokey Routing (`allowed-ips`):** WireGuard binds each peer's public key to the list of IP subnets (`allowed-ips`) that peer is permitted to send *from* and receive traffic *to*.
   - For a **road-warrior client** (laptop/phone), set `allowed-ips` to its single `/32` tunnel IP (e.g. `10.99.0.2/32`).
   - For a **site-to-site peer**, include both its tunnel IP (`10.99.0.2/32`) and its remote LAN subnet(s) (e.g. `10.20.1.0/24`), and add a matching static route (or BGP session) over `wg0`.
2. **Firewall Requirements:**
   - Permit inbound UDP on your `listen-port` (e.g. `51820/udp`) in `firewall policy from wan to local`.
   - Assign `wg0` to a firewall zone (either `lan` for full trust, or a dedicated `vpn` zone with explicit `vpn → lan`, `vpn → wan`, and `vpn → local` rules).
3. **MTU:** WireGuard adds 60 bytes of overhead over IPv4 (80 bytes over IPv6). The default `1420` MTU works cleanly over a 1500-byte Ethernet WAN; drop to `1412` on a 1492-byte PPPoE WAN.
4. **No Multicast:** WireGuard is Layer-3 point-to-multipoint and does not carry multicast, so use static routes or **BGP** (not OSPF/RIP) over `wg0`.

---

## Configuration (`interfaces wireguard <ifname>`)

Generate a keypair first using `generate wireguard keypair` (or `do generate wireguard keypair` in config mode):

```text
bramble# do generate wireguard keypair
Private key: cExamplePrivateKey...=
Public key:  pExampleServerPublicKey...=
```

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `address <cidr>` | Static IPv4/IPv6 CIDR | `[]` | Local tunnel IP (does **not** accept `dhcp`). |
| `listen-port <1-65535>` | `u16` | Ephemeral | UDP port for incoming handshakes (e.g. `51820`). |
| `private-key <base64>` | X25519 private key | Required | Local private key (redacted on all read paths). |
| `mtu <68-9216>` | `u32` | `1420` | Tunnel MTU (`1412` recommended over PPPoE). |
| `peer <name> public-key <key>` | X25519 public key | Required | Remote peer's public key. |
| `peer <name> preshared-key <key>` | Base64 PSK | Unset | Optional symmetric pre-shared key for post-quantum defense in depth. |
| `peer <name> endpoint <host:port>` | `IP:port` or `host:port` | Unset | Remote endpoint (set for site-to-site initiation; omit for roaming road-warrior clients). |
| `peer <name> persistent-keepalive <sec>` | `u16` | Unset | Keepalive interval (e.g. `25`) to keep upstream NAT pinholes open. |
| `peer <name> allowed-ips <cidr>` | CIDR (repeatable) | `[]` | Subnets routed to and accepted from this peer. |

---

## Example 1: Road-Warrior Remote Access Server

```text
# 1. WireGuard interface and client peer
bramble# set interfaces wireguard wg0 description "Road-Warrior VPN"
bramble# set interfaces wireguard wg0 address 10.99.0.1/24
bramble# set interfaces wireguard wg0 listen-port 51820
bramble# set interfaces wireguard wg0 private-key "cExamplePrivateKey...="
bramble# set interfaces wireguard wg0 peer laptop public-key "pExampleLaptopPubKey...="
bramble# set interfaces wireguard wg0 peer laptop allowed-ips 10.99.0.2/32

# 2. Permit WireGuard UDP/51820 from WAN to router
bramble# set firewall policy from wan to local rule 10 description "Allow WireGuard"
bramble# set firewall policy from wan to local rule 10 action accept
bramble# set firewall policy from wan to local rule 10 protocol udp
bramble# set firewall policy from wan to local rule 10 destination port 51820

# 3. Place wg0 in a vpn zone and allow VPN → LAN + VPN → WAN (full tunnel)
bramble# set firewall zone vpn interface wg0
bramble# set firewall policy from vpn to lan default-action accept
bramble# set firewall policy from vpn to wan default-action accept
bramble# set nat source rule 105 outbound-interface eth0
bramble# set nat source rule 105 source address 10.99.0.0/24
bramble# set nat source rule 105 translation address masquerade
bramble# commit
```

---

## Example 2: Site-to-Site Tunnel

On Site A (`10.10.1.0/24`), peering with Site B (`10.20.1.0/24` at `198.51.100.2:51820`):

```text
bramble# set interfaces wireguard wg1 address 10.99.1.1/30
bramble# set interfaces wireguard wg1 listen-port 51821
bramble# set interfaces wireguard wg1 private-key "cSiteAPrivateKey...="
bramble# set interfaces wireguard wg1 peer site-b public-key "pSiteBPublicKey...="
bramble# set interfaces wireguard wg1 peer site-b endpoint 198.51.100.2:51821
bramble# set interfaces wireguard wg1 peer site-b persistent-keepalive 25
bramble# set interfaces wireguard wg1 peer site-b allowed-ips 10.99.1.2/32
bramble# set interfaces wireguard wg1 peer site-b allowed-ips 10.20.1.0/24

bramble# set routing static route 10.20.1.0/24 next-hop 10.99.1.2
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show wireguard
```

Check `latest handshake` and `transfer: ... received, ... sent`:
- **No handshake:** Confirm UDP `listen-port` is allowed in `wan → local`, both sides have swapped public keys correctly, and the client's endpoint IP/port is reachable.
- **Handshake succeeds but no LAN/Internet access:** Check `firewall zone` assignment for `wg0`, confirm `vpn → lan` / `vpn → wan` policies exist, and verify `nat source` covers `10.99.0.0/24` if road-warrior clients route internet traffic through Bramble.

---

## Further Reading

- [IPsec Site-to-Site VPN (IKEv2)](ipsec.md) — standards-based site-to-site VPN for interop with Cisco/RouterOS/strongSwan/cloud gateways
- [Lab 3: IPsec & WireGuard](../../labs/lab_3_ipsec_wireguard.md)
- [IPv6 Dual-Stack + WireGuard + Port Knocking Recipe](../08-sample-configurations/ipv6-dual-stack-wireguard-portknock.md)
