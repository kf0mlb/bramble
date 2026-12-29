<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# IPsec Site-to-Site VPN (IKEv2)

Bramble implements a pure-Rust **IKEv2 (RFC 7296)** control plane paired directly with the Linux kernel **XFRM** (`NETLINK_XFRM`) ESP data plane — no `strongSwan` or `Libreswan` daemon required.

---

## Design & Cryptographic Scope

Bramble's IKEv2 daemon supports `IKE_SA_INIT`, constant-time `IKE_AUTH` PSK verification (plus optional `remote-id` pinning), multi-proposal negotiation, multiple traffic-selector tunnels per peer, Perfect Forward Secrecy (PFS), encrypted `INFORMATIONAL` Dead Peer Detection (DPD), and automatic `CREATE_CHILD_SA` soft-rekeying at **80% of configured lifetime** (deleting superseded XFRM SAs cleanly).

Two legacy features are intentionally refused at `commit`:

| Refused Setting | Why |
| :--- | :--- |
| `key-exchange ikev1` | IKEv1 (RFC 2408/2409) was formally deprecated by the IETF in RFC 9395 due to cryptographic weaknesses, Aggressive Mode PSK exposure, and state-machine complexity. Bramble is **IKEv2-only**. |
| `dh-group 14` / `pfs dh-group14` | Bramble uses `ring` for constant-time cryptography, providing **ECDH P-256 (`19`)**, **ECDH P-384 (`20`)**, and **X25519 (`31`)**. Legacy finite-field MODP-2048 (`14`) is omitted. |
| Per-tunnel `esp-group` | All `tunnel <n>` entries of a peer share one CHILD_SA and use `default-esp-group`; configure all tunnels' traffic selectors under that peer. |

---

## Firewall Requirements for IPsec

Permit the following on `wan → local` from your peer's IP:
- **UDP port `500`** (IKEv2 negotiation)
- **UDP port `4500`** (NAT-T encapsulated IKEv2/ESP)
- **ESP (IP protocol `50`)** when peers communicate directly without NAT

Also ensure your `nat source` masquerade rule does **not** masquerade traffic destined for the remote VPN subnet before XFRM policy matching, and ensure your zone firewall permits traffic between the local and remote subnets (or pair IPsec with a [VTI interface](vti.md) for route-based firewalling).

---

## Configuration (`vpn ipsec`)

Configuration has three building blocks:

1. **IKE Group (Phase 1):** `vpn ipsec ike-group <name>`
   - `key-exchange ikev2`
   - `lifetime <seconds>` (default `28800`)
   - `proposal <n> encryption <aes256|aes128|aes256gcm16>`
   - `proposal <n> hash <sha256|sha512|sha1>`
   - `proposal <n> dh-group <19|20|31>` (default `19`)
2. **ESP Group (Phase 2):** `vpn ipsec esp-group <name>`
   - `lifetime <seconds>` (default `3600`)
   - `pfs <disable|enable|dh-group19|dh-group20|dh-group31>` (default `disable`)
   - `proposal <n> encryption <aes256|aes128|aes256gcm16>`
   - `proposal <n> hash <sha256|sha512|sha1>`
3. **Site-to-Site Peer:** `vpn ipsec site-to-site peer <remote_ip>`
   - `local-address <local_wan_ip>`
   - `connection-type <initiate|respond>`
   - `ike-group <name>` / `default-esp-group <name>`
   - `authentication mode pre-shared-secret`
   - `authentication pre-shared-secret "<secret>"` (redacted on all read paths)
   - `authentication remote-id "<id>"` *(optional — pins the peer's IKE ID payload in addition to PSK verification)*
   - `tunnel <n> local prefix <cidr>` & `tunnel <n> remote prefix <cidr>` (repeatable)

### Example: Site-to-Site IKEv2 with PFS & Multiple Tunnels

```text
# 1. Phase 1 (IKEv2)
bramble# set vpn ipsec ike-group IKE-MAIN key-exchange ikev2
bramble# set vpn ipsec ike-group IKE-MAIN lifetime 28800
bramble# set vpn ipsec ike-group IKE-MAIN proposal 1 encryption aes256
bramble# set vpn ipsec ike-group IKE-MAIN proposal 1 hash sha256
bramble# set vpn ipsec ike-group IKE-MAIN proposal 1 dh-group 19

# 2. Phase 2 (ESP with ECDH P-256 PFS)
bramble# set vpn ipsec esp-group ESP-MAIN lifetime 3600
bramble# set vpn ipsec esp-group ESP-MAIN pfs dh-group19
bramble# set vpn ipsec esp-group ESP-MAIN proposal 1 encryption aes256
bramble# set vpn ipsec esp-group ESP-MAIN proposal 1 hash sha256

# 3. Peer definition
bramble# set vpn ipsec site-to-site peer 198.51.100.2 local-address 203.0.113.45
bramble# set vpn ipsec site-to-site peer 198.51.100.2 connection-type initiate
bramble# set vpn ipsec site-to-site peer 198.51.100.2 ike-group IKE-MAIN
bramble# set vpn ipsec site-to-site peer 198.51.100.2 default-esp-group ESP-MAIN
bramble# set vpn ipsec site-to-site peer 198.51.100.2 authentication mode pre-shared-secret
bramble# set vpn ipsec site-to-site peer 198.51.100.2 authentication pre-shared-secret "SuperSecretPSK!"
bramble# set vpn ipsec site-to-site peer 198.51.100.2 authentication remote-id "branch-gw.example.net"
bramble# set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 local prefix 10.10.1.0/24
bramble# set vpn ipsec site-to-site peer 198.51.100.2 tunnel 1 remote prefix 10.20.1.0/24
bramble# set vpn ipsec site-to-site peer 198.51.100.2 tunnel 2 local prefix 10.10.2.0/24
bramble# set vpn ipsec site-to-site peer 198.51.100.2 tunnel 2 remote prefix 10.20.2.0/24
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show vpn ipsec status
bramble> show vpn ipsec sa
bramble> show log | include ipsec
```

- **Proposal mismatch (`NO_PROPOSAL_CHOSEN`):** Confirm both peers agree on encryption (`aes256` / `aes256gcm16`), hash (`sha256`), and DH group (`19`, `20`, or `31` — remember DH group `14` is not supported).
- **Authentication failure (`AUTHENTICATION_FAILED`):** Verify identical PSK on both ends and confirm `remote-id` matches the peer's advertised IKE ID.
- **SA established, traffic not passing:** Check traffic selectors (`local prefix` ↔ `remote prefix` must be mirror images on the two routers) and check `show firewall statistics` for dropped traffic.

---

## Further Reading

- [VTI (Virtual Tunnel Interface)](vti.md) — route-based IPsec tunnels for running BGP or OSPF over IPsec
- [WireGuard VPN](wireguard.md) — lighter-weight modern VPN alternative
- Automated Interop Labs: [Lab 3: IPsec & WireGuard](../../labs/lab_3_ipsec_wireguard.md) · [Lab 20: IPsec Interop with RouterOS 7](../../labs/lab_20_ipsec_routeros.md)
