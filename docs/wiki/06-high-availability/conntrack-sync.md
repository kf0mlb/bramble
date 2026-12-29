<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# Conntrack Synchronisation

[VRRP](vrrp.md) moves the gateway IP address during a failover; **Conntrack Synchronisation (`service conntrack-sync`)** continuously replicates the Linux kernel's `nf_conntrack` session table from the active router to the standby router so established TCP, UDP, and NAT flows survive a failover without being dropped by the new master's stateful firewall.

---

## Security & Wire Protocol (v3 Encrypted by Default)

Conntrack sync carries sensitive connection tuples (and injects kernel firewall state on the receiver), so Bramble enforces strict authentication and encryption:

- **Shared `secret` (16+ chars) and explicit `peer-address` are required at `commit`:** Any packet arriving from an IP other than `peer-address`, failing authentication, or skewed by more than **30 seconds** from the receiver's clock is silently dropped (and rate-limited in `show log`).
- **v3 ChaCha20-Poly1305 AEAD Encryption (Default):** Encrypts and authenticates every sync batch using a key derived from `secret`, preventing passive eavesdropping on the HA link. Set `encryption disable` only when interoperating with an older v2 HMAC-only node.
- **Dedicated Link Recommended:** Run conntrack sync over a dedicated point-to-point sync NIC (e.g. `eth2`, `10.10.254.1/30` ↔ `10.10.254.2/30`) or inside WireGuard, and never expose the sync UDP port to untrusted zones.
- **NTP Required:** Because batches are rejected if timestamps differ by >30 seconds, configure [NTP](../02-system-and-interfaces/system-administration.md#ntp-ssh-port--remote-syslog) on both nodes.

---

## Configuration (`service conntrack-sync`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Enables the conntrack replication daemon. |
| `interface <ifname>` | Interface name | Required | Interface carrying HA sync traffic. |
| `peer-address <ip>` | IP address | Required | Exact IP of the HA peer (packets from any other source are dropped). |
| `port <1-65535>` | `u16` | `3780` | UDP port for sync batches. |
| `sync-interval <sec>` | Seconds | `1` | How frequently state deltas are pushed to the peer. |
| `secret <16+ chars>` | String | Required | Shared secret identical on both nodes (redacted on all read paths). |
| `encryption <enable\|disable>` | `enable`, `disable` | `enable` | Enables v3 ChaCha20-Poly1305 wire encryption (`disable` falls back to v2 HMAC-SHA256 only). |
| `disable` | Flag | Enabled | Retains config while stopping the daemon. |

### Example: Dedicated HA Sync Link (`eth2`)

```text
# On Primary Router (10.10.254.1/30)
bramble# set interfaces ethernet eth2 description "HA Sync Link"
bramble# set interfaces ethernet eth2 address 10.10.254.1/30
bramble# set firewall zone ha interface eth2
bramble# set firewall policy from ha to local default-action accept

bramble# set service conntrack-sync enable true
bramble# set service conntrack-sync interface eth2
bramble# set service conntrack-sync peer-address 10.10.254.2
bramble# set service conntrack-sync port 3780
bramble# set service conntrack-sync sync-interval 1
bramble# set service conntrack-sync secret "Use-A-Long-Random-Shared-Secret-Here"
bramble# set service conntrack-sync encryption enable
bramble# commit
```

On the **Standby Router**, mirror the config with `eth2 address 10.10.254.2/30` and `peer-address 10.10.254.1`, using the **exact same `secret`**.

---

## Verification & Troubleshooting

```text
bramble> show conntrack-sync
```

Check:
- `auth` reports **`ChaCha20-Poly1305 AEAD (v3 encrypted)`**.
- TX/RX batch counters increment on both nodes.
- If batches are being dropped, inspect `show log | include conntrack-sync` — Bramble logs whether drops are due to a mismatched secret, clock skew (>30s), or protocol version mismatch.

---

## Further Reading

- [VRRP High Availability](vrrp.md) — virtual gateway IP failover
- [DHCPv4 Server](../07-services/dhcp.md) — replicating DHCP leases alongside conntrack state
- [HA Pair + LACP + IPsec + OSPF Recipe](../08-sample-configurations/ha-pair-with-ipsec-and-ospf.md)
