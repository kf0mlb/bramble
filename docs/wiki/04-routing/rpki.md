<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# RPKI / RTR Origin Validation

Bramble implements a pure-Rust **RPKI-to-Router (RTR) client (RFC 8210 v0/v1)** and **BGP Prefix Origin Validation (RFC 6811)**. It syncs Validated ROA Payloads (VRPs) from an external RPKI validator (such as Routinator, StayRTR, or Fort) and lets your BGP route-maps drop or deprioritize hijacked/mis-originated prefixes.

---

## How RPKI Origin Validation Works

1. Your RPKI relying-party cache (e.g. Routinator on TCP `3323` or `8282`) cryptographically validates Route Origin Authorizations (ROAs) from the Regional Internet Registries (ARIN, RIPE, APNIC, LACNIC, AFRINIC).
2. Bramble connects over RTR (RFC 8210), downloads the IPv4 and IPv6 VRP tables, and keeps them synchronized every `poll-interval` seconds.
3. For every incoming BGP route, Bramble evaluates the prefix, prefix length, and origin ASN against the VRP table and classifies it as:
   - **`valid`**: Covered by a matching ROA with the expected origin ASN and prefix length `<= maxLength`.
   - **`invalid`**: Covered by a ROA, but either originated by an unauthorized ASN or more specific than `maxLength`.
   - **`not-found`**: No ROA covers this prefix.
4. A BGP `route-map` matches `match rpki invalid` (to `deny` hijacks) or `match rpki valid` (for example, to boost `local-preference`).

---

## Configuration (`routing rpki`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `enable [true\|false]` | Boolean | `false` | Enables the RTR client daemon. |
| `poll-interval <sec>` | `>= 10` | `300` | Seconds between RTR serial-query refreshes (minimum `10` enforced at `commit`). |
| `cache <name> host <ip\|host>` | IP or hostname | Required | Address of the RTR cache server. |
| `cache <name> port <1-65535>` | `u16` | `3323` | TCP port of the RTR cache server. |

### Example: Sync VRPs & Drop RPKI-Invalid eBGP Routes

```text
# 1. Connect to local Routinator / StayRTR cache
bramble# set routing rpki enable true
bramble# set routing rpki poll-interval 60
bramble# set routing rpki cache primary host 10.88.0.2
bramble# set routing rpki cache primary port 8282

# 2. Define a route-map that rejects RPKI-Invalid prefixes and permits Valid/Not-Found
bramble# set routing route-map RPKI_IN rule 10 action deny
bramble# set routing route-map RPKI_IN rule 10 match rpki invalid
bramble# set routing route-map RPKI_IN rule 20 action permit

# 3. Attach the route-map to your eBGP peer
bramble# set routing bgp 65001 router-id 1.1.1.1
bramble# set routing bgp 65001 neighbor 10.88.0.2 remote-as 65002
bramble# set routing bgp 65001 neighbor 10.88.0.2 route-map-in RPKI_IN
bramble# commit
```

---

## Verification & Troubleshooting

```text
bramble> show rpki
# Expected: cache `primary` 10.88.0.2:8282 state=Connected serial=1 VRPs: v4=... v6=...

bramble> show bgp
bramble> show routes
```

- **Fail-open on empty cache:** If no RTR cache is reachable, prefixes evaluate as `not-found`, so a `deny invalid / permit rest` policy will not drop legitimate Internet routes during validator maintenance.
- **Validation error on `poll-interval`:** Values below `10` seconds are rejected at `commit`.

---

## Further Reading

- [BGP-4 & MP-BGP](bgp.md) — route-maps and inbound BGP filtering
- [BGP ISP Edge Recipe](../08-sample-configurations/bgp-isp-edge-with-rpki-and-bfd.md)
- [Lab 14: RPKI-to-Router & Origin Validation](../../labs/lab_14_rpki.md)
