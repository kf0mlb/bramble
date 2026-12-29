<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# Network Address Translation (NAT)

Bramble compiles Source NAT (SNAT / Masquerade), Destination NAT (DNAT / Port Forwarding), and Hairpin NAT (NAT Loopback) directly into the Linux `nf_tables` `inet bramble` table alongside the zone-based firewall.

---

## How NAT Interacts with Routing and the Firewall

Understanding **Netfilter hook order** prevents 90% of NAT troubleshooting mistakes:

```text
Ingress Packet
     │
     ▼
1. prerouting (DNAT)        ← Destination IP/port rewritten HERE (e.g. WAN:443 → 10.10.1.50:443)
     │
     ▼
2. Routing Decision         ← Kernel routes based on the NEW destination IP (10.10.1.50 → eth1)
     │
     ▼
3. forward (Zone Firewall)  ← Firewall evaluates `wan → lan` against the POST-DNAT IP & port!
     │
     ▼
4. postrouting (SNAT)       ← Source IP rewritten HERE (e.g. 10.10.1.x → WAN IP)
     │
     ▼
Egress Packet
```

Three practical consequences follow directly from this pipeline:

1. **DNAT requires a matching firewall rule:** Translating a packet in `prerouting` does **not** automatically allow it through the `forward` hook. You must also permit the flow in `firewall policy from wan to lan` (or `wan → dmz`).
2. **Firewall rules see the *post-DNAT* destination:** If DNAT forwards external `WAN:2222` to internal `10.10.1.50:22`, the `wan → lan` firewall rule must match `destination address 10.10.1.50` and `destination port 22`.
3. **Firewall rules see the *pre-SNAT* source:** Because SNAT runs in `postrouting` *after* `forward`, `lan → wan` firewall rules always see the client's real private LAN IP (e.g. `10.10.1.42`), never the masqueraded WAN IP.
4. **No `@group` expansion in NAT:** NAT rules require literal IP addresses or CIDRs; referencing a firewall `@address-group` or `@port-group` inside `nat` is rejected at `commit`.

---

## Source NAT (`nat source rule <num>`)

Source NAT rewrites the **source IP address** of outbound packets leaving an interface in `postrouting`. Rules are evaluated in ascending numeric order (`rule 10`, `rule 100`, ...).

| Parameter | Values | Explanation |
| :--- | :--- | :--- |
| `description <text>` | String | Human-readable rule label. |
| `outbound-interface <ifname>` | Interface name (e.g. `eth0`, `pppoe0`, `eth2`) | Egress interface the packet leaves through. |
| `source address <cidr>` | IPv4 CIDR (e.g. `10.10.1.0/24`) | Source subnet(s) to translate. Omit to match all outbound sources on that interface. |
| `translation address <ip\|masquerade>` | `masquerade` or static IPv4 | `masquerade` dynamically tracks the egress interface's current IP (best for DHCP/PPPoE WANs). A static IP performs fixed SNAT (best for static public IP blocks). |

### Standard Dynamic WAN Masquerade

Use `masquerade` when your ISP assigns your WAN IP dynamically via DHCP or PPPoE:

```text
bramble# set nat source rule 100 description "Masquerade LAN to WAN"
bramble# set nat source rule 100 outbound-interface eth0
bramble# set nat source rule 100 source address 10.10.1.0/24
bramble# set nat source rule 100 translation address masquerade
bramble# commit
```

> [!TIP]
> If you have multiple internal VLANs (`10.10.10.0/24`, `10.10.20.0/24`, `10.10.30.0/24`), you can either write one `nat source` rule per subnet or summarize them with a single supernet rule (`source address 10.10.0.0/16`).

### Static 1:1 / Outbound SNAT (Multiple Public IPs)

When your ISP routes a static `/29` or `/28` block to your WAN interface and you want a specific internal server (e.g., a mail server `10.10.50.25`) to always egress with a dedicated public IP (`203.0.113.46`), place a **lower-numbered** SNAT rule before your catch-all masquerade rule:

```text
bramble# set nat source rule 10 description "Mail server static public IP"
bramble# set nat source rule 10 outbound-interface eth0
bramble# set nat source rule 10 source address 10.10.50.25/32
bramble# set nat source rule 10 translation address 203.0.113.46

bramble# set nat source rule 100 description "Masquerade all other LAN traffic"
bramble# set nat source rule 100 outbound-interface eth0
bramble# set nat source rule 100 source address 10.10.0.0/16
bramble# set nat source rule 100 translation address masquerade
bramble# commit
```

### Multi-WAN Source NAT

In a [Dual-WAN Failover or ECMP](../04-routing/wan-failover-and-ecmp.md) deployment, create a `nat source` rule for **each** WAN egress interface (`eth0` and `eth2`). Otherwise, when traffic fails over to the secondary WAN, private RFC 1918 source packets will leave the backup link untranslated and be dropped by the ISP.

```text
bramble# set nat source rule 100 description "Masquerade Primary WAN"
bramble# set nat source rule 100 outbound-interface eth0
bramble# set nat source rule 100 source address 10.10.0.0/16
bramble# set nat source rule 100 translation address masquerade

bramble# set nat source rule 110 description "Masquerade Backup WAN"
bramble# set nat source rule 110 outbound-interface eth2
bramble# set nat source rule 110 source address 10.10.0.0/16
bramble# set nat source rule 110 translation address masquerade
bramble# commit
```

---

## Destination NAT / Port Forwarding (`nat destination rule <num>`)

Destination NAT rewrites the **destination IP (and optionally destination port)** of incoming packets in `prerouting`, redirecting connections aimed at your router's WAN IP to an internal server.

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `description <text>` | String | Unset | Human-readable rule label. |
| `inbound-interface <ifname>` | Interface name | Unset | Ingress WAN interface (e.g. `eth0`, `pppoe0`). |
| `protocol <proto>` | `tcp`, `udp`, `tcp_udp` | Unset | Transport protocol(s) to forward. Required when matching ports. |
| `destination address <ip>` | IPv4 address | Unset | Optional specific WAN IP match (useful when the WAN holds multiple static public IPs). |
| `destination port <port>` | Port or `start-end` range | Unset | External port(s) on the router. |
| `translation address <ip>` | IPv4 address | Required | Internal target server IP. |
| `translation port <port>` | Port or range | Unset | Internal server port (defaults to `destination port` if omitted). |
| `hairpin [true\|false]` | Boolean | `false` | Enables **Hairpin NAT** (NAT loopback) so LAN clients can reach the server via the public WAN IP. |
| `disable [true\|false]` | Boolean | `false` | Temporarily disables the rule without deleting it. |

### Complete Port-Forwarding Example (DNAT + Firewall)

Forward external HTTPS (`443/tcp`) on `eth0` to an internal reverse proxy at `10.10.1.50:443`:

```text
# 1. Translate incoming WAN TCP/443 → 10.10.1.50:443
bramble# set nat destination rule 10 description "HTTPS to reverse proxy"
bramble# set nat destination rule 10 inbound-interface eth0
bramble# set nat destination rule 10 protocol tcp
bramble# set nat destination rule 10 destination port 443
bramble# set nat destination rule 10 translation address 10.10.1.50
bramble# set nat destination rule 10 translation port 443
bramble# set nat destination rule 10 hairpin true

# 2. Permit the translated flow in the zone-based firewall (post-DNAT IP & port)
bramble# set firewall policy from wan to lan rule 10 description "Allow HTTPS DNAT"
bramble# set firewall policy from wan to lan rule 10 action accept
bramble# set firewall policy from wan to lan rule 10 protocol tcp
bramble# set firewall policy from wan to lan rule 10 destination address 10.10.1.50
bramble# set firewall policy from wan to lan rule 10 destination port 443
bramble# commit
```

### Port Translation (External Port ≠ Internal Port)

Forward external `8443/tcp` to internal `443/tcp`:

```text
bramble# set nat destination rule 20 description "Alt HTTPS to internal app"
bramble# set nat destination rule 20 inbound-interface eth0
bramble# set nat destination rule 20 protocol tcp
bramble# set nat destination rule 20 destination port 8443
bramble# set nat destination rule 20 translation address 10.10.1.60
bramble# set nat destination rule 20 translation port 443

# Notice: firewall rule matches the POST-DNAT internal port (443), NOT 8443!
bramble# set firewall policy from wan to lan rule 20 description "Allow alt HTTPS DNAT"
bramble# set firewall policy from wan to lan rule 20 action accept
bramble# set firewall policy from wan to lan rule 20 protocol tcp
bramble# set firewall policy from wan to lan rule 20 destination address 10.10.1.60
bramble# set firewall policy from wan to lan rule 20 destination port 443
bramble# commit
```

---

## Hairpin NAT (NAT Loopback)

### Why Hairpin NAT Exists

Suppose your reverse proxy lives at `10.10.1.50` on the LAN, and `app.example.com` resolves to your public WAN IP (`203.0.113.45`). When a laptop on the **same LAN** (`10.10.1.42`) connects to `203.0.113.45:443`:

1. Without Hairpin NAT, the router DNATs the destination to `10.10.1.50`, but leaves the source IP as `10.10.1.42`.
2. `10.10.1.50` replies **directly** over Layer 2 to `10.10.1.42` (bypassing the router).
3. The laptop drops the reply because it expected a packet from `203.0.113.45`, not `10.10.1.50` (asymmetric routing).

Setting `hairpin true` on the `nat destination` rule solves this automatically: Bramble emits both a loopback DNAT rule for internal interfaces and a corresponding `postrouting` masquerade rule so return traffic routes back through Bramble cleanly.

> [!IMPORTANT]
> **Hairpin NAT relies on your internet zone being named `wan`.** Bramble automatically applies hairpin masquerade to interfaces in zones **other than `wan`**. If your WAN zone is named something else (e.g. `internet`), hairpin behavior will not match the intended interfaces.

> [!TIP]
> For high-bandwidth internal access to self-hosted services, consider **split-horizon DNS** (resolving `app.example.com` directly to `10.10.1.50` on LAN) instead of Hairpin NAT so traffic stays on your LAN switch without hairpinning through the router's CPU.

---

## Troubleshooting NAT

| Symptom | Likely Cause & Fix |
| :--- | :--- |
| LAN clients cannot reach the Internet at all | Missing `nat source` rule for the active WAN interface (`eth0` or `pppoe0`), or missing `firewall policy from lan to wan default-action accept`. |
| Port forward times out from external networks | Missing `firewall policy from wan to lan` (or `wan → dmz`) accept rule, or the firewall rule matches the external port instead of the post-DNAT internal port. |
| Port forward works externally, fails from LAN via domain name | Enable `hairpin true` on the `nat destination` rule (and confirm the WAN zone is named `wan`), or configure split-horizon DNS. |
| Failover to backup WAN breaks existing connections | Ensure `nat source` exists for both WANs and `routing wan-failover flush-conntrack true` is enabled so stale NAT entries from the dead WAN are cleared. |
| Inspect active translations | Run `show conntrack` to see original and reply tuples (e.g. `src=10.10.1.42 dst=1.1.1.1 ... src=1.1.1.1 dst=203.0.113.45`). |

---

## Further Reading

- [Zone-Based Firewall](zone-based-firewall.md) — writing the companion `wan → lan` / `wan → dmz` policies and port-knocked DNAT
- [WAN Failover & ECMP](../04-routing/wan-failover-and-ecmp.md) — conntrack flushing during multi-WAN failover
- [Prosumer VLAN Edge Recipe](../08-sample-configurations/prosumer-vlan-edge.md) — full working example with PPPoE, SNAT, DNAT, and Hairpin NAT
