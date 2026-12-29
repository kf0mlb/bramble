<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Dynamic DNS (DDNS)

Bramble's built-in Dynamic DNS client (`service ddns`) monitors your WAN public IP address and automatically updates DNS records whenever your ISP rotates your IP — ideal for self-hosted services and [WireGuard](../05-vpn-and-tunnels/wireguard.md) road-warrior endpoints on residential connections.

---

## Supported Providers

- **`cloudflare`:** Updates an existing DNS record via the Cloudflare v4 API using a scoped API Bearer Token (`Zone:DNS:Edit`).
- **`duckdns`:** Updates `<subdomain>.duckdns.org` using your DuckDNS token.
- **`generic`:** Calls any custom HTTPS update endpoint (`url`).

---

## Configuration (`service ddns <profile>`)

| Parameter | Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `provider <p>` | `cloudflare`, `duckdns`, `generic` | `generic` | DDNS provider implementation. |
| `hostname <fqdn>` | FQDN | Required (`cloudflare`, `duckdns`) | Record to update (e.g. `gw.example.com`). |
| `token <secret>` | API token | Required (`cloudflare`, `duckdns`) | Provider API token (redacted on all read paths). |
| `zone <zone>` | DNS zone | Unset | Cloudflare zone name (e.g. `example.com`). |
| `url <http(s)://...>` | URL | Required (`generic`) | Custom HTTPS update URL for `generic` provider. |
| `interface <ifname>` | Interface name | Unset | Optional WAN interface to read the public IP from (e.g. `eth0`, `pppoe0`). |
| `interval <sec>` | `>= 30` | `300` | Check/update interval in seconds. |

### Example: Cloudflare DDNS on `pppoe0`

```text
bramble# set service ddns home-cf provider cloudflare
bramble# set service ddns home-cf hostname gw.example.com
bramble# set service ddns home-cf zone example.com
bramble# set service ddns home-cf token "cf-scoped-dns-edit-token"
bramble# set service ddns home-cf interface pppoe0
bramble# set service ddns home-cf interval 300
bramble# commit
```

---

## Verification

```text
bramble> show ddns
```

Inspect `Last IP`, `Last Update`, and any HTTP/API error messages (also logged in `show log | include ddns`).
