# ACME / Let's Encrypt Automatic TLS Guide

Bramble includes a pure-Rust ACMEv2 client (RFC 8555) that automatically provisions and renews TLS certificates for the Management REST API and Web UI (`service api acme`), storing account keys and certificates persistently under `/config/acme` (which survives reboots and A/B firmware slot switches).

## 1. Choosing a Challenge Method

| Method | RFC | Inbound Port | Wildcards (`*.domain`) | Credentials Needed | Best Scenario |
|---|---|---|---|---|---|
| **`http-01`** *(default)* | RFC 8555 §8.3 | TCP `80` (configurable via `http-port`) | No | None | Direct public WAN IP with port 80 reachable. |
| **`dns-01`** | RFC 8555 §8.4 | **None** | **Yes** | DNS provider API token or webhook | Router behind CGNAT / double-NAT, firewalled WAN with no open ports, or wildcard certs. |
| **`tls-alpn-01`** | RFC 8737 | TCP `443` (configurable via `tls-alpn-port`) | No | None | Residential ISPs that block inbound port 80 while allowing port 443. |

> [!TIP]
> Always test new setups with `set service api acme staging true` first! Let's Encrypt production enforces a strict limit of 5 duplicate certificates per week.

---

## 2. Cloudflare API Token Permissions

Both **ACME `dns-01` (Cloudflare)** and **Dynamic DNS (`service ddns ... provider cloudflare`)** use Cloudflare scoped API Tokens (`Authorization: Bearer <token>`).

### Minimum Required Permissions
Create a custom API Token in **Cloudflare Dashboard → My Profile → API Tokens → Create Token → Custom Token**:

| Permission | Scope | Purpose |
|---|---|---|
| **Zone → Zone → Read** | Include → Specific zone (`example.com`) | Resolves the Cloudflare Zone ID from the hostname (optional if `zone-id` is configured explicitly). |
| **Zone → DNS → Edit** | Include → Specific zone (`example.com`) | Creates and deletes `_acme-challenge.<domain>` `TXT` records (ACME `dns-01`) and creates/updates `A` records (DDNS). |

- **Not required:** `Zone:Edit`, `Account:*`, or Global API Key. Keep the token scoped to only the specific zone(s) Bramble manages.
- Bramble redacts `api-token` (`"********"`) in `show configuration` and `GET /api/v1/config`.

---

## 3. Configuration Scenarios

### Scenario A: `http-01` (Default — TCP Port 80)
Requires inbound TCP port `80` to reach the router (and a `wan -> local` firewall rule permitting TCP/80).

```text
configure
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol tcp
set firewall policy from wan to local rule 20 destination port 80

set service api enable true
set service api acme enable true
set service api acme challenge http-01
set service api acme domain router.example.com
set service api acme email admin@example.com
set service api acme staging true
commit
save
```

### Scenario B: `dns-01` with Cloudflare (No Inbound Ports + Wildcard Support)
Requires **zero open inbound ports** on WAN. Bramble creates `_acme-challenge.<domain>` `TXT`, waits `propagation-delay` seconds (default `20`), triggers Let's Encrypt validation, and deletes the `TXT` record automatically afterward (including on failure).

```text
configure
set service api enable true
set service api acme enable true
set service api acme challenge dns-01
set service api acme domain router.example.com
set service api acme domain "*.example.com"
set service api acme email admin@example.com
set service api acme dns provider cloudflare
set service api acme dns api-token <your-cloudflare-token>
# Optional: skip Zone:Read lookup by specifying the Zone ID directly
# set service api acme dns zone-id <cloudflare-zone-id>
set service api acme dns propagation-delay 25
set service api acme staging true
commit
save
```

### Scenario C: `dns-01` with DuckDNS or Generic Webhook (Any Registrar)

**DuckDNS:**
```text
set service api acme challenge dns-01
set service api acme domain myrouter.duckdns.org
set service api acme dns provider duckdns
set service api acme dns api-token <your-duckdns-token>
```

**Generic Webhook (Route 53, Porkbun, DigitalOcean, Namecheap, RFC 2136, etc.):**
```text
set service api acme challenge dns-01
set service api acme domain router.example.com
set service api acme dns provider webhook
set service api acme dns webhook-url https://dns-hook.example.com/acme
set service api acme dns api-token <optional-bearer-secret>
```
Bramble sends `HTTP POST` with `Content-Type: application/json` (and `Authorization: Bearer <api-token>` when set):
- **Present:** `{"action": "present", "fqdn": "_acme-challenge.router.example.com", "value": "<base64url-sha256>"}`
- **Cleanup:** `{"action": "cleanup", "fqdn": "_acme-challenge.router.example.com", "value": "<base64url-sha256>"}`

### Scenario D: `tls-alpn-01` (RFC 8737 — TCP Port 443)
Use when your ISP blocks port 80, but TCP port `443` can reach the router. Bramble listens on `tls-alpn-port` (default `443`), negotiates ALPN `acme-tls/1`, and presents a short-lived self-signed certificate carrying the critical `id-pe-acmeIdentifier` (`1.3.6.1.5.5.7.1.31`) extension.

```text
configure
set firewall policy from wan to local rule 20 action accept
set firewall policy from wan to local rule 20 protocol tcp
set firewall policy from wan to local rule 20 destination port 443

set service api enable true
set service api acme enable true
set service api acme challenge tls-alpn-01
set service api acme tls-alpn-port 443
set service api acme domain router.example.com
set service api acme email admin@example.com
set service api acme staging true
commit
save
```

---

## 4. Verification, Renewal & Persistence

- **CLI status:** `show acme` displays the active challenge method, directory URL, domains, certificate state, attempt count, and last error.
- **API / Web UI:** `GET /api/v1/acme`, `POST /api/v1/acme/renew`, and **System → System & Access → ACME TLS**.
- **Persistence & Security:** Account keys (`account.pkcs8`) and leaf private keys (`key.pem`) are stored under `/config/acme` (`0700` directory, `0600` key files, permissions repaired on every write) and survive both reboots and A/B firmware slot switches.
- **Auto-renewal:** Bramble automatically renews certificates once they are 60 days old.
