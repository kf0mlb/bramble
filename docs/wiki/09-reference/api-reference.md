<p align="center">
  <img src="../../assets/mascot-default.png" alt="Otis Bramble" width="120" />
</p>

# REST & WebSocket API Reference

`brambled` serves a small JSON API and the single-page Web UI from the same listener. The Web UI is a client of this API and nothing more — every control in it maps to a call documented here.

---

## 10.1 Enabling the Listener

```
bramble# set service api enable true
bramble# set service api port 8080
bramble# set service api listen-address 10.10.1.1
bramble# set service api cors-allow-origin "https://dash.example.net"
bramble# commit
```

| Option | Default | Notes |
| :--- | :--- | :--- |
| `enable` | `false` | Off until you turn it on |
| `port` | `8080` | |
| `listen-address` | all addresses | Bind to a management address to keep the API off other zones |
| `cors-allow-origin` | unset | Sent as `Access-Control-Allow-Origin`. `*` disables origin isolation — use a specific origin. |

> [!NOTE]
> By default, the API serves **HTTPS** using the first available identity: **ACMEv2** (`service api acme`), **static PEM files** (`service api tls cert`/`key`), or an **auto-generated persistent self-signed ECDSA P-256 certificate** stored under `/config/tls/`. To explicitly serve plain HTTP (for lab automation), set `set service api allow-insecure-http true`. See [ACME / Let's Encrypt Automatic TLS](../07-services/acme-tls.md).

---

## 10.2 Authentication

```http
POST /api/v1/auth/login
Content-Type: application/json

{ "username": "admin", "password": "…" }
```

```json
{ "token": "eyJ….AbC…", "username": "admin", "level": "admin" }
```

The token is an HMAC-SHA256 bearer token over `username:pw_fingerprint:jti:expiry`, valid for **24 hours**. Because it binds to a fingerprint of the account's current password hash and carries a unique random 8-byte `jti` nonce, rotating a password immediately invalidates all previously issued tokens, and `POST /api/v1/auth/logout` revokes the active token server-side without colliding with an immediate re-login. Send it on every other request:

```
Authorization: Bearer <token>
```

A `token=<token>` query parameter is accepted as well, for the WebSocket endpoint where headers are awkward.

| Response | Meaning |
| :--- | :--- |
| `401` on login | Wrong credentials, or no such account. A configuration with **no** accounts rejects every login — it is a lockout to fix from the console, not an open door. |
| `401` on a request | Missing, malformed, or expired token, or the account has since been deleted |
| `403` on a request | Valid token, but the account's privilege level is too low for that route |

`level` in the login response is **advisory** — the Web UI uses it to hide controls. Enforcement happens server-side on every request, and the level is re-read from the running configuration each time, so demoting an account takes effect immediately rather than when its token expires.

---

## 10.3 Privilege Levels per Route

| Level | Routes |
| :--- | :--- |
| `read-only` | Every `GET`, plus `POST /api/v1/cli/complete`, `/api/v1/auth/change-password`, `/api/v1/auth/logout` |
| `operator` | `POST /api/v1/dhcp/clear`, `/api/v1/firewall/port-knocking/clear`, `/tools/ping`, `/tools/traceroute`, `/tools/wg-keygen` |
| `admin` | Everything else, including every `/api/v1/config/*` mutation |

Anything not listed defaults to `admin`, so a route added later is locked down until someone classifies it.

---

## 10.4 Configuration

| Method | Path | Level | Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/v1/config` | read-only | Running config: `{ revision, curly, config }` |
| `GET` | `/api/v1/config/candidate` | read-only | `{ has_changes, diff, config }` |
| `POST` | `/api/v1/config/set` | admin | Stage a `set` |
| `POST` | `/api/v1/config/delete` | admin | Stage a `delete` |
| `POST` | `/api/v1/config/commit` | admin | Validate and apply the candidate |
| `POST` | `/api/v1/config/commit-confirm` | admin | `{ "minutes": 5 }` (optional, defaults to `5`) — commit with cross-session auto-rollback timer |
| `POST` | `/api/v1/config/confirm` | admin | Confirm an active `commit-confirm` timer and save running config |
| `POST` | `/api/v1/config/discard` | admin | Throw the candidate away |
| `GET` | `/api/v1/config/history` | read-only | Commit revisions with diffs |
| `POST` | `/api/v1/config/rollback` | admin | `{ "revision": 7 }` |

> [!IMPORTANT]
> The `config` object in `GET /api/v1/config` and `/config/candidate` is **redacted**. Password hashes, WireGuard private keys, IPsec pre-shared secrets, PPPoE/DDNS/ACME credentials, BGP/Babel/IS-IS/NHRP keys, and SNMP v1/v2c community strings come back as `<redacted>` (or `<redacted-N>` for SNMP community map keys). A field that is set reads `"<redacted>"`; a field that is unset is absent, so you can still tell *which* secrets exist. Never write a redacted config back — you would overwrite real credentials with the literal placeholder.

### Staging a change

Send a structured path, not a shell string. Values containing spaces — descriptions, banners — break under shell tokenization:

```http
POST /api/v1/config/set
{ "path": ["system", "login", "user", "noc", "level", "operator"] }
```

```http
POST /api/v1/config/set
{ "path": ["interfaces", "ethernet", "eth1", "description", "Office LAN uplink"] }
```

A `{ "command": "set system host-name gate" }` form exists for convenience and is tokenized shell-style. Use `path` in anything you write.

`delete` takes the same shape:

```http
POST /api/v1/config/delete
{ "path": ["firewall", "policies", "lan", "wan", "rule", "30"] }
```

Neither call applies anything. `POST /api/v1/config/commit` validates the whole candidate and reconciles the dataplane; a validation failure returns the error and changes nothing.

---

## 10.5 Operational State

All `read-only`, all `GET`.

| Path | Returns |
| :--- | :--- |
| `/api/v1/system/status` | Hostname, uptime, load, memory, disk |
| `/api/v1/system/metrics` | Live CPU, memory, and system telemetry snapshot |
| `/api/v1/system/audit` | Persistent configuration audit log entries (`/config/audit.jsonl`) |
| `/api/v1/system/auth-lockouts` | Active SSH/API authentication IP lockouts & failure counts |
| `/api/v1/system/image` | Running version, active/inactive A/B slot, and pending upgrade status |
| `/api/v1/interfaces` | Kernel interface state and counters |
| `/api/v1/routes` | Kernel routing table, including protocol tags |
| `/api/v1/routing` | BGP / OSPF / OSPFv3 / RIP / RIPng / Babel / IS-IS / EVPN / RPKI / NHRP / MPLS / RSVP-TE / SR / BFD / multicast state |
| `/api/v1/firewall` | Zone-pair matrix with hit counters |
| `/api/v1/nat` | SNAT, DNAT, and hairpin rules |
| `/api/v1/dhcp/leases` | Active DHCPv4 leases |
| `/api/v1/vpn/ipsec` | IPsec SAs and tunnel state |
| `/api/v1/vpn/wireguard` | WireGuard peers, handshakes, transfer counters |
| `/api/v1/qos` | Shaper state per interface |
| `/api/v1/acme` | ACME / Let's Encrypt TLS certificate status |
| `/api/v1/traffic/history` | Historical 5-second interface RX/TX bps time-series |
| `/api/v1/logs` | Syslog ring buffer |

---

## 10.6 Actions & Tools

| Method | Path | Level | Body |
| :--- | :--- | :--- | :--- |
| `POST` | `/api/v1/auth/change-password` | read-only | `{ "current_password": "...", "new_password": "..." }` — rotates own password, clears `must_change_password`, and returns a fresh token |
| `POST` | `/api/v1/auth/logout` | read-only | none — revokes the caller's active bearer token server-side |
| `POST` | `/api/v1/dhcp/clear` | operator | `{ "target": "all" \| "<ip>" \| "<mac>" }` |
| `POST` | `/api/v1/firewall/port-knocking/clear` | operator | `{ "profile": "<name>" }` (optional — omits to clear all profiles) |
| `POST` | `/api/v1/tools/ping` | operator | `{ "host": "1.1.1.1" }` |
| `POST` | `/api/v1/tools/traceroute` | operator | `{ "host": "1.1.1.1" }` |
| `POST` | `/api/v1/diag/pcap` | operator | `{ "interface": "eth0", "filter": "tcp port 443", "max_packets": 200, "duration_secs": 5 }` (returns `.pcap`) |
| `POST` | `/api/v1/acme/renew` | admin | none — triggers immediate ACME certificate renewal |
| `POST` | `/api/v1/system/upgrade` | admin | Raw `.tar.gz` update bundle body (optional `?sha256=<digest>&allow_unsigned=true`) — verifies Ed25519 `manifest.sig` and flashes the inactive A/B slot |
| `POST` | `/api/v1/system/auth-lockouts/clear` | admin | `{ "source_ip": "..." }` (optional — omits to clear all IP lockouts) |
| `POST` | `/api/v1/system/reboot` | admin | none — flushes response and reboots the router (Linux hardware only) |
| `POST` | `/api/v1/tools/wg-keygen` | operator | none — returns a fresh X25519 keypair |
| `POST` | `/api/v1/cli/complete` | read-only | `{ "prefix": ["interfaces", "ethernet"] }` |

> [!NOTE]
> `/api/v1/tools/wg-keygen` returns the private key in the response. It is generated on demand and not stored, so this is the one place a private key legitimately crosses the API. Avoid calling it when `allow-insecure-http true` is enabled.

---

## 10.7 WebSocket Telemetry

```
GET /api/v1/ws?token=<token>
Upgrade: websocket
Sec-WebSocket-Key: <key>
```

Requires `read-only`. The server replies `101 Switching Protocols` and then pushes one JSON text frame every **2 seconds** containing the same snapshot the dashboard renders: interface counters, system load, service state. The stream is one-way; frames from the client are ignored. Close the socket to stop it.

---

## 10.8 Errors and CORS

Errors are `{ "error": "<message>" }` with the matching HTTP status: `400` malformed body, `401` authentication, `403` privilege, `404` unknown route, `500` internal.

`OPTIONS` on any path returns `204` with the configured CORS headers, so a browser preflight succeeds when `cors-allow-origin` is set.

---

## 10.9 Further Reading

- [Services & VPN](../07-services/dhcp.md) — `service api` configuration in context
- [Security & Hardening](security-and-hardening.md) — why the API is management-network-only today
- [Architecture & Internals](architecture-and-internals.md) — the config pipeline these routes drive
