<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Web UI & Management API

Enabling `service api` exposes Bramble's **embedded WinBox-style Web UI** and the **REST + WebSocket Management API** (`/api/v1` and `/api/v1/ws`) directly from `brambled` — zero external web servers or CDN dependencies.

---

## HTTPS by Default & Certificate Resolution Order

Bramble serves `service api` over **HTTPS by default** (default port `8080`), resolving its TLS identity in this priority order:

1. **ACMEv2 / Let's Encrypt (`service api acme`):** Automatically issued and renewed certificates under `/config/acme`. See [ACME / Let's Encrypt Automatic TLS](acme-tls.md).
2. **Static TLS Certificate (`service api tls cert` / `key`):** Administrator-provided PEM certificate and private key.
3. **Auto-Generated Persistent Self-Signed Certificate:** If neither ACME nor static TLS is configured, Bramble generates an ECDSA P-256 certificate persisted under `/config/tls/` so the certificate fingerprint stays stable across reboots.

Plaintext HTTP is **refused by default** and requires explicitly setting `set service api allow-insecure-http true` (intended only for isolated local lab automation).

---

## Enabling the Web UI & API (`service api`)

```text
bramble# set service api enable true
bramble# set service api listen-address 10.10.1.1
bramble# set service api port 8443

# Allow management LAN to reach HTTPS port 8443 on `local`
bramble# set firewall policy from lan to local rule 25 description "Allow Web UI / API"
bramble# set firewall policy from lan to local rule 25 action accept
bramble# set firewall policy from lan to local rule 25 protocol tcp
bramble# set firewall policy from lan to local rule 25 destination port 8443
bramble# commit
```

> [!TIP]
> Always bind `listen-address` to your management/LAN interface IP (not `0.0.0.0`) and never expose the management API directly to `wan`.

Verify with `show api`.

---

## Further Reading

- [ACME / Let's Encrypt Automatic TLS](acme-tls.md) — `http-01`, `dns-01` (Cloudflare, DuckDNS, Webhook + wildcards), and `tls-alpn-01`
- [REST & WebSocket API Reference](../09-reference/api-reference.md) — bearer-token auth, privilege levels, and every `/api/v1` endpoint
- [Security & Hardening](../09-reference/security-and-hardening.md) — management-plane hardening checklist
