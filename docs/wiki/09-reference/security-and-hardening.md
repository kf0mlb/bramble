<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# Security & Hardening

Bramble is a firewall. A firewall that is vague about its own security posture is not doing its job, so this page states plainly what Bramble is currently suitable for, what it is not, and what has to be true before that changes.

---

## 13.1 Current Posture

> [!IMPORTANT]
> **Bramble `v0.15.1` is a pre-1.0 release candidate.** Every item in [§13.6 The Bar for 1.0](#136-the-bar-for-10) — default HTTPS management, Ed25519-signed A/B upgrades, forced first-login password rotation, SSH/API IP lockouts, persistent configuration audit log, conntrack-sync v3 encryption, and CI `ip netns` + 22-lab VirtualBox RFC interop testing — is implemented and undergoing live hardware verification ahead of `v1.0.0`.
>
> Physical-access defenses (UEFI Secure Boot and `/config` encryption at rest) remain post-1.0 items.

Production capability is the goal. [§13.6](#136-the-bar-for-10) states the bar.

### What is solid

- **Deny by default.** Inter-zone and `* → local` policies default to `drop`; the `input` and `forward` base chains have a `drop` policy. A box with no firewall configuration passes no traffic.
- **Single-transaction firewall apply.** The kernel takes the new ruleset whole or keeps the old one. A malformed plan is rejected in userspace before the kernel is touched.
- **Fail closed, not open.** The one path that cannot be a single transaction (flowtable offload) installs an emergency deny-all ruleset if its second transaction is rejected.
- **Argon2id password hashing.**
- **Secrets redacted on every read path.** The REST API, `show configuration commands`, and `compare` output replace stored credentials with `<redacted>`. A credential change still shows as a diff line; the value does not.
- **Privilege levels** enforced server-side on the CLI, SSH, and every API route.
- **IPsec peers are authenticated before an SA exists.** The peer's `AUTH` payload is recomputed from the configured pre-shared secret and compared in constant time, and `remote-id`, when set, must match the identity presented. Failure tears the half-open SA down rather than installing kernel state. See the note below.
- **SNMPv3 enforces the configured security level.** The user's configured level is the floor; a request that clears the auth or privacy flags to skip those checks is dropped rather than served.
- **Settings that are not implemented are refused at `commit`**, rather than stored and rendered back while the code ignores them — so `show configuration` describes what the box does. IPsec is where this bit hardest: see [Feature Status §12.5](feature-status-and-limitations.md#125-ipsec).

> **Two authentication bypasses were fixed during the December 2026 review.** Before it, the
> IKEv2 handler never read the peer's `AUTH` payload, so any host that could complete the
> Diffie-Hellman exchange on UDP/500 could have an IPsec SA installed without knowing the
> pre-shared secret; and the SNMPv3 agent trusted the security-level flags in the request, so a
> user configured for authPriv was also readable at noAuthNoPriv by anyone who knew the user
> name. If you are running a build from before that, treat any IPsec tunnel and any SNMPv3
> credential on it as exposed.
- **Transactional configuration** with `commit-confirm` and 50 rollback revisions, so a lockout costs a timeout rather than a site visit.
- **Immutable runtime root.** The rootfs is an initramfs in tmpfs; nothing written at runtime survives a reboot except `/config`.

### Remaining physical-access & architectural gaps (post-1.0)

| Gap | Consequence |
| :--- | :--- |
| No UEFI Secure Boot | An attacker with physical access to the disk can modify GRUB2 or the kernel |
| `/config` not encrypted at rest | Anyone who can physically mount `BRAMBLE_CFG` can read `/config/running.json` (including reversible IPsec PSKs and TLS/WG keys) |
| Single root process (`brambled`) | Privilege levels are application-layer controls; code execution inside `brambled` is root |
| IPsec PSKs are stored reversibly | `/config` holds the pre-shared secret in the clear; the IKEv2 key schedule needs it, so one-way hashing is not an option |

---

## 13.2 Privilege Levels

Every local account carries a level. The levels are a strict ladder — each includes everything below it.

| Level | Can | Cannot |
| :--- | :--- | :--- |
| `read-only` | Operational `show`, `monitor`, `ping`, `traceroute`, `speedtest`; every API `GET` | Change anything, clear anything, read unredacted secrets |
| `operator` | All of the above, plus `clear`, `generate`, `backup config`, and the diagnostic API routes | Enter configuration mode, upgrade, restore, reboot |
| `admin` | Everything | — |

```
bramble# set system login user noc password <password>
bramble# set system login user noc level operator
bramble# set system login user dashboard level read-only
bramble# commit
```

> [!NOTE]
> **An account with no explicit level is `admin`.** Before levels existed every account had full control, and defaulting to anything else would lock existing deployments out on upgrade. Set a level explicitly on every account you create, and audit the ones you already have:
> ```
> bramble> show configuration | include level
> ```

The last `admin` cannot be demoted — `commit` refuses a configuration in which no account is `admin`, because the only way back would be reflashing.

Enforcement is server-side at three points: the shell checks the level before dispatching any command, the SSH handler assigns the authenticated account's level to its shell, and the API checks every route against `required_api_level`. The `level` field the Web UI receives at login is advisory and only hides controls.

### Authentication behaviour

- SSH accepts password and public-key authentication; both look the account up in the running configuration and reject anything not found.
- A configuration with **no** accounts rejects every API login. It is a lockout to fix from the console, not an open door. (An earlier build treated it as a free pass.)
- API tokens are HMAC-SHA256 over `username:pw_fingerprint:jti:expiry` with a 24-hour lifetime: the privilege level is re-read from the running configuration on every request, rotating a user's password immediately invalidates all prior tokens, and `POST /api/v1/auth/logout` revokes the active token server-side without colliding with a same-second re-login.
- Failed SSH and API logins trigger IP lockout (5 failures in 5 minutes → 5-minute lockout, inspectable via `show system auth-lockouts`); physical console logins apply a short progressive 1–5s delay without permanent lockout.
- The console falls back to an unauthenticated shell when `system login user` is empty, which is how a freshly built image without seeded accounts stays usable.

---

## 13.3 Hardening a Deployment

Work through this list on any box that faces a network you do not control.

### Immediately after flashing

```
bramble# set system login user admin password <a-long-unique-password>
bramble# commit
bramble# save
```

The shipped password is in `image/build_image.sh` in a public repository. Treat a box that still has it as having no password at all.

### Management plane

```
bramble# set service ssh port 22022
bramble# set system login user admin ssh-key ssh-ed25519 AAAA… admin@workstation
bramble# set service api listen-address 10.10.1.1
bramble# set service api cors-allow-origin "https://dash.internal.example"
bramble# commit
```

- Bind the API to a management address. By default it serves HTTPS (ACMEv2 → static `tls cert`/`key` → persistent `/config/tls/` self-signed); keep `allow-insecure-http` disabled outside isolated labs.
- If you enable ACME, `state_dir` defaults to `/config/acme` (`0700` dir, `0600` keys) so certificates survive reboots and A/B slot switches.
- Set `service conntrack-sync secret` to the same value on both nodes; v3 ChaCha20-Poly1305 wire encryption is enabled by default (`encryption enable`). Keep sync on a dedicated point-to-point link or inside WireGuard.
- Prefer SSH keys over passwords.
- Do not set `cors-allow-origin` to `*`.
- Make sure no `wan → local` policy permits the API port, SSH, or SNMP (or protect remote admin ports with `firewall port-knocking`).

### Firewall

- Name your internet-facing zone **`wan`**, exactly. Bogon/martian protection and hairpin NAT both key off that literal name.
- Enable the presets:
  ```
  bramble# set firewall syn-flood-protection enable
  bramble# set firewall wan-bogon-protection enable
  bramble# commit
  ```
- Use `drop`, not `reject`, so the configuration describes what the box actually does.
- Set `protocol` on every rule that matches a port. A rule without one is refused at commit.
- Review `* → local` policies specifically. Those are the rules protecting the router itself, and they are the easiest to leave too open while concentrating on `forward`.

### Accounts

- One `admin` account for changes, `operator` for monitoring and on-call, `read-only` for dashboards and scripts.
- Scripts and exporters get `read-only` tokens. There is no reason for a Grafana scrape to hold admin.

### Upgrades

```
bramble> update system image https://releases.example/bramble-update-x86_64.tar.gz sha256 <digest>
```

Always pin the digest. Publish the `.sha256` the build emits somewhere separate from the download host; a digest served next to the bundle by the same host proves nothing. Never pass `allow-insecure-transport` on a network you do not fully control.

### Backups

`backup config` without `passphrase` writes a plaintext copy of every credential on the box. Always encrypt a backup that leaves the router, and store it like the credential file it is.

### Monitoring

- Forward syslog off the box: `set system syslog host <ip>`. The local ring buffer is in RAM and does not survive a reboot.
- Watch for `warning` lines from `upgrade` (unpinned or unsigned flash), `auth` (SSH/API IP lockouts), and `firewall` (deny-all fallback installed). Each means something needs attention.

---

## 13.4 Threat Model

**In scope** — what Bramble is built to resist:

- Unsolicited inbound traffic from an untrusted zone, including spoofed and bogon sources.
- A compromised host inside one zone reaching another zone, assuming you wrote the policies.
- Casual credential guessing against SSH and the API (hashed passwords, no credential echo in output).
- A bad configuration bricking the box (`commit-confirm`, rollback, the A/B boot watchdog).
- A corrupted upgrade bundle (manifest digests).

**Out of scope for 1.0 (physical access / process isolation):**

- An attacker with **physical access**. No Secure Boot (GRUB is unsigned), no disk encryption, and `/config` is readable by anything that can mount the partition.
- A **local privilege escalation** inside `brambled`. It runs as root as a single process; privilege levels are an application-layer control, not a kernel one. Anyone who can execute code in `brambled` is root.
- **Volumetric denial of service** beyond the firewall's own rate limits and auth lockouts.

---

## 13.5 Hardening Roadmap

| # | Work | Status |
| :--- | :--- | :--- |
| 1 | **TLS on the REST API without ACME** — persistent `/config/tls/` self-signed default, static `tls cert`/`key`, `allow-insecure-http` opt-in | **Done (`0.15.0`)** |
| 1b | **Persist and protect ACME state** — `/config/acme` (`0700`/`0600`) | **Done (`0.12.0`)** |
| 1c | **Authenticate conntrack sync** — HMAC-SHA256 + 30s replay window | **Done (`0.12.0`)** |
| 1d | **Encrypt conntrack sync** — v3 ChaCha20-Poly1305 default-on (`encryption enable\|disable`) | **Done (`0.15.0`)** |
| 2 | **Signed upgrade bundles** — Ed25519 `manifest.sig` verified against embedded `RELEASE_SIGNING_PUBKEYS` (`allow-unsigned` dev override) | **Done (`0.15.0`)** |
| 3 | **Forced password change on first login** — seeded `admin` locked to password rotation across console, SSH, API, and Web UI | **Done (`0.15.0`)** |
| 4 | **Authentication rate limiting and lockout** — 1–5s console delay; SSH & API IP lockout with syslog warnings | **Done (`0.15.0`)** |
| 5 | **Configuration audit log** — `/config/audit.jsonl` + RFC 5424 syslog with user, source, revision, and redacted diff | **Done (`0.15.0`)** |
| 6 | **Kernel-path test coverage in CI** — `ip netns` harness on every push + 22-lab VirtualBox RFC interop suite | **Done (`0.12.0` / `0.14.x`)** |
| 7 | **Route withdrawal on delete** — declarative diff for static routes and ECMP | **Done (`0.12.0`)** |
| 8 | **Real `action reject`** — `nf_tables` reject verdict (ICMP admin-prohibited) | **Done (`0.12.0`)** |
| 9 | **Secure Boot support** — signed GRUB and kernel, with a documented enrolment path | Post-1.0 |
| 10 | **`/config` encryption at rest**, keyed to the platform where one is available | Post-1.0 |
| 11 | **IKEv2 `CREATE_CHILD_SA`** — soft-rekeying and PFS (DH 19/20/31) | **Done (`0.12.0`)** |
| 12 | **Struct-aware schema-coverage check in CI** (`scripts/check_schema_readers.py`) | **Done (`0.12.0`)** |

---

## 13.6 The Bar for 1.0

Bramble is 1.0 — "deploy this at an edge you care about" — when all of the following are true:

1. **The management plane is encrypted.** TLS on the REST API, no plaintext credential path anywhere. *(Roadmap 1)*
2. **Software updates are authenticated.** Signed bundles verified against a key in the image; unsigned flashing requires an explicit, logged override. *(Roadmap 2)*
3. **No shipped credential is usable as shipped.** First login forces a change. *(Roadmap 3)*
4. **Authentication resists brute force.** Rate limiting and lockout on every entry point, each attempt logged. *(Roadmap 4)*
5. **Changes are attributable.** Every commit records who, from where, and when. *(Roadmap 5)*
6. **The kernel path is tested in CI.** The netns harness runs on every push and covers firewall emission, route programming, and NAT. *(Roadmap 6)*
7. **No feature is a stub in a release build.** Either implemented, or removed from the schema. *(IPv6 RA and DHCPv6-PD shipped in `0.11.0`/`0.13.0`; see [Feature Status](feature-status-and-limitations.md).)*
8. **Configuration and behaviour agree.** `reject` rejects, deleting a route deletes it, `distance` is honoured, and no leaf of the schema is read by nothing. *(Roadmap 7, 8, 12)*
9. **A conformant OSPF neighbour interoperates.** Full RFC 2328 / RFC 5340 — LSDB, DR/BDR election, DD exchange, SPF, verified against FRR 10.3 and RouterOS 7.

Secure Boot and encryption at rest (roadmap 9 and 10) are explicitly **not** on this list. They defend against physical access, which is a different threat model from the one a 1.0 edge router has to meet, and they can follow.

---

## 13.7 Further Reading

- [Feature Status & Known Limitations](feature-status-and-limitations.md) — the per-feature detail behind this page
- [Upgrades & Recovery](../01-getting-started/upgrades-and-recovery.md) — exactly what bundle verification does and does not prove
- [REST & WebSocket API Reference](api-reference.md) — per-route privilege levels
- [Architecture & Internals](architecture-and-internals.md) — why the firewall apply is a single transaction
