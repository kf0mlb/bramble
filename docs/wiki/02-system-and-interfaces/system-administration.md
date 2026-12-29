<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# System Administration

The `system` hierarchy controls router identity, local user accounts and role-based access control (RBAC), SSH management, time synchronization (NTP), login banners, authentication lockout protection, audit logging, and remote syslog forwarding.

---

## Hostname, Domain & Time Zone

| Command | Allowed Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set system host-name <name>` | Non-empty string | `"bramble"` | Router hostname and CLI prompt prefix. Cannot be deleted. |
| `set system domain-name <domain>` | String | Unset | Local DNS search domain for the appliance. |
| `set system time-zone <tz>` | IANA timezone (e.g. `America/Chicago`, `UTC`) | Unset | Validated against `chrono_tz::Tz`. Controls timestamps in `show date`, `show log`, and **firewall time-based schedules**. |

```text
bramble# set system host-name edge-gw
bramble# set system domain-name home.arpa
bramble# set system time-zone America/Chicago
bramble# commit
```

Verify with `do show date`:

```text
Local time: 2026-11-30 22:30:00 CST
UTC time:   2026-12-01 04:30:00 UTC
Time zone:  America/Chicago
```

---

## Local Users, SSH Keys & Login Banners (`system login`)

Bramble's embedded SSH server (`russh`), local console, and REST API / Web UI all authenticate against `system login user` accounts. Passwords passed to `password` are immediately hashed with **Argon2id** before being stored in the candidate configuration and are always redacted on read paths (`show configuration`, `show configuration commands`, audit logs, and API responses).

| Command | Allowed Values | Explanation |
| :--- | :--- | :--- |
| `set system login user <name> password <plaintext>` | String (min 8 chars via `passwd`) | Hashes `<plaintext>` with Argon2id and stores the PHC hash. |
| `set system login user <name> encrypted-password <hash>` | Argon2id PHC string | Stores a pre-hashed password verbatim (for templated/migrated configs). |
| `set system login user <name> ssh-key "<openssh-key>"` | `ssh-ed25519`, `ssh-rsa`, `ecdsa-sha2-*`, `sk-ssh-*` | Authorizes an OpenSSH public key for key-based SSH login. Repeatable. |
| `set system login user <name> level <level>` | `admin`, `operator`, `read-only` | Privilege level. Defaults to `admin` if omitted. |
| `set system login banner pre-login "<text>"` | String (`\n` supported) | Shown before the authentication prompt. |
| `set system login banner motd "<text>"` | String (`\n` supported) | Message of the Day shown after login. |
| `set system login banner post-login "<text>"` | String (`\n` supported) | Shown immediately after successful authentication. |

```text
bramble# set system login user admin password "Correct-Horse-Battery!"
bramble# set system login user admin ssh-key "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKey admin@workstation"
bramble# set system login user noc password "Monitoring-Only-Please"
bramble# set system login user noc level operator
bramble# set system login user dashboard password "ReadOnly-Metrics-Pass"
bramble# set system login user dashboard level read-only
bramble# set system login banner motd "Authorized access only.\nManaged by Bramble."
bramble# commit
```

### Role-Based Privilege Levels (RBAC)

Privilege levels form a strict ladder enforced server-side across console, SSH, and every REST API route:

| Level | Permitted Actions | Prohibited Actions |
| :--- | :--- | :--- |
| `read-only` | Operational `show`, `monitor`, `ping`, `traceroute`, `speedtest`; all API `GET` routes | Any state modification, `clear`, backups, configuration mode |
| `operator` | All `read-only` commands plus `clear`, `generate`, `backup config`, and diagnostic API actions | Entering configuration mode, `restore`, `update system image`, `reboot`/`poweroff` |
| `admin` | Full control (configuration, commits, rollbacks, upgrades, restores, user management) | — |

> [!IMPORTANT]
> **An account without an explicit `level` defaults to `admin`.** Always set `level` explicitly on new accounts. `commit` also refuses any configuration that leaves zero `admin` accounts, preventing accidental lockout from configuration mode.

---

## Authentication Rate Limiting & Audit Log

Bramble protects management logins and tracks configuration changes out of the box:

- **Brute-force protection:** Repeated failed logins trigger temporary **IP lockouts** on SSH and the REST API, and a progressive 1–5 second delay on the physical console (console never permanently locks out).
  - Inspect active lockouts: `show system auth-lockouts`
  - Clear lockouts: `clear system auth-lockouts [<ip>]`
- **Password-bound API tokens:** Changing a user's password automatically invalidates all previously issued REST API bearer tokens for that user.
- **Persistent Audit Log:** Every `commit`, `commit-confirm`, `confirm`, and `rollback` is appended to `/config/audit.jsonl` (and forwarded via RFC 5424 syslog if configured) with timestamp, username, source (`console`/`ssh`/`api`), revision number, and a secret-redacted diff.
  - Inspect audit history: `show system audit [n]`

---

## NTP, SSH Port & Remote Syslog

| Command | Allowed Values | Default | Explanation |
| :--- | :--- | :--- | :--- |
| `set system ntp server <host\|ip>` | Hostname or IP | `[]` | Upstream NTP server for Bramble's built-in SNTP/NTP client. Repeatable. |
| `set system ssh port <1-65535>` | `u16` | `22` | TCP port for the embedded SSH server. Cannot be deleted. |
| `set system syslog host <target> port <port>` | `u16` | `514` | Destination port for RFC 5424 syslog forwarding. |
| `set system syslog host <target> level <lvl>` | `emerg`, `alert`, `crit`, `err`, `warning`, `notice`, `info`, `debug` | `info` | Minimum severity forwarded to `<target>`. |

```text
bramble# set system ntp server pool.ntp.org
bramble# set system ntp server time.cloudflare.com
bramble# set system ssh port 2222
bramble# set system syslog host 10.10.1.50 port 514
bramble# set system syslog host 10.10.1.50 level notice
bramble# commit
```

> [!NOTE]
> Accurate NTP time is required for **Conntrack Sync** (rejects batches >30s skewed), **ACME/Let's Encrypt TLS**, **firewall schedules**, and correlating **remote syslog** entries.

Verify NTP status with `do show ntp`:

```text
NTP servers: pool.ntp.org, time.cloudflare.com
Status:      synchronized
Active:      pool.ntp.org
Last sync:   12s ago
Last offset: +0.002s
```

---

## Further Reading

- [Security & Hardening](../09-reference/security-and-hardening.md) — deployment hardening checklist and threat model
- [CLI & Web UI Basics](../01-getting-started/cli-and-webui-basics.md) — `passwd`, `show system audit`, and `commit-confirm`
- [REST & WebSocket API Reference](../09-reference/api-reference.md) — per-route privilege levels
