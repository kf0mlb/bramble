<p align="center">
  <img src="../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# 13. Security & Hardening

Bramble is a firewall. A firewall that is vague about its own security posture is not doing its job, so this page states plainly what Bramble is currently suitable for, what it is not, and what has to be true before that changes.

---

## 13.1 Current Posture

> [!IMPORTANT]
> **Bramble today is a homelab and lab-network router.** It is a reasonable choice behind an existing edge device, on a trusted management network, or as a learning and development platform. It is **not yet** ready to be the internet-facing edge of a network you would be unhappy to lose.
>
> That is a statement about maturity, not about any single defect. The data path is sound: the zone model compiles to a single `nf_tables` transaction, the default policies are deny, and a failed apply fails closed. What is not yet there is the surrounding assurance — signed images, transport security on the management plane, and test coverage of the kernel-facing code.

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
- **Settings that are not implemented are refused at `commit`**, rather than stored and rendered back while the code ignores them — so `show configuration` describes what the box does. IPsec is where this bit hardest: see [Feature Status §12.5](12-feature-status-and-limitations.md#125-ipsec).

> **Two authentication bypasses were fixed during the December 2026 review.** Before it, the
> IKEv2 handler never read the peer's `AUTH` payload, so any host that could complete the
> Diffie-Hellman exchange on UDP/500 could have an IPsec SA installed without knowing the
> pre-shared secret; and the SNMPv3 agent trusted the security-level flags in the request, so a
> user configured for authPriv was also readable at noAuthNoPriv by anyone who knew the user
> name. If you are running a build from before that, treat any IPsec tunnel and any SNMPv3
> credential on it as exposed.
- **Transactional configuration** with `commit-confirm` and 50 rollback revisions, so a lockout costs a timeout rather than a site visit.
- **Immutable runtime root.** The rootfs is an initramfs in tmpfs; nothing written at runtime survives a reboot except `/config`.

### What is not

| Gap | Consequence |
| :--- | :--- |
| REST API is plain HTTP unless ACME is configured | Without `service api acme`, bearer tokens and the login password are readable on the wire. There is no static cert/key option and no self-signed fallback |
| Conntrack sync is not encrypted | Authenticated with HMAC-SHA256 since 0.11.7, so state cannot be injected or altered — but the connection tuples are still readable on the wire |
| Upgrade bundles unsigned | A compromised download host can serve a backdoored image, unless you pin a digest out of band |
| Published default password | `admin` / `bramble` on every freshly flashed box, with no forced change on first login |
| No kernel-path test coverage | Netlink and `nf_tables` emission are verified by hand, not by CI |
| SNMP v1/v2c communities unredacted | They are configuration map keys; a redacted config still carries them |
| IPv6 RA/DHCPv6-PD are stubs | An IPv6 deployment that relies on them silently has no autoconfiguration |
| `action reject` acts as `drop` | The configuration says one thing and the box does another |
| Static routes not withdrawn on delete | Deleting a route does not stop traffic following it until reboot |
| No rate limiting on authentication | SSH and the API accept unlimited password attempts |
| No audit log of configuration changes | `show system commit` has the diffs, but not who made them or from where |
| IPsec never rekeys | `CREATE_CHILD_SA` is not implemented, so there is no PFS and an expiring SA drops the tunnel |
| IPsec PSKs are stored reversibly | `/config` holds the pre-shared secret in the clear; the key schedule needs it, so hashing is not an option |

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
- API tokens are HMAC-SHA256 over `username:expiry` with a 24-hour lifetime, and the privilege level is re-read from the running configuration on every request — so demoting or deleting an account takes effect immediately rather than when its token expires.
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

- Bind the API to a management address. Without ACME it speaks plain HTTP; reach it over WireGuard or an SSH tunnel, never across an untrusted zone.
- If you enable ACME, point `state_dir` at the persistent partition and tighten the directory yourself:

```
bramble# set service api acme enable true
bramble# set service api acme domain router.example.net
bramble# set service api acme state-dir /config/acme
bramble# commit
```

  Since 0.11.7 `state_dir` defaults to `/config/acme`, so this is only worth setting to move the state somewhere else. `/config` is the one partition that survives a reboot; anywhere else means a fresh account key and a fresh certificate on every boot, and Let's Encrypt allows 5 duplicate certificates per week. Bramble creates the directory `0700` and writes `account.pkcs8` and `key.pem` `0600`, resetting the mode on every write so keys left `0644` by an older build are repaired at the next renewal.
- Set `service conntrack-sync secret` to the same value on both nodes; a commit that enables sync without it is refused, and the daemon will not bind the port. Keep sync on a dedicated point-to-point link between the HA pair, or inside WireGuard: the stream is authenticated but not encrypted, so the connection tuples are readable to anyone on the segment.
- Prefer SSH keys over passwords.
- Do not set `cors-allow-origin` to `*`.
- Make sure no `wan → local` policy permits the API port, SSH, or SNMP. The defaults do not; check anything you added.

### Firewall

- Name your internet-facing zone **`wan`**, exactly. Bogon/martian protection and hairpin NAT both key off that literal name.
- Enable the presets:
  ```
  bramble# set firewall syn-flood-protection true
  bramble# set firewall wan-bogon-protection true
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
- Watch for `warning` lines from `ipv6` (stub services), `upgrade` (unpinned flash), and `firewall` (deny-all fallback installed). Each means something is not as configured.

---

## 13.4 Threat Model

**In scope** — what Bramble is built to resist:

- Unsolicited inbound traffic from an untrusted zone, including spoofed and bogon sources.
- A compromised host inside one zone reaching another zone, assuming you wrote the policies.
- Casual credential guessing against SSH and the API (hashed passwords, no credential echo in output).
- A bad configuration bricking the box (`commit-confirm`, rollback, the A/B boot watchdog).
- A corrupted upgrade bundle (manifest digests).

**Out of scope today** — do not rely on Bramble against these:

- A network-level attacker on the **management** path. No TLS; a bearer token is sniffable and replayable for 24 hours.
- A compromised **software distribution** channel. No image signing.
- An attacker with **physical access**. No Secure Boot (GRUB is unsigned), no disk encryption, and `/config` is readable by anything that can mount the partition.
- A **local privilege escalation** inside `brambled`. It runs as root as a single process; privilege levels are an application-layer control, not a kernel one. Anyone who can execute code in `brambled` is root.
- **Denial of service.** There is no connection rate limiting on the management plane and no resource accounting beyond the firewall's own rate limits.
- An **insider with `admin`**. There is no audit trail of who changed what.

---

## 13.5 Hardening Roadmap

Ordered by how much each one moves the needle.

| # | Work | Closes |
| :--- | :--- | :--- |
| 1 | **TLS on the REST API without ACME** — self-signed by default, configurable static cert/key, HTTP redirect or refusal. ACMEv2 covers the case where the box has a public name and reachable port 80; nothing covers a private management address | Plaintext tokens and passwords on any box that cannot use ACME |
| 1b | ~~**Persist and protect ACME state**~~ — done in 0.11.7: `state_dir` defaults to `/config/acme`, and the account key and `key.pem` are `0600` inside a `0700` directory | Certificate re-issue storms after reboot; private keys readable by any local account |
| 1c | ~~**Authenticate conntrack sync**~~ — done in 0.11.7: a shared secret and an HMAC-SHA256 with a timestamp over every batch, plus a source check | Unauthenticated conntrack injection on the HA link |
| 1d | **Encrypt conntrack sync** — the batches are authenticated but readable; a passive listener on the HA link learns every connection tuple | Session metadata disclosure on the HA link |
| 2 | **Signed upgrade bundles** — detached signature over the archive, release public key embedded in the image, unsigned bundles refused without an explicit override | Unauthenticated software distribution |
| 3 | **Forced password change on first login** — the seeded account cannot do anything but change its own password until it has | The published default credential |
| 4 | **Authentication rate limiting and lockout** on SSH, console, and the API, with a syslog event per failure | Unlimited credential guessing |
| 5 | **Configuration audit log** — every commit records the account, source (console/SSH/API), and timestamp alongside the diff | No attribution for changes |
| 6 | **Kernel-path test coverage in CI** — run the netns harness on every push so firewall emission and netlink programming are verified, not assumed | The largest correctness gap |
| 7 | **Route withdrawal on delete** — reconcile static routes and ECMP groups by diffing, so deleting a route removes it | A deleted route still carrying traffic |
| 8 | **Real `action reject`** — emit the `nf_tables` reject verdict so the configuration matches the behaviour | Silent downgrade to `drop` |
| 9 | **Secure Boot support** — signed GRUB and kernel, with a documented enrolment path | Physical and boot-chain attacks |
| 10 | **`/config` encryption at rest**, keyed to the platform where one is available | Credentials readable from the disk |
| 11 | **IKEv2 `CREATE_CHILD_SA`** — rekey before the lifetime expires, with PFS as a configurable option | Tunnels dropping at lifetime; no forward secrecy |
| 12 | **A schema-coverage check in CI** — assert that every configuration leaf has a reader outside `bramble-config`, so a setting cannot be added, validated, and rendered while nothing acts on it | The whole class of silent no-ops this review found one at a time |

---

## 13.6 The Bar for 1.0

Bramble is 1.0 — "deploy this at an edge you care about" — when all of the following are true:

1. **The management plane is encrypted.** TLS on the REST API, no plaintext credential path anywhere. *(Roadmap 1)*
2. **Software updates are authenticated.** Signed bundles verified against a key in the image; unsigned flashing requires an explicit, logged override. *(Roadmap 2)*
3. **No shipped credential is usable as shipped.** First login forces a change. *(Roadmap 3)*
4. **Authentication resists brute force.** Rate limiting and lockout on every entry point, each attempt logged. *(Roadmap 4)*
5. **Changes are attributable.** Every commit records who, from where, and when. *(Roadmap 5)*
6. **The kernel path is tested in CI.** The netns harness runs on every push and covers firewall emission, route programming, and NAT. *(Roadmap 6)*
7. **No feature is a stub in a release build.** Either implemented, or removed from the schema. Today that means IPv6 RA and DHCPv6-PD ship or go. *(see [Feature Status](12-feature-status-and-limitations.md))*
8. **Configuration and behaviour agree.** `reject` rejects, deleting a route deletes it, `distance` is honoured, and no leaf of the schema is read by nothing. *(Roadmap 7, 8, 12)*
9. **A conformant OSPF neighbour interoperates.** Full RFC 2328 — LSDB, DR/BDR election, DD exchange, SPF — or OSPF is documented as Bramble-to-Bramble only.

Secure Boot and encryption at rest (roadmap 9 and 10) are explicitly **not** on this list. They defend against physical access, which is a different threat model from the one a 1.0 edge router has to meet, and they can follow.

---

## 13.7 Further Reading

- [Feature Status & Known Limitations](12-feature-status-and-limitations.md) — the per-feature detail behind this page
- [Upgrades & Recovery](09-upgrades-and-recovery.md) — exactly what bundle verification does and does not prove
- [REST & WebSocket API Reference](10-api-reference.md) — per-route privilege levels
- [Architecture & Internals](07-architecture-and-internals.md) — why the firewall apply is a single transaction
