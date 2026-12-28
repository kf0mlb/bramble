<p align="center">
  <img src="../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# 9. Upgrades & Recovery

Bramble upgrades in place using two boot slots in the EFI System Partition. An upgrade writes to the slot you are *not* running from, so a bad image costs one reboot rather than a site visit. `/config` is a separate partition and no upgrade ever touches it.

---

## 9.1 The A/B Slot Model

```
BRAMBLE_EFI (ESP)
├── EFI/BOOT/BOOTX64.EFI      GRUB2
├── grub.cfg                  `set default=` points at the active slot
├── boot/slot_a/vmlinuz
├── boot/slot_a/initramfs.cpio.gz
├── boot/slot_b/vmlinuz
└── boot/slot_b/initramfs.cpio.gz
```

The root filesystem is the initramfs itself, unpacked into tmpfs. There is no root partition to migrate, no package database to reconcile, and nothing on disk that a half-finished upgrade can leave inconsistent: a slot is two files, written whole.

```
bramble> show system image
```

reports the active slot, the version recorded in each slot, and whether an upgrade is pending confirmation.

---

## 9.2 Performing an Upgrade

> **Check your configuration against the incoming release first.** Validation is tightened from
> time to time, and a setting an older release accepted can be refused by a newer one. A
> configuration the new image refuses does not stop the boot: `brambled` warns, starts with the
> **default** configuration — no addresses, no accounts beyond the seeded one, no route back —
> and then confirms the new slot anyway, because nothing distinguishes that from a clean boot.
> Recovery is console-only. See the hazard note in [`docs/ROADMAP.md`](../ROADMAP.md).
>
> Upgrading to **0.10.0** from 0.9.x, the settings now refused are `vpn ipsec ike-group
> key-exchange ikev1`, `dh-group` other than `19`, `esp-group pfs` other than `disable`, a second
> `proposal` in any IKE or ESP group, a `firewall group` with no members, a policy rule naming a
> group that is not defined, an `@group` reference in a NAT rule, `service snmp community
> authorization rw`, and an SNMPv3 `privacy type` other than `aes128` or `none`. Check with
> `show configuration commands | match "dh-group|pfs|ikev1|authorization|privacy type"`, and
> correct anything it finds **before** rebooting into the new slot.

```
bramble> update system image https://releases.example.net/bramble-update-x86_64.tar.gz
```

The command:

1. Fetches the bundle (local path, `file://`, or `https://`).
2. Verifies it — see [§9.3](#93-what-is-and-is-not-verified).
3. Writes `vmlinuz` and `initramfs.cpio.gz` into the **inactive** slot.
4. Rewrites `grub.cfg` to boot that slot.
5. Records `/config/upgrade_pending.json`.

Nothing has changed about the running system yet. Reboot when ready:

```
bramble> reboot
```

### Full syntax

```
update system image <url|file> [sha256 <digest>] [allow-insecure-transport] [allow-unsigned]
```

| Modifier | Effect |
| :--- | :--- |
| `sha256 <digest>` | Pin the whole archive against a 64-character hex SHA-256 obtained out of band (defense in depth alongside Ed25519 signing). |
| `allow-insecure-transport` | Permit a plaintext `http://` source. Refused by default. |
| `allow-unsigned` | Permit flashing a local development bundle without a valid `manifest.sig` Ed25519 signature (refused by default and logged as a warning). |

`update system image` requires `level admin`.

### Upgrading from the Web UI

Administrators can also upload a `.tar.gz` update bundle directly from the Web UI (**System → System & Access → Firmware Upgrade**), which calls:

- `GET /api/v1/system/image` — displays the running version, active/inactive A/B slot, and any pending upgrade.
- `POST /api/v1/system/upgrade` (with optional `?sha256=<64-char-hex>&allow_unsigned=true` query parameters) — streams the raw `.tar.gz` bundle, runs the same Ed25519 signature, manifest, and digest verification as the CLI, and flashes the inactive slot.
- `POST /api/v1/system/reboot` — flushes the HTTP response and reboots into the newly flashed slot.

---

## 9.3 What Is Verified

Since **`v0.15.0`**, official release bundles carry an **Ed25519 signature (`manifest.sig`)** over `manifest.json`, verified against the release public key(s) embedded in `brambled` (`RELEASE_SIGNING_PUBKEYS`). Unsigned bundles are refused by default unless `allow-unsigned` is explicitly supplied.

| Check | What it proves | When it runs |
| :--- | :--- | :--- |
| `manifest.sig` (Ed25519) | `manifest.json` (which pins both payload digests) was signed by the Bramble release signing key embedded in `brambled` | Always; missing or invalid signatures are **rejected** unless `allow-unsigned` is set |
| `manifest.json` present | The bundle carries version, architecture, and payload SHA-256 metadata | Always; a bundle without it is **rejected** |
| `vmlinuz_sha256`, `initramfs_sha256` | Both payloads inside the tarball match the signed manifest | Always; a manifest omitting either digest is **rejected** |
| `arch` | The bundle targets this CPU architecture | When the manifest carries it |
| `sha256 <digest>` modifier | Whole-archive SHA-256 matches an out-of-band digest | Optional defense in depth |
| HTTPS transport | The server presented a certificate your trust store accepts | Whenever the source is `https://` |

For additional defense in depth, you can also pin the whole-archive SHA-256 published alongside the release:

```
bramble> update system image https://releases.example.net/bramble-update-x86_64.tar.gz sha256 9f2c…a71e
```

Local development builds can sign bundles with `BRAMBLE_SIGNING_KEY=/path/to/id_ed25519 bash image/build_image.sh` (using `scripts/sign_manifest.py`).

---

## 9.4 The Boot Watchdog

The rollback logic lives in `/init`, before `brambled` starts, so it works even when the new userspace is completely broken.

| Boot | `/config` state | `/init` does |
| :--- | :--- | :--- |
| 1st after upgrade | `upgrade_pending.json`, no `.upgrade_boot_tried` | Creates the marker, boots the new slot |
| `brambled` starts OK | — | `confirm_boot_ok` deletes both files; the upgrade is committed |
| 1st boot failed, box reboots | `upgrade_pending.json` **and** `.upgrade_boot_tried` | Rewrites `grub.cfg` to the previous slot, deletes both files, reboots |

This recovers from a kernel that panics, an initramfs that fails to unpack, and a `brambled` that crashes before it reaches the confirm point.

> [!WARNING]
> It does **not** recover from an image that boots and runs `brambled` happily but is unreachable over the network — a bad firewall or interface configuration carried into the new slot, for example. The watchdog confirms "brambled started", not "I can still reach the box". For configuration changes use `commit-confirm`, which does have a reachability-style timeout; for image changes, keep console access.

---

## 9.5 Configuration Backup & Restore

Separate from image upgrades, and far more commonly used.

```
bramble> backup config /config/backup-2026-01-15.json
bramble> backup config https://backups.example.net/bramble.json passphrase <secret> username <u> password <p>
bramble> restore config /config/backup-2026-01-15.json passphrase <secret>
```

| Modifier | Effect |
| :--- | :--- |
| `passphrase <secret>` | Encrypt (or decrypt) the backup. Without it the file is plaintext JSON. |
| `username <u> password <p>` | HTTP Basic auth for a WebDAV-style endpoint |
| `token <bearer>` | Bearer token instead of Basic auth |

`backup config` requires `level operator`; `restore config` requires `level admin`.

> [!CAUTION]
> An **unencrypted** backup is a complete copy of `/config/running.json`: Argon2id password hashes, WireGuard private keys, IPsec pre-shared secrets, PPPoE and DDNS credentials. Always pass `passphrase` when the backup leaves the box, and treat an unencrypted one as a credential file.
>
> This is deliberate — a backup has to be able to restore the box. It is `show configuration commands` and the REST API that redact; `backup config` does not.

---

## 9.6 Recovery Paths

| Situation | Recovery |
| :--- | :--- |
| A commit locked you out | If you used `commit-confirm`, do nothing: it reverts on its own. Otherwise attach a console and `rollback 1`. |
| Several bad commits | `show system commit` lists revisions; `rollback <n>` returns to one. 50 revisions are kept. |
| Firewall apply failed and the deny-all fallback installed | Fix the configuration and `commit` again. Until then only loopback and established sessions pass. Console access is unaffected. |
| New image boots but is unreachable | Power-cycle once: if `brambled` never confirmed, the watchdog reverts. If it did confirm, boot the other slot from the GRUB menu. |
| New image does not boot at all | The watchdog reverts automatically on the second boot. |
| `/config` unreadable | Look for `warning: BRAMBLE_CFG partition not found` on the console. `/config` falls back to tmpfs, so the box boots with the default configuration and loses changes on reboot. |
| Totally wedged | Reflash `bramble-efi.img` to partition 1 only. `/config` survives. |
| Forgotten admin password | No password reset path exists. Reflash the full image, then restore a backup. |

---

## 9.7 Further Reading

- [Architecture & Internals](07-architecture-and-internals.md) — boot sequence and where state lives
- [Installation & Hardware Requirements](08-installation-and-hardware.md) — disk layout and flashing
- [Security & Hardening](13-security-and-hardening.md) — why signing is on the 1.0 list
- [CLI Basics & Operations](01-cli-basics-and-operations.md) — `commit-confirm`, `rollback`, `save`
