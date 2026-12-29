<p align="center">
  <img src="../../assets/mascot-config.png" alt="Otis Bramble" width="120" />
</p>

# Upgrades & Recovery

Bramble upgrades in place using two boot slots (`slot_a` and `slot_b`) inside the EFI System Partition. An upgrade always writes to the slot you are **not** running from, so a bad image costs one reboot rather than a site visit. `/config` lives on a separate partition (`BRAMBLE_CFG`) and no OS upgrade ever modifies it.

---

## The A/B Slot Model

```text
BRAMBLE_EFI (ESP)
├── EFI/BOOT/BOOTX64.EFI      GRUB2
├── grub.cfg                  `set default=` points at the active slot
├── boot/slot_a/vmlinuz
├── boot/slot_a/initramfs.cpio.gz
├── boot/slot_b/vmlinuz
└── boot/slot_b/initramfs.cpio.gz
```

Because the root filesystem is the initramfs unpacked into RAM (`tmpfs`), there is no mutable root partition to migrate and no package database to leave half-upgraded. Each slot is just two files (`vmlinuz` and `initramfs.cpio.gz`), written atomically.

Inspect the active slot, version in each slot, and pending upgrade state:

```text
bramble> show system image
```

---

## Performing an Upgrade

> [!WARNING]
> **Check your configuration against the incoming release notes before rebooting.** Validation rules tighten between releases. If the new image rejects `/config/running.json`, `brambled` logs a warning, boots with the **default** configuration (no LAN routes or custom accounts), and still confirms the new slot because it cannot distinguish that from a clean boot. Keep console access or verify deprecated settings before upgrading.

### Via CLI (`update system image`)

```text
bramble> update system image https://releases.example.net/bramble-update-x86_64.tar.gz
```

Step-by-step, this command:

1. Downloads or reads the `.tar.gz` bundle (local path, `file://`, or `https://`).
2. Verifies the Ed25519 signature, manifest metadata, and payload SHA-256 digests.
3. Writes `vmlinuz` and `initramfs.cpio.gz` into the **inactive** slot.
4. Updates `grub.cfg` to boot the newly written slot on next restart.
5. Writes `/config/upgrade_pending.json` to arm the boot watchdog.

Nothing changes in the running system until you reboot:

```text
bramble> reboot
```

#### Full Command Syntax

```text
update system image <url|file> [sha256 <digest>] [allow-insecure-transport] [allow-unsigned]
```

| Modifier | Effect |
| :--- | :--- |
| `sha256 <digest>` | Pins the whole archive against a 64-character hex SHA-256 digest obtained out of band (defense in depth alongside Ed25519 signing). |
| `allow-insecure-transport` | Permits a plaintext `http://` source (refused by default). |
| `allow-unsigned` | Permits flashing a local development bundle without a valid `manifest.sig` Ed25519 signature (refused by default and logged as a warning). |

`update system image` requires `level admin`.

### Via the Web UI

Administrators can upload a `.tar.gz` bundle directly in the Web UI (**System → System & Access → Firmware Upgrade**), which uses three REST endpoints:

- `GET /api/v1/system/image` — reports the running version, active/inactive A/B slot, and any pending upgrade.
- `POST /api/v1/system/upgrade` (optional `?sha256=<64-char-hex>&allow_unsigned=true`) — streams the `.tar.gz` bundle, runs the exact same signature and digest checks as the CLI, and flashes the inactive slot.
- `POST /api/v1/system/reboot` — flushes the HTTP response and reboots into the new slot.

---

## Bundle Verification

Official release bundles carry an **Ed25519 signature (`manifest.sig`)** over `manifest.json`, verified against the release signing public key(s) embedded in `brambled` (`RELEASE_SIGNING_PUBKEYS`). Unsigned bundles are rejected by default unless `allow-unsigned` is explicitly passed.

| Check | What It Proves | When It Runs |
| :--- | :--- | :--- |
| `manifest.sig` (Ed25519) | `manifest.json` (which pins both payload digests) was signed by a Bramble release key embedded in `brambled` | Always; missing/invalid signatures are **rejected** unless `allow-unsigned` is set |
| `manifest.json` present | The archive carries version, architecture, and payload SHA-256 metadata | Always; rejected if absent |
| `vmlinuz_sha256`, `initramfs_sha256` | Both payloads inside the tarball match the signed manifest | Always; rejected if missing or mismatched |
| `arch` | The bundle matches this CPU architecture | When present in `manifest.json` |
| `sha256 <digest>` | Whole-archive SHA-256 matches an out-of-band checksum | Optional defense in depth |
| HTTPS TLS | Server certificate validates against the system trust store | Whenever the source is `https://` |

Example with out-of-band SHA-256 pinning:

```text
bramble> update system image https://releases.example.net/bramble-update-x86_64.tar.gz sha256 9f2c…a71e
```

For local builds, sign bundles with:

```sh
BRAMBLE_SIGNING_KEY=/path/to/id_ed25519 bash image/build_image.sh
```

---

## The Boot Watchdog

Automatic rollback runs inside `/init` *before* `brambled` starts, so it still works even if the new kernel userspace crashes immediately.

| Boot Stage | `/config` Markers | Action Taken by `/init` or `brambled` |
| :--- | :--- | :--- |
| 1st boot after upgrade | `upgrade_pending.json` present, no `.upgrade_boot_tried` | `/init` creates `.upgrade_boot_tried` and boots the new slot |
| `brambled` starts cleanly | — | `confirm_boot_ok` deletes both markers; the new slot is committed |
| 1st boot failed & rebooted | `upgrade_pending.json` **and** `.upgrade_boot_tried` both present | `/init` rewrites `grub.cfg` back to the previous slot, deletes both markers, and reboots |

> [!WARNING]
> The watchdog verifies that **`brambled` started**, not that **you can still reach the box over the network**. If a new image boots cleanly but a firewall/interface change broke remote access, the watchdog will still confirm the slot. Use `commit-confirm` for configuration changes and keep console access when upgrading remotely.

---

## Configuration Backup & Restore

Configuration backups are independent of A/B OS images and should be taken before any major change or upgrade.

```text
bramble> backup config /config/backup-2026-01-15.json
bramble> backup config https://backups.example.net/bramble.json passphrase <secret> username <u> password <p>
bramble> restore config /config/backup-2026-01-15.json passphrase <secret>
```

| Modifier | Effect |
| :--- | :--- |
| `passphrase <secret>` | Encrypts (or decrypts) the backup with Argon2 + ChaCha20-Poly1305. Without it, the file is plaintext JSON. |
| `username <u> password <p>` | HTTP Basic authentication for WebDAV/HTTPS endpoints. |
| `token <bearer>` | Bearer token authentication instead of Basic auth. |

`backup config` requires `level operator`; `restore config` requires `level admin`.

> [!CAUTION]
> An **unencrypted** backup is a literal copy of `/config/running.json`, including Argon2id password hashes, WireGuard private keys, IPsec PSKs, PPPoE passwords, SNMP credentials, and DDNS tokens. Always pass `passphrase` when exporting backups off the router.

---

## Recovery Paths

| Situation | Recovery Procedure |
| :--- | :--- |
| A commit locked you out | If you used `commit-confirm`, wait for the timer to revert automatically. Otherwise attach a local console and run `rollback 1`. |
| Multiple bad commits | Run `show system commit` to list revisions (up to 50 retained), then `rollback <n>`. |
| Firewall apply failed and installed deny-all fallback | Only loopback and established sessions pass until you fix the config and `commit` again. Local console access is unaffected. |
| New OS image hangs or panics on boot | Power-cycle once; `/init` sees `.upgrade_boot_tried` and automatically reverts to the previous slot. |
| New OS image boots and confirms, but is unreachable | Reboot and select the previous slot manually from the GRUB2 menu on console. |
| `/config` partition unreadable | Console prints `warning: BRAMBLE_CFG partition not found`. `/config` falls back to tmpfs (default config, changes not persisted). Inspect disk health. |
| OS partition completely wedged | Reflash `bramble-efi.img` to partition 1 (`BRAMBLE_EFI`). Partition 2 (`BRAMBLE_CFG`) is untouched. |
| Forgotten `admin` password | No password reset backdoor exists. Reflash the full disk image and restore from an encrypted backup. |

---

## Further Reading

- [Installation & Hardware Requirements](installation-and-hardware.md) — disk layout and flashing `bramble-efi.img`
- [CLI & Web UI Basics](cli-and-webui-basics.md) — `commit-confirm`, `rollback`, and `save`
- [Security & Hardening](../09-reference/security-and-hardening.md) — signing, threat model, and credential handling
- [Architecture & Internals](../09-reference/architecture-and-internals.md) — boot sequence and persistent state layout
