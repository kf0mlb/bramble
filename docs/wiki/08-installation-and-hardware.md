<p align="center">
  <img src="../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# 8. Installation & Hardware Requirements

This page covers supported hardware, what the disk image contains, how to build and flash it, and what to expect on first boot.

---

## 8.1 Hardware Requirements

### Minimum

| Resource | Requirement | Notes |
| :--- | :--- | :--- |
| **Architecture** | `x86_64` | ARM64 (`aarch64`) cross-compiles in CI but is not yet a bootable target; RISC-V is exploratory. |
| **Firmware** | **UEFI** | The image ships a GRUB2 EFI binary and a GPT label. Legacy BIOS/CSM boot is not supported. |
| **RAM** | 1 GB | The root filesystem is an initramfs held entirely in RAM. The QEMU reference harness runs with `-m 1024M`. `brambled` itself uses roughly 10–20 MB resident. |
| **Storage** | 512 MB | The image is 324 MiB. Any SATA SSD, NVMe, eMMC, or USB stick works. |
| **NICs** | 2+ | One WAN, one LAN. A single-NIC box works for a VLAN-on-a-stick topology. |

### Reference platforms

| Platform | Status | Notes |
| :--- | :--- | :--- |
| **ZimaBoard 1 (232 / 832)** | Primary target | Intel Celeron N3350/N3450, 2–8 GB RAM, dual Realtek RTL8111H (`r8169`), UEFI. Realtek firmware blobs are bundled when `firmware-realtek` is present on the build host. |
| **QEMU / KVM** | Supported | `image/run_qemu.sh` boots the image with OVMF and two `virtio-net-pci` NICs. |
| **Hyper-V (Gen 2)** | Supported | `hv_vmbus`, `hv_storvsc`, `hv_netvsc`, `hyperv_keyboard` are loaded by `/init`. Use a Gen 2 VM for UEFI and **disable Secure Boot** (the GRUB image is unsigned). |
| **Banana Pi R3/R4 (ARM64)** | Planned | Tracked in `docs/ROADMAP.md` Milestone 10. |

### NIC drivers loaded at boot

`/init` modprobes these in order; anything outside the list needs adding to `image/init`:

```
realtek r8169 e1000 e1000e igb igc virtio_net hv_netvsc
```

Plus 802.1Q (`8021q`), `bonding`, and `bridge` for VLANs, LACP, and L2 bridging.

> [!TIP]
> If your NIC doesn't appear as `eth0`/`eth1`, the driver is almost certainly missing from the modprobe list in `image/init` or from the module copy list in `image/build_image.sh`. Add it in both places and rebuild.

---

## 8.2 Disk Layout

The image is a 324 MiB GPT disk with **two** partitions. There is no separate root partition — the OS lives as kernel + initramfs pairs inside the ESP.

| # | Label | Size | Format | Contents |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `BRAMBLE_EFI` | 256 MiB | FAT32 (ESP) | GRUB2 EFI binary, `grub.cfg`, `/boot/slot_a/{vmlinuz,initramfs.cpio.gz}`, `/boot/slot_b/{…}` |
| 2 | `BRAMBLE_CFG` | 64 MiB | ext4 | `running.json`, rollback revisions, SSH host keys, upgrade markers |

Partitions are found **by label**, not by device path, so the same image boots from `/dev/sda`, `/dev/nvme0n1`, or a USB stick without modification.

```
┌──────────────────────────────── 324 MiB ────────────────────────────────┐
│ 1MiB │      BRAMBLE_EFI (ESP, 256 MiB)      │  BRAMBLE_CFG (64 MiB) │ ~3MiB │
│ gap  │  GRUB + slot_a/ + slot_b/            │  running.json, keys   │ pad   │
└─────────────────────────────────────────────────────────────────────────┘
```

> [!NOTE]
> The header comment in `image/build_image.sh` still describes the ESP as 96 MiB. The `parted` invocation actually creates 256 MiB (1 MiB → 257 MiB). The comment is stale; the table above reflects what is built.

---

## 8.3 Building the Image

The image builder runs on **Debian or Ubuntu** and must run on the same architecture you are targeting.

### Build dependencies

```sh
sudo apt install -y \
  busybox-static cpio gzip dosfstools mtools e2fsprogs parted \
  grub-efi-amd64-bin qemu-system-x86 ovmf xz-utils zstd firmware-realtek \
  musl-tools curl bzip2 make libmnl-dev libnftnl-dev pkg-config
```

### Build

```sh
# Recommended: fully static musl binary, portable across host kernels
./scripts/build_musl.sh x86_64-unknown-linux-musl
BRAMBLE_TARGET=x86_64-unknown-linux-musl ./image/build_image.sh
```

Outputs land in `target/image/`:

| Artifact | Use |
| :--- | :--- |
| `bramble-x86_64.img` | Full-disk image for an initial flash (creates both partitions) |
| `bramble-efi.img` | ESP-only image — reflash the OS **without touching `/config`** |
| `bramble-update-x86_64.tar.gz` | In-place A/B upgrade bundle for `update system image` |

> [!IMPORTANT]
> **The build host's kernel becomes Bramble's kernel.** `build_image.sh` defaults to `KERNEL=/boot/vmlinuz-$(uname -r)` and copies matching modules out of `/lib/modules/$(uname -r)`. Building on Debian 12 produces a Debian 12 kernel image. Override with `KVER=` and `KERNEL=` to pin a specific kernel, and make sure `/lib/modules/$KVER` exists for the module copy and `depmod` step.

### Test in QEMU before flashing

```sh
./image/run_qemu.sh      # Ctrl-A then X to exit
```

---

## 8.4 Flashing

### Initial full-disk flash

This **destroys all data** on the target device, including any existing `/config`.

```sh
sudo dd if=target/image/bramble-x86_64.img of=/dev/sdX bs=4M status=progress conv=fsync
```

### Reflashing the OS while preserving configuration

Write only partition 1:

```sh
sudo dd if=target/image/bramble-efi.img of=/dev/sdX1 bs=4M status=progress conv=fsync
```

> [!CAUTION]
> Confirm the target device with `lsblk` first. `of=/dev/sdX` versus `of=/dev/sdX1` is the difference between preserving and erasing your configuration.

For in-place upgrades on a running router, use `update system image` instead — see [Upgrades & Recovery](09-upgrades-and-recovery.md).

---

## 8.5 First Boot

### Default credentials

The image ships with one seeded account:

| Username | Password |
| :--- | :--- |
| `admin` | `bramble` |

> [!CAUTION]
> This password is hard-coded in `image/build_image.sh` and is therefore public. It grants console, SSH, and Web UI/API access at `level admin`. **Since `v0.15.0`, Bramble enforces first-login password rotation** on the seeded `admin` account across console/SSH (`passwd <new-password>`), the REST API (`/api/v1/auth/change-password`), and the Web UI before any other command or route is permitted. Still, change it before connecting the router to any untrusted network:
> ```
> bramble> passwd <new-password>
> ```
> Or in configuration mode (`set system login user admin password <new-password>` + `commit` + `save`).

Accounts carry a privilege level — `admin`, `operator`, or `read-only`. An account created without one is `admin`, which is what every account was before levels existed. Give day-to-day and monitoring accounts a lower level:

```
bramble# set system login user noc password <password>
bramble# set system login user noc level operator
bramble# set system login user dashboard level read-only
bramble# commit
```

See [Security & Hardening](13-security-and-hardening.md) for what each level can do.

### Default configuration

| Setting | Value |
| :--- | :--- |
| Hostname | `bramble` |
| `eth0` | WAN, DHCP client |
| `eth1` | LAN, `10.10.1.1/24` |
| Zones | `wan` → `eth0`, `lan` → `eth1` |
| `lan → local` | Default `drop`, with accept rules for SSH (22/tcp), DHCP (67/udp), DNS (53/udp) |
| `wan → local` | Default `drop` (implicit) |
| SSH | Port 22 |
| NTP | `pool.ntp.org`, `time.cloudflare.com` |

There is deliberately **no DHCP server, no DNS forwarder, no NAT, and no `lan → wan` policy** in the default config — a freshly flashed box does not route or masquerade until you configure it. See [Sample Full Configurations](06-sample-configurations.md) for complete starting points.

> [!NOTE]
> Firewall rules that match a port now require an explicit `protocol`. The compiler reads the UDP header for `protocol udp` and the TCP header for `protocol tcp`, and `protocol tcp_udp` plus multiple ports expand into one `nf_tables` rule per combination. A rule that sets a port with no protocol is rejected at commit rather than silently compiled as TCP. See [Feature Status & Known Limitations](12-feature-status-and-limitations.md).

### Connecting

```sh
ssh admin@10.10.1.1          # from a host on the LAN side
```

Console access works over the physical serial/VGA console with the same credentials.

---

## 8.6 Recovery

| Symptom | Recovery |
| :--- | :--- |
| Config change locked you out | Power-cycle. If you used `commit-confirm` the box reverts automatically; otherwise attach a console and `rollback 1`. |
| Box boots but has no saved config | Look for `warning: BRAMBLE_CFG partition not found` — the config partition is missing or unmountable and `/config` is an ephemeral tmpfs. |
| Upgrade left the box unbootable | The A/B watchdog reverts to the previous slot automatically after one failed boot. See [Upgrades & Recovery](09-upgrades-and-recovery.md). |
| Totally wedged | Reflash `bramble-efi.img` to partition 1; `/config` is preserved. |

---

## 8.7 Further Reading

- [Architecture & Internals](07-architecture-and-internals.md) — boot sequence and what runs when
- [Upgrades & Recovery](09-upgrades-and-recovery.md)
- [Development & Testing](11-development-and-testing.md) — building without producing an image
- [Sample Full Configurations](06-sample-configurations.md)
