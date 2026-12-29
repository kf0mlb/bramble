<p align="center">
  <img src="../../assets/mascot-operational.png" alt="Otis Bramble" width="120" />
</p>

# Installation & Hardware Requirements

This guide covers supported hardware, what the Bramble disk image contains, how to build and flash it, and what to expect on first boot.

---

## Hardware Requirements

### Minimum

| Resource | Requirement | Notes |
| :--- | :--- | :--- |
| **Architecture** | `x86_64` | ARM64 (`aarch64`) cross-compiles in CI but is not yet a bootable target; RISC-V is exploratory. |
| **Firmware** | **UEFI** | The image ships a GRUB2 EFI binary and a GPT label. Legacy BIOS/CSM boot is not supported. |
| **RAM** | 1 GB | The root filesystem is an initramfs held entirely in RAM. The QEMU reference harness runs with `-m 1024M`. `brambled` itself uses roughly 10–20 MB resident. |
| **Storage** | 512 MB | The image is 324 MiB. Any SATA SSD, NVMe, eMMC, or USB stick works. |
| **NICs** | 2+ | One WAN, one LAN. A single-NIC box works for a VLAN-on-a-stick topology. |

### Reference Platforms

| Platform | Status | Notes |
| :--- | :--- | :--- |
| **ZimaBoard 1 (232 / 832)** | Primary target | Intel Celeron N3350/N3450, 2–8 GB RAM, dual Realtek RTL8111H (`r8169`), UEFI. Realtek firmware blobs are bundled when `firmware-realtek` is present on the build host. |
| **QEMU / KVM** | Supported | `image/run_qemu.sh` boots the image with OVMF and two `virtio-net-pci` NICs. |
| **Hyper-V (Gen 2)** | Supported | `hv_vmbus`, `hv_storvsc`, `hv_netvsc`, `hyperv_keyboard` are loaded by `/init`. Use a Gen 2 VM for UEFI and **disable Secure Boot** (the GRUB image is unsigned). |
| **Banana Pi R3/R4 (ARM64)** | Planned | Tracked in [`docs/ROADMAP.md`](../../ROADMAP.md) Milestone 10. |

### NIC Drivers Loaded at Boot

`/init` modprobes these drivers in order; anything outside this list needs to be added to `image/init` and `image/build_image.sh`:

```text
realtek r8169 e1000 e1000e igb igc virtio_net hv_netvsc
```

Plus `8021q` (VLANs), `bonding` (LACP), `bridge` (L2 switching), `ip_gre`, `ip_vti`, `vxlan`, and `mpls_router`/`mpls_iptunnel`/`mpls_gso`.

> [!TIP]
> If your NIC does not appear as `eth0`/`eth1` after boot, its driver is almost certainly missing from the modprobe list in `image/init` or from the module copy list in `image/build_image.sh`. Add it in both places and rebuild.

---

## Disk Layout

The image is a 324 MiB GPT disk with **two** partitions. There is no separate root partition — the OS lives as kernel + initramfs pairs inside the EFI System Partition (ESP), unpacked into RAM at boot.

| # | Label | Size | Format | Contents |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `BRAMBLE_EFI` | 256 MiB | FAT32 (ESP) | GRUB2 EFI binary, `grub.cfg`, `/boot/slot_a/{vmlinuz,initramfs.cpio.gz}`, `/boot/slot_b/{…}` |
| 2 | `BRAMBLE_CFG` | 64 MiB | ext4 | `running.json`, rollback revisions, SSH host keys, TLS/ACME keys, audit log, upgrade markers |

Partitions are mounted **by label**, not by device path, so the same image boots unmodified from `/dev/sda`, `/dev/nvme0n1`, or a USB flash drive.

```text
┌──────────────────────────────── 324 MiB ────────────────────────────────┐
│ 1MiB │      BRAMBLE_EFI (ESP, 256 MiB)      │  BRAMBLE_CFG (64 MiB) │ ~3MiB │
│ gap  │  GRUB + slot_a/ + slot_b/            │  running.json, keys   │ pad   │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## Building the Image

The image builder runs on **Debian or Ubuntu** and must run on the same CPU architecture you are targeting.

### Build Dependencies

```sh
sudo apt install -y \
  busybox-static cpio gzip dosfstools mtools e2fsprogs parted \
  grub-efi-amd64-bin qemu-system-x86 ovmf xz-utils zstd firmware-realtek \
  musl-tools curl bzip2 make libmnl-dev libnftnl-dev pkg-config
```

### Build Commands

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
| `bramble-update-x86_64.tar.gz` | In-place A/B upgrade bundle for `update system image` or Web UI upload |

> [!IMPORTANT]
> **The build host's kernel becomes Bramble's kernel.** `build_image.sh` defaults to `KERNEL=/boot/vmlinuz-$(uname -r)` and copies matching modules out of `/lib/modules/$(uname -r)`. Override with `KVER=` and `KERNEL=` to pin a specific kernel, and verify `/lib/modules/$KVER` exists for the module copy and `depmod` step.

### Test in QEMU Before Flashing

```sh
./image/run_qemu.sh      # Ctrl-A then X to exit
```

---

## Flashing

### Initial Full-Disk Flash

This **destroys all data** on the target disk, including any existing `/config`:

```sh
sudo dd if=target/image/bramble-x86_64.img of=/dev/sdX bs=4M status=progress conv=fsync
```

### Reflashing the OS While Preserving Configuration

Write only partition 1 (`BRAMBLE_EFI`):

```sh
sudo dd if=target/image/bramble-efi.img of=/dev/sdX1 bs=4M status=progress conv=fsync
```

> [!CAUTION]
> Confirm the target device with `lsblk` first. `of=/dev/sdX` versus `of=/dev/sdX1` is the difference between erasing and preserving your `/config` partition.

For in-place upgrades on a running router, use `update system image` or the Web UI uploader instead — see [Upgrades & Recovery](upgrades-and-recovery.md).

---

## First Boot

### Default Credentials & Forced Password Rotation

A freshly flashed image ships with one seeded account:

| Username | Initial Password |
| :--- | :--- |
| `admin` | `bramble` |

> [!CAUTION]
> The default password is public. **Bramble enforces first-login password rotation** on the seeded `admin` account across console, SSH (`passwd <new-password>`), the REST API (`/api/v1/auth/change-password`), and the Web UI before any other command or API route is permitted. Change it immediately before connecting `eth0` to an untrusted network:
>
> ```text
> bramble> passwd <new-strong-password>
> ```

For day-to-day administration and monitoring, create lower-privilege `operator` and `read-only` accounts rather than sharing `admin` — see [System Administration](../02-system-and-interfaces/system-administration.md) and [Security & Hardening](../09-reference/security-and-hardening.md).

### Default Configuration

| Setting | Default Value |
| :--- | :--- |
| Hostname | `bramble` |
| `eth0` | WAN, DHCPv4 client |
| `eth1` | LAN, `10.10.1.1/24` |
| Zones | `wan` → `eth0`, `lan` → `eth1` |
| `lan → local` | Default `drop`, with accept rules for SSH (`22/tcp`), DHCP (`67/udp`), DNS (`53/udp`) |
| `wan → local` | Default `drop` (implicit) |
| SSH | Port `22` |
| NTP | `pool.ntp.org`, `time.cloudflare.com` |

There is deliberately **no DHCP server, no DNS forwarder, no NAT, and no `lan → wan` policy** in the default configuration — a freshly flashed box does not route or masquerade until you explicitly configure it. See [Sample Configurations](../08-sample-configurations/home-homelab-router.md) for ready-to-adapt starting points.

### Connecting

From a host on the LAN side (`10.10.1.0/24`):

```sh
ssh admin@10.10.1.1
```

Local serial/VGA console access uses the same credentials.

---

## Quick Recovery Reference

| Symptom | Recovery |
| :--- | :--- |
| Config change locked you out | If you used `commit-confirm`, wait for the timer to revert automatically. Otherwise attach a console and run `rollback 1`. |
| Box boots with no saved config | Check the console for `warning: BRAMBLE_CFG partition not found` — `/config` fell back to ephemeral tmpfs. |
| Upgrade left the box unbootable | The A/B watchdog reverts to the previous slot automatically after one failed boot. |
| Completely wedged OS | Reflash `bramble-efi.img` to partition 1; `/config` survives intact. |

---

## Further Reading

- [Upgrades & Recovery](upgrades-and-recovery.md) — A/B upgrades, signed bundles, backup/restore, and recovery paths
- [CLI & Web UI Basics](cli-and-webui-basics.md) — transactional commits, `commit-confirm`, and operational commands
- [Home / Homelab Router Recipe](../08-sample-configurations/home-homelab-router.md) — turn a freshly flashed box into a working router
- [Architecture & Internals](../09-reference/architecture-and-internals.md) — boot sequence and partition layout
