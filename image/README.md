# Bramble OS Image Builder (x86_64 UEFI)

Builds a UEFI-bootable GPT disk image (`target/image/bramble-x86_64.img`) with A/B boot slots and a persistent `BRAMBLE_CFG` partition for the ZimaBoard 1 (232/832) and QEMU testing.

## Debian Build Dependencies

```sh
sudo apt install -y \
  busybox-static cpio gzip dosfstools mtools e2fsprogs parted \
  grub-efi-amd64-bin qemu-system-x86 ovmf xz-utils zstd firmware-realtek \
  musl-tools curl bzip2 make
```

### Static `musl` Build (Recommended for Portable A/B Images)

```sh
./scripts/build_musl.sh x86_64-unknown-linux-musl
BRAMBLE_TARGET=x86_64-unknown-linux-musl ./image/build_image.sh
```

## Build & Test in QEMU

```sh
chmod +x image/build_image.sh image/run_qemu.sh
./image/build_image.sh
./image/run_qemu.sh
```

Press `Ctrl-A` then `X` to exit QEMU.

## Flashing to ZimaBoard SATA SSD / USB

Initial full-disk flash (creates GPT + `BRAMBLE_EFI` + `BRAMBLE_CFG`):

```sh
sudo dd if=target/image/bramble-x86_64.img of=/dev/sdX bs=4M status=progress conv=fsync
```

Updating the OS **without overwriting `/config` (`BRAMBLE_CFG`)** on an already-flashed drive (write only to partition 1, `/dev/sdX1`):

```sh
sudo dd if=target/image/bramble-efi.img of=/dev/sdX1 bs=4M status=progress conv=fsync
```
