# Bramble OS Image Builder (x86_64 UEFI)

Builds a UEFI-bootable GPT disk image (`target/image/bramble-x86_64.img`) with A/B boot slots and a persistent `BRAMBLE_CFG` partition for the ZimaBoard 1 (232/832) and QEMU testing.

## Debian Build Dependencies

```sh
sudo apt install -y \
  busybox-static cpio gzip dosfstools mtools e2fsprogs parted \
  grub-efi-amd64-bin qemu-system-x86 ovmf xz-utils zstd firmware-realtek
```

## Build & Test in QEMU

```sh
chmod +x image/build_image.sh image/run_qemu.sh
./image/build_image.sh
./image/run_qemu.sh
```

Press `Ctrl-A` then `X` to exit QEMU.

## Flashing to ZimaBoard SATA SSD

Once verified in QEMU, write `target/image/bramble-x86_64.img` to the target SATA drive (double-check `/dev/sdX`!):

```sh
sudo dd if=target/image/bramble-x86_64.img of=/dev/sdX bs=4M status=progress conv=fsync
```
