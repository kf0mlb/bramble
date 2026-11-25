#!/usr/bin/env bash
# Build a UEFI-bootable GPT A/B disk image (`bramble-x86_64.img`) on Debian.
# Layout:
#   p1: EFI System Partition (64 MiB, FAT32, GRUB2 UEFI + Slot A/B kernels & initramfs)
#   p2: BRAMBLE_CFG (64 MiB, ext4, persistent /config/running.json)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$ROOT_DIR/target/image"
WORK_DIR="$OUT_DIR/work"
ROOTFS="$WORK_DIR/rootfs"
IMG_PATH="$OUT_DIR/bramble-x86_64.img"

KVER="${KVER:-$(uname -r)}"
KERNEL="${KERNEL:-/boot/vmlinuz-$KVER}"
if [[ ! -f "$KERNEL" ]]; then
    echo "error: kernel not found at $KERNEL (pass KERNEL=/path/to/vmlinuz)" >&2
    exit 1
fi

for cmd in cargo busybox mkfs.vfat mkfs.ext4 mcopy mmd parted grub-mkstandalone ldd blkid; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "error: missing required tool '$cmd' (see image/README.md)" >&2
        exit 1
    fi
done

echo "[1/5] Building release brambled..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" -p brambled
BIN="$ROOT_DIR/target/release/brambled"

echo "[2/5] Assembling minimal initramfs rootfs..."
rm -rf "$WORK_DIR"
mkdir -p "$ROOTFS"/{bin,sbin,usr/bin,usr/sbin,lib,lib64,etc,proc,sys,dev,run,tmp,config}

cp "$(command -v busybox)" "$ROOTFS/bin/busybox"
chmod +x "$ROOTFS/bin/busybox"
for applet in sh mount umount mkdir sleep cat echo ls ip blkid modprobe depmod ping; do
    ln -sf /bin/busybox "$ROOTFS/bin/$applet"
done

cp "$BIN" "$ROOTFS/usr/bin/brambled"
chmod +x "$ROOTFS/usr/bin/brambled"

# Copy dynamic shared libraries required by brambled
ldd "$BIN" | awk '/=> \// {print $3} /^\// {print $1}' | sort -u | while read -r lib; do
    if [[ -f "$lib" ]]; then
        dest="$ROOTFS$(dirname "$lib")"
        mkdir -p "$dest"
        cp -L "$lib" "$dest/"
    fi
done

# Copy networking kernel modules if available
if [[ -d "/lib/modules/$KVER/kernel/net" ]]; then
    mkdir -p "$ROOTFS/lib/modules/$KVER/kernel"
    cp -a "/lib/modules/$KVER/kernel/net" "$ROOTFS/lib/modules/$KVER/kernel/" || true
    cp -a "/lib/modules/$KVER/kernel/drivers/net" "$ROOTFS/lib/modules/$KVER/kernel/" 2>/dev/null || true
    cp -a "/lib/modules/$KVER/modules."* "$ROOTFS/lib/modules/$KVER/" 2>/dev/null || true
fi

cp "$ROOT_DIR/image/init" "$ROOTFS/init"
chmod +x "$ROOTFS/init"

INITRAMFS="$WORK_DIR/initramfs.cpio.gz"
(cd "$ROOTFS" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$INITRAMFS")

echo "[3/5] Building UEFI GRUB2 bootloader..."
mkdir -p "$WORK_DIR/grub/boot/grub"
cat > "$WORK_DIR/grub/boot/grub/grub.cfg" <<'EOF'
insmod part_gpt
insmod fat
insmod search_fs_file

set timeout=2
set default=0
set root=(hd0,gpt1)
search --no-floppy --set=root --file /boot/slot_a/vmlinuz

menuentry "Bramble OS (Slot A)" {
    insmod part_gpt
    insmod fat
    search --no-floppy --set=root --file /boot/slot_a/vmlinuz
    linux /boot/slot_a/vmlinuz console=ttyS0,115200 console=tty0 quiet
    initrd /boot/slot_a/initramfs.cpio.gz
}

menuentry "Bramble OS (Slot B - Recovery)" {
    insmod part_gpt
    insmod fat
    search --no-floppy --set=root --file /boot/slot_b/vmlinuz
    linux /boot/slot_b/vmlinuz console=ttyS0,115200 console=tty0 quiet
    initrd /boot/slot_b/initramfs.cpio.gz
}
EOF

BOOTX64="$WORK_DIR/BOOTX64.EFI"
grub-mkstandalone \
    -O x86_64-efi \
    --modules="part_gpt fat search_fs_file search_label linux normal boot" \
    -o "$BOOTX64" \
    "boot/grub/grub.cfg=$WORK_DIR/grub/boot/grub/grub.cfg"

echo "[4/5] Creating FAT32 EFI & ext4 config partition images..."
EFI_IMG="$WORK_DIR/efi.img"
truncate -s 96M "$EFI_IMG"
mkfs.vfat -F 32 -n BRAMBLE_EFI "$EFI_IMG" >/dev/null
mmd -i "$EFI_IMG" ::/EFI ::/EFI/BOOT ::/boot ::/boot/slot_a ::/boot/slot_b
mcopy -i "$EFI_IMG" "$BOOTX64" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$EFI_IMG" "$KERNEL" ::/boot/slot_a/vmlinuz
mcopy -i "$EFI_IMG" "$INITRAMFS" ::/boot/slot_a/initramfs.cpio.gz
mcopy -i "$EFI_IMG" "$KERNEL" ::/boot/slot_b/vmlinuz
mcopy -i "$EFI_IMG" "$INITRAMFS" ::/boot/slot_b/initramfs.cpio.gz

CFG_DIR="$WORK_DIR/cfg_seed"
mkdir -p "$CFG_DIR"
cat > "$CFG_DIR/running.json" <<'EOF'
{
  "system": { "host_name": "bramble" },
  "interfaces": {
    "ethernet": {
      "eth0": { "description": "WAN", "address": ["dhcp"] },
      "eth1": { "description": "LAN", "address": ["10.10.1.1/24"] }
    }
  }
}
EOF
CFG_IMG="$WORK_DIR/cfg.img"
truncate -s 64M "$CFG_IMG"
mkfs.ext4 -q -L BRAMBLE_CFG -d "$CFG_DIR" "$CFG_IMG"

echo "[5/5] Assembling GPT disk image at $IMG_PATH..."
truncate -s 164M "$IMG_PATH"
parted -s "$IMG_PATH" mklabel gpt \
    mkpart ESP fat32 1MiB 97MiB \
    set 1 esp on \
    mkpart BRAMBLE_CFG ext4 97MiB 161MiB

dd if="$EFI_IMG" of="$IMG_PATH" bs=1M seek=1 conv=notrunc status=none
dd if="$CFG_IMG" of="$IMG_PATH" bs=1M seek=97 conv=notrunc status=none

echo "Done! Image built: $IMG_PATH"
