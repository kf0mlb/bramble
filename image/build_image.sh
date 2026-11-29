#!/usr/bin/env bash
# Build a UEFI-bootable GPT A/B disk image (`bramble-x86_64.img`) on Debian.
# Layout:
#   p1: EFI System Partition (96 MiB, FAT32, GRUB2 UEFI + Slot A/B kernels & initramfs)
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

for cmd in cargo busybox mkfs.vfat mkfs.ext4 mcopy mmd parted grub-mkimage ldd blkid depmod; do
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
for applet in sh mount umount mkdir sleep cat echo ls ip modprobe depmod ping traceroute grep cut sed reboot sync; do
    ln -sf /bin/busybox "$ROOTFS/bin/$applet"
done

# Copy util-linux blkid (BusyBox blkid can omit ext4 LABEL= output)
BLKID_BIN="$(command -v blkid)"
cp "$BLKID_BIN" "$ROOTFS/sbin/blkid"
chmod +x "$ROOTFS/sbin/blkid"

# Copy tc (iproute2) for SQM/CAKE QoS shaping if installed
TC_BIN="$(command -v tc || true)"
if [[ -n "$TC_BIN" ]]; then
    cp "$TC_BIN" "$ROOTFS/sbin/tc"
    chmod +x "$ROOTFS/sbin/tc"
fi

# Copy pppd + rp-pppoe.so plugin for PPPoE WAN/VIF support if installed
PPPD_BIN="$(command -v pppd || true)"
RP_PPPOE_SO="$(find /usr/lib/pppd -name 'rp-pppoe.so' 2>/dev/null | head -n 1 || true)"
if [[ -n "$PPPD_BIN" ]]; then
    cp "$PPPD_BIN" "$ROOTFS/usr/sbin/pppd"
    chmod +x "$ROOTFS/usr/sbin/pppd"
    if [[ -n "$RP_PPPOE_SO" && -f "$RP_PPPOE_SO" ]]; then
        dest="$ROOTFS$(dirname "$RP_PPPOE_SO")"
        mkdir -p "$dest"
        cp -L "$RP_PPPOE_SO" "$dest/"
    fi
fi

cp "$BIN" "$ROOTFS/usr/bin/brambled"
chmod +x "$ROOTFS/usr/bin/brambled"

# Copy dynamic shared libraries AND the dynamic linker (ld-linux-x86-64.so.2)
{
    ldd "$BIN"
    ldd "$BLKID_BIN"
    if [[ -n "$TC_BIN" ]]; then ldd "$TC_BIN"; fi
    if [[ -n "$PPPD_BIN" ]]; then ldd "$PPPD_BIN"; fi
    if [[ -n "$RP_PPPOE_SO" ]]; then ldd "$RP_PPPOE_SO"; fi
} | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' | sort -u | while read -r lib; do
    if [[ -f "$lib" ]]; then
        dest="$ROOTFS$(dirname "$lib")"
        mkdir -p "$dest"
        cp -L "$lib" "$dest/"
    fi
done

# Copy only the required kernel modules and their exact dependencies
if [[ -d "/lib/modules/$KVER/kernel" ]]; then
    REQ_MODS=(
        virtio_pci virtio_blk ahci sd_mod nvme xhci_pci usb_storage uas ext4 vfat fat nls_cp437 nls_iso8859-1 nls_ascii
        hid hid_generic usbhid
        realtek r8169 e1000 virtio_net 8021q bonding bridge
        crc32c_generic crc32c-intel nfnetlink nf_tables nf_conntrack nft_ct nft_nat nft_chain_nat nft_masq
        nf_flow_table nf_flow_table_inet nft_flow_offload
        sch_cake sch_htb sch_fq_codel sch_ingress ifb act_mirred cls_matchall cls_u32
        ppp_generic pppox pppoe
        wireguard
    )
    for mod in "${REQ_MODS[@]}"; do
        modprobe -S "$KVER" --show-depends "$mod" 2>/dev/null || true
    done | awk '/^insmod / {print $2}' | sort -u | while read -r mod_path; do
        if [[ -f "$mod_path" ]]; then
            rel="${mod_path#/lib/modules/$KVER/}"
            mkdir -p "$ROOTFS/lib/modules/$KVER/$(dirname "$rel")"
            cp -L "$mod_path" "$ROOTFS/lib/modules/$KVER/$rel"
        fi
    done
    find "$ROOTFS/lib/modules/$KVER" -name '*.ko.xz' -exec xz -d {} + 2>/dev/null || true
    find "$ROOTFS/lib/modules/$KVER" -name '*.ko.zst' -exec zstd -d --rm -q {} + 2>/dev/null || true
    cp -a "/lib/modules/$KVER/modules.order" "/lib/modules/$KVER/modules.builtin" "/lib/modules/$KVER/modules.builtin.modinfo" "$ROOTFS/lib/modules/$KVER/" 2>/dev/null || true
    depmod -b "$ROOTFS" "$KVER"
fi

# Copy Realtek NIC firmware blobs if installed on the build host (`firmware-realtek`)
if [[ -d "/lib/firmware/rtl_nic" ]]; then
    mkdir -p "$ROOTFS/lib/firmware/rtl_nic"
    cp -a /lib/firmware/rtl_nic/* "$ROOTFS/lib/firmware/rtl_nic/" 2>/dev/null || true
fi

cp "$ROOT_DIR/image/init" "$ROOTFS/init"
chmod +x "$ROOTFS/init"

INITRAMFS="$WORK_DIR/initramfs.cpio.gz"
(cd "$ROOTFS" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -9 > "$INITRAMFS")

echo "[3/5] Building UEFI GRUB2 bootloader..."
GRUB_CFG="$WORK_DIR/grub.cfg"
cat > "$GRUB_CFG" <<'EOF'
set timeout=2
set default=0
set fallback=1

menuentry "Bramble OS (Slot A)" {
    search --no-floppy --set=root --label BRAMBLE_EFI
    linux /boot/slot_a/vmlinuz console=ttyS0,115200 console=tty0 bramble_slot=a panic=10
    initrd /boot/slot_a/initramfs.cpio.gz
}

menuentry "Bramble OS (Slot B)" {
    search --no-floppy --set=root --label BRAMBLE_EFI
    linux /boot/slot_b/vmlinuz console=ttyS0,115200 console=tty0 bramble_slot=b panic=10
    initrd /boot/slot_b/initramfs.cpio.gz
}
EOF

BOOTX64="$WORK_DIR/BOOTX64.EFI"
grub-mkimage \
    -O x86_64-efi \
    -p /EFI/BOOT \
    -o "$BOOTX64" \
    part_gpt fat ext2 search search_label search_fs_file linux normal boot configfile echo

echo "[4/5] Creating FAT32 EFI & ext4 config partition images..."
EFI_IMG="$WORK_DIR/efi.img"
truncate -s 256M "$EFI_IMG"
mkfs.vfat -F 32 -n BRAMBLE_EFI "$EFI_IMG" >/dev/null
mmd -i "$EFI_IMG" ::/EFI ::/EFI/BOOT ::/boot ::/boot/slot_a ::/boot/slot_b
mcopy -i "$EFI_IMG" "$BOOTX64" ::/EFI/BOOT/BOOTX64.EFI
mcopy -i "$EFI_IMG" "$GRUB_CFG" ::/EFI/BOOT/grub.cfg
mcopy -i "$EFI_IMG" "$KERNEL" ::/boot/slot_a/vmlinuz
mcopy -i "$EFI_IMG" "$INITRAMFS" ::/boot/slot_a/initramfs.cpio.gz
mcopy -i "$EFI_IMG" "$KERNEL" ::/boot/slot_b/vmlinuz
mcopy -i "$EFI_IMG" "$INITRAMFS" ::/boot/slot_b/initramfs.cpio.gz

CFG_DIR="$WORK_DIR/cfg_seed"
mkdir -p "$CFG_DIR"
ADMIN_HASH="$("$BIN" --hash-password bramble)"
cat > "$CFG_DIR/running.json" <<EOF
{
  "system": {
    "host_name": "bramble",
    "login": {
      "user": {
        "admin": {
          "encrypted_password": "$ADMIN_HASH"
        }
      }
    },
    "ntp": {
      "servers": ["pool.ntp.org", "time.cloudflare.com"]
    },
    "ssh": { "port": 22 }
  },
  "interfaces": {
    "ethernet": {
      "eth0": { "description": "WAN", "address": ["dhcp"] },
      "eth1": { "description": "LAN", "address": ["10.10.1.1/24"] }
    }
  },
  "firewall": {
    "zones": {
      "wan": { "interfaces": ["eth0"] },
      "lan": { "interfaces": ["eth1"] }
    },
    "policies": {
      "lan": {
        "local": {
          "default_action": "drop",
          "rules": {
            "10": {
              "description": "Allow SSH from LAN",
              "action": "accept",
              "protocol": "tcp",
              "destination": { "port": ["22"] }
            },
            "20": {
              "description": "Allow DHCP from LAN",
              "action": "accept",
              "protocol": "udp",
              "destination": { "port": ["67"] }
            },
            "30": {
              "description": "Allow DNS from LAN",
              "action": "accept",
              "protocol": "udp",
              "destination": { "port": ["53"] }
            },
            "40": {
              "description": "Allow ICMP from LAN",
              "action": "accept",
              "protocol": "icmp"
            }
          }
        },
        "wan": { "default_action": "accept", "rules": {} }
      }
    }
  },
  "nat": {
    "source": {
      "10": {
        "outbound_interface": "eth0",
        "source_address": "10.10.1.0/24",
        "translation_address": "masquerade"
      }
    }
  },
  "service": {
    "dhcp_server": {
      "network": {
        "10.10.1.0/24": {
          "range_start": "10.10.1.100",
          "range_stop": "10.10.1.199",
          "default_router": "10.10.1.1",
          "dns_server": ["10.10.1.1"]
        }
      }
    },
    "dns_forwarder": {
      "listen_address": ["10.10.1.1"],
      "upstream": ["1.1.1.1", "8.8.8.8"],
      "register_dhcp_leases": true
    }
  }
}
EOF
CFG_IMG="$WORK_DIR/cfg.img"
truncate -s 64M "$CFG_IMG"
mkfs.ext4 -q -L BRAMBLE_CFG -d "$CFG_DIR" "$CFG_IMG"

echo "[5/5] Assembling GPT disk image at $IMG_PATH..."
truncate -s 324M "$IMG_PATH"
parted -s "$IMG_PATH" mklabel gpt \
    mkpart ESP fat32 1MiB 257MiB \
    set 1 esp on \
    mkpart BRAMBLE_CFG ext4 257MiB 321MiB

dd if="$EFI_IMG" of="$IMG_PATH" bs=1M seek=1 conv=notrunc status=none
dd if="$CFG_IMG" of="$IMG_PATH" bs=1M seek=257 conv=notrunc status=none
cp "$EFI_IMG" "$OUT_DIR/bramble-efi.img"

BUNDLE_DIR="$WORK_DIR/update_bundle"
mkdir -p "$BUNDLE_DIR"
cp "$KERNEL" "$BUNDLE_DIR/vmlinuz"
cp "$INITRAMFS" "$BUNDLE_DIR/initramfs.cpio.gz"
VMLINUZ_SHA="$(sha256sum "$BUNDLE_DIR/vmlinuz" | awk '{print $1}')"
INITRAMFS_SHA="$(sha256sum "$BUNDLE_DIR/initramfs.cpio.gz" | awk '{print $1}')"
BRAMBLE_VER="$(awk -F'"' '/^version = / {print $2; exit}' "$ROOT_DIR/Cargo.toml")"
cat > "$BUNDLE_DIR/manifest.json" <<EOF
{
  "version": "${BRAMBLE_VER:-0.4.0}",
  "arch": "x86_64",
  "vmlinuz_sha256": "$VMLINUZ_SHA",
  "initramfs_sha256": "$INITRAMFS_SHA"
}
EOF
UPDATE_TAR="$OUT_DIR/bramble-update-x86_64.tar.gz"
tar -C "$BUNDLE_DIR" -czf "$UPDATE_TAR" vmlinuz initramfs.cpio.gz manifest.json

echo "Done!"
echo "  Full disk image (initial flash): $IMG_PATH"
echo "  OS-only partition (preserves BRAMBLE_CFG): $OUT_DIR/bramble-efi.img"
echo "  In-place A/B upgrade bundle: $UPDATE_TAR"
