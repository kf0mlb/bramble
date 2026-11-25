#!/usr/bin/env bash
# Boot Bramble OS in QEMU (UEFI + 2 virtio NICs simulating ZimaBoard eth0/eth1).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
IMG_PATH="${1:-$ROOT_DIR/target/image/bramble-x86_64.img}"

if [[ ! -f "$IMG_PATH" ]]; then
    echo "error: image not found at $IMG_PATH (run ./image/build_image.sh first)" >&2
    exit 1
fi

OVMF_CODE=""
for cand in \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/ovmf/OVMF.fd; do
    if [[ -f "$cand" ]]; then
        OVMF_CODE="$cand"
        break
    fi
done

if [[ -z "$OVMF_CODE" ]]; then
    echo "error: OVMF UEFI firmware not found (install `ovmf`)" >&2
    exit 1
fi

echo "Booting $IMG_PATH in QEMU (Ctrl-A X to exit)..."
exec qemu-system-x86_64 \
    -machine q35 \
    -m 1024M \
    -smp 2 \
    -drive if=pflash,format=raw,readonly=on,file="$OVMF_CODE" \
    -drive format=raw,file="$IMG_PATH" \
    -netdev user,id=wan0 \
    -device virtio-net-pci,netdev=wan0,mac=52:54:00:12:34:01 \
    -netdev user,id=lan0 \
    -device virtio-net-pci,netdev=lan0,mac=52:54:00:12:34:02 \
    -nographic
