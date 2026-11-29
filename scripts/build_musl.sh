#!/usr/bin/env bash
# Build a fully static `brambled` binary using musl for x86_64, aarch64, or riscv64gc.
# Usage:
#   ./scripts/build_musl.sh                          # defaults to x86_64-unknown-linux-musl
#   ./scripts/build_musl.sh aarch64-unknown-linux-musl
#   ./scripts/build_musl.sh riscv64gc-unknown-linux-musl

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARGET="${1:-x86_64-unknown-linux-musl}"
SYSROOT="$ROOT_DIR/target/musl-sysroot/$TARGET"

case "$TARGET" in
    x86_64-unknown-linux-musl)
        CC_BIN="${CC_x86_64_unknown_linux_musl:-musl-gcc}"
        HOST_TRIPLE="x86_64-linux-musl"
        ;;
    aarch64-unknown-linux-musl)
        CC_BIN="${CC_aarch64_unknown_linux_musl:-aarch64-linux-musl-gcc}"
        HOST_TRIPLE="aarch64-linux-musl"
        ;;
    riscv64gc-unknown-linux-musl)
        CC_BIN="${CC_riscv64gc_unknown_linux_musl:-riscv64-linux-musl-gcc}"
        HOST_TRIPLE="riscv64-linux-musl"
        ;;
    *)
        echo "error: unsupported musl target '$TARGET'" >&2
        exit 1
        ;;
esac

if ! command -v "$CC_BIN" >/dev/null 2>&1; then
    echo "error: C compiler '$CC_BIN' not found (install musl-tools or cross-musl toolchain)" >&2
    exit 1
fi

rustup target add "$TARGET" || true

# Ensure Linux kernel UAPI headers (linux/types.h, asm/types.h) are visible to musl-gcc.
mkdir -p "$SYSROOT/src" "$SYSROOT/include" "$SYSROOT/lib/pkgconfig"
if [[ -d /usr/include/linux ]] && [[ ! -e "$SYSROOT/include/linux" ]]; then
    ln -s /usr/include/linux "$SYSROOT/include/linux"
fi
if [[ -d /usr/include/asm-generic ]] && [[ ! -e "$SYSROOT/include/asm-generic" ]]; then
    ln -s /usr/include/asm-generic "$SYSROOT/include/asm-generic"
fi
for asm_dir in /usr/include/"${HOST_TRIPLE%%-*}"-linux-gnu/asm /usr/include/asm; do
    if [[ -d "$asm_dir" ]] && [[ ! -e "$SYSROOT/include/asm" ]]; then
        ln -s "$asm_dir" "$SYSROOT/include/asm"
        break
    fi
done

# Build static libmnl.a + libnftnl.a once per target so nftnl-sys / mnl-sys link statically.
LIBMNL_VER="1.0.5"
LIBNFTNL_VER="1.2.6"

if [[ ! -f "$SYSROOT/lib/libmnl.a" ]]; then
    echo "[musl] Building static libmnl-$LIBMNL_VER for $TARGET..."
    curl -fsSL "https://netfilter.org/projects/libmnl/files/libmnl-${LIBMNL_VER}.tar.bz2" -o "$SYSROOT/src/libmnl.tar.bz2"
    tar -xjf "$SYSROOT/src/libmnl.tar.bz2" -C "$SYSROOT/src"
    (
        cd "$SYSROOT/src/libmnl-${LIBMNL_VER}"
        CC="$CC_BIN" CFLAGS="-O2 -I$SYSROOT/include" ./configure --host="$HOST_TRIPLE" --prefix="$SYSROOT" --enable-static --disable-shared
        make -j"$(nproc)" && make install
    )
fi

if [[ ! -f "$SYSROOT/lib/libnftnl.a" ]]; then
    echo "[musl] Building static libnftnl-$LIBNFTNL_VER for $TARGET..."
    curl -fsSL "https://netfilter.org/projects/libnftnl/files/libnftnl-${LIBNFTNL_VER}.tar.xz" -o "$SYSROOT/src/libnftnl.tar.xz"
    tar -xJf "$SYSROOT/src/libnftnl.tar.xz" -C "$SYSROOT/src"
    (
        cd "$SYSROOT/src/libnftnl-${LIBNFTNL_VER}"
        PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig" \
        LIBMNL_CFLAGS="-I$SYSROOT/include" \
        LIBMNL_LIBS="-L$SYSROOT/lib -lmnl" \
        CC="$CC_BIN" CFLAGS="-O2 -I$SYSROOT/include" ./configure --host="$HOST_TRIPLE" --prefix="$SYSROOT" --enable-static --disable-shared
        make -j"$(nproc)" && make install
    )
fi

export CC="$CC_BIN"
export CFLAGS="-I$SYSROOT/include ${CFLAGS:-}"
export PKG_CONFIG_ALLOW_CROSS=1
export PKG_CONFIG_PATH="$SYSROOT/lib/pkgconfig"
export LIBMNL_LIB_DIR="$SYSROOT/lib"
export LIBNFTNL_LIB_DIR="$SYSROOT/lib"
export RUSTFLAGS="-C target-feature=+crt-static -L native=$SYSROOT/lib -C link-arg=-Wl,--start-group -C link-arg=$SYSROOT/lib/libnftnl.a -C link-arg=$SYSROOT/lib/libmnl.a -C link-arg=-Wl,--end-group ${RUSTFLAGS:-}"

echo "[musl] Building brambled for $TARGET..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" --target "$TARGET" -p brambled
echo "[musl] Output: $ROOT_DIR/target/$TARGET/release/brambled"
