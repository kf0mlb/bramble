#!/usr/bin/env python3
"""Sign a Bramble upgrade `manifest.json` with an Ed25519 private key (OpenSSH or PKCS#8 PEM).

Usage:
    python3 scripts/sign_manifest.py <private-key-path> <manifest.json> <manifest.sig>

Writes the base64-encoded 64-byte raw Ed25519 signature to `<manifest.sig>`.
Requires `cryptography` (`pip install cryptography`).
"""

import base64
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_ssh_private_key,
)


def load_ed25519_key(path: Path) -> Ed25519PrivateKey:
    data = path.read_bytes()
    if b"OPENSSH PRIVATE KEY" in data:
        key = load_ssh_private_key(data, password=None)
    else:
        key = load_pem_private_key(data, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise SystemExit(f"error: {path} is not an Ed25519 private key")
    return key


def main() -> None:
    if len(sys.argv) != 4:
        raise SystemExit("usage: sign_manifest.py <key> <manifest.json> <manifest.sig>")
    key = load_ed25519_key(Path(sys.argv[1]))
    manifest_bytes = Path(sys.argv[2]).read_bytes()
    sig = key.sign(manifest_bytes)
    assert len(sig) == 64
    Path(sys.argv[3]).write_text(base64.b64encode(sig).decode("ascii") + "\n", encoding="ascii")
    print(f"Signed {sys.argv[2]} -> {sys.argv[3]} (Ed25519, 64 bytes)")


if __name__ == "__main__":
    main()
