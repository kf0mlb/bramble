#!/usr/bin/env python3
"""Verify that every leaf field in `bramble-config/src/schema.rs` has a reader
outside `crates/bramble-config`, so settings cannot be accepted and silently ignored.
"""

from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
SCHEMA = ROOT / "crates" / "bramble-config" / "src" / "schema.rs"
READER_DIRS = [
    ROOT / "crates" / "bramble-dataplane" / "src",
    ROOT / "crates" / "bramble-services" / "src",
    ROOT / "crates" / "bramble-cli" / "src",
    ROOT / "crates" / "brambled" / "src",
]

# Purely human/metadata fields that are intentionally stored & rendered without runtime behavior.
ALLOW_METADATA_FIELDS = {
    "description",
    "note",
}

STRUCT_RE = re.compile(r"^pub\s+struct\s+(\w+)\s*\{")
FIELD_RE = re.compile(r"^\s+pub\s+(?:r#)?(\w+)\s*:\s*([^,]+),")


def extract_schema_fields() -> dict[str, set[str]]:
    fields: dict[str, set[str]] = {}
    current_struct: str | None = None
    for line in SCHEMA.read_text(encoding="utf-8").splitlines():
        m_struct = STRUCT_RE.match(line)
        if m_struct:
            current_struct = m_struct.group(1)
            continue
        if current_struct and line.startswith("}"):
            current_struct = None
            continue
        if current_struct:
            m_field = FIELD_RE.match(line)
            if m_field:
                fname = m_field.group(1)
                if fname not in ALLOW_METADATA_FIELDS:
                    fields.setdefault(fname, set()).add(current_struct)
    return fields


def load_reader_corpus() -> str:
    chunks: list[str] = []
    for d in READER_DIRS:
        for path in d.rglob("*.rs"):
            chunks.append(path.read_text(encoding="utf-8"))
    return "\n".join(chunks)


def main() -> int:
    fields = extract_schema_fields()
    corpus = load_reader_corpus()

    missing: list[tuple[str, list[str]]] = []
    for fname, structs in sorted(fields.items()):
        # Match `.field`, `.r#field`, or struct destructuring `field:` / `field,`
        pat = re.compile(rf"(?:\.(?:r#)?{re.escape(fname)}\b|\b{re.escape(fname)}\s*[,}}])")
        if not pat.search(corpus):
            missing.append((fname, sorted(structs)))

    if missing:
        print("ERROR: Schema fields with no reader outside bramble-config:")
        for fname, structs in missing:
            print(f"  - {fname} (in {', '.join(structs)})")
        return 1

    print(f"OK: All {len(fields)} schema fields have readers outside bramble-config.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
