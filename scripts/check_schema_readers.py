#!/usr/bin/env python3
"""Verify that every leaf field in `bramble-config/src/schema.rs` has a reader
outside `crates/bramble-config`, so settings cannot be accepted and silently ignored.

The check is *struct-aware*. An earlier name-only version asked whether the identifier
appeared anywhere in the reader crates, so a field declared on three structs and read on
only two of them passed: `default_information_originate` is declared on `OspfConfig`,
`Ospfv3Config` and `RipConfig`, OSPFv3 never read it, and the check stayed green because
OSPFv2 and RIP did.

Resolving `x.field` back to a struct would mean type-checking Rust, so this does something
weaker and far more predictable instead: a leaf `S.f` counts as read when **one reader file**
mentions both `.f` and a field name that *holds* an `S` (`.ospfv3` for `Ospfv3Config`). That
is enough to tell three identically named fields apart, because the daemon that reads a
struct is the module that reaches it, while costing no false alarms on the shapes this
codebase writes - loop bindings, `let` aliases, typed parameters and destructuring alike.

It will not catch a field read in the wrong branch of a module that handles two structs at
once. It is a smoke alarm for settings wired to nothing, not a proof of correctness.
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

# Fields with no reader *by construction*: `apply_set` already pins them to the single
# implemented value, so there is nothing left for a daemon to branch on. Each entry needs the
# reason, and stops being true the moment a second value is accepted.
ALLOW_PINNED_FIELDS = {
    ("IpsecAuthConfig", "mode"): "apply_set rejects every value but `pre-shared-secret`",
}

STRUCT_RE = re.compile(r"^pub\s+struct\s+(\w+)\s*\{")
# The type runs to the trailing comma at end of line, not to the first comma: a
# `BTreeMap<String, BfdPeerConfig>` has one inside its generics, and stopping there would
# leave the value type unresolved and the struct unreachable from `Config`.
FIELD_RE = re.compile(r"^\s+pub\s+(?:r#)?(\w+)\s*:\s*(.+),\s*$")
ROOT_STRUCT = "Config"

# `Option<T>`, `Vec<T>`, `BTreeMap<K, T>`, ... -> T
CONTAINER_RE = re.compile(r"^(?:Option|Vec|Box|BTreeSet|HashSet)<(.+)>$")
MAP_RE = re.compile(r"^(?:BTreeMap|HashMap)<[^,]+,\s*(.+)>$")


def unwrap_type(ty: str) -> str:
    """Strip references and containers down to the innermost named type."""
    ty = ty.strip().lstrip("&").strip()
    for _ in range(8):
        m = CONTAINER_RE.match(ty) or MAP_RE.match(ty)
        if not m:
            break
        ty = m.group(1).strip()
    return ty


def parse_schema() -> dict[str, dict[str, str]]:
    """struct name -> {field name: unwrapped type}."""
    structs: dict[str, dict[str, str]] = {}
    current: str | None = None
    for line in SCHEMA.read_text(encoding="utf-8").splitlines():
        m = STRUCT_RE.match(line)
        if m:
            current = m.group(1)
            structs.setdefault(current, {})
            continue
        if current and line.startswith("}"):
            current = None
            continue
        if current:
            mf = FIELD_RE.match(line)
            if mf:
                structs[current][mf.group(1)] = unwrap_type(mf.group(2))
    return structs


def accessors_for(structs: dict[str, dict[str, str]]) -> dict[str, set[str]]:
    """struct name -> field names that hold a value of that struct, anywhere in the schema.

    `Ospfv3Config` -> {"ospfv3"}. These are the names a reader has to go through, so they are
    what distinguishes one struct's `default_information_originate` from another's.
    """
    acc: dict[str, set[str]] = {name: set() for name in structs}
    for fields in structs.values():
        for fname, fty in fields.items():
            if fty in acc:
                acc[fty].add(fname)
    return acc


def reachable_structs(structs: dict[str, dict[str, str]]) -> set[str]:
    """Structs actually reachable from `Config`; the rest are not part of the config tree."""
    seen: set[str] = set()
    queue = [ROOT_STRUCT]
    while queue:
        s = queue.pop()
        if s in seen or s not in structs:
            continue
        seen.add(s)
        queue.extend(structs[s].values())
    return seen


def member_names(text: str) -> set[str]:
    """Every `ident` appearing as `.ident` or as a struct-literal / destructuring member."""
    names = set(re.findall(r"\.\s*(?:r#)?(\w+)", text))
    names.update(re.findall(r"^\s*(?:r#)?(\w+)\s*[,:}]", text, re.MULTILINE))
    return names


def main() -> int:
    structs = parse_schema()
    live = reachable_structs(structs)
    accs = accessors_for(structs)
    files = [p for d in READER_DIRS for p in sorted(d.rglob("*.rs"))]
    texts = [p.read_text(encoding="utf-8") for p in files]
    per_file = [member_names(t) for t in texts]
    # A module that takes `cfg: &AcmeConfig` never writes `.acme`, but naming the type is
    # just as good a sign that it is the module handling that struct.
    per_file_types = [
        {s for s in live if re.search(rf"\b{re.escape(s)}\b", t)} for t in texts
    ]
    everywhere: set[str] = set().union(*per_file) if per_file else set()

    checked = 0
    missing: list[tuple[str, str]] = []
    for sname in sorted(live):
        for fname, fty in sorted(structs[sname].items()):
            if fty in structs:
                continue  # a branch, not a leaf
            if fname in ALLOW_METADATA_FIELDS or (sname, fname) in ALLOW_PINNED_FIELDS:
                continue
            checked += 1
            if sname == ROOT_STRUCT:
                # Leaves directly on `Config` are reached without an accessor.
                if fname not in everywhere:
                    missing.append((sname, fname))
                continue
            owners = accs[sname]
            if not any(
                fname in names and (names & owners or sname in types)
                for names, types in zip(per_file, per_file_types)
            ):
                missing.append((sname, fname))

    if missing:
        print("ERROR: Schema fields with no reader outside bramble-config:")
        for sname, fname in missing:
            print(f"  - {sname}.{fname}")
        print()
        print("A field is 'read' when one reader file mentions both the field and a field")
        print("name holding its struct. Add the reader, or if the module genuinely reaches")
        print("the struct another way, widen the check rather than deleting it.")
        return 1

    print(f"OK: All {checked} schema leaf fields have struct-aware readers outside bramble-config.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
