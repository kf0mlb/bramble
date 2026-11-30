# Bramble Project Rules

## Architecture & Purity
- Keep Bramble self-contained in pure Rust. Do not shell out to external user-space daemons or CLI tools (`wg`, `strongswan`, `frr`, `snmpd`, `avahi-daemon`, `radvd`, etc.); implement protocols and kernel netlink (`rtnetlink`, `NETLINK_XFRM`, `wireguard-uapi`, `nftnl`) directly in Rust.

## Windows Host -> Linux Target Verification
- On Windows, `cargo test --workspace` skips `#[cfg(target_os = "linux")]` modules. Before committing changes to Linux-gated code, inspect the exact dependency source under `%USERPROFILE%\.cargo\registry\src\` to verify struct, enum, and method names (for example, `wireguard_uapi::DeviceInterface::from_name`).
- When adding `tokio` or shared crate traits (`AsyncReadExt`, `AsyncWriteExt`, etc.) in `bramble-services` or `bramble-dataplane`, run `cargo test -p <crate>` as well as `cargo test --workspace` so workspace feature unification from `bramble-cli` does not mask missing `Cargo.toml` features.
- In PowerShell, chain commands with `; if ($?) { ... }` instead of `&&`.

## Config, CLI, Web UI & Test Parity
- For every new configuration feature, update all of:
  - `crates/bramble-config/src/schema.rs` (structs, defaults, `Config::validate`)
  - `crates/bramble-config/src/path.rs` (`apply_set`, `apply_delete`, `complete_path_options`)
  - `crates/bramble-config/src/render.rs` (`render_curly` with secret redaction + `render_commands`)
  - `crates/bramble-cli/src/lib.rs` and `crates/bramble-cli/src/ssh.rs` (operational `show` commands, `?` help, tab completion)
  - `crates/bramble-cli/src/webui.html` (1:1 form/modal UI parity)
  - `docs/ROADMAP.md` and `docs/COMMAND_VERIFICATION.md`
  - Unit tests in `bramble-config` and `bramble-services` / `bramble-dataplane`.
- When editing large files (`path.rs`, `render.rs`, `routing_proto.rs`), include 3–5 unique preceding context lines in `edit_file` targets to prevent unintended multi-match replacements.

## Web UI & API Conventions
- Keep `crates/bramble-cli/src/webui.html` 100% form/modal-driven and self-contained (no external CDNs, no bottom CLI command bar).
- Follow the WinBox-style card/modal pattern: `+` button in the top-right card header for Add modals, `✎` (Edit modal) and `✕` (Confirm Delete modal) on the right edge of every table row.
- Send form mutations to `/api/v1/config/set` and `/api/v1/config/delete` using structured `{ path: [...] }` arrays rather than shell-style strings so values with spaces (e.g., descriptions, banners) do not break tokenization.
- In `crates/bramble-cli/src/api.rs`, determine uncommitted changes via `guard.running() != guard.candidate()` (not `!render_diff(...).is_empty()`, since `render_diff` returns a non-empty placeholder string when clean).

## Branding & Mascot
- **Primary Icon (`docs/assets/bramble-icon.svg`):** 8-spine, uniform-border thorny shield (`#22c55e`) with straight-line chamfered corners, dark slate (`#0f141b`) inner cutout, and a vertically split two-tone emerald inner shield (`#4ade80` left / `#166534` right). Embedded inline in `crates/bramble-cli/src/webui.html` (data-URI SVG favicon + header/login icons).
- **Mascot — Otis Bramble (`docs/assets/mascot-*.png` and `.jpg`):** A chunky, bipedal cel-shaded bramble-golem made of intertwined dark-green thorny vines (no flowers) with poseable arms and legs.
  - **Eye Color Convention:**
    - **Purple** (`mascot-default.png` / `.jpg`): Default / brand identity.
    - **Green** (`mascot-operational.png` / `.jpg`): Operational / firewall protection mode (`bramble>`), holding a dark-slate shield bearing `bramble-icon.svg`.
    - **Yellow/Amber** (`mascot-config.png` / `.jpg`): Configuration / building mode (`bramble#`), wearing a yellow hard hat and holding a wrench.
  - Use the transparent `.png` variants for documentation and overlays, and use `docs/assets/mascot-default.png` (or `.jpg`) as the character reference when generating new poses.
