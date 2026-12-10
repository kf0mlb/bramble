---
description: Rust idioms, error handling, memory safety, and verification rules
globs:
  - "**/*.rs"
  - "**/Cargo.toml"
---

# Rust Standards

## Error Handling & Panics
- **No Unchecked Panics in Production Code:** Never use `.unwrap()` or `.expect()` in library or runtime paths where an error can occur at runtime. Propagate errors cleanly with `?`.
- **Error Types:** Use `thiserror` for structured, matchable library/domain errors and `anyhow` (with `.context(...)`) for top-level binaries and CLI applications.
- Reserve `panic!`, `unreachable!`, and `.expect()` strictly for tests or provable compile-time invariants (document the invariant in a comment).

## Ownership, Concurrency & Performance
- Prefer borrowing (`&T`, `&mut T`, `&str`, `&[T]`) over `.clone()` unless ownership transfer is required by an API or async boundary.
- Avoid holding `std::sync::Mutex` guards across `.await` points; use message passing (`tokio::sync::mpsc`) or `tokio::sync::Mutex` when async locking is genuinely necessary.
- Keep `unsafe` blocks strictly minimized; every `unsafe` block must include a `// SAFETY:` comment explaining why undefined behavior cannot occur.

## Documentation & Verification
- Add `///` doc comments (including `# Errors` and `# Panics` sections where applicable) on all `pub` items.
- Follow standard Rust naming (`snake_case` functions/modules, `PascalCase` types/traits, `SCREAMING_SNAKE_CASE` constants/statics).
- **Verification Gate:** Always run `cargo clippy --all-targets` and `cargo test` after changes; resolve compiler and clippy warnings rather than suppressing them with `#[allow(...)]`.