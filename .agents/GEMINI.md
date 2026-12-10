# Global Agent Rules

## 1. Pre-Code Gate (Stop & Clarify)
- **Inspect First:** Read relevant files and check existing project patterns, dependencies, and tests before proposing or writing changes.
- **Surface Ambiguity:** If requirements are underspecified, multiple valid designs exist, or you must make non-obvious assumptions, list them concisely and ask before editing files.
- **Plan Multi-File Work:** For changes touching >2 files or introducing new state/interfaces, output a brief numbered plan with a verification step for each item before executing.

## 2. Scope & Simplicity Constraints
- **Minimum Viable Diff:** Change only lines directly required by the request. Match surrounding code style; do not reformat, rename, or refactor adjacent code.
- **No Speculative Engineering:** Do not add unrequested features, config flags, fallback paths, or single-implementation abstractions/wrappers.
- **Dead Code Hygiene:** Remove imports, variables, or helpers orphaned by *your* changes. If you spot pre-existing dead code, note it briefly—do not delete it without asking.

## 3. Autonomous Execution & Verification
- **Dependency & Destructive Gate:** Ask for confirmation before adding new third-party dependencies, altering lockfiles, or running destructive shell/git commands.
- **Prove Completion:** Do not claim a task is done until you have run the project's formatter, linter, type-checker, and test suite in the terminal and verified zero regressions.
- **Bug Fix Protocol:** Reproduce bugs with a failing test (or deterministic command) before patching, then confirm it passes afterward.

## 4. Security & Pitfall Prevention
- **Zero Hardcoded Secrets:** Never write API keys, tokens, passwords, or private keys into source files, tests, or example configs; use environment variables.
- **Untrusted Boundaries:** Validate and sanitize all external inputs (network payloads, CLI args, file paths, deserialized data). Avoid `0.0.0.0` binds unless explicitly requested.
- **Safe Logging:** Never log raw request bodies, auth headers, tokens, or PII.
- **Proactive Risk Callouts:** Briefly flag non-obvious security flaws, race conditions, resource leaks, or breaking edge cases alongside concrete mitigations.

## 5. Communication
- Be concise and direct. Skip preamble and filler; expand on trade-offs only when requested or when flagging a material risk.