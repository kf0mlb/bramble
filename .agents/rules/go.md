---
description: Idiomatic Go conventions, error handling, concurrency, and verification
globs:
  - "**/*.go"
  - "**/go.mod"
---

# Go Standards

## Error Handling
- **Explicit Error Checks:** Never discard errors with `_` unless explicitly justified in a comment (e.g., best-effort `defer resp.Body.Close()`).
- **Wrap With Context:** Wrap returned errors using `fmt.Errorf("action context: %w", err)` so callers can inspect chains with `errors.Is` and `errors.As`.
- Handle errors via early returns (keep the happy path left-aligned).

## Concurrency & Lifecycle
- **Context Propagation:** Pass `ctx context.Context` as the first parameter for all I/O, network, database, and long-running functions. Never store `context.Context` inside a struct.
- **Goroutine Ownership:** Never spawn a fire-and-forget goroutine without a clear cancellation mechanism (`ctx.Done()`) and lifecycle synchronization (`sync.WaitGroup` or `errgroup.Group`).
- Always `defer` resource cleanup (`Close()`, `Unlock()`, `Cancel()`) immediately after verifying no error occurred on acquisition.

## Design & Idioms
- Accept interfaces, return concrete structs. Keep interfaces small (1–3 methods) and define them in the consumer package, not the producer.
- Avoid `init()` functions and package-level mutable state; inject dependencies explicitly via constructors (`New...`).
- Follow standard Go naming (`MixedCaps` / `mixedCaps`, initialisms in consistent case like `ID`, `URL`, `HTTP`).

## Verification Gate
- Run `gofmt`, `go vet ./...`, and `go test -race ./...` to verify formatting, static correctness, and absence of data races before finishing.