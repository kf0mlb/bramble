---
description: Python coding standards, data tooling, and safety rules
globs:
  - "**/*.py"
---

# Python Standards

## Tooling & Environment
- Prefer `uv` for dependency management, virtual environments, and script execution when a `pyproject.toml` or `uv.lock` is present.
- Format and lint strictly to PEP 8 standards (prefer `ruff` if configured in the workspace).

## Libraries & Idioms
- **DataFrames:** Use `polars` (preferring lazy evaluation `.lazy()` / `.collect()` for pipelines) over `pandas`.
- **Filesystem:** Use `pathlib.Path` for all path manipulation and file I/O; never use `os.path`.
- **Strings & Iteration:** Use f-strings for string formatting (never `+` concatenation) and list/generator comprehensions over `map()` and `filter()`.

## Typing & Documentation
- **Strict Type Hints:** Include explicit type annotations on all function signatures, class attributes, and non-obvious variables.
- **Docstrings:** Include Google-style docstrings (`Args:`, `Returns:`, `Raises:`) on all public modules, classes, and functions.
- **Naming:** Use `snake_case` for variables, functions, and modules; `PascalCase` for classes; `UPPER_SNAKE_CASE` for constants.

## Pitfalls & Security
- Avoid mutable default arguments (`def fn(items: list[str] = [])`).
- Never use `eval()`, `exec()`, `pickle` on untrusted data, or `subprocess` with `shell=True`.
- Use parameterized queries for all database operations.