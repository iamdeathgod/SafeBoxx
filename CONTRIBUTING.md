# Contributing to SafeBox

Thanks for your interest in improving SafeBox!

## Principles

- **Keep it simple and small.** No kernel drivers, no copied Sandboxie code, and minimal dependencies.
- **Fail closed.** If any isolation step fails, the target process must not run and the error must be surfaced clearly.
- **Never loosen permissions.** Only grant a container's AppContainer SID access to its own container folder.
- **Verify against real Windows APIs.** Do not claim isolation behavior works without running and testing it.

## Development setup

Requirements:
- Windows 10 or 11
- Rust (stable, MSVC toolchain)
- Visual Studio Build Tools (C++ workload / Windows SDK)

## Common commands

```powershell
# Format
cargo fmt --all

# Lint (must pass with zero warnings)
cargo clippy --workspace --all-targets -- -D warnings

# Run tests
cargo test --workspace

# Build all crates
cargo build --workspace
```

## Pull request checklist

1. Explain *why* the change is needed and how you tested it on Windows.
2. If you touch isolation code (`crates/safebox-core`), re-run `safebox-probe` via `safebox-cli` and include the result summary (including whether you tested elevated or as a standard user).
3. Ensure `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` pass.
4. Keep README limitations and security notices accurate if behavior changes.
