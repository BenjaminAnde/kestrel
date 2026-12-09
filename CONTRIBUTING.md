# Contributing

Thanks for helping Kestrel. This is a small, security-sensitive codebase
with a hard size budget, so please keep changes focused.

## Development setup

Requirements: Rust 1.100.0 (see `rust-toolchain.toml`), Linux, and root or
`CAP_NET_ADMIN` for end-to-end tests.

```bash
cargo build --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all -- --check
```

End-to-end checks (need root, run in a disposable VM):

```bash
sudo bash scripts/combat_test.sh
```

## The split LoC budget

CI enforces two Rust-only budgets with `scripts/check_loc.sh` (see `.tokei.toml`):

- **Production Rust LoC <= 5,000** — `crates/*/src/**/*.rs` without `#[cfg(test)]` modules.
- **Test Rust LoC <= 2,000** — in-file test modules, `crates/*/tests/*.rs`, `fuzz/fuzz_targets/*.rs`.

Non-Rust files (docs, YAML, shell) are not counted. Tests and fuzz targets no longer
consume production headroom. Prefer deleting or simplifying over adding, but the
wire-v2 headroom is now real (~1,900 lines).

## Code rules

- Every crate keeps `#![forbid(unsafe_code)]`.
- No `.unwrap()`, `.expect()`, `todo!()` or `unimplemented!()`.
- Keep the wire format in sync with `SPEC.md`.
- Add tests for protocol changes.

## Pull requests

1. Open an issue first for larger changes.
2. One logical change per PR, with a clear description.
3. Make sure CI is green (tests, clippy, tokei, audit, deny).
4. Never include generated keys, seeds or PSKs.
