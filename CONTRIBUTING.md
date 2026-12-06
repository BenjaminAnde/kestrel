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

## The 5,000 LoC budget

CI enforces a Rust-only budget with `tokei` (see `.tokei.toml`). Non-Rust
files (docs, YAML, shell) are not counted, but Rust additions must keep the
total at or below 5,000 code lines. Prefer deleting or simplifying over
adding.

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
