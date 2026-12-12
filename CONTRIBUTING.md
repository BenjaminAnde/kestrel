# Contributing to Kestrel

Kestrel **v3.1.0** is a small, security-sensitive Rust workspace. Keep changes
focused, preserve protocol invariants and account for their size before adding
new subsystems. Start with the [specification](SPEC.md),
[threat model](THREAT_MODEL.md) and [roadmap](ROADMAP.md).

## Development setup

Use Linux and Rust **1.100.0**, as pinned in [rust-toolchain.toml](rust-toolchain.toml).
The size check also needs `tokei` and Python 3. End-to-end network tests need
root and Linux netns/veth, TUN, `iproute2` and `nftables`; follow the harness's
dependency checks in a disposable VM.

```bash
cargo build --workspace --locked
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
bash scripts/check_loc.sh
```

The fuzz crate is outside the main workspace and has its own ignored lockfile.
In a fresh checkout, `cargo check --manifest-path fuzz/Cargo.toml --bins` creates
that local lockfile; subsequent reproducible checks can use
`cargo check --manifest-path fuzz/Cargo.toml --bins --locked`.
Do not add the generated fuzz lockfile to a PR.

For changes to transport, FEC, routing, firewall or process cleanup, build the
release binaries and run combat QA:

```bash
cargo build --release --workspace --bins --locked
sudo bash scripts/combat_test.sh
```

The required result is **`FAIL_COUNT=0` and exit 0**. A nonzero count is a
failure; diagnose and record it rather than treating it as an accepted flake.
The [current audit](AUDIT.md) records 94 passing tests and a zero-failure
combat run for v3.1.0. See [RELEASE.md](RELEASE.md) for the full release checks.

## The split LoC budget

[scripts/check_loc.sh](scripts/check_loc.sh) enforces two separate ceilings:

| Rust code | v3.1.0 current | Enforced ceiling | Headroom |
| :--- | ---: | ---: | ---: |
| Production | **5161** | **5200** | 39 |
| Tests and fuzz targets | **2247** | **2250** | 3 |

Production counts `crates/*/src/**/*.rs` after subtracting in-file
`#[cfg(test)]` modules. The test budget includes those modules,
`crates/*/tests/*.rs` and `fuzz/fuzz_targets/*.rs`. Place new integration tests
in the measured crate test directories. Markdown, shell, YAML and other non-Rust
files do not count. Comments and blank lines do not recover code budget.

The cleanup goals of **5,000 production / 2,000 test LoC** are roadmap targets,
not the current enforced ceilings. Use the default limits when reporting a
check; environment overrides are not evidence that a change fits. Simplify
duplicated code and fixtures without deleting assertions or weakening checks.
Apply the repository's rustfmt profile and run the size check before a PR.

## Code rules

- **No unsafe Rust:** retain `#![forbid(unsafe_code)]` in every project crate,
  binary, integration test and fuzz target. This does not certify dependency code.
- **No `.unwrap()` or `.expect()` in production code.** Propagate or explicitly
  handle errors. Test code may use them to express failed setup or assertions;
  fallbacks such as `unwrap_or` still need a justified failure behavior.
- **No `todo!()` or `unimplemented!()` in production.** Do not ship placeholder
  branches on a reachable error or protocol path.
- Keep [SPEC.md](SPEC.md) and [THREAT_MODEL.md](THREAT_MODEL.md) synchronized
  with wire-format or trust-boundary changes; add regressions for changed behavior.
- Preserve directional keys, nonce uniqueness, replay check → AEAD → commit,
  authenticated address changes, short lock scopes and rollback on failure.
- Never include generated keys, server seeds, stealth PSKs or private connection
  URIs in commits, test fixtures, logs or issue reports.

Security-critical changes under `crates/kestrel-crypto/` require review according
to [.github/CODEOWNERS](.github/CODEOWNERS). Report vulnerabilities through the
[security policy](.github/SECURITY.md).

## Pull requests

1. Open a design issue for substantial protocol, dependency or ecosystem work.
2. Submit one logical change and explain the resulting behavior and validation.
3. Run checks appropriate to the change and keep CI green, including tests,
   Clippy, formatting, size, dependency audit and license policy.
4. Update the relevant docs and changelog; check relative links after moving files.

For documentation-only changes, validate links, commands, versions and recorded
metrics. Keep reported release evidence separate from checks you actually ran.
