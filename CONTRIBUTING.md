# Contributing to Kestrel

Kestrel **v3.2.6** is a small, security-sensitive Rust workspace. Keep changes
focused, preserve protocol invariants and account for their size before adding
new subsystems. Start with the [specification](SPEC.md),
[threat model](THREAT_MODEL.md) and [roadmap](ROADMAP.md).

## Development setup

Use Linux and Rust **1.100.0**, as pinned in [rust-toolchain.toml](rust-toolchain.toml).
The size check also needs `tokei` and Python 3. End-to-end network tests need
root and Linux netns/veth, TUN, `iproute2`, `nftables` and GNU coreutils `timeout`;
follow the harness's dependency checks in a disposable VM.

```bash
cargo build --workspace --locked
cargo test --workspace --all-targets --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all --check
bash scripts/check_loc.sh
```

The fuzz crate is outside the main workspace and has its own committed lockfile.
Use `cargo check --manifest-path fuzz/Cargo.toml --bins --locked` in a fresh
checkout as well as CI. Update both lockfiles when changing shared dependencies
or workspace versions.

For changes to transport, FEC, routing, firewall or process cleanup, build the
release binaries and run combat QA:

```bash
cargo build --release --workspace --bins --locked
sudo bash scripts/combat_test.sh
```

The required result is **`FAIL_COUNT=0` and exit 0**. A nonzero count is a
failure; diagnose and record it rather than treating it as an accepted flake.
The [v3.2.6 verification](docs/VERIFICATION.md) records the 115-test result
and current combat evidence. See [RELEASE.md](RELEASE.md) for the full release checks.

## The split LoC budget

[scripts/check_loc.sh](scripts/check_loc.sh) enforces two separate ceilings:

| Rust code | v3.2.6 current | Enforced ceiling | Headroom |
| :--- | ---: | ---: | ---: |
| Production | **5178** | **5200** | 22 |
| Tests and fuzz targets | **2250** | **2250** | 0 |

Production counts `crates/*/src/**/*.rs` after subtracting in-file
`#[cfg(test)]` modules. The test budget includes those modules,
`crates/*/tests/*.rs` and `fuzz/fuzz_targets/*.rs`. Place new integration tests
in the measured crate test directories. Markdown, shell, YAML and other non-Rust
files do not count. Comments and blank lines do not recover code budget.

The script splits each source file at the first literal `#[cfg(test)]` marker.
Feature-gated helpers above it, including `session_pair` under `test-support`,
count as production. Use the default limits when reporting a check. Simplify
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
