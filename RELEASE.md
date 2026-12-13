# Kestrel v3.2.6 — Release Checklist

Release date: **2026-12-13**. This checklist describes maintainer validation
for **v3.2.6 / Wire v4**. The [verification record](docs/VERIFICATION.md)
contains the checks actually run. The [unified audit](AUDIT.md) covers the
release and security reviews. Checklist items below do not imply that every
optional drill was performed.

## Source and documentation

- [ ] Review the intended commit and confirm that only release changes are
  included. Record the full commit hash with the validation logs.
- [ ] Check that the workspace, five crates, fuzz crate, installer default,
  README install URL and current documentation agree on v3.2.6.
- [ ] Review [CHANGELOG.md](CHANGELOG.md), [SPEC.md](SPEC.md),
  [THREAT_MODEL.md](THREAT_MODEL.md) and [TECH_DEBT.md](docs/TECH_DEBT.md).
  Retain historical version numbers in the changelog and archived audits.
- [ ] Check Markdown links and confirm that runtime requirements and config
  permissions are documented. Unix configs must be regular non-symlink files,
  exact mode `0600`, owned by the effective UID or root. GNU coreutils `timeout`
  is required for the eight-second system-command deadline.

## Local validation

Run in order and stop on failure. Keep command output and exit status.

```bash
cargo fmt --all
cargo fmt --all -- --check
cargo fmt --manifest-path fuzz/Cargo.toml --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
bash scripts/check_loc.sh
cargo audit
cargo deny check
cargo check --manifest-path fuzz/Cargo.toml --bins --locked
bash scripts/test_install.sh
bash scripts/test_combat_loss.sh
shellcheck scripts/*.sh
cargo build --release --workspace --bins --locked
```

- [ ] Confirm all workspace tests pass and default LoC ceilings remain
  **production ≤ 5200 / tests ≤ 2250**. Preserve the v3.2.5 baseline's coverage
  and do not override limits to pass a release.
- [ ] Keep both the workspace and fuzz lockfiles in the release and verify the
  locked commands in a fresh checkout.
- [ ] Run every fuzz target for at least 60 seconds using nightly and
  `cargo-fuzz`. The workspace currently has 11 targets.

```bash
(
  set -e
  for file in fuzz/fuzz_targets/*.rs; do
    target=$(basename "$file" .rs)
    cargo +nightly fuzz run "$target" -- -max_total_time=60
  done
)
```

- [ ] In a disposable Linux VM with the harness dependencies installed, run
  combat QA against the newly built binaries. The proxy check takes directories
  containing `kestrel` and `kestreld` from previous releases as optional arguments.

```bash
sudo -n bash scripts/combat_test.sh > /tmp/opencode/combat-v326.log 2>&1
sudo -n python3 scripts/test_proxy.py
sudo -n python3 scripts/test_proxy.py /path/to/v3.2.5/release
```

The required result is **`FAIL_COUNT=0` and exit 0**. A nonzero result fails
the checklist even if a previous run passed. Preserve logs and packet captures
when investigating timing-dependent failures.

- [ ] Exercise IPv4/IPv6 tunnel traffic, UDP blocking, TCP failover and UDP
  failback. Review FEC evidence so TCP fallback does not mask a broken UDP path.
- [ ] Exercise SIGTERM/SIGINT rollback against saved routes, `nftables` and
  sysctl state. Exercise the systemd `ExecStopPost` cleanup path for SIGKILL/OOM,
  including host routes and DNS state.
- [ ] Record VPS/filtering-network validation separately from netns results;
  publish performance claims only with the [benchmark evidence](BENCHMARKS.md).
- [ ] Build the [container and Compose profile](README.md#docker-and-openwrt)
  and [OpenWrt packages](docs/OPENWRT.md). Check the runtime UID, capabilities,
  target ABI and `--help` output for both binaries.

## Audit package

Install `cargo-sbom` 0.10.0 and run the package script in the validated checkout.

```bash
bash scripts/create_audit_package.sh
sha256sum -c target/audit-v3.2.6.tar.gz.sha256
```

- [ ] Inspect `base-commit.txt` and `working-tree.txt` against the release commit.
  Compare the archives of two builds from the same checkout and tools. The
  package includes the source, normalized SBOM, `loc.txt`, `tests.txt` and
  `checks.txt`. Raw output stays in `target/audit-logs` or `KESTREL_AUDIT_LOGS`.
  The script stops on audit or deny errors. `KESTREL_AUDIT_OUT` overrides the
  output path.

## Release artifacts

Publication is a separate maintainer action through the existing release
workflow. After publication, verify the following artifacts for both Linux
`x86_64` and `aarch64`:

| Artifact | Expected name (`<arch>` is `x86_64` or `aarch64`) |
| :--- | :--- |
| Binaries and runtime files | `kestrel-v3.2.6-linux-<arch>.tar.gz` |
| SHA-256 checksum | `kestrel-v3.2.6-linux-<arch>.sha256` |
| Keyless signature bundle | `kestrel-v3.2.6-linux-<arch>.tar.gz.bundle` |
| CycloneDX SBOM | `kestrel-v3.2.6-linux-<arch>.sbom.json` |
| Build provenance | `kestrel-v3.2.6-linux-<arch>.provenance.json` |

- [ ] Confirm the release workflow passed. Check both provenance files for the
  correct target and ref, four distinct subjects and matching SHA-256 digests.
  Check both `--version` outputs against the tag on each architecture.
- [ ] On a clean host, download the archive, checksum and bundle. For x86_64:

```bash
sha256sum -c kestrel-v3.2.6-linux-x86_64.sha256
cosign verify-blob \
  --bundle kestrel-v3.2.6-linux-x86_64.tar.gz.bundle \
  --certificate-identity 'https://github.com/BenjaminAnde/kestrel/.github/workflows/release.yml@refs/tags/v3.2.6' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  kestrel-v3.2.6-linux-x86_64.tar.gz
```

- [ ] Repeat verification for aarch64 and smoke-test the documented server/client
  commands. Align server/client UDP hopping ranges and verify firewall access.
- [ ] Confirm the installer stops when the tarball, checksum, bundle or signature
  verification is unavailable or invalid; it must not build unpinned source.

## Compatibility

v3.2.6 preserves compatibility with v3.2.0–v3.2.5 on Wire v4.
Wire v3 (`v3.1.x`) requires upgrading both sides. See [SPEC.md](SPEC.md)
for the versioned identity extension, v4 KDF labels, migration ownership proof
and authenticated rekey ACK. Never retag a published release; use a new version
for subsequent changes.
