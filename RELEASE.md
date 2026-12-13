# Kestrel v3.1.1 — Release Checklist

Release date: **2026-12-13**. This checklist describes maintainer validation
for **v3.1.1 / Wire v3**. The [verification record](docs/VERIFICATION_V311.md)
contains the checks actually run; the [v3.1.0 audit](AUDIT.md) preserves the
previous security review. Checklist items below do not imply that every
optional drill was performed.

## Source and documentation

- [ ] Review the intended commit and confirm that only release changes are
  included. Record the full commit hash with the validation logs.
- [ ] Check that the workspace, five crates, fuzz crate, installer default,
  README install URL and current documentation agree on v3.1.1.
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
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --all-targets --locked
bash scripts/check_loc.sh
cargo audit
cargo deny check
cargo check --manifest-path fuzz/Cargo.toml --bins --locked
shellcheck scripts/*.sh
cargo build --release --workspace --bins --locked
bash scripts/test_install.sh
bash scripts/test_combat_loss.sh
```

- [ ] Confirm all **99** workspace tests pass and default LoC ceilings remain
  **production ≤ 5200 / tests ≤ 2250**, with Stage 0 also satisfying
  **production ≤ 4980 / tests ≤ 2000**. Do not override limits to pass a release.
- [ ] Keep both the workspace and fuzz lockfiles in the release and verify the
  locked commands in a fresh checkout.
- [ ] Run every fuzz target for at least 60 seconds using nightly and
  `cargo-fuzz`; CI uses the same seven targets:

```bash
(
  set -e
  for target in fuzz_client_hello fuzz_data_frame fuzz_udp_packet fuzz_fec_frame fuzz_rekey fuzz_wire_frames fuzz_acl; do
    cargo +nightly fuzz run "$target" -- -max_total_time=60
  done
)
```

- [ ] In a disposable Linux VM with the harness dependencies installed, run
  combat QA against the newly built binaries:

```bash
set -o pipefail
sudo bash scripts/combat_test.sh 2>&1 | tee kestrel-v3.1.1-combat.log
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

## Audit package

The existing packaging script retains a legacy default filename and internal
directory. Set the output filename explicitly for this release:

```bash
KESTREL_AUDIT_OUT=audit-v3.1.1.tar.gz bash scripts/create_audit_package.sh
sha256sum -c audit-v3.1.1.tar.gz.sha256
```

- [ ] Inspect the package against the release commit. Its current template uses
  a legacy internal directory and boilerplate; read the included current
  `AUDIT.md` and LoC output for release facts. The script tolerates failures in
  `cargo audit` / `cargo deny`, so check their outputs and run the strict checks
  above independently. Do not interpret package creation as a complete QA pass.

## Release artifacts

Publication is a separate maintainer action through the existing release
workflow. After publication, verify the following artifacts for both Linux
`x86_64` and `aarch64`:

| Artifact | Expected name (`<arch>` is `x86_64` or `aarch64`) |
| :--- | :--- |
| Binaries and runtime files | `kestrel-v3.1.1-linux-<arch>.tar.gz` |
| SHA-256 checksum | `kestrel-v3.1.1-linux-<arch>.sha256` |
| Keyless signature bundle | `kestrel-v3.1.1-linux-<arch>.tar.gz.bundle` |
| CycloneDX SBOM | `kestrel-v3.1.1-linux-<arch>.sbom.json` |
| Build provenance | `provenance.json` |

- [ ] Confirm the release workflow passed. Inspect provenance subjects and
  target/ref metadata for the artifacts being distributed.
- [ ] On a clean host, download the archive, checksum and bundle. For x86_64:

```bash
sha256sum -c kestrel-v3.1.1-linux-x86_64.sha256
cosign verify-blob \
  --bundle kestrel-v3.1.1-linux-x86_64.tar.gz.bundle \
  --certificate-identity 'https://github.com/BenjaminAnde/kestrel/.github/workflows/release.yml@refs/tags/v3.1.1' \
  --certificate-oidc-issuer 'https://token.actions.githubusercontent.com' \
  kestrel-v3.1.1-linux-x86_64.tar.gz
```

- [ ] Repeat verification for aarch64 and smoke-test the documented server/client
  commands. Align server/client UDP hopping ranges and verify firewall access.
- [ ] Confirm the installer stops when the tarball, checksum, bundle or signature
  verification is unavailable or invalid; it must not build unpinned source.

## Compatibility

v3.1.1 is wire-compatible with v3.1.0 and retains the migration AAD contract in
[SPEC §6](SPEC.md#6-tcp-controldata-framing-0x18--0x1a--0x4d). Earlier peers
with a different migration contract must be upgraded together. Wire v3 is not
interoperable with the legacy wire format. Never retag a published release;
use a new version for subsequent changes.
