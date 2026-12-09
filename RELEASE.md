# Kestrel release checklist (v3.0.0)

Run in order. Stop on any failure.

1. `cargo test --workspace --locked` — all tests green.
2. `cargo clippy --workspace --all-targets --locked -- -D warnings`.
3. `bash scripts/check_loc.sh` — production < 5000, tests < 2000.
4. `cargo audit` and `cargo deny check` — no advisories.
5. `cargo +nightly fuzz run ... -- -max_total_time=60` for every target.
6. `sudo bash scripts/combat_test.sh` — `FAIL_COUNT=0` (disposable VM).
7. `bash scripts/create_audit_package.sh` — verify `audit-v3.tar.gz.sha256`.
8. Rollback drill: start server with `auto_route=true`, send SIGTERM and SIGINT,
   confirm `ip route` and `nft list ruleset` match the pre-start state.
9. On a clean machine, download a release tarball, its `.bundle` and `.sha256`:
   `sha256sum -c` then `cosign verify-blob --bundle ...` with pinned identity
   and issuer from `install.sh`.
10. `git tag -a vX.Y.Z`, `git push origin main --follow-tags`.
11. Confirm CI run green and the GitHub Release contains tarballs, checksums,
    SBOM, bundle and `provenance.json`.

Wire line policy: v2.0.x is frozen; v3.0.x uses Wire v3 and is not
interoperable with v2 peers. Never retag a published release — create a new
patch version instead.
