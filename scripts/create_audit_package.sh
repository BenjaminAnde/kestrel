#!/usr/bin/env bash
# Reproducible source snapshot, CycloneDX SBOM and checked release evidence.
set -euo pipefail
cd "$(dirname "$0")/.."
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
out=${KESTREL_AUDIT_OUT:-target/audit-v$version.tar.gz}
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
name=kestrel-v$version
pkg=$stage/$name
mkdir -p "$pkg/fuzz" "$(dirname "$out")"
cp -R crates scripts deploy docs .github "$pkg/"
cp -R fuzz/Cargo.{toml,lock} fuzz/fuzz_targets "$pkg/fuzz/"
cp Cargo.{toml,lock} deny.toml rust-toolchain.toml rustfmt.toml .dockerignore .gitignore .tokei.toml Dockerfile docker-compose.yml \
   LICENSE client.toml.example server.toml.example AUDIT.md BENCHMARKS.md CHANGELOG.md CONTRIBUTING.md README.md RELEASE.md ROADMAP.md SPEC.md THREAT_MODEL.md "$pkg/"
git rev-parse HEAD > "$pkg/base-commit.txt"
git status --porcelain --untracked-files=all > "$pkg/working-tree.txt"
bash scripts/check_loc.sh > "$pkg/loc.txt"

# Keep raw logs outside the archive. Durations, absolute paths and worker order vary.
logs=${KESTREL_AUDIT_LOGS:-target/audit-logs}
mkdir -p "$logs"
for check in 'test --workspace --all-targets --locked' 'clippy --workspace --all-targets --locked -- -D warnings' audit 'deny check'; do
    read -ra args <<< "$check"
    log=$logs/audit-package-${args[0]}.log
    cargo "${args[@]}" > "$log" 2>&1 || { tail -n 30 "$log" >&2; exit 1; }
    echo "PASS cargo $check" >> "$pkg/checks.txt"
done
grep '^test .* \.\.\. ok$' "$logs/audit-package-test.log" | LC_ALL=C sort > "$pkg/tests.txt"
cargo sbom --output-format cyclone_dx_json_1_6 | python3 -c '
import json, sys
bom = json.load(sys.stdin)
bom.pop("serialNumber", None)
bom["metadata"].pop("timestamp", None)
bom["metadata"]["component"]["name"] = "kestrel"
def ordered(value):
    if isinstance(value, dict):
        return {k: ordered(v) for k, v in value.items()}
    if isinstance(value, list):
        return sorted(map(ordered, value), key=lambda v: json.dumps(v, sort_keys=True))
    return value
json.dump(ordered(bom), sys.stdout, sort_keys=True, indent=2)' > "$pkg/sbom.cdx.json"
tar -C "$stage" --sort=name --owner=0 --group=0 --numeric-owner --mode='u+rwX,go+rX,go-w' \
    --mtime="@${SOURCE_DATE_EPOCH:-0}" -czf "$out" "$name"
sha256sum "$out" | tee "$out.sha256"
