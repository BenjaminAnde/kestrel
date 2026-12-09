#!/usr/bin/env bash
# Kestrel v2 — assemble the auditor package.
#
# Produces audit-v2.tar.gz with:
#   SPEC.md, THREAT_MODEL.md, AUDIT.md, Cargo.toml, Cargo.lock, deny.toml,
#   SBOM (CycloneDX JSON via cargo sbom), LoC report, cargo test output,
#   cargo clippy output and combat-test instructions.
set -euo pipefail
cd "$(dirname "$0")/.."

OUT="${KESTREL_AUDIT_OUT:-audit-v2.tar.gz}"
STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT

command -v cargo >/dev/null 2>&1 || { echo "cargo is required" >&2; exit 1; }
command -v tokei >/dev/null 2>&1 || { echo "tokei is required" >&2; exit 1; }

mkdir -p "$STAGE/kestrel-v2"

for f in SPEC.md THREAT_MODEL.md AUDIT.md Cargo.toml Cargo.lock deny.toml \
         rust-toolchain.toml .tokei.toml README.md; do
    if [[ -f "$f" ]]; then cp "$f" "$STAGE/kestrel-v2/"; fi
done
cp -R crates "$STAGE/kestrel-v2/crates"
cp -R scripts "$STAGE/kestrel-v2/scripts"
cp -R .github "$STAGE/kestrel-v2/.github"
cp -R fuzz "$STAGE/kestrel-v2/fuzz"
if [[ -f scripts/combat_test.sh ]]; then
    cp scripts/combat_test.sh "$STAGE/kestrel-v2/combat_test.sh"
fi

# SBOM: CycloneDX JSON for the whole locked workspace.
if ! command -v cargo-sbom >/dev/null 2>&1; then
    echo "cargo-sbom is required (cargo install cargo-sbom --locked)" >&2
    exit 1
fi
cargo sbom --manifest-path Cargo.toml --output-format json \
    > "$STAGE/kestrel-v2/sbom.cdx.json"

# Reproducible evidence.
git rev-parse HEAD > "$STAGE/kestrel-v2/commit.txt" 2>/dev/null || echo unknown > "$STAGE/kestrel-v2/commit.txt"
bash scripts/check_loc.sh > "$STAGE/kestrel-v2/loc.txt"
cargo test --workspace --locked > "$STAGE/kestrel-v2/cargo-test.txt" 2>&1
cargo clippy --workspace --all-targets --locked -- -D warnings \
    > "$STAGE/kestrel-v2/cargo-clippy.txt" 2>&1
cargo audit > "$STAGE/kestrel-v2/cargo-audit.txt" 2>&1 || true
cargo deny check > "$STAGE/kestrel-v2/cargo-deny.txt" 2>&1 || true

cat > "$STAGE/kestrel-v2/README-AUDIT.txt" <<'EOF'
Kestrel v2.0.0 auditor package.

Start with THREAT_MODEL.md and SPEC.md (wire format). The LoC budget is split:
production <= 5000, tests <= 2000 (scripts/check_loc.sh).

Verification performed while building this package:
  cargo test --workspace --locked
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo audit / cargo deny (outputs may be empty when tools are unavailable)
  bash scripts/check_loc.sh

End-to-end adversarial scenarios (require root and a disposable VM):
  sudo bash scripts/combat_test.sh
EOF

tar -czf "$OUT" -C "$STAGE" kestrel-v2
sha256sum "$OUT" > "$OUT.sha256"
echo "audit package: $OUT"
cat "$OUT.sha256"
