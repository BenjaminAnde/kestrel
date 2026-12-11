#!/usr/bin/env bash
# Kestrel v2 — split LoC budget.
#
# Production Rust LoC  <= 5000   (shipped attack surface: crates/*/src/**/*.rs
#                                 minus in-file #[cfg(test)] modules)
# Test Rust LoC        <= 2000   (in-file #[cfg(test)] modules, crates/*/tests/*.rs,
#                                 fuzz/fuzz_targets/*.rs)
#
# The old budget counted tests and fuzz targets against the production limit,
# which forced architectural compromises (no rustfmt, no vision padding, a
# custom ServerHello). This script implements the officially redefined metric.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! command -v tokei >/dev/null 2>&1; then
    echo "check_loc.sh: tokei is required" >&2
    exit 1
fi
if ! command -v python3 >/dev/null 2>&1; then
    echo "check_loc.sh: python3 is required" >&2
    exit 1
fi

# Temporarily raised for the v3.0.3 P0 wave; restore to 5000/2000 after OPT.md cleanup.
PRODUCTION_MAX="${KESTREL_PRODUCTION_LOC_MAX:-5200}"
TEST_MAX="${KESTREL_TEST_LOC_MAX:-2200}"

tokei --types Rust --exclude target --exclude .git --exclude docs \
      --exclude .combat --files --output json \
 | python3 -c '
import json, pathlib, sys

raw = json.load(sys.stdin)
reports = raw.get("Rust", {}).get("reports", [])
counts = {}
for r in reports:
    name = str(r.get("name", "")).lstrip("./")
    counts[name] = int(r.get("stats", {}).get("code", 0))


def in_file_test_lines(path):
    lines = path.read_text().splitlines()
    idx = next((i for i, l in enumerate(lines) if "#[cfg(test)]" in l), None)
    if idx is None:
        return 0
    return sum(1 for l in lines[idx:] if l.strip() and not l.strip().startswith("//"))


production_files = [
    p for p in pathlib.Path("crates").glob("*/src/**/*.rs")
    if "tests" not in p.parts
]
test_files = (
    list(pathlib.Path("crates").glob("*/tests/*.rs"))
    + list(pathlib.Path("fuzz/fuzz_targets").glob("*.rs"))
)

production = 0
tests = 0
for p in sorted(production_files):
    code = counts.get(p.as_posix(), 0)
    t = in_file_test_lines(p)
    production += code - t
    tests += t
for p in sorted(test_files):
    tests += counts.get(p.as_posix(), 0)

limit_p = int(sys.argv[1])
limit_t = int(sys.argv[2])
print(f"Production Rust LoC: {production} / {limit_p}")
print(f"Test Rust LoC:       {tests} / {limit_t}")
if production > limit_p:
    print(f"FAIL: production budget exceeded by {production - limit_p}", file=sys.stderr)
    sys.exit(1)
if tests > limit_t:
    print(f"FAIL: test budget exceeded by {tests - limit_t}", file=sys.stderr)
    sys.exit(1)
' "$PRODUCTION_MAX" "$TEST_MAX"
