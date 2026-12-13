#!/usr/bin/env bash
# Exercise the actual standalone script through stdin, without a checkout,
# network access, root, or host changes. Stop at the release download boundary.
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/bin" "$WORK/empty"
cat >"$WORK/bin/id" <<'EOF'
#!/bin/sh
printf '0\n'
EOF
cat >"$WORK/bin/curl" <<'EOF'
#!/bin/sh
printf '%s\n' "$@" >"$INSTALL_REQUEST"
exit 22
EOF
chmod +x "$WORK/bin/id" "$WORK/bin/curl"
want="v$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml" | head -1)"
for version in '' v9.8.7; do
    expected="${version:-$want}"
    status=0
    (
        cd "$WORK/empty"
        PATH="$WORK/bin:$PATH" INSTALL_REQUEST="$WORK/request" KESTREL_HOST=192.0.2.1 \
            KESTREL_VERSION="$version" bash <"$ROOT/scripts/install.sh"
    ) >"$WORK/output" 2>&1 || status=$?
    [[ "$status" == 1 ]]
    grep -Fq "releases/download/$expected/kestrel-$expected-linux-" "$WORK/request"
    grep -Fq "release tarball for $expected unavailable; refusing unpinned source build" "$WORK/output"
done
grep -Fq 'udp_port_range = [58300, 58399]' "$ROOT/scripts/install.sh"
grep -Fq 'udp_port_range: Some([58300, 58399])' "$ROOT/crates/kestrel-cli/src/lib.rs"
printf 'PASS: standalone installer version, override and URI port range\n'
