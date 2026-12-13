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
grep -Fq 'KillSignal=SIGINT' "$ROOT/scripts/install.sh"
grep -Fq 'ExecStartPre=/sbin/sysctl -w net.ipv4.ip_forward=1' "$ROOT/scripts/install.sh"
# Exercise the installed-client output parser on a fixture without writing system files.
sed -n '/^SEED=/,/failed to generate connection URI/p' "$ROOT/scripts/install.sh" > "$WORK/identity.sh"
grep -q 'failed to generate connection URI' "$WORK/identity.sh"
cat >> "$WORK/identity.sh" <<'EOF'
[[ "$URI" == "kestrel://abc:${PSK}@192.0.2.1:58321?sni=example.org#kestrel" && "$PSK" == "${KESTREL_STEALTH_PSK:-$generated}" ]]
EOF
generated=$(printf 'a%.0s' {1..64})
export generated
export KEY_OUTPUT="server_seed_hex = $generated$generated
server_ek_b64 = abc
server_stealth_psk_hex = $generated
uri = kestrel://abc:$generated@192.0.2.1:58321?sni=example.org#kestrel"
die() { exit 42; }
export -f die
for value in '' "${generated//a/b}" 'invalid&' "${generated//a/0}"; do
    status=0
    KESTREL_STEALTH_PSK="$value" bash -eu "$WORK/identity.sh" || status=$?
    if [[ -z "$value" || "$value" == b* ]]; then [[ $status == 0 ]]; else [[ $status == 42 ]]; fi
done
printf 'PASS: standalone installer version, override, URI port range and PSK replacement\n'
