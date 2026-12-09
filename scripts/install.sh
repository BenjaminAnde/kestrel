#!/usr/bin/env bash
# Kestrel v2.0.0 — one-liner VPS installer for Linux (x86_64 / aarch64).
#
#   curl -fsSL https://raw.githubusercontent.com/BenjaminAnde/kestrel/v2.0.0/scripts/install.sh | sudo bash
#
# Overrides: KESTREL_REPO=owner/repo KESTREL_VERSION=v2.0.0 KESTREL_HOST=1.2.3.4
#            KESTREL_PORT=58321 KESTREL_SNI=cloudflare.com KESTREL_MBPS=200
set -euo pipefail

REPO="${KESTREL_REPO:-BenjaminAnde/kestrel}"
VERSION="${KESTREL_VERSION:-v2.0.0}"
SNI="${KESTREL_SNI:-cloudflare.com}"
PORT="${KESTREL_PORT:-58321}"
MBPS="${KESTREL_MBPS:-200}"
PREFIX="${KESTREL_PREFIX:-/usr/local}"
CONF_DIR="${KESTREL_CONF_DIR:-/etc/kestrel}"
COSIGN_IDENTITY="${KESTREL_COSIGN_IDENTITY:-https://github.com/${REPO}/.github/workflows/release.yml@refs/tags/${VERSION}}"
COSIGN_ISSUER="${KESTREL_COSIGN_ISSUER:-https://token.actions.githubusercontent.com}"

log() { printf '\033[1;32m[kestrel]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[kestrel] error:\033[0m %s\n' "$*" >&2; exit 1; }

if [[ "$(id -u)" -ne 0 ]]; then
    command -v sudo >/dev/null 2>&1 || die "run as root (sudo not found)"
    exec sudo env KESTREL_REPO="$REPO" KESTREL_VERSION="$VERSION" \
        KESTREL_SNI="$SNI" KESTREL_PORT="$PORT" KESTREL_MBPS="$MBPS" \
        KESTREL_PREFIX="$PREFIX" KESTREL_CONF_DIR="$CONF_DIR" \
        KESTREL_HOST="${KESTREL_HOST:-}" bash "$0" "$@"
fi

ARCH="$(uname -m)"
case "$ARCH" in
    x86_64|amd64)   ARCH=x86_64 ;;
    aarch64|arm64)  ARCH=aarch64 ;;
    *) die "unsupported architecture: $ARCH (need x86_64 or aarch64)" ;;
esac
[[ "$(uname -s)" == Linux ]] || die "Kestrel installer supports Linux only"
if [[ ! "$PORT" =~ ^[0-9]+$ ]] || (( PORT < 1 || PORT > 65535 )); then die "invalid KESTREL_PORT: $PORT"; fi
command -v curl >/dev/null 2>&1 || die "curl is required"

# 1. Public address used in the ready-to-use connection URI.
HOST="${KESTREL_HOST:-}"
if [[ -z "$HOST" ]]; then
    for url in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
        candidate="$(curl -fsS --max-time 5 "$url" 2>/dev/null | tr -d '[:space:]')" || continue
        if [[ "$candidate" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then HOST="$candidate"; break; fi
    done
fi
if [[ -z "$HOST" ]]; then
    HOST="$(ip -4 -o addr show scope global 2>/dev/null | awk '{split($4,a,"/"); print a[1]; exit}')"
fi
[[ -n "$HOST" ]] || die "could not detect a public IPv4 address; set KESTREL_HOST=<ip>"

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 2. Prefer a signed release tarball; fall back to building from source.
ASSET="kestrel-${VERSION}-linux-${ARCH}.tar.gz"
URL="https://github.com/${REPO}/releases/download/${VERSION}/${ASSET}"
BIN_CLIENT=""
BIN_SERVER=""
if curl -fsSL --retry 3 --max-time 120 "$URL" -o "$TMP/$ASSET"; then
    log "downloaded $ASSET"

    # 2a. Keyless cosign signature — independent trust anchor (GitHub OIDC).
    command -v cosign >/dev/null 2>&1 || die "cosign is required to verify release signatures; install it from https://sigstore.github.io/cosign/"
    curl -fsSL --retry 3 --max-time 30 "$URL.sig" -o "$TMP/$ASSET.sig" || die "missing cosign signature"
    curl -fsSL --retry 3 --max-time 30 "$URL.pem" -o "$TMP/$ASSET.pem" || die "missing cosign signing certificate"
    cosign verify-blob \
        --signature "$TMP/$ASSET.sig" \
        --certificate "$TMP/$ASSET.pem" \
        --certificate-identity "$COSIGN_IDENTITY" \
        --certificate-oidc-issuer "$COSIGN_ISSUER" \
        "$TMP/$ASSET" || die "cosign signature verification failed"
    log "cosign signature verified (${COSIGN_IDENTITY})"

    SHA_URL="https://github.com/${REPO}/releases/download/${VERSION}/kestrel-${VERSION}-linux-${ARCH}.sha256"
    command -v sha256sum >/dev/null 2>&1 || die "Checksum missing, aborting"
    curl -fsSL --max-time 30 "$SHA_URL" -o "$TMP/checksums.txt" || die "Checksum missing, aborting"
    expected="$(awk -v f="$ASSET" '$2 == f {print $1; exit}' "$TMP/checksums.txt")"
    [[ -n "$expected" ]] || die "Checksum missing, aborting"
    actual="$(sha256sum "$TMP/$ASSET" | awk '{print $1}')"
    [[ "$expected" == "$actual" ]] || die "SHA256 mismatch for $ASSET"
    log "checksum verified"
    tar -xzf "$TMP/$ASSET" -C "$TMP"
    BIN_CLIENT="$(find "$TMP" -type f -name kestrel -perm -u+x | head -n1)"
    BIN_SERVER="$(find "$TMP" -type f -name kestreld -perm -u+x | head -n1)"
else
    log "no release binary found — building from source"
    command -v git >/dev/null 2>&1 || die "git is required for source build"
    command -v cargo >/dev/null 2>&1 || die "cargo is required for source build (or fix KESTREL_REPO/KESTREL_VERSION)"
    git clone --depth 1 --branch "$VERSION" "https://github.com/${REPO}.git" "$TMP/src" \
        || git clone --depth 1 "https://github.com/${REPO}.git" "$TMP/src"
    SOURCE_COMMIT="$(git -C "$TMP/src" rev-parse HEAD)"
    log "source build pinned at ${SOURCE_COMMIT}"
    cargo build --release --manifest-path "$TMP/src/Cargo.toml" -p kestrel-cli --bins
    BIN_CLIENT="$TMP/src/target/release/kestrel"
    BIN_SERVER="$TMP/src/target/release/kestreld"
fi
[[ -x "$BIN_CLIENT" && -x "$BIN_SERVER" ]] || die "release archive is missing kestrel/kestreld binaries"

install -d -m 0755 "$PREFIX/bin"
install -m 0755 "$BIN_CLIENT" "$PREFIX/bin/kestrel"
install -m 0755 "$BIN_SERVER" "$PREFIX/bin/kestreld"
log "installed kestrel and kestreld into $PREFIX/bin"

# 3. Generate the server identity and the client URI.
KEY_OUTPUT="$("$PREFIX/bin/kestrel" --genkey --host "$HOST" --port "$PORT" --sni "$SNI")"
SEED="$(printf '%s\n' "$KEY_OUTPUT" | awk -F' = ' '/^server_seed_hex = /{print $2; exit}')"
EK="$(printf '%s\n' "$KEY_OUTPUT" | awk -F' = ' '/^server_ek_b64 = /{print $2; exit}')"
PSK="$(printf '%s\n' "$KEY_OUTPUT" | awk -F' = ' '/^server_stealth_psk_hex = /{print $2; exit}')"
URI="$(printf '%s\n' "$KEY_OUTPUT" | awk -F' = ' '/^uri = /{print $2; exit}')"
if [[ -z "${KESTREL_STEALTH_PSK:-}" ]]; then
    KESTREL_STEALTH_PSK="$PSK"
fi
if [[ -n "$KESTREL_STEALTH_PSK" ]]; then
    PSK="$KESTREL_STEALTH_PSK"
else
    PSK="$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')"
    URI="$(printf '%s' "$URI" | sed "s#^kestrel://\([^@]*\)@#kestrel://\1:${PSK}@#")"
fi
[[ "$SEED" =~ ^[0-9a-fA-F]{128}$ ]] || die "failed to generate server_seed_hex"
[[ "$PSK" =~ ^[0-9a-fA-F]{64}$ ]] || die "failed to generate stealth_psk"
[[ -n "$EK" && "$URI" == kestrel://* ]] || die "failed to generate connection URI"

# 4. Server configuration: stealth fallback + automatic routing enabled.
install -d -m 0755 "$CONF_DIR"
umask 077
cat >"$CONF_DIR/server.toml" <<EOF
# Generated by Kestrel ${VERSION} — $(date -u +%Y-%m-%dT%H:%M:%SZ)
listen = "0.0.0.0:${PORT}"
fallback_addr = "auto"          # real TLS certificate of the probed SNI
sni = "${SNI}"
stealth_psk = "${PSK}"
server_seed_hex = "${SEED}"
tun_name = "kestrel0"
tun_ip = "10.0.0.1"
tun_ip6 = "fd00:6b65:7374::1"
allowed_ips = ["10.0.0.0/24", "fd00:6b65:7374::/64"]
brutal_mbps = ${MBPS}
udp_port_range = [30000, 40000] # BLAKE3 port hopping window
auto_route = true               # forwarding + nftables NAT, rolled back on stop
EOF
umask 022
log "wrote $CONF_DIR/server.toml"

# 5. systemd unit.
cat >/etc/systemd/system/kestreld.service <<EOF
[Unit]
Description=Kestrel stealth VPN server (${VERSION})
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
ExecStart=${PREFIX}/bin/kestreld --config ${CONF_DIR}/server.toml
CapabilityBoundingSet=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_BIND_SERVICE
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=${CONF_DIR}
Restart=always
RestartSec=2
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now kestreld.service
log "kestreld.service is active (port ${PORT}/tcp+udp)"

# 6. Ready-to-use client URI.
printf '\n'
log 'server is ready — connect with:'
printf '  sudo %s/bin/kestrel --uri '\''%s'\'' --auto-route\n\n' "$PREFIX" "$URI"
printf 'Or paste this URI into a Kestrel client:\n  %s\n' "$URI"
