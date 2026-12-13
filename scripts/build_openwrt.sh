#!/usr/bin/env bash
# Build a pair of static musl binaries and an installable tarball for OpenWrt.
set -euo pipefail
cd "$(dirname "$0")/.."
target=${1:-aarch64-unknown-linux-musl}
build=(build --release --locked -p kestrel-cli --bins --features blake3/pure)
out=${CARGO_TARGET_DIR:-target}
case $target in
    aarch64-unknown-linux-musl|x86_64-unknown-linux-musl)
        rustup target add "$target"
        cargo "${build[@]}" --target "$target" --config "target.$target.linker=\"rust-lld\""
        ;;
    mipsel-unknown-linux-musl)
        # Tier 3. LLVM lowers wide atomics to the SDK's libatomic operations.
        : "${STAGING_DIR:?Set STAGING_DIR to the extracted OpenWrt toolchain root}"
        export STAGING_DIR
        compilers=("$STAGING_DIR"/toolchain-*/bin/mipsel-openwrt-linux-musl-gcc)
        cc=${compilers[0]}
        [[ -x $cc && -f $("$cc" -print-file-name=libatomic.a) ]] || { echo 'Missing MIPS little-endian GCC or libatomic.a' >&2; exit 1; }
        mkdir -p "$out/openwrt"
        # Rust's static musl unwinder expects -lunwind. The SDK provides the
        # same _Unwind ABI in GCC's exception handling archive.
        unwind=$("$cc" -print-file-name=libgcc_eh.a)
        [[ -f $unwind ]] || { echo 'Missing libgcc_eh.a' >&2; exit 1; }
        ln -sf "$(realpath "$unwind")" "$out/openwrt/libunwind.a"
        spec="$out/openwrt/$target.json"
        rustc +nightly --print target-spec-json --target "$target" -Z unstable-options |
            python3 -c 'import json, sys
t = json.load(sys.stdin)
assert t["max-atomic-width"] == 32
t["max-atomic-width"] = 64
json.dump(t, sys.stdout)' > "$spec"
        export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_LINKER="$cc"
        export CARGO_TARGET_MIPSEL_UNKNOWN_LINUX_MUSL_RUSTFLAGS="-C target-feature=+crt-static -C link-self-contained=no -L native=$out/openwrt -C link-arg=-static -C link-arg=-Wl,-Bstatic -C link-arg=-latomic"
        cargo +nightly "${build[@]}" -Z build-std=std,panic_unwind -Z json-target-spec --target "$spec"
        ;;
    *) echo 'Expected {aarch64,x86_64,mipsel}-unknown-linux-musl' >&2; exit 2 ;;
esac
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml)
dest="$out/kestrel-v$version-openwrt-$target.tar.gz"
for bin in kestrel kestreld; do
    headers=$(readelf -l -d "$out/$target/release/$bin")
    if grep -Eq 'INTERP|NEEDED' <<<"$headers"; then
        echo "$bin is dynamically linked" >&2
        exit 1
    fi
done
tar --owner=0 --group=0 --mtime=@0 -czf "$dest" -C "$out/$target/release" kestrel kestreld
sha256sum "$dest"
