# OpenWrt deployment for Kestrel v3.2.6

Build on a Linux workstation with Rustup, GNU tar, binutils (`readelf`),
`sha256sum` and the toolchain pinned in `rust-toolchain.toml`. Check the router
model and ABI using `ubus call system board` and `opkg print-architecture`
or `apk --print-arch`. Match the CPU, byte order and floating-point ABI.

| Router | Target | Toolchain |
| --- | --- | --- |
| 64-bit ARM | `aarch64-unknown-linux-musl` | stable Rust, rust-lld |
| 64-bit x86 | `x86_64-unknown-linux-musl` | stable Rust, rust-lld |
| ramips/mt7621, `mipsel_24kc` | `mipsel-unknown-linux-musl` | nightly, rust-src and OpenWrt GCC, soft float |

## Build

From the checkout, select the appropriate command. The two 64-bit builds
install the target's Rust standard library with rustup.

```bash
bash scripts/build_openwrt.sh aarch64-unknown-linux-musl
bash scripts/build_openwrt.sh x86_64-unknown-linux-musl
```

MIPS32r2 little-endian is an experimental Tier 3 build. Install Python 3 and
`zstd`. Download the [OpenWrt 24.10.5 ramips/mt7621 toolchain](https://downloads.openwrt.org/releases/24.10.5/targets/ramips/mt7621/)
for Linux x86_64 and verify the archive against the signed `sha256sums`.
Use an absolute path for the extracted toolchain root.

```bash
rustup toolchain install nightly --profile minimal --component rust-src
archive=openwrt-toolchain-24.10.5-ramips-mt7621_gcc-13.3.0_musl.Linux-x86_64.tar.zst
tar --zstd -xf "$HOME/Downloads/$archive" -C "$HOME"
export STAGING_DIR="$HOME/${archive%.tar.zst}"
bash scripts/build_openwrt.sh mipsel-unknown-linux-musl
```

The script builds `std` and `panic_unwind` from source. The custom target in
`target/openwrt/` enables 64-bit atomic operations for counters and the network
stack through GCC's `libatomic.a`. GCC's `libgcc_eh.a` supplies the unwind ABI.
Use the matching SDK and test under load on the intended router. The
[verification record](VERIFICATION.md#v325) describes the QEMU smoke tests.

The script builds both executables with `--locked` and portable BLAKE3,
rejects ELF interpreters and dynamic library dependencies, and prints the
SHA-256 of `target/kestrel-v3.2.6-openwrt-<target>.tar.gz`. A custom
`CARGO_TARGET_DIR` changes the output directory. This is a tar installation,
so the package manager does not track the files.

## Install

For example, copy an AArch64 archive and a populated [client configuration](../client.toml.example)
to the router. Check available flash and RAM before installing. Compare the
router's SHA-256 with the build output before extraction.

```bash
chmod 600 client.toml
scp target/kestrel-v3.2.6-openwrt-aarch64-unknown-linux-musl.tar.gz root@router:/tmp/kestrel.tar.gz
scp client.toml root@router:/tmp/kestrel-client.toml
ssh root@router
sha256sum /tmp/kestrel.tar.gz
tar -xzf /tmp/kestrel.tar.gz -C /usr/bin kestrel kestreld
mkdir -p /etc/kestrel
mv /tmp/kestrel-client.toml /etc/kestrel/client.toml
chmod 600 /etc/kestrel/client.toml
kestrel --help
```

For the proxy, assign the config to a dedicated unprivileged user, here named
`kestrel`, then run as that user. On a router managed by procd, specify
`procd_set_param user kestrel` in the service definition. Configure a loopback
listener or an explicit trusted LAN address. Restrict incoming traffic with
firewall4 if sharing a listener. The proxy does not authenticate local users.

```sh
chown kestrel /etc/kestrel/client.toml
su -s /bin/sh kestrel -c 'exec /usr/bin/kestrel --config /etc/kestrel/client.toml --socks5-listen 127.0.0.1:1080'
```

The `su` example assumes a shell with `su` installed. Verify with
`curl --proxy socks5h://127.0.0.1:1080 https://example.org/` on the same host.

For a TUN client or `kestreld`, install `kmod-tun`, `ip-full`, `nftables` and
`coreutils-timeout`. Check `timeout --version` for GNU coreutils and ensure
`sysctl` is available. Start as root with a root-owned `0600` config. For a
router whose forwarding and NAT are managed by firewall4, configure the server
with `auto_route = false` and supply the required forwarding and masquerade
rules there. In TUN client mode, disabling automatic routing requires
`--no-auto-route`. Proxy mode needs none of these kernel or routing tools.
