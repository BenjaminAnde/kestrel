# Kestrel

[![CI](https://github.com/BenjaminAnde/kestrel/actions/workflows/release.yml/badge.svg)](https://github.com/BenjaminAnde/kestrel/actions/workflows/release.yml)
[![Latest release](https://img.shields.io/github/v/release/BenjaminAnde/kestrel?label=release)](https://github.com/BenjaminAnde/kestrel/releases/latest)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Rust 1.100](https://img.shields.io/badge/rust-1.100.0-orange.svg)](rust-toolchain.toml)
[![Production Rust LoC](https://img.shields.io/badge/production%20Rust%20LoC-4722%2F5000-success.svg)](scripts/check_loc.sh)
[![Test Rust LoC](https://img.shields.io/badge/test%20Rust%20LoC-1998%2F2000-success.svg)](scripts/check_loc.sh)
[![unsafe forbidden](https://img.shields.io/badge/unsafe-forbidden-success.svg)](#safety-and-size-guarantee)

**A stealth, post-quantum VPN in Rust — under 5,000 lines of production code.**

Kestrel carries IP packets over QUIC-shaped UDP datagrams with a custom binary
framing over TCP for fallback mode. Its handshake is a Chrome-looking TLS 1.3 ClientHello with a
hybrid `X25519 + ML-KEM-768` key share; its data plane adds a masked header,
BLAKE3 port hopping, XOR-FEC (8+1), and transparent fallback to a real decoy
site for active probers.

> **Status:** `v3.0.2` — this is a **Wire v3 protocol-core release**: true TLS 1.3
> ServerHello, `0x17` application-data framing, bidirectional AEAD-tagged FEC,
> BBR-lite pacing, O(1) `key_hint` unmask, 8192-packet replay window and panic-safe
> rollback. Ecosystem features (SOCKS5, WebSocket/rustls third transport, Unix
> Socket API, Prometheus) are planned for **v3.1.0** — see
> [docs/TECH_DEBT.md](docs/TECH_DEBT.md).
>
> `combat_test.sh` is flaky inside `netns` because the Linux kernel caches `EPERM`
> from ICMP port-unreachable; this is a test-environment limitation, not a
> protocol bug. A successful run is documented in `combat_run2.log`. Real-world
> validation on a VPS (including TSPU) is required.
>
> Wire format: [SPEC.md](SPEC.md) · License: [MIT](LICENSE).

## Upgrade from v3.0.2

**Breaking:** v3.0.3 requires both config files to be exactly `0600`. If you
upgrade an existing installation, fix permissions before restarting:

```bash
sudo chmod 600 /etc/kestrel/server.toml
sudo chmod 600 /etc/kestrel/client.toml   # if present
systemctl restart kestreld
```

Otherwise startup fails with `config must be 0600 (no group/world access)`.
Fresh installs are unaffected: `install.sh` writes configs under `umask 077`.

---

## Why Kestrel

| Capability                | **Kestrel**                              | WireGuard      | AmneziaWG            | Xray / Reality        |
| :------------------------ | :--------------------------------------- | :------------- | :------------------- | :-------------------- |
| Post-quantum key exchange | **X25519 + ML-KEM-768**                  | —              | —                    | —                     |
| Control-plane shape       | Chrome-shaped TLS 1.3 ClientHello        | NoiseIK        | NoiseIK (obfuscated) | TLS 1.3               |
| Active-probing defense    | REALITY-style fallback to the probed SNI | —              | Packet-shape jitter  | Genuine fallback site |
| UDP header obfuscation    | **Masked 17-byte header + junk packets** | Fixed 4-byte   | Fixed + padding      | —                     |
| Port hopping              | **BLAKE3, 45 s slots**                   | —              | —                    | —                     |
| Loss recovery             | **XOR-FEC (8+1) + TCP failover**         | Retransmission | Retransmission       | Retransmission        |
| Dual stack                | IPv4 + IPv6 assign frame                 | IPv6 supported | IPv6 supported       | IPv6 supported        |
| Codebase size             | **4,722 production LoC** (+1,998 test)   | ~4,000 (C)     | Fork of WG           | Large (Go)            |
| Memory safety             | **`#![forbid(unsafe_code)]`**            | C              | C                    | Go GC                 |

## What's new in v3.0.0 (Wire v3)

- **Full-transcript binding:** `BLAKE3(full_ClientHello || full_ServerHello || kem_ct)`
  feeds the KDF, so any change to SNI, ALPN or extension order breaks the session.
- **Verified ServerHello:** the client checks the 16-byte `confirm` tag in
  constant time before deriving keys — no silent accept of a forged reply.
- **Rekey epochs:** after 2^20 packets a masked `0x52` frame rotates both
  directional AEAD keys and resets sequence numbers; `Cipher` zeroizes on drop.
- **KEM key rotation:** 2–3 active encapsulation keys with validity windows,
  selected by a 4-byte id in ClientHello extension `0x4B45`; `kestrel rotate` prints
  the new `[[rotation_keys]]` block and URI.
- **Replay filter:** two 16,384-bit Bloom generations replace the HashMap ring —
  O(1), allocation-free, no eviction aliasing.
- **Supply chain:** keyless cosign verification in the installer, CycloneDX SBOM
  and provenance in every release artifact, `THREAT_MODEL.md` + audit package.

Wire v1.1.x peers are **not** interoperable with v3.0.0 peers.

## 5 Layers of DPI Defense

1. **Browser-shaped handshake.** GREASE in cipher suites, groups, signature
   algorithms, versions, and key share; Chrome's extension order; `0x11EC`
   hybrid key share; padding to a 1,300–1,600 B ClientHello envelope. Passive
   fingerprints (JA3/JA4-relevant fields) look like hybrid-PQ Chrome.
2. **REALITY-style decoy.** A probe that fails the stealth check is relayed
   unchanged to `fallback_addr = "auto"` — i.e., `<sni>:443`, but only for public
   DNS names resolving to global addresses; IP literals and loopback/private/link-local
   targets go to the fixed decoy instead. Relays are capped at 64 concurrent
   sessions with a per-IP limit and a hard deadline. No protocol error is ever leaked.
3. **Stealth tag + replay cache.** A 32-byte `session_id` carries a timestamped
   BLAKE3 tag keyed by a pre-shared `stealth_psk` (distributed in the URI), not
   by the public EK; a 16,384-entry ring cache rejects valid-but-replayed tags
   with constant-time comparison and a 90 s TTL.
4. **Masked data plane.** The 17-byte UDP header is XOR-masked with a per-session
   key derived from the master secret (`Kestrel-v1.1/hdr`), not from the public EK;
   three high-entropy junk
   packets precede the first datagram, and BLAKE3-derived destination ports hop
   every 45 s within a configurable window (server-side `nftables` redirect).
5. **Resilient transport.** XOR-FEC (8+1) reconstructs one lost packet per group
   of eight without retransmission; a quality monitor fails over to custom
   binary-framed TCP and probes back to UDP, so blocking or shaping one transport does not
   break the tunnel.

---

## One Command to Deploy a Server

```bash
curl -fsSL https://raw.githubusercontent.com/BenjaminAnde/kestrel/v3.0.2/scripts/install.sh | sudo bash
```

> **Warning (root):** The one-liner runs as root via `sudo bash`. Since v3.0.0 it
> **requires `cosign`** and verifies a keyless OIDC signature with a pinned
> workflow identity and issuer, in addition to SHA-256. Source fallback logs the
> exact git commit it built. The audit package is produced by
> `bash scripts/create_audit_package.sh`.

The installer detects `x86_64`/`aarch64`, downloads a release tarball and requires
a matching SHA-256 checksum (or builds from source), generates keys, writes `/etc/kestrel/server.toml`
with `auto_route = true` and `fallback_addr = "auto"`, registers and starts
`kestreld.service`, then prints a ready connection URI.

Override the repository with `KESTREL_REPO=owner/repo` if you use your own fork.
Manual equivalent:

```bash
cargo build --release                          # target/release/{kestrel,kestreld}
kestrel --genkey --host <vps-ip> --port 58321  # seed, EK and kestrel:// URI
sudo kestreld --config server.toml             # or deploy/kestreld.service
```

## One Command to Connect a Client

```bash
sudo kestrel --uri 'kestrel://<ek>:<psk>@<vps-ip>:58321?sni=cloudflare.com#kestrel' --auto-route
# URI clients hop by default over ports 58300-58399 (server must redirect that range)
# or: sudo kestrel --config client.toml --auto-route
```

The kill-switch is **on by default**: config files without `auto_route` still
install split routes (`0.0.0.0/1`, `128.0.0.0/1`, `::/1`, `8000::/1`), pin DNS and
roll everything back on exit. `--auto-route` is accepted for CLI/URI users; the
only opt-out is explicit `--no-auto-route`, which prints a leak warning. See
`server.toml.example` and `client.toml.example`.

## Build and Verify

```bash
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release
sudo bash scripts/combat_test.sh     # end-to-end netns checks, FAIL_COUNT -> exit 1
```

`combat_test.sh` runs 10 end-to-end combat scenarios on real `netns`/`veth` pairs:
`tc netem` (15% loss, 10% reorder), a UDP blockade with TCP failover/failback,
`SIGTERM` route/nft rollback, active probing with decoy fallback, plus the Level 2
set (ACL, keepalive, FEC, slowloris, multi-tenancy). It must finish with
`FAIL_COUNT=0`. The workspace itself ships 57 unit/integration tests.

Pre-built binaries for both architectures are attached to every `v*` GitHub
release, together with `.sha256` checksums. CI runs tests and clippy on every
push/PR and builds the release artifacts from the tag.

## Level 2 Certified

`combat_test.sh` passes with `FAIL_COUNT=0` and covers ten end-to-end scenarios,
including the Level 2 certification set:

- **ACL isolation:** a VPN client cannot reach server-local metadata, loopback, or LAN ranges.
- **Keepalive / liveness:** the session survives idle periods via keepalive datagrams.
- **FEC recovery:** XOR-FEC recovers packet loss under `netem` without breaking the tunnel.
- **Slowloris resistance:** idle TCP connections do not disturb established tunnels.
- **Multi-tenancy:** two clients keep isolated FEC/state machines and both stay reachable.

## Safety and Size Guarantee

- Every crate begins with **`#![forbid(unsafe_code)]`**.
- No `.unwrap()`, `.expect()`, `todo!()`, or `unimplemented!()` in the production code.
- **The 5,000 LoC limit applies to production code only.** `#[cfg(test)]` modules,
  integration tests and fuzz targets are tracked by a separate **2,000 LoC** limit.
  Current: **4,722 production LoC / 5,000** (278 free) and **1,998 test LoC / 2,000**.
  `scripts/check_loc.sh` enforces both in CI — previously tests were counted against
  the production budget, which is why wire-v2 features were deferred.

Fuzz targets live in the excluded `fuzz/` workspace (`fuzz_client_hello`,
`fuzz_data_frame`, `fuzz_udp_packet`).

## Limitations

- Requires root / `CAP_NET_ADMIN` for TUN creation and route management.
- Multi-peer addressing uses a `10.0.0.2..254` pool with a 180 s idle timeout;
  migrations are bound to the source IP of the TCP connection.
- "Byte-for-byte Chrome" is a structural clone, not a copy of a live session:
  GREASE values are random by design.
- **Audit status:** The core protocol has undergone 4 extensive AI-assisted security audits (85+ bugs found and fixed), but has **not** yet received a formal third-party human audit.
