# Kestrel

**A stealth, post-quantum VPN in Rust with local administration and live key rotation.**

[![Build](https://github.com/BenjaminAnde/kestrel/actions/workflows/release.yml/badge.svg)](https://github.com/BenjaminAnde/kestrel/actions/workflows/release.yml)
[![Release v3.2.4](https://img.shields.io/badge/release-v3.2.4-blue)](https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.4)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![Production LoC: 5011 / 5160](https://img.shields.io/badge/production%20LoC-5011%20%2F%205160-success)](#safety-and-size)
[![Test LoC: 2220 / 2220](https://img.shields.io/badge/test%20LoC-2220%20%2F%202220-success)](#safety-and-size)
[![Unsafe code forbidden](https://img.shields.io/badge/Rust-%23!%5Bforbid(unsafe__code)%5D-success)](#safety-and-size)

Kestrel connects Linux hosts through an encrypted Layer 3 tunnel. It combines
hybrid X25519 + ML-KEM-768 key exchange, a Chrome-shaped handshake, masked UDP
datagrams and automatic TCP fallback in a small Rust workspace.

**v3.2.4 · Wire v4 · compatible with v3.2.0 and v3.2.2.** Wire v3 (`v3.1.x`)
requires an upgrade at both ends. The server can reload keys without interrupting
active tunnels, serve a larger IPv4 pool and report peer state and metrics over
an optional Unix socket. See the [changelog](CHANGELOG.md#324---2026-12-13),
[verification results](docs/VERIFICATION_V324.md) and [technical debt register](docs/TECH_DEBT.md).
The project has undergone **four AI-assisted audits** and has **not received
an independent human security audit**.

## Table of Contents

- [Why Kestrel?](#why-kestrel)
- [How It Works](#how-it-works)
- [Quick Start](#quick-start)
- [Local Administration](#local-administration)
- [Security & Threat Model](#security--threat-model)
- [Testing & Audits](#testing--audits)
- [Building from Source](#building-from-source)
- [Safety and Size](#safety-and-size)
- [Documentation](#documentation)
- [Contributing & License](#contributing--license)

## Why Kestrel?

Kestrel focuses on protecting traffic on networks that inspect or block tunnel
protocols, while keeping its implementation small enough to review.

| Capability | Kestrel v3.2.4 | WireGuard | Xray / REALITY |
| :--- | :--- | :--- | :--- |
| Key exchange | Hybrid X25519 + ML-KEM-768 | Noise IK with Curve25519; optional PSK | Depends on transport and configuration |
| Handshake shape | Chrome-shaped TLS 1.3 ClientHello | WireGuard handshake | TLS-shaped REALITY handshake |
| Active-probing response | Relay to a real decoy site | Unauthenticated packets are dropped | Real target fallback |
| UDP data plane | Masked 17-byte header, 8-byte key hint, junk datagrams | Fixed protocol framing | Depends on selected transport |
| Destination port hopping | BLAKE3 schedule, 45-second slots | No built-in hopping | Configuration-dependent |
| Loss handling | Bidirectional XOR-FEC (8+1), TCP fallback | Relies on encapsulated protocols for data retransmission | Depends on selected transport |
| IP transport | IPv4 + IPv6 through TUN and as outer endpoints | IPv4 + IPv6 through TUN | Proxy routing; TUN requires an integration |
| Implementation | Rust; `#![forbid(unsafe_code)]` in project crates | Primarily C in the Linux kernel implementation | Go |
| Size budget | **5011 / 5160 production LoC**, **2220 / 2220 test LoC** | Different scope and accounting | Different scope and accounting |

This comparison describes protocol capabilities, rather than measured speed or
equivalent security assurance. Xray behavior varies by version and configuration.

## How It Works

```mermaid
flowchart LR
    TUN["TUN · IPv4 / IPv6"] --> Crypto["Crypto · directional AEAD"]
    Crypto --> Obfuscation["Obfuscation · masked header + XOR-FEC"]
    Obfuscation --> UDP["UDP · port hopping"]
    UDP --> Peer["Peer · authenticate, decrypt, route to TUN"]
    Crypto --> TCP["TCP fallback · TLS-shaped application records"]
    TCP --> Peer
    Handshake["TCP handshake · X25519 + ML-KEM-768 + stealth PSK"] -.-> Crypto
```

The TCP handshake establishes session keys and assigns tunnel addresses. Normal
traffic uses UDP; one parity packet can recover one missing packet in a group of
eight. When the quality monitor detects blocked or degraded UDP, the client
opens a TCP fallback connection and proves possession of the old session master
before adopting its tunnel addresses. Rekey requests and authenticated ACKs work
on both transports, including sustained TCP fallback. Authenticated UDP probes
allow it to return to UDP. The receive path authenticates traffic before TUN delivery.

The workspace separates [cryptography](crates/kestrel-crypto),
[handshake and decoy relay](crates/kestrel-stealth),
[transport](crates/kestrel-transport), [TUN and routing](crates/kestrel-tun),
and [configuration and binaries](crates/kestrel-cli). See the
[protocol specification](SPEC.md) for frame layouts and state transitions.

## Quick Start

Use Linux on `x86_64` or `aarch64`, with TUN support, `iproute2`, `nftables` and
root privileges for network setup. Runtime system commands require GNU coreutils
`timeout` (eight-second hard deadline). The server installer also requires `curl`,
`sed`, `sha256sum`, `cosign` and systemd. Allow TCP `58321` and UDP
`58300–58399` in the server's upstream firewall.

### Server Deployment

```bash
curl -fsSL https://raw.githubusercontent.com/BenjaminAnde/kestrel/v3.2.4/scripts/install.sh | sudo bash
```

The standalone installer pins v3.2.4 without needing a local `Cargo.toml` and uses
the URI client's `[58300, 58399]` hopping window. `KESTREL_VERSION` can override
the pinned version.
It verifies the release tarball with a SHA-256
checksum and a keyless cosign signature pinned to the release workflow and OIDC
issuer, installs both binaries, writes `/etc/kestrel/server.toml`, starts
`kestreld.service` and prints a `kestrel://` connection URI. An unavailable
release tarball stops installation; build manually with the instructions below.

### Client Connection

Install the `kestrel` binary from the
[v3.2.4 release](https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.4)
or [build it from source](#building-from-source), then use the URI printed by
the server in place of the example:

```bash
sudo kestrel --uri 'kestrel://<ek>:<psk>@<server-ipv4>:58321?sni=cloudflare.com#kestrel' --auto-route
```

**The kill-switch is enabled by default.** The client installs IPv4/IPv6 split
routes and an `nftables` output policy that permits loopback, TUN and the server
address. IPv6 endpoints also permit neighbor solicitation/advertisement with
code 0 and hop limit 255 to keep neighbor resolution working. It pins DNS to the
tunnel when `resolvectl` is available. Disabling
automatic routing requires an explicit `--no-auto-route` opt-out and emits a
traffic-leak warning. Normal shutdown rolls back managed network state. When
running with the supplied systemd services, cleanup hooks cover abrupt termination.

For file-based configuration, start with [client.toml.example](client.toml.example)
and [server.toml.example](server.toml.example). Set config permissions to `0600`
before starting either binary. Unix startup requires a regular file, rejects
symlinks and any mode other than `0600`, and requires ownership by the effective
UID or root.
Outer server endpoints accept IPv4 or bracketed IPv6, for example
`server = "[2001:db8::1]:58321"` or `kestrel://<ek>:<psk>@[2001:db8::1]:58321?sni=cloudflare.com`.
Automatic routing preserves the endpoint through the original gateway with a
`/32` or `/128` exception and a matching kill-switch allowance. IPv6 outer
transport requires a working IPv6 default gateway.
The installer, both example configs and URI clients use `[58300, 58399]`.
Keep server and client ranges aligned when customizing `--config` files.

An optional URI parameter `&client_id=01020304` maps to
`client_id = [1, 2, 3, 4]` in client TOML; the default is `[0, 0, 0, 0]`.
With no server quota list, each PSK-authenticated ID gets 64 handshake attempts
per 45-second generation. `[[client_quotas]]` entries set `client_id` and
`handshakes` (1–1024); a nonempty list also rejects unlisted IDs. Global admission
and Bloom limits remain 2048 per generation. Exhausting one personal quota
leaves others available below that global limit. All clients still share the
stealth PSK, so its holder can impersonate another ID; personal client PSKs
are not implemented. See [server.toml.example](server.toml.example).

## Local Administration

### Control socket

The listener is disabled by default. To enable it, set the following top-level
field in `server.toml` before starting `kestreld`.

```toml
control_socket = "/run/kestrel/kestreld.sock"
```

Use a directory controlled by the daemon owner. The daemon creates missing
directories, sets the socket mode to `0600`, checks the connecting UID and
unlinks its socket on shutdown. It refuses an existing file, directory, symlink
or live listener. It replaces a stale socket owned by the daemon UID.
Send one newline-terminated JSON object per connection, up to 4096 bytes including
the newline. Read until EOF. Each request has a five-second deadline. To query
a root-owned daemon with `socat`, run

```bash
printf '%s\n' '{"cmd":"status"}' | sudo socat - UNIX-CONNECT:/run/kestrel/kestreld.sock
```

| Request | Reply |
| --- | --- |
| `{"cmd":"status"}` | `version`, `uptime_secs`, `peers_active`, `pool_used`, `pool_available` |
| `{"cmd":"peers"}` | JSON array with `cid_tag`, hex `client_id`, `ipv4`, `ipv6`, `transport` (`udp` or `tcp`), `tx_bytes`, `rx_bytes`, `fec_recovered`, `idle_secs` |
| `{"cmd":"kick","cid_tag":"0123abcd"}` | Use the tag from `peers`. `{"ok":true}` means both transport sessions and address owners were removed. Missing or ambiguous tags return `{"ok":false}`. |
| `{"cmd":"rotate"}` | `{"ok":true}` on successful reload or `{"ok":false}` on failure |
| `{"cmd":"metrics"}` | Prometheus text exposition with a final newline |

### Live rotation

Update the `0600` file passed to `--config`, then send `rotate` or run
`sudo systemctl reload kestreld.service` with the v3.2.4 unit. The unit creates
`/run/kestrel` and sends `SIGHUP` for reloads. Check the journal for `rotated`
or `rotation_failed`. The signal also works with the Unix socket disabled.
The daemon validates the file, then applies `server_seed_hex`,
`[[rotation_keys]]`, `stealth_psk` and
`[[client_quotas]]` together. Read, parse or validation failures keep the last
working set. Network and listener changes require a restart.

For a staged KEM switch, add the next key with its `valid_from` and `valid_until`
Unix timestamps. The start is inclusive and the end is exclusive. To replace
`server_seed_hex` while clients switch over, put the old seed in a time-limited
`[[rotation_keys]]` entry in the same update.
Removing a KEM key immediately excludes it from new handshakes. A changed PSK
keeps **one previous PSK for 60 seconds**. Reloading the same PSK preserves the
original deadline. Current quotas apply to both secrets. Existing tunnels and
replay state survive the switch. `kick` ends a tunnel, and a client with valid
credentials can reconnect.

### Address pool

By default the server uses a `/24` around `tun_ip`. For a larger deployment,
set `tunnel_cidr = "10.0.0.0/22"` in **both** TOML files, set the server's
`tun_ip = "10.0.0.1"` and align its `allowed_ips` with the new prefix and
`fd00:6b65:7374::/64`. IPv4 prefixes `/16` through `/24` are supported. A `/22`
has 1021 client addresses, excluding network, broadcast and server. IPv6 tracks
the full host offset. TCP migration temporarily needs a free address before
adopting the existing pair. Wire v4 sends no mask. Keep the default
`10.0.0.0/24` for URI clients and v3.2.0/v3.2.2 clients.

### Logs and metrics

`kestreld --log-json --config server.toml` emits one JSON event per line on
stderr, with an event name and a nullable `cid_tag` derived from the first four
bytes of BLAKE3 of the connection ID. The event schema excludes config values,
secrets, raw IDs and packet data. Metrics have no per-peer labels.

| Metric | Meaning |
| --- | --- |
| `kestrel_peers_active` | Logical peers, counting a migrated tunnel once |
| `kestrel_handshakes_total{result="success"}` / `{result="failure"}` | Completed handshake attempts by outcome, including fallback in failures |
| `kestrel_decoy_relays_total` | Relays that forwarded the initial bytes |
| `kestrel_bytes_tx_total` / `kestrel_bytes_rx_total` | Inner packet bytes sent to peers / delivered to server TUN |
| `kestrel_fec_recovered_total` | Recovered uplink packets that passed AEAD |
| `kestrel_failovers_total` | Successful migrations to TCP |

## Security & Threat Model

Kestrel combines ephemeral X25519 with ML-KEM-768 for hybrid key exchange,
binds both handshake records into the key derivation transcript, verifies a
PSK-keyed server confirmation and protects payloads with directional AEAD keys.
A Chrome-shaped ClientHello, header masking, port hopping and a bounded decoy
relay aim to reduce recognizable protocol signals under passive inspection and
active probing. These mechanisms do not establish indistinguishability from a
browser or protect against global traffic correlation. Read the
[threat model](THREAT_MODEL.md), [wire specification](SPEC.md) and
[remaining limitations](docs/TECH_DEBT.md) before deployment; report
vulnerabilities through the [security policy](.github/SECURITY.md).

## Testing & Audits

The [v3.2.4 verification](docs/VERIFICATION_V324.md), dated **2026-12-13**, records
the current checks. The [v3.1.0 audit](AUDIT.md) retains the earlier 94-test
baseline and security review.

| Check | Recorded v3.2.4 result |
| :--- | :--- |
| Workspace unit and integration tests | **114 passed, 0 failed, 0 ignored** |
| Clippy, formatting and release build | PASS |
| Production / test size budgets | **5011 / 2220** within Stage 3 **5160 / 2220** and script limits **5200 / 2250** |
| Fuzz target compilation | All **11** targets compile |
| Miri | [Stage 2](docs/VERIFICATION_V322.md) recorded **15/15** selected tests |
| Combat tests in Linux netns/veth | `FAIL_COUNT=0`, exit 0. [WARN and SKIP details](docs/VERIFICATION_V324.md) |
| Mixed Wire v4 peers | v3.2.0 and v3.2.2 each passed IPv4/IPv6 with v3.2.4 in both roles after UDP address confirmation |
| Live KEM/PSK rotation | 320/320 ping replies on the original `/22` tunnel across `SIGHUP` and socket reloads |

Combat scenarios exercise packet loss and reordering, UDP blocking with TCP
failover/failback, active probing, ACL isolation, keepalive, FEC recovery,
slowloris, multiple clients and route/firewall rollback. Four AI-assisted audits
informed the fixes; **an independent human audit remains outstanding**. Earlier
reports are preserved in the [audit archive](docs/audits/README.md).
These are recorded release results; netns tests do not establish behavior on
every VPS or filtering network. See the measured [netns/veth throughput, RTT,
CPU and FEC results](BENCHMARKS.md#results).

To repeat the local checks, use [CONTRIBUTING.md](CONTRIBUTING.md) and the
[release checklist](RELEASE.md).

## Building from Source

Install [Rust 1.100.0](rust-toolchain.toml) with rustup and the Linux system
dependencies listed in Quick Start, then build both binaries:

```bash
git clone --branch v3.2.4 --depth 1 https://github.com/BenjaminAnde/kestrel.git
cd kestrel
cargo build --release --workspace --bins --locked
sudo install -m 0755 target/release/kestrel target/release/kestreld /usr/local/bin/
```

For an existing v3.2.4 checkout, run the final two commands. The outputs are
`target/release/kestrel` (client and key utilities) and
`target/release/kestreld` (server). For a manual server setup, generate identity
material with `kestrel --genkey --host <server-ip> --port 58321`, fill in the
server example and start `sudo kestreld --config server.toml`. Use
`server_stealth_psk_hex` for `stealth_psk`: it is **32 bytes / 64 hex characters**.
The server seed is **64 bytes / 128 hex characters**. Keep generated values
private and apply the config permissions and port-range settings above.
Generate rotation material with `kestrel --rotate --config server.toml --host <server-ip>`.
Apply the printed block, [reload the server](#live-rotation) and distribute
the new URI securely.

## Safety and Size

Every project crate forbids unsafe Rust with `#![forbid(unsafe_code)]`.
Production code contains no `.unwrap()`, `.expect()`, `todo!()` or
`unimplemented!()`. This policy applies to Kestrel's own code; dependencies
have their own implementations and review requirements.

The [size check](scripts/check_loc.sh) counts production and test Rust separately.
In-file tests, integration tests and fuzz targets consume the test budget;
Markdown, scripts and CI files are excluded. Stage 3 uses
**5011 production / 2220 test LoC**, within **5160 / 2220** acceptance limits and
the unchanged **5200 / 2250** script gates. The workspace has **114 tests** and
**11 compiling fuzz targets**. The [verification](docs/VERIFICATION_V324.md)
records test, combat, compatibility and budget results.

## Documentation

| Document | Purpose |
| :--- | :--- |
| [SPEC.md](SPEC.md) | Wire v4 handshake, framing, transport and routing |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, adversaries, trust boundaries and residual risks |
| [AUDIT.md](AUDIT.md) | v3.1.0 security review and verification history |
| [VERIFICATION_V311.md](docs/VERIFICATION_V311.md) | Stage 0 checkpoints, regressions and v3.1.1 checks |
| [VERIFICATION_V320.md](docs/VERIFICATION_V320.md) | Stage 1 regressions, budgets and v3.2.0 checks |
| [VERIFICATION_V322.md](docs/VERIFICATION_V322.md) | Stage 2 data-plane, fuzzing, benchmarks and v3.2.2 checks |
| [VERIFICATION_V324.md](docs/VERIFICATION_V324.md) | Stage 3 local administration, rotation, pool, telemetry and v3.2.4 checks |
| [CHANGELOG.md](CHANGELOG.md) | Release history and compatibility changes |
| [ROADMAP.md](ROADMAP.md) | Planned LoC reductions and future features |
| [TECH_DEBT.md](docs/TECH_DEBT.md) | Current implementation limits and deferred engineering work |
| [BENCHMARKS.md](BENCHMARKS.md) | Measured throughput, RTT, CPU, FEC counts and reproduction steps |
| [RELEASE.md](RELEASE.md) | Maintainer validation and artifact checklist |

## Contributing & License

Contributions are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for the size
budgets, code rules and validation requirements. Larger protocol or ecosystem
changes should start with a design discussion and the [roadmap](ROADMAP.md).

Kestrel is distributed under the [MIT License](LICENSE).
