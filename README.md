# Kestrel

**Post-Quantum Anti-DPI Layer-3 VPN & Rootless Proxy in < 5,200 LoC of Safe Rust**

[![Release v3.2.6](https://img.shields.io/badge/Release-v3.2.6-2563eb)](CHANGELOG.md)
[![Wire Protocol v4](https://img.shields.io/badge/Wire_Protocol-v4-2563eb)](SPEC.md)
[![Rust 1.100+ (Edition 2024)](https://img.shields.io/badge/Rust-1.100%2B%20%28Edition%202024%29-b45309)](CONTRIBUTING.md)
[![License MIT](https://img.shields.io/badge/License-MIT-475569)](LICENSE)
[![unsafe 0%](https://img.shields.io/badge/unsafe-0%25-15803d)](AUDIT.md)
[![Tests 115 passing](https://img.shields.io/badge/Tests-115_passing-15803d)](docs/VERIFICATION.md)
[![Coverage 84.2%](https://img.shields.io/badge/Coverage-84.2%25-15803d)](docs/VERIFICATION.md)
[![Audit 0 advisories](https://img.shields.io/badge/Audit-0_advisories-15803d)](AUDIT.md)

Kestrel carries IPv4 and IPv6 traffic between Linux hosts. Use a **TUN device**
to route the host through a VPN, or point selected applications at a **rootless
SOCKS5 or HTTP CONNECT proxy**. Both clients send ordinary IP packets to the
same `kestreld` server over Wire v4.

| Deployment | What Kestrel adds |
| --- | --- |
| System VPN | Hybrid X25519 + ML-KEM-768 key exchange, a Chrome-shaped TLS 1.3 ClientHello and a bounded decoy relay for active probes |
| Application proxy | An in-process dual-stack TCP/IP stack with tunneled DNS and SOCKS5 UDP support, without host route or firewall changes |
| Both modes | Bidirectional 8+1 XOR-FEC over UDP and automatic UDP ↔ TCP migration that preserves the assigned tunnel addresses |

**Compatibility** · v3.2.6 interoperates with v3.2.0–v3.2.5 in either role.
Upgrade both ends when moving from Wire v3 (`v3.1.x`).

[Quick start](#deployment--quick-start) · [Benchmarks](#tunnel-benchmarks) ·
[Architecture](#architecture--protocol-diagrams) · [Operations](#local-administration) ·
[Documentation](#documentation-map)

## Verified Engineering Telemetry & Benchmarks

### Release checks for v3.2.6

The [audit](AUDIT.md) and [verification record](docs/VERIFICATION.md) cover
the Linux release candidate. The badges summarize that snapshot. The dependency
audit checks for known advisories. **An independent human security audit is still pending.**

| Workspace crate or budget | Rust LoC | Responsibility |
| --- | ---: | --- |
| `kestrel-crypto` | 458 | Hybrid exchange, session keys, AEAD and replay windows |
| `kestrel-stealth` | 795 | Handshake records, admission, replay filter and decoy relay |
| `kestrel-transport` | 1,736 | UDP framing, FEC, pacing, migration and rekey |
| `kestrel-tun` | 277 | TUN I/O, IP parsing and prefix routing |
| `kestrel-cli` | 1,912 | Both binaries, userspace proxy, configuration and Linux network setup |
| **Production total** | **5,178 / 5,200** | **22 lines available** |
| **Tests + fuzz targets** | **2,250 / 2,250** | **Separate budget, fully allocated** |

`bash scripts/check_loc.sh` counts Rust with `tokei` and splits each source file
at the first `#[cfg(test)]` marker. The test budget also includes integration
tests and the separate fuzz workspace. See [Contributing](CONTRIBUTING.md).

| Check | Recorded result |
| --- | --- |
| Project Rust | **0** uses of `unsafe` under `#![forbid(unsafe_code)]` across 21 crate and target roots |
| Production code | **0** calls to `.unwrap()`, `.expect()`, `todo!()` or `unimplemented!()` |
| Workspace tests | **115 passed**, 0 failed, 0 ignored |
| Fuzz builds | **11/11** targets compile |
| LLVM line coverage | **84.20%** workspace, **62.89%** client binary source (`kestrel.rs`) |
| Locked package graph | **196** packages in the root lockfile, including 191 external packages and 5 workspace crates |
| Dependency checks | `cargo audit` found **0 known vulnerabilities**. `cargo deny check` passed advisories, bans, licenses and sources. |
| Linux network tests | `FAIL_COUNT=0` in network namespaces. Rootless proxy checks passed. Mixed v3.2.5 ↔ v3.2.6 pairs delivered 3/3 IPv4 and 3/3 IPv6 replies in each direction. |

### Tunnel benchmarks

[BENCHMARKS.md](BENCHMARKS.md) reports **v3.2.2 release binaries** measured on
2026-12-13. Each cell is the median of three runs on one Linux host. The workload
was a single 10-second TCP download through each path, including the UDP tunnel.

| Path | Server egress loss or condition | Mbps received | RTT p50 / p95 (ms) | Aggregate CPU | FEC recoveries |
| --- | --- | ---: | ---: | ---: | ---: |
| Direct `veth` | 0% | 909.902 | 20.0 / 20.1 | 12.2% | — |
| Direct `veth` | 15% | 0.839 | 20.1 / 20.1 | 0.2% | — |
| Kestrel UDP + XOR-FEC | 0% | 206.763 | 20.3 / 22.2 | 105.6% | 4 |
| Kestrel UDP + XOR-FEC | 15% | 1.153 | 20.4 / 21.1 | 3.5% | 65 |
| Kestrel TCP fallback | UDP blocked | 255.951 | 49.8 / 87.4 | 104.6% | — |

- **Host** — Intel Core i5-3570 at 3.40 GHz with AES-NI and PCLMULQDQ,
  Linux 6.17.0-29-generic x86_64, Rust 1.100.0, thin LTO, one codegen unit.
- **Network** — Two namespaces joined by `veth` (MTU 1500), TUN MTU 1340,
  TSO/GSO/GRO disabled. Server egress `tc netem` added 20 ms delay with a
  10,000-packet queue. The client blocked outbound UDP for the fallback profile.
- **Sampling** — `iperf3` 3.16 in reverse mode (`-R`) with 20 Hz ICMP probes.
  CPU sums both endpoints, including `iperf3`, with 100% equal to one core.
  The 50 Mbps client pacer applied to the uplink only.

All six UDP downloads stayed on UDP. An authenticated reconstruction can arrive
before the original packet, even at 0% configured loss. The direct and tunneled
profiles differ in MTU and encapsulation, so the comparison cannot isolate the
effect of FEC. The [benchmark report](BENCHMARKS.md) includes individual runs,
binary hashes and reproduction commands.

## Architecture & Protocol Diagrams

### Crates and trust boundaries

Solid arrows show direct crate dependencies. Dashed arrows mark external inputs
and the transport crate's test-only dependency on `kestrel-tun`.

```mermaid
flowchart LR
    Host["Local apps and operator"] -.-> CLI
    Net["Untrusted network"] -. TCP .-> S
    Net -. UDP .-> T
    subgraph Main["Release workspace"]
        CLI["kestrel-cli<br/>kestrel · kestreld · proxy"] --> T["kestrel-transport"]
        CLI --> S["kestrel-stealth"]
        CLI --> U["kestrel-tun"]
        CLI --> K["kestrel-crypto"]
        T --> S
        T --> K
        T -. dev .-> U
        S --> K
        U --> K
    end
    subgraph Tests["Separate workspace"]
        F["kestrel-fuzz"]
    end
    F --> T
    F --> S
    F --> U
    F --> K
```

The proxy runs inside `kestrel`. Only the TUN path needs host network privileges.
The `kestrel-fuzz` workspace has its own lockfile and exercises the four libraries.

### From handshake to packet delivery

The server admits a session over TCP before it accepts tunnel data. `StealthServer`
checks the PSK-keyed BLAKE3 tag, replay filter and quotas before ML-KEM
decapsulation. A rejected probe can reach a real decoy, which supplies its own
TLS response and certificate. A failed or rate-limited relay can close instead.

```text
TCP setup
  ClientHello -> StealthServer::handle -> tag, replay and admission checks
      |-- rejected -> bounded decoy relay
      `-- accepted -> X25519 + ML-KEM-768 -> server confirmation and transcript
                     -> encrypted 0x1A assignment

UDP uplink
  TUN -------------------------------------------------+
  SOCKS5 / HTTP CONNECT -> userspace stack + AllowedIps-+
      -> IPv4/IPv6 header and destination ACL
      -> Session::seal -> clear 8 B key_hint + XOR-masked 17 B header + ciphertext
      -> 8+1 XOR-FEC over ciphertexts and tags -> Pacer -> PortHopper -> UDP
      -> kestreld: recvmmsg -> hint lookup -> unmask -> replay check -> AEAD
      -> commit replay state -> AllowedIps::allows_in + destination ACL -> TUN

UDP downlink
  Server TUN -> destination ACL -> AllowedIps::route_out -> seal, mask and FEC
      -> sendmmsg for data + parity -> client verification -> TUN or userspace stack
```

TCP fallback carries sealed IP packets in padded TLS-shaped records and skips
the UDP header, port hopping and FEC. On Linux, `kestreld` receives up to eight
UDP datagrams per batch and discards truncated messages.

The receiver authenticates parity before reconstruction
and verifies the recovered data packet before delivery. The IP parser rejects
IPv4 options (`IHL != 5`) and accepts only TCP, UDP or ICMPv6 directly after the
IPv6 header. `AllowedIps` uses longest-prefix matching for outbound routing and
checks peer ownership of inbound source addresses.

### Client transport state

```mermaid
stateDiagram-v2
    [*] --> Handshake
    Handshake --> Assigned : verify confirmation and 0x1A
    Assigned --> UDP_ACTIVE : configure TUN or proxy
    UDP_ACTIVE --> TCP_FALLBACK : UDP degraded or blocked / 0x4D proof
    TCP_FALLBACK --> UDP_ACTIVE : authenticated UDP Pong 0x21
    UDP_ACTIVE --> UDP_ACTIVE : rekey 0x52 / ACK 0x09
    TCP_FALLBACK --> TCP_FALLBACK : rekey 0x52 / ACK 0x09
    UDP_ACTIVE --> Reconnect : retry requested
    TCP_FALLBACK --> Reconnect : retry requested
    Reconnect --> Reconnect : nonblocking backoff
    Reconnect --> Assigned : fresh handshake and 0x1A
```

- **Migration** opens a new TCP session. The server verifies the new session's
  AEAD and a `0x4D` proof keyed by the old master before transferring the address
  pair. The client keeps probing UDP during fallback.
- **Rekey** retains the previous session in `OldEpoch` for 3–30 seconds, based
  on RTT. Each epoch has its own replay window. Old parity is discarded.
- **Reconnect** runs alongside forwarding, probes and signals. A timeout,
  three consecutive AEAD failures or `SIGUSR1` can request it. A fresh assignment
  resets proxy streams and keeps the local listeners open.

## Cryptographic & Wire v4 Specification

| Mechanism | Wire v4 behavior |
| --- | --- |
| Hybrid KEX | Ephemeral X25519 + ML-KEM-768 (FIPS 203). The custom `0x11EC` client share contains a 32-byte X25519 public key and 1,088-byte KEM ciphertext. |
| Transcript | BLAKE3 over the complete ClientHello, complete ServerHello and KEM ciphertext, in that order. This binds the key selector `ek_id`. |
| KDF and authentication | BLAKE3 `derive_key` with `Kestrel-v4` contexts separates directional keys and nonce salts. Keyed BLAKE3 authenticates the stealth tag and server confirmation. |
| Payload AEAD | AES-256-GCM with hardware AES and carry-less multiplication support, otherwise XChaCha20-Poly1305. Counter-based nonces and 16-byte tags. |
| Replay window | 8,192 packets. Check the sequence, authenticate, then commit the replay state. |
| Automatic rekey | After `2^20` packets, a 32-byte seed drives `0x52` (UDP flag `0x08`). A new-epoch `0x09` ACK confirms the change. |
| UDP layout | Clear 8-byte `key_hint`, XOR-masked 17-byte header (`flags`, connection ID, sequence), protected payload. The hint stays constant within an epoch. |
| XOR-FEC | 8 data packets + 1 authenticated parity packet in each direction. Seven plus parity recover one missing packet. Each peer decoder holds ≤16 groups and ≤256 KiB of payload. |
| Port hopping | BLAKE3 selects the UDP destination in 45-second slots. URI clients use ports `58300–58399`. |
| Handshake shape | Chrome-style TLS 1.3 ClientHello with GREASE and a 1,300–1,600 B record target. The handshake is custom. |
| TCP padding | Random padding brings the application record body to 900–1,435 B, subject to the inner frame size. The complete record is ≤1,440 B. |
| Anti-probing | 40–80 ms phase jitter on authentic and decoy paths. The relay allows 8 attempts per IP per 10 seconds and up to 64 concurrent sessions. |

See the [protocol specification](SPEC.md) for the byte layouts, authenticated
fields, key derivation contexts, recovery rules and retry timers.

## Deployment & Quick Start

### Server one-line install

Use a Linux `x86_64` or `aarch64` host with systemd. Allow inbound **TCP 58321**
and **UDP 58300–58399**. The server and TUN client need TUN support, `iproute2`,
`nftables`, `sysctl` and GNU coreutils `timeout`. Install `curl`, `cosign`,
`sha256sum` and `tar` before running the installer.

```bash
curl -fsSL https://raw.githubusercontent.com/BenjaminAnde/kestrel/v3.2.6/scripts/install.sh | sudo bash
```

`scripts/install.sh` requires the published release archive. It verifies the
keyless Cosign bundle against the tagged workflow and GitHub OIDC issuer, then
checks SHA-256 before extraction. Missing or invalid artifacts stop installation.
The script installs both binaries, generates the server identity, writes
`/etc/kestrel/server.toml` under `umask 077`, enables `kestreld.service` and
prints a private `kestrel://` URI. Transfer the URI securely to the client.

### Client setup

Use the `kestrel` binary from the matching Linux archive or build from the
v3.2.6 checkout with the pinned Rust 1.100.0 toolchain. For a rootless install,
place the client in your own `PATH`.

```bash
cargo build --release --workspace --bins --locked
install -Dm755 target/release/kestrel "$HOME/.local/bin/kestrel"
export PATH="$HOME/.local/bin:$PATH"
kestrel --version
```

Choose one mode below. In Bash, paste the complete URI at the prompt. The
prompt keeps the value out of shell history. `--uri` can still expose it in
process arguments. For persistent use, populate `client.toml` from
`client.toml.example` and substitute `--config client.toml` for `--uri "$uri"`.
Set `server` to the endpoint, `server_ek_b64` to the URI's public key and
`stealth_psk` to its 64-character hex secret. Match the URI's `sni` value.
Both binaries require regular, non-symlink config files with mode `0600`, owned
by the effective user or root.

```bash
read -rsp 'Kestrel URI: ' uri
printf '\n'
```

### Client Mode A — System TUN + Kill-Switch

```bash
sudo "$(command -v kestrel)" --uri "$uri" --auto-route
```

Automatic routing is on by default. The client preserves a `/32` or `/128`
route to the server through the original gateway, installs IPv4 and IPv6 split
routes and sets `accept_ra=0` on the uplink. The `nftables` kill-switch allows
loopback, TUN traffic, the server endpoint and limited neighbor discovery for
IPv6 endpoints. When available, `resolvectl` pins `KESTREL_DNS` (default
`1.1.1.1`) and the `~.` routing domain to the tunnel.

On `SIGINT`, `SIGTERM`, an error or a panic, rollback covers managed routes,
firewall rules, DNS and sysctl settings. Cleanup commands can fail or time out.
`SIGKILL` and OOM require the systemd `ExecStopPost` hook or an external cleanup
such as `sudo kestrel --cleanup-tun kestrel0` for a system-wide installation.
`--no-auto-route` explicitly disables automatic routing and the kill-switch.

### Rootless client

Use this mode for selected applications while keeping the host's routing policy.

#### Client Mode B — Rootless Userspace Proxy

Run as an ordinary user. Either listener selects proxy mode. Omit `--auto-route`.

```bash
kestrel --uri "$uri" \
  --socks5-listen 127.0.0.1:1080 \
  --http-connect-listen 127.0.0.1:8080
```

Test each listener from a second terminal.

```bash
curl --proxy socks5h://127.0.0.1:1080 https://example.org/
curl --proxy http://127.0.0.1:8080 --proxytunnel https://example.org/
```

- **DNS** — Use `socks5h` so curl passes the hostname to Kestrel. Kestrel sends
  A and AAAA queries through the tunnel to `KESTREL_DNS` (numeric IP, default
  `1.1.1.1`, UDP 53). Include the resolver and destinations in `allowed_ips`.
  Resolution failure closes the request. Applications that resolve names locally
  can still expose DNS on the host.
- **Protocols** — SOCKS5 supports `CONNECT` and `UDP ASSOCIATE` with `FRAG=0`.
  Keep the TCP control connection open. The relay pins the sender IP and port.
  HTTP/1.1 accepts `CONNECT host:port`, including bracketed IPv6 addresses.
- **Scope** — No root, `CAP_NET_ADMIN`, TUN or system DNS changes are required.
  Only configured applications use the tunnel. There is no host kill-switch.
  Both listeners share 64 slots and have no authentication. Non-loopback binds
  require `KESTREL_PROXY_EXTERNAL=1`.

### Configuration and manual startup

For a manual server deployment, install both release binaries system-wide.
Replace the example IP with the public server address.

```bash
sudo install -m 0755 target/release/kestrel target/release/kestreld /usr/local/bin/
kestrel --genkey --host 192.0.2.10 --port 58321
```

Populate `server.toml` from `server.toml.example`. Copy `server_seed_hex`
(128 hex characters) and use `server_stealth_psk_hex` as `stealth_psk`
(64 hex characters). Keep both values private. Start the daemon with JSON logs.

```bash
sudo install -Dm600 server.toml /etc/kestrel/server.toml
sudo kestreld --config /etc/kestrel/server.toml --log-json
```

| Setting | How to configure it |
| --- | --- |
| Endpoints | Use IPv4 or bracketed IPv6, e.g. `[2001:db8::1]:58321`. Keep `udp_port_range` aligned on both ends. |
| Address pool | Keep `assign_ip_from_server = true` and the default `/24` for URI clients. For a custom `/16`–`/24`, set the same `tunnel_cidr` in both TOML files. Wire v4 sends addresses without a prefix length. |
| Client pacing | Set `brutal_mbps` in client TOML or add `&mbps=200` before the URI fragment. Installer `KESTREL_MBPS` populates a legacy server field only. |
| Admission | `&client_id=01020304` maps to `client_id = [1, 2, 3, 4]`. The default quota is 64 attempts per ID per 45-second generation. A nonempty `[[client_quotas]]` list rejects unlisted IDs. |

### Docker and OpenWrt

**Docker Compose** runs the rootless proxy on Linux with host networking,
loopback listeners, a read-only filesystem and all capabilities dropped.
From the checkout, use a populated `client.toml` owned by your user.

```bash
chmod 600 client.toml
KESTREL_UID=$(id -u) KESTREL_GID=$(id -g) docker compose -f docker-compose.yml up --build
```

For a **containerized server**, use a separate network namespace with TUN and
`NET_ADMIN`. This example assumes a root-owned `0600` config with
`auto_route = false` and deployment-managed forwarding and NAT.

```bash
docker build -t kestrel:3.2.6 .
docker run --rm --user 0:0 --cap-add NET_ADMIN --device /dev/net/tun \
  -p 58321:58321/tcp -p 58300-58399:58300-58399/udp \
  -v /etc/kestrel/server.toml:/etc/kestrel/server.toml:ro \
  --entrypoint /usr/local/bin/kestreld kestrel:3.2.6 --config /etc/kestrel/server.toml
```

**OpenWrt** uses separate static musl builds. Run the command for your router's
architecture on a Linux workstation. The script checks for dynamic dependencies
and prints the archive's SHA-256. See the [OpenWrt guide](docs/OPENWRT.md) for
ABI selection, installation and the experimental little-endian MIPS32r2 build.

```bash
bash scripts/build_openwrt.sh x86_64-unknown-linux-musl
bash scripts/build_openwrt.sh aarch64-unknown-linux-musl
```

### Local administration

`kestreld --log-json` emits one event per line on stderr. The `cid_tag` field
uses the first four bytes of the connection ID's BLAKE3 hash. Use this tag to
match events to entries in the peer list.

#### Live Operations & Control Socket

The Unix socket is disabled by default. Enable this top-level setting in
`/etc/kestrel/server.toml` before startup. Restart an existing service once to
apply the listener change.

```toml
control_socket = "/run/kestrel/kestreld.sock"
```

The socket has mode `0600`. The caller's UID and GID must match the daemon's
effective credentials. For the installed root service, use `socat` to send one
newline-terminated JSON request per connection (4,096 bytes including the
newline, five-second deadline).

```bash
kestrel_control() {
  printf '%s\n' "$1" | sudo socat - UNIX-CONNECT:/run/kestrel/kestreld.sock
}
kestrel_control '{"cmd":"status"}'
kestrel_control '{"cmd":"peers"}'
kestrel_control '{"cmd":"metrics"}'
```

| Request | Result |
| --- | --- |
| `{"cmd":"status"}` | Version, uptime, active peers, used and available leases |
| `{"cmd":"peers"}` | `cid_tag`, client ID, addresses, transport, traffic, FEC recoveries and idle time |
| `{"cmd":"kick","cid_tag":"0123abcd"}` | Disconnects the unique matching peer on both transports. Use the tag from `peers`. Missing or ambiguous tags fail. |
| `{"cmd":"rotate"}` | Reloads credentials and quotas from the startup config and returns an `ok` boolean |
| `{"cmd":"metrics"}` | Prometheus text over the Unix socket for peers, handshakes, decoy relays, bytes, FEC and failovers. No HTTP listener is required. |

The `kestrel_peers_active` gauge counts a migrated peer once. The
`kestrel_fec_recovered_total` counter includes only uplink recoveries that pass
data authentication. `kestrel_failovers_total` counts successful TCP migrations.
Metrics have no per-peer labels.

#### Live rotation

Reloading credentials preserves established tunnels. To stage a new KEM key, replace
the example IP and run the generator. It prints a `[[rotation_keys]]` block and
a new client URI.

```bash
sudo kestrel --rotate --config /etc/kestrel/server.toml --host 192.0.2.10
```

Apply the block to the protected file. Send `rotate` over the socket or reload
the installed unit, which sends `SIGHUP` even when the socket is disabled.

```bash
sudo systemctl reload kestreld.service
sudo journalctl -u kestreld.service -n 20 --no-pager
```

Check for `rotated` before distributing the URI. On `rotation_failed` the
daemon keeps the last working configuration. A changed `stealth_psk` leaves
one previous PSK valid for **60 seconds** under the current quotas. KEM overlap
follows explicit `valid_from` and `valid_until` timestamps. Removing credentials
affects new handshakes. Use `kick` to end an existing session immediately.

## Security Posture, Documentation Map & Wire v5 Roadmap

### Security posture

The [threat model](THREAT_MODEL.md) covers passive observation, active probes,
replay and tampering, malicious clients, local processes and release artifact
substitution. Timing, sizes, endpoints and the epoch's clear `key_hint` remain
observable. The custom handshake offers no proof of browser indistinguishability.
Compromised hosts, global traffic correlation and availability when both
transports are blocked fall outside the model.

Four AI-assisted reviews informed the implementation. The [v3.2.6 audit](AUDIT.md)
records fixes for the high-severity resource finding, all five medium and eight
of ten low crypto/system findings. The daemon now caps transport entries at
1,024 before allocation and spreads maintenance over eight ticks. The release
also separates replay errors from reconnect decisions, expires stale rekey
requests, clears temporary secrets and hardens IP checks, proxy binds, config
loading and socket access. Build fixes preserve provenance for both architectures.
WAN and filtering-network validation remain open.

### Documentation map

| Document | Use it to |
| --- | --- |
| [SPEC.md](SPEC.md) | Implement Wire v4 framing, cryptography and transport transitions |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Review assets, adversaries, assumptions and residual risks |
| [AUDIT.md](AUDIT.md) | Trace review findings to fixes and deferred work |
| [Verification](docs/VERIFICATION.md) | Check release acceptance, mixed-version tests and historical results |
| [BENCHMARKS.md](BENCHMARKS.md) | Reproduce the five network profiles and inspect run-to-run variation |
| [OpenWrt](docs/OPENWRT.md) | Cross-build, verify and install router binaries |
| [Technical debt](docs/TECH_DEBT.md) | Assess deployment limits, open protocol issues and assurance gaps |
| [ROADMAP.md](ROADMAP.md) | Review proposed optimizations, field tests and features |
| [CHANGELOG.md](CHANGELOG.md) | Compare releases and compatibility changes |
| [RELEASE.md](RELEASE.md) | Validate release artifacts, signatures, SBOM and provenance |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Set up the toolchain, run checks and follow the size budgets |
| [LICENSE](LICENSE) | Read the MIT license terms |

### Wire v5 roadmap

The [technical debt register](docs/TECH_DEBT.md) reserves two changes for a
new wire version. Both affect how peers interpret traffic before authentication.

| Finding | Wire v4 | Planned work |
| --- | --- | --- |
| `LOW-01` | The complete transcript binds `ek_id` after key selection. | Authenticate the selector in the initial stealth tag. |
| `LOW-08` | The 8-byte hint links packets throughout a key epoch. | Evaluate a rolling or ephemeral `key_hint` alongside lookup cost and collision handling. |

Per-client keys could replace the shared `stealth_psk`. Today, a PSK holder can
choose another client's ID, so quotas provide accounting isolation only. The
[roadmap](ROADMAP.md) calls for measuring decoy timing and padding distributions.
Adaptive cover traffic remains a research question. Neither per-client keys nor
adaptive cover traffic has a committed release target.
