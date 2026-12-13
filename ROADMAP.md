# Kestrel v3.2.5 — Optimization and Feature Register

Updated **2026-12-13**. This document consolidates the optimization register
formerly in `OPT.md` and the feature proposals formerly in `IDEA.md`.
Items below are proposals unless explicitly marked as implemented. The historical
v3.1.1–v3.2.5 plan is summarized in
[VERIFICATION.md](docs/VERIFICATION.md). [TECH_DEBT.md](docs/TECH_DEBT.md)
describes current limitations. The [unified audit](AUDIT.md) records release
scope and acceptance evidence.

| v3.2.5 implementation | Current / ceiling | Headroom |
| :--- | ---: | ---: |
| Production Rust LoC | **5180 / 5200** | 20 |
| Test Rust LoC | **2238 / 2250** | 12 |
| Stage 4 target | **≤ 5180 / 2240** | 0 / 2 |

## Stage 4 · v3.2.5 — Implementation complete

The v3.2.5 engineering plan closes with **115 tests** and **11 fuzz targets**.
The [userspace client](README.md#rootless-client) uses the standard assignment,
encrypted IP data path and Wire v4 transport. It adds SOCKS5, HTTP CONNECT and
tunneled DNS. [Docker and OpenWrt](README.md#docker-and-openwrt) packages cover
the deployment work. The [release checklist](RELEASE.md) describes how to build
the source and audit packages. The field and independent review milestones
remain open until their operators provide the WAN captures and audit report.

## Stage 3 · v3.2.4 — Closed

All **109** [v3.2.2 tests](docs/VERIFICATION.md#v322) plus five regressions
pass on Wire v4. The [operator guide](README.md#local-administration) covers
the `0600` Unix control socket, live KEM, PSK and quota reload via `SIGHUP`
or `rotate`, `kick`, `--log-json` and Prometheus metrics. The `tunnel_cidr`
pool supports `/24` through `/16` and tracks both address families through
migration. `MED-10` is closed with amortized O(1) relay expiry and per-peer
probe counters. The local `/22` tunnel delivered 320/320 ping replies across
live key changes. Both earlier Wire v4 versions passed IPv4 and IPv6 checks in
both roles. Large-scale load and WAN measurements remain open.

## Stage 2 · v3.2.2 — Closed

The release preserves Wire v4 and passes **109 tests**, including all 107 from
[v3.2.0](docs/VERIFICATION.md#v320). Production code fell by 297 lines and
test code grew by 50. The four new stateful targets bring the total to **11**.

## Planned Optimizations (LoC reduction)

[Stage 0](docs/VERIFICATION.md#v311) met its preliminary checkpoint at
**4897 production / 1949 test LoC** with all **94 original tests** passing.
It finished at **4925 / 1999** with **99 tests** after behavior fixes.

The old register estimated savings against a different source snapshot. Many
of those changes have already landed, and subsequent correctness fixes consumed
the space. Its line numbers and aggregate savings are not current estimates.
Measure each new change with [check_loc.sh](scripts/check_loc.sh); `tokei` excludes
comments and blank lines, so deleting explanatory comments does not recover
code budget.

### Next cleanup pass

- [x] Re-measure duplication in cryptography, handshake, transport, TUN and CLI
  code; replace repeated setup with small helpers where the error paths stay clear.
- [x] Compact test fixtures and use tables for equivalent cases while preserving
  every assertion, negative case, direction and transport transition.
- [ ] Profile the remaining packet allocations and copies before changing buffer
  ownership again. The tunnel measurements cover end-to-end performance.
- [x] Record Stage 2 size changes from v3.2.0 (**5112 / 2149 → 4815 / 2199**) and
  repeat combat QA with both release versions in each role.

Preserve public API documentation, cryptographic invariants, explanations of
lock lifetimes, platform workarounds and lint suppressions. Never remove checks
or tests to make a patch fit. Keep AEAD work outside the peer write lock, retain
directional FEC keys and update header hints on every rekey path.

### Original optimization register

The identifiers are retained so audit references remain traceable. **Present**
means the intended pattern or fix is visible in the current implementation;
**Completed in v3.1.1** identifies Stage 0 cleanup; newer completion entries name
their release. **Re-evaluate** means a fresh measurement and review are needed.
**Behavioral** items need their own design and regression evidence.

| ID | Candidate / disposition | Current status |
| :--- | :--- | :--- |
| `OPT-C1` | Chain allocation overflow checks | Present |
| `OPT-C2` | Simplify sequence increment after the explicit overflow guard | Present |
| `OPT-C3` | Extract AEAD tags into stack storage instead of `split_off` | Present; see release history |
| `OPT-C4` | Borrow rekey ciphertext instead of allocating a temporary copy | Present |
| `OPT-C5` | Use the `Zeroizing` field instead of a redundant `Cipher::drop` | Present |
| `OPT-C6` | Enable dependency zeroization and document its scope | Enabled; preserve the guarantee |
| `OPT-C7` | Remove a comment that only repeats adjacent assertions | Optional editorial cleanup; zero budget gain |
| `OPT-C8` | Share handshake setup in crypto tests | Present (`pair`) |
| `OPT-C9` | Table-drive equivalent replay-window tests with fresh state per case | Present; verified for Stage 0 |
| `OPT-C10` | Share `open0` round-trip setup | Present (`open0_roundtrip`) |
| `OPT-S1` | Use early-return `let Some(...)` parsing | Completed in v3.1.1; handshake/admission paths |
| `OPT-S2` | Copy BLAKE3 hash bytes directly into the fixed-size result | Present (`session_id_hash`) |
| `OPT-S3` | Reuse the session-id hash within one handshake | Present |
| `OPT-S4` | Reuse one timestamp within one handshake | Present |
| `OPT-S5` | Simplify GREASE-value initialization without changing RNG order | Present |
| `OPT-S6` | Build each padded application record in one vector | Present (`wrap_app_data`) |
| `OPT-S7` | Consolidate overlapping public-address test cases | Completed in v3.1.1 |
| `OPT-S8` | Share replay/relay test setup while retaining distinct cases | Completed in v3.1.1 |
| `OPT-S9` | Remove an unused `bytes` dependency if still unused | Re-evaluate; no Rust LoC gain |
| `OPT-T1` | Propagate lock errors with `map_err`; preserve intentional fallback branches | Present in error-returning paths |
| `OPT-T2` | Simplify checked UDP header writes | Completed in v3.1.1 (`data_aad`, `finish_udp`) |
| `OPT-T3` | Share FEC length parsing and datagram sealing | Present (`parse_lens`, `seal_fec_dg`) |
| `OPT-T4` | Share directional header/FEC key derivation | Present (`KeyMaterial`); retain cross-direction forgery regression |
| `OPT-T5` | Reuse the mask helper for unmasking | Completed in v3.1.1; common mask/header helpers |
| `OPT-T6` | Copy the header-mask hash prefix as a slice | Present |
| `OPT-T7` | Reset `QualityMonitor` through its default state | Present |
| `OPT-T8` | Share IPv4/IPv6 trie-bit extraction | Completed in v3.1.1 |
| `OPT-T9` | Share IPv6 interface configuration | Completed in v3.1.1 (`configure_addr`) |
| `OPT-T10` | Document the key hint as eight bytes | Corrected in the current specification |
| `OPT-T11` | Remove stale audit comments while preserving invariants and lock rationale | Editorial review; zero budget gain |
| `OPT-T12` | Keep data AAD in a stack array | Present |
| `OPT-T13` | Borrow receive ciphertext and avoid redundant packet copies | Completed in v3.2.2 with borrowed payload slices and in-place AEAD |
| `OPT-T14` | Allocate downlink datagram plus hint once | Applied in prior optimization; re-measure |
| `OPT-T15` | Cache header hints and refresh on all epoch changes | Present; preserve reindex regressions |
| `OPT-T16` | Borrow stored FEC parity during reconstruction | Completed in v3.2.2 in `FecGroup::recover` |
| `OPT-T17` | Merge peer lock scopes around AEAD or omit socket reloads | **Rejected:** violates lock/rebind invariants |
| `OPT-T18` | Reuse transport test result helpers | Present; inspect remaining fixtures |
| `OPT-T19` | Share raw datagram extraction in security tests | Re-evaluate |
| `OPT-T20` | Share FEC/socket fixtures and table-drive QualityMonitor cases | Completed in v3.1.1 |
| `OPT-X1` | Share common config validation | Present (`validate_common`) |
| `OPT-X2` | Share validated TOML loading | Present (`load`) |
| `OPT-X3` | Share `nft` subprocess setup | Present (`nft_apply`) |
| `OPT-X4` | Reuse server receive buffers across datagrams | Completed in v3.2.2 with eight reusable slots in `kestreld` |
| `OPT-X5` | Reuse the hashed connection-id log tag | Completed in v3.1.1; cached per connection |
| `OPT-X6` | Table-drive ACL tests | Present |
| `OPT-X7` | Simplify test-only parser setup | Re-evaluate; `.expect()` is allowed only in tests |
| `OPT-X8` | Share CLI handshake fixtures | Partially present; preserve protocol checks |
| `OPT-X9` | Table-drive route-undo arguments | Completed in v3.1.1 |
| `OPT-X10` | Reuse the combat diagnostic file list | Present |
| `OPT-X11` | Remove duplicate harness comments/log wording | Re-evaluate; zero Rust LoC gain |
| `OPT-X12` | Remove unreachable installer fallback code | Re-evaluate; preserve artifact verification |
| `OPT-X13` | Share `nft` deletion and sysctl command construction | Present (`nft_del`, `sysctl_set`) |
| `OPT-X14` | Share panic-hook setup while keeping explicit undo | Present (`install_panic_hook`) |
| `OPT-X15` | Unify TLS record readers with different accepted record types | **Behavioral:** excluded from routine cleanup |
| `OPT-X16` | Merge transport lock acquisitions in server I/O | **Behavioral:** prove no guard crosses blocking I/O or an unsafe await scope |
| `OPT-X17` | Cache assigned-address ownership by connection id | **Behavioral:** ACL/migration invariants need dedicated tests |
| `OPT-X18` | Remove unsupported local-address assignment branches | **Behavioral:** relies on config-validation invariants |
| `OPT-X19` | Share route add/delete generation | **Behavioral:** rollback order must remain correct |
| `OPT-X20` | Merge combat cleanup and stale-process handling | **Behavioral:** harness ordering and timing need validation |
| `OPT-X21` | Include the root audit regression in the measured test tree | Resolved: regression lives under `crates/kestrel-cli/tests/` |
| `OPT-X22` | Run undo before `die()` calls `process::exit` | Fixed in both binaries; a correctness fix, not an optimization |

## Future Features

New subsystems must account for their production and test budget before
implementation. Separating a UI or packaging tool from the core can make its
scope clearer; creating a crate does not by itself exempt Rust code from the
size check.

### Traffic protection and assurance

- [ ] Commission an independent human security audit and publish its scope,
  reviewed commit, findings and remediation evidence.
- [x] Expand fuzz coverage from 7 to 11 targets with stateful migration,
  FEC ordering, rekey epochs and Bloom/client replay quotas.
- [ ] Extend the short CI sessions with longer scheduled runs or OSS-Fuzz.
- [x] Run Miri on compatible components. All **15 selected tests** passed in v3.2.2.
- [ ] Inspect dependency use of unsafe code with `cargo geiger`. The command was
  unavailable in the v3.2.2 environment.
- [x] Ship authenticated rekey ACK/retries, adaptive grace overlap, per-client
  admission quotas and old-session migration proof in v3.2.0. See the
  [technical debt register](docs/TECH_DEBT.md) for remaining trust and WAN limits.

### Performance and networking

- [x] Batch Linux UDP receive and paired data/parity sends using safe
  `recvmmsg` and `sendmmsg` wrappers.
- [x] Adapt `QualityMonitor` and the pacer to asymmetric traffic. All six UDP
  download runs stayed on UDP, including three with 15% configured loss.
- [x] Publish the v3.2.2 [tunnel measurements](BENCHMARKS.md#results) including
  throughput, p50/p95 RTT, CPU and FEC recovery counts.
- [ ] Compare accelerated and software paths before adding SIMD tuning.
- [ ] Evaluate `io_uring` or AF_XDP only after profiling copies and syscalls,
  with a design that preserves the project's unsafe-code policy.
- [ ] Explore multipath or MPTCP for multiple uplinks such as Wi-Fi and LTE,
  including scheduling, congestion and failover behavior.
- [ ] Evaluate an actor-based Tx/Rx ownership model, adaptive MTU and a unified
  peer/address registry when measurements justify the additional code.

### Clients, deployment and management

- [x] Provide a multistage Docker build and a rootless Compose example with
  documented TUN, capability and network requirements.
- [x] Package static musl binaries for [OpenWrt](docs/OPENWRT.md) in tarballs.
- [ ] Build a terminal interface with `ratatui`, or evaluate a desktop UI using
  Tauri or `egui`, for connection state, throughput and server selection.
- [ ] Investigate native Android/iOS clients and an FFI boundary that preserves
  the core's memory-safety and platform assumptions.
- [x] Add SOCKS5 / HTTP CONNECT inbound for a client mode without TUN, including
  RFC 1928 TCP and UDP ASSOCIATE behavior.
- [x] Add owner-only Unix socket commands for peer inspection, session removal,
  key rotation and statistics in v3.2.4.
- [ ] Evaluate an administration CLI and a web UI for the local socket.

### Protocol and traffic shaping

- [ ] Evaluate a separate HTTPS/WebSocket transport using rustls and
  `tokio-tungstenite`, including certificate handling and transport selection.
- [ ] Research fuller QUIC / HTTP/3 shaping. The current masked UDP format is
  custom and does not implement QUIC or HTTP/3.
- [ ] Evaluate CDN/domain-fronting deployments only where the provider supports
  the required routing and hostname behavior; document the resulting trust model.
- [ ] Explore multi-hop paths and their routing, key distribution and traffic
  correlation limits.
- [ ] Measure authentic/decoy timing and the length distribution of the bounded
  random padding introduced in v3.2.0.

### Observability

- [x] Export peers, handshakes, decoy relays, traffic, FEC and failover through
  the local `metrics` command with bounded label cardinality.
- [x] Add `kestreld --log-json` with a fixed event schema and hashed `cid_tag`.
- [ ] Evaluate separate replay-rejection metrics and cross-component tracing.

### Suggested order

1. Preserve Wire v4 compatibility and budget for new tests before adding features.
2. Collect 24-hour multi-region WAN results and arrange the independent audit
   specified in the consolidated release history in [VERIFICATION.md](docs/VERIFICATION.md).
