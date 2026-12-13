# Kestrel v3.1.1 — Optimization and Feature Register

Updated **2026-12-13**. This document consolidates the optimization register
formerly in `OPT.md` and the feature proposals formerly in `IDEA.md`.
Items below are proposals unless explicitly marked as implemented. The approved
[v3.1.1–v3.2.5 plan](docs/ROADMAP_V325.md) assigns release scope and acceptance
criteria. [TECH_DEBT.md](docs/TECH_DEBT.md) describes current limitations;
[v3.1.1 verification](docs/VERIFICATION_V311.md) records Stage 0 checks.

| v3.1.1 implementation | Current / ceiling | Headroom |
| :--- | ---: | ---: |
| Production Rust LoC | **4925 / 5200** | 275 |
| Test Rust LoC | **1999 / 2250** | 251 |
| Stage 0 target | **≤ 4980 / 2000** | 55 / 1 |
| Tests | **99 passing** | 94 original plus five regressions |

## Planned Optimizations (LoC reduction)

Stage 0 met its preliminary checkpoint at **4897 production / 1949 test LoC**
with all **94 original tests** passing, before behavior fixes. The final
implementation saves **236 production / 248 test** lines from v3.1.0 while
adding regressions. The enforced ceilings remain **5,200 / 2,250**.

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
- [ ] Measure remaining packet allocations and copies with the
  [benchmark method](BENCHMARKS.md) before changing buffer ownership.
- [ ] Record production/test LoC and performance before and after each change.
  Follow the checks in [CONTRIBUTING.md](CONTRIBUTING.md) and repeat combat QA
  for changes to transport, routing or lifecycle behavior.

Preserve public API documentation, cryptographic invariants, explanations of
lock lifetimes, platform workarounds and lint suppressions. Never remove checks
or tests to make a patch fit. Keep AEAD work outside the peer write lock, retain
directional FEC keys and update header hints on every rekey path.

### Original optimization register

The identifiers are retained so audit references remain traceable. **Present**
means the intended pattern or fix is visible in the current implementation;
**Completed in v3.1.1** identifies Stage 0 cleanup. **Re-evaluate** means a fresh
measurement and review are needed.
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
| `OPT-T13` | Borrow receive ciphertext and avoid redundant packet copies | Applied in prior optimization; profile remaining copies |
| `OPT-T14` | Allocate downlink datagram plus hint once | Applied in prior optimization; re-measure |
| `OPT-T15` | Cache header hints and refresh on all epoch changes | Present; preserve reindex regressions |
| `OPT-T16` | Borrow stored FEC parity instead of cloning | Re-evaluate |
| `OPT-T17` | Merge peer lock scopes around AEAD or omit socket reloads | **Rejected:** violates lock/rebind invariants |
| `OPT-T18` | Reuse transport test result helpers | Present; inspect remaining fixtures |
| `OPT-T19` | Share raw datagram extraction in security tests | Re-evaluate |
| `OPT-T20` | Share FEC/socket fixtures and table-drive QualityMonitor cases | Completed in v3.1.1 |
| `OPT-X1` | Share common config validation | Present (`validate_common`) |
| `OPT-X2` | Share validated TOML loading | Present (`load`) |
| `OPT-X3` | Share `nft` subprocess setup | Present (`nft_apply`) |
| `OPT-X4` | Reuse server receive buffers across datagrams | Applied in prior optimization; profile remaining allocations |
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
- [ ] Expand the seven fuzz targets with stateful migration, FEC ordering,
  epoch transitions and replay-budget sequences. CI already runs short fuzz
  sessions; add longer scheduled runs or evaluate OSS-Fuzz integration.
- [ ] Run Miri on compatible components and inspect dependency use of unsafe
  code with tools such as `cargo geiger`. These checks provide evidence within
  their coverage, rather than proving every dependency free of unsafe behavior.
- [ ] Extend rekey reliability with acknowledgment/retry rules and adaptive epoch
  overlap. v3.1.0 already retains a two-second receive grace epoch; complete
  in-band TCP rekey remains open.
- [ ] Design per-client replay isolation and proof of possession of the old
  session during migration. Track compatibility and threat-model changes in
  [TECH_DEBT.md](docs/TECH_DEBT.md).

### Performance and networking

- [ ] Establish reproducible tunnel throughput, CPU and latency measurements.
  AES-NI/PCLMUL and ARMv8 AES/PMULL selection already happens at runtime;
  validate both accelerated and software paths before adding SIMD tuning.
- [ ] Evaluate `io_uring` or AF_XDP only after profiling copies and syscalls,
  with a design that preserves the project's unsafe-code policy.
- [ ] Explore multipath or MPTCP for multiple uplinks such as Wi-Fi and LTE,
  including scheduling, congestion and failover behavior.
- [ ] Evaluate an actor-based Tx/Rx ownership model, adaptive MTU and a unified
  peer/address registry when measurements justify the additional code.

### Clients, deployment and management

- [ ] Provide an official Docker image with documented TUN, capability and
  network requirements.
- [ ] Package Kestrel for OpenWrt, choosing the package format for the supported
  OpenWrt release.
- [ ] Build a terminal interface with `ratatui`, or evaluate a desktop UI using
  Tauri or `egui`, for connection state, throughput and server selection.
- [ ] Investigate native Android/iOS clients and an FFI boundary that preserves
  the core's memory-safety and platform assumptions.
- [ ] Add SOCKS5 / HTTP CONNECT inbound for a client mode without TUN, including
  RFC 1928 TCP and UDP ASSOCIATE behavior.
- [ ] Design an authenticated Unix socket API for peer inspection, key rotation
  and statistics, with a CLI and optional web administration UI.

### Protocol and traffic shaping

- [ ] Evaluate a separate HTTPS/WebSocket transport using rustls and
  `tokio-tungstenite`, including certificate handling and transport selection.
- [ ] Research fuller QUIC / HTTP/3 shaping. The current masked UDP format is
  custom and does not implement QUIC or HTTP/3.
- [ ] Evaluate CDN/domain-fronting deployments only where the provider supports
  the required routing and hostname behavior; document the resulting trust model.
- [ ] Explore multi-hop paths and their routing, key distribution and traffic
  correlation limits.
- [ ] Improve record-length padding and measure authentic/decoy timing. Current
  padding is deterministic and larger frames remain observable by length.

### Observability

- [ ] Add a Prometheus endpoint for active peers, traffic, FEC recovery and
  replay rejection counters, with access control and bounded label cardinality.
- [ ] Add structured `tracing` JSON output with explicit secret and metadata
  handling. Neither a metrics endpoint nor a management panel ships in v3.1.1.

### Suggested order

1. Stage 0 has recovered test and production headroom. Preserve its checkpoints
   and regression coverage.
2. Follow the approved plan for Wire v4 protocol fixes, data-plane measurements,
   control-plane work, ecosystem support and an independent human audit.

Release planning and acceptance criteria belong in [RELEASE.md](RELEASE.md);
none of these proposals is a claim of a feature already shipped.
