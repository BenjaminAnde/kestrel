# Kestrel v3.1.0 — Technical Debt

Reviewed **2026-12-13**. This register describes current implementation limits
and deferred engineering work. The [roadmap](../ROADMAP.md) owns optimization
proposals and future features; the [protocol specification](../SPEC.md) and
[threat model](../THREAT_MODEL.md) describe the shipped behavior.

The final [release verification](../AUDIT.md#итоговая-проверка-v310--2026-12-13)
records **5161 / 5200 production LoC**, **2247 / 2250 test LoC**, **94 passing
tests**, and combat **`FAIL_COUNT=0`**, exit 0. All seven confirmed V304 P0/P1
findings are closed. Earlier combat failures and intermediate LoC measurements
remain in the audit history; they are not the current release result.

## Protocol and authentication

| Limitation | Current mitigation | Remaining work |
| :--- | :--- | :--- |
| Shared stealth PSK and replay budget (`CRIT-03` residual) | Two 16,384-bit Bloom generations, 45-second rotation, 2,048 insertions per generation; exhaustion fails closed to the decoy and penalizes the source | Isolate clients so a distributed authenticated load cannot exhaust the shared admission budget; evaluate per-client credentials |
| TCP fallback rekey (`HIGH-05` residual) | The client defers rekey while on TCP and performs it after returning to UDP | Add authenticated in-band TCP rekey, epoch handling and hint updates; this is not implemented in v3.1.0 |
| Rekey delivery (`MED-11`) | Repeated UDP epoch frames and a two-second receive grace epoch | Explicit acknowledgment/retry state and RTT-aware overlap; losing every copy can still require a new handshake |
| Migration ownership (`TRP-07`) | AEAD under the new session, source-IP binding to the TCP connection, freshness checks and retained UDP ownership aliases | Prove possession of the old session cryptographically; source-IP equality is weak for clients sharing NAT/CGNAT |
| Replay membership false positives | Bounded Bloom filter instead of an unbounded per-handshake map | Measure admission behavior under realistic concurrent load; valid fresh handshakes can be sent to the decoy |

The identifiers above come from historical reviews. “Closed V304 P0/P1” refers
to the seven findings in the [current audit](../AUDIT.md), rather than every
architectural concern in the [archived reports](audits/README.md).

## Traffic shape and observability

- **TLS-shaped custom protocol.** The handshake and TCP application records
  resemble TLS; they do not implement a normal browser TLS session. The
  ServerHello uses a custom hybrid key share and confirmation extension.
- **Deterministic padding (`LOW-15`, `A-009`).** TCP records use the implemented
  `wrap_app_data` envelope. Padding depends on frame length, uses zero filling
  and does not conceal the sizes of larger frames.
- **Visible UDP key hint.** An eight-byte key hint precedes the masked 17-byte
  header. It enables indexed lookup and can correlate traffic within a key epoch.
  UDP datagrams do not implement QUIC.
- **Timing differences (`B-022`, `LOW-04`).** Authentic and decoy paths include
  phase jitter, but timing indistinguishability is unproven. Partial TLS records
  can time out rather than reaching a decoy.
- **Bounded decoy relay.** A 64-session semaphore, per-IP limits and deadlines
  constrain resources; load can still cause refusal or visible timing changes.
  Explicitly configured fallback targets are operator-trusted; the public-address
  and DNS-rebinding checks apply to automatic SNI selection.
- **Traffic correlation.** Packet sizes, timing and endpoints remain observable.
  No global traffic-analysis resistance or anonymity guarantee is claimed.

## Transport, resources and lifecycle

- **IPv4 outer endpoint (`MED-12`).** The current CLI creates an IPv4 UDP
  socket and client route/kill-switch exceptions for an IPv4 server. Use an
  IPv4 server endpoint even though the tunnel carries both IPv4 and IPv6.
- **Quality estimation.** `QualityMonitor` uses sent/received IP traffic as a
  heuristic, rather than protocol acknowledgments. It waits for a two-second
  recovery window and reserves one FEC group; asymmetric workloads and real
  filtering networks still need validation.
- **Failover cancellation (`CON-11`).** Callers apply deadlines to connection
  and write operations. A complete design for cancellation during a partially
  written TCP frame remains a useful lifecycle improvement.
- **Owner/timing stress.** The production reader regression covers UDP ownership,
  changed ports, IPv4/IPv6, a second client and stale cleanup. Longer stress
  runs combining delayed FEC, repeated failover and concurrent ownership changes
  remain useful; the final zero-failure combat run is a single release result.
- **Peer resources.** The decoder retains at most 16 FEC groups (roughly
  256 KiB for typical bounded packets). This is a group limit, not a general
  byte quota. TCP readers can allocate up to the 16-bit record length before
  authenticating the frame. Measure aggregate memory with many peers.
- **Admission bookkeeping (`MED-10`).** Per-IP limiter maps use retain scans;
  bucketed expiry and explicit global admission accounting remain candidates.
- **Peer capacity.** The default address pool is `10.0.0.2..254`, excluding the
  server's own address, with a 180-second idle reaper. Operators need explicit
  capacity accounting before scaling beyond a small server.
- **Socket pool (`LOW-14`, `B-021`).** Data and probes use the primary UDP socket;
  the pool's active index is not a promise of multipath scheduling. Review
  port-overflow behavior before configuring fixed binds near port 65535.
- **OS cleanup.** Normal signal exits, panic hooks and explicit error exits
  invoke rollback. `SIGKILL`/OOM requires the external cleanup command or systemd
  `ExecStopPost`; cleanup must be exercised in the deployment environment.
- **Blocking system commands.** `ip`, `nft`, `sysctl` and `resolvectl` run through
  synchronous subprocess calls in async code. Evaluate bounded execution and
  `spawn_blocking` if profiling shows stalled workers.
- **Config permissions.** Operators should set config files to `0600`.
  The current Unix check rejects group/world permission bits; it does not
  enforce an exact owner-mode match, reject symlinks or validate file ownership.
- **Standalone installer defaults.** With `set -euo pipefail`, the version lookup
  exits when no local `Cargo.toml` exists, before its fallback can run. The
  installer template's `[30000, 40000]` range also differs from URI clients'
  `[58300, 58399]`. The [README command](../README.md#server-deployment) handles
  both in the streamed installer. Fix and regression-test these defaults in a
  separate code change.
- **Parser contract (`LOW-13`).** `blocked_packet` must be combined with the
  fail-closed address/ACL checks. IPv4 options are deliberately unsupported;
  the destination predicate alone does not reject every malformed packet.

## Assurance and measurements

Four AI-assisted audits have been performed. **No independent human security
audit or external certification has been completed.** “Level 2” in the harness
names a local scenario set; it is not third-party certification.

The existing seven fuzz targets compile, and CI runs short fuzz sessions.
Stateful migration, epoch synchronization and FEC ordering need broader coverage
and longer campaigns. [BENCHMARKS.md](../BENCHMARKS.md) has no published tunnel
throughput or latency results. Its `bench.sh` command measures a raw netns/veth
baseline; combat QA exercises correctness rather than throughput.

Real VPS and filtering-network validation, including repeated runs and packet
captures, remains open. The final combat result supports the release scenarios
that were run; it does not establish reliability across every environment.

## Size budget and ecosystem scope

The enforced ceilings are **5,200 production / 2,250 test LoC**, with **39 / 3**
lines of headroom. The reduction target is **5,000 / 2,000**; current totals
require at least **161 / 247** lines of savings. Earlier optimization estimates
cannot be reused without measuring the current source.

SOCKS5/HTTP CONNECT, HTTPS/WebSocket transport, a Unix socket API, Prometheus
metrics, a GUI and mobile/FFI integrations remain future work. They are not
included in v3.1.0 and have no assigned release version. See
[Future Features](../ROADMAP.md#future-features) for the consolidated proposals.

## Resolved findings and superseded claims

| Area | v3.1.0 state |
| :--- | :--- |
| `V304-UDP`, `V304-TLS`, `V304-PONG` | Prompt UDP sends, correct TLS length decoding and complete hinted production Pong datagrams |
| `V304-OWNER` | UDP ownership aliases retained/restored across TCP fallback; stale cleanup cannot overwrite a newer owner |
| `V304-FEC` | Both receive paths retry reordered recovery and deliver authenticated current/recovered packets |
| `V304-QUALITY`, `V304-LOSS-PARSER` | FEC-aware recovery window and fractional ping-loss parsing |
| Transcript and server verification | Full-record transcript binding and constant-time PSK-keyed confirmation |
| FEC directionality | Bidirectional XOR-FEC with separate directional keys and salts |
| Header lookup and replay window | Eight-byte key hint and an 8,192-packet replay window |
| Runtime defaults and secret logging | Default-on client routing/kill-switch, explicit CLI opt-out, redacted config `Debug` |
| Lifecycle | SIGINT/SIGTERM handling, undo before `die()`, systemd cleanup hooks and sysctl/DNS rollback paths |
| Supply chain | Mandatory cosign signature/checksum verification; unavailable tarballs stop the installer; no automatic source fallback |
| Formatting and test accounting | rustfmt is enforced; the audit integration test is under the measured crate test tree |

The [changelog](../CHANGELOG.md) records release-by-release changes. The
[audit archive](audits/README.md) preserves the original findings and verdicts
for their reviewed snapshots.
