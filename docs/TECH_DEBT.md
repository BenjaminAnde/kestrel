# Kestrel v3.1.1 — Technical Debt

Reviewed **2026-12-13**. This register describes current implementation limits
and deferred engineering work. The [release plan](ROADMAP_V325.md) owns the
v3.1.1–v3.2.5 sequence; the [optimization register](../ROADMAP.md),
[protocol specification](../SPEC.md) and
[threat model](../THREAT_MODEL.md) describe the shipped behavior.

Stage 0 reduces the implementation to **4925 / 5200 production LoC** and
**1999 / 2250 test LoC**, within its stricter **4980 / 2000** acceptance budget.
Phase A passed all original **94 tests** at **4897 / 1949 LoC** before behavior
fixes. Current checks are recorded in the [v3.1.1 verification](VERIFICATION_V311.md).
All seven confirmed V304 P0/P1 findings remain closed; the
[v3.1.0 audit](../AUDIT.md) preserves their original verification history.

## Protocol and authentication

| Limitation | Current mitigation | Remaining work |
| :--- | :--- | :--- |
| Shared stealth PSK and replay budget (`CRIT-03` residual) | Two 16,384-bit Bloom generations, 45-second rotation, 2,048 insertions per generation; exhaustion fails closed to the decoy and penalizes the source | Isolate clients so a distributed authenticated load cannot exhaust the shared admission budget; evaluate per-client credentials |
| TCP fallback rekey (`HIGH-05` residual) | The client defers rekey while on TCP and performs it after returning to UDP | Add authenticated in-band TCP rekey, epoch handling and hint updates in Wire v4 |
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
- **Owner/timing stress.** The production reader regression covers UDP ownership,
  changed ports, IPv4/IPv6, a second client and stale cleanup. Longer stress
  runs combining delayed FEC, repeated failover and concurrent ownership changes
  remain useful; the final zero-failure combat run is a single release result.
- **Aggregate peer resources.** FEC now enforces independent limits of 16 groups
  and 256 KiB of retained payload per peer; TCP record bodies are capped at
  16,384 bytes before allocation. These do not bound all per-peer metadata,
  queued packets or total memory across connections. Measure aggregate memory
  with many peers.
- **Admission bookkeeping (`MED-10`).** Per-IP limiter maps use retain scans;
  bucketed expiry and explicit global admission accounting remain candidates.
- **Peer capacity.** The default address pool is `10.0.0.2..254`, excluding the
  server's own address, with a 180-second idle reaper. Operators need explicit
  capacity accounting before scaling beyond a small server.
- **Socket scheduling (`B-021`).** Data and probes use the primary UDP socket;
  the pool's active index is not a promise of multipath scheduling. Empty pools
  and fixed-bind ranges that overflow port 65535 are rejected (`LOW-14` closed).
- **OS cleanup.** Normal signal exits, panic hooks and explicit error exits
  invoke rollback. `SIGKILL`/OOM requires the external cleanup command or systemd
  `ExecStopPost`; cleanup must be exercised in the deployment environment.
- **Command runtime dependency.** `ip`, `nft`, `sysctl` and `resolvectl` execute
  through `spawn_blocking` under GNU coreutils `timeout --signal=KILL 8s`.
  Synchronous Drop/panic rollback also has an eight-second deadline per command;
  multiple undo operations can add up to a longer shutdown.
- **Config path races.** Unix loading rejects symlinks, non-regular files,
  modes other than `0600`, and owners other than the effective UID or root.
  Metadata validation and reading remain separate operations: protect parent
  directories against replacement by other users.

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

The enforced ceilings remain **5,200 production / 2,250 test LoC**, with
**275 / 251** lines of headroom. Stage 0's stricter **4,980 / 2,000** budget has
**55 / 1** lines of headroom. Current totals save **236 production / 248 test**
lines against v3.1.0 while adding five regression tests. Further changes must
account for the small remaining Stage 0 test budget.

SOCKS5/HTTP CONNECT, HTTPS/WebSocket transport, a Unix socket API, Prometheus
metrics, a GUI and mobile/FFI integrations remain future work. They are not
included in v3.1.1. The [release plan](ROADMAP_V325.md) schedules the core
protocol, control-plane and ecosystem work; see
[Future Features](../ROADMAP.md#future-features) for the wider proposal register.

## Resolved findings and superseded claims

| Area | v3.1.1 state |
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
| `LOW-13` TUN contract | `validate_tun_packet` shares fail-closed header parsing with ACL checks; both TUN directions reject options and short headers |
| `CON-11` failover cancellation | Migration owns the unsplit stream until the complete frame is written; error, timeout or cancellation closes both directions |
| `LOW-14` socket overflow | Empty pools and overflowing fixed-port ranges fail before socket allocation; ephemeral binds remain distinct |
| FEC/TCP allocation bounds | 256 KiB retained FEC payload plus 16-group cap per peer; record bodies over 16,384 bytes rejected before allocation |
| Standalone installation | Built-in v3.1.1 default, URI-compatible `[58300, 58399]`, shell regression in CI |
| Config permissions and subprocesses | Exact `0600`, effective UID/root ownership, symlink rejection, bounded blocking executor and synchronous rollback |

The [changelog](../CHANGELOG.md) records release-by-release changes. The
[audit archive](audits/README.md) preserves the original findings and verdicts
for their reviewed snapshots.
