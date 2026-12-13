# Kestrel v3.2.5 — Technical Debt

Reviewed **2026-12-13**. This register describes current implementation limits
and deferred engineering work. The [release plan](ROADMAP_V325.md) owns the
v3.1.1–v3.2.5 sequence; the [optimization register](../ROADMAP.md),
[protocol specification](../SPEC.md) and
[threat model](../THREAT_MODEL.md) describe the shipped behavior.

Stage 1 introduced **Wire v4**, incompatible with Wire v3 (`v3.1.x`). Stage 4
preserves Wire v4 compatibility with v3.2.0, v3.2.2 and v3.2.4. The
[v3.2.5 verification](VERIFICATION_V325.md) records current checks and budgets.
The [v3.2.4 verification](VERIFICATION_V324.md) records Stage 3.
The [v3.2.2 verification](VERIFICATION_V322.md) records Stage 2.
All seven confirmed V304 P0/P1 findings remain closed; the
[v3.1.0 audit](../AUDIT.md) preserves their original verification history.

## Protocol and authentication

| Limitation | Current mitigation | Remaining work |
| :--- | :--- | :--- |
| Shared stealth PSK (`CRIT-03` trust residual) | PSK-authenticated `client_id`, personal attempt quotas/optional allowlist, two Bloom generations, 45-second rotation and global admission/insertion safeguards | Personal PSKs remain optional future work; a shared-PSK holder can impersonate another ID or exhaust global capacity across allowed IDs |
| Bounded rekey availability | In-band UDP/TCP requests, authenticated `0x09` ACK, identical retries and RTT-adaptive overlap; simultaneous requests favor the client | Beyond 3–30 s overlap, missing every valid ACK still requires reconnect; validate high-RTT WAN behavior |
| Replay membership false positives | Bounded Bloom filter instead of an unbounded per-handshake map | Measure admission behavior under realistic concurrent load; valid fresh handshakes can be sent to the decoy |
| Credential retirement | The old PSK is accepted for 60 seconds under the newly loaded KEM set and allowlist. An established tunnel keeps its session keys. | Distribute changes before expiry and kick sessions that require immediate revocation. A valid credential can reconnect. |

The identifiers above come from historical reviews. “Closed V304 P0/P1” refers
to the seven findings in the [current audit](../AUDIT.md), rather than every
architectural concern in the [archived reports](audits/README.md).

## Traffic shape and observability

- **TLS-shaped custom protocol.** The handshake and TCP application records
  resemble TLS; they do not implement a normal browser TLS session. The
  ServerHello uses a custom hybrid key share and confirmation extension.
- **Bounded random padding.** `wrap_app_data` uses `getrandom` for its body length
  and padding bytes, at most 1440 bytes including the TLS-shaped header. Larger
  frames have less padding headroom, and random padding alone does not establish
  a browser traffic distribution (`LOW-15` deterministic-padding defect closed).
- **Visible UDP key hint.** An eight-byte key hint precedes the masked 17-byte
  header. It enables indexed lookup and can correlate traffic within a key epoch.
  UDP datagrams do not implement QUIC.
- **Timing differences (`B-022`, `LOW-04`).** Authentic and decoy paths include
  phase jitter, but timing indistinguishability is unproven. Partial `0x16`
  timeouts now relay the preserved bytes (`B-022` timeout-close defect closed);
  relay capacity, deadlines and connect failures can still be distinguishable.
- **Bounded decoy relay.** A 64-session semaphore, per-IP limits and deadlines
  constrain resources; load can still cause refusal or visible timing changes.
  Explicitly configured fallback targets are operator-trusted; the public-address
  and DNS-rebinding checks apply to automatic SNI selection.
- **Traffic correlation.** Packet sizes, timing and endpoints remain observable.
  No global traffic-analysis resistance or anonymity guarantee is claimed.
- **Local operator access.** The optional `0600` socket checks UID. A process
  with the daemon UID can inspect addresses and client IDs and invoke management
  commands. A 32-bit `cid_tag` can collide. `kick` refuses ambiguous matches.

## Transport, resources and lifecycle

- **Proxy scope.** The userspace stack accepts up to 64 active connections
  across both listeners and has a 16 MiB stack memory budget. This excludes
  application buffers, Tokio and host sockets. An idle user can occupy a slot.
  A fresh assignment resets the old flows. A UDP association uses a single
  client endpoint, and SOCKS fragmentation and BIND are unsupported.
- **Name resolution.** A/AAAA requests use the configured IP resolver on UDP
  port 53 through Wire v4. Truncated answers are rejected. There is no TCP DNS
  retry, DNSSEC validation, parallel address racing or host resolver fallback.
  Applications must send names to the proxy to avoid local DNS queries.
- **Deployment.** The OpenWrt archive is manually installed. The MIPS32r2
  profile needs a nightly standard library and the toolchain's `libatomic`.
  QEMU checks startup and key generation. Router throughput, memory and
  firewall4 behavior still require device testing.
- **IPv6 deployment validation.** IPv4 and bracketed IPv6 outer endpoints,
  family-correct UDP pools/rebinds, original-gateway `/128` exclusions and IPv6
  kill-switch allowances, including bounded neighbor discovery, are implemented
  (`MED-12` closed). Host resolver, RA
  and gateway behavior still depend on the deployment environment.
- **Quality estimation.** `QualityMonitor` now measures gaps in authenticated
  inbound sequences and checks liveness with probes. The asymmetric traffic
  regression passed and all six UDP downloads stayed on UDP. WAN validation
  remains open.
- **Owner/timing stress.** The production reader regression covers UDP ownership,
  changed ports, IPv4/IPv6, a second client and stale cleanup. Longer stress
  runs combining delayed FEC, repeated failover and concurrent ownership changes
  remain useful. The two zero-failure v3.2.4 combat runs cover the local harness.
- **Aggregate peer resources.** FEC now enforces independent limits of 16 groups
  and 256 KiB of retained payload per peer; TCP record bodies are capped at
  16,384 bytes before allocation. These do not bound all per-peer metadata,
  queued packets or total memory across connections. Measure aggregate memory
  with many peers.
- **Pool occupancy.** `/16` permits 65,533 leases. A near-full cyclic search
  may visit every host and migration needs a temporary free lease. The
  `status` command reports occupancy. The 180-second idle reaper runs every
  30 seconds. Load tests with thousands of simultaneous peers remain open.
- **Prefix configuration.** Wire v4 carries addresses without a prefix length.
  A custom CIDR must also be configured in the client TOML. The standard `/24`
  supports the original URI workflow and older clients.
- **First UDP reply.** The server confirms a new UDP address with two
  authenticated data packets within five seconds or an authenticated probe.
  The [Stage 3 mixed-version checks](VERIFICATION_V324.md) lost the first
  ping reply after startup on every pair, including the v3.2.2 control pair.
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

All **11 fuzz targets compile**. The four additions cover migration binding,
rekey state transitions, FEC ordering/eviction and replay quotas/generations.
CI runs short fuzz sessions. Longer campaigns remain open. Compatible Miri tests
passed **15/15**. `cargo geiger` was unavailable in the v3.2.2 environment, so
dependency unsafe-code reporting remains open. [BENCHMARKS.md](../BENCHMARKS.md)
publishes repeated throughput, RTT, CPU and FEC measurements for direct and
tunneled netns/veth profiles. Combat QA checks correctness.

Real VPS and filtering-network validation, including repeated runs and packet
captures, remains open. The final combat result supports the release scenarios
that were run; it does not establish reliability across every environment.

## Size budget and ecosystem scope

The unchanged script ceilings remain **5,200 production / 2,250 test LoC**.
The measured totals of **5,180 / 2,238** meet the Stage 4 limits of **5,180 / 2,240**.
The [verification](VERIFICATION_V325.md) records totals and headroom. Future
changes must budget implementation and meaningful regressions without raising
the script limits.

HTTPS/WebSocket transport, a GUI and mobile/FFI integrations remain future work.
The [release plan](ROADMAP_V325.md) also calls for field validation and an independent audit. See
[Future Features](../ROADMAP.md#future-features) for the wider proposal register.

## Resolved findings and superseded claims

| Area | v3.2.5 state |
| :--- | :--- |
| Rootless client | SOCKS5 CONNECT, UDP ASSOCIATE and HTTP CONNECT use assigned IPv4/IPv6 addresses, destination ACLs and tunneled DNS without client TUN or system commands |
| Deployment | Non-root Docker runtime, Linux Compose example and OpenWrt cross-builds for three architectures |
| Prefix lookup and socket setup | Allocation-free address bit iterator, shared UDP bind and rebind code, unified split-route installation and deletion |
| `MED-10` | One-second ring buckets reclaim relay records in amortized O(1), with exact 8/10 s per-IP checks, 8192 tracked IPs and 64 global permits. Probe quotas expire on access inside each peer. |
| Fixed `10.0.0.2..254` pool | `tunnel_cidr` selects `/16` through `/24`. Paired IPv4/IPv6 leases exclude the server, network and broadcast. All 1021 `/22` leases and wraparound are tested. |
| Control plane and observability | Optional Unix socket, `status`, `peers`, `kick`, live `rotate` or `SIGHUP`, Prometheus `metrics` and `--log-json` with redacted identifiers |
| `OPT-T13`, `OPT-T16`, `OPT-X4` | Borrowed receive slices and FEC parity, reusable server buffers and safe `recvmmsg`/`sendmmsg` batching |
| Asymmetric traffic | Adaptive `QualityMonitor` and pacing based on bytes sent over an active interval |
| Performance and verification | [Five measured profiles](../BENCHMARKS.md#results), stateful fuzz coverage expanded from 7 to 11 targets, mixed Wire v4 combat passed in both directions |
| `TRP-07` migration | Both IDs and sequence in new-session AAD; active old-master proof checked in constant time; CGNAT theft rejected and source-IP change accepted |
| `HIGH-05` residual / `MED-11` | TLS-wrapped in-band TCP rekey, authenticated ACKs, RTT-based retry/overlap, current/grace hint indexing and epoch zeroization |
| `CRIT-03` admission isolation | Personal `client_id` quotas with an optional allowlist and global safeguards; shared-PSK impersonation remains above |
| `LOW-15` / `B-022` / `LOW-04` timeout path | Random MTU-bounded padding; incomplete TLS read deadlines forward the prefix to `fallback()` |
| `MED-12` outer IPv6 | Bracketed URI/config endpoints, IPv6 UDP pool/rebind, `/128` original-gateway exception, matching kill-switch/cleanup and hop-limit-255 neighbor discovery |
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
| Standalone installation | Built-in v3.2.5 default, URI-compatible `[58300, 58399]`, shell regression in CI |
| Config permissions and subprocesses | Exact `0600`, effective UID/root ownership, symlink rejection, bounded blocking executor and synchronous rollback |

The [changelog](../CHANGELOG.md) records release-by-release changes. The
[audit archive](audits/README.md) preserves the original findings and verdicts
for their reviewed snapshots.
