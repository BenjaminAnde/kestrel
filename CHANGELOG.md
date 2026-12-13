# Changelog

All notable changes to Kestrel are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v3.0.0.html).

Current release verification is in [VERIFICATION.md](docs/VERIFICATION.md).
The release and security reviews are consolidated in [AUDIT.md](AUDIT.md).
Older entries describe their historical snapshots and may include plans or
findings revised by later reviews.

## [Unreleased]

## [3.2.6] - 2026-12-13

Wire v4 remains compatible with v3.2.0–v3.2.5. The Kestrel-v4 labels and wire
formats are unchanged.

### Fixed

- Cap registered peers at 1,024 before allocating transport/FEC state and phase
  server maintenance across eight ticks.
- Ignore replayed packets when deciding to reconnect the client and ignore replayed
  TCP rekey controls without dropping the peer. Expired pending epochs recover.
- Zeroize intermediate directional and post-quantum key material and the client
  PSK on drop.
- Keep forwarding and signal handling active while retrying a connection.
  Both binaries now support `--version`.
- Preserve the Wire v4 ClientHello tag. The full transcript binds `ek_id`.
  Including it in the initial tag is deferred to Wire v5.
- Restore zero data flags on FEC recovery in both directions. Reject nonzero
  data flags, IPv6 next-header values 0/43/44/60, forbidden IPv4-compatible
  destinations and external proxy binds without explicit opt-in.
- Open configs once with `O_NOFOLLOW` and check the open file before reading.
  Validate installer PSKs, require matching UID/GID on the control socket, read
  complete SOCKS5 replies, and retain both architecture-specific provenance files.
- Keep netns namespaces alive for interactive/manual checks and report the second
  client's assigned address directly from its TUN interface.

## [3.2.5] - 2026-12-13

Wire v4 remains compatible with v3.2.0, v3.2.2 and v3.2.4 in both roles.

### Added

- Rootless `kestrel` with `--socks5-listen` and `--http-connect-listen` or
  equivalent TOML fields. IPv4, IPv6, tunneled A/AAAA queries, SOCKS5 CONNECT
  and UDP ASSOCIATE, HTTP/1.1 CONNECT and a shared 64-connection limit.
- A subprocess regression over the encrypted transport and a separate Linux
  namespace test for mixed peers, proxy traffic and reconnect.
- Non-root Docker and Compose deployment and static OpenWrt tarballs for
  x86_64, AArch64 and little-endian MIPS32r2.

### Changed

- Prefix lookup now walks address bits without allocating a vector. UDP socket
  setup is shared by client, server and rebind. TUN route installation and
  cleanup share one set of split routes.
- The installer pins v3.2.5. The audit package includes versioned sources,
  a normalized CycloneDX SBOM, test inventory and strict check results.

## [3.2.4] - 2026-12-13

Wire v4 preserves the v3.2.0 and v3.2.2 handshake, assignment and transport
formats. The default client network remains `10.0.0.0/24`.

### Added

- Optional `control_socket` for local `status`, `peers`, `kick`, `rotate` and
  `metrics`. The socket uses mode `0600` and checks the caller's UID. Kicking a
  peer also releases its fallback aliases, dynamic routes and header hints.
- Live reload of the primary KEM seed, `rotation_keys`, `stealth_psk` and
  `client_quotas` via `SIGHUP` or `rotate`. The previous PSK has a 60-second
  overlap. Sessions, replay state and admission accounting survive reloads.
- Prometheus text metrics for peers, handshakes, relays, bytes, FEC and failover.
  `kestreld --log-json` uses fixed event names and hashed `cid_tag` values.
- The server systemd unit creates `/run/kestrel` under `ProtectSystem=strict`
  and maps `systemctl reload kestreld.service` to `SIGHUP`.

### Changed

- `tunnel_cidr` supports IPv4 `/24` through `/16` with a rotating address cursor,
  paired IPv6 suffixes, prefix-aware TUN setup and explicit client validation.
- `MED-10` uses bounded time buckets for per-IP relay expiry. Probe counters
  live with their peers. Server dispatch releases handshake permits on assignment.
- Updated the workspace, fuzz package and standalone installer to `3.2.4`.

## [3.2.2] - 2026-12-13

**Wire v4 remains compatible with v3.2.0.** Upgrading from Wire v3 (`v3.1.x`)
requires updating both endpoints.

### Performance and transport

- Borrow received ciphertext (`OPT-T13`) and stored FEC parity (`OPT-T16`),
  and reuse server receive buffers (`OPT-X4`).
- Add safe batched UDP receive/send (`recvmmsg`/`sendmmsg`) without `unsafe`.
- Use authenticated sequence gaps and probes in `QualityMonitor` for asymmetric
  traffic. Sample bytes over an active interval so sparse ACKs do not throttle
  downloads. Count recovered FEC packets after successful AEAD verification.
- Publish reproducible local netns/veth throughput, p50/p95 RTT, aggregate CPU
  and FEC recovery results in [BENCHMARKS.md](BENCHMARKS.md).

### Verification

- Expand from 7 to **11 fuzz targets** with `fuzz_migration_binding`,
  `fuzz_rekey_state_machine`, `fuzz_fec_order` and `fuzz_bloom_replay`.
- **109 workspace tests passed**. Compatible Miri checks passed **15/15**.
  `cargo geiger` was not installed in the verification environment.
- Record Stage 2 at **4815 production / 2199 test LoC**, within **≤ 5100 / ≤ 2200**.
  Both v3.2.0/v3.2.2 client-server combinations passed Wire v4 combat checks.
- Set the workspace, fuzz package and installer default to `3.2.2`. The release
  workflow now schedules all 11 fuzz targets.

## [3.2.0] - 2026-12-13

**Wire v4 is incompatible with Wire v3 (`v3.1.x`). Upgrade clients and servers
together.** The versioned identity extension and v4 KDF labels reject legacy
peers; there is no downgrade negotiation.

### Fixed

- `TRP-07`: migration authenticates new-session AEAD with AAD
  `old_conn_id || new_conn_id || seq`, then verifies a constant-time
  `BLAKE3-keyed(old_master, "Kestrel-v4/migrate" || old_conn_id || new_conn_id || seq)[0..16]`
  proof against an active old session younger than 180 seconds. The clear old ID
  precedes ciphertext; the encrypted body is `old_conn_id || proof`.
  Source-IP equality no longer authorizes migration: shared-NAT theft is rejected
  and legitimate source-IP changes work.
- `HIGH-05` residual / `MED-11`: both peers rekey within TLS-shaped `0x17` records
  during TCP fallback. UDP and TCP share authenticated `0x09` ACK handling,
  identical request retries, RTT-adaptive overlap, grace-key lookup and cleanup.
  Colliding requests converge on the client's proposal; old FEC cannot enter a
  new epoch. Retired epoch keys and rekey seed buffers are zeroized.
- `CRIT-03` admission isolation: PSK-authenticated four-byte `client_id`, optional
  URI/TOML identity, personal handshake budgets and optional server allowlists,
  with global admission/Bloom safeguards. Exhausting A's quota leaves B available
  below the global limit. Shared-PSK holders can still impersonate other IDs;
  independent personal PSKs remain future work.
- `LOW-15`: `wrap_app_data` uses `getrandom` for padding length and bytes within
  the 1440-byte record ceiling, returning errors for oversize frames or RNG failure.
- `B-022` / `LOW-04`: incomplete TLS record read timeouts relay the already-read
  header and body prefix through the decoy fallback.
- `MED-12`: IPv6 outer endpoints work in bracketed URI/config syntax, UDP pools
  and rebinds, original-gateway `/128` route exceptions, kill-switch allowances
  and cleanup. The IPv6 kill-switch permits neighbor solicitation/advertisement
  with hop limit 255 and code 0 so cache expiry does not block the endpoint.

### Changed

- Workspace/local/fuzz manifests, both lockfiles and the standalone installer
  default now use `3.2.0`; configuration examples include identities and quotas.
- Deduplicate transport, relay, routing and crypto test setup while retaining
  baseline coverage; replace obsolete TCP-rekey deferral and timeout-close
  expectations with the Wire v4 behavior.
- Synchronize the specification, threat model, technical debt and README;
  [verification](docs/VERIFICATION.md#v320) records final tests, LoC and combat QA.

## [3.1.1] - 2026-12-13

Wire v3 remains compatible with v3.1.0: handshake records, frame headers, KDF
labels, directional keys and AEAD AAD are unchanged.

### Fixed

- The standalone installer uses a built-in `VERSION_DEFAULT=v3.1.1` and the
  URI-compatible UDP range `[58300, 58399]`; it runs without `Cargo.toml`.
- FEC retains at most 16 groups and 256 KiB of payload per peer, evicting older
  unfinished groups before allocation and releasing confirmed recovery buffers.
- TCP readers reject record bodies over 16,384 bytes before allocation.
- TUN ingress/egress and ACL parsing reject unsupported IPv4 options (`IHL != 5`)
  and truncated headers; `blocked_packet` now fails closed (`LOW-13`).
- `ip`, `nft`, `sysctl` and `resolvectl` run through `spawn_blocking` with an
  eight-second hard process-group timeout. Drop and panic rollback remain
  synchronous and tolerate command failures. GNU coreutils `timeout` is required.
- Failed, timed-out or cancelled TCP migration writes close the unsplit stream
  before installing fallback state (`CON-11`). UDP socket pools reject port
  overflow and empty pools (`LOW-14`).
- Unix config loading rejects symlinks, non-regular files, modes other than
  `0600`, and owners other than the effective UID or root.

### Changed

- Shared UDP framing, handshake parsing, prefix handling, interface setup and
  table-driven fixtures reduce production and test code. Phase A passed all
  original 94 tests at **4897 production / 1949 test LoC** before behavior fixes.
- Regression coverage includes FEC eviction/accounting, TCP allocation bounds,
  failover cancellation, socket overflow, malformed TUN packets, config modes,
  bounded subprocesses and standalone installation. CI runs the installer test.
- Both workspace and fuzz lockfiles track version `3.1.1`; the fuzz lockfile
  is included in source control and CI compiles all seven targets with `--locked`.

### Validation

- **4925 production / 1999 test LoC**, meeting Stage 0's **≤ 4980 / ≤ 2000**
  targets and the unchanged default **5200 / 2250** gates; **99 tests passed**.
- Formatting, Clippy, audit, deny, seven locked fuzz builds, ShellCheck, release
  binaries and both shell regressions passed. `cargo deny` only reports two
  unused license allowances.
- Release binaries passed netns/veth combat QA with **`FAIL_COUNT=0`**, exit 0.
  The [verification record](docs/VERIFICATION.md#v311) records scenario results
  and the harness's hopping, loopback and ServerHello coverage limits.

## [3.1.0] - 2026-12-13

Closes all seven confirmed P0/P1 findings from the [current audit](AUDIT.md)
(formerly `AUDIT_v304.md`) across eight
commits (`aa042d9` through `a9220d3`): seven behavior fixes and one test-setup
compaction. Wire v3 is retained; the `0600` config requirement introduced in
v3.0.3 still applies.

Final recorded checks: **5161 / 5200 production LoC**, **2247 / 2250 test LoC**,
**94 tests passed**, combat **`FAIL_COUNT=0`**, exit 0. Shared replay admission,
in-band TCP rekey and migration ownership remain limited as described in
[TECH_DEBT.md](docs/TECH_DEBT.md); they are not included among the seven closed
V304 findings.

### Fixed

- **V304-UDP** (`aa042d9`): a successful UDP send no longer starts a three-second
  backoff before the next packet. The regression verifies prompt transmission and
  server-side delivery of both datagrams.
- **V304-TLS** (`d73e018`): decode the TLS record length at bytes `3..5`, preserving
  MTU application frames on TCP fallback. The regression covers empty frames,
  the old failure boundary, 1340–1400-byte frames, and truncated records.
- **V304-PONG** (`7a212ea`): `build_probe_reply` includes the public key hint on the
  production Pong path. The regression checks the hint and authenticates the
  returned datagram directly; `reply_probe` sends the same complete datagram.
- **V304-OWNER** (`a5f3a88`): preserve the UDP cid as an IPv4/IPv6 alias during TCP
  migration and return ownership when the TCP reader finishes. Release the
  temporary TCP address, protect newer owners from stale cleanup, and bind
  the UDP return address to authenticated probes after a port change.
- **V304-FEC** (`4ec7527`): late data retries recovery after reordered parity. Both
  receive paths deliver the current and recovered packets, and confirm a
  group only after the reconstructed data passes AEAD. Parity without
  recovery stays on the FEC path; uplink sends data before its parity.
- **V304-QUALITY** (`cc2ca0a`): evaluate loss after a two-second recovery window
  and keep unfinished FEC groups across its boundary. Preserve silence detection during
  continuous sends, react immediately to local UDP blocking, and poll the
  monitor on every client tick. One-way keepalives do not count as lost replies.
- **V304-LOSS-PARSER** (`a9220d3`): preserve fractional ping loss in combat results
  instead of replacing values such as `14.5%` with `100%`. Pin the FEC ping locale and
  cover integer, fractional, missing and repeated summaries in a script test.

### Changed

- **Test setup compaction** (`2e17d3c`): deduplicate the handshake setup of the
  two transport failover regressions. Preserve all ten assertions and free 42
  test lines for FEC/failback checks.
- Compact repeated socket and TCP handshake setup to fit the production
  failback regression without removing assertions or raising LoC ceilings.
- Compact TCP reader and socket setup for QualityMonitor regressions while
  retaining assertions and the existing `5200/2250` limits.
- Remove temporary Pong/probe console diagnostics and synchronize manifests,
  installer defaults and release documentation with v3.1.0.
- Consolidate the current and historical reports in `AUDIT.md`, and merge the
  optimization and feature proposals into
  [ROADMAP.md](ROADMAP.md). Rework the README and align current documentation
  with the release metrics and implementation limits.
- Document a server deployment command that handles the installer's standalone
  version lookup and aligns its UDP range with URI clients; the script itself
  retains these limitations.

## [3.0.3] - 2026-12-11

Third audit pass (P0 wave); see the historical section of [AUDIT.md](AUDIT.md).

### ⚠️ BREAKING CHANGE

v3.0.3 enforces `0600` permissions for both config files at startup
(`check_config_mode`). Files copied from older releases with `0644`/`0700`
will be rejected with `config must be 0600`. Before starting v3.0.3:

```bash
sudo chmod 600 /etc/kestrel/server.toml
sudo chmod 600 /etc/kestrel/client.toml   # if you use a config file
```

The installer already writes configs under `umask 077`; only manual setups and
upgrades from v3.0.2 need this step.

**Wire compatibility:** the migration `0x4D` AAD changed from
`old_cid || new_cid || seq` back to `new_cid || seq` (SPEC §6). v3.0.2 and
v3.0.3 peers MUST NOT interoperate; upgrade both ends together.

### Fixed

- **CRIT-01:** migration `0x4D` AAD is `new_conn_id || seq` again; the server
  reads `old_conn_id` from the decrypted payload, not from the ciphertext.

- **CRIT-02:** client resyncs `(conn_id, AllowedIps)` at the top of every loop
  iteration, so downlink packets are accepted after reconnect/failover.
- **HIGH-04:** server confirms a FEC group only after successful recovery;
  uplink FEC now restores a single lost packet.
- **HIGH-05 (partial):** TCP fallback never writes a raw `0x52` frame; rekey is
  deferred until the client returns to UDP. A forced reconnect from the TCP
  path dropped the TUN and broke the failover scenario, so it was removed.
  Full in-band TCP rekey remains deferred beyond v3.1.0 (see
  [TECH_DEBT.md](docs/TECH_DEBT.md)).
- **MED-08:** server-initiated rekey reindexes the old header hint instead of
  accumulating a stale `key_index` entry per epoch.
- **HIGH-06:** `ServerConfig`, `ClientConfig`, `RotationKeyConfig` and
  `StealthConfig` now have manual `Debug` impls that redact PSK/KEM seeds.
- **HIGH-07:** `install.sh` derives its default version from `Cargo.toml`
  (fallback for standalone `curl | bash`), README one-liner updated and CI
  checks installer/README versions against the workspace manifest.
- **MED-09:** migration no longer rejects peers sharing a public IP (CGNAT or
  stale reaper entries); the old `AllowedIps` owner is removed on adoption.
- **CRIT-03 (partial):** the 45 s Bloom generation is capped at 2048 replay
  insertions; over-budget inserts fail closed to the decoy, increment
  `BLOOM_REJECTED_TOTAL` and penalise the source to 1 handshake / 60 s.
  Per-client replay keys remain a proposed future wire change (see
  [TECH_DEBT.md](docs/TECH_DEBT.md)).

### PoC → permanent regressions

| PoC | Regression test |
| :-- | :-- |
| PoC-1 | `migration_with_distinct_cids_works` |
| PoC-2 | `server_fec_recovers_one_lost_packet` |
| PoC-3 | `config_debug_does_not_leak_secrets` |
| PoC-4 | `bloom_budget_prevents_saturation` |
| PoC-5 | `rekey_in_tcp_is_deferred` |
| PoC-6 | `reconnect_downlink_accepted` |
| PoC-7 | `server_rekey_reindex_hint` |

## [3.0.2] - 2026-12-10

Second historical security-audit pass: P0 blockers and P1 hardening,
plus data-plane optimization.

### Fixed

- **HIGH-01 residual:** `kestreld::die()` now calls `run_panic_undo()` before
  `process::exit`, so a failed `TcpListener::bind()` after `apply_server()`
  no longer leaks forwarding/nft rules.
- **HIGH-07 residual:** a 2 s grace epoch (`OldEpoch`) retains the previous
  session and FEC receive keys so in-flight packets sealed before a rekey
  can still be opened.
- **CRIT-01:** server-initiated rekey now advertises the old `hdr_key` hint.
- **HIGH-01:** downlink FEC recovery uses the reconstructed packet sequence for
  AEAD.
- **HIGH-02:** IPv4 packets with IHL != 5 are rejected by `extract_addrs`.
- **HIGH-03:** `auto_route` defaults to true; opt-out requires `--no-auto-route`.
- **HIGH-04:** `sysctl -q` values are parsed before being saved for rollback.
- **HIGH-05:** migration cannot adopt a peer behind a shared source IP, and
  `migrate_aad` binds `old_cid`.
- **HIGH-06:** Bloom replay filter uses independent word/bit indices (16 384 bits).
- **MED-01…MED-08:** address-change confirmation, handshake timeouts, server
  cleanup hook, `/32` + DNS rollback, server-IP-safe allocation, stale hint
  cleanup, reconnect triggers and TCP/FEC memory limits.

### Changed

- Safe cleanup and test deduplication; the root `tests/audit_v301.rs` moved to
  `crates/kestrel-cli/tests/` so `check_loc.sh` counts it honestly.
- Enabled `zeroize` features for `aes-gcm` and `chacha20poly1305`, matching the
  key-wiping guarantee in the docs.
- Data plane: stack-based AEAD tags, stack-based data AAD, borrowed ciphertext
  on receive, single-allocation downlink datagrams, cached `hdr_hint` and a
  shared `KeyMaterial` constructor. No allocation or hash on the hot path where
  it can be avoided.

## [3.0.1] - 2026-12-10

Audit-response release: all CRITICAL, HIGH and MEDIUM findings from
the historical security-audit findings were considered addressed at this
snapshot; later reviews refined those statuses. See `git log v3.0.0..v3.0.1` for per-finding
commits.

### Fixed

- **CRIT-01:** FEC keys and salts are now derived per direction
  (`fec-c2s`/`fec-s2c`); nonce reuse between the two directions is impossible.
- **HIGH-01:** panic hook and explicit undo on `die()`, plus a systemd
  `ExecStopPost` / `--cleanup-tun` rollback path for `SIGKILL`/OOM.
- **HIGH-02:** read-only replay check and per-IP handshake budget before
  ML-KEM decapsulation.
- **HIGH-03:** IPv6 route errors are fatal; `accept_ra` is frozen and an
  `inet kestrel_kill` output rule blocks non-tunnel egress.
- **HIGH-04:** reconnect with exponential backoff after TCP fallback death,
  replay/AEAD errors or sustained loss.
- **HIGH-05:** server-assigned tunnel addresses are validated against
  `10.0.0.2..254` and `fd00:6b65:7374::/64`.
- **HIGH-06:** destination ACL blocks CGNAT, benchmark, AMT, `0/8`, multicast
  and reserved IPv4/IPv6 ranges.
- **HIGH-07:** rekey datagrams are retransmitted 3× (100/200/400 ms).
- **HIGH-08 / MED-09:** transport locks are not held across long I/O;
  `addr_of` is resolved before `match` scrutinees.
- **HIGH-09:** installer refuses unpinned source fallback.
- **MED-01..MED-10:** client-side downlink ACL, DNS pinning, 8-byte
  `key_hint`, FEC group cap/pruning, AEAD outside the global peer lock, IP
  reuse on migration, masked config debug + 0600 checks, server-assigned IP
  required, lock scope cleanup, and `fuzz/Cargo.lock` removal.
- **LOW-01..LOW-06:** checked `u16` conversions, test-only replay helper,
  fallible FEC cipher derivation, refreshed security/provenance metadata,
  strict `cargo deny` policy and a real iperf3/netem benchmark.

### Added

- Four fuzz targets (FEC, rekey, wire frames, ACL) and integration
  regressions for invalid assign IPs, rekey loss, reconnect and the
  CGNAT canary.

## [3.0.0] - 2026-12-09

Wire v3 release (wave 1 of the strategic audit roadmap).

### Added

- Full-transcript binding and constant-time ServerHello `confirm` verification.
- Session rekey epochs with masked `0x52` control frames and zeroizing `Cipher`.
- Time-bounded KEM key rotation (`KemKeySet`, `0x4B45` key id, `kestrel rotate`).
- Split LoC budget: 5,000 production lines + 2,000 test lines.
- Two-generation Bloom replay filter, URI SNI/mbps validation.
- `THREAT_MODEL.md`, audit package script, cosign installer verification,
  CycloneDX SBOM and provenance artifacts, shellcheck CI gate.

### Changed

- KDF labels moved from `Kestrel-v1*` to `Kestrel-v2*`; v1.1.x peers are not
  interoperable with v3.0.0 peers.

## [1.1.4] - 2026-12-06

First public release.

### Added

- Hybrid `X25519 + ML-KEM-768` handshake inside a Chrome-shaped TLS 1.3 ClientHello.
- REALITY-style decoy fallback to the probed SNI.
- Stealth tag with replay cache.
- Masked 17-byte UDP header, BLAKE3 port hopping and XOR-FEC (8+1).
- TCP failover with automatic probe back to UDP.
- IPv4/IPv6 dual stack and `--auto-route` with rollback on exit.
- One-line server installer and `kestrel://` connection URIs.

[Unreleased]: https://github.com/BenjaminAnde/kestrel/compare/v3.2.6...HEAD
[3.2.6]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.6
[3.2.5]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.5
[3.2.4]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.4
[3.2.2]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.2
[3.2.0]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.2.0
[3.1.1]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.1.1
[3.1.0]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.1.0
[3.0.3]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.0.3
[3.0.2]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.0.2
[3.0.1]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.0.1
[3.0.0]: https://github.com/BenjaminAnde/kestrel/releases/tag/v3.0.0
[1.1.4]: https://github.com/BenjaminAnde/kestrel/releases/tag/v1.1.4
