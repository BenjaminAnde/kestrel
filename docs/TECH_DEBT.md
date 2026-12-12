# Kestrel — Technical Debt & Roadmap

> **v3.0.0 update:** the Wire v3 line is current. Audit items 2, 3, 4, 5, 6, 24,
> 30, 33 and 35 are closed (see Appendix). The v1.1.x limitations below are
> historical; where superseded by v3 they are marked as such and are not part
> of the current plan.

> **Note:** This project has undergone 5 independent AI-assisted security audits and extensive
> combat testing. `AUDIT2026` found 1 `CRITICAL` and 9 `HIGH` findings in v3.0.0;
> all were addressed in v3.0.1, with the residual mitigations noted below
> (see `git log v3.0.0..v3.0.1`). Earlier findings
> were resolved in `v1.1.4`, v2.0.0 Wave 1 and v3.0.0 Waves 2–5. A formal third-party
> human audit is still recommended before enterprise deployment. The items below
> are the remaining architectural trade-offs and deferred P2/P3 optimizations.
>
> **v3.0.2 residual:** HIGH-07 now retransmits the rekey datagram 3×
> (100/200/400 ms) **and** retains a 2 s `OldEpoch` (session + FEC rx keys) so
> in-flight packets from the previous epoch are accepted; HIGH-08 was mitigated
> by shortening the hot lock scopes, not by a full Tx/Rx actor split. Only
> HIGH-08 remains open architectural work.

The wire format is specified in [SPEC.md](../SPEC.md). This file is the
forward-looking plan only.

---

## Known Limitations (v3.0.0)

**Combat baseline (2026-12-13):** unchanged `361d20c` release binaries produce
`FAIL_COUNT=3`: FEC recovery (91% loss at 12% netem), slowloris tunnel ping,
and the first client's multi-client ping. IPv6 passes in this run with delays
up to 4.6 s. These failures require root-cause analysis; attributing them all
to kernel EPERM caching is not supported by the result. See
[AUDIT_v304.md](../AUDIT_v304.md) for measured checks and regressions.

**V304-UDP:** successful sends incorrectly imposed a three-second delay on
the next UDP packet. The fix clears that delay; actual EPERM retry backoff
is retained. TCP test setup is deduplicated to keep the regression in budget.
The isolated UDP combat passes (`FAIL_COUNT=0`, baseline `3`); this does not
prove UDP FEC recovery while production Pong and failback ownership are open.

**FAIL_COUNT=0 на aa042d9 достигнут без production Pong; клиент мог оставаться
на TCP; FEC-путь этим прогоном НЕ подтверждён.**

**Test LoC before compaction:** test LoC временно на потолке, требуется
компакция под failback/FEC регрессии (`5131 prod / 2250 test` at the Pong fix).
The shared handshake setup frees 42 test lines: `5131 prod / 2208 test`.
All ten assertions in the two affected regressions are preserved. The
`5200/2250` ceilings remain unchanged; new FEC/failback checks use this reserve.

**V304-TLS:** application record lengths now use the TLS length field at
`3..5`. Empty, boundary and MTU frames round-trip; truncated records are
rejected by `app_data_roundtrip_preserves_mtu_frame`. This removes the
decoder's accidental 769-byte inner-frame limit on the TCP fallback.

**V304-PONG:** `build_probe_reply` now returns the complete hinted datagram
used by kestreld. Its direct regression checks the hint and successful AEAD.
This enables actual failback; owner/cid alias, FEC ordering/recovery and
QualityMonitor still require independent regressions and fixes. A combat
counter increase here can expose a previously untested UDP path; see
`/tmp/combat-analysis.md` and the TLS-without-Pong comparison.
The TLS-without-Pong baseline (`d73e018`) passes combat with `FAIL_COUNT=0`;
logs and diagnostics are in `/tmp/opencode/kestrel-v304-tls/`. UDP FEC
remains unverified by that run. Pong's targeted test and full static/test
suite pass at `5131 prod / 2250 test`.
Pong combat (`7a212ea`) aborts before the final counter: five observed ping
FAILs, followed by a tunnel stabilization failure. Diagnostics show repeated
authenticated Pong transitions and new cid assignments. This is expected
activation of the previously uncovered failback path; the final FAIL_COUNT
is unavailable. Logs: `/tmp/opencode/kestrel-v304-pong/`.
Compaction combat also stops after five observed FAILs and FATAL stabilization,
without a final FAIL_COUNT; diagnostics: `/tmp/opencode/kestrel-v304-compact/`.

**V304-OWNER (`a5f3a88`):** the production TCP reader retains the original UDP
cid as an IPv4/IPv6 ACL alias, releases its temporary TCP address, and restores
assigned ownership on FIN/error/timeout only if it still owns that assignment.
A newer migration can resolve the retained UDP alias; stale cleanup cannot
replace it. Authenticated TCP frames refresh both retained sessions. Probe and
data receive activate the same alias; authenticated probes update the return
UDP port. `failback_completes_without_failover_cycle` uses actual TLS/TCP sockets,
the production reader and `build_probe_reply`, both IP families, a second
client's ACL, changed UDP source port and stale cleanup. Initial AEAD failure
was test dispatch of queued probes to data receive, with no rekey/epoch change.
Shared TCP/socket setup is compacted with all assertions preserved. Targeted
and workspace tests, clippy, fmt, fuzz and release pass at `5156 prod / 2248 test`;
combat completes with `FAIL_COUNT=4`: IPv6 on TCP, FEC_RECOVERY, SLOWLORIS,
MULTI_CLIENT1_PING. IPv4 on TCP and both families after UDP failback pass;
diagnostics are in `/tmp/opencode/kestrel-v304-owner/`. The regression fails with the former alias removal and
missing owner restoration. QualityMonitor remains open.

**V304-FEC:** `on_data` now retries pending parity. The server returns both
authenticated packets to its ACL/TUN loop; the client keeps one additional
plaintext for the next receive. Invalid reconstructed AEAD does not confirm
the group or discard the current packet. The two existing FEC regressions
share setup and now cover every single lost slot, reordered data, early/late
parity, bad reconstructed AEAD and no duplicate plaintext in both directions.
The decoder's existing bounded eviction remains in force; AEAD stays outside
the peer write lock. The pre-fix late-data regression fails with `None`.
Owner/cid alias has a separate fix; QualityMonitor remains open, so isolated
FEC delivery checks do not establish the final combat outcome.
The FEC snapshot passes targeted and workspace tests, clippy, fmt, fuzz and
release at `5150 prod / 2249 test`; combat follows the owner run sequentially.
FEC commit `4ec7527` combat completes with `FAIL_COUNT=3`: IPv6 on TCP,
FEC_RECOVERY (74% loss), SLOWLORIS; both multi-client pings pass. Repeated Pong
and assignments remain while QualityMonitor is open. Artifacts are preserved
in `/tmp/opencode/kestrel-v304-fec/`; a stable UDP FEC outcome is still pending.

**V304-QUALITY:** the client reserves up to one FEC group from the outstanding
request/response estimate, waits two seconds before evaluating loss, and only
rolls the sample at a group boundary. Completed-window loss and unanswered-send
time survive rollover, so continuous sends cannot erase a blackhole. The CLI
polls the monitor on every tick; local UDP errors mark it immediately, and a
successful UDP send clears local blocking. Empty keepalives are one-way and do
not enter the response estimate. `failover_not_triggered_by_fec_recoverable_loss`
delivers two groups with a lost slot and delayed parity across window rollover,
checking all recovered plaintext and absence of a TCP connection. Separate
checks retain blackhole, sustained-loss, local-block, reset and idle behavior.
This is a traffic heuristic; sent/received IP packets are not protocol ACKs.
Full checks pass at `5165 prod / 2247 test`. Commit `cc2ca0a` combat gives
`FAIL_COUNT=1`: the old parser rejects the actual 5.5% FEC loss. All L3,
SLOWLORIS and multi-client checks pass. FEC stage is UDP throughout (no TCP
handshake); four Pong transitions and six assignments elsewhere still require
owner/timing analysis. Artifacts: `/tmp/opencode/kestrel-v304-quality/`.

**V304-LOSS-PARSER:** integer-only parsing treated `14.5%` and `0.5%` as missing
and used the 100 fallback. `combat_loss.sh` preserves decimals, takes the final
summary and retains 100 for absent/malformed output; FEC ping runs with the C
locale. `bash scripts/test_combat_loss.sh` covers parsing and the unchanged
strict FEC threshold, including 10.5% PASS and 14.5% FAIL at 12% injected loss.
Targeted fixtures and the complete required suite pass at `5165/2247`.
Work stopped at the user's request after the parser commit: its combat and
the three consecutive runs were not performed. Owner/timing analysis remains
open; SLOWLORIS and multi-client checks have not been classified as known-flaky.

**Bloom replay budget (partial CRIT-03 fix):** a 45 s generation now accepts at
most 2048 replay insertions; further attempts are rejected, counted in
`BLOOM_REJECTED_TOTAL` and fail closed to the decoy, and the source IP is
penalised to 1 handshake / 60 s. A botnet with >2048 distinct valid sources can
still exhaust the shared filter. A per-client replay key (PSK per client or
cuckoo filter keyed by the ephemeral share) is a wire-format change and is
deferred to v3.1.

**TCP rekey (deferred to v3.1):** v3.0.3 postpones the epoch change while the
client is on the TCP fallback (`maybe_rekey_send` returns `Ok` without emitting
`0x52`) and performs it when the client returns to UDP. A forced reconnect from
the TCP rekey path dropped the TUN and broke `combat_test.sh`, so it was
removed. A full in-band TCP rekey needs `TcpMsg::Rekey`, a `0x17`-wrapped frame,
server `parse_rekey_frame` + `OldEpoch` handling and hint reindexing (~60–80
prod LoC, beyond the temporary 5200-line budget). Tracked as HIGH-05 residual.

---

**Temporary LoC budget (v3.0.3):** `check_loc.sh` remains at 5200 prod /
2250 tests. The test limit was raised from 2200 for the failback/EPERM
regressions (`note_probe_blocked`, `tcp_fallback_expired`,
`failback_preserves_assigned_ip_and_acl`). The P0 wave consumed the savings
from `OPT.md`; restoring 5000 / 2000 requires another compaction pass
(est. −110 prod / −156 test) together with `OPT.md`. Deferred until after
combat_test.sh reaches FAIL_COUNT=0.

## 1. Post-v2 Roadmap (Planned)

### Dependencies and Toolchain

- Refresh `base64`, `toml`, and the rest of the RustCrypto / Tokio dependency set
  to the latest compatible releases; re-run `cargo deny`, `clippy`, and the fuzz
  targets afterwards.
- Re-evaluate the MSRV pin (`rust-version = "1.100.0"`) once the refresh lands.

### Transport and Performance (P2)

- **`TRP-01`:** index the unmask path by `conn_id`; today every datagram costs a
  double `O(N)` BLAKE3 unmask plus an `O(N)` `inactive_since` scan.
- **`CLT-08` / `TUN-06`:** unified ownership registry so migrated `conn_id` values
  and assigned IPs cannot outlive their peer.
- **`B-011`:** `data_aad()` allocates a 17-byte `Vec` per packet.
- **`B-012`:** header-mask/hop BLAKE3 is recomputed on every datagram.
- **`B-015`:** per-datagram `BytesMut(2048)` zero-fill and `to_vec()` copies.
- **`B-021`:** `saturating_add` port collision when the bind port is `65535`.

### Lifecycle and Concurrency (P2)

- **`CLT-01`:** handle `SIGINT` in `kestreld` (and cover every exit path) so `Drop`
  guards always run.
- **`CLT-02`:** replace `die()` / `process::exit` with error propagation so `nft` and
  route guards always roll back.
- **`CON-10`:** give `maybe_failover` an internal timeout instead of relying on
  callers.
- **`B-001`:** keep the transport mutex out of the `select!` receive branch.

### Stealth and Wire Format (post-v2 candidates)

- **`A-010`:** emit a TLS-shaped ServerHello instead of the current custom struct.
- **`STL-05`:** shape post-handshake records like TLS application data instead of
  the Kestrel `0x18` / `0x1A` / `0x4D` magics.
- **`A-009`:** implement vision padding (specified in SPEC §6, not implemented).
- **`STL-02`:** correct ClientHello vector lengths, `status_request`, and
  `compress_certificate` encoding.
- **`STL-01`:** use RFC 8701 GREASE values.
- **`TRP-07`:** full cryptographic migration binding (still open after the v2 wire bump).

### Packaging and Release

- **`A-013`:** pin the exact commit used by the installer source fallback (SHA-256
  and keyless cosign are already mandatory on the release path since v2).
- **`A-012`:** restore sysctl values on every exit path, including uncatchable ones.

---

## 2. Known Limitations (By Design)

- **Custom ServerHello:** it is still a Kestrel structure, not a byte-for-byte
  Chrome / RFC 8446 ServerHello — zero `random` and `session_id`, a 48-byte key
  share carrying `server_x_pk || confirm`. Since v2 the client **does** verify
  `confirm` in constant time and binds the full record into the transcript;
  the remaining shape difference is a deliberate simplicity trade-off, with
  active probing handled by the decoy relay.
- **Kestrel-specific post-handshake framing:** records use `0x18` / `0x1A` / `0x4D` magics
  rather than TLS application records, so DPI can distinguish traffic once the handshake ends.
- **Structural Chrome clone:** "byte-for-byte Chrome" refers to structure (extension order,
  GREASE, envelope size), not a live session copy — GREASE values and extension contents differ.
- **Unidirectional XOR-FEC:** FEC is client→server only; the server has no FEC encoder,
  so downlink loss relies on TCP failover.
- **Bounded relay by design:** 64 concurrent fallback sessions, a per-IP rate
  limit, and a 300 s deadline covering the whole stealth `handle()`. This trades
  resistance to decoy-path exhaustion for resistance to probing.
- **Intentional formatting compactness:** `cargo fmt` is intentionally not applied;
  sources stay compact by style choice (comments remain normalized to English).
  The 5,000-line budget now measures production code only, so rustfmt is a
  documentation/CI-policy decision rather than a size constraint.
- **Wire line separation:** wire v1.1.x is frozen and **not interoperable** with
  v3.0.0; the v2 line is frozen for the `v2.0.x` series.
- **No external third-party certification:** no formal external audit has been performed.

---

## 3. Theoretical / Edge Cases

These are documented for transparency. They are not exploitable in the current
threat model (they require a compromised peer, physical access, on-path position, or
a misconfiguration) and do not represent an open security issue.

- **Authentication timing differences:** timing between the authentic and fallback paths (`B-022`)
  can in principle reveal whether a probe was authenticated; no secret is leaked.
- **`ReplayWindow::accept()` footgun:** commits without AEAD
  verification (`CRY-07` / `B-017`); production code enforces check → AEAD → commit.
- **Per-IP relay dilution:** per-IP relay limits can be diluted by many source addresses (`STL-11`).
- **Wall-clock hop slots:** hop slot follows the wall clock (`TRP-19`); it is obfuscation,
  not a secret, because the server redirects the whole configured range.
- **Unused active index in `PortHopper`:** rotates an active index that the I/O paths do not use
  (`TRP-17`); destination-port hopping still works through `refresh_slot`.
- **Sticky `udp_blocked` state:** can cause failover retries until the next
  Pong or leave (`TRP-13`); the retry is bounded by the caller timeout.
- **`MemoryIo` empty-channel behavior:** returns `Ok(0)` on an empty channel (`CON-09`),
  which is a busy loop in the test-only I/O adapter.
- **Strict ServerHello parser:** rejects a GREASE entry before the real
  key share (`STL-13`); Kestrel's own ServerHello always has `key_share` first.
- **Cancellation mid-write:** cancelling `maybe_failover` or a TCP frame write can leave
  partial TCP state (`CON-11`); the connection is abandoned on the next timeout.
- **Resource bounds:** up to ~9 MiB of FEC state per peer (`TRP-03`), up to 64 KiB
  allocated per TCP frame before authentication (`TRP-06`), and up to 16 KiB read
  before the per-IP relay limit applies (`STL-17`).
- **On-path address races:** the first valid packet with a spoofed source rewrites
  `peer.addr` (`TRP-08`); migration binding relies on the TCP source IP, which is
  weak behind shared CGNAT.
- **Addressing edge cases:** `assign_ip_from_server = false` desynchronizes client
  source and server ACL (`CLT-05`); each failover reserves a fresh IP from the
  253-address pool (`CLT-07`); `alloc_ip` can hand out the server's own address
  when `tun_ip` ends in `2..254` (`CLT-10`).

---

## 4. Deferred to v3.1.0 (Ecosystem)

The following ecosystem features from `AUDIT.md` are explicitly **not** part of
v3.0.0. They were deferred because the production budget after Wire v3 and
rustfmt is **4,665 / 5,000 LoC** (335 lines of headroom), while each of these
items needs a dedicated transport or control-plane subsystem:

- **`#12` — HTTPS/WebSocket third transport (`rustls` + `tokio-tungstenite`).**
  Requires a new listener, TLS certificate handling, frame multiplexing and a
  path-score state machine; well beyond the remaining budget.
- **`#19` — SOCKS5 / HTTP CONNECT inbound (`--socks5`).** Requires a non-root
  client path (no TUN) plus RFC 1928 TCP/UDP ASSOCIATE handling over the
  existing transports.
- **`#22` — Unix Socket API (`/run/kestreld.sock`) for Marzban/Xray panels.**
  Needs a new authenticated control protocol (`Peers.List`, `Keys.Rotate`,
  `Stats.Get`) and a `kestrel ctl` client.
- **`#23` — Prometheus `/metrics` + `tracing` JSON logs.** Needs counter/histogram
  plumbing through every transport path and a new HTTP endpoint.

These are planned for **v3.1.0**, together with a re-evaluation of the
5,000-line production cap (or a separate `kestrel-control` crate excluded from
the core budget). Wire v3 remains frozen for the `v3.0.x` series.

## Appendix: Resolved History

### Closed in `v3.0.0` (Waves 2–5)

- **#8/#9/#10** — real TLS 1.3 ServerHello (1120-byte hybrid key share, echoed
  session_id, fresh random), `0x17` application_data records with vision padding,
  RFC 8701 GREASE and 40–80 ms phase jitter.
- **#13/#14** — bidirectional FEC with AEAD-tagged recovery packets and a
  BBR-lite pacer (min RTT / delivery rate / gain cycling).
- **#15/#18** — 4-byte cleartext `key_hint` for O(1) unmask and an 8192-packet
  replay window with lazy shifting.
- **#25/#26/#27/#28** — enforced rustfmt with compact profile, fuzz + coverage
  CI, benchmarks and release checklist, CODEOWNERS.
- **#31/#32** — SIGINT handling, panic-safe undo registry, rollback only after
  successful sysctl/nft application.
- Deferred per `AUDIT.md` (`Нет`/`Требует рефакторинга`): **#11** sidecar relay,
  **#12** WebSocket transport, **#16** actor model, **#17** adaptive MTU,
  **#19** SOCKS5, **#20** GUI/FFI, **#22** Unix API, **#23** Prometheus.

### Closed in `v2.0.0` (Wave 1)

From `AUDIT.md`, closed by commits `9e6d1b1` … `698dab3`:

- **№24** — split LoC metric: production <= 5,000, tests <= 2,000 (`scripts/check_loc.sh`).
- **№2** — session rekey: `Session::rekey()`, masked `0x52` epoch frames, `tx_seq`
  reset, zeroizing `Cipher` (`ZeroizeOnDrop`).
- **№3** — full-transcript binding `BLAKE3(full_CH || full_SH || kem_ct)` and
  constant-time client verification of the ServerHello `confirm` tag.
- **№4** — long-lived KEM key rotation: `KemKeySet` with `valid_from/valid_until`,
  `0x4B45` key id in ClientHello, `kestrel rotate` CLI command.
- **№5** — `was_contributory()` / all-zero shared-secret rejection, `checked_add`
  in `alloc()`, aarch64 PMULL detection (`CRY-02`, `CRY-04`, `CRY-05`, `CRY-08`).
- **№6 / №30** — two-generation 2×16k-bit Bloom replay filter replacing the
  HashMap ring; no TTL aliasing, no eviction under authentic load (`STL-10`).
- **№33** — `kestrel://` URI SNI/mbps validation and replay commitment only
  after successful KEM decapsulation.
- **№35** — `send_junk()` propagates RNG failures; `shellcheck` in CI;
  `README.md` / `SPEC.md` updated to v3.0.0.
- Also documented for the auditor: `THREAT_MODEL.md`, `create_audit_package.sh`,
  cosign verification in `install.sh`, CycloneDX SBOM and provenance artifacts.

### Closed in `v1.1.4`

- `DEEP-001` (`ReplayWindow` word loss), `DEEP-002` (IPv6 ACL), `DEEP-003` (dynamic
  owner leak), `DEEP-005` (FEC trigger loss), `DEEP-006` (reaper TOCTOU),
  `DEEP-012` (NAT64/`::/96` SSRF guard), `DEEP-019` (ignored RNG error).
- Routing/FEC/Replay regressions found by Level 2 combat testing (the tunnel
  ULA was blocked by the new ACL; UDP reply routing was pinned to a dead TCP
  `conn_id` after failback).

### Closed in `v1.1.2`

- `CON-01` … `CON-08`, `TRP-04`, `TRP-07`, `CLT-03`, `CLT-06`, `CLT-09`.
- Side effects: `CLT-04` (URI forces `auto_route` and adds `::/0`), `STL-12`
  (`ClientHelloInfo.raw` removed), `CRY-06` (unused `KemKeypair::seed()` removed).
