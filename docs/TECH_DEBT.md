# Kestrel — Technical Debt & Roadmap

> **v2.0.0 update:** audit items 24 (split LoC budget), 2 (rekey), 3 (transcript
> binding + confirm), 4 (EK rotation), 5 (crypto hardening), 6/30 (Bloom replay
> filter), 1/7 (audit package, SBOM, cosign), 35 (RNG errors, shellcheck) and
> 33 (URI validation, deferred replay commit) are implemented. The v1.1.4
> limitations below are historical and no longer apply where superseded.

> **Note:** This project has undergone 4 independent AI-assisted security audits and extensive
> combat testing. All `CRITICAL` and `HIGH` findings have been resolved in `v1.1.4`. A formal
> third-party human audit is recommended before enterprise deployment. The items below are
> architectural trade-offs or deferred P2/P3 optimizations planned for `v1.2`.

The wire format is specified in [SPEC.md](../SPEC.md). This file is the
forward-looking plan only.

---

## 1. v1.2 Roadmap (Planned)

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

### Stealth and Wire Format (v1.2 Candidates)

- **`A-010`:** emit a TLS-shaped ServerHello instead of the current custom struct.
- **`STL-05`:** shape post-handshake records like TLS application data instead of
  the Kestrel `0x18` / `0x1A` / `0x4D` magics.
- **`A-009`:** implement vision padding (specified in SPEC §6, not implemented).
- **`STL-02`:** correct ClientHello vector lengths, `status_request`, and
  `compress_certificate` encoding.
- **`STL-01`:** use RFC 8701 GREASE values.
- **`TRP-07`:** full cryptographic migration binding (requires a wire-format bump).

### Packaging and Release

- **`A-013`:** require checksums on every installer path and pin the commit used by
  the source fallback.
- **`A-012`:** restore sysctl values on every exit path, including uncatchable ones.

---

## 2. Known Limitations (By Design)

- **Custom ServerHello:** it is a Kestrel structure, not a byte-for-byte Chrome /
  RFC 8446 ServerHello — zero `random` and `session_id`, a 48-byte key share carrying
  `server_x_pk || confirm`, and a `confirm` tag the client does not verify. This
  is a deliberate simplicity trade-off; active probing is handled by the decoy
  relay instead.
- **Kestrel-specific post-handshake framing:** records use `0x18` / `0x1A` / `0x4D` magics
  rather than TLS application records, so DPI can distinguish traffic once the handshake ends.
- **Structural Chrome clone:** "byte-for-byte Chrome" refers to structure (extension order,
  GREASE, envelope size), not a live session copy — GREASE values and extension contents differ.
- **Unidirectional XOR-FEC:** FEC is client→server only; the server has no FEC encoder,
  so downlink loss relies on TCP failover.
- **Bounded relay by design:** 64 concurrent fallback sessions, a per-IP rate
  limit, and a 300 s deadline covering the whole stealth `handle()`. This trades
  resistance to decoy-path exhaustion for resistance to probing.
- **Intentional formatting compactness:** `cargo fmt` is intentionally not applied; full
  rustfmt expands the deliberately compact sources past the 5,000-line hard cap (comments stay
  normalized to English).
- **Frozen v1 wire format:** wire format v1 is frozen for the `v1.1.x` line; `v1.1.4`
  keeps the wire format unchanged.
- **No external third-party certification:** no formal external audit has been performed.

---

## 3. Theoretical / Edge Cases

These are documented for transparency. They are not exploitable in the current
threat model (they require a compromised peer, physical access, on-path position, or
a misconfiguration) and do not represent an open security issue.

- **Low-order X25519 public keys:** not rejected with `was_contributory`
  (`CRY-08`); the ML-KEM shared secret is mixed into the same KDF, so a third
  party cannot derive the session key from a low-order point alone.
- **Authentication timing differences:** timing between the authentic and fallback paths (`B-022`)
  can in principle reveal whether a probe was authenticated; no secret is leaked.
- **Key hygiene:** stack copies of directional keys are not zeroized and AEAD
  keys are not zeroized on drop (`CRY-02`); `alloc()` does not use `checked_add`
  (`CRY-04`); aarch64 AES detection does not check PMULL (`CRY-05`).
- **`ReplayWindow::accept()` footgun:** commits without AEAD
  verification (`CRY-07` / `B-017`); production code enforces check → AEAD → commit.
- **Replay cache eviction:** a bounded 16k ring with a 90 s TTL can evict entries under
  sustained authentic load (`STL-10`), and a replay does not yield session keys.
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

## Appendix: Resolved History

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
