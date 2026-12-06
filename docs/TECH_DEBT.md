# Kestrel v1.1.2 — Technical Debt

> AUDIT.md is intentionally kept in the repository as the deep v1.1.1 audit.
> All P0/P1 findings assigned to v1.1.2 are closed; everything below is
> deferred to v1.2 or later.

## Closed in v1.1.2

- CON-01, CON-02, CON-03, CON-04, CON-05, CON-06, CON-07, CON-08
- TRP-04, TRP-07
- CLT-03, CLT-06, CLT-09
- Resolved as side effects: CLT-04 (URI now forces `auto_route` and adds `::/0`),
  STL-12 (`ClientHelloInfo.raw` removed in the dead-code pass), CRY-06
  (unused `KemKeypair::seed()` removed; `master_secret()` remains).

## Deferred HIGH (explicitly outside the v1.1.2 scope)

- TRP-01: double O(N) BLAKE3 unmask plus O(N) `inactive_since` scan per
  datagram; needs a conn_id index in the unmask path.
- CLT-08: migrated `conn_id` keeps owning the old IP after the UDP peer is
  reaped; requires a unified ownership registry (TUN-06).

## Deferred MEDIUM from AUDIT.md

- STL-01: GREASE bytes are not RFC 8701 `0x?a?a`.
- STL-02: ClientHello TLS vector lengths / `status_request` / `compress_certificate` encoding.
- STL-04: ServerHello random is zero, no session_id, short key_share, unconfirmed `confirm` tag.
- STL-05: post-ServerHello stream is not TLS-shaped (ASSIGN/DATA/MIGRATE magics).
- STL-08: `fallback_sni = "auto"` is an open TCP relay to public `host:443`.
- STL-16: 64 relay permits held for 300 s; decoy path exhaustion.
- TRP-02: unauthenticated FEC garbage fills the client decoder before AEAD.
- TRP-03: up to ~9 MiB FEC state per peer; only a per-peer limit exists.
- TRP-06: up to 64 KiB allocated per TCP frame before authentication.
- TRP-08: first valid packet with a spoofed source rewrites `peer.addr`.
- CON-10: `maybe_failover` has no internal timeout; callers still bound it.
- CLT-01: systemd sends SIGINT while `kestreld` only traps SIGTERM; `Drop` is skipped.
- CLT-02: `die()` uses `process::exit`, bypassing nft/route guards.
- CLT-05: `assign_ip_from_server=false` desynchronizes client source and server ACL.
- CLT-07: each failover reserves a fresh IP; 253 failovers exhaust the pool.
- CLT-10: `alloc_ip` can hand out the server's own address when `tun_ip` ends in 2..254.
- TUN-06: migrated `conn_id` values accumulate in the dynamic `owners` vectors.
- STL-17: per-IP relay limit applies only after reading up to 16 KiB; CON-07 caps
  concurrent handshakes but does not shorten the 300 s stealth deadline.

## Deferred LOW from AUDIT.md

- CRY-01/02/03/04/05/07/08: Debug of Session, stack key zeroization,
  plaintext left in buffer after failed tag, usize overflow in `alloc`,
  PMULL check on aarch64, public `ReplayWindow::accept` footgun, low-order X25519.
- STL-06/07/09/10/11/13/14/15: ignored `getrandom` error, unchecked u16 casts,
  stale fallback client IPs, replay cache TTL vs window, per-exact-IP rate limit,
  strict GREASE-first ServerHello parse, cipher/sigalg order, silent probe closing.
- TRP-05/09/10/11/12/13/14/16/17/18/19: u16 cast of frame length,
  register check-then-act, stale `probe_replies`, FEC base overwrite,
  oversized payload FEC, sticky `hdr_key`, sticky `udp_blocked`,
  TCP priority starving Pong, per-packet drop logs, decorative port hopping,
  clock-dependent hop slot.
- CON-09/11: `Ok(0)` treated as continue (busy loop); cancellation of
  `maybe_failover` leaves partial TCP state.
- CLT-11/12/13/14/15/16: route restore after `replace`, IPv6 server support,
  config validation, secrets in `Debug`, URI validation, SPEC drift.

## v1.2 backlog from the earlier audit

- B-001: `select!` recv branch holds the transport mutex (+15/−5 LoC)
- B-002: `is_probe` classified a masked buffer without unmask/AEAD (+5/−3 LoC)
- B-003: FEC decoder groups were never pruned in production (+6 LoC)
- B-004: rollback rebuilt `ip del route replace …` instead of `ip route del` (+25/−8 LoC)
- B-005: SIGTERM bypassed `Drop` of RouteGuard/NftGuard (+20/−5 LoC)
- B-006: global tokio Mutex held across `send_to().await` (+10/−4 LoC)
- B-011: `data_aad()` allocates a 17-byte Vec per packet (±2 LoC)
- B-012: header-mask/hop BLAKE3 recomputed on every datagram (+12/−4 LoC)
- B-014: `die()`/`process::exit()` inside a per-connection task (+2/−2 LoC)
- B-015: per-datagram `BytesMut(2048)` zero-fill and `to_vec()` (+8/−6 LoC)
- B-016: FEC inserted into decoder before AEAD verification (+12 LoC)
- B-017: `ReplayWindow::accept()` mutates before tag check (+10/−4 LoC)
- B-018: TCP reader frame decodes have no idle deadline (+20 LoC)
- B-019: ignored `getrandom` error leaves 32 zero bytes in ClientHello (+1 LoC)
- B-021: `saturating_add` port collision at 65535 (+4 LoC)
- B-022: timing oracle between authentic and fallback paths (+20 LoC)
- A-010: ServerHello is custom, not a valid hybrid-PQ TLS 1.3 SH (+50 LoC)
- A-012: sysctl values are not saved/restored on exit (+26 LoC)
- A-013: installer checksum optional; pin fallback clone commit (+30 shell LoC)

## Deliberate non-fixes

- `cargo fmt` is intentionally **not** applied: full rustfmt expands the
  deliberately compact sources past the 5 000 LoC hard cap. `cargo fmt --check`
  is absent from CI by design; comments are kept normalized to English.
- Vision padding (A-009) and a TLS-shaped ServerHello (A-010) are documented in
  SPEC/README as unimplemented/custom rather than implemented.
- v1.1.2 keeps the wire format unchanged; full cryptographic migration binding
  for TRP-07 would need a v1.2 wire-format change.
