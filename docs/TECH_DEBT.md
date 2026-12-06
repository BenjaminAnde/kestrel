# Kestrel v1.1.1 — Technical Debt

> AUDIT.md is intentionally kept in the repository as proof of independent audit.

## v1.2 backlog (from 2026-12-06 audit)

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
