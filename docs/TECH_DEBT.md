# Kestrel v1.1.1 — Technical Debt

## Resolved in v1.1.1 (final audit P0)

The following P0 findings are **fixed and closed** in v1.1.1:

- ~~A-001~~ failover condition (`!failback_done()` → `!on_tcp()`) — `83e2b1d`
- ~~A-002~~ unbounded TCP failover handshake (8 s timeout) — `074d7ac`
- ~~A-003~~ IP assigned before peer registration — `03e959b`
- ~~A-004~~ FEC decoder shared between peers — `8159cf0`
- ~~A-005~~ relay semaphore held during authentic handshakes — `0595bfd`
- ~~A-006~~ SSRF via IPv4-mapped/reserved IPv6 — `9d0bc2d`
- ~~A-007~~ fuzz targets did not compile — `1bde80e`
- ~~A-008~~ unbounded per-IP HashMap — `823b154`

## Still open — wire-format changes (carry into v1.2.0)

These two items were **accepted deviations** from the audit during Wave 3.
Both require a wire-format change, so they were deliberately kept out of v1.1.0.
Do not fix them silently: land them together in the next protocol bump.

## A-005 — full AEAD authentication of FEC packets

- **Status:** partial fix in `80e2dc9` (Wave 3).
- **What v1.1.0 has:** `FecDecoder` is bounded to 512 groups (LRU), `prune(seq - 512*8)`
  runs in `handle_datagram`, completed groups are immutable, and a reconstructed
  packet is AEAD-verified in `open_data()` before it is delivered.
- **What is still missing:** the FEC redundancy packet itself (`flags=0x40`) has
  no tag, so an attacker can still insert a bogus `lens`/`xor` into an unfinished
  group before its real FEC arrives.
- **Required in v1.1.1:** append a tag to the FEC payload and verify it before
  insertion, with `AAD = flags || conn_id || base_seq || lens[8]`. Increment the
  protocol version, update SPEC §9, and add a fuzz target for malformed FEC.
- **Why deferred:** Wave 3 was explicitly forbidden from changing the wire format.

## A-006 — cryptographic binding of TCP migration

- **Status:** partial fix in `996ed84` (Wave 3).
- **What v1.1.0 has:** `old_conn_id` must belong to a registered peer whose source
  IP equals the source IP of the current TCP connection. This blocks the reported
  hijack when the attacker comes from a different host.
- **What is still missing:** there is no proof that the sender possesses the
  **old session's** key/token. A co-resident attacker sharing the source IP can
  still claim the victim's assigned address.
- **Required in v1.1.1:** add an old-session token (or MAC over
  `old_cid || new_cid || seq`) to the `0x4D` migration frame, verify it with the
  old session key before `add_host`, then increment the protocol version and
  update SPEC §10.
- **Why deferred:** both candidate designs add bytes to `0x4D`, i.e. a wire change.

## Other follow-ups (P1) tracked for v1.1.1+

`A-011` (ServerHello confirm / TOFU pinning), `A-016` (rekey before 2³² AES-GCM
calls), `A-017` (low-order X25519), `A-018` (TCP reader idle timeout),
`A-019+B-024` (fuzz coverage of state machine/replay/FEC), `A-022` (fallback
timing oracle), `A-023` (TCP AAD missing conn_id), `B-007+B-015`, `B-009`,
`B-010`, `B-011` (hot-path allocations), `B-014`, `B-018`, `B-019`, `B-020`,
`B-021`, `B-026`.

## Deliberate non-fixes

- `cargo fmt` is intentionally **not** applied: full rustfmt expands the
  deliberately compact sources from 4 725 to ~5 893 LoC, breaking the 5 000 LoC
  hard cap (the project's auditable-size guarantee). `cargo fmt --check` is absent
  from CI by design. Comments were normalized to English manually.
- Vision padding (A-009) and a TLS-shaped ServerHello (A-010) are documented as
  unimplemented/custom in SPEC and README rather than implemented.
