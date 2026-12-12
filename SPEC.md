# Kestrel v3.1.0 — Protocol Specification

## 1. Scope and Conventions

Kestrel is a Layer-3 (L3) VPN that carries IP packets over a UDP data plane with a custom
binary-framed TCP control plane. This document describes Wire v3, retained in v3.1.0.
v1.1.x peers are not interoperable with Wire v3 peers: the KDF transcript, labels and
handshake extensions changed. The key words **MUST**,
**MUST NOT**, **SHOULD**, and **MAY** are to be interpreted as described in RFC 2119. All integers
are big-endian. All KDF/MAC operations use BLAKE3; AEAD uses AES-256-GCM when the CPU
exposes AES-NI/CLMUL (or ARMv8 AES), and XChaCha20-Poly1305 otherwise.

## 2. Architecture

```text
 IP packet
    │  TUN (PacketIo)
    ▼
 AllowedIps trie ──► AEAD session ──► transport (UDP / TCP failover)
    │                                     │               │
    │                            masked 17-B hdr   19-B TCP frames
    │                            XOR-FEC 8+1       0x18 / 0x1A / 0x4D
    │                            port hopping
    │
    ├── TLS 1.3-shaped ClientHello with X25519 + ML-KEM-768
    └── REALITY-style fallback to the probed SNI (genuine decoy certificate)
```

| Crate               | Responsibility                                                                        |
| :------------------ | :------------------------------------------------------------------------------------ |
| `kestrel-crypto`    | Hybrid KEM, BLAKE3 KDF, adaptive AEAD, in-place framing, 2048-slot replay window      |
| `kestrel-stealth`   | Chrome-shaped ClientHello/ServerHello, stealth tag, replay cache, fallback relay      |
| `kestrel-transport` | Masked UDP datagrams, XOR-FEC, port hopping, quality monitor, TCP failover/failback   |
| `kestrel-tun`       | TUN device, `PacketIo`, dual-stack addressing, `AllowedIps` radix trie                |
| `kestrel-cli`       | `kestrel` / `kestreld` binaries, TOML config, `kestrel://` URI, `RouteGuard`          |

Every crate starts with `#![forbid(unsafe_code)]`.

## 3. Cryptographic Primitives

| Purpose          | Primitive                                                              |
| :--------------- | :--------------------------------------------------------------------- |
| Classical DH     | X25519 (`x25519-dalek`)                                                |
| Post-quantum KEM | ML-KEM-768 / FIPS 203 (`ml-kem`), TLS group `0x11EC`                   |
| KDF / MAC        | BLAKE3 `derive_key` / keyed hash, constant-time compare via `subtle`   |
| AEAD             | AES-256-GCM (hardware) or XChaCha20-Poly1305 (software fallback)       |
| Transcript (v2)  | `BLAKE3(full_client_hello || full_server_hello || kem_ct)`             |

The master secret is derived with context `Kestrel-v2` from
`X25519_ss || MLKEM_ss || transcript`. Directional keys and nonce salts use contexts
`Kestrel-v2/c2s`, `Kestrel-v2/s2c`, `Kestrel-v2/salt-c2s`, and `Kestrel-v2/salt-s2c`.
FEC uses separate directional keys and salts derived with contexts
`Kestrel-v3/fec-c2s`, `Kestrel-v3/fec-s2c`, `Kestrel-v3/fec-salt-c2s`, and
`Kestrel-v3/fec-salt-s2c`. A peer always seals with its TX context and opens with
its RX context, so a key/nonce pair can never be shared across directions.
Nonces are counter-based; a `KEY + nonce` pair **MUST NOT** repeat. After
`REKEY_THRESHOLD = 2^20` packets the sender emits an authenticated `0x52` epoch
change carrying a 32-byte seed; both peers derive the next master as
`BLAKE3-derive_key("Kestrel-v2/rekey", old_master || seed)`, reset `tx_seq` to 0
and clear their replay windows. Old `Cipher` instances are zeroized on drop.

The server keeps a time-bounded KEM key set: the primary encapsulation key plus
up to three rotations with `valid_from`/`valid_until`. The v2 ClientHello carries
extension `0x4B45` with `BLAKE3(EK)[0..4]` so the server selects the correct
decapsulation key (ML-KEM implicit rejection makes trial decapsulation impossible).
`kestrel rotate --config server.toml --host <ip>` prints a `[[rotation_keys]]`
block and the new `kestrel://` URI.

## 4. Handshake: Hybrid PQ Inside a Chrome-Shaped TLS 1.3 ClientHello

The first TCP record is a **syntactically valid TLS 1.3 ClientHello**:

```c
struct {
  uint8     content_type               = 0x16;
  uint16    legacy_version             = 0x0301;
  uint16    record_length;
  uint8     handshake_type             = 0x01;
  uint24    handshake_length;
  uint16    legacy_version             = 0x0303;
  uint8     random[32];                        // fresh per connection
  uint8     session_id[32];                    // stealth tag (Section 5)
  uint16    cipher_suites_length;
  uint16    cipher_suites[]            = {0x1302, 0x1303, GREASE...};
  uint8     compression_methods_length = 1;
  uint8     compression_methods[1]     = {0x00};
  uint16    extensions_length;
  Extension extensions<...>;
} ClientHello;
```

- **v2 key selection:** extension `0x4B45` carries `BLAKE3(server_ek)[0..4]`.
  The server MUST reject an unknown or expired id and MUST relay to the decoy.
- **Browser shape:** GREASE values are inserted into `cipher_suites`,
  `supported_groups`, `signature_algorithms`, `supported_versions`, and `key_share`,
  as well as at the edges of the extension list. Extensions are emitted in Chrome's order
  (`0x0000`, `0x0017`, `0xff01`, `0x000a`, `0x000b`, `0x0023`, `0x0010`, `0x0005`,
  `0x000d`, `0x0012`, `0x0033`, `0x002d`, `0x002b`, `0x001b`, `0x4469`, `0x0015`).
- **Hybrid key share:** group `0x11EC` (`X25519MLKEM768`) carries
  `client_x_pk[32] || kem_ct[1088]` — 1,120 bytes total.
- **Envelope:** a `padding (0x0015)` extension brings the whole record to
  1,300–1,600 bytes, matching a real hybrid-PQ browser ClientHello. JA3/JA4-relevant
  fields and extension order therefore match Chrome's structure.

**Wire v3 ServerHello** (`handshake_type = 0x02`) is structurally a real TLS 1.3
ServerHello: 32-byte `random`, the client's 32-byte `session_id` echoed, cipher
`0x1302`, `key_share` for group `0x11EC` carrying `server_x_pk[32] || kem_ct[1088]`
(1,120 bytes), plus extension `0x4B46` with the 16-byte possession proof.
`confirm = BLAKE3-keyed(stealth_secret, session_id || server_x_pk)[0..16]`.
All post-handshake control/data records use TLS application_data (`0x17`) with
900–1380 byte vision padding. The client MUST verify
`confirm` in constant time against `BLAKE3-keyed(stealth_secret, session_id || server_x_pk)`
**before** calling `client_finish`, and MUST bind both complete wire records into
the transcript hash. A modified SNI, extension order or ALPN therefore changes
the session key and the following `0x1A` assign frame fails to authenticate.

## 5. Stealth Tag, Replay Cache, and REALITY Fallback

```c
struct {                          // exactly 32 bytes = TLS session_id
  uint64 timestamp_unix;
  uint64 nonce;                   // random
  uint8  tag[16];                 // BLAKE3-keyed(stealth_secret, ts || nonce || key_share)[0..16]
} SessionId;
```

`stealth_secret = BLAKE3-derive_key("Kestrel-stealth/v1.1", stealth_psk)`, where
`stealth_psk` is a 32-byte secret generated by `kestrel --genkey` and distributed
out-of-band in the `kestrel://<ek>:<psk>@host:port` URI (v1.1 wire format). The
public encapsulation key is deliberately not an input: knowing the EK must not
let an active prober mint fresh valid session IDs. Verification proceeds in order:
**(1)** `abs(now - timestamp) <= 60 s`; **(2)** constant-time
tag comparison; **(3)** test-and-insert `BLAKE3(session_id)` into a thread-safe ring
cache of 16,384 entries with a 90 s TTL. Any failure results in a transparent
relay of the already-read bytes to `fallback_addr`:

- `auto` — take the SNI from the probe's ClientHello and connect to `<sni>:443`
  only if it is a public DNS name (no IP literals) and every resolved address is
  global unicast; otherwise use the fixed configured decoy (SSRF/rebinding guard);
- `host:port` — resolve at connect time;
- `ip:port` — connect directly.

Relays are bounded by a global semaphore (64 concurrent sessions), a per-IP rate
limit (8 handshakes / 10 s), and a single 300 s deadline covering the whole
`handle()` call (10 s to obtain a permit). The active prober therefore receives a
genuine TLS certificate from the decoy site. Kestrel emits no protocol-specific error.

## 6. TCP Control/Data Framing (`0x18` / `0x1A` / `0x4D`)

All application records after the handshake share a single 19-byte header:

```c
uint8  magic;                           // 0x18 data, 0x1A assign, 0x4D migration
uint64 conn_id;
uint16 ciphertext_length;
uint64 seq;                             // 0 for the assign frame
uint8  ciphertext[ciphertext_length];
```

- **`0x1A` (assign):** `magic`, `conn_id[8]`, `len[2]`, then AEAD ciphertext of
  `assigned_ipv4[4] || assigned_ipv6[16]` with `aad = conn_id`. Sent once,
  immediately after ServerHello; it may arrive in the same TCP chunk, so the
  receiver performs exact-length reads. The client uses both addresses for its
  dual-stack TUN interface unless locally overridden.
- **`0x18` (data):** AEAD-protected IP packet with `aad = seq || conn_id`.
  Vision padding (900–1,380 bytes for the first 12 records) is specified but **not
  implemented**: the production TCP path writes the frame directly, so frames
  have the length of the encapsulated IP packet.
- **`0x4D` (migration):** AEAD-protected `old_conn_id[8]` with
  `aad = new_conn_id || seq`, used when a client falls back from UDP to TCP.
  The old id is plaintext *inside* the ciphertext and MUST be read only after
  successful `open_raw()` — it can never be part of the AAD.

## 6a. v2 Rekey Frame (`0x52`)

```c
uint8  magic = 0x52;      // TCP control plane; masked UDP flags 0x08 on the data plane
uint64 conn_id;
uint16 ciphertext_length; // 48
uint64 seq;
uint8  ciphertext[48];    // AEAD(seed[32]), aad = conn_id || seq
```

The wire header is masked with the current epoch's header key on UDP. The
receiver authenticates with the *old* key, derives the new master, then rekeys
both directional AEAD instances. In-flight packets from the previous epoch are
rejected by AEAD; no cross-epoch replay is possible because keys and replay
windows are both replaced.

## 7. UDP Datagram: Masked 17-Byte Header

```c
uint8  flags[1];          // bit 7 clear: QUIC short-header shape
uint64 conn_id;
uint64 seq;
uint8  ciphertext[...];   // includes the 16-byte AEAD tag
```

Headers are **not sent in cleartext**. Let
`K = BLAKE3-derive_key("Kestrel-v1.1/hdr", master_secret)`; `K` is per-session and
never derivable from the public EK. For each datagram the sender computes:

```text
mask        = BLAKE3(K || "kestrel-hdr-mask" || ciphertext[0..16])[0..17]
wire_header = header XOR mask
```

The receiver derives the same mask from the unmodified ciphertext prefix and
XORs it back **before** parsing `flags`/`conn_id`/`seq`, so a passive observer sees a
uniform-looking 17-byte prefix instead of a stable connection identifier.
Before the first real datagram, the client emits three high-entropy junk UDP
packets (64–512 bytes) to the server port.

Every UDP datagram is prefixed with an 8-byte cleartext `key_hint = BLAKE3(hdr_key)[0..8]`,
allowing O(1) peer lookup instead of an O(N) scan over all sessions.

**Flags:** `0x00` data, `0x40` FEC, `0x20` probe, `0x21` probe reply, `0x08` rekey.
The AEAD AAD is the *cleartext* header (`flags || conn_id || seq`) and deliberately
excludes `SocketAddr`: a NATed or hopping client has a different observed local
address. Replay-based address hijacking is prevented by the replay window — the
server updates `peer.addr` only after `session.open()` succeeds.

## 8. BLAKE3 Port Hopping

For a configured range `[lo, hi]` and 45-second slot `S`:

```text
H    = BLAKE3(hop_secret || "kestrel-hop-v1" || uint64_be(S))
port = lo + (u32_be(H[0..4]) mod (hi - lo + 1))
```

`hop_secret = BLAKE3-derive_key("Kestrel-v1.1/hop", master_secret)` — per-session
and secret. Clients connecting via `kestrel://` URI enable hopping by default with
the range `[58300, 58399]`. Both peers derive the same
schedule without extra signaling; the client rotates its active destination
every slot or when RTT exceeds twice the baseline. The server installs an
`nftables` redirect for the whole range to its listening port and removes it on
shutdown. Four local UDP sockets with 4 MiB kernel buffers allow seamless
roaming across address/port changes.

## 9. XOR-FEC (8+1)

For every group of eight consecutive data packets, the sender emits one
redundancy packet flagged `0x40`:

```c
uint8  flags    = 0x40;
uint64 conn_id;
uint64 base_seq;
uint16 lengths[8];
uint8  xor_payload[N];   // N = max(lengths); short packets zero-extended
```

`xor_payload = P0 XOR P1 XOR ... XOR P7`. A receiver holding any seven packets
plus the FEC packet reconstructs the missing one as
`XOR(received, padded) XOR xor_payload`, truncated to `lengths[missing]`, with no
retransmission request. The decoder keeps at most 512 groups (LRU) and prunes
groups older than `seq - 512 * 8` on each datagram. A completed group is immutable:
late FEC cannot overwrite its lengths or payload. Since Wire v3 every FEC packet
carries an AEAD tag over `header || lens || xor`; the decoder verifies it before
ingesting the recovery payload, so unauthenticated packets cannot poison a group.
FEC is bidirectional: both client and server emit one recovery packet per group.
The AEAD tag uses the sender's TX key/salt; the receiver verifies with the mirrored
RX key/salt, so cross-direction forgery fails.

## 10. UDP ↔ TCP State Machine

```text
UDP_ACTIVE   ──( loss > 20% or silence > 1.5 s )───► TCP_FALLBACK
TCP_FALLBACK ──( valid probe reply within 30 s )──► UDP_ACTIVE
```

On failover, the client opens a fresh stealth ClientHello over TCP and sends a
`0x4D` migration frame. The server **MUST** bind `old_conn_id` to the source IP of
that same TCP connection before adopting any address; unbound migrations are
dropped. While in fallback, it emits three `0x20` UDP probes every
30 s; the server answers `0x21`. A valid reply atomically restores the UDP
session and closes the TCP stream.

## 11. Cryptokey Routing, Dual Stack, and Kill Switch

`AllowedIps` is a binary radix trie over IPv4/IPv6 prefixes with longest-prefix
matching. Outbound packets are routed by destination; inbound decrypted packets
are accepted only if their source matches the peer's assigned entry. Peers
receive `10.0.0.X/32` and `fd00:6b65:7374::X/64` (the IPv6 suffix mirrors the
IPv4 host part). Dynamic host routes are added on connect and removed after
180 s of inactivity.

With `auto_route = true`, the client installs split routes (`0.0.0.0/1`,
`128.0.0.0/1`, `::/1`, `8000::/1`) plus an explicit exception for the server's
address through the original gateway, and enables forwarding plus an `nftables`
`kestrel_nat` masquerade on the server. An `inet kestrel_kill` output rule drops
every egress interface except loopback, the TUN and the server address, so
interface-bound resolvers cannot leak queries; when `resolvectl` is available
the client additionally pins the tunnel resolver (`KESTREL_DNS`, default
`1.1.1.1`) and `~.` routing domain to the TUN. `RouteGuard`, `NftGuard`, and the
sysctl rollback restore the previous state on any exit path, including `SIGINT`
and `SIGTERM` (the service unit uses `KillSignal=SIGINT`).

## 12. Security Considerations

- Kestrel does not claim undetectability against a global adversary; it targets
  indistinguishability from hybrid-PQ HTTPS/QUIC under the stated passive/active
  probing model.
- "Byte-for-byte Chrome" is a structural clone (browser extension order, GREASE,
  envelope size), not a copy of any particular live session: GREASE values are
  random by design.
- Custom cryptography is avoided; all primitives come from audited RustCrypto
  implementations. Runtime CPU detection selects the AEAD without weakening it.
  Console logs carry only `BLAKE3(conn_id)[0..4]`; assigned tunnel IPs are printed
  only with `--verbose`.
- **Audit notice:** This implementation has not received an independent security audit.
