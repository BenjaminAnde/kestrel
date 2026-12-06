# Kestrel v1.0.0 — Protocol Specification

## 1. Scope and conventions

Kestrel is a L3 VPN that carries IP packets over a UDP data plane with a TLS 1.3-shaped
TCP control plane. This document describes the v1 wire format. The key words MUST,
MUST NOT, SHOULD and MAY are to be interpreted as described in RFC 2119. All integers
are big-endian. All KDF/MAC operations use BLAKE3; AEAD uses AES-256-GCM when the CPU
exposes AES-NI/CLMUL (or ARMv8 AES), otherwise XChaCha20-Poly1305.

## 2. Architecture

```
 IP packet
    |  TUN (PacketIo)
    v
 AllowedIps trie  ->  AEAD session  ->  transport (UDP / TCP failover)
                                            |        |
                                   masked 17-B hdr   19-B TCP frames
                                   XOR-FEC 8+1       0x18 / 0x1A / 0x4D
                                   port hopping
    |
    +-- TLS 1.3-shaped ClientHello with X25519 + ML-KEM-768
    +-- REALITY-style fallback to the probed SNI (genuine decoy certificate)
```

| Crate | Responsibility |
|---|---|
| `kestrel-crypto` | Hybrid KEM, BLAKE3 KDF, adaptive AEAD, in-place framing, 2048-slot replay window |
| `kestrel-stealth` | Chrome-shaped ClientHello/ServerHello, stealth tag, replay cache, fallback relay |
| `kestrel-transport` | Masked UDP datagrams, XOR-FEC, port hopping, quality monitor, TCP failover/failback |
| `kestrel-tun` | TUN device, `PacketIo`, dual-stack addressing, AllowedIPs radix trie |
| `kestrel-cli` | `kestrel` / `kestreld` binaries, TOML config, `kestrel://` URI, `RouteGuard` |

Every crate starts with `#![forbid(unsafe_code)]`.

## 3. Cryptographic primitives

| Purpose | Primitive |
|---|---|
| Classical DH | X25519 (`x25519-dalek`) |
| Post-quantum KEM | ML-KEM-768 / FIPS 203 (`ml-kem`), TLS group `0x11EC` |
| KDF / MAC | BLAKE3 `derive_key` / keyed hash, constant-time compare via `subtle` |
| AEAD | AES-256-GCM (hardware) or XChaCha20-Poly1305 (fallback) |
| Transcript | `BLAKE3(client_x_pk || server_x_pk || kem_ct)` |

The master secret is derived with context `Kestrel-v1` from
`X25519_ss || MLKEM_ss || transcript`. Directional keys and nonce salts use contexts
`Kestrel-v1/c2s`, `Kestrel-v1/s2c`, `Kestrel-v1/salt-c2s`, `Kestrel-v1/salt-s2c`.
Nonces are counter-based; a KEY+nonce pair MUST NOT repeat.

## 4. Handshake: hybrid PQ inside a Chrome-shaped TLS 1.3 ClientHello

The first TCP record is a **syntactically valid TLS 1.3 ClientHello**:

```
struct {
  uint8  content_type  = 0x16;
  uint16 legacy_version = 0x0301;
  uint16 record_length;
  uint8  handshake_type = 0x01;
  uint24 handshake_length;
  uint16 legacy_version = 0x0303;
  uint8  random[32];             // fresh per connection
  uint8  session_id[32];         // stealth tag, section 5
  uint16 cipher_suites_length;
  uint16 cipher_suites[] = {0x1302, 0x1303, GREASE...};
  uint8  compression_methods_length = 1;
  uint8  compression_methods[1] = {0x00};
  uint16 extensions_length;
  Extension extensions<...>;
} ClientHello;
```

* **Browser shape:** GREASE values are inserted into `cipher_suites`,
  `supported_groups`, `signature_algorithms`, `supported_versions` and `key_share`,
  and at the edges of the extension list. Extensions are emitted in Chrome's order
  (`0x0000`, `0x0017`, `0xff01`, `0x000a`, `0x000b`, `0x0023`, `0x0010`, `0x0005`,
  `0x000d`, `0x0012`, `0x0033`, `0x002d`, `0x002b`, `0x001b`, `0x4469`, `0x0015`).
* **Hybrid key share:** group `0x11EC` (`X25519MLKEM768`) carries
  `client_x_pk[32] || kem_ct[1088]` — 1120 bytes total.
* **Envelope:** a `padding (0x0015)` extension brings the whole record to
  1300–1600 bytes, matching a real hybrid-PQ browser ClientHello. JA3/JA4-relevant
  fields and extension order therefore match Chrome's structure.

ServerHello (`handshake_type = 0x02`) carries `key_share` data
`server_x_pk[32] || confirm[16]`, where
`confirm = BLAKE3-keyed(stealth_secret, session_id || server_x_pk)[0..16]`.
The server proves possession of the long-term encapsulation key; the client
finishes the hybrid exchange with its retained ephemeral X25519 secret and the
ML-KEM shared secret.

### 5. Stealth tag, replay cache and REALITY fallback

```
struct {                          // exactly 32 bytes = TLS session_id
  uint64 timestamp_unix;
  uint64 nonce;                   // random
  uint8  tag[16];                 // BLAKE3-keyed(stealth_secret, ts || nonce || key_share)[0..16]
} SessionId;
```

`stealth_secret = BLAKE3-derive_key("Kestrel-stealth/v1", server_ek)`.
Verification, in order: (1) `abs(now - timestamp) <= 60 s`; (2) constant-time
tag comparison; (3) test-and-insert `BLAKE3(session_id)` into a thread-safe ring
cache of 16 384 entries with a 90 s TTL. Any failure results in a transparent
relay of the already-read bytes to `fallback_addr`:

* `auto` — take the SNI from the probe's ClientHello and connect to `<sni>:443`;
* `host:port` — resolve at connect time;
* `ip:port` — connect directly.

The active prober therefore receives a genuine TLS certificate from the decoy
site. Kestrel emits no protocol-specific error.

## 6. TCP control/data framing (0x18 / 0x1A / 0x4D)

All application records after the handshake share one 19-byte header:

```
uint8  magic;        // 0x18 data, 0x1A assign, 0x4D migration
uint64 conn_id;
uint16 ciphertext_length;
uint64 seq;          // 0 for the assign frame
uint8  ciphertext[ciphertext_length];
```

* **`0x1A` (assign):** magic, `conn_id(8)`, `len(2)`, then AEAD ciphertext of
  `assigned_ipv4[4] || assigned_ipv6[16]` with `aad = conn_id`. Sent once,
  immediately after ServerHello; it may arrive in the same TCP chunk, so the
  receiver performs exact-length reads. The client uses both addresses for its
  dual-stack TUN interface unless locally overridden.
* **`0x18` (data):** AEAD-protected IP packet with `aad = seq || conn_id`. The
  first 12 records are padded to a random length in 900–1380 bytes ("vision
  padding"); the receiver strips the padding from the final bytes.
* **`0x4D` (migration):** AEAD-protected `old_conn_id[8]` with
  `aad = new_conn_id || seq`, used when a client falls back from UDP to TCP.

## 7. UDP datagram: masked 17-byte header

```
uint8  flags[1];      // bit 7 clear: QUIC short-header shape
uint64 conn_id;
uint64 seq;
uint8  ciphertext[...];   // includes the 16-byte AEAD tag
```

Headers are **not sent in cleartext**. Let `K = BLAKE3(server_ek || "kestrel-hdr")`.
For each datagram the sender computes

```
mask = BLAKE3(K || "kestrel-hdr-mask" || ciphertext[0..16])[0..17]
wire_header = header XOR mask
```

The receiver derives the same mask from the unmodified ciphertext prefix and
XORs it back **before** parsing flags/conn_id/seq, so a passive observer sees a
uniform-looking 17-byte prefix instead of a stable connection identifier.
Before the first real datagram the client emits three high-entropy junk UDP
packets (64–512 bytes) to the server port.

Flags: `0x00` data, `0x40` FEC, `0x20` probe, `0x21` probe reply.
The AEAD AAD is the *cleartext* header (`flags || conn_id || seq`) and deliberately
excludes `SocketAddr`: a NATed or hopping client has a different observed local
address. Replay-based address hijacking is prevented by the replay window — the
server updates `peer.addr` only after `session.open()` succeeds.

## 8. BLAKE3 port hopping

For a configured range `[lo, hi]` and 45-second slot `S`:

```
H    = BLAKE3(hop_secret || "kestrel-hop-v1" || uint64_be(S))
port = lo + (u32_be(H[0..4]) mod (hi - lo + 1))
```

`hop_secret = BLAKE3(server_ek || "kestrel-hop-v1")`. Both peers derive the same
schedule without extra signaling; the client rotates its active destination
every slot or when RTT exceeds twice the baseline. The server installs an
`nftables` redirect for the whole range to its listening port and removes it on
shutdown. Four local UDP sockets with 4 MiB kernel buffers allow seamless
roaming across address/port changes.

## 9. XOR-FEC (8+1)

For every group of eight consecutive data packets the sender emits one
redundancy packet flagged `0x40`:

```
uint8  flags = 0x40;
uint64 conn_id;
uint64 base_seq;
uint16 lengths[8];
uint8  xor_payload[N];   // N = max(lengths); short packets zero-extended
```

`xor_payload = P0 XOR P1 XOR ... XOR P7`. A receiver holding any seven packets
plus the FEC packet reconstructs the missing one as
`XOR(received, padded) XOR xor_payload`, truncated to `lengths[missing]`, with no
retransmission request. Groups older than 512 sequence numbers MAY be pruned.

## 10. UDP ↔ TCP state machine

```
UDP_ACTIVE -- loss > 20% or silence > 1.5 s --> TCP_FALLBACK
TCP_FALLBACK -- valid probe reply within 30 s --> UDP_ACTIVE
```

On failover the client opens a fresh stealth ClientHello over TCP and sends a
`0x4D` migration frame. While in fallback it emits three `0x20` UDP probes every
30 s; the server answers `0x21`. A valid reply atomically restores the UDP
session and closes the TCP stream.

## 11. Cryptokey routing, dual stack and kill switch

`AllowedIps` is a binary radix trie over IPv4/IPv6 prefixes with longest-prefix
matching. Outbound packets are routed by destination; inbound decrypted packets
are accepted only if their source matches the peer's assigned entry. Peers
receive `10.0.0.X/32` and `fd00:6b65:7374::X/64` (the IPv6 suffix mirrors the
IPv4 host part). Dynamic host routes are added on connect and removed after
180 s of inactivity.

With `auto_route = true` the client installs split routes (`0.0.0.0/1`,
`128.0.0.0/1`, `::/1`, `8000::/1`) plus an explicit exception for the server's
address through the original gateway, and enables forwarding plus an nftables
`kestrel_nat` masquerade on the server. `RouteGuard`, `NftGuard` and the sysctl
rollback restore the previous state on any exit path, including SIGINT.

## 12. Security considerations

* Kestrel does not claim undetectability against a global adversary; it targets
  indistinguishability from hybrid-PQ HTTPS/QUIC under the stated passive/active
  probing model.
* "Byte-for-byte Chrome" is a structural clone (browser extension order, GREASE,
  envelope size), not a copy of any particular live session: GREASE values are
  random by design.
* Custom cryptography is avoided; all primitives come from audited RustCrypto
  implementations. Runtime CPU detection selects the AEAD without weakening it.
* **This implementation has not received an independent security audit.**
