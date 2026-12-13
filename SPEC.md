# Kestrel v3.2.6 — Protocol Specification

Reviewed **2026-12-13** against v3.2.6. **Wire v4** is frozen across v3.2.0–v3.2.6.
See [THREAT_MODEL.md](THREAT_MODEL.md) for trust assumptions and
[v3.2.6 verification](docs/VERIFICATION.md) for release checks.

## 1. Scope and Conventions

Kestrel is a Layer-3 (L3) VPN that carries IP packets over a UDP data plane with a custom
binary-framed TCP control/fallback plane inside TLS-shaped records. This document
describes **Wire v4, incompatible with Wire v3 (`v3.1.x`)**. Upgrade clients and
servers together. The versioned identity extension, KDF labels, migration proof
and rekey acknowledgment change the protocol; there is no legacy negotiation
or downgrade path (see [CHANGELOG.md](CHANGELOG.md)).
The key words **MUST**,
**MUST NOT**, **SHOULD**, and **MAY** are to be interpreted as described in RFC 2119. All integers
are big-endian. All KDF/MAC operations use BLAKE3; AEAD uses AES-256-GCM when the CPU
exposes AES-NI/PCLMUL (or ARMv8 AES/PMULL), and XChaCha20-Poly1305 otherwise.

## 2. Architecture

```text
 IP packet
    │  TUN (PacketIo)
    ▼
 AllowedIps trie ──► AEAD session ──► transport (UDP / TCP failover)
    │                                     │               │
    │                            masked 17-B hdr   TLS-shaped records
    │                            XOR-FEC 8+1       0x18 / 0x1A / 0x4D / 0x52 / 0x09
    │                            port hopping
    │
    ├── TLS 1.3-shaped ClientHello with X25519 + ML-KEM-768
    └── REALITY-style fallback to the probed SNI (genuine decoy certificate)
```

| Crate               | Responsibility                                                                        |
| :------------------ | :------------------------------------------------------------------------------------ |
| `kestrel-crypto`    | Hybrid KEM, BLAKE3 KDF, adaptive AEAD, in-place framing, 8192-packet replay window    |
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
| Transcript       | `BLAKE3(full_client_hello || full_server_hello || kem_ct)`             |

The master secret is derived with context `Kestrel-v4` from
`X25519_ss || MLKEM_ss || transcript`. Directional keys and nonce salts use contexts
`Kestrel-v4/c2s`, `Kestrel-v4/s2c`, `Kestrel-v4/salt-c2s`, and `Kestrel-v4/salt-s2c`.
FEC uses separate directional keys and salts derived with contexts
`Kestrel-v4/fec-c2s`, `Kestrel-v4/fec-s2c`, `Kestrel-v4/fec-salt-c2s`, and
`Kestrel-v4/fec-salt-s2c`. A peer always seals with its TX context and opens with
its RX context, so a key/nonce pair can never be shared across directions.
Nonces are counter-based; a `KEY + nonce` pair **MUST NOT** repeat. After
`REKEY_THRESHOLD = 2^20` packets the sender emits an authenticated `0x52` epoch
change carrying a 32-byte seed; both peers derive the next master as
`input = BLAKE3-derive_key("Kestrel-v4/rekey-seed", old_master || seed)` followed by
`new_master = BLAKE3-derive_key("Kestrel-v4/rekey", input)`. Peers reset `tx_seq`
to 0 and start fresh replay windows. Section 6a defines acknowledgments,
retries and the RTT-adaptive grace epoch. Retired session keys, header keys,
FEC salts, rekey seeds and decrypted seed buffers are zeroized on drop.

The server keeps the primary encapsulation key and operator-configured rotation
keys with `valid_from`/`valid_until` windows. Keeping a small overlapping set is
an operational policy, not an enforced three-key limit. The ClientHello carries
extension `0x4B45` with `BLAKE3(EK)[0..4]` so the server selects the correct
decapsulation key (ML-KEM implicit rejection makes trial decapsulation impossible).
`kestrel --rotate --config server.toml --host <ip>` prints a `[[rotation_keys]]`
block and the new `kestrel://` URI. Apply the block, request a reload with
`SIGHUP` or the local `rotate` command and distribute the URI. For new
handshakes the server publishes the complete primary/rotation key set, derived
PSK secrets and `client_quotas` together. A failed reload preserves the previous
snapshot. The previous PSK is accepted for 60 seconds after a change, with
confirmation under the matching secret. KEM overlap is explicit through
`rotation_keys`. Active sessions, replay history and spent quotas survive a reload.

## 4. Handshake: Hybrid PQ Inside a Chrome-Shaped TLS 1.3 ClientHello

The first TCP record is a **TLS 1.3-shaped ClientHello**. Kestrel uses a custom
handshake and does not complete a standard browser TLS session:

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
  uint16    cipher_suites[]            = {GREASE, 0x1302, 0x1303, 0x1301};
  uint8     compression_methods_length = 1;
  uint8     compression_methods[1]     = {0x00};
  uint16    extensions_length;
  Extension extensions<...>;
} ClientHello;
```

- **KEM key selection:** extension `0x4B45` carries `BLAKE3(server_ek)[0..4]`.
  The server MUST reject an unknown or expired id and attempt the bounded
  decoy relay described in Section 5.
- **Version and identity:** required extension `0x4B47` contains exactly
  `wire_version[1] = 4 || client_id[4]`. The stealth tag authenticates both fields.
  Missing, duplicate or non-v4 extensions fail to the decoy path. Identity defaults
  to four zero bytes; a configured server quota list also acts as an allowlist.
- **Browser shape:** GREASE values are inserted into `cipher_suites`,
  `supported_groups`, `signature_algorithms`, `supported_versions`, and `key_share`,
  as well as at the edges of the extension list. Extensions are emitted in Chrome's order
  (`0x0000`, `0x0017`, `0xff01`, `0x000a`, `0x000b`, `0x0023`, `0x0010`, `0x0005`,
  `0x000d`, `0x0012`, `0x0033`, `0x002d`, `0x002b`, `0x001b`, `0x4469`, `0x0015`).
- **Hybrid key share:** Kestrel uses group id `0x11EC` (`X25519MLKEM768`) for
  `client_x_pk[32] || kem_ct[1088]` — 1,120 bytes total. This custom payload is
  not the standard TLS client's hybrid public-key encoding.
- **Envelope:** a `padding (0x0015)` extension brings the whole record to
  1,300–1,600 bytes, targeting a hybrid-PQ browser envelope. This describes a
  structural target, not verified equality to every Chrome version or JA3/JA4
  fingerprint; Kestrel-specific extensions and payloads remain present.

**Wire v4 ServerHello** (`handshake_type = 0x02`) uses a TLS 1.3-shaped
ServerHello: 32-byte `random = BLAKE3(confirm || session_id)`, the client's
32-byte `session_id` echoed, cipher
`0x1302`, `key_share` for group `0x11EC` carrying `server_x_pk[32] || kem_ct[1088]`
(1,120 bytes), plus extension `0x4B46` with the 16-byte possession proof.
`confirm = BLAKE3-keyed(stealth_secret, session_id || server_x_pk)[0..16]`.
Post-handshake TCP control/data frames use TLS-shaped application_data (`0x17`)
records with the random padding described in Section 6. The client MUST verify
`confirm` in constant time against
`BLAKE3-keyed(stealth_secret, session_id || server_x_pk)[0..16]`
**before** calling `client_finish`, and MUST bind both complete wire records into
the transcript hash. A modified SNI, extension order or ALPN therefore changes
the session key and the following `0x1A` assign frame fails to authenticate.

## 5. Stealth Tag, Replay Cache, and REALITY Fallback

```c
struct {                          // exactly 32 bytes = TLS session_id
  uint64 timestamp_unix;
  uint64 nonce;                   // random
  uint8  tag[16];                 // BLAKE3-keyed(secret, ts || nonce || 4 || client_id || key_share)[0..16]
} SessionId;
```

`stealth_secret = BLAKE3-derive_key("Kestrel-stealth/v4", stealth_psk)`, where
`stealth_psk` is a 32-byte secret generated by `kestrel --genkey` and distributed
out-of-band in the `kestrel://<ek>:<psk>@host:port` URI. The
public encapsulation key is deliberately not an input: knowing the EK must not
let an active prober mint fresh valid session IDs. Verification proceeds in order:
**(1)** `abs(now - timestamp) <= 60 s`; **(2)** constant-time tag comparison;
**(3)** a read-only Bloom replay check and per-client admission budget
before KEM work; **(4)** KEM acceptance and transcript derivation; **(5)**
test-and-insert `BLAKE3(session_id)` only after successful acceptance.

The replay filter uses two 16,384-bit Bloom generations with 45 s rotation and
45–90 s retention. Before KEM, each authenticated `client_id` is charged one
attempt: the default is 64 per generation; `[[client_quotas]]` can assign 1–1024
attempts to each of at most 512 distinct IDs, rejecting unlisted IDs. Global
safeguards cap admissions and successful Bloom insertions at 2048 per generation.
Exhausting A's personal quota leaves B's quota available while global capacity
remains. Rejections increment `BLOOM_REJECTED_TOTAL` and attempt the decoy relay.
Bloom false positives and global exhaustion can still refuse fresh handshakes.
The shared PSK authenticates the ID; a holder of it can choose another ID, so
these quotas do not provide independent credentials or a reserved-capacity SLA.
Authentication, replay and key-selection failures attempt a transparent relay
of the already-read bytes to `fallback_addr`. A read timeout after an incomplete
`0x16` record takes this same path, preserving its header and partial body:

- `auto` — take the SNI from the probe's ClientHello and connect to `<sni>:443`
  only if it is a public DNS name (no IP literals) and every resolved address is
  global unicast; otherwise use the fixed configured decoy (SSRF/rebinding guard);
- `host:port` — resolve at connect time;
- `ip:port` — connect directly.

Relays are bounded by a global semaphore (64 concurrent sessions), a per-IP rate
limit (8 relay attempts / 10 s), and a single 300 s deadline covering the whole
`handle()` call (10 s to obtain a permit). Eleven one-second buckets reclaim
expired IP records, with the exact window checked on access and a cap of 8192
tracked addresses. Authentic admission uses the identity
quotas above. When a relay succeeds,
the decoy provides its own TLS response and certificate. Limits, timeouts and
connection errors may close the connection; no Kestrel protocol error is emitted.

## 6. TCP Control/Data Framing (`0x18` / `0x1A` / `0x4D` / `0x52` / `0x09`)

TCP frames are wrapped in a TLS-shaped application record:

```text
0x17 || 0x0303 || record_length[2] || inner_length[2] || inner_frame || random_padding
```

For inner frame length `n <= 1433`, the record body length is selected randomly
in `max(900, n + 2)..=1435`. `getrandom` supplies both length selection and padding
bytes. The complete record is at most 1440 bytes; oversize frames or randomness
failure return an error. Every wrapped frame uses padding. Decoding requires
the exact record length, version `0x0303`, and an inner length within its body.
Larger frames have less padding headroom; the envelope does not hide all sizes.

Data and migration frames use a 19-byte inner header:

```c
uint8  magic;                           // 0x18 data, 0x4D migration
uint64 conn_id;
uint16 ciphertext_length;
uint64 seq;
uint8  ciphertext[ciphertext_length];
```

- **`0x1A` (assign):** `magic`, `conn_id[8]`, `len[2]`, then AEAD ciphertext of
  `assigned_ipv4[4] || assigned_ipv6[16]` with `aad = conn_id`. Sent once,
  immediately after ServerHello; it may arrive in the same TCP chunk, so the
  receiver performs exact-length reads. Assignment has an **11-byte** inner
  header, with implicit sequence zero and no `seq` field. The client validates
  both assigned addresses and uses them for its dual-stack TUN interface;
  `assign_ip_from_server = false` is unsupported.
- **`0x18` (data):** AEAD-protected IP packet with `aad = seq[8]`. The enclosing
  frame's `conn_id` is checked against the connection's session separately.
- **`0x4D` (migration):** the header's `conn_id` is the new TCP session id;
  its body is `old_conn_id[8] || AEAD_new(old_conn_id[8] || proof[16])`.
  The clear old id is included in `ciphertext_length` and enables AAD construction:

  ```text
  aad   = old_conn_id[8] || new_conn_id[8] || seq[8]
  proof = BLAKE3-keyed(old_master_secret,
            "Kestrel-v4/migrate" || old_conn_id || new_conn_id || seq)[0..16]
  ```

  The server MUST authenticate new-session AEAD first, then require a distinct,
  active old session no older than `PEER_TTL = 180 s`, check the encrypted old id,
  and compare the proof in constant time before adopting the tunnel addresses.
  Source-IP equality is not an authorization condition. The proof allows a
  legitimate network change and prevents another client behind the same NAT
  from adopting a session whose master it does not know.

## 6a. Rekey Request (`0x52`) and Acknowledgment (`0x09`)

The crypto-layer helper represents an epoch change with this internal frame:

```c
uint8  magic = 0x52;      // TLS-wrapped on TCP; masked flags 0x08 on UDP
uint64 conn_id;
uint16 ciphertext_length; // 48
uint64 seq;
uint8  ciphertext[48];    // AEAD(seed[32]), aad = conn_id || seq
```

On UDP, the transmitted form is the eight-byte key hint, masked 17-byte UDP
header (`flags = 0x08`, `conn_id`, `seq`) and the 48-byte ciphertext. The header
mask and hint use the **old** epoch's header key. The receiver authenticates
with the old key, derives the next master, then rekeys both directional AEAD
instances, header/FEC keys and salts and starts fresh sequence/replay state.
TCP transports the same `0x52` frame inside `0x17`, including throughout
`TCP_FALLBACK`; both peers can initiate it. The retained UDP session continues
handling its own controls while TCP uses a separate session and epoch.

ACKs use the same 19-byte header with magic/UDP flag `0x09`, a fresh new-epoch
sequence number, and body `epoch_seq[8] || AEAD_new(empty)`, where `epoch_seq`
is the request's old-epoch sequence. ACK AAD is `conn_id[8] || epoch_seq[8]`.
The initiator marks a request acknowledged only after authenticating this ACK
and matching `epoch_seq`. Duplicate authenticated requests are recognized by
sequence and ciphertext digest during grace and produce a fresh ACK, without
deriving the epoch twice. If proposals cross, the client's proposal wins;
the server derives it from the retained old master and cancels its own request.

RTT starts at 50 ms and uses an EWMA from ACKs of requests not retransmitted.
The retry interval is `clamp(2 * RTT, 100 ms, 2 s)`; the overlap is
`clamp(16 * retry_interval, 3 s, 30 s)`. The initiator retransmits the identical
request until ACK or grace expiry, retaining the old session with its own replay state. Old
data is authenticated during overlap, while old FEC is discarded and cannot
enter the new epoch's decoder. Both FEC accumulators reset at epoch changes.
Server lookup indexes both current and grace hints and removes expired hints.
Polling removes expired key material and clears the associated pending request.
If the peer rotated and all ACKs were lost, the new epoch remains usable. Loss
of every request can still require a fresh handshake. Server maintenance visits
one of eight groups per 50 ms tick. Client timers and sends also drive retries.

## 7. UDP Datagram: Masked 17-Byte Header

```c
uint8  flags[1];          // clear value before header masking
uint64 conn_id;
uint64 seq;
uint8  ciphertext[...];   // includes the 16-byte AEAD tag
```

Each authenticated UDP datagram has an **8-byte cleartext key hint**, followed
by the masked header shown above and the protected payload. Junk startup packets are
not protocol datagrams. This custom framing does not implement QUIC.

Headers are **not sent in cleartext**. Let
`K = BLAKE3-derive_key("Kestrel-v4/hdr", master_secret)`; `K` is per-session and
never derivable from the public EK. For each datagram the sender computes:

```text
mask        = BLAKE3(K || "kestrel-hdr-mask" || payload[0..16])[0..17]
wire_header = header XOR mask
```

Here `payload` is the on-wire body immediately following the 17-byte header:
data ciphertext, or the clear length vector followed by FEC ciphertext.
The receiver derives the same mask from that unmodified payload prefix and
XORs it back **before** parsing `flags`/`conn_id`/`seq`, so a passive observer sees a
uniform-looking 17-byte prefix instead of a stable connection identifier.
Before the first real datagram, the client emits three high-entropy junk UDP
packets (64–512 bytes) to the server port.

The prefix is `key_hint = BLAKE3(hdr_key)[0..8]`, enabling indexed peer lookup
with a candidate list for collisions. It remains stable within a key epoch and
can be used to correlate packets despite header masking.

**Flags:** `0x00` data, `0x40` FEC, `0x20` probe, `0x21` probe reply,
`0x08` rekey request, `0x09` rekey ACK.
Data AEAD AAD is the *cleartext* header (`flags || conn_id || seq`) and deliberately
excludes `SocketAddr` for NAT and hopping. Probe and Pong AAD use flags `0x20`;
the Pong's on-wire reply bit is not included in that AAD. FEC includes the
length vector in its AAD, and rekey uses `conn_id || seq` as described above.
Replay state is committed after successful AEAD. Data-address changes require
authenticated confirmation; an authenticated probe can update the UDP return
address. On-path address races remain within the limits described in
[THREAT_MODEL.md](THREAT_MODEL.md); migration separately proves old-key ownership.

## 8. BLAKE3 Port Hopping

For a configured range `[lo, hi]` and 45-second slot `S`:

```text
H    = BLAKE3(hop_secret || "kestrel-hop-v1" || uint64_be(S))
port = lo + (u32_be(H[0..4]) mod (hi - lo + 1))
```

`hop_secret = BLAKE3-derive_key("Kestrel-v4/hop", master_secret)` — per-session
and secret. Clients connecting via `kestrel://` URI enable hopping by default with
the range `[58300, 58399]`. The client derives its destination port from the
current wall-clock slot without extra signaling. The server installs an
`nftables` redirect for the whole range to its listening port and removes it on
shutdown. The socket pool contains four sockets with requested 4 MiB kernel
buffers; production data and probes use the primary socket, which can be rebound
after local send errors. The pool's active index is not multipath scheduling.

The server redirect range must cover the client's configured range. The
standalone installer, example configurations and URI clients use
`[58300, 58399]` by default. Fixed socket pools reject empty or overflowing
port ranges before allocation; port zero requests independent ephemeral binds.

## 9. XOR-FEC (8+1)

For every group of eight consecutive data packets, the sender emits one
redundancy packet flagged `0x40`:

```c
uint8  flags    = 0x40;
uint64 conn_id;
uint64 base_seq;
uint16 lengths[8];      // cleartext, included in FEC AAD
uint8  ciphertext[N];   // AEAD of XOR of data ciphertexts, including data tags
uint8  tag[16];         // FEC AEAD tag
```

The parity plaintext is `P0 XOR P1 XOR ... XOR P7`, where each `Pi` is a data
packet's ciphertext plus its AEAD tag, zero-extended to the maximum length.
A receiver holding any seven packets plus the authenticated parity reconstructs
the missing ciphertext as
`XOR(received, padded) XOR xor_payload`, truncated to `lengths[missing]`, with no
retransmission request. Each peer's decoder keeps at most **16 groups** and
**256 KiB** of data/parity payload, evicts older unfinished groups before an
insertion would exceed the byte quota, and rejects payloads over 2048 bytes.
Confirmed recoveries release group buffers while retaining completion markers.
The on-wire header is masked and the whole datagram has the key hint from Section 7.
A completed group is immutable:
late FEC cannot overwrite its lengths or payload. Since Wire v3 every FEC packet
carries an AEAD tag over `header || lens || xor`; the decoder verifies it before
ingesting the recovery payload, so unauthenticated packets cannot poison a group.
FEC is bidirectional: both client and server emit one recovery packet per group.
The AEAD tag uses the sender's TX key/salt; the receiver verifies with the mirrored
RX key/salt, so cross-direction forgery fails. Both data arrival and parity
arrival retry recovery. The receiver authenticates the reconstructed data
before confirming the group, delivers both the current and recovered plaintext
when needed, and rejects repeated delivery through session replay state.

## 10. UDP ↔ TCP State Machine

```text
UDP_ACTIVE   ──( degraded quality or local UDP block )──► TCP_FALLBACK
TCP_FALLBACK ──( authenticated UDP Pong )──────────────► UDP_ACTIVE
```

The quality monitor evaluates loss above 20% after a two-second recovery window,
reserving one eight-packet FEC group. Outstanding traffic without a response
for more than two seconds also indicates degradation; local blocking is
reported immediately. Empty one-way keepalives do not count as missing replies.
Sent and received IP counts are a traffic heuristic, not protocol ACKs.

On failover, the client opens a fresh stealth ClientHello over TCP and sends a
`0x4D` migration frame. The server MUST verify new-session AEAD and the old-master
ownership proof from Section 6 before adopting any address, regardless of the
outer source IP. While in fallback, the CLI attempts three `0x20` UDP probes every five
seconds; the server answers `0x21`, capped at four replies per 30 s per session.
A valid reply restores the retained UDP session and closes the TCP stream.
The server retains UDP address-ownership aliases during migration and restores
them when the TCP reader ends, without overwriting newer ownership.
Migration writes have an eight-second deadline and retain ownership of the
unsplit stream until complete. Error, timeout or cancellation closes the stream
before any fallback state is installed.

## 11. Cryptokey Routing, Dual Stack, and Kill Switch

`AllowedIps` is a binary radix trie over IPv4/IPv6 prefixes with longest-prefix
matching. Outbound packets are routed by destination; inbound decrypted packets
are accepted only if their source matches the peer's assigned entry. Peers
receive a host address from `tunnel_cidr` (IPv4 `/16` through `/24`, default
`/24` around server `tun_ip`). The allocator skips network, broadcast and server,
advancing a cyclic cursor. The low 16 bits of `fd00:6b65:7374::/64` encode the
full host offset. If the server IPv6 suffix differs from the server IPv4 host
offset, those two offsets are exchanged to reserve the server address. The
Wire v4 assignment carries no mask. Clients explicitly configure a custom CIDR
for assignment checks, interface routes, ACLs and TCP failover. Unconfigured
clients retain the original `10.0.0.2` through `10.0.0.254` validation.
Dynamic owners are removed on local `kick` or by the 180-second idle reaper.

Malformed and unsupported headers fail closed: IPv4 `IHL != 5` and truncated
IPv4/IPv6 headers are rejected by the shared address parser. The CLI's
`validate_tun_packet` also applies destination policy on both TUN directions;
`blocked_packet` is its inverse. TCP record lengths above 16,384 bytes are
rejected before body allocation, including before authentication.

In TUN mode, `auto_route` defaults to **true**. Disabling it requires the explicit
`--no-auto-route` CLI flag. With automatic routing, the client installs split routes (`0.0.0.0/1`,
`128.0.0.0/1`, `::/1`, `8000::/1`) plus an explicit exception for the server's
address through the original gateway, and enables forwarding plus an `nftables`
`kestrel_nat` masquerade on the server. An `inet kestrel_kill` output rule permits
loopback, the TUN, the server address and the IPv6 neighbor discovery described
below, and drops other egress traffic, so
interface-bound resolvers cannot leak queries; when `resolvectl` is available
the client additionally pins the tunnel resolver (`KESTREL_DNS`, default
`1.1.1.1`) and `~.` routing domain to the TUN. `RouteGuard`, `NftGuard`, and the
sysctl rollback restore managed state during normal exits, `SIGINT` and
`SIGTERM`; panic/error paths also invoke an undo registry. `SIGKILL`/OOM cannot
run destructors and require the systemd `ExecStopPost` cleanup or an external
watchdog. On Unix, config files MUST be regular, non-symlink files with exact
mode `0600` and owner equal to the effective UID or root. Runtime system commands
execute in `spawn_blocking` under GNU coreutils `timeout --signal=KILL 8s`;
synchronous Drop/panic rollback uses the same deadline and ignores command errors.
Outer endpoints support IPv4 and bracketed IPv6 (`[2001:db8::1]:58321`), including
`kestrel://` URIs. UDP pools and rebinds use the endpoint's address family.
`RouteGuard` reads that family's original default gateway and installs a `/32`
or `/128` server exception before split routes. The kill-switch uses `ip daddr`
or `ip6 daddr` accordingly; rollback and explicit cleanup remove the family-specific
exception. IPv6 outer transport requires a working original IPv6 default gateway.
For an IPv6 endpoint, the kill-switch also permits ICMPv6 neighbor solicitation
and advertisement with code 0 and hop limit 255. This keeps gateway/server
neighbor resolution working when the neighbor cache expires.

### Userspace client

An explicit SOCKS5 or HTTP CONNECT listener replaces the client TUN. The client
uses the IPv4 and IPv6 addresses from `0x1A` as source addresses on a virtual
IP interface with MTU 1340. Data frames carry ordinary IP packets. The server
sees the existing address ownership rules, with no proxy command, hostname
extension or new transport flag. A TCP fallback retains the original addresses.
A new assignment on reconnect discards the old sockets and queued packets.

Listeners default to loopback-only binds. `KESTREL_PROXY_EXTERNAL=1` permits
other bind addresses. The local frontend accepts SOCKS5 method `0x00` with `CONNECT` or `UDP ASSOCIATE`
and HTTP/1.1 `CONNECT`. The TCP success response follows the inner handshake.
UDP uses the TCP peer IP and pins the sender port. SOCKS fragments are discarded.
Domain queries use the assigned IP stack and configured numeric resolver.
Allowed destinations must match `allowed_ips` and the destination policy.
Responses must come from a permitted address and target one of the two assigned
addresses. No host routes, resolver settings or packet filters are installed.

## 12. Security Considerations

- Traffic shaping aims to reduce protocol signals under the passive/active
  probing model in [THREAT_MODEL.md](THREAT_MODEL.md). Browser/TLS/QUIC
  indistinguishability is unproven, and global traffic analysis is out of scope.
- The ClientHello follows a Chrome-shaped extension order and GREASE pattern.
  Custom extensions, key-share semantics, padding and observable timing remain;
  it is not byte-for-byte equivalent to a browser session.
- Cryptographic primitives come from RustCrypto and supporting Rust libraries;
  Kestrel's composition and wire protocol are custom. Runtime CPU detection
  selects the AEAD; dependency assurance does not establish a protocol audit.
  Connection identifiers in logs use `BLAKE3(conn_id)[0..4]`. The optional
  `0600` Unix socket checks the caller's UID and GID and exposes peer addresses and
  counters to the daemon owner. See [local administration](README.md#local-administration).
- **Audit notice:** Four AI-assisted audits informed the implementation. It has
  not received an independent human security audit. See [AUDIT.md](AUDIT.md).
