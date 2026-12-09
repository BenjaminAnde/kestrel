# Kestrel v3.0.0 — Threat Model

## 1. Assets

| Asset | Sensitivity | Location |
|---|---|---|
| ML-KEM decapsulation key (`server_seed_hex`) | Critical — server identity | Server config, `KemKeypair` |
| Stealth PSK (`stealth_psk`) | Critical — handshake authentication | Server config, `kestrel://` URI |
| Session master + directional AEAD keys | Critical — all traffic | `Session`, `Zeroizing`, `Cipher` |
| Header-mask / hop keys | High — traffic correlation | Derived from master |
| Assigned peer IPs, conn_ids | Medium — metadata | `AllowedIps`, `PeerState` |
| TUN / routes / nftables state | Medium — availability | Host network namespace |

## 2. Adversaries

### A1 — Passive observer (on-path, read-only)
Can capture every packet, record ClientHello/ServerHello, TLS record lengths,
UDP destination ports and timing. **Cannot** modify or inject packets.

- *Defenses:* browser-shaped ClientHello, masked 17-byte UDP prefix,
  BLAKE3 port hopping, junk datagrams, AEAD on all payloads, per-session
  header-mask key that is not derivable from the public EK.
- *Residual:* generic traffic analysis (packet sizes/intervals) is out of
  scope, as in SPEC §12.

### A2 — Active prober (on-path, can inject and replay)
Sends arbitrary TCP/UDP, replays captured ClientHellos, probes the listener
with HTTP/TLS garbage, attempts to distinguish an authentic handshake from a
relay, and tries to exhaust relay slots.

- *Defenses:* 32-byte stealth tag keyed by the PSK (not the public EK), ±60 s
  timestamp window, two-generation Bloom replay filter (45/90 s), constant-time
  comparison, transparent relay to `<sni>:443` with DNS-rebinding guard,
  64 concurrent relays and per-IP 8/10 s limit, no protocol errors emitted.
- *DNS (MED-02):* the client-side `inet kestrel_kill` output rule drops every
  egress interface except loopback, the TUN and the server address. Therefore
  interface-bound resolvers (`systemd-resolved`, NetworkManager) cannot leak
  queries; only the tunnel-provided resolver may be used.
- *v2 additions:* `confirm` tag verified by the client before key derivation;
  full ClientHello/ServerHello bytes bound into the transcript, so any
  modification of SNI/ALPN/extension order destroys the session key.
- *Residual:* timing differences between the authentic and relay paths are
  reduced but not proven indistinguishable (audit item 10, Wave 2).

### A3 — Network attacker with a stolen EK
Knows the public encapsulation key and maybe the long-term seed.

- *Defenses:* stealth tag deliberately excludes the EK; low-order X25519
  contributions are rejected; ML-KEM implicit rejection; v2 `0x4B45` key id
  selects a bounded-validity KEM key; `kestrel rotate` overlaps 2–3 keys.
- *Residual:* a stolen `server_seed_hex` still permits impersonation until
  rotation; rotation must be operationally exercised.

### A4 — Local unprivileged process
Can read config files if permissions are wrong, send signals, observe /proc.

- *Defenses:* `umask 077` for generated config; systemd unit with
  `NoNewPrivileges`, `ProtectSystem=strict`, minimal capabilities; no secrets
  in logs (`BLAKE3(cid)[0..4]` only).
- *Residual:* root compromise is explicitly out of scope.

### A5 — Supply-chain attacker
Can tamper with release artifacts, the installer, or dependencies.

- *Defenses (v2):* keyless cosign signatures on release tarballs verified by
  `install.sh` with pinned identity + OIDC issuer, SHA-256 checksum,
  GitHub-actions SHA pinning, `cargo audit`/`cargo deny` in CI, CycloneDX SBOM
  and provenance artifact in every release.
- *Residual:* first-install trust on GitHub OIDC identity; source fallback
  must be pinned to a commit (tracked separately).

## 3. STRIDE map

| STRIDE | Threat | Mitigation |
|---|---|---|
| **S**poofing | forged ServerHello / replayed ClientHello | PSK-keyed `confirm`, transcript binding, Bloom replay filter, AEAD assign frame |
| **T**ampering | mutated ClientHello extensions, forged FEC payload | full-record transcript hash, AEAD AAD = wire header, rekey frames authenticated |
| **R**epudiation | peer denies sending a packet | Not claimed — VPN provides confidentiality/integrity, not non-repudiation |
| **I**nfo disclosure | correlation via conn_id / ports | masked header, per-session hop key, hashed log tags |
| **D**oS | decoy-path exhaustion, replay-cache eviction, FEC poisoning | 64 semaphores, per-IP limits, two-generation Bloom filter, bounded FEC LRU |
| **E**levation of privilege | TUN/route abuse, nft leakage | `CAP_NET_ADMIN` only, guard rollback, `forbid(unsafe_code)`, no unwrap in production |

## 4. Trust boundaries

1. **Untrusted network → TCP listener:** all bytes are parsed with zero-panic
   cursors; verdict may only be `Authentic` or `Fallback`.
2. **Untrusted network → UDP socket:** header unmasking uses a peer key looked
   up by `conn_id`; no packet is trusted before AEAD succeeds.
3. **Config/URI → process:** TOML and `kestrel://` parsing validate key lengths,
   PSK entropy, SNI syntax and Mbps range (wave 1 item 7).
4. **KemKeySet → handshake:** expired/unknown key ids are rejected and relayed.
5. **Release pipeline → installer:** signature + checksum + SBOM + provenance;
   installer refuses to continue when `cosign` is absent.

## 5. Out of scope

- Compromised host or root access.
- Global passive adversary performing statistical traffic analysis.
- Vulnerabilities in third-party RustCrypto/Tokio crates (report upstream).
- Physical access to the server.
