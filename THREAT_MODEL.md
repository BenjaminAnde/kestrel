# Kestrel v3.2.6 — Threat Model

Reviewed **2026-12-13** for **Wire v4**, incompatible with Wire v3 (`v3.1.x`). This model covers Kestrel's own
handshake, traffic protection and Linux integration. Read it alongside
[SPEC.md](SPEC.md), the [unified audit](AUDIT.md),
[v3.2.6 verification](docs/VERIFICATION.md) and the
[technical debt register](docs/TECH_DEBT.md).

## 1. Assets

| Asset | Sensitivity | Location |
| :--- | :--- | :--- |
| ML-KEM decapsulation seed (`server_seed_hex`) | Critical — long-term KEM secret | Server config, `KemKeypair` |
| Stealth PSK (`stealth_psk`) | Critical — handshake admission and server confirmation | Config files, private `kestrel://` URI |
| Session master and directional AEAD keys | Critical — session traffic | `Session`, `Zeroizing`, `Cipher` |
| Header-mask and hop keys | High — traffic shape and correlation | Derived from session master |
| Assigned peer addresses, connection ids and key hints | Medium — metadata and routing | `AllowedIps`, `PeerState`, on-wire hint |
| TUN, routes, DNS, sysctl and firewall state | High — traffic routing and availability | Host network namespace |

## 2. Adversaries

### A1 — Passive network observer

Can capture handshake records, UDP hints and ports, record sizes, timing and
endpoints, but cannot modify traffic.

- **Defenses:** hybrid X25519 + ML-KEM-768 key exchange; directional AEAD;
  Chrome-shaped ClientHello; masked UDP header; port hopping and junk datagrams.
- **Residual risks:** the eight-byte key hint is visible and stable within an
  epoch. TCP padding has a random length and random bytes within MTU; larger
  frames have less padding headroom and
  traffic timing remains observable. The custom protocol has no proof of browser
  or QUIC indistinguishability. Global traffic correlation is out of scope.

The hybrid exchange aims to retain confidentiality against future quantum
attacks on the classical exchange under the assumptions of its primitives and
composition. It does not provide an anonymity guarantee.

### A2 — Active network attacker or prober

Can inject, replay, delay or drop TCP/UDP traffic; send malformed probes;
block a transport; and attempt to exhaust handshake or relay resources.

- **Defenses:** PSK-keyed stealth tag with a ±60-second timestamp window;
  constant-time server confirmation; full-record transcript binding;
  replay check → AEAD → commit for session packets; a two-generation Bloom
  handshake filter, per-client admission quotas and global safeguards; bounded
  relay and per-IP relay limits. Rekey has authenticated ACKs, RTT-adaptive retries
  and a bounded overlap epoch on both UDP and TCP.
  Automatic decoy selection restricts SNI targets to public DNS/global addresses
  and pins the resolved destination. UDP degradation can trigger TCP fallback.
- **Residual risks:** authentic/decoy timing differences remain observable.
  Incomplete TLS records relay already-read bytes after the read deadline;
  resource limits and decoy failures can still close the connection. Global
  replay admission can refuse valid handshakes under load. The attacker can deny
  both transports or delay rekey beyond overlap and force a fresh handshake. Authenticated address
  confirmation reduces replay races without binding every packet to an outer
  source address. Explicit fallback targets are trusted operator configuration.

### A3 — Public-key holder or compromised credential holder

Knowing the public ML-KEM encapsulation key alone does not reveal the stealth
PSK and does not authorize a handshake.

- **Defenses:** independent PSK-derived stealth authentication, client verification
  of the server's PSK-keyed `confirm`, contributory X25519 checks and KEM key-id
  selection with rotation validity windows.
- **Residual risks:** loss of the PSK defeats the handshake admission boundary.
  Loss of both relevant long-term credentials enables impersonation; rotate and
  redistribute affected credentials. Ephemeral X25519 contributes protection
  for past sessions against later KEM-seed disclosure under the classical model;
  a retained ML-KEM key is not post-quantum forward secrecy after its compromise.
  Operators trigger reload with `SIGHUP` or `rotate`. The previous PSK is valid
  for 60 seconds after a change, subject to current KEM validity and quotas.
  Removing a key affects future handshakes. Existing sessions require `kick`
  for immediate revocation, and credentials that still work permit reconnects.

### A4 — Authenticated malicious client

Holds a valid connection URI and can open sessions or send chosen protected
frames. Clients currently share a server-level stealth PSK.

- **Defenses:** per-session AEAD keys, directional FEC keys/salts, replay windows,
  tunnel source ownership checks, destination ACLs and bounded FEC state.
  The daemon admits at most 1,024 transport entries, including migration aliases.
  Migration authenticates the new session, binds both connection IDs in AAD,
  requires an active old session younger than 180 s and compares an old-master
  keyed proof in constant time. Shared NAT or a changed source IP grants no
  migration authority. PSK-authenticated client IDs have separate handshake
  quotas; exhausting A's quota leaves B's available below the global safeguard.
  The client validates assigned tunnel addresses.
- **Residual risks:** all clients still share a server PSK. A holder can choose
  another allowed client ID; quotas are accounting isolation, not independent
  authorization. Personal client PSKs are not implemented. Many allowed IDs
  can exhaust the global admission/Bloom budget or address pool. Explicit
  allowlists limit ID creation but do not protect a victim ID from a shared-PSK
  holder. Compromise of the old session master authorizes its migration.

### A5 — Local unprivileged process

Can inspect world-readable files, process arguments and metadata; access to
signals and `/proc` depends on host permissions.

- **Defenses:** generated configs use `umask 077`; Unix startup requires regular
  non-symlink `0600` files owned by the effective UID or root. The loader opens
  with `O_NOFOLLOW`, checks the descriptor and reads from it. Config `Debug`
  redacts secrets. Default TUN client routing
  includes an `nftables` kill-switch and IPv4/IPv6 split routes. `resolvectl`, when
  available, pins DNS to the tunnel. Services restrict capabilities and filesystem
  access, and normal signal/error paths roll back managed state.
- **Residual risks:** operators must protect config paths and directory ownership.
  `O_NOFOLLOW` covers the last path component. A URI
  passed on the command line can be visible through process metadata and shell
  history; use a protected config file where that exposure matters. Root or a
  compromised host remains outside the model. Abrupt termination requires an
  external/systemd cleanup hook.

Outer endpoints support IPv4 and bracketed IPv6, with an original-gateway
`/32` or `/128` exception and matching `ip`/`ip6` kill-switch allowance.
IPv6 also allows neighbor solicitation/advertisement with code 0 and hop limit
255 so neighbor resolution survives cache expiry.
In TUN mode DNS pinning depends on host resolver integration. A blocked resolver may fail
instead of resolving outside the tunnel.

The userspace client does not change host routing or enable a host kill-switch.
Any process that can reach a configured listener can use the tunnel and consume
its 64 shared slots. Loopback restricts access to the host, including other local
users. The listeners have no authentication or encryption on the application
side. A non-loopback bind requires `KESTREL_PROXY_EXTERNAL=1` and extends this
trust boundary to the reachable network.
The client limits negotiation to eight seconds and bounds HTTP headers to 8 KiB.
Established connections can remain open indefinitely. UDP associations pin the
TCP peer IP and the first accepted UDP source port until the control stream ends.

### A6 — Supply-chain attacker

Can attempt to substitute installer content, release binaries or dependencies.

- **Defenses:** the release installer requires SHA-256 and a keyless cosign
  signature with pinned workflow identity and OIDC issuer. Missing/invalid
  release artifacts stop installation. CI pins GitHub Actions by commit and
  runs dependency audit/license checks; release builds produce SBOM/provenance.
- **Residual risks:** trust remains in GitHub, Sigstore/OIDC, the release workflow,
  dependencies and the initially downloaded installer. Artifact verification
  does not authenticate that installer before it runs or prove the absence of
  vulnerabilities in a signed binary. Manual source builds have their own trust
  path; there is no automatic installer source fallback.

## 3. STRIDE map

| STRIDE | Threat | Mitigation / limit |
| :--- | :--- | :--- |
| Spoofing | Forged ServerHello or replayed ClientHello | PSK-keyed confirmation, transcript binding, Bloom filter; shared-credential limits remain |
| Spoofing | Another CGNAT client claims an old tunnel | New-session AEAD and constant-time proof under the active old session master |
| Tampering | Modified handshake, data or FEC | Full-record transcript, directional AEAD, authenticated FEC metadata and recovery |
| Repudiation | A peer denies having sent a packet | Non-repudiation is not a protocol goal |
| Information disclosure | Payload disclosure and metadata correlation | Hybrid exchange and AEAD protect payloads; sizes, hints, timing and endpoints remain visible |
| Denial of service | Relay exhaustion, replay/admission pressure, UDP blocking | Resource limits and TCP fallback; availability cannot be guaranteed |
| Elevation of privilege | TUN/route misuse or cleanup failure | Capability constraints, validation, rollback and unsafe-code prohibition in project crates |

## 4. Trust boundaries

1. **Untrusted TCP → handshake parser:** checked parsing and bounded reads
   precede authentication; accepted handshakes derive keys, rejected handshakes
   may relay to a decoy or close on resource/timeout failure.
2. **Untrusted UDP → session:** the clear key hint selects candidate header keys.
   Header unmasking does not authenticate a packet; AEAD and replay checks must
   succeed before accepting protected traffic or address updates.
3. **Authenticated plaintext → TUN:** address ownership and the shared
   `validate_tun_packet` destination/header policy are checked before writing
   to the device. IPv4 options (`IHL != 5`), short IPv4/IPv6 headers and unknown
   versions fail closed; the same policy applies to packets read from TUN.
   Migration must prove old-master possession before changing ownership;
   the outer source IP does not authorize adoption.
4. **Config/URI → process:** parsers check key lengths, reject an all-zero PSK
   and validate supported parameters; they cannot establish PSK entropy or
   protect a credential already exposed by the operator.
5. **KEM key set → handshake:** key ids select primary/rotation keys; unknown
   or expired ids are rejected. Retirement and distribution are operator duties.
6. **Process → host network:** TUN and routing require root/`CAP_NET_ADMIN`.
   Guard rollback covers normal exits; systemd/watchdog cleanup covers exits
   where destructors cannot run.
7. **Release pipeline → installer:** the installer verifies the archive checksum
   and cosign identity/issuer; SBOM and provenance are additional release records,
   rather than automatic proofs checked by that installer.
8. **Local operator → daemon.** The optional Unix listener uses `0600` and
   checks both effective UID and GID. Its owner can inspect addresses and client IDs,
   disconnect sessions and reload credentials from the startup path. Protect
   both parent directories from replacement by other users. Short `cid_tag`
   values can collide. Ambiguous kicks fail, and a tag alone conveys no authority.
   The JSON event schema excludes configuration data and raw connection IDs.
9. **Application → userspace stack.** TCP destinations and UDP datagrams must
   pass the configured prefix and destination policies. The stack accepts return
   packets for the assigned addresses. Hostnames supplied to Kestrel use a numeric
   resolver inside the tunnel. Applications that resolve names themselves can
   expose those queries on the host. The server and recursive resolver can see
   DNS traffic. The proxy does not validate DNSSEC or add end-to-end encryption.

## 5. Out of scope and assurance

- Compromised endpoints, root access or physical access to the host.
- A global observer correlating traffic across endpoints.
- Guaranteed availability when every transport or the server is blocked.
- Upstream dependency vulnerabilities; report them upstream and notify Kestrel
  when they affect the project.

Kestrel has undergone **four AI-assisted audits** and has **not received an
independent human security audit**. Stage 1 preserves the coverage of the
99-test v3.1.1 baseline and adds migration, TCP/UDP rekey, quota isolation,
padding, timeout relay and IPv6 regressions. The
[v3.2.6 verification](docs/VERIFICATION.md) records current counts, checks and
their scope. [ROADMAP.md](ROADMAP.md) tracks planned assurance work.
