# Changelog

All notable changes to Kestrel are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.0.0] - 2026-12-09

Wire v2 release (wave 1 of the strategic audit roadmap).

### Added

- Full-transcript binding and constant-time ServerHello `confirm` verification.
- Session rekey epochs with masked `0x52` control frames and zeroizing `Cipher`.
- Time-bounded KEM key rotation (`KemKeySet`, `0x4B45` key id, `kestrel rotate`).
- Split LoC budget: 5,000 production lines + 2,000 test lines.
- Two-generation Bloom replay filter, URI SNI/mbps validation.
- `THREAT_MODEL.md`, audit package script, cosign installer verification,
  CycloneDX SBOM and provenance artifacts, shellcheck CI gate.

### Changed

- KDF labels moved from `Kestrel-v1*` to `Kestrel-v2*`; v1.1.x peers are not
  interoperable with v2.0.0 peers.

[2.0.0]: https://github.com/BenjaminAnde/kestrel/releases/tag/v2.0.0

## [1.1.4] - 2026-12-06

First public release.

### Added

- Hybrid `X25519 + ML-KEM-768` handshake inside a Chrome-shaped TLS 1.3 ClientHello.
- REALITY-style decoy fallback to the probed SNI.
- Stealth tag with replay cache.
- Masked 17-byte UDP header, BLAKE3 port hopping and XOR-FEC (8+1).
- TCP failover with automatic probe back to UDP.
- IPv4/IPv6 dual stack and `--auto-route` with rollback on exit.
- One-line server installer and `kestrel://` connection URIs.

[Unreleased]: https://github.com/BenjaminAnde/kestrel/compare/v2.0.0...HEAD
[1.1.4]: https://github.com/BenjaminAnde/kestrel/releases/tag/v1.1.4
