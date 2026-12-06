# Changelog

All notable changes to Kestrel are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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

[Unreleased]: https://github.com/BenjaminAnde/kestrel/compare/v1.1.4...HEAD
[1.1.4]: https://github.com/BenjaminAnde/kestrel/releases/tag/v1.1.4
