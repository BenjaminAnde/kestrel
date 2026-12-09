# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 3.0.x   | :white_check_mark: |
| 2.0.x   | :white_check_mark: (security fixes only) |
| < 2.0   | :x:                |

## Reporting a Vulnerability

Please do **not** open a public issue for security problems.

Use GitHub's private vulnerability reporting:
<https://github.com/BenjaminAnde/kestrel/security/advisories/new>

Include, when possible:

- Kestrel version and platform (x86_64 / aarch64)
- Relevant configuration (redact keys, seeds and the stealth PSK)
- Steps to reproduce or a proof of concept
- Impact assessment and logs

We aim to acknowledge reports within 72 hours and to provide a triage
decision within 7 days. Fix timelines depend on severity.

## Audit Status

The core protocol has undergone five extensive AI-assisted security audits.
The v3.0.0 audit (`AUDIT2026.md`) found one critical and nine high findings;
all were addressed in v3.0.1. It has **not** yet received a formal
third-party human audit. Treat the current release accordingly when deploying
in high-risk environments.

## Scope

In scope:

- handshake, stealth tag and replay cache
- data-plane framing, header masking, port hopping and FEC
- TUN device handling and route / nftables setup
- key handling and configuration parsing

Out of scope:

- attacks that require a compromised host or root access
- generic traffic-analysis attacks that apply to any VPN
- third-party dependencies (please report upstream, but tell us too)
