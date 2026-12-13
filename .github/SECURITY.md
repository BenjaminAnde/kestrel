# Security Policy

## Supported Versions

The current release is **v3.2.5**, using **Wire v4**. Please reproduce reports
on this version when possible. Older releases should be upgraded; backports
are not promised. Read the [changelog](../CHANGELOG.md) before upgrading both
endpoints: Wire v4 is incompatible with Wire v3 (`v3.1.x`), so upgrade both together.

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

Kestrel has undergone **four AI-assisted audits** and has **not received an
independent human security audit**. The [current audit](../AUDIT.md) records
the closure of seven confirmed V304 P0/P1 findings and the final v3.1.0 checks:
**94 tests**, **5161 / 5200 production LoC**, **2247 / 2250 test LoC**, and
combat **`FAIL_COUNT=0`**, exit 0, on 2026-12-13.

The [v3.2.5 verification](../docs/VERIFICATION_V325.md) records current checks
for Wire v4 compatibility, the userspace proxy and deployment packages.
The [audit archive](../docs/audits/README.md) preserves older
findings and snapshot-specific verdicts. Shared-PSK impersonation and global
capacity limits remain; see the [threat model](../THREAT_MODEL.md) and
[technical debt register](../docs/TECH_DEBT.md).

## Scope

In scope:

- handshake, stealth tag and replay cache
- data-plane framing, header masking, port hopping and FEC
- TUN device handling and route / nftables setup
- SOCKS5 and HTTP CONNECT listeners, tunneled DNS and userspace routing
- key handling and configuration parsing

Out of scope:

- attacks that require a compromised host or root access
- generic traffic-analysis attacks that apply to any VPN
- third-party dependencies (please report upstream, but tell us too)
