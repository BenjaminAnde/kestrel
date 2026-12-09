# Kestrel v3.0.0 — Benchmarks

All numbers must be reproducible in a disposable netns/veth pair. The harness
is `scripts/bench.sh` (see below); results are committed as `bench-results.json`.

## Method

```bash
sudo bash scripts/bench.sh
```

The script creates two netns, a veth pair, starts `kestreld`/`kestrel` and runs:

- `iperf3 -c <tun-ip> -t 10 -J` for TCP-over-tunnel throughput;
- `tc netem delay 20ms loss 15% reorder 10%` for lossy runs;
- MTU 1280 and 1500;
- FEC on/off, BBR-lite on/off.

It records p50/p95/p99 RTT, throughput, FEC recovery count and
`FAIL_COUNT`. WireGuard is measured on the same veth pair as a baseline.

## Reporting format

| Scenario | Throughput | p50 RTT | p95 RTT | FEC recovered |
|---|---|---|---|---|
| clean, FEC off | TBD | TBD | TBD | 0 |
| 15% loss, FEC on | TBD | TBD | TBD | TBD |

> Values are intentionally left as TBD until the first netns run on the
> release hardware. Do not invent numbers. Re-run on every wire bump.

## Level 2 criteria (SPEC §12)

`FAIL_COUNT=0` across all ten `combat_test.sh` scenarios, including:
ACL isolation, keepalive, FEC recovery, slowloris, multi-tenancy,
UDP blockade with TCP failover/failback, SIGTERM rollback and active probing.
