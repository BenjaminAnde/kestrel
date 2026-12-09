# Kestrel v3.0.1 — Benchmarks

All numbers must be reproducible in a disposable netns/veth pair. The harness
is `scripts/bench.sh` (see below); results are written to `bench-results.json`.

## Method

```bash
sudo bash scripts/bench.sh
```

The script creates two netns, a veth pair, and runs real `iperf3` TCP streams
across it (`iperf3 -c 10.200.0.1 -t 5 -J`). Each scenario applies
`tc netem loss 0|15% delay 20ms` and sets MTU 1280/1500 on both veth ends.
Results (throughput, retransmits, RTT) are parsed from iperf3 JSON into
`bench-results.json`; override duration with `KESTREL_BENCH_DURATION` and the
output path with `KESTREL_BENCH_OUT`.

This is the network baseline. Throughput *through the tunnel* is measured by
running `scripts/combat_test.sh` inside the same netns, with the Kestrel
client/server started as in that harness; its `FAIL_COUNT` and FEC counters
are recorded alongside the baseline numbers.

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
