# Kestrel v3.1.0 — Benchmarks

**No tunnel throughput or latency measurements are published yet.** The final
[v3.1.0 audit](AUDIT.md#итоговая-проверка-v310--2026-12-13) records **94 tests**
and combat **`FAIL_COUNT=0`**, exit 0. These are correctness results; neither a
combat pass nor an FEC recovery counter measures throughput.

## Network baseline

[scripts/bench.sh](scripts/bench.sh) creates a disposable netns/veth pair and
runs `iperf3` directly over it. It does **not** start Kestrel or use a TUN device.
Run it as root on Linux with `iproute2`, `tc`, `iperf3` and Python 3 installed:

```bash
sudo bash scripts/bench.sh
```

The script runs four combinations of **0% / 15% loss** and **1280 / 1500 MTU**.
It applies `tc netem` with the selected loss and **20 ms delay** on the
server-side veth, then runs a five-second TCP stream from client to server.
The configured delay is not a measured RTT. Override duration and output path
with `KESTREL_BENCH_DURATION` and `KESTREL_BENCH_OUT`, for example:

```bash
sudo env KESTREL_BENCH_DURATION=30 KESTREL_BENCH_OUT=bench-results.json bash scripts/bench.sh
```

The JSON contains loss, MTU, sender throughput, retransmits and available RTT
fields copied from `iperf3`. Missing fields can be `null`; the script does not
calculate latency percentiles. Preserve the raw `iperf3` output and collect a
separate latency distribution when reporting p50/p95.

## Measuring the tunnel

Use a disposable environment based on the topology in
[combat_test.sh](scripts/combat_test.sh), with the release client/server,
compatible UDP hopping ranges and an allowed destination behind the server.
Run `iperf3` traffic through the TUN route, verify the route and capture the
outer interface to confirm the selected transport. Collect clean UDP,
lossy UDP with FEC and forced TCP fallback as separate cases. Do not describe
direct veth traffic as tunnel throughput.

For a useful comparison:

1. Record the full commit, toolchain, release build flags, kernel, architecture,
   CPU model and crypto acceleration availability.
2. Save redacted configs, MTUs, route/firewall rules, netem parameters,
   `iperf3` version, stream count, direction and duration.
3. Repeat each scenario and report the run count, central value and spread.
   Capture throughput, CPU usage, retransmits and independently measured latency.
4. Record FEC recovery and failover/failback events alongside performance,
   including any runs that failed correctness checks. Never average a failed
   transport transition into a successful performance claim.

## Results

| Path | Loss | Throughput | p50 / p95 RTT | CPU | FEC recovered |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Direct netns/veth baseline | 0% / 15% | TBD | TBD | TBD | N/A |
| Kestrel UDP | 0% | TBD | TBD | TBD | TBD |
| Kestrel UDP + XOR-FEC | 15% | TBD | TBD | TBD | TBD |
| Kestrel TCP fallback | UDP blocked | TBD | TBD | TBD | N/A on TCP |

Values remain **TBD** until measured and published with their artifacts.
Repeat measurements after changes to framing, cryptography, FEC or buffer
ownership. Real VPS and filtering-network results should be reported separately
from local netns measurements.

## Correctness gate

The release gate is **`FAIL_COUNT=0` and exit 0** from combat QA. Its local
“Level 2” scenario set includes ACL isolation, keepalive, FEC, slowloris,
multiple clients, active probing, UDP blockade with TCP failover/failback and
rollback. It is not external certification or a performance benchmark.
See [RELEASE.md](RELEASE.md) for validation and [AUDIT.md](AUDIT.md) for the
recorded v3.1.0 results.
