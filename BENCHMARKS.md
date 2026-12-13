# Kestrel v3.2.2 — Tunnel Benchmarks

On **2026-12-13** the v3.2.2 release binaries delivered a median **206.763 Mbps**
over UDP with 0% configured loss. All six UDP runs stayed on UDP. At 15% loss,
the endpoints recovered **65 packets per run** at the median. These measurements
cover a single Linux host and the working tree based on
`8d4e2f9f3f2e711fa6a3ae71018cd94a77e5f8bf`.

## Test stand and method

| Component | Configuration |
| :--- | :--- |
| CPU | Intel Core i5-3570 @ 3.40 GHz with AES-NI and PCLMULQDQ |
| OS / kernel | Linux 6.17.0-29-generic, x86_64 |
| Rust | 1.100.0, workspace release profile, thin LTO, one codegen unit |
| iperf3 | 3.16 |
| Network | Two Linux network namespaces joined by a `veth` pair (MTU 1500), TUN MTU 1340 |
| Offloads | TSO, GSO and GRO disabled on the `veth` endpoints |
| Delay / loss | `tc netem` on server egress only, 10,000-packet queue, 20 ms delay, 0% or 15% loss |
| Workload | One 10-second TCP download (`iperf3 -R`) with concurrent ICMP RTT sampling at 20 Hz |
| Repetitions | Three per profile; report the median of run-level values |

The [driver](scripts/bench_tunnel.py) sends the direct stream to `10.200.0.1`.
For Kestrel it checks that `10.0.0.1` routes through `ktun0` and the outer peer
through `vc`. Each tunnel run starts fresh processes on port 58321 with
`--no-auto-route`. The 50 Mbps client UDP pacer setting applies to the uplink.
The measured stream goes from server to client. XOR-FEC (8+1) runs in both UDP
profiles. For fallback the client drops outbound UDP to port 58321 before timing.

The driver checks server egress counters on `vs` and the client transition log.
It rejects mixed transports, reconnects and unexpected state changes. Each TCP
run must show a single `UDP_ACTIVE -> TCP_FALLBACK` transition.

- Throughput uses the receiver's `end.sum_received.bits_per_second` in decimal Mbps.
- The driver starts `ping` after both iperf3 connections open and calculates
  nearest-rank p50 and p95 from replies. Each column reports the median of the
  three run-level values.
- CPU adds iperf3's host and remote percentages to both Kestrel processes'
  user and system CPU times from `/proc`, divided by elapsed wall time. One
  fully occupied core is 100%. The direct runs include only iperf3.
- FEC counts sum both processes' `fec_recovered_total` at shutdown. A recovery
  counts only after the reconstructed packet passes data AEAD verification.

## Reproduce the run

The Linux host needs TUN, `iproute2`, `nft`, `ethtool`, `ping`, `iperf3`,
Python 3 and root privileges for network namespaces.

```bash
cargo build --release --workspace --bins --locked
sudo -n env KESTREL_BENCH_DURATION=10 KESTREL_BENCH_RUNS=3 \
  KESTREL_BENCH_OUT=bench-results.json bash scripts/bench.sh --tunnel
```

[`bench.sh --tunnel`](scripts/bench.sh) runs all five profiles and saves the
raw iperf3 JSON, ping samples, qdisc statistics, transport counters and summaries.
The standalone `bench.sh` mode measures direct forward traffic at two MTUs.
All rows below come from `--tunnel`.

## Results

| Path | Loss / condition | Throughput | p50 / p95 RTT | Aggregate CPU | FEC recovered (median) |
| :--- | :--- | ---: | ---: | ---: | ---: |
| Direct netns/veth | 0% | 909.902 Mbps | 20.0 / 20.1 ms | 12.2% | N/A |
| Direct netns/veth | 15% | 0.839 Mbps | 20.1 / 20.1 ms | 0.2% | N/A |
| Kestrel UDP | 0% | 206.763 Mbps | 20.3 / 22.2 ms | 105.6% | 4 |
| Kestrel UDP + XOR-FEC | 15% netem loss | 1.153 Mbps | 20.4 / 21.1 ms | 3.5% | 65 |
| Kestrel TCP fallback | UDP blocked | 255.951 Mbps | 49.8 / 87.4 ms | 104.6% | N/A on TCP |

### Spread and transport checks

Cells list runs 1, 2 and 3 in execution order. Retransmissions refer to the
iperf3 TCP stream. RTT samples count successful ping replies.

| Profile | Throughput (Mbps) | p95 (ms) | RTT samples | Retransmissions | FEC recovered |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Direct 0% | 1063.922 / 648.826 / 909.902 | 20.1 / 20.1 / 20.1 | 199 / 199 / 199 | 2745 / 2823 / 3566 | N/A |
| Direct 15% | 0.839 / 0.839 / 0.944 | 20.1 / 20.1 / 20.1 | 166 / 174 / 164 | 150 / 172 / 147 | N/A |
| UDP 0% | 256.157 / 206.763 / 143.018 | 22.1 / 22.5 / 22.2 | 196 / 198 / 198 | 808 / 415 / 162 | 4 / 4 / 2 |
| UDP 15% | 1.153 / 1.258 / 1.049 | 21.0 / 21.1 / 47.2 | 171 / 180 / 170 | 169 / 169 / 146 | 65 / 69 / 58 |
| TCP fallback | 367.362 / 255.951 / 186.633 | 44.5 / 87.4 / 107.0 | 198 / 197 / 197 | 206 / 849 / 987 | N/A |

The UDP runs recorded zero outer TCP packets and no transitions. Every TCP run
recorded zero outer UDP packets, positive TCP traffic and the expected transition.
At 0% configured loss `netem` dropped zero packets. FEC can reconstruct a packet
before the original arrives, so its counter alone cannot establish permanent loss.
The direct and tunneled 15% profiles differ in encapsulation, MTU and FEC.
Isolating the effect of FEC would require a matching UDP run with FEC disabled.

### Release-binary SHA-256

| Binary | SHA-256 |
| :--- | :--- |
| `target/release/kestrel` | `9161b9ca22bf5ab5603493c01ca31b409debc38cd4c80e950fe56cdd5ddb9d9b` |
| `target/release/kestreld` | `b6ff6199c15ee932e8a9d941bca561fbc803913d25f37c48583023124f1c35cd` |

## Correctness gate

The release gate is **`FAIL_COUNT=0` and exit 0** from combat QA. The local
scenario set includes ACL isolation, keepalive, FEC, slowloris, multiple clients,
active probing, UDP blockade with TCP failover/failback and rollback.
See [RELEASE.md](RELEASE.md) and
[Stage 2 verification](docs/VERIFICATION.md#v322).
