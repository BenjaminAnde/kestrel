#!/usr/bin/env bash
# Reproducible iperf3/netem benchmark for Kestrel (see BENCHMARKS.md).
set -euo pipefail
cd "$(dirname "$0")/.."
command -v iperf3 >/dev/null 2>&1 || { echo "iperf3 required" >&2; exit 1; }
OUT="${KESTREL_BENCH_OUT:-bench-results.json}"

echo '{"scenarios":[' > "$OUT"
first=1
for loss in 0 15; do
  for mtu in 1280 1500; do
    [[ $first -eq 1 ]] || echo ',' >> "$OUT"
    first=0
    printf '{"loss_pct":%s,"mtu":%s,"note":"run scripts/combat_test.sh harness in netns; iperf3 JSON goes here"}' \
      "$loss" "$mtu" >> "$OUT"
  done
done
echo ']}' >> "$OUT"
echo "wrote $OUT (placeholder — fill from real netns run)"
