#!/usr/bin/env bash
# Reproducible iperf3/netem benchmark for Kestrel (see BENCHMARKS.md).
# Creates a disposable veth pair between two netns, applies loss and MTU per
# scenario and writes real iperf3 JSON summaries to KESTREL_BENCH_OUT.
set -euo pipefail
cd "$(dirname "$0")/.."

for tool in iperf3 ip tc python3; do
  command -v "$tool" >/dev/null 2>&1 || { echo "$tool required" >&2; exit 1; }
done
[[ $(id -u) -eq 0 ]] || { echo "root (or sudo) required for netns" >&2; exit 1; }

OUT="${KESTREL_BENCH_OUT:-bench-results.json}"
DURATION="${KESTREL_BENCH_DURATION:-5}"
[[ $# == 0 || ( $# == 1 && $1 == --tunnel ) ]] || { echo 'usage: bench.sh [--tunnel]' >&2; exit 2; }
[[ $DURATION =~ ^[1-9][0-9]*$ ]] || { echo 'duration must be positive integer seconds' >&2; exit 2; }
if [[ ${1:-} == --tunnel ]]; then
  for tool in ping nft ethtool ss; do
    command -v "$tool" >/dev/null || { echo "$tool required" >&2; exit 1; }
  done
  exec python3 scripts/bench_tunnel.py "$OUT" "$DURATION" "${KESTREL_BENCH_RUNS:-3}"
fi
CN=ks_bench_c_$$
SN=ks_bench_s_$$
V1=kbc$$
V2=kbs$$
TMPD="$(mktemp -d)"

cleanup() {
  if [[ -n ${server:-} ]]; then kill "$server" 2>/dev/null || true; fi
  if [[ -n ${client_created:-} ]]; then ip netns del "$CN"; fi
  if [[ -n ${server_created:-} ]]; then ip netns del "$SN"; fi
  rm -rf "$TMPD"
}
trap cleanup EXIT

ip netns add "$CN"
client_created=1
ip netns add "$SN"
server_created=1
ip link add "$V1" netns "$CN" type veth peer name "$V2" netns "$SN"
ip -n "$CN" link set lo up
ip -n "$SN" link set lo up
ip -n "$CN" addr add 10.200.0.2/24 dev "$V1"
ip -n "$SN" addr add 10.200.0.1/24 dev "$V2"
ip -n "$CN" link set "$V1" up
ip -n "$SN" link set "$V2" up

for loss in 0 15; do
  for mtu in 1280 1500; do
    ip -n "$CN" link set "$V1" mtu "$mtu"
    ip -n "$SN" link set "$V2" mtu "$mtu"
    ip netns exec "$SN" tc qdisc replace dev "$V2" root netem loss "${loss}%" delay 20ms
    ip netns exec "$SN" iperf3 -s -1 -p 5201 >"$TMPD/server-${loss}-${mtu}.log" 2>&1 &
    server=$!
    sleep 0.5
    if ! ip netns exec "$CN" iperf3 -c 10.200.0.1 -t "$DURATION" -J -p 5201 \
        >"$TMPD/case-${loss}-${mtu}.json" 2>"$TMPD/error-${loss}-${mtu}.log"; then
      echo "iperf3 failed for loss=$loss mtu=$mtu: $(cat "$TMPD/error-${loss}-${mtu}.log")" >&2
      exit 1
    fi
    wait "$server"
    server=
    ip netns exec "$SN" tc qdisc del dev "$V2" root 2>/dev/null || true
  done
done

python3 - "$TMPD" "$OUT" <<'PY'
import glob, json, os, sys
tmp, out = sys.argv[1:]
results = []
for path in sorted(glob.glob(os.path.join(tmp, "case-*.json"))):
    _, loss, mtu = os.path.basename(path)[:-5].split("-")
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    streams = data.get("end", {}).get("streams", [])
    sender = streams[0].get("sender", {}) if streams else {}
    receiver = streams[0].get("receiver", {}) if streams else {}
    results.append({
        "loss_pct": int(loss),
        "mtu": int(mtu),
        "bits_per_second": sender.get("bits_per_second"),
        "retransmits": sender.get("retransmits"),
        "mean_rtt_us": sender.get("mean_rtt_us"),
        "p95_rtt_us": receiver.get("p95_rtt_us"),
    })
with open(out, "w", encoding="utf-8") as f:
    json.dump({"generator": "scripts/bench.sh (iperf3 + tc netem)", "scenarios": results}, f, indent=2)
    f.write("\n")
print(f"wrote {out} ({len(results)} scenarios)")
PY
