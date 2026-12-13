#!/usr/bin/env bash
# Two netns connected by a veth pair for manual Kestrel integration testing.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/release"
CLI="${CLI:-$BIN/kestrel}"
SRV="${SRV:-$BIN/kestreld}"
SNS=kestrel-srv
CNS=kestrel-cli

cleanup() {
  ip netns del "$SNS" 2>/dev/null || true
  ip netns del "$CNS" 2>/dev/null || true
}
trap cleanup EXIT
cleanup

ip netns add "$SNS"
ip netns add "$CNS"
ip link add kestrel-veth0 type veth peer name kestrel-veth1
ip link set kestrel-veth0 netns "$SNS"
ip link set kestrel-veth1 netns "$CNS"
ip -n "$SNS" addr add 10.9.0.1/24 dev kestrel-veth0
ip -n "$CNS" addr add 10.9.0.2/24 dev kestrel-veth1
ip -n "$SNS" link set kestrel-veth0 up
ip -n "$CNS" link set kestrel-veth1 up
ip netns exec "$SNS" sysctl -w net.ipv4.ip_forward=1 >/dev/null
ip netns exec "$CNS" sysctl -w net.ipv4.ip_forward=1 >/dev/null

echo "server namespace: $SNS (10.9.0.1)"
echo "client namespace: $CNS (10.9.0.2)"
echo "run: sudo ip netns exec $SNS $SRV --config server.toml"
echo "run: sudo ip netns exec $CNS $CLI --config client.toml"

if (($#)); then
  "$@"
elif [[ -t 0 ]]; then
  read -r -p "Press Enter to remove the namespaces... " _
else
  echo "pass a command or run this script in a terminal to keep the namespaces alive" >&2
fi
