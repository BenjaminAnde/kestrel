#!/usr/bin/env bash
# Combat test: two netns + veth, decoy fallback, tc netem, active probing,
# UDP blockade via nftables -> TCP failover -> UDP failback.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="$ROOT/target/release"
CLI="${CLI:-$BIN/kestrel}"
SRV="${SRV:-$BIN/kestreld}"
SNS=kestrel-combat-srv
CNS=kestrel-combat-cli
WORK="$ROOT/.combat"
PORT=58321
DECOY_PORT=9443
SRV_PID=""
CLI_PID=""
DECOY_PID=""
FAIL_COUNT=0
TCPDUMP_PIDS=""
DIAG="$ROOT/diagnostics"
CLI_PCAP=/tmp/cli.pcap
SRV_PCAP=/tmp/srv.pcap

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

start_capture() {
  if ! command -v tcpdump >/dev/null 2>&1; then
    log "WARN: tcpdump not found — packet capture disabled"
    return
  fi
  ip netns exec "$CNS" tcpdump -i any -s0 -nn -w "$CLI_PCAP" 'udp or tcp' >/dev/null 2>&1 &
  TCPDUMP_PIDS="$TCPDUMP_PIDS $!"
  ip netns exec "$SNS" tcpdump -i any -s0 -nn -w "$SRV_PCAP" 'udp or tcp' >/dev/null 2>&1 &
  TCPDUMP_PIDS="$TCPDUMP_PIDS $!"
  log "tcpdump started (client=$CLI_PCAP server=$SRV_PCAP)"
}

stop_capture() {
  for p in $TCPDUMP_PIDS; do kill -TERM "$p" 2>/dev/null || true; done
  if [ -n "$TCPDUMP_PIDS" ]; then sleep 1; fi
  TCPDUMP_PIDS=""
}

collect_diagnostics() {
  local found=0
  for f in /tmp/cli.log /tmp/srv.log /tmp/cli_nft.txt /tmp/srv_nft.txt \
           /tmp/cli_route.txt "$CLI_PCAP" "$SRV_PCAP"; do
    if [ -f "$f" ]; then found=1; fi
  done
  if [ "$found" -eq 0 ]; then return; fi
  mkdir -p "$DIAG"
  for f in /tmp/cli.log /tmp/srv.log /tmp/cli_nft.txt /tmp/srv_nft.txt \
           /tmp/cli_route.txt "$CLI_PCAP" "$SRV_PCAP"; do
    if [ -f "$f" ]; then cp "$f" "$DIAG/" 2>/dev/null || true; fi
  done
  log "diagnostics collected in $DIAG"
}

ping_check() {
  local label="$1"
  log "L3 ping stage: $label"
  log "client netns pids: $(ip netns pids "$CNS" 2>/dev/null | tr '\n' ' ')"
  log "client interfaces:"
  ip netns exec "$CNS" ip -br addr 2>/dev/null || true
  log "client IPv4 routes:"
  ip netns exec "$CNS" ip -4 route 2>/dev/null || true
  log "route to 10.0.0.1:"
  ip netns exec "$CNS" ip -4 route get 10.0.0.1 2>/dev/null || true
  if ip netns exec "$CNS" ping -c 4 -W 1 10.0.0.1; then
    log "L3_PING $label PASS"
  else
    log "L3_PING $label FAIL"
    FAIL_COUNT=$((FAIL_COUNT + 1))
    log "client TUN stats:"
    ip netns exec "$CNS" ip -s link show kestrel-cli0 2>/dev/null || true
    log "server TUN/interface stats:"
    ip netns exec "$SNS" ip -s link show 2>/dev/null || true
  fi
  if ip netns exec "$CNS" ping -6 -c 3 -W 1 fd00:6b65:7374::1; then
    log "L3_PING6 $label PASS"
  else
    log "L3_PING6 $label FAIL"
    FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
}

kill_stale() {
  # `ip netns del` leaves already-running processes in an anonymous netns with
  # the OLD nft rules and an open /tmp/cli.log fd. They are invisible to
  # `ip netns pids $CNS`, so kill by binary name across all namespaces.
  pkill -TERM -x kestrel 2>/dev/null || true
  pkill -TERM -x kestreld 2>/dev/null || true
  pkill -TERM -f 'python3 -c.*9443' 2>/dev/null || true
  pkill -TERM -x tcpdump 2>/dev/null || true
  sleep 1
  pkill -KILL -x kestrel 2>/dev/null || true
  pkill -KILL -x kestreld 2>/dev/null || true
  pkill -KILL -f 'python3 -c.*9443' 2>/dev/null || true
  pkill -KILL -x tcpdump 2>/dev/null || true
}

kill_ns_pids() {
  local ns="$1" p
  for p in $(ip netns pids "$ns" 2>/dev/null); do kill -TERM "$p" 2>/dev/null || true; done
  sleep 0.5
  for p in $(ip netns pids "$ns" 2>/dev/null); do kill -KILL "$p" 2>/dev/null || true; done
}

cleanup() {
  stop_capture
  collect_diagnostics
  for p in "$CLI_PID" "$SRV_PID" "$DECOY_PID"; do
    if [ -n "$p" ]; then kill -INT "$p" 2>/dev/null || true; kill "$p" 2>/dev/null || true; fi
  done
  kill_ns_pids "$CNS"
  kill_ns_pids "$SNS"
  kill_stale
  ip netns del "$SNS" 2>/dev/null || true
  ip netns del "$CNS" 2>/dev/null || true
}
trap cleanup EXIT

log "cleanup previous namespaces"
cleanup
if pgrep -x kestrel >/dev/null 2>&1 || pgrep -x kestreld >/dev/null 2>&1; then
  log "FATAL: stale Kestrel processes survived cleanup — aborting"
  exit 1
fi
mkdir -p "$WORK"
# Fresh artifacts: a stale process holding an old fd would append here.
: > /tmp/cli.log
: > /tmp/srv.log
rm -f "$CLI_PCAP" "$SRV_PCAP"

log "generate server identity"
KEYOUT="$($CLI --genkey --host 10.42.0.1 --port "$PORT" --sni cloudflare.com)"
SEED="$(printf '%s\n' "$KEYOUT" | sed -n 's/^server_seed_hex = //p')"
EK="$(printf '%s\n' "$KEYOUT" | sed -n 's/^server_ek_b64 = //p')"
PSK="$(printf '%s\n' "$KEYOUT" | sed -n 's/^server_stealth_psk_hex = //p')"
if [ -z "$SEED" ] || [ -z "$EK" ] || [ -z "$PSK" ]; then log "FATAL: genkey failed"; exit 1; fi

cat >"$WORK/server.toml" <<EOF
listen = "0.0.0.0:$PORT"
fallback_addr = "10.42.0.1:$DECOY_PORT"
sni = "cloudflare.com"
stealth_psk = "$PSK"
server_seed_hex = "$SEED"
tun_name = "kestrel-srv0"
tun_ip = "10.0.0.1"
tun_ip6 = "fd00:6b65:7374::1"
allowed_ips = ["10.0.0.0/24", "fd00:6b65:7374::/64"]
brutal_mbps = 50
udp_port_range = [30000, 30100]
auto_route = false
EOF
cat >"$WORK/client.toml" <<EOF
server = "10.42.0.1:$PORT"
server_ek_b64 = "$EK"
stealth_psk = "$PSK"
sni = "cloudflare.com"
tun_name = "kestrel-cli0"
tun_ip = "10.0.0.2"
tun_ip6 = "fd00:6b65:7374::2"
assign_ip_from_server = true
allowed_ips = ["0.0.0.0/0", "::/0"]
brutal_mbps = 50
udp_port_range = [30000, 30100]
auto_route = false
fallback_addr = "10.42.0.1:$DECOY_PORT"
EOF

log "create netns + veth"
ip netns add "$SNS"
ip netns add "$CNS"
ip -n "$SNS" link set lo up
ip -n "$CNS" link set lo up
ip link add kc0 type veth peer name kc1
ip link set kc0 netns "$SNS"
ip link set kc1 netns "$CNS"
ip -n "$SNS" addr add 10.42.0.1/24 dev kc0
ip -n "$CNS" addr add 10.42.0.2/24 dev kc1
ip -n "$SNS" link set kc0 up
ip -n "$CNS" link set kc1 up
ip netns exec "$SNS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$CNS" sysctl -qw net.ipv4.ip_forward=1
log "server nft ruleset (must be empty):"
ip netns exec "$SNS" nft list ruleset 2>/dev/null || true
start_capture

log "start decoy fallback server in $SNS"
ip netns exec "$SNS" python3 -c '
import socket, sys
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", int(sys.argv[1])))
srv.listen(8)
while True:
    conn, _ = srv.accept()
    conn.recv(1024)
    conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nDECOY-CA-OK")
    conn.close()
' "$DECOY_PORT" >"$WORK/decoy.log" 2>&1 &
DECOY_PID=$!
log "decoy fallback_addr in server.toml: 10.42.0.1:$DECOY_PORT (bind 0.0.0.0:$DECOY_PORT)"
log "wait for decoy port readiness"
DECOY_READY=0
for _ in $(seq 1 20); do
  if ip netns exec "$SNS" python3 -c 'import socket,sys; s=socket.create_connection(("10.42.0.1", int(sys.argv[1])), 0.2); s.close()' "$DECOY_PORT" 2>/dev/null; then
    DECOY_READY=1
    log "DECOY_READY"
    break
  fi
  sleep 0.2
done
if [ "$DECOY_READY" -ne 1 ]; then
  log "FATAL: decoy did not start on 0.0.0.0:$DECOY_PORT"
  cat "$WORK/decoy.log" 2>/dev/null || true
  FAIL_COUNT=$((FAIL_COUNT + 1))
  exit 1
fi
log "PORT RANGE 30000-30100 enabled via udp_port_range + nft redirect"

log "start kestreld in $SNS"
ip netns exec "$SNS" env RUST_BACKTRACE=1 "$SRV" --config "$WORK/server.toml" --verbose \
  > /tmp/srv.log 2>&1 &
SRV_PID=$!
sleep 1

log "active probing: junk HTTP/TLS to kestreld port must reach decoy"
PROBE="$(ip netns exec "$CNS" python3 -c 'import socket,sys; s=socket.create_connection(("10.42.0.1", int(sys.argv[1])), 2); s.sendall(b"GET / HTTP/1.1\r\nHost: cloudflare.com\r\n\r\n"); print(s.recv(1024).decode(errors="ignore"), end="")' "$PORT" 2>/dev/null || true)"
log "probe response: $PROBE"
case "$PROBE" in
  *DECOY-CA-OK*) log "ACTIVE_PROBING PASS" ;;
  *) log "ACTIVE_PROBING FAIL"; FAIL_COUNT=$((FAIL_COUNT + 1)) ;;
esac

log "apply tc netem: loss 15%, reorder 10%"
ip netns exec "$CNS" tc qdisc replace dev kc1 root netem delay 10ms 2ms loss 15% reorder 10%

log "start kestrel client in $CNS"
ip netns exec "$CNS" env RUST_BACKTRACE=1 "$CLI" --config "$WORK/client.toml" --verbose \
  > /tmp/cli.log 2>&1 &
CLI_PID=$!
sleep 3
log "TUN stage: server should have printed 'peer <cid> -> 10.0.0.2'"
log "kestrel client PID in $CNS: $(ip netns pids "$CNS" 2>/dev/null | tr '\n' ' ')"
ping_check "netem_loss15_reorder10"

log "block UDP for 60s -> expect TCP failover"
# REJECT makes send_to fail immediately -> blocked=true -> immediate failover.
# Only this client-side table is deleted on unblock; the server-side
# kestrel_hop redirect for port hopping lives in $SNS and stays intact.
ip netns exec "$CNS" nft add table inet kestrel_block
ip netns exec "$CNS" nft add chain inet kestrel_block output '{ type filter hook output priority 0 ; policy accept ; }'
ip netns exec "$CNS" nft add rule inet kestrel_block output ip protocol udp reject with icmp type port-unreachable
sleep 60
ping_check "udp_blocked_tcp_failover"

log "unblock UDP -> expect UDP failback within 30s"
log "client nft ruleset BEFORE unblock:"
ip netns exec "$CNS" nft list ruleset 2>&1 || true
ip netns exec "$CNS" nft delete table inet kestrel_block 2>&1 || true
ip netns exec "$CNS" nft flush ruleset 2>/dev/null || true
NFT_AFTER="$(ip netns exec "$CNS" nft list ruleset 2>&1 || true)"
log "client nft ruleset AFTER unblock: ${NFT_AFTER:-<empty>}"
if [ -n "$NFT_AFTER" ]; then
  log "NFT_UNBLOCK FAIL: kestrel_block still present in client netns"
  FAIL_COUNT=$((FAIL_COUNT + 1))
else
  log "NFT_UNBLOCK OK: client ruleset empty"
fi
if ip netns exec "$CNS" conntrack -F >/dev/null 2>&1; then
  log "conntrack flushed successfully"
elif ip netns exec "$CNS" sh -c 'echo 1 > /proc/sys/net/netfilter/nf_conntrack_flush' 2>/dev/null; then
  log "conntrack flushed via nf_conntrack_flush"
else
  log "conntrack tool not found, skipping"
fi
if ip netns exec "$SNS" nft list table inet kestrel_hop >/dev/null 2>&1; then
  log "PORT_HOP_REDIRECT OK (inet kestrel_hop intact in server netns)"
else
  log "PORT_HOP_REDIRECT FAIL: server-side redirect was lost"
  FAIL_COUNT=$((FAIL_COUNT + 1))
fi
ip netns exec "$CNS" nft list ruleset > /tmp/cli_nft.txt 2>&1 || true
ip netns exec "$SNS" nft list ruleset > /tmp/srv_nft.txt 2>&1 || true
ip netns exec "$CNS" ip route > /tmp/cli_route.txt 2>&1 || true
log "network state snapshots written (/tmp/cli_nft.txt, /tmp/srv_nft.txt, /tmp/cli_route.txt)"
sleep 35
ping_check "udp_restored_failback"

log "SIGTERM shutdown: routes and nftables rules must be rolled back"
CLIENT_ROUTE_BEFORE=0
if ip netns exec "$CNS" ip -4 route 2>/dev/null | grep -q '10.0.0.0/24'; then CLIENT_ROUTE_BEFORE=1; fi
HOP_NFT_BEFORE=0
if ip netns exec "$SNS" nft list table inet kestrel_hop >/dev/null 2>&1; then HOP_NFT_BEFORE=1; fi
log "before TERM: client_route=$CLIENT_ROUTE_BEFORE hop_nft=$HOP_NFT_BEFORE"
if [ "$CLIENT_ROUTE_BEFORE" -ne 1 ] || [ "$HOP_NFT_BEFORE" -ne 1 ]; then
  log "FATAL: cleanup preconditions missing"; FAIL_COUNT=$((FAIL_COUNT + 1))
fi

kill -TERM "$CLI_PID" 2>/dev/null || true
wait "$CLI_PID" 2>/dev/null || true
CLI_PID=""
sleep 1
if ip netns exec "$CNS" ip -4 route 2>/dev/null | grep -q '10.0.0.0/24'; then
  log "SIGTERM_ROLLBACK FAIL: client route leaked"; FAIL_COUNT=$((FAIL_COUNT + 1))
else
  log "SIGTERM_ROLLBACK PASS (client routes)"
fi

kill -TERM "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
SRV_PID=""
sleep 1
if ip netns exec "$SNS" nft list table inet kestrel_hop >/dev/null 2>&1; then
  log "SIGTERM_ROLLBACK FAIL: nft kestrel_hop leaked"; FAIL_COUNT=$((FAIL_COUNT + 1))
else
  log "SIGTERM_ROLLBACK PASS (nft)"
fi
log "combat test complete (FAIL_COUNT=$FAIL_COUNT)"
if [ "$FAIL_COUNT" -ne 0 ]; then exit 1; fi
