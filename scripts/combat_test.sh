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
FORGER=""
WORK="$ROOT/.combat"
PORT=58321
DECOY_PORT=9443
SRV_PID=""
CLI_PID=""
DECOY_PID=""
FAIL_COUNT=0

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

# Builds a throw-away datagram forger outside the workspace (no new project dependency).
build_forger() {
  mkdir -p "$WORK/forger/src"
  cat > "$WORK/forger/Cargo.toml" <<'EOF'
[package]
name = "kestrel-forger"
version = "0.0.0"
edition = "2021"
[workspace]
[dependencies]
blake3 = "=1.8.9"
EOF
  cat > "$WORK/forger/src/main.rs" <<'EOF'
use std::io::Write;
fn hex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ek = hex(a.get(1).map(String::as_str).unwrap_or(""));
    let cid = u64::from_str_radix(a.get(2).map(String::as_str).unwrap_or("0"), 16).unwrap_or(0);
    let seq: u64 = a.get(3).and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
    let flags = a.get(4).and_then(|s| u8::from_str_radix(s, 16).ok()).unwrap_or(0);
    let key = blake3::derive_key("kestrel-hdr", &ek);
    let mut raw = Vec::with_capacity(33);
    raw.push(flags);
    raw.extend_from_slice(&cid.to_be_bytes());
    raw.extend_from_slice(&seq.to_be_bytes());
    raw.extend_from_slice(&[0u8; 16]);
    let mut h = blake3::Hasher::new();
    h.update(&key);
    h.update(b"kestrel-hdr-mask");
    h.update(&raw[17..33]);
    let d = h.finalize();
    for i in 0..17 { raw[i] ^= d.as_bytes()[i]; }
    let _ = std::io::stdout().write_all(&raw);
}
EOF
  cargo build --offline -q --manifest-path "$WORK/forger/Cargo.toml"
  FORGER="$WORK/forger/target/debug/kestrel-forger"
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

cleanup() {
  for p in "$CLI_PID" "$SRV_PID" "$DECOY_PID"; do
    if [ -n "$p" ]; then kill -INT "$p" 2>/dev/null || true; kill "$p" 2>/dev/null || true; fi
  done
  ip netns del "$SNS" 2>/dev/null || true
  ip netns del "$CNS" 2>/dev/null || true
}
trap cleanup EXIT

log "cleanup previous namespaces"
cleanup
mkdir -p "$WORK"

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
ip -n "$CNS" addr add 10.42.0.3/24 dev kc1
ip -n "$SNS" link set kc0 up
ip -n "$CNS" link set kc1 up
ip netns exec "$SNS" sysctl -qw net.ipv4.ip_forward=1
ip netns exec "$CNS" sysctl -qw net.ipv4.ip_forward=1
log "server nft ruleset (must be empty):"
ip netns exec "$SNS" nft list ruleset 2>/dev/null || true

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
ip netns exec "$SNS" env RUST_BACKTRACE=1 "$SRV" --config "$WORK/server.toml" \
  > >(sed 's/^/[SRV] /') 2>&1 &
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
ip netns exec "$CNS" env RUST_BACKTRACE=1 "$CLI" --config "$WORK/client.toml" \
  > >(tee "$WORK/client.log" | sed 's/^/[CLI] /') 2>&1 &
CLI_PID=$!
sleep 3
log "TUN stage: server should have printed 'peer <cid> -> 10.0.0.2'"
log "kestrel client PID in $CNS: $(ip netns pids "$CNS" 2>/dev/null | tr '\n' ' ')"
ping_check "netem_loss15_reorder10"

log "block UDP for 60s -> expect TCP failover"
ip netns exec "$CNS" nft add table inet kestrel_block
ip netns exec "$CNS" nft add chain inet kestrel_block output '{ type filter hook output priority 0 ; policy accept ; }'
ip netns exec "$CNS" nft add rule inet kestrel_block output ip protocol udp drop
sleep 60
ping_check "udp_blocked_tcp_failover"

log "unblock UDP -> expect UDP failback within 30s"
ip netns exec "$CNS" nft delete table inet kestrel_block
sleep 35
ping_check "udp_restored_failback"

log "forged seq=u64::MAX with garbage tag must not kill the session"
CID_HEX=$(sed -n 's/.*conn_id=0x\([0-9a-fA-F]*\).*/\1/p' "$WORK/client.log" | tail -1)
EK_HEX=$(printf '%s' "$EK" | base64 -d | od -An -tx1 | tr -d ' \n')
if [ -z "$CID_HEX" ] || [ -z "$EK_HEX" ]; then
  log "FATAL: cannot derive forger inputs from client log / EK"
  FAIL_COUNT=$((FAIL_COUNT + 1))
else
  build_forger
  "$FORGER" "$EK_HEX" "$CID_HEX" 18446744073709551615 00 > "$WORK/forged_seq.bin"
  ip netns exec "$CNS" python3 -c 'import socket,sys; d=open(sys.argv[2],"rb").read(); s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(d,(sys.argv[1],int(sys.argv[3])))' 10.42.0.1 "$WORK/forged_seq.bin" "$PORT"
  sleep 1
  ping_check "forged_seq_u64_max"
fi

log "raw probe with spoofed source must not be reflected"
if [ -n "$CID_HEX" ]; then
  "$FORGER" "$EK_HEX" "$CID_HEX" 1 20 > "$WORK/forged_probe.bin"
  ip netns exec "$CNS" python3 -c '
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("10.42.0.3", int(sys.argv[1])))
s.settimeout(2)
try:
    s.recvfrom(2048)
    print("REPLY")
except socket.timeout:
    print("NO_REPLY")
' 40000 > "$WORK/probe_reply.txt" 2>&1 &
  SPOOF_LISTENER=$!
  sleep 0.3
  ip netns exec "$CNS" python3 -c 'import socket,sys; d=open(sys.argv[1],"rb").read(); s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.42.0.3",int(sys.argv[2]))); s.sendto(d,("10.42.0.1",int(sys.argv[3])))' "$WORK/forged_probe.bin" 40000 "$PORT"
  wait "$SPOOF_LISTENER" || true
  if grep -q NO_REPLY "$WORK/probe_reply.txt"; then
    log "PROBE_REFLECTION PASS"
  else
    log "PROBE_REFLECTION FAIL"; FAIL_COUNT=$((FAIL_COUNT + 1))
  fi
else
  log "PROBE_REFLECTION SKIP (no conn_id)"
fi

log "shutdown"
kill -INT "$CLI_PID" 2>/dev/null || true
kill "$SRV_PID" 2>/dev/null || true
wait "$CLI_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
log "combat test complete (FAIL_COUNT=$FAIL_COUNT)"
if [ "$FAIL_COUNT" -ne 0 ]; then exit 1; fi
