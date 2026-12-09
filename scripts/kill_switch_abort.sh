#!/usr/bin/env bash
# HIGH-01 integration test: a SIGKILL'd client must not leave split routes or
# an nft kill-switch behind. Run inside a disposable netns with a test server;
# the external watchdog (systemd ExecStopPost) is simulated by the cleanup hook.
set -euo pipefail
cd "$(dirname "$0")/.."

command -v ip >/dev/null 2>&1 || { echo "ip required" >&2; exit 1; }
[[ $(id -u) -eq 0 ]] || { echo "root/netns required" >&2; exit 77; }
: "${KESTREL_TEST_URI:?set KESTREL_TEST_URI to a test server kestrel:// URI}"
TUN="${KESTREL_TEST_TUN:-kestrel0}"
BIN=target/debug/kestrel

cargo build -q -p kestrel-cli --bin kestrel
cleanup() { "$BIN" --cleanup-tun "$TUN" >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup

"$BIN" --uri "$KESTREL_TEST_URI" --auto-route >/tmp/kestrel_abort.log 2>&1 &
pid=$!
installed=0
for _ in $(seq 1 80); do
  if ip route show 0.0.0.0/1 dev "$TUN" 2>/dev/null | grep -q .; then installed=1; break; fi
  sleep 0.25
done
if [[ $installed -ne 1 ]]; then
  echo "FAIL: kill-switch routes were never installed" >&2
  cat /tmp/kestrel_abort.log >&2
  exit 1
fi

kill -9 "$pid" 2>/dev/null || true
wait "$pid" 2>/dev/null || true
cleanup # ExecStopPost equivalent: Drop cannot run after SIGKILL

if ip route show 0.0.0.0/1 dev "$TUN" 2>/dev/null | grep -q . \
   || ip route show 128.0.0.0/1 dev "$TUN" 2>/dev/null | grep -q . \
   || ip -6 route show ::/1 dev "$TUN" 2>/dev/null | grep -q .; then
  echo "FAIL: kill-switch routes leaked after SIGKILL" >&2
  exit 1
fi
if nft list table inet kestrel_kill >/dev/null 2>&1; then
  echo "FAIL: nft kill-switch table leaked after SIGKILL" >&2
  exit 1
fi
echo "PASS: kill-switch fully rolled back after SIGKILL"
