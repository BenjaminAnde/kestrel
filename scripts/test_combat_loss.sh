#!/usr/bin/env bash
set -euo pipefail

# shellcheck source=scripts/combat_loss.sh
source "$(dirname "$0")/combat_loss.sh"

for expected in 0 1 12 100 0.5 10.5 14.5 99.5; do
  actual=$(printf '200 packets transmitted, 171 received, %s%% packet loss, time 1999ms\n' "$expected" | ping_loss_percent)
  [[ "$actual" == "$expected" ]] || { printf 'loss %s: got %s\n' "$expected" "$actual" >&2; exit 1; }
done

for malformed in '' 'ping: network unreachable' '200 packets transmitted, ?% packet loss'; do
  [[ "$(printf '%s\n' "$malformed" | ping_loss_percent)" == 100 ]]
done
[[ "$(printf '2 packets transmitted, 50%% packet loss\n200 packets transmitted, 10.5%% packet loss\n' | ping_loss_percent)" == 10.5 ]]
for sample in '10.5 0' '14.5 1' '12 1'; do
  read -r loss expected_status <<< "$sample"
  status=0
  awk -v l="$loss" -v t=12 'BEGIN { exit !(l < t) }' || status=$?
  [[ "$status" == "$expected_status" ]]
done
printf 'combat loss parser: all fixtures passed\n'
