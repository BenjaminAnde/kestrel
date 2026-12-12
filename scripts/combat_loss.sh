#!/usr/bin/env bash

# Read the final English ping summary without truncating fractional loss.
ping_loss_percent() {
  local loss
  loss=$(LC_ALL=C sed -nE 's/.*, ([0-9]+([.][0-9]+)?)% packet loss.*/\1/p' | tail -1)
  printf '%s\n' "${loss:-100}"
}
