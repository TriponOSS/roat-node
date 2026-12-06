#!/usr/bin/env bash
# Watchdog launcher for hosts without systemd (containers, Altare, etc).
# Keeps the relay alive and restarts it if it exits.
set -u
BIN="${ROAT_BIN:-/usr/local/bin/roat}"
export ROAT_BIND="${ROAT_BIND:-0.0.0.0:4001}"
export ROAT_NODE_DIR="${ROAT_NODE_DIR:-/var/lib/roat-node}"
mkdir -p "$ROAT_NODE_DIR"
while true; do
  echo "[roat-node] starting $BIN --node on $ROAT_BIND (data: $ROAT_NODE_DIR)"
  "$BIN" --node
  echo "[roat-node] exited ($?), restarting in 2s..."
  sleep 2
done
