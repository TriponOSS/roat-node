#!/usr/bin/env bash
# Install roat as a relay node on a Linux VPS (systemd) or container.
#
# Usage:
#   cargo build --release -p roat-node      # on this machine or any same-arch box
#   sudo scripts/install-node.sh [path-to-binary] [bind]
#
# Defaults: binary ./target/release/roat (falls back to ./dist/roat),
# bind 0.0.0.0:4001. Env overrides: ROAT_BIND, ROAT_NODE_DIR.
set -euo pipefail

BIN_SRC="${1:-}"
BIND="${2:-${ROAT_BIND:-0.0.0.0:4001}}"
DATA_DIR="${ROAT_NODE_DIR:-/var/lib/roat-node}"

if [ -z "$BIN_SRC" ]; then
  if [ -x ./target/release/roat ]; then
    BIN_SRC=./target/release/roat
  elif [ -x ./dist/roat ]; then
    BIN_SRC=./dist/roat
  else
    echo "No binary found. Build first: cargo build --release -p roat-node" >&2
    exit 1
  fi
fi

echo "Installing relay from $BIN_SRC (bind $BIND, data $DATA_DIR)"
install -m 0755 "$BIN_SRC" /usr/local/bin/roat

if ! id roat >/dev/null 2>&1; then
  useradd -r -m -d "$DATA_DIR" roat
fi
mkdir -p "$DATA_DIR"
chown -R roat:roat "$DATA_DIR"

if command -v ufw >/dev/null 2>&1; then
  PORT="${BIND##*:}"
  ufw allow "$PORT/tcp" || true
fi

# watchdog script (used on non-systemd hosts, harmless on systemd ones)
install -m 0755 "$(dirname "$0")/run-node.sh" /usr/local/bin/roat-node-watchdog.sh

if [ -d /run/systemd/system ] || command -v systemctl >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then
  sed "s|0.0.0.0:4001|$BIND|; s|/var/lib/roat-node|$DATA_DIR|g" \
    "$(dirname "$0")/../deploy/roat-node.service" > /etc/systemd/system/roat-node.service
  systemctl daemon-reload
  systemctl enable --now roat-node
  systemctl --no-pager --lines=5 status roat-node || true
  echo
  echo "roat node installed (systemd). Logs: journalctl -u roat-node -f"
else
  echo "No systemd detected (container?). Starting via watchdog in background..."
  setsid nohup env ROAT_BIND="$BIND" ROAT_NODE_DIR="$DATA_DIR" \
    /usr/local/bin/roat-node-watchdog.sh > /var/log/roat-node.log 2>&1 < /dev/null &
  sleep 1
  echo "Started. Logs: tail -f /var/log/roat-node.log"
  echo "NOTE: un-container hosts lose the process on container restart;"
  echo "re-run this script or use a real systemd VPS / Docker restart policy."
fi

HOST_ONLY="${BIND##*@}"
echo
echo "Done. Point clients at this node:"
echo "  - In the roat app: Settings -> Relay nodes -> $HOST_ONLY"
echo "  - Or nodes.json: [\"$HOST_ONLY\"]"
echo "Make sure $BIND is reachable from the internet (firewall + provider port forward)."
