#!/usr/bin/env bash
# Install roat hub (node directory) on a Linux VPS (systemd) or container.
# Mirrors install-node.sh.
#
# Usage:
#   cargo build --release -p roat-backend
#   sudo scripts/install-hub.sh [path-to-binary] [bind]
#
# Defaults: binary ./target/release/roat-backend (falls back to ./dist/roat),
# bind 0.0.0.0:4002. Env overrides: ROAT_BIND, ROAT_HUB_DIR.
set -euo pipefail

BIN_SRC="${1:-}"
BIND="${2:-${ROAT_BIND:-0.0.0.0:4002}}"
DATA_DIR="${ROAT_HUB_DIR:-/var/lib/roat-hub}"

# --- validate inputs that land in a systemd unit / env file ---
if ! [[ "$BIND" =~ ^[A-Za-z0-9._-]+:[0-9]+$ ]]; then
  echo "Invalid BIND '$BIND' (expected host:port)" >&2
  exit 1
fi
BIND_PORT="${BIND##*:}"
if [ "$BIND_PORT" -lt 1 ] || [ "$BIND_PORT" -gt 65535 ]; then
  echo "Invalid BIND port '$BIND_PORT'" >&2
  exit 1
fi
if ! [[ "$DATA_DIR" =~ ^/[A-Za-z0-9._/-]+$ ]] || [[ "$DATA_DIR" == *".."* ]]; then
  echo "Invalid DATA_DIR '$DATA_DIR' (expected absolute path, [A-Za-z0-9._/-] only)" >&2
  exit 1
fi

if [ -z "$BIN_SRC" ]; then
  if [ -x ./target/release/roat-backend ]; then
    BIN_SRC=./target/release/roat-backend
  elif [ -x ./dist/roat ]; then
    BIN_SRC=./dist/roat
  else
    echo "No binary found. Build first: cargo build --release -p roat-backend" >&2
    exit 1
  fi
fi

echo "Installing hub from $BIN_SRC (bind $BIND, data $DATA_DIR)"
install -m 0755 "$BIN_SRC" /usr/local/bin/roat

if ! id roat >/dev/null 2>&1; then
  useradd -r -m -d "$DATA_DIR" roat
fi
mkdir -p "$DATA_DIR"
chown -R roat:roat "$DATA_DIR"

if command -v ufw >/dev/null 2>&1; then
  ufw allow "$BIND_PORT/tcp" || true
fi

if [ -d /run/systemd/system ] || command -v systemctl >/dev/null 2>&1 && systemctl is-system-running >/dev/null 2>&1; then
  UNIT_FILE=/etc/systemd/system/roat-hub.service
  {
    printf '[Unit]\n'
    printf 'Description=roat hub (node directory)\n'
    printf 'After=network-online.target\n'
    printf 'Wants=network-online.target\n'
    printf '\n'
    printf '[Service]\n'
    printf 'Type=simple\n'
    printf 'User=roat\n'
    printf 'Environment=ROAT_BIND=%s\n' "$BIND"
    printf 'Environment=ROAT_HUB_DIR=%s\n' "$DATA_DIR"
    printf 'ExecStart=/usr/local/bin/roat --hub\n'
    printf 'Restart=always\n'
    printf 'RestartSec=5\n'
    printf 'MemoryMax=512M\n'
    printf 'CPUQuota=80%%\n'
    printf 'SystemCallFilter=@system-service\n'
    printf 'CapabilityBoundingSet=\n'
    printf 'PrivateDevices=true\n'
    printf 'NoNewPrivileges=true\n'
    printf 'PrivateTmp=true\n'
    printf 'ProtectSystem=strict\n'
    printf 'ProtectHome=true\n'
    printf 'ReadWritePaths=%s\n' "$DATA_DIR"
    printf '\n'
    printf '[Install]\n'
    printf 'WantedBy=multi-user.target\n'
  } > "$UNIT_FILE"
  systemctl daemon-reload
  systemctl enable --now roat-hub
  systemctl --no-pager --lines=5 status roat-hub || true
  echo
  echo "roat hub installed (systemd). Logs: journalctl -u roat-hub -f"
else
  echo "No systemd detected (container?). Starting hub in background..."
  if [ "$(id -u)" -eq 0 ]; then
    RUN_AS=(runuser -u roat --)
  else
    RUN_AS=()
  fi
  setsid "${RUN_AS[@]}" nohup env ROAT_BIND="$BIND" ROAT_HUB_DIR="$DATA_DIR" \
    /usr/local/bin/roat --hub > /var/log/roat-hub.log 2>&1 < /dev/null &
  sleep 1
  echo "Started. Logs: tail -f /var/log/roat-hub.log"
fi

echo
echo "Done. Hub fingerprint (share with clients as addr@fingerprint):"
# The hub prints its id on startup; read it from the log if available.
grep -o 'hub_id=[A-Za-z0-9_-]*' /var/log/roat-hub.log 2>/dev/null | tail -1 || true
echo "Make sure $BIND is reachable from the internet (firewall + provider port forward)."
