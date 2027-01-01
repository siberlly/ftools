#!/usr/bin/env bash
set -euo pipefail

# Keep the public launcher stable while source/dependencies live in a release.
active_web=/home/ubuntu/ftools_v2/runtime/current/web.env
if [[ -f "$active_web" ]]; then
  source "$active_web"
fi
DFIR_RUNTIME_PYTHON="${DFIR_RUNTIME_PYTHON:-.venv/bin/python}"
cd "$(dirname "$0")"

PORT="${DFIR_PORT:-8080}"

# TEMPORARY local workaround: CSRF verification disabled by default for this
# launcher to unblock 403 on the main machine. Set DFIR_CSRF_MODE=full to restore.
export DFIR_CSRF_MODE="${DFIR_CSRF_MODE:-off}"
if [[ "$DFIR_CSRF_MODE" != "full" ]]; then
  echo "WARNING: CSRF verification mode is '${DFIR_CSRF_MODE}' (TEMPORARY). Set DFIR_CSRF_MODE=full to restore." >&2
fi

# Automatic Volatility symbol download (Microsoft symbol server, PDB -> ISF).
# Only symbol metadata keyed by kernel PDB identifiers is fetched; RAM dumps are
# never uploaded. Set DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD=0 for strict offline mode.
export DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD="${DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD:-1}"
if [[ "$DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD" == "1" || "$DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD" == "true" || "$DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD" == "yes" || "$DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD" == "on" ]]; then
  echo "Volatility symbol auto-download: ON (Microsoft symbol server; RAM dump is never uploaded). Set DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD=0 to disable." >&2
else
  echo "Volatility symbol auto-download: OFF (offline mode)." >&2
fi

if [[ "${DFIR_ALLOWED_HOSTS:-}" == *"*"* || "${DFIR_ALLOWED_ORIGINS:-}" == *"*"* ]]; then
  echo "Refusing wildcard DFIR_ALLOWED_HOSTS or DFIR_ALLOWED_ORIGINS. List explicit hosts/origins." >&2
  exit 2
fi

LAN_MODE=0
if [[ "${1:-}" == "--lan" || "${DFIR_LAN_ACCESS:-0}" == "1" ]]; then
  LAN_MODE=1
fi

if [[ "$LAN_MODE" == "1" ]]; then
  AUTH_MODE="${DFIR_AUTH_MODE:-}"
  if [[ -z "$AUTH_MODE" ]]; then
    if [[ -n "${DFIR_AUTH_USER:-}" || -n "${DFIR_AUTH_PASSWORD:-}" ]]; then
      AUTH_MODE="basic"
    elif [[ -n "${DFIR_TRUSTED_PROXY_IPS:-}" ]]; then
      AUTH_MODE="proxy"
    fi
  fi
  if [[ "$AUTH_MODE" != "basic" && "$AUTH_MODE" != "proxy" ]]; then
    cat >&2 <<EOF
Refusing LAN bind without authentication. Choose one:
  1) HTTP Basic auth:
     DFIR_LAN_ACCESS=1 DFIR_AUTH_MODE=basic DFIR_AUTH_USER=analyst DFIR_AUTH_PASSWORD='...' ./run_server.sh
  2) Reverse-proxy authentication (trusted proxy IP/CIDR required):
     DFIR_LAN_ACCESS=1 DFIR_AUTH_MODE=proxy DFIR_TRUSTED_PROXY_IPS=127.0.0.1 ./run_server.sh
  3) Safer default: bind loopback and use an SSH tunnel:
     ssh -L ${PORT}:127.0.0.1:${PORT} user@this-host
EOF
    exit 2
  fi
  if [[ "$AUTH_MODE" == "basic" && ( -z "${DFIR_AUTH_USER:-}" || -z "${DFIR_AUTH_PASSWORD:-}" ) ]]; then
    echo "DFIR_AUTH_MODE=basic requires DFIR_AUTH_USER and DFIR_AUTH_PASSWORD." >&2
    exit 2
  fi
  if [[ "$AUTH_MODE" == "proxy" && -z "${DFIR_TRUSTED_PROXY_IPS:-}" ]]; then
    echo "DFIR_AUTH_MODE=proxy requires DFIR_TRUSTED_PROXY_IPS." >&2
    exit 2
  fi
  export DFIR_AUTH_MODE="$AUTH_MODE"
  LAN_IP="$(hostname -I | awk '{print $1}')"
  export DFIR_HOST="0.0.0.0"
  export DFIR_PORT="$PORT"
  export DFIR_ALLOWED_HOSTS="${DFIR_ALLOWED_HOSTS:-127.0.0.1,localhost,${LAN_IP}}"
  export DFIR_ALLOWED_ORIGINS="${DFIR_ALLOWED_ORIGINS:-http://127.0.0.1:${PORT},http://localhost:${PORT},http://${LAN_IP}:${PORT}}"
  if command -v fuser >/dev/null 2>&1; then
    fuser -k "${PORT}/tcp" >/dev/null 2>&1 || true
  fi
  echo "LAN (authenticated, ${AUTH_MODE}): http://${LAN_IP}:${PORT}"
  echo "Local: http://127.0.0.1:${PORT}"
  echo "Safer alternative: keep loopback and use ssh -L ${PORT}:127.0.0.1:${PORT} user@this-host"
  exec "$DFIR_RUNTIME_PYTHON" -m uvicorn dfir_browser.web.app:app --host "$DFIR_HOST" --port "$PORT"
fi

export DFIR_HOST="${DFIR_HOST:-127.0.0.1}"
export DFIR_PORT="$PORT"
if [[ "$DFIR_HOST" != "127.0.0.1" && "$DFIR_HOST" != "localhost" && "$DFIR_HOST" != "::1" && "${DFIR_AUTH_MODE:-none}" == "none" ]]; then
  echo "Refusing unauthenticated non-loopback bind DFIR_HOST=$DFIR_HOST; set auth or use 127.0.0.1." >&2
  exit 2
fi
export DFIR_ALLOWED_HOSTS="${DFIR_ALLOWED_HOSTS:-127.0.0.1,localhost}"
export DFIR_ALLOWED_ORIGINS="${DFIR_ALLOWED_ORIGINS:-http://127.0.0.1:${PORT},http://localhost:${PORT}}"

if command -v fuser >/dev/null 2>&1; then
  fuser -k "${PORT}/tcp" >/dev/null 2>&1 || true
fi

echo "Local: http://127.0.0.1:${PORT}"
echo "Remote access: use an SSH tunnel, e.g. ssh -L ${PORT}:127.0.0.1:${PORT} user@this-host"
exec "$DFIR_RUNTIME_PYTHON" -m uvicorn dfir_browser.web.app:app --host "$DFIR_HOST" --port "$PORT"
