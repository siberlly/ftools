#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

PORT="${DFIR_PORT:-8080}"
LAN_IP="$(hostname -I | awk '{print $1}')"

export DFIR_HOST="${DFIR_HOST:-0.0.0.0}"
export DFIR_PORT="$PORT"
export DFIR_ALLOWED_HOSTS="${DFIR_ALLOWED_HOSTS:-*}"
export DFIR_ALLOWED_ORIGINS="${DFIR_ALLOWED_ORIGINS:-http://${LAN_IP}:${PORT},http://127.0.0.1:${PORT},http://localhost:${PORT}}"

if command -v fuser >/dev/null 2>&1; then
  fuser -k "${PORT}/tcp" >/dev/null 2>&1 || true
fi

echo "LAN:   http://${LAN_IP}:${PORT}"
echo "Local: http://127.0.0.1:${PORT}"
exec .venv/bin/uvicorn dfir_browser.web.app:app --host "$DFIR_HOST" --port "$PORT"
