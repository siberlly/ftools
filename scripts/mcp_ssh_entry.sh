#!/usr/bin/env bash
# Clean stdio entrypoint for remote coding-agent MCP clients (e.g. over SSH).
# Keep stdout reserved for MCP JSON-RPC; diagnostics from the Python server go to stderr.
set -euo pipefail

# Deployment indirection: reconnect starts the verified active source release.
active_entry=/home/ubuntu/ftools_v2/runtime/current/mcp.sh
if [[ -x "$active_entry" ]]; then
  exec "$active_entry" "$@"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

export DFIR_VAR_DIR="${DFIR_VAR_DIR:-$ROOT/var}"
export DFIR_EVIDENCE_ALLOWLIST="${DFIR_EVIDENCE_ALLOWLIST:-/home/ubuntu}"
export DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD="${DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD:-1}"
export DFIR_MCP_TOOL_PROFILE="${DFIR_MCP_TOOL_PROFILE:-compact}"
export DFIR_CREDENTIAL_REVEAL="${DFIR_CREDENTIAL_REVEAL:-0}"
export DFIR_AUTO_LIVE="${DFIR_AUTO_LIVE:-0}"
# Non-login SSH shells omit ~/.local/bin from PATH. The memory engine resolver
# checks: explicit DFIR_MEMORY_VOL_COMMAND, project .venv, DFIR_MEMORY_VOL_PATH,
# PATH, then controlled local install paths (~/.local/bin/vol, pipx, /usr/local).
# Do not hard-code ~/.local/bin/vol here so project/configured discovery works.
export DFIR_PROJECT_ROOT="${DFIR_PROJECT_ROOT:-$ROOT}"
if [[ -n "${DFIR_MEMORY_VOL_PATH:-}" ]]; then
  export DFIR_MEMORY_VOL_PATH
fi

PYTHON="$ROOT/.venv/bin/python"
if [[ ! -x "$PYTHON" ]]; then
  echo "dfir-browser virtualenv not found: $PYTHON" >&2
  exit 1
fi

exec "$PYTHON" -m dfir_browser.mcp_server
