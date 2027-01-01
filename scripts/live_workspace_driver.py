#!/usr/bin/env python3
"""Persistent MCP-driven agent process for live workspace latency benchmarks.

Reads one JSON command per line on stdin:
  {"id": 1, "tool": "workspace_show_table", "args": {...}}
and writes JSON lines describing before/after timestamps.
"""
from __future__ import annotations

import asyncio
import json
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dfir_browser.core.config import Settings  # noqa: E402
from dfir_browser.core.services import build_services  # noqa: E402
import dfir_browser.mcp_server as mcp_server  # noqa: E402


def _parse_result(out):
    if isinstance(out, tuple) and len(out) == 2 and isinstance(out[1], dict):
        return out[1]
    if isinstance(out, tuple) and out and isinstance(out[0], list) and out[0]:
        try:
            return json.loads(out[0][0].text)
        except (TypeError, ValueError):
            return {"text": getattr(out[0][0], "text", str(out[0][0]))}
    return out


async def _call(tool: str, args: dict):
    return _parse_result(await mcp_server.mcp.call_tool(tool, args))


def main() -> None:
    var_dir = Path(sys.argv[1])
    root = Path(sys.argv[2])
    settings = Settings(var_dir=var_dir, allowed_roots=(root,), auto_index=False)
    services = build_services(settings)
    mcp_server._services = services
    mcp_server._live_active_session_id = None
    print(json.dumps({"phase": "ready"}), flush=True)
    try:
        for line in sys.stdin:
            line = line.strip()
            if not line:
                continue
            command = json.loads(line)
            if command.get("tool") == "__quit__":
                break
            command_id = command.get("id")
            tool = command.get("tool")
            args = command.get("args") or {}
            before_ns = time.monotonic_ns()
            print(
                json.dumps(
                    {
                        "phase": "before",
                        "id": command_id,
                        "tool": tool,
                        "monotonic_ns": before_ns,
                        "session_id": mcp_server._live_active_session_id,
                    }
                ),
                flush=True,
            )
            try:
                result = asyncio.run(_call(tool, args))
                after_ns = time.monotonic_ns()
                session_id = mcp_server._live_active_session_id
                if isinstance(result, dict) and isinstance(result.get("data"), dict):
                    if result["data"].get("session_id"):
                        session_id = result["data"]["session_id"]
                print(
                    json.dumps(
                        {
                            "phase": "result",
                            "id": command_id,
                            "tool": tool,
                            "ok": True,
                            "monotonic_ns": after_ns,
                            "tool_elapsed_ms": round((after_ns - before_ns) / 1_000_000, 3),
                            "session_id": session_id,
                            "status": result.get("status") if isinstance(result, dict) else None,
                        }
                    ),
                    flush=True,
                )
            except BaseException as exc:  # noqa: BLE001
                after_ns = time.monotonic_ns()
                print(
                    json.dumps(
                        {
                            "phase": "result",
                            "id": command_id,
                            "tool": tool,
                            "ok": False,
                            "error": str(exc)[:1000],
                            "monotonic_ns": after_ns,
                            "tool_elapsed_ms": round((after_ns - before_ns) / 1_000_000, 3),
                        }
                    ),
                    flush=True,
                )
    finally:
        services.cleanup()


if __name__ == "__main__":
    main()
