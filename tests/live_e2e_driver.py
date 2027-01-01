"""MCP-driven agent process for browser E2E and live benchmark scripts.

Runs a JSON list of MCP tool calls in a separate process against the shared
SQLite WAL database, exactly like an external MCP client/server would.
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


async def _run(services, steps, session_file: Path, initial_session_id=None) -> dict:
    mcp_server._services = services
    mcp_server._live_active_session_id = initial_session_id
    executed = []
    for step in steps:
        sleep_before = step.get("sleep_before_ms")
        if sleep_before:
            time.sleep(float(sleep_before) / 1000.0)
        tool = step.get("tool")
        if tool:
            try:
                arguments = dict(step.get("args") or {})
                if tool == "investigation_request_respond" and not arguments.get("lease_token"):
                    claim_out = await mcp_server.mcp.call_tool("investigation_request_claim", {
                        "request_id": arguments["request_id"], "agent_id": "e2e-worker",
                    })
                    arguments["lease_token"] = _parse_result(claim_out)["data"]["lease_token"]
                out = await mcp_server.mcp.call_tool(tool, arguments)
                result = _parse_result(out)
            except BaseException as exc:  # noqa: BLE001
                raise RuntimeError(f"MCP tool {tool} failed: {exc}") from exc
            session_id = mcp_server._live_active_session_id
            if session_id:
                session_file.write_text(session_id, encoding="utf-8")
            executed.append(
                {
                    "tool": tool,
                    "session_id": session_id,
                    "ok": True,
                    "result_status": result.get("status")
                    if isinstance(result, dict) and isinstance(result.get("status"), str)
                    else None,
                }
            )
            if step.get("print_result"):
                print(json.dumps(result, ensure_ascii=False, default=str), flush=True)
        sleep_after = step.get("sleep_after_ms")
        if sleep_after:
            time.sleep(float(sleep_after) / 1000.0)
    return {
        "ok": True,
        "session_id": mcp_server._live_active_session_id,
        "steps": len(executed),
    }


def main() -> None:
    if len(sys.argv) < 5:
        raise SystemExit(
            "usage: live_e2e_driver.py <steps.json> <var_dir> <root> <session_file> [initial_session_id]"
        )
    steps_path = Path(sys.argv[1])
    var_dir = Path(sys.argv[2])
    root = Path(sys.argv[3])
    session_file = Path(sys.argv[4])
    initial_session_id = sys.argv[5] if len(sys.argv) > 5 and sys.argv[5] else None
    steps = json.loads(steps_path.read_text(encoding="utf-8"))
    settings = Settings(var_dir=var_dir, allowed_roots=(root,), auto_index=False)
    services = build_services(settings)
    try:
        summary = asyncio.run(
            _run(services, steps, session_file, initial_session_id)
        )
        print(json.dumps(summary, ensure_ascii=False), flush=True)
    finally:
        services.cleanup()


if __name__ == "__main__":
    main()
