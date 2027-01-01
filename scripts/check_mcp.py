#!/usr/bin/env python3
"""Check the real MCP handshake locally or through SSH, without raw JSON-RPC."""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import shlex
from pathlib import Path

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def check(args):
    root = Path(__file__).resolve().parents[1]
    if args.ssh:
        remote = " ".join(shlex.quote(s) for s in ["env", f"DFIR_MCP_TOOL_PROFILE={args.profile}",
            "DFIR_EWF_AUTOMOUNT=1", args.remote_entry])
        params = StdioServerParameters(command="ssh", args=["-T", "-o", "BatchMode=yes", args.ssh, remote])
    else:
        env = {**os.environ, "DFIR_VAR_DIR": str(root / "var"), "DFIR_MCP_TOOL_PROFILE": args.profile}
        params = StdioServerParameters(command=str(root / ".venv/bin/python"),
            args=["-m", "dfir_browser.mcp_server"], cwd=str(root), env=env)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as client:
            await client.initialize()
            tools = await client.list_tools()
            info = await client.call_tool("server_info", {})
            if info.isError:
                raise RuntimeError("server_info failed; inspect MCP stderr")
            info_body=info.structuredContent
            if info_body is None:
                info_body=json.loads(info.content[0].text)
            if isinstance(info_body,dict) and set(info_body)=={"result"}:
                info_body=info_body["result"]
            runtime=(info_body.get("data") or {}).get("runtime")
            if args.expect_build_id and (runtime or {}).get("build_id")!=args.expect_build_id:
                raise RuntimeError("MCP build_id does not match --expect-build-id; verify the remote checkout and reconnect the client")
            case_checks = []
            if args.case_id:
                exposed = {tool.name for tool in tools.tools}
                for name, budget, extra in (
                    ("system_profile", 32000, {}),
                    ("analysis_plan", 32000, {}),
                    ("investigation_readiness", 16000, {}),
                    ("investigation_timeline", 16000, {"source": "event_logs"}),
                ):
                    arguments = {"case_id": args.case_id, "compact": True, **extra}
                    if name in exposed:
                        reply = await client.call_tool(name, arguments)
                    else:
                        reply = await client.call_tool("invoke_tool", {"tool_name": name, "arguments": arguments})
                    body = reply.structuredContent
                    if body is None:
                        body = json.loads(reply.content[0].text)
                    if reply.isError:
                        raise RuntimeError(f"{name}: {(body.get('error') or {}).get('code', 'tool_error')}")
                    size = len(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode())
                    if size >= budget:
                        raise RuntimeError(f"{name}: {size} bytes exceeds compact smoke budget {budget}")
                    case_checks.append({"tool": name, "json_bytes": size, "budget": budget, "ok": True})
            print(json.dumps({"ok": True, "profile": args.profile,
                "tools": len(tools.tools), "catalog_bytes": len(tools.model_dump_json().encode()),
                "structured_response": info.structuredContent is not None,
                "runtime":runtime,
                "case_checks": case_checks,
                "note": "Connection verified. Reconnect the MCP client if it still shows an older tool catalog."}, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ssh", help="SSH target, for example ubuntu@192.168.73.168")
    parser.add_argument("--remote-entry", default="/home/ubuntu/ftools_v2/dfir-browser/scripts/mcp_ssh_entry.sh")
    parser.add_argument("--profile", choices=["compact", "full", "read-only"], default="compact")
    parser.add_argument("--case-id", help="Also check compact case profile/plan/readiness/EVTX timeline byte budgets (read-only)")
    parser.add_argument("--expect-build-id", help="Fail if the connected server does not report this exact build_id")
    asyncio.run(check(parser.parse_args()))


if __name__ == "__main__":
    main()
