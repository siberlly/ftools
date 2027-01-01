from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from platform_helpers import EVIDENCE, MEMORY, SHA1, seed_services

PROJECT_ROOT = Path(__file__).resolve().parents[1]
READ_ONLY_TOOL_COUNT = 104


def _env(tmp_path: Path, *, profile: str = "full") -> dict[str, str]:
    env = os.environ.copy()
    env["DFIR_VAR_DIR"] = str(tmp_path / "var")
    env["DFIR_EVIDENCE_ALLOWLIST"] = str(tmp_path)
    env["DFIR_AUTO_INDEX"] = "0"
    env["DFIR_CREDENTIAL_REVEAL"] = "0"
    env["DFIR_MCP_TOOL_PROFILE"] = profile
    env.pop("DFIR_LIVE_SESSION_ID", None)
    return env


def _payload(result) -> dict:
    if result.isError:
        raise RuntimeError(
            "tool error: " + " ".join(getattr(c, "text", "") for c in result.content)
        )
    data = result.structuredContent
    if data is None:
        for content in result.content:
            text = getattr(content, "text", None)
            if not text:
                continue
            try:
                data = json.loads(text)
                break
            except json.JSONDecodeError:
                continue
    if isinstance(data, dict) and set(data.keys()) == {"result"}:
        data = data["result"]
    return data


def _error_code(result) -> str:
    assert result.isError, "expected tool failure"
    text = " ".join(getattr(c, "text", "") for c in result.content)
    start = text.find("{")
    assert start >= 0, text
    return json.loads(text[start:])["error"]["code"]


async def _call(session: ClientSession, tool: str, args: dict | None = None) -> dict:
    return _payload(await session.call_tool(tool, args or {}))


def _server_params(tmp_path: Path, profile: str = "full", log_name: str = "server.log"):
    log_path = tmp_path / log_name
    log_handle = log_path.open("w", encoding="utf-8")
    params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "dfir_browser.mcp_server"],
        env=_env(tmp_path, profile=profile),
        cwd=str(PROJECT_ROOT),
    )
    return params, log_handle, log_path


async def _exercise_full_profile(tmp_path: Path) -> None:
    services, ctx = seed_services(tmp_path)
    services.cleanup()
    params, log_handle, log_path = _server_params(tmp_path)
    try:
        async with stdio_client(params, errlog=log_handle) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()

                tools = {t.name: t for t in (await session.list_tools()).tools}
                assert len(tools) == 178
                assert {
                    "case_update",
                    "case_archive",
                    "case_delete",
                    "case_file_delete",
                } <= set(tools)
                assert tools["case_delete"].annotations.destructiveHint is True
                assert tools["case_file_delete"].annotations.destructiveHint is True

                resources = {str(r.uri) for r in (await session.list_resources()).resources}
                assert len(resources) == 6
                templates = {
                    t.uriTemplate
                    for t in (await session.list_resource_templates()).resourceTemplates
                }
                assert templates == {
                    "dfir://workflows/{name}",
                    "dfir://cases/{case_id}/overview",
                }
                prompts = {p.name for p in (await session.list_prompts()).prompts}
                assert prompts == {
                    "disk_triage_workflow",
                    "memory_investigation_workflow",
                    "network_investigation_workflow",
                    "malware_analysis_workflow",
                    "incident_timeline_workflow",
                }

                for uri in sorted(resources):
                    content = await session.read_resource(uri)
                    parsed = json.loads(content.contents[0].text)
                    assert "error" not in parsed, (uri, parsed)
                content = await session.read_resource("dfir://tools/catalog")
                catalog = json.loads(content.contents[0].text)
                assert catalog["count"] == 178
                assert catalog["tool_profile"] == "full"
                capabilities = json.loads(
                    (
                        await session.read_resource("dfir://server/capabilities")
                    ).contents[0].text
                )
                assert capabilities["data"]["tool_profile"] == "full"
                assert capabilities["data"]["capabilities"]["case_lifecycle"] is True
                content = await session.read_resource("dfir://cases/case01/overview")
                assert json.loads(content.contents[0].text)["case"]["case_id"] == "case01"
                content = await session.read_resource("dfir://cases/missing-case/overview")
                missing = json.loads(content.contents[0].text)
                assert missing["error"]["code"] == "case_not_found"
                content = await session.read_resource("dfir://workflows/disk_triage")
                assert json.loads(content.contents[0].text)["workflow"] == "disk_triage"
                content = await session.read_resource("dfir://workflows/not-a-workflow")
                assert json.loads(content.contents[0].text)["error"]["code"] == "workflow_not_found"

                for name in sorted(prompts):
                    prompt = await session.get_prompt(name)
                    text = prompt.messages[0].content.text
                    assert len(text) > 100, name

                info = await _call(session, "server_info")
                assert info["data"]["capabilities"]["tool_profile"] == "full"

                created = await _call(session, "case_create", {"name": "Audit Case"})
                case_id = created["data"]["case_id"]
                assert case_id == "audit-case"
                updated = await _call(
                    session,
                    "case_update",
                    {
                        "case_id": case_id,
                        "name": "Audit Renamed",
                        "description": "updated from stdio test",
                    },
                )
                assert updated["data"]["name"] == "Audit Renamed"
                assert updated["data"]["description"] == "updated from stdio test"
                archived = await _call(session, "case_archive", {"case_id": case_id})
                assert archived["data"]["status"] == "archived"
                restored = await _call(
                    session, "case_archive", {"case_id": case_id, "archived": False}
                )
                assert restored["data"]["status"] == "active"
                await _call(session, "case_open", {"case_id": "case01"})
                deleted = await _call(session, "case_delete", {"case_id": case_id})
                assert deleted["data"]["deleted"] is True

                files = await _call(session, "case_file_list", {"case_id": "case01"})
                items = {i["filename"]: i for i in files["data"]["items"]}
                notes = items["notes.txt"]
                capture = items["capture.pcap"]
                assert (await _call(
                    session, "case_file_preview", {"case_id": "case01", "item_id": notes["item_id"]}
                ))["data"]["kind"] == "text"
                registered = await _call(
                    session,
                    "case_file_register",
                    {"case_id": "case01", "path": str(ctx["text_source"])},
                )
                extra_id = registered["data"]["item_id"]
                removed = await _call(
                    session,
                    "case_file_delete",
                    {"case_id": "case01", "item_id": extra_id},
                )
                assert removed["data"]["deleted"] is True
                after = await _call(session, "case_file_list", {"case_id": "case01"})
                assert all(i["filename"] != "notes.txt" or i["item_id"] == notes["item_id"] for i in after["data"]["items"])
                assert all(i["item_id"] != extra_id for i in after["data"]["items"])

                search = await _call(
                    session, "filesystem_search", {"evidence_id": EVIDENCE, "query": "evil.exe"}
                )
                assert search["total"] >= 1
                deleted_files = await _call(
                    session, "filesystem_list_deleted", {"evidence_id": EVIDENCE}
                )
                assert deleted_files["total"] >= 1
                timeline_status = await _call(
                    session, "get_timeline_index_status", {"evidence_id": EVIDENCE}
                )
                assert timeline_status["state"] == "ready"
                timeline = await _call(
                    session, "query_timeline", {"evidence_id": EVIDENCE, "page_size": 10}
                )
                assert timeline["total"] >= 1
                first_event = timeline["items"][0]
                timeline_event = await _call(
                    session,
                    "get_timeline_event",
                    {"evidence_id": EVIDENCE, "event_id": first_event["event_id"]},
                )
                assert timeline_event["event_id"] == first_event["event_id"]
                related = await _call(
                    session, "find_related_artifacts", {"evidence_id": EVIDENCE, "entry_id": 1}
                )
                assert related["items"]

                registry = await _call(
                    session, "registry_search", {"hive_id": "hive1", "query": "evil"}
                )
                assert registry["total"] >= 1
                amcache = await _call(
                    session, "amcache_search", {"hive_id": "hive1", "query": "evil"}
                )
                assert amcache["total"] >= 1
                events = await _call(
                    session, "evtx_query_events", {"evidence_id": EVIDENCE, "log_id": "log1"}
                )
                assert events["total"] >= 1
                downloads = await _call(
                    session, "browser_query_downloads", {"evidence_id": EVIDENCE}
                )
                assert downloads["total"] >= 1
                shellbags = await _call(
                    session, "shellbags_search", {"evidence_id": EVIDENCE, "query": "evil"}
                )
                assert shellbags["total"] >= 1
                processes = await _call(
                    session, "memory_list_processes", {"evidence_id": MEMORY}
                )
                assert processes["total"] >= 1
                pcap = await _call(
                    session,
                    "pcap_summary",
                    {"case_id": "case01", "item_id": capture["item_id"]},
                )
                assert pcap["packets"] == 4
                credentials = await _call(
                    session,
                    "pcap_credentials",
                    {"case_id": "case01", "item_id": capture["item_id"]},
                )
                assert credentials["items"][0]["redacted"] is True
                assert credentials["items"][0]["secret"] is None

                evidence = await _call(session, "evidence_list", {"case_id": "case01"})
                assert evidence["data"]["counts"]["total"] == 3
                expanded = await _call(session,"evidence_list",{"case_id":"case01","include_case_files":True})
                assert expanded["data"]["counts"]["total"] >= 5
                readiness = await _call(
                    session, "investigation_readiness", {"case_id": "case01"}
                )
                assert readiness["schema_version"] == "agent-platform-1.0"
                findings = await _call(
                    session, "investigation_findings", {"case_id": "case01"}
                )
                assert findings["data"]["items"]
                global_search = await _call(
                    session, "search_all_artifacts", {"query": "evil.exe", "case_id": "case01"}
                )
                assert global_search["data"]["items"]
                jobs = await _call(session, "job_list", {"case_id": "case01"})
                assert jobs["data"]["counts"]["total"] >= 1
                workflows = await _call(session, "workflow_list")
                assert len(workflows["data"]["workflows"]) == 5
                plan = await _call(
                    session,
                    "analysis_plan",
                    {"workflow": "disk_triage", "case_id": "case01"},
                )
                assert plan["data"]["steps"]
                for tool, args in [
                    ("correlate_file", {"evidence_id": EVIDENCE, "entry_id": 1}),
                    ("correlate_hash", {"hash_value": SHA1, "case_id": "case01"}),
                    (
                        "correlate_process",
                        {"evidence_id": MEMORY, "process_key": "4444:0xdead"},
                    ),
                    (
                        "correlate_network",
                        {"ip": "93.184.216.34", "case_id": "case01"},
                    ),
                    ("correlate_user", {"user": "alice", "case_id": "case01"}),
                    (
                        "get_related_artifacts",
                        {"evidence_id": EVIDENCE, "entry_id": 1},
                    ),
                    (
                        "get_entity_relationships",
                        {"entity_type": "file", "evidence_id": EVIDENCE, "entry_id": 1},
                    ),
                    ("investigation_timeline", {"case_id": "case01", "evidence_id": EVIDENCE}),
                ]:
                    result = await _call(session, tool, args)
                    assert result["schema_version"] == "agent-platform-1.0", tool

                assert _error_code(
                    await session.call_tool(
                        "pcap_packets",
                        {"case_id": "case01", "item_id": capture["item_id"], "limit": 0},
                    )
                ) == "invalid_argument"
                assert _error_code(
                    await session.call_tool(
                        "filesystem_list", {"evidence_id": MEMORY}
                    )
                ) == "memory_not_indexable"
                assert _error_code(
                    await session.call_tool(
                        "lookup_file_hash_virustotal",
                        {"evidence_id": EVIDENCE, "entry_id": 1},
                    )
                ) == "external_lookup_consent_required"
                assert _error_code(
                    await session.call_tool(
                        "browser_credentials_reveal", {"evidence_id": EVIDENCE}
                    )
                ) == "credential_reveal_disabled"
                assert _error_code(
                    await session.call_tool("case_inspect", {"case_id": "missing"})
                ) == "case_not_found"
                assert _error_code(
                    await session.call_tool(
                        "get_timeline_event",
                        {"evidence_id": EVIDENCE, "event_id": "missing-event"},
                    )
                ) == "timeline_event_not_found"

                started = await _call(
                    session,
                    "investigation_session_start",
                    {
                        "case_id": "case01",
                        "objective": "MCP stdio audit session",
                        "evidence_ids": [EVIDENCE, MEMORY],
                        "agent_id": "stdio-audit",
                    },
                )
                sid = started["data"]["session_id"]
                table = await _call(
                    session,
                    "workspace_show_table",
                    {
                        "request": {
                            "view": "memory.processes",
                            "evidence_id": MEMORY,
                            "title": "stdio processes",
                        }
                    },
                )
                assert table["data"]["presentation"]["row_count"] >= 1
                await _call(
                    session,
                    "workspace_show_file",
                    {"request": {"item_id": notes["item_id"], "title": "notes"}},
                )
                finding = await _call(
                    session,
                    "workspace_highlight_finding",
                    {
                        "request": {
                            "finding_id": "memfinding1",
                            "reason": "stdio audit highlight",
                        }
                    },
                )
                assert finding["data"]["finding"]["finding_id"].startswith("lf_")
                await _call(
                    session,
                    "workspace_publish_update",
                    {
                        "request": {
                            "title": "Audit update",
                            "message": "All stdio checks ran.",
                            "kind": "summary",
                        }
                    },
                )
                report = await _call(
                    session,
                    "workspace_publish_report",
                    {
                        "request": {
                            "title": "Audit report",
                            "executive_summary": "Synthetic audit report",
                        }
                    },
                )
                assert report["data"]["presentation"]["presentation_type"] == "report"
                state = await _call(session, "workspace_current_state")
                assert state["data"]["session"]["session_id"] == sid
                pending = await _call(session, "investigation_pending_requests")
                assert pending["data"]["total"] == 0
                assert (await _call(session, "investigation_session_pause"))["data"]["session"]["status"] == "paused"
                assert (await _call(session, "investigation_session_resume"))["data"]["session"]["status"] == "running"
                finished = await _call(
                    session, "investigation_session_finish", {"summary": "audit done"}
                )
                assert finished["data"]["session"]["status"] == "completed"
    finally:
        log_handle.close()
    assert log_path.exists()


def _run_full(tmp_path: Path) -> None:
    asyncio.run(_exercise_full_profile(tmp_path))


def test_mcp_stdio_full_end_to_end(tmp_path: Path) -> None:
    _run_full(tmp_path)


async def _exercise_read_only_profile(tmp_path: Path) -> None:
    params, log_handle, _ = _server_params(
        tmp_path, profile="read-only", log_name="readonly.log"
    )
    try:
        async with stdio_client(params, errlog=log_handle) as (read, write):
            async with ClientSession(read, write) as session:
                await session.initialize()
                tools = {t.name: t for t in (await session.list_tools()).tools}
                assert len(tools) == READ_ONLY_TOOL_COUNT
                assert all(
                    t.annotations is not None and t.annotations.readOnlyHint is True
                    for t in tools.values()
                )
                assert "case_list" in tools
                assert "filesystem_search" in tools
                for hidden in (
                    "case_create",
                    "case_update",
                    "case_archive",
                    "case_delete",
                    "case_file_delete",
                    "filesystem_extract",
                    "filesystem_index_start",
                    "workspace_show_table",
                    "investigation_session_start",
                ):
                    assert hidden not in tools
                catalog = json.loads(
                    (
                        await session.read_resource("dfir://tools/catalog")
                    ).contents[0].text
                )
                assert catalog["count"] == READ_ONLY_TOOL_COUNT
                assert catalog["tool_profile"] == "read-only"
                capabilities = json.loads(
                    (
                        await session.read_resource("dfir://server/capabilities")
                    ).contents[0].text
                )
                assert capabilities["data"]["tool_profile"] == "read-only"
                assert (
                    capabilities["data"]["capabilities"]["read_only_tool_profile"]
                    is True
                )
                result = await session.call_tool("case_create", {"name": "hidden"})
                assert result.isError is True
    finally:
        log_handle.close()


def test_mcp_stdio_read_only_tool_profile(tmp_path: Path) -> None:
    asyncio.run(_exercise_read_only_profile(tmp_path))


def test_mcp_invalid_tool_profile_fails_closed(tmp_path: Path) -> None:
    env = _env(tmp_path, profile="definitely-not-a-profile")
    completed = subprocess.run(
        [sys.executable, "-m", "dfir_browser.mcp_server"],
        cwd=str(PROJECT_ROOT),
        env=env,
        input="",
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert completed.returncode == 2
    assert "DFIR_MCP_TOOL_PROFILE" in (completed.stderr + completed.stdout)
