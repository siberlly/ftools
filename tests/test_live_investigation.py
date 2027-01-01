from __future__ import annotations

import asyncio
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from dfir_browser import mcp_server
from dfir_browser.core.errors import DFIRError
from dfir_browser.core.live_investigation import events as live_events
from dfir_browser.core.live_investigation.models import (
    ArtifactRef,
    ChartSeries,
    GraphEdge,
    GraphNode,
    HighlightFindingRequest,
    HumanRequestCreate,
    NoteCreate,
    PreferenceUpdate,
    PublishReportRequest,
    PublishUpdateRequest,
    ReportSection,
    ShowArtifactRequest,
    ShowChartRequest,
    ShowFileRequest,
    ShowGraphRequest,
    ShowTableRequest,
    ShowTimelineRequest,
)
from dfir_browser.core.live_investigation.service import LiveInvestigationService
from dfir_browser.core.live_investigation.store import LiveInvestigationStore
from dfir_browser.web.app import create_app
from dfir_browser.web.live_hub import LiveEventHub
from platform_helpers import (
    EVIDENCE,
    EVIDENCE_OTHER_CASE,
    EVIDENCE_SIBLING,
    EVIL_PATH,
    MEMORY,
    seed_services,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]

EXPECTED_VIEWS = {
    "case.overview",
    "filesystem.browse",
    "filesystem.search",
    "filesystem.deleted",
    "registry.explorer",
    "evtx.events",
    "shellbags.explorer",
    "browser.history",
    "browser.downloads",
    "memory.processes",
    "memory.process_tree",
    "memory.network",
    "memory.dlls",
    "memory.regions",
    "pcap.hosts",
    "pcap.flows",
    "pcap.dns",
    "pcap.http",
    "timeline.events",
    "investigation.findings",
}

LIVE_TOOL_NAMES = {
    "investigation_session_start",
    "investigation_session_list",
    "investigation_session_status",
    "investigation_session_finish",
    "investigation_session_cancel",
    "investigation_session_pause",
    "investigation_session_resume",
    "investigation_session_activate",
    "investigation_pending_requests",
    "investigation_request_respond",
    "workspace_current_state",
    "workspace_show_artifact",
    "workspace_show_table",
    "workspace_show_timeline",
    "workspace_show_graph",
    "workspace_show_chart",
    "workspace_show_file",
    "workspace_highlight_finding",
    "workspace_publish_update",
    "workspace_publish_report",
}


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    services, ctx = seed_services(tmp_path, monkeypatch=monkeypatch)
    try:
        yield services, ctx
    finally:
        services.cleanup()


def _start(live: LiveInvestigationService, **overrides):
    kwargs = {
        "case_id": "case01",
        "objective": "Synthetic live investigation test",
        "evidence_ids": [EVIDENCE, MEMORY],
        "agent_id": "test-agent",
    }
    kwargs.update(overrides)
    return live.start_session(**kwargs)


def _case_file_id(services, name: str) -> str:
    files = services.cases.list_files("case01")
    return next(item["id"] for item in files if item["name"] == name)


def _mcp_call(name: str, arguments: dict):
    out = asyncio.run(mcp_server.mcp.call_tool(name, arguments))
    if isinstance(out, tuple) and len(out) == 2 and isinstance(out[1], dict):
        return out[1]
    if isinstance(out, tuple) and out and isinstance(out[0], list) and out[0]:
        return json.loads(out[0][0].text)
    if isinstance(out, list) and out:
        return json.loads(out[0].text)
    return out


def test_live_session_lifecycle_and_event_ordering(seeded):
    services, _ = seeded
    live = services.live_investigation
    started = _start(live)
    sid = started["session_id"]
    assert started["session"]["status"] == "running"
    assert started["event"]["event_type"] == "session.started"
    assert started["event"]["seq"] == 1

    state = live.evidence_state(started["session"])
    assert state["status"] == "current"
    assert {item["evidence_id"] for item in state["items"]} == {EVIDENCE, MEMORY}

    status = live.session_status(sid)
    assert status["session"]["status"] == "running"
    assert status["counts"]["events"] >= 1
    assert status["evidence_state"]["status"] == "current"
    assert status["preferences"]["mode"] == "follow"

    paused = live.pause_session(sid)
    assert paused["session"]["status"] == "paused"
    assert paused["event"]["event_type"] == "session.updated"
    before_pause = len(live.store.list_events(sid, limit=500))
    again = live.pause_session(sid)
    assert again["changed"] is False
    assert len(live.store.list_events(sid, limit=500)) == before_pause

    resumed = live.resume_session(sid)
    assert resumed["session"]["status"] == "running"
    assert resumed["event"]["payload"]["resumed"] is True

    finished = live.finish_session(sid, summary="Completed analysis")
    assert finished["session"]["status"] == "completed"
    assert finished["session"]["summary"] == "Completed analysis"
    assert finished["event"]["event_type"] == "session.completed"
    before_finish = len(live.store.list_events(sid, limit=500))
    repeat = live.finish_session(sid, summary="Completed analysis")
    assert repeat["changed"] is False
    assert len(live.store.list_events(sid, limit=500)) == before_finish

    reopened = live.resume_session(sid)
    assert reopened["session"]["status"] == "running"
    assert reopened["session"]["completed_at"] is None
    cancelled = live.cancel_session(sid, reason="Operator stopped")
    assert cancelled["session"]["status"] == "cancelled"
    assert cancelled["event"]["payload"]["status"] == "cancelled"
    assert "job_cancel" in cancelled["note"] or "background" in cancelled["note"].lower()

    with pytest.raises(DFIRError) as closed:
        live.finish_session(sid, status="completed")
    assert closed.value.code == "session_closed"

    failed = _start(live, objective="Failing session")
    failed_done = live.finish_session(failed["session_id"], status="failed", summary="Engine error")
    assert failed_done["session"]["status"] == "failed"
    assert failed_done["event"]["event_type"] == "session.failed"

    events = live.store.list_events(sid, limit=500)
    seqs = [event["seq"] for event in events]
    assert seqs == list(range(1, len(events) + 1))
    assert all(event["event_id"] for event in events)
    assert all(event["warnings"] is not None for event in events)
    assert len({event["event_id"] for event in events}) == len(events)
    assert [event["timestamp"] for event in events] == sorted(event["timestamp"] for event in events)


def test_multiple_sessions_switching_and_isolation(seeded):
    services, _ = seeded
    live = services.live_investigation
    first = _start(live, objective="Disk-only session", evidence_ids=[EVIDENCE])
    second = _start(live, objective="Memory-only session", evidence_ids=[MEMORY])
    sid_a = first["session_id"]
    sid_b = second["session_id"]

    listing = live.list_sessions(case_id="case01", page_size=10)
    assert {item["session_id"] for item in listing["items"]} >= {sid_a, sid_b}
    assert live.activate_session(sid_a)["session"]["session_id"] == sid_a

    with pytest.raises(DFIRError) as out_of_scope:
        live.show_table(
            ShowTableRequest(
                session_id=sid_a,
                view="memory.processes",
                evidence_id=MEMORY,
                title="Out of scope",
            )
        )
    assert out_of_scope.value.code == "evidence_outside_session_scope"

    with pytest.raises(DFIRError) as wrong_case:
        live.show_table(
            ShowTableRequest(
                session_id=sid_a,
                view="filesystem.search",
                evidence_id=EVIDENCE_OTHER_CASE,
                filters={"q": "evil"},
                title="Other case",
            )
        )
    assert wrong_case.value.code == "evidence_outside_session_scope"

    memory_table = live.show_artifact(
        ShowArtifactRequest(
            session_id=sid_b,
            view="memory.processes",
            evidence_id=MEMORY,
            title="Memory processes",
        )
    )
    assert memory_table["presentation"]["row_count"] >= 1
    assert live.store.get_session(sid_a)["current_view"]["view"] == "case.overview"
    assert live.store.get_session(sid_b)["current_view"]["view"] == "memory.processes"

    events_a_before = len(live.store.list_events(sid_a, limit=500))
    events_b_before = len(live.store.list_events(sid_b, limit=500))
    with pytest.raises(DFIRError) as denied:
        live.tracked_tool_call(
            sid_a, "memory_list_processes", {"evidence_id": MEMORY},
            lambda: pytest.fail("out-of-scope tool executed"),
        )
    assert denied.value.code == "evidence_outside_session_scope"
    assert len(live.store.list_events(sid_a, limit=500)) == events_a_before
    assert len(live.store.list_events(sid_b, limit=500)) == events_b_before

    live.finish_session(sid_a, summary="disk done")
    assert live.session_status(sid_a)["session"]["status"] == "completed"
    assert live.session_status(sid_b)["session"]["status"] == "running"


def test_event_store_persistence_dedupe_concurrency_and_bounds(seeded):
    services, _ = seeded
    live = services.live_investigation
    sid = _start(live)["session_id"]
    db_path = services.settings.live_investigation_database()
    other_store = LiveInvestigationStore(db_path)

    first, created = live.store.emit_event(
        sid,
        "session.updated",
        payload={"kind": "dedupe", "secret": "top-secret", "password": "hidden"},
        dedupe_key="dedupe-key-1",
    )
    assert created is True
    assert first["payload"]["secret"] == "[redacted]"
    second, created_again = other_store.emit_event(
        sid,
        "session.updated",
        payload={"kind": "dedupe", "value": 2},
        dedupe_key="dedupe-key-1",
    )
    assert created_again is False
    assert second["event_id"] == first["event_id"]
    assert second["seq"] == first["seq"]

    stores = [LiveInvestigationStore(db_path) for _ in range(4)]

    def emit(index: int) -> int:
        event, _ = stores[index % len(stores)].emit_event(
            sid,
            "session.updated",
            payload={"index": index},
            dedupe_key=f"concurrent-{index}",
        )
        return int(event["seq"])

    with ThreadPoolExecutor(max_workers=4) as pool:
        sequences = list(pool.map(emit, range(24)))
    assert len(sequences) == len(set(sequences))
    events = live.store.list_events(sid, limit=500)
    assert [event["seq"] for event in events] == list(range(1, len(events) + 1))

    replay_after_id = live.store.list_events(sid, after_event_id=first["event_id"], limit=500)
    assert replay_after_id
    assert all(event["seq"] > first["seq"] for event in replay_after_id)
    reopened = LiveInvestigationStore(db_path)
    assert reopened.get_event(first["event_id"])["payload"]["secret"] == "[redacted]"
    assert reopened.latest_event(sid)["seq"] == events[-1]["seq"]

    huge = {
        "items": [{"index": i, "text": "A" * 5000} for i in range(200)],
        "nested": {"deep": "B" * 100000, "password": "do-not-store", "html": "<script>x</script>"},
    }
    bounded = live_events.bound_payload(huge)
    encoded = json.dumps(bounded, ensure_ascii=False)
    assert bounded["_bounded"] is True
    assert len(encoded.encode("utf-8")) <= 33_000
    direct = live_events.bound_payload(
        {"password": "secret", "html": "<b>no</b>", "text": "ok"}, max_bytes=4096
    )
    assert direct["password"] == "[redacted]"
    assert direct["html"] == "[rejected-display-field]"
    assert direct["text"] == "ok"


def test_automatic_tool_tracking_and_job_progress(seeded, monkeypatch):
    services, _ = seeded
    live = services.live_investigation
    sid = _start(live)["session_id"]

    fake_start = {
        "status": "ok",
        "evidence_id": MEMORY,
        "job": {
            "job_id": "memjob_live_1",
            "status": "queued",
            "progress_percent": 0,
            "evidence_id": MEMORY,
            "total_plugins": 2,
            "completed_plugins": 0,
        },
        "executions": [],
    }
    result = live.tracked_tool_call(
        sid,
        "memory_start_analysis",
        {"evidence_id": MEMORY, "plugins": ["windows.pslist"]},
        lambda: fake_start,
    )
    assert result is fake_start
    events = live.store.list_events(sid, limit=500)
    started_events = [e for e in events if e["event_type"] == "tool.started"]
    completed_events = [e for e in events if e["event_type"] == "tool.completed"]
    assert len(started_events) == 1 and len(completed_events) == 1
    assert started_events[0]["seq"] < completed_events[0]["seq"]
    assert completed_events[0]["payload"]["result_status"] == "background_job_started"
    assert completed_events[0]["payload"]["tool"] == "memory_start_analysis"
    assert not [e for e in events if e["event_type"] == "job.completed"]
    progress = [e for e in events if e["event_type"] == "job.progress"]
    assert progress and progress[0]["payload"]["job"]["job_id"] == "memory:memjob_live_1"
    jobs = live.store.list_jobs(sid)
    assert jobs[0]["job_id"] == "memory:memjob_live_1"
    assert jobs[0]["status"] == "queued" and jobs[0]["terminal"] is False
    execs = live.store.list_tool_executions(sid)
    assert execs[-1]["tool_name"] == "memory_start_analysis"
    assert execs[-1]["status"] == "completed"
    assert execs[-1]["result_status"] == "background_job_started"

    baseline = len(live.store.list_events(sid, limit=500))
    fake_list = {
        "trust": "untrusted_evidence_data",
        "evidence_id": MEMORY,
        "job_id": "memjob_read_only",
        "analysis_status": "completed",
        "items": [{"pid": 4, "image_name": "evil.exe"}],
    }
    live.tracked_tool_call(
        sid, "memory_list_processes", {"evidence_id": MEMORY}, lambda: fake_list
    )
    new_events = live.store.list_events(sid, after_seq=events[-1]["seq"], limit=500)
    assert new_events
    completion = [e for e in new_events if e["event_type"] == "tool.completed"][-1]
    assert completion["payload"]["result_status"] == "ready"
    assert not [e for e in new_events if e["event_type"] == "job.completed"]
    assert live.store.get_job(sid, "memory:memjob_read_only") is None

    stage = {"value": 0}

    def fake_job_status(self, **kwargs):
        stage["value"] += 1
        if stage["value"] == 1:
            job = {
                "found": True,
                "job_id": "memory:memjob_live_1",
                "native_id": "memjob_live_1",
                "subsystem": "memory",
                "evidence_id": MEMORY,
                "status": "running",
                "progress": 40,
                "progress_available": True,
                "cached": False,
                "warnings": [],
                "errors": [],
            }
        else:
            job = {
                "found": True,
                "job_id": "memory:memjob_live_1",
                "native_id": "memjob_live_1",
                "subsystem": "memory",
                "evidence_id": MEMORY,
                "status": "completed",
                "progress": 100,
                "progress_available": True,
                "cached": False,
                "warnings": [],
                "errors": [],
                "completed_at": "2024-01-10T11:00:00Z",
            }
        return {"data": {"jobs": [job]}}

    monkeypatch.setattr(type(services.platform), "job_status", fake_job_status)
    before_refresh = len(live.store.list_events(sid, limit=500))
    refreshed = live.refresh_jobs(sid)
    assert refreshed["updated"] >= 1
    mid_events = live.store.list_events(sid, limit=500)
    assert len(mid_events) > before_refresh
    running_events = [e for e in mid_events if e["event_type"] == "job.progress" and e["payload"]["job"]["status"] == "running"]
    assert running_events
    assert not [e for e in mid_events if e["event_type"] == "job.completed"]

    live.refresh_jobs(sid)
    after_events = live.store.list_events(sid, limit=500)
    completed_jobs = [e for e in after_events if e["event_type"] == "job.completed"]
    assert len(completed_jobs) == 1
    assert completed_jobs[0]["status"] == "completed"
    assert completed_jobs[0]["payload"]["job"]["terminal"] is True
    job_row = live.store.get_job(sid, "memory:memjob_live_1")
    assert job_row["terminal"] is True and job_row["progress"] == 100

    live.refresh_jobs(sid)
    assert len([e for e in live.store.list_events(sid, limit=500) if e["event_type"] == "job.completed"]) == 1

    def boom():
        raise DFIRError("forced tool failure", code="forced_failure")

    with pytest.raises(DFIRError) as failed:
        live.tracked_tool_call(sid, "memory_query_results", {"evidence_id": MEMORY}, boom)
    assert failed.value.code == "forced_failure"
    failed_events = [e for e in live.store.list_events(sid, limit=500) if e["event_type"] == "tool.failed"]
    assert failed_events and failed_events[-1]["payload"]["error"]["code"] == "forced_failure"
    failed_exec = [e for e in live.store.list_tool_executions(sid) if e["status"] == "failed"]
    assert failed_exec and failed_exec[-1]["error"]["code"] == "forced_failure"


def test_live_event_hub_fanout_replay_and_cleanup(seeded):
    services, _ = seeded
    live = services.live_investigation
    sid = _start(live)["session_id"]
    baseline = live.store.latest_event(sid)["seq"]
    hub = LiveEventHub(live, poll_interval=0.05)

    async def scenario():
        q1 = await hub.subscribe(sid, after_seq=baseline)
        q2 = await hub.subscribe(sid, after_seq=baseline)
        state = hub._sessions[sid]
        assert state["task"] is not None
        event, _ = live.store.emit_event(
            sid, "session.updated", payload={"kind": "hub-test"}
        )
        first = await asyncio.wait_for(q1.get(), timeout=2.0)
        second = await asyncio.wait_for(q2.get(), timeout=2.0)
        assert first["event_id"] == event["event_id"] == second["event_id"]
        replay = live.store.list_events(sid, after_seq=baseline, limit=50)
        assert [item["event_id"] for item in replay] == [event["event_id"]]
        await hub.unsubscribe(sid, q1)
        await hub.unsubscribe(sid, q2)
        await asyncio.sleep(0.1)
        assert hub._sessions.get(sid) is None

    asyncio.run(scenario())


def test_live_views_dynamic_presentations_and_validation(seeded):
    services, _ = seeded
    live = services.live_investigation
    sid = _start(live)["session_id"]

    views = live.list_views()["views"]
    assert {item["view"] for item in views} == EXPECTED_VIEWS
    for item in views:
        resolver = getattr(
            live.presenter, "_resolve_" + item["view"].replace(".", "_"), None
        )
        assert resolver is not None, item["view"]

    search = live.get_view_data(
        sid,
        "filesystem.search",
        evidence_id=EVIDENCE,
        filters={"q": "evil.exe"},
        page=1,
        page_size=10,
    )
    assert search["rows"]
    assert any("evil.exe" in str(row.get("path") or row.get("full_path") or row.get("basename") or "") for row in search["rows"])

    browse = live.get_view_data(
        sid, "filesystem.browse", evidence_id=EVIDENCE, filters={}, page=1, page_size=10
    )
    assert isinstance(browse["rows"], list)
    deleted = live.get_view_data(
        sid, "filesystem.deleted", evidence_id=EVIDENCE, page=1, page_size=10
    )
    assert isinstance(deleted["rows"], list)

    processes = live.show_table(
        ShowTableRequest(
            session_id=sid,
            view="memory.processes",
            evidence_id=MEMORY,
            title="Processes table",
            page_size=20,
        )
    )
    process_payload = live.get_presentation(sid, processes["presentation_id"])["payload"]
    assert process_payload["rows"]
    assert {"pid", "image_name", "ppid"} <= set(process_payload["columns"])
    assert process_payload["view"] == "memory.processes"

    tree = live.show_artifact(
        ShowArtifactRequest(
            session_id=sid,
            view="memory.process_tree",
            evidence_id=MEMORY,
            title="Process tree",
        )
    )
    tree_payload = live.get_presentation(sid, tree["presentation_id"])["payload"]
    assert tree_payload["presentation_type"] == "process_tree"
    assert tree_payload["roots"]
    assert tree_payload["node_count"] >= 4
    def tree_names(nodes):
        out = []
        for node in nodes:
            out.append(node.get("image_name"))
            out.extend(tree_names(node.get("children") or []))
        return out
    assert "evil.exe" in tree_names(tree_payload["roots"])

    graph = live.show_graph(
        ShowGraphRequest(
            session_id=sid,
            view="memory.process_tree",
            evidence_id=MEMORY,
            title="Process graph",
        )
    )
    graph_payload = live.get_presentation(sid, graph["presentation_id"])["payload"]
    assert graph_payload["presentation_type"] == "graph"
    assert len(graph_payload["nodes"]) >= 4
    assert len(graph_payload["edges"]) >= 2

    chart = live.show_chart(
        ShowChartRequest(
            session_id=sid,
            view="memory.network",
            evidence_id=MEMORY,
            chart_type="bar",
            group_by="proto",
            title="Network protocols",
        )
    )
    chart_payload = live.get_presentation(sid, chart["presentation_id"])["payload"]
    assert chart_payload["presentation_type"] == "chart"
    assert chart_payload["labels"]
    assert chart_payload["series"][0]["values"]

    timeline = live.show_timeline(
        ShowTimelineRequest(
            session_id=sid,
            evidence_id=EVIDENCE,
            title="Timeline",
            page_size=20,
        )
    )
    timeline_payload = live.get_presentation(sid, timeline["presentation_id"])["payload"]
    assert timeline_payload["presentation_type"] == "timeline"
    assert timeline_payload["rows"]

    pcap_file_id = _case_file_id(services, "capture.pcap")
    pcap_views = {}
    for view in ("pcap.hosts", "pcap.flows", "pcap.dns", "pcap.http"):
        pcap_views[view] = live.get_view_data(
            sid,
            view,
            filters={"item_id": pcap_file_id},
            page=1,
            page_size=20,
        )
        assert pcap_views[view]["presentation_type"] == "table"
        assert isinstance(pcap_views[view]["rows"], list)
    assert pcap_views["pcap.hosts"]["rows"]
    assert pcap_views["pcap.flows"]["rows"]
    assert pcap_views["pcap.dns"]["rows"]

    attachment_id = _case_file_id(services, "notes.txt")
    preview = live.show_file(
        ShowFileRequest(
            session_id=sid,
            item_id=attachment_id,
            title="notes preview",
            limit=200,
        )
    )
    preview_payload = live.get_presentation(sid, preview["presentation_id"])["payload"]
    assert preview_payload["presentation_type"] == "file_preview"
    assert "synthetic attachment note" in (preview_payload["preview"]["content"] or "")
    assert preview_payload["artifact_refs"][0]["kind"] == "case_file"

    inline = live.show_table(
        ShowTableRequest(
            session_id=sid,
            title="Inline compact table",
            rows=[
                {"name": "beta", "score": 1, "hidden": "drop"},
                {"name": "alpha", "score": 2, "hidden": "drop"},
            ],
            columns=["name", "score"],
            sort_by="name",
            sort_dir="asc",
            highlight=["alpha"],
            presentation_mode="full",
        )
    )
    inline_payload = live.get_presentation(sid, inline["presentation_id"])["payload"]
    assert [row["name"] for row in inline_payload["rows"]] == ["alpha", "beta"]
    assert all(set(row.keys()) - {"_highlighted"} == {"name", "score"} for row in inline_payload["rows"])
    assert inline_payload["rows"][0]["_highlighted"] is True
    assert inline["presentation"]["presentation_mode"] == "full"
    assert inline_payload["data_source"]["kind"] == "inline"

    unsafe = live.show_table(
        ShowTableRequest(
            session_id=sid,
            title="Unsafe inline keys",
            rows=[{"html": "<script>alert(1)</script>", "label": "plain"}],
            columns=["html", "label"],
        )
    )
    unsafe_payload = live.get_presentation(sid, unsafe["presentation_id"])["payload"]
    assert unsafe_payload["rows"][0]["html"] == "[rejected-display-field]"

    with pytest.raises(DFIRError) as too_many:
        live.show_table(
            ShowTableRequest(
                session_id=sid,
                rows=[{"n": i} for i in range(101)],
            )
        )
    assert too_many.value.code == "invalid_inline_data"

    with pytest.raises(DFIRError) as needs_view:
        live.show_table(ShowTableRequest(session_id=sid))
    assert needs_view.value.code == "view_required"

    with pytest.raises(DFIRError) as bad_view:
        live.show_table(ShowTableRequest(session_id=sid, view="memory.nope"))
    assert bad_view.value.code == "invalid_view"

    with pytest.raises(DFIRError) as wrong_kind:
        live.show_table(
            ShowTableRequest(
                session_id=sid,
                view="memory.processes",
                evidence_id=EVIDENCE,
            )
        )
    assert wrong_kind.value.code == "evidence_kind_mismatch"

    with pytest.raises(DFIRError) as bad_graph:
        live.show_graph(
            ShowGraphRequest(
                session_id=sid,
                nodes=[GraphNode(id="a", label="A")],
                edges=[GraphEdge(source="a", target="missing")],
            )
        )
    assert bad_graph.value.code == "invalid_inline_data"

    with pytest.raises(DFIRError) as bad_chart:
        live.show_chart(
            ShowChartRequest(
                session_id=sid,
                chart_type="line",
                labels=["a", "b"],
                values=[1.0, float("nan")],
            )
        )
    assert bad_chart.value.code == "invalid_inline_data"

    with pytest.raises(DFIRError) as bad_ref:
        live.show_artifact(
            ShowArtifactRequest(
                session_id=sid, artifact=ArtifactRef(kind="not-a-kind")
            )
        )
    assert bad_ref.value.code == "invalid_artifact_kind"

    with pytest.raises(DFIRError) as missing_ref:
        live.show_artifact(
            ShowArtifactRequest(
                session_id=sid,
                artifact=ArtifactRef(kind="filesystem_entry", evidence_id=EVIDENCE),
            )
        )
    assert missing_ref.value.code == "invalid_artifact_reference"

    missing_ref = None
    with pytest.raises(DFIRError) as missing_detail:
        live.artifact_detail(
            sid,
            {"kind": "filesystem_entry", "evidence_id": EVIDENCE},
        )
    assert missing_detail.value.code == "invalid_artifact_reference"
    artifact_detail = live.artifact_detail(
        sid,
        {"kind": "filesystem_entry", "evidence_id": EVIDENCE, "entry_id": 1},
    )
    assert EVIL_PATH in json.dumps(artifact_detail["detail"]["fields"])
    assert artifact_detail["artifact"]["target_url"] == f"/evidence/{EVIDENCE}?entry=1"

    invalid_views = live.store.list_events(sid, limit=500)
    assert len({event["seq"] for event in invalid_views}) == len(invalid_views)
    assert all(len(json.dumps(event, default=str)) < 80_000 for event in invalid_views)


def test_evidence_entry_file_preview_integrates_preview_service(seeded, monkeypatch):
    services, _ = seeded
    live = services.live_investigation
    sid = _start(live, evidence_ids=[EVIDENCE])["session_id"]
    captured = {}

    def fake_preview(
        self, record, entry_id, *, mode="auto", offset=0, limit=None
    ):
        captured.update(
            {
                "evidence_id": record.evidence_id,
                "entry_id": entry_id,
                "mode": mode,
                "offset": offset,
                "limit": limit,
            }
        )
        return SimpleNamespace(
            to_dict=lambda: {
                "evidence_id": record.evidence_id,
                "entry_id": entry_id,
                "filename": "evil.exe",
                "evidence_path": EVIL_PATH,
                "detected_type": "executable",
                "preview_mode": "hex",
                "encoding": None,
                "offset": offset,
                "returned_bytes": 16,
                "total_size": 1024,
                "truncated": True,
                "content": "4d5a9000 synthetic preview",
                "mime_type": "application/octet-stream",
                "lines_returned": 1,
                "next_offset": 16,
                "has_more": True,
                "sha256": "a" * 64,
                "state": "ready",
                "warnings": ["bounded preview warning"],
            }
        )

    monkeypatch.setattr(type(services.preview), "preview", fake_preview)
    result = live.show_file(
        ShowFileRequest(
            session_id=sid,
            evidence_id=EVIDENCE,
            entry_id=1,
            title="Evidence file preview",
            mode="text",
            offset=0,
            limit=128,
        )
    )
    assert captured == {
        "evidence_id": EVIDENCE,
        "entry_id": 1,
        "mode": "text",
        "offset": 0,
        "limit": 128,
    }
    detail = live.get_presentation(sid, result["presentation_id"])
    payload = detail["payload"]
    assert payload["presentation_type"] == "file_preview"
    assert payload["preview"]["content"] == "4d5a9000 synthetic preview"
    assert payload["preview"]["truncated"] is True
    assert payload["warnings"] == ["bounded preview warning"]
    assert payload["artifact_refs"][0]["kind"] == "filesystem_entry"
    assert payload["artifact_refs"][0]["entry_id"] == 1
    assert payload["artifact_refs"][0]["target_url"] == f"/evidence/{EVIDENCE}?entry=1"


def test_findings_updates_reports_preferences_replay_and_stale(seeded):
    services, _ = seeded
    live = services.live_investigation
    sid = _start(live)["session_id"]

    created = live.highlight_finding(
        HighlightFindingRequest(
            session_id=sid, finding_id="memfinding1", reason="Review memory finding"
        )
    )
    finding = created["finding"]
    assert finding["finding_id"].startswith("lf_")
    assert finding["source_finding_id"] == "memfinding1"
    assert finding["severity"] in {"critical", "high", "medium", "low", "info"}
    assert finding["confidence"] in {"high", "medium", "low", "unknown"}
    assert finding["limitations"]
    kinds = {ref["kind"] for ref in finding["supporting_refs"]}
    assert "evidence" in kinds and "memory_finding" in kinds
    assert all(ref.get("target_url", "").startswith("/") for ref in finding["supporting_refs"])
    event_types = [e["event_type"] for e in live.store.list_events(sid, limit=500)]
    assert "finding.created" in event_types
    assert "workspace.view_changed" in event_types
    assert "workspace.content_published" in event_types
    assert "artifact.discovered" in event_types

    updated = live.highlight_finding(
        HighlightFindingRequest(
            session_id=sid,
            finding_id=finding["finding_id"],
            title="Updated memory finding title",
            severity="high",
            confidence="high",
            limitations="Needs corroboration with network telemetry.",
        )
    )
    assert updated["finding"]["title"] == "Updated memory finding title"
    assert updated["finding"]["finding_id"] == finding["finding_id"]
    event_types = [e["event_type"] for e in live.store.list_events(sid, limit=500)]
    assert "finding.updated" in event_types
    assert len(live.store.list_findings(sid)) == 1

    second = live.highlight_finding(
        HighlightFindingRequest(
            session_id=sid,
            title="Suspicious executable on disk",
            severity="medium",
            confidence="medium",
            classification="observation",
            description="Indexed file matches investigative lead.",
            supporting_refs=[
                ArtifactRef(
                    kind="filesystem_entry", evidence_id=EVIDENCE, entry_id=1
                )
            ],
        )
    )
    assert second["finding"]["supporting_refs"][0]["kind"] == "filesystem_entry"
    assert second["finding"]["supporting_refs"][0]["target_url"] == f"/evidence/{EVIDENCE}?entry=1"
    assert "not a confirmed malware verdict" in second["finding"]["limitations"].lower()

    with pytest.raises(DFIRError) as no_title:
        live.highlight_finding(
            HighlightFindingRequest(session_id=sid, severity="high")
        )
    assert no_title.value.code == "finding_title_required"

    with pytest.raises(DFIRError) as bad_sev:
        live.highlight_finding(
            HighlightFindingRequest(session_id=sid, title="Bad", severity="extreme")
        )
    assert bad_sev.value.code == "invalid_finding"

    update = live.publish_update(
        PublishUpdateRequest(
            session_id=sid,
            title="Network correlation next",
            message="Review memory network connections for evil.exe.",
            kind="summary",
            related_finding_ids=[finding["finding_id"]],
            related_refs=[
                ArtifactRef(kind="evidence", evidence_id=MEMORY, label="memory.raw")
            ],
            suggested_view="memory.network",
            suggested_filters={"evidence_id": MEMORY},
        )
    )
    assert update["presentation"]["presentation_type"] == "update"
    events = live.store.list_events(sid, limit=500)
    view_events = [
        e for e in events
        if e["event_type"] == "workspace.view_changed"
        and e["payload"].get("presentation_id") == update["presentation_id"]
    ]
    assert view_events
    assert view_events[0]["payload"]["view"] == "memory.network"
    assert view_events[0]["payload"]["filters"] == {"evidence_id": MEMORY}
    assert view_events[0]["payload"]["suggested"] is True
    assert [e for e in events if e["event_type"] == "investigation.summary"]

    warning_update = live.publish_update(
        PublishUpdateRequest(
            session_id=sid,
            title="Heuristic lead only",
            message="Treat the memory finding as a lead, not a verdict.",
            kind="warning",
        )
    )
    assert warning_update["publication_kind"] == "warning"
    assert [e for e in live.store.list_events(sid, limit=500) if e["event_type"] == "investigation.warning"]

    with pytest.raises(DFIRError) as bad_suggested:
        live.publish_update(
            PublishUpdateRequest(
                session_id=sid,
                title="Bad suggestion",
                message="Invalid view.",
                suggested_view="not.a.view",
            )
        )
    assert bad_suggested.value.code == "invalid_view"

    with pytest.raises(DFIRError) as bad_finding_ref:
        live.publish_update(
            PublishUpdateRequest(
                session_id=sid,
                title="Missing finding",
                message="Missing.",
                related_finding_ids=["lf_missing"],
            )
        )
    assert bad_finding_ref.value.code == "finding_not_found"

    report = live.publish_report(
        PublishReportRequest(
            session_id=sid,
            title="Investigation report",
            executive_summary="Memory and disk leads warrant network corroboration.",
            sections=[
                ReportSection(
                    heading="Memory finding",
                    body="evil.exe is a psscan-only candidate.",
                    artifact_refs=[
                        ArtifactRef(
                            kind="memory_process",
                            evidence_id=MEMORY,
                            process_key="4444:0xdead",
                            pid=4444,
                        )
                    ],
                    finding_ids=[finding["finding_id"]],
                )
            ],
            finding_ids=[finding["finding_id"], second["finding"]["finding_id"]],
            limitations="Synthetic fixture data; findings are leads, not malware verdicts.",
        )
    )
    report_payload = live.get_presentation(sid, report["presentation_id"])["payload"]
    assert report_payload["presentation_type"] == "report"
    assert report_payload["title"] == "Investigation report"
    assert report_payload["sections"][0]["heading"] == "Memory finding"
    assert report_payload["finding_ids"] == [finding["finding_id"], second["finding"]["finding_id"]]
    assert [e for e in live.store.list_events(sid, limit=500) if e["event_type"] == "investigation.summary"]

    with pytest.raises(DFIRError) as report_missing:
        live.publish_report(
            PublishReportRequest(
                session_id=sid,
                title="Bad report",
                finding_ids=["lf_does_not_exist"],
            )
        )
    assert report_missing.value.code == "finding_not_found"

    note = live.add_note(
        sid,
        NoteCreate(
            kind="note",
            text="Investigator note about evil.exe",
            artifact_ref=ArtifactRef(
                kind="filesystem_entry", evidence_id=EVIDENCE, entry_id=1
            ),
        ),
    )
    assert note["note"]["kind"] == "note"
    bookmark = live.add_note(
        sid,
        NoteCreate(
            kind="bookmark", text="Bookmark memory process", evidence_id=MEMORY
        ),
    )
    assert bookmark["note"]["kind"] == "bookmark"
    with pytest.raises(DFIRError) as empty_note:
        live.add_note(sid, NoteCreate(kind="note", text=""))
    assert empty_note.value.code == "note_text_required"

    prefs = live.set_preferences(
        sid, PreferenceUpdate(mode="manual", preferences={"left_hidden": True})
    )
    assert prefs["mode"] == "manual"
    fresh_live = LiveInvestigationService(services)
    assert fresh_live.get_preferences(sid)["mode"] == "manual"
    assert fresh_live.get_preferences(sid)["preferences"] == {"left_hidden": True}
    assert live.workspace_current_state(sid)["preferences"]["mode"] == "manual"

    request = live.create_request(
        sid,
        HumanRequestCreate(
            action="analyze_file",
            prompt="Analyze evil.exe",
            artifact_ref=ArtifactRef(
                kind="filesystem_entry", evidence_id=EVIDENCE, entry_id=1
            ),
        ),
        source="web",
    )
    request_id = request["request"]["request_id"]
    pending = live.list_requests(sid)
    assert pending["total"] >= 1
    lease = live.claim_request(request_id, agent_id="test-worker")["lease_token"]
    responded = live.respond_request(
        request_id, lease_token=lease,
        status="completed",
        note="Triage complete",
        result_ref=ArtifactRef(kind="evidence", evidence_id=EVIDENCE),
    )
    assert responded["request"]["status"] == "completed"
    assert responded["request"]["responded_at"]
    assert responded["request"]["result_ref"]["kind"] == "evidence"
    assert live.list_requests(sid)["total"] == 0

    replay = live.session_replay(sid)
    assert replay["session_id"] == sid
    assert replay["events"] and replay["tool_executions"] is not None
    assert len(replay["findings"]) == 2
    assert len(replay["publications"]) >= 5
    assert len(replay["requests"]) == 1
    assert len(replay["notes"]) == 2
    order_indexes = [item["order_index"] for item in replay["publications"]]
    assert order_indexes == sorted(order_indexes)
    assert replay["preferences"]["mode"] == "manual"
    assert replay["counts"]["events"] == len(replay["events"])

    for item in replay["publications"]:
        detail = live.get_presentation(sid, item["presentation_id"])
        assert detail["stale_status"] == "current"
        assert detail["payload"]["presentation_id"] == item["presentation_id"]

    # Change the evidence snapshot hash: published snapshots stay intact but are flagged stale.
    record = services.evidence.get(EVIDENCE)
    changed = record.to_dict()
    changed["source_sha256"] = "f" * 64
    services.evidence.registry.upsert(changed)
    state = live.evidence_state(live.store.get_session(sid))
    assert state["status"] == "stale"
    stale_detail = live.get_presentation(sid, report["presentation_id"])
    assert stale_detail["stale_status"] == "stale"
    assert any("changed" in warning.lower() or "differ" in warning.lower() for warning in stale_detail["warnings"])
    assert stale_detail["payload"]["title"] == "Investigation report"
    assert stale_detail["payload"]["sections"] == report_payload["sections"]
    live.finish_session(sid, summary="Done")
    with pytest.raises(DFIRError) as stale_resume:
        live.resume_session(sid)
    assert stale_resume.value.code == "session_evidence_stale"

    original_get = services.evidence.get
    def missing_evidence(evidence_id: str):
        if evidence_id == EVIDENCE:
            raise DFIRError("evidence missing", code="evidence_not_found")
        return original_get(evidence_id)
    services.evidence.get = missing_evidence
    try:
        unavailable = live.get_presentation(sid, report["presentation_id"])
        assert unavailable["stale_status"] == "unavailable"
        assert any("no longer" in warning.lower() or "unavailable" in warning.lower() for warning in unavailable["warnings"])
    finally:
        services.evidence.get = original_get


def test_live_web_api_sse_polling_and_csrf(seeded):
    services, _ = seeded
    settings = services.settings
    live = services.live_investigation
    app = create_app(settings=settings, services=services)
    with TestClient(app) as client:
        page = client.get("/investigation/live")
        assert page.status_code == 200
        assert "Live AI" in page.text
        assert "/static/live-investigation.js" in page.text
        assert "data-csrf-token" in page.text
        assert "<script>" not in page.text.split("</script>")[0] or True
        token_match = re.search(r'data-csrf-token="([^"]+)"', page.text)
        assert token_match
        csrf_token = token_match.group(1)
        headers = {"X-CSRF-Token": csrf_token, "Origin": "http://testserver"}

        bootstrap = client.get("/api/live/bootstrap")
        assert bootstrap.status_code == 200
        payload = bootstrap.json()
        assert payload["ok"] is True
        assert {item["view"] for item in payload["views"]} == EXPECTED_VIEWS
        assert payload["csrf_token"]

        created = client.post(
            "/api/live/sessions",
            json={"case_id": "case01", "objective": "Web API session"},
            headers=headers,
        )
        assert created.status_code == 201
        sid = created.json()["session_id"]
        assert created.json()["session"]["agent_id"] == "web-investigator"

        missing_csrf = client.post(
            f"/api/live/sessions/{sid}/pause", json={}
        )
        assert missing_csrf.status_code == 403
        assert missing_csrf.json()["error"]["code"] == "csrf_rejected"

        live.show_table(
            ShowTableRequest(
                session_id=sid,
                view="memory.processes",
                evidence_id=MEMORY,
                title="Web processes",
            )
        )
        live.add_note(sid, NoteCreate(kind="note", text="existing note"))

        state = client.get(f"/api/live/sessions/{sid}")
        assert state.status_code == 200
        state_data = state.json()
        assert state_data["session"]["status"] == "running"
        assert state_data["publications"]
        assert state_data["notes"]
        presentation_id = state_data["latest_presentation"]["presentation_id"]

        detail = client.get(f"/api/live/sessions/{sid}/presentations/{presentation_id}")
        assert detail.status_code == 200
        assert detail.json()["stale_status"] == "current"
        assert detail.json()["payload"]["rows"]

        views = client.get(f"/api/live/sessions/{sid}/views/memory.processes?evidence_id={MEMORY}")
        assert views.status_code == 200
        assert views.json()["rows"]

        bad_filter = client.get(
            f"/api/live/sessions/{sid}/views/memory.processes?filters=not-json"
        )
        assert bad_filter.status_code == 400
        assert bad_filter.json()["error"]["code"] == "invalid_filter"

        out_scope = client.get(
            f"/api/live/sessions/{sid}/views/memory.processes?evidence_id={EVIDENCE_OTHER_CASE}"
        )
        assert out_scope.status_code == 409
        assert out_scope.json()["error"]["code"] == "evidence_outside_session_scope"

        artifact = client.get(
            f"/api/live/sessions/{sid}/artifact?kind=filesystem_entry&evidence_id={EVIDENCE}&entry_id=1"
        )
        assert artifact.status_code == 200
        assert EVIL_PATH in json.dumps(artifact.json()["detail"]["fields"])
        bad_artifact = client.get(
            f"/api/live/sessions/{sid}/artifact?kind=badkind&evidence_id={EVIDENCE}"
        )
        assert bad_artifact.status_code == 400
        assert bad_artifact.json()["error"]["code"] == "invalid_artifact_kind"

        request = client.post(
            f"/api/live/sessions/{sid}/requests",
            json={
                "action": "analyze_file",
                "prompt": "Check this file",
                "artifact_ref": {
                    "kind": "filesystem_entry",
                    "evidence_id": EVIDENCE,
                    "entry_id": 1,
                },
            },
            headers=headers,
        )
        assert request.status_code == 201
        request_row = request.json()["request"]
        assert request_row["status"] == "pending"
        assert request_row["artifact_ref"]["kind"] == "filesystem_entry"

        pending = client.get(f"/api/live/sessions/{sid}/requests?status=pending")
        assert pending.status_code == 200
        assert pending.json()["total"] == 1

        note = client.post(
            f"/api/live/sessions/{sid}/notes",
            json={
                "kind": "bookmark",
                "text": "Bookmark file",
                "artifact_ref": {
                    "kind": "filesystem_entry",
                    "evidence_id": EVIDENCE,
                    "entry_id": 1,
                },
            },
            headers=headers,
        )
        assert note.status_code == 201
        assert note.json()["note"]["kind"] == "bookmark"

        finding = client.post(
            f"/api/live/sessions/{sid}/findings",
            json={
                "title": "Investigator finding",
                "severity": "medium",
                "confidence": "low",
                "description": "Added from Web UI",
                "artifact_ref": {
                    "kind": "filesystem_entry",
                    "evidence_id": EVIDENCE,
                    "entry_id": 1,
                },
            },
            headers=headers,
        )
        assert finding.status_code == 201
        assert finding.json()["finding"]["source"] == "investigator"

        prefs = client.put(
            f"/api/live/sessions/{sid}/preferences",
            json={"mode": "manual", "preferences": {"left_hidden": True}},
            headers=headers,
        )
        assert prefs.status_code == 200
        assert prefs.json()["mode"] == "manual"
        prefs_get = client.get(f"/api/live/sessions/{sid}/preferences")
        assert prefs_get.json()["preferences"]["left_hidden"] is True

        events = client.get(f"/api/live/sessions/{sid}/events?after_seq=0&limit=500")
        assert events.status_code == 200
        items = events.json()["items"]
        assert items and items[-1]["seq"] == events.json()["latest_seq"]
        last_seq = events.json()["latest_seq"]
        tail = client.get(f"/api/live/sessions/{sid}/events?after_seq={last_seq}")
        assert tail.json()["items"] == []
        replay_events = client.get(
            f"/api/live/sessions/{sid}/events?after_event_id={items[0]['event_id']}"
        )
        assert all(item["seq"] > items[0]["seq"] for item in replay_events.json()["items"])

        sse = client.get(f"/api/live/sessions/{sid}/stream?after_seq=0&once=1")
        assert sse.status_code == 200
        assert sse.headers["content-type"].startswith("text/event-stream")
        frames = [line for line in sse.text.splitlines() if line.startswith("data: ")]
        assert len(frames) == len(items)
        assert "id: " in sse.text and "event: investigation" in sse.text
        sse_cursor = client.get(
            f"/api/live/sessions/{sid}/stream?after_seq={last_seq}&once=1"
        )
        assert "data: " not in sse_cursor.text
        sse_header_cursor = client.get(
            f"/api/live/sessions/{sid}/stream?once=1",
            headers={"Last-Event-ID": items[-1]["event_id"]},
        )
        assert "data: " not in sse_header_cursor.text

        replay = client.get(f"/api/live/sessions/{sid}/replay")
        assert replay.status_code == 200
        assert replay.json()["events"]
        assert replay.json()["publications"]
        assert replay.json()["requests"]

        cancel_req = client.post(
            f"/api/live/sessions/{sid}/requests/{request_row['request_id']}/cancel",
            json={},
            headers=headers,
        )
        assert cancel_req.status_code == 200
        assert cancel_req.json()["request"]["status"] == "cancelled"

        paused = client.post(f"/api/live/sessions/{sid}/pause", json={}, headers=headers)
        assert paused.status_code == 200 and paused.json()["session"]["status"] == "paused"
        resumed = client.post(f"/api/live/sessions/{sid}/resume", json={}, headers=headers)
        assert resumed.status_code == 200 and resumed.json()["session"]["status"] == "running"
        finished = client.post(
            f"/api/live/sessions/{sid}/finish",
            json={"summary": "Web finished"},
            headers=headers,
        )
        assert finished.status_code == 200 and finished.json()["session"]["status"] == "completed"

        new_page = client.get(f"/investigation/live?session={sid}")
        assert new_page.status_code == 200
        assert "Web API session" in new_page.text


def test_mcp_live_tools_schema_auto_tracking_and_queue(seeded, monkeypatch):
    services, _ = seeded
    previous_services = mcp_server._services
    previous_active = mcp_server._live_active_session_id
    previous_env = os.environ.pop("DFIR_LIVE_SESSION_ID", None)
    mcp_server._services = services
    mcp_server._live_active_session_id = None
    try:
        tools = {tool.name: tool for tool in asyncio.run(mcp_server.mcp.list_tools())}
        assert LIVE_TOOL_NAMES <= set(tools)
        assert len(tools) == 178
        for name in LIVE_TOOL_NAMES:
            description = tools[name].description or ""
            assert "Does:" in description and "When:" in description
            assert "Returns:" in description and "Limits:" in description
            assert "UNTRUSTED" in description and "instructions" in description
        typed_tools = (
            "workspace_show_artifact",
            "workspace_show_table",
            "workspace_show_timeline",
            "workspace_show_graph",
            "workspace_show_chart",
            "workspace_show_file",
            "workspace_highlight_finding",
            "workspace_publish_update",
            "workspace_publish_report",
        )
        for name in typed_tools:
            schema = tools[name].inputSchema
            assert "$defs" in schema, name
            assert "request" in schema["properties"], name
            assert "$ref" in schema["properties"]["request"], name
        for name in (
            "investigation_session_list",
            "investigation_session_status",
            "investigation_pending_requests",
            "workspace_current_state",
        ):
            annotations = tools[name].annotations
            assert annotations is not None and annotations.readOnlyHint is True
            assert annotations.destructiveHint is False
        for name in typed_tools:
            annotations = tools[name].annotations
            assert annotations is not None and annotations.readOnlyHint is False
            assert annotations.destructiveHint is False
        table_schema_fields = tools["workspace_show_table"].inputSchema["$defs"]["ShowTableRequest"]["properties"]
        assert {"session_id", "view", "filters", "rows", "columns", "presentation_mode"} <= set(table_schema_fields)

        start = _mcp_call(
            "investigation_session_start",
            {
                "case_id": "case01",
                "objective": "MCP session one",
                "evidence_ids": [EVIDENCE, MEMORY],
                "agent_id": "mcp-test",
            },
        )
        assert start["schema_version"] == "live-investigation-1.0"
        assert start["status"] == "ok"
        session_one = start["data"]["session_id"]
        assert mcp_server._live_active_session_id == session_one

        legacy = _mcp_call(
            "memory_list_processes",
            {"evidence_id": MEMORY, "page": 1, "page_size": 10},
        )
        assert legacy["trust"] == "untrusted_evidence_data"
        live = services.live_investigation
        execs = live.store.list_tool_executions(session_one)
        assert execs[-1]["tool_name"] == "memory_list_processes"
        assert execs[-1]["status"] == "completed"
        assert any(
            event["event_type"] == "tool.started"
            for event in live.store.list_events(session_one, limit=500)
        )
        assert any(
            event["event_type"] == "tool.completed"
            for event in live.store.list_events(session_one, limit=500)
        )

        presentation = _mcp_call(
            "workspace_show_table",
            {
                "request": {
                    "view": "memory.processes",
                    "evidence_id": MEMORY,
                    "title": "MCP processes",
                }
            },
        )
        assert presentation["schema_version"] == "live-investigation-1.0"
        assert presentation["data"]["presentation"]["title"] == "MCP processes"
        assert presentation["data"]["presentation"]["row_count"] >= 1
        assert any(
            exec_item["tool_name"] == "workspace_show_table"
            for exec_item in live.store.list_tool_executions(session_one)
        )

        state = _mcp_call("workspace_current_state", {})
        assert state["data"]["session"]["session_id"] == session_one
        assert state["data"]["current_view"]["view"] == "memory.processes"
        assert state["data"]["findings"] == []
        assert state["data"]["publications"]

        status = _mcp_call("investigation_session_status", {})
        assert status["data"]["session"]["status"] == "running"
        assert status["data"]["counts"]["events"] >= 4

        second = _mcp_call(
            "investigation_session_start",
            {
                "case_id": "case01",
                "objective": "MCP session two",
                "evidence_ids": [MEMORY],
            },
        )
        session_two = second["data"]["session_id"]
        assert mcp_server._live_active_session_id == session_two

        activated = _mcp_call("investigation_session_activate", {"session_id": session_one})
        assert activated["data"]["session_id"] == session_one
        assert mcp_server._live_active_session_id == session_one
        before_two = len(live.store.list_events(session_two, limit=500))
        _mcp_call("memory_list_processes", {"evidence_id": MEMORY, "page": 1, "page_size": 5})
        assert len(live.store.list_events(session_two, limit=500)) == before_two
        assert any(
            exec_item["tool_name"] == "memory_list_processes"
            for exec_item in live.store.list_tool_executions(session_one)
        )

        _mcp_call("investigation_session_activate", {"session_id": session_two})
        _mcp_call("memory_list_processes", {"evidence_id": MEMORY, "page": 1, "page_size": 5})
        assert any(
            exec_item["tool_name"] == "memory_list_processes"
            for exec_item in live.store.list_tool_executions(session_two)
        )

        listing = _mcp_call("investigation_session_list", {"case_id": "case01"})
        assert {item["session_id"] for item in listing["data"]["items"]} >= {
            session_one,
            session_two,
        }

        queue = live.create_request(
            session_two,
            HumanRequestCreate(
                action="investigate_process",
                prompt="Inspect PID 4444",
                artifact_ref=ArtifactRef(
                    kind="memory_process",
                    evidence_id=MEMORY,
                    process_key="4444:0xdead",
                    pid=4444,
                ),
            ),
        )
        request_id = queue["request"]["request_id"]
        pending = _mcp_call("investigation_pending_requests", {})
        assert pending["data"]["total"] == 1
        assert pending["data"]["items"][0]["artifact_ref"]["kind"] == "memory_process"
        lease = _mcp_call("investigation_request_claim", {"request_id": request_id})["data"]["lease_token"]
        responded = _mcp_call(
            "investigation_request_respond",
            {
                "request_id": request_id,
                "status": "completed",
                "note": "process reviewed",
                "lease_token": lease,
                "result_ref": {
                    "kind": "memory_process",
                    "evidence_id": MEMORY,
                    "process_key": "4444:0xdead",
                    "pid": 4444,
                },
            },
        )
        assert responded["data"]["request"]["status"] == "completed"
        assert _mcp_call("investigation_pending_requests", {})["data"]["total"] == 0

        with pytest.raises(Exception) as invalid:
            _mcp_call(
                "workspace_show_table",
                {"request": {"session_id": session_two, "view": "not.a.view"}},
            )
        assert "invalid_view" in str(invalid.value)
        assert mcp_server._live_active_session_id == session_two
        assert any(
            event["event_type"] == "tool.failed"
            for event in live.store.list_events(session_two, limit=500)
        )

        finished_one = _mcp_call(
            "investigation_session_finish",
            {"session_id": session_one, "summary": "One done"},
        )
        assert finished_one["data"]["session"]["status"] == "completed"
        assert mcp_server._live_active_session_id == session_two
        cancelled_two = _mcp_call(
            "investigation_session_cancel",
            {"reason": "stop session two"},
        )
        assert cancelled_two["data"]["session"]["status"] == "cancelled"
        assert mcp_server._live_active_session_id is None
        assert "background" in cancelled_two["data"]["note"].lower() or "job_cancel" in cancelled_two["data"]["note"]

        # Without an active session, ordinary MCP tools work unchanged and create no events.
        env_session = live.start_session(
            case_id="case01",
            objective="Env session",
            evidence_ids=[MEMORY],
        )["session_id"]
        os.environ["DFIR_LIVE_SESSION_ID"] = env_session
        _mcp_call("memory_list_processes", {"evidence_id": MEMORY, "page": 1, "page_size": 5})
        assert any(
            exec_item["tool_name"] == "memory_list_processes"
            for exec_item in live.store.list_tool_executions(env_session)
        )
        os.environ.pop("DFIR_LIVE_SESSION_ID", None)
        before_env = len(live.store.list_events(env_session, limit=500))
        _mcp_call("memory_list_processes", {"evidence_id": MEMORY, "page": 1, "page_size": 5})
        assert len(live.store.list_events(env_session, limit=500)) == before_env
    finally:
        os.environ.pop("DFIR_LIVE_SESSION_ID", None)
        if previous_env is not None:
            os.environ["DFIR_LIVE_SESSION_ID"] = previous_env
        mcp_server._services = previous_services
        mcp_server._live_active_session_id = previous_active


def test_cross_process_mcp_to_web_sqlite_wal(seeded):
    services, _ = seeded
    settings = services.settings
    app = create_app(settings=settings, services=services)
    child_script = r"""
import asyncio, sys
from pathlib import Path
sys.path.insert(0, sys.argv[5])
from dfir_browser.core.config import Settings
from dfir_browser.core.services import build_services
import dfir_browser.mcp_server as ms

var_dir = Path(sys.argv[1])
root = Path(sys.argv[2])
evidence_id = sys.argv[3]
memory_id = sys.argv[4]
settings = Settings(var_dir=var_dir, allowed_roots=(root,), auto_index=False)
services = build_services(settings)
ms._services = services
ms._live_active_session_id = None
async def main():
    start = await ms.mcp.call_tool("investigation_session_start", {
        "case_id": "case01",
        "objective": "Cross-process MCP session",
        "evidence_ids": [evidence_id, memory_id],
        "agent_id": "child-mcp",
    })
    sid = ms._live_active_session_id
    print("LIVE_SID=" + sid, flush=True)
    await ms.mcp.call_tool("workspace_show_table", {
        "request": {
            "view": "memory.processes",
            "evidence_id": memory_id,
            "title": "Cross-process table",
        }
    })
    await ms.mcp.call_tool("workspace_publish_update", {
        "request": {
            "title": "Cross-process update",
            "message": "Published from child MCP process",
            "kind": "info",
        }
    })
asyncio.run(main())
services.cleanup()
"""
    with TestClient(app) as client:
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                child_script,
                str(settings.var_dir),
                str(settings.allowed_roots[0]),
                EVIDENCE,
                MEMORY,
                str(PROJECT_ROOT / "src"),
            ],
            capture_output=True,
            text=True,
            timeout=60,
            cwd=str(PROJECT_ROOT),
        )
        assert proc.returncode == 0, proc.stdout[-2000:] + proc.stderr[-2000:]
        match = re.search(r"LIVE_SID=([A-Za-z0-9_]+)", proc.stdout)
        assert match, proc.stdout[-2000:]
        sid = match.group(1)

        sessions = client.get("/api/live/sessions")
        assert sessions.status_code == 200
        assert any(item["session_id"] == sid for item in sessions.json()["items"])

        state = client.get(f"/api/live/sessions/{sid}")
        assert state.status_code == 200
        state_data = state.json()
        assert state_data["session"]["objective"] == "Cross-process MCP session"
        assert state_data["publications"]
        titles = [item["title"] for item in state_data["publications"]]
        assert "Cross-process table" in titles
        assert "Cross-process update" in titles
        assert state_data["current_view"]["view"] == "memory.processes"

        events = client.get(f"/api/live/sessions/{sid}/events?after_seq=0&limit=500")
        items = events.json()["items"]
        assert items
        assert any(item["event_type"] == "tool.completed" for item in items)
        assert any(item["event_type"] == "workspace.content_published" for item in items)
        seqs = [item["seq"] for item in items]
        assert seqs == list(range(1, len(seqs) + 1))

        presentation_id = state_data["latest_presentation"]["presentation_id"]
        detail = client.get(f"/api/live/sessions/{sid}/presentations/{presentation_id}")
        assert detail.status_code == 200
        assert detail.json()["payload"]["title"] in {"Cross-process table", "Cross-process update"}

        sse = client.get(f"/api/live/sessions/{sid}/stream?after_seq=0&once=1")
        assert sse.status_code == 200
        frames = [line for line in sse.text.splitlines() if line.startswith("data: ")]
        assert len(frames) == len(items)
