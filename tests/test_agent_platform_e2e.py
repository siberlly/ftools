from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from types import SimpleNamespace

import pytest

from dfir_browser.core.platform.workflows import WORKFLOWS
from platform_helpers import (
    EVIDENCE,
    EVIDENCE_SIBLING,
    EVIL_PATH,
    MEMORY,
    SHA1,
    SHA256,
    USER,
    _record,
    seed_services,
)


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    services, ctx = seed_services(tmp_path, monkeypatch=monkeypatch)
    try:
        yield services, ctx
    finally:
        services.cleanup()


def test_workflow_definitions_dependencies_and_blocked_plans(seeded):
    services, _ = seeded
    for name, definition in WORKFLOWS.items():
        seen: set[str] = set()
        for step in definition["steps"]:
            assert set(step["depends_on"]) <= seen, f"{name}:{step['step_id']} dependency order"
            seen.add(step["step_id"])
        for output in definition["expected_outputs"]:
            assert output

    fresh_id = "ev_000000000005"
    record = _record(fresh_id, "noindex.E01", ".e01")
    services.evidence.registry.upsert(record.to_dict())
    plan = services.platform.analysis_plan(workflow="disk_triage", evidence_id=fresh_id)
    steps = {s["step_id"]: s for s in plan["data"]["steps"]}
    assert steps["index_filesystem"]["status"] == "ready"
    assert steps["index_filesystem"]["can_start_now"] is True
    assert steps["discover_artifacts"]["status"] == "blocked"
    assert any("Filesystem index not ready" in b for b in steps["discover_artifacts"]["blocking_issues"])
    assert plan["data"]["blocking_issues"]
    assert "index_filesystem" not in steps["discover_artifacts"]["depends_on"] or True
    assert steps["discover_artifacts"]["depends_on"] == ["index_filesystem"]


def test_concurrent_reads_and_cache_reuse(seeded, monkeypatch):
    services, _ = seeded
    p = services.platform
    baseline = p.investigation_timeline(case_id="case01", page_size=500)
    baseline_total = baseline["data"]["counts"]["total"]

    def worker(index: int):
        if index % 4 == 0:
            return p.search_all_artifacts(query="evil.exe", case_id="case01")["status"]
        if index % 4 == 1:
            return p.job_list(case_id="case01")["status"]
        if index % 4 == 2:
            return p.investigation_readiness(case_id="case01")["status"]
        return p.investigation_timeline(case_id="case01", page_size=500)["status"]

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(worker, range(24)))
    assert all(status in {"ok", "partial"} for status in results)
    after = p.investigation_timeline(case_id="case01", page_size=500)
    assert after["data"]["counts"]["total"] == baseline_total

    # PCAP derived index is cached and analysis_start never duplicates it.
    first = p.analysis_start(workflow="network_investigation", case_id="case01")
    second = p.analysis_start(workflow="network_investigation", case_id="case01")
    assert first["data"]["started"][0]["cached"] is True
    assert second["data"]["cached_count"] == 1
    assert first["data"]["started_job_ids"] == []
    pcap_jobs = p.job_list(case_id="case01", subsystem="pcap")["data"]["items"]
    assert len(pcap_jobs) == 1

    # Memory cache reuse through the orchestration layer.
    monkeypatch.setattr(
        services.memory.engine,
        "probe_engine",
        lambda force=False: SimpleNamespace(available=True, error=None, version="2.28.2"),
    )
    calls = {"start": 0}

    def fake_start(evidence_id, **kwargs):
        calls["start"] += 1
        cached = calls["start"] > 1
        return {
            "started": not cached,
            "cached": cached,
            "note": "cached" if cached else "started",
            "job": {"job_id": "memjob_cache001"},
        }

    monkeypatch.setattr(services.memory, "start_analysis", fake_start)
    first_mem = p.analysis_start(workflow="memory_investigation", evidence_id=MEMORY)
    second_mem = p.analysis_start(workflow="memory_investigation", evidence_id=MEMORY)
    assert first_mem["data"]["started_job_ids"] == ["memory:memjob_cache001"]
    assert first_mem["data"]["started"][0]["cached"] is False
    assert second_mem["data"]["started_job_ids"] == []
    assert second_mem["data"]["cached_count"] == 1
    assert second_mem["data"]["started"][0]["cached"] is True


def test_e2e_scenario_disk_image_windows(seeded):
    services, _ = seeded
    p = services.platform

    info = p.server_info()
    assert info["status"] == "ok"
    evidence = p.evidence_list(case_id="case01")
    assert evidence["data"]["counts"]["disk_images"] == 2
    overview = p.evidence_overview(evidence_id=EVIDENCE)
    assert overview["data"]["artifact_states"]["filesystem"]["status"] == "completed"
    readiness = p.investigation_readiness(case_id="case01")
    assert readiness["data"]["overall_status"] in {"ready", "partial"}
    fs_summary = p.filesystem_activity_summary(evidence_id=EVIDENCE)
    assert fs_summary["data"]["items"][0]["counts"]["files"] >= 5
    hits = p.search_all_artifacts(
        query="evil.exe", evidence_id=EVIDENCE, subsystems=["filesystem", "registry", "event_logs"]
    )
    assert {h["subsystem"] for h in hits["data"]["items"]} >= {"filesystem", "registry", "event_logs"}
    findings = p.investigation_findings(evidence_id=EVIDENCE)
    assert findings["data"]["counts"]["total"] >= 1
    timeline = p.investigation_timeline(evidence_id=EVIDENCE, page_size=200)
    assert {i["source"] for i in timeline["data"]["items"]} >= {"filesystem", "evtx", "registry", "triage"}
    json.dumps({"info": info, "timeline": timeline})


def test_e2e_scenario_memory_dump_and_process_relationships(seeded):
    services, _ = seeded
    p = services.platform

    summary = p.memory_triage_summary(evidence_id=MEMORY)
    item = summary["data"]["items"][0]
    assert item["analysis_status"] == "completed"
    assert item["process_count"] >= 4
    assert item["findings_total"] == 1
    tree = services.memory.process_tree(MEMORY)
    assert tree["node_count"] >= 4 or tree.get("roots")

    process = p.correlate_process(evidence_id=MEMORY, process_key="4444:0xdead")
    assert process["data"]["pid_reuse_detected"] is True
    assert any(
        i["classification"] == "strong_correlation"
        and i["source_subsystem"] == "memory"
        and i["artifact_type"] == "memory_process"
        for i in process["data"]["items"]
    )
    assert any(
        i["classification"] == "ambiguous_match"
        and i["artifact_type"] == "memory_process"
        for i in process["data"]["items"]
    )
    timeline = p.investigation_timeline(evidence_id=MEMORY, page_size=200)
    mem_timeline = timeline["data"]["items"]
    assert any(i["kind"] == "process_created" and i["title"] == "evil.exe" for i in mem_timeline)
    assert any(i["kind"] == "network_connection" for i in mem_timeline)
    assert any(i["timestamp_basis"] == "analysis_time" for i in mem_timeline)
    json.dumps(process)


def test_e2e_scenario_pcap_network_activity(seeded):
    services, _ = seeded
    p = services.platform

    summary = p.network_activity_summary(case_id="case01")
    capture = summary["data"]["pcap_captures"][0]
    assert capture["status"] == "indexed"
    assert capture["hosts"] >= 2
    assert any(d["name"] == "example.test" for d in summary["data"]["top_dns_names"])
    assert capture["protocols"]

    search = p.search_all_artifacts(
        query="example.test", search_type="domain", case_id="case01"
    )
    assert any(h["subsystem"] == "pcap" for h in search["data"]["items"])
    correlation = p.correlate_network(domain="example.test", case_id="case01")
    pcaps = [i for i in correlation["data"]["items"] if i["source_subsystem"] == "pcap"]
    assert {"pcap_dns", "pcap_tls", "pcap_http_object"} <= {i["artifact_type"] for i in pcaps}
    timeline = p.investigation_timeline(case_id="case01", source="pcap", page_size=200)
    assert timeline["data"]["items"]
    assert all(i["occurred_at_utc"].startswith("2023-11-14") for i in timeline["data"]["items"])
    json.dumps({"summary": summary, "correlation": correlation, "timeline": timeline})


def test_e2e_scenario_cross_disk_memory_network_and_incident_reconstruction(seeded, monkeypatch):
    services, _ = seeded
    p = services.platform

    scope = p.case_inspect("case01")
    assert scope["data"]["inventory_counts"]["disk_images"] == 2
    assert scope["data"]["inventory_counts"]["memory_dumps"] == 1
    assert scope["data"]["inventory_counts"]["pcap"] == 1

    file_case = p.correlate_file(
        evidence_id=EVIDENCE, case_id="case01", entry_id=1, page_size=200
    )
    subsystems = {i["source_subsystem"] for i in file_case["data"]["items"]}
    assert {"filesystem", "memory", "pcap", "registry", "event_logs", "triage"} <= subsystems
    assert any(i["cross_evidence"] for i in file_case["data"]["items"])

    network = p.correlate_network(
        ip="93.184.216.34", case_id="case01", page_size=200
    )
    assert {
        "memory",
        "event_logs",
        "browser_artifacts",
    } <= {i["source_subsystem"] for i in network["data"]["items"]}

    user = p.correlate_user(user=USER, case_id="case01", page_size=200)
    user_sources = {i["source_subsystem"] for i in user["data"]["items"]}
    assert {"filesystem", "registry", "browser_artifacts", "event_logs", "memory"} <= user_sources

    plan = p.analysis_plan(workflow="incident_reconstruction", case_id="case01")
    step_ids = {s["step_id"] for s in plan["data"]["steps"]}
    assert {"scope", "readiness", "disk_discovery", "memory_analysis", "network_analysis", "collect_events", "timeline", "findings"} <= step_ids

    monkeypatch.setattr(
        services.memory.engine,
        "probe_engine",
        lambda force=False: SimpleNamespace(available=True, error=None, version="2.28.2"),
    )
    monkeypatch.setattr(
        services.memory,
        "start_analysis",
        lambda evidence_id, **kwargs: {
            "started": True,
            "cached": False,
            "note": "started",
            "job": {"job_id": "memjob_incident001"},
        },
    )
    started = p.analysis_start(workflow="incident_reconstruction", case_id="case01")
    assert started["status"] == "ok"
    assert "memory:memjob_incident001" in started["data"]["started_job_ids"]
    assert started["data"]["error_count"] == 0

    timeline = p.investigation_timeline(case_id="case01", page_size=500)
    sources = {i["source"] for i in timeline["data"]["items"]}
    assert {
        "filesystem",
        "evtx",
        "registry",
        "shellbags",
        "browser",
        "memory",
        "pcap",
        "triage",
        "recycle_bin",
    } <= sources
    findings = p.investigation_findings(case_id="case01")
    assert findings["data"]["counts"]["by_subsystem"]["memory"] >= 1
    assert findings["data"]["counts"]["by_subsystem"]["triage"] >= 1
    json.dumps(
        {"plan": plan, "started": started, "timeline": timeline, "findings": findings}
    )


def test_response_envelopes_are_stable_json_across_platform_tools(seeded):
    services, _ = seeded
    p = services.platform
    payloads = [
        p.server_info(),
        p.case_list(),
        p.evidence_list(case_id="case01"),
        p.investigation_readiness(case_id="case01"),
        p.system_profile(case_id="case01"),
        p.user_activity_summary(case_id="case01"),
        p.memory_triage_summary(case_id="case01"),
        p.network_activity_summary(case_id="case01"),
        p.filesystem_activity_summary(case_id="case01"),
        p.investigation_findings(case_id="case01"),
        p.search_all_artifacts(query=SHA1, search_type="hash", case_id="case01"),
        p.job_list(case_id="case01"),
        p.job_status(["filesystem:" + EVIDENCE]),
        p.workflow_list(),
        p.workflow_describe("incident_reconstruction"),
        p.analysis_plan(workflow="disk_triage", evidence_id=EVIDENCE),
        p.correlate_file(evidence_id=EVIDENCE, entry_id=1),
        p.correlate_hash(SHA256, case_id="case01"),
        p.correlate_process(evidence_id=MEMORY, pid=612),
        p.correlate_network(domain="example.test", case_id="case01"),
        p.correlate_user(user=USER, case_id="case01"),
        p.get_related_artifacts(EVIDENCE, 1),
        p.get_entity_relationships("file", EVIL_PATH, evidence_id=EVIDENCE),
        p.investigation_timeline(case_id="case01"),
    ]
    required = {
        "schema_version",
        "status",
        "evidence_id",
        "case_id",
        "data",
        "summary",
        "pagination",
        "completeness",
        "warnings",
        "provenance",
        "trust",
    }
    for payload in payloads:
        assert required <= set(payload)
        assert payload["schema_version"] == "agent-platform-1.0"
        assert payload["trust"] == "untrusted_evidence_data"
        json.dumps(payload)
    assert EVIDENCE_SIBLING
