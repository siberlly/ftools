from __future__ import annotations

import asyncio
import json
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from dfir_browser import mcp_server
from dfir_browser.core.errors import DFIRError
from dfir_browser.core.index_models import IndexStartResult, IndexStatus
from dfir_browser.web.app import create_app
from platform_helpers import (
    EVIDENCE,
    EVIDENCE_OTHER_CASE,
    EVIDENCE_SIBLING,
    EVIL_PATH,
    MD5,
    MEMORY,
    SHA1,
    SHA256,
    SID,
    USER,
    seed_services,
)


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    services, ctx = seed_services(tmp_path, monkeypatch=monkeypatch)
    try:
        yield services, ctx
    finally:
        services.cleanup()


def test_phase1_case_update_archive_delete_and_file_delete(seeded):
    services, _ = seeded
    p = services.platform

    created = p.case_create(name="Lifecycle Case")
    case_id = created["data"]["case_id"]
    assert case_id == "lifecycle-case"
    updated = p.case_update(
        case_id, name="Lifecycle Renamed", description="Updated notes"
    )
    assert updated["data"]["name"] == "Lifecycle Renamed"
    assert updated["data"]["description"] == "Updated notes"
    assert updated["data"]["case_id"] == case_id
    with pytest.raises(DFIRError) as missing_update:
        p.case_update(case_id)
    assert missing_update.value.code == "invalid_argument"

    archived = p.case_archive(case_id)
    assert archived["data"]["status"] == "archived"
    restored = p.case_archive(case_id, archived=False)
    assert restored["data"]["status"] == "active"

    p.case_open("case01")
    deleted = p.case_delete(case_id)
    assert deleted["data"]["deleted"] is True
    assert deleted["case_id"] == case_id
    with pytest.raises(DFIRError) as gone:
        p.case_inspect(case_id)
    assert gone.value.code == "case_not_found"

    files = p.case_file_list("case01")
    notes = next(i for i in files["data"]["items"] if i["filename"] == "notes.txt")
    removed = p.case_file_delete("case01", notes["item_id"])
    assert removed["data"]["deleted"] is True
    assert removed["data"]["filename"] == "notes.txt"
    after = p.case_file_list("case01")
    assert all(i["filename"] != "notes.txt" for i in after["data"]["items"])
    with pytest.raises(DFIRError) as non_empty:
        p.case_delete("case01")
    assert non_empty.value.code in {"case_not_empty", "case_is_active"}


def test_phase1_server_cases_evidence_and_case_files(seeded):
    services, ctx = seeded
    p = services.platform

    info = p.server_info()
    assert info["schema_version"] == "agent-platform-1.0"
    assert info["data"]["capabilities"]["cases"] is True
    assert info["data"]["capabilities"]["case_lifecycle"] is True
    assert info["data"]["capabilities"]["case_file_management"] is True
    assert "tool_profile" in info["data"]["capabilities"]
    assert "virus_total_configured" in info["data"]["capabilities"]
    assert info["data"]["capabilities"]["global_search"] is True
    assert info["data"]["counts"]["cases"] >= 2
    assert info["data"]["counts"]["evidence"] >= 4
    assert "memory" in info["data"]["subsystems"]

    cases = p.case_list(page=1, page_size=10)
    assert cases["pagination"]["total"] >= 2
    found = p.case_list(query="case 02")
    assert any(c["case_id"] == "case02" for c in found["data"]["items"])
    created = p.case_create("case03", "Case 03", "created through platform")
    assert created["data"]["case_id"] == "case03"
    assert p.case_inspect("case03")["data"]["inventory_counts"]["total"] == 0
    auto_named = p.case_create(name="Điều tra mạng")
    assert auto_named["data"]["case_id"] == "dieu-tra-mang"
    assert auto_named["data"]["name"] == "Điều tra mạng"
    assert p.case_inspect("dieu-tra-mang")["data"]["inventory_counts"]["total"] == 0

    p.case_open("case02")
    assert p.case_list(query="case02")["data"]["items"][0]["is_active"] is True
    # Explicit case scope never changes when the active Web case changes.
    listing = p.evidence_list(case_id="case01")
    assert listing["data"]["counts"]["total"] == 5
    types = {i["evidence_type"] for i in listing["data"]["items"]}
    assert {"disk_image", "memory_dump", "pcap", "case_attachment"} <= types

    memory_list = p.evidence_list(case_id="case01", evidence_type="memory_dump")
    assert [i["evidence_id"] for i in memory_list["data"]["items"]] == [MEMORY]
    pcap_list = p.evidence_list(case_id="case01", evidence_type="pcap")
    assert pcap_list["data"]["items"][0]["artifact_states"]["pcap"]["status"] == "indexed"
    attachment_list = p.evidence_list(case_id="case01", evidence_type="case_attachment")
    assert any(i["filename"] == "notes.txt" for i in attachment_list["data"]["items"])
    subsystem_list = p.evidence_list(case_id="case01", subsystem="memory_forensics")
    assert [i["evidence_id"] for i in subsystem_list["data"]["items"]] == [MEMORY]
    assert p.evidence_list(case_id="case02")["data"]["counts"]["total"] == 1
    paged = p.evidence_list(case_id="case01", page=1, page_size=2)
    assert paged["pagination"]["has_more"] is True
    assert len(paged["data"]["items"]) == 2
    sorted_items = p.evidence_list(case_id="case01", sort="filename_asc")["data"]["items"]
    filenames = [i["filename"] for i in sorted_items]
    assert filenames == sorted(filenames, key=str.casefold)

    disk_overview = p.evidence_overview(evidence_id=EVIDENCE)
    data = disk_overview["data"]
    assert data["evidence_type"] == "disk_image"
    assert data["artifact_states"]["filesystem"]["status"] == "completed"
    assert data["artifact_states"]["registry"]["status"] == "completed"
    assert data["artifact_states"]["event_logs"]["status"] == "completed"
    assert data["artifact_states"]["browser_artifacts"]["status"] == "completed"
    assert data["artifact_states"]["triage"]["status"] == "completed"
    assert data["artifact_states"]["shellbags"]["status"] == "completed"
    assert data["artifact_states"]["timeline"]["status"] == "completed"
    assert "correlation" in data["capabilities"]
    assert "filesystem" in data["artifact_summary"]["indexed"]
    memory_overview = p.evidence_overview(evidence_id=MEMORY)
    assert memory_overview["data"]["evidence_type"] == "memory_dump"
    assert memory_overview["data"]["artifact_states"]["memory"]["status"] == "completed"
    assert memory_overview["data"]["memory"]["analysis_status"] == "completed"

    files = p.case_file_list("case01")
    assert files["pagination"]["total"] >= 2
    pcap_file = next(i for i in files["data"]["items"] if i["evidence_type"] == "pcap")
    text_file = next(i for i in files["data"]["items"] if i["evidence_type"] == "case_attachment")
    assert pcap_file["artifact_states"]["pcap"]["status"] == "indexed"
    info_result = p.case_file_info("case01", pcap_file["item_id"])
    assert info_result["data"]["analysis_supported"] is True
    preview = p.case_file_preview("case01", text_file["item_id"])
    assert preview["data"]["kind"] == "text"
    assert "synthetic attachment note" in preview["data"]["preview"]
    pcap_preview = p.case_file_preview("case01", pcap_file["item_id"])
    assert pcap_preview["data"]["kind"] == "pcap_capture"
    assert "pcap_summary" in pcap_preview["data"]["analysis"]

    registered = p.case_file_register("case01", str(ctx["text_source"]), filename="registered.txt")
    assert registered["data"]["filename"] == "registered.txt"
    assert registered["data"]["evidence_type"] == "case_attachment"
    assert any(i["filename"] == "registered.txt" for i in p.case_file_list("case01")["data"]["items"])

    with pytest.raises(DFIRError) as mismatch:
        p.evidence_overview(evidence_id=EVIDENCE, case_id="case02")
    assert mismatch.value.code == "case_evidence_mismatch"
    with pytest.raises(DFIRError) as outside:
        p.case_file_register("case01", "/etc/passwd")
    assert outside.value.code != ""


def test_phase2_summaries_readiness_profile_and_activity(seeded):
    services, _ = seeded
    p = services.platform

    readiness = p.investigation_readiness(case_id="case01")
    assert readiness["data"]["overall_status"] in {"ready", "partial"}
    by_id = {i["evidence_id"]: i for i in readiness["data"]["items"] if i.get("evidence_id")}
    assert by_id[EVIDENCE]["status"] == "ready"
    assert by_id[MEMORY]["status"] == "ready"
    assert "filesystem" in readiness["data"]["subsystem_totals"]
    assert readiness["next_actions"]

    profile = p.system_profile(case_id="case01")
    data = profile["data"]
    assert data["os"]["name"] == "Windows"
    assert data["os"]["kernel_build"] == "19041.1.amd64fre"
    # Two different hostnames are observed (memory vs EVTX): never infer one.
    assert data["hostname"] is None
    observed_hosts = {h["name"] for h in data["observed_hostnames"]}
    assert {"HOST-MEM", "HOST-EVTX"} <= observed_hosts
    assert any("Multiple host names" in note for note in data["limitations"])
    user_ids = {u["identifier"].casefold() for u in data["user_accounts"]} | {
        u["identifier"].casefold() for u in data["user_accounts"]
    }
    assert USER in user_ids or f"sid:{SID}".casefold() in {
        f"{u['kind']}:{u['identifier']}".casefold() for u in data["user_accounts"]
    }
    assert any(u["identifier"].casefold() == USER for u in data["user_accounts"])
    app_names = {a["name"] for a in data["installed_applications"]}
    assert "Evil App" in app_names
    addresses = {a["address"] for a in data["observed_network_addresses"]}
    assert "93.184.216.34" in addresses
    assert data["evidence_sources"]
    assert any("evidence:" in s["source"] for s in data["system_timestamps"])
    assert "timeline" in data["sources_used"] or any("timeline" in s for s in data["sources_used"])

    activity = p.user_activity_summary(case_id="case01")
    items = [i for i in activity["data"]["items"] if i["identifier"].casefold() == USER]
    assert items
    alice = items[0]
    assert alice["browser_visits"] >= 1
    assert alice["browser_downloads"] >= 1
    assert "browser_artifacts" in alice["sources"]
    sid_items = [i for i in activity["data"]["items"] if i["identifier"] == SID]
    assert sid_items
    assert {"event_logs", "shellbags"} <= set(sid_items[0]["sources"])
    filtered_activity = p.user_activity_summary(case_id="case01", user=USER)
    assert filtered_activity["data"]["items"]
    assert all(USER in i["identifier"].casefold() for i in filtered_activity["data"]["items"])

    network = p.network_activity_summary(case_id="case01")
    assert network["data"]["memory_network"][MEMORY]["total"] == 3
    top_remote = network["data"]["memory_network"][MEMORY]["top_remote"]
    assert any("93.184.216.34:443" == item["endpoint"] for item in top_remote)
    captures = network["data"]["pcap_captures"]
    assert captures and captures[0]["status"] == "indexed"
    assert captures[0]["hosts"] >= 2
    assert any(item["name"] == "example.test" for item in network["data"]["top_dns_names"])

    fs = p.filesystem_activity_summary(case_id="case01")
    by_ev = {i["evidence_id"]: i for i in fs["data"]["items"] if i.get("counts")}
    assert by_ev[EVIDENCE]["counts"]["files"] >= 5
    assert by_ev[EVIDENCE]["counts"]["deleted"] == 1
    assert any(e["extension"] == "exe" for e in by_ev[EVIDENCE]["top_extensions"])

    memory = p.memory_triage_summary(case_id="case01")
    assert memory["data"]["items"]
    mem = memory["data"]["items"][0]
    assert mem["evidence_id"] == MEMORY
    assert mem["analysis_status"] == "completed"
    assert mem["process_count"] >= 4
    assert mem["findings_total"] == 1
    assert mem["findings"][0]["classification"] == "heuristic_suspicion"
    assert "heuristic" in " ".join(mem["interpretation_limits"]).lower()

    findings = p.investigation_findings(case_id="case01")
    items = findings["data"]["items"]
    categories = {f["category"] for f in items}
    assert {"psscan_only", "yara_match", "executable_download"} <= categories
    for finding in items:
        assert finding["finding_id"]
        assert finding["severity"]
        assert finding["confidence"]
        assert finding["description"]
        assert "limitations" in finding and finding["limitations"]
    combined_limits = " ".join(f["limitations"].lower() for f in items)
    assert "malware verdict" in combined_limits
    assert "not proof of malicious" in combined_limits or "not proof of execution" in combined_limits
    assert "not verdicts" in findings["provenance"].get("policy", "")
    high = p.investigation_findings(case_id="case01", severity="high")
    assert [f["finding_id"] for f in high["data"]["items"]] == ["memfinding1"]
    source_filtered = p.investigation_findings(case_id="case01", source="triage")
    assert source_filtered["data"]["items"]
    assert all(f["subsystem"] == "triage" for f in source_filtered["data"]["items"])
    query_filtered = p.investigation_findings(case_id="case01", query="Synthetic_Evil_Rule")
    assert any("Synthetic_Evil_Rule" in f["title"] for f in query_filtered["data"]["items"])
    one = p.investigation_findings(case_id="case01", page=1, page_size=1)
    assert one["pagination"]["has_more"] is True
    assert len(one["data"]["items"]) == 1


def test_phase2_global_search_filters_isolation_and_findings(seeded):
    services, _ = seeded
    p = services.platform

    keyword = p.search_all_artifacts(query="evil.exe", case_id="case01", page_size=100)
    subsystems = {h["subsystem"] for h in keyword["data"]["items"]}
    assert {"filesystem", "registry", "event_logs", "browser_artifacts", "shellbags", "memory", "triage", "pcap"} <= subsystems
    for hit in keyword["data"]["items"]:
        assert hit["artifact_type"]
        assert hit["source_record_id"]
        assert hit["provenance"]
        assert hit["query_method"]
        assert "evidence_id" in hit and "timestamp" in hit

    by_hash = p.search_all_artifacts(query=SHA256, search_type="hash", case_id="case01")
    assert any(h["subsystem"] == "triage" and h["artifact_type"] == "triage_job" for h in by_hash["data"]["items"])
    assert any(h["subsystem"] == "pcap" and h["artifact_type"] == "pcap_http_object" for h in by_hash["data"]["items"])
    assert any(h["subsystem"] == "browser_artifacts" and h["artifact_type"] == "browser_download" for h in by_hash["data"]["items"])

    by_ip = p.search_all_artifacts(
        query="198.51.100.20", search_type="ip", case_id="case01"
    )
    assert any(h["subsystem"] == "pcap" for h in by_ip["data"]["items"])
    by_private = p.search_all_artifacts(
        query="93.184.216.34", search_type="ip", case_id="case01"
    )
    assert any(h["subsystem"] == "memory" for h in by_private["data"]["items"])
    assert any(h["subsystem"] == "browser_artifacts" for h in by_private["data"]["items"])

    by_domain = p.search_all_artifacts(
        query="example.test", search_type="domain", case_id="case01"
    )
    domain_subsystems = {h["subsystem"] for h in by_domain["data"]["items"]}
    assert {"pcap", "browser_artifacts"} <= domain_subsystems

    by_user = p.search_all_artifacts(
        query="alice", search_type="username", case_id="case01"
    )
    assert any(h["subsystem"] == "browser_artifacts" for h in by_user["data"]["items"])
    assert any(h["subsystem"] == "event_logs" for h in by_user["data"]["items"])

    by_ip_evtx = p.search_all_artifacts(
        query="example.test", search_type="url", case_id="case01"
    )
    assert by_ip_evtx["data"]["items"]

    ranged = p.search_all_artifacts(
        query="evil.exe",
        case_id="case01",
        time_from="2024-01-10T10:00:00Z",
        time_to="2024-01-10T10:06:00Z",
        page_size=100,
    )
    assert ranged["data"]["items"]
    for hit in ranged["data"]["items"]:
        assert hit["timestamp"] is not None
        assert "2024-01-10T10:00:00.000000Z" <= hit["timestamp"] <= "2024-01-10T10:06:00.000000Z"

    isolated = p.search_all_artifacts(
        query="evil.exe", evidence_id=EVIDENCE, page_size=100
    )
    assert isolated["data"]["items"]
    assert {h["evidence_id"] for h in isolated["data"]["items"]} == {EVIDENCE}
    assert all(h["evidence_id"] != EVIDENCE_SIBLING for h in isolated["data"]["items"])
    case_scoped = p.search_all_artifacts(
        query="evil.exe", case_id="case02", page_size=100
    )
    assert all(h["evidence_id"] != EVIDENCE for h in case_scoped["data"]["items"])

    only_fs = p.search_all_artifacts(
        query="evil.exe", case_id="case01", subsystems=["filesystem", "fs"]
    )
    assert only_fs["data"]["items"]
    assert {h["subsystem"] for h in only_fs["data"]["items"]} == {"filesystem"}
    assert "event_logs" in only_fs["data"]["skipped_subsystems"] or only_fs["data"]["searched_subsystems"].keys() == {"filesystem"}

    projected = p.search_all_artifacts(
        query="evil.exe", case_id="case01", fields=["title", "subsystem"]
    )
    assert projected["data"]["items"]
    assert set(projected["data"]["items"][0]) == {"title", "subsystem"}
    compact = p.search_all_artifacts(query="evil.exe", case_id="case01", compact=True)
    assert compact["data"] is not None

    with pytest.raises(DFIRError) as bad_type:
        p.search_all_artifacts(query="x", search_type="nonsense")
    assert bad_type.value.code == "invalid_search_type"
    with pytest.raises(DFIRError) as bad_sub:
        p.search_all_artifacts(query="x", subsystems=["missing"])
    assert bad_sub.value.code == "invalid_subsystem"
    with pytest.raises(DFIRError) as bad_time:
        p.search_all_artifacts(query="x", time_from="not-a-time")
    assert bad_time.value.code == "invalid_time_range"
    with pytest.raises(DFIRError) as missing_query:
        p.search_all_artifacts()
    assert missing_query.value.code == "search_query_required"
    with pytest.raises(DFIRError) as mismatch:
        p.search_all_artifacts(query="x", evidence_id=EVIDENCE, case_id="case02")
    assert mismatch.value.code == "case_evidence_mismatch"


def test_phase3_unified_jobs_plan_and_start(seeded, monkeypatch):
    services, _ = seeded
    p = services.platform

    jobs = p.job_list(case_id="case01", page=1, page_size=100)
    subsystems = {j["subsystem"] for j in jobs["data"]["items"]}
    assert {"filesystem", "registry", "event_logs", "browser_artifacts", "shellbags", "triage", "timeline", "memory", "pcap"} <= subsystems
    for job in jobs["data"]["items"]:
        assert job["job_id"]
        assert job["status"] in {
            "queued", "running", "completed", "partial", "failed", "cancelled", "interrupted"
        }
        assert job["progress_available"] is (job["progress"] is not None)
        assert job["result_refs"]
    filesystem_job = next(j for j in jobs["data"]["items"] if j["subsystem"] == "filesystem" and j["evidence_id"] == EVIDENCE)
    assert filesystem_job["status"] == "completed"
    assert filesystem_job["case_id"] == "case01"

    memory_jobs = p.job_list(case_id="case01", subsystem="memory")
    mem_job = memory_jobs["data"]["items"][0]
    assert mem_job["progress"] == 100
    assert mem_job["cancel_supported"] is True

    status = p.job_status([mem_job["job_id"], filesystem_job["job_id"], "missing:job"])
    assert status["status"] == "partial"
    assert status["data"]["missing_job_ids"] == ["missing:job"]
    assert status["data"]["counts_by_status"]["completed"] == 2
    native_status = p.job_status(mem_job["native_id"])
    assert native_status["data"]["jobs"][0]["job_id"] == mem_job["job_id"]

    unsupported_cancel = p.job_cancel(filesystem_job["job_id"])
    assert unsupported_cancel["status"] == "not_supported"
    assert unsupported_cancel["data"]["cancelled"] is False
    already_done = p.job_cancel(mem_job["job_id"])
    assert already_done["data"]["cancelled"] is False
    assert "already completed" in already_done["summary"].lower()
    with pytest.raises(DFIRError) as unknown:
        p.job_cancel("nope")
    assert unknown.value.code == "job_not_found"

    with pytest.raises(DFIRError) as unsupported_retry:
        p.job_retry(next(j["job_id"] for j in jobs["data"]["items"] if j["subsystem"] == "pcap"))
    assert unsupported_retry.value.code == "job_retry_unsupported"

    monkeypatch.setattr(
        services.memory,
        "start_analysis",
        lambda evidence_id, **kwargs: {
            "started": True,
            "cached": False,
            "note": "retry started",
            "job": {"job_id": "memjob_retry001"},
        },
    )
    retried = p.job_retry(mem_job["job_id"], rebuild=True)
    assert retried["data"]["new_job_id"] == "memory:memjob_retry001"
    assert retried["data"]["result"]["started"] is True

    monkeypatch.setattr(
        services.indexer,
        "start_scan",
        lambda evidence_id, rebuild=False: IndexStartResult(
            started=True,
            scan_id="scan_retry",
            status=IndexStatus(
                evidence_id=evidence_id,
                found=False,
                status="running",
                stale=False,
                queryable=False,
                complete=False,
            ),
        ),
    )
    fs_retry = p.job_retry(filesystem_job["job_id"])
    assert fs_retry["data"]["new_job_id"] == f"filesystem:{EVIDENCE}"
    assert fs_retry["data"]["result"]["started"] is True

    workflows = p.workflow_list()
    names = {w["workflow"] for w in workflows["data"]["workflows"]}
    assert names == {
        "disk_triage",
        "memory_investigation",
        "network_investigation",
        "malware_investigation",
        "incident_reconstruction",
    }
    described = p.workflow_describe("disk_triage")
    assert "inspect_evidence" in described["data"]["prompt"]
    assert described["data"]["limitations"]
    with pytest.raises(DFIRError) as bad_wf:
        p.workflow_describe("nope")
    assert bad_wf.value.code == "workflow_not_found"

    case_plan = p.analysis_plan(workflow="disk_triage", case_id="case01")
    assert any("evidence_id" in item for item in case_plan["data"]["missing_inputs"])
    plan = p.analysis_plan(workflow="disk_triage", evidence_id=EVIDENCE)
    steps = {s["step_id"]: s for s in plan["data"]["steps"]}
    assert steps["index_filesystem"]["status"] == "completed"
    assert steps["index_filesystem"]["cached"] is True
    assert steps["timeline"]["status"] == "completed"
    assert steps["index_registry"]["cached"] is True
    assert plan["data"]["ready_steps"]

    memory_plan = p.analysis_plan(workflow="memory_investigation", evidence_id=MEMORY)
    mem_steps = {s["step_id"]: s for s in memory_plan["data"]["steps"]}
    assert mem_steps["inspect_memory"]["status"] in {"ready", "blocked"}
    assert mem_steps["correlate"]["step_id"] == "correlate"
    assert memory_plan["data"]["expected_outputs"]

    malware_plan = p.analysis_plan(workflow="malware_investigation", case_id="case01")
    assert any("entry_id" in item for item in malware_plan["data"]["missing_inputs"])

    needs_input = p.analysis_start(workflow="malware_investigation", case_id="case01")
    assert needs_input["status"] == "needs_input"
    assert needs_input["data"]["missing_inputs"]

    network_start = p.analysis_start(workflow="network_investigation", case_id="case01")
    assert network_start["status"] == "ok"
    assert network_start["data"]["started"][0]["cached"] is True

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
            "job": {"job_id": "memjob_start001"},
        },
    )
    mem_start = p.analysis_start(
        workflow="memory_investigation",
        evidence_id=MEMORY,
        plugins=["windows.info"],
    )
    assert mem_start["status"] == "ok"
    assert mem_start["data"]["started_job_ids"] == ["memory:memjob_start001"]
    assert mem_start["data"]["error_count"] == 0

    isolated_cases = p.case_list()
    assert isolated_cases["data"]["items"]


def test_mcp_platform_tools_and_resources_consistency(seeded):
    services, _ = seeded
    previous = mcp_server._services
    mcp_server._services = services
    try:
        info = mcp_server.server_info()
        assert info["schema_version"] == "agent-platform-1.0"
        assert info["trust"] == "untrusted_evidence_data"
        cases = mcp_server.case_list(query="case01")
        assert cases["data"]["items"]
        evidence = mcp_server.evidence_list(case_id="case01", page_size=10)
        assert evidence["data"]["counts"]["total"] == 3
        overview = mcp_server.evidence_overview(evidence_id=EVIDENCE)
        assert overview["data"]["evidence_id"] == EVIDENCE
        readiness = mcp_server.investigation_readiness(case_id="case01")
        assert readiness["data"]["overall_status"] in {"ready", "partial"}
        findings = mcp_server.investigation_findings(case_id="case01")
        assert findings["data"]["counts"]["total"] >= 3
        search = mcp_server.search_all_artifacts(query="evil.exe", case_id="case01")
        assert search["data"]["items"]
        jobs = mcp_server.job_list(case_id="case01")
        assert jobs["data"]["items"]
        timeline = mcp_server.investigation_timeline(case_id="case01")
        assert timeline["data"]["summary_only"]
        assert timeline["data"]["counts"]["total"]>0
        assert mcp_server.investigation_timeline(case_id="case01",detail=True)["data"]["items"]
        related = mcp_server.get_related_artifacts(EVIDENCE, 1)
        assert related["data"]["counts"]["total"] >= 3
        corr = mcp_server.get_entity_relationships("hash", SHA1, case_id="case01")
        assert corr["data"]["items"]
        plan = mcp_server.analysis_plan(workflow="disk_triage", case_id="case01")
        assert plan["data"]["steps"]

        # Structured error mapping for platform validation errors.
        with pytest.raises(Exception) as error:
            mcp_server.search_all_artifacts(query="x", search_type="bad")
        assert "invalid_search_type" in str(error.value)

        # Tool descriptions mention prerequisites, limits and untrusted data.
        tools = asyncio.run(mcp_server.mcp.list_tools())
        by_name = {t.name: t for t in tools}
        for name in ("server_info", "evidence_overview", "search_all_artifacts", "correlate_file", "investigation_timeline"):
            description = (by_name[name].description or "").lower()
            assert "untrusted" in description
            assert "instructions" in description
            assert "in" in description  # inputs / limits / related guidance present

        resources = asyncio.run(mcp_server.mcp.list_resources())
        uris = {str(r.uri) for r in resources}
        assert "dfir://server/capabilities" in uris
        assert "dfir://tools/catalog" in uris
        assert "dfir://evidence/catalog" in uris
        assert "dfir://cases/overview" in uris
        assert "dfir://investigation/status" in uris
        assert "dfir://workflows/documentation" in uris
        templates = asyncio.run(mcp_server.mcp.list_resource_templates())
        template_uris = {t.uriTemplate for t in templates}
        assert "dfir://workflows/{name}" in template_uris
        assert "dfir://cases/{case_id}/overview" in template_uris

        catalog_payload = json.loads(mcp_server.resource_tool_catalog())
        assert catalog_payload["count"] == len(by_name)
        assert catalog_payload["tool_profile"] == "full"
        capabilities_payload = json.loads(mcp_server.resource_server_capabilities())
        assert capabilities_payload["schema_version"] == "agent-platform-1.0"
        workflow_payload = json.loads(mcp_server.resource_workflow_documentation())
        assert "disk_triage" in workflow_payload["workflows"]
        workflow_item = json.loads(mcp_server.resource_workflow_documentation_item("disk_triage"))
        assert "inspect_evidence" in workflow_item["prompt"]
        evidence_payload = json.loads(mcp_server.resource_evidence_catalog())
        assert evidence_payload["counts"]["total"] >= 5

        prompts = asyncio.run(mcp_server.mcp.list_prompts())
        prompt_names = {p.name for p in prompts}
        assert prompt_names == {
            "disk_triage_workflow",
            "memory_investigation_workflow",
            "network_investigation_workflow",
            "malware_analysis_workflow",
            "incident_timeline_workflow",
        }
        prompt_text = mcp_server.prompt_disk_triage()
        assert "Workflow" in prompt_text
        assert "untrusted" in prompt_text.lower()
    finally:
        mcp_server._services = previous


def test_web_investigation_workspace_routes(seeded):
    services, _ = seeded
    settings = services.settings
    with TestClient(create_app(settings=settings, services=services)) as client:
        dashboard = client.get("/investigation?case_id=case01")
        assert dashboard.status_code == 200
        assert "Không gian điều tra" in dashboard.text
        assert "evil.exe" in dashboard.text
        assert "/investigation/entity" in dashboard.text
        assert "Mức sẵn sàng phân tích" in dashboard.text
        assert "Findings gần đây" in dashboard.text
        assert "Timeline gần đây" in dashboard.text
        assert "Psscan-only" in dashboard.text or "Psscan" in dashboard.text

        entity_form = client.get("/investigation/entity?case_id=case01")
        assert entity_form.status_code == 200
        assert "Entity Explorer" in entity_form.text
        entity_result = client.get(
            f"/investigation/entity?case_id=case01&entity_type=hash&value={SHA1}"
        )
        assert entity_result.status_code == 200
        assert "direct_match" in entity_result.text
        assert "amcache_record" in entity_result.text or "filesystem_entry" in entity_result.text
        entity_bad = client.get("/investigation/entity?entity_type=process&pid=notanint")
        assert entity_bad.status_code == 200
        assert "integer" in entity_bad.text

        search_page = client.get("/investigation/search?case_id=case01")
        assert search_page.status_code == 200
        assert "Tìm kiếm toàn cục" in search_page.text
        search_result = client.get(
            "/investigation/search?case_id=case01&query=evil.exe&search_type=keyword"
        )
        assert search_result.status_code == 200
        assert "Kết quả tìm kiếm" in search_result.text
        assert "filesystem_entry" in search_result.text
        assert "event_logs" in search_result.text
        search_bad = client.get(
            "/investigation/search?query=x&search_type=invalid_type"
        )
        assert search_bad.status_code == 200
        assert "invalid_search_type" in search_bad.text

        findings_page = client.get("/investigation/findings?case_id=case01")
        assert findings_page.status_code == 200
        assert "Findings Explorer" in findings_page.text
        assert "Psscan-only" in findings_page.text or "psscan_only" in findings_page.text
        findings_filtered = client.get("/investigation/findings?case_id=case01&severity=high")
        assert findings_filtered.status_code == 200
        assert "memfinding1" in findings_filtered.text
        findings_query = client.get(
            "/investigation/findings?case_id=case01&query=Synthetic_Evil_Rule"
        )
        assert "Synthetic_Evil_Rule" in findings_query.text

        # HTML must escape untrusted evidence text in the new views.
        assert "<script>" not in dashboard.text
