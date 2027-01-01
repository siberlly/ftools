from __future__ import annotations

import io
import json
import sqlite3

import pytest

from platform_helpers import EVIDENCE, seed_services


@pytest.fixture
def attached(tmp_path,monkeypatch):
    services,ctx=seed_services(tmp_path,monkeypatch=monkeypatch)
    attachment=services.cases.add_file("case01","DC01-Security.evtx",io.BytesIO(b"test indexed source"))
    with sqlite3.connect(services.settings.evtx_database()) as connection:
        connection.row_factory=sqlite3.Row
        log=dict(connection.execute("SELECT * FROM evtx_logs WHERE log_id='log1'").fetchone())
        log.update(log_id="attachment-log",evidence_id="",entry_id=0,case_id="case01",item_id=attachment["id"],filename="DC01-Security.evtx")
        connection.execute(f"INSERT INTO evtx_logs({','.join(log)}) VALUES ({','.join('?' for _ in log)})",list(log.values()))
        event=dict(connection.execute("SELECT * FROM evtx_events WHERE log_id='log1' AND record_id=1").fetchone())
        event.pop("id");event.update(log_id="attachment-log",computer="DC01.lotus.internal",
            event_data_json=json.dumps({"TargetUserName":"svc_deploy","User":"LOTUS\\svc_deploy"}),
            search_text="svc_deploy LOTUS DC01",message="Generic event description")
        connection.execute(f"INSERT INTO evtx_events({','.join(event)}) VALUES ({','.join('?' for _ in event)})",list(event.values()))
    try:yield services,ctx,attachment
    finally:services.cleanup()


def test_attachment_visible_across_search_user_profile_and_timeline(attached):
    services,_,attachment=attached;p=services.platform
    hits=p.search_all_artifacts(case_id="case01",query="svc_deploy",subsystems=["event_logs"])["data"]["items"]
    assert hits and all(h["case_id"]=="case01" for h in hits)
    assert any(h["provenance"].get("item_id")==attachment["id"] for h in hits)
    links=p.correlate_user(case_id="case01",user="svc_deploy")["data"]["items"]
    assert any(l["artifact_type"]=="evtx_event" and l["classification"]=="direct_match" for l in links)
    users=p.user_activity_summary(case_id="case01")["data"]["items"]
    assert any("svc_deploy" in str(u).lower() for u in users)
    profile=p.system_profile(case_id="case01",compact=True)["data"]
    assert any(h["name"]=="DC01.lotus.internal" for h in profile["observed_hostnames"])
    timeline=p.investigation_timeline(case_id="case01",source="event_logs",keyword="svc_deploy",compact=True)
    assert timeline["data"]["counts"]["by_source"]["evtx"]==1
    request=timeline["data"]["detail_request"]["arguments"]
    events=p.investigation_timeline(**request)["data"]["items"]
    assert events and events[0]["source_record_id"]=="attachment-log:1"
    assert not any("Filesystem" in w or "filesystem" in w for w in timeline["warnings"])


def test_attachment_not_visible_in_evidence_or_other_case_scope(attached):
    services,_,_=attached;p=services.platform
    for scope in ({"evidence_id":EVIDENCE},{"case_id":"case02"}):
        found=p.search_all_artifacts(query="svc_deploy",subsystems=["event_logs"],**scope)
        assert not found["data"]["items"]
        assert not p.correlate_user(user="svc_deploy",**scope)["data"]["items"]
        assert not p.investigation_timeline(source="event_logs",keyword="svc_deploy",**scope)["data"]["items"]


def test_compact_case_profile_readiness_plan_have_small_payload_and_coverage(attached):
    services,_,_=attached;p=services.platform
    for call in (p.system_profile,p.investigation_readiness,p.analysis_plan):
        response=call(case_id="case01",compact=True)
        assert len(json.dumps(response,ensure_ascii=False).encode())<16000
        assert response["status"]!="error"
    readiness=p.investigation_readiness(case_id="case01",compact=True)["data"]
    assert readiness["event_log_coverage"]["case_files_total"]==1
    assert readiness["event_log_coverage"]["case_files_indexed"]==1
    assert len(readiness["items"])==3


def test_documentation_ip_scope_and_loopback_stay_distinct(attached):
    services,_,_=attached
    for address in ("203.0.113.67","192.0.2.77","198.51.100.20"):
        subject=services.platform.correlate_network(case_id="case01",ip=address)["data"]["subject"]
        assert subject["address_scope"]=="documentation" and subject["private_ip"] is False
    subject=services.platform.correlate_network(case_id="case01",ip="127.0.0.1")["data"]["subject"]
    assert subject["address_scope"]=="loopback" and subject["private_ip"] is False


def test_deleted_attachment_does_not_leak_through_case_index(attached):
    services,_,attachment=attached
    services.cases.delete_file("case01",attachment["id"])
    hits=services.platform.search_all_artifacts(case_id="case01",query="svc_deploy",subsystems=["event_logs"])
    assert not hits["data"]["items"]
    assert not services.platform.correlate_user(case_id="case01",user="svc_deploy")["data"]["items"]


def test_entity_aliases_match_canonical_parameters(attached,monkeypatch):
    from dfir_browser import mcp_server
    services,_,_=attached
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    assert mcp_server.correlate_network(case_id="case01",address="203.0.113.67")["data"]["subject"]["address_scope"]=="documentation"
    assert mcp_server.correlate_user(case_id="case01",username="svc_deploy")["data"]["counts"]["total"]>0
    assert mcp_server.correlate_hash(case_id="case01",hash="a"*64)["data"]["subject"]["hash"]=="a"*64
    with pytest.raises(Exception):mcp_server.correlate_network(case_id="case01",ip="1.1.1.1",address="8.8.8.8")


def test_content_search_selects_text_candidates_before_paging(tmp_path,monkeypatch):
    from preview_helpers import build_preview_services,stub_preview_extract
    from dfir_browser import mcp_server
    payloads={50010:b"one needle\n",50011:b"two needle\n",50012:b"\0\1binary"}
    services,record=build_preview_services(tmp_path,payloads)
    stub_preview_extract(services,payloads)
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    try:
        result=mcp_server.filesystem_search_content(record.evidence_id,"needle",page_size=5)["data"]
        from dfir_browser.core.index_models import FileSearchQuery
        total=services.indexer.search(record,FileSearchQuery(query="",entry_type="file")).total
        assert result["candidate_total"]<total and result["files_scanned"]>=2
        assert len(result["items"])==2
        assert all(s["reason"]!="not_a_text_candidate" for s in result["skipped"])
    finally:services.cleanup()


def test_compact_processes_keep_identity_and_shorten_command_lines():
    from dfir_browser.core.memory.compact import compact_list_response
    row={"pid":42,"ppid":4,"image_name":"test.exe","process_key":"42:offset:100","offset":"100",
        "cmdline_text":"test.exe "+"x"*5000,**{f"unused_{i}":None for i in range(30)}}
    payload={"items":[row],"page":1,"page_size":1,"total":1}
    small=compact_list_response(payload,"processes")
    assert small["items"][0]["process_key"]==row["process_key"]
    assert small["items"][0]["cmdline_truncated"]
    assert len(json.dumps(small))<len(json.dumps(payload))*.3


def test_linux_capability_blocks_plan_and_summary_before_any_job(tmp_path):
    from memory_helpers import build_memory_services
    services,path,_,_=build_memory_services(tmp_path)
    try:
        path.write_bytes(b"\x7fELF\x02\x01\x01"+b"\0"*8192)
        record=services.evidence.register(str(path),evidence_kind="memory")
        plan=services.platform.analysis_plan(workflow="memory_investigation",evidence_id=record.evidence_id,compact=True)
        start=next(s for s in plan["data"]["steps"] if s["step_id"]=="start_analysis")
        assert start["status"]=="blocked" and not start["can_start_now"]
        assert "linux" in str(start["blocking_issues"]).lower()
        summary=services.platform.memory_triage_summary(evidence_id=record.evidence_id)
        assert "memory_start_analysis" not in summary["next_actions"]
        assert services.memory.store.list_jobs(record.evidence_id)==[]
    finally:services.cleanup()
