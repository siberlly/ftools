from __future__ import annotations

import asyncio
import io
import json
import sqlite3

import pytest

from dfir_browser import mcp_server
from dfir_browser.core.mcp_transport import budget_response
from dfir_browser.core.index_models import FileSearchQuery
from platform_helpers import seed_services
from preview_helpers import build_preview_services, stub_preview_extract, entry_id, TEXT_PATH
from test_mcp_pcap_inventory import _capture
from dfir_browser.core.errors import DFIRError


def test_response_budget_continuation_covers_each_original_item():
    source={"schema_version":"agent-platform-1.0","data":{"items":[{"id":i,"text":"ấ"*500} for i in range(120)]},
        "pagination":{"page":2,"page_size":120,"has_more":True},"completeness":"partial"}
    seen=[];offset=0
    while True:
        page=budget_response(source,"case_file_list",{"page":2,"page_size":120},offset,max_bytes=6000)
        assert len(json.dumps(page,ensure_ascii=False,separators=(",",":")).encode())<=6000
        seen.extend(i["id"] for i in page["data"]["items"])
        continuation=page["pagination"].get("continuation")
        if not continuation:
            assert page["pagination"]["has_more"] is True
            break
        assert continuation["arguments"]["page"]==2 and continuation["arguments"]["page_size"]==120
        assert continuation["arguments"]["response_offset"]>offset
        offset=continuation["arguments"]["response_offset"]
    assert seen==list(range(120))
    huge=budget_response({"data":{"items":[{"text":"x"*100000}]}},"x",{})
    assert huge["status"]=="error" and huge["error"]["code"]=="response_too_large"


def test_invalid_arguments_are_json_errors_and_never_execute(monkeypatch):
    def forbidden():
        raise AssertionError("Should reject arguments before accessing services")
    monkeypatch.setattr(mcp_server,"get_services",forbidden)
    async def run():
        for name,args in (("file_read",{"offset":60}), ("filesystem_list_tree_children",{"evidence_id":"x","path":"/opt"}),
                          ("pcap_keywords",{}), ("invoke_tool",{"tool_name":"file_read","arguments":{"offset":60}})):
            response=await mcp_server.mcp._call_wire(name,args)
            assert response.isError
            body=json.loads(response.content[0].text)
            assert body["status"]=="error" and body["error"]["code"]=="invalid_argument"
            assert "describe_tool" in body["next_actions"]
            assert not response.content[0].text.startswith("<")
    asyncio.run(run())


def test_wire_response_budget_resumes_without_forwarding_transport_offset(monkeypatch):
    monkeypatch.setenv("DFIR_MCP_RESPONSE_MODE","text")
    calls=[]
    async def invoke(name,arguments):
        calls.append(dict(arguments))
        return {"schema_version":"agent-platform-1.0","data":{"items":[{"id":i,"text":"x"*3000} for i in range(80)]},
            "pagination":{"page":2,"page_size":80,"has_more":False}}
    monkeypatch.setattr(mcp_server.mcp,"call_tool",invoke)
    async def run():
        args={"case_id":"case01","page":2,"page_size":80}
        collected=[]
        while True:
            reply=await mcp_server.mcp._call_wire("case_file_list",args)
            assert isinstance(reply,list),reply
            assert len(reply[0].text.encode())<=64000
            page=json.loads(reply[0].text)
            collected.extend(i["id"] for i in page["data"]["items"])
            continuation=page["pagination"].get("continuation")
            if not continuation:break
            args=continuation["arguments"]
        assert collected==list(range(80))
        assert all(c=={"case_id":"case01","page":2,"page_size":80} for c in calls)
    asyncio.run(run())


def test_extension_discovery_case_evtx_and_hex(tmp_path,monkeypatch):
    services,ctx=seed_services(tmp_path,monkeypatch=monkeypatch)
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    try:
        item=services.cases.add_file("case01","Security.EVTX",io.BytesIO(b"\x00binary\xff"))
        for extension in ("evtx",".evtx","EVTX"):
            assert services.platform.case_file_list("case01",extension=extension)["pagination"]["total"]==1
        logs=mcp_server.evtx_list_logs(case_id="case01")["data"]["items"]
        assert logs[0]["item_id"]==item["id"] and logs[0]["status"]=="not_indexed"
        hexdump=mcp_server.filesystem_preview_hex(case_id="case01",item_id=item["id"],offset=1,length=3)
        assert hexdump["data"]["items"][0]["hex"]=="62 69 6e"
        assert hexdump["pagination"]=={"next_offset":4,"has_more":True}
        names=[];offset=0
        while True:
            found=mcp_server.search_tools(limit=50,offset=offset)
            names.extend(t["name"] for t in found["tools"])
            if not found["has_more"]:break
            offset=found["next_offset"]
        assert len(names)==len(set(names))==len(mcp_server.mcp._tool_manager._tools)
    finally:services.cleanup()


def test_pcap_time_dns_exact_and_sni(tmp_path,monkeypatch):
    services,_=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    try:
        item=services.cases.add_file("case01","test.pcap",io.BytesIO(_capture()))
        source={"case_id":"case01","item_id":item["id"]}
        dns=mcp_server.pcap_dns(**source)
        start=dns["items"][0]["time"]
        assert mcp_server.pcap_dns(**source,qname="mcp",exact=True)["total"]==0
        assert mcp_server.pcap_dns(**source,qname="MCP.TEST",exact=True)["total"]==2
        assert mcp_server.pcap_dns(**source,time_from=start,time_to=start)["total"]==1
        assert mcp_server.pcap_dns(**source,time_from="2100-01-01T00:00:00Z")["total"]==0
        tls=mcp_server.pcap_tls(**source,sni="mcp")
        assert tls["items"][0]["sni"]=="mcp.test"
        assert mcp_server.pcap_tls(**source,server_ip="203.0.113.99")["total"]==0
        assert mcp_server.pcap_flows(**source,time_from="2100-01-01T00:00:00Z")["total"]==0
        assert mcp_server.pcap_hosts(**source,time_from="2100-01-01T00:00:00Z")["total"]==0
        assert mcp_server.pcap_keywords("mcp",**source,time_from="2100-01-01T00:00:00Z")["total"]==0
        distinct=mcp_server.pcap_keywords("mcp",**source,distinct=True)
        assert distinct["distinct"] and all(i["occurrences"]>=1 for i in distinct["items"])
        with pytest.raises(Exception):mcp_server.pcap_dns(**source,time_from="not a time")
    finally:services.cleanup()


def test_linux_preflight_creates_no_job(tmp_path):
    from memory_helpers import build_memory_services
    services,path,_,_=build_memory_services(tmp_path)
    try:
        path.write_bytes(b"\x7fELF\x02\x01\x01"+b"\0"*8192)
        record=services.evidence.register(str(path),evidence_kind="memory")
        with pytest.raises(DFIRError) as error:
            services.memory.start_analysis(record.evidence_id)
        assert error.value.code=="memory_os_unsupported"
        assert error.value.details["job_started"] is False
        assert services.memory.store.list_jobs(record.evidence_id)==[]
        inspection=services.memory.inspect(record.evidence_id)
        assert inspection["memory"]["analysis_supported"] is False
    finally:services.cleanup()


def test_evtx_batch_backpressure_and_observations(tmp_path,monkeypatch):
    from platform_helpers import EVIDENCE,EVIDENCE_OTHER_CASE
    services,ctx=seed_services(tmp_path,monkeypatch=monkeypatch)
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    calls=[]
    def start(case_id,item_id,**kwargs):
        calls.append(item_id)
        if item_id=="b":raise DFIRError("Queue full",code="evtx_queue_full")
        return {"started":True,"log":{"log_id":"example"}}
    monkeypatch.setattr(services.evtx,"start_case_index",start)
    try:
        batch=mcp_server.evtx_index_batch("case01",["a","b","c"])
        assert calls==["a","b"]
        assert batch["data"]["remaining_item_ids"]==["b","c"]
        assert batch["data"]["retry_after_seconds"]==5
        with sqlite3.connect(services.settings.evtx_database()) as db:
            db.execute("INSERT INTO evtx_events(log_id,record_id,event_id,channel,provider_name,timestamp_utc) VALUES('log1',100,1102,'Security','Microsoft-Windows-Eventlog','2024-01-10T12:00:00Z')")
        findings=services.platform.investigation_findings(case_id="case01")["data"]["items"]
        matching=[f for f in findings if f.get("subsystem")=="evtx"]
        assert matching and matching[0]["supporting_refs"][0]["record_id"]==100
        other=services.platform.investigation_findings(evidence_id=EVIDENCE_OTHER_CASE)["data"]["items"]
        assert not any(f.get("subsystem")=="evtx" for f in other)
    finally:services.cleanup()


def test_timeline_network_group_preserves_counts_and_endpoints():
    from dfir_browser.core.platform.timeline import group_network_events
    def event(record,kind,artifact,time,**extra):
        return {"source":"pcap","case_id":"case01","source_record_id":record,"kind":kind,
            "artifact_type":artifact,"occurred_at_utc":time,**extra}
    events=[event("cap:1","session_started","pcap_session","2026-01-01T12:00:00Z"),
        event("cap:1","session_ended","pcap_session","2026-01-01T12:01:00Z"),
        event("cap:4","dns_query","pcap_dns","2026-01-01T12:00:01Z",title="test",summary="type=A rcode=OK",entity_ids={"ip":"a","ip_remote":"b"}),
        event("cap:5","dns_response","pcap_dns","2026-01-01T12:00:02Z",title="test",summary="type=A rcode=OK",entity_ids={"ip":"b","ip_remote":"a"})]
    groups=group_network_events(events)
    assert len(groups)==2
    assert [g["event_group"]["count"] for g in groups]==[2,2]
    assert groups[1]["event_group"]["source_record_ids"]==["cap:4","cap:5"]
    assert "event_group" not in events[0]


def test_filesystem_modified_filter_and_fields(tmp_path,monkeypatch):
    services,record=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    try:
        normal=mcp_server.filesystem_search(record.evidence_id,"Users")
        assert "modified_time" in normal["entries"][0] and "is_symlink" in normal["entries"][0]
        none=mcp_server.filesystem_search(record.evidence_id,"Users",modified_from="2100-01-01T00:00:00Z",sort="modified",sort_dir="desc")
        assert none["total"]==0
        with pytest.raises(Exception):FileSearchQuery.create(query="x",modified_from="2026-01-01")
    finally:services.cleanup()
