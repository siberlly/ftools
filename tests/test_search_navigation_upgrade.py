from __future__ import annotations

import asyncio
import io
import json
import math

import pytest

from dfir_browser import mcp_server
from dfir_browser.core.content_search import search_file
from dfir_browser.core.index_models import FileSearchQuery
from dfir_browser.core.live_investigation.models import ArtifactRef
from dfir_browser.core.mcp_transport import canonical_response
from preview_helpers import build_preview_services,entry_id,TEXT_PATH


@pytest.mark.parametrize("proxy",[False,True])
def test_one_next_call_covers_source_pages_and_response_remainders(monkeypatch,proxy):
    monkeypatch.setenv("DFIR_MCP_RESPONSE_MODE","text")
    requests=[]
    async def backend(name,args):
        target=args["arguments"] if name=="invoke_tool" else args
        assert "response_offset" not in target
        page=target.get("page",1);requests.append(page)
        return {"schema_version":"agent-platform-1.0","status":"ok",
            "data":{"items":[{"id":i,"text":"x"*5000} for i in range((page-1)*20,page*20)]},
            "pagination":{"page":page,"page_size":20,"total":60,"pages":3,"has_more":page<3}}
    monkeypatch.setattr(mcp_server.mcp,"call_tool",backend)
    async def run():
        params={"case_id":"case01","page":1,"page_size":20}
        call={"tool_name":"invoke_tool","arguments":{"tool_name":"case_file_list","arguments":params}} if proxy else {"tool_name":"case_file_list","arguments":params}
        ids=[];kinds=set()
        while call:
            reply=await mcp_server.mcp._call_wire(call["tool_name"],call["arguments"])
            assert isinstance(reply,list),reply
            assert len(reply[0].text.encode())<=64000
            body=json.loads(reply[0].text);pagination=body["pagination"]
            ids.extend(row["id"] for row in body["data"]["items"])
            assert pagination["returned"]==len(body["data"]["items"])
            assert pagination["requested_page_size"]==20
            kinds.add(pagination["next_kind"])
            call=pagination.get("next_call")
            assert pagination["has_more"]==bool(call)
            assert len(requests)<30
        assert ids==list(range(60))
        assert kinds=={"response_remainder","source_page","complete"}
    asyncio.run(run())


def test_compact_large_search_preserves_all_matches_and_citations(tmp_path):
    services,_=build_preview_services(tmp_path,{})
    try:
        text="".join(f"row {n}: "+"a"*350+" EXECVE "+"z"*250+"\n" for n in range(1,2001))
        item=services.cases.add_file("case01","audit.log",io.BytesIO(text.encode()))
        source_lines=text.splitlines()
        collected=[];start=1;calls=0
        while True:
            result=search_file(services,case_id="case01",item_id=item["id"],query="EXECVE",start_line=start,
                limit=500,context=0,compact=True)
            assert len(json.dumps(result,ensure_ascii=False).encode())<52000
            for row in result["items"]:
                assert "EXECVE" in row["text"]
                assert row["truncated"] and row["column_start"]>1
                assert "source_ref" not in row
                original=source_lines[row["line"]-1]
                assert original[row["column_start"]-1:row["column_start"]-1+len(row["text"]) ]==row["text"]
            collected.extend(r["line"] for r in result["items"]);calls+=1
            ArtifactRef.model_validate({**result["source_ref"],"filters":{"line_number":result["items"][0]["line"]}})
            if not result["pagination"]["has_more"]:break
            assert result["pagination"]["next_line"]>start
            start=result["pagination"]["next_line"]
        assert collected==list(range(1,2001))
        assert calls<math.ceil(2000/100)
    finally:services.cleanup()


def test_indexed_listing_has_real_entry_ids_and_exact_paths_accept_root_slash(tmp_path,monkeypatch):
    services,record=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,"get_services",lambda:services)
    try:
        identifier=entry_id(services,TEXT_PATH)
        entry=services.indexer.tree_entry(record,identifier)
        listed=services.indexer.list_directory(record,entry.parent_path).to_dict()
        row=next(r for r in listed["entries"] if r["full_path"]==TEXT_PATH)
        assert row["entry_id"]==identifier and row["inode"]!=identifier
        query=FileSearchQuery.create(query="/"+TEXT_PATH,exact=True)
        assert services.indexer.search(record,query).total==1
        found=mcp_server.filesystem_search(record.evidence_id,query="",size_min=0,size_max=10**9)
        assert found["total"]>0
        for invalid in ({"size_min":-1},{"size_min":10,"size_max":1},{"size_max":True}):
            with pytest.raises(Exception):FileSearchQuery.create(query="",**invalid)
        page=canonical_response({"children":[{"entry_id":identifier}],"page":1,"page_size":10,"pages":1,"total":1})
        assert page["data"]["items"][0]["entry_id"]==identifier
    finally:services.cleanup()


def test_discovery_schema_exposes_sort_enums_and_search_limits():
    for name,expected in (("pcap_flows","bytes"),("filesystem_search","modified")):
        tool=mcp_server.describe_tool(name,include_schema=True)["tool"]
        assert expected in tool["input_schema"]["properties"]["sort"]["enum"]
    schema=mcp_server.describe_tool("file_search_content",include_schema=True)["tool"]["input_schema"]
    assert schema["properties"]["limit"]["maximum"]==500
    assert schema["properties"]["max_scan_bytes"]["maximum"]==67108864
