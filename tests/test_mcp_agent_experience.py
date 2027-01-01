from __future__ import annotations

import asyncio
import io
import json
import os
import sys
from pathlib import Path

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from dfir_browser import mcp_server
from dfir_browser.core.content_search import search_file, search_filesystem
from dfir_browser.core.errors import DFIRError
from dfir_browser.core.mcp_transport import canonical_response
from platform_helpers import seed_services
from preview_helpers import (EVIDENCE, TEXT_PATH, BIG_PATH, build_preview_services, entry_id, stub_preview_extract)


def test_literal_grep_lines_context_unicode_and_continuation(tmp_path):
    services, _ = build_preview_services(tmp_path, {})
    try:
        item = services.cases.add_file('case01', 'điều tra %4.log', io.BytesIO(
            'before\nsudo café\nafter\nSUDO other\nfinish\n'.encode()))
        first = search_file(services, case_id='case01', item_id=item['id'], query='sudo', limit=1)
        assert [r['line'] for r in first['items']] == [2]
        assert [r['line'] for r in first['items'][0]['context']] == [1, 2, 3, 4]
        assert first['pagination']['has_more']
        second = search_file(services, case_id='case01', item_id=item['id'], query='sudo', start_line=first['pagination']['next_line'])
        assert [r['line'] for r in second['items']] == [4]
        assert second['items'][0]['source_ref']['filters']['line_number'] == 4
        strict = search_file(services, case_id='case01', item_id=item['id'], query='sudo', case_sensitive=True)
        assert strict['matches_returned'] == 1
        assert search_file(services, case_id='case01', item_id=item['id'], query='.*')['matches_returned'] == 0
        bad = services.cases.add_file('case01', 'bad.evtx', io.BytesIO(b'\0\x01\x02'))
        with pytest.raises(DFIRError):
            search_file(services, case_id='case01', item_id=bad['id'], query='sudo')
    finally:
        services.cleanup()


def test_response_budget_does_not_skip_matches(tmp_path):
    services, _ = build_preview_services(tmp_path, {})
    try:
        item = services.cases.add_file('case01', 'long.log', io.BytesIO(
            ''.join(f'needle {n} ' + 'x'*2000 + '\n' for n in range(80)).encode()))
        lines, start = [], 1
        for _ in range(30):
            page = search_file(services, case_id='case01', item_id=item['id'], query='needle', start_line=start, limit=100, context=2)
            lines += [r['line'] for r in page['items']]
            assert len(json.dumps(page).encode()) < 40000
            if not page['pagination']['has_more']: break
            assert page['pagination']['next_line'] > start
            start = page['pagination']['next_line']
        assert lines == list(range(1,81))
    finally:
        services.cleanup()


def test_filesystem_grep_and_safe_entry_extraction(tmp_path, monkeypatch):
    payloads = {50010: b'one\nneedle A\nend\n', 50011: b'needle B\n', 50012: b'\x00\x01'}
    services, record = build_preview_services(tmp_path, payloads)
    stub_preview_extract(services, payloads)
    try:
        found = search_filesystem(services, evidence_id=EVIDENCE, query='needle', filename_query='Users', limit=1)
        assert len(found['items']) == 1
        assert found['pagination']['has_more']
        more = search_filesystem(services, evidence_id=EVIDENCE, query='needle', filename_query='Users', **found['pagination']['next'])
        assert found['items'][0]['source_ref']['entry_id'] != more['items'][0]['source_ref']['entry_id'] or found['items'][0]['line'] != more['items'][0]['line']
        # Safe extraction resolves the indexed source instead of assuming entry_id == inode.
        target = entry_id(services, TEXT_PATH)
        from types import SimpleNamespace
        monkeypatch.setattr(mcp_server, '_services', services)
        exports = services.policy.case_exports_dir('case01') / 'verified.bin'
        exports.write_bytes(payloads[50010])
        monkeypatch.setattr(services.filesystem, 'extract_entry', lambda record, entry, case: SimpleNamespace(
            size=len(payloads[50010]), to_dict=lambda: {'size':len(payloads[50010]), 'output_path':str(exports)}))
        extracted = mcp_server.filesystem_extract(evidence_id=EVIDENCE, entry_id=target)
        assert extracted['entry_id'] == target and extracted['evidence_path'] == TEXT_PATH
        with pytest.raises(Exception, match='entry_id_used_as_inode'):
            mcp_server.filesystem_extract(evidence_id=EVIDENCE, inode=target)
        with pytest.raises(Exception, match='source_ref_mismatch'):
            mcp_server.filesystem_extract(evidence_id=EVIDENCE, entry_id=target, inode=99)
        with pytest.raises(Exception, match='evidence_case_mismatch'):
            mcp_server.filesystem_extract(evidence_id=EVIDENCE, entry_id=target, case_id='other')
        monkeypatch.setattr(services.filesystem, 'extract_entry', lambda record, entry, case: SimpleNamespace(
            size=0, to_dict=lambda: {'size':0}))
        with pytest.raises(Exception, match='extraction_size_mismatch'):
            mcp_server.filesystem_extract(evidence_id=EVIDENCE, entry_id=target)
    finally:
        services.cleanup()


def test_canonical_response_has_one_list_and_pagination():
    canonical = canonical_response({'entries':[{'entry_id':1}], 'total':12,'page':1,'pages':2,'page_size':10})
    assert canonical['data']['items'] == [{'entry_id':1}]
    assert 'entries' not in canonical['data'] and 'page' not in canonical['data']
    assert canonical['pagination']['has_more'] and canonical['completeness'] == 'partial'


@pytest.mark.parametrize("mode", ["text", "structured"])
def test_compact_stdio_discovery_dispatch_and_short_text(tmp_path, mode):
    services, ctx = seed_services(tmp_path)
    attachment = services.cases.add_file('case01','source.log',io.BytesIO(b'first\nsudo match\nlast\n'))
    services.cleanup()
    async def run():
        env={**os.environ,'DFIR_VAR_DIR':str(tmp_path/'var'),'DFIR_EVIDENCE_ALLOWLIST':str(tmp_path),
             'DFIR_AUTO_INDEX':'0','DFIR_MCP_TOOL_PROFILE':'compact'}
        env['DFIR_MCP_RESPONSE_MODE']=mode
        env.pop('DFIR_LIVE_SESSION_ID',None)
        params=StdioServerParameters(command=sys.executable,args=['-m','dfir_browser.mcp_server'],env=env,cwd=str(Path(__file__).resolve().parents[1]))
        async with stdio_client(params) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                listed=await client.list_tools()
                assert len(listed.tools)==20
                assert len(listed.model_dump_json().encode())<32000
                def body(reply):
                    return reply.structuredContent if reply.structuredContent is not None else json.loads(reply.content[0].text)
                for name,args in (("file_read",{"offset":60}),
                    ("invoke_tool",{"tool_name":"pcap_keywords","arguments":{}}),
                    ("invoke_tool",{"tool_name":"filesystem_list_tree_children","arguments":{"evidence_id":"x","path":"/opt"}})):
                    invalid=await client.call_tool(name,args)
                    assert invalid.isError
                    assert body(invalid)["error"]["code"]=="invalid_argument"
                result=await client.call_tool('file_search_content',{'query':'sudo','case_id':'case01','item_id':attachment['id']})
                assert not result.isError, result.content
                assert body(result)['data']['items'][0]['line']==2
                if mode == 'structured':
                    assert len(result.content[0].text)<500 and 'sudo match' not in result.content[0].text
                else:
                    assert result.structuredContent is None and len(result.content)==1
                hidden=await client.call_tool('case_file_info',{'case_id':'case01','item_id':attachment['id']})
                assert hidden.isError
                proxy=await client.call_tool('invoke_tool',{'tool_name':'case_file_info','arguments':{'case_id':'case01','item_id':attachment['id']}})
                assert not proxy.isError, proxy.content
                assert body(proxy)['data']['item_id']==attachment['id']
                schema=await client.call_tool('describe_tool',{'name':'workspace_publish_report','include_schema':True})
                assert '$defs' in body(schema)['data']['tool']['input_schema']
                wrong=await client.call_tool('invoke_tool',{'tool_name':'case_file_info','arguments':{'case_id':'case01'}})
                assert wrong.isError
                destructive=await client.call_tool('invoke_tool',{'tool_name':'case_file_delete','arguments':{'case_id':'case01','item_id':attachment['id']}})
                assert destructive.isError
                recursive=await client.call_tool('invoke_tool',{'tool_name':'invoke_tool','arguments':{}})
                assert recursive.isError
    asyncio.run(run())
