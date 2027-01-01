from __future__ import annotations

import asyncio
import io
import json
import os
import sys
from pathlib import Path
from types import SimpleNamespace

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

from dfir_browser import mcp_server
from dfir_browser.core.mcp_runtime import RuntimeIdentity, CONTRACT_VERSION
from dfir_browser.core.content_search import search_filesystem
from platform_helpers import seed_services
from preview_helpers import build_preview_services, stub_preview_extract


def test_runtime_identity_is_startup_snapshot_and_schema_sensitive(tmp_path):
    source=tmp_path/'source.py';source.write_text('value = 1\n')
    runtime=RuntimeIdentity(tmp_path)
    registry={'read':SimpleNamespace(parameters={'type':'object','properties':{}},description='Read a source')}
    first=runtime.describe(registry,{'read'},'text')
    assert first==runtime.describe(registry,{'read'},'text')
    source.write_text('value = 2\n')
    assert runtime.describe(registry,{'read'},'text')['build_id']==first['build_id']
    newer=RuntimeIdentity(tmp_path)
    assert newer.build_id!=runtime.build_id and newer.instance_id!=runtime.instance_id
    registry['read'].parameters['properties']['redact']={'type':'boolean'}
    changed=runtime.describe(registry,{'read'},'text')
    assert changed['schema_hash']!=first['schema_hash']
    assert runtime.describe(registry,set(),'text')['schema_hash']!=changed['schema_hash']
    assert str(tmp_path) not in json.dumps(changed)


def test_sensitive_file_read_labels_redacts_and_audits_without_values(tmp_path,monkeypatch):
    services,_=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,'get_services',lambda:services)
    secret='SYNTHETIC_TEST_VALUE_4938'
    payload=f'SECRET_KEY={secret}\nOTHER=example\n'.encode()
    try:
        item=services.cases.add_file('case01','.env',io.BytesIO(payload))
        raw=mcp_server.file_read(case_id='case01',item_id=item['id'])
        assert raw['data']['sensitive'] and not raw['data']['redacted']
        assert secret in raw['data']['items'][0]['text']
        hidden=mcp_server.file_read(case_id='case01',item_id=item['id'],redact=True)
        assert hidden['data']['redacted'] and hidden['warnings']
        assert [row['line'] for row in hidden['data']['items']]==[1,2]
        assert all(row['text']=='[REDACTED]' for row in hidden['data']['items'])
        assert secret not in json.dumps(hidden)
        source,_=services.cases.file_for_download('case01',item['id'])
        assert source.read_bytes()==payload
        audit=services.audit.path.read_text()
        assert 'sensitive_evidence_read' in audit and secret not in audit
    finally:services.cleanup()


def test_grep_redaction_includes_context_and_preserves_cursors(tmp_path,monkeypatch):
    services,_=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,'get_services',lambda:services)
    secret='SYNTHETIC_ONLY_82764'
    try:
        item=services.cases.add_file('case01','access.log',io.BytesIO(f'context\nPASSWORD={secret}\nafter\n'.encode()))
        result=mcp_server.file_search_content('PASSWORD',case_id='case01',item_id=item['id'],context=1,redact=True)
        assert result['data']['sensitive'] and result['data']['redacted']
        assert result['data']['items'][0]['line']==2
        assert all(row['text']=='[REDACTED]' for row in result['data']['items'][0]['context'])
        assert secret not in json.dumps(result)
        assert result['data']['source_ref']['item_id']==item['id']
        assert secret not in services.audit.path.read_text()
    finally:services.cleanup()


def test_cross_file_redaction_uses_same_policy(tmp_path):
    payloads={50010:b'PASSWORD=SYNTHETIC_CROSS_FILE\n',50011:b'ordinary text\n',50012:b'\0\1'}
    services,record=build_preview_services(tmp_path,payloads)
    stub_preview_extract(services,payloads)
    try:
        result=search_filesystem(services,evidence_id=record.evidence_id,query='PASSWORD',filename_query='notes.txt',compact=True,redact=True)
        assert result['sensitive'] and result['redacted'] and result['sensitive_sources']
        assert result['sensitivity_reasons'] and result['sensitivity_scope']=='filename_and_returned_text_heuristic_only'
        assert result['items'][0]['text']=='[REDACTED]'
        assert 'SYNTHETIC_CROSS_FILE' not in json.dumps(result)
    finally:services.cleanup()


def test_inventory_counts_and_case_filters_are_distinct(tmp_path,monkeypatch):
    services,_=seed_services(tmp_path,monkeypatch=monkeypatch)
    monkeypatch.setattr(mcp_server,'get_services',lambda:services)
    try:
        evidence=mcp_server.evidence_list(case_id='case01')['data']
        assert evidence['counts']['total']==3 and evidence['counts']['pcap']==0
        assert evidence['inventory_counts']['total']==5 and evidence['inventory_counts']['pcap']==1
        selected=mcp_server.case_inspect('case01',query='capture',evidence_type='pcap')
        assert selected['data']['inventory_counts']['total']==5
        assert selected['data']['selection_counts']['total']==1
        assert selected['pagination']['total']==1
        assert selected['data']['evidence'][0]['evidence_type']=='pcap'
        primary=mcp_server.case_inspect('case01',include_case_files=False)['data']
        assert primary['selection_counts']['total']==3 and primary['inventory_counts']['total']==5
        services.cases.add_file('case01','unindexed.evtx',io.BytesIO(b'synthetic header placeholder'))
        readiness=mcp_server.investigation_readiness(case_id='case01')['data']
        coverage=readiness['case_attachment_evtx_coverage']
        assert coverage['total']==1 and coverage['queryable']==0 and coverage['by_status']['not_indexed']==1
    finally:services.cleanup()


def test_runtime_identity_available_through_actual_stdio(tmp_path):
    services,_=seed_services(tmp_path)
    item=services.cases.add_file('case01','.env',io.BytesIO(b'SECRET_KEY=SYNTHETIC_STDIO_ONLY\nPASSWORD=SYNTHETIC_STDIO_ONLY\n'))
    services.cleanup()
    async def run():
        environment={**os.environ,'DFIR_VAR_DIR':str(tmp_path/'var'),'DFIR_EVIDENCE_ALLOWLIST':str(tmp_path),
            'DFIR_AUTO_INDEX':'0','DFIR_MCP_TOOL_PROFILE':'compact','DFIR_MCP_RESPONSE_MODE':'text'}
        environment.pop('DFIR_LIVE_SESSION_ID',None)
        params=StdioServerParameters(command=sys.executable,args=['-m','dfir_browser.mcp_server'],cwd=str(Path(__file__).resolve().parents[1]),env=environment)
        async with stdio_client(params) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                async def identity():
                    reply=await client.call_tool('server_info',{})
                    assert not reply.isError
                    return json.loads(reply.content[0].text)['data']
                first=await identity();second=await identity()
                assert first['runtime']==second['runtime']
                assert first['runtime']['contract_version']==CONTRACT_VERSION
                assert first['runtime']['build_id'].startswith('py-')
                assert len(first['runtime']['schema_hash'])==64
                assert first['data_handling']['redact_default'] is False
                request={'tool_name':'file_read','arguments':{'case_id':'case01','item_id':item['id'],'redact':True,'limit':1}}
                lines=[]
                while request:
                    reply=await client.call_tool(request['tool_name'],request['arguments'])
                    assert not reply.isError
                    assert 'SYNTHETIC_STDIO_ONLY' not in reply.content[0].text
                    body=json.loads(reply.content[0].text)
                    lines.extend(row['line'] for row in body['data']['items'])
                    assert all(row['text']=='[REDACTED]' for row in body['data']['items'])
                    request=body['pagination'].get('next_call')
                    if request:assert request['arguments']['redact'] is True
                assert lines==[1,2]
    asyncio.run(run())
