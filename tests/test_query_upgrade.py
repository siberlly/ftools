from __future__ import annotations

import asyncio
import base64
import io
import json
import os
import struct
import sys
import threading
import time
from pathlib import Path

import pytest
from mcp import ClientSession,StdioServerParameters
from mcp.client.stdio import stdio_client

from dfir_browser import mcp_server
from dfir_browser.core.errors import DFIRError
from dfir_browser.core.pcap_service import PcapService
from dfir_browser.core.pcap_smb2 import decode_smb2
from dfir_browser.core.query_jobs import QueryJobs
from dfir_browser.core.live_investigation.models import HighlightFindingRequest
from pcap_helpers import classic_capture,pcapng_capture,tcp_frame
from preview_helpers import TEXT_PATH,build_preview_services,entry_id,stub_preview_extract


def wait(queries,identifier,states=('complete','failed','invalidated','cancelled','limited'),timeout=15):
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        row=queries.status(identifier)
        if row['status'] in states:return row
        time.sleep(.01)
    raise AssertionError(queries.status(identifier))


@pytest.mark.parametrize('container',[classic_capture,pcapng_capture])
def test_indexed_filter_resume_reads_only_new_frames(tmp_path,monkeypatch,container):
    path=tmp_path/'capture.pcap';path.write_bytes(container([tcp_frame()]*20005))
    service=PcapService(tmp_path/'pcap.db');service.summary(path)
    first=service.packet_page(path,query='tcp.payload contains "not-present"')
    second=service.packet_page(path,cursor=first['next_cursor'],query='tcp.payload contains "not-present"')
    assert first['scanned']==second['scanned']==10000
    assert first['frames_read']==second['frames_read']==10000
    assert first['bytes_read']==second['bytes_read']
    assert second['execution']=='indexed_offsets' and second['next_cursor']==20000
    tail=service.packet_page(path,cursor=20000,query='tcp.payload contains "not-present"')
    assert tail['scanned']==5 and not tail['has_more']
    indexed=service.packet_page(path,query='tcp.port == 1')
    assert not indexed['has_more'] and indexed['frames_read']==0 and indexed['index_constraints']>0


def test_contract_range_sort_and_output_discovery(tmp_path,monkeypatch):
    services,_=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,'get_services',lambda:services)
    try:
        for name in ('a.txt','z.txt'):services.cases.add_file('case01',name,io.BytesIO(b'x'))
        result=mcp_server.case_file_list('case01',sort='name',sort_dir='desc')
        assert result['data']['items'][0]['filename']=='z.txt'
        with pytest.raises(DFIRError):services.platform.case_file_list('case01',sort='invalid')
        tool=mcp_server.mcp._tool_manager._tools['filesystem_search_content']
        assert tool.parameters['properties']['max_size']['maximum']==512*1024*1024
        assert 'output_contract' in mcp_server.describe_tool('get_file_triage')['tool']
        async def invalid():
            monkeypatch.setattr(mcp_server.mcp,'public_tools',None)
            reply=await mcp_server.mcp._call_wire('evtx_query_events',{'fields':'message'})
            body=json.loads(reply.content[0].text)
            assert body['status']=='error'
            assert body['error']['details']['parameters'][0]['parameter_path']=='/fields'
        asyncio.run(invalid())
    finally:services.cleanup()


def test_query_cancel_recover_resume_atomic_results(tmp_path,monkeypatch):
    services,_=build_preview_services(tmp_path,{})
    entered=threading.Event();release=threading.Event()
    try:
        item=services.cases.add_file('case01','traffic.pcap',io.BytesIO(classic_capture([tcp_frame()]*450)))
        original=services.pcap.packet_page
        def slow(*args,**kwargs):
            result=original(*args,**kwargs)
            if not entered.is_set():entered.set();assert release.wait(10)
            return result
        monkeypatch.setattr(services.pcap,'packet_page',slow)
        job=services.query_jobs.start('pcap_packets',{'case_id':'case01','item_id':item['id'],'query':'tcp'})
        assert entered.wait(10)
        observer=QueryJobs(services)
        assert observer.status(job['job_id'])['status']=='running'
        observer.cleanup()
        services.query_jobs.cancel(job['job_id']);release.set()
        cancelled=wait(services.query_jobs,job['job_id'])
        assert cancelled['status']=='cancelled' and cancelled['matched']==200
        services.query_jobs.cleanup();services.query_jobs=QueryJobs(services)
        services.query_jobs.resume(job['job_id'])
        complete=wait(services.query_jobs,job['job_id'])
        assert complete['status']=='complete' and complete['matched']==450
        numbers=[]
        for page in (1,2,3):numbers.extend(r['number'] for r in services.query_jobs.results(job['job_id'],page,200)['items'])
        assert numbers==list(range(1,451))
        unified=services.platform.job_list(case_id='case01')
        assert any(r['native_id']==job['job_id'] for r in unified['data']['items'])
    finally:release.set();services.cleanup()


def test_filesystem_query_results_and_source_invalidation(tmp_path):
    payloads={50010:b'needle one\nneedle two\n'}
    services,record=build_preview_services(tmp_path,payloads);stub_preview_extract(services,payloads)
    try:
        job=services.query_jobs.start('filesystem_text',{'evidence_id':record.evidence_id,'query':'needle','filename_query':'notes.txt','redact':True})
        done=wait(services.query_jobs,job['job_id'])
        assert done['status']=='complete' and done['matched']==2
        rows=services.query_jobs.results(job['job_id'])['items']
        assert all(r['text']=='[REDACTED]' and r['source_ref']['entry_id']==entry_id(services,TEXT_PATH) for r in rows)
        assert not services.query_jobs.results(job['job_id'])['live_results']
        with pytest.raises(DFIRError):services.query_jobs.resume(job['job_id'])
    finally:services.cleanup()


def test_source_change_invalidates_resumed_query(tmp_path):
    services,_=build_preview_services(tmp_path,{})
    try:
        item=services.cases.add_file('case01','traffic.pcap',io.BytesIO(classic_capture([tcp_frame()]*3)))
        q=services.query_jobs
        job=q.start('pcap_packets',{'case_id':'case01','item_id':item['id'],'query':'tcp'})
        wait(q,job['job_id'])
        with q.connect() as db:db.execute("UPDATE query_jobs SET status='interrupted' WHERE job_id=?",(job['job_id'],))
        path,_=services.cases.file_for_download('case01',item['id']);path.write_bytes(classic_capture([tcp_frame()]*4))
        q.resume(job['job_id'])
        assert wait(q,job['job_id'])['status']=='invalidated'
        assert len(q.results(job['job_id'])['items'])==3
    finally:services.cleanup()


def test_query_cache_and_explicit_result_limits(tmp_path,monkeypatch):
    import dfir_browser.core.query_jobs as module
    services,_=build_preview_services(tmp_path,{})
    try:
        item=services.cases.add_file('case01','traffic.pcap',io.BytesIO(classic_capture([tcp_frame()]*5)))
        args={'case_id':'case01','item_id':item['id'],'query':'tcp'}
        job=services.query_jobs.start('pcap_packets',args)
        assert wait(services.query_jobs,job['job_id'])['matched']==5
        duplicate=services.query_jobs.start('pcap_packets',args)
        assert duplicate['job_id']==job['job_id'] and duplicate['cached']
        monkeypatch.setattr(module,'MAX_RESULTS',2)
        limited=services.query_jobs.start('pcap_packets',{**args,'query':'tcp.port == 80'})
        status=wait(services.query_jobs,limited['job_id'])
        assert status['status']=='limited' and status['matched']==2 and not status['coverage_complete']
        assert not services.query_jobs.results(limited['job_id'])['live_results']
        with pytest.raises(DFIRError):services.query_jobs.resume(limited['job_id'])
    finally:services.cleanup()


def test_smb2_metadata_compound_malformed_and_packet_batch(tmp_path):
    header=bytearray(64);header[:4]=b'\xfeSMB';struct.pack_into('<H',header,4,64)
    struct.pack_into('<H',header,12,5);struct.pack_into('<Q',header,24,123)
    name='report.txt'.encode('utf-16-le');body=bytearray(56);struct.pack_into('<H',body,0,57)
    struct.pack_into('<HH',body,44,120,len(name))
    raw=bytes(header)+body+name
    result=decode_smb2(b'\0'+len(raw).to_bytes(3,'big')+raw)
    assert result['items'][0]['filename']=='report.txt' and result['items'][0]['command_name']=='CREATE'
    broken=bytearray(header);struct.pack_into('<I',broken,20,8)
    assert decode_smb2(bytes(broken))['status']=='partial'
    assert decode_smb2(b'\xfdSMB'+b'x'*40)['status']=='unsupported_transform'
    path=tmp_path/'capture.pcap';path.write_bytes(classic_capture([tcp_frame(payload=raw)]))
    rows=PcapService(tmp_path/'pcap.db').packet_details(path,[1,999])['items']
    assert rows[0]['application']['items'][0]['message_id']=='123'
    assert 'hex_dump' not in rows[0] and rows[1]['error']['code']=='packet_not_found'


def test_binary_ranges_preserve_bytes_and_gaps(tmp_path):
    path=tmp_path/'capture.pcap';path.write_bytes(classic_capture([
        tcp_frame(seq=100,payload=b'\0\xffA'),tcp_frame(seq=110,payload=b'XYZ')]))
    service=PcapService(tmp_path/'pcap.db')
    result=service.follow_stream(path,1,preview_mode='base64',direction='a_to_b',byte_length=20)
    assert len(result['directions'])==1
    row=result['directions'][0]
    assert row['missing_ranges']==[{'start':3,'end':10}]
    assert [r['offset'] for r in row['ranges']]==[0,10]
    assert b''.join(base64.b64decode(r['data']) for r in row['ranges'])==b'\0\xffAXYZ'
    assert row['payload_bytes']==6 and 'text' not in row
    short=service.follow_stream(path,1,preview_mode='hex',byte_length=2,direction='a_to_b')['directions'][0]
    assert short['ranges'][0]['data']=='00ff' and short['next_offset']==2


def test_asset_conflicts_validity_and_verification_persistence(tmp_path):
    services,record=build_preview_services(tmp_path,{})
    try:
        a=services.assets
        a.add('case01',hostname='one',ip='192.0.2.1',valid_from='2024-01-01T00:00:00Z',valid_to='2024-02-01T00:00:00Z')
        a.add('case01',hostname='two',ip='192.0.2.1',valid_from='2024-01-15T00:00:00Z')
        assert all(r['conflict_count']==1 for r in a.list('case01')['items'])
        assert a.list('case01',at='2024-03-01T00:00:00Z')['items'][0]['hostname']=='two'
        live=services.live_investigation
        session=live.start_session(case_id='case01',objective='Review synthetic source',evidence_ids=[record.evidence_id])
        item=services.cases.add_file('case01','source.log',io.BytesIO(b'original row\n'))
        ref={'kind':'case_file','case_id':'case01','item_id':item['id']}
        finding=live.highlight_finding(HighlightFindingRequest(session_id=session['session_id'],title='Observation',verification='observed',supporting_refs=[ref]))
        saved=live.store.list_findings(session['session_id'])[0]
        assert saved['verification']=='observed'
        live.highlight_finding(HighlightFindingRequest(session_id=session['session_id'],finding_id=saved['finding_id'],verification='inferred'))
        assert live.store.get_finding(saved['finding_id'])['verification']=='inferred'
    finally:services.cleanup()


def test_new_query_tools_through_actual_stdio(tmp_path):
    services,_=build_preview_services(tmp_path,{})
    item=services.cases.add_file('case01','capture.pcap',io.BytesIO(classic_capture([tcp_frame()]*3)))
    services.cleanup()
    async def run():
        env={**os.environ,'DFIR_VAR_DIR':str(tmp_path/'var'),'DFIR_MCP_TOOL_PROFILE':'compact','DFIR_MCP_RESPONSE_MODE':'text','DFIR_AUTO_INDEX':'0'}
        env.pop('DFIR_LIVE_SESSION_ID',None)
        params=StdioServerParameters(command=sys.executable,args=['-m','dfir_browser.mcp_server'],env=env)
        async with stdio_client(params) as (read,write):
            async with ClientSession(read,write) as client:
                await client.initialize()
                async def call(name,args):
                    reply=await client.call_tool('invoke_tool',{'tool_name':name,'arguments':args})
                    body=json.loads(reply.content[0].text);assert not reply.isError,body
                    return body
                job=(await call('query_start',{'kind':'pcap_packets','query':'tcp','case_id':'case01','item_id':item['id']}))['data']['job']['job_id']
                for _ in range(100):
                    state=(await call('query_status',{'job_id':job}))['data']['job']
                    if state['status'] not in ('queued','running'):break
                    await asyncio.sleep(.02)
                assert state['status']=='complete'
                body=await call('query_results',{'job_id':job,'page_size':2})
                assert len(body['data']['items'])==2
                request=body['pagination']['next_call']
                next_reply=await client.call_tool(request['tool_name'],request['arguments'])
                assert len(json.loads(next_reply.content[0].text)['data']['items'])==1
    asyncio.run(run())
