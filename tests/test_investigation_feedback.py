from __future__ import annotations

import io
import json
from dataclasses import asdict

import pytest
from mcp.server.fastmcp.exceptions import ToolError

from dfir_browser import mcp_server
from dfir_browser.core.config import Settings
from dfir_browser.core.evtx.index import EvtxStore
from dfir_browser.core.evtx.models import EventQuery, EvtxEvent
from dfir_browser.core.evtx.parser import normalize_event
from dfir_browser.core.pcap_inventory import build_inventory
from dfir_browser.core.pcap_service import PcapService
from dfir_browser.core.pcap_session import SessionTracker
from evtx_helpers import FakeRawEvent, sample_event_xml
from pcap_helpers import CLIENT, SERVER, classic_capture, tcp_frame, udp_frame
from preview_helpers import DIR_PATH, TEXT_PATH, build_preview_services, entry_id


@pytest.mark.parametrize('fts_enabled',[True,False])
def test_evtx_literal_search_in_full_event_data(tmp_path,fts_enabled):
    store=EvtxStore(tmp_path/'evtx.db');store.ensure_schema()
    events=[]
    for i,name in enumerate(['MSSQLSvc/sql.lab:1433','other-service'],1):
        xml=sample_event_xml(event_id=4769,data={'Padding':'p'*12000,'ServiceName':name,'Literal':'rate_100%'})
        data=asdict(normalize_event(log_id='log_synthetic',raw=FakeRawEvent(i,0,xml),xml_text=xml,settings=Settings.from_env(),channel_fallback='Security'))
        data['parse_warnings']=data.pop('warnings')
        events.append(EvtxEvent(log_id='log_synthetic',level_name='LogAlways',**data))
    store.insert_events('log_synthetic',events)
    store.fts_enabled=fts_enabled
    result=store.query_events(EventQuery(log_ids=['log_synthetic'],text='mssqlsvc'))
    assert result.total==1 and result.events[0].event_data['ServiceName'].startswith('MSSQLSvc')
    assert store.query_events(EventQuery(log_ids=['log_synthetic'],text='rate_100%')).total==2
    assert store.query_events(EventQuery(log_ids=['log_synthetic'],text='rateX100Z')).total==0


def capture(tmp_path,frames):
    path=tmp_path/'synthetic.pcap';path.write_bytes(classic_capture(frames));return path


def test_session_identity_retransmission_protocol_and_limit():
    tracker=SessionTracker(max_sessions=3)
    a,b=('192.0.2.1',40000),('192.0.2.2',445)
    def see(packet,flags,seq=10,protocol='TCP'):
        return tracker.observe(protocol,a,b,packet=packet,stamp=None,flags=set(flags),seq=seq)
    first=see(1,['SYN'])
    assert see(2,['SYN']) is first
    assert see(3,['RST']) is first
    assert see(4,['ACK']) is first
    assert see(5,['SYN'],seq=20).session_id!=first.session_id
    assert see(6,[],protocol='UDP').protocol=='UDP'
    assert see(7,['SYN'],seq=30) is None


def test_follow_session_excludes_reused_tuple_and_supports_packet(tmp_path):
    path=capture(tmp_path,[tcp_frame(seq=10,flags=2),tcp_frame(seq=10,flags=2),
        tcp_frame(seq=11,payload=b'FIRST-ONLY'),tcp_frame(seq=100,flags=2),
        tcp_frame(seq=101,payload=b'SECOND-ONLY'),udp_frame(sport=40000,dport=80,payload=b'udp')])
    service=PcapService(tmp_path/'pcap.db')
    flows=service.flows(path,protocol='TCP')['items'];assert len(flows)==2
    first=service.follow_stream(path,session_id=flows[0]['session_id'])
    second=service.follow_stream(path,5)
    assert 'FIRST-ONLY' in str(first) and 'SECOND-ONLY' not in str(first)
    assert 'SECOND-ONLY' in str(second) and 'FIRST-ONLY' not in str(second)
    with pytest.raises(ValueError,match='exactly one'):service.follow_stream(path,3,session_id=1)
    with pytest.raises(ValueError,match='not TCP'):service.follow_stream(path,session_id=service.flows(path,protocol='UDP')['items'][0]['session_id'])


def test_payload_query_ascii_utf16_and_large_prefix(tmp_path):
    path=capture(tmp_path,[tcp_frame(payload=b'x'*3000+b'MSSQLSvc/sql.lab'),
        tcp_frame(payload=b'x'+ 'oduconfig.dat'.encode('utf-16-le'))])
    service=PcapService(tmp_path/'pcap.db')
    assert [r['number'] for r in service.packet_page(path,query='tcp.payload contains "MSSQLSvc"')['rows']]==[1]
    assert [r['number'] for r in service.packet_page(path,query='tcp.port == 80 && tcp.payload_utf16le contains "oduconfig"')['rows']]==[2]


def test_http_metadata_invalidates_old_session_cache(tmp_path):
    path=capture(tmp_path,[tcp_frame(payload=b'GET / HTTP/1.1\r\nHost: example.test\r\n\r\n')])
    service=PcapService(tmp_path/'pcap.db')
    key=service._ensure(path)
    with service._connect() as db:
        db.execute('UPDATE captures SET http_metadata=? WHERE path=?',(json.dumps({'files':['stale-session']}),key))
    metadata=service.http_metadata(path)
    assert metadata['format_version']==2 and 'stale-session' not in metadata['files']


def test_follow_binary_json_budget_and_selector_validation(tmp_path,monkeypatch):
    services,_=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,'get_services',lambda:services)
    try:
        path=services.cases.add_file('case01','binary.pcap',io.BytesIO(classic_capture([
            tcp_frame(seq=1,payload=b'\0'*20000),
            tcp_frame(SERVER,CLIENT,80,40000,1,b'\0'*20000)])))
        source={'case_id':'case01','item_id':path['id']}
        result=mcp_server.pcap_follow_stream(session_id=1,text_limit=16384,**source)
        assert len(json.dumps(result,ensure_ascii=False).encode())<64000
        assert all(d['text_truncated'] for d in result['directions'])
        with pytest.raises(ToolError,match='exactly one'):mcp_server.pcap_follow_stream(number=1,session_id=1,**source)
    finally:services.cleanup()


def test_directory_entry_id_and_wrong_inode_do_not_fall_back_to_fls(tmp_path,monkeypatch):
    services,record=build_preview_services(tmp_path,{})
    monkeypatch.setattr(mcp_server,'get_services',lambda:services)
    monkeypatch.setattr(mcp_server,'_evidence_and_image',lambda value:(services,record,None))
    def forbidden(*args,**kwargs):raise AssertionError('ready index must not invoke fls')
    monkeypatch.setattr(services.filesystem,'list_directory',forbidden)
    try:
        identifier=entry_id(services,DIR_PATH)
        assert mcp_server.filesystem_list(record.evidence_id,entry_id=identifier)['source']=='index'
        assert mcp_server.filesystem_list(record.evidence_id,inode=50020)['source']=='index'
        with pytest.raises(ToolError,match='directory_inode_not_found'):mcp_server.filesystem_list(record.evidence_id,inode=99999999)
        with pytest.raises(ToolError,match='not_a_directory'):mcp_server.filesystem_list(record.evidence_id,entry_id=entry_id(services,TEXT_PATH))
    finally:services.cleanup()
