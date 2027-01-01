from __future__ import annotations

import io
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from dfir_browser.core.live_investigation.models import ArtifactRef, HighlightFindingRequest
from dfir_browser.core.live_investigation.evidence_preview import evidence_preview
from dfir_browser.web.app import create_app
from platform_helpers import EVIDENCE, EVIDENCE_OTHER_CASE, EVIL_PATH, seed_services


def test_additive_review_migration_keeps_old_findings_under_concurrent_startup(tmp_path):
    from dfir_browser.core.live_investigation.store import DDL, LiveInvestigationStore
    path=tmp_path/'old-live.db'
    with sqlite3.connect(path) as db:
        db.executescript(DDL)
        db.execute("INSERT INTO live_findings(finding_id,session_id,title,created_at,updated_at) VALUES('old','session','Original finding','2024-01-01','2024-01-01')")
    def open_store(_):
        store=LiveInvestigationStore(path)
        store.ensure_schema()
        return store.get_finding('old')
    with ThreadPoolExecutor(max_workers=2) as pool:
        rows=list(pool.map(open_store,range(2)))
    assert all(r['title']=='Original finding' and r['behavior']=='' and r['indicators']==[] for r in rows)


@pytest.fixture
def review(tmp_path, monkeypatch):
    services, ctx = seed_services(tmp_path, monkeypatch=monkeypatch)
    live = services.live_investigation
    session = live.start_session(case_id='case01', objective='Evidence review', evidence_ids=[EVIDENCE])['session']
    try:
        yield services, ctx, session
    finally:
        services.cleanup()


def test_ioc_behavior_roundtrip_updates_and_existing_schema(review):
    services, ctx, session = review
    live = services.live_investigation
    item = services.cases.add_file('case01','auth.log',io.BytesIO(b'before\n203.0.113.45 observed\nafter\n'))
    ref = ArtifactRef(kind='case_file', case_id='case01', item_id=item['id'], label='auth.log', filters={'line_number':2}, description='Source supporting this observation')
    out = live.highlight_finding(HighlightFindingRequest(session_id=session['session_id'],
        title='External source observation', severity='medium', confidence='high',
        behavior='Agent interpretation of an observed external source.',
        indicators=[{'type':'ip','value':'203.0.113.45'}], supporting_refs=[ref]))
    finding = live.store.list_findings(session['session_id'])[0]
    assert finding['indicators'][0]['value']=='203.0.113.45'
    assert finding['behavior'].startswith('Agent interpretation')
    live.highlight_finding(HighlightFindingRequest(session_id=session['session_id'], finding_id=finding['finding_id'], description='Additional context'))
    saved = live.store.get_finding(finding['finding_id'])
    assert saved['behavior']==finding['behavior'] and saved['indicators']==finding['indicators']
    assert saved['supporting_refs'][0]['description']=='Source supporting this observation'


def test_log_excerpt_is_read_from_source_not_agent_label(review):
    services, ctx, session = review
    item=services.cases.add_file('case01','auth.log',io.BytesIO(b'context before\nactual original row\ncontext after\n'))
    ref={'kind':'case_file','case_id':'case01','item_id':item['id'],'label':'Invented quoted claim','filters':{'line_number':2}}
    result=evidence_preview(services.live_investigation,session['session_id'],ref)
    assert result['kind']=='log' and result['cited_line']==2
    assert result['rows'][1]['text']=='actual original row'
    assert all('Invented' not in row['text'] for row in result['rows'])
    assert result['artifact']['target_url'].endswith('/preview?line=2')
    ref['filters']={'line_number':2000}
    missing=evidence_preview(services.live_investigation,session['session_id'],ref)
    assert not missing['rows'] and missing['warnings']
    ref['filters']={'line_number':0}
    with pytest.raises(Exception):
        evidence_preview(services.live_investigation,session['session_id'],ref)


def test_packet_file_event_previews_and_scope(review):
    services, ctx, session=review
    live=services.live_investigation
    packet=evidence_preview(live,session['session_id'],{'kind':'pcap_packet','case_id':'case01','item_id':ctx['pcap_item']['id'],'ordinal':1})
    assert packet['kind']=='network' and packet['fields']['packet_number']==1
    assert 'capture' in packet['fields'] and 'payload_text' not in packet['fields']
    file=evidence_preview(live,session['session_id'],{'kind':'filesystem_entry','evidence_id':EVIDENCE,'entry_id':1})
    assert file['kind']=='file' and file['fields']['path']==EVIL_PATH
    event=evidence_preview(live,session['session_id'],{'kind':'evtx_event','evidence_id':EVIDENCE,'log_id':'log1','record_id':1})
    assert event['kind']=='event' and event['fields']['event_id']==4688
    with TestClient(create_app(services.settings,services)) as client:
        url=f"/api/live/sessions/{session['session_id']}/artifact/preview"
        response=client.get(url,params={'kind':'filesystem_entry','evidence_id':EVIDENCE_OTHER_CASE,'entry_id':1})
        assert response.status_code==409
        ok=client.get(url,params={'kind':'pcap_packet','case_id':'case01','item_id':ctx['pcap_item']['id'],'ordinal':1})
        assert ok.status_code==200 and ok.json()['fields']['packet_number']==1
        page=client.get(f"/investigation/live?session={session['session_id']}")
        assert 'id="live-request-composer"' not in page.text
        assert 'id="live-new-session-form"' not in page.text
        assert 'IOC &amp; phát hiện' in page.text
