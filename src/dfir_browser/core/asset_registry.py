"""Provenance-preserving host/IP assertions, never automatic attribution."""
from __future__ import annotations

import ipaddress
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime,timezone

from .errors import DFIRError
from .models import utc_now_iso
from .job_locks import database_schema_lock


def utc(value):
    if value is None:return None
    try:
        stamp=datetime.fromisoformat(value.replace('Z','+00:00'))
        if stamp.tzinfo is None:raise ValueError()
        return stamp.astimezone(timezone.utc).isoformat()
    except (ValueError,AttributeError):raise DFIRError('Use an ISO timestamp with timezone',code='invalid_argument')


class AssetRegistry:
    def __init__(self,services):
        self.services=services
        self.database=services.settings.var_dir/'cases'/'assets.db'
        self.database.parent.mkdir(parents=True,exist_ok=True)
        with database_schema_lock(self.database), self.connect() as db:db.execute('''CREATE TABLE IF NOT EXISTS asset_assertions(
            assertion_id TEXT PRIMARY KEY,case_id TEXT NOT NULL,hostname TEXT,ip TEXT,role TEXT,
            source_kind TEXT,confidence TEXT,valid_from TEXT,valid_to TEXT,refs TEXT,
            superseded INTEGER NOT NULL DEFAULT 0,created_at TEXT)''')

    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.database,timeout=10);db.row_factory=sqlite3.Row
        db.execute('PRAGMA journal_mode=WAL')
        try:
            with db:yield db
        finally:db.close()

    def _validate_refs(self,case_id,refs):
        for ref in refs:
            kind=ref.get('kind')
            if kind=='filesystem_entry':
                record=self.services.evidence.get(ref.get('evidence_id'))
                if record.case_id!=case_id:raise DFIRError('Reference belongs to another case',code='asset_source_scope')
                self.services.indexer.tree_entry(record,ref.get('entry_id'))
            elif kind in ('case_file','pcap_packet','pcap_session'):
                if ref.get('case_id')!=case_id:raise DFIRError('Reference belongs to another case',code='asset_source_scope')
                self.services.cases.file_for_download(case_id,ref.get('item_id'))
            elif kind=='evtx_event':
                log=self.services.evtx.store.get_log(ref.get('log_id'))
                owner=log.case_id if log.item_id else self.services.evidence.get(log.evidence_id).case_id
                if owner!=case_id:raise DFIRError('Reference belongs to another case',code='asset_source_scope')
            else:raise DFIRError('Unsupported source reference kind',code='invalid_argument')

    def add(self,case_id,*,hostname=None,ip=None,role='',source_kind='manual',confidence='low',
            valid_from=None,valid_to=None,source_refs=None,supersedes=None):
        self.services.cases.require_writable(case_id)
        hostname=hostname.strip().rstrip('.').lower() if hostname else None
        if not hostname and not ip or hostname and (len(hostname)>255 or any(ord(c)<32 for c in hostname)):
            raise DFIRError('Provide hostname or IP',code='invalid_argument')
        try:ip=str(ipaddress.ip_address(ip)) if ip else None
        except ValueError:raise DFIRError('Invalid IP address',code='invalid_argument')
        if source_kind not in ('manual','filename','dns','evtx','pcap') or confidence not in ('low','medium','high') or len(role)>200:
            raise DFIRError('Invalid source kind, confidence or role',code='invalid_argument')
        lower,upper=utc(valid_from),utc(valid_to)
        if lower and upper and lower>upper:raise DFIRError('Reversed validity interval',code='invalid_argument')
        refs=source_refs or []
        if len(refs)>20 or len(json.dumps(refs).encode())>16000 or source_kind not in ('manual',) and not refs:
            raise DFIRError('Provide 1–20 bounded source references for non-manual assertions',code='invalid_argument')
        self._validate_refs(case_id,refs)
        if source_kind=='filename':confidence='low'
        identifier='aa_'+uuid.uuid4().hex[:20]
        with self.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT COUNT(*) FROM asset_assertions WHERE case_id=?',(case_id,)).fetchone()[0]>=5000:
                raise DFIRError('Case assertion limit reached',code='asset_limit')
            if supersedes:
                old=db.execute('SELECT case_id FROM asset_assertions WHERE assertion_id=?',(supersedes,)).fetchone()
                if old is None or old[0]!=case_id:raise DFIRError('Unknown assertion in this case',code='asset_source_scope')
                db.execute('UPDATE asset_assertions SET superseded=1 WHERE assertion_id=?',(supersedes,))
            db.execute('INSERT INTO asset_assertions VALUES(?,?,?,?,?,?,?,?,?,?,0,?)',
                (identifier,case_id,hostname,ip,role,source_kind,confidence,lower,upper,json.dumps(refs),utc_now_iso()))
        return {'assertion_id':identifier,'confidence':confidence,'verification':'caller_assertion',
                'note':'Reference scope was checked; attribution has not been independently verified.'}

    def list(self,case_id,*,page=1,page_size=50,at=None):
        self.services.cases.get(case_id)
        if page<1 or not 1<=page_size<=200:raise DFIRError('Invalid pagination',code='invalid_argument')
        stamp=utc(at)
        with self.connect() as db:rows=[dict(r) for r in db.execute('SELECT * FROM asset_assertions WHERE case_id=? AND superseded=0 ORDER BY created_at,assertion_id',(case_id,))]
        if stamp:rows=[r for r in rows if (not r['valid_from'] or r['valid_from']<=stamp) and (not r['valid_to'] or stamp<=r['valid_to'])]
        total=len(rows)
        selected=rows[(page-1)*page_size:page*page_size]
        for row in selected:
            row['source_refs']=json.loads(row.pop('refs'));row['verification']='caller_assertion'
            conflicts=[other['assertion_id'] for other in rows if other['assertion_id']!=row['assertion_id']
                and row['ip'] and other['ip']==row['ip'] and row['hostname'] and other['hostname'] and row['hostname']!=other['hostname']
                and (not row['valid_to'] or not other['valid_from'] or other['valid_from']<=row['valid_to'])
                and (not other['valid_to'] or not row['valid_from'] or row['valid_from']<=other['valid_to'])]
            row['conflicting_assertions']=conflicts[:10]
            row['conflict_count']=len(conflicts)
        return {'items':selected,
                'pagination':{'page':page,'page_size':page_size,'total':total,'has_more':page*page_size<total},
                'limitations':['Source locator validation is not proof of the asserted hostname/IP/role. Conflicts remain explicit; no filename-based winner is selected.']}
