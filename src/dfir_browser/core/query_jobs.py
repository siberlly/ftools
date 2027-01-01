"""Resumable local query workers for indexed packets and filesystem text.

Checkpoints and result rows commit together. A live owner's flock prevents a
second process from recovering or executing its job. No arbitrary paths/code.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path

from .errors import DFIRError
from .job_locks import JobLocks,database_schema_lock
from .models import utc_now_iso

QUERY_VERSION=1
MAX_RESULTS=100000
MAX_RESULT_BYTES=128*1024*1024
MAX_TOTAL_RESULT_BYTES=1024*1024*1024

class QueryJobs:
    def __init__(self, services):
        self.services=services
        self.database=services.settings.var_dir/'cases'/'query_jobs.db'
        self.database.parent.mkdir(parents=True,exist_ok=True)
        self.locks=JobLocks(services.settings.var_dir,'query')
        self.pool=ThreadPoolExecutor(max_workers=2,thread_name_prefix='query')
        self.stopping=threading.Event()
        with database_schema_lock(self.database), self.connect() as db:
            db.executescript('''CREATE TABLE IF NOT EXISTS query_jobs(
                job_id TEXT PRIMARY KEY,kind TEXT NOT NULL,case_id TEXT,evidence_id TEXT,
                args TEXT NOT NULL,identity TEXT NOT NULL,status TEXT NOT NULL,
                checkpoint TEXT NOT NULL DEFAULT '{}',matched INTEGER NOT NULL DEFAULT 0,
                scanned INTEGER NOT NULL DEFAULT 0,cancel INTEGER NOT NULL DEFAULT 0,
                error TEXT,created_at TEXT,updated_at TEXT);
                CREATE TABLE IF NOT EXISTS query_rows(job_id TEXT NOT NULL,ordinal INTEGER NOT NULL,
                row_json TEXT NOT NULL,PRIMARY KEY(job_id,ordinal));''')
            db.execute('BEGIN IMMEDIATE')
            columns={r[1] for r in db.execute('PRAGMA table_info(query_jobs)')}
            for name in ('result_bytes','skipped_count'):
                if name not in columns:db.execute(f'ALTER TABLE query_jobs ADD COLUMN {name} INTEGER NOT NULL DEFAULT 0')
            active=[r[0] for r in db.execute("SELECT job_id FROM query_jobs WHERE status IN ('queued','running')")]
        for identifier in active:
            fd=self.locks.try_acquire(identifier)
            if fd is not None:
                try:
                    with self.connect() as db:
                        db.execute("UPDATE query_jobs SET status='interrupted',updated_at=? WHERE job_id=? AND status IN ('queued','running')",(utc_now_iso(),identifier))
                finally:self.locks.release(fd)

    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.database,timeout=10)
        db.row_factory=sqlite3.Row
        db.execute('PRAGMA journal_mode=WAL');db.execute('PRAGMA busy_timeout=10000')
        try:
            with db:yield db
        finally:db.close()

    def _source(self,kind,args):
        s=self.services
        if kind=='filesystem_text':
            if not args.get('evidence_id') or any(args.get(k) is not None for k in ('entry_id','item_id')):
                raise DFIRError('Filesystem text query requires evidence_id only',code='invalid_argument')
            record=s.evidence.get(args['evidence_id'])
            if getattr(record,'evidence_kind','disk')=='memory':
                raise DFIRError('Filesystem text search requires a filesystem evidence source',code='source_kind_unsupported')
            if args.get('case_id') and record.case_id!=args['case_id']:
                raise DFIRError('Case mismatch',code='evidence_case_mismatch')
            _,scan=s.indexer._require_queryable(record)
            return None,{'scan_id':scan,'evidence_id':record.evidence_id,'query_version':QUERY_VERSION},record.case_id
        if kind!='pcap_packets':raise DFIRError('Unsupported query kind',code='invalid_argument')
        if args.get('evidence_id') and args.get('entry_id') is not None and not args.get('item_id'):
            record=s.evidence.get(args['evidence_id'])
            if args.get('case_id') and record.case_id!=args['case_id']:
                raise DFIRError('Case mismatch',code='evidence_case_mismatch')
            path,_=s.preview.pcap_path(record,args['entry_id']);case=record.case_id
        elif args.get('case_id') and args.get('item_id') and not args.get('evidence_id') and args.get('entry_id') is None:
            path,_=s.cases.file_for_download(args['case_id'],args['item_id']);case=args['case_id']
        else:raise DFIRError('Select evidence_id+entry_id OR case_id+item_id',code='source_ref_missing')
        resolved,identity=s.pcap._identity(path)
        return Path(resolved),{'path':resolved,'stat':identity,'query_version':QUERY_VERSION},case

    def start(self,kind,args):
        if not isinstance(args.get('query'),str) or not args['query'].strip() or len(args['query'])>(512 if kind=='pcap_packets' else 300):
            raise DFIRError('Provide a nonempty bounded query',code='invalid_argument')
        if kind=='pcap_packets':
            from .pcap_filter import compile_filter
            compile_filter(args['query'])
            if any(args.get(key) for key in ('filename_query','path_prefix','extensions','case_sensitive','redact')) or args.get('max_size',32*1024*1024)!=32*1024*1024:
                raise DFIRError('Text-file filters/redaction apply only to filesystem_text queries',code='invalid_argument')
        _,identity,case=self._source(kind,args)
        encoded_args=json.dumps(args,sort_keys=True)
        encoded_identity=json.dumps(identity,sort_keys=True)
        identifier='qj_'+uuid.uuid4().hex[:20]
        # Acquire before publishing queued state: recovery cannot steal a job
        # between insertion and worker startup.
        fd=self.locks.try_acquire(identifier)
        now=utc_now_iso()
        try:
            with self.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                cached=db.execute("SELECT job_id,status FROM query_jobs WHERE kind=? AND args=? AND identity=? AND status IN ('queued','running','complete') ORDER BY created_at DESC LIMIT 1",(kind,encoded_args,encoded_identity)).fetchone()
                if cached is None:
                    if db.execute('SELECT COUNT(*) FROM query_jobs').fetchone()[0]>=10000:
                        raise DFIRError('Query history limit reached; archive derived query state before starting more jobs',code='query_history_limit')
                    if db.execute("SELECT COUNT(*) FROM query_jobs WHERE status IN ('queued','running')").fetchone()[0]>=8:
                        raise DFIRError('Query queue is full',code='query_queue_full')
                    db.execute('INSERT INTO query_jobs(job_id,kind,case_id,evidence_id,args,identity,status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?)',
                        (identifier,kind,case,args.get('evidence_id'),encoded_args,encoded_identity,'queued',now,now))
            if cached is not None:
                self.locks.release(fd)
                fd=None
                return {**self.status(cached['job_id']),'cached':cached['status']=='complete','deduplicated':True}
            self.pool.submit(self._run,identifier,fd)
        except BaseException:
            self.locks.release(fd);raise
        return self.status(identifier)

    def _record(self,identifier):
        with self.connect() as db:row=db.execute('SELECT * FROM query_jobs WHERE job_id=?',(identifier,)).fetchone()
        if row is None:raise DFIRError('Query job not found',code='job_not_found')
        return dict(row)

    def status(self,identifier):
        row=self._record(identifier)
        return {key:row[key] for key in ('job_id','kind','case_id','evidence_id','status','matched','scanned','created_at','updated_at','error','skipped_count','result_bytes')} | {
            'checkpoint':json.loads(row['checkpoint']),'cancel_requested':bool(row['cancel']),
            'query_fingerprint':hashlib.sha256(row['args'].encode()).hexdigest(),
            'error_details':{'code':row['error'].split(':',1)[0],'exception_type':row['error'].split(':',1)[1] if ':' in row['error'] else None} if row['error'] else None,
            'coverage':'Indexed text candidates only' if row['kind']=='filesystem_text' else 'Indexed captured packets; bounded per-frame parsing, no decryption',
            'result_complete':row['status']=='complete','coverage_complete':row['status']=='complete' and row['skipped_count']==0,
            'scanned_unit':'file_visits' if row['kind']=='filesystem_text' else 'candidate_packets',
            'limits':{'max_results':MAX_RESULTS,'max_result_bytes':MAX_RESULT_BYTES,'max_total_result_bytes':MAX_TOTAL_RESULT_BYTES}}

    def list(self):
        with self.connect() as db:ids=[r[0] for r in db.execute('SELECT job_id FROM query_jobs ORDER BY created_at DESC LIMIT 1000')]
        return [self.status(i) for i in ids]

    def cancel(self,identifier):
        self._record(identifier)
        with self.connect() as db:db.execute("UPDATE query_jobs SET cancel=1,updated_at=? WHERE job_id=? AND status IN ('queued','running')",(utc_now_iso(),identifier))
        return self.status(identifier)

    def resume(self,identifier):
        fd=self.locks.try_acquire(identifier)
        if fd is None:return self.status(identifier)
        try:
            row=self._record(identifier)
            if row['status'] in ('complete','invalidated','limited'):
                raise DFIRError('Completed/invalidated query cannot resume; start a new query',code='query_not_resumable')
            with self.connect() as db:db.execute("UPDATE query_jobs SET status='queued',cancel=0,error=NULL,updated_at=? WHERE job_id=?",(utc_now_iso(),identifier))
            self.pool.submit(self._run,identifier,fd)
        except BaseException:self.locks.release(fd);raise
        return self.status(identifier)

    def results(self,identifier,page=1,page_size=50):
        if page<1 or not 1<=page_size<=200:raise DFIRError('Invalid result pagination',code='invalid_argument')
        job=self.status(identifier)
        with self.connect() as db:
            rows=db.execute('SELECT row_json FROM query_rows WHERE job_id=? ORDER BY ordinal LIMIT ? OFFSET ?',
                (identifier,page_size,(page-1)*page_size)).fetchall()
        return {'items':[json.loads(r[0]) for r in rows],'job':job,
            'pagination':{'page':page,'page_size':page_size,'total':job['matched'],'has_more':page*page_size<job['matched']},
            'live_results':job['status'] in ('queued','running')}

    def _run(self,identifier,fd):
        try:
            compiled=None
            while True:
                row=self._record(identifier)
                if self.stopping.is_set() or row['cancel']:
                    state='interrupted' if self.stopping.is_set() else 'cancelled'
                    with self.connect() as db:db.execute('UPDATE query_jobs SET status=?,updated_at=? WHERE job_id=?',(state,utc_now_iso(),identifier))
                    return
                args=json.loads(row['args']);checkpoint=json.loads(row['checkpoint'])
                path,identity,_=self._source(row['kind'],args)
                if json.dumps(identity,sort_keys=True)!=json.dumps(json.loads(row['identity']),sort_keys=True):
                    with self.connect() as db:db.execute("UPDATE query_jobs SET status='invalidated',error='source_identity_changed',updated_at=? WHERE job_id=?",(utc_now_iso(),identifier))
                    return
                with self.connect() as db:db.execute("UPDATE query_jobs SET status='running',updated_at=? WHERE job_id=?",(utc_now_iso(),identifier))
                if row['kind']=='pcap_packets':
                    if compiled is None:
                        from .pcap_filter import compile_filter
                        compiled=compile_filter(args['query'])
                    result=self.services.pcap.packet_page(path,cursor=checkpoint.get('cursor',0),limit=200,query=args['query'],_predicate=compiled)
                    items=result['rows'];more=result['has_more']
                    following={'cursor':result['next_cursor'],'total_packets':result['total_packets']}
                    scanned=result['scanned']
                else:
                    from .content_search import search_filesystem
                    options={k:args[k] for k in ('filename_query','path_prefix','extensions','max_size','case_sensitive','redact') if k in args and args[k] is not None}
                    result=search_filesystem(self.services,evidence_id=args['evidence_id'],query=args['query'],limit=200,context=0,compact=True,
                        **options,**{k:checkpoint[k] for k in ('page','file_index','start_line') if k in checkpoint})
                    items=[{**item,'source_ref':result['source_refs'].get(str(item.get('entry_id')))} for item in result['items']]
                    more=result['pagination']['has_more'];following=result['pagination']['next'] or {}
                    following={**following,'last_skipped':result['skipped'][:50],'candidate_total':result['candidate_total']}
                    scanned=result['files_scanned']
                encoded=[];result_bytes=0;limited=False
                for item in items:
                    raw=json.dumps(item,ensure_ascii=False)
                    if row['matched']+len(encoded)>=MAX_RESULTS or row['result_bytes']+result_bytes+len(raw.encode())>MAX_RESULT_BYTES:
                        limited=True;break
                    encoded.append(raw);result_bytes+=len(raw.encode())
                # Recheck identity after reading and before publishing records.
                _,after,_=self._source(row['kind'],args)
                if json.dumps(after,sort_keys=True)!=json.dumps(identity,sort_keys=True):
                    raise DFIRError('Source changed while reading',code='query_source_changed')
                with self.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    used=db.execute('SELECT COALESCE(SUM(result_bytes),0) FROM query_jobs').fetchone()[0]
                    kept=[];kept_bytes=0
                    for raw in encoded:
                        size=len(raw.encode())
                        if used+kept_bytes+size>MAX_TOTAL_RESULT_BYTES:
                            limited=True;break
                        kept.append(raw);kept_bytes+=size
                    encoded=kept;result_bytes=kept_bytes
                    for offset,raw in enumerate(encoded,1):
                        db.execute('INSERT INTO query_rows VALUES(?,?,?)',(identifier,row['matched']+offset,raw))
                    db.execute('UPDATE query_jobs SET checkpoint=?,matched=matched+?,scanned=scanned+?,result_bytes=result_bytes+?,skipped_count=skipped_count+?,status=?,error=?,updated_at=? WHERE job_id=?',
                        (json.dumps(following),len(encoded),scanned,result_bytes,len(result.get('skipped',[])),
                         'limited' if limited else 'running' if more else 'complete','result_limit' if limited else None,utc_now_iso(),identifier))
                if not more or limited:return
        except Exception as exc:
            code=getattr(exc,'code','query_failed:'+type(exc).__name__)
            with self.connect() as db:db.execute('UPDATE query_jobs SET status=?,error=?,updated_at=? WHERE job_id=?',
                ('invalidated' if code=='query_source_changed' else 'failed',str(code),utc_now_iso(),identifier))
            self.services.audit.event('query_failure',details={'job_id':identifier,'code':str(code),'exception_type':type(exc).__name__})
        finally:self.locks.release(fd)

    def cleanup(self):
        self.stopping.set()
        self.pool.shutdown(wait=True,cancel_futures=False)
