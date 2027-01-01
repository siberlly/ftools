from __future__ import annotations

import json
import asyncio
from pathlib import Path

from dfir_browser.core.config import Settings
from dfir_browser.core.investigation import InvestigationService, _utc, normalize_windows_path
from dfir_browser import mcp_server
from dfir_browser.core.services import build_services
from dfir_browser.web.app import create_app
from fastapi.testclient import TestClient


def _service(tmp_path):
    settings = Settings(var_dir=tmp_path, allowed_roots=(tmp_path,), auto_index=False)
    for path in (settings.index_database(), settings.registry_database(), settings.evtx_database(), settings.browser_database()):
        path.parent.mkdir(parents=True, exist_ok=True)
    return InvestigationService(settings, object())


def test_timestamp_normalization_preserves_kind_and_uses_utc(tmp_path):
    assert _utc("2024-01-02T03:04:05+03:00") == "2024-01-02T00:04:05.000000Z"
    assert _utc("invalid") is None
    assert normalize_windows_path(r"\\?\C:/Users//Alice/App.exe") == r"c:\users\alice\app.exe"


def test_timeline_pagination_filters_source_urls_and_stale_generation(tmp_path):
    service = _service(tmp_path)
    expected = service._generations("case")
    with service._connect() as db:
        db.execute(
            "INSERT INTO timeline_meta(evidence_id,state,generations,skipped,errors,updated_at,progress,generation,pending_generation) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            ("case", "ready", json.dumps(expected), 2, "{}", "now", 100, "legacy", None),
        )
        for i, source in enumerate(("filesystem", "evtx", "browser")):
            db.execute(
                "INSERT INTO timeline_events(evidence_id,event_id,source_type,source_record_id,occurred_at_utc,timestamp_kind,title,summary,path,filename,sha256,sha1,md5,actor,source_url,provenance,generation) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    "case", f"event-{i}", source, str(i), f"2024-01-0{i+1}T00:00:00.000000Z",
                    "modified" if source == "filesystem" else "event",
                    "title", "summary", r"C:\Program Files\app.exe", "app.exe",
                    None, None, None, None, f"/{source}/source/{i}",
                    json.dumps({"generation": "x"}), "legacy",
                ),
            )
    page = service.query("case", source="evtx", page=1, page_size=1)
    assert page["total"] == 1 and page["items"][0]["source_url"] == "/evtx/source/1"
    assert page["items"][0]["provenance"]["generation"] == "x"
    assert page["skipped_timestamps"] == 2
    with service._connect() as db:
        db.execute("UPDATE timeline_meta SET generations='{}' WHERE evidence_id='case'")
    stale = service.query("case")
    assert stale["stale"] is True and stale["items"] == []


def test_timeline_and_related_mcp_tools_are_registered():
    names = {tool.name for tool in asyncio.run(mcp_server.mcp.list_tools())}
    assert {"start_timeline_index", "get_timeline_index_status", "query_timeline",
            "get_timeline_event", "find_related_artifacts"} <= names


def test_web_timeline_route_escapes_evidence_text(tmp_path):
    settings = Settings(var_dir=tmp_path, allowed_roots=(tmp_path,), auto_index=False)
    services = build_services(settings)
    try:
        eid = "ev_test"
        generations = services.investigation._generations(eid)
        with services.investigation._connect() as db:
            db.execute(
                "INSERT INTO timeline_meta(evidence_id,state,generations,skipped,errors,updated_at,progress,generation,pending_generation) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (eid, "ready", json.dumps(generations), 0, "{}", "now", 100, "legacy", None),
            )
            db.execute(
                "INSERT INTO timeline_events(evidence_id,event_id,source_type,source_record_id,occurred_at_utc,timestamp_kind,title,summary,path,filename,sha256,sha1,md5,actor,source_url,provenance,generation) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    eid, "unsafe", "evtx", "1", "2024-01-01T00:00:00Z", "event",
                    "<img src=x onerror=alert(1)>", "summary", None, None, None,
                    None, None, None, "/event-logs/log/events/1", "{}", "legacy",
                ),
            )
        with TestClient(create_app(settings=settings, services=services)) as client:
            response = client.get(f"/evidence/{eid}/timeline")
        assert response.status_code == 200
        assert "&lt;img src=x onerror=alert(1)&gt;" in response.text
        assert "<img src=x onerror=alert(1)>" not in response.text
    finally:
        services.cleanup()


def test_web_timeline_index_requires_csrf(tmp_path):
    settings = Settings(var_dir=tmp_path, allowed_roots=(tmp_path,), auto_index=False)
    services = build_services(settings)
    try:
        with TestClient(create_app(settings=settings, services=services)) as client:
            missing = client.post("/evidence/ev_test/timeline/index")
            assert missing.status_code == 403
            page = client.get("/evidence/ev_test/timeline")
            assert page.status_code == 200
            # The form must carry a CSRF token for valid submissions.
            assert 'name="csrf_token"' in page.text
    finally:
        services.cleanup()


def test_failed_rebuild_preserves_previous_generation_and_audits(tmp_path, monkeypatch):
    import dfir_browser.core.investigation as inv_mod

    from dfir_browser.core.audit import AuditLogger

    settings = Settings(var_dir=tmp_path, allowed_roots=(tmp_path,), auto_index=False)
    service = InvestigationService(
        settings, object(), audit=AuditLogger(settings.audit_file())
    )
    expected = service._generations("ev_keep")
    with service._connect() as db:
        db.execute(
            "INSERT INTO timeline_meta(evidence_id,state,generations,skipped,errors,updated_at,progress,generation,pending_generation) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            ("ev_keep", "ready", json.dumps(expected), 0, "{}", "now", 100, "gen-old", None),
        )
        db.execute(
            "INSERT INTO timeline_events(evidence_id,event_id,source_type,source_record_id,occurred_at_utc,timestamp_kind,title,summary,path,filename,sha256,sha1,md5,actor,source_url,provenance,generation) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                "ev_keep", "old-event", "evtx", "1", "2024-01-01T00:00:00Z", "event",
                "old", "summary", None, None, None, None, None, None,
                "/event-logs/log/events/1", "{}", "gen-old",
            ),
        )
        db.execute(
            "UPDATE timeline_meta SET state='queued', pending_generation='gen-new' "
            "WHERE evidence_id='ev_keep'"
        )
    # Create one filesystem row so the build reaches event normalization,
    # then force an immediate failure inside _build.
    import sqlite3

    settings.index_database().parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(settings.index_database()) as idx:
        idx.executescript(
            """
            CREATE TABLE evidence_indexes(evidence_id TEXT, status TEXT, scan_id TEXT, scanner_version TEXT);
            CREATE TABLE filesystem_entries(id INTEGER, evidence_id TEXT, scan_id TEXT, full_path TEXT, created_time TEXT, modified_time TEXT, accessed_time TEXT, mft_modified_time TEXT, stored_sha1 TEXT, stored_md5 TEXT, entry_type TEXT);
            INSERT INTO evidence_indexes VALUES('ev_keep','ready','scan1','test-scanner');
            INSERT INTO filesystem_entries VALUES(1,'ev_keep','scan1','Users/a.txt','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z','2024-01-01T00:00:00Z',NULL,NULL,'file');
            """
        )
    monkeypatch.setattr(inv_mod, "_utc", lambda value: (_ for _ in ()).throw(RuntimeError("boom")))
    service._build("ev_keep", expected, "gen-new")
    monkeypatch.undo()
    with service._connect() as db:
        meta = db.execute("SELECT state, generation, pending_generation, errors FROM timeline_meta WHERE evidence_id='ev_keep'").fetchone()
        events = db.execute("SELECT event_id, generation FROM timeline_events WHERE evidence_id='ev_keep'").fetchall()
    assert meta["state"] == "error"
    assert meta["generation"] == "gen-old"
    assert meta["pending_generation"] is None
    assert "boom" in meta["errors"]
    assert [(r["event_id"], r["generation"]) for r in events] == [("old-event", "gen-old")]
    page = service.query("ev_keep")
    assert [item["event_id"] for item in page["items"]] == ["old-event"]
    audit_text = settings.audit_file().read_text(encoding="utf-8")
    assert "timeline_failure" in audit_text
    assert "gen-new" in audit_text


def test_running_timeline_with_live_lock_is_not_recovered(tmp_path):
    settings = Settings(var_dir=tmp_path, allowed_roots=(tmp_path,), auto_index=False)
    service = InvestigationService(settings, object())
    expected = service._generations("ev_lock")
    with service._connect() as db:
        db.execute(
            "INSERT INTO timeline_meta(evidence_id,state,generations,skipped,errors,updated_at,progress,generation,pending_generation) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            ("ev_lock", "running", json.dumps(expected), 0, "{}", "now", 50, "gen-old", "gen-new"),
        )
    # Simulate another live process holding the lock.
    with service.job_locks.hold("ev_lock") as acquired:
        assert acquired is True
        second = InvestigationService(settings, object())
        with second._connect() as db:
            row = db.execute("SELECT state, generation, pending_generation FROM timeline_meta WHERE evidence_id='ev_lock'").fetchone()
        assert row["state"] == "running"
        assert row["generation"] == "gen-old"
    # Once the owner disappears (lock released), a restart recovers it.
    third = InvestigationService(settings, object())
    with third._connect() as db:
        row = db.execute("SELECT state, generation, pending_generation FROM timeline_meta WHERE evidence_id='ev_lock'").fetchone()
    assert row["state"] == "interrupted"
    assert row["generation"] == "gen-old"
    assert row["pending_generation"] is None


def test_legacy_timeline_schema_is_migrated(tmp_path):
    import sqlite3

    settings = Settings(var_dir=tmp_path, allowed_roots=(tmp_path,), auto_index=False)
    db_path = settings.var_dir / "cases" / "timeline.db"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(db_path) as db:
        db.executescript(
            """
            CREATE TABLE timeline_meta(evidence_id TEXT PRIMARY KEY, state TEXT, generations TEXT, skipped INTEGER DEFAULT 0, errors TEXT, updated_at TEXT);
            CREATE TABLE timeline_events(evidence_id TEXT NOT NULL,event_id TEXT NOT NULL,source_type TEXT NOT NULL,source_record_id TEXT NOT NULL,occurred_at_utc TEXT NOT NULL,timestamp_kind TEXT NOT NULL,title TEXT,summary TEXT,path TEXT,filename TEXT,sha256 TEXT,sha1 TEXT,md5 TEXT,actor TEXT,source_url TEXT,provenance TEXT,PRIMARY KEY(evidence_id,event_id));
            INSERT INTO timeline_meta VALUES('ev_old','ready','{"filesystem": [], "amcache": [], "evtx": [], "browser": []}',0,'{}','now');
            INSERT INTO timeline_events VALUES('ev_old','e1','evtx','1','2024-01-01T00:00:00Z','event','t','s',NULL,NULL,NULL,NULL,NULL,NULL,'/x','{}');
            """
        )
    service = InvestigationService(settings, object())
    with service._connect() as db:
        meta = db.execute("SELECT state, generation, progress FROM timeline_meta WHERE evidence_id='ev_old'").fetchone()
        event = db.execute("SELECT event_id, generation FROM timeline_events WHERE evidence_id='ev_old'").fetchone()
    assert meta["generation"] == "legacy"
    assert meta["progress"] == 100
    assert event["generation"] == "legacy"
    page = service.query("ev_old")
    assert [item["event_id"] for item in page["items"]] == ["e1"]
