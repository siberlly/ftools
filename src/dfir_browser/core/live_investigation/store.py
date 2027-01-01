"""SQLite WAL store for live investigation sessions and event history."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Iterable

from ..errors import DFIRError
from ..job_locks import database_schema_lock
from ..models import utc_now_iso
from .events import bound_payload
from .models import (
    REQUEST_STATUS_LABELS,
    REQUEST_TERMINAL_STATUSES,
    REQUEST_WAITING_STATUSES,
)

SCHEMA_VERSION = 1

DDL = """
CREATE TABLE IF NOT EXISTS live_sessions (
  session_id TEXT PRIMARY KEY,
  case_id TEXT NOT NULL,
  evidence_ids_json TEXT NOT NULL DEFAULT '[]',
  evidence_scope_json TEXT NOT NULL DEFAULT '[]',
  objective TEXT NOT NULL DEFAULT '',
  agent_id TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  created_at TEXT NOT NULL,
  started_at TEXT,
  updated_at TEXT NOT NULL,
  completed_at TEXT,
  current_view_json TEXT,
  result_refs_json TEXT NOT NULL DEFAULT '[]',
  summary TEXT,
  warnings_json TEXT NOT NULL DEFAULT '[]',
  preferences_json TEXT NOT NULL DEFAULT '{}',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  agent_last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS live_events (
  event_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  timestamp TEXT NOT NULL,
  event_type TEXT NOT NULL,
  evidence_id TEXT,
  job_id TEXT,
  tool_execution_id TEXT,
  status TEXT,
  payload_json TEXT NOT NULL DEFAULT '{}',
  artifact_refs_json TEXT NOT NULL DEFAULT '[]',
  warnings_json TEXT NOT NULL DEFAULT '[]',
  dedupe_key TEXT,
  UNIQUE(session_id, seq),
  UNIQUE(session_id, dedupe_key)
);
CREATE INDEX IF NOT EXISTS live_events_session_seq
  ON live_events(session_id, seq);
CREATE INDEX IF NOT EXISTS live_events_session_type
  ON live_events(session_id, event_type, seq);

CREATE TABLE IF NOT EXISTS live_tool_executions (
  execution_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  tool_name TEXT NOT NULL,
  arguments_json TEXT NOT NULL DEFAULT '{}',
  status TEXT NOT NULL,
  started_at TEXT NOT NULL,
  completed_at TEXT,
  duration_ms REAL,
  result_status TEXT,
  result_ref_json TEXT NOT NULL DEFAULT '{}',
  error_json TEXT NOT NULL DEFAULT '{}',
  evidence_id TEXT,
  job_id TEXT,
  start_seq INTEGER,
  end_seq INTEGER,
  warnings_json TEXT NOT NULL DEFAULT '[]',
  metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS live_tool_session
  ON live_tool_executions(session_id, started_at, execution_id);

CREATE TABLE IF NOT EXISTS live_jobs (
  session_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  native_id TEXT,
  subsystem TEXT,
  evidence_id TEXT,
  status TEXT NOT NULL,
  raw_status TEXT,
  progress REAL,
  progress_available INTEGER NOT NULL DEFAULT 0,
  created_at TEXT,
  started_at TEXT,
  completed_at TEXT,
  terminal INTEGER NOT NULL DEFAULT 0,
  cached INTEGER NOT NULL DEFAULT 0,
  warnings_json TEXT NOT NULL DEFAULT '[]',
  errors_json TEXT NOT NULL DEFAULT '[]',
  metadata_json TEXT NOT NULL DEFAULT '{}',
  last_snapshot_json TEXT,
  updated_at TEXT NOT NULL,
  PRIMARY KEY(session_id, job_id)
);
CREATE INDEX IF NOT EXISTS live_jobs_session
  ON live_jobs(session_id, terminal, updated_at);

CREATE TABLE IF NOT EXISTS live_findings (
  finding_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  evidence_id TEXT,
  source_finding_id TEXT,
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  confidence TEXT NOT NULL DEFAULT 'low',
  classification TEXT NOT NULL DEFAULT 'observation',
  description TEXT NOT NULL DEFAULT '',
  supporting_refs_json TEXT NOT NULL DEFAULT '[]',
  related_refs_json TEXT NOT NULL DEFAULT '[]',
  limitations TEXT NOT NULL DEFAULT '',
  source TEXT NOT NULL DEFAULT 'agent',
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  created_seq INTEGER,
  updated_seq INTEGER
);
CREATE INDEX IF NOT EXISTS live_findings_session
  ON live_findings(session_id, created_at, finding_id);

CREATE TABLE IF NOT EXISTS live_presentations (
  presentation_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  event_id TEXT,
  presentation_type TEXT NOT NULL,
  view TEXT,
  title TEXT NOT NULL DEFAULT '',
  subtitle TEXT,
  reason TEXT,
  presentation_mode TEXT NOT NULL DEFAULT 'panel',
  evidence_id TEXT,
  payload_json TEXT NOT NULL DEFAULT '{}',
  artifact_refs_json TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  order_index INTEGER NOT NULL DEFAULT 0,
  pinned INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS live_presentations_session
  ON live_presentations(session_id, order_index, seq);

CREATE TABLE IF NOT EXISTS live_requests (
  request_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  evidence_id TEXT,
  artifact_ref_json TEXT NOT NULL DEFAULT '{}',
  action TEXT NOT NULL,
  prompt TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'pending',
  source TEXT NOT NULL DEFAULT 'web',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  responded_at TEXT,
  response_note TEXT,
  result_ref_json TEXT NOT NULL DEFAULT '{}',
  created_event_seq INTEGER,
  acknowledged_at TEXT,
  acknowledged_by TEXT,
  processing_at TEXT,
  processing_by TEXT,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS live_requests_session
  ON live_requests(session_id, status, created_at);

CREATE TABLE IF NOT EXISTS live_notes (
  note_id TEXT PRIMARY KEY,
  session_id TEXT NOT NULL,
  kind TEXT NOT NULL DEFAULT 'note',
  text TEXT NOT NULL DEFAULT '',
  evidence_id TEXT,
  artifact_ref_json TEXT NOT NULL DEFAULT '{}',
  author TEXT NOT NULL DEFAULT 'investigator',
  created_at TEXT NOT NULL,
  event_seq INTEGER
);
CREATE INDEX IF NOT EXISTS live_notes_session
  ON live_notes(session_id, created_at);

CREATE TABLE IF NOT EXISTS live_preferences (
  session_id TEXT PRIMARY KEY,
  mode TEXT NOT NULL DEFAULT 'follow',
  preferences_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS live_settings (
  key TEXT PRIMARY KEY,
  value_json TEXT NOT NULL DEFAULT '{}',
  updated_at TEXT NOT NULL
);
"""


def _now() -> str:
    return utc_now_iso()


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, default=str)


def _loads(value: Any, default: Any) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list, int, float, bool)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


class LiveInvestigationStore:
    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self.ensure_schema()

    @contextmanager
    def _connect(self):
        con = sqlite3.connect(self.path, timeout=10.0)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA busy_timeout=5000")
        try:
            yield con
        finally:
            con.close()

    def ensure_schema(self) -> None:
        with database_schema_lock(self.path):
            self._ensure_schema_locked()

    def _ensure_schema_locked(self) -> None:
        con = sqlite3.connect(self.path, timeout=10.0)
        try:
            con.execute("PRAGMA journal_mode=WAL")
            con.execute("PRAGMA synchronous=NORMAL")
            con.executescript(DDL)
            con.execute("BEGIN IMMEDIATE")
            finding_columns = {row[1] for row in con.execute("PRAGMA table_info(live_findings)")}
            if "behavior" not in finding_columns:
                con.execute("ALTER TABLE live_findings ADD COLUMN behavior TEXT NOT NULL DEFAULT ''")
            if "indicators_json" not in finding_columns:
                con.execute("ALTER TABLE live_findings ADD COLUMN indicators_json TEXT NOT NULL DEFAULT '[]'")
            if 'verification' not in finding_columns:
                con.execute("ALTER TABLE live_findings ADD COLUMN verification TEXT NOT NULL DEFAULT 'unverified'")
            existing_sessions = {
                str(row[1]) for row in con.execute("PRAGMA table_info(live_sessions)")
            }
            if "agent_last_seen_at" not in existing_sessions:
                con.execute("ALTER TABLE live_sessions ADD COLUMN agent_last_seen_at TEXT")
            existing_requests = {
                str(row[1]) for row in con.execute("PRAGMA table_info(live_requests)")
            }
            for column in (
                "acknowledged_at",
                "acknowledged_by",
                "processing_at",
                "processing_by",
                "completed_at",
            ):
                if column not in existing_requests:
                    con.execute(f"ALTER TABLE live_requests ADD COLUMN {column} TEXT")
            if "lease_token" not in existing_requests:
                # Older processing rows had no owner lease and could never be recovered.
                con.execute("UPDATE live_requests SET status='pending', processing_by=NULL "
                            "WHERE status IN ('processing','in_progress')")
            request_columns = {
                "lease_token": "TEXT", "lease_expires_at": "TEXT", "completion_token_hash": "TEXT",
                "attempt": "INTEGER NOT NULL DEFAULT 0",
                "checkpoint_json": "TEXT NOT NULL DEFAULT '{}'",
            }
            for column, declaration in request_columns.items():
                if column not in existing_requests:
                    con.execute(f"ALTER TABLE live_requests ADD COLUMN {column} {declaration}")
            con.commit()
            con.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        finally:
            con.close()
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ------------------------------------------------------------------ sessions
    @staticmethod
    def _session_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["evidence_ids"] = _loads(data.pop("evidence_ids_json", None), [])
        data["evidence_scope"] = _loads(data.pop("evidence_scope_json", None), [])
        data["current_view"] = _loads(data.pop("current_view_json", None), None)
        data["result_refs"] = _loads(data.pop("result_refs_json", None), [])
        data["warnings"] = _loads(data.pop("warnings_json", None), [])
        data["preferences"] = _loads(data.pop("preferences_json", None), {})
        data["metadata"] = _loads(data.pop("metadata_json", None), {})
        return data

    def create_session(self, data: dict[str, Any]) -> dict[str, Any]:
        now = data.get("created_at") or _now()
        row = {
            "session_id": data["session_id"],
            "case_id": data["case_id"],
            "evidence_ids_json": _json(data.get("evidence_ids") or data.get("evidence_ids_json") or []),
            "evidence_scope_json": _json(data.get("evidence_scope") or data.get("evidence_scope_json") or []),
            "objective": data.get("objective") or "",
            "agent_id": data.get("agent_id") or "",
            "status": data.get("status") or "created",
            "created_at": now,
            "started_at": data.get("started_at"),
            "updated_at": data.get("updated_at") or now,
            "completed_at": data.get("completed_at"),
            "current_view_json": _json(data.get("current_view")) if data.get("current_view") is not None else None,
            "result_refs_json": _json(data.get("result_refs") or []),
            "summary": data.get("summary"),
            "warnings_json": _json(data.get("warnings") or []),
            "preferences_json": _json(data.get("preferences") or {}),
            "metadata_json": _json(data.get("metadata") or {}),
        }
        con = sqlite3.connect(self.path, timeout=10.0)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout=5000")
            con.execute(
                "INSERT INTO live_sessions("
                "session_id,case_id,evidence_ids_json,evidence_scope_json,objective,agent_id,"
                "status,created_at,started_at,updated_at,completed_at,current_view_json,"
                "result_refs_json,summary,warnings_json,preferences_json,metadata_json"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                tuple(
                    row[key]
                    for key in (
                        "session_id",
                        "case_id",
                        "evidence_ids_json",
                        "evidence_scope_json",
                        "objective",
                        "agent_id",
                        "status",
                        "created_at",
                        "started_at",
                        "updated_at",
                        "completed_at",
                        "current_view_json",
                        "result_refs_json",
                        "summary",
                        "warnings_json",
                        "preferences_json",
                        "metadata_json",
                    )
                ),
            )
            con.commit()
        finally:
            con.close()
        return self.get_session(data["session_id"])  # type: ignore[return-value]

    def touch_agent_activity(
        self, session_id: str, *, agent_id: str | None = None
    ) -> dict[str, Any] | None:
        now = _now()
        with self._connect() as con:
            if agent_id:
                con.execute(
                    "UPDATE live_sessions SET agent_last_seen_at=?, agent_id=? "
                    "WHERE session_id=?",
                    (now, str(agent_id)[:120], session_id),
                )
            else:
                con.execute(
                    "UPDATE live_sessions SET agent_last_seen_at=? WHERE session_id=?",
                    (now, session_id),
                )
            con.commit()
        return self.get_session(session_id)

    def get_session(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_sessions WHERE session_id=?", (session_id,)
            ).fetchone()
        return self._session_row(row)

    def update_session(self, session_id: str, **fields: Any) -> dict[str, Any] | None:
        mapping = {
            "case_id": "case_id",
            "evidence_ids": "evidence_ids_json",
            "evidence_scope": "evidence_scope_json",
            "objective": "objective",
            "agent_id": "agent_id",
            "status": "status",
            "started_at": "started_at",
            "updated_at": "updated_at",
            "completed_at": "completed_at",
            "current_view": "current_view_json",
            "result_refs": "result_refs_json",
            "summary": "summary",
            "warnings": "warnings_json",
            "preferences": "preferences_json",
            "metadata": "metadata_json",
            "agent_last_seen_at": "agent_last_seen_at",
        }
        json_columns = {
            "evidence_ids_json",
            "evidence_scope_json",
            "current_view_json",
            "result_refs_json",
            "warnings_json",
            "preferences_json",
            "metadata_json",
        }
        assignments: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            column = mapping.get(key, key if key in mapping.values() else None)
            if not column:
                continue
            if column in json_columns:
                if column == "current_view_json" and value is None:
                    assignments.append(f"{column}=NULL")
                else:
                    assignments.append(f"{column}=?")
                    params.append(_json(value))
            else:
                assignments.append(f"{column}=?")
                params.append(value)
        if "updated_at" not in fields:
            assignments.append("updated_at=?")
            params.append(_now())
        if not assignments:
            return self.get_session(session_id)
        params.append(session_id)
        with self._connect() as con:
            con.execute(
                f"UPDATE live_sessions SET {', '.join(dict.fromkeys(assignments))} WHERE session_id=?",
                tuple(params),
            )
            con.commit()
        return self.get_session(session_id)

    def list_sessions(
        self,
        *,
        case_id: str | None = None,
        status: str | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if case_id:
            clauses.append("case_id=?")
            params.append(case_id)
        if status:
            clauses.append("status=?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        limit = max(1, min(500, int(limit)))
        offset = max(0, int(offset))
        with self._connect() as con:
            rows = con.execute(
                f"SELECT * FROM live_sessions{where} "
                "ORDER BY updated_at DESC, created_at DESC, session_id DESC LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            total = con.execute(
                f"SELECT COUNT(*) FROM live_sessions{where}", params
            ).fetchone()[0]
        return {"items": [self._session_row(r) for r in rows], "total": int(total)}

    def delete_session(self, session_id: str) -> None:  # pragma: no cover - not exposed
        with self._connect() as con:
            for table in (
                "live_events",
                "live_tool_executions",
                "live_jobs",
                "live_findings",
                "live_presentations",
                "live_requests",
                "live_notes",
                "live_preferences",
            ):
                con.execute(f"DELETE FROM {table} WHERE session_id=?", (session_id,))
            con.execute("DELETE FROM live_sessions WHERE session_id=?", (session_id,))
            con.commit()

    # ------------------------------------------------------------------ events
    @staticmethod
    def _event_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["seq"] = int(data.get("seq") or 0)
        data["sequence"] = data["seq"]
        data["payload"] = _loads(data.pop("payload_json", None), {})
        data["artifact_refs"] = _loads(data.pop("artifact_refs_json", None), [])
        data["warnings"] = _loads(data.pop("warnings_json", None), [])
        return data

    def emit_event(
        self,
        session_id: str,
        event_type: str,
        *,
        payload: dict[str, Any] | None = None,
        evidence_id: str | None = None,
        job_id: str | None = None,
        tool_execution_id: str | None = None,
        status: str | None = None,
        artifact_refs: Iterable[dict[str, Any]] | None = None,
        warnings: Iterable[str] | None = None,
        dedupe_key: str | None = None,
        timestamp: str | None = None,
    ) -> tuple[dict[str, Any] | None, bool]:
        con = sqlite3.connect(self.path, timeout=10.0)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("BEGIN IMMEDIATE")
            if dedupe_key:
                existing = con.execute(
                    "SELECT * FROM live_events WHERE session_id=? AND dedupe_key=?",
                    (session_id, dedupe_key),
                ).fetchone()
                if existing is not None:
                    con.execute("COMMIT")
                    return self._event_row(existing), False
            seq_row = con.execute(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM live_events WHERE session_id=?",
                (session_id,),
            ).fetchone()
            seq = int(seq_row[0])
            event_id = f"evt_{uuid.uuid4().hex}"
            now = timestamp or _now()
            con.execute(
                "INSERT INTO live_events("
                "event_id,session_id,seq,timestamp,event_type,evidence_id,job_id,"
                "tool_execution_id,status,payload_json,artifact_refs_json,warnings_json,dedupe_key"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    event_id,
                    session_id,
                    seq,
                    now,
                    event_type,
                    evidence_id,
                    job_id,
                    tool_execution_id,
                    status,
                    _json(bound_payload(payload or {})),
                    _json(bound_payload(list(artifact_refs or []), max_bytes=16 * 1024)),
                    _json(list(warnings or [])),
                    dedupe_key,
                ),
            )
            con.execute(
                "UPDATE live_sessions SET updated_at=? WHERE session_id=?",
                (now, session_id),
            )
            con.commit()
            row = con.execute(
                "SELECT * FROM live_events WHERE event_id=?", (event_id,)
            ).fetchone()
            return self._event_row(row), True
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def get_event(self, event_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_events WHERE event_id=?", (event_id,)
            ).fetchone()
        return self._event_row(row)

    def list_events(
        self,
        session_id: str,
        *,
        after_seq: int | None = None,
        after_event_id: str | None = None,
        limit: int = 500,
    ) -> list[dict[str, Any]]:
        cutoff = after_seq
        if after_event_id:
            with self._connect() as con:
                row = con.execute(
                    "SELECT seq FROM live_events WHERE session_id=? AND event_id=?",
                    (session_id, after_event_id),
                ).fetchone()
                if row is not None:
                    event_seq = int(row["seq"])
                    cutoff = max(int(cutoff or 0), event_seq)
        clauses = ["session_id=?"]
        params: list[Any] = [session_id]
        if cutoff is not None:
            clauses.append("seq>?")
            params.append(int(cutoff))
        limit = max(1, min(2000, int(limit)))
        with self._connect() as con:
            rows = con.execute(
                f"SELECT * FROM live_events WHERE {' AND '.join(clauses)} "
                "ORDER BY seq ASC LIMIT ?",
                (*params, limit),
            ).fetchall()
        return [self._event_row(row) for row in rows]

    def latest_event(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_events WHERE session_id=? ORDER BY seq DESC LIMIT 1",
                (session_id,),
            ).fetchone()
        return self._event_row(row)

    # ------------------------------------------------------------------ tool executions
    @staticmethod
    def _tool_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["arguments"] = _loads(data.pop("arguments_json", None), {})
        data["result_ref"] = _loads(data.pop("result_ref_json", None), {})
        data["error"] = _loads(data.pop("error_json", None), {})
        data["warnings"] = _loads(data.pop("warnings_json", None), [])
        data["metadata"] = _loads(data.pop("metadata_json", None), {})
        return data

    def create_tool_execution(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._connect() as con:
            con.execute(
                "INSERT INTO live_tool_executions("
                "execution_id,session_id,tool_name,arguments_json,status,started_at,"
                "evidence_id,job_id,start_seq,warnings_json,metadata_json"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    data["execution_id"],
                    data["session_id"],
                    data["tool_name"],
                    _json(data.get("arguments") or {}),
                    data.get("status") or "started",
                    data.get("started_at") or _now(),
                    data.get("evidence_id"),
                    data.get("job_id"),
                    data.get("start_seq"),
                    _json(data.get("warnings") or []),
                    _json(data.get("metadata") or {}),
                ),
            )
            con.commit()
        return self.get_tool_execution(data["execution_id"])  # type: ignore[return-value]

    def update_tool_execution(self, execution_id: str, **fields: Any) -> dict[str, Any] | None:
        mapping = {
            "status": ("status", False),
            "completed_at": ("completed_at", False),
            "duration_ms": ("duration_ms", False),
            "result_status": ("result_status", False),
            "result_ref": ("result_ref_json", True),
            "error": ("error_json", True),
            "evidence_id": ("evidence_id", False),
            "job_id": ("job_id", False),
            "end_seq": ("end_seq", False),
            "warnings": ("warnings_json", True),
            "metadata": ("metadata_json", True),
        }
        assignments: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in mapping:
                continue
            column, is_json = mapping[key]
            assignments.append(f"{column}=?")
            params.append(_json(value) if is_json else value)
        if not assignments:
            return self.get_tool_execution(execution_id)
        params.append(execution_id)
        with self._connect() as con:
            con.execute(
                f"UPDATE live_tool_executions SET {', '.join(assignments)} WHERE execution_id=?",
                tuple(params),
            )
            con.commit()
        return self.get_tool_execution(execution_id)

    def get_tool_execution(self, execution_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_tool_executions WHERE execution_id=?",
                (execution_id,),
            ).fetchone()
        return self._tool_row(row)

    def list_tool_executions(
        self, session_id: str, *, limit: int = 200, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM live_tool_executions WHERE session_id=? "
                "ORDER BY started_at ASC, execution_id ASC LIMIT ? OFFSET ?",
                (session_id, max(1, min(1000, int(limit))), max(0, int(offset))),
            ).fetchall()
        return [self._tool_row(row) for row in rows]

    # ------------------------------------------------------------------ jobs
    @staticmethod
    def _job_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["progress_available"] = bool(data.get("progress_available"))
        data["terminal"] = bool(data.get("terminal"))
        data["cached"] = bool(data.get("cached"))
        data["warnings"] = _loads(data.pop("warnings_json", None), [])
        data["errors"] = _loads(data.pop("errors_json", None), [])
        data["metadata"] = _loads(data.pop("metadata_json", None), {})
        data["last_snapshot"] = _loads(data.pop("last_snapshot_json", None), None)
        return data

    def upsert_job(
        self,
        session_id: str,
        job: dict[str, Any],
        *,
        snapshot_json: str | None = None,
    ) -> dict[str, Any]:
        now = _now()
        with self._connect() as con:
            con.execute(
                "INSERT INTO live_jobs("
                "session_id,job_id,native_id,subsystem,evidence_id,status,raw_status,progress,"
                "progress_available,created_at,started_at,completed_at,terminal,cached,"
                "warnings_json,errors_json,metadata_json,last_snapshot_json,updated_at"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(session_id,job_id) DO UPDATE SET "
                "native_id=COALESCE(excluded.native_id, live_jobs.native_id),"
                "subsystem=COALESCE(excluded.subsystem, live_jobs.subsystem),"
                "evidence_id=COALESCE(excluded.evidence_id, live_jobs.evidence_id),"
                "status=excluded.status,raw_status=excluded.raw_status,"
                "progress=excluded.progress,progress_available=excluded.progress_available,"
                "created_at=COALESCE(excluded.created_at, live_jobs.created_at),"
                "started_at=COALESCE(excluded.started_at, live_jobs.started_at),"
                "completed_at=COALESCE(excluded.completed_at, live_jobs.completed_at),"
                "terminal=excluded.terminal,cached=excluded.cached,"
                "warnings_json=excluded.warnings_json,errors_json=excluded.errors_json,"
                "metadata_json=excluded.metadata_json,"
                "last_snapshot_json=COALESCE(excluded.last_snapshot_json, live_jobs.last_snapshot_json),"
                "updated_at=excluded.updated_at",
                (
                    session_id,
                    str(job["job_id"]),
                    job.get("native_id"),
                    job.get("subsystem"),
                    job.get("evidence_id"),
                    job.get("status") or "queued",
                    job.get("raw_status"),
                    job.get("progress"),
                    1 if job.get("progress_available") else 0,
                    job.get("created_at"),
                    job.get("started_at"),
                    job.get("completed_at"),
                    1 if job.get("terminal") else 0,
                    1 if job.get("cached") else 0,
                    _json(job.get("warnings") or []),
                    _json(job.get("errors") or []),
                    _json(job.get("metadata") or {}),
                    snapshot_json,
                    now,
                ),
            )
            con.commit()
        return self.get_job(session_id, str(job["job_id"]))  # type: ignore[return-value]

    def get_job(self, session_id: str, job_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_jobs WHERE session_id=? AND job_id=?",
                (session_id, job_id),
            ).fetchone()
        return self._job_row(row)

    def list_jobs(
        self,
        session_id: str,
        *,
        active_only: bool = False,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        clauses = ["session_id=?"]
        params: list[Any] = [session_id]
        if active_only:
            clauses.append("terminal=0")
        with self._connect() as con:
            rows = con.execute(
                f"SELECT * FROM live_jobs WHERE {' AND '.join(clauses)} "
                "ORDER BY updated_at DESC, job_id ASC LIMIT ?",
                (*params, max(1, min(500, int(limit)))),
            ).fetchall()
        return [self._job_row(row) for row in rows]

    def set_job_snapshot(self, session_id: str, job_id: str, snapshot_json: str) -> None:
        with self._connect() as con:
            con.execute(
                "UPDATE live_jobs SET last_snapshot_json=?, updated_at=? "
                "WHERE session_id=? AND job_id=?",
                (snapshot_json, _now(), session_id, job_id),
            )
            con.commit()

    # ------------------------------------------------------------------ findings
    @staticmethod
    def _finding_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["supporting_refs"] = _loads(data.pop("supporting_refs_json", None), [])
        data["related_refs"] = _loads(data.pop("related_refs_json", None), [])
        data["indicators"] = _loads(data.pop("indicators_json", None), [])
        return data

    def upsert_finding(self, finding: dict[str, Any]) -> dict[str, Any]:
        now = finding.get("updated_at") or _now()
        existing = self.get_finding(finding["finding_id"]) if finding.get("finding_id") else None
        finding_id = finding.get("finding_id") or f"lf_{uuid.uuid4().hex[:12]}"
        created_at = (existing or {}).get("created_at") or finding.get("created_at") or now
        values = {
            "finding_id": finding_id,
            "session_id": finding["session_id"],
            "evidence_id": finding.get("evidence_id", (existing or {}).get("evidence_id")),
            "source_finding_id": finding.get(
                "source_finding_id", (existing or {}).get("source_finding_id")
            ),
            "title": finding.get("title", (existing or {}).get("title") or "Finding"),
            "severity": str(finding.get("severity", (existing or {}).get("severity") or "info")).lower(),
            "confidence": str(finding.get("confidence", (existing or {}).get("confidence") or "low")).lower(),
            "classification": finding.get(
                "classification", (existing or {}).get("classification") or "observation"
            ),
            "behavior": finding.get("behavior", (existing or {}).get("behavior") or ""),
            "indicators": finding.get("indicators", (existing or {}).get("indicators") or []),
            "description": finding.get("description", (existing or {}).get("description") or ""),
            "supporting_refs": finding.get("supporting_refs", (existing or {}).get("supporting_refs") or []),
            "related_refs": finding.get("related_refs", (existing or {}).get("related_refs") or []),
            "limitations": finding.get("limitations", (existing or {}).get("limitations") or ""),
            "source": finding.get("source", (existing or {}).get("source") or "agent"),
            "status": finding.get("status", (existing or {}).get("status") or "active"),
            "created_at": created_at,
            "updated_at": now,
            "created_seq": (
                (existing or {}).get("created_seq")
                if (existing or {}).get("created_seq") is not None
                else finding.get("created_seq")
            ),
            "updated_seq": finding.get(
                "updated_seq",
                (existing or {}).get("updated_seq") if existing else None,
            ),
        }
        verification=finding.get('verification',(existing or {}).get('verification') or 'unverified')
        if verification not in ('observed','inferred','unverified','contradicted'):
            raise DFIRError('Invalid finding verification status',code='invalid_finding')
        if verification=='observed' and not values['supporting_refs']:
            raise DFIRError('Observed findings require original supporting references',code='finding_source_required')
        with self._connect() as con:
            con.execute(
                "INSERT INTO live_findings("
                "finding_id,session_id,evidence_id,source_finding_id,title,severity,confidence,"
                "classification,description,supporting_refs_json,related_refs_json,limitations,"
                "source,status,created_at,updated_at,created_seq,updated_seq,behavior,indicators_json"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                "ON CONFLICT(finding_id) DO UPDATE SET "
                "evidence_id=excluded.evidence_id,source_finding_id=excluded.source_finding_id,"
                "title=excluded.title,severity=excluded.severity,"
                "confidence=excluded.confidence,classification=excluded.classification,"
                "description=excluded.description,supporting_refs_json=excluded.supporting_refs_json,"
                "related_refs_json=excluded.related_refs_json,limitations=excluded.limitations,"
                "source=excluded.source,status=excluded.status,updated_at=excluded.updated_at,"
                "updated_seq=excluded.updated_seq,behavior=excluded.behavior,indicators_json=excluded.indicators_json",
                (
                    values["finding_id"],
                    values["session_id"],
                    values["evidence_id"],
                    values["source_finding_id"],
                    values["title"],
                    values["severity"],
                    values["confidence"],
                    values["classification"],
                    values["description"],
                    _json(values["supporting_refs"]),
                    _json(values["related_refs"]),
                    values["limitations"],
                    values["source"],
                    values["status"],
                    values["created_at"],
                    values["updated_at"],
                    values["created_seq"],
                    values["updated_seq"],
                    values["behavior"],
                    _json(values["indicators"]),
                ),
            )
            con.execute('UPDATE live_findings SET verification=? WHERE finding_id=?',(verification,finding_id))
            con.commit()
        return self.get_finding(finding_id)  # type: ignore[return-value]

    def get_finding(self, finding_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_findings WHERE finding_id=?", (finding_id,)
            ).fetchone()
        return self._finding_row(row)

    def list_findings(
        self,
        session_id: str,
        *,
        status: str | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        clauses = ["session_id=?"]
        params: list[Any] = [session_id]
        if status:
            clauses.append("status=?")
            params.append(status)
        with self._connect() as con:
            rows = con.execute(
                f"SELECT * FROM live_findings WHERE {' AND '.join(clauses)} "
                "ORDER BY created_seq ASC, created_at ASC, finding_id ASC LIMIT ? OFFSET ?",
                (*params, max(1, min(500, int(limit))), max(0, int(offset))),
            ).fetchall()
        return [self._finding_row(row) for row in rows]

    # ------------------------------------------------------------------ presentations
    @staticmethod
    def _presentation_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["payload"] = _loads(data.pop("payload_json", None), {})
        data["artifact_refs"] = _loads(data.pop("artifact_refs_json", None), [])
        data["pinned"] = bool(data.get("pinned"))
        return data

    def insert_presentation(self, data: dict[str, Any]) -> dict[str, Any]:
        con = sqlite3.connect(self.path, timeout=10.0)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout=5000")
            con.execute("BEGIN IMMEDIATE")
            order_row = con.execute(
                "SELECT COALESCE(MAX(order_index), 0) + 1 FROM live_presentations WHERE session_id=?",
                (data["session_id"],),
            ).fetchone()
            order_index = int(order_row[0])
            created_at = data.get("created_at") or _now()
            con.execute(
                "INSERT INTO live_presentations("
                "presentation_id,session_id,seq,event_id,presentation_type,view,title,"
                "subtitle,reason,presentation_mode,evidence_id,payload_json,artifact_refs_json,"
                "created_at,order_index,pinned) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    data["presentation_id"],
                    data["session_id"],
                    int(data.get("seq") or 0),
                    data.get("event_id"),
                    data["presentation_type"],
                    data.get("view"),
                    data.get("title") or "",
                    data.get("subtitle"),
                    data.get("reason"),
                    data.get("presentation_mode") or "panel",
                    data.get("evidence_id"),
                    _json(data.get("payload") or {}),
                    _json(data.get("artifact_refs") or []),
                    created_at,
                    order_index,
                    1 if data.get("pinned") else 0,
                ),
            )
            con.execute(
                "UPDATE live_sessions SET updated_at=? WHERE session_id=?",
                (created_at, data["session_id"]),
            )
            con.commit()
            row = con.execute(
                "SELECT * FROM live_presentations WHERE presentation_id=?",
                (data["presentation_id"],),
            ).fetchone()
            return self._presentation_row(row)  # type: ignore[return-value]
        except Exception:
            con.rollback()
            raise
        finally:
            con.close()

    def get_presentation(self, presentation_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_presentations WHERE presentation_id=?",
                (presentation_id,),
            ).fetchone()
        return self._presentation_row(row)

    def list_presentations(
        self, session_id: str, *, limit: int = 200, offset: int = 0
    ) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM live_presentations WHERE session_id=? "
                "ORDER BY order_index ASC, seq ASC, presentation_id ASC LIMIT ? OFFSET ?",
                (session_id, max(1, min(500, int(limit))), max(0, int(offset))),
            ).fetchall()
        return [self._presentation_row(row) for row in rows]

    # ------------------------------------------------------------------ requests
    @staticmethod
    def _request_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["artifact_ref"] = _loads(data.pop("artifact_ref_json", None), {})
        data["result_ref"] = _loads(data.pop("result_ref_json", None), {})
        data["checkpoint"] = _loads(data.pop("checkpoint_json", None), {})
        data.pop("lease_token", None)
        data.pop("completion_token_hash", None)
        data["status_label"] = REQUEST_STATUS_LABELS.get(
            str(data.get("status") or "pending"), str(data.get("status") or "pending")
        )
        data["terminal"] = str(data.get("status")) in REQUEST_TERMINAL_STATUSES
        return data

    def create_request(self, data: dict[str, Any]) -> dict[str, Any]:
        now = data.get("created_at") or _now()
        request_id = data.get("request_id") or f"req_{uuid.uuid4().hex[:12]}"
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            active = con.execute(
                "SELECT COUNT(*) FROM live_requests WHERE session_id=? AND status IN ('pending','acknowledged','processing','in_progress')",
                (data["session_id"],),
            ).fetchone()[0]
            if active >= 200:
                con.rollback()
                raise DFIRError("request queue is full (200 requests)", code="request_queue_full")
            con.execute(
                "INSERT INTO live_requests("
                "request_id,session_id,evidence_id,artifact_ref_json,action,prompt,status,"
                "source,created_at,updated_at,created_event_seq"
                ") VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                (
                    request_id,
                    data["session_id"],
                    data.get("evidence_id"),
                    _json(data.get("artifact_ref") or {}),
                    data.get("action") or "custom",
                    data.get("prompt") or "",
                    data.get("status") or "pending",
                    data.get("source") or "web",
                    now,
                    now,
                    data.get("created_event_seq"),
                ),
            )
            con.commit()
        return self.get_request(request_id)  # type: ignore[return-value]

    def update_request(self, request_id: str, **fields: Any) -> dict[str, Any] | None:
        mapping = {
            "status": ("status", False),
            "response_note": ("response_note", False),
            "responded_at": ("responded_at", False),
            "result_ref": ("result_ref_json", True),
            "updated_at": ("updated_at", False),
            "created_event_seq": ("created_event_seq", False),
            "acknowledged_at": ("acknowledged_at", False),
            "acknowledged_by": ("acknowledged_by", False),
            "processing_at": ("processing_at", False),
            "processing_by": ("processing_by", False),
            "completed_at": ("completed_at", False),
        }
        assignments: list[str] = []
        params: list[Any] = []
        for key, value in fields.items():
            if key not in mapping:
                continue
            column, is_json = mapping[key]
            assignments.append(f"{column}=?")
            params.append(_json(value) if is_json else value)
        if "updated_at" not in fields:
            assignments.append("updated_at=?")
            params.append(_now())
        if not assignments:
            return self.get_request(request_id)
        params.append(request_id)
        with self._connect() as con:
            con.execute(
                f"UPDATE live_requests SET {', '.join(assignments)} WHERE request_id=?",
                tuple(params),
            )
            con.commit()
        return self.get_request(request_id)

    def get_request(self, request_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_requests WHERE request_id=?", (request_id,)
            ).fetchone()
        return self._request_row(row)

    def acknowledge_request(
        self, request_id: str, *, agent_id: str | None = None
    ) -> tuple[dict[str, Any] | None, bool, str]:
        """Atomically move a pending request to acknowledged (idempotent)."""
        now = _now()
        with self._connect() as con:
            row = con.execute(
                "SELECT status FROM live_requests WHERE request_id=?", (request_id,)
            ).fetchone()
            if row is None:
                return None, False, "not_found"
            status = str(row["status"] or "pending")
            if status in REQUEST_TERMINAL_STATUSES:
                return self.get_request(request_id), False, "already_terminal"
            if status in {"acknowledged", "processing", "in_progress"}:
                return self.get_request(request_id), False, "already_acknowledged"
            cursor = con.execute(
                "UPDATE live_requests SET status='acknowledged', acknowledged_at=?, "
                "acknowledged_by=?, updated_at=? WHERE request_id=? AND status='pending'",
                (now, agent_id, now, request_id),
            )
            con.commit()
        return self.get_request(request_id), cursor.rowcount > 0, "acknowledged"

    def claim_request(
        self, request_id: str, *, agent_id: str | None = None
    ) -> tuple[dict[str, Any] | None, bool, str]:
        """Atomically claim a waiting request for processing (no duplicate processing)."""
        now = _now()
        with self._connect() as con:
            row = con.execute(
                "SELECT status FROM live_requests WHERE request_id=?", (request_id,)
            ).fetchone()
            if row is None:
                return None, False, "not_found"
            status = str(row["status"] or "pending")
            if status in REQUEST_TERMINAL_STATUSES:
                return self.get_request(request_id), False, "already_terminal"
            if status in {"processing", "in_progress"}:
                return self.get_request(request_id), False, "already_processing"
            cursor = con.execute(
                "UPDATE live_requests SET status='processing', processing_at=?, "
                "processing_by=?, acknowledged_at=COALESCE(acknowledged_at, ?), "
                "acknowledged_by=COALESCE(acknowledged_by, ?), updated_at=? "
                "WHERE request_id=? AND status IN ('pending','acknowledged')",
                (now, agent_id, now, agent_id, now, request_id),
            )
            con.commit()
        return self.get_request(request_id), cursor.rowcount > 0, "processing"

    def controller_claim(
        self, session_id: str, worker_id: str, *, request_id: str | None = None,
        lease_seconds: int = 120,
    ) -> tuple[dict[str, Any] | None, str | None, str]:
        """Lease one queued request under an immediate cross-process transaction."""
        now = _now()
        expires = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat(timespec="seconds").replace("+00:00", "Z")
        token = uuid.uuid4().hex + uuid.uuid4().hex
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            session = con.execute("SELECT status FROM live_sessions WHERE session_id=?", (session_id,)).fetchone()
            if session is None or session["status"] not in ("created", "running"):
                con.rollback()
                return None, None, "session_not_running"
            # Expired owners are fenced; a late completion cannot update a new lease.
            con.execute(
                "UPDATE live_requests SET status='pending', lease_token=NULL, lease_expires_at=NULL, "
                "processing_by=NULL, updated_at=? WHERE status='processing' AND lease_token IS NOT NULL "
                "AND lease_expires_at<=?", (now, now)
            )
            active = con.execute(
                "SELECT request_id FROM live_requests WHERE status='processing' AND lease_token IS NOT NULL "
                "AND lease_expires_at>? LIMIT 1", (now,)
            ).fetchone()
            if active:
                con.commit()
                return None, None, "worker_busy"
            sql = ("SELECT request_id FROM live_requests WHERE session_id=? "
                   "AND status IN ('pending','acknowledged')")
            params: list[Any] = [session_id]
            if request_id:
                sql += " AND request_id=?"
                params.append(request_id)
            sql += " ORDER BY created_at, request_id LIMIT 1"
            row = con.execute(sql, params).fetchone()
            if row is None:
                con.commit()
                return None, None, "no_pending_request"
            rid = row["request_id"]
            con.execute(
                "UPDATE live_requests SET status='processing', processing_at=?, processing_by=?, "
                "acknowledged_at=COALESCE(acknowledged_at, ?), "
                "acknowledged_by=COALESCE(acknowledged_by, ?), lease_token=?, lease_expires_at=?, "
                "attempt=attempt+1, updated_at=? WHERE request_id=?",
                (now, worker_id, now, worker_id, token, expires, now, rid),
            )
            con.commit()
        return self.get_request(rid), token, "claimed"

    def controller_update(
        self, request_id: str, lease_token: str, *, status: str | None = None,
        checkpoint: dict[str, Any] | None = None, note: str = "",
        result_ref: dict[str, Any] | None = None, lease_seconds: int = 120,
    ) -> tuple[dict[str, Any] | None, str]:
        now = _now()
        expires = (datetime.now(timezone.utc) + timedelta(seconds=lease_seconds)).isoformat(timespec="seconds").replace("+00:00", "Z")
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            row = con.execute(
                "SELECT r.*, s.status AS session_status FROM live_requests r "
                "JOIN live_sessions s ON s.session_id=r.session_id WHERE r.request_id=?", (request_id,)
            ).fetchone()
            if row is None:
                con.rollback()
                return None, "not_found"
            digest = hashlib.sha256(lease_token.encode()).hexdigest() if lease_token else ""
            if status and row["status"] == status and row["completion_token_hash"] and hmac.compare_digest(row["completion_token_hash"], digest):
                con.rollback()
                return self.get_request(request_id), "duplicate"
            if row["status"] != "processing" or not lease_token or not hmac.compare_digest(row["lease_token"] or "", lease_token) or not row["lease_expires_at"] or row["lease_expires_at"] <= now:
                con.rollback()
                return None, "lease_lost"
            if row["session_status"] in ("cancelled", "completed", "failed", "interrupted"):
                con.rollback()
                return None, "session_closed"
            if status:
                con.execute(
                    "UPDATE live_requests SET status=?, response_note=?, result_ref_json=?, "
                    "responded_at=?, completed_at=?, lease_token=NULL, lease_expires_at=NULL, completion_token_hash=?, updated_at=? "
                    "WHERE request_id=?", (status, note, _json(result_ref or {}), now, now, digest, now, request_id)
                )
            else:
                con.execute(
                    "UPDATE live_requests SET lease_expires_at=?, checkpoint_json=COALESCE(?,checkpoint_json), "
                    "updated_at=? WHERE request_id=?",
                    (expires, _json(checkpoint) if checkpoint is not None else None, now, request_id),
                )
            con.commit()
        return self.get_request(request_id), str(row["session_status"])

    def controller_cancel_or_retry(self, request_id: str, session_id: str, *, retry: bool) -> dict[str, Any] | None:
        now = _now()
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            allowed = "('failed','cancelled','rejected')" if retry else "('pending','acknowledged','processing','in_progress')"
            session_check = " AND EXISTS (SELECT 1 FROM live_sessions s WHERE s.session_id=live_requests.session_id AND s.status IN ('created','running','paused'))"
            result = con.execute(
                "UPDATE live_requests SET status=?, lease_token=NULL, lease_expires_at=NULL, "
                "processing_by=NULL, responded_at=NULL, completed_at=NULL, completion_token_hash=NULL, updated_at=? "
                f"WHERE request_id=? AND session_id=? AND status IN {allowed}" + session_check,
                ("pending" if retry else "cancelled", now, request_id, session_id),
            )
            con.commit()
        return self.get_request(request_id) if result.rowcount else None

    def cancel_session_requests(self, session_id: str) -> int:
        with self._connect() as con:
            result = con.execute(
                "UPDATE live_requests SET status='cancelled', lease_token=NULL, "
                "lease_expires_at=NULL, updated_at=? WHERE session_id=? "
                "AND status IN ('pending','acknowledged','processing','in_progress')",
                (_now(), session_id),
            )
            con.commit()
        return result.rowcount

    def list_requests(
        self,
        session_id: str,
        *,
        status: str | list[str] | None = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        clauses = ["session_id=?"]
        params: list[Any] = [session_id]
        if status:
            if isinstance(status, str):
                clauses.append("status=?")
                params.append(status)
            else:
                items = list(status)
                if items:
                    clauses.append(f"status IN ({','.join('?' for _ in items)})")
                    params.extend(items)
        with self._connect() as con:
            rows = con.execute(
                f"SELECT * FROM live_requests WHERE {' AND '.join(clauses)} "
                "ORDER BY created_at ASC, request_id ASC LIMIT ?",
                (*params, max(1, min(500, int(limit)))),
            ).fetchall()
        return [self._request_row(row) for row in rows]

    def count_requests(
        self,
        session_id: str,
        *,
        statuses: Iterable[str] | None = None,
    ) -> int:
        clauses = ["session_id=?"]
        params: list[Any] = [session_id]
        if statuses is not None:
            items = list(statuses)
            if not items:
                return 0
            clauses.append(f"status IN ({','.join('?' for _ in items)})")
            params.extend(items)
        with self._connect() as con:
            row = con.execute(
                f"SELECT COUNT(*) FROM live_requests WHERE {' AND '.join(clauses)}",
                tuple(params),
            ).fetchone()
        return int(row[0] or 0)

    # ------------------------------------------------------------------ notes
    @staticmethod
    def _note_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        data = dict(row)
        data["artifact_ref"] = _loads(data.pop("artifact_ref_json", None), {})
        return data

    def create_note(self, data: dict[str, Any]) -> dict[str, Any]:
        note_id = data.get("note_id") or f"note_{uuid.uuid4().hex[:12]}"
        with self._connect() as con:
            con.execute(
                "INSERT INTO live_notes("
                "note_id,session_id,kind,text,evidence_id,artifact_ref_json,author,created_at,event_seq"
                ") VALUES(?,?,?,?,?,?,?,?,?)",
                (
                    note_id,
                    data["session_id"],
                    data.get("kind") or "note",
                    data.get("text") or "",
                    data.get("evidence_id"),
                    _json(data.get("artifact_ref") or {}),
                    data.get("author") or "investigator",
                    data.get("created_at") or _now(),
                    data.get("event_seq"),
                ),
            )
            con.commit()
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_notes WHERE note_id=?", (note_id,)
            ).fetchone()
        return self._note_row(row)  # type: ignore[return-value]

    def list_notes(self, session_id: str, *, limit: int = 200) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT * FROM live_notes WHERE session_id=? "
                "ORDER BY created_at ASC, note_id ASC LIMIT ?",
                (session_id, max(1, min(500, int(limit)))),
            ).fetchall()
        return [self._note_row(row) for row in rows]

    # ------------------------------------------------------------------ preferences / settings
    def get_preferences(self, session_id: str) -> dict[str, Any] | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT * FROM live_preferences WHERE session_id=?", (session_id,)
            ).fetchone()
        if row is None:
            return None
        return {
            "session_id": row["session_id"],
            "mode": row["mode"],
            "preferences": _loads(row["preferences_json"], {}),
            "updated_at": row["updated_at"],
        }

    def upsert_preferences(
        self, session_id: str, mode: str, preferences: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        now = _now()
        with self._connect() as con:
            con.execute(
                "INSERT INTO live_preferences(session_id,mode,preferences_json,updated_at) "
                "VALUES(?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET "
                "mode=excluded.mode,preferences_json=excluded.preferences_json,"
                "updated_at=excluded.updated_at",
                (session_id, mode, _json(preferences or {}), now),
            )
            con.commit()
        return self.get_preferences(session_id)  # type: ignore[return-value]

    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._connect() as con:
            row = con.execute(
                "SELECT value_json FROM live_settings WHERE key=?", (key,)
            ).fetchone()
        if row is None:
            return default
        return _loads(row["value_json"], default)

    def set_setting(self, key: str, value: Any) -> None:
        with self._connect() as con:
            con.execute(
                "INSERT INTO live_settings(key,value_json,updated_at) VALUES(?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value_json=excluded.value_json,"
                "updated_at=excluded.updated_at",
                (key, _json(value), _now()),
            )
            con.commit()

    # ------------------------------------------------------------------ counts
    def session_counts(self, session_id: str) -> dict[str, int]:
        counts: dict[str, int] = {}
        with self._connect() as con:
            for key, table in (
                ("events", "live_events"),
                ("tool_executions", "live_tool_executions"),
                ("jobs", "live_jobs"),
                ("findings", "live_findings"),
                ("presentations", "live_presentations"),
                ("requests", "live_requests"),
                ("notes", "live_notes"),
            ):
                counts[key] = int(
                    con.execute(
                        f"SELECT COUNT(*) FROM {table} WHERE session_id=?", (session_id,)
                    ).fetchone()[0]
                )
            counts["active_jobs"] = int(
                con.execute(
                    "SELECT COUNT(*) FROM live_jobs WHERE session_id=? AND terminal=0",
                    (session_id,),
                ).fetchone()[0]
            )
            counts["pending_requests"] = int(
                con.execute(
                    "SELECT COUNT(*) FROM live_requests WHERE session_id=? AND status IN ('pending','in_progress')",
                    (session_id,),
                ).fetchone()[0]
            )
        return counts
