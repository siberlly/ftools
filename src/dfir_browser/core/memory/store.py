"""SQLite store for memory evidence, jobs, plugin executions and results."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Iterator

from .filters import (
    classify_address_scope,
    normalize_network_filters,
    normalize_process_filters,
    normalize_timestamp,
)
from .models import (
    ACTIVE_JOB_STATUSES,
    COMPLETENESS_COMPLETE,
    COMPLETENESS_FAILED,
    COMPLETENESS_NO_RECORDS,
    COMPLETENESS_PARTIAL,
    COMPLETENESS_UNKNOWN,
    MEMORY_SCHEMA_VERSION,
    ParsedRecord,
)

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS memory_evidence (
  evidence_id TEXT PRIMARY KEY,
  source_path TEXT NOT NULL,
  filename TEXT,
  extension TEXT,
  evidence_kind TEXT NOT NULL DEFAULT 'memory',
  memory_format TEXT,
  format_supported INTEGER NOT NULL DEFAULT 0,
  magic_hex TEXT,
  os_hint TEXT,
  source_sha256 TEXT,
  source_size INTEGER,
  source_mtime_ns INTEGER,
  case_id TEXT,
  volatility_version TEXT,
  symbol_identity TEXT,
  provenance_json TEXT,
  updated_at TEXT
);

CREATE TABLE IF NOT EXISTS memory_jobs (
  job_id TEXT PRIMARY KEY,
  evidence_id TEXT NOT NULL,
  status TEXT NOT NULL,
  phase TEXT NOT NULL,
  plugins_json TEXT NOT NULL,
  params_json TEXT NOT NULL,
  source_sha256 TEXT,
  volatility_version TEXT,
  symbol_identity TEXT,
  job_cache_key TEXT,
  progress_percent REAL NOT NULL DEFAULT 0,
  progress_mode TEXT NOT NULL DEFAULT 'determinate',
  stage TEXT,
  last_activity_at TEXT,
  current_pid INTEGER,
  resource_usage_json TEXT,
  parser_version TEXT,
  total_plugins INTEGER NOT NULL DEFAULT 0,
  completed_plugins INTEGER NOT NULL DEFAULT 0,
  failed_plugins INTEGER NOT NULL DEFAULT 0,
  current_plugin TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  error_code TEXT,
  error_message TEXT,
  warnings_json TEXT,
  created_at TEXT,
  started_at TEXT,
  completed_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_memory_jobs_evidence
  ON memory_jobs(evidence_id, created_at);
CREATE INDEX IF NOT EXISTS idx_memory_jobs_cache
  ON memory_jobs(evidence_id, job_cache_key);

CREATE TABLE IF NOT EXISTS memory_plugin_executions (
  execution_id TEXT PRIMARY KEY,
  job_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  plugin_id TEXT NOT NULL,
  plugin_name TEXT NOT NULL,
  status TEXT NOT NULL,
  phase TEXT NOT NULL DEFAULT 'queued',
  params_json TEXT NOT NULL DEFAULT '{}',
  cache_key TEXT,
  command_json TEXT,
  exit_code INTEGER,
  duration_ms REAL,
  rows_seen INTEGER NOT NULL DEFAULT 0,
  rows_stored INTEGER NOT NULL DEFAULT 0,
  truncated INTEGER NOT NULL DEFAULT 0,
  warnings_json TEXT,
  completeness TEXT,
  completeness_cause TEXT,
  result_diagnostics_json TEXT,
  error_code TEXT,
  error_message TEXT,
  stdout_excerpt TEXT,
  stderr_excerpt TEXT,
  volatility_version TEXT,
  symbol_identity TEXT,
  started_at TEXT,
  completed_at TEXT,
  cached INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_memory_exec_job
  ON memory_plugin_executions(job_id);

CREATE TABLE IF NOT EXISTS memory_processes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  execution_id TEXT NOT NULL,
  plugin_id TEXT NOT NULL,
  record_index INTEGER NOT NULL,
  process_key TEXT NOT NULL,
  pid INTEGER,
  ppid INTEGER,
  image_name TEXT,
  offset TEXT,
  threads INTEGER,
  handles INTEGER,
  session_id INTEGER,
  wow64 INTEGER,
  create_time TEXT,
  exit_time TEXT,
  create_time_utc TEXT,
  exit_time_utc TEXT,
  cmdline TEXT,
  path TEXT,
  audit_text TEXT,
  tree_depth INTEGER NOT NULL DEFAULT 0,
  parent_pid INTEGER,
  parent_offset TEXT,
  parent_process_key TEXT,
  raw_json TEXT,
  search_text TEXT,
  UNIQUE(execution_id, record_index)
);
CREATE INDEX IF NOT EXISTS idx_memory_processes_job
  ON memory_processes(evidence_id, job_id, plugin_id);
CREATE INDEX IF NOT EXISTS idx_memory_processes_pid
  ON memory_processes(evidence_id, job_id, pid);
CREATE INDEX IF NOT EXISTS idx_memory_processes_key
  ON memory_processes(evidence_id, job_id, process_key);

CREATE TABLE IF NOT EXISTS memory_network (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  execution_id TEXT NOT NULL,
  plugin_id TEXT NOT NULL,
  record_index INTEGER NOT NULL,
  offset TEXT,
  proto TEXT,
  local_addr TEXT,
  local_port INTEGER,
  foreign_addr TEXT,
  foreign_port INTEGER,
  state TEXT,
  pid INTEGER,
  owner TEXT,
  created TEXT,
  created_utc TEXT,
  local_scope TEXT,
  foreign_scope TEXT,
  raw_json TEXT,
  search_text TEXT,
  UNIQUE(execution_id, record_index)
);
CREATE INDEX IF NOT EXISTS idx_memory_network_job
  ON memory_network(evidence_id, job_id, plugin_id);
CREATE INDEX IF NOT EXISTS idx_memory_network_pid
  ON memory_network(evidence_id, job_id, pid);

CREATE TABLE IF NOT EXISTS memory_records (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  execution_id TEXT NOT NULL,
  plugin_id TEXT NOT NULL,
  record_index INTEGER NOT NULL,
  record_type TEXT NOT NULL,
  pid INTEGER,
  process_name TEXT,
  name TEXT,
  offset TEXT,
  data_json TEXT NOT NULL,
  search_text TEXT,
  UNIQUE(execution_id, record_index)
);
CREATE INDEX IF NOT EXISTS idx_memory_records_job
  ON memory_records(evidence_id, job_id, plugin_id);
CREATE INDEX IF NOT EXISTS idx_memory_records_type
  ON memory_records(evidence_id, job_id, record_type);
CREATE INDEX IF NOT EXISTS idx_memory_records_pid
  ON memory_records(evidence_id, job_id, pid);

CREATE TABLE IF NOT EXISTS memory_findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id TEXT NOT NULL,
  evidence_id TEXT NOT NULL,
  job_id TEXT NOT NULL,
  severity TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 2,
  category TEXT NOT NULL,
  title TEXT NOT NULL,
  reason TEXT NOT NULL,
  classification TEXT NOT NULL,
  source_plugin TEXT NOT NULL,
  supporting_json TEXT NOT NULL,
  confidence TEXT NOT NULL,
  limitations TEXT NOT NULL,
  finding_key TEXT,
  matching_conditions_json TEXT,
  recommended_actions_json TEXT,
  source_plugins_json TEXT,
  created_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_memory_findings_job
  ON memory_findings(evidence_id, job_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_memory_findings_unique
  ON memory_findings(job_id, finding_id);

CREATE TABLE IF NOT EXISTS memory_provenance (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  evidence_id TEXT NOT NULL,
  job_id TEXT,
  plugin_id TEXT,
  source TEXT NOT NULL,
  sha256 TEXT,
  snapshot_sha256 TEXT,
  symbol_identity TEXT,
  volatility_version TEXT,
  command_sanitized TEXT,
  recorded_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_memory_provenance_evidence
  ON memory_provenance(evidence_id, job_id);

CREATE TABLE IF NOT EXISTS memory_filter_presets (
  name TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  filters_json TEXT NOT NULL,
  label TEXT,
  description TEXT,
  created_at TEXT,
  updated_at TEXT
);
"""

JOB_UPDATE_COLUMNS = {
    "status",
    "phase",
    "source_sha256",
    "volatility_version",
    "symbol_identity",
    "job_cache_key",
    "progress_percent",
    "progress_mode",
    "stage",
    "last_activity_at",
    "current_pid",
    "resource_usage_json",
    "parser_version",
    "total_plugins",
    "completed_plugins",
    "failed_plugins",
    "current_plugin",
    "cancel_requested",
    "error_code",
    "error_message",
    "warnings_json",
    "started_at",
    "completed_at",
}
EXEC_UPDATE_COLUMNS = {
    "status",
    "phase",
    "params_json",
    "cache_key",
    "command_json",
    "exit_code",
    "duration_ms",
    "rows_seen",
    "rows_stored",
    "truncated",
    "warnings_json",
    "completeness",
    "completeness_cause",
    "result_diagnostics_json",
    "error_code",
    "error_message",
    "stdout_excerpt",
    "stderr_excerpt",
    "volatility_version",
    "symbol_identity",
    "started_at",
    "completed_at",
    "cached",
}


def _now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _loads(value: Any, default: Any) -> Any:
    if not value:
        return default
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class MemoryStore:
    def __init__(self, database: Path | str) -> None:
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.ensure_schema()

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        connection = sqlite3.connect(str(self.database), timeout=30)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("PRAGMA synchronous=NORMAL")
            connection.execute("PRAGMA busy_timeout=10000")
            connection.execute("PRAGMA foreign_keys=ON")
            with connection:
                yield connection
        finally:
            connection.close()

    def ensure_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(SCHEMA_SQL)
            # Idempotent additive migrations for earlier development databases.
            def _ensure_columns(table: str, definitions: dict[str, str]) -> None:
                existing = {
                    str(row[1])
                    for row in connection.execute(f"PRAGMA table_info({table})")
                }
                for column, definition in definitions.items():
                    if column not in existing:
                        connection.execute(
                            f"ALTER TABLE {table} ADD COLUMN {column} {definition}"
                        )

            _ensure_columns(
                "memory_plugin_executions",
                {
                    "cached": "INTEGER NOT NULL DEFAULT 0",
                    "completeness": "TEXT",
                    "completeness_cause": "TEXT",
                    "result_diagnostics_json": "TEXT",
                },
            )
            _ensure_columns(
                "memory_jobs",
                {
                    "job_cache_key": "TEXT",
                    "progress_mode": "TEXT NOT NULL DEFAULT 'determinate'",
                    "stage": "TEXT",
                    "last_activity_at": "TEXT",
                    "current_pid": "INTEGER",
                    "resource_usage_json": "TEXT",
                    "parser_version": "TEXT",
                },
            )
            _ensure_columns(
                "memory_processes",
                {
                    "create_time_utc": "TEXT",
                    "exit_time_utc": "TEXT",
                },
            )
            _ensure_columns(
                "memory_network",
                {
                    "created_utc": "TEXT",
                    "local_scope": "TEXT",
                    "foreign_scope": "TEXT",
                },
            )
            _ensure_columns(
                "memory_findings",
                {
                    "finding_key": "TEXT",
                    "matching_conditions_json": "TEXT",
                    "recommended_actions_json": "TEXT",
                    "source_plugins_json": "TEXT",
                },
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_memory_findings_key "
                "ON memory_findings(evidence_id, finding_key)"
            )
            self._backfill_derived_columns(connection)
            connection.execute(f"PRAGMA user_version={MEMORY_SCHEMA_VERSION}")

    def _backfill_derived_columns(self, connection: sqlite3.Connection) -> None:
        process_rows = connection.execute(
            "SELECT id, create_time, exit_time FROM memory_processes "
            "WHERE (create_time_utc IS NULL AND create_time IS NOT NULL AND create_time != '') "
            "OR (exit_time_utc IS NULL AND exit_time IS NOT NULL AND exit_time != '')"
        ).fetchall()
        updates = []
        for row in process_rows:
            create_utc = normalize_timestamp(row["create_time"]) if row["create_time"] else None
            exit_utc = normalize_timestamp(row["exit_time"]) if row["exit_time"] else None
            if create_utc is not None or exit_utc is not None:
                updates.append((create_utc, exit_utc, row["id"]))
        if updates:
            connection.executemany(
                "UPDATE memory_processes SET create_time_utc=COALESCE(create_time_utc, ?), "
                "exit_time_utc=COALESCE(exit_time_utc, ?) WHERE id=?",
                updates,
            )
        network_rows = connection.execute(
            "SELECT id, created, local_addr, foreign_addr, created_utc, local_scope, foreign_scope "
            "FROM memory_network WHERE created_utc IS NULL OR local_scope IS NULL OR foreign_scope IS NULL"
        ).fetchall()
        updates = []
        for row in network_rows:
            created_utc = (
                normalize_timestamp(row["created"])
                if row["created"] and row["created_utc"] is None
                else row["created_utc"]
            )
            local_scope = (
                classify_address_scope(row["local_addr"])
                if row["local_scope"] is None
                else row["local_scope"]
            )
            foreign_scope = (
                classify_address_scope(row["foreign_addr"])
                if row["foreign_scope"] is None
                else row["foreign_scope"]
            )
            updates.append((created_utc, local_scope, foreign_scope, row["id"]))
        if updates:
            connection.executemany(
                "UPDATE memory_network SET created_utc=?, local_scope=?, foreign_scope=? WHERE id=?",
                updates,
            )
        exec_rows = connection.execute(
            "SELECT execution_id, status, rows_stored FROM memory_plugin_executions "
            "WHERE completeness IS NULL"
        ).fetchall()
        updates = []
        for row in exec_rows:
            status = str(row["status"] or "")
            rows_stored = int(row["rows_stored"] or 0)
            if status == "completed":
                completeness = COMPLETENESS_COMPLETE if rows_stored else COMPLETENESS_NO_RECORDS
            elif status == "partial":
                completeness = COMPLETENESS_PARTIAL
            elif status in {"queued", "running"}:
                completeness = COMPLETENESS_UNKNOWN
            else:
                completeness = COMPLETENESS_FAILED
            updates.append((completeness, row["execution_id"]))
        if updates:
            connection.executemany(
                "UPDATE memory_plugin_executions SET completeness=? WHERE execution_id=?",
                updates,
            )
        connection.execute(
            "UPDATE memory_jobs SET progress_mode='determinate' "
            "WHERE progress_mode IS NULL OR progress_mode=''"
        )

    # ------------------------------------------------------------------ evidence
    def upsert_evidence(self, data: dict[str, Any]) -> None:
        columns = (
            "evidence_id",
            "source_path",
            "filename",
            "extension",
            "evidence_kind",
            "memory_format",
            "format_supported",
            "magic_hex",
            "os_hint",
            "source_sha256",
            "source_size",
            "source_mtime_ns",
            "case_id",
            "volatility_version",
            "symbol_identity",
            "provenance_json",
            "updated_at",
        )
        record = dict(data)
        record.setdefault("evidence_kind", "memory")
        record["format_supported"] = 1 if record.get("format_supported") else 0
        record["provenance_json"] = _json(record.get("provenance") or {})
        record["updated_at"] = record.get("updated_at") or _now()
        values = [record.get(column) for column in columns]
        with self._connect() as connection:
            connection.execute(
                f"INSERT OR REPLACE INTO memory_evidence ({', '.join(columns)}) "
                f"VALUES ({', '.join('?' for _ in columns)})",
                values,
            )

    def get_evidence(self, evidence_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM memory_evidence WHERE evidence_id = ?",
                (evidence_id,),
            ).fetchone()
        return self._evidence_row(row) if row else None

    @staticmethod
    def _evidence_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["format_supported"] = bool(data.get("format_supported"))
        data["provenance"] = _loads(data.pop("provenance_json", None), {})
        return data

    # ------------------------------------------------------------------ jobs
    def create_job(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO memory_jobs(
                  job_id, evidence_id, status, phase, plugins_json, params_json,
                  source_sha256, volatility_version, symbol_identity,
                  job_cache_key, progress_percent, progress_mode, stage,
                  last_activity_at, current_pid, resource_usage_json,
                  parser_version, total_plugins, completed_plugins,
                  failed_plugins, current_plugin, cancel_requested,
                  error_code, error_message, warnings_json, created_at,
                  started_at, completed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    data["job_id"],
                    data["evidence_id"],
                    data.get("status", "queued"),
                    data.get("phase", "queued"),
                    _json(data.get("plugins") or []),
                    _json(data.get("params") or {}),
                    data.get("source_sha256"),
                    data.get("volatility_version"),
                    data.get("symbol_identity"),
                    data.get("job_cache_key"),
                    float(data.get("progress_percent") or 0),
                    data.get("progress_mode") or "determinate",
                    data.get("stage"),
                    data.get("last_activity_at"),
                    data.get("current_pid"),
                    _json(data.get("resource_usage") or {}),
                    data.get("parser_version"),
                    int(data.get("total_plugins") or 0),
                    int(data.get("completed_plugins") or 0),
                    int(data.get("failed_plugins") or 0),
                    data.get("current_plugin"),
                    1 if data.get("cancel_requested") else 0,
                    data.get("error_code"),
                    data.get("error_message"),
                    _json(data.get("warnings") or []),
                    data.get("created_at") or _now(),
                    data.get("started_at"),
                    data.get("completed_at"),
                ),
            )
        job = self.get_job(data["job_id"])
        assert job is not None
        return job

    def update_job(self, job_id: str, **fields: Any) -> None:
        updates: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            column = key
            if key == "plugins":
                column, value = "plugins_json", _json(value)
            elif key == "params":
                column, value = "params_json", _json(value)
            elif key == "warnings":
                column, value = "warnings_json", _json(value)
            elif key == "resource_usage":
                column, value = "resource_usage_json", _json(value)
            if column not in JOB_UPDATE_COLUMNS:
                continue
            if column == "cancel_requested":
                value = 1 if value else 0
            updates.append(f"{column} = ?")
            values.append(value)
        if not updates:
            return
        values.append(job_id)
        with self._connect() as connection:
            connection.execute(
                f"UPDATE memory_jobs SET {', '.join(updates)} WHERE job_id = ?",
                values,
            )

    @staticmethod
    def _job_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["plugins"] = _loads(data.pop("plugins_json", None), [])
        data["params"] = _loads(data.pop("params_json", None), {})
        data["warnings"] = _loads(data.pop("warnings_json", None), [])
        data["resource_usage"] = _loads(data.pop("resource_usage_json", None), {})
        data["cancel_requested"] = bool(data.get("cancel_requested"))
        data["progress_percent"] = float(data.get("progress_percent") or 0)
        data["progress_mode"] = str(data.get("progress_mode") or "determinate")
        return data

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT j.*, (
                     SELECT COUNT(*) FROM memory_plugin_executions e
                     WHERE e.job_id = j.job_id
                   ) AS execution_count
                   FROM memory_jobs j WHERE j.job_id = ?""",
                (job_id,),
            ).fetchone()
        return self._job_row(row) if row else None

    def latest_job(
        self, evidence_id: str, statuses: Iterable[str] | None = None
    ) -> dict[str, Any] | None:
        query = "SELECT j.*, 0 AS execution_count FROM memory_jobs j WHERE j.evidence_id = ?"
        params: list[Any] = [evidence_id]
        if statuses is not None:
            items = list(statuses)
            if not items:
                return None
            query += f" AND j.status IN ({', '.join('?' for _ in items)})"
            params.extend(items)
        query += " ORDER BY j.created_at DESC, j.rowid DESC LIMIT 1"
        with self._connect() as connection:
            row = connection.execute(query, params).fetchone()
        return self._job_row(row) if row else None

    def list_jobs(
        self, evidence_id: str, *, statuses: Iterable[str] | None = None, limit: int = 200
    ) -> list[dict[str, Any]]:
        query = "SELECT j.*, 0 AS execution_count FROM memory_jobs j WHERE j.evidence_id = ?"
        params: list[Any] = [evidence_id]
        if statuses is not None:
            items = list(statuses)
            if not items:
                return []
            query += f" AND j.status IN ({', '.join('?' for _ in items)})"
            params.extend(items)
        query += " ORDER BY j.created_at DESC, j.rowid DESC LIMIT ?"
        params.append(max(1, min(1000, int(limit))))
        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [self._job_row(row) for row in rows]

    def list_executions_for_jobs(self, job_ids: Iterable[str]) -> list[dict[str, Any]]:
        ids = list(dict.fromkeys(str(job_id) for job_id in job_ids if job_id))
        if not ids:
            return []
        placeholders = ", ".join("?" for _ in ids)
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM memory_plugin_executions WHERE job_id IN ({placeholders}) "
                "ORDER BY rowid",
                tuple(ids),
            ).fetchall()
        return [self._execution_row(row) for row in rows]

    def find_cached_job(
        self, evidence_id: str, job_cache_key: str
    ) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """SELECT j.*, 0 AS execution_count FROM memory_jobs j
                   WHERE j.evidence_id = ? AND j.job_cache_key = ?
                     AND j.status = 'completed'
                   ORDER BY j.created_at DESC, j.rowid DESC LIMIT 1""",
                (evidence_id, job_cache_key),
            ).fetchone()
        return self._job_row(row) if row else None

    def list_active_jobs(self) -> list[dict[str, Any]]:
        placeholders = ", ".join("?" for _ in ACTIVE_JOB_STATUSES)
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM memory_jobs WHERE status IN ({placeholders}) "
                "ORDER BY created_at",
                tuple(ACTIVE_JOB_STATUSES),
            ).fetchall()
        return [self._job_row(row) for row in rows]

    def mark_interrupted_job(self, job_id: str, message: str) -> bool:
        now = _now()
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status FROM memory_jobs WHERE job_id = ?", (job_id,)
            ).fetchone()
            if row is None or row["status"] not in ACTIVE_JOB_STATUSES:
                return False
            connection.execute(
                """UPDATE memory_jobs
                   SET status = 'interrupted', phase = 'ready',
                       error_code = 'memory_interrupted',
                       error_message = ?, completed_at = ?
                   WHERE job_id = ? AND status IN ('queued', 'running')""",
                (message[:1000], now, job_id),
            )
            connection.execute(
                """UPDATE memory_plugin_executions
                   SET status = 'interrupted', phase = 'ready',
                       error_code = 'memory_interrupted',
                       error_message = ?, completed_at = ?
                   WHERE job_id = ? AND status IN ('queued', 'running')""",
                (message[:1000], now, job_id),
            )
            return True

    # ------------------------------------------------------------------ executions
    def create_execution(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO memory_plugin_executions(
                  execution_id, job_id, evidence_id, plugin_id, plugin_name,
                  status, phase, params_json, cache_key, command_json,
                  exit_code, duration_ms, rows_seen, rows_stored, truncated,
                  warnings_json, completeness, completeness_cause,
                  result_diagnostics_json, error_code, error_message,
                  stdout_excerpt, stderr_excerpt, volatility_version,
                  symbol_identity, started_at, completed_at, cached
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    data["execution_id"],
                    data["job_id"],
                    data["evidence_id"],
                    data["plugin_id"],
                    data["plugin_name"],
                    data.get("status", "queued"),
                    data.get("phase", "queued"),
                    _json(data.get("params") or {}),
                    data.get("cache_key"),
                    _json(data.get("command") or {}),
                    data.get("exit_code"),
                    data.get("duration_ms"),
                    int(data.get("rows_seen") or 0),
                    int(data.get("rows_stored") or 0),
                    1 if data.get("truncated") else 0,
                    _json(data.get("warnings") or []),
                    data.get("completeness"),
                    data.get("completeness_cause"),
                    _json(data.get("result_diagnostics") or {}),
                    data.get("error_code"),
                    data.get("error_message"),
                    data.get("stdout_excerpt"),
                    data.get("stderr_excerpt"),
                    data.get("volatility_version"),
                    data.get("symbol_identity"),
                    data.get("started_at"),
                    data.get("completed_at"),
                    1 if data.get("cached") else 0,
                ),
            )
        execution = self.get_execution(data["execution_id"])
        assert execution is not None
        return execution

    def update_execution(self, execution_id: str, **fields: Any) -> None:
        updates: list[str] = []
        values: list[Any] = []
        for key, value in fields.items():
            column = key
            if key == "params":
                column, value = "params_json", _json(value)
            elif key == "command":
                column, value = "command_json", _json(value)
            elif key == "warnings":
                column, value = "warnings_json", _json(value)
            elif key == "result_diagnostics":
                column, value = "result_diagnostics_json", _json(value)
            if column not in EXEC_UPDATE_COLUMNS:
                continue
            if column in {"truncated", "cached"}:
                value = 1 if value else 0
            updates.append(f"{column} = ?")
            values.append(value)
        if not updates:
            return
        values.append(execution_id)
        with self._connect() as connection:
            connection.execute(
                f"UPDATE memory_plugin_executions SET {', '.join(updates)} "
                "WHERE execution_id = ?",
                values,
            )

    @staticmethod
    def _execution_row(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        data["params"] = _loads(data.pop("params_json", None), {})
        data["command"] = _loads(data.pop("command_json", None), {})
        data["warnings"] = _loads(data.pop("warnings_json", None), [])
        data["result_diagnostics"] = _loads(
            data.pop("result_diagnostics_json", None), {}
        )
        data["truncated"] = bool(data.get("truncated"))
        data["cached"] = bool(data.get("cached"))
        if data.get("completeness") is None:
            data["completeness"] = (
                COMPLETENESS_COMPLETE
                if data.get("status") == "completed" and int(data.get("rows_stored") or 0) > 0
                else COMPLETENESS_NO_RECORDS
                if data.get("status") == "completed"
                else COMPLETENESS_FAILED
                if data.get("status") not in {"queued", "running"}
                else COMPLETENESS_UNKNOWN
            )
        return data

    def get_execution(self, execution_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM memory_plugin_executions WHERE execution_id = ?",
                (execution_id,),
            ).fetchone()
        return self._execution_row(row) if row else None

    def list_executions(self, job_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM memory_plugin_executions WHERE job_id = ? "
                "ORDER BY rowid",
                (job_id,),
            ).fetchall()
        return [self._execution_row(row) for row in rows]

    # ------------------------------------------------------------------ records
    def replace_execution_records(
        self,
        *,
        evidence_id: str,
        job_id: str,
        execution_id: str,
        plugin_id: str,
        records: list[ParsedRecord],
    ) -> int:
        process_rows: list[tuple[Any, ...]] = []
        network_rows: list[tuple[Any, ...]] = []
        generic_rows: list[tuple[Any, ...]] = []
        for record in records:
            raw_json = _json(record.raw) if record.raw else None
            if record.record_type == "process":
                process_key = record.process_key or f"record:{record.record_index}"
                fields = record.fields
                process_rows.append(
                    (
                        evidence_id,
                        job_id,
                        execution_id,
                        plugin_id,
                        record.record_index,
                        process_key,
                        record.pid,
                        record.ppid,
                        record.image_name or record.process_name,
                        record.offset,
                        fields.get("threads"),
                        fields.get("handles"),
                        fields.get("session_id"),
                        1
                        if fields.get("wow64")
                        else (0 if fields.get("wow64") is False else None),
                        fields.get("create_time"),
                        fields.get("exit_time"),
                        normalize_timestamp(fields.get("create_time")),
                        normalize_timestamp(fields.get("exit_time")),
                        fields.get("cmdline"),
                        fields.get("path"),
                        fields.get("audit"),
                        record.tree_depth,
                        record.parent_pid,
                        record.parent_offset,
                        record.parent_process_key,
                        raw_json,
                        record.search_text,
                    )
                )
            elif record.record_type == "network":
                fields = record.fields
                network_rows.append(
                    (
                        evidence_id,
                        job_id,
                        execution_id,
                        plugin_id,
                        record.record_index,
                        fields.get("offset"),
                        fields.get("proto"),
                        fields.get("local_addr"),
                        fields.get("local_port"),
                        fields.get("foreign_addr"),
                        fields.get("foreign_port"),
                        fields.get("state"),
                        record.pid,
                        fields.get("owner"),
                        fields.get("created"),
                        normalize_timestamp(fields.get("created")),
                        classify_address_scope(fields.get("local_addr")),
                        classify_address_scope(fields.get("foreign_addr")),
                        raw_json,
                        record.search_text,
                    )
                )
            else:
                data = record.fields
                generic_rows.append(
                    (
                        evidence_id,
                        job_id,
                        execution_id,
                        plugin_id,
                        record.record_index,
                        record.record_type,
                        record.pid,
                        record.process_name,
                        record.name,
                        record.offset,
                        _json(data),
                        record.search_text,
                    )
                )
        with self._connect() as connection:
            connection.execute(
                "DELETE FROM memory_processes WHERE execution_id = ?", (execution_id,)
            )
            connection.execute(
                "DELETE FROM memory_network WHERE execution_id = ?", (execution_id,)
            )
            connection.execute(
                "DELETE FROM memory_records WHERE execution_id = ?", (execution_id,)
            )
            if process_rows:
                connection.executemany(
                    """INSERT INTO memory_processes(
                      evidence_id, job_id, execution_id, plugin_id, record_index,
                      process_key, pid, ppid, image_name, offset, threads, handles,
                      session_id, wow64, create_time, exit_time, create_time_utc,
                      exit_time_utc, cmdline, path, audit_text, tree_depth,
                      parent_pid, parent_offset, parent_process_key, raw_json,
                      search_text
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    process_rows,
                )
            if network_rows:
                connection.executemany(
                    """INSERT INTO memory_network(
                      evidence_id, job_id, execution_id, plugin_id, record_index,
                      offset, proto, local_addr, local_port, foreign_addr,
                      foreign_port, state, pid, owner, created, created_utc,
                      local_scope, foreign_scope, raw_json, search_text
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    network_rows,
                )
            if generic_rows:
                connection.executemany(
                    """INSERT INTO memory_records(
                      evidence_id, job_id, execution_id, plugin_id, record_index,
                      record_type, pid, process_name, name, offset, data_json,
                      search_text
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    generic_rows,
                )
        return len(process_rows) + len(network_rows) + len(generic_rows)

    @staticmethod
    def _finding_key(finding: dict[str, Any]) -> str:
        explicit = finding.get("finding_key") or finding.get("logical_key")
        if explicit:
            return str(explicit)
        supporting = finding.get("supporting") or finding.get("supporting_records") or []
        normalized = json.dumps(supporting, sort_keys=True, ensure_ascii=False, default=str)
        raw = f"{finding.get('category')}:{finding.get('source_plugin')}:{normalized}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def replace_findings(
        self, *, evidence_id: str, job_id: str, findings: list[dict[str, Any]]
    ) -> None:
        with self._connect() as connection:
            connection.execute("DELETE FROM memory_findings WHERE job_id = ?", (job_id,))
            for finding in findings:
                connection.execute(
                    """INSERT OR IGNORE INTO memory_findings(
                      finding_id, evidence_id, job_id, severity, priority,
                      category, title, reason, classification, source_plugin,
                      supporting_json, confidence, limitations, finding_key,
                      matching_conditions_json, recommended_actions_json,
                      source_plugins_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                    (
                        finding["finding_id"],
                        evidence_id,
                        job_id,
                        finding["severity"],
                        int(finding.get("priority") or 2),
                        finding["category"],
                        finding["title"],
                        finding["reason"],
                        finding["classification"],
                        finding["source_plugin"],
                        _json(finding.get("supporting") or finding.get("supporting_records") or []),
                        finding["confidence"],
                        finding["limitations"],
                        self._finding_key(finding),
                        _json(finding.get("matching_conditions") or []),
                        _json(finding.get("recommended_investigation_actions") or []),
                        _json(finding.get("source_plugins") or [finding["source_plugin"]]),
                        finding.get("created_at") or _now(),
                    ),
                )

    def add_provenance(self, data: dict[str, Any]) -> None:
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO memory_provenance(
                  evidence_id, job_id, plugin_id, source, sha256, snapshot_sha256,
                  symbol_identity, volatility_version, command_sanitized, recorded_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    data["evidence_id"],
                    data.get("job_id"),
                    data.get("plugin_id"),
                    data["source"],
                    data.get("sha256"),
                    data.get("snapshot_sha256"),
                    data.get("symbol_identity"),
                    data.get("volatility_version"),
                    data.get("command_sanitized"),
                    data.get("recorded_at") or _now(),
                ),
            )

    def list_provenance(
        self, evidence_id: str, job_id: str | None = None
    ) -> list[dict[str, Any]]:
        query = "SELECT * FROM memory_provenance WHERE evidence_id = ?"
        params: list[Any] = [evidence_id]
        if job_id:
            query += " AND job_id = ?"
            params.append(job_id)
        query += " ORDER BY id DESC LIMIT 100"
        with self._connect() as connection:
            rows = connection.execute(query, params).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------ queries
    @staticmethod
    def _page(page: int, page_size: int) -> tuple[int, int]:
        return max(0, (int(page) - 1) * int(page_size)), int(page_size)

    @staticmethod
    def _scope_clause(
        evidence_id: str,
        *,
        job_id: str | None = None,
        job_ids: Iterable[str] | None = None,
        execution_ids: Iterable[str] | None = None,
        has_execution_id: bool = True,
    ) -> tuple[str, list[Any]]:
        clauses = ["evidence_id = ?"]
        params: list[Any] = [evidence_id]
        if execution_ids is not None and has_execution_id:
            ids = list(dict.fromkeys(str(item) for item in execution_ids if item))
            if not ids:
                clauses.append("0 = 1")
            else:
                clauses.append(f"execution_id IN ({', '.join('?' for _ in ids)})")
                params.extend(ids)
        elif job_ids is not None:
            ids = list(dict.fromkeys(str(item) for item in job_ids if item))
            if not ids:
                clauses.append("0 = 1")
            else:
                clauses.append(f"job_id IN ({', '.join('?' for _ in ids)})")
                params.extend(ids)
        elif job_id:
            clauses.append("job_id = ?")
            params.append(str(job_id))
        return " AND ".join(clauses), params

    @staticmethod
    def _process_row(row: sqlite3.Row, *, include_raw: bool = False) -> dict[str, Any]:
        data = dict(row)
        if not include_raw:
            data.pop("raw_json", None)
        else:
            data["raw"] = _loads(data.pop("raw_json", None), {})
        return data

    def query_processes(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        execution_ids: Iterable[str] | None = None,
        plugin_ids: Iterable[str] | None = None,
        filters: dict[str, Any] | None = None,
        query: str | None = None,
        pid: int | None = None,
        sort: str = "pid",
        sort_dir: str = "asc",
        page: int = 1,
        page_size: int = 100,
    ) -> dict[str, Any]:
        where, params = self._scope_clause(
            evidence_id, job_id=job_id, execution_ids=execution_ids
        )
        normalized = normalize_process_filters(filters)
        if plugin_ids:
            ids = list(plugin_ids)
            where += f" AND plugin_id IN ({', '.join('?' for _ in ids)})"
            params.extend(ids)
        pids = normalized.get("pids")
        if pids:
            where += f" AND pid IN ({', '.join('?' for _ in pids)})"
            params.extend(pids)
        elif pid is not None:
            where += " AND pid = ?"
            params.append(int(pid))
        process_names = normalized.get("process_names")
        if process_names:
            where += (
                " AND LOWER(COALESCE(image_name,'')) IN ("
                + ", ".join("?" for _ in process_names)
                + ")"
            )
            params.extend(name.casefold() for name in process_names)
        effective_query = normalized.get("query") or query
        if effective_query:
            pattern = f"%{escape_like(effective_query)}%"
            where += (
                " AND (image_name LIKE ? ESCAPE '\\' OR cmdline LIKE ? ESCAPE '\\' "
                "OR path LIKE ? ESCAPE '\\' OR search_text LIKE ? ESCAPE '\\' "
                "OR process_key LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern] * 5)
        if normalized.get("time_from"):
            where += " AND COALESCE(create_time_utc, create_time) >= ?"
            params.append(normalized["time_from"])
        if normalized.get("time_to"):
            where += " AND COALESCE(create_time_utc, create_time) <= ?"
            params.append(normalized["time_to"])
        if normalized.get("exited") is True:
            where += " AND exit_time IS NOT NULL AND exit_time != ''"
        elif normalized.get("exited") is False:
            where += " AND (exit_time IS NULL OR exit_time = '')"
        effective_sort = str(normalized.get("sort") or sort)
        effective_dir = str(normalized.get("sort_dir") or sort_dir)
        sorts = {
            "pid": "pid",
            "ppid": "ppid",
            "image_name": "image_name",
            "offset": "offset",
            "create_time": "create_time",
            "exit_time": "exit_time",
            "session_id": "session_id",
            "threads": "threads",
            "handles": "handles",
        }
        order_column = sorts.get(effective_sort, "pid")
        order_dir = "DESC" if effective_dir.lower() == "desc" else "ASC"
        offset, limit = self._page(page, page_size)
        with self._connect() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM memory_processes WHERE {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                f"SELECT * FROM memory_processes WHERE {where} "
                f"ORDER BY {order_column} {order_dir}, id ASC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        total_int = int(total)
        return {
            "items": [self._process_row(row) for row in rows],
            "total": total_int,
            "page": int(page),
            "page_size": int(page_size),
            "total_pages": (total_int + int(page_size) - 1) // int(page_size)
            if page_size
            else 0,
            "has_more": offset + len(rows) < total_int,
        }

    def list_all_processes(
        self,
        evidence_id: str,
        job_id: str | None = None,
        plugin_id: str = "",
        *,
        execution_ids: Iterable[str] | None = None,
        limit: int = 5_000,
    ) -> list[dict[str, Any]]:
        where, params = self._scope_clause(
            evidence_id, job_id=job_id, execution_ids=execution_ids
        )
        if plugin_id:
            where += " AND plugin_id = ?"
            params.append(plugin_id)
        with self._connect() as connection:
            rows = connection.execute(
                f"""SELECT * FROM memory_processes
                   WHERE {where} ORDER BY record_index ASC LIMIT ?""",
                (*params, int(limit)),
            ).fetchall()
        return [self._process_row(row) for row in rows]

    def find_process(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        execution_ids: Iterable[str] | None = None,
        process_key: str | None = None,
        pid: int | None = None,
        offset: str | None = None,
        plugin_ids: Iterable[str] | None = None,
    ) -> tuple[dict[str, Any] | None, int]:
        where, params = self._scope_clause(
            evidence_id, job_id=job_id, execution_ids=execution_ids
        )
        if plugin_ids:
            ids = list(plugin_ids)
            where += f" AND plugin_id IN ({', '.join('?' for _ in ids)})"
            params.extend(ids)
        if process_key:
            where += " AND process_key = ?"
            params.append(str(process_key))
        else:
            if pid is None:
                return None, 0
            where += " AND pid = ?"
            params.append(int(pid))
            if offset:
                where += " AND offset = ?"
                params.append(str(offset))
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM memory_processes WHERE {where} "
                "ORDER BY CASE plugin_id WHEN 'windows.pslist' THEN 0 "
                "WHEN 'windows.pstree' THEN 1 ELSE 2 END, id ASC",
                params,
            ).fetchall()
        if not rows:
            return None, 0
        first = self._process_row(rows[0], include_raw=True)
        return first, len(rows)

    def query_network(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        execution_ids: Iterable[str] | None = None,
        filters: dict[str, Any] | None = None,
        query: str | None = None,
        proto: str | None = None,
        pid: int | None = None,
        sort: str = "pid",
        sort_dir: str = "asc",
        page: int = 1,
        page_size: int = 100,
    ) -> dict[str, Any]:
        where, params = self._scope_clause(
            evidence_id, job_id=job_id, execution_ids=execution_ids
        )
        normalized = normalize_network_filters(filters)
        pids = normalized.get("pids")
        if pids:
            where += f" AND pid IN ({', '.join('?' for _ in pids)})"
            params.extend(pids)
        elif pid is not None:
            where += " AND pid = ?"
            params.append(int(pid))
        protocols = normalized.get("protocols")
        if not protocols and proto:
            protocols = [proto]
        if protocols:
            where += (
                " AND UPPER(COALESCE(proto,'')) IN ("
                + ", ".join("?" for _ in protocols)
                + ")"
            )
            params.extend(item.upper() for item in protocols)
        owners = normalized.get("owners")
        if owners:
            where += (
                " AND LOWER(COALESCE(owner,'')) IN ("
                + ", ".join("?" for _ in owners)
                + ")"
            )
            params.extend(item.casefold() for item in owners)
        states = normalized.get("states")
        if states:
            where += (
                " AND UPPER(COALESCE(state,'')) IN ("
                + ", ".join("?" for _ in states)
                + ")"
            )
            params.extend(item.upper() for item in states)
        excluded = normalized.get("excluded_states")
        if excluded:
            where += (
                " AND UPPER(COALESCE(state,'')) NOT IN ("
                + ", ".join("?" for _ in excluded)
                + ")"
            )
            params.extend(item.upper() for item in excluded)
        if normalized.get("local_addr"):
            where += " AND local_addr = ?"
            params.append(normalized["local_addr"])
        if normalized.get("foreign_addr"):
            where += " AND foreign_addr = ?"
            params.append(normalized["foreign_addr"])
        if normalized.get("local_port") is not None:
            where += " AND local_port = ?"
            params.append(int(normalized["local_port"]))
        if normalized.get("foreign_port") is not None:
            where += " AND foreign_port = ?"
            params.append(int(normalized["foreign_port"]))
        if normalized.get("time_from"):
            where += " AND created_utc IS NOT NULL AND created_utc >= ?"
            params.append(normalized["time_from"])
        if normalized.get("time_to"):
            where += " AND created_utc IS NOT NULL AND created_utc <= ?"
            params.append(normalized["time_to"])
        if normalized.get("address_scope"):
            where += " AND foreign_scope = ?"
            params.append(normalized["address_scope"])
        if normalized.get("local_address_scope"):
            where += " AND local_scope = ?"
            params.append(normalized["local_address_scope"])
        effective_query = normalized.get("query") or query
        if effective_query:
            pattern = f"%{escape_like(effective_query)}%"
            where += (
                " AND (local_addr LIKE ? ESCAPE '\\' OR foreign_addr LIKE ? ESCAPE '\\' "
                "OR owner LIKE ? ESCAPE '\\' OR state LIKE ? ESCAPE '\\' "
                "OR search_text LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern] * 5)
        effective_sort = str(normalized.get("sort") or sort)
        effective_dir = str(normalized.get("sort_dir") or sort_dir)
        sorts = {
            "pid": "pid",
            "proto": "proto",
            "local_port": "local_port",
            "foreign_port": "foreign_port",
            "state": "state",
            "created": "created",
            "local_addr": "local_addr",
            "foreign_addr": "foreign_addr",
        }
        order_column = sorts.get(effective_sort, "pid")
        order_dir = "DESC" if effective_dir.lower() == "desc" else "ASC"
        offset, limit = self._page(page, page_size)
        with self._connect() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM memory_network WHERE {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                f"SELECT * FROM memory_network WHERE {where} "
                f"ORDER BY {order_column} {order_dir}, id ASC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["raw"] = _loads(item.pop("raw_json", None), {})
            item["local_address_scope"] = item.get("local_scope")
            item["remote_address_scope"] = item.get("foreign_scope")
            items.append(item)
        total_int = int(total)
        return {
            "items": items,
            "total": total_int,
            "page": int(page),
            "page_size": int(page_size),
            "total_pages": (total_int + int(page_size) - 1) // int(page_size)
            if page_size
            else 0,
            "has_more": offset + len(rows) < total_int,
        }

    def query_records(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        execution_ids: Iterable[str] | None = None,
        plugin_id: str | None = None,
        record_type: str | None = None,
        pid: int | None = None,
        query: str | None = None,
        page: int = 1,
        page_size: int = 100,
    ) -> dict[str, Any]:
        where, params = self._scope_clause(
            evidence_id, job_id=job_id, execution_ids=execution_ids
        )
        if plugin_id:
            where += " AND plugin_id = ?"
            params.append(plugin_id)
        if record_type:
            where += " AND record_type = ?"
            params.append(record_type)
        if pid is not None:
            where += " AND pid = ?"
            params.append(int(pid))
        if query:
            pattern = f"%{escape_like(query)}%"
            where += (
                " AND (process_name LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\' "
                "OR search_text LIKE ? ESCAPE '\\' OR data_json LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern] * 4)
        offset, limit = self._page(page, page_size)
        with self._connect() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM memory_records WHERE {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                f"SELECT * FROM memory_records WHERE {where} "
                "ORDER BY record_index ASC, id ASC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            data = _loads(item.pop("data_json", None), {})
            item["data"] = data
            items.append(item)
        total_int = int(total)
        return {
            "items": items,
            "total": total_int,
            "page": int(page),
            "page_size": int(page_size),
            "total_pages": (total_int + int(page_size) - 1) // int(page_size)
            if page_size
            else 0,
            "has_more": offset + len(rows) < total_int,
        }

    def related_records(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        execution_ids: Iterable[str] | None = None,
        plugin_id: str,
        pid: int | None,
        limit: int = 200,
    ) -> list[dict[str, Any]]:
        if pid is None:
            return []
        where, params = self._scope_clause(
            evidence_id, job_id=job_id, execution_ids=execution_ids
        )
        where += " AND plugin_id = ? AND pid = ?"
        params.extend([plugin_id, int(pid)])
        with self._connect() as connection:
            rows = connection.execute(
                f"""SELECT * FROM memory_records WHERE {where}
                   ORDER BY record_index ASC LIMIT ?""",
                (*params, int(limit)),
            ).fetchall()
        items = []
        for row in rows:
            item = dict(row)
            item["data"] = _loads(item.pop("data_json", None), {})
            items.append(item)
        return items

    @staticmethod
    def _finding_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["supporting"] = _loads(item.pop("supporting_json", None), [])
        item["supporting_evidence"] = item["supporting"]
        item["finding_key"] = item.get("finding_key")
        item["matching_conditions"] = _loads(
            item.pop("matching_conditions_json", None), []
        )
        item["recommended_investigation_actions"] = _loads(
            item.pop("recommended_actions_json", None), []
        )
        item["source_plugins"] = _loads(item.pop("source_plugins_json", None), [])
        return item

    def list_findings(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        job_ids: Iterable[str] | None = None,
        query: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        page: int = 1,
        page_size: int = 100,
    ) -> dict[str, Any]:
        where, params = self._scope_clause(
            evidence_id,
            job_id=job_id,
            job_ids=job_ids,
            has_execution_id=False,
        )
        if severity:
            wanted = [s.strip().lower() for s in str(severity).split(",") if s.strip()]
            where += f" AND LOWER(severity) IN ({', '.join('?' for _ in wanted)})"
            params.extend(wanted)
        if category:
            where += " AND category = ?"
            params.append(category)
        if query:
            pattern = f"%{escape_like(query)}%"
            where += (
                " AND (title LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' "
                "OR category LIKE ? ESCAPE '\\' OR supporting_json LIKE ? ESCAPE '\\')"
            )
            params.extend([pattern] * 4)
        offset, limit = self._page(page, page_size)
        with self._connect() as connection:
            total = connection.execute(
                f"SELECT COUNT(*) FROM memory_findings WHERE {where}", params
            ).fetchone()[0]
            rows = connection.execute(
                f"SELECT * FROM memory_findings WHERE {where} "
                "ORDER BY priority ASC, id ASC LIMIT ? OFFSET ?",
                [*params, limit, offset],
            ).fetchall()
        items = [self._finding_row(row) for row in rows]
        total_int = int(total)
        return {
            "items": items,
            "total": total_int,
            "page": int(page),
            "page_size": int(page_size),
            "total_pages": (total_int + int(page_size) - 1) // int(page_size)
            if page_size
            else 0,
            "has_more": offset + len(rows) < total_int,
        }

    def list_findings_for_jobs(
        self,
        evidence_id: str,
        job_ids: Iterable[str],
        *,
        limit: int = 10_000,
    ) -> list[dict[str, Any]]:
        where, params = self._scope_clause(
            evidence_id, job_ids=job_ids, has_execution_id=False
        )
        with self._connect() as connection:
            rows = connection.execute(
                f"SELECT * FROM memory_findings WHERE {where} "
                "ORDER BY priority ASC, id ASC LIMIT ?",
                (*params, max(1, int(limit))),
            ).fetchall()
        return [self._finding_row(row) for row in rows]

    def record_counts(
        self,
        evidence_id: str,
        job_id: str | None = None,
        *,
        execution_ids: Iterable[str] | None = None,
        job_ids: Iterable[str] | None = None,
    ) -> dict[str, Any]:
        record_where, record_params = self._scope_clause(
            evidence_id, job_id=job_id, job_ids=job_ids, execution_ids=execution_ids
        )
        finding_where, finding_params = self._scope_clause(
            evidence_id,
            job_id=job_id,
            job_ids=job_ids,
            execution_ids=execution_ids,
            has_execution_id=False,
        )
        with self._connect() as connection:
            processes = connection.execute(
                f"""SELECT plugin_id, COUNT(*) AS count FROM memory_processes
                   WHERE {record_where} GROUP BY plugin_id""",
                record_params,
            ).fetchall()
            network = connection.execute(
                f"SELECT COUNT(*) FROM memory_network WHERE {record_where}",
                record_params,
            ).fetchone()[0]
            generic = connection.execute(
                f"""SELECT record_type, COUNT(*) AS count FROM memory_records
                   WHERE {record_where} GROUP BY record_type""",
                record_params,
            ).fetchall()
            findings = connection.execute(
                f"SELECT COUNT(*) FROM memory_findings WHERE {finding_where}",
                finding_params,
            ).fetchone()[0]
        return {
            "processes": {str(row["plugin_id"]): int(row["count"]) for row in processes},
            "network": int(network),
            "records": {
                str(row["record_type"]): int(row["count"]) for row in generic
            },
            "findings": int(findings),
        }

    # ------------------------------------------------------------------ presets
    def save_preset(
        self,
        name: str,
        kind: str,
        filters: dict[str, Any],
        *,
        label: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        now = _now()
        with self._connect() as connection:
            existing = connection.execute(
                "SELECT created_at FROM memory_filter_presets WHERE name = ?", (name,)
            ).fetchone()
            connection.execute(
                """INSERT OR REPLACE INTO memory_filter_presets(
                   name, kind, filters_json, label, description, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    name,
                    kind,
                    _json(filters),
                    label,
                    description,
                    existing["created_at"] if existing else now,
                    now,
                ),
            )
        return self.get_preset(name)  # type: ignore[return-value]

    def get_preset(self, name: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM memory_filter_presets WHERE name = ?", (name,)
            ).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["filters"] = _loads(data.pop("filters_json", None), {})
        data["source"] = "custom"
        return data

    def list_presets(self) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM memory_filter_presets ORDER BY name LIMIT 200"
            ).fetchall()
        items = []
        for row in rows:
            data = dict(row)
            data["filters"] = _loads(data.pop("filters_json", None), {})
            data["source"] = "custom"
            items.append(data)
        return items

    def delete_preset(self, name: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "DELETE FROM memory_filter_presets WHERE name = ?", (name,)
            )
            return cursor.rowcount > 0
