"""Shared response envelope, pagination and read-only SQLite helpers."""
from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Sequence

from ..models import TRUST_LABEL, utc_now_iso

SCHEMA_VERSION = "agent-platform-1.0"

MCP_TOOL_PROFILES = ("full", "read-only", "compact")


def normalize_tool_profile(value: str | None = None) -> str:
    raw = value if value is not None else os.environ.get(
        "DFIR_MCP_TOOL_PROFILE", "full"
    )
    normalized = str(raw or "").strip().lower().replace("_", "-")
    if normalized in {"", "full", "all", "default"}:
        return "full"
    if normalized in {"read-only", "readonly", "read"}:
        return "read-only"
    if normalized in {"compact", "agent", "light"}:
        return "compact"
    raise ValueError("DFIR_MCP_TOOL_PROFILE must be full, read-only or compact")

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def envelope(
    *,
    status: str = "ok",
    data: Any = None,
    summary: str = "",
    evidence_id: str | None = None,
    case_id: str | None = None,
    pagination: dict[str, Any] | None = None,
    completeness: str | None = "complete",
    warnings: Iterable[str] | None = None,
    provenance: dict[str, Any] | None = None,
    next_actions: Iterable[str] | None = None,
    compact: bool = False,
    fields: Sequence[str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    result: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "status": status,
        "evidence_id": evidence_id,
        "case_id": case_id,
        "data": data,
        "summary": summary,
        "pagination": pagination,
        "completeness": completeness,
        "warnings": list(dict.fromkeys(str(w) for w in (warnings or []) if str(w))),
        "provenance": provenance or {},
        "next_actions": list(next_actions or []),
        "trust": TRUST_LABEL,
    }
    result.update(extra)
    if fields:
        result["data"] = _project(result.get("data"), fields)
    if compact:
        result["data"] = _prune(result.get("data"))
    return result


def _project(value: Any, fields: Sequence[str]) -> Any:
    wanted = {str(item) for item in fields if item}
    if not wanted:
        return value
    if isinstance(value, dict):
        if any(key in wanted for key in value):
            return {key: val for key, val in value.items() if key in wanted}
        out: dict[str, Any] = {}
        for key, val in value.items():
            if isinstance(val, (dict, list)):
                projected = _project(val, wanted)
                if projected:
                    out[key] = projected
        return out
    if isinstance(value, list):
        return [_project(item, wanted) for item in value]
    return value


def _prune(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, val in value.items():
            if key=="items" and val==[]:
                out[key]=[];continue
            if val is None or val == "" or val == [] or val == {}:
                continue
            out[key] = _prune(val)
        return out
    if isinstance(value, list):
        return [_prune(item) for item in value]
    return value


def shape_output(payload: dict[str, Any], *, compact: bool = False, fields: Sequence[str] | None = None) -> dict[str, Any]:
    """Apply compact/field projection to an already-built envelope or tool payload."""
    result = dict(payload)
    if fields:
        result["data"] = _project(result.get("data"), fields)
    if compact:
        result["data"] = _prune(result.get("data"))
    return result


def paginate(
    items: Sequence[Any],
    *,
    page: int = 1,
    page_size: int = 50,
    max_page_size: int = 500,
) -> tuple[list[Any], dict[str, Any]]:
    try:
        page = max(1, int(page))
    except (TypeError, ValueError):
        page = 1
    try:
        size = max(1, min(int(max_page_size), int(page_size)))
    except (TypeError, ValueError):
        size = min(50, max_page_size)
    total = len(items)
    pages = max(1, (total + size - 1) // size)
    page = min(page, pages)
    start = (page - 1) * size
    slice_ = list(items[start : start + size])
    return slice_, {
        "page": page,
        "page_size": size,
        "total": total,
        "pages": pages,
        "has_more": page < pages,
    }


def parse_utc(value: Any) -> str | None:
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return epoch_to_utc(value)
    text = str(value).strip()
    if not text:
        return None
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, TypeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")


def epoch_to_utc(value: Any) -> str | None:
    """Convert a Unix epoch (seconds, optional fractional) to ISO-8601 UTC."""
    if value is None or value == "" or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number <= 0:
        return None
    try:
        dt = datetime.fromtimestamp(number, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


CLASSIFICATION_ORDER = {
    "direct_match": 0,
    "strong_correlation": 1,
    "weak_correlation": 2,
    "ambiguous_match": 3,
}


def classification_rank(value: Any) -> int:
    return CLASSIFICATION_ORDER.get(str(value or "").strip().lower(), 9)


def confidence_label(classification: str) -> str:
    return {
        "direct_match": "high",
        "strong_correlation": "medium_high",
        "weak_correlation": "low",
        "ambiguous_match": "indeterminate",
    }.get(classification, "unknown")


def timestamp_sort_key(value: Any) -> tuple[int, str]:
    parsed = parse_utc(value)
    return (0, parsed) if parsed else (1, "")


def normalize_status(value: Any) -> str:
    raw = str(value or "").strip().lower()
    mapping = {
        "ready": "completed",
        "complete": "completed",
        "completed": "completed",
        "done": "completed",
        "success": "completed",
        "ok": "completed",
        "indexed": "completed",
        "partial": "partial",
        "limited": "partial",
        "invalidated": "interrupted",
        "incomplete": "partial",
        "stale": "interrupted",
        "interrupted": "interrupted",
        "failed": "failed",
        "error": "failed",
        "cancelled": "cancelled",
        "canceled": "cancelled",
        "queued": "queued",
        "pending": "queued",
        "running": "running",
        "indexing": "running",
        "parsing": "running",
        "extracting": "running",
        "not_indexed": "not_started",
        "not_analyzed": "not_started",
        "empty": "completed",
    }
    return mapping.get(raw, raw or "unknown")


def severity_rank(value: Any) -> int:
    return SEVERITY_ORDER.get(str(value or "info").strip().lower(), 9)


def escape_like(value: str) -> str:
    return str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def json_loads(value: Any, default: Any = None) -> Any:
    if value is None or value == "":
        return default
    if isinstance(value, (dict, list, int, float, bool)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return default


def ro_connect(path: Path | str | None) -> sqlite3.Connection | None:
    if path is None:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    try:
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=2)
        con.row_factory = sqlite3.Row
        con.execute("PRAGMA query_only=ON")
        return con
    except sqlite3.Error:
        return None


def fetch_all(con: sqlite3.Connection | None, sql: str, params: Sequence[Any] = ()) -> list[dict[str, Any]]:
    if con is None:
        return []
    try:
        return [dict(row) for row in con.execute(sql, tuple(params)).fetchall()]
    except sqlite3.Error:
        return []


def fetch_one(con: sqlite3.Connection | None, sql: str, params: Sequence[Any] = ()) -> dict[str, Any] | None:
    rows = fetch_all(con, sql, params)
    return rows[0] if rows else None


def in_clause(values: Sequence[Any]) -> tuple[str, list[Any]]:
    items = list(values)
    if not items:
        return "()", []
    return "(" + ",".join("?" for _ in items) + ")", items


def classify_pcap(path: Path) -> bool:
    try:
        from ..pcap import MAGICS, PCAPNG_MAGIC

        with path.open("rb") as handle:
            head = handle.read(4)
    except (OSError, ImportError):
        return False
    return head in MAGICS or head in {PCAPNG_MAGIC}


def now_iso() -> str:
    return utc_now_iso()
