"""Structured investigation events, payload bounding and tool result extraction."""
from __future__ import annotations

import json
import math
from typing import Any

from ..platform.common import normalize_status
from .models import (
    EVENT_TYPES,
    JOB_STATUSES,
    TERMINAL_JOB_STATUSES,
    model_to_dict,
)

MAX_EVENT_PAYLOAD_BYTES = 32 * 1024
MAX_TOOL_ARGUMENT_BYTES = 8 * 1024
MAX_STRING_LENGTH = 2000
MAX_LIST_ITEMS = 100
MAX_DICT_KEYS = 80
MAX_DEPTH = 12

SENSITIVE_KEY_PARTS = (
    "password",
    "passwd",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "master_password",
    "credential",
    "private_key",
)
SUSPICIOUS_DISPLAY_KEYS = (
    "html",
    "innerhtml",
    "outerhtml",
    "script",
    "javascript",
    "onclick",
    "onerror",
    "onload",
)


def _is_sensitive_key(key: str) -> bool:
    lowered = str(key).strip().lower()
    if lowered.endswith("_present") or lowered.endswith("_status"):
        return False
    return any(part in lowered for part in SENSITIVE_KEY_PARTS)


def bound_text(value: Any, max_length: int = MAX_STRING_LENGTH) -> str:
    text = str(value)
    if len(text) <= max_length:
        return text
    return text[:max_length] + f"…[truncated {len(text) - max_length} chars]"


def _clean_number(value: float | int) -> float | int | None:
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        return None
    return value


def clean_value(
    value: Any,
    *,
    max_str: int = MAX_STRING_LENGTH,
    max_items: int = MAX_LIST_ITEMS,
    max_keys: int = MAX_DICT_KEYS,
    depth: int = 0,
    redact: bool = True,
) -> Any:
    """Recursively convert to JSON-safe bounded data and redact secrets."""
    if depth > MAX_DEPTH:
        return "[depth-limit]"
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return _clean_number(value)
    if isinstance(value, str):
        return bound_text(value, max_length=max_str)
    if isinstance(value, (bytes, bytearray, memoryview)):
        return f"<{len(bytes(value))} bytes>"
    try:
        from pydantic import BaseModel

        if isinstance(value, BaseModel):
            value = model_to_dict(value)
    except Exception:  # noqa: BLE001
        pass
    if hasattr(value, "isoformat"):
        try:
            return bound_text(value.isoformat(), max_length=max_str)
        except Exception:  # noqa: BLE001
            pass
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for index, (key, item) in enumerate(value.items()):
            if index >= max_keys:
                out["_more_keys"] = len(value) - max_keys
                break
            name = str(key)
            if redact and _is_sensitive_key(name):
                if isinstance(item, bool) or item is None:
                    out[name] = item
                else:
                    out[name] = "[redacted]"
                continue
            if redact and name.strip().lower() in SUSPICIOUS_DISPLAY_KEYS:
                out[name] = "[rejected-display-field]"
                continue
            out[name] = clean_value(
                item,
                max_str=max_str,
                max_items=max_items,
                max_keys=max_keys,
                depth=depth + 1,
                redact=redact,
            )
        return out
    if isinstance(value, (list, tuple, set)):
        items = list(value)
        cleaned = [
            clean_value(
                item,
                max_str=max_str,
                max_items=max_items,
                max_keys=max_keys,
                depth=depth + 1,
                redact=redact,
            )
            for item in items[:max_items]
        ]
        if len(items) > max_items:
            cleaned.append(f"…[truncated {len(items) - max_items} items]")
        return cleaned
    return bound_text(value, max_length=max_str)


def bound_payload(
    value: Any,
    *,
    max_bytes: int = MAX_EVENT_PAYLOAD_BYTES,
    max_str: int = MAX_STRING_LENGTH,
    max_items: int = MAX_LIST_ITEMS,
    max_keys: int = MAX_DICT_KEYS,
) -> Any:
    cleaned = clean_value(
        value,
        max_str=max_str,
        max_items=max_items,
        max_keys=max_keys,
    )
    try:
        encoded = json.dumps(cleaned, ensure_ascii=False, default=str).encode("utf-8")
    except Exception:  # noqa: BLE001
        return {"_bounded": True, "preview": bound_text(repr(value), max_length=max_str)}
    if len(encoded) <= max_bytes:
        return cleaned
    safe_limit = max(256, max_bytes - 256)
    preview_bytes = encoded[:safe_limit]
    while preview_bytes:
        try:
            preview = preview_bytes.decode("utf-8")
            break
        except UnicodeDecodeError:
            preview_bytes = preview_bytes[:-1]
    else:
        preview = ""
    return {
        "_bounded": True,
        "truncated": True,
        "original_bytes": len(encoded),
        "preview": preview,
    }


def compact_arguments(arguments: Any) -> dict[str, Any]:
    cleaned = clean_value(
        model_to_dict(arguments or {}),
        max_str=400,
        max_items=20,
        max_keys=30,
    )
    bounded = bound_payload(cleaned, max_bytes=MAX_TOOL_ARGUMENT_BYTES)
    if isinstance(bounded, dict):
        return bounded
    return {"value": bounded}


def sanitize_error(exc: BaseException) -> dict[str, Any]:
    code = getattr(exc, "code", None)
    message = str(exc)
    if isinstance(exc, str) or not message:
        message = exc.__class__.__name__
    try:
        payload = json.loads(message)
        if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
            error_obj = payload["error"]
            code = error_obj.get("code") or code
            message = error_obj.get("message") or message
    except (TypeError, ValueError):
        pass
    return {
        "code": str(code) if code else exc.__class__.__name__.lower(),
        "message": bound_text(message, max_length=600),
        "type": exc.__class__.__name__,
    }


def _normalize_job_status(value: Any, *, started: bool | None = None, cached: bool | None = None) -> str:
    raw = str(value or "").strip()
    if not raw:
        if cached:
            return "completed"
        return "running" if started else "queued"
    normalized = normalize_status(raw)
    if normalized == "not_started":
        return "queued"
    if normalized not in JOB_STATUSES:
        mapping = {
            "indexed": "completed",
            "ready": "completed",
            "complete": "completed",
            "not_analyzed": "queued",
            "missing_symbols": "failed",
            "unsupported_image": "failed",
            "invalid_image": "failed",
            "engine_unavailable": "failed",
            "plugin_unavailable": "failed",
            "empty": "completed",
        }
        normalized = mapping.get(normalized, mapping.get(raw.lower(), "running"))
    return normalized if normalized in JOB_STATUSES else "running"


def is_job_trigger_tool(tool_name: str) -> bool:
    """Tools that start/retry derived analysis jobs (not read-only result queries)."""
    name = str(tool_name or "").lower()
    if name in {"analysis_start", "job_retry"}:
        return True
    return name.startswith("start_") or "_start_" in name or name.endswith("_start")


def is_job_status_tool(tool_name: str) -> bool:
    name = str(tool_name or "").lower()
    return (
        "status" in name
        or name in {
            "get_file_triage",
            "job_status",
            "job_list",
            "job_cancel",
            "job_retry",
            "memory_cancel_analysis",
            "analysis_start",
        }
    )


def _infer_subsystem(tool_name: str, obj: dict[str, Any]) -> str:
    explicit = str(obj.get("subsystem") or "").strip()
    if explicit and explicit in {
        "filesystem",
        "registry",
        "event_logs",
        "browser_artifacts",
        "shellbags",
        "triage",
        "timeline",
        "memory",
        "pcap",
    }:
        return explicit
    name = tool_name.lower()
    if name.startswith("memory_") or name.startswith("correlate_process"):
        return "memory"
    if name.startswith("filesystem"):
        return "filesystem"
    if name.startswith("registry_") or name.startswith("amcache_"):
        return "registry"
    if name.startswith("evtx_"):
        return "event_logs"
    if name.startswith("browser_"):
        return "browser_artifacts"
    if name.startswith("shellbags_"):
        return "shellbags"
    if name.startswith("triage") or "file_triage" in name:
        return "triage"
    if "timeline" in name:
        return "timeline"
    if name.startswith("pcap_"):
        return "pcap"
    job_id = str(obj.get("job_id") or "")
    if ":" in job_id:
        prefix = job_id.split(":", 1)[0]
        if prefix in {
            "filesystem",
            "registry",
            "event_logs",
            "evtx",
            "browser_artifacts",
            "browser",
            "shellbags",
            "triage",
            "timeline",
            "memory",
            "pcap",
        }:
            return {
                "evtx": "event_logs",
                "browser": "browser_artifacts",
            }.get(prefix, prefix)
    return "platform"


def _progress_value(obj: dict[str, Any]) -> tuple[float | None, bool]:
    for key in ("progress_percent", "progress"):
        if key in obj and obj.get(key) is not None and not isinstance(obj.get(key), bool):
            try:
                number = float(obj[key])
            except (TypeError, ValueError):
                continue
            if math.isnan(number) or math.isinf(number):
                continue
            return round(number, 2), True
    return None, False


def _collect_job_candidates(result: Any, tool_name: str, arguments: dict[str, Any]) -> list[dict[str, Any]]:
    base_evidence = arguments.get("evidence_id")
    candidates: list[dict[str, Any]] = []

    def add_candidate(
        obj: Any,
        *,
        default_subsystem: str | None = None,
        parent_evidence: str | None = None,
        source: str = "",
    ) -> None:
        if not isinstance(obj, dict):
            return
        if obj.get("found") is False:
            return
        subsystem = default_subsystem or _infer_subsystem(tool_name, obj)
        evidence_id = obj.get("evidence_id") or parent_evidence or base_evidence
        if evidence_id is not None and not isinstance(evidence_id, str):
            evidence_id = str(evidence_id)
        native: str | None = None
        unified: str | None = None
        raw_job_id = obj.get("job_id")
        if subsystem == "filesystem" and evidence_id and (
            raw_job_id or obj.get("scan_id") or source in {"filesystem_start", "filesystem_status"}
        ):
            native = str(raw_job_id or obj.get("scan_id") or evidence_id)
            unified = f"filesystem:{evidence_id}"
        elif raw_job_id:
            text = str(raw_job_id)
            if ":" in text:
                prefix, remainder = text.split(":", 1)
                if prefix in {
                    "filesystem",
                    "registry",
                    "event_logs",
                    "evtx",
                    "browser_artifacts",
                    "browser",
                    "shellbags",
                    "triage",
                    "timeline",
                    "memory",
                    "pcap",
                }:
                    unified = text
                    native = remainder
                    subsystem = {
                        "evtx": "event_logs",
                        "browser": "browser_artifacts",
                    }.get(prefix, prefix)
                else:
                    native = text
                    unified = f"{subsystem}:{text}" if subsystem != "platform" else text
            else:
                native = text
                unified = f"{subsystem}:{text}" if subsystem != "platform" else text
        elif obj.get("hive_id"):
            native = str(obj["hive_id"])
            subsystem = "registry"
            unified = f"registry:{native}"
        elif obj.get("log_id"):
            native = str(obj["log_id"])
            subsystem = "event_logs"
            unified = f"evtx:{native}"
        elif obj.get("artifact_id") and subsystem == "browser_artifacts":
            native = str(obj["artifact_id"])
            unified = f"browser:{native}"
        elif subsystem == "filesystem" and evidence_id and (
            obj.get("scan_id") or source in {"filesystem_start", "filesystem_status"}
        ):
            native = str(obj.get("scan_id") or obj.get("job_id") or evidence_id)
            unified = f"filesystem:{evidence_id}"
        elif subsystem in {"shellbags", "timeline"} and evidence_id:
            native = str(evidence_id)
            unified = f"{subsystem}:{evidence_id}"
        if not unified:
            return
        status_raw = obj.get("status")
        if status_raw is None:
            status_raw = obj.get("state")
        if status_raw is None:
            status_raw = obj.get("job_status") or obj.get("analysis_status")
        if isinstance(status_raw, dict):
            status_raw = (
                status_raw.get("status")
                or status_raw.get("state")
                or status_raw.get("analysis_status")
            )
        started = obj.get("started") if isinstance(obj.get("started"), bool) else None
        cached = obj.get("cached") if isinstance(obj.get("cached"), bool) else None
        if (
            status_raw in (None, "")
            and not is_job_trigger_tool(tool_name)
            and not cached
            and not started
        ):
            return
        status = _normalize_job_status(status_raw, started=started, cached=cached)
        progress, progress_available = _progress_value(obj)
        if not progress_available:
            index_obj = obj.get("index")
            if isinstance(index_obj, dict):
                progress, progress_available = _progress_value(index_obj)
        created = obj.get("created_at") or obj.get("started_at")
        started_at = obj.get("started_at") or created
        completed_at = obj.get("completed_at") or obj.get("finished_at")
        error_code = obj.get("error_code")
        error_message = obj.get("error_message") or obj.get("error")
        warnings = obj.get("warnings") if isinstance(obj.get("warnings"), list) else []
        candidates.append(
            {
                "job_id": unified,
                "native_id": native or str(unified),
                "subsystem": subsystem,
                "evidence_id": evidence_id,
                "status": status,
                "raw_status": status_raw,
                "progress": progress,
                "progress_available": progress_available,
                "created_at": created,
                "started_at": started_at,
                "completed_at": completed_at,
                "warnings": [bound_text(w, max_length=300) for w in warnings[:20]],
                "errors": (
                    [{"code": error_code, "message": bound_text(error_message, max_length=400)}]
                    if error_code or error_message
                    else []
                ),
                "cached": bool(cached),
                "terminal": status in TERMINAL_JOB_STATUSES,
                "tool": tool_name,
            }
        )

    if not isinstance(result, dict):
        return candidates
    if "job" in result:
        add_candidate(result.get("job"), default_subsystem=_infer_subsystem(tool_name, result))
    for key in ("hive", "log", "artifact", "state", "index"):
        nested = result.get(key)
        if isinstance(nested, dict):
            add_candidate(nested, default_subsystem=_infer_subsystem(tool_name, result))
    for key in ("jobs",):
        nested = result.get(key)
        if isinstance(nested, list):
            for item in nested[:100]:
                add_candidate(item)
    data = result.get("data")
    if isinstance(data, dict):
        for key in ("jobs", "started"):
            nested = data.get(key)
            if isinstance(nested, list):
                for item in nested[:100]:
                    if not isinstance(item, dict):
                        continue
                    sub_result = item.get("result") if isinstance(item.get("result"), dict) else None
                    parent_ev = item.get("evidence_id") or base_evidence
                    merged = dict(item)
                    if isinstance(item.get("job"), dict):
                        merged.update(item["job"])
                    if sub_result:
                        for sub_key in ("job", "state", "hive", "log", "artifact", "index"):
                            if isinstance(sub_result.get(sub_key), dict):
                                merged.setdefault(sub_key, sub_result[sub_key])
                        merged.setdefault("status", sub_result.get("status"))
                    add_candidate(
                        merged,
                        default_subsystem=merged.get("subsystem"),
                        parent_evidence=parent_ev,
                        source="analysis_start_item",
                    )
                    if sub_result:
                        add_candidate(
                            sub_result.get("job"),
                            default_subsystem=merged.get("subsystem"),
                            parent_evidence=parent_ev,
                            source="analysis_start_nested_job",
                        )
        for key in ("job", "hive", "log", "artifact", "state", "index"):
            nested = data.get(key)
            if isinstance(nested, dict):
                add_candidate(nested, parent_evidence=data.get("evidence_id") or base_evidence)
        nested_result = data.get("result")
        if isinstance(nested_result, dict):
            for key in ("job", "hive", "log", "artifact", "state", "index"):
                nested = nested_result.get(key)
                if isinstance(nested, dict):
                    add_candidate(nested, parent_evidence=data.get("evidence_id") or base_evidence)
            add_candidate(
                nested_result,
                parent_evidence=data.get("evidence_id") or base_evidence,
                source="data_result",
            )
    # Top-level job-like dicts.
    add_candidate(result, parent_evidence=base_evidence, source=f"{tool_name}_top")
    return candidates


def extract_job_refs(
    tool_name: str, arguments: dict[str, Any], result: Any
) -> list[dict[str, Any]]:
    raw = _collect_job_candidates(result, tool_name, arguments or {})
    merged: dict[str, dict[str, Any]] = {}
    rank = {"queued": 0, "running": 1, "completed": 3, "partial": 3, "failed": 3, "cancelled": 3, "interrupted": 3}
    for item in raw:
        key = item["job_id"]
        existing = merged.get(key)
        if existing is None:
            merged[key] = item
            continue
        # Prefer terminal/more informative snapshots.
        if rank.get(item["status"], 1) >= rank.get(existing.get("status", "running"), 1):
            merged_info = {**existing, **{k: v for k, v in item.items() if v not in (None, [], {})}}
            merged[key] = merged_info
        else:
            for field in ("progress", "progress_available", "created_at", "started_at", "completed_at", "evidence_id", "native_id"):
                if existing.get(field) in (None, False) and item.get(field) not in (None, False):
                    existing[field] = item[field]
        merged[key]["terminal"] = merged[key]["status"] in TERMINAL_JOB_STATUSES
    return list(merged.values())


def summarize_tool_result(result: Any) -> dict[str, Any]:
    """Compact tool result summary for activity feed; never stores raw bulk output."""
    if not isinstance(result, dict):
        return bound_payload({"value": result}, max_bytes=MAX_TOOL_ARGUMENT_BYTES)
    summary: dict[str, Any] = {
        "keys": list(result.keys())[:30],
    }
    for key in (
        "status",
        "summary",
        "evidence_id",
        "case_id",
        "completeness",
        "job_id",
        "scan_id",
        "hive_id",
        "log_id",
        "artifact_id",
        "started",
        "cached",
        "note",
        "trust",
    ):
        if key in result and result[key] is not None:
            summary[key] = result[key]
    for key in ("warnings", "next_actions"):
        if isinstance(result.get(key), list):
            summary[key] = result[key][:10]
    if isinstance(result.get("error"), dict):
        summary["error"] = result["error"]
    if isinstance(result.get("job"), dict):
        job = result["job"]
        summary["job"] = {
            k: job.get(k)
            for k in (
                "job_id",
                "status",
                "phase",
                "evidence_id",
                "progress_percent",
                "completed_plugins",
                "total_plugins",
                "error_code",
                "error_message",
                "created_at",
                "started_at",
                "completed_at",
            )
            if job.get(k) is not None
        }
        if isinstance(job.get("executions"), list):
            summary["job"]["execution_count"] = len(job["executions"])
    if isinstance(result.get("items"), list):
        summary["items_count"] = len(result["items"])
        if result["items"] and isinstance(result["items"][0], dict):
            summary["item_keys"] = list(result["items"][0].keys())[:20]
    data = result.get("data")
    if isinstance(data, dict):
        data_summary: dict[str, Any] = {"keys": list(data.keys())[:30]}
        for key in (
            "total",
            "page",
            "page_size",
            "has_more",
            "complete",
            "overall_status",
            "started_job_ids",
            "cached_count",
            "error_count",
            "missing_inputs",
            "truncated",
        ):
            if key in data and not isinstance(data[key], (list, dict)):
                data_summary[key] = data[key]
            elif key in data and isinstance(data[key], list) and len(data[key]) <= 20:
                data_summary[key] = data[key]
        for key in ("counts", "pagination", "counts_by_status", "summary"):
            if isinstance(data.get(key), dict):
                data_summary[key] = data[key]
        for key in ("items", "jobs", "workflows", "steps", "started", "presentations"):
            if isinstance(data.get(key), list):
                data_summary[f"{key}_count"] = len(data[key])
        if isinstance(data.get("job"), dict):
            data_summary["job"] = {
                k: data["job"].get(k)
                for k in ("job_id", "status", "progress", "phase", "evidence_id")
                if data["job"].get(k) is not None
            }
        summary["data"] = data_summary
    elif data is not None and not isinstance(data, list):
        summary["data"] = data
    if isinstance(result.get("result"), dict):
        summary["result"] = summarize_tool_result(result["result"])
    return bound_payload(summary, max_bytes=MAX_EVENT_PAYLOAD_BYTES)


def extract_result_refs(
    tool_name: str, arguments: dict[str, Any], result: Any
) -> dict[str, Any]:
    arguments = arguments or {}
    jobs = extract_job_refs(tool_name, arguments, result)
    evidence_ids: list[str] = []
    case_ids: list[str] = []

    def add_unique(target: list[str], value: Any) -> None:
        if value is None or value == "":
            return
        text = str(value)
        if text not in target:
            target.append(text)

    def collect_ids(value: Any, depth: int = 0) -> None:
        if depth > 4:
            return
        if isinstance(value, dict):
            if value.get("evidence_id"):
                add_unique(evidence_ids, value["evidence_id"])
            if value.get("case_id"):
                add_unique(case_ids, value["case_id"])
            for key in (
                "job",
                "data",
                "result",
                "evidence",
                "scope",
                "jobs",
                "started",
                "items",
            ):
                if key in value:
                    collect_ids(value[key], depth + 1)
        elif isinstance(value, list) and value:
            for item in value[:20]:
                collect_ids(item, depth + 1)

    add_unique(evidence_ids, arguments.get("evidence_id"))
    add_unique(case_ids, arguments.get("case_id"))
    for job in jobs:
        add_unique(evidence_ids, job.get("evidence_id"))
    collect_ids(result)

    summary = summarize_tool_result(result)
    warnings: list[str] = []
    if isinstance(result, dict):
        if isinstance(result.get("warnings"), list):
            warnings.extend(str(w) for w in result["warnings"][:20])
        data = result.get("data")
        if isinstance(data, dict) and isinstance(data.get("warnings"), list):
            warnings.extend(str(w) for w in data["warnings"][:20])
        if result.get("status") == "blocked" and result.get("reason"):
            warnings.append(str(result["reason"]))

    result_status = "ready"
    visible_status = ""
    if isinstance(result, dict):
        visible_status = str(result.get("status") or "").lower()
        data_status = ""
        if isinstance(result.get("data"), dict):
            data_status = str(result["data"].get("status") or "").lower()
        completeness = str(result.get("completeness") or "").lower()
        if visible_status in {"failed", "error"} or data_status in {"failed", "error"}:
            result_status = "failed"
        elif visible_status in {"blocked", "needs_input", "not_supported"}:
            result_status = visible_status
        elif (
            visible_status == "partial"
            or completeness == "partial"
            or (isinstance(result.get("completeness"), str) and result.get("completeness") == "partial")
        ):
            result_status = "partial"
        elif (
            is_job_trigger_tool(tool_name)
            and any(job["status"] in {"queued", "running"} for job in jobs)
            and not any(job["status"] in TERMINAL_JOB_STATUSES for job in jobs)
        ):
            # A start tool returned a job reference, not completed analysis.
            result_status = "background_job_started"
        elif jobs and all(job["status"] in {"cancelled", "failed"} for job in jobs):
            result_status = "failed"
        elif result.get("error") and not result.get("data"):
            result_status = "failed"
    elif jobs:
        result_status = "ready"

    operation_status = visible_status or (
        "background_job_started" if result_status == "background_job_started" else result_status
    )
    if jobs and any(job["status"] in {"queued", "running"} for job in jobs) and result_status != "background_job_started":
        operation_status = "background_job_running"

    evidence_id = evidence_ids[0] if evidence_ids else None
    case_id = case_ids[0] if case_ids else None
    artifact_refs: list[dict[str, Any]] = []
    if evidence_id:
        artifact_refs.append({"kind": "evidence", "evidence_id": evidence_id, "case_id": case_id})
    if isinstance(result, dict):
        entry_id = arguments.get("entry_id") or result.get("entry_id")
        if evidence_id and entry_id is not None:
            try:
                artifact_refs.append(
                    {
                        "kind": "filesystem_entry" if tool_name.startswith("filesystem") else "artifact",
                        "evidence_id": evidence_id,
                        "entry_id": int(entry_id),
                    }
                )
            except (TypeError, ValueError):
                pass
        if isinstance(result.get("job"), dict) and result["job"].get("job_id"):
            job_obj = result["job"]
            subsystem = _infer_subsystem(tool_name, result)
            kind = {
                "triage": "triage_job",
                "memory": "memory_process",
            }.get(subsystem, "unknown")
            if subsystem == "triage":
                artifact_refs.append(
                    {
                        "kind": kind,
                        "evidence_id": evidence_id,
                        "job_id": str(job_obj["job_id"]),
                    }
                )

    return {
        "jobs": jobs,
        "evidence_ids": evidence_ids[:20],
        "case_ids": case_ids[:10],
        "evidence_id": evidence_id,
        "case_id": case_id,
        "result_status": result_status,
        "operation_status": operation_status,
        "summary": summary.get("summary") or summary.get("note") or None,
        "counts": summary.get("data", {}).get("counts") if isinstance(summary.get("data"), dict) else None,
        "warnings": [bound_text(w, max_length=400) for w in list(dict.fromkeys(warnings))[:20]],
        "result_summary": summary,
        "artifact_refs": artifact_refs[:20],
    }


def sse_frame(event: dict[str, Any], *, event_name: str = "investigation", retry_ms: int = 1500) -> str:
    payload = json.dumps(event, ensure_ascii=False, default=str)
    event_id = str(event.get("event_id") or "")
    return (
        f"id: {event_id}\n"
        f"event: {event_name}\n"
        f"retry: {retry_ms}\n"
        f"data: {payload}\n\n"
    )
