"""Compact MCP response shaping for memory tools.

Detailed historical responses remain available with ``detailed=True``; default
tool output omits stdout excerpts, repeated execution metadata and full plugin
catalog/schema payloads.
"""
from __future__ import annotations

from typing import Any

_RECORD_DROP_KEYS = {
    "id",
    "evidence_id",
    "job_id",
    "execution_id",
    "plugin_id",
    "search_text",
    "raw",
    "raw_json",
    "create_time_utc",
    "exit_time_utc",
    "audit_text",
    "data_json",
}

_EXECUTION_COMPACT_KEYS = (
    "execution_id",
    "plugin_id",
    "plugin_name",
    "status",
    "phase",
    "params",
    "rows_seen",
    "rows_stored",
    "truncated",
    "completeness",
    "completeness_cause",
    "duration_ms",
    "warnings",
    "error_code",
    "error_message",
    "started_at",
    "completed_at",
    "cached",
)

_JOB_COMPACT_KEYS = (
    "job_id",
    "evidence_id",
    "status",
    "phase",
    "stage",
    "progress_percent",
    "progress_mode",
    "current_plugin",
    "current_pid",
    "completed_plugins",
    "total_plugins",
    "failed_plugins",
    "cancel_requested",
    "error_code",
    "error_message",
    "created_at",
    "started_at",
    "completed_at",
    "last_activity_at",
    "plugins",
)


def select_fields(payload: dict[str, Any], fields: list[str] | None) -> dict[str, Any]:
    if not fields:
        return payload
    selected: dict[str, Any] = {}
    for raw_path in fields:
        path = str(raw_path or "").strip()
        if not path:
            continue
        parts = path.split(".")
        current: Any = payload
        found = True
        for part in parts:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                found = False
                break
        if not found:
            continue
        target = selected
        for part in parts[:-1]:
            target = target.setdefault(part, {})
            if not isinstance(target, dict):
                break
        if isinstance(target, dict):
            target[parts[-1]] = current
    selected.setdefault("trust", payload.get("trust"))
    return selected


def compact_execution(item: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key in _EXECUTION_COMPACT_KEYS:
        if key not in item:
            continue
        value = item.get(key)
        if key in {"params", "warnings"} and not value:
            continue
        if key == "cached" and not value:
            continue
        out[key] = value
    if not out.get("plugin_name") and "plugin_name" in out:
        out.pop("plugin_name", None)
    out["artifact_ref"] = {
        "kind": "memory_execution",
        "execution_id": item.get("execution_id"),
        "plugin_id": item.get("plugin_id"),
        "job_id": item.get("job_id"),
    }
    return out


def compact_job(job: dict[str, Any] | None) -> dict[str, Any] | None:
    if job is None:
        return None
    out = {key: job.get(key) for key in _JOB_COMPACT_KEYS if job.get(key) is not None}
    out.setdefault("status", job.get("status"))
    out["warnings_count"] = len(job.get("warnings") or [])
    if job.get("warnings"):
        out["warnings"] = list(job.get("warnings") or [])[:10]
    return out


def compact_progress_info(info: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(info, dict):
        return None
    return {
        key: info.get(key)
        for key in (
            "status",
            "running",
            "queued",
            "waiting",
            "terminal",
            "stage",
            "current_plugin",
            "completed_plugins",
            "total_plugins",
            "progress_mode",
            "progress_available",
            "progress_percent",
            "elapsed_seconds",
            "queued_wait_seconds",
            "last_activity_at",
            "process_pid",
            "process_alive",
            "resource_usage",
            "cancellation_requested",
            "cancellation_status",
            "warning_count",
        )
        if key in info
    }


def compact_record_item(item: dict[str, Any], *, plugin_id: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {}
    source_plugin = plugin_id or item.get("plugin_id")
    for key, value in item.items():
        if key in _RECORD_DROP_KEYS:
            continue
        out[key] = value
    if "process_key" in out and out["process_key"]:
        out["artifact_id"] = out["process_key"]
    elif source_plugin is not None:
        record_index = item.get("record_index")
        if record_index is not None:
            out["artifact_id"] = f"memory:{source_plugin}:record:{record_index}"
            out["record_index"] = record_index
    return out


def compact_finding_item(item: dict[str, Any]) -> dict[str, Any]:
    out = dict(item)
    out.pop("id", None)
    if "supporting_evidence" not in out and "supporting" in out:
        out["supporting_evidence"]=out["supporting"]
    out.pop("supporting",None)
    out.pop("recommended_investigation_actions",None)
    out.pop("recommended_actions",None)
    out.pop("supporting_json", None)
    out.pop("matching_conditions_json", None)
    out.pop("recommended_actions_json", None)
    out.pop("source_plugins_json", None)
    out.pop("finding_key", None) if False else None
    return out


def _pagination(payload: dict[str, Any]) -> dict[str, Any]:
    total = int(payload.get("total") or 0)
    page = int(payload.get("page") or 1)
    page_size = int(payload.get("page_size") or 0)
    total_pages = int(payload.get("total_pages") or (0 if page_size == 0 else (total + page_size - 1) // page_size))
    has_more = bool(payload.get("has_more", bool(page_size and page * page_size < total)))
    return {
        "page": page,
        "page_size": page_size,
        "total": total,
        "total_pages": total_pages,
        "has_more": has_more,
    }


def compact_inspect(
    payload: dict[str, Any], *, summary_only: bool = False
) -> dict[str, Any]:
    evidence = payload.get("evidence") or {}
    memory = payload.get("memory") or {}
    image = memory.get("image") or {}
    engine = memory.get("engine") or {}
    symbols = memory.get("symbols") or {}
    latest_job = memory.get("latest_job") or {}
    effective = payload.get("effective_analysis") or memory.get("effective_analysis") or {}
    plugins = memory.get("plugins") or []
    plugin_catalog = {
        "total": len(plugins),
        "available": sum(1 for item in plugins if item.get("available")),
        "execution_allowed": sum(1 for item in plugins if item.get("execution_allowed")),
        "default_plugins": list(memory.get("default_plugins") or []),
        "describe_with": "memory_describe_plugin",
        "list_with": "memory_list_plugins",
        "note": "Full plugin catalog and parameter schemas are excluded from memory_inspect; use memory_describe_plugin or memory_engine_status.",
    }
    effective_compact = {
        "scope": effective.get("scope"),
        "analysis_status": effective.get("analysis_status") or payload.get("analysis_status"),
        "effective_status": effective.get("effective_status") or payload.get("effective_status"),
        "latest_job_status": effective.get("latest_job_status") or payload.get("latest_job_status"),
        "stale": bool(effective.get("stale")),
        "stale_reason": effective.get("stale_reason"),
        "effective_job_ids": effective.get("effective_job_ids") or [],
        "effective_execution_ids": effective.get("effective_execution_ids") or [],
        "plugin_ids": sorted((effective.get("plugin_coverage") or {}).keys()),
        "plugin_count": len(effective.get("plugin_coverage") or {}),
        "excluded_job_count": len(effective.get("excluded_jobs") or []),
    }
    base: dict[str, Any] = {
        "trust": payload.get("trust"),
        "evidence_id": evidence.get("evidence_id"),
        "case_id": evidence.get("case_id"),
        "filename": evidence.get("filename"),
        "source_sha256": evidence.get("source_sha256"),
        "source_size": evidence.get("source_size"),
        "analysis_status": payload.get("analysis_status"),
        "latest_job_status": payload.get("latest_job_status"),
        "effective_status": payload.get("effective_status"),
        "memory": {
            "analysis_supported":memory.get("analysis_supported"),
            "analysis_blocked_reason":memory.get("analysis_blocked_reason"),
            "image": {
                "format": image.get("format"),
                "format_label": image.get("format_label"),
                "supported": image.get("supported"),
                "os_hint": image.get("os_hint"),
                "magic_hex": image.get("magic_hex"),
            },
            "engine": {
                "available": engine.get("available"),
                "version": engine.get("version"),
                "version_supported": engine.get("version_supported"),
                "error": engine.get("error"),
                "resolved_executable": engine.get("resolved_executable"),
                "resolution_source": engine.get("resolution_source"),
                "command": engine.get("command"),
            },
            "symbols": {
                key: symbols.get(key)
                for key in (
                    "offline",
                    "auto_download_enabled",
                    "auto_download_source",
                    "auto_download_target",
                    "file_count",
                    "total_bytes",
                    "symbol_identity",
                    "warning",
                    "auto_download_note",
                    "import_hint",
                )
                if key in symbols
            },
            "plugin_catalog": plugin_catalog,
            "latest_job": compact_job(latest_job) if latest_job else None,
            "effective_analysis": effective_compact,
        },
        "effective_analysis": effective_compact,
        "warnings": list(payload.get("warnings") or []),
        "limitations": list(memory.get("limitations") or [])[:10],
        "next_actions": ["memory_describe_plugin", "memory_engine_status", "memory_start_analysis"]
        if payload.get("analysis_status") in {"not_analyzed", None}
        else ["memory_job_status", "memory_list_processes", "memory_list_findings"],
    }
    if memory.get("analysis_supported") is False:
        base["next_actions"]=["memory_list_plugins","memory_engine_status"]
    if summary_only:
        return {
            "trust": payload.get("trust"),
            "evidence_id": evidence.get("evidence_id"),
            "analysis_status": payload.get("analysis_status"),
            "latest_job_status": payload.get("latest_job_status"),
            "effective_status": payload.get("effective_status"),
            "stale": bool(effective.get("stale")),
            "memory_format": image.get("format"),
            "engine_available": engine.get("available"),
            "engine_version": engine.get("version"),
            "symbols_offline": symbols.get("offline"),
            "effective_job_ids": effective.get("effective_job_ids") or [],
            "warning_count": len(payload.get("warnings") or []),
        }
    return base


def compact_job_status(
    payload: dict[str, Any], *, summary_only: bool = False
) -> dict[str, Any]:
    job = payload.get("job") or {}
    executions = payload.get("executions") or []
    progress = compact_progress_info(payload.get("progress_info"))
    out: dict[str, Any] = {
        "trust": payload.get("trust"),
        "job": compact_job(job),
        "progress_info": progress,
        "elapsed_seconds": payload.get("elapsed_seconds"),
        "execution_status_summary": payload.get("execution_status_summary")
        or _execution_counts(executions),
        "execution_count": len(executions),
        "limitations": payload.get("limitations") or [],
    }
    if not summary_only:
        out["executions"] = [compact_execution(item) for item in executions]
    out["raw_diagnostics_tool"] = "memory_job_diagnostics"
    out["pagination"] = {
        "page": 1,
        "page_size": len(executions),
        "total": len(executions),
        "total_pages": 1,
        "has_more": False,
    }
    out["total_count"] = len(executions)
    out["has_more"] = False
    return out


def _execution_counts(executions: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in executions:
        key = str(item.get("status") or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts


def _provenance_from(payload: dict[str, Any]) -> dict[str, Any]:
    execution = payload.get("execution") if isinstance(payload.get("execution"), dict) else None
    return {
        "effective_analysis": bool(payload.get("effective_job_ids")),
        "job_id": payload.get("job_id"),
        "job_ids": payload.get("effective_job_ids") or [],
        "execution_ids": payload.get("effective_execution_ids") or [],
        "plugin_id": payload.get("plugin_id"),
        "execution_completeness": execution.get("completeness") if execution else None,
        "execution_completeness_cause": execution.get("completeness_cause") if execution else None,
    }


def compact_query_results(
    payload: dict[str, Any], *, summary_only: bool = False
) -> dict[str, Any]:
    plugin_id = payload.get("plugin_id")
    executions = payload.get("executions") or []
    if not executions and isinstance(payload.get("execution"), dict):
        executions = [payload["execution"]]
    execution = payload.get("execution") if isinstance(payload.get("execution"), dict) else (
        executions[0] if executions else None
    )
    items = payload.get("items") or []
    compact_items = (
        []
        if summary_only
        else [compact_record_item(item, plugin_id=plugin_id) for item in items]
    )
    pagination = _pagination(payload)
    out: dict[str, Any] = {
        "trust": payload.get("trust"),
        "evidence_id": payload.get("evidence_id"),
        "analysis_status": payload.get("analysis_status"),
        "plugin_id": plugin_id,
        "items": compact_items,
        "total_count": int(payload.get("total") or 0),
        "total": int(payload.get("total") or 0),
        "page": int(payload.get("page") or 1),
        "page_size": int(payload.get("page_size") or 0),
        "total_pages": pagination["total_pages"],
        "has_more": pagination["has_more"],
        "pagination": pagination,
        "provenance": _provenance_from(payload),
        "warnings": payload.get("warnings") or [],
        "limitations": (payload.get("limitations") or [])[:5],
    }
    if execution is not None:
        out["execution"] = compact_execution(execution)
    if len(executions) > 1:
        out["executions"] = [compact_execution(item) for item in executions]
    if plugin_id is None:
        out["counts"] = payload.get("counts") or {}
        out["plugin_coverage"] = payload.get("plugin_coverage") or {}
        out["executions"] = [compact_execution(item) for item in executions]
        out["raw_diagnostics_tool"] = "memory_job_diagnostics"
    else:
        out["raw_diagnostics_tool"] = "memory_job_diagnostics"
    return out


def compact_list_response(
    payload: dict[str, Any], kind: str, *, summary_only: bool = False
) -> dict[str, Any]:
    items = payload.get("items") or []
    pagination = _pagination(payload)
    base_keys = (
        "trust",
        "evidence_id",
        "job_id",
        "analysis_status",
        "plugin_id",
        "effective_job_ids",
        "effective_execution_ids",
        "effective_roles",
        "finding_job_ids",
        "filters",
        "preset",
        "wow64_note",
        "address_scope_fields",
        "address_scope_note",
        "counts_by_severity",
        "warnings",
        "limitations",
    )
    out: dict[str, Any] = {
        key: payload.get(key)
        for key in base_keys
        if key in payload and payload.get(key) is not None
    }
    out.update(
        {
            "items": []
            if summary_only
            else [
                compact_finding_item(item)
                if kind == "findings"
                else compact_record_item(item, plugin_id=payload.get("plugin_id"))
                for item in items
            ],
            "total": int(payload.get("total") or 0),
            "total_count": int(payload.get("total") or 0),
            "page": int(payload.get("page") or 1),
            "page_size": int(payload.get("page_size") or 0),
            "total_pages": pagination["total_pages"],
            "has_more": pagination["has_more"],
            "pagination": pagination,
        }
    )
    if kind=="processes":
        keep={"artifact_id","process_key","pid","ppid","image_name","offset","create_time","exit_time","created_time","path","cmdline_text","cmdline_candidates","wow64"}
        rows=[]
        for item in out["items"]:
            row={k:v for k,v in item.items() if k in keep and v is not None and v!="" and v!=[]}
            command=row.get("cmdline_text")
            if command and len(command)>300:
                row["cmdline_text"]=command[:300];row["cmdline_truncated"]=True
            rows.append(row)
        out["items"]=rows
    if kind in {"processes", "network"}:
        out["provenance"] = _provenance_from(payload)
    if kind == "findings":
        out["provenance"] = {
            "database": "memory.db",
            "table": "memory_findings",
            "effective_analysis": True,
            "job_ids": payload.get("effective_job_ids") or [],
        }
    return out


def compact_process_tree(payload: dict[str, Any]) -> dict[str, Any]:
    def _node(node: dict[str, Any]) -> dict[str, Any]:
        out = {
            key: node.get(key)
            for key in (
                "process_key",
                "pid",
                "ppid",
                "image_name",
                "offset",
                "create_time",
                "exit_time",
                "cmdline",
                "path",
                "tree_depth",
            )
            if node.get(key) is not None
        }
        out["children"] = [_node(child) for child in node.get("children") or []]
        return out

    roots = [_node(node) for node in payload.get("roots") or []]
    return {
        "trust": payload.get("trust"),
        "evidence_id": payload.get("evidence_id"),
        "job_id": payload.get("job_id"),
        "analysis_status": payload.get("analysis_status"),
        "source_plugin": payload.get("source_plugin"),
        "effective_job_ids": payload.get("effective_job_ids") or [],
        "effective_execution_ids": payload.get("effective_execution_ids") or [],
        "roots": roots,
        "node_count": payload.get("node_count", 0),
        "truncated": bool(payload.get("truncated")),
        "warnings": payload.get("warnings") or [],
        "limitations": (payload.get("limitations") or [])[:5],
        "pagination": {
            "page": 1,
            "page_size": payload.get("node_count", 0),
            "total": payload.get("node_count", 0),
            "total_pages": 1,
            "has_more": False,
        },
        "total_count": payload.get("node_count", 0),
        "has_more": False,
    }


def compact_process_details(payload: dict[str, Any]) -> dict[str, Any]:
    out = dict(payload)
    process = out.get("process")
    if isinstance(process, dict):
        out["process"] = compact_record_item(process)
    for key in (
        "cmdline",
        "dlls",
        "handles",
        "vad_regions",
        "malfind",
        "network",
    ):
        rows = out.get(key)
        if isinstance(rows, list):
            out[key] = [
                compact_record_item(row) for row in rows if isinstance(row, dict)
            ]
    findings = out.get("findings")
    if isinstance(findings, list):
        out["findings"] = [compact_finding_item(item) for item in findings]
    diagnostics = out.get("related_plugin_diagnostics")
    if isinstance(diagnostics, dict):
        slim = {}
        for plugin, diag in diagnostics.items():
            if not isinstance(diag, dict):
                continue
            slim[plugin] = {
                key: diag.get(key)
                for key in (
                    "plugin_id",
                    "records_for_pid",
                    "execution_statuses",
                    "completeness_values",
                    "completeness_causes",
                    "rows_stored",
                    "result_completeness",
                    "result_completeness_cause",
                    "note",
                    "effective_execution_ids",
                )
                if key in diag
            }
        out["related_plugin_diagnostics"] = slim
    executable = out.get("executable_path_evidence")
    if isinstance(executable, dict):
        candidates = executable.get("candidates") or []
        out["executable_path_evidence"] = {
            "summary": executable.get("summary"),
            "candidate_count": len(candidates),
            "candidates": [
                {
                    key: item.get(key)
                    for key in (
                        "path",
                        "source_plugin",
                        "confidence",
                        "evidence_type",
                        "is_vad_mapped_file",
                        "is_command_line",
                        "confirmed",
                        "note",
                    )
                }
                for item in candidates[:20]
            ],
            "policy": executable.get("policy"),
        }
    out["limitations"] = (out.get("limitations") or [])[:5]
    out["provenance"] = _provenance_from(out)
    out.pop("effective_execution_ids", None)
    return out
