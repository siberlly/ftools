"""Evidence-centric effective memory analysis snapshot.

Combines compatible plugin executions from multiple completed/partial jobs for
one memory evidence item instead of only the latest job. Explicit job queries
remain isolated to that job's scope.
"""
from __future__ import annotations

import json
from typing import Any

from .models import COMPLETED, COMPLETENESS_COMPLETE, PARTIAL

COMPLETED_JOB_STATUSES = {COMPLETED, PARTIAL}
ACTIVE_JOB_STATUSES = {"queued", "running"}


def _canonical_params(params: dict[str, Any] | None) -> str:
    return json.dumps(params or {}, sort_keys=True, separators=(",", ":"), default=str)


def _is_targeted(execution: dict[str, Any]) -> bool:
    pids = (execution.get("params") or {}).get("pid")
    return bool(pids)


def _pid_scope(execution: dict[str, Any]) -> list[int]:
    pids = (execution.get("params") or {}).get("pid")
    if isinstance(pids, int):
        return [pids]
    if isinstance(pids, (list, tuple)):
        result: list[int] = []
        for item in pids:
            try:
                result.append(int(item))
            except (TypeError, ValueError):
                continue
        return sorted(set(result))
    return []


def select_effective_executions(
    executions: list[dict[str, Any]],
    job_rank: dict[str, int],
) -> list[dict[str, Any]]:
    """Select effective executions per plugin from compatible jobs.

    * Only completed/partial executions are candidates.
    * A full-scan execution (no ``pid`` parameter) is primary; targeted
      executions are supplemental and never remove full-scan records.
    * When no full scan exists, the newest targeted execution per distinct
      parameter signature is kept.
    * A newer failed/cancelled execution is never a candidate.
    """
    usable = [
        item for item in executions if item.get("status") in COMPLETED_JOB_STATUSES
    ]
    by_plugin: dict[str, list[dict[str, Any]]] = {}
    for item in usable:
        by_plugin.setdefault(str(item.get("plugin_id")), []).append(item)
    selected: list[dict[str, Any]] = []
    for plugin_id in sorted(by_plugin):
        entries = by_plugin[plugin_id]
        by_signature: dict[str, list[dict[str, Any]]] = {}
        for entry in entries:
            signature = _canonical_params(entry.get("params"))
            by_signature.setdefault(signature, []).append(entry)
        latest_by_signature: list[tuple[str, dict[str, Any]]] = []
        for signature, group in by_signature.items():
            ordered = sorted(
                group,
                key=lambda e: (
                    job_rank.get(str(e.get("job_id")), 10**9),
                    -int(e.get("id") or 0),
                    str(e.get("completed_at") or ""),
                ),
            )
            latest_by_signature.append((signature, ordered[0]))
        full_entries = [
            item for signature, item in latest_by_signature if not _is_targeted(item)
        ]
        targeted_entries = [
            item for signature, item in latest_by_signature if _is_targeted(item)
        ]
        if full_entries:
            # Prefer a default-parameter full scan, otherwise the newest full scan.
            full_entries.sort(
                key=lambda item: (
                    0 if not (item.get("params") or {}) else 1,
                    job_rank.get(str(item.get("job_id")), 10**9),
                    -int(item.get("id") or 0),
                )
            )
            primary = {**full_entries[0], "_effective_role": "full_scan", "_pid_scope": []}
            selected.append(primary)
            # A complete full scan covers all processes/PIDs; targeted scans are
            # supplemental only when the full scan itself is partial/incomplete.
            if (
                primary.get("status") == PARTIAL
                or (primary.get("completeness") or COMPLETENESS_COMPLETE)
                != COMPLETENESS_COMPLETE
            ):
                for item in targeted_entries:
                    selected.append(
                        {
                            **item,
                            "_effective_role": "supplemental_targeted",
                            "_pid_scope": _pid_scope(item),
                        }
                    )
        else:
            for item in targeted_entries:
                selected.append(
                    {
                        **item,
                        "_effective_role": "targeted_scan",
                        "_pid_scope": _pid_scope(item),
                    }
                )
    selected.sort(
        key=lambda item: (
            {"full_scan": 0, "targeted_scan": 1, "supplemental_targeted": 2}.get(
                item.get("_effective_role"), 9
            ),
            str(item.get("plugin_id")),
            job_rank.get(str(item.get("job_id")), 10**9),
            int(item.get("id") or 0),
        )
    )
    return selected


def group_executions_by_plugin(
    effective_executions: list[dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for execution in effective_executions:
        grouped.setdefault(str(execution.get("plugin_id")), []).append(execution)
    return grouped


def build_snapshot(
    store,
    *,
    evidence_id: str,
    record_source_sha256: str | None,
    explicit_job_id: str | None = None,
) -> dict[str, Any]:
    all_jobs = store.list_jobs(evidence_id, limit=1000)
    latest_job = all_jobs[0] if all_jobs else None
    base = {
        "evidence_id": evidence_id,
        "explicit_job_id": explicit_job_id,
        "latest_job": latest_job,
        "all_jobs": all_jobs,
    }
    if explicit_job_id:
        job = store.get_job(explicit_job_id)
        executions = store.list_executions(explicit_job_id)
        job_rank = {explicit_job_id: 0}
        effective = select_effective_executions(executions, job_rank)
        warnings: list[str] = []
        status = str(job.get("status"))
        if status not in COMPLETED_JOB_STATUSES:
            warnings.append(
                f"Job {explicit_job_id} status is {status}; no completed/partial result set is available for this job."
            )
            if job.get("error_message"):
                warnings.append(str(job["error_message"]))
        warnings.extend(str(item) for item in (job.get("warnings") or []))
        stale = bool(
            record_source_sha256
            and job.get("source_sha256")
            and record_source_sha256 != job.get("source_sha256")
        )
        if stale:
            warnings.append(
                "Explicit historical job belongs to a different evidence generation "
                "(source SHA-256 mismatch); results are shown for the requested job scope only."
            )
        return {
            **base,
            "scope": "explicit_job",
            "explicit": True,
            "job": job,
            "jobs": [job],
            "job_id": explicit_job_id,
            "executions": executions,
            "usable_executions": [
                item for item in executions if item.get("status") in COMPLETED_JOB_STATUSES
            ],
            "effective_executions": effective,
            "effective_executions_by_plugin": group_executions_by_plugin(effective),
            "effective_execution_ids": [item["execution_id"] for item in effective],
            "effective_job_ids": [explicit_job_id],
            "finding_job_ids": [explicit_job_id] if status in COMPLETED_JOB_STATUSES else [],
            "effective_status": status,
            "analysis_status": status,
            "latest_job_status": status,
            "stale": stale,
            "stale_reason": (
                "evidence_generation_mismatch"
                if stale
                else None
            ),
            "compatibility": {
                "source_sha256": job.get("source_sha256"),
                "volatility_version": job.get("volatility_version"),
                "symbol_identity": job.get("symbol_identity"),
                "parser_version": job.get("parser_version"),
            },
            "excluded_jobs": [],
            "warnings": list(dict.fromkeys(warnings)),
            "plugin_coverage": _plugin_coverage(effective),
        }

    if latest_job is None:
        return {
            **base,
            "scope": "effective_analysis",
            "explicit": False,
            "job": None,
            "jobs": [],
            "job_id": None,
            "executions": [],
            "usable_executions": [],
            "effective_executions": [],
            "effective_executions_by_plugin": {},
            "effective_execution_ids": [],
            "effective_job_ids": [],
            "finding_job_ids": [],
            "effective_status": "not_analyzed",
            "analysis_status": "not_analyzed",
            "latest_job_status": "not_analyzed",
            "stale": False,
            "stale_reason": None,
            "compatibility": {},
            "excluded_jobs": [],
            "warnings": ["No memory analysis has been run for this evidence yet."],
            "plugin_coverage": {},
        }

    completed_jobs = [
        job for job in all_jobs if job.get("status") in COMPLETED_JOB_STATUSES
    ]
    if not completed_jobs:
        status = str(latest_job.get("status"))
        warnings: list[str] = [
            f"Latest analysis job status is {status}; no completed result set is available."
        ]
        if latest_job.get("error_message"):
            warnings.append(str(latest_job["error_message"]))
        warnings.extend(str(item) for item in (latest_job.get("warnings") or []))
        return {
            **base,
            "scope": "effective_analysis",
            "explicit": False,
            "job": latest_job,
            "jobs": [latest_job],
            "job_id": latest_job.get("job_id"),
            "executions": store.list_executions(str(latest_job["job_id"])),
            "usable_executions": [],
            "effective_executions": [],
            "effective_executions_by_plugin": {},
            "effective_execution_ids": [],
            "effective_job_ids": [],
            "finding_job_ids": [],
            "effective_status": status,
            "analysis_status": status,
            "latest_job_status": status,
            "stale": False,
            "stale_reason": None,
            "compatibility": {
                "source_sha256": latest_job.get("source_sha256"),
                "volatility_version": latest_job.get("volatility_version"),
                "symbol_identity": latest_job.get("symbol_identity"),
                "parser_version": latest_job.get("parser_version"),
            },
            "excluded_jobs": [],
            "warnings": list(dict.fromkeys(warnings)),
            "plugin_coverage": {},
        }

    generation_job = completed_jobs[0]
    generation = {
        "source_sha256": generation_job.get("source_sha256"),
        "volatility_version": generation_job.get("volatility_version"),
        "symbol_identity": generation_job.get("symbol_identity"),
        "parser_version": generation_job.get("parser_version"),
    }
    latest_job_id = latest_job.get("job_id")
    latest_executions = store.list_executions(str(latest_job_id)) if latest_job else []

    if record_source_sha256 and generation["source_sha256"] and (
        record_source_sha256 != generation["source_sha256"]
    ):
        warning = (
            "Effective memory results are stale: the current evidence source SHA-256 "
            f"({record_source_sha256[:16]}…) differs from the latest completed analysis "
            f"generation ({str(generation['source_sha256'])[:16]}…). "
            "Use an explicit job_id to inspect historical results or re-run analysis."
        )
        return {
            **base,
            "scope": "effective_analysis",
            "explicit": False,
            "job": latest_job,
            "jobs": completed_jobs,
            "job_id": generation_job.get("job_id"),
            "executions": latest_executions,
            "usable_executions": [],
            "effective_executions": [],
            "effective_executions_by_plugin": {},
            "effective_execution_ids": [],
            "effective_job_ids": [],
            "finding_job_ids": [],
            "effective_status": "stale",
            "analysis_status": "stale",
            "latest_job_status": latest_job.get("status"),
            "stale": True,
            "stale_reason": "evidence_generation_mismatch",
            "compatibility": generation,
            "excluded_jobs": [],
            "warnings": [warning],
            "plugin_coverage": {},
        }

    compatible_jobs: list[dict[str, Any]] = []
    excluded_jobs: list[dict[str, Any]] = []
    for job in completed_jobs:
        reason = None
        if job.get("source_sha256") != generation["source_sha256"]:
            reason = "evidence_generation_mismatch"
        elif job.get("volatility_version") != generation["volatility_version"]:
            reason = "engine_version_mismatch"
        elif job.get("symbol_identity") != generation["symbol_identity"]:
            reason = "symbol_identity_mismatch"
        elif job.get("parser_version") not in (None, generation["parser_version"]):
            reason = "parser_version_mismatch"
        if reason is None:
            compatible_jobs.append(job)
        else:
            excluded_jobs.append(
                {
                    "job_id": job.get("job_id"),
                    "status": job.get("status"),
                    "reason": reason,
                    "source_sha256": job.get("source_sha256"),
                    "volatility_version": job.get("volatility_version"),
                    "symbol_identity": job.get("symbol_identity"),
                }
            )

    job_rank = {str(job["job_id"]): index for index, job in enumerate(compatible_jobs)}
    executions = store.list_executions_for_jobs([job["job_id"] for job in compatible_jobs])
    effective = select_effective_executions(executions, job_rank)
    grouped = group_executions_by_plugin(effective)
    warnings: list[str] = []
    if excluded_jobs:
        reasons = sorted({item["reason"] for item in excluded_jobs})
        warnings.append(
            f"Excluded {len(excluded_jobs)} incompatible job(s) from the effective result set "
            f"({', '.join(reasons)}); query an explicit job_id for historical results."
        )
    latest_status = str(latest_job.get("status")) if latest_job else "not_analyzed"
    if latest_status not in COMPLETED_JOB_STATUSES:
        if latest_status in ACTIVE_JOB_STATUSES:
            warnings.append(
                f"Analysis job {latest_job_id} is {latest_status}; effective results are "
                "derived from earlier compatible completed/partial job(s)."
            )
        else:
            error_suffix = (
                f": {latest_job.get('error_message')}"
                if latest_job and latest_job.get("error_message")
                else ""
            )
            if effective:
                warnings.append(
                    f"Latest job {latest_job_id} is {latest_status}{error_suffix}. "
                    "Its failed/cancelled executions do not replace earlier valid effective results."
                )
            else:
                warnings.append(
                    f"Latest job {latest_job_id} is {latest_status}{error_suffix}."
                )
    if latest_status == PARTIAL:
        warnings.append(
            "Some plugins failed, timed out, were cancelled or produced partial/truncated output."
        )
    for job in compatible_jobs:
        for warning in job.get("warnings") or []:
            text = str(warning)
            if text and text not in warnings:
                warnings.append(text)
    if latest_job and latest_job.get("error_message") and latest_status in COMPLETED_JOB_STATUSES:
        error_text = str(latest_job["error_message"])
        if error_text not in warnings:
            warnings.append(error_text)

    if effective:
        any_partial_exec = any(
            item.get("status") == PARTIAL for item in effective
        )
        any_partial_job = any(
            job.get("status") == PARTIAL for job in compatible_jobs
        )
        effective_status = "partial" if (any_partial_exec or any_partial_job) else "completed"
    else:
        effective_status = (
            latest_status if latest_status not in COMPLETED_JOB_STATUSES else "completed"
        )

    return {
        **base,
        "scope": "effective_analysis",
        "explicit": False,
        "job": latest_job,
        "jobs": compatible_jobs,
        "job_id": generation_job.get("job_id"),
        "executions": latest_executions,
        "usable_executions": [
            item for item in executions if item.get("status") in COMPLETED_JOB_STATUSES
        ],
        "effective_executions": effective,
        "effective_executions_by_plugin": grouped,
        "effective_execution_ids": [item["execution_id"] for item in effective],
        "effective_job_ids": [job["job_id"] for job in compatible_jobs],
        "finding_job_ids": [job["job_id"] for job in compatible_jobs],
        "effective_status": effective_status,
        "analysis_status": effective_status,
        "latest_job_status": latest_status,
        "stale": False,
        "stale_reason": None,
        "compatibility": generation,
        "excluded_jobs": excluded_jobs,
        "warnings": list(dict.fromkeys(warnings)),
        "plugin_coverage": _plugin_coverage(effective),
    }


def _plugin_coverage(effective: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    coverage: dict[str, dict[str, Any]] = {}
    for execution in effective:
        plugin = str(execution.get("plugin_id"))
        entry = coverage.setdefault(
            plugin,
            {
                "effective_execution_ids": [],
                "effective_job_ids": [],
                "roles": [],
                "pid_scope": [],
                "status": "completed",
                "completeness": [],
                "rows_stored": 0,
                "has_full_scan": False,
                "targeted": False,
            },
        )
        entry["effective_execution_ids"].append(execution.get("execution_id"))
        if execution.get("job_id") not in entry["effective_job_ids"]:
            entry["effective_job_ids"].append(execution.get("job_id"))
        role = execution.get("_effective_role") or "full_scan"
        if role not in entry["roles"]:
            entry["roles"].append(role)
        if role == "full_scan":
            entry["has_full_scan"] = True
        else:
            entry["targeted"] = True
        for pid in execution.get("_pid_scope") or []:
            if pid not in entry["pid_scope"]:
                entry["pid_scope"].append(pid)
        if execution.get("status") == PARTIAL:
            entry["status"] = "partial"
        completeness = execution.get("completeness") or "unknown"
        if completeness not in entry["completeness"]:
            entry["completeness"].append(completeness)
        entry["rows_stored"] += int(execution.get("rows_stored") or 0)
    return coverage
