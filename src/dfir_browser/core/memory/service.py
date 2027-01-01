"""Shared memory forensics service used by the Web UI and MCP server."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
import time
import uuid
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

from ..audit import get_correlation_id
from ..config import Settings
from ..evidence import EvidenceRecord, EvidenceService
from ..job_locks import JobLocks
from ..models import TRUST_LABEL, utc_now_iso
from .detector import SUPPORTED_MEMORY_FORMATS, inspect_memory_image
from .errors import (
    MemoryEvidenceError,
    MemoryJobNotFound,
    MemoryProcessNotFound,
    MemoryValidationError,
)
from .filters import (
    filter_is_empty,
    normalize_network_filters,
    normalize_process_filters,
)
from .heuristics import generate_findings
from .models import (
    ACTIVE_JOB_STATUSES,
    CANCELLED,
    COMPLETED,
    COMPLETENESS_COMPLETE,
    COMPLETENESS_FAILED,
    COMPLETENESS_NO_RECORDS,
    COMPLETENESS_PARTIAL,
    COMPLETENESS_UNKNOWN,
    ENGINE_UNAVAILABLE,
    FAILED,
    INVALID_IMAGE,
    MEMORY_PARSER_VERSION,
    MEMORY_SCHEMA_VERSION,
    MISSING_SYMBOLS,
    PARTIAL,
    PLUGIN_FAILED,
    PLUGIN_UNAVAILABLE,
    QUEUED,
    RUNNING,
    SKIPPED,
    SUPPORTED_VOLATILITY_VERSIONS,
    TIMEOUT,
    UNSUPPORTED_IMAGE,
    VERIFIED_VOLATILITY_VERSION,
    MemoryImageInfo,
    ParsedRecord,
)
from .parser import extract_overview_fields, parse_plugin_output
from .plugins import (
    ADDITIONAL_PLUGINS,
    ADVANCED_PLUGINS,
    DEFAULT_PLUGINS,
    NETWORK_PLUGINS,
    PROCESS_PLUGINS,
    MemoryPluginRegistry,
)
from .presets import PRESET_DEFINITIONS, merge_filters, preset_catalog
from .runner import MemoryRunner
from .snapshot import build_snapshot
from .store import MemoryStore
from .symbols import MemorySymbolManager

logger = logging.getLogger("dfir_browser.memory")

MEMORY_INVESTIGATION_PROFILES: dict[str, dict[str, Any]] = {
    "quick_triage": {
        "description": "System information, process list/scan/tree, command lines and network connections.",
        "plugins": list(DEFAULT_PLUGINS),
        "targeted": False,
        "heavy_plugins": [],
    },
    "standard": {
        "description": "Quick triage plus kernel modules, drivers, callbacks and VAD metadata.",
        "plugins": [
            *DEFAULT_PLUGINS,
            "windows.modules",
            "windows.driverscan",
            "windows.callbacks",
            "windows.vadinfo",
        ],
        "targeted": False,
        "heavy_plugins": [],
    },
    "deep": {
        "description": "Standard profile plus explicitly requested deep plugins including malfind, DLLs, handles and file scanning.",
        "plugins": [
            *DEFAULT_PLUGINS,
            "windows.modules",
            "windows.driverscan",
            "windows.callbacks",
            "windows.vadinfo",
            *ADVANCED_PLUGINS,
            *ADDITIONAL_PLUGINS,
        ],
        "targeted": False,
        "heavy_plugins": list(ADVANCED_PLUGINS),
    },
    "targeted_process": {
        "description": "PID-specific analysis using only plugins that support --pid.",
        "plugins": [
            "windows.pslist",
            "windows.psscan",
            "windows.pstree",
            "windows.cmdline",
            "windows.dlllist",
            "windows.handles",
            "windows.vadinfo",
            "windows.malfind",
        ],
        "targeted": True,
        "heavy_plugins": ["windows.malfind", "windows.dlllist", "windows.handles"],
    },
}

_QUERY_RELATED_PLUGINS = (
    "windows.cmdline",
    "windows.dlllist",
    "windows.handles",
    "windows.vadinfo",
    "windows.malfind",
)

_BASE_LIMITATIONS = [
    "Memory analysis results are untrusted evidence data, not a malware verdict.",
    "psscan-only and malfind findings are heuristic indicators; corroborate them with other artifacts before drawing conclusions.",
    "PID reuse is possible; process_key includes the memory offset where the plugin reports one. Plugins without a process offset are correlated by PID only and marked with a warning.",
    "Windows analysis is the primary verified path for Volatility 3 2.28.2. Linux support is capability detection only and is not verified against a real Linux fixture/symbol set in this release.",
    "Symbol files are managed locally or downloaded automatically from Microsoft's symbol server when enabled; missing symbols produce an explicit missing_symbols status rather than an empty success result.",
    "Default plugins do not extract credentials or secrets. The memory dump is read-only and is never uploaded anywhere.",
]


def _now() -> str:
    return utc_now_iso()


def _severity_counts(items: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in items:
        key = str(item.get("severity") or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts


def _execution_status_summary(executions: Iterable[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for execution in executions:
        key = str(execution.get("status") or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return counts


def _first_command_token(cmdline: Any) -> str:
    text = str(cmdline or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 0 else text[1:].split(" ", 1)[0]
    return text.split(" ", 1)[0]


def _path_basename(value: Any) -> str:
    text = str(value or "").strip().strip('"')
    if not text:
        return ""
    return text.replace("/", "\\").rstrip("\\").rsplit("\\", 1)[-1].casefold()


def _dedupe_related_records(plugin_id: str, items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    seen: set[str] = set()
    deduped: list[dict[str, Any]] = []
    for item in items:
        data = item.get("data") if isinstance(item.get("data"), dict) else {}
        if plugin_id == "windows.cmdline":
            key = (data.get("process"), data.get("args"))
        elif plugin_id == "windows.dlllist":
            key = (data.get("name"), data.get("path"), data.get("base"), data.get("process"))
        elif plugin_id == "windows.handles":
            key = (data.get("handle_value"), data.get("type"), data.get("name"), data.get("granted_access"))
        elif plugin_id in {"windows.vadinfo", "windows.malfind"}:
            key = (
                data.get("start_vpn"),
                data.get("end_vpn"),
                data.get("protection"),
                data.get("tag"),
                data.get("file"),
                data.get("notes"),
            )
        else:
            key = json.dumps(data, sort_keys=True, default=str)
        encoded = json.dumps([plugin_id, key], sort_keys=True, default=str)
        if encoded in seen:
            continue
        seen.add(encoded)
        deduped.append(item)
    return deduped


class MemoryService:
    def __init__(
        self,
        *,
        settings: Settings,
        policy,
        evidence: EvidenceService,
        runner,
        audit,
        store: MemoryStore | None = None,
        symbols: MemorySymbolManager | None = None,
        engine: MemoryRunner | None = None,
    ) -> None:
        self.settings = settings
        self.policy = policy
        self.evidence = evidence
        self.runner = runner
        self.audit = audit
        self.store = store or MemoryStore(settings.memory_database())
        self.symbols = symbols or MemorySymbolManager(settings)
        self.registry = MemoryPluginRegistry()
        self.engine = engine or MemoryRunner(
            settings, runner, self.symbols, self.registry
        )
        self.job_locks = JobLocks(settings.var_dir, "memory")
        self._lock = threading.RLock()
        self._futures: dict[str, Future[None]] = {}
        self._locks: dict[str, int] = {}
        self._cancel_events: dict[str, threading.Event] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(settings.memory_max_concurrent_jobs)),
            thread_name_prefix="dfir-memory",
        )
        # Selective recovery: only mark a job interrupted when no live process
        # owns the evidence lock (filesystem reuses the same JobLocks model).
        for job in self.store.list_active_jobs():
            descriptor = self.job_locks.try_acquire(str(job["evidence_id"]))
            if descriptor is None:
                continue
            try:
                if self.store.mark_interrupted_job(
                    str(job["job_id"]),
                    "process restarted before the memory analysis job finished",
                ):
                    logger.warning(
                        "marked memory job %s interrupted after restart",
                        job["job_id"],
                    )
            finally:
                self.job_locks.release(descriptor)

    def cleanup(self) -> None:
        for event in list(self._cancel_events.values()):
            event.set()
        with self._lock:
            futures = list(self._futures.values())
        for future in futures:
            future.cancel()
        self._executor.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------
    # registration / inspection
    # ------------------------------------------------------------------
    def register_evidence(
        self, path: str, *, case_id: str = "case01"
    ) -> dict[str, Any]:
        record = self.evidence.register(
            path, case_id=case_id, evidence_kind="memory"
        )
        self.sync_evidence(record)
        return self.inspect(record.evidence_id)

    def sync_evidence(self, record: EvidenceRecord) -> dict[str, Any]:
        if getattr(record, "evidence_kind", "disk") != "memory":
            raise MemoryEvidenceError(
                "evidence is not registered as a memory dump",
                code="memory_evidence_required",
                details={
                    "evidence_id": record.evidence_id,
                    "evidence_kind": getattr(record, "evidence_kind", "disk"),
                },
            )
        engine = self.engine.probe_engine()
        symbol_identity = self.symbols.identity()
        details = record.layout.details or {}
        image_info = self._image_info(record)
        data = {
            "evidence_id": record.evidence_id,
            "source_path": record.resolved_source_path,
            "filename": record.filename,
            "extension": record.extension,
            "evidence_kind": "memory",
            "memory_format": image_info.format,
            "format_supported": image_info.supported,
            "magic_hex": image_info.magic_hex,
            "os_hint": image_info.os_hint,
            "source_sha256": record.source_sha256,
            "source_size": record.source_size,
            "source_mtime_ns": record.source_mtime_ns,
            "case_id": record.case_id,
            "volatility_version": engine.version,
            "symbol_identity": symbol_identity,
            "provenance": {
                "source_path": record.resolved_source_path,
                "source_sha256": record.source_sha256,
                "source_size": record.source_size,
                "source_mtime_ns": record.source_mtime_ns,
                "format_label": image_info.format_label,
                "confidence": image_info.confidence,
                "os_hint": image_info.os_hint,
                "magic_hex": image_info.magic_hex,
                "volatility_version": engine.version,
                "volatility_version_supported": engine.version_supported,
                "symbol_identity": symbol_identity,
                "warnings": list(record.warnings),
            },
        }
        self.store.upsert_evidence(data)
        return data

    def _image_info(self, record: EvidenceRecord) -> MemoryImageInfo:
        details = record.layout.details or {}
        fmt = str(details.get("memory_format") or "unknown")
        return MemoryImageInfo(
            path=record.resolved_source_path,
            extension=record.extension,
            format=fmt,
            format_label=str(
                details.get("format_label")
                or SUPPORTED_MEMORY_FORMATS.get(fmt, fmt)
            ),
            magic_hex=str(details.get("magic_hex") or ""),
            os_hint=details.get("os_hint"),
            confidence=str(details.get("confidence") or "unknown"),
            supported=bool(details.get("supported")),
            requires_explicit_kind=bool(
                details.get("requires_explicit_kind")
            ),
            warnings=list(record.layout.warnings or []),
        )

    def _require_memory(self, evidence_id: str) -> EvidenceRecord:
        record = self.evidence.get(evidence_id)
        if getattr(record, "evidence_kind", "disk") != "memory":
            raise MemoryEvidenceError(
                "this API only accepts memory dump evidence",
                code="memory_evidence_required",
                details={
                    "evidence_id": evidence_id,
                    "evidence_kind": getattr(record, "evidence_kind", "disk"),
                },
            )
        return record

    def _plugin_payload(
        self, engine, spec
    ) -> dict[str, Any]:
        return spec.to_dict(
            engine_available=bool(engine.available),
            installed_plugins=set(engine.installed_plugins or []),
            version_supported=bool(engine.version_supported),
        )

    # ------------------------------------------------------------------
    # evidence-centric effective analysis helpers
    # ------------------------------------------------------------------
    def _resolve_snapshot(
        self, evidence_id: str, job_id: str | None = None
    ) -> tuple[EvidenceRecord, dict[str, Any]]:
        record = self._require_memory(evidence_id)
        if job_id:
            job = self.store.get_job(str(job_id))
            if job is None:
                raise MemoryJobNotFound(
                    f"unknown memory job id: {job_id}",
                    code="memory_job_not_found",
                )
            if job["evidence_id"] != evidence_id:
                raise MemoryValidationError(
                    "job does not belong to this memory evidence",
                    code="memory_job_evidence_mismatch",
                    details={
                        "job_id": job_id,
                        "job_evidence_id": job["evidence_id"],
                        "evidence_id": evidence_id,
                    },
                )
        snapshot = build_snapshot(
            self.store,
            evidence_id=evidence_id,
            record_source_sha256=record.source_sha256,
            explicit_job_id=job_id,
        )
        snapshot["evidence_id"] = evidence_id
        return record, snapshot

    @staticmethod
    def _effective_usable(snapshot: dict[str, Any]) -> bool:
        return snapshot.get("analysis_status") in {COMPLETED, PARTIAL}

    @staticmethod
    def _effective_execution_ids(
        snapshot: dict[str, Any], plugin_ids: Iterable[str] | None = None
    ) -> list[str]:
        wanted = set(plugin_ids) if plugin_ids is not None else None
        ids: list[str] = []
        for execution in snapshot.get("effective_executions") or []:
            if wanted is not None and execution.get("plugin_id") not in wanted:
                continue
            execution_id = execution.get("execution_id")
            if execution_id and execution_id not in ids:
                ids.append(execution_id)
        return ids

    def _effective_executions_for_plugin(
        self, snapshot: dict[str, Any], plugin_id: str
    ) -> list[dict[str, Any]]:
        return list(
            (snapshot.get("effective_executions_by_plugin") or {}).get(plugin_id) or []
        )

    def effective_analysis(
        self, evidence_id: str, *, job_id: str | None = None
    ) -> dict[str, Any]:
        """Shared evidence-centric effective analysis result set."""
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        compatible_jobs = snapshot.get("jobs") or []
        analysis_times = [
            str(job.get("completed_at"))
            for job in compatible_jobs
            if job.get("completed_at")
        ]
        analysis_time = max(analysis_times) if analysis_times else None
        job_summaries = [
            {
                "job_id": job.get("job_id"),
                "status": job.get("status"),
                "created_at": job.get("created_at"),
                "completed_at": job.get("completed_at"),
                "volatility_version": job.get("volatility_version"),
                "symbol_identity": job.get("symbol_identity"),
                "source_sha256": job.get("source_sha256"),
                "plugins": job.get("plugins") or [],
            }
            for job in compatible_jobs
        ]
        execution_summaries = [
            {
                "execution_id": execution.get("execution_id"),
                "job_id": execution.get("job_id"),
                "plugin_id": execution.get("plugin_id"),
                "plugin_name": execution.get("plugin_name"),
                "status": execution.get("status"),
                "phase": execution.get("phase"),
                "params": execution.get("params") or {},
                "rows_seen": execution.get("rows_seen"),
                "rows_stored": execution.get("rows_stored"),
                "truncated": bool(execution.get("truncated")),
                "completeness": execution.get("completeness"),
                "completeness_cause": execution.get("completeness_cause"),
                "duration_ms": execution.get("duration_ms"),
                "warnings": list(execution.get("warnings") or []),
                "error_code": execution.get("error_code"),
                "error_message": execution.get("error_message"),
                "completed_at": execution.get("completed_at"),
                "effective_role": execution.get("_effective_role"),
                "pid_scope": list(execution.get("_pid_scope") or []),
            }
            for execution in (snapshot.get("effective_executions") or [])
        ]
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "scope": snapshot.get("scope"),
            "explicit_job_id": snapshot.get("explicit_job_id"),
            "analysis_status": snapshot.get("analysis_status"),
            "effective_status": snapshot.get("effective_status"),
            "latest_job_status": snapshot.get("latest_job_status"),
            "stale": bool(snapshot.get("stale")),
            "stale_reason": snapshot.get("stale_reason"),
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "finding_job_ids": snapshot.get("finding_job_ids") or [],
            "effective_execution_ids": snapshot.get("effective_execution_ids") or [],
            "plugin_coverage": snapshot.get("plugin_coverage") or {},
            "compatibility": snapshot.get("compatibility") or {},
            "excluded_jobs": snapshot.get("excluded_jobs") or [],
            "analysis_time": analysis_time,
            "latest_job_id": (snapshot.get("job") or {}).get("job_id"),
            "jobs": job_summaries,
            "executions": execution_summaries,
            "warnings": list(snapshot.get("warnings") or []),
            "limitations": list(_BASE_LIMITATIONS),
        }

    @staticmethod
    def _logical_finding_key(row: dict[str, Any]) -> str:
        if row.get("finding_key"):
            return str(row["finding_key"])
        supporting = row.get("supporting") or row.get("supporting_evidence") or []
        tokens: list[str] = []
        for item in supporting:
            if isinstance(item, str):
                tokens.append(item)
            elif isinstance(item, dict):
                parts = []
                for key in (
                    "plugin",
                    "process_key",
                    "pid",
                    "offset",
                    "record_index",
                    "start_vpn",
                    "end_vpn",
                    "protection",
                    "download_id",
                ):
                    value = item.get(key)
                    if value not in (None, ""):
                        parts.append(f"{key}={value}")
                if parts:
                    tokens.append("|".join(parts))
        normalized = json.dumps(sorted(tokens), ensure_ascii=False, separators=(",", ":"))
        raw = f"{row.get('category')}:{row.get('source_plugin')}:{normalized}"
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]

    def _merge_effective_findings(
        self, evidence_id: str, snapshot: dict[str, Any], *, query: str | None = None,
        severity: str | None = None, category: str | None = None,
        page: int = 1, page_size: int = 100,
    ) -> dict[str, Any]:
        job_ids = list(snapshot.get("finding_job_ids") or [])
        rows = self.store.list_findings_for_jobs(evidence_id, job_ids, limit=10_000)
        stored_has_psscan = any(
            str(row.get("category")) in {"psscan_only", "hidden_process_candidate"}
            for row in rows
        )
        # Cross-job psscan-only discrepancy only when no stored discrepancy finding exists.
        if (
            not snapshot.get("explicit")
            and not stored_has_psscan
            and self._effective_usable(snapshot)
            and self._effective_executions_for_plugin(snapshot, "windows.pslist")
            and self._effective_executions_for_plugin(snapshot, "windows.psscan")
        ):
            pslist_rows = self._effective_rows_for_plugin(
                evidence_id, snapshot, "windows.pslist", kind="process"
            )
            psscan_rows = self._effective_rows_for_plugin(
                evidence_id, snapshot, "windows.psscan", kind="process"
            )
            if pslist_rows and psscan_rows:
                derived = generate_findings(
                    processes_by_plugin={
                        "windows.pslist": pslist_rows,
                        "windows.psscan": psscan_rows,
                    },
                    network_rows=[],
                    malfind_rows=[],
                    vad_rows=[],
                    cmdline_rows=[],
                    max_findings=int(self.settings.memory_max_findings),
                )
                for finding in derived:
                    if finding.get("category") != "hidden_process_candidate":
                        continue
                    rows.append(
                        {
                            **finding,
                            "evidence_id": evidence_id,
                            "job_id": snapshot.get("job_id"),
                            "created_at": _now(),
                            "derived_from_effective_snapshot": True,
                        }
                    )
        groups: dict[str, list[dict[str, Any]]] = {}
        for row in rows:
            key = self._logical_finding_key(row)
            groups.setdefault(key, []).append(row)
        merged_items: list[dict[str, Any]] = []
        for key, group in groups.items():
            ordered = sorted(
                group,
                key=lambda r: (str(r.get("created_at") or ""), str(r.get("job_id") or ""), str(r.get("finding_id") or "")),
            )
            canonical = dict(ordered[0])
            job_ids_for_finding: list[str] = []
            for row in ordered:
                job_id = row.get("job_id")
                if job_id and job_id not in job_ids_for_finding:
                    job_ids_for_finding.append(job_id)
            supporting: list[Any] = []
            seen_supporting: set[str] = set()
            for row in ordered:
                for entry in row.get("supporting") or row.get("supporting_evidence") or []:
                    encoded = json.dumps(entry, sort_keys=True, default=str)
                    if encoded in seen_supporting:
                        continue
                    seen_supporting.add(encoded)
                    supporting.append(entry)
            source_plugins: list[str] = []
            for row in ordered:
                for plugin in [row.get("source_plugin"), *(row.get("source_plugins") or [])]:
                    if plugin and str(plugin) not in source_plugins:
                        source_plugins.append(str(plugin))
            matching_conditions: list[str] = []
            recommended: list[str] = []
            limitations: list[str] = []
            for row in ordered:
                for item in row.get("matching_conditions") or []:
                    if str(item) not in matching_conditions:
                        matching_conditions.append(str(item))
                for item in row.get("recommended_investigation_actions") or []:
                    if str(item) not in recommended:
                        recommended.append(str(item))
                if row.get("limitations") and str(row["limitations"]) not in limitations:
                    limitations.append(str(row["limitations"]))
            canonical["finding_key"] = key
            canonical["supporting"] = supporting
            canonical["supporting_evidence"] = supporting
            canonical["related_records"] = supporting
            canonical["source_plugins"] = source_plugins
            canonical["job_ids"] = job_ids_for_finding
            canonical["source_jobs"] = job_ids_for_finding
            canonical["occurrence_count"] = len(ordered)
            canonical["merged_across_jobs"] = len(job_ids_for_finding) > 1
            canonical["additional_supporting_records"] = supporting[
                1 if len(ordered) == 1 else len(ordered[0].get("supporting") or [])
            ] if len(supporting) > (len(ordered[0].get("supporting") or []) if ordered else 0) else []
            canonical["duplicate_finding_ids"] = sorted(
                {str(row.get("finding_id")) for row in ordered if row.get("finding_id") != canonical.get("finding_id")}
            )
            canonical["matching_conditions"] = matching_conditions
            canonical["recommended_investigation_actions"] = recommended
            can_limitations = str(canonical.get("limitations") or "")
            others = [text for text in limitations if text != can_limitations]
            canonical["limitations"] = (
                " | ".join([can_limitations, *others]) if others else can_limitations
            )
            canonical["last_supported_at"] = max(
                (str(row.get("created_at") or "") for row in ordered), default=None
            ) or None
            if any(row.get("derived_from_effective_snapshot") for row in ordered):
                canonical["derived_from_effective_snapshot"] = True
            canonical["provenance"] = {
                "database": "memory.db",
                "table": "memory_findings",
                "job_ids": job_ids_for_finding,
                "finding_key": key,
                "merged_across_jobs": len(job_ids_for_finding) > 1,
            }
            merged_items.append(canonical)
        if severity:
            wanted = {s.strip().lower() for s in str(severity).split(",") if s.strip()}
            merged_items = [
                item for item in merged_items
                if str(item.get("severity") or "").lower() in wanted
            ]
        if category:
            merged_items = [
                item for item in merged_items
                if str(item.get("category") or "").casefold() == category.casefold()
            ]
        if query:
            q = query.casefold()
            merged_items = [
                item for item in merged_items
                if q in (
                    f"{item.get('title')} {item.get('reason')} {item.get('category')} "
                    f"{item.get('finding_id')} {item.get('supporting')}"
                ).casefold()
            ]
        merged_items.sort(
            key=lambda item: (
                int(item.get("priority") or 9),
                str(item.get("finding_id") or ""),
            )
        )
        offset, limit = self.store._page(page, page_size)
        page_items = merged_items[offset : offset + limit]
        total = len(merged_items)
        return {
            "items": page_items,
            "total": total,
            "page": int(page),
            "page_size": int(page_size),
            "total_pages": (total + int(page_size) - 1) // int(page_size)
            if page_size
            else 0,
            "has_more": offset + len(page_items) < total,
            "counts_by_severity": _severity_counts(merged_items),
        }

    def _effective_rows_for_plugin(
        self, evidence_id: str, snapshot: dict[str, Any], plugin_id: str, *, kind: str = "process",
        limit: int = 5000,
    ) -> list[dict[str, Any]]:
        execution_ids = [
            execution["execution_id"]
            for execution in self._effective_executions_for_plugin(snapshot, plugin_id)
        ]
        if not execution_ids:
            return []
        if kind == "process":
            return self.store.list_all_processes(
                evidence_id,
                execution_ids=execution_ids,
                plugin_id=plugin_id,
                limit=limit,
            )
        if kind == "network":
            return self.store.query_network(
                evidence_id,
                execution_ids=execution_ids,
                page=1,
                page_size=limit,
            )["items"]
        return self.store.query_records(
            evidence_id,
            execution_ids=execution_ids,
            plugin_id=plugin_id,
            page=1,
            page_size=limit,
        )["items"]

    # ------------------------------------------------------------------
    # filter presets
    # ------------------------------------------------------------------
    def _resolve_filters(
        self,
        evidence_id: str,
        snapshot: dict[str, Any],
        kind: str,
        filters: dict[str, Any] | None,
        preset: str | None,
    ) -> dict[str, Any]:
        raw = dict(filters or {})
        preset_info: dict[str, Any] | None = None
        empty_reason: str | None = None
        if preset:
            definition = PRESET_DEFINITIONS.get(preset)
            source = "builtin"
            if definition is None:
                custom = self.store.get_preset(preset)
                if custom is None:
                    raise MemoryValidationError(
                        f"unknown filter preset: {preset}",
                        code="memory_unknown_preset",
                        details={"preset": preset, "builtin": list(PRESET_DEFINITIONS)},
                    )
                definition = {
                    "kind": custom.get("kind"),
                    "label": custom.get("label") or preset,
                    "description": custom.get("description") or "Custom preset",
                    "filters": custom.get("filters") or {},
                    "limitations": [],
                }
                source = "custom"
            if definition.get("kind") != kind:
                raise MemoryValidationError(
                    f"preset {preset} is for {definition.get('kind')} filters, not {kind}",
                    code="memory_preset_kind_mismatch",
                )
            base_filters = dict(definition.get("filters") or {})
            if definition.get("dynamic") == "effective_finding_pids":
                findings = self._merge_effective_findings(
                    evidence_id, snapshot, page=1, page_size=10_000
                )["items"]
                pids: set[int] = set()
                for finding in findings:
                    for entry in finding.get("supporting") or []:
                        if isinstance(entry, dict) and entry.get("pid") is not None:
                            try:
                                pids.add(int(entry["pid"]))
                            except (TypeError, ValueError):
                                pass
                        elif isinstance(entry, str) and entry.startswith("memory_process:"):
                            for part in entry.split(":"):
                                try:
                                    pids.add(int(part))
                                except ValueError:
                                    continue
                if not pids:
                    empty_reason = (
                        f"Preset '{preset}' matched no processes: no effective heuristic "
                        "findings reference a process PID."
                    )
                    merged = merge_filters(kind, base_filters, raw)
                else:
                    base_filters = {**base_filters, "pids": sorted(pids)}
                    merged = merge_filters(kind, base_filters, raw)
            elif definition.get("requires_any"):
                merged = merge_filters(kind, base_filters, raw)
                normalized_probe = (
                    normalize_process_filters(merged)
                    if kind == "process"
                    else normalize_network_filters(merged)
                )
                required = definition["requires_any"]
                supplied = {
                    "pids": "pids" in raw or "pid" in raw,
                    "process_names": any(
                        key in raw
                        for key in ("process_names", "processes", "process_name", "process", "owners", "owner")
                    ),
                }
                if not any(supplied.get(item) for item in required):
                    raise MemoryValidationError(
                        f"preset '{preset}' requires caller-selected PID(s) or process name(s)",
                        code="memory_preset_requires_selection",
                        details={"preset": preset, "requires_any": required},
                    )
                del normalized_probe
            else:
                merged = merge_filters(kind, base_filters, raw)
            preset_info = {
                "preset": preset,
                "source": source,
                "kind": definition.get("kind"),
                "label": definition.get("label"),
                "description": definition.get("description"),
                "limitations": list(definition.get("limitations") or []),
                "dynamic": definition.get("dynamic"),
            }
        else:
            merged = raw
        normalized = (
            normalize_process_filters(merged)
            if kind == "process"
            else normalize_network_filters(merged)
        )
        return {
            "filters": normalized,
            "preset": preset_info,
            "empty_reason": empty_reason,
        }

    def filter_presets(self, *, kind: str | None = None) -> dict[str, Any]:
        builtin = preset_catalog()
        if kind:
            builtin = {k: v for k, v in builtin.items() if v.get("kind") == kind}
        custom = self.store.list_presets()
        if kind:
            custom = [item for item in custom if item.get("kind") == kind]
        return {
            "trust": TRUST_LABEL,
            "presets": {**builtin, **{item["name"]: {**item, "source": "custom"} for item in custom}},
            "custom_presets": custom,
            "limitations": [
                "Presets are transparent filters derived from evidence fields, not maliciousness verdicts.",
            ],
        }

    def save_filter_preset(
        self,
        name: str,
        *,
        kind: str = "network",
        filters: dict[str, Any] | None = None,
        label: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        cleaned = str(name or "").strip()
        if not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", cleaned):
            raise MemoryValidationError(
                "preset name must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$",
                code="memory_invalid_preset_name",
            )
        if cleaned in PRESET_DEFINITIONS:
            raise MemoryValidationError(
                f"preset name {cleaned} is reserved for a built-in preset",
                code="memory_invalid_preset_name",
            )
        if kind not in {"process", "network"}:
            raise MemoryValidationError(
                "preset kind must be 'process' or 'network'",
                code="memory_invalid_preset_kind",
            )
        normalized = (
            normalize_process_filters(filters or {})
            if kind == "process"
            else normalize_network_filters(filters or {})
        )
        stored = self.store.save_preset(
            cleaned,
            kind,
            normalized,
            label=(str(label).strip()[:200] if label else cleaned),
            description=(str(description).strip()[:500] if description else None),
        )
        return {
            "trust": TRUST_LABEL,
            "preset": stored,
            "summary": f"Custom {kind} filter preset '{cleaned}' saved.",
        }

    def delete_filter_preset(self, name: str) -> dict[str, Any]:
        removed = self.store.delete_preset(str(name))
        return {
            "trust": TRUST_LABEL,
            "removed": removed,
            "summary": f"Custom preset '{name}' removed." if removed else f"Custom preset '{name}' not found.",
        }

    # ------------------------------------------------------------------
    # progress / liveness helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _pid_alive(pid: Any) -> bool | None:
        if not pid:
            return None
        try:
            number = int(pid)
        except (TypeError, ValueError):
            return None
        if number <= 0:
            return None
        try:
            os.kill(number, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        except OSError:
            return None
        return True

    @staticmethod
    def _resource_usage(pid: Any) -> dict[str, Any]:
        if not pid:
            return {}
        try:
            number = int(pid)
        except (TypeError, ValueError):
            return {}
        statm_path = Path(f"/proc/{number}/statm")
        status_path = Path(f"/proc/{number}/status")
        usage: dict[str, Any] = {}
        try:
            values = statm_path.read_text(encoding="utf-8").split()
            if len(values) >= 2:
                page_size = os.sysconf("SC_PAGE_SIZE")
                usage["virtual_bytes"] = int(values[0]) * page_size
                usage["rss_bytes"] = int(values[1]) * page_size
        except (OSError, ValueError):
            pass
        try:
            for line in status_path.read_text(encoding="utf-8").splitlines():
                if line.startswith("VmRSS:"):
                    usage.setdefault("rss_kb", int(line.split()[1]))
                elif line.startswith("Threads:"):
                    usage["threads"] = int(line.split()[1])
        except (OSError, ValueError):
            pass
        return usage

    def job_progress_info(self, job: dict[str, Any]) -> dict[str, Any]:
        status = str(job.get("status") or "queued")
        total_plugins = int(job.get("total_plugins") or 0)
        completed_plugins = int(job.get("completed_plugins") or 0)
        active = status in ACTIVE_JOB_STATUSES
        terminal = status not in ACTIVE_JOB_STATUSES and status not in {QUEUED, RUNNING}
        stored_mode = str(job.get("progress_mode") or "determinate")
        if terminal:
            progress_mode = "determinate"
            progress_available = True
            display = float(job.get("progress_percent") or 0)
        elif stored_mode == "indeterminate" or (active and total_plugins <= 1 and stored_mode != "determinate"):
            progress_mode = "indeterminate"
            progress_available = False
            display = None
        else:
            progress_mode = "determinate"
            progress_available = True
            display = float(job.get("progress_percent") or 0)
        current_pid = job.get("current_pid")
        alive = self._pid_alive(current_pid) if active and current_pid else None
        resource = self._resource_usage(current_pid) if active and alive else (job.get("resource_usage") or {})
        stage = job.get("stage") or (
            "ready"
            if terminal
            else ("queued" if status == QUEUED else ("plugin_running" if job.get("current_plugin") else "preparing"))
        )
        created_at = job.get("created_at")
        started_at = job.get("started_at")
        idle_wait = None
        if created_at and started_at:
            idle_wait = self._elapsed({"started_at": created_at, "completed_at": started_at})
        return {
            "status": status,
            "running": status == RUNNING,
            "queued": status == QUEUED,
            "waiting": status in {QUEUED, RUNNING},
            "terminal": terminal,
            "stage": stage,
            "current_plugin": job.get("current_plugin"),
            "completed_plugins": completed_plugins,
            "total_plugins": total_plugins,
            "progress_mode": progress_mode,
            "progress_available": progress_available,
            "progress_percent": display,
            "elapsed_seconds": self._elapsed(job),
            "queued_wait_seconds": idle_wait,
            "last_activity_at": job.get("last_activity_at"),
            "process_pid": current_pid,
            "process_alive": alive,
            "resource_usage": resource,
            "cancellation_requested": bool(job.get("cancel_requested")),
            "cancellation_status": (
                "cancelled"
                if status == CANCELLED
                else ("requested" if job.get("cancel_requested") else "none")
            ),
            "warnings": list(job.get("warnings") or [])[:50],
            "warning_count": len(job.get("warnings") or []),
        }

    def inspect(
        self, evidence_id: str, *, refresh_engine: bool = False
    ) -> dict[str, Any]:
        record = self._require_memory(evidence_id)
        existing = self.store.get_evidence(evidence_id)
        if existing is None:
            self.sync_evidence(record)
        engine = self.engine.probe_engine(force=refresh_engine)
        symbol_status = self.symbols.diagnostics()
        image_info = self._image_info(record)
        plugins = [
            self._plugin_payload(engine, spec)
            for spec in self.registry.list_specs()
        ]
        snapshot = build_snapshot(
            self.store,
            evidence_id=evidence_id,
            record_source_sha256=record.source_sha256,
        )
        latest = snapshot.get("job")
        executions = snapshot.get("executions") or []
        if latest:
            latest = {**latest, "executions": executions}
        warnings = list(record.warnings)
        if snapshot.get("job") is not None:
            warnings.extend(snapshot.get("warnings") or [])
        if not image_info.supported:
            warnings.append(
                f"memory format {image_info.format} is not marked supported by "
                "the verified Volatility layers"
            )
        if not engine.available and engine.error:
            warnings.append(engine.error)
        if engine.available and not engine.version_supported:
            warnings.append(
                f"Volatility {engine.version} is not in the verified set "
                f"{list(SUPPORTED_VOLATILITY_VERSIONS)}"
            )
        if symbol_status.get("warning"):
            warnings.append(symbol_status["warning"])
        effective_analysis = {
            "scope": snapshot.get("scope"),
            "analysis_status": snapshot.get("analysis_status"),
            "effective_status": snapshot.get("effective_status"),
            "latest_job_status": snapshot.get("latest_job_status"),
            "stale": bool(snapshot.get("stale")),
            "stale_reason": snapshot.get("stale_reason"),
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": snapshot.get("effective_execution_ids") or [],
            "plugin_coverage": snapshot.get("plugin_coverage") or {},
            "excluded_jobs": snapshot.get("excluded_jobs") or [],
            "compatibility": snapshot.get("compatibility") or {},
            "executions": [
                {
                    key: execution.get(key)
                    for key in (
                        "execution_id",
                        "job_id",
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
                        "completed_at",
                    )
                }
                | {
                    "effective_role": execution.get("_effective_role"),
                    "pid_scope": execution.get("_pid_scope"),
                }
                for execution in (snapshot.get("effective_executions") or [])
            ],
        }
        return {
            "trust": TRUST_LABEL,
            "evidence": record.to_dict(),
            "memory": {
                "image": image_info.to_dict(),
                "analysis_supported": image_info.os_hint != "linux" and image_info.supported,
                "analysis_blocked_reason": "linux_execution_unverified" if image_info.os_hint == "linux" else None,
                "supported_formats": SUPPORTED_MEMORY_FORMATS,
                "verified_volatility_version": VERIFIED_VOLATILITY_VERSION,
                "supported_volatility_versions": list(
                    SUPPORTED_VOLATILITY_VERSIONS
                ),
                "engine": engine.to_dict(),
                "engine_resolution": {
                    "resolved_executable": engine.resolved_executable,
                    "resolution_source": engine.resolution_source,
                    "candidate_paths": list(engine.candidate_paths or []),
                },
                "symbols": symbol_status,
                "plugins": plugins,
                "linux_support": {
                    "implemented": "capability_detection_only",
                    "verified_against_fixture": False,
                    "note": (
                        "Linux specs are exposed for capability detection; no "
                        "Linux fixture or matching kernel symbols were verified "
                        "in this release."
                    ),
                },
                "latest_job": latest,
                "effective_analysis": effective_analysis,
                "provenance": self.store.list_provenance(evidence_id),
                "limitations": list(_BASE_LIMITATIONS),
            },
            "warnings": list(dict.fromkeys(warnings)),
            "analysis_status": snapshot.get("analysis_status") or "not_analyzed",
            "latest_job_status": snapshot.get("latest_job_status"),
            "effective_status": snapshot.get("effective_status"),
            "effective_analysis": effective_analysis,
            "progress_info": self.job_progress_info(latest) if latest else None,
        }

    def list_plugins(
        self,
        *,
        category: str | None = None,
        supported_os: str | None = None,
        available_only: bool = False,
    ) -> dict[str, Any]:
        engine = self.engine.probe_engine()
        specs = self.registry.list_specs()
        if category:
            specs = [spec for spec in specs if spec.category == category]
        if supported_os:
            specs = [spec for spec in specs if supported_os in spec.supported_os]
        payload = []
        for spec in specs:
            item = self._plugin_payload(engine, spec)
            if available_only and not item["available"]:
                continue
            payload.append(item)
        return {
            "trust": TRUST_LABEL,
            "engine": engine.to_dict(),
            "verified_volatility_version": VERIFIED_VOLATILITY_VERSION,
            "supported_volatility_versions": list(SUPPORTED_VOLATILITY_VERSIONS),
            "default_plugins": list(DEFAULT_PLUGINS),
            "linux_support": {
                "implemented": "capability_detection_only",
                "verified_against_fixture": False,
                "note": (
                    "linux.* specs are capability probes only; they are not "
                    "marked verified without real fixtures and kernel symbols."
                ),
            },
            "plugins": payload,
        }

    # ------------------------------------------------------------------
    # validation / cache identity
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_page(page: int, page_size: int | None, settings: Settings):
        try:
            page_number = int(page)
        except (TypeError, ValueError) as exc:
            raise MemoryValidationError(
                "page must be an integer", code="memory_invalid_page"
            ) from exc
        if page_number < 1:
            raise MemoryValidationError(
                "page must be >= 1", code="memory_invalid_page"
            )
        if page_size is None:
            size = int(settings.memory_page_size_default)
        else:
            try:
                size = int(page_size)
            except (TypeError, ValueError) as exc:
                raise MemoryValidationError(
                    "page_size must be an integer",
                    code="memory_invalid_page_size",
                ) from exc
        if size < 1 or size > int(settings.memory_page_size_max):
            raise MemoryValidationError(
                f"page_size must be between 1 and {settings.memory_page_size_max}",
                code="memory_invalid_page_size",
                details={"max": int(settings.memory_page_size_max)},
            )
        return page_number, size

    def _validate_query(self, query: str | None) -> str | None:
        if query is None:
            return None
        text = str(query).strip()
        if not text:
            return None
        if len(text) > int(self.settings.memory_max_query_length):
            raise MemoryValidationError(
                f"query exceeds {self.settings.memory_max_query_length} characters",
                code="memory_query_too_long",
            )
        return text

    def _normalize_request(
        self,
        plugins: Iterable[str] | str | None,
        params: dict[str, Any] | None,
    ) -> tuple[list[str], dict[str, dict[str, Any]]]:
        if plugins is None:
            requested = list(DEFAULT_PLUGINS)
        elif isinstance(plugins, str):
            requested = [item.strip() for item in plugins.split(",") if item.strip()]
        else:
            requested = [str(item).strip() for item in plugins if str(item).strip()]
        if not requested:
            raise MemoryValidationError(
                "at least one plugin is required",
                code="memory_plugins_required",
            )
        if len(requested) > int(self.settings.memory_max_plugins):
            raise MemoryValidationError(
                f"too many plugins requested (max {self.settings.memory_max_plugins})",
                code="memory_too_many_plugins",
            )
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise MemoryValidationError(
                "params must be an object keyed by plugin_id",
                code="memory_invalid_parameters",
            )
        resolved_ids: list[str] = []
        for identifier in requested:
            spec = self.registry.resolve(identifier)
            if not spec.linux_verified and "linux" in spec.supported_os:
                raise MemoryValidationError(
                    "Linux memory analysis is capability-detection only and is "
                    "not verified against a real Linux fixture/symbol set in this "
                    "release; execution is disabled",
                    code="memory_linux_unverified",
                    details={"plugin": spec.plugin_id},
                )
            if spec.plugin_id not in resolved_ids:
                resolved_ids.append(spec.plugin_id)
        unknown_plugin_params = sorted(set(params) - set(resolved_ids))
        if unknown_plugin_params:
            raise MemoryValidationError(
                "params supplied for plugins that were not requested: "
                + ", ".join(unknown_plugin_params),
                code="memory_invalid_parameters",
            )
        normalized_params: dict[str, dict[str, Any]] = {}
        for plugin_id in resolved_ids:
            spec = self.registry.get(plugin_id)
            raw_params = params.get(plugin_id, {})
            normalized_params[plugin_id] = self.registry.validate_params(
                spec, raw_params
            )
        return resolved_ids, normalized_params

    def _job_cache_key(
        self,
        *,
        record: EvidenceRecord,
        engine,
        symbol_identity: str,
        plugin_ids: list[str],
        params: dict[str, dict[str, Any]],
    ) -> str:
        specs = [self.registry.get(plugin_id) for plugin_id in plugin_ids]
        payload = {
            "evidence_sha256": record.source_sha256,
            "volatility_version": engine.version,
            "parser_version": getattr(
                self.settings, "memory_parser_version", MEMORY_PARSER_VERSION
            ),
            "schema_version": MEMORY_SCHEMA_VERSION,
            "symbol_identity": symbol_identity,
            "plugins": [
                {
                    "plugin_id": spec.plugin_id,
                    "plugin_name": spec.plugin_name,
                    "verified": spec.verified,
                }
                for spec in specs
            ],
            "params": {
                plugin_id: params.get(plugin_id, {})
                for plugin_id in plugin_ids
            },
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest()

    # ------------------------------------------------------------------
    # job lifecycle
    # ------------------------------------------------------------------
    def start_analysis(
        self,
        evidence_id: str,
        *,
        plugins: Iterable[str] | str | None = None,
        params: dict[str, Any] | None = None,
        rebuild: bool = False,
    ) -> dict[str, Any]:
        record = self._require_memory(evidence_id)
        image_info = self._image_info(record)
        if image_info.os_hint == "linux":
            raise MemoryValidationError(
                "Linux memory detected before job creation. Linux execution is not verified in this release; "
                "no Windows plugins were started. A matching Linux kernel ISF and a verified Linux analysis path are required.",
                code="memory_os_unsupported", details={"os":"linux", "format":image_info.format,
                    "analysis_supported":False, "job_started":False,
                    "next_actions":["memory_inspect", "memory_list_plugins"]})
        self.sync_evidence(record)
        plugin_ids, normalized_params = self._normalize_request(plugins, params)
        engine = self.engine.probe_engine()
        symbol_identity = self.symbols.identity()
        cache_key = self._job_cache_key(
            record=record,
            engine=engine,
            symbol_identity=symbol_identity,
            plugin_ids=plugin_ids,
            params=normalized_params,
        )
        active = self.store.latest_job(evidence_id, statuses=ACTIVE_JOB_STATUSES)
        max_active = max(1, int(self.settings.memory_max_concurrent_jobs)) + max(
            0, int(self.settings.memory_max_queued_jobs)
        )
        with self._lock:
            # An active future in this process or a lock owned by another Web/MCP
            # process prevents duplicate work for the same evidence.
            if active is None:
                active = self.store.latest_job(
                    evidence_id, statuses=ACTIVE_JOB_STATUSES
                )
            if active is not None:
                return {
                    "started": False,
                    "cached": False,
                    "trust": TRUST_LABEL,
                    "note": "memory analysis is already running for this evidence",
                    "job": active,
                    "executions": self.store.list_executions(active["job_id"]),
                }
            if not rebuild:
                cached_job = self.store.find_cached_job(evidence_id, cache_key)
                if cached_job is not None:
                    return {
                        "started": False,
                        "cached": True,
                        "trust": TRUST_LABEL,
                        "note": "cached memory analysis matches evidence hash, Volatility version, plugin parameters and symbol identity",
                        "job": cached_job,
                        "executions": self.store.list_executions(cached_job["job_id"]),
                    }
            active_jobs = self.store.list_active_jobs()
            if len(active_jobs) >= max_active:
                return {
                    "started": False,
                    "cached": False,
                    "trust": TRUST_LABEL,
                    "note": (
                        f"memory job queue is full ({len(active_jobs)} active jobs; "
                        f"limit {max_active})"
                    ),
                    "job": active_jobs[0] if active_jobs else None,
                    "executions": [],
                }
            lock_fd = self.job_locks.try_acquire(evidence_id)
            if lock_fd is None:
                current = self.store.latest_job(evidence_id)
                return {
                    "started": False,
                    "cached": False,
                    "trust": TRUST_LABEL,
                    "note": "memory analysis is owned by another process",
                    "job": current,
                }
            job_id = f"memjob_{uuid.uuid4().hex[:12]}"
            now = _now()
            job_data = {
                "job_id": job_id,
                "evidence_id": evidence_id,
                "status": QUEUED,
                "phase": "queued",
                "plugins": plugin_ids,
                "params": normalized_params,
                "source_sha256": record.source_sha256,
                "volatility_version": engine.version,
                "symbol_identity": symbol_identity,
                "job_cache_key": cache_key,
                "progress_percent": 0.0,
                "progress_mode": "determinate" if len(plugin_ids) > 1 else "indeterminate",
                "stage": "queued",
                "last_activity_at": now,
                "parser_version": getattr(
                    self.settings, "memory_parser_version", MEMORY_PARSER_VERSION
                ),
                "total_plugins": len(plugin_ids),
                "created_at": now,
            }
            if not engine.available:
                job_data.update(
                    {
                        "status": ENGINE_UNAVAILABLE,
                        "phase": "ready",
                        "error_code": "memory_engine_unavailable",
                        "error_message": (
                            engine.error
                            or "Volatility 3 engine is unavailable; install "
                            "Volatility 3 or configure DFIR_MEMORY_VOL_COMMAND"
                        ),
                        "warnings": [
                            "Volatility 3 optional subsystem is unavailable; "
                            "no analysis was run"
                        ],
                        "completed_at": _now(),
                    }
                )
                job = self.store.create_job(job_data)
                self.store.add_provenance(
                    {
                        "evidence_id": evidence_id,
                        "job_id": job_id,
                        "source": "volatility3",
                        "sha256": record.source_sha256,
                        "symbol_identity": symbol_identity,
                        "volatility_version": engine.version,
                        "command_sanitized": json.dumps(engine.command),
                    }
                )
                self.job_locks.release(lock_fd)
                return {
                    "started": False,
                    "cached": False,
                    "trust": TRUST_LABEL,
                    "note": "Volatility 3 is unavailable; no analysis ran",
                    "job": job,
                    "executions": [],
                }
            job = self.store.create_job(job_data)
            for plugin_id in plugin_ids:
                spec = self.registry.get(plugin_id)
                self.store.create_execution(
                    {
                        "execution_id": f"memexec_{uuid.uuid4().hex[:12]}",
                        "job_id": job_id,
                        "evidence_id": evidence_id,
                        "plugin_id": plugin_id,
                        "plugin_name": spec.plugin_name,
                        "status": QUEUED,
                        "phase": "queued",
                        "params": normalized_params.get(plugin_id, {}),
                        "cache_key": hashlib.sha256(
                            f"{cache_key}:{plugin_id}".encode("utf-8")
                        ).hexdigest(),
                        "volatility_version": engine.version,
                        "symbol_identity": symbol_identity,
                    }
                )
            self.store.add_provenance(
                {
                    "evidence_id": evidence_id,
                    "job_id": job_id,
                    "source": "volatility3",
                    "sha256": record.source_sha256,
                    "symbol_identity": symbol_identity,
                    "volatility_version": engine.version,
                    "command_sanitized": json.dumps(engine.command),
                }
            )
            try:
                future = self._executor.submit(
                    self._run_job,
                    job_id,
                    evidence_id,
                    plugin_ids,
                    normalized_params,
                )
            except Exception as exc:  # noqa: BLE001 - executor failure
                self.store.update_job(
                    job_id,
                    status="failed",
                    phase="ready",
                    error_code="memory_job_submit_failed",
                    error_message=str(exc)[:500],
                    completed_at=_now(),
                )
                self.job_locks.release(lock_fd)
                raise MemoryValidationError(
                    f"could not submit memory analysis job: {exc}",
                    code="memory_job_submit_failed",
                ) from exc
            self._locks[job_id] = lock_fd
            self._futures[job_id] = future
            future.add_done_callback(
                lambda _fut, _jid=job_id: self._release_job_lock(_jid)
            )
        return {
            "started": True,
            "cached": False,
            "trust": TRUST_LABEL,
            "job": self.store.get_job(job_id),
            "executions": self.store.list_executions(job_id),
        }

    def _release_job_lock(self, job_id: str) -> None:
        with self._lock:
            descriptor = self._locks.pop(job_id, None)
            self._futures.pop(job_id, None)
        if descriptor is not None:
            self.job_locks.release(descriptor)

    def _run_job(
        self,
        job_id: str,
        evidence_id: str,
        plugin_ids: list[str],
        params_by_plugin: dict[str, dict[str, Any]],
    ) -> None:
        cancel_event = threading.Event()
        self._cancel_events[job_id] = cancel_event
        watcher_stop = threading.Event()

        def _watch_db_cancel() -> None:
            last_heartbeat = 0.0
            while not watcher_stop.wait(0.5):
                try:
                    current = self.store.get_job(job_id)
                    if current is None:
                        return
                    if current.get("cancel_requested"):
                        cancel_event.set()
                        return
                    now_monotonic = time.monotonic()
                    current_pid = current.get("current_pid")
                    if (
                        current.get("status") == RUNNING
                        and current_pid
                        and now_monotonic - last_heartbeat >= 2.0
                    ):
                        last_heartbeat = now_monotonic
                        alive = self._pid_alive(current_pid)
                        usage = self._resource_usage(current_pid) if alive else {}
                        self.store.update_job(
                            job_id,
                            last_activity_at=_now(),
                            resource_usage=usage,
                        )
                except Exception:  # noqa: BLE001 - cancellation poll is best effort
                    return

        watcher = threading.Thread(
            target=_watch_db_cancel,
            name=f"dfir-memory-cancel-{job_id}",
            daemon=True,
        )
        watcher.start()
        try:
            self.store.update_job(
                job_id,
                status=RUNNING,
                phase="running",
                started_at=_now(),
                stage="starting",
                last_activity_at=_now(),
                current_pid=None,
                progress_mode="determinate" if len(plugin_ids) > 1 else "indeterminate",
                current_plugin=None,
            )
            record = self.evidence.get(evidence_id)
            image_path = self.evidence.ensure_image(record)
            image_info = self._image_info(record)
            engine = self.engine.probe_engine()
            symbol_identity = self.symbols.identity()
            executions = {
                item["plugin_id"]: item
                for item in self.store.list_executions(job_id)
            }
            total = max(1, len(plugin_ids))
            accumulated_warnings: list[str] = []
            fatal: str | None = None
            for index, plugin_id in enumerate(plugin_ids):
                execution = executions.get(plugin_id)
                if execution is None:
                    continue
                if cancel_event.is_set():
                    self.store.update_execution(
                        execution["execution_id"],
                        status=CANCELLED,
                        phase="ready",
                        error_code="memory_cancelled",
                        error_message="analysis was cancelled before this plugin started",
                        completed_at=_now(),
                    )
                    continue
                self.store.update_execution(
                    execution["execution_id"],
                    status=RUNNING,
                    phase="running",
                    started_at=_now(),
                )
                self.store.update_job(
                    job_id,
                    current_plugin=plugin_id,
                    phase="running",
                    stage="starting_plugin",
                    last_activity_at=_now(),
                    progress_mode=(
                        "determinate" if total > 1 else "indeterminate"
                    ),
                    progress_percent=round(100.0 * index / total, 1),
                )
                spec = self.registry.resolve(plugin_id)
                progress_state = {"last_write": 0.0, "last_value": -1.0}

                def _on_process_start(pid: int, _plugin: str = plugin_id) -> None:
                    self.store.update_job(
                        job_id,
                        current_pid=int(pid),
                        stage="plugin_running",
                        last_activity_at=_now(),
                        resource_usage=self._resource_usage(pid),
                    )

                def _on_progress(percent: float, _index: int = index) -> None:
                    overall = round(100.0 * (_index + float(percent) / 100.0) / total, 1)
                    now_monotonic = time.monotonic()
                    if (
                        abs(overall - progress_state["last_value"]) >= 0.5
                        or now_monotonic - progress_state["last_write"] >= 0.5
                    ):
                        progress_state["last_write"] = now_monotonic
                        progress_state["last_value"] = overall
                        self.store.update_job(
                            job_id,
                            progress_percent=overall,
                            progress_mode="determinate",
                            stage="plugin_running",
                            last_activity_at=_now(),
                            resource_usage=self._resource_usage(
                                self.store.get_job(job_id).get("current_pid")
                                if self.store.get_job(job_id)
                                else None
                            ),
                        )

                run = self.engine.run_plugin(
                    spec,
                    image_path=str(image_path),
                    params=params_by_plugin.get(plugin_id, {}),
                    cancel_event=cancel_event,
                    evidence_id=evidence_id,
                    image_info=image_info,
                    on_process_start=_on_process_start,
                    progress_callback=_on_progress,
                )
                warnings = list(run.warnings)
                status = run.status
                error_code = run.error_code
                error_message = run.error_message
                completeness = run.completeness
                completeness_cause = run.completeness_cause
                result_diagnostics = dict(run.result_diagnostics or {})
                rows_stored = 0
                truncated = bool(run.stdout_truncated or run.stderr_truncated)
                if status in {COMPLETED, PARTIAL} and run.rows:
                    self.store.update_job(
                        job_id,
                        stage="parsing_output",
                        last_activity_at=_now(),
                        current_pid=None,
                    )
                    try:
                        parsed = parse_plugin_output(
                            plugin_id,
                            run.rows,
                            max_records=int(self.settings.memory_max_records),
                        )
                    except Exception as exc:  # noqa: BLE001 - parser failure is explicit
                        status = PLUGIN_FAILED
                        error_code = "memory_parser_error"
                        error_message = str(exc)[:500]
                        completeness = "parser_failure"
                        completeness_cause = "parser_error"
                    else:
                        warnings.extend(parsed.warnings)
                        if parsed.truncated:
                            truncated = True
                            status = PARTIAL
                            error_code = error_code or "memory_partial_output"
                            error_message = error_message or (
                                "records were truncated by the configured limit"
                            )
                            completeness = "truncated"
                            completeness_cause = "record_limit"
                        self.store.update_job(
                            job_id,
                            stage="storing_records",
                            last_activity_at=_now(),
                        )
                        rows_stored = self.store.replace_execution_records(
                            evidence_id=evidence_id,
                            job_id=job_id,
                            execution_id=execution["execution_id"],
                            plugin_id=plugin_id,
                            records=parsed.records,
                        )
                self.store.update_job(
                    job_id,
                    stage="finishing_plugin",
                    last_activity_at=_now(),
                    current_pid=None,
                )
                result_diagnostics.update(
                    {
                        "completeness": completeness,
                        "completeness_cause": completeness_cause,
                        "rows_stored": rows_stored,
                        "warnings_count": len(warnings),
                        "plugin_id": plugin_id,
                    }
                )
                self.store.update_execution(
                    execution["execution_id"],
                    status=status,
                    phase="ready",
                    exit_code=run.exit_code,
                    duration_ms=round(run.duration_ms, 2),
                    rows_seen=len(run.rows),
                    rows_stored=rows_stored,
                    truncated=truncated,
                    warnings=warnings,
                    completeness=completeness,
                    completeness_cause=completeness_cause,
                    result_diagnostics=result_diagnostics,
                    error_code=error_code,
                    error_message=error_message,
                    stdout_excerpt=run.stdout_excerpt,
                    stderr_excerpt=run.stderr_excerpt,
                    command=run.command,
                    volatility_version=run.volatility_version or engine.version,
                    symbol_identity=run.symbol_identity or symbol_identity,
                    completed_at=_now(),
                    cached=False,
                )
                accumulated_warnings.extend(
                    f"{plugin_id}: {warning}" for warning in warnings
                )
                # Automatic symbol download can populate the configured symbol
                # directory during a plugin run. Refresh the job identity/cache key
                # so subsequent requests reuse the result that used those symbols.
                refreshed_identity = self.symbols.identity()
                if refreshed_identity != symbol_identity:
                    symbol_identity = refreshed_identity
                    try:
                        refreshed_cache_key = self._job_cache_key(
                            record=record,
                            engine=engine,
                            symbol_identity=symbol_identity,
                            plugin_ids=plugin_ids,
                            params=params_by_plugin,
                        )
                        self.store.update_job(
                            job_id,
                            symbol_identity=symbol_identity,
                            job_cache_key=refreshed_cache_key,
                        )
                    except Exception:  # noqa: BLE001 - cache refresh is best effort
                        logger.exception(
                            "could not refresh symbol cache identity for job %s",
                            job_id,
                        )
                if status in {
                    ENGINE_UNAVAILABLE,
                    UNSUPPORTED_IMAGE,
                    MISSING_SYMBOLS,
                    INVALID_IMAGE,
                    TIMEOUT,
                    CANCELLED,
                }:
                    fatal = status
                    break
            # Mark any remaining queued/running executions as skipped.
            for execution in self.store.list_executions(job_id):
                if execution["status"] in {QUEUED, RUNNING}:
                    self.store.update_execution(
                        execution["execution_id"],
                        status=SKIPPED,
                        phase="ready",
                        error_code="memory_skipped",
                        error_message=(
                            f"not run after {fatal or 'cancellation'}"
                        ),
                        completed_at=_now(),
                    )
            execs = self.store.list_executions(job_id)
            succeeded = [
                execution
                for execution in execs
                if execution["status"] in {COMPLETED, PARTIAL}
            ]
            failed_execs = [
                execution
                for execution in execs
                if execution["status"]
                in {
                    PLUGIN_FAILED,
                    TIMEOUT,
                    UNSUPPORTED_IMAGE,
                    MISSING_SYMBOLS,
                    INVALID_IMAGE,
                    ENGINE_UNAVAILABLE,
                    PLUGIN_UNAVAILABLE,
                }
            ]
            cancelled_any = cancel_event.is_set() or any(
                execution["status"] == CANCELLED for execution in execs
            )
            timed_out = any(execution["status"] == TIMEOUT for execution in execs)
            if cancelled_any:
                job_status = CANCELLED
            elif succeeded:
                if len(succeeded) == len(execs) and all(
                    execution["status"] == COMPLETED for execution in execs
                ):
                    job_status = COMPLETED
                else:
                    job_status = PARTIAL
            elif fatal:
                job_status = fatal
            elif timed_out:
                job_status = TIMEOUT
            elif failed_execs:
                priority = [
                    MISSING_SYMBOLS,
                    UNSUPPORTED_IMAGE,
                    INVALID_IMAGE,
                    ENGINE_UNAVAILABLE,
                    PLUGIN_UNAVAILABLE,
                    TIMEOUT,
                    PLUGIN_FAILED,
                ]
                statuses = {execution["status"] for execution in failed_execs}
                job_status = next(
                    (item for item in priority if item in statuses),
                    PLUGIN_FAILED,
                )
            else:
                job_status = PLUGIN_FAILED
            error_execution = next(
                (
                    execution
                    for execution in execs
                    if execution.get("error_message")
                    and execution["status"] != COMPLETED
                ),
                None,
            )
            job_error_code = (
                error_execution.get("error_code") if error_execution else None
            ) or ("memory_cancelled" if job_status == CANCELLED else None)
            job_error_message = (
                error_execution.get("error_message") if error_execution else None
            )
            if job_status == CANCELLED and not job_error_message:
                job_error_message = "analysis was cancelled"
            if succeeded:
                try:
                    self._create_findings(evidence_id, job_id, execs)
                except Exception as exc:  # noqa: BLE001 - findings are derived output
                    logger.exception("memory finding generation failed for %s", job_id)
                    accumulated_warnings.append(
                        f"finding generation failed: {str(exc)[:300]}"
                    )
            self.store.update_job(
                job_id,
                status=job_status,
                phase="ready",
                progress_percent=100.0,
                progress_mode="determinate",
                stage="ready",
                last_activity_at=_now(),
                current_pid=None,
                completed_plugins=len(succeeded),
                failed_plugins=len(execs) - len(succeeded),
                current_plugin=None,
                error_code=job_error_code,
                error_message=job_error_message,
                warnings=list(dict.fromkeys(accumulated_warnings))[:200],
                completed_at=_now(),
                cancel_requested=cancelled_any,
            )
        except Exception as exc:  # noqa: BLE001 - background job boundary
            logger.exception("memory analysis job %s failed", job_id)
            self.store.update_job(
                job_id,
                status="failed",
                phase="ready",
                error_code="memory_job_failed",
                error_message=str(exc)[:1000],
                current_plugin=None,
                completed_at=_now(),
            )
            for execution in self.store.list_executions(job_id):
                if execution["status"] in {QUEUED, RUNNING}:
                    self.store.update_execution(
                        execution["execution_id"],
                        status=PLUGIN_FAILED,
                        phase="ready",
                        error_code="memory_job_failed",
                        error_message=str(exc)[:1000],
                        completed_at=_now(),
                    )
        finally:
            watcher_stop.set()
            watcher.join(timeout=1.0)
            self._cancel_events.pop(job_id, None)

    def _create_findings(
        self,
        evidence_id: str,
        job_id: str,
        executions: list[dict[str, Any]],
    ) -> None:
        succeeded = {
            execution["plugin_id"]
            for execution in executions
            if execution["status"] in {COMPLETED, PARTIAL}
        }
        processes_by_plugin: dict[str, list[dict[str, Any]]] = {}
        for plugin_id in ("windows.pslist", "windows.psscan", "windows.pstree"):
            if plugin_id in succeeded:
                processes_by_plugin[plugin_id] = self.store.list_all_processes(
                    evidence_id, job_id, plugin_id, limit=int(self.settings.memory_max_records)
                )
        network_rows = (
            self.store.query_network(
                evidence_id,
                job_id,
                page=1,
                page_size=max(1, min(int(self.settings.memory_max_records), 10_000)),
            )["items"]
            if "windows.netscan" in succeeded
            else []
        )
        malfind_rows = (
            self.store.query_records(
                evidence_id,
                job_id,
                plugin_id="windows.malfind",
                page=1,
                page_size=max(1, min(int(self.settings.memory_max_records), 10_000)),
            )["items"]
            if "windows.malfind" in succeeded
            else []
        )
        vad_rows = (
            self.store.query_records(
                evidence_id,
                job_id,
                plugin_id="windows.vadinfo",
                page=1,
                page_size=max(1, min(int(self.settings.memory_max_records), 10_000)),
            )["items"]
            if "windows.vadinfo" in succeeded
            else []
        )
        cmdline_rows = (
            self.store.query_records(
                evidence_id,
                job_id,
                plugin_id="windows.cmdline",
                page=1,
                page_size=max(1, min(int(self.settings.memory_max_records), 10_000)),
            )["items"]
            if "windows.cmdline" in succeeded
            else []
        )
        findings = generate_findings(
            processes_by_plugin=processes_by_plugin,
            network_rows=network_rows,
            malfind_rows=malfind_rows,
            vad_rows=vad_rows,
            cmdline_rows=cmdline_rows,
            max_findings=int(self.settings.memory_max_findings),
        )
        for finding in findings:
            finding["created_at"] = _now()
        self.store.replace_findings(
            evidence_id=evidence_id, job_id=job_id, findings=findings
        )

    def job_status(self, job_id: str) -> dict[str, Any]:
        job = self.store.get_job(job_id)
        if job is None:
            raise MemoryJobNotFound(
                f"unknown memory job id: {job_id}",
                code="memory_job_not_found",
                details={"job_id": job_id},
            )
        executions = self.store.list_executions(job_id)
        progress_info = self.job_progress_info(job)
        return {
            "trust": TRUST_LABEL,
            "job": job,
            "executions": executions,
            "elapsed_seconds": self._elapsed(job),
            "progress_info": progress_info,
            "execution_status_summary": _execution_status_summary(executions),
            "limitations": list(_BASE_LIMITATIONS[:2]),
        }

    @staticmethod
    def _elapsed(job: dict[str, Any]) -> float | None:
        if not job.get("started_at"):
            return None
        end = job.get("completed_at") or _now()
        try:
            start = datetime.fromisoformat(str(job["started_at"]).replace("Z", "+00:00"))
            finish = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
        except ValueError:
            return None
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if finish.tzinfo is None:
            finish = finish.replace(tzinfo=timezone.utc)
        return round((finish - start).total_seconds(), 2)

    def cancel_analysis(self, job_id: str) -> dict[str, Any]:
        job = self.store.get_job(job_id)
        if job is None:
            raise MemoryJobNotFound(
                f"unknown memory job id: {job_id}",
                code="memory_job_not_found",
                details={"job_id": job_id},
            )
        if job["status"] not in ACTIVE_JOB_STATUSES:
            return {
                "trust": TRUST_LABEL,
                "cancelled": False,
                "note": f"job is already {job['status']}",
                "job": job,
            }
        self.store.update_job(job_id, cancel_requested=True)
        with self._lock:
            event = self._cancel_events.get(job_id)
            if event is not None:
                event.set()
            future = self._futures.get(job_id)
            if future is not None and future.cancel():
                self.store.update_job(
                    job_id,
                    status=CANCELLED,
                    phase="ready",
                    error_code="memory_cancelled",
                    error_message="analysis was cancelled before start",
                    completed_at=_now(),
                )
                for execution in self.store.list_executions(job_id):
                    if execution["status"] in {QUEUED, RUNNING}:
                        self.store.update_execution(
                            execution["execution_id"],
                            status=CANCELLED,
                            phase="ready",
                            error_code="memory_cancelled",
                            error_message="analysis was cancelled",
                            completed_at=_now(),
                        )
                self._release_job_lock(job_id)
        updated = self.store.get_job(job_id)
        assert updated is not None
        return {
            "trust": TRUST_LABEL,
            "cancelled": True,
            "note": (
                "cancellation requested; running plugin process is terminated "
                "and the job state is updated by the worker"
            ),
            "job": updated,
        }

    # ------------------------------------------------------------------
    # query helpers
    # ------------------------------------------------------------------
    def _resolve_job(
        self, evidence_id: str, job_id: str | None
    ) -> tuple[EvidenceRecord, dict[str, Any] | None, list[dict[str, Any]]]:
        record = self._require_memory(evidence_id)
        if job_id:
            job = self.store.get_job(str(job_id))
            if job is None:
                raise MemoryJobNotFound(
                    f"unknown memory job id: {job_id}",
                    code="memory_job_not_found",
                )
            if job["evidence_id"] != evidence_id:
                raise MemoryValidationError(
                    "job does not belong to this memory evidence",
                    code="memory_job_evidence_mismatch",
                    details={
                        "job_id": job_id,
                        "job_evidence_id": job["evidence_id"],
                        "evidence_id": evidence_id,
                    },
                )
        else:
            job = self.store.latest_job(evidence_id)
        executions = self.store.list_executions(job["job_id"]) if job else []
        return record, job, executions

    def _query_status(
        self,
        job: dict[str, Any] | None,
        executions: list[dict[str, Any]],
    ) -> tuple[str, list[str]]:
        if job is None:
            return "not_analyzed", ["No memory analysis has been run for this evidence yet."]
        warnings: list[str] = []
        if job["status"] not in {COMPLETED, PARTIAL}:
            warnings.append(
                f"Latest analysis job status is {job['status']}; no completed result set is available."
            )
            if job.get("error_message"):
                warnings.append(str(job["error_message"]))
        elif job["status"] == PARTIAL:
            warnings.append(
                "Some plugins failed, timed out, were cancelled or produced partial/truncated output."
            )
        warnings.extend(str(item) for item in (job.get("warnings") or []))
        return str(job["status"]), warnings

    def overview(
        self, evidence_id: str, job_id: str | None = None
    ) -> dict[str, Any]:
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        engine = self.engine.probe_engine()
        symbol_status = self.symbols.diagnostics()
        image_info = self._image_info(record)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        os_info: dict[str, Any] = {
            "os_candidate": None,
            "kernel_build": None,
            "kernel_version": None,
            "architecture": None,
            "memory_layer": None,
            "os_detection_claimed": False,
        }
        counts: dict[str, Any] = {}
        if self._effective_usable(snapshot):
            info_executions = self._effective_execution_ids(
                snapshot, ["windows.info"]
            )
            if info_executions:
                info_records = self.store.query_records(
                    evidence_id,
                    execution_ids=info_executions,
                    plugin_id="windows.info",
                    page=1,
                    page_size=500,
                )["items"]
                parsed = [
                    ParsedRecord(
                        record_type=item.get("record_type") or "info",
                        record_index=int(item.get("record_index") or 0),
                        fields=dict(item.get("data") or {}),
                    )
                    for item in info_records
                ]
                os_info = extract_overview_fields(parsed)
            counts = self.store.record_counts(
                evidence_id,
                execution_ids=snapshot.get("effective_execution_ids") or [],
                job_ids=snapshot.get("finding_job_ids") or [],
            )
            counts["findings"] = self._merge_effective_findings(
                evidence_id, snapshot, page=1, page_size=1
            )["total"]
        job_block = snapshot.get("job")
        latest_executions = snapshot.get("executions") or []
        if job_block is not None:
            job_block = {**job_block, "executions": latest_executions}
        effective_analysis = {
            "scope": snapshot.get("scope"),
            "explicit_job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "effective_status": snapshot.get("effective_status"),
            "latest_job_status": snapshot.get("latest_job_status"),
            "stale": bool(snapshot.get("stale")),
            "stale_reason": snapshot.get("stale_reason"),
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": snapshot.get("effective_execution_ids") or [],
            "plugin_coverage": snapshot.get("plugin_coverage") or {},
            "excluded_jobs": snapshot.get("excluded_jobs") or [],
            "compatibility": snapshot.get("compatibility") or {},
            "executions": [
                {
                    key: execution.get(key)
                    for key in (
                        "execution_id",
                        "job_id",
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
                        "completed_at",
                    )
                }
                | {
                    "effective_role": execution.get("_effective_role"),
                    "pid_scope": execution.get("_pid_scope"),
                }
                for execution in (snapshot.get("effective_executions") or [])
            ],
        }
        return {
            "trust": TRUST_LABEL,
            "evidence": record.to_dict(),
            "memory": {
                "image": image_info.to_dict(),
                "analysis_supported": image_info.os_hint != "linux" and image_info.supported,
                "analysis_blocked_reason": "linux_execution_unverified" if image_info.os_hint == "linux" else None,
                "supported_formats": SUPPORTED_MEMORY_FORMATS,
                "engine": engine.to_dict(),
                "symbols": symbol_status,
                "plugins": [
                    self._plugin_payload(engine, spec)
                    for spec in self.registry.list_specs()
                ],
                "default_plugins": list(DEFAULT_PLUGINS),
                "linux_support": {
                    "implemented": "capability_detection_only",
                    "verified_against_fixture": False,
                },
            },
            "analysis_status": status,
            "latest_job_status": snapshot.get("latest_job_status"),
            "effective_status": snapshot.get("effective_status"),
            "effective_analysis": effective_analysis,
            "job": job_block,
            "executions": latest_executions,
            "os": os_info,
            "counts": counts,
            "progress_info": self.job_progress_info(job_block) if job_block else None,
            "warnings": list(dict.fromkeys(warnings)),
            "limitations": list(_BASE_LIMITATIONS),
        }

    def list_processes(
        self,
        evidence_id: str,
        *,
        job_id: str | None = None,
        plugin_id: str | None = None,
        query: str | None = None,
        pid: int | None = None,
        sort: str = "pid",
        sort_dir: str = "asc",
        page: int = 1,
        page_size: int | None = None,
        filters: dict[str, Any] | None = None,
        preset: str | None = None,
    ) -> dict[str, Any]:
        page_number, size = self._validate_page(page, page_size, self.settings)
        query_text = self._validate_query(query)
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        selected_plugin = None
        if plugin_id:
            spec = self.registry.resolve(plugin_id)
            if spec.plugin_id not in PROCESS_PLUGINS:
                raise MemoryValidationError(
                    f"{spec.plugin_id} is not a process plugin",
                    code="memory_invalid_plugin",
                )
            selected_plugin = spec.plugin_id
        if not self._effective_usable(snapshot):
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": selected_plugin,
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "warnings": warnings,
                "limitations": list(_BASE_LIMITATIONS),
            }
        resolved_filters: dict[str, Any] | None = None
        preset_info = None
        if filters is not None or preset is not None:
            resolved = self._resolve_filters(
                evidence_id, snapshot, "process", filters, preset
            )
            if resolved.get("empty_reason"):
                return {
                    "trust": TRUST_LABEL,
                    "evidence_id": evidence_id,
                    "job_id": snapshot.get("explicit_job_id"),
                    "analysis_status": status,
                    "plugin_id": selected_plugin,
                    "items": [],
                    "total": 0,
                    "page": page_number,
                    "page_size": size,
                    "total_pages": 0,
                    "has_more": False,
                    "effective_job_ids": snapshot.get("effective_job_ids") or [],
                    "filters": resolved["filters"],
                    "preset": resolved.get("preset"),
                    "warnings": warnings + [resolved["empty_reason"]],
                    "limitations": list(_BASE_LIMITATIONS),
                }
            resolved_filters = resolved["filters"]
            preset_info = resolved.get("preset")
            if not resolved_filters.get("plugin_id") and selected_plugin:
                pass
        if selected_plugin is None:
            for candidate in PROCESS_PLUGINS:
                if self._effective_executions_for_plugin(snapshot, candidate):
                    selected_plugin = candidate
                    break
        effective_executions = (
            self._effective_executions_for_plugin(snapshot, selected_plugin)
            if selected_plugin
            else []
        )
        if selected_plugin is None or not effective_executions:
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": selected_plugin,
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "filters": resolved_filters,
                "preset": preset_info,
                "warnings": warnings
                + [
                    "No successful process plugin results are available in the effective analysis."
                ],
                "limitations": list(_BASE_LIMITATIONS),
            }
        execution_ids = [
            execution["execution_id"] for execution in effective_executions
        ]
        page_data = self.store.query_processes(
            evidence_id,
            execution_ids=execution_ids,
            plugin_ids=[selected_plugin],
            filters=resolved_filters,
            query=query_text,
            pid=pid,
            sort=sort,
            sort_dir=sort_dir,
            page=page_number,
            page_size=size,
        )
        command_executions=self._effective_executions_for_plugin(snapshot,"windows.cmdline")
        command_ids=[e["execution_id"] for e in command_executions]
        command_rows=self.store.query_records(evidence_id,execution_ids=command_ids,
            plugin_id="windows.cmdline",page=1,page_size=10000) if command_ids else {"items":[]}
        by_pid={}
        for command in command_rows["items"]:
            args=(command.get("data") or {}).get("args")
            if args:
                by_pid.setdefault(command.get("pid"),set()).add(str(args))
        for process in page_data.get("items",[]):
            candidates=sorted(by_pid.get(process.get("pid"),set()))
            process["cmdline_text"]=candidates[0] if len(candidates)==1 else None
            process["cmdline_candidates"]=candidates[:5] if len(candidates)>1 else []
            process["cmdline_match_basis"]="PID in effective cmdline execution; PID reuse is not ruled out" if candidates else None
        if command_rows.get("has_more"):
            warnings.append("Command-line enrichment was limited to 10000 records; missing text is not proof of an empty command line.")
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "plugin_id": selected_plugin,
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": execution_ids,
            "effective_roles": sorted(
                {str(execution.get("_effective_role")) for execution in effective_executions}
            ),
            "filters": resolved_filters,
            "preset": preset_info,
            "wow64_note": (
                "WOW64/32-bit process state is reported per record in the wow64 field; "
                "an empty related plugin result is never inferred from WOW64 alone."
            ),
            **page_data,
            "warnings": list(dict.fromkeys(warnings)),
            "limitations": list(_BASE_LIMITATIONS),
        }

    def network_connections(
        self,
        evidence_id: str,
        *,
        job_id: str | None = None,
        query: str | None = None,
        proto: str | None = None,
        pid: int | None = None,
        sort: str = "pid",
        sort_dir: str = "asc",
        page: int = 1,
        page_size: int | None = None,
        filters: dict[str, Any] | None = None,
        preset: str | None = None,
    ) -> dict[str, Any]:
        page_number, size = self._validate_page(page, page_size, self.settings)
        query_text = self._validate_query(query)
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        if not self._effective_usable(snapshot):
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": "windows.netscan",
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "warnings": warnings,
                "limitations": list(_BASE_LIMITATIONS),
            }
        resolved_filters: dict[str, Any] | None = None
        preset_info = None
        if filters is not None or preset is not None:
            resolved = self._resolve_filters(
                evidence_id, snapshot, "network", filters, preset
            )
            if resolved.get("empty_reason"):
                return {
                    "trust": TRUST_LABEL,
                    "evidence_id": evidence_id,
                    "job_id": snapshot.get("explicit_job_id"),
                    "analysis_status": status,
                    "plugin_id": "windows.netscan",
                    "items": [],
                    "total": 0,
                    "page": page_number,
                    "page_size": size,
                    "total_pages": 0,
                    "has_more": False,
                    "effective_job_ids": snapshot.get("effective_job_ids") or [],
                    "filters": resolved["filters"],
                    "preset": resolved.get("preset"),
                    "warnings": warnings + [resolved["empty_reason"]],
                    "limitations": list(_BASE_LIMITATIONS),
                }
            resolved_filters = resolved["filters"]
            preset_info = resolved.get("preset")
        effective_executions = self._effective_executions_for_plugin(
            snapshot, "windows.netscan"
        )
        if not effective_executions:
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": "windows.netscan",
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "filters": resolved_filters,
                "preset": preset_info,
                "warnings": warnings
                + ["windows.netscan has not completed successfully in the effective analysis."],
                "limitations": list(_BASE_LIMITATIONS),
            }
        execution_ids = [
            execution["execution_id"] for execution in effective_executions
        ]
        page_data = self.store.query_network(
            evidence_id,
            execution_ids=execution_ids,
            filters=resolved_filters,
            query=query_text,
            proto=proto,
            pid=pid,
            sort=sort,
            sort_dir=sort_dir,
            page=page_number,
            page_size=size,
        )
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "plugin_id": "windows.netscan",
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": execution_ids,
            "filters": resolved_filters,
            "preset": preset_info,
            "address_scope_fields": [
                "local_scope",
                "foreign_scope",
                "local_address_scope",
                "remote_address_scope",
            ],
            "address_scope_note": (
                "Address scopes classify IP literals only (public/private/loopback/"
                "link_local/shared_address_space/multicast/unspecified/documentation/"
                "reserved/unknown). A public scope is not maliciousness."
            ),
            **page_data,
            "warnings": list(dict.fromkeys(warnings)),
            "limitations": list(_BASE_LIMITATIONS),
        }

    def query_results(
        self,
        evidence_id: str,
        *,
        job_id: str | None = None,
        plugin_id: str | None = None,
        query: str | None = None,
        pid: int | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> dict[str, Any]:
        page_number, size = self._validate_page(page, page_size, self.settings)
        query_text = self._validate_query(query)
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        usable = self._effective_usable(snapshot)
        if plugin_id is None:
            executions = (
                snapshot.get("effective_executions") or []
                if usable
                else snapshot.get("executions") or []
            )
            counts = {}
            if usable:
                counts = self.store.record_counts(
                    evidence_id,
                    execution_ids=snapshot.get("effective_execution_ids") or [],
                    job_ids=snapshot.get("finding_job_ids") or [],
                )
                counts["findings"] = self._merge_effective_findings(
                    evidence_id, snapshot, page=1, page_size=1
                )["total"]
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": None,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "effective_execution_ids": snapshot.get("effective_execution_ids") or [],
                "plugin_coverage": snapshot.get("plugin_coverage") or {},
                "executions": executions,
                "counts": counts,
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "warnings": warnings
                + ["Specify plugin_id to query paginated structured records."],
                "limitations": list(_BASE_LIMITATIONS),
            }
        spec = self.registry.resolve(plugin_id)
        plugin = spec.plugin_id
        if not usable:
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": plugin,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "warnings": warnings,
                "limitations": list(_BASE_LIMITATIONS),
            }
        effective_execution_list = self._effective_executions_for_plugin(
            snapshot, plugin
        )
        if not effective_execution_list:
            latest_execution = next(
                (
                    item
                    for item in (snapshot.get("executions") or [])
                    if item.get("plugin_id") == plugin
                ),
                None,
            )
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "plugin_id": plugin,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "execution": latest_execution,
                "executions": [],
                "warnings": warnings
                + [
                    f"{plugin} has no completed/partial results in the effective analysis."
                ],
                "limitations": list(_BASE_LIMITATIONS),
            }
        execution = effective_execution_list[0]
        execution_ids = [
            item["execution_id"] for item in effective_execution_list
        ]
        if plugin in PROCESS_PLUGINS:
            page_data = self.store.query_processes(
                evidence_id,
                execution_ids=execution_ids,
                plugin_ids=[plugin],
                query=query_text,
                pid=pid,
                page=page_number,
                page_size=size,
            )
        elif plugin in NETWORK_PLUGINS:
            page_data = self.store.query_network(
                evidence_id,
                execution_ids=execution_ids,
                query=query_text,
                pid=pid,
                page=page_number,
                page_size=size,
            )
        else:
            page_data = self.store.query_records(
                evidence_id,
                execution_ids=execution_ids,
                plugin_id=plugin,
                pid=pid,
                query=query_text,
                page=page_number,
                page_size=size,
            )
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "plugin_id": plugin,
            "execution": execution,
            "executions": effective_execution_list,
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": execution_ids,
            **page_data,
            "warnings": list(dict.fromkeys(warnings)),
            "limitations": list(_BASE_LIMITATIONS),
        }

    def process_tree(
        self, evidence_id: str, *, job_id: str | None = None
    ) -> dict[str, Any]:
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        if not self._effective_usable(snapshot):
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "source_plugin": None,
                "roots": [],
                "node_count": 0,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "warnings": warnings,
                "limitations": list(_BASE_LIMITATIONS),
            }
        source_plugin = None
        rows: list[dict[str, Any]] = []
        for candidate in ("windows.pstree", "windows.pslist", "windows.psscan"):
            executions = self._effective_executions_for_plugin(snapshot, candidate)
            if not executions:
                continue
            candidate_rows = self.store.list_all_processes(
                evidence_id,
                execution_ids=[item["execution_id"] for item in executions],
                plugin_id=candidate,
                limit=5_000,
            )
            if candidate_rows:
                seen_keys: set[str] = set()
                for row in candidate_rows:
                    key = str(row.get("process_key") or f"row:{row.get('id')}")
                    if key in seen_keys:
                        continue
                    seen_keys.add(key)
                    rows.append(row)
                source_plugin = candidate
                break
        effective_execution_ids = list(
            {
                item["execution_id"]
                for item in self._effective_executions_for_plugin(snapshot, source_plugin)
            }
        ) if source_plugin else []
        if source_plugin is None:
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "source_plugin": None,
                "roots": [],
                "node_count": 0,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "effective_execution_ids": [],
                "warnings": warnings
                + ["No successful process records are available for a tree in the effective analysis."],
                "limitations": list(_BASE_LIMITATIONS),
            }
        nodes: dict[str, dict[str, Any]] = {}
        order: list[str] = []
        for row in rows:
            key = str(row.get("process_key") or f"row:{row.get('id')}")
            node = {
                "process_key": key,
                "pid": row.get("pid"),
                "ppid": row.get("ppid"),
                "image_name": row.get("image_name"),
                "offset": row.get("offset"),
                "create_time": row.get("create_time"),
                "exit_time": row.get("exit_time"),
                "cmdline": row.get("cmdline"),
                "path": row.get("path"),
                "tree_depth": row.get("tree_depth"),
                "children": [],
            }
            nodes[key] = node
            order.append(key)
        pid_candidates: dict[int, list[str]] = {}
        for key, node in nodes.items():
            if node["pid"] is not None:
                pid_candidates.setdefault(int(node["pid"]), []).append(key)
        roots: list[dict[str, Any]] = []
        attached: set[str] = set()
        tree_warnings: list[str] = list(warnings)
        ambiguous_parents = 0
        if source_plugin == "windows.pstree":
            for key in order:
                node = nodes[key]
                parent_key = next(
                    (
                        str(row.get("parent_process_key"))
                        for row in rows
                        if str(row.get("process_key") or f"row:{row.get('id')}") == key
                    ),
                    None,
                )
                if parent_key and parent_key in nodes and parent_key != key:
                    nodes[parent_key]["children"].append(node)
                    attached.add(key)
                elif node["tree_depth"] and node["pid"] is not None:
                    # Fallback to PPID relation when nested parent key is absent.
                    parent_key = self._find_parent_key(
                        node, pid_candidates, nodes, key
                    )
                    if parent_key:
                        nodes[parent_key]["children"].append(node)
                        attached.add(key)
                    else:
                        roots.append(node)
                else:
                    roots.append(node)
        else:
            for key in order:
                node = nodes[key]
                parent_key = self._find_parent_key(node, pid_candidates, nodes, key)
                if parent_key:
                    nodes[parent_key]["children"].append(node)
                    attached.add(key)
                else:
                    roots.append(node)
            if source_plugin == "windows.pslist":
                for key in order:
                    node = nodes[key]
                    if node["ppid"] and len(pid_candidates.get(int(node["ppid"]), [])) > 1:
                        ambiguous_parents += 1
        for key in order:
            if key not in attached and all(
                node["process_key"] != key for node in roots
            ):
                roots.append(nodes[key])
        if ambiguous_parents:
            tree_warnings.append(
                f"{ambiguous_parents} process(es) had multiple candidate parents with the same PID; tree parent links may be ambiguous due to PID reuse."
            )
        tree_warnings = list(dict.fromkeys(tree_warnings))
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "source_plugin": source_plugin,
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": effective_execution_ids,
            "roots": roots,
            "node_count": len(nodes),
            "truncated": len(rows) >= 5_000,
            "warnings": tree_warnings,
            "limitations": list(_BASE_LIMITATIONS),
        }

    @staticmethod
    def _find_parent_key(
        node: dict[str, Any],
        pid_candidates: dict[int, list[str]],
        nodes: dict[str, dict[str, Any]],
        key: str,
    ) -> str | None:
        parent_key = node.get("parent_process_key") or node.get("parent_key")
        if parent_key and parent_key in nodes and parent_key != key:
            return str(parent_key)
        ppid = node.get("ppid")
        if ppid is None or ppid == 0:
            return None
        candidates = [
            candidate
            for candidate in pid_candidates.get(int(ppid), [])
            if candidate != key
        ]
        if len(candidates) == 1:
            return candidates[0]
        if len(candidates) > 1:
            # Prefer virtual offsets if available; otherwise ambiguous.
            for candidate in candidates:
                if nodes[candidate].get("offset") and node.get("offset"):
                    return candidate
            return None
        return None

    def process_details(
        self,
        evidence_id: str,
        *,
        process_key: str | None = None,
        pid: int | None = None,
        offset: str | None = None,
        job_id: str | None = None,
    ) -> dict[str, Any]:
        if process_key is None and pid is None:
            raise MemoryValidationError(
                "provide process_key or pid",
                code="memory_process_identifier_required",
            )
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        if not self._effective_usable(snapshot):
            raise MemoryProcessNotFound(
                "no completed effective memory analysis contains process records",
                code="memory_process_not_found",
                details={"analysis_status": status},
            )
        process_execution_ids = self._effective_execution_ids(
            snapshot, list(PROCESS_PLUGINS)
        )
        if not process_execution_ids:
            raise MemoryProcessNotFound(
                "no successful process plugin execution is available",
                code="memory_process_not_found",
                details={"analysis_status": status, "effective_job_ids": snapshot.get("effective_job_ids") or []},
            )
        process: dict[str, Any] | None = None
        match_count = 0
        candidates: list[dict[str, Any]] = []
        if process_key:
            process, match_count = self.store.find_process(
                evidence_id,
                execution_ids=process_execution_ids,
                process_key=process_key,
                plugin_ids=list(PROCESS_PLUGINS),
            )
        elif offset:
            process, match_count = self.store.find_process(
                evidence_id,
                execution_ids=process_execution_ids,
                pid=pid,
                offset=offset,
                plugin_ids=list(PROCESS_PLUGINS),
            )
        else:
            page_data = self.store.query_processes(
                evidence_id,
                execution_ids=process_execution_ids,
                plugin_ids=list(PROCESS_PLUGINS),
                pid=pid,
                page=1,
                page_size=500,
            )
            priority = {"windows.pslist": 0, "windows.pstree": 1, "windows.psscan": 2}
            candidates = sorted(
                page_data["items"],
                key=lambda item: (
                    priority.get(str(item.get("plugin_id")), 9),
                    str(item.get("id") or ""),
                ),
            )
            if not candidates:
                raise MemoryProcessNotFound(
                    f"no process with PID {pid} in the effective analysis",
                    code="memory_process_not_found",
                    details={"pid": pid},
                )
            process = candidates[0]
            match_count = len(candidates)
            if match_count > 1:
                identities={(c.get("process_key"),str(c.get("offset") or "")) for c in candidates}
                if len(identities)==1:
                    warnings.append("Multiple plugin observations for the same process identity; PID reuse is not established by this duplication.")
                else:
                    warnings.append("PID maps to different process identities/offsets; inspect create times and process_key before linking records.")
        if process is None:
            raise MemoryProcessNotFound(
                "process not found in this memory analysis",
                code="memory_process_not_found",
                details={
                    "process_key": process_key,
                    "pid": pid,
                    "offset": offset,
                },
            )
        match_pid = process.get("pid")
        proc_key = process.get("process_key")
        related_warnings = list(warnings)
        related_warnings.append(
            "Related plugins that do not report a process offset (for example "
            "cmdline, dlllist, handles, vadinfo, malfind) are correlated by PID; "
            "PID reuse can associate records from another process with the same PID."
        )
        if not process.get("offset"):
            related_warnings.append(
                "This process record has no memory offset; process identity is PID-only."
            )

        related_by_plugin: dict[str, list[dict[str, Any]]] = {}
        related_diagnostics: dict[str, Any] = {}
        for plugin_id in _QUERY_RELATED_PLUGINS:
            executions = self._effective_executions_for_plugin(snapshot, plugin_id)
            execution_ids = [item["execution_id"] for item in executions]
            rows = (
                self.store.related_records(
                    evidence_id,
                    execution_ids=execution_ids,
                    plugin_id=plugin_id,
                    pid=match_pid,
                    limit=500,
                )
                if execution_ids
                else []
            )
            deduped = _dedupe_related_records(plugin_id, rows)
            related_by_plugin[plugin_id] = deduped
            latest_execution = next(
                (
                    item
                    for item in (snapshot.get("executions") or [])
                    if item.get("plugin_id") == plugin_id
                ),
                None,
            )
            diag: dict[str, Any] = {
                "plugin_id": plugin_id,
                "effective_execution_ids": execution_ids,
                "records_for_pid": len(deduped),
            }
            if executions:
                diag["execution_statuses"] = [item.get("status") for item in executions]
                diag["completeness_values"] = [
                    item.get("completeness") or COMPLETENESS_UNKNOWN for item in executions
                ]
                diag["completeness_causes"] = [
                    item.get("completeness_cause") for item in executions
                ]
                diag["rows_stored"] = sum(int(item.get("rows_stored") or 0) for item in executions)
                if deduped:
                    diag["result_completeness"] = "records_returned"
                    diag["result_completeness_cause"] = None
                else:
                    zero_row_exec = next(
                        (
                            item
                            for item in executions
                            if int(item.get("rows_stored") or 0) == 0
                        ),
                        None,
                    )
                    if zero_row_exec is not None:
                        diag["result_completeness"] = (
                            zero_row_exec.get("completeness") or COMPLETENESS_NO_RECORDS
                        )
                        diag["result_completeness_cause"] = (
                            zero_row_exec.get("completeness_cause")
                            or "cause_not_determined"
                        )
                        diag["note"] = (
                            "Plugin execution returned no records; cause is reported from "
                            "execution diagnostics and is not assumed to be unsupported architecture."
                        )
                    else:
                        diag["result_completeness"] = "no_records_for_pid"
                        diag["result_completeness_cause"] = (
                            "no_records_for_pid_cause_unknown"
                        )
                        diag["note"] = (
                            "Plugin returned records for other processes but none for this PID. "
                            "The cause is not determined; WOW64/32-bit or missing PEB are not inferred automatically."
                        )
                diag["executions"] = [
                    {
                        "execution_id": item.get("execution_id"),
                        "job_id": item.get("job_id"),
                        "status": item.get("status"),
                        "completeness": item.get("completeness"),
                        "completeness_cause": item.get("completeness_cause"),
                        "rows_stored": item.get("rows_stored"),
                        "params": item.get("params"),
                        "warnings": list(item.get("warnings") or [])[:10],
                        "error_code": item.get("error_code"),
                        "error_message": item.get("error_message"),
                        "result_diagnostics": item.get("result_diagnostics") or {},
                    }
                    for item in executions
                ]
            else:
                diag["execution_statuses"] = [
                    latest_execution.get("status") if latest_execution else "not_analyzed"
                ]
                diag["result_completeness"] = (
                    latest_execution.get("completeness")
                    if latest_execution and latest_execution.get("completeness")
                    else COMPLETENESS_UNKNOWN
                )
                diag["result_completeness_cause"] = (
                    latest_execution.get("completeness_cause")
                    if latest_execution
                    else "plugin_not_executed_or_not_effective"
                )
                diag["note"] = (
                    "No completed/partial effective execution for this plugin exists. "
                    "An empty result does not imply unsupported process architecture."
                )
                diag["executions"] = []
                if latest_execution:
                    diag["latest_execution"] = {
                        "execution_id": latest_execution.get("execution_id"),
                        "job_id": latest_execution.get("job_id"),
                        "status": latest_execution.get("status"),
                        "completeness": latest_execution.get("completeness"),
                        "completeness_cause": latest_execution.get("completeness_cause"),
                        "error_code": latest_execution.get("error_code"),
                        "error_message": latest_execution.get("error_message"),
                    }
            related_diagnostics[plugin_id] = diag

        cmdline = related_by_plugin["windows.cmdline"]
        dlls = related_by_plugin["windows.dlllist"]
        handles = related_by_plugin["windows.handles"]
        vad_regions = related_by_plugin["windows.vadinfo"]
        malfind = related_by_plugin["windows.malfind"]
        command_line_args = [
            str((item.get("data") or {}).get("args") or "").strip()
            for item in cmdline
            if isinstance(item.get("data"), dict)
        ]
        command_line_status = "not_analyzed"
        command_line_note = None
        if command_line_args:
            if any(command_line_args):
                command_line_status = "available"
                command_line_note = "windows.cmdline returned at least one non-empty command-line record for this PID."
            else:
                command_line_status = "null_or_empty"
                command_line_note = (
                    "windows.cmdline returned a record for this PID with NULL/empty command-line "
                    "arguments. The cause is not determined and is not inferred from WOW64/32-bit "
                    "state or a missing PEB; inspect related_plugin_diagnostics."
                )
                cmd_diag = related_diagnostics.get("windows.cmdline")
                if isinstance(cmd_diag, dict):
                    cmd_diag["result_completeness"] = "null_or_empty_command_line"
                    cmd_diag["result_completeness_cause"] = (
                        "cmdline_null_or_empty_cause_unknown"
                    )
                    cmd_diag["note"] = command_line_note
        else:
            cmd_diag = related_diagnostics.get("windows.cmdline") or {}
            command_line_status = str(
                cmd_diag.get("result_completeness") or "no_records_returned"
            )
            command_line_note = str(
                cmd_diag.get("note")
                or "windows.cmdline returned no command-line record for this PID; cause is reported in diagnostics."
            )
        if command_line_status != "available":
            cmd_diag = related_diagnostics["windows.cmdline"]
            related_warnings.append(
                "windows.cmdline returned no usable command line for this PID "
                f"(status={command_line_status}, "
                f"completeness={cmd_diag.get('result_completeness')}, "
                f"cause={cmd_diag.get('result_completeness_cause') or 'unknown'}); "
                "the cause is not inferred from WOW64 or missing PEB."
            )

        network_execution_ids = self._effective_execution_ids(
            snapshot, ["windows.netscan"]
        )
        network_items = (
            self.store.query_network(
                evidence_id,
                execution_ids=network_execution_ids,
                pid=match_pid,
                page=1,
                page_size=200,
            )["items"]
            if network_execution_ids
            else []
        )
        merged_findings = self._merge_effective_findings(
            evidence_id, snapshot, page=1, page_size=10_000
        )["items"]
        related_findings = []
        for finding in merged_findings:
            matched = False
            for entry in finding.get("supporting") or []:
                if isinstance(entry, dict):
                    if (
                        entry.get("process_key") == proc_key
                        or (match_pid is not None and entry.get("pid") == match_pid)
                    ):
                        matched = True
                        break
                elif isinstance(entry, str):
                    if proc_key and str(proc_key) in entry:
                        matched = True
                        break
                    if match_pid is not None and re.search(rf":{int(match_pid)}:", entry):
                        matched = True
                        break
            if matched:
                related_findings.append(finding)

        # Executable path evidence from compatible sources with explicit confidence.
        path_candidates: list[dict[str, Any]] = []
        process_path = process.get("path")
        if process_path:
            path_candidates.append(
                {
                    "path": str(process_path),
                    "source_plugin": str(process.get("plugin_id") or "unknown"),
                    "source_execution_id": process.get("execution_id"),
                    "confidence": "medium",
                    "evidence_type": "process_path_field",
                    "is_vad_mapped_file": False,
                    "is_command_line": False,
                    "confirmed": False,
                    "note": "Executable path reported by the process plugin record; not verified against disk.",
                }
            )
        for record_item in cmdline:
            data = record_item.get("data") or {}
            args = data.get("args")
            token = _first_command_token(args)
            if token:
                path_candidates.append(
                    {
                        "path": token,
                        "source_plugin": "windows.cmdline",
                        "source_execution_id": record_item.get("execution_id"),
                        "confidence": "medium",
                        "evidence_type": "command_line_executable_token",
                        "is_vad_mapped_file": False,
                        "is_command_line": True,
                        "confirmed": False,
                        "note": "First executable token from windows.cmdline args; not verified against disk.",
                    }
                )
        for record_item in vad_regions:
            data = record_item.get("data") or {}
            mapped_file = data.get("file")
            if mapped_file:
                path_candidates.append(
                    {
                        "path": str(mapped_file),
                        "source_plugin": "windows.vadinfo",
                        "source_execution_id": record_item.get("execution_id"),
                        "confidence": "low",
                        "evidence_type": "vad_mapped_file",
                        "is_vad_mapped_file": True,
                        "is_command_line": False,
                        "confirmed": False,
                        "note": (
                            "VAD mapped file path is not a command line and is not a confirmed "
                            "executable path without independent corroboration."
                        ),
                    }
                )
        non_vad = [
            item for item in path_candidates if not item.get("is_vad_mapped_file")
        ]
        primary_candidates = non_vad or path_candidates
        executable_summary: dict[str, Any] | None = None
        if primary_candidates:
            proc_path_candidate = next(
                (item for item in primary_candidates if item["evidence_type"] == "process_path_field"),
                None,
            )
            cmd_token_candidate = next(
                (item for item in primary_candidates if item["evidence_type"] == "command_line_executable_token"),
                None,
            )
            if proc_path_candidate and cmd_token_candidate:
                agree = (
                    _path_basename(proc_path_candidate["path"])
                    == _path_basename(cmd_token_candidate["path"])
                )
                confidence = "high" if agree else "medium"
                corroborated = agree
                chosen = proc_path_candidate
            elif proc_path_candidate:
                confidence = "medium"
                corroborated = False
                chosen = proc_path_candidate
            elif cmd_token_candidate:
                confidence = "medium"
                corroborated = False
                chosen = cmd_token_candidate
            else:
                confidence = "low"
                corroborated = False
                chosen = primary_candidates[0]
            executable_summary = {
                "path": chosen["path"],
                "source_plugin": chosen["source_plugin"],
                "source_plugins": sorted({item["source_plugin"] for item in primary_candidates}),
                "confidence": confidence,
                "corroborated_across_sources": corroborated,
                "confirmed": False,
                "is_vad_mapped_file": bool(chosen.get("is_vad_mapped_file")),
                "basis": chosen["evidence_type"],
                "note": (
                    "Memory-derived path estimate; source plugin and confidence are explicit. "
                    "VAD mapped paths are not treated as command lines or confirmed executable paths."
                ),
            }
        wow64_value = process.get("wow64")
        wow64_flag = (
            True if wow64_value == 1 else False if wow64_value == 0 else None
        )
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "effective_execution_ids": snapshot.get("effective_execution_ids") or [],
            "process": process,
            "wow64": wow64_flag,
            "architecture_hint": (
                "wow64_32bit" if wow64_flag is True else "not_wow64" if wow64_flag is False else "unknown"
            ),
            "match_count": match_count,
            "candidates": [
                {
                    "process_key": item.get("process_key"),
                    "plugin_id": item.get("plugin_id"),
                    "job_id": item.get("job_id"),
                    "execution_id": item.get("execution_id"),
                    "pid": item.get("pid"),
                    "offset": item.get("offset"),
                    "image_name": item.get("image_name"),
                }
                for item in candidates[:50]
            ],
            "cmdline": cmdline,
            "cmdline_text": next((value for value in command_line_args if value),None),
            "command_line_status": command_line_status,
            "command_line_note": command_line_note,
            "dlls": dlls,
            "handles": handles,
            "vad_regions": vad_regions,
            "malfind": malfind,
            "network": network_items,
            "findings": related_findings[:200],
            "related_plugin_diagnostics": related_diagnostics,
            "executable_path_evidence": {
                "summary": executable_summary,
                "candidates": path_candidates,
                "policy": (
                    "VAD mapped file paths are reported at low confidence as mapped files only; "
                    "they are never used as command lines or confirmed executable paths."
                ),
            },
            "warnings": list(dict.fromkeys(related_warnings)),
            "limitations": list(_BASE_LIMITATIONS),
        }

    def list_findings(
        self,
        evidence_id: str,
        *,
        job_id: str | None = None,
        query: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> dict[str, Any]:
        page_number, size = self._validate_page(page, page_size, self.settings)
        query_text = self._validate_query(query)
        record, snapshot = self._resolve_snapshot(evidence_id, job_id)
        status = str(snapshot["analysis_status"])
        warnings = list(snapshot.get("warnings") or [])
        if not self._effective_usable(snapshot):
            return {
                "trust": TRUST_LABEL,
                "evidence_id": evidence_id,
                "job_id": snapshot.get("explicit_job_id"),
                "analysis_status": status,
                "effective_job_ids": snapshot.get("effective_job_ids") or [],
                "items": [],
                "total": 0,
                "page": page_number,
                "page_size": size,
                "total_pages": 0,
                "has_more": False,
                "counts_by_severity": {},
                "warnings": warnings,
                "limitations": list(_BASE_LIMITATIONS),
            }
        page_data = self._merge_effective_findings(
            evidence_id,
            snapshot,
            query=query_text,
            severity=severity,
            category=category,
            page=page_number,
            page_size=size,
        )
        return {
            "trust": TRUST_LABEL,
            "evidence_id": evidence_id,
            "job_id": snapshot.get("explicit_job_id"),
            "analysis_status": status,
            "effective_job_ids": snapshot.get("effective_job_ids") or [],
            "finding_job_ids": snapshot.get("finding_job_ids") or [],
            **page_data,
            "warnings": list(dict.fromkeys(warnings)),
            "limitations": list(_BASE_LIMITATIONS),
        }

    # ------------------------------------------------------------------
    # lightweight engine/plugin description and raw diagnostics
    # ------------------------------------------------------------------
    def engine_status(
        self, *, refresh: bool = False, evidence_id: str | None = None
    ) -> dict[str, Any]:
        engine = self.engine.probe_engine(force=refresh)
        specs = self.registry.list_specs()
        payloads = [self._plugin_payload(engine, spec) for spec in specs]
        available = [item for item in payloads if item["available"]]
        execution_allowed = [item for item in payloads if item["execution_allowed"]]
        supported_platforms = sorted(
            {platform for spec in specs for platform in spec.supported_os}
        )
        symbol_status = self.symbols.diagnostics()
        warnings: list[str] = []
        if not engine.available and engine.error:
            warnings.append(engine.error)
        if engine.available and not engine.version_supported:
            warnings.append(
                f"Volatility {engine.version} is not in the verified set {list(SUPPORTED_VOLATILITY_VERSIONS)}"
            )
        readiness = None
        if evidence_id:
            try:
                record, snapshot = self._resolve_snapshot(evidence_id)
                readiness = {
                    "evidence_id": evidence_id,
                    "analysis_status": snapshot.get("analysis_status"),
                    "effective_status": snapshot.get("effective_status"),
                    "latest_job_status": snapshot.get("latest_job_status"),
                    "plugin_coverage": snapshot.get("plugin_coverage") or {},
                    "effective_job_ids": snapshot.get("effective_job_ids") or [],
                    "warnings": snapshot.get("warnings") or [],
                    "engine_available": bool(engine.available),
                    "can_start_analysis": bool(engine.available),
                    "supported_memory_format": self._image_info(record).supported,
                }
            except Exception as exc:  # noqa: BLE001 - readiness is informational
                warnings.append(f"Readiness unavailable: {exc}")
        return {
            "trust": TRUST_LABEL,
            "engine": engine.to_dict(),
            "engine_resolution": {
                "resolved_executable": engine.resolved_executable,
                "resolution_source": engine.resolution_source,
                "candidate_paths": list(engine.candidate_paths or []),
                "configured_command": list(engine.command),
            },
            "versions": {
                "verified": VERIFIED_VOLATILITY_VERSION,
                "supported": list(SUPPORTED_VOLATILITY_VERSIONS),
                "installed": engine.version,
            },
            "supported_platforms": supported_platforms,
            "linux_verified": False,
            "symbols": {
                key: symbol_status.get(key)
                for key in (
                    "offline",
                    "auto_download_enabled",
                    "auto_download_source",
                    "auto_download_target",
                    "symbol_identity",
                    "file_count",
                    "total_bytes",
                    "symbol_directories",
                    "cache_directory",
                    "warning",
                    "auto_download_note",
                    "import_hint",
                )
            },
            "plugin_summary": {
                "total": len(payloads),
                "available": len(available),
                "execution_allowed": len(execution_allowed),
                "default_plugins": list(DEFAULT_PLUGINS),
                "unavailable_plugin_ids": [
                    item["plugin_id"] for item in payloads if not item["available"]
                ],
                "describe_with": "memory_describe_plugin",
            },
            "analysis_readiness": readiness,
            "warnings": list(dict.fromkeys(warnings)),
            "limitations": [
                "Engine availability is probed from the local executable; it does not prove a dump will analyze successfully.",
                "Linux plugin execution remains disabled until verified with a real fixture and kernel symbols.",
            ],
        }

    def describe_plugin(
        self, plugin_id: str | None = None, *, compact: bool = True
    ) -> dict[str, Any]:
        engine = self.engine.probe_engine()
        if plugin_id:
            spec = self.registry.resolve(plugin_id)
            payload = self._plugin_payload(engine, spec)
            parameters = payload["parameters"]
            if compact:
                parameters = [
                    {
                        key: item.get(key)
                        for key in (
                            "name",
                            "type",
                            "description",
                            "required",
                            "default",
                            "minimum",
                            "maximum",
                            "max_items",
                        )
                        if item.get(key) is not None
                    }
                    for item in parameters
                ]
            return {
                "trust": TRUST_LABEL,
                "plugin": {
                    key: payload.get(key)
                    for key in (
                        "plugin_id",
                        "plugin_name",
                        "display_name",
                        "description",
                        "supported_os",
                        "category",
                        "priority",
                        "timeout_seconds",
                        "available",
                        "execution_allowed",
                        "available_reasons",
                        "verified",
                        "linux_verified",
                    )
                }
                | {"parameters": parameters, "output_schema": payload.get("output_schema")},
                "parameter_schema": parameters,
                "engine": {
                    "available": engine.available,
                    "version": engine.version,
                    "version_supported": engine.version_supported,
                },
            }
        plugins = []
        for spec in self.registry.list_specs():
            payload = self._plugin_payload(engine, spec)
            plugins.append(
                {
                    "plugin_id": payload["plugin_id"],
                    "plugin_name": payload["plugin_name"],
                    "display_name": payload["display_name"],
                    "description": payload["description"],
                    "category": payload["category"],
                    "priority": payload["priority"],
                    "supported_os": payload["supported_os"],
                    "available": payload["available"],
                    "execution_allowed": payload["execution_allowed"],
                    "parameters": [
                        {
                            "name": param["name"],
                            "type": param["type"],
                            "required": param["required"],
                            "description": param["description"],
                        }
                        for param in payload["parameters"]
                    ],
                }
            )
        return {
            "trust": TRUST_LABEL,
            "plugins": plugins,
            "default_plugins": list(DEFAULT_PLUGINS),
            "summary": f"{len(plugins)} allowlisted memory plugin(s).",
        }

    def job_diagnostics(
        self, job_id: str, *, execution_id: str | None = None
    ) -> dict[str, Any]:
        job = self.store.get_job(job_id)
        if job is None:
            raise MemoryJobNotFound(
                f"unknown memory job id: {job_id}",
                code="memory_job_not_found",
            )
        executions = self.store.list_executions(job_id)
        if execution_id:
            executions = [
                item for item in executions if item.get("execution_id") == execution_id
            ]
            if not executions:
                raise MemoryJobNotFound(
                    f"unknown execution id {execution_id} for job {job_id}",
                    code="memory_execution_not_found",
                    details={"job_id": job_id, "execution_id": execution_id},
                )
        diagnostics = []
        for item in executions:
            diagnostics.append(
                {
                    "execution_id": item.get("execution_id"),
                    "plugin_id": item.get("plugin_id"),
                    "status": item.get("status"),
                    "completeness": item.get("completeness"),
                    "completeness_cause": item.get("completeness_cause"),
                    "exit_code": item.get("exit_code"),
                    "duration_ms": item.get("duration_ms"),
                    "rows_seen": item.get("rows_seen"),
                    "rows_stored": item.get("rows_stored"),
                    "truncated": item.get("truncated"),
                    "warnings": item.get("warnings") or [],
                    "error_code": item.get("error_code"),
                    "error_message": item.get("error_message"),
                    "result_diagnostics": item.get("result_diagnostics") or {},
                    "stdout_excerpt": item.get("stdout_excerpt"),
                    "stderr_excerpt": item.get("stderr_excerpt"),
                    "command": item.get("command") or {},
                    "params": item.get("params") or {},
                    "used_cached": bool(item.get("cached")),
                }
            )
        return {
            "trust": TRUST_LABEL,
            "job_id": job_id,
            "evidence_id": job.get("evidence_id"),
            "job_status": job.get("status"),
            "progress_info": self.job_progress_info(job),
            "executions": diagnostics,
            "summary": (
                f"Raw diagnostics for job {job_id} ({len(diagnostics)} execution(s))."
            ),
            "limitations": [
                "stdout/stderr excerpts are bounded plugin diagnostics and may be truncated.",
            ],
        }

    def investigate(
        self,
        evidence_id: str,
        *,
        profile: str = "quick_triage",
        pid: int | list[int] | str | None = None,
        params: dict[str, Any] | None = None,
        rebuild: bool = False,
    ) -> dict[str, Any]:
        name = str(profile or "quick_triage").strip().lower()
        if name not in MEMORY_INVESTIGATION_PROFILES:
            raise MemoryValidationError(
                f"unknown memory investigation profile: {profile}",
                code="memory_invalid_profile",
                details={"allowed": list(MEMORY_INVESTIGATION_PROFILES)},
            )
        definition = MEMORY_INVESTIGATION_PROFILES[name]
        plugins = list(definition["plugins"])
        normalized_params: dict[str, dict[str, Any]] = {
            plugin: dict((params or {}).get(plugin) or {})
            for plugin in plugins
            if isinstance(params, dict) and plugin in params
        }
        if params:
            unknown_plugins = sorted(set(params) - set(plugins))
            if unknown_plugins:
                raise MemoryValidationError(
                    "params supplied for plugins not in this profile: "
                    + ", ".join(unknown_plugins),
                    code="memory_invalid_parameters",
                )
        pid_scope: list[int] | None = None
        if pid is not None:
            spec = self.registry.get("windows.pslist")
            from .plugins import PID_PARAM  # noqa: F401

            normalized = self.registry._normalize_param(spec, PID_PARAM, pid)
            pid_scope = list(normalized or [])
        if definition.get("targeted") and not pid_scope:
            raise MemoryValidationError(
                "targeted_process profile requires at least one PID",
                code="memory_targeted_pid_required",
            )
        if pid_scope:
            for plugin in plugins:
                spec = self.registry.get(plugin)
                if any(param.name == "pid" for param in spec.parameters):
                    normalized_params.setdefault(plugin, {})["pid"] = list(pid_scope)
        started = self.start_analysis(
            evidence_id,
            plugins=plugins,
            params=normalized_params,
            rebuild=rebuild,
        )
        return {
            "trust": TRUST_LABEL,
            "profile": name,
            "description": definition["description"],
            "plugins": plugins,
            "params": normalized_params,
            "targeted_pid_scope": pid_scope,
            "heavy_plugins_in_profile": list(definition.get("heavy_plugins") or []),
            "note": (
                "Deep/heavy plugins are only run when explicitly requested by the chosen profile; "
                "targeted_process applies PID scoping to plugins that support --pid."
            ),
            **started,
        }
