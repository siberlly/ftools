"""Unified job management, analysis planning and workflow startup."""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Any

from ..errors import DFIRError
from .common import (
    envelope,
    fetch_all,
    fetch_one,
    in_clause,
    json_loads,
    normalize_status,
    paginate,
    ro_connect,
)
from .workflows import WORKFLOWS, workflow_prompt, workflow_summary


class PlatformJobs:
    def __init__(self, services, catalog, summaries) -> None:
        self.services = services
        self.settings = services.settings
        self.catalog = catalog
        self.summaries = summaries

    # ------------------------------------------------------------------ collection
    def _case_by_evidence(self) -> dict[str, str]:
        return {
            ev.evidence_id: getattr(ev, "case_id", "case01")
            for ev in self.services.evidence.list()
        }

    @staticmethod
    def _job(
        *,
        unified_id: str,
        native_id: str,
        evidence_id: str | None,
        case_id: str | None,
        subsystem: str,
        operation: str,
        status: Any,
        parameters: dict[str, Any] | None = None,
        progress: float | None = None,
        created_at: str | None = None,
        started_at: str | None = None,
        completed_at: str | None = None,
        warnings: list[str] | None = None,
        errors: list[dict[str, Any]] | None = None,
        result_refs: list[Any] | None = None,
        cached: bool = False,
        cancel_supported: bool = False,
        retry_supported: bool = True,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return {
            "job_id": unified_id,
            "native_id": str(native_id),
            "evidence_id": evidence_id,
            "case_id": case_id,
            "subsystem": subsystem,
            "operation": operation,
            "status": normalize_status(status),
            "raw_status": status,
            "parameters": parameters or {},
            "progress": progress,
            "progress_available": progress is not None,
            "created_at": created_at,
            "started_at": started_at,
            "completed_at": completed_at,
            "warnings": list(warnings or []),
            "errors": list(errors or []),
            "result_refs": list(result_refs or []),
            "cached": cached,
            "cancel_supported": cancel_supported,
            "retry_supported": retry_supported,
            "metadata": metadata or {},
        }

    def _collect_all(self) -> list[dict[str, Any]]:
        jobs: list[dict[str, Any]] = []
        case_by_ev = self._case_by_evidence()

        # Filesystem index jobs
        con = ro_connect(self.settings.index_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM evidence_indexes"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"filesystem:{eid}",
                            native_id=str(row.get("scan_id") or eid),
                            evidence_id=eid,
                            case_id=case_by_ev.get(str(eid)),
                            subsystem="filesystem",
                            operation="filesystem_index",
                            status="stale" if row.get("stale") else row.get("status"),
                            parameters={"rebuild": False},
                            progress=None,
                            created_at=row.get("started_at") or row.get("updated_at"),
                            started_at=row.get("started_at"),
                            completed_at=row.get("completed_at"),
                            warnings=[row["error_message"]] if row.get("error_message") else [],
                            errors=(
                                [{"code": row.get("error_code"), "message": row.get("error_message")}]
                                if row.get("error_code") or row.get("error_message")
                                else []
                            ),
                            result_refs=[{"type": "filesystem_index", "scan_id": row.get("scan_id"), "evidence_id": eid}],
                            metadata={
                                "scan_id": row.get("scan_id"),
                                "entries_indexed": row.get("entries_indexed"),
                                "entries_seen": row.get("entries_seen"),
                                "parse_errors": row.get("parse_errors"),
                                "unresolved": row.get("unresolved"),
                            },
                        )
                    )
            finally:
                con.close()

        # Registry hive jobs
        con = ro_connect(self.settings.registry_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM registry_hives"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"registry:{row['hive_id']}",
                            native_id=row["hive_id"],
                            evidence_id=eid,
                            case_id=case_by_ev.get(str(eid)),
                            subsystem="registry",
                            operation="registry_index",
                            status=row.get("state"),
                            parameters={"entry_id": row.get("entry_id"), "hive_type": row.get("hive_type")},
                            created_at=row.get("created_at") or row.get("started_at"),
                            started_at=row.get("started_at"),
                            completed_at=row.get("finished_at"),
                            warnings=json_loads(row.get("warnings_json"), []) or [],
                            errors=(
                                [{"code": row.get("error_code"), "message": row.get("error_message")}]
                                if row.get("error_code") or row.get("error_message")
                                else []
                            ),
                            result_refs=[{"type": "registry_hive", "hive_id": row["hive_id"]}],
                            metadata={
                                "entry_id": row.get("entry_id"),
                                "hive_name": row.get("name"),
                                "key_count": row.get("key_count"),
                                "value_count": row.get("value_count"),
                            },
                        )
                    )
            finally:
                con.close()

        # EVTX logs
        con = ro_connect(self.settings.evtx_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM evtx_logs"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"evtx:{row['log_id']}",
                            native_id=row["log_id"],
                            evidence_id=eid or None,
                            case_id=row.get("case_id") or case_by_ev.get(str(eid)),
                            subsystem="event_logs",
                            operation="evtx_index",
                            status=row.get("status"),
                            parameters={"entry_id": row.get("entry_id"), "case_id": row.get("case_id"), "item_id": row.get("item_id")},
                            created_at=row.get("created_at") or row.get("started_at"),
                            started_at=row.get("started_at"),
                            completed_at=row.get("completed_at"),
                            warnings=json_loads(row.get("warnings_json"), []) or [],
                            errors=(
                                [{"code": row.get("error_code"), "message": row.get("error_message")}]
                                if row.get("error_code") or row.get("error_message")
                                else []
                            ),
                            result_refs=[{"type": "evtx_log", "log_id": row["log_id"]}],
                            metadata={
                                "entry_id": row.get("entry_id"),
                                "filename": row.get("filename"),
                                "records_indexed": row.get("records_indexed"),
                            },
                        )
                    )
            finally:
                con.close()

        # Browser artifacts
        con = ro_connect(self.settings.browser_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM browser_artifacts"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"browser:{row['artifact_id']}",
                            native_id=row["artifact_id"],
                            evidence_id=eid,
                            case_id=case_by_ev.get(str(eid)),
                            subsystem="browser_artifacts",
                            operation="browser_index",
                            status=row.get("status"),
                            parameters={"entry_id": row.get("entry_id")},
                            created_at=row.get("created_at") or row.get("started_at"),
                            started_at=row.get("started_at"),
                            completed_at=row.get("completed_at"),
                            warnings=json_loads(row.get("warnings_json"), []) or [],
                            errors=(
                                [{"code": row.get("error_code"), "message": row.get("error_message")}]
                                if row.get("error_code") or row.get("error_message")
                                else []
                            ),
                            result_refs=[{"type": "browser_artifact", "artifact_id": row["artifact_id"]}],
                            metadata={
                                "entry_id": row.get("entry_id"),
                                "filename": row.get("filename"),
                                "records_indexed": row.get("records_indexed"),
                            },
                        )
                    )
            finally:
                con.close()

        # ShellBags
        con = ro_connect(self.settings.shellbag_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM shellbag_meta"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"shellbags:{eid}",
                            native_id=str(eid),
                            evidence_id=eid,
                            case_id=case_by_ev.get(str(eid)),
                            subsystem="shellbags",
                            operation="shellbags_index",
                            status=row.get("state"),
                            parameters={"rebuild": False},
                            progress=None,
                            created_at=row.get("updated_at"),
                            completed_at=row.get("updated_at"),
                            warnings=json_loads(row.get("warnings_json"), []) or [],
                            errors=[
                                {"message": str(e)[:300]}
                                for e in (json_loads(row.get("errors_json"), []) or [])
                            ],
                            result_refs=[{"type": "shellbags", "evidence_id": eid, "nodes": row.get("nodes")}],
                            metadata={"hives": row.get("hives"), "nodes": row.get("nodes"), "devices": row.get("devices")},
                        )
                    )
            finally:
                con.close()

        # Triage jobs
        con = ro_connect(self.settings.triage_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM triage_jobs"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"triage:{row['job_id']}",
                            native_id=row["job_id"],
                            evidence_id=eid,
                            case_id=row.get("case_id"),
                            subsystem="triage",
                            operation="static_triage",
                            status=row.get("status"),
                            parameters={"entry_id": row.get("entry_id"), "force": False, "case_id": row.get("case_id")},
                            created_at=row.get("created_at"),
                            started_at=row.get("started_at"),
                            completed_at=row.get("finished_at"),
                            warnings=json_loads(row.get("warnings_json"), []) or [],
                            errors=(
                                [{"code": row.get("error_code"), "message": row.get("error_message")}]
                                if row.get("error_code") or row.get("error_message")
                                else []
                            ),
                            result_refs=[{"type": "triage_job", "job_id": row["job_id"]}],
                            cached=bool(row.get("cached_from_job_id")),
                            metadata={
                                "entry_id": row.get("entry_id"),
                                "sha256": row.get("sha256"),
                                "findings_count": row.get("findings_count"),
                                "strings_count": row.get("strings_count"),
                            },
                        )
                    )
            finally:
                con.close()

        # Timeline builds
        con = ro_connect(self.settings.var_dir / "cases" / "timeline.db")
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM timeline_meta"):
                    eid = row.get("evidence_id")
                    errors = json_loads(row.get("errors"), {}) or {}
                    jobs.append(
                        self._job(
                            unified_id=f"timeline:{eid}",
                            native_id=str(eid),
                            evidence_id=eid,
                            case_id=case_by_ev.get(str(eid)),
                            subsystem="timeline",
                            operation="timeline_index",
                            status=row.get("state"),
                            parameters={"rebuild": False},
                            progress=None,
                            created_at=row.get("updated_at"),
                            completed_at=row.get("updated_at"),
                            errors=[{"key": str(k), "message": str(v)[:300]} for k, v in errors.items()],
                            result_refs=[{"type": "timeline", "evidence_id": eid, "generation": row.get("generation")}],
                            metadata={"skipped_timestamps": row.get("skipped"), "progress": row.get("progress")},
                        )
                    )
            finally:
                con.close()

        # Memory jobs
        con = ro_connect(self.settings.memory_database())
        if con:
            try:
                for row in fetch_all(con, "SELECT * FROM memory_jobs"):
                    eid = row.get("evidence_id")
                    jobs.append(
                        self._job(
                            unified_id=f"memory:{row['job_id']}",
                            native_id=row["job_id"],
                            evidence_id=eid,
                            case_id=case_by_ev.get(str(eid)),
                            subsystem="memory",
                            operation="memory_analysis",
                            status=row.get("status"),
                            parameters={
                                "plugins": json_loads(row.get("plugins_json"), []) or [],
                                "params": json_loads(row.get("params_json"), {}) or {},
                            },
                            progress=(
                                float(row["progress_percent"])
                                if row.get("progress_percent") is not None
                                else None
                            ),
                            created_at=row.get("created_at"),
                            started_at=row.get("started_at"),
                            completed_at=row.get("completed_at"),
                            warnings=json_loads(row.get("warnings_json"), []) or [],
                            errors=(
                                [{"code": row.get("error_code"), "message": row.get("error_message")}]
                                if row.get("error_code") or row.get("error_message")
                                else []
                            ),
                            result_refs=[{"type": "memory_job", "job_id": row["job_id"]}],
                            cancel_supported=True,
                            retry_supported=True,
                            metadata={
                                "phase": row.get("phase"),
                                "current_plugin": row.get("current_plugin"),
                                "total_plugins": row.get("total_plugins"),
                                "completed_plugins": row.get("completed_plugins"),
                                "failed_plugins": row.get("failed_plugins"),
                                "volatility_version": row.get("volatility_version"),
                            },
                        )
                    )
            finally:
                con.close()

        # PCAP derived indexes (completed, keyed by case file)
        try:
            case_paths: dict[str, tuple[str, str]] = {}
            for case in self.services.cases.list():
                for item in self.services.cases.list_files(case.case_id):
                    try:
                        path, _ = self.services.cases.file_for_download(case.case_id, item["id"])
                    except Exception:
                        continue
                    case_paths[str(path)] = (case.case_id, item["id"])
            con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
            if con:
                try:
                    for row in fetch_all(con, "SELECT path,sha256,format_version FROM captures"):
                        mapped = case_paths.get(str(row.get("path")))
                        if not mapped:
                            continue
                        cid, item_id = mapped
                        timing = (
                            (fetch_one(con, "SELECT built_at FROM inventory WHERE path=?", (row.get("path"),)) or {}).get("built_at")
                            or (fetch_one(con, "SELECT built_at FROM artifact_meta WHERE path=?", (row.get("path"),)) or {}).get("built_at")
                        )
                        jobs.append(
                            self._job(
                                unified_id=f"pcap:{cid}:{item_id}",
                                native_id=str(row.get("sha256") or item_id),
                                evidence_id=None,
                                case_id=cid,
                                subsystem="pcap",
                                operation="pcap_index",
                                status="completed",
                                parameters={"case_id": cid, "item_id": item_id},
                                progress=None,
                                created_at=timing,
                                started_at=timing,
                                completed_at=timing,
                                result_refs=[{"type": "pcap_capture", "case_id": cid, "item_id": item_id}],
                                retry_supported=False,
                                metadata={"sha256": row.get("sha256")},
                            )
                        )
                finally:
                    con.close()
        except Exception:
            pass
        query_jobs=getattr(self.services,'query_jobs',None)
        if query_jobs is not None:
            for row in query_jobs.list():
                jobs.append(self._job(unified_id='query:'+row['job_id'],native_id=row['job_id'],
                    evidence_id=row['evidence_id'],case_id=row['case_id'],subsystem='query',operation=row['kind'],
                    status=row['status'],created_at=row['created_at'],completed_at=row['updated_at'] if row['status'] not in ('queued','running') else None,
                    cancel_supported=row['status'] in ('queued','running'),retry_supported=row['status'] in ('cancelled','interrupted','failed'),
                    metadata={'matched':row['matched'],'scanned':row['scanned'],'checkpoint':row['checkpoint']},
                    errors=[{'code':row['error']}] if row['error'] else []))
        return jobs

    def _in_scope(
        self, job: dict[str, Any], case_id: str | None, evidence_id: str | None
    ) -> bool:
        if case_id and job.get("case_id") != case_id and job.get("evidence_id"):
            # filesystem/artifact jobs may lack case if evidence was removed
            return False
        if evidence_id and job.get("evidence_id") != evidence_id:
            return False
        if case_id and not job.get("evidence_id") and job.get("case_id") != case_id:
            return False
        return True

    # ------------------------------------------------------------------ job_list / status
    def job_list(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        subsystem: str | None = None,
        status: str | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        if case_id:
            self.services.cases.get(case_id)
        if evidence_id:
            self.services.evidence.get(evidence_id)
        jobs = [j for j in self._collect_all() if self._in_scope(j, case_id, evidence_id)]
        if subsystem:
            wanted = subsystem.casefold()
            jobs = [j for j in jobs if j["subsystem"].casefold() == wanted or j["operation"].casefold() == wanted]
        if status:
            wanted_status = normalize_status(status)
            jobs = [j for j in jobs if j["status"] == wanted_status]
        jobs.sort(
            key=lambda j: (j.get("created_at") or "", j.get("completed_at") or "", j["job_id"]),
            reverse=True,
        )
        counts = {
            "total": len(jobs),
            "by_status": {},
            "by_subsystem": {},
        }
        for j in jobs:
            counts["by_status"][j["status"]] = counts["by_status"].get(j["status"], 0) + 1
            counts["by_subsystem"][j["subsystem"]] = counts["by_subsystem"].get(j["subsystem"], 0) + 1
        page_items, pagination = paginate(jobs, page=page, page_size=page_size)
        return envelope(
            data={"items": page_items, "counts": counts},
            summary=(
                f"{len(jobs)} unified job(s) in scope; "
                f"page {pagination['page']}/{pagination['pages']}."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            pagination=pagination,
            provenance={"sources": ["subsystem job stores"], "read_only": True},
            next_actions=["job_status", "analysis_plan", "analysis_start"],
            compact=compact,
            fields=fields,
        )

    def _find_jobs(self, job_ids: list[str]) -> dict[str, dict[str, Any]]:
        all_jobs = self._collect_all()
        index: dict[str, dict[str, Any]] = {}
        for job in all_jobs:
            index[job["job_id"]] = job
            index.setdefault(job["native_id"], job)
        found: dict[str, dict[str, Any]] = {}
        for raw in job_ids:
            key = str(raw).strip()
            if not key:
                continue
            job = index.get(key)
            if job is None and ":" not in key:
                # allow native IDs from memory/triage or evidence IDs
                job = index.get(f"memory:{key}") or index.get(f"triage:{key}")
            if job is not None:
                found[key] = job
        return found

    def job_status(
        self,
        job_ids: str | list[str] | None = None,
        *,
        job_id: str | None = None,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        ids: list[str] = []
        if isinstance(job_ids, str):
            ids = [job_ids]
        elif isinstance(job_ids, list):
            ids = [str(x) for x in job_ids]
        if job_id:
            ids.append(job_id)
        if not ids:
            raise DFIRError("at least one job id is required", code="job_ids_required")
        found = self._find_jobs(ids)
        items: list[dict[str, Any]] = []
        missing: list[str] = []
        for raw in ids:
            job = found.get(str(raw).strip())
            if job is None:
                missing.append(str(raw))
                items.append(
                    {
                        "job_id": str(raw),
                        "found": False,
                        "error": {"code": "job_not_found", "message": "job not found in any subsystem store"},
                    }
                )
            else:
                items.append({**job, "found": True})
        counts: dict[str, int] = {}
        for item in items:
            if item.get("found"):
                st = str(item.get("status"))
                counts[st] = counts.get(st, 0) + 1
        return envelope(
            status="ok" if not missing else "partial",
            data={"jobs": items, "counts_by_status": counts, "missing_job_ids": missing},
            summary=(
                f"{len(items) - len(missing)}/{len(items)} job(s) found"
                + (f"; missing: {', '.join(missing)}" if missing else "")
                + "."
            ),
            completeness="complete" if not missing else "partial",
            warnings=[f"Unknown job id(s): {', '.join(missing)}"] if missing else [],
            provenance={"sources": ["subsystem job stores"], "read_only": True},
            next_actions=["job_list", "analysis_plan"],
            compact=compact,
            fields=fields,
        )

    # ------------------------------------------------------------------ cancel / retry
    def job_cancel(self, job_id: str) -> dict[str, Any]:
        if job_id.startswith('query:'):
            return envelope(data={'job':self.services.query_jobs.cancel(job_id[6:])},summary='Query cancellation requested.')
        job = self._find_jobs([job_id]).get(job_id)
        if job is None:
            raise DFIRError(f"job not found: {job_id}", code="job_not_found")
        if not job.get("cancel_supported"):
            return envelope(
                status="not_supported",
                data={
                    "job": job,
                    "cancelled": False,
                    "cancel_supported": False,
                    "reason": (
                        f"Cancellation is not implemented for subsystem {job['subsystem']}; "
                        "only memory analysis jobs expose process-group cancellation."
                    ),
                },
                summary=f"Cancel not supported for {job['job_id']} ({job['subsystem']}).",
                evidence_id=job.get("evidence_id"),
                case_id=job.get("case_id"),
                completeness="partial",
                warnings=["No cancellation flag was set; job continues normally."],
                provenance={"source": "unified job adapter"},
                next_actions=["job_status", "job_list"],
            )
        if job["subsystem"] == "memory":
            result = self.services.memory.cancel_analysis(job["native_id"])
            updated = self._find_jobs([job_id]).get(job_id) or job
            return envelope(
                data={"job": updated, "cancelled": bool(result.get("cancelled")), "note": result.get("note")},
                summary=str(result.get("note") or "memory job cancellation requested"),
                evidence_id=job.get("evidence_id"),
                case_id=job.get("case_id"),
                provenance={"source": "MemoryService.cancel_analysis"},
                next_actions=["job_status"],
            )
        raise DFIRError(f"cancel not implemented for {job['subsystem']}", code="job_cancel_unsupported")

    def job_retry(self, job_id: str, *, rebuild: bool = True) -> dict[str, Any]:
        if job_id.startswith('query:'):
            return envelope(data={'job':self.services.query_jobs.resume(job_id[6:])},summary='Query resume requested.')
        job = self._find_jobs([job_id]).get(job_id)
        if job is None:
            raise DFIRError(f"job not found: {job_id}", code="job_not_found")
        if not job.get("retry_supported"):
            raise DFIRError(
                f"retry is not supported for subsystem {job['subsystem']}",
                code="job_retry_unsupported",
            )
        ev_id = job.get("evidence_id")
        attachment_params = job.get("parameters") or {}
        attachment_evtx = job["subsystem"] == "event_logs" and attachment_params.get("item_id")
        if not ev_id and not attachment_evtx:
            raise DFIRError("job has no evidence_id and cannot be retried", code="job_retry_unsupported")
        record = self.services.evidence.get(ev_id) if ev_id else None
        subsystem = job["subsystem"]
        result: dict[str, Any]
        new_job_id: str | None = None
        if subsystem == "memory":
            params = job.get("parameters") or {}
            started = self.services.memory.start_analysis(
                ev_id,
                plugins=params.get("plugins") or None,
                params=params.get("params") or None,
                rebuild=bool(rebuild),
            )
            new_job_id = f"memory:{started['job']['job_id']}"
            result = started
        elif subsystem == "filesystem":
            started = self.services.indexer.start_scan(ev_id, rebuild=bool(rebuild))
            new_job_id = f"filesystem:{ev_id}"
            result = dataclasses.asdict(started)
        elif subsystem == "timeline":
            result = self.services.investigation.start(ev_id, rebuild=bool(rebuild))
            new_job_id = f"timeline:{ev_id}"
        elif subsystem == "shellbags":
            result = self.services.shellbags.start(record, rebuild=bool(rebuild))
            new_job_id = f"shellbags:{ev_id}"
        elif subsystem == "triage":
            entry_id = (job.get("parameters") or {}).get("entry_id") or (job.get("metadata") or {}).get("entry_id")
            if entry_id is None:
                raise DFIRError("triage job has no entry_id", code="job_retry_unsupported")
            case_id = (job.get("parameters") or {}).get("case_id") or getattr(record, "case_id", "case01")
            triage_job = self.services.triage.start(
                record, int(entry_id), case_id=case_id, force=True
            )
            new_job_id = f"triage:{triage_job.job_id}"
            result = triage_job.to_dict()
        elif subsystem == "registry":
            entry_id = (job.get("parameters") or {}).get("entry_id") or (job.get("metadata") or {}).get("entry_id")
            if entry_id is None:
                raise DFIRError("registry job has no entry_id", code="job_retry_unsupported")
            result = self.services.registry_browser.start_index(
                record, int(entry_id), rebuild=bool(rebuild)
            )
            new_job_id = job["job_id"]
        elif attachment_evtx:
            result = self.services.evtx.start_case_index(attachment_params["case_id"], attachment_params["item_id"], rebuild=bool(rebuild))
            new_job_id = job["job_id"]
        elif subsystem == "event_logs":
            entry_id = (job.get("parameters") or {}).get("entry_id") or (job.get("metadata") or {}).get("entry_id")
            if entry_id is None:
                raise DFIRError("EVTX job has no entry_id", code="job_retry_unsupported")
            result = self.services.evtx.start_index(record, int(entry_id), rebuild=bool(rebuild))
            new_job_id = job["job_id"]
        elif subsystem == "browser_artifacts":
            entry_id = (job.get("parameters") or {}).get("entry_id") or (job.get("metadata") or {}).get("entry_id")
            if entry_id is None:
                raise DFIRError("browser job has no entry_id", code="job_retry_unsupported")
            result = self.services.browser_artifacts.start_index(
                record, int(entry_id), rebuild=bool(rebuild)
            )
            new_job_id = job["job_id"]
        else:
            raise DFIRError(f"retry not supported for {subsystem}", code="job_retry_unsupported")
        return envelope(
            data={
                "original_job_id": job_uri(job),
                "new_job_id": new_job_id,
                "result": result,
            },
            summary=f"Retry requested for {job['subsystem']} job ({job['operation']}).",
            evidence_id=ev_id,
            case_id=job.get("case_id"),
            provenance={"source": f"unified retry → {subsystem} service"},
            next_actions=["job_status", "job_list"],
        )

    # ------------------------------------------------------------------ workflow helpers
    def workflow_list(self, *, compact: bool = False, fields: list[str] | None = None) -> dict[str, Any]:
        items = [workflow_summary(name, item) for name, item in WORKFLOWS.items()]
        return envelope(
            data={"workflows": items},
            summary=f"{len(items)} reusable investigation workflow(s) available.",
            provenance={"source": "workflow definitions"},
            next_actions=["workflow_describe", "analysis_plan", "analysis_start"],
            compact=compact,
            fields=fields,
        )

    def workflow_describe(self, workflow: str, *, compact: bool = False, fields: list[str] | None = None) -> dict[str, Any]:
        item = WORKFLOWS.get(workflow)
        if item is None:
            raise DFIRError(
                f"unknown workflow: {workflow}",
                code="workflow_not_found",
                details={"available": list(WORKFLOWS)},
            )
        data = {
            "workflow": workflow,
            **item,
            "prompt": workflow_prompt(workflow),
        }
        return envelope(
            data=data,
            summary=f"{item['name']}: {item['description']}",
            provenance={"source": "workflow definitions"},
            next_actions=["analysis_plan", "analysis_start"],
            compact=compact,
            fields=fields,
        )

    def _resolve_plan_scope(
        self,
        *,
        workflow: str | None,
        case_id: str | None,
        evidence_id: str | None,
    ) -> dict[str, Any]:
        if workflow is not None and workflow not in WORKFLOWS:
            raise DFIRError(
                f"unknown workflow: {workflow}",
                code="workflow_not_found",
                details={"available": list(WORKFLOWS)},
            )
        evidence_items: list[dict[str, Any]] = []
        if evidence_id:
            record = self.services.evidence.get(evidence_id)
            if case_id and getattr(record, "case_id", "case01") != case_id:
                raise DFIRError("evidence does not belong to case", code="case_evidence_mismatch")
            items = self.catalog.evidence_list(
                case_id=case_id, page=1, page_size=500
            )["data"]["items"]
            evidence_items = [i for i in items if i.get("evidence_id") == evidence_id or i.get("id") == evidence_id]
            case_ids = [case_id or getattr(record, "case_id", "case01")]
        else:
            listing = self.catalog.evidence_list(case_id=case_id, include_case_files=False, page=1, page_size=500)
            evidence_items = listing["data"]["items"]
            case_ids = [case_id] if case_id else [c.case_id for c in self.services.cases.list()]
        if not evidence_id and workflow in (None,"network_investigation","incident_reconstruction"):
            from .scope import CaseScopeResolver
            resolved=CaseScopeResolver(self.services).resolve(case_id=case_id)
            for item in resolved["case_files"]:
                if str(item.get("name") or "").lower().endswith((".pcap",".pcapng",".cap")):
                    _,normalized=self.catalog._case_file_path_item(item["case_id"],item)
                    evidence_items.append(normalized)
        if not workflow:
            types = {i.get("evidence_type") for i in evidence_items}
            if len(types) > 1:
                workflow = "incident_reconstruction"
            elif "memory_dump" in types:
                workflow = "memory_investigation"
            elif "pcap" in types:
                workflow = "network_investigation"
            elif "disk_image" in types:
                workflow = "disk_triage"
            else:
                workflow = "incident_reconstruction"
        return {
            "workflow": workflow,
            "case_ids": case_ids,
            "evidence_items": evidence_items,
            "evidence_records": (
                [self.services.evidence.get(evidence_id)]
                if evidence_id
                else [
                    ev
                    for ev in self.services.evidence.list()
                    if not case_id or getattr(ev, "case_id", "case01") == case_id
                ]
            ),
        }

    def _step_plan(
        self,
        workflow: str,
        *,
        case_id: str | None,
        evidence_id: str | None,
        entry_id: int | None,
        readiness: dict[str, Any],
        scope: dict[str, Any],
    ) -> list[dict[str, Any]]:
        definition = WORKFLOWS[workflow]
        readiness_by_id = {
            (i.get("evidence_id") or i.get("id")): i
            for i in readiness.get("data", {}).get("items", []) if isinstance(i, dict)
        }
        rec = None
        if evidence_id:
            try:
                rec = self.services.evidence.get(evidence_id)
            except Exception:
                rec = None
        kind = getattr(rec, "evidence_kind", None) if rec else None
        filesystem_ready = False
        if evidence_id:
            fs = self.catalog.artifact_state(evidence_id, evidence_kind=kind or "disk").get("filesystem") or {}
            filesystem_ready = normalize_status(fs.get("raw_status") or fs.get("status")) in {"completed", "partial"}
        pcap_files = [i for i in scope["evidence_items"] if i.get("evidence_type") == "pcap"]
        memory_items = [i for i in scope["evidence_items"] if i.get("evidence_type") == "memory_dump"]
        disk_items = [i for i in scope["evidence_items"] if i.get("evidence_type") == "disk_image"]
        memory_engine = readiness.get("data", {}).get("memory_engine") or {}
        steps: list[dict[str, Any]] = []
        for step in definition["steps"]:
            st = dict(step)
            status = "ready"
            blockers: list[str] = []
            cached = False
            item = readiness_by_id.get(evidence_id) if evidence_id else None
            if step["step_id"] in {"inspect_memory", "list_plugins"}:
                if not memory_items and kind != "memory":
                    status, blockers = "not_applicable", ["No memory evidence in scope"]
                elif memory_engine.get("available") is False:
                    status, blockers = "blocked", ["Volatility 3 engine unavailable"]
            elif step["step_id"] in {"start_analysis", "wait_analysis"}:
                if not memory_items:
                    status, blockers = "not_applicable", ["No memory evidence in scope"]
                elif item and item.get("analysis_supported") is False:
                    status, blockers = "blocked", [item.get("analysis_blocked_reason") or "Memory execution unsupported"]
                elif memory_engine.get("available") is False:
                    status, blockers = "blocked", ["Volatility 3 engine unavailable"]
                elif item and (item.get("analyzed_subsystems") or []):
                    cached = True
                    status = "cached"
                elif item and any("memory:" in b for b in item.get("blocking_issues", [])):
                    status, blockers = "running_or_blocked", item.get("blocking_issues", [])
            elif step["step_id"] in {"process_tree", "process_details", "network", "findings", "correlate"}:
                if not memory_items:
                    status, blockers = "not_applicable", ["No memory evidence in scope"]
                elif item and not (item.get("analyzed_subsystems") or []):
                    status, blockers = "blocked", ["Memory analysis has not completed"]
                elif item and "memory" in (item.get("blocking_issues") or []):
                    status, blockers = "blocked", item.get("blocking_issues", [])
            elif step["step_id"] == "index_filesystem":
                if not (disk_items or kind == "disk"):
                    status, blockers = "not_applicable", ["No disk image evidence in scope"]
                elif filesystem_ready:
                    status, cached = "completed", True
            elif step["operation"] == "artifact_discovery":
                if not filesystem_ready and disk_items:
                    status, blockers = "blocked", ["Filesystem index not ready"]
            elif step["step_id"] in {"index_registry", "index_evtx", "index_browser", "index_shellbags"}:
                if disk_items or kind == "disk":
                    if not filesystem_ready:
                        status, blockers = "blocked", ["Filesystem index not ready"]
                    elif item:
                        subsys = {
                            "index_registry": "registry",
                            "index_evtx": "event_logs",
                            "index_browser": "browser_artifacts",
                            "index_shellbags": "shellbags",
                        }[step["step_id"]]
                        if subsys in (item.get("analyzed_subsystems") or []):
                            status, cached = "completed", True
                else:
                    status, blockers = "not_applicable", ["No disk evidence in scope"]
            elif step["step_id"] == "timeline":
                if not (disk_items or kind == "disk"):
                    status, blockers = "not_applicable", ["No direct disk timeline source in scope"]
                elif item and "timeline" in (item.get("analyzed_subsystems") or []):
                    status, cached = "completed", True
            elif step["step_id"] in {"summary", "summary_findings", "findings", "collect_events", "correlate", "timeline"}:
                # Read-only summarization steps are ready once scope exists.
                pass
            elif step["step_id"] in {"hash_correlate", "triage", "memory_correlate", "registry_evtx_correlate", "network_correlate"}:
                if workflow == "malware_investigation" and not entry_id:
                    status, blockers = "needs_input", ["entry_id is required for file triage/correlation"]
            if workflow == "network_investigation":
                if step["step_id"] == "summary":
                    if not pcap_files:
                        status, blockers = "needs_input", ["No PCAP case file in scope"]
                    elif all((i.get("artifact_states", {}).get("pcap", {}).get("status") == "indexed") for i in pcap_files):
                        status, cached = "completed", True
            if workflow == "incident_reconstruction" and not case_id and not evidence_id:
                # still build plan but require scope
                if step["step_id"] == "scope":
                    status, blockers = "needs_input", ["case_id or evidence_id required"]
            if step["step_id"] in {"start_analysis","wait_analysis","memory_analysis"}:
                memory_readiness=[r for r in readiness.get("data",{}).get("items",[]) if r.get("evidence_type")=="memory_dump"]
                if memory_readiness and all(r.get("analysis_supported") is False for r in memory_readiness):
                    status,blockers,cached="blocked",[r.get("analysis_blocked_reason") or "Memory execution unsupported" for r in memory_readiness],False
            st.update(
                {
                    "status": status,
                    "cached": cached,
                    "blocking_issues": blockers,
                    "can_start_now": status == "ready",
                }
            )
            steps.append(st)
        return steps

    def analysis_plan(
        self,
        *,
        workflow: str | None = None,
        case_id: str | None = None,
        evidence_id: str | None = None,
        entry_id: int | None = None,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._resolve_plan_scope(
            workflow=workflow, case_id=case_id, evidence_id=evidence_id
        )
        wf = scope["workflow"]
        definition = WORKFLOWS[wf]
        readiness = self.summaries.investigation_readiness(
            case_id=case_id, evidence_id=evidence_id, compact=True
        )
        steps = self._step_plan(
            wf,
            case_id=case_id,
            evidence_id=evidence_id,
            entry_id=entry_id,
            readiness=readiness,
            scope=scope,
        )
        missing_inputs: list[str] = []
        for req in definition["required_inputs"]:
            name = req["name"]
            if not req.get("required"):
                continue
            if name == "evidence_id" and not evidence_id:
                if not scope["evidence_items"]:
                    missing_inputs.append("evidence_id (none found in scope)")
                elif len(scope["evidence_items"]) != 1:
                    missing_inputs.append("evidence_id (multiple items; select one explicitly)")
            elif name == "case_id" and not case_id and wf == "incident_reconstruction":
                missing_inputs.append("case_id")
            elif name == "case_id/item_id or evidence_id/entry_id" and not scope["evidence_items"]:
                missing_inputs.append(name)
        if wf == "malware_investigation" and not entry_id:
            missing_inputs.append("entry_id (optional in schema, required to start triage/correlation)")
        blockers = [
            f"{s['step_id']}: {', '.join(s['blocking_issues'])}"
            for s in steps
            if s["status"] in {"blocked", "needs_input"}
        ]
        ready_steps = [s["step_id"] for s in steps if s["can_start_now"]]
        cached_steps = [s["step_id"] for s in steps if s["cached"]]
        data = {
            "workflow": wf,
            "workflow_definition": workflow_summary(wf, definition),
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "case_ids": scope["case_ids"],
                "evidence_count": len(scope["evidence_items"]),
                "evidence_types": sorted({i.get("evidence_type") for i in scope["evidence_items"] if i.get("evidence_type")}),
            },
            "required_inputs": definition["required_inputs"],
            "missing_inputs": missing_inputs,
            "steps": steps,
            "ready_steps": ready_steps,
            "cached_steps": cached_steps,
            "blocking_issues": blockers,
            "readiness": readiness.get("data", {}),
            "expected_outputs": definition["expected_outputs"],
            "limitations": definition["limitations"],
        }
        return envelope(
            data=data,
            summary=(
                f"Plan for {definition['name']}: {len(steps)} step(s), "
                f"{len(ready_steps)} ready now, {len(cached_steps)} cached/completed."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="complete" if not missing_inputs and not blockers else "partial",
            warnings=(
                [f"Missing input: {x}" for x in missing_inputs] + blockers
            ),
            provenance={"source": "workflow definitions + investigation_readiness"},
            next_actions=(["analysis_start"] if not blockers and not missing_inputs else []) + list(dict.fromkeys(s["tool"] for s in steps if s["can_start_now"]))[:5],
            compact=compact,
            fields=fields,
        )

    # ------------------------------------------------------------------ analysis_start
    def _start_memory(
        self,
        evidence_id: str,
        *,
        plugins: list[str] | None,
        params: dict[str, Any] | None,
        rebuild: bool,
    ) -> dict[str, Any]:
        started = self.services.memory.start_analysis(
            evidence_id,
            plugins=plugins or WORKFLOWS["memory_investigation"]["steps"][2]["default_plugins"],
            params=params,
            rebuild=rebuild,
        )
        job = started.get("job") or {}
        native_id = job.get("job_id")
        return {
            "subsystem": "memory",
            "evidence_id": evidence_id,
            "started": bool(started.get("started")),
            "cached": bool(started.get("cached")),
            "job_id": f"memory:{native_id}" if native_id else None,
            "result": {
                "started": started.get("started"),
                "cached": started.get("cached"),
                "note": started.get("note"),
                "job": job,
            },
        }

    def _start_disk(
        self,
        evidence_id: str,
        *,
        rebuild: bool,
        artifact_limit: int = 5,
    ) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        record = self.services.evidence.get(evidence_id)
        fs_state = self.catalog.artifact_state(evidence_id, evidence_kind="disk").get("filesystem") or {}
        fs_ready = normalize_status(fs_state.get("raw_status") or fs_state.get("status")) in {"completed", "partial"}
        if not fs_ready:
            started = self.services.indexer.start_scan(evidence_id, rebuild=rebuild)
            results.append(
                {
                    "subsystem": "filesystem",
                    "evidence_id": evidence_id,
                    "started": bool(started.started),
                    "cached": False,
                    "job_id": f"filesystem:{evidence_id}",
                    "result": started.to_dict() if hasattr(started, "to_dict") else dataclasses.asdict(started),
                    "note": started.note,
                }
            )
            return results
        results.append(
            {
                "subsystem": "filesystem",
                "evidence_id": evidence_id,
                "started": False,
                "cached": True,
                "job_id": f"filesystem:{evidence_id}",
                "note": "filesystem index already ready",
            }
        )
        # Timeline
        try:
            tl = self.services.investigation.start(evidence_id, rebuild=rebuild)
            results.append(
                {
                    "subsystem": "timeline",
                    "evidence_id": evidence_id,
                    "started": tl.get("state") in {"queued", "running"},
                    "cached": tl.get("state") in {"ready", "partial"} and not rebuild,
                    "job_id": f"timeline:{evidence_id}",
                    "result": tl,
                }
            )
        except Exception as exc:  # noqa: BLE001
            results.append({"subsystem": "timeline", "evidence_id": evidence_id, "started": False, "error": str(exc)[:300]})
        # ShellBags
        try:
            sb = self.services.shellbags.start(record, rebuild=rebuild)
            results.append(
                {
                    "subsystem": "shellbags",
                    "evidence_id": evidence_id,
                    "started": bool(sb.get("started")),
                    "cached": bool(sb.get("cached")),
                    "job_id": f"shellbags:{evidence_id}",
                    "result": sb,
                }
            )
        except Exception as exc:  # noqa: BLE001
            results.append({"subsystem": "shellbags", "evidence_id": evidence_id, "started": False, "error": str(exc)[:300]})
        # Artifact candidates: registry, EVTX, browser (bounded)
        try:
            hives = self.services.registry_browser.list_hives(record, include_deleted=False, page=1, page_size=artifact_limit).to_dict()
            for c in hives.get("items", []):
                if c.get("state") in {"ready", "partial"} and not rebuild:
                    results.append({"subsystem": "registry", "job_id": f"registry:{c.get('hive_id')}", "started": False, "cached": True})
                    continue
                if not c.get("hive_id"):
                    continue
                try:
                    r = self.services.registry_browser.start_index(record, int(c["entry_id"]), rebuild=rebuild)
                    results.append({"subsystem": "registry", "job_id": f"registry:{c.get('hive_id')}", "started": r.get("started", False), "cached": r.get("cached", False), "result": r})
                except Exception as exc:  # noqa: BLE001
                    results.append({"subsystem": "registry", "job_id": f"registry:{c.get('hive_id')}", "started": False, "error": str(exc)[:200]})
        except Exception as exc:  # noqa: BLE001
            results.append({"subsystem": "registry", "started": False, "note": f"registry candidate discovery unavailable: {str(exc)[:160]}"})
        try:
            logs = self.services.evtx.list_logs(record, page=1, page_size=artifact_limit).to_dict()
            for c in logs.get("items", []):
                if c.get("state") in {"ready", "partial"} and not rebuild:
                    results.append({"subsystem": "event_logs", "job_id": f"evtx:{c.get('log_id')}", "started": False, "cached": True})
                    continue
                if not c.get("log_id"):
                    continue
                try:
                    r = self.services.evtx.start_index(record, int(c["entry_id"]), rebuild=rebuild)
                    results.append({"subsystem": "event_logs", "job_id": f"evtx:{c.get('log_id')}", "started": r.get("started", False), "cached": r.get("cached", False), "result": r})
                except Exception as exc:  # noqa: BLE001
                    results.append({"subsystem": "event_logs", "job_id": f"evtx:{c.get('log_id')}", "started": False, "error": str(exc)[:200]})
        except Exception as exc:  # noqa: BLE001
            results.append({"subsystem": "event_logs", "started": False, "note": f"EVTX candidate discovery unavailable: {str(exc)[:160]}"})
        try:
            arts = self.services.browser_artifacts.list_artifacts(record, page=1, page_size=artifact_limit).to_dict()
            for c in arts.get("items", []):
                if c.get("state") in {"ready", "partial"} and not rebuild:
                    results.append({"subsystem": "browser_artifacts", "job_id": f"browser:{c.get('artifact_id')}", "started": False, "cached": True})
                    continue
                if not c.get("artifact_id"):
                    continue
                try:
                    r = self.services.browser_artifacts.start_index(record, int(c["entry_id"]), rebuild=rebuild)
                    results.append({"subsystem": "browser_artifacts", "job_id": f"browser:{c.get('artifact_id')}", "started": r.get("started", False), "cached": r.get("cached", False), "result": r})
                except Exception as exc:  # noqa: BLE001
                    results.append({"subsystem": "browser_artifacts", "job_id": f"browser:{c.get('artifact_id')}", "started": False, "error": str(exc)[:200]})
        except Exception as exc:  # noqa: BLE001
            results.append({"subsystem": "browser_artifacts", "started": False, "note": f"browser candidate discovery unavailable: {str(exc)[:160]}"})
        return results

    def _start_network(
        self, case_ids: list[str], *, force: bool = False
    ) -> list[dict[str, Any]]:
        from .common import classify_pcap

        results: list[dict[str, Any]] = []
        for cid in case_ids:
            try:
                files = self.services.cases.list_files(cid)
            except Exception:
                continue
            for item in files:
                try:
                    path, _ = self.services.cases.file_for_download(cid, item["id"])
                except Exception:
                    continue
                if not classify_pcap(path):
                    continue
                state = self.catalog._pcap_state(path)
                if state.get("status") == "indexed" and not force:
                    results.append(
                        {
                            "subsystem": "pcap",
                            "case_id": cid,
                            "item_id": item["id"],
                            "filename": item.get("name"),
                            "started": False,
                            "cached": True,
                            "status": "completed",
                            "result": {"index_state": state},
                        }
                    )
                    continue
                try:
                    summary = self.services.pcap.summary(path)
                    results.append(
                        {
                            "subsystem": "pcap",
                            "case_id": cid,
                            "item_id": item["id"],
                            "filename": item.get("name"),
                            "started": False,
                            "cached": False,
                            "status": "completed",
                            "result": summary,
                            "note": "PCAP derived index built synchronously by pcap_summary; subsequent queries reuse it.",
                        }
                    )
                except Exception as exc:  # noqa: BLE001
                    results.append(
                        {
                            "subsystem": "pcap",
                            "case_id": cid,
                            "item_id": item["id"],
                            "filename": item.get("name"),
                            "started": False,
                            "status": "failed",
                            "error": str(exc)[:300],
                        }
                    )
        return results

    def analysis_start(
        self,
        *,
        workflow: str | None = None,
        case_id: str | None = None,
        evidence_id: str | None = None,
        entry_id: int | None = None,
        plugins: list[str] | None = None,
        params: dict[str, Any] | None = None,
        rebuild: bool = False,
        artifact_limit: int = 5,
    ) -> dict[str, Any]:
        scope = self._resolve_plan_scope(
            workflow=workflow, case_id=case_id, evidence_id=evidence_id
        )
        wf = scope["workflow"]
        definition = WORKFLOWS[wf]
        results: list[dict[str, Any]] = []
        missing: list[str] = []
        evidence_items = scope["evidence_items"]
        memory_items = [i for i in evidence_items if i.get("evidence_type") == "memory_dump"]
        disk_items = [i for i in evidence_items if i.get("evidence_type") == "disk_image"]
        if wf == "memory_investigation":
            target = evidence_id or (memory_items[0].get("evidence_id") if len(memory_items) == 1 else None)
            if not target:
                missing.append("evidence_id (memory dump)")
            else:
                rec = self.services.evidence.get(target)
                if getattr(rec, "evidence_kind", "disk") != "memory":
                    raise DFIRError("memory_investigation requires memory dump evidence", code="memory_evidence_required")
                engine = self.services.memory.engine.probe_engine()
                if not engine.available:
                    return envelope(
                        status="blocked",
                        data={"workflow": wf, "started": [], "blocked": True, "reason": engine.error or "Volatility 3 engine unavailable"},
                        summary="Memory investigation cannot start: Volatility 3 engine is unavailable.",
                        evidence_id=target,
                        completeness="partial",
                        warnings=[engine.error or "Volatility 3 engine unavailable"],
                        next_actions=["memory_inspect", "server_info"],
                    )
                results.append(
                    self._start_memory(target, plugins=plugins, params=params, rebuild=rebuild)
                )
        elif wf == "disk_triage":
            target = evidence_id or (disk_items[0].get("evidence_id") if len(disk_items) == 1 else None)
            if not target:
                missing.append("evidence_id (disk image)")
            else:
                results.extend(
                    self._start_disk(target, rebuild=rebuild, artifact_limit=artifact_limit)
                )
        elif wf == "network_investigation":
            case_ids = [case_id] if case_id else scope["case_ids"]
            if evidence_id and not case_id:
                case_ids = []
            results.extend(self._start_network(case_ids, force=rebuild))
            if not results:
                missing.append("case_id with a PCAP/PCAPNG attachment")
        elif wf == "malware_investigation":
            if not evidence_id:
                missing.append("evidence_id")
            if entry_id is None:
                missing.append("entry_id")
            if evidence_id and entry_id is not None:
                record = self.services.evidence.get(evidence_id)
                if getattr(record, "evidence_kind", "disk") == "memory":
                    missing.append("disk evidence_id (memory evidence cannot be triaged via filesystem)")
                else:
                    tjob = self.services.triage.start(
                        record, int(entry_id), case_id=case_id or getattr(record, "case_id", "case01"), force=bool(rebuild)
                    )
                    results.append(
                        {
                            "subsystem": "triage",
                            "evidence_id": evidence_id,
                            "started": True,
                            "cached": bool(getattr(tjob, "cached", False)),
                            "job_id": f"triage:{tjob.job_id}",
                            "result": tjob.to_dict(),
                        }
                    )
        elif wf == "incident_reconstruction":
            if not case_id and not evidence_id:
                missing.append("case_id or evidence_id")
            else:
                for ev in scope["evidence_records"]:
                    if getattr(ev, "evidence_kind", "disk") == "memory":
                        results.append(
                            self._start_memory(ev.evidence_id, plugins=plugins, params=params, rebuild=rebuild)
                        )
                    else:
                        results.extend(
                            self._start_disk(ev.evidence_id, rebuild=rebuild, artifact_limit=artifact_limit)
                        )
                case_ids = [case_id] if case_id else scope["case_ids"]
                results.extend(self._start_network(case_ids, force=rebuild))
        if missing:
            return envelope(
                status="needs_input",
                data={
                    "workflow": wf,
                    "missing_inputs": missing,
                    "started": results,
                    "workflow_definition": workflow_summary(wf, definition),
                },
                summary=f"{definition['name']} needs input: {', '.join(missing)}.",
                case_id=case_id,
                evidence_id=evidence_id,
                completeness="partial",
                warnings=[f"Missing input: {m}" for m in missing],
                provenance={"source": "analysis_start"},
                next_actions=["case_list", "evidence_list", "analysis_plan"],
            )
        started_jobs = [
            r["job_id"] for r in results if r.get("started") and r.get("job_id")
        ]
        cached_count = sum(1 for r in results if r.get("cached"))
        errors = [r for r in results if r.get("error") or r.get("status") == "failed"]
        next_actions = ["job_status"] + started_jobs
        if any(r.get("subsystem") == "filesystem" and r.get("started") for r in results):
            next_actions = ["job_status", "filesystem_index_status", "analysis_plan"]
        if wf == "network_investigation" and any(r.get("status") == "completed" for r in results):
            next_actions = ["pcap_hosts", "pcap_flows", "pcap_dns", "pcap_tls", "network_activity_summary"]
        return envelope(
            status="ok",
            data={
                "workflow": wf,
                "started": results,
                "started_job_ids": started_jobs,
                "cached_count": cached_count,
                "error_count": len(errors),
                "note": "Long-running jobs continue in the background; poll job_status or the subsystem status tool.",
            },
            summary=(
                f"Started {definition['name']}: {len(started_jobs)} job(s) started, "
                f"{cached_count} cached/completed step(s), {len(errors)} error(s)."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="partial" if errors else "complete",
            warnings=[f"{r.get('subsystem')}: {r.get('error')}" for r in errors if r.get("error")],
            provenance={"source": "workflow orchestration over existing subsystem services"},
            next_actions=next_actions,
        )


def job_uri(job: dict[str, Any]) -> str:
    return str(job.get("job_id") or "")
