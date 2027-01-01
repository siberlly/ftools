"""Cross-artifact correlation engine over existing indexed evidence (read-only)."""
from __future__ import annotations

import hashlib
import ipaddress
import json
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from ..errors import DFIRError
from ..investigation import normalize_windows_path
from ..memory.filters import classify_address_scope
from .scope import CaseScopeResolver, scope_summary
from .common import (
    classify_pcap,
    classification_rank,
    confidence_label,
    envelope,
    escape_like,
    fetch_all,
    fetch_one,
    in_clause,
    json_loads,
    normalize_status,
    paginate,
    parse_utc,
    ro_connect,
)

CLASSIFICATIONS = (
    "direct_match",
    "strong_correlation",
    "weak_correlation",
    "ambiguous_match",
)


def _normalize_hash(value: Any) -> str | None:
    text = str(value or "").strip().lower()
    if len(text) in (32, 40, 64) and all(c in "0123456789abcdef" for c in text):
        return text
    return None


def _hash_field(value: str) -> str:
    return {32: "md5", 40: "sha1", 64: "sha256"}[len(value)]


def _basename(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] or None


def _timestamps(value: Any) -> tuple[str | None, str | None]:
    if value is None or value == "":
        return None, None
    raw = str(value)
    parsed = parse_utc(value)
    if parsed:
        return parsed, raw
    try:
        number = float(str(value).strip())
    except (TypeError, ValueError):
        return None, raw
    from .common import epoch_to_utc

    return epoch_to_utc(number), raw


def _is_private_ip(value: Any) -> bool:
    # Scope is shared with memory; TEST-NET is documentation, not private LAN.
    return classify_address_scope(value) in {"private", "loopback", "link_local", "unspecified", "multicast", "shared_address_space"}


def _user_matches(candidate: Any, wanted: str | None) -> bool:
    if not wanted or candidate is None:
        return False
    cand = str(candidate).strip().casefold()
    want = str(wanted).strip().casefold()
    if not cand or not want:
        return False
    if cand == want:
        return True
    if "\\" in cand and cand.rsplit("\\", 1)[-1] == want:
        return True
    if "\\" in want and cand == want.rsplit("\\", 1)[-1]:
        return True
    if "@" in cand and cand.split("@", 1)[0] == want:
        return True
    return False


def _norm_backslashes(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value).replace("/", "\\").casefold()


def _drive_prefix(normalized: str) -> str:
    if len(normalized) >= 3 and normalized[1] == ":" and normalized[2] == "\\":
        return normalized[:2]
    return ""


def _normalized_paths_equal(a: str | None, b: str | None) -> bool:
    if not a or not b:
        return False
    if a == b:
        return True
    da, db = _drive_prefix(a), _drive_prefix(b)
    if da and db:
        return False
    return (a[3:] if da else a) == (b[3:] if db else b)


def _paths_equal(left: Any, right: Any) -> bool:
    """Compare paths tolerating fls paths without a drive letter."""
    if not left or not right:
        return False
    return _normalized_paths_equal(
        normalize_windows_path(left), normalize_windows_path(right)
    )


def _path_in_text(path: Any, text: Any) -> bool:
    if not path or not text:
        return False
    wanted = normalize_windows_path(path)
    haystack = normalize_windows_path(text)
    if not wanted or not haystack:
        return False
    if wanted in haystack:
        return True
    stripped = wanted[3:] if _drive_prefix(wanted) else wanted
    return bool(stripped) and stripped in haystack


class PlatformCorrelation:
    def __init__(self, services, catalog) -> None:
        self.services = services
        self.settings = services.settings
        self.catalog = catalog

    # ------------------------------------------------------------------ scope / helpers
    def _scope(self, *, case_id=None, evidence_id=None):
        return CaseScopeResolver(self.services).resolve(
            case_id=case_id, evidence_id=evidence_id, expand_case=True)

    def _link(
        self,
        *,
        correlation_type: str,
        classification: str,
        reason: str,
        matching_fields: dict[str, Any],
        source_subsystem: str,
        artifact_type: str,
        record_id: Any,
        evidence_id: str | None = None,
        case_id: str | None = None,
        timestamp: Any = None,
        raw_timestamp: Any = None,
        title: str = "",
        description: str = "",
        target_url: str = "",
        provenance: dict[str, Any] | None = None,
        limitations: list[str] | None = None,
        supporting: list[Any] | None = None,
        confidence: float | None = None,
        metadata: dict[str, Any] | None = None,
        subject_evidence_id: str | None = None,
        is_hash: bool = False,
    ) -> dict[str, Any]:
        normalized_ts, raw_ts = _timestamps(timestamp)
        if raw_timestamp is not None:
            raw_ts = str(raw_timestamp)
        notes = list(limitations or [])
        cls = classification
        cross = bool(
            subject_evidence_id
            and evidence_id
            and subject_evidence_id != evidence_id
        )
        if cross:
            notes.append(
                "Matched across different evidence items in the same case; host or execution equivalence is not established."
            )
            if not is_hash:
                cls = {
                    "direct_match": "strong_correlation",
                    "strong_correlation": "strong_correlation",
                    "weak_correlation": "ambiguous_match",
                    "ambiguous_match": "ambiguous_match",
                }.get(cls, cls)
                if confidence is None and cls == "strong_correlation":
                    confidence = 0.65
                elif confidence is None and cls == "ambiguous_match":
                    confidence = 0.2
        if confidence is None:
            confidence = {
                "direct_match": 0.99 if is_hash else 0.9,
                "strong_correlation": 0.72,
                "weak_correlation": 0.42,
                "ambiguous_match": 0.2,
            }.get(cls, 0.2)
        safe_fields = {
            str(key): (value if isinstance(value, (int, float, bool)) else str(value))
            for key, value in matching_fields.items()
            if value is not None
        }
        rid = str(record_id)
        seed = "|".join(
            [
                correlation_type,
                source_subsystem,
                artifact_type,
                rid,
                cls,
                json.dumps(safe_fields, sort_keys=True, default=str),
            ]
        )
        return {
            "relationship_id": "rel_" + hashlib.sha1(seed.encode()).hexdigest()[:16],
            "correlation_type": correlation_type,
            "classification": cls,
            "confidence": round(float(confidence), 2),
            "confidence_label": confidence_label(cls),
            "reason": reason,
            "matching_fields": safe_fields,
            "source_subsystem": source_subsystem,
            "artifact_type": artifact_type,
            "source_record_id": rid,
            "evidence_id": evidence_id,
            "case_id": case_id,
            "timestamp": normalized_ts,
            "raw_timestamp": raw_ts,
            "title": title,
            "description": str(description or "")[:400],
            "supporting_record_ids": list(supporting or []),
            "target_url": target_url,
            "provenance": provenance or {},
            "limitations": list(dict.fromkeys(notes)),
            "cross_evidence": cross,
            "metadata": metadata or {},
        }

    def _finish(
        self,
        *,
        correlation_type: str,
        subject: dict[str, Any],
        links: list[dict[str, Any]],
        case_id: str | None,
        evidence_id: str | None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
        warnings: list[str] | None = None,
        methods: list[str] | None = None,
        sources: list[str] | None = None,
        extra: dict[str, Any] | None = None,
        summary: str | None = None,
    ) -> dict[str, Any]:
        deduped: dict[str, dict[str, Any]] = {}
        for link in links:
            key = (
                f"{link['source_subsystem']}|{link['artifact_type']}|"
                f"{link['source_record_id']}|{link['classification']}|"
                f"{json.dumps(link['matching_fields'], sort_keys=True, default=str)}"
            )
            existing = deduped.get(key)
            if existing is None:
                deduped[key] = link
            else:
                merged_support = list(
                    dict.fromkeys(
                        [*existing.get("supporting_record_ids", []), *link.get("supporting_record_ids", [])]
                    )
                )
                existing["supporting_record_ids"] = merged_support
                existing["limitations"] = list(
                    dict.fromkeys([*existing.get("limitations", []), *link.get("limitations", [])])
                )
        items = list(deduped.values())
        items.sort(
            key=lambda x: (
                classification_rank(x.get("classification")),
                -float(x.get("confidence") or 0),
                str(x.get("source_subsystem") or ""),
                str(x.get("artifact_type") or ""),
                str(x.get("source_record_id") or ""),
                str(x.get("evidence_id") or ""),
            )
        )
        by_class: dict[str, int] = {}
        by_subsystem: dict[str, int] = {}
        for item in items:
            by_class[item["classification"]] = by_class.get(item["classification"], 0) + 1
            by_subsystem[item["source_subsystem"]] = by_subsystem.get(item["source_subsystem"], 0) + 1
        if compact:page_size=min(page_size,15)
        page_items, pagination = paginate(items, page=page, page_size=page_size)
        if compact:
            keys={"relationship_id","classification","confidence","reason","source_subsystem","artifact_type","source_record_id","evidence_id","case_id","timestamp","title","matching_fields","target_url","cross_evidence"}
            page_items=[{k:v for k,v in item.items() if k in keys and v is not None} for item in page_items]
        data: dict[str, Any] = {
            "correlation_type": correlation_type,
            "subject": subject,
            "items": page_items,
            "counts": {
                "total": len(items),
                "by_classification": by_class,
                "by_subsystem": by_subsystem,
            },
            "methods_used": sorted(set(methods or [])),
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
            },
        }
        if extra:
            data.update(extra)
        label = subject.get("label") or subject.get("value") or subject.get("filename") or "subject"
        return envelope(
            status="ok" if items else "partial",
            data=data,
            summary=summary
            or (
                f"{len(items)} relationship(s) for {correlation_type} {label}; "
                f"{by_class.get('direct_match', 0)} direct, "
                f"{by_class.get('strong_correlation', 0)} strong, "
                f"{by_class.get('weak_correlation', 0)} weak, "
                f"{by_class.get('ambiguous_match', 0)} ambiguous."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            pagination=pagination,
            completeness="complete" if items else "unknown",
            warnings=warnings,
            provenance={
                "engine": "platform-correlation-v1",
                "sources": sorted(set(sources or by_subsystem)),
                "methods": sorted(set(methods or [])),
                "read_only": True,
                "classification_policy": (
                    "Exact hash/field matches are direct; normalized path or explicit identity links are strong; "
                    "filename/keyword/timestamp-only matches are weak; PID reuse, private IP/NAT and shared-name matches are ambiguous."
                ),
            },
            next_actions=["investigation_findings", "investigation_timeline", "get_entity_relationships"],
            compact=compact,
            fields=fields,
        )

    def _ev_case_id(self, scope: dict[str, Any], evidence_id: str | None) -> str | None:
        if evidence_id and evidence_id in scope["ev_case"]:
            return scope["ev_case"][evidence_id]
        if scope.get("case_id"):
            return scope["case_id"]
        if len(scope.get("case_ids") or []) == 1:
            return scope["case_ids"][0]
        return None

    def _pcap_sources(self, scope: dict[str, Any]) -> list[dict[str, Any]]:
        if not scope.get("include_case_files"):
            return []
        sources: list[dict[str, Any]] = []
        for cid in scope.get("case_ids") or []:
            try:
                files = self.services.cases.list_files(cid)
            except Exception:
                continue
            for item in files:
                try:
                    path, _ = self.services.cases.file_for_download(cid, item["id"])
                except Exception:
                    continue
                if classify_pcap(path):
                    sources.append(
                        {
                            "case_id": cid,
                            "item_id": item["id"],
                            "filename": item.get("name"),
                            "sha256": item.get("sha256"),
                            "path": str(path),
                        }
                    )
        return sources

    def _pcap_indexed(self, con, path: str) -> bool:
        for table in ("captures", "inventory", "artifact_meta"):
            row = fetch_one(con, f"SELECT path FROM {table} WHERE path=? LIMIT 1", (path,))
            if row:
                return True
        return False

    def _latest_memory_job(self, con, evidence_id: str) -> dict[str, Any] | None:
        return fetch_one(
            con,
            "SELECT job_id,status,created_at,completed_at FROM memory_jobs "
            "WHERE evidence_id=? AND status IN ('completed','partial') "
            "ORDER BY created_at DESC, rowid DESC LIMIT 1",
            (evidence_id,),
        )

    def _effective_memory_scope(
        self, con, evidence_id: str
    ) -> dict[str, Any] | None:
        """Shared evidence-centric effective analysis scope for correlation."""
        try:
            analysis = self.services.memory.effective_analysis(evidence_id)
        except Exception:  # noqa: BLE001 - fall back to latest job below
            analysis = None
        if analysis is not None:
            if analysis.get("analysis_status") not in {"completed", "partial"}:
                return None
            if not (analysis.get("effective_execution_ids") or []):
                return None
            jobs = analysis.get("jobs") or []
            first_job = jobs[0] if jobs else {}
            job = {
                "job_id": analysis.get("latest_job_id")
                or first_job.get("job_id")
                or analysis.get("effective_job_ids", [None])[0],
                "status": analysis.get("analysis_status"),
                "created_at": first_job.get("created_at"),
                "completed_at": analysis.get("analysis_time"),
            }
            return {
                "job": job,
                "job_ids": analysis.get("effective_job_ids") or [],
                "finding_job_ids": analysis.get("finding_job_ids") or [],
                "execution_ids": analysis.get("effective_execution_ids") or [],
                "analysis_status": analysis.get("analysis_status"),
                "analysis_time": analysis.get("analysis_time"),
                "warnings": analysis.get("warnings") or [],
            }
        job = self._latest_memory_job(con, evidence_id)
        if not job:
            return None
        execution_rows = fetch_all(
            con,
            "SELECT execution_id FROM memory_plugin_executions WHERE job_id=? "
            "AND status IN ('completed','partial') ORDER BY rowid",
            (job["job_id"],),
        )
        if not execution_rows:
            return None
        return {
            "job": job,
            "job_ids": [job["job_id"]],
            "finding_job_ids": [job["job_id"]],
            "execution_ids": [str(row["execution_id"]) for row in execution_rows],
            "analysis_status": job.get("status"),
            "analysis_time": job.get("completed_at"),
            "warnings": [],
        }

    def _fs_entries_for_path(
        self, scope: dict[str, Any], norm_path: str | None, basename: str | None
    ) -> list[dict[str, Any]]:
        if not norm_path or not basename:
            return []
        con = ro_connect(self.settings.index_database())
        if con is None:
            return []
        matched: list[dict[str, Any]] = []
        try:
            for ev in scope["disk_records"]:
                eid = ev.evidence_id
                row = fetch_one(
                    con,
                    "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                    (eid,),
                )
                if not row or not row.get("scan_id"):
                    continue
                if normalize_status("stale" if row.get("stale") else row.get("status")) not in {
                    "completed",
                    "partial",
                }:
                    continue
                candidates = fetch_all(
                    con,
                    "SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                    "AND entry_type='file' AND basename=? COLLATE NOCASE LIMIT 200",
                    (eid, row["scan_id"], basename),
                )
                for r in candidates:
                    if _normalized_paths_equal(
                        normalize_windows_path(r.get("full_path")), norm_path
                    ):
                        matched.append(r)
                        if len(matched) >= 50:
                            return matched
        finally:
            con.close()
        return matched

    def _load_fs_entry(self, evidence_id: str, entry_id: int) -> dict[str, Any] | None:
        con = ro_connect(self.settings.index_database())
        if con:
            try:
                row = fetch_one(
                    con,
                    "SELECT * FROM filesystem_entries WHERE evidence_id=? AND id=?",
                    (evidence_id, entry_id),
                )
                if row is None:
                    row = fetch_one(
                        con,
                        "SELECT * FROM filesystem_entries WHERE evidence_id=? AND inode=? ORDER BY id LIMIT 1",
                        (evidence_id, entry_id),
                    )
                if row:
                    return row
            finally:
                con.close()
        try:
            record = self.services.evidence.get(evidence_id)
            entry = self.services.indexer.tree_entry(record, int(entry_id))
            return {
                "id": getattr(entry, "id", entry_id),
                "evidence_id": evidence_id,
                "full_path": getattr(entry, "full_path", None),
                "basename": getattr(entry, "basename", None) or _basename(getattr(entry, "full_path", None)),
                "extension": getattr(entry, "extension", None),
                "inode": getattr(entry, "inode", None),
                "size": getattr(entry, "size", None),
                "created_time": getattr(entry, "created_time", None),
                "modified_time": getattr(entry, "modified_time", None),
                "accessed_time": getattr(entry, "accessed_time", None),
                "mft_modified_time": getattr(entry, "mft_modified_time", None),
                "stored_sha1": getattr(entry, "stored_sha1", None),
                "stored_md5": getattr(entry, "stored_md5", None),
                "deleted": getattr(entry, "deleted", False),
                "allocated": getattr(entry, "allocated", True),
            }
        except Exception:
            return None

    def _build_file_subject(
        self,
        scope: dict[str, Any],
        *,
        evidence_id: str | None,
        entry_id: int | None,
        path: str | None,
        filename: str | None,
        hash_value: str | None,
    ) -> dict[str, Any]:
        hashes: dict[str, str] = {}
        entry: dict[str, Any] | None = None
        if entry_id is not None:
            if not evidence_id:
                raise DFIRError(
                    "entry_id requires evidence_id",
                    code="evidence_id_required",
                )
            entry = self._load_fs_entry(evidence_id, int(entry_id))
        if hash_value:
            normalized = _normalize_hash(hash_value)
            if not normalized:
                raise DFIRError(
                    "invalid hash value; expected 32/40/64 hex characters",
                    code="invalid_hash",
                )
            hashes[_hash_field(normalized)] = normalized
        if entry:
            path = path or entry.get("full_path")
            filename = filename or entry.get("basename") or _basename(path)
            if entry.get("stored_sha1"):
                hashes["sha1"] = str(entry["stored_sha1"]).lower()
            if entry.get("stored_md5"):
                hashes["md5"] = str(entry["stored_md5"]).lower()
        if path:
            filename = filename or _basename(path)
        if not any([entry_id is not None, path, filename, hash_value]):
            raise DFIRError(
                "provide entry_id with evidence_id, or path, filename, or hash_value",
                code="file_subject_required",
            )
        triage_job = None
        if entry_id is not None and evidence_id:
            con = ro_connect(self.settings.triage_database())
            if con:
                try:
                    triage_job = fetch_one(
                        con,
                        "SELECT * FROM triage_jobs WHERE evidence_id=? AND entry_id=? "
                        "AND status IN ('complete','completed','partial') "
                        "ORDER BY created_at DESC, rowid DESC LIMIT 1",
                        (evidence_id, int(entry_id)),
                    )
                    if triage_job:
                        for field in ("sha256", "sha1", "md5"):
                            value = triage_job.get(field)
                            if value and _normalize_hash(value):
                                hashes[field] = str(value).lower()
                finally:
                    con.close()
        norm_path = normalize_windows_path(path) if path else None
        name = filename or _basename(path)
        subject = {
            "type": "file",
            "label": path or name or next(iter(hashes.values()), None),
            "evidence_id": evidence_id,
            "entry_id": int(entry_id) if entry_id is not None else None,
            "path": path,
            "normalized_path": norm_path,
            "filename": name,
            "hashes": hashes,
            "inode": entry.get("inode") if entry else None,
            "size": entry.get("size") if entry else None,
            "deleted": entry.get("deleted") if entry else None,
            "triage_job_id": triage_job.get("job_id") if triage_job else None,
            "matched_fs_entries": [
                {"evidence_id": r.get("evidence_id"), "entry_id": r.get("id"), "path": r.get("full_path")}
                for r in self._fs_entries_for_path(scope, norm_path, name)
            ],
        }
        return subject

    # ------------------------------------------------------------------ file correlation sources
    def _links_filesystem(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        if not scope["disk_records"]:
            return links
        con = ro_connect(self.settings.index_database())
        if con is None:
            return links
        hashes = subject.get("hashes") or {}
        norm_path = subject.get("normalized_path")
        name = subject.get("filename")
        try:
            for ev in scope["disk_records"]:
                eid = ev.evidence_id
                row = fetch_one(
                    con,
                    "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                    (eid,),
                )
                if not row or not row.get("scan_id"):
                    continue
                if normalize_status("stale" if row.get("stale") else row.get("status")) not in {
                    "completed",
                    "partial",
                }:
                    continue
                scan = row["scan_id"]
                seen: set[int] = set()
                for field, hash_key in (("stored_sha1", "sha1"), ("stored_md5", "md5")):
                    hv = hashes.get(hash_key)
                    if not hv:
                        continue
                    methods.append(f"filesystem_entries.{field}=hash")
                    rows = fetch_all(
                        con,
                        f"SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                        f"AND entry_type='file' AND {field}=? COLLATE NOCASE LIMIT 200",
                        (eid, scan, hv),
                    )
                    for r in rows:
                        if (
                            subject.get("evidence_id") == eid
                            and subject.get("entry_id") is not None
                            and r["id"] == subject["entry_id"]
                        ):
                            continue
                        seen.add(r["id"])
                        links.append(
                            self._link(
                                correlation_type="file",
                                classification="direct_match",
                                reason=f"Exact cryptographic {field} match",
                                matching_fields={field: hv, "basename": r.get("basename")},
                                confidence=0.99,
                                is_hash=True,
                                source_subsystem="filesystem",
                                artifact_type="filesystem_entry",
                                record_id=r["id"],
                                evidence_id=eid,
                                case_id=self._ev_case_id(scope, eid),
                                timestamp=r.get("modified_time"),
                                title=str(r.get("basename") or ""),
                                description=str(r.get("full_path") or ""),
                                target_url=f"/evidence/{eid}/entry/{r['id']}",
                                provenance={
                                    "subsystem": "filesystem",
                                    "database": "filesystem.db",
                                    "table": "filesystem_entries",
                                    "scan_id": scan,
                                    "matching_column": field,
                                },
                                supporting=[f"filesystem_entries:{r['id']}"],
                                limitations=["Hash match proves identical stored content only."],
                                metadata={
                                    "full_path": r.get("full_path"),
                                    "size": r.get("size"),
                                    "deleted": bool(r.get("deleted")),
                                    "allocated": bool(r.get("allocated")),
                                },
                                subject_evidence_id=subject.get("evidence_id"),
                            )
                        )
                if norm_path and name:
                    methods.append("filesystem_entries.normalized_path")
                    rows = fetch_all(
                        con,
                        "SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                        "AND entry_type='file' AND basename=? COLLATE NOCASE LIMIT 200",
                        (eid, scan, name),
                    )
                    weak_budget = 25
                    for r in rows:
                        if (
                            subject.get("evidence_id") == eid
                            and subject.get("entry_id") is not None
                            and r["id"] == subject["entry_id"]
                        ):
                            continue
                        if r["id"] in seen:
                            continue
                        if _normalized_paths_equal(
                            normalize_windows_path(r.get("full_path")), norm_path
                        ):
                            seen.add(r["id"])
                            links.append(
                                self._link(
                                    correlation_type="file",
                                    classification="strong_correlation",
                                    reason="Normalized file path match",
                                    matching_fields={
                                        "normalized_path": norm_path,
                                        "full_path": r.get("full_path"),
                                    },
                                    source_subsystem="filesystem",
                                    artifact_type="filesystem_entry",
                                    record_id=r["id"],
                                    evidence_id=eid,
                                    case_id=self._ev_case_id(scope, eid),
                                    timestamp=r.get("modified_time"),
                                    title=str(r.get("basename") or ""),
                                    description=str(r.get("full_path") or ""),
                                    target_url=f"/evidence/{eid}/entry/{r['id']}",
                                    provenance={
                                        "subsystem": "filesystem",
                                        "database": "filesystem.db",
                                        "table": "filesystem_entries",
                                        "scan_id": scan,
                                        "matching_columns": ["full_path"],
                                    },
                                    supporting=[f"filesystem_entries:{r['id']}"],
                                    limitations=[
                                        "Path equality is normalized per evidence scope; same path does not prove identical content."
                                    ],
                                    metadata={
                                        "size": r.get("size"),
                                        "deleted": bool(r.get("deleted")),
                                        "allocated": bool(r.get("allocated")),
                                    },
                                    subject_evidence_id=subject.get("evidence_id"),
                                )
                            )
                        elif weak_budget > 0:
                            seen.add(r["id"])
                            weak_budget -= 1
                            links.append(
                                self._link(
                                    correlation_type="file",
                                    classification="weak_correlation",
                                    reason="Same filename in a different path",
                                    matching_fields={"basename": name, "full_path": r.get("full_path")},
                                    source_subsystem="filesystem",
                                    artifact_type="filesystem_entry",
                                    record_id=r["id"],
                                    evidence_id=eid,
                                    case_id=self._ev_case_id(scope, eid),
                                    timestamp=r.get("modified_time"),
                                    title=str(r.get("basename") or ""),
                                    description=str(r.get("full_path") or ""),
                                    target_url=f"/evidence/{eid}/entry/{r['id']}",
                                    provenance={
                                        "subsystem": "filesystem",
                                        "database": "filesystem.db",
                                        "table": "filesystem_entries",
                                        "scan_id": scan,
                                        "matching_columns": ["basename"],
                                    },
                                    limitations=["Filename-only match; distinct paths can be different files."],
                                    subject_evidence_id=subject.get("evidence_id"),
                                )
                            )
        finally:
            con.close()
        return links

    def _links_triage(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        con = ro_connect(self.settings.triage_database())
        if con is None:
            return links
        hashes = subject.get("hashes") or {}
        matched_entries = {
            (m["evidence_id"], m["entry_id"])
            for m in subject.get("matched_fs_entries", [])
            if m.get("evidence_id") and m.get("entry_id") is not None
        }
        if subject.get("evidence_id") and subject.get("entry_id") is not None:
            matched_entries.add((subject["evidence_id"], subject["entry_id"]))
        try:
            for ev in scope["disk_records"]:
                eid = ev.evidence_id
                conditions: list[str] = []
                params: list[Any] = [eid]
                for field in ("sha256", "sha1", "md5"):
                    hv = hashes.get(field)
                    if hv:
                        conditions.append(f"{field}=? COLLATE NOCASE")
                        params.append(hv)
                        methods.append(f"triage_jobs.{field}=hash")
                entry_ids = [entry_id for (e, entry_id) in matched_entries if e == eid]
                if entry_ids:
                    clause, clause_params = in_clause(entry_ids)
                    conditions.append(f"entry_id IN {clause}")
                    params.extend(clause_params)
                    methods.append("triage_jobs.entry_id")
                if not conditions:
                    continue
                rows = fetch_all(
                    con,
                    f"SELECT * FROM triage_jobs WHERE evidence_id=? AND status IN ('complete','completed','partial') "
                    f"AND ({' OR '.join(conditions)}) ORDER BY created_at DESC LIMIT 200",
                    params,
                )
                for job in rows:
                    hash_field = None
                    for field in ("sha256", "sha1", "md5"):
                        hv = hashes.get(field)
                        if hv and job.get(field) and hv == str(job.get(field)).lower():
                            hash_field = field
                            break
                    if hash_field:
                        cls = "direct_match"
                        reason = f"Triage job hash matches {hash_field}"
                        fields = {hash_field: job.get(hash_field)}
                        is_hash = True
                        confidence = 0.97
                    elif (eid, int(job["entry_id"])) in matched_entries:
                        cls = "strong_correlation"
                        reason = "Triage job was run on the same filesystem entry"
                        fields = {"entry_id": job.get("entry_id")}
                        is_hash = False
                        confidence = 0.85
                    else:
                        continue
                    yara = fetch_all(
                        con,
                        "SELECT id,rule FROM triage_yara_matches WHERE job_id=? LIMIT 50",
                        (job["job_id"],),
                    )
                    findings_count = int(job.get("findings_count") or 0)
                    links.append(
                        self._link(
                            correlation_type="file",
                            classification=cls,
                            reason=reason,
                            matching_fields=fields,
                            source_subsystem="triage",
                            artifact_type="triage_job",
                            record_id=job["job_id"],
                            evidence_id=eid,
                            case_id=self._ev_case_id(scope, eid),
                            timestamp=job.get("finished_at") or job.get("created_at"),
                            title=f"Static triage {job['job_id']} ({job.get('file_type') or 'file'})",
                            description=f"sha256={job.get('sha256')} entry={job.get('entry_id')}",
                            target_url=f"/triage/jobs/{job['job_id']}",
                            provenance={
                                "subsystem": "triage",
                                "database": "triage.db",
                                "table": "triage_jobs",
                                "entry_id": job.get("entry_id"),
                            },
                            supporting=[
                                f"triage_job:{job['job_id']}",
                                *[f"triage_yara_match:{row['id']}" for row in yara[:20]],
                            ],
                            limitations=[
                                "Static triage describes an extracted read-only copy of the file; YARA/string indicators are not malware verdicts."
                            ],
                            confidence=confidence,
                            is_hash=is_hash,
                            metadata={
                                "entry_id": job.get("entry_id"),
                                "sha256": job.get("sha256"),
                                "md5": job.get("md5"),
                                "sha1": job.get("sha1"),
                                "file_type": job.get("file_type"),
                                "mime_type": job.get("mime_type"),
                                "findings_count": findings_count,
                                "yara_matches": [row.get("rule") for row in yara[:20]],
                                "size": job.get("size"),
                            },
                            subject_evidence_id=subject.get("evidence_id"),
                        )
                    )
        finally:
            con.close()
        return links

    def _links_amcache_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        if not scope["disk_records"]:
            return links
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        ev_clause, ev_params = in_clause(ev_ids)
        con = ro_connect(self.settings.registry_database())
        if con is None:
            return links
        hashes = subject.get("hashes") or {}
        norm_path = subject.get("normalized_path")
        name = subject.get("filename")
        conditions: list[str] = []
        params: list[Any] = list(ev_params)
        for hv in set(hashes.values()):
            conditions.append("(a.hash_normalized=? COLLATE NOCASE OR a.hash_raw=? COLLATE NOCASE)")
            params.extend([hv, hv])
            methods.append("registry_amcache.hash")
        if name:
            like = "%" + escape_like(name) + "%"
            conditions.append("(a.executable_name=? COLLATE NOCASE OR a.executable_path LIKE ? ESCAPE '\\')")
            params.extend([name, like])
            methods.append("registry_amcache.executable_path/name")
        if not conditions:
            con.close()
            return links
        try:
            rows = fetch_all(
                con,
                f"SELECT a.*, h.evidence_id AS evidence_id FROM registry_amcache a "
                f"JOIN registry_hives h ON h.hive_id=a.hive_id "
                f"WHERE h.evidence_id IN {ev_clause} AND h.state IN ('ready','partial') "
                f"AND ({' OR '.join(conditions)}) ORDER BY a.id LIMIT 300",
                params,
            )
            for row in rows:
                eid = row.get("evidence_id")
                cand_hash = str(row.get("hash_normalized") or row.get("hash_raw") or "").lower()
                match_hash = next((v for v in hashes.values() if v == cand_hash and v), None)
                if match_hash:
                    cls = "direct_match"
                    reason = "Amcache hash matches file hash"
                    fields = {"hash_normalized": row.get("hash_normalized"), "hash_algorithm": row.get("hash_algorithm")}
                    is_hash = True
                    confidence = 0.95
                elif norm_path and row.get("executable_path") and _paths_equal(subject.get("path"), row["executable_path"]):
                    cls = "strong_correlation"
                    reason = "Normalized executable path matches file path"
                    fields = {"executable_path": row.get("executable_path"), "normalized_path": norm_path}
                    is_hash = False
                    confidence = 0.75
                elif name and _norm_backslashes(row.get("executable_name")) == name.casefold():
                    cls = "weak_correlation"
                    reason = "Amcache executable name matches filename"
                    fields = {"executable_name": row.get("executable_name")}
                    is_hash = False
                    confidence = 0.4
                else:
                    continue
                links.append(
                    self._link(
                        correlation_type="file",
                        classification=cls,
                        reason=reason,
                        matching_fields=fields,
                        source_subsystem="registry",
                        artifact_type="amcache_record",
                        record_id=row["id"],
                        evidence_id=eid,
                        case_id=self._ev_case_id(scope, eid),
                        timestamp=row.get("last_modified") or row.get("first_run") or row.get("key_mtime"),
                        title=str(row.get("program_name") or row.get("executable_name") or "Amcache record"),
                        description=str(row.get("executable_path") or row.get("source_key_path") or ""),
                        target_url=f"/registry/amcache/{row['hive_id']}/{row['id']}",
                        provenance={
                            "subsystem": "registry",
                            "database": "registry.db",
                            "table": "registry_amcache",
                            "hive_id": row.get("hive_id"),
                        },
                        supporting=[f"registry_amcache:{row['id']}"],
                        limitations=[
                            "Amcache records are application execution/compatibility artifacts; a path or hash match does not prove execution of this exact file."
                        ],
                        confidence=confidence,
                        is_hash=is_hash,
                        metadata={
                            "hash_normalized": row.get("hash_normalized"),
                            "hash_algorithm": row.get("hash_algorithm"),
                            "first_run": row.get("first_run"),
                            "last_modified": row.get("last_modified"),
                        },
                        subject_evidence_id=subject.get("evidence_id"),
                    )
                )
        finally:
            con.close()
        return links

    def _links_evtx_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        if not scope["evtx_log_ids"]:
            return links
        name = subject.get("filename")
        norm_path = subject.get("normalized_path")
        if not name:
            return links
        con = ro_connect(self.settings.evtx_database())
        if con is None:
            return links
        ev_clause, ev_params = in_clause(ev_ids)
        like = "%" + escape_like(name) + "%"
        try:
            methods.append("evtx_events.search_text/message/event_data_json")
            rows = fetch_all(
                con,
                f"SELECT e.*, l.case_id AS source_case_id, l.item_id AS source_item_id, l.evidence_id AS evidence_id, l.parser_version AS parser_version "
                f"FROM evtx_events e JOIN evtx_logs l ON l.log_id=e.log_id "
                f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND l.status IN ('ready','partial') "
                f"AND (e.search_text LIKE ? ESCAPE '\\' OR e.message LIKE ? ESCAPE '\\' "
                f"OR e.event_data_json LIKE ? ESCAPE '\\') "
                f"ORDER BY COALESCE(e.timestamp_utc,'') DESC, e.id LIMIT 200",
                (*in_clause(scope['evtx_log_ids'])[1], like, like, like),
            )
            for row in rows:
                data = " ".join(
                    str(row.get(k) or "")
                    for k in ("message", "event_data_json", "summary", "search_text")
                )
                eid = row.get("evidence_id")
                if norm_path and _path_in_text(subject.get("path"), data):
                    cls = "strong_correlation"
                    reason = "Normalized file path observed in indexed event fields"
                    fields = {"normalized_path": norm_path, "channel": row.get("channel"), "event_id": row.get("event_id")}
                    confidence = 0.72
                elif name.casefold() in data.casefold():
                    cls = "weak_correlation"
                    reason = "Filename observed in indexed event fields"
                    fields = {"filename": name, "channel": row.get("channel"), "event_id": row.get("event_id")}
                    confidence = 0.4
                else:
                    continue
                links.append(
                    self._link(
                        correlation_type="file",
                        classification=cls,
                        reason=reason,
                        matching_fields=fields,
                        source_subsystem="event_logs",
                        artifact_type="evtx_event",
                        record_id=f"{row['log_id']}:{row['record_id']}",
                        evidence_id=eid,
                        case_id=row.get("source_case_id") or self._ev_case_id(scope, eid),
                        timestamp=row.get("timestamp_utc"),
                        raw_timestamp=row.get("timestamp_raw") or row.get("timestamp_utc"),
                        title=str(row.get("summary") or row.get("provider_name") or f"Event {row.get('event_id')}"),
                        description=str(row.get("message") or row.get("event_data_json") or "")[:300],
                        target_url=f"/event-logs/{row['log_id']}/events/{row['record_id']}",
                        provenance={
                            "subsystem": "event_logs",
                            "database": "evtx.db",
                            "table": "evtx_events",
                            "log_id": row.get("log_id"),
                            "record_id": row.get("record_id"),
                            "parser": row.get("parser_version"),
                        },
                        supporting=[f"evtx_events:{row['log_id']}:{row.get('record_id')}"],
                        limitations=[
                            "Event-log correlation is based on indexed text fields (and normalized path where present); context and timestamps must be reviewed."
                        ],
                        confidence=confidence,
                        metadata={
                            "channel": row.get("channel"),
                            "provider": row.get("provider_name"),
                            "event_id": row.get("event_id"),
                            "computer": row.get("computer"),
                            "user_sid": row.get("user_sid"),
                        },
                        subject_evidence_id=subject.get("evidence_id"),
                    )
                )
        finally:
            con.close()
        return links

    def _links_registry_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        name = subject.get("filename")
        norm_path = subject.get("normalized_path")
        if not ev_ids or not name:
            return links
        ev_clause, ev_params = in_clause(ev_ids)
        con = ro_connect(self.settings.registry_database())
        if con is None:
            return links
        like = "%" + escape_like(name) + "%"
        try:
            hives = fetch_all(
                con,
                f"SELECT hive_id,evidence_id FROM registry_hives WHERE evidence_id IN {ev_clause} "
                "AND state IN ('ready','partial')",
                ev_params,
            )
            if not hives:
                return links
            hive_clause, hive_params = in_clause([h["hive_id"] for h in hives])
            hive_to_ev = {h["hive_id"]: h["evidence_id"] for h in hives}
            methods.append("registry_values.text_value/name")
            rows = fetch_all(
                con,
                f"SELECT v.*, k.last_write_time AS last_write_time FROM registry_values v "
                f"LEFT JOIN registry_keys k ON k.id=v.key_id "
                f"WHERE v.hive_id IN {hive_clause} AND (v.text_value LIKE ? ESCAPE '\\' OR v.name LIKE ? ESCAPE '\\' OR v.key_path LIKE ? ESCAPE '\\') "
                "ORDER BY v.id LIMIT 200",
                (*hive_params, like, like, like),
            )
            for row in rows:
                text = str(row.get("text_value") or "")
                eid = hive_to_ev.get(row.get("hive_id"))
                if norm_path and _path_in_text(subject.get("path"), text):
                    cls = "strong_correlation"
                    reason = "Normalized file path observed in registry value"
                    fields = {"normalized_path": norm_path, "value_name": row.get("name")}
                    confidence = 0.75
                elif name.casefold() in (text + " " + str(row.get("key_path") or "")).casefold():
                    cls = "weak_correlation"
                    reason = "Filename observed in registry value or key path"
                    fields = {"filename": name, "value_name": row.get("name")}
                    confidence = 0.4
                else:
                    continue
                links.append(
                    self._link(
                        correlation_type="file",
                        classification=cls,
                        reason=reason,
                        matching_fields=fields,
                        source_subsystem="registry",
                        artifact_type="registry_value",
                        record_id=row["id"],
                        evidence_id=eid,
                        case_id=self._ev_case_id(scope, eid),
                        timestamp=row.get("last_write_time"),
                        title=f"{row.get('name')} ({row.get('key_path')})",
                        description=text[:300],
                        target_url=f"/registry/hives/{row['hive_id']}/key/{row.get('key_id')}",
                        provenance={
                            "subsystem": "registry",
                            "database": "registry.db",
                            "table": "registry_values",
                            "hive_id": row.get("hive_id"),
                            "key_id": row.get("key_id"),
                        },
                        supporting=[f"registry_values:{row['id']}"],
                        limitations=[
                            "A path or filename inside a registry string is a keyword-level observation; registry values can be stale or unrelated."
                        ],
                        confidence=confidence,
                        metadata={
                            "key_path": row.get("key_path"),
                            "type_name": row.get("type_name"),
                        },
                        subject_evidence_id=subject.get("evidence_id"),
                    )
                )
            methods.append("registry_keys.key_path/name")
            key_rows = fetch_all(
                con,
                f"SELECT * FROM registry_keys WHERE hive_id IN {hive_clause} "
                f"AND (key_path LIKE ? ESCAPE '\\' OR name LIKE ? ESCAPE '\\') LIMIT 100",
                (*hive_params, like, like),
            )
            for row in key_rows:
                eid = hive_to_ev.get(row.get("hive_id"))
                links.append(
                    self._link(
                        correlation_type="file",
                        classification="weak_correlation",
                        reason="Filename observed in registry key path",
                        matching_fields={"key_path": row.get("key_path"), "filename": name},
                        source_subsystem="registry",
                        artifact_type="registry_key",
                        record_id=row["id"],
                        evidence_id=eid,
                        case_id=self._ev_case_id(scope, eid),
                        timestamp=row.get("last_write_time"),
                        title=str(row.get("name") or ""),
                        description=str(row.get("key_path") or ""),
                        target_url=f"/registry/hives/{row['hive_id']}/key/{row['id']}",
                        provenance={
                            "subsystem": "registry",
                            "database": "registry.db",
                            "table": "registry_keys",
                            "hive_id": row.get("hive_id"),
                        },
                        supporting=[f"registry_keys:{row['id']}"],
                        limitations=["Registry key names are keyword matches, not proof that the file was executed."],
                        subject_evidence_id=subject.get("evidence_id"),
                    )
                )
        finally:
            con.close()
        return links

    def _links_shellbags_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        name = subject.get("filename")
        norm_path = subject.get("normalized_path")
        if not ev_ids or not name:
            return links
        con = ro_connect(self.settings.shellbag_database())
        if con is None:
            return links
        ev_clause, ev_params = in_clause(ev_ids)
        like = "%" + escape_like(name) + "%"
        try:
            methods.append("shellbag_nodes.path/name")
            rows = fetch_all(
                con,
                f"SELECT * FROM shellbag_nodes WHERE evidence_id IN {ev_clause} "
                f"AND (path LIKE ? ESCAPE '\\' OR name=? COLLATE NOCASE) LIMIT 200",
                (*ev_params, like, name),
            )
            for row in rows:
                eid = row.get("evidence_id")
                if norm_path and _paths_equal(subject.get("path"), row.get("path")):
                    cls = "strong_correlation"
                    reason = "ShellBags folder path matches normalized file path"
                    fields = {"path": row.get("path"), "normalized_path": norm_path}
                    confidence = 0.7
                elif name.casefold() in str(row.get("name") or "").casefold() or name.casefold() in str(row.get("path") or "").casefold():
                    cls = "weak_correlation"
                    reason = "Filename observed in ShellBags folder path/name"
                    fields = {"name": row.get("name"), "path": row.get("path")}
                    confidence = 0.35
                else:
                    continue
                links.append(
                    self._link(
                        correlation_type="file",
                        classification=cls,
                        reason=reason,
                        matching_fields=fields,
                        source_subsystem="shellbags",
                        artifact_type="shellbag_node",
                        record_id=row.get("node_id"),
                        evidence_id=eid,
                        case_id=self._ev_case_id(scope, eid),
                        timestamp=row.get("key_last_write_utc"),
                        title=str(row.get("name") or ""),
                        description=str(row.get("path") or ""),
                        target_url=f"/shellbags/nodes/{row.get('node_id')}",
                        provenance={
                            "subsystem": "shellbags",
                            "database": "shellbags.db",
                            "table": "shellbag_nodes",
                            "hive_id": row.get("hive_id"),
                            "user_sid": row.get("user_sid"),
                        },
                        supporting=[f"shellbag_nodes:{row.get('node_id')}"],
                        limitations=[
                            "ShellBags record folder browsing/MRU context; it does not prove the file itself existed at that path."
                        ],
                        subject_evidence_id=subject.get("evidence_id"),
                    )
                )
        finally:
            con.close()
        return links

    def _links_browser_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        name = subject.get("filename")
        norm_path = subject.get("normalized_path")
        hashes = set((subject.get("hashes") or {}).values())
        if not ev_ids or (not name and not norm_path and not hashes):
            return links
        con = ro_connect(self.settings.browser_database())
        if con is None:
            return links
        ev_clause, ev_params = in_clause(ev_ids)
        try:
            artifacts = fetch_all(
                con,
                f"SELECT artifact_id,evidence_id FROM browser_artifacts WHERE evidence_id IN {ev_clause} "
                "AND status IN ('ready','partial')",
                ev_params,
            )
            if not artifacts:
                return links
            art_clause, art_params = in_clause([a["artifact_id"] for a in artifacts])
            art_to_ev = {a["artifact_id"]: a["evidence_id"] for a in artifacts}
            conditions: list[str] = []
            params: list[Any] = list(art_params)
            if hashes:
                clause, clause_params = in_clause(sorted(hashes))
                conditions.append(f"LOWER(d.hash_value) IN {clause}")
                params.extend(clause_params)
                methods.append("browser_downloads.hash_value")
            if name:
                like = "%" + escape_like(name) + "%"
                conditions.append("(d.filename=? COLLATE NOCASE OR d.target_path LIKE ? ESCAPE '\\')")
                params.extend([name, like])
                methods.append("browser_downloads.target_path/filename")
            if not conditions:
                return links
            rows = fetch_all(
                con,
                f"SELECT d.*, a.evidence_id AS evidence_id FROM browser_downloads d "
                f"JOIN browser_artifacts a ON a.artifact_id=d.artifact_id "
                f"WHERE d.artifact_id IN {art_clause} AND ({' OR '.join(conditions)}) "
                "ORDER BY COALESCE(d.start_time,'') DESC, d.id LIMIT 200",
                params,
            )
            for row in rows:
                eid = row.get("evidence_id")
                cand_hash = str(row.get("hash_value") or "").lower()
                if cand_hash and cand_hash in hashes:
                    cls = "direct_match"
                    reason = "Browser download hash matches file hash"
                    fields = {"hash_value": row.get("hash_value"), "hash_algorithm": row.get("hash_algorithm")}
                    is_hash = True
                    confidence = 0.95
                elif norm_path and row.get("target_path") and _paths_equal(subject.get("path"), row["target_path"]):
                    cls = "strong_correlation"
                    reason = "Browser download target path matches file path"
                    fields = {"target_path": row.get("target_path"), "normalized_path": norm_path}
                    is_hash = False
                    confidence = 0.8
                elif name and (
                    str(row.get("filename") or "").casefold() == name.casefold()
                ):
                    cls = "weak_correlation"
                    reason = "Browser download filename matches file filename"
                    fields = {"filename": name}
                    is_hash = False
                    confidence = 0.4
                else:
                    continue
                links.append(
                    self._link(
                        correlation_type="file",
                        classification=cls,
                        reason=reason,
                        matching_fields=fields,
                        source_subsystem="browser_artifacts",
                        artifact_type="browser_download",
                        record_id=row["id"],
                        evidence_id=eid,
                        case_id=self._ev_case_id(scope, eid),
                        timestamp=row.get("start_time") or row.get("end_time"),
                        title=str(row.get("filename") or row.get("url") or "Browser download"),
                        description=str(row.get("url") or row.get("target_path") or "")[:300],
                        target_url=f"/browser/records/download/{row['id']}",
                        provenance={
                            "subsystem": "browser_artifacts",
                            "database": "browser_artifacts.db",
                            "table": "browser_downloads",
                            "artifact_id": row.get("artifact_id"),
                            "user": row.get("user"),
                        },
                        supporting=[f"browser_downloads:{row['id']}"],
                        limitations=[
                            "A browser download record shows download metadata/target; execution is not established without further evidence."
                        ],
                        confidence=confidence,
                        is_hash=is_hash,
                        metadata={
                            "url": row.get("url"),
                            "domain": row.get("domain"),
                            "state": row.get("state"),
                            "user": row.get("user"),
                            "target_path": row.get("target_path"),
                        },
                        subject_evidence_id=subject.get("evidence_id"),
                    )
                )
        finally:
            con.close()
        return links

    def _links_memory_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        if not scope["memory_records"]:
            return links
        name = subject.get("filename") or _basename(subject.get("path"))
        norm_path = subject.get("normalized_path")
        if not name and not norm_path:
            return links
        con = ro_connect(self.settings.memory_database())
        if con is None:
            return links
        try:
            for ev in scope["memory_records"]:
                eid = ev.evidence_id
                mscope = self._effective_memory_scope(con, eid)
                if not mscope:
                    continue
                job = mscope["job"]
                jid = job["job_id"]
                exec_clause, exec_params = in_clause(mscope["execution_ids"])
                find_clause, find_params = in_clause(mscope["finding_job_ids"])
                like = "%" + escape_like(name or _basename(subject.get("path")) or "") + "%"
                if not (name or _basename(subject.get("path"))):
                    continue
                methods.extend(["memory_processes.path/cmdline/image_name", "memory_records.search_text"])
                rows = fetch_all(
                    con,
                    "SELECT * FROM memory_processes WHERE evidence_id=? "
                    f"AND execution_id IN {exec_clause} AND ("
                    "path LIKE ? ESCAPE '\\' OR cmdline LIKE ? ESCAPE '\\' OR image_name=? COLLATE NOCASE) "
                    "ORDER BY COALESCE(create_time,'') DESC, id LIMIT 100",
                    (eid, *exec_params, like, like, name or ""),
                )
                for row in rows:
                    proc_path = row.get("path")
                    cmd = row.get("cmdline") or ""
                    if norm_path and proc_path and _paths_equal(subject.get("path"), proc_path):
                        cls = "strong_correlation"
                        reason = "Memory process image path matches file path"
                        fields = {"process_path": proc_path, "normalized_path": norm_path}
                        confidence = 0.82
                    elif norm_path and _path_in_text(subject.get("path"), cmd):
                        cls = "strong_correlation"
                        reason = "File path appears in memory process command line"
                        fields = {"cmdline": cmd[:200], "normalized_path": norm_path}
                        confidence = 0.72
                    elif name and str(row.get("image_name") or "").casefold() == name.casefold():
                        cls = "weak_correlation"
                        reason = "Memory process image name matches filename"
                        fields = {"image_name": row.get("image_name")}
                        confidence = 0.38
                    else:
                        continue
                    links.append(
                        self._link(
                            correlation_type="file",
                            classification=cls,
                            reason=reason,
                            matching_fields=fields,
                            source_subsystem="memory",
                            artifact_type="memory_process",
                            record_id=row.get("process_key") or row.get("id"),
                            evidence_id=eid,
                            case_id=self._ev_case_id(scope, eid),
                            timestamp=row.get("create_time"),
                            title=str(row.get("image_name") or ""),
                            description=str(row.get("cmdline") or row.get("path") or "")[:300],
                            target_url=f"/evidence/{eid}",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_processes",
                                "job_id": row.get("job_id") or jid,
                                "job_ids": mscope["job_ids"],
                                "execution_id": row.get("execution_id"),
                                "plugin_id": row.get("plugin_id"),
                                "effective_analysis": True,
                            },
                            supporting=[f"memory_process:{row.get('process_key')}"],
                            limitations=[
                                "In-memory image path/cmdline may be stale or reused; correlate with process creation time and PID+offset identity."
                            ],
                            confidence=confidence,
                            metadata={
                                "pid": row.get("pid"),
                                "ppid": row.get("ppid"),
                                "process_key": row.get("process_key"),
                                "offset": row.get("offset"),
                                "path": proc_path,
                            },
                            subject_evidence_id=subject.get("evidence_id"),
                        )
                    )
                rec_rows = fetch_all(
                    con,
                    "SELECT * FROM memory_records WHERE evidence_id=? "
                    f"AND execution_id IN {exec_clause} "
                    "AND search_text LIKE ? ESCAPE '\\' ORDER BY id LIMIT 50",
                    (eid, *exec_params, like),
                )
                for row in rec_rows:
                    links.append(
                        self._link(
                            correlation_type="file",
                            classification="weak_correlation",
                            reason="Filename appears in memory record search text",
                            matching_fields={"filename": name, "record_type": row.get("record_type")},
                            source_subsystem="memory",
                            artifact_type="memory_record",
                            record_id=row.get("id"),
                            evidence_id=eid,
                            case_id=self._ev_case_id(scope, eid),
                            timestamp=None,
                            title=str(row.get("name") or row.get("process_name") or row.get("record_type") or "Memory record"),
                            description=str(row.get("search_text") or "")[:300],
                            target_url=f"/evidence/{eid}",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_records",
                                "job_id": row.get("job_id") or jid,
                                "job_ids": mscope["job_ids"],
                                "execution_id": row.get("execution_id"),
                                "plugin_id": row.get("plugin_id"),
                                "effective_analysis": True,
                            },
                            supporting=[f"memory_records:{row.get('id')}"],
                            limitations=["Keyword-level match in a memory plugin record; not proof of the file content."],
                            subject_evidence_id=subject.get("evidence_id"),
                        )
                    )
                find_rows = fetch_all(
                    con,
                    "SELECT * FROM memory_findings WHERE evidence_id=? "
                    f"AND job_id IN {find_clause} "
                    "AND (title LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' OR supporting_json LIKE ? ESCAPE '\\') "
                    "ORDER BY priority, id LIMIT 50",
                    (eid, *find_params, like, like, like),
                )
                for row in find_rows:
                    links.append(
                        self._link(
                            correlation_type="file",
                            classification="weak_correlation",
                            reason="Memory heuristic finding mentions the filename",
                            matching_fields={"filename": name, "finding_id": row.get("finding_id")},
                            source_subsystem="memory",
                            artifact_type="memory_finding",
                            record_id=row.get("finding_id") or row.get("id"),
                            evidence_id=eid,
                            case_id=self._ev_case_id(scope, eid),
                            timestamp=row.get("created_at") or mscope.get("analysis_time"),
                            title=str(row.get("title") or ""),
                            description=str(row.get("reason") or "")[:300],
                            target_url=f"/evidence/{eid}",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_findings",
                                "job_id": row.get("job_id") or jid,
                                "job_ids": mscope["job_ids"],
                                "classification": row.get("classification"),
                                "effective_analysis": True,
                            },
                            supporting=[f"memory_finding:{row.get('finding_id')}"],
                            limitations=[
                                "Memory findings are heuristic observations, not confirmed malware verdicts; review supporting records."
                            ],
                            subject_evidence_id=subject.get("evidence_id"),
                        )
                    )
        finally:
            con.close()
        return links

    def _links_pcap_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        name = subject.get("filename")
        hashes = set((subject.get("hashes") or {}).values())
        if not name and not hashes:
            return links
        captures = self._pcap_sources(scope)
        if not captures:
            return links
        con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
        if con is None:
            return links
        try:
            for cap in captures:
                if not self._pcap_indexed(con, cap["path"]):
                    continue
                conditions: list[str] = []
                params: list[Any] = [cap["path"]]
                if hashes:
                    clause, clause_params = in_clause(sorted(hashes))
                    conditions.append(f"LOWER(sha256) IN {clause}")
                    params.extend(clause_params)
                    methods.append("artifact_files.sha256")
                if name:
                    like = "%" + escape_like(name) + "%"
                    conditions.append("(name=? COLLATE NOCASE OR url LIKE ? ESCAPE '\\')")
                    params.extend([name, like])
                    methods.append("artifact_files.name/url")
                if not conditions:
                    continue
                rows = fetch_all(
                    con,
                    f"SELECT * FROM artifact_files WHERE path=? AND ({' OR '.join(conditions)}) LIMIT 100",
                    params,
                )
                for row in rows:
                    cand_hash = str(row.get("sha256") or "").lower()
                    if cand_hash and cand_hash in hashes:
                        cls = "direct_match"
                        reason = "HTTP object SHA-256 matches file hash"
                        fields = {"sha256": row.get("sha256")}
                        is_hash = True
                        confidence = 0.95
                    elif name and (
                        str(row.get("name") or "").casefold() == name.casefold()
                        or name.casefold() in str(row.get("url") or "").casefold()
                    ):
                        cls = "weak_correlation"
                        reason = "HTTP object name/URL contains the filename"
                        fields = {"name": name, "url": row.get("url")}
                        is_hash = False
                        confidence = 0.38
                    else:
                        continue
                    links.append(
                        self._link(
                            correlation_type="file",
                            classification=cls,
                            reason=reason,
                            matching_fields=fields,
                            source_subsystem="pcap",
                            artifact_type="pcap_http_object",
                            record_id=f"{cap['item_id']}:{row.get('artifact_id')}",
                            evidence_id=None,
                            case_id=cap["case_id"],
                            timestamp=None,
                            title=str(row.get("name") or row.get("url") or "PCAP HTTP object"),
                            description=str(row.get("url") or "")[:300],
                            target_url=f"/cases/{cap['case_id']}/files/{cap['item_id']}/analyze",
                            provenance={
                                "subsystem": "pcap",
                                "database": "pcap.db",
                                "table": "artifact_files",
                                "case_id": cap["case_id"],
                                "item_id": cap["item_id"],
                                "capture": cap["filename"],
                            },
                            supporting=[f"artifact_files:{row.get('artifact_id')}"],
                            limitations=[
                                "PCAP HTTP object correlation is limited to indexed metadata; matching a filename is weak without the file hash."
                            ],
                            confidence=confidence,
                            is_hash=is_hash,
                            metadata={
                                "host": row.get("host"),
                                "size": row.get("size"),
                                "media_type": row.get("media_type"),
                                "url": row.get("url"),
                            },
                        )
                    )
        finally:
            con.close()
        return links

    def _links_recycle_file(self, scope: dict[str, Any], subject: dict[str, Any], methods: list[str]) -> list[dict[str, Any]]:
        links: list[dict[str, Any]] = []
        if not scope["disk_records"]:
            return links
        name = subject.get("filename")
        norm_path = subject.get("normalized_path")
        if not name and not norm_path:
            return links
        con = ro_connect(self.settings.index_database())
        if con is None:
            return links
        candidates: list[tuple[str, dict[str, Any]]] = []
        try:
            for ev in scope["disk_records"]:
                eid = ev.evidence_id
                row = fetch_one(
                    con,
                    "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                    (eid,),
                )
                if not row or not row.get("scan_id"):
                    continue
                if normalize_status("stale" if row.get("stale") else row.get("status")) not in {
                    "completed",
                    "partial",
                }:
                    continue
                rows = fetch_all(
                    con,
                    "SELECT id,evidence_id,full_path,basename,deleted,allocated FROM filesystem_entries "
                    "WHERE evidence_id=? AND scan_id=? AND LOWER(full_path) LIKE '%recycle.bin%' "
                    "AND basename LIKE '$I%' LIMIT 100",
                    (eid, row["scan_id"]),
                )
                candidates.extend((eid, r) for r in rows)
        finally:
            con.close()
        if not candidates:
            return links
        methods.append("recycle_bin.$I metadata")
        seen: set[tuple[str, int]] = set()
        for eid, row in candidates[:100]:
            key = (eid, int(row["id"]))
            if key in seen:
                continue
            seen.add(key)
            try:
                record = self.services.evidence.get(eid)
                meta = self.services.recycle_bin.metadata(record, int(row["id"]))
                data = meta.to_dict() if hasattr(meta, "to_dict") else dict(meta)
            except Exception:
                continue
            original = data.get("original_path")
            orig_norm = normalize_windows_path(original) if original else None
            orig_name = _basename(original)
            if norm_path and _paths_equal(subject.get("path"), original):
                cls = "strong_correlation"
                reason = "Recycle Bin $I original path matches file path"
                fields = {"original_path": original, "normalized_path": norm_path}
                confidence = 0.85
            elif name and orig_name and orig_name.casefold() == name.casefold():
                cls = "weak_correlation"
                reason = "Recycle Bin $I original filename matches filename"
                fields = {"original_path": original, "filename": name}
                confidence = 0.45
            else:
                continue
            links.append(
                self._link(
                    correlation_type="file",
                    classification=cls,
                    reason=reason,
                    matching_fields=fields,
                    source_subsystem="recycle_bin",
                    artifact_type="recycle_bin_entry",
                    record_id=row["id"],
                    evidence_id=eid,
                    case_id=self._ev_case_id(scope, eid),
                    timestamp=data.get("deleted_time_utc"),
                    raw_timestamp=data.get("deleted_time_raw") or data.get("deleted_time_utc"),
                    title=str(original or row.get("full_path") or "$I record"),
                    description=f"Recycle Bin entry {row.get('full_path')}",
                    target_url=f"/evidence/{eid}/recycle/{row['id']}",
                    provenance={
                        "subsystem": "recycle_bin",
                        "database": "filesystem.db",
                        "table": "filesystem_entries",
                        "entry_id": row["id"],
                        "metadata_source": "recycle_bin_metadata",
                        "original_size": data.get("original_size"),
                    },
                    supporting=[f"filesystem_entries:{row['id']}"],
                    limitations=[
                        "$I metadata indicates a deletion event and original path; it does not prove execution or content."
                    ],
                    confidence=confidence,
                    metadata={
                        "sid": data.get("sid"),
                        "recycled_name": data.get("recycled_name"),
                        "original_size": data.get("original_size"),
                        "version": data.get("version"),
                    },
                    subject_evidence_id=subject.get("evidence_id"),
                )
            )
        return links

    # ------------------------------------------------------------------ public: correlate_file / hash
    def correlate_file(
        self,
        *,
        evidence_id: str | None = None,
        case_id: str | None = None,
        entry_id: int | None = None,
        path: str | None = None,
        filename: str | None = None,
        hash_value: str | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        subject = self._build_file_subject(
            scope,
            evidence_id=evidence_id,
            entry_id=entry_id,
            path=path,
            filename=filename,
            hash_value=hash_value,
        )
        methods: list[str] = []
        links: list[dict[str, Any]] = []
        warnings: list[str] = []
        links.extend(self._links_filesystem(scope, subject, methods))
        links.extend(self._links_triage(scope, subject, methods))
        links.extend(self._links_amcache_file(scope, subject, methods))
        links.extend(self._links_evtx_file(scope, subject, methods))
        links.extend(self._links_registry_file(scope, subject, methods))
        links.extend(self._links_shellbags_file(scope, subject, methods))
        links.extend(self._links_browser_file(scope, subject, methods))
        links.extend(self._links_memory_file(scope, subject, methods))
        links.extend(self._links_pcap_file(scope, subject, methods))
        links.extend(self._links_recycle_file(scope, subject, methods))
        if not subject.get("hashes"):
            warnings.append(
                "No cryptographic hashes were known for the subject; hash-based matches (strongest evidence) could not be evaluated."
            )
        if entry_id is not None and not subject.get("path"):
            warnings.append(
                f"Filesystem entry {entry_id} was not found in the indexed evidence; only explicit inputs were used."
            )
        sources = [
            "filesystem",
            "triage",
            "registry",
            "event_logs",
            "shellbags",
            "browser_artifacts",
            "memory",
            "pcap",
            "recycle_bin",
        ]
        return self._finish(
            correlation_type="file",
            subject=subject,
            links=links,
            case_id=case_id
            or (
                self._ev_case_id(scope, evidence_id)
                if evidence_id
                else None
            ),
            evidence_id=evidence_id,
            page=page,
            page_size=page_size,
            compact=compact,
            fields=fields,
            warnings=list(dict.fromkeys(warnings)),
            methods=methods,
            sources=sources,
        )

    def correlate_hash(
        self,
        hash_value: str,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        normalized = _normalize_hash(hash_value)
        if not normalized:
            raise DFIRError(
                "invalid hash value; expected 32/40/64 hex characters",
                code="invalid_hash",
            )
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        subject = {
            "type": "hash",
            "label": normalized,
            "hash": normalized,
            "algorithm": _hash_field(normalized),
        }
        links: list[dict[str, Any]] = []
        methods: list[str] = []
        warnings: list[str] = []
        sources: list[str] = []

        # Filesystem stored hash
        if len(normalized) in (32, 40) and scope["disk_records"]:
            con = ro_connect(self.settings.index_database())
            if con:
                column = "stored_md5" if len(normalized) == 32 else "stored_sha1"
                try:
                    for ev in scope["disk_records"]:
                        eid = ev.evidence_id
                        row = fetch_one(
                            con,
                            "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                            (eid,),
                        )
                        if not row or not row.get("scan_id"):
                            continue
                        if normalize_status("stale" if row.get("stale") else row.get("status")) not in {
                            "completed",
                            "partial",
                        }:
                            continue
                        rows = fetch_all(
                            con,
                            f"SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                            f"AND entry_type='file' AND {column}=? COLLATE NOCASE LIMIT 200",
                            (eid, row["scan_id"], normalized),
                        )
                        methods.append(f"filesystem_entries.{column}=hash")
                        for r in rows:
                            links.append(
                                self._link(
                                    correlation_type="hash",
                                    classification="direct_match",
                                    reason=f"Exact {column} match on filesystem entry",
                                    matching_fields={column: normalized},
                                    confidence=0.99,
                                    is_hash=True,
                                    source_subsystem="filesystem",
                                    artifact_type="filesystem_entry",
                                    record_id=r["id"],
                                    evidence_id=eid,
                                    case_id=self._ev_case_id(scope, eid),
                                    timestamp=r.get("modified_time"),
                                    title=str(r.get("basename") or ""),
                                    description=str(r.get("full_path") or ""),
                                    target_url=f"/evidence/{eid}/entry/{r['id']}",
                                    provenance={
                                        "subsystem": "filesystem",
                                        "database": "filesystem.db",
                                        "table": "filesystem_entries",
                                        "scan_id": row["scan_id"],
                                        "matching_column": column,
                                    },
                                    supporting=[f"filesystem_entries:{r['id']}"],
                                    limitations=["Hash match proves identical stored content only."],
                                    metadata={"full_path": r.get("full_path"), "size": r.get("size"), "deleted": bool(r.get("deleted"))},
                                )
                            )
                finally:
                    con.close()
                sources.append("filesystem")

        # Triage jobs
        con = ro_connect(self.settings.triage_database())
        if con:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                column = _hash_field(normalized)
                rows = fetch_all(
                    con,
                    f"SELECT * FROM triage_jobs WHERE evidence_id IN {ev_clause} "
                    f"AND status IN ('complete','completed','partial') AND {column}=? COLLATE NOCASE "
                    "ORDER BY created_at DESC LIMIT 200",
                    (*ev_params, normalized),
                ) if ev_ids else []
                if rows:
                    methods.append(f"triage_jobs.{column}=hash")
                for job in rows:
                    links.append(
                        self._link(
                            correlation_type="hash",
                            classification="direct_match",
                            reason=f"Exact {column} match on static triage job",
                            matching_fields={column: normalized, "entry_id": job.get("entry_id")},
                            confidence=0.99,
                            is_hash=True,
                            source_subsystem="triage",
                            artifact_type="triage_job",
                            record_id=job["job_id"],
                            evidence_id=job.get("evidence_id"),
                            case_id=self._ev_case_id(scope, job.get("evidence_id")),
                            timestamp=job.get("finished_at") or job.get("created_at"),
                            title=f"Static triage {job['job_id']} ({job.get('file_type') or 'file'})",
                            description=f"entry={job.get('entry_id')} sha256={job.get('sha256')}",
                            target_url=f"/triage/jobs/{job['job_id']}",
                            provenance={
                                "subsystem": "triage",
                                "database": "triage.db",
                                "table": "triage_jobs",
                                "matching_column": column,
                            },
                            supporting=[f"triage_job:{job['job_id']}"],
                            limitations=["Static triage hash is computed on an extracted copy; indicators are not malware verdicts."],
                            metadata={"entry_id": job.get("entry_id"), "file_type": job.get("file_type"), "size": job.get("size")},
                        )
                    )
            finally:
                con.close()
            sources.append("triage")

        # Amcache
        if scope["disk_records"]:
            con = ro_connect(self.settings.registry_database())
            if con:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                try:
                    rows = fetch_all(
                        con,
                        f"SELECT a.*, h.evidence_id AS evidence_id FROM registry_amcache a "
                        f"JOIN registry_hives h ON h.hive_id=a.hive_id "
                        f"WHERE h.evidence_id IN {ev_clause} AND h.state IN ('ready','partial') "
                        f"AND (a.hash_normalized=? COLLATE NOCASE OR a.hash_raw=? COLLATE NOCASE) LIMIT 200",
                        (*ev_params, normalized, normalized),
                    )
                    if rows:
                        methods.append("registry_amcache.hash_normalized/hash_raw")
                    for row in rows:
                        links.append(
                            self._link(
                                correlation_type="hash",
                                classification="direct_match",
                                reason="Exact hash match on Amcache record",
                                matching_fields={"hash_normalized": row.get("hash_normalized"), "hash_algorithm": row.get("hash_algorithm")},
                                confidence=0.96,
                                is_hash=True,
                                source_subsystem="registry",
                                artifact_type="amcache_record",
                                record_id=row["id"],
                                evidence_id=row.get("evidence_id"),
                                case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                timestamp=row.get("last_modified") or row.get("first_run") or row.get("key_mtime"),
                                title=str(row.get("program_name") or row.get("executable_name") or "Amcache record"),
                                description=str(row.get("executable_path") or ""),
                                target_url=f"/registry/amcache/{row['hive_id']}/{row['id']}",
                                provenance={"subsystem": "registry", "database": "registry.db", "table": "registry_amcache", "hive_id": row.get("hive_id")},
                                supporting=[f"registry_amcache:{row['id']}"],
                                limitations=["Amcache entries describe application compatibility/execution metadata; hash match does not prove execution of this file."],
                                metadata={"executable_path": row.get("executable_path")},
                            )
                        )
                finally:
                    con.close()
                sources.append("registry")

        # Browser download hash
        if scope["disk_records"]:
            con = ro_connect(self.settings.browser_database())
            if con:
                try:
                    ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                    ev_clause, ev_params = in_clause(ev_ids)
                    rows = fetch_all(
                        con,
                        f"SELECT d.*, a.evidence_id AS evidence_id FROM browser_downloads d "
                        f"JOIN browser_artifacts a ON a.artifact_id=d.artifact_id "
                        f"WHERE a.evidence_id IN {ev_clause} AND a.status IN ('ready','partial') "
                        "AND LOWER(d.hash_value)=? LIMIT 200",
                        (*ev_params, normalized),
                    )
                    if rows:
                        methods.append("browser_downloads.hash_value")
                    for row in rows:
                        links.append(
                            self._link(
                                correlation_type="hash",
                                classification="direct_match",
                                reason="Exact hash match on browser download record",
                                matching_fields={"hash_value": row.get("hash_value"), "hash_algorithm": row.get("hash_algorithm")},
                                confidence=0.95,
                                is_hash=True,
                                source_subsystem="browser_artifacts",
                                artifact_type="browser_download",
                                record_id=row["id"],
                                evidence_id=row.get("evidence_id"),
                                case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                timestamp=row.get("start_time"),
                                title=str(row.get("filename") or row.get("url") or "Browser download"),
                                description=str(row.get("url") or row.get("target_path") or "")[:300],
                                target_url=f"/browser/records/download/{row['id']}",
                                provenance={"subsystem": "browser_artifacts", "database": "browser_artifacts.db", "table": "browser_downloads", "artifact_id": row.get("artifact_id")},
                                supporting=[f"browser_downloads:{row['id']}"],
                                limitations=["Browser download hash metadata is only present when the browser recorded it."],
                                metadata={"user": row.get("user"), "target_path": row.get("target_path")},
                            )
                        )
                finally:
                    con.close()
                sources.append("browser_artifacts")

        # PCAP HTTP object SHA-256
        captures = self._pcap_sources(scope)
        if captures:
            con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
            if con:
                try:
                    for cap in captures:
                        if not self._pcap_indexed(con, cap["path"]):
                            continue
                        rows = fetch_all(
                            con,
                            "SELECT * FROM artifact_files WHERE path=? AND LOWER(sha256)=? LIMIT 100",
                            (cap["path"], normalized),
                        )
                        if rows:
                            methods.append("artifact_files.sha256")
                        for row in rows:
                            links.append(
                                self._link(
                                    correlation_type="hash",
                                    classification="direct_match",
                                    reason="Exact SHA-256 match on reconstructed HTTP object",
                                    matching_fields={"sha256": row.get("sha256")},
                                    confidence=0.97,
                                    is_hash=True,
                                    source_subsystem="pcap",
                                    artifact_type="pcap_http_object",
                                    record_id=f"{cap['item_id']}:{row.get('artifact_id')}",
                                    evidence_id=None,
                                    case_id=cap["case_id"],
                                    timestamp=None,
                                    title=str(row.get("name") or row.get("url") or "PCAP HTTP object"),
                                    description=str(row.get("url") or "")[:300],
                                    target_url=f"/cases/{cap['case_id']}/files/{cap['item_id']}/analyze",
                                    provenance={"subsystem": "pcap", "database": "pcap.db", "table": "artifact_files", "case_id": cap["case_id"], "item_id": cap["item_id"]},
                                    supporting=[f"artifact_files:{row.get('artifact_id')}"],
                                    limitations=["HTTP object hash is computed from reconstructed response bytes; completeness is reported by the artifact layer."],
                                    metadata={"host": row.get("host"), "url": row.get("url"), "size": row.get("size"), "media_type": row.get("media_type"), "complete": bool(row.get("complete"))},
                                )
                            )
                finally:
                    con.close()
                sources.append("pcap")

        # Keyword-level weak matches: EVTX, memory, triage strings
        like = "%" + escape_like(normalized) + "%"
        if scope["disk_records"]:
            con = ro_connect(self.settings.evtx_database())
            if con:
                try:
                    ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                    ev_clause, ev_params = in_clause(ev_ids)
                    rows = fetch_all(
                        con,
                        f"SELECT e.*, l.case_id AS source_case_id, l.item_id AS source_item_id, l.evidence_id AS evidence_id FROM evtx_events e "
                        f"JOIN evtx_logs l ON l.log_id=e.log_id "
                        f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND l.status IN ('ready','partial') "
                        f"AND (e.search_text LIKE ? ESCAPE '\\' OR e.message LIKE ? ESCAPE '\\' OR e.event_data_json LIKE ? ESCAPE '\\') "
                        "LIMIT 50",
                        (*in_clause(scope['evtx_log_ids'])[1], like, like, like),
                    )
                    if rows:
                        methods.append("evtx_events hash keyword")
                    for row in rows:
                        links.append(
                            self._link(
                                correlation_type="hash",
                                classification="weak_correlation",
                                reason="Hash string observed in indexed event text",
                                matching_fields={"hash": normalized, "channel": row.get("channel")},
                                source_subsystem="event_logs",
                                artifact_type="evtx_event",
                                record_id=f"{row['log_id']}:{row['record_id']}",
                                evidence_id=row.get("evidence_id"),
                                case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                timestamp=row.get("timestamp_utc"),
                                title=str(row.get("summary") or row.get("provider_name") or "EVTX event"),
                                description=str(row.get("message") or "")[:300],
                                target_url=f"/event-logs/{row['log_id']}/events/{row['record_id']}",
                                provenance={"subsystem": "event_logs", "database": "evtx.db", "table": "evtx_events"},
                                supporting=[f"evtx_events:{row['log_id']}:{row['record_id']}"],
                                limitations=["Hash text occurrence in an event field is not a validated file hash match."],
                            )
                        )
                finally:
                    con.close()
                sources.append("event_logs")

        con = ro_connect(self.settings.triage_database())
        if con:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                rows = fetch_all(
                    con,
                    f"SELECT s.id,s.job_id,s.value,j.evidence_id,j.finished_at,j.created_at FROM triage_strings s "
                    f"JOIN triage_jobs j ON j.job_id=s.job_id WHERE j.evidence_id IN {ev_clause} "
                    f"AND j.status IN ('complete','completed','partial') AND s.value LIKE ? ESCAPE '\\' LIMIT 50",
                    (*ev_params, like),
                ) if ev_ids else []
                if rows:
                    methods.append("triage_strings.value hash keyword")
                for row in rows:
                    links.append(
                        self._link(
                            correlation_type="hash",
                            classification="weak_correlation",
                            reason="Hash string observed in static triage strings",
                            matching_fields={"value": str(row.get("value") or "")[:100]},
                            source_subsystem="triage",
                            artifact_type="triage_string",
                            record_id=row["id"],
                            evidence_id=row.get("evidence_id"),
                            case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                            timestamp=row.get("finished_at") or row.get("created_at"),
                            title=str(row.get("value") or "")[:120],
                            description=f"triage job {row.get('job_id')}",
                            target_url=f"/triage/jobs/{row['job_id']}",
                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_strings", "job_id": row.get("job_id")},
                            supporting=[f"triage_strings:{row['id']}"],
                            limitations=["String occurrence only; the hash string is not bound to a validated file digest."],
                        )
                    )
            finally:
                con.close()
            sources.append("triage")

        mem_con = ro_connect(self.settings.memory_database())
        if mem_con:
            try:
                mem_ids = [ev.evidence_id for ev in scope["memory_records"]]
                for eid in mem_ids:
                    mscope = self._effective_memory_scope(mem_con, eid)
                    if not mscope:
                        continue
                    exec_clause, exec_params = in_clause(mscope["execution_ids"])
                    rows = fetch_all(
                        mem_con,
                        "SELECT * FROM memory_records WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND search_text LIKE ? ESCAPE '\\' LIMIT 30",
                        (eid, *exec_params, like),
                    )
                    if rows:
                        methods.append("memory_records.search_text hash keyword")
                    for row in rows:
                        links.append(
                            self._link(
                                correlation_type="hash",
                                classification="weak_correlation",
                                reason="Hash string observed in memory record search text",
                                matching_fields={"hash": normalized, "record_type": row.get("record_type")},
                                source_subsystem="memory",
                                artifact_type="memory_record",
                                record_id=row.get("id"),
                                evidence_id=eid,
                                case_id=self._ev_case_id(scope, eid),
                                timestamp=None,
                                title=str(row.get("name") or row.get("record_type") or "Memory record"),
                                description=str(row.get("search_text") or "")[:300],
                                target_url=f"/evidence/{eid}",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_records",
                                    "job_id": row.get("job_id") or mscope["job"]["job_id"],
                                    "job_ids": mscope["job_ids"],
                                    "execution_id": row.get("execution_id"),
                                    "effective_analysis": True,
                                },
                                supporting=[f"memory_records:{row.get('id')}"],
                                limitations=["Hash string occurrence only; not a computed memory image hash match."],
                            )
                        )
                sources.append("memory")
            finally:
                mem_con.close()

        if not links:
            warnings.append(
                "No indexed artifacts matched this hash in the selected scope. Hash may not be indexed or evidence may belong to another case."
            )
        warnings.append(
            "VirusTotal was not queried automatically; use the explicit VirusTotal lookup tools when external lookup is intended."
        )
        return self._finish(
            correlation_type="hash",
            subject=subject,
            links=links,
            case_id=case_id,
            evidence_id=evidence_id,
            page=page,
            page_size=page_size,
            compact=compact,
            fields=fields,
            warnings=list(dict.fromkeys(warnings)),
            methods=methods,
            sources=sources,
        )

    # ------------------------------------------------------------------ process correlation
    def correlate_process(
        self,
        *,
        evidence_id: str | None = None,
        case_id: str | None = None,
        process_key: str | None = None,
        pid: int | None = None,
        name: str | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        if not process_key and pid is None and not name:
            raise DFIRError(
                "provide process_key, pid, or name",
                code="process_subject_required",
            )
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        memory_ids = [ev.evidence_id for ev in scope["memory_records"]]
        if not memory_ids:
            return envelope(
                status="partial",
                data={
                    "correlation_type": "process",
                    "subject": {"type": "process", "process_key": process_key, "pid": pid, "name": name},
                    "items": [],
                    "counts": {"total": 0, "by_classification": {}, "by_subsystem": {}},
                },
                summary="No memory dump evidence in the selected scope; process correlation requires memory analysis results.",
                case_id=case_id,
                evidence_id=evidence_id,
                completeness="unknown",
                warnings=["No memory evidence found in scope."],
                provenance={"engine": "platform-correlation-v1", "read_only": True},
                next_actions=["evidence_list", "memory_start_analysis"],
            )
        con = ro_connect(self.settings.memory_database())
        if con is None:
            return envelope(
                status="partial",
                data={"correlation_type": "process", "subject": {}, "items": []},
                summary="Memory results database is unavailable.",
                case_id=case_id,
                evidence_id=evidence_id,
                completeness="partial",
                warnings=["memory.db is missing or unreadable."],
                provenance={"engine": "platform-correlation-v1", "read_only": True},
            )
        methods: list[str] = []
        links: list[dict[str, Any]] = []
        warnings: list[str] = []
        candidates: list[dict[str, Any]] = []
        try:
            for eid in memory_ids:
                mscope = self._effective_memory_scope(con, eid)
                if not mscope:
                    warnings.append(
                        f"Memory evidence {eid} has no completed/partial effective analysis."
                    )
                    continue
                exec_clause, exec_params = in_clause(mscope["execution_ids"])
                jid = mscope["job"]["job_id"]
                if process_key:
                    rows = fetch_all(
                        con,
                        "SELECT * FROM memory_processes WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND process_key=? LIMIT 20",
                        (eid, *exec_params, str(process_key)),
                    )
                    methods.append("memory_processes.process_key")
                elif pid is not None:
                    rows = fetch_all(
                        con,
                        "SELECT * FROM memory_processes WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND pid=? ORDER BY COALESCE(create_time,'') DESC, id LIMIT 20",
                        (eid, *exec_params, int(pid)),
                    )
                    methods.append("memory_processes.pid")
                else:
                    like = "%" + escape_like(name or "") + "%"
                    rows = fetch_all(
                        con,
                        "SELECT * FROM memory_processes WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} "
                        "AND image_name LIKE ? ESCAPE '\\' ORDER BY COALESCE(create_time,'') DESC, id LIMIT 20",
                        (eid, *exec_params, like),
                    )
                    methods.append("memory_processes.image_name")
                seen_candidate: set[tuple[Any, ...]] = {
                    (c.get("evidence_id"), c.get("job_id"), c.get("process_key"), c.get("offset"), c.get("pid"))
                    for c in candidates
                }
                for row in rows:
                    row_jid = str(row.get("job_id") or jid)
                    identity = (eid, row_jid, row.get("process_key"), row.get("offset"), row.get("pid"))
                    if identity in seen_candidate:
                        continue
                    seen_candidate.add(identity)
                    candidates.append({
                        **row,
                        "job_id": row_jid,
                        "job_status": mscope.get("analysis_status"),
                        "job_completed_at": mscope.get("analysis_time"),
                        "effective_job_ids": mscope["job_ids"],
                    })
            if not candidates:
                subject_label = process_key or name or str(pid)
                return envelope(
                    status="partial",
                    data={
                        "correlation_type": "process",
                        "subject": {"type": "process", "process_key": process_key, "pid": pid, "name": name},
                        "items": [],
                        "counts": {"total": 0, "by_classification": {}, "by_subsystem": {}},
                        "methods_used": sorted(set(methods)),
                    },
                    summary=f"No analyzed memory process matched {subject_label}.",
                    case_id=case_id,
                    evidence_id=evidence_id,
                    completeness="unknown",
                    warnings=list(dict.fromkeys(warnings + ["No matching process in completed memory analysis jobs; run memory_start_analysis or broaden the subject."])),
                    provenance={"engine": "platform-correlation-v1", "read_only": True},
                    next_actions=["memory_list_processes", "memory_start_analysis"],
                )
            # PID reuse detection across the effective result set per evidence
            pid_reuse = False
            process_groups: dict[tuple[str, int], list[dict[str, Any]]] = {}
            evidence_processes: dict[str, list[dict[str, Any]]] = {}
            for eid in {c["evidence_id"] for c in candidates}:
                mscope_e = self._effective_memory_scope(con, eid)
                if not mscope_e:
                    continue
                exec_clause_e, exec_params_e = in_clause(mscope_e["execution_ids"])
                rows = fetch_all(
                    con,
                    "SELECT * FROM memory_processes WHERE evidence_id=? "
                    f"AND execution_id IN {exec_clause_e} "
                    "ORDER BY COALESCE(create_time,''), id LIMIT 5000",
                    (eid, *exec_params_e),
                )
                evidence_processes[eid] = rows
                for row in rows:
                    if row.get("pid") is not None:
                        key = (eid, int(row["pid"]))
                        process_groups.setdefault(key, []).append(row)
            if pid is not None and len(candidates) > 1:
                pid_reuse = True
            pid_only = process_key is None and pid is not None

            for subject_row in candidates:
                eid = subject_row["evidence_id"]
                jid = subject_row["job_id"]
                case = self._ev_case_id(scope, eid)
                mscope_e = self._effective_memory_scope(con, eid)
                if not mscope_e:
                    continue
                exec_clause_e, exec_params_e = in_clause(mscope_e["execution_ids"])
                find_clause_e, find_params_e = in_clause(mscope_e["finding_job_ids"])
                proc_key = str(subject_row.get("process_key") or f"row:{subject_row.get('id')}")
                subject_pid = subject_row.get("pid")
                subject_image = subject_row.get("image_name") or ""
                subject_path = subject_row.get("path")
                evidence_rows = evidence_processes.get(eid, [])
                same_pid_rows = [
                    r for r in evidence_rows
                    if subject_pid is not None and r.get("pid") == subject_pid and str(r.get("process_key")) != proc_key
                ]
                reuse_here = bool(same_pid_rows)
                if reuse_here:
                    pid_reuse = True
                subject = {
                    "type": "process",
                    "label": proc_key,
                    "evidence_id": eid,
                    "job_id": jid,
                    "process_key": proc_key,
                    "pid": subject_pid,
                    "ppid": subject_row.get("ppid"),
                    "image_name": subject_image,
                    "offset": subject_row.get("offset"),
                    "create_time": subject_row.get("create_time"),
                    "exit_time": subject_row.get("exit_time"),
                    "path": subject_path,
                    "cmdline": subject_row.get("cmdline"),
                    "candidate_count": len(candidates),
                    "pid_reuse_detected": reuse_here
                    or (pid_only and len(candidates) > 1),
                }
                # Effective-set process relationships (across compatible jobs)
                for other in same_pid_rows:
                    links.append(
                        self._link(
                            correlation_type="process",
                            classification="ambiguous_match",
                            reason="Same PID but different memory offset/process_key (PID reuse candidate)",
                            matching_fields={
                                "pid": subject_pid,
                                "subject_process_key": proc_key,
                                "other_process_key": other.get("process_key"),
                            },
                            confidence=0.2,
                            source_subsystem="memory",
                            artifact_type="memory_process",
                            record_id=other.get("process_key") or other.get("id"),
                            evidence_id=eid,
                            case_id=case,
                            timestamp=other.get("create_time"),
                            title=str(other.get("image_name") or ""),
                            description=f"PID {subject_pid} at offset {other.get('offset')}",
                            target_url=f"/evidence/{eid}",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_processes",
                                "job_id": other.get("job_id") or jid,
                                "job_ids": mscope_e["job_ids"],
                                "execution_id": other.get("execution_id"),
                                "effective_analysis": True,
                            },
                            supporting=[f"memory_process:{other.get('process_key')}"],
                            limitations=[
                                "Same PID appears multiple times in the memory evidence; PID alone is not a stable process identity (PID reuse)."
                            ],
                            metadata={"offset": other.get("offset"), "create_time": other.get("create_time")},
                            subject_evidence_id=eid,
                        )
                    )
                parent_key = subject_row.get("parent_process_key")
                if parent_key:
                    for other in evidence_rows:
                        if str(other.get("process_key")) == str(parent_key):
                            links.append(
                                self._link(
                                    correlation_type="process",
                                    classification="strong_correlation",
                                    reason="Explicit parent_process_key relationship",
                                    matching_fields={"parent_process_key": parent_key, "process_key": proc_key},
                                    confidence=0.85,
                                    source_subsystem="memory",
                                    artifact_type="memory_process",
                                    record_id=other.get("process_key") or other.get("id"),
                                    evidence_id=eid,
                                    case_id=case,
                                    timestamp=other.get("create_time"),
                                    title=str(other.get("image_name") or ""),
                                    description="Parent process identified by process_key (PID + offset)",
                                    target_url=f"/evidence/{eid}",
                                    provenance={
                                        "subsystem": "memory",
                                        "database": "memory.db",
                                        "table": "memory_processes",
                                        "job_id": other.get("job_id") or jid,
                                        "job_ids": mscope_e["job_ids"],
                                        "execution_id": other.get("execution_id"),
                                        "effective_analysis": True,
                                    },
                                    supporting=[f"memory_process:{other.get('process_key')}"],
                                    limitations=["Parent link is derived from process-tree metadata; creation/exit timestamps should be reviewed."],
                                    metadata={"pid": other.get("pid"), "offset": other.get("offset"), "relationship": "parent"},
                                    subject_evidence_id=eid,
                                )
                            )
                elif subject_row.get("ppid") is not None:
                    parents = [
                        r for r in evidence_rows
                        if r.get("pid") == subject_row.get("ppid")
                        and str(r.get("process_key")) != proc_key
                    ]
                    unique_parent = len({str(r.get("process_key")) for r in parents}) == 1
                    cls = "strong_correlation" if unique_parent else "ambiguous_match"
                    reason = (
                        "Unique PPID match in the same memory image"
                        if unique_parent
                        else "PPID matches multiple processes (PID reuse ambiguity)"
                    )
                    for other in parents:
                        links.append(
                            self._link(
                                correlation_type="process",
                                classification=cls,
                                reason=reason,
                                matching_fields={"ppid": subject_row.get("ppid"), "process_key": proc_key},
                                confidence=0.7 if unique_parent else 0.2,
                                source_subsystem="memory",
                                artifact_type="memory_process",
                                record_id=other.get("process_key") or other.get("id"),
                                evidence_id=eid,
                                case_id=case,
                                timestamp=other.get("create_time"),
                                title=str(other.get("image_name") or ""),
                                description="Parent process inferred from PPID",
                                target_url=f"/evidence/{eid}",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_processes",
                                    "job_id": other.get("job_id") or jid,
                                    "job_ids": mscope_e["job_ids"],
                                    "execution_id": other.get("execution_id"),
                                    "effective_analysis": True,
                                },
                                supporting=[f"memory_process:{other.get('process_key')}"],
                                limitations=["PPID-only parent link can be affected by PID reuse; verify with creation time and offset where available."],
                                metadata={"pid": other.get("pid"), "offset": other.get("offset"), "relationship": "parent_ppid"},
                                subject_evidence_id=eid,
                            )
                        )
                # Children
                for other in evidence_rows:
                    is_child_key = str(other.get("parent_process_key") or "") == proc_key
                    is_child_ppid = (
                        not other.get("parent_process_key")
                        and subject_pid is not None
                        and other.get("ppid") == subject_pid
                    )
                    if not is_child_key and not is_child_ppid:
                        continue
                    cls = "strong_correlation" if is_child_key or not reuse_here else "ambiguous_match"
                    reason = (
                        "Explicit parent_process_key relationship"
                        if is_child_key
                        else (
                            "PPID match in the same memory image"
                            if not reuse_here
                            else "PPID matches while PID reuse is observed for the parent PID"
                        )
                    )
                    links.append(
                        self._link(
                            correlation_type="process",
                            classification=cls,
                            reason=reason,
                            matching_fields={
                                "parent_process_key": other.get("parent_process_key") or proc_key,
                                "child_process_key": other.get("process_key"),
                            },
                            confidence=0.82 if cls == "strong_correlation" else 0.22,
                            source_subsystem="memory",
                            artifact_type="memory_process",
                            record_id=other.get("process_key") or other.get("id"),
                            evidence_id=eid,
                            case_id=case,
                            timestamp=other.get("create_time"),
                            title=str(other.get("image_name") or ""),
                            description="Child process in the same memory image",
                            target_url=f"/evidence/{eid}",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_processes",
                                "job_id": other.get("job_id") or jid,
                                "job_ids": mscope_e["job_ids"],
                                "execution_id": other.get("execution_id"),
                                "effective_analysis": True,
                            },
                            supporting=[f"memory_process:{other.get('process_key')}"],
                            limitations=["Parent-child links rely on process-tree metadata; PID reuse is considered using process_key where present."],
                            metadata={"pid": other.get("pid"), "offset": other.get("offset"), "relationship": "child"},
                            subject_evidence_id=eid,
                        )
                    )
                # Network connections for this PID across effective netscan executions
                if subject_pid is not None:
                    net_rows = fetch_all(
                        con,
                        "SELECT * FROM memory_network WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause_e} AND pid=? LIMIT 200",
                        (eid, *exec_params_e, subject_pid),
                    )
                    methods.append("memory_network.pid")
                    for row in net_rows:
                        cls = "ambiguous_match" if reuse_here else "strong_correlation"
                        reason = (
                            "Network connection PID matches but PID reuse is observed in this memory image"
                            if reuse_here
                            else "Network connection linked by PID in the same memory image"
                        )
                        links.append(
                            self._link(
                                correlation_type="process",
                                classification=cls,
                                reason=reason,
                                matching_fields={
                                    "pid": subject_pid,
                                    "local": f"{row.get('local_addr')}:{row.get('local_port')}",
                                    "foreign": f"{row.get('foreign_addr')}:{row.get('foreign_port')}",
                                    "proto": row.get("proto"),
                                },
                                confidence=0.78 if cls == "strong_correlation" else 0.22,
                                source_subsystem="memory",
                                artifact_type="memory_connection",
                                record_id=row.get("id"),
                                evidence_id=eid,
                                case_id=case,
                                timestamp=row.get("created"),
                                title=f"{row.get('proto') or ''} {row.get('local_addr') or ''}:{row.get('local_port') or ''} → {row.get('foreign_addr') or ''}:{row.get('foreign_port') or ''}".strip(),
                                description=f"state={row.get('state')} owner={row.get('owner')}",
                                target_url=f"/evidence/{eid}",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_network",
                                    "job_id": row.get("job_id") or jid,
                                    "job_ids": mscope_e["job_ids"],
                                    "execution_id": row.get("execution_id"),
                                    "effective_analysis": True,
                                },
                                supporting=[f"memory_network:{row.get('id')}"],
                                limitations=["Network connection ownership is reported by Volatility plugins and can be affected by PID reuse."],
                                metadata={"owner": row.get("owner"), "state": row.get("state")},
                                subject_evidence_id=eid,
                            )
                        )
                # Memory findings across effective finding jobs
                find_rows = fetch_all(
                    con,
                    "SELECT * FROM memory_findings WHERE evidence_id=? "
                    f"AND job_id IN {find_clause_e} "
                    "AND (supporting_json LIKE ? ESCAPE '\\' OR reason LIKE ? ESCAPE '\\' OR title LIKE ? ESCAPE '\\') LIMIT 50",
                    (eid, *find_params_e, "%" + escape_like(proc_key) + "%", "%" + escape_like(proc_key) + "%", "%" + escape_like(subject_image or proc_key) + "%"),
                )
                for row in find_rows:
                    support = str(row.get("supporting_json") or "")
                    direct_key = proc_key in support
                    links.append(
                        self._link(
                            correlation_type="process",
                            classification="strong_correlation" if direct_key else "weak_correlation",
                            reason=(
                                "Memory heuristic finding references this process_key"
                                if direct_key
                                else "Memory heuristic finding mentions the process image name"
                            ),
                            matching_fields={"finding_id": row.get("finding_id"), "process_key": proc_key if direct_key else None},
                            confidence=0.65 if direct_key else 0.35,
                            source_subsystem="memory",
                            artifact_type="memory_finding",
                            record_id=row.get("finding_id") or row.get("id"),
                            evidence_id=eid,
                            case_id=case,
                            timestamp=row.get("created_at") or subject_row.get("job_completed_at"),
                            title=str(row.get("title") or ""),
                            description=str(row.get("reason") or "")[:300],
                            target_url=f"/evidence/{eid}",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_findings",
                                "job_id": row.get("job_id") or jid,
                                "job_ids": mscope_e["job_ids"],
                                "effective_analysis": True,
                            },
                            supporting=[f"memory_finding:{row.get('finding_id')}"],
                            limitations=["Memory findings are heuristic observations, not malware verdicts."],
                            subject_evidence_id=eid,
                        )
                    )
                # Filesystem path correlation across disk evidence in scope
                if subject_path:
                    norm = normalize_windows_path(subject_path)
                    base = _basename(subject_path)
                    if norm and base:
                        con_fs = ro_connect(self.settings.index_database())
                        if con_fs:
                            try:
                                matched_entries: list[tuple[str, dict[str, Any]]] = []
                                for ev in scope["disk_records"]:
                                    fs_eid = ev.evidence_id
                                    row = fetch_one(
                                        con_fs,
                                        "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                                        (fs_eid,),
                                    )
                                    if not row or not row.get("scan_id"):
                                        continue
                                    if normalize_status("stale" if row.get("stale") else row.get("status")) not in {"completed", "partial"}:
                                        continue
                                    entries = fetch_all(
                                        con_fs,
                                        "SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                                        "AND entry_type='file' AND basename=? COLLATE NOCASE LIMIT 100",
                                        (fs_eid, row["scan_id"], base),
                                    )
                                    for entry in entries:
                                        if _paths_equal(subject_path, entry.get("full_path")):
                                            matched_entries.append((fs_eid, entry))
                                            links.append(
                                                self._link(
                                                    correlation_type="process",
                                                    classification="strong_correlation",
                                                    reason="Memory process image path matches filesystem entry path",
                                                    matching_fields={"path": entry.get("full_path"), "normalized_path": norm},
                                                    confidence=0.8,
                                                    source_subsystem="filesystem",
                                                    artifact_type="filesystem_entry",
                                                    record_id=entry["id"],
                                                    evidence_id=fs_eid,
                                                    case_id=self._ev_case_id(scope, fs_eid),
                                                    timestamp=entry.get("modified_time"),
                                                    title=str(entry.get("basename") or ""),
                                                    description=str(entry.get("full_path") or ""),
                                                    target_url=f"/evidence/{fs_eid}/entry/{entry['id']}",
                                                    provenance={"subsystem": "filesystem", "database": "filesystem.db", "table": "filesystem_entries", "scan_id": row["scan_id"]},
                                                    supporting=[f"filesystem_entries:{entry['id']}"],
                                                    limitations=["Path equality links the in-memory image path with an on-disk file; it does not prove the file was unmodified."],
                                                    metadata={"process_key": proc_key, "pid": subject_pid},
                                                    subject_evidence_id=eid,
                                                )
                                            )
                                methods.append("filesystem_entries.normalized_path")
                                # Triage jobs for matched entries
                                if matched_entries:
                                    con_tri = ro_connect(self.settings.triage_database())
                                    if con_tri:
                                        try:
                                            for fs_eid, entry in matched_entries[:50]:
                                                jobs = fetch_all(
                                                    con_tri,
                                                    "SELECT * FROM triage_jobs WHERE evidence_id=? AND entry_id=? "
                                                    "AND status IN ('complete','completed','partial') ORDER BY created_at DESC LIMIT 5",
                                                    (fs_eid, entry["id"]),
                                                )
                                                for job in jobs:
                                                    links.append(
                                                        self._link(
                                                            correlation_type="process",
                                                            classification="strong_correlation",
                                                            reason="Static triage job exists for the matched on-disk process image",
                                                            matching_fields={"entry_id": job.get("entry_id"), "sha256": job.get("sha256")},
                                                            confidence=0.7,
                                                            source_subsystem="triage",
                                                            artifact_type="triage_job",
                                                            record_id=job["job_id"],
                                                            evidence_id=job.get("evidence_id"),
                                                            case_id=self._ev_case_id(scope, job.get("evidence_id")),
                                                            timestamp=job.get("finished_at") or job.get("created_at"),
                                                            title=f"Static triage {job['job_id']} ({job.get('file_type') or 'file'})",
                                                            description=f"entry={job.get('entry_id')} sha256={job.get('sha256')}",
                                                            target_url=f"/triage/jobs/{job['job_id']}",
                                                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_jobs"},
                                                            supporting=[f"triage_job:{job['job_id']}"],
                                                            limitations=["Triage describes the on-disk file at the matched path, not the in-memory image directly."],
                                                            subject_evidence_id=eid,
                                                        )
                                                    )
                                        finally:
                                            con_tri.close()
                            finally:
                                con_fs.close()
                # Amcache executable path
                if scope["disk_records"] and (subject_path or subject_image):
                    con_reg = ro_connect(self.settings.registry_database())
                    if con_reg:
                        try:
                            like_name = "%" + escape_like(_basename(subject_path) or subject_image) + "%"
                            ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                            ev_clause, ev_params = in_clause(ev_ids)
                            rows = fetch_all(
                                con_reg,
                                f"SELECT a.*, h.evidence_id AS evidence_id FROM registry_amcache a "
                                f"JOIN registry_hives h ON h.hive_id=a.hive_id "
                                f"WHERE h.evidence_id IN {ev_clause} AND h.state IN ('ready','partial') "
                                f"AND (a.executable_name=? COLLATE NOCASE OR a.executable_path LIKE ? ESCAPE '\\') LIMIT 100",
                                (*ev_params, subject_image, like_name),
                            )
                            methods.append("registry_amcache.executable_path/name")
                            for row in rows:
                                norm = normalize_windows_path(subject_path) if subject_path else None
                                if norm and row.get("executable_path") and _paths_equal(subject_path, row["executable_path"]):
                                    cls = "strong_correlation"
                                    reason = "Amcache executable path matches memory process image path"
                                    match_fields = {"executable_path": row.get("executable_path")}
                                    confidence = 0.72
                                elif subject_image and _norm_backslashes(row.get("executable_name")) == subject_image.casefold():
                                    cls = "weak_correlation"
                                    reason = "Amcache executable name matches process image name"
                                    match_fields = {"executable_name": row.get("executable_name")}
                                    confidence = 0.4
                                else:
                                    continue
                                links.append(
                                    self._link(
                                        correlation_type="process",
                                        classification=cls,
                                        reason=reason,
                                        matching_fields=match_fields,
                                        confidence=confidence,
                                        source_subsystem="registry",
                                        artifact_type="amcache_record",
                                        record_id=row["id"],
                                        evidence_id=row.get("evidence_id"),
                                        case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                        timestamp=row.get("last_modified") or row.get("first_run") or row.get("key_mtime"),
                                        title=str(row.get("program_name") or row.get("executable_name") or "Amcache record"),
                                        description=str(row.get("executable_path") or ""),
                                        target_url=f"/registry/amcache/{row['hive_id']}/{row['id']}",
                                        provenance={"subsystem": "registry", "database": "registry.db", "table": "registry_amcache", "hive_id": row.get("hive_id")},
                                        supporting=[f"registry_amcache:{row['id']}"],
                                        limitations=["Amcache metadata is a compatibility/execution artifact; path or name match is not proof of this process instance."],
                                        subject_evidence_id=eid,
                                    )
                                )
                        finally:
                            con_reg.close()
                # EVTX process creation events
                if subject_image and scope["disk_records"]:
                    con_ev = ro_connect(self.settings.evtx_database())
                    if con_ev:
                        try:
                            image_like = "%" + escape_like(subject_image) + "%"
                            ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                            ev_clause, ev_params = in_clause(ev_ids)
                            rows = fetch_all(
                                con_ev,
                                f"SELECT e.*, l.case_id AS source_case_id, l.item_id AS source_item_id, l.evidence_id AS evidence_id FROM evtx_events e "
                                f"JOIN evtx_logs l ON l.log_id=e.log_id "
                                f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND l.status IN ('ready','partial') "
                                f"AND (e.event_data_json LIKE ? ESCAPE '\\' OR e.message LIKE ? ESCAPE '\\' OR e.search_text LIKE ? ESCAPE '\\') "
                                "ORDER BY COALESCE(e.timestamp_utc,'') DESC, e.id LIMIT 80",
                                (*in_clause(scope['evtx_log_ids'])[1], image_like, image_like, image_like),
                            )
                            methods.append("evtx_events process creation fields")
                            for row in rows:
                                data = json_loads(row.get("event_data_json"), {}) or {}
                                matched_fields: dict[str, Any] = {}
                                pid_match = False
                                image_match = False
                                if isinstance(data, dict):
                                    for key, val in data.items():
                                        key_cf = str(key).casefold()
                                        sval = str(val or "").strip()
                                        if not sval:
                                            continue
                                        if key_cf in {"image", "imagefilename", "newprocessname", "processname"} and _basename(sval) and _basename(sval).casefold() == subject_image.casefold():
                                            image_match = True
                                            matched_fields[key] = sval
                                        if subject_pid is not None and key_cf in {"processid", "newprocessid", "pid"}:
                                            try:
                                                numeric = int(str(sval), 0)
                                            except ValueError:
                                                numeric = None
                                            if numeric == int(subject_pid):
                                                pid_match = True
                                                matched_fields[key] = sval
                                if image_match and pid_match:
                                    cls = "strong_correlation"
                                    reason = "Event log process creation matches image name and PID"
                                    confidence = 0.72
                                elif image_match:
                                    cls = "weak_correlation"
                                    reason = "Event log mentions the process image name"
                                    confidence = 0.4
                                else:
                                    continue
                                links.append(
                                    self._link(
                                        correlation_type="process",
                                        classification=cls,
                                        reason=reason,
                                        matching_fields=matched_fields or {"image_name": subject_image},
                                        confidence=confidence,
                                        source_subsystem="event_logs",
                                        artifact_type="evtx_event",
                                        record_id=f"{row['log_id']}:{row['record_id']}",
                                        evidence_id=row.get("evidence_id"),
                                        case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                        timestamp=row.get("timestamp_utc"),
                                        raw_timestamp=row.get("timestamp_raw") or row.get("timestamp_utc"),
                                        title=str(row.get("summary") or row.get("provider_name") or f"Event {row.get('event_id')}"),
                                        description=str(row.get("message") or "")[:300],
                                        target_url=f"/event-logs/{row['log_id']}/events/{row['record_id']}",
                                        provenance={"subsystem": "event_logs", "database": "evtx.db", "table": "evtx_events", "log_id": row.get("log_id"), "record_id": row.get("record_id")},
                                        supporting=[f"evtx_events:{row['log_id']}:{row['record_id']}"],
                                        limitations=["Event-log PID/image matches can be affected by PID reuse and timezone/clock differences between evidence and memory snapshot."],
                                        metadata={"channel": row.get("channel"), "event_id": row.get("event_id"), "computer": row.get("computer"), "user_sid": row.get("user_sid")},
                                        subject_evidence_id=eid,
                                    )
                                )
                        finally:
                            con_ev.close()
                # Browser downloads by process image filename/path
                if subject_image and scope["disk_records"]:
                    con_bro = ro_connect(self.settings.browser_database())
                    if con_bro:
                        try:
                            ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                            ev_clause, ev_params = in_clause(ev_ids)
                            rows = fetch_all(
                                con_bro,
                                f"SELECT d.*, a.evidence_id AS evidence_id FROM browser_downloads d "
                                f"JOIN browser_artifacts a ON a.artifact_id=d.artifact_id "
                                f"WHERE a.evidence_id IN {ev_clause} AND a.status IN ('ready','partial') "
                                f"AND (d.filename=? COLLATE NOCASE OR d.target_path LIKE ? ESCAPE '\\') LIMIT 50",
                                (*ev_params, subject_image, "%" + escape_like(subject_image) + "%"),
                            )
                            for row in rows:
                                norm = normalize_windows_path(subject_path) if subject_path else None
                                if norm and row.get("target_path") and _paths_equal(subject_path, row["target_path"]):
                                    cls = "strong_correlation"
                                    reason = "Browser download target path matches process image path"
                                    match_fields = {"target_path": row.get("target_path")}
                                    confidence = 0.65
                                else:
                                    cls = "weak_correlation"
                                    reason = "Browser download filename matches process image name"
                                    match_fields = {"filename": subject_image}
                                    confidence = 0.35
                                links.append(
                                    self._link(
                                        correlation_type="process",
                                        classification=cls,
                                        reason=reason,
                                        matching_fields=match_fields,
                                        confidence=confidence,
                                        source_subsystem="browser_artifacts",
                                        artifact_type="browser_download",
                                        record_id=row["id"],
                                        evidence_id=row.get("evidence_id"),
                                        case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                        timestamp=row.get("start_time"),
                                        title=str(row.get("filename") or row.get("url") or "Browser download"),
                                        description=str(row.get("url") or row.get("target_path") or "")[:300],
                                        target_url=f"/browser/records/download/{row['id']}",
                                        provenance={"subsystem": "browser_artifacts", "database": "browser_artifacts.db", "table": "browser_downloads"},
                                        supporting=[f"browser_downloads:{row['id']}"],
                                        limitations=["Download metadata is not execution evidence; filename matches are weak without path/hash confirmation."],
                                        subject_evidence_id=eid,
                                    )
                                )
                        finally:
                            con_bro.close()

            if pid_only and len(candidates) > 1:
                warnings.append(
                    "PID alone matched multiple process records; results are marked ambiguous where PID reuse or multiple offsets exist."
                )
            if pid_reuse:
                warnings.append(
                    "PID reuse was detected: the same PID appears with different offsets/process_keys in at least one memory image."
                )
            primary = candidates[0]
            subject = {
                "type": "process",
                "label": str(primary.get("process_key") or f"row:{primary.get('id')}"),
                "evidence_id": primary.get("evidence_id"),
                "job_id": primary.get("job_id"),
                "process_key": primary.get("process_key"),
                "pid": primary.get("pid"),
                "ppid": primary.get("ppid"),
                "image_name": primary.get("image_name"),
                "offset": primary.get("offset"),
                "create_time": primary.get("create_time"),
                "exit_time": primary.get("exit_time"),
                "path": primary.get("path"),
                "cmdline": primary.get("cmdline"),
                "candidate_count": len(candidates),
                "pid_reuse_detected": pid_reuse,
            }
            return self._finish(
                correlation_type="process",
                subject=subject,
                links=links,
                case_id=case_id,
                evidence_id=evidence_id,
                page=page,
                page_size=page_size,
                compact=compact,
                fields=fields,
                warnings=list(dict.fromkeys(warnings)),
                methods=methods,
                sources=["memory", "filesystem", "triage", "registry", "event_logs", "browser_artifacts"],
                extra={
                    "pid_reuse_detected": pid_reuse,
                    "subject_candidates": [
                        {
                            "evidence_id": c.get("evidence_id"),
                            "job_id": c.get("job_id"),
                            "process_key": c.get("process_key"),
                            "pid": c.get("pid"),
                            "image_name": c.get("image_name"),
                            "offset": c.get("offset"),
                            "create_time": c.get("create_time"),
                        }
                        for c in candidates[:20]
                    ],
                },
            )
        finally:
            con.close()

    # ------------------------------------------------------------------ network correlation
    def correlate_network(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        ip: str | None = None,
        domain: str | None = None,
        url: str | None = None,
        port: int | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        ip_value = str(ip).strip() if ip else None
        domain_value = None
        if domain:
            domain_value = str(domain).strip().lower().strip(".")
        url_value = str(url).strip() if url else None
        if url_value:
            try:
                parsed = urlparse(
                    url_value if "://" in url_value else f"//{url_value}"
                )
                host = parsed.hostname
                if host and not domain_value:
                    domain_value = host.lower()
            except ValueError:
                pass
        if not any([ip_value, domain_value, url_value]):
            raise DFIRError(
                "provide ip, domain, or url",
                code="network_indicator_required",
            )
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        subject = {
            "type": "network",
            "label": ip_value or domain_value or url_value,
            "ip": ip_value,
            "domain": domain_value,
            "url": url_value,
            "port": port,
            "private_ip": classify_address_scope(ip_value)=="private" if ip_value else False,
            "address_scope":classify_address_scope(ip_value) if ip_value else None,
        }
        links: list[dict[str, Any]] = []
        methods: list[str] = []
        warnings: list[str] = []
        sources: list[str] = []
        private_limit = [
            "Private, loopback, link-local or unspecified IP addresses can be shared across hosts/NAT and do not identify a single endpoint."
        ]

        # Memory network observations
        mem_con = ro_connect(self.settings.memory_database())
        if mem_con:
            try:
                for ev in scope["memory_records"]:
                    eid = ev.evidence_id
                    mscope = self._effective_memory_scope(mem_con, eid)
                    if not mscope:
                        continue
                    jid = mscope["job"]["job_id"]
                    exec_clause, exec_params = in_clause(mscope["execution_ids"])
                    conditions: list[str] = []
                    params: list[Any] = [eid, *exec_params]
                    if ip_value:
                        conditions.append("(local_addr=? COLLATE NOCASE OR foreign_addr=? COLLATE NOCASE)")
                        params.extend([ip_value, ip_value])
                        methods.append("memory_network.local_addr/foreign_addr")
                    if domain_value:
                        like = "%" + escape_like(domain_value) + "%"
                        conditions.append("(foreign_addr LIKE ? ESCAPE '\\' OR local_addr LIKE ? ESCAPE '\\' OR search_text LIKE ? ESCAPE '\\')")
                        params.extend([like, like, like])
                        methods.append("memory_network.search_text domain")
                    if not conditions:
                        continue
                    extra_sql = ""
                    extra_params: list[Any] = []
                    if port is not None:
                        extra_sql = " AND (local_port=? OR foreign_port=?)"
                        extra_params = [int(port), int(port)]
                    rows = fetch_all(
                        mem_con,
                        f"SELECT * FROM memory_network WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND ({' OR '.join(conditions)})"
                        f"{extra_sql} ORDER BY COALESCE(created,'') DESC, id LIMIT 200",
                        (*params, *extra_params),
                    )
                    for row in rows:
                        owner_pid = row.get("pid")
                        owners = fetch_all(
                            mem_con,
                            "SELECT process_key,image_name,offset,create_time FROM memory_processes "
                            "WHERE evidence_id=? "
                            f"AND execution_id IN {exec_clause} AND pid=? LIMIT 5",
                            (eid, *exec_params, owner_pid),
                        ) if owner_pid is not None else []
                        pid_reuse = len({str(o.get("process_key")) for o in owners}) > 1
                        if ip_value:
                            is_private = _is_private_ip(ip_value)
                        else:
                            is_private = _is_private_ip(row.get("foreign_addr")) or _is_private_ip(row.get("local_addr"))
                        if is_private:
                            cls = "ambiguous_match"
                            reason = "Exact endpoint match on a private/local memory connection address"
                            notes = private_limit
                            confidence = 0.35
                        else:
                            cls = "direct_match"
                            reason = "Exact endpoint match on memory network connection"
                            notes = []
                            confidence = 0.88
                        if pid_reuse:
                            cls = "ambiguous_match"
                            notes = [*notes, "Connection PID matches multiple memory processes (PID reuse ambiguity)."]
                            confidence = 0.25
                        links.append(
                            self._link(
                                correlation_type="network",
                                classification=cls,
                                reason=reason,
                                matching_fields={
                                    "local_addr": row.get("local_addr"),
                                    "local_port": row.get("local_port"),
                                    "foreign_addr": row.get("foreign_addr"),
                                    "foreign_port": row.get("foreign_port"),
                                    "proto": row.get("proto"),
                                    "indicator": ip_value or domain_value,
                                },
                                confidence=confidence,
                                source_subsystem="memory",
                                artifact_type="memory_connection",
                                record_id=row.get("id"),
                                evidence_id=eid,
                                case_id=self._ev_case_id(scope, eid),
                                timestamp=row.get("created"),
                                title=f"{row.get('proto') or ''} {row.get('local_addr') or ''}:{row.get('local_port') or ''} → {row.get('foreign_addr') or ''}:{row.get('foreign_port') or ''}".strip(),
                                description=f"state={row.get('state')} pid={owner_pid} owner={row.get('owner')}",
                                target_url=f"/evidence/{eid}",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_network",
                                    "job_id": row.get("job_id") or jid,
                                    "job_ids": mscope["job_ids"],
                                    "execution_id": row.get("execution_id"),
                                    "effective_analysis": True,
                                },
                                supporting=[
                                    f"memory_network:{row.get('id')}",
                                    *[f"memory_process:{o.get('process_key')}" for o in owners[:5]],
                                ],
                                limitations=notes,
                                metadata={
                                    "pid": owner_pid,
                                    "owner": row.get("owner"),
                                    "state": row.get("state"),
                                    "related_processes": owners,
                                },
                                subject_evidence_id=eid,
                            )
                        )
                sources.append("memory")
            finally:
                mem_con.close()

        # PCAP captures
        captures = self._pcap_sources(scope)
        if captures:
            pcap_con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
            if pcap_con:
                try:
                    for cap in captures:
                        if not self._pcap_indexed(pcap_con, cap["path"]):
                            warnings.append(f"PCAP {cap['filename']} has no derived index; run pcap_summary first.")
                            continue
                        p = cap["path"]
                        target = f"/cases/{cap['case_id']}/files/{cap['item_id']}/analyze"
                        base_prov = {
                            "subsystem": "pcap",
                            "database": "pcap.db",
                            "case_id": cap["case_id"],
                            "item_id": cap["item_id"],
                            "capture": cap["filename"],
                        }

                        def add_pcap(
                            table: str,
                            row: dict[str, Any],
                            *,
                            cls: str,
                            reason: str,
                            fields: dict[str, Any],
                            title: str,
                            description: str,
                            ts: Any,
                            record_id: Any,
                            notes: list[str] | None = None,
                            confidence: float | None = None,
                        ) -> None:
                            links.append(
                                self._link(
                                    correlation_type="network",
                                    classification=cls,
                                    reason=reason,
                                    matching_fields=fields,
                                    confidence=confidence,
                                    source_subsystem="pcap",
                                    artifact_type={
                                        "hosts": "pcap_host",
                                        "sessions": "pcap_session",
                                        "dns_records": "pcap_dns",
                                        "tls_records": "pcap_tls",
                                        "artifact_files": "pcap_http_object",
                                        "artifact_messages": "pcap_message",
                                        "artifact_parameters": "pcap_parameter",
                                        "artifact_credentials": "pcap_credential",
                                    }.get(table, f"pcap_{table.rstrip('s')}"),
                                    record_id=f"{cap['item_id']}:{record_id}",
                                    evidence_id=None,
                                    case_id=cap["case_id"],
                                    timestamp=ts,
                                    title=title,
                                    description=description[:300],
                                    target_url=target,
                                    provenance={**base_prov, "table": table},
                                    supporting=[f"pcap:{table}:{record_id}"],
                                    limitations=notes,
                                    metadata={
                                        "case_file": cap["filename"],
                                        "capture_sha256": cap["sha256"],
                                    },
                                )
                            )

                        if ip_value:
                            cls = "ambiguous_match" if _is_private_ip(ip_value) else "direct_match"
                            notes = private_limit if _is_private_ip(ip_value) else []
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM hosts WHERE path=? AND address=? COLLATE NOCASE LIMIT 50",
                                (p, ip_value),
                            )
                            methods.append("hosts.address")
                            for row in rows:
                                add_pcap(
                                    "hosts", row, cls=cls, reason="Exact host IP match in PCAP host inventory",
                                    fields={"address": row.get("address")}, title=str(row.get("address") or ""),
                                    description=f"packets={row.get('packets')} bytes={row.get('bytes')} sessions={row.get('session_count')}",
                                    ts=row.get("last_time"), record_id=row.get("address"), notes=notes,
                                    confidence=0.85 if cls == "direct_match" else 0.3,
                                )
                            sess_conditions = ["a_ip=? COLLATE NOCASE", "b_ip=? COLLATE NOCASE"]
                            sess_params: list[Any] = [p, ip_value, ip_value]
                            if port is not None:
                                sess_conditions = [
                                    "(a_ip=? COLLATE NOCASE AND a_port=?)",
                                    "(b_ip=? COLLATE NOCASE AND b_port=?)",
                                ]
                                sess_params = [p, ip_value, int(port), ip_value, int(port)]
                            rows = fetch_all(
                                pcap_con,
                                f"SELECT * FROM sessions WHERE path=? AND ({' OR '.join(sess_conditions)}) "
                                "ORDER BY COALESCE(last_time, first_time, 0) DESC LIMIT 100",
                                sess_params,
                            )
                            methods.append("sessions.a_ip/b_ip")
                            for row in rows:
                                add_pcap(
                                    "sessions", row, cls=cls,
                                    reason="Exact IP match on PCAP session endpoint",
                                    fields={"a_ip": row.get("a_ip"), "a_port": row.get("a_port"), "b_ip": row.get("b_ip"), "b_port": row.get("b_port"), "protocol": row.get("protocol")},
                                    title=f"{row.get('protocol')} {row.get('a_ip')}:{row.get('a_port')} → {row.get('b_ip')}:{row.get('b_port')}",
                                    description=f"session {row.get('session_id')} packets={row.get('packets')}",
                                    ts=row.get("last_time") or row.get("first_time"), record_id=row.get("session_id"), notes=notes,
                                    confidence=0.85 if cls == "direct_match" else 0.3,
                                )
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM dns_records WHERE path=? AND answers LIKE ? ESCAPE '\\' LIMIT 100",
                                (p, "%" + escape_like(ip_value) + "%"),
                            )
                            methods.append("dns_records.answers")
                            for row in rows:
                                add_pcap(
                                    "dns_records", row, cls=cls, reason="IP observed in DNS answer records",
                                    fields={"qname": row.get("qname"), "answers": str(row.get("answers") or "")[:200]},
                                    title=str(row.get("qname") or ""),
                                    description=f"type={row.get('qtype_name')} rcode={row.get('rcode_name')}",
                                    ts=row.get("time"), record_id=row.get("ordinal"), notes=notes,
                                    confidence=0.7 if cls == "direct_match" else 0.28,
                                )
                        if domain_value:
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM sessions WHERE path=? AND LOWER(tls_sni)=? LIMIT 100",
                                (p, domain_value),
                            )
                            methods.append("sessions.tls_sni")
                            for row in rows:
                                match_fields = {"tls_sni": row.get("tls_sni"), "tls_version": row.get("tls_version")}
                                add_pcap(
                                    "sessions", row, cls="direct_match", reason="Exact TLS SNI match on PCAP session",
                                    fields=match_fields, title=f"{row.get('protocol')} {row.get('a_ip')}:{row.get('a_port')} → {row.get('b_ip')}:{row.get('b_port')}",
                                    description=f"sni={row.get('tls_sni')} session {row.get('session_id')}",
                                    ts=row.get("last_time") or row.get("first_time"), record_id=row.get("session_id"),
                                    confidence=0.85,
                                )
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM dns_records WHERE path=? AND (LOWER(qname)=? OR LOWER(qname) LIKE ? ESCAPE '\\') LIMIT 100",
                                (p, domain_value, "%." + escape_like(domain_value)),
                            )
                            methods.append("dns_records.qname")
                            for row in rows:
                                exact = str(row.get("qname") or "").lower() == domain_value
                                add_pcap(
                                    "dns_records", row,
                                    cls="direct_match" if exact else "strong_correlation",
                                    reason="DNS query name equals domain" if exact else "DNS query name is a subdomain match",
                                    fields={"qname": row.get("qname"), "qtype_name": row.get("qtype_name"), "answers": str(row.get("answers") or "")[:200]},
                                    title=str(row.get("qname") or ""),
                                    description=f"type={row.get('qtype_name')} rcode={row.get('rcode_name')} response={bool(row.get('response'))}",
                                    ts=row.get("time"), record_id=row.get("ordinal"),
                                    confidence=0.85 if exact else 0.65,
                                )
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM tls_records WHERE path=? AND (LOWER(sni)=? OR LOWER(certificates) LIKE ? ESCAPE '\\') LIMIT 100",
                                (p, domain_value, "%" + escape_like(domain_value) + "%"),
                            )
                            methods.append("tls_records.sni/certificates")
                            for row in rows:
                                exact = str(row.get("sni") or "").lower() == domain_value
                                add_pcap(
                                    "tls_records", row,
                                    cls="direct_match" if exact else "strong_correlation",
                                    reason="TLS SNI equals domain" if exact else "Domain observed in TLS certificate metadata",
                                    fields={"sni": row.get("sni"), "tls_version": row.get("tls_version"), "alpn": row.get("alpn")},
                                    title=str(row.get("sni") or "TLS handshake"),
                                    description=f"version={row.get('tls_version')} cipher={row.get('cipher_suite')}",
                                    ts=row.get("time"), record_id=row.get("session_id"),
                                    confidence=0.8 if exact else 0.62,
                                )
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM artifact_files WHERE path=? AND (LOWER(host)=? OR LOWER(url) LIKE ? ESCAPE '\\') LIMIT 100",
                                (p, domain_value, "%" + escape_like(domain_value) + "%"),
                            )
                            methods.append("artifact_files.host/url")
                            for row in rows:
                                exact_host = str(row.get("host") or "").lower() == domain_value
                                add_pcap(
                                    "artifact_files", row,
                                    cls="direct_match" if exact_host else "strong_correlation",
                                    reason="HTTP object host equals domain" if exact_host else "Domain appears in HTTP object URL",
                                    fields={"host": row.get("host"), "url": row.get("url"), "name": row.get("name"), "sha256": row.get("sha256")},
                                    title=str(row.get("name") or row.get("url") or "HTTP object"),
                                    description=str(row.get("url") or ""), ts=None,
                                    record_id=row.get("artifact_id"),
                                    confidence=0.78 if exact_host else 0.6,
                                )
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM artifact_parameters WHERE path=? AND (LOWER(host)=? OR LOWER(value) LIKE ? ESCAPE '\\') LIMIT 100",
                                (p, domain_value, "%" + escape_like(domain_value) + "%"),
                            )
                            methods.append("artifact_parameters.host/value")
                            for row in rows:
                                exact_host = str(row.get("host") or "").lower() == domain_value
                                add_pcap(
                                    "artifact_parameters", row,
                                    cls="direct_match" if exact_host else "weak_correlation",
                                    reason="HTTP parameter record host matches domain" if exact_host else "Domain appears in HTTP parameter value",
                                    fields={"host": row.get("host"), "name": row.get("name"), "value": str(row.get("value") or "")[:150]},
                                    title=str(row.get("name") or "parameter"),
                                    description=f"{row.get('name')}={row.get('value')} host={row.get('host')}",
                                    ts=None, record_id=row.get("ordinal"),
                                    confidence=0.65 if exact_host else 0.35,
                                )
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM artifact_messages WHERE path=? AND (LOWER(sender) LIKE ? ESCAPE '\\' OR LOWER(recipients) LIKE ? ESCAPE '\\' OR LOWER(subject) LIKE ? ESCAPE '\\' OR LOWER(body_preview) LIKE ? ESCAPE '\\') LIMIT 50",
                                (p, *(["%" + escape_like(domain_value) + "%"] * 4)),
                            )
                            methods.append("artifact_messages fields")
                            for row in rows:
                                add_pcap(
                                    "artifact_messages", row, cls="weak_correlation",
                                    reason="Domain appears in message metadata/preview",
                                    fields={"sender": row.get("sender"), "recipients": row.get("recipients"), "subject": row.get("subject")},
                                    title=str(row.get("subject") or row.get("sender") or "Message"),
                                    description=str(row.get("body_preview") or ""),
                                    ts=row.get("date"), record_id=row.get("ordinal"),
                                    confidence=0.35,
                                )
                        if url_value:
                            rows = fetch_all(
                                pcap_con,
                                "SELECT * FROM artifact_files WHERE path=? AND (LOWER(url)=? OR LOWER(url) LIKE ? ESCAPE '\\') LIMIT 100",
                                (p, url_value.lower(), "%" + escape_like(url_value.lower()) + "%"),
                            )
                            methods.append("artifact_files.url")
                            for row in rows:
                                exact = str(row.get("url") or "").lower() == url_value.lower()
                                add_pcap(
                                    "artifact_files", row,
                                    cls="direct_match" if exact else "strong_correlation",
                                    reason="Exact URL match on HTTP object" if exact else "URL prefix appears in HTTP object URL",
                                    fields={"url": row.get("url"), "name": row.get("name"), "sha256": row.get("sha256")},
                                    title=str(row.get("name") or row.get("url") or "HTTP object"),
                                    description=str(row.get("url") or ""), ts=None,
                                    record_id=row.get("artifact_id"),
                                    confidence=0.82 if exact else 0.62,
                                )
                        if port is not None and not ip_value and not domain_value and not url_value:
                            pass
                    if any(link["source_subsystem"] == "pcap" for link in links):
                        sources.append("pcap")
                finally:
                    pcap_con.close()

        # Browser artifacts
        bro_con = ro_connect(self.settings.browser_database())
        if bro_con:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                artifacts = fetch_all(
                    bro_con,
                    f"SELECT artifact_id,evidence_id FROM browser_artifacts WHERE evidence_id IN {ev_clause} "
                    "AND status IN ('ready','partial')",
                    ev_params,
                ) if ev_ids else []
                if artifacts:
                    art_clause, art_params = in_clause([a["artifact_id"] for a in artifacts])
                    art_to_ev = {a["artifact_id"]: a["evidence_id"] for a in artifacts}
                    table_configs = {
                        "browser_visits": {"time": "visit_time", "target": "visit", "url_cols": ["url", "url_norm"], "host_cols": ["domain", "host"], "name": "title"},
                        "browser_downloads": {"time": "start_time", "target": "download", "url_cols": ["url", "url_norm", "final_url"], "host_cols": ["domain", "host"], "name": "filename"},
                        "browser_cache": {"time": "accessed_time", "target": "cache", "url_cols": ["url", "url_norm"], "host_cols": ["domain"], "name": "local_path"},
                    }
                    for table, cfg in table_configs.items():
                        conditions: list[str] = []
                        params: list[Any] = list(art_params)
                        has_host = table != "browser_cache"
                        host_expr = " OR LOWER(host)=? OR LOWER(host) LIKE ? ESCAPE '\\'" if has_host else ""
                        if domain_value:
                            domain_like = "%." + escape_like(domain_value)
                            conditions.append(
                                f"(LOWER(domain)=? OR LOWER(domain) LIKE ? ESCAPE '\\'{host_expr})"
                            )
                            params.extend([domain_value, domain_like])
                            if has_host:
                                params.extend([domain_value, domain_like])
                            methods.append(f"{table}.domain/host")
                        if ip_value:
                            if has_host:
                                conditions.append("(LOWER(host)=? OR LOWER(domain)=?)")
                                params.extend([ip_value.lower(), ip_value.lower()])
                            else:
                                conditions.append("LOWER(domain)=?")
                                params.append(ip_value.lower())
                            methods.append(f"{table}.domain/host ip")
                        if url_value:
                            conditions.append("(LOWER(url)=? OR LOWER(url) LIKE ? ESCAPE '\\')")
                            params.extend([url_value.lower(), "%" + escape_like(url_value.lower()) + "%"])
                            methods.append(f"{table}.url")
                        if not conditions:
                            continue
                        try:
                            rows = fetch_all(
                                bro_con,
                                f"SELECT v.* FROM {table} v WHERE v.artifact_id IN {art_clause} "
                                f"AND ({' OR '.join(conditions)}) "
                                f"ORDER BY COALESCE(v.{cfg['time']},'') DESC, v.id LIMIT 100",
                                params,
                            )
                        except Exception:
                            continue
                        for row in rows:
                            eid = art_to_ev.get(row.get("artifact_id"))
                            if url_value and str(row.get("url") or "").lower() == url_value.lower():
                                cls = "direct_match"
                                reason = f"Exact URL match on {table}"
                                confidence = 0.82
                            elif (domain_value and str(row.get("domain") or row.get("host") or "").lower() in {domain_value, "www." + domain_value}):
                                cls = "direct_match"
                                reason = f"Exact domain/host match on {table}"
                                confidence = 0.8
                            elif ip_value and str(row.get("host") or row.get("domain") or "").lower() == ip_value.lower():
                                cls = "ambiguous_match" if _is_private_ip(ip_value) else "direct_match"
                                reason = f"Exact host IP match on {table}"
                                confidence = 0.3 if cls == "ambiguous_match" else 0.78
                            else:
                                cls = "strong_correlation"
                                reason = f"Domain/URL appears in {table} URL"
                                confidence = 0.62
                            title = str(row.get(cfg["name"]) or row.get("url") or "")
                            links.append(
                                self._link(
                                    correlation_type="network",
                                    classification=cls,
                                    reason=reason,
                                    matching_fields={
                                        "url": row.get("url"),
                                        "domain": row.get("domain") or row.get("host"),
                                        "indicator": ip_value or domain_value or url_value,
                                    },
                                    confidence=confidence,
                                    source_subsystem="browser_artifacts",
                                    artifact_type={
                                        "visit": "browser_visit",
                                        "download": "browser_download",
                                        "cache": "browser_cache_record",
                                    }.get(cfg["target"], cfg["target"]),
                                    record_id=row["id"],
                                    evidence_id=eid,
                                    case_id=self._ev_case_id(scope, eid),
                                    timestamp=row.get(cfg["time"]),
                                    title=title or "Browser record",
                                    description=str(row.get("url") or row.get("target_path") or "")[:300],
                                    target_url=f"/browser/records/{cfg['target']}/{row['id']}",
                                    provenance={"subsystem": "browser_artifacts", "database": "browser_artifacts.db", "table": table, "artifact_id": row.get("artifact_id")},
                                    supporting=[f"{table}:{row['id']}"],
                                    limitations=["Browser activity shows client-side URL/domain observation; content and causality are not implied."],
                                    metadata={"user": row.get("user"), "browser": row.get("browser")},
                                    subject_evidence_id=evidence_id,
                                )
                            )
                    sources.append("browser_artifacts")
            finally:
                bro_con.close()

        # EVTX keyword and explicit network field matches
        ev_con = ro_connect(self.settings.evtx_database())
        if ev_con and scope["evtx_log_ids"]:
            try:
                indicator = ip_value or domain_value or url_value or ""
                like = "%" + escape_like(indicator) + "%"
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                rows = fetch_all(
                    ev_con,
                    f"SELECT e.*, l.case_id AS source_case_id, l.item_id AS source_item_id, l.evidence_id AS evidence_id FROM evtx_events e "
                    f"JOIN evtx_logs l ON l.log_id=e.log_id "
                    f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND l.status IN ('ready','partial') "
                    f"AND (e.event_data_json LIKE ? ESCAPE '\\' OR e.message LIKE ? ESCAPE '\\' OR e.search_text LIKE ? ESCAPE '\\') "
                    "ORDER BY COALESCE(e.timestamp_utc,'') DESC, e.id LIMIT 80",
                    (*in_clause(scope['evtx_log_ids'])[1], like, like, like),
                )
                methods.append("evtx_events network indicator")
                for row in rows:
                    data = json_loads(row.get("event_data_json"), {}) or {}
                    matched_key = None
                    if isinstance(data, dict):
                        for key, val in data.items():
                            key_cf = str(key).casefold()
                            sval = str(val or "").strip().casefold()
                            if not sval:
                                continue
                            if not any(
                                token in key_cf
                                for token in ("ip", "address", "url", "uri", "domain", "host", "dns", "query")
                            ):
                                continue
                            if ip_value and sval == ip_value.casefold():
                                matched_key = key
                                break
                            if domain_value and (sval == domain_value or sval.endswith("." + domain_value)):
                                matched_key = key
                                break
                            if url_value and sval == url_value.casefold():
                                matched_key = key
                                break
                    if matched_key:
                        cls = "strong_correlation"
                        reason = f"Indicator observed in explicit event field {matched_key}"
                        match_fields = {matched_key: data.get(matched_key), "indicator": indicator}
                        confidence = 0.75
                    else:
                        cls = "weak_correlation"
                        reason = "Indicator keyword observed in event fields"
                        match_fields = {"indicator": indicator, "channel": row.get("channel")}
                        confidence = 0.35
                    links.append(
                        self._link(
                            correlation_type="network",
                            classification=cls,
                            reason=reason,
                            matching_fields=match_fields,
                            confidence=confidence,
                            source_subsystem="event_logs",
                            artifact_type="evtx_event",
                            record_id=f"{row['log_id']}:{row['record_id']}",
                            evidence_id=row.get("evidence_id"),
                            case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                            timestamp=row.get("timestamp_utc"),
                            raw_timestamp=row.get("timestamp_raw") or row.get("timestamp_utc"),
                            title=str(row.get("summary") or row.get("provider_name") or f"Event {row.get('event_id')}"),
                            description=str(row.get("message") or "")[:300],
                            target_url=f"/event-logs/{row['log_id']}/events/{row['record_id']}",
                            provenance={"subsystem": "event_logs", "database": "evtx.db", "table": "evtx_events", "log_id": row.get("log_id"), "record_id": row.get("record_id")},
                            supporting=[f"evtx_events:{row['log_id']}:{row['record_id']}"],
                            limitations=["Event field/keyword matches are contextual; review timestamps and host context."],
                            metadata={"channel": row.get("channel"), "event_id": row.get("event_id"), "computer": row.get("computer")},
                            subject_evidence_id=evidence_id,
                        )
                    )
                sources.append("event_logs")
            finally:
                ev_con.close()

        # Triage strings keyword match
        tri_con = ro_connect(self.settings.triage_database())
        if tri_con and scope["disk_records"]:
            try:
                indicator = ip_value or domain_value or url_value or ""
                like = "%" + escape_like(indicator) + "%"
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                rows = fetch_all(
                    tri_con,
                    f"SELECT s.id,s.job_id,s.value,j.evidence_id,j.finished_at,j.created_at FROM triage_strings s "
                    f"JOIN triage_jobs j ON j.job_id=s.job_id WHERE j.evidence_id IN {ev_clause} "
                    f"AND j.status IN ('complete','completed','partial') AND s.value LIKE ? ESCAPE '\\' LIMIT 50",
                    (*ev_params, like),
                )
                if rows:
                    methods.append("triage_strings.value network indicator")
                for row in rows:
                    links.append(
                        self._link(
                            correlation_type="network",
                            classification="weak_correlation",
                            reason="Indicator string observed in static triage strings",
                            matching_fields={"value": str(row.get("value") or "")[:150], "indicator": indicator},
                            source_subsystem="triage",
                            artifact_type="triage_string",
                            record_id=row["id"],
                            evidence_id=row.get("evidence_id"),
                            case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                            timestamp=row.get("finished_at") or row.get("created_at"),
                            title=str(row.get("value") or "")[:120],
                            description=f"triage job {row.get('job_id')}",
                            target_url=f"/triage/jobs/{row['job_id']}",
                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_strings", "job_id": row.get("job_id")},
                            supporting=[f"triage_strings:{row['id']}"],
                            limitations=["String occurrence only; no connection or transfer is implied."],
                            subject_evidence_id=evidence_id,
                        )
                    )
                sources.append("triage")
            finally:
                tri_con.close()

        if not links:
            warnings.append(
                "No indexed network artifacts matched this indicator in the selected scope."
            )
        return self._finish(
            correlation_type="network",
            subject=subject,
            links=links,
            case_id=case_id,
            evidence_id=evidence_id,
            page=page,
            page_size=page_size,
            compact=compact,
            fields=fields,
            warnings=list(dict.fromkeys(warnings)),
            methods=methods,
            sources=sources,
        )

    # ------------------------------------------------------------------ user correlation
    def correlate_user(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        user: str | None = None,
        sid: str | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        user_value = str(user).strip() if user else None
        sid_value = str(sid).strip() if sid else None
        if user_value and not sid_value and user_value.upper().startswith("S-1-"):
            sid_value = user_value
            user_value = None
        if not user_value and not sid_value:
            raise DFIRError("provide user or sid", code="user_identifier_required")
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        subject = {
            "type": "user",
            "label": sid_value or user_value,
            "sid": sid_value,
            "user": user_value,
        }
        links: list[dict[str, Any]] = []
        methods: list[str] = []
        warnings: list[str] = []
        sources: list[str] = []

        # EVTX
        ev_con = ro_connect(self.settings.evtx_database())
        if ev_con and scope["evtx_log_ids"]:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                rows: list[dict[str, Any]] = []
                if sid_value:
                    rows.extend(
                        fetch_all(
                            ev_con,
                            f"SELECT e.*, l.case_id AS source_case_id, l.item_id AS source_item_id, l.evidence_id AS evidence_id FROM evtx_events e "
                            f"JOIN evtx_logs l ON l.log_id=e.log_id "
                            f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND l.status IN ('ready','partial') "
                            "AND e.user_sid=? COLLATE NOCASE ORDER BY COALESCE(e.timestamp_utc,'') DESC, e.id LIMIT 100",
                            (*in_clause(scope['evtx_log_ids'])[1], sid_value),
                        )
                    )
                    methods.append("evtx_events.user_sid")
                if user_value:
                    like = "%" + escape_like(user_value) + "%"
                    rows.extend(
                        fetch_all(
                            ev_con,
                            f"SELECT e.*, l.case_id AS source_case_id, l.item_id AS source_item_id, l.evidence_id AS evidence_id FROM evtx_events e "
                            f"JOIN evtx_logs l ON l.log_id=e.log_id "
                            f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND l.status IN ('ready','partial') "
                            "AND (e.event_data_json LIKE ? ESCAPE '\\' OR e.message LIKE ? ESCAPE '\\') "
                            "ORDER BY COALESCE(e.timestamp_utc,'') DESC, e.id LIMIT 100",
                            (*in_clause(scope['evtx_log_ids'])[1], like, like),
                        )
                    )
                    methods.append("evtx_events.event_data_json account fields")
                seen_events: set[str] = set()
                account_keys = {
                    "subjectusername",
                    "targetusername",
                    "username",
                    "accountname",
                    "user",
                    "userprincipalname",
                    "samaccountname",
                }
                for row in rows:
                    key = f"{row['log_id']}:{row['record_id']}"
                    if key in seen_events:
                        continue
                    seen_events.add(key)
                    data = json_loads(row.get("event_data_json"), {}) or {}
                    matched_fields: dict[str, Any] = {}
                    exact_account_match = False
                    if isinstance(data, dict):
                        for fkey, fval in data.items():
                            if str(fkey).casefold() in account_keys and _user_matches(fval, user_value):
                                matched_fields[fkey] = fval
                                exact_account_match = True
                    if sid_value and row.get("user_sid") and str(row["user_sid"]).casefold() == sid_value.casefold():
                        matched_fields["user_sid"] = row.get("user_sid")
                        exact_account_match = True
                    if exact_account_match:
                        cls = "direct_match"
                        reason = "Explicit account/SID field match in event log"
                        confidence = 0.85
                    elif user_value and user_value.casefold() in str(row.get("message") or "").casefold():
                        cls = "weak_correlation"
                        reason = "Username keyword observed in event message"
                        confidence = 0.35
                    else:
                        continue
                    links.append(
                        self._link(
                            correlation_type="user",
                            classification=cls,
                            reason=reason,
                            matching_fields=matched_fields or {"user": user_value, "sid": sid_value},
                            confidence=confidence,
                            source_subsystem="event_logs",
                            artifact_type="evtx_event",
                            record_id=key,
                            evidence_id=row.get("evidence_id"),
                            case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                            timestamp=row.get("timestamp_utc"),
                            raw_timestamp=row.get("timestamp_raw") or row.get("timestamp_utc"),
                            title=str(row.get("summary") or row.get("provider_name") or f"Event {row.get('event_id')}"),
                            description=str(row.get("message") or "")[:300],
                            target_url=f"/event-logs/{row['log_id']}/events/{row['record_id']}",
                            provenance={"subsystem": "event_logs", "database": "evtx.db", "table": "evtx_events", "log_id": row.get("log_id"), "record_id": row.get("record_id")},
                            supporting=[f"evtx_events:{key}"],
                            limitations=["Event account/SID attribution is scoped to the event's logon/session context; host and time should be reviewed."],
                            metadata={"channel": row.get("channel"), "event_id": row.get("event_id"), "computer": row.get("computer")},
                            subject_evidence_id=evidence_id,
                        )
                    )
                sources.append("event_logs")
            finally:
                ev_con.close()

        # ShellBags
        sb_con = ro_connect(self.settings.shellbag_database())
        if sb_con and scope["disk_records"]:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                rows: list[dict[str, Any]] = []
                if sid_value:
                    rows.extend(
                        fetch_all(
                            sb_con,
                            f"SELECT * FROM shellbag_nodes WHERE evidence_id IN {ev_clause} "
                            "AND user_sid=? COLLATE NOCASE ORDER BY COALESCE(key_last_write_utc,'') DESC LIMIT 100",
                            (*ev_params, sid_value),
                        )
                    )
                    methods.append("shellbag_nodes.user_sid")
                if user_value:
                    like = "%" + escape_like(user_value) + "%"
                    rows.extend(
                        fetch_all(
                            sb_con,
                            f"SELECT * FROM shellbag_nodes WHERE evidence_id IN {ev_clause} "
                            f"AND (path LIKE ? ESCAPE '\\' OR user_sid LIKE ? ESCAPE '\\') LIMIT 100",
                            (*ev_params, like, like),
                        )
                    )
                    methods.append("shellbag_nodes.path username")
                seen_nodes: set[int] = set()
                for row in rows:
                    nid = int(row.get("node_id"))
                    if nid in seen_nodes:
                        continue
                    seen_nodes.add(nid)
                    if sid_value and row.get("user_sid") and str(row["user_sid"]).casefold() == sid_value.casefold():
                        cls = "direct_match"
                        reason = "ShellBags user SID field matches"
                        confidence = 0.82
                        match_fields = {"user_sid": row.get("user_sid")}
                    elif user_value and _user_matches(
                        (str(row.get("path") or "").replace("\\", "/").split("/Users/")[-1].split("/")[0] if "/Users/" in str(row.get("path") or "") or "\\Users\\" in str(row.get("path") or "") else None),
                        user_value,
                    ):
                        cls = "strong_correlation"
                        reason = "User profile path segment in ShellBags folder path"
                        confidence = 0.68
                        match_fields = {"path": row.get("path"), "user": user_value}
                    elif user_value and user_value.casefold() in str(row.get("path") or "").casefold():
                        cls = "weak_correlation"
                        reason = "Username keyword in ShellBags path"
                        confidence = 0.35
                        match_fields = {"path": row.get("path"), "user": user_value}
                    else:
                        continue
                    links.append(
                        self._link(
                            correlation_type="user",
                            classification=cls,
                            reason=reason,
                            matching_fields=match_fields,
                            confidence=confidence,
                            source_subsystem="shellbags",
                            artifact_type="shellbag_node",
                            record_id=nid,
                            evidence_id=row.get("evidence_id"),
                            case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                            timestamp=row.get("key_last_write_utc"),
                            title=str(row.get("name") or ""),
                            description=str(row.get("path") or ""),
                            target_url=f"/shellbags/nodes/{nid}",
                            provenance={"subsystem": "shellbags", "database": "shellbags.db", "table": "shellbag_nodes", "user_sid": row.get("user_sid")},
                            supporting=[f"shellbag_nodes:{nid}"],
                            limitations=["ShellBags user SID/path attribution identifies the registry hive context, not proof of interactive logon at that time."],
                            subject_evidence_id=evidence_id,
                        )
                    )
                sources.append("shellbags")
            finally:
                sb_con.close()

        # Browser user activity
        bro_con = ro_connect(self.settings.browser_database())
        if bro_con and scope["disk_records"] and user_value:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                for table, time_col in (
                    ("browser_visits", "visit_time"),
                    ("browser_downloads", "start_time"),
                    ("browser_cache", "accessed_time"),
                ):
                    rows = fetch_all(
                        bro_con,
                        f"SELECT a.evidence_id AS evidence_id, v.artifact_id AS artifact_id, v.user AS user, "
                        f"COUNT(*) AS n, MIN(v.{time_col}) AS first_at, MAX(v.{time_col}) AS last_at "
                        f"FROM {table} v JOIN browser_artifacts a ON a.artifact_id=v.artifact_id "
                        f"WHERE a.evidence_id IN {ev_clause} AND a.status IN ('ready','partial') "
                        "AND v.user IS NOT NULL AND v.user != '' GROUP BY a.evidence_id, v.artifact_id, v.user LIMIT 500",
                        ev_params,
                    )
                    methods.append(f"{table}.user")
                    for row in rows:
                        if not _user_matches(row.get("user"), user_value):
                            continue
                        eid = row.get("evidence_id")
                        links.append(
                            self._link(
                                correlation_type="user",
                                classification="direct_match",
                                reason=f"Browser {table} user field matches",
                                matching_fields={"user": row.get("user"), "artifact_id": row.get("artifact_id")},
                                confidence=0.8,
                                source_subsystem="browser_artifacts",
                                artifact_type=f"{table}_user_activity",
                                record_id=f"{row.get('artifact_id')}:{row.get('user')}",
                                evidence_id=eid,
                                case_id=self._ev_case_id(scope, eid),
                                timestamp=row.get("last_at") or row.get("first_at"),
                                title=f"Browser user {row.get('user')}",
                                description=f"{row.get('n')} record(s) in {table}; first={row.get('first_at')} last={row.get('last_at')}",
                                target_url=f"/evidence/{eid}/browser",
                                provenance={"subsystem": "browser_artifacts", "database": "browser_artifacts.db", "table": table, "artifact_id": row.get("artifact_id")},
                                supporting=[f"{table}:{row.get('artifact_id')}:{row.get('user')}"],
                                limitations=["Browser profile user labels reflect profile ownership/OS account mapping recorded in artifacts."],
                                metadata={"records": int(row.get("n") or 0), "first_seen": row.get("first_at"), "last_seen": row.get("last_at")},
                                subject_evidence_id=evidence_id,
                            )
                        )
                sources.append("browser_artifacts")
            finally:
                bro_con.close()

        # Registry hive owners / SID in hive path
        reg_con = ro_connect(self.settings.registry_database())
        if reg_con and scope["disk_records"]:
            try:
                ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
                ev_clause, ev_params = in_clause(ev_ids)
                rows = fetch_all(
                    reg_con,
                    f"SELECT hive_id,evidence_id,path,name,hive_type,owner,finished_at FROM registry_hives "
                    f"WHERE evidence_id IN {ev_clause} AND state IN ('ready','partial') LIMIT 500",
                    ev_params,
                )
                for row in rows:
                    owner_match = user_value and _user_matches(row.get("owner"), user_value)
                    sid_path = sid_value and sid_value.casefold() in str(row.get("path") or "").casefold()
                    if owner_match or sid_path:
                        match_fields = {}
                        if owner_match:
                            match_fields["owner"] = row.get("owner")
                        if sid_path:
                            match_fields["hive_path"] = row.get("path")
                        links.append(
                            self._link(
                                correlation_type="user",
                                classification="direct_match" if owner_match else "strong_correlation",
                                reason="Registry hive owner matches user" if owner_match else "User SID observed in registry hive path",
                                matching_fields=match_fields,
                                confidence=0.82 if owner_match else 0.68,
                                source_subsystem="registry",
                                artifact_type="registry_hive",
                                record_id=row.get("hive_id"),
                                evidence_id=row.get("evidence_id"),
                                case_id=row.get("source_case_id") or self._ev_case_id(scope, row.get("evidence_id")),
                                timestamp=row.get("finished_at"),
                                title=str(row.get("name") or ""),
                                description=str(row.get("path") or ""),
                                target_url=f"/registry/hives/{row.get('hive_id')}",
                                provenance={"subsystem": "registry", "database": "registry.db", "table": "registry_hives"},
                                supporting=[f"registry_hives:{row.get('hive_id')}"],
                                limitations=["Hive path/owner identifies a registry profile context; it does not establish interactive logon."],
                                subject_evidence_id=evidence_id,
                            )
                        )
                if rows:
                    methods.append("registry_hives.owner/path")
                    sources.append("registry")
            finally:
                reg_con.close()

        # Filesystem user profile paths
        fs_con = ro_connect(self.settings.index_database())
        if fs_con and scope["disk_records"] and (user_value or sid_value):
            try:
                for ev in scope["disk_records"]:
                    eid = ev.evidence_id
                    row = fetch_one(
                        fs_con,
                        "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                        (eid,),
                    )
                    if not row or not row.get("scan_id"):
                        continue
                    if normalize_status("stale" if row.get("stale") else row.get("status")) not in {"completed", "partial"}:
                        continue
                    if user_value:
                        like = "%" + "\\\\" + escape_like(user_value) + "%"
                        like_fwd = "%/" + escape_like(user_value) + "%"
                        rows = fetch_all(
                            fs_con,
                            "SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                            "AND (full_path LIKE ? ESCAPE '\\' OR full_path LIKE ? ESCAPE '\\') LIMIT 100",
                            (eid, row["scan_id"], like, like_fwd),
                        )
                        methods.append("filesystem_entries.full_path user profile")
                        for entry in rows:
                            profile_match = False
                            norm = str(entry.get("full_path") or "").replace("/", "\\").lower()
                            marker = "\\users\\" + user_value.casefold()
                            if marker in norm:
                                profile_match = True
                            if not profile_match:
                                continue
                            links.append(
                                self._link(
                                    correlation_type="user",
                                    classification="strong_correlation",
                                    reason="User profile path observed in filesystem index",
                                    matching_fields={"full_path": entry.get("full_path"), "user": user_value},
                                    confidence=0.68,
                                    source_subsystem="filesystem",
                                    artifact_type="filesystem_entry",
                                    record_id=entry["id"],
                                    evidence_id=eid,
                                    case_id=self._ev_case_id(scope, eid),
                                    timestamp=entry.get("modified_time"),
                                    title=str(entry.get("basename") or ""),
                                    description=str(entry.get("full_path") or ""),
                                    target_url=f"/evidence/{eid}/entry/{entry['id']}",
                                    provenance={"subsystem": "filesystem", "database": "filesystem.db", "table": "filesystem_entries", "scan_id": row["scan_id"]},
                                    supporting=[f"filesystem_entries:{entry['id']}"],
                                    limitations=["A profile path containing the username demonstrates profile directory contents, not interactive user activity."],
                                    subject_evidence_id=evidence_id,
                                )
                            )
                    elif sid_value:
                        break
                if user_value:
                    sources.append("filesystem")
            finally:
                fs_con.close()

        # PCAP credentials username (secret always redacted)
        captures = self._pcap_sources(scope)
        if captures and user_value:
            pcap_con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
            if pcap_con:
                try:
                    for cap in captures:
                        if not self._pcap_indexed(pcap_con, cap["path"]):
                            continue
                        rows = fetch_all(
                            pcap_con,
                            "SELECT path,ordinal,protocol,method,username,confidence,session_id,packet FROM artifact_credentials "
                            "WHERE path=? AND username=? COLLATE NOCASE LIMIT 100",
                            (cap["path"], user_value),
                        )
                        methods.append("artifact_credentials.username")
                        for row in rows:
                            links.append(
                                self._link(
                                    correlation_type="user",
                                    classification="direct_match",
                                    reason="Cleartext protocol credential username matches",
                                    matching_fields={"username": row.get("username"), "protocol": row.get("protocol"), "method": row.get("method")},
                                    confidence=0.85,
                                    source_subsystem="pcap",
                                    artifact_type="pcap_credential",
                                    record_id=f"{cap['item_id']}:{row.get('ordinal')}",
                                    evidence_id=None,
                                    case_id=cap["case_id"],
                                    timestamp=None,
                                    title=f"{row.get('protocol')} credential for {row.get('username')}",
                                    description="Cleartext credential metadata; secret is always redacted in correlation results",
                                    target_url=f"/cases/{cap['case_id']}/files/{cap['item_id']}/analyze",
                                    provenance={"subsystem": "pcap", "database": "pcap.db", "table": "artifact_credentials", "case_id": cap["case_id"], "item_id": cap["item_id"]},
                                    supporting=[f"artifact_credentials:{row.get('ordinal')}"],
                                    limitations=["Credential username observation does not identify a real user account or successful login; secret is intentionally omitted."],
                                    metadata={"protocol": row.get("protocol"), "method": row.get("method"), "session_id": row.get("session_id"), "packet": row.get("packet")},
                                )
                            )
                    sources.append("pcap")
                finally:
                    pcap_con.close()

        # Memory processes mentioning the user
        mem_con = ro_connect(self.settings.memory_database())
        if mem_con and scope["memory_records"] and user_value:
            try:
                for ev in scope["memory_records"]:
                    eid = ev.evidence_id
                    mscope = self._effective_memory_scope(mem_con, eid)
                    if not mscope:
                        continue
                    exec_clause, exec_params = in_clause(mscope["execution_ids"])
                    like = "%" + escape_like(user_value) + "%"
                    rows = fetch_all(
                        mem_con,
                        "SELECT * FROM memory_processes WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} "
                        "AND (cmdline LIKE ? ESCAPE '\\' OR search_text LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\') LIMIT 50",
                        (eid, *exec_params, like, like, like),
                    )
                    if rows:
                        methods.append("memory_processes username keyword")
                    for row in rows:
                        links.append(
                            self._link(
                                correlation_type="user",
                                classification="weak_correlation",
                                reason="Username keyword observed in memory process path/cmdline",
                                matching_fields={"user": user_value, "pid": row.get("pid"), "image_name": row.get("image_name")},
                                confidence=0.35,
                                source_subsystem="memory",
                                artifact_type="memory_process",
                                record_id=row.get("process_key") or row.get("id"),
                                evidence_id=eid,
                                case_id=self._ev_case_id(scope, eid),
                                timestamp=row.get("create_time"),
                                title=str(row.get("image_name") or ""),
                                description=str(row.get("cmdline") or row.get("path") or "")[:300],
                                target_url=f"/evidence/{eid}",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_processes",
                                    "job_id": row.get("job_id") or mscope["job"]["job_id"],
                                    "job_ids": mscope["job_ids"],
                                    "execution_id": row.get("execution_id"),
                                    "effective_analysis": True,
                                },
                                supporting=[f"memory_process:{row.get('process_key')}"],
                                limitations=["Username substring in process command line is not a verified security principal identity."],
                                subject_evidence_id=evidence_id,
                            )
                        )
                sources.append("memory")
            finally:
                mem_con.close()

        if not links:
            warnings.append(
                "No indexed user/SID activity matched in the selected scope; ensure relevant artifacts are indexed."
            )
        return self._finish(
            correlation_type="user",
            subject=subject,
            links=links,
            case_id=case_id,
            evidence_id=evidence_id,
            page=page,
            page_size=page_size,
            compact=compact,
            fields=fields,
            warnings=list(dict.fromkeys(warnings)),
            methods=methods,
            sources=sources,
        )

    # ------------------------------------------------------------------ related artifacts / generic entity
    def get_related_artifacts(
        self,
        evidence_id: str,
        entry_id: int,
        *,
        limit: int = 100,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=None, evidence_id=evidence_id)
        subject = self._build_file_subject(
            scope,
            evidence_id=evidence_id,
            entry_id=int(entry_id),
            path=None,
            filename=None,
            hash_value=None,
        )
        methods: list[str] = []
        links: list[dict[str, Any]] = []
        warnings: list[str] = []
        existing_sources: dict[str, Any] = {}
        legacy_items: list[dict[str, Any]] = []
        try:
            legacy = self.services.investigation.related(evidence_id, int(entry_id), limit=min(200, max(1, int(limit))))
            existing_sources = legacy.get("sources") or {}
            for item in legacy.get("items") or []:
                cls_map = {
                    "exact_hash": "direct_match",
                    "exact_normalized_path": "strong_correlation",
                    "download_target": "strong_correlation",
                    "service_image_path": "strong_correlation",
                    "filename_only": "weak_correlation",
                }
                rel_type = item.get("relationship_type")
                cls = cls_map.get(rel_type, "weak_correlation")
                source_type = item.get("source_type") or "unknown"
                subsystem = {
                    "filesystem": "filesystem",
                    "browser": "browser_artifacts",
                    "amcache": "registry",
                    "evtx": "event_logs",
                }.get(source_type, source_type)
                links.append(
                    self._link(
                        correlation_type="file",
                        classification=cls,
                        reason=f"Legacy same-evidence related artifact ({rel_type})",
                        matching_fields={"match_value": item.get("match_value"), "relationship_type": rel_type},
                        confidence=0.9 if cls == "direct_match" else 0.7 if cls == "strong_correlation" else 0.35,
                        is_hash=rel_type == "exact_hash",
                        source_subsystem=subsystem,
                        artifact_type=f"{source_type}_record",
                        record_id=item.get("source_record_id"),
                        evidence_id=evidence_id,
                        case_id=self._ev_case_id(scope, evidence_id),
                        timestamp=item.get("timestamp_utc"),
                        title=str(item.get("title") or ""),
                        description=str(item.get("match_value") or ""),
                        target_url=str(item.get("target_url") or ""),
                        provenance={"subsystem": subsystem, "source": "InvestigationService.related", "legacy_relationship_type": rel_type},
                        supporting=[f"{source_type}:{item.get('source_record_id')}"],
                        limitations=list(item.get("limitations") or []) + [
                            "Legacy same-evidence correlation may rely on filename-only matching; review the relationship type."
                        ] if rel_type == "filename_only" else ["Same-evidence heuristic relationship; verify supporting records."],
                        metadata={"match_value": item.get("match_value"), "relationship_type": rel_type},
                        subject_evidence_id=evidence_id,
                    )
                )
                legacy_items.append(item)
            methods.append("InvestigationService.related (same-evidence)")
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"Legacy related-artifact lookup unavailable: {str(exc)[:200]}")
        links.extend(self._links_filesystem(scope, subject, methods))
        links.extend(self._links_triage(scope, subject, methods))
        links.extend(self._links_amcache_file(scope, subject, methods))
        links.extend(self._links_evtx_file(scope, subject, methods))
        links.extend(self._links_registry_file(scope, subject, methods))
        links.extend(self._links_shellbags_file(scope, subject, methods))
        links.extend(self._links_browser_file(scope, subject, methods))
        links.extend(self._links_memory_file(scope, subject, methods))
        links.extend(self._links_pcap_file(scope, subject, methods))
        links.extend(self._links_recycle_file(scope, subject, methods))
        if not subject.get("hashes"):
            warnings.append(
                "No stored hashes were available for this entry; hash-based relationships are limited to triage jobs if present."
            )
        payload = self._finish(
            correlation_type="file",
            subject=subject,
            links=links,
            case_id=self._ev_case_id(scope, evidence_id),
            evidence_id=evidence_id,
            page=1,
            page_size=max(1, min(500, int(limit or 100))),
            compact=compact,
            fields=fields,
            warnings=list(dict.fromkeys(warnings)),
            methods=methods,
            sources=[
                "filesystem",
                "triage",
                "registry",
                "event_logs",
                "shellbags",
                "browser_artifacts",
                "memory",
                "pcap",
                "recycle_bin",
            ],
        )
        payload["data"]["legacy_sources"] = existing_sources
        payload["data"]["legacy_item_count"] = len(legacy_items)
        payload["data"]["subject_path"] = subject.get("path")
        payload["summary"] = (
            f"{payload['data']['counts']['total']} related artifact(s) for entry {entry_id} "
            f"({subject.get('path') or subject.get('filename') or 'unknown path'})."
        )
        return payload

    def get_entity_relationships(
        self,
        entity_type: str,
        value: str | None = None,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        entry_id: int | None = None,
        pid: int | None = None,
        process_key: str | None = None,
        port: int | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        etype = str(entity_type or "").strip().lower().replace("-", "_")
        raw = str(value).strip() if value is not None else None
        if etype in {"file", "filesystem_entry", "path"}:
            if entry_id is not None and evidence_id:
                payload = self.correlate_file(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    entry_id=int(entry_id),
                    page=page,
                    page_size=page_size,
                    compact=compact,
                    fields=fields,
                )
            else:
                looks_path = bool(raw and ("\\" in raw or "/" in raw))
                payload = self.correlate_file(
                    evidence_id=evidence_id,
                    case_id=case_id,
                    path=raw if looks_path else None,
                    filename=None if looks_path else raw,
                    page=page,
                    page_size=page_size,
                    compact=compact,
                    fields=fields,
                )
            payload["data"]["entity"] = {"type": "file", "value": raw, "entry_id": entry_id}
            return payload
        if etype in {"hash", "file_hash", "sha256", "sha1", "md5"}:
            if not raw:
                raise DFIRError("value is required for hash entity", code="entity_value_required")
            payload = self.correlate_hash(
                raw,
                case_id=case_id,
                evidence_id=evidence_id,
                page=page,
                page_size=page_size,
                compact=compact,
                fields=fields,
            )
            payload["data"]["entity"] = {"type": "hash", "value": raw}
            return payload
        if etype in {"process", "pid"}:
            if not raw and pid is None and not process_key:
                raise DFIRError(
                    "value, pid, or process_key is required for process entity",
                    code="entity_value_required",
                )
            subject_pid = pid
            subject_key = process_key
            subject_name = raw
            if raw:
                if raw.isdigit() and pid is None:
                    subject_pid = int(raw)
                    subject_name = None
                elif ":" in raw or raw.lower().startswith("0x"):
                    subject_key = raw
                    subject_name = None
            payload = self.correlate_process(
                evidence_id=evidence_id,
                case_id=case_id,
                process_key=subject_key,
                pid=subject_pid,
                name=subject_name,
                page=page,
                page_size=page_size,
                compact=compact,
                fields=fields,
            )
            payload["data"]["entity"] = {
                "type": "process",
                "value": raw,
                "pid": subject_pid,
                "process_key": subject_key,
            }
            return payload
        if etype in {"network", "ip", "ip_address", "domain", "url"}:
            if not raw:
                raise DFIRError("value is required for network entity", code="entity_value_required")
            indicator_type = etype
            kwargs: dict[str, Any] = {}
            if indicator_type == "ip" or indicator_type == "ip_address":
                kwargs["ip"] = raw
            elif indicator_type == "domain":
                kwargs["domain"] = raw
            elif indicator_type == "url":
                kwargs["url"] = raw
            else:
                if "://" in raw:
                    kwargs["url"] = raw
                elif raw.lower().startswith("http"):
                    kwargs["url"] = raw
                else:
                    try:
                        ipaddress.ip_address(raw)
                        kwargs["ip"] = raw
                    except ValueError:
                        kwargs["domain"] = raw
            payload = self.correlate_network(
                case_id=case_id,
                evidence_id=evidence_id,
                port=port,
                page=page,
                page_size=page_size,
                compact=compact,
                fields=fields,
                **kwargs,
            )
            payload["data"]["entity"] = {"type": "network", "value": raw, **kwargs}
            return payload
        if etype in {"user", "username", "sid", "account"}:
            if not raw:
                raise DFIRError("value is required for user entity", code="entity_value_required")
            kwargs = {"sid": raw} if raw.upper().startswith("S-1-") else {"user": raw}
            payload = self.correlate_user(
                case_id=case_id,
                evidence_id=evidence_id,
                page=page,
                page_size=page_size,
                compact=compact,
                fields=fields,
                **kwargs,
            )
            payload["data"]["entity"] = {"type": "user", "value": raw}
            return payload
        raise DFIRError(
            f"unsupported entity_type: {entity_type}",
            code="invalid_entity_type",
            details={"allowed": ["file", "hash", "process", "network", "ip", "domain", "url", "user", "sid"]},
        )
