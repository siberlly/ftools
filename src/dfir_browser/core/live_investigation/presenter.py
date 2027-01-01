"""Workspace view registry, live data resolvers and bounded presentation builders."""
from __future__ import annotations

import dataclasses
import hashlib
import json
from typing import Any

from ..errors import DFIRError
from ..index_models import DeletedFilesQuery, FileSearchQuery
from ..platform.common import normalize_status
from .events import bound_payload, bound_text, clean_value, compact_arguments
from .models import (
    ARTIFACT_KINDS,
    CONFIDENCES,
    PRESENTATION_MODES,
    SEVERITIES,
    ArtifactRef,
    HighlightFindingRequest,
    PublishReportRequest,
    PublishUpdateRequest,
    ShowArtifactRequest,
    ShowChartRequest,
    ShowFileRequest,
    ShowGraphRequest,
    ShowTableRequest,
    ShowTimelineRequest,
    model_to_dict,
)

MAX_LIVE_PAGE_SIZE = 100
MAX_LIVE_ROWS = 100
MAX_COLUMNS = 30
MAX_INLINE_GRAPH_NODES = 80
MAX_INLINE_GRAPH_EDGES = 200
MAX_CHART_POINTS = 60
MAX_REPORT_SECTIONS = 30

VIEW_REGISTRY: dict[str, dict[str, Any]] = {
    "case.overview": {
        "label": "Case overview",
        "description": "Case metadata, evidence inventory and analysis readiness.",
        "default_type": "summary_cards",
        "evidence_kind": None,
        "filters": [],
    },
    "filesystem.browse": {
        "label": "Filesystem browse",
        "description": "Browse filesystem index directory children.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["parent_id", "include_deleted", "directories_only", "q"],
    },
    "filesystem.search": {
        "label": "Filesystem search",
        "description": "Search indexed filesystem entries by filename/path.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["q", "exact", "extension", "deleted_only", "entry_type"],
    },
    "filesystem.deleted": {
        "label": "Filesystem deleted",
        "description": "List deleted/unallocated filesystem entries.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["q", "extension", "include_directories"],
    },
    "registry.explorer": {
        "label": "Registry explorer",
        "description": "Registry hives, subkeys, key values or registry search hits.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["hive_id", "key_id", "q", "query"],
    },
    "evtx.events": {
        "label": "Event Logs",
        "description": "Query indexed Windows Event Log events.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["log_ids", "channels", "event_ids", "q", "time_from", "time_to", "user_sid", "computer"],
    },
    "shellbags.explorer": {
        "label": "ShellBags explorer",
        "description": "ShellBags folder tree, devices and search.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["q", "hive_id", "parent_id", "user_sid", "device_id"],
    },
    "browser.history": {
        "label": "Browser history",
        "description": "Indexed browser history visits.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["q", "domain", "time_from", "time_to"],
    },
    "browser.downloads": {
        "label": "Browser downloads",
        "description": "Indexed browser download records.",
        "default_type": "table",
        "evidence_kind": "disk",
        "filters": ["q", "domain", "extension", "executable_only", "time_from", "time_to"],
    },
    "memory.processes": {
        "label": "Memory processes",
        "description": "Memory analysis process list (pslist/psscan/pstree) from the effective analysis.",
        "default_type": "table",
        "evidence_kind": "memory",
        "filters": [
            "pids",
            "pid",
            "process_name",
            "process_names",
            "q",
            "time_from",
            "time_to",
            "exited",
            "preset",
            "sort",
            "sort_dir",
            "job_id",
        ],
        "business_columns": ["pid", "image_name", "ppid", "create_time", "exit_time", "cmdline", "path"],
        "technical_columns": ["process_key", "offset", "plugin_id", "job_id", "execution_id", "search_text"],
    },
    "memory.process_tree": {
        "label": "Memory process tree",
        "description": "Parent-child process tree from the effective memory analysis.",
        "default_type": "process_tree",
        "evidence_kind": "memory",
        "filters": ["job_id"],
    },
    "memory.network": {
        "label": "Memory network connections",
        "description": "Memory netscan connections with address scopes and filter presets.",
        "default_type": "table",
        "evidence_kind": "memory",
        "filters": [
            "pids",
            "pid",
            "owners",
            "owner",
            "protocols",
            "proto",
            "states",
            "state",
            "excluded_states",
            "local_addr",
            "foreign_addr",
            "local_port",
            "foreign_port",
            "time_from",
            "time_to",
            "address_scope",
            "local_address_scope",
            "preset",
            "q",
            "sort",
            "sort_dir",
            "job_id",
        ],
        "business_columns": [
            "proto",
            "local_addr",
            "local_port",
            "foreign_addr",
            "foreign_port",
            "state",
            "pid",
            "owner",
            "remote_address_scope",
        ],
        "technical_columns": ["offset", "local_scope", "foreign_scope", "plugin_id", "job_id", "execution_id"],
    },
    "memory.dlls": {
        "label": "Memory DLLs",
        "description": "Memory dlllist records.",
        "default_type": "table",
        "evidence_kind": "memory",
        "filters": ["pid", "pids", "q", "job_id"],
        "business_columns": ["pid", "process", "name", "base", "size", "path"],
        "technical_columns": ["load_count", "load_time", "plugin_id", "job_id", "execution_id"],
    },
    "memory.regions": {
        "label": "Memory regions",
        "description": "Memory VAD/malfind regions with business columns and hex preview.",
        "default_type": "table",
        "evidence_kind": "memory",
        "filters": ["pid", "pids", "q", "plugin_id", "job_id"],
        "business_columns": ["pid", "process", "start_vpn", "end_vpn", "protection", "file", "notes", "hex_preview"],
        "technical_columns": ["tag", "commit_charge", "private_memory", "hexdump", "disasm", "plugin_id", "job_id", "execution_id"],
    },
    "pcap.hosts": {
        "label": "PCAP hosts",
        "description": "PCAP host inventory.",
        "default_type": "table",
        "evidence_kind": "pcap",
        "filters": ["q", "item_id"],
    },
    "pcap.flows": {
        "label": "PCAP flows",
        "description": "PCAP TCP/UDP session inventory.",
        "default_type": "table",
        "evidence_kind": "pcap",
        "filters": ["q", "protocol", "address", "port", "item_id"],
    },
    "pcap.dns": {
        "label": "PCAP DNS",
        "description": "PCAP DNS queries and answers.",
        "default_type": "table",
        "evidence_kind": "pcap",
        "filters": ["qname", "qtype", "response", "transport", "item_id"],
    },
    "pcap.http": {
        "label": "PCAP HTTP objects",
        "description": "PCAP reconstructed unencrypted HTTP objects.",
        "default_type": "table",
        "evidence_kind": "pcap",
        "filters": ["q", "kind", "item_id"],
    },
    "timeline.events": {
        "label": "Unified timeline",
        "description": "Cross-source normalized investigation timeline.",
        "default_type": "timeline",
        "evidence_kind": None,
        "filters": ["time_from", "time_to", "source", "kind", "entity", "host", "keyword", "path", "hash_value", "timestamp_basis"],
    },
    "investigation.findings": {
        "label": "Investigation findings",
        "description": "Aggregated forensic findings for the case/evidence scope.",
        "default_type": "findings_list",
        "evidence_kind": None,
        "filters": ["severity", "category", "source", "query"],
    },
}


def _to_dict(value: Any) -> Any:
    if value is None:
        return None
    if isinstance(value, dict):
        return value
    if hasattr(value, "to_dict"):
        try:
            return value.to_dict()
        except Exception:  # noqa: BLE001
            pass
    if dataclasses.is_dataclass(value):
        try:
            return dataclasses.asdict(value)
        except Exception:  # noqa: BLE001
            pass
    if hasattr(value, "model_dump"):
        try:
            return value.model_dump(mode="json")
        except Exception:  # noqa: BLE001
            pass
    return value


def _bool_filter(filters: dict[str, Any], key: str, default: bool = False) -> bool:
    value = filters.get(key, default)
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in {"1", "true", "yes", "on"}
    return bool(value)


def _int_filter(filters: dict[str, Any], key: str, default: int | None = None) -> int | None:
    value = filters.get(key, default)
    if value is None or value == "":
        return None
    try:
        return int(value)
    except (TypeError, ValueError) as exc:
        raise DFIRError(f"filter {key} must be an integer", code="invalid_filter") from exc


def _bounded_page(page: Any, page_size: Any) -> tuple[int, int]:
    try:
        page_number = max(1, int(page or 1))
    except (TypeError, ValueError) as exc:
        raise DFIRError("page must be an integer", code="invalid_pagination") from exc
    try:
        size = max(1, min(MAX_LIVE_PAGE_SIZE, int(page_size or 50)))
    except (TypeError, ValueError) as exc:
        raise DFIRError("page_size must be an integer", code="invalid_pagination") from exc
    return page_number, size


def _pagination(total: int, page: int, page_size: int, has_more: bool | None = None) -> dict[str, Any]:
    pages = max(1, (int(total) + int(page_size) - 1) // int(page_size))
    more = (int(page) < pages) if has_more is None else bool(has_more)
    return {
        "page": int(page),
        "page_size": int(page_size),
        "total": int(total),
        "pages": pages,
        "has_more": more,
    }


class WorkspacePresenter:
    def __init__(self, service) -> None:
        self.service = service
        self.services = service.services
        self.settings = service.settings
        self.platform = getattr(self.services, "platform", None)

    # ------------------------------------------------------------------ registry/validation
    @staticmethod
    def list_views() -> list[dict[str, Any]]:
        return [
            {
                "view": view,
                "label": meta["label"],
                "description": meta["description"],
                "default_presentation_type": meta["default_type"],
                "evidence_kind": meta["evidence_kind"],
                "filters": meta["filters"],
            }
            for view, meta in VIEW_REGISTRY.items()
        ]

    def validate_view(self, view: Any) -> str:
        key = str(view or "").strip()
        if key not in VIEW_REGISTRY:
            raise DFIRError(
                f"unknown workspace view: {view}",
                code="invalid_view",
                details={"allowed": list(VIEW_REGISTRY)},
            )
        return key

    def _session_evidence(self, session: dict[str, Any]) -> list[Any]:
        case_id = session["case_id"]
        records = []
        for ev in self.services.evidence.list():
            if getattr(ev, "case_id", "case01") != case_id:
                continue
            scope_ids = session.get("evidence_ids") or []
            if ev.evidence_id not in scope_ids:
                continue
            records.append(ev)
        return records

    def validate_evidence(self, session: dict[str, Any], evidence_id: str | None) -> Any | None:
        if evidence_id is None:
            return None
        try:
            record = self.services.evidence.get(evidence_id)
        except Exception as exc:  # noqa: BLE001
            raise DFIRError(
                f"evidence not found: {evidence_id}",
                code="evidence_not_found",
                details={"evidence_id": evidence_id},
            ) from exc
        if getattr(record, "case_id", "case01") != session["case_id"]:
            raise DFIRError(
                "evidence does not belong to the session case",
                code="evidence_outside_session_scope",
                details={"evidence_id": evidence_id, "case_id": session["case_id"]},
            )
        scope_ids = session.get("evidence_ids") or []
        if evidence_id not in scope_ids:
            raise DFIRError(
                "evidence is outside the session evidence scope",
                code="evidence_outside_session_scope",
                details={"evidence_id": evidence_id, "session_id": session["session_id"]},
            )
        return record

    def _select_evidence(
        self,
        session: dict[str, Any],
        evidence_id: str | None,
        *,
        kind: str | None = None,
    ) -> tuple[Any | None, list[str]]:
        records = self._session_evidence(session)
        warnings: list[str] = []
        if evidence_id:
            record = self.validate_evidence(session, evidence_id)
            if kind == "memory" and getattr(record, "evidence_kind", "disk") != "memory":
                raise DFIRError(
                    "view requires memory dump evidence",
                    code="evidence_kind_mismatch",
                    details={"evidence_id": evidence_id, "required": kind},
                )
            if kind == "disk" and getattr(record, "evidence_kind", "disk") == "memory":
                raise DFIRError(
                    "view requires disk evidence",
                    code="evidence_kind_mismatch",
                    details={"evidence_id": evidence_id, "required": kind},
                )
            if kind == "pcap":
                return record, warnings
            return record, warnings
        candidates = []
        for record in records:
            is_memory = getattr(record, "evidence_kind", "disk") == "memory"
            if kind == "memory" and not is_memory:
                continue
            if kind == "disk" and is_memory:
                continue
            candidates.append(record)
        if kind == "pcap":
            return None, warnings
        if not candidates:
            if kind == "memory":
                warnings.append("No analyzed memory dump evidence is in the session evidence scope.")
            elif kind == "disk":
                warnings.append("No disk evidence is in the session evidence scope.")
            else:
                warnings.append("No evidence is in the session evidence scope.")
            return None, warnings
        if len(candidates) > 1:
            raise DFIRError(
                "multiple compatible evidence items are in scope; provide evidence_id",
                code="evidence_id_required",
                details={"available": [c.evidence_id for c in candidates]},
            )
        return candidates[0], warnings

    def _require_evidence(
        self, session: dict[str, Any], evidence_id: str | None, *, kind: str | None = None
    ) -> tuple[Any | None, list[str]]:
        return self._select_evidence(session, evidence_id, kind=kind)

    def _pcap_source(
        self, session: dict[str, Any], evidence_id: str | None, filters: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, list[str]]:
        warnings: list[str] = []
        case_id = session["case_id"]
        item_id = filters.get("item_id")
        if item_id:
            self.services.cases.get(case_id)
            path, manifest = self.services.cases.file_for_download(case_id, str(item_id))
            if not self._is_pcap_file(path):
                raise DFIRError(
                    "case file is not a PCAP/PCAPNG capture",
                    code="pcap_file_invalid",
                    details={"case_id": case_id, "item_id": item_id},
                )
            return {
                "path": path,
                "case_id": case_id,
                "item_id": str(item_id),
                "filename": manifest.get("name"),
                "source": "case_file",
            }, warnings
        if evidence_id:
            record = self.validate_evidence(session, evidence_id)
            entry_id = filters.get("entry_id")
            if entry_id is None:
                raise DFIRError(
                    "pcap view on evidence requires filters.entry_id",
                    code="pcap_entry_required",
                )
            path, entry = self.services.preview.pcap_path(record, int(entry_id))
            return {
                "path": path,
                "case_id": case_id,
                "evidence_id": record.evidence_id,
                "entry_id": int(entry_id),
                "filename": entry.basename,
                "source": "evidence_entry",
            }, warnings
        pcap_files = []
        try:
            for manifest in self.services.cases.list_files(case_id):
                try:
                    path, _ = self.services.cases.file_for_download(case_id, manifest["id"])
                except Exception:  # noqa: BLE001
                    continue
                if self._is_pcap_file(path):
                    pcap_files.append((manifest, path))
        except Exception:  # noqa: BLE001
            pcap_files = []
        if not pcap_files:
            warnings.append("No PCAP/PCAPNG case file is available in this case.")
            return None, warnings
        if len(pcap_files) > 1:
            raise DFIRError(
                "multiple PCAP captures are attached to the case; provide filters.item_id",
                code="pcap_source_required",
                details={"available_item_ids": [m["id"] for m, _ in pcap_files]},
            )
        manifest, path = pcap_files[0]
        return {
            "path": path,
            "case_id": case_id,
            "item_id": manifest["id"],
            "filename": manifest.get("name"),
            "source": "case_file",
        }, warnings

    @staticmethod
    def _is_pcap_file(path) -> bool:
        try:
            from ..platform.common import classify_pcap

            return classify_pcap(path)
        except Exception:  # noqa: BLE001
            return False

    # ------------------------------------------------------------------ view resolution

    def resolve_view(
        self,
        session: dict[str, Any],
        view: str,
        *,
        evidence_id: str | None = None,
        filters: dict[str, Any] | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        view = self.validate_view(view)
        filters = dict(filters or {})
        page, page_size = _bounded_page(page, page_size)
        handler = getattr(self, "_resolve_" + view.replace(".", "_"), None)
        if handler is None:
            raise DFIRError(f"view is not implemented: {view}", code="invalid_view")
        if evidence_id is None and filters.get("evidence_id"):
            evidence_id = str(filters["evidence_id"]).strip() or None
        resolved = handler(
            session,
            evidence_id=evidence_id,
            filters=filters,
            page=page,
            page_size=page_size,
        )
        resolved.setdefault("view", view)
        resolved.setdefault("presentation_type", VIEW_REGISTRY[view]["default_type"])
        resolved.setdefault("warnings", [])
        resolved.setdefault("completeness", "complete" if not resolved["warnings"] else "partial")
        resolved.setdefault("provenance", {"source": "forensic stores", "read_only": True})
        resolved["data_source"] = {
            "kind": "view",
            "view": view,
            "evidence_id": evidence_id,
            "filters": clean_value(filters, max_str=300, max_items=30, max_keys=40),
            "page": page,
            "page_size": page_size,
        }
        return resolved

    def _resolve_case_overview(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        warnings: list[str] = []
        data: dict[str, Any] = {}
        if self.platform is not None:
            try:
                info = self.platform.case_inspect(session["case_id"])
                data = info.get("data", {})
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"case overview unavailable: {exc}")
        evidence_items = data.get("evidence", []) or []
        rows = []
        for item in evidence_items:
            row = dict(item)
            if row.get("source_type") == "case_attachment" or row.get("evidence_type") == "case_attachment":
                row["target_url"] = (
                    f"/cases/{session['case_id']}/files/{row.get('item_id')}/preview"
                )
            else:
                row["target_url"] = f"/evidence/{row.get('evidence_id') or row.get('id')}"
            rows.append(row)
        cards = [
            {"label": "Total evidence", "value": len(rows)},
            {"label": "Disk images", "value": sum(1 for r in rows if r.get("evidence_type") == "disk_image")},
            {"label": "Memory dumps", "value": sum(1 for r in rows if r.get("evidence_type") == "memory_dump")},
            {"label": "PCAP captures", "value": sum(1 for r in rows if r.get("evidence_type") == "pcap")},
            {"label": "Case attachments", "value": sum(1 for r in rows if r.get("evidence_type") == "case_attachment")},
        ]
        return {
            "presentation_type": "summary_cards",
            "title_hint": f"Case {session['case_id']} overview",
            "cards": cards,
            "rows": rows[:MAX_LIVE_ROWS],
            "columns": ["id", "evidence_type", "filename", "size", "sha256", "status"],
            "pagination": _pagination(len(rows), page, page_size),
            "warnings": warnings,
            "completeness": "partial" if warnings else "complete",
            "provenance": {"source": "cases.json, registry.json, evidence states", "read_only": True},
        }

    def _resolve_filesystem_browse(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        parent_id = _int_filter(filters, "parent_id", _int_filter(filters, "parent_entry_id", 0)) or 0
        try:
            result = self.services.indexer.tree_page(
                record,
                int(parent_id),
                include_deleted=_bool_filter(filters, "include_deleted", True),
                directories_only=_bool_filter(filters, "directories_only", False),
                filter_text=(str(filters.get("q") or filters.get("filter") or "").strip() or None),
                page=page,
                page_size=page_size,
                sort=str(filters.get("sort") or "path"),
                sort_dir=str(filters.get("sort_dir") or "asc"),
            ).to_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = []
        for child in result.get("children") or []:
            row = dict(child)
            if row.get("entry_id") is not None:
                row["target_url"] = f"/evidence/{record.evidence_id}?entry={row['entry_id']}"
            rows.append(row)
        if result.get("warning"):
            warnings.append(str(result["warning"]))
        return {
            "presentation_type": "table",
            "title_hint": "Filesystem browse",
            "rows": rows,
            "columns": ["name", "type", "size", "modified_time", "deleted", "entry_id", "path"],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                bool(result.get("has_more")),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("complete") else "partial",
            "provenance": {"source": "filesystem_entries index", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _resolve_filesystem_search(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        query_text = str(filters.get("q") or filters.get("query") or "").strip()
        if not query_text:
            return self._empty_rows(
                [], ["Provide filters.q or filters.query to search the filesystem index."], page, page_size,
                evidence_id=record.evidence_id,
            )
        try:
            query = FileSearchQuery.create(
                query=query_text,
                exact=_bool_filter(filters, "exact", False),
                extension=filters.get("extension"),
                deleted_only=_bool_filter(filters, "deleted_only", False),
                allocated_only=_bool_filter(filters, "allocated_only", False),
                entry_type=filters.get("entry_type"),
                page=page,
                page_size=page_size,
                default_page_size=self.settings.index_page_size_default,
                max_page_size=self.settings.index_page_size_max,
                sort=str(filters.get("sort") or "path"),
                sort_dir=str(filters.get("sort_dir") or "asc"),
            )
            result = self.services.indexer.search(record, query).to_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = self._filesystem_rows(
            result.get("entries") or result.get("results") or [],
            record.evidence_id,
        )
        for warning in result.get("warnings") or []:
            warnings.append(str(warning))
        if result.get("warning"):
            warnings.append(str(result["warning"]))
        return {
            "presentation_type": "table",
            "title_hint": f"Filesystem search: {query_text}",
            "rows": rows,
            "columns": ["basename", "entry_type", "extension", "size", "modified_time", "deleted", "path", "entry_id"],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                (int(result.get("page") or page) * int(result.get("page_size") or page_size)) < int(result.get("total") or 0),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("complete") else "partial",
            "provenance": {"source": "filesystem_entries index", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _resolve_filesystem_deleted(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            query = DeletedFilesQuery.create(
                include_directories=_bool_filter(filters, "include_directories", False),
                extension=filters.get("extension"),
                search=safe_query(filters.get("q") or filters.get("query")),
                page=page,
                page_size=page_size,
                default_page_size=self.settings.index_page_size_default,
                max_page_size=self.settings.index_page_size_max,
                sort=str(filters.get("sort") or "path"),
                sort_dir=str(filters.get("sort_dir") or "asc"),
            )
            result = self.services.indexer.list_deleted(record, query).to_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = self._filesystem_rows(
            result.get("entries") or result.get("results") or [],
            record.evidence_id,
        )
        if result.get("warning"):
            warnings.append(str(result["warning"]))
        return {
            "presentation_type": "table",
            "title_hint": "Deleted filesystem entries",
            "rows": rows,
            "columns": ["basename", "entry_type", "extension", "size", "modified_time", "path", "entry_id"],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                (int(result.get("page") or page) * int(result.get("page_size") or page_size)) < int(result.get("total") or 0),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("complete") else "partial",
            "provenance": {"source": "filesystem_entries index (deleted)", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _filesystem_rows(self, entries: list[Any], evidence_id: str) -> list[dict[str, Any]]:
        rows = []
        for entry in entries:
            item = _to_dict(entry)
            if not isinstance(item, dict):
                continue
            row = dict(item)
            row.setdefault("path", row.get("full_path") or "")
            row.setdefault("type", row.get("entry_type"))
            entry_id = row.get("entry_id", row.get("id"))
            if entry_id is not None:
                row["target_url"] = f"/evidence/{evidence_id}?entry={entry_id}"
            rows.append(row)
        return rows

    def _resolve_registry_explorer(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        query_text = str(filters.get("q") or filters.get("query") or "").strip()
        hive_id = str(filters.get("hive_id") or "").strip() or None
        key_id = _int_filter(filters, "key_id")
        try:
            if hive_id and key_id is not None:
                detail = self.services.registry_browser.get_key(
                    hive_id, key_id, include_values=True, binary_preview_bytes=64
                )
                rows = []
                for value in detail.get("values") or []:
                    row = dict(value)
                    row["key_path"] = (detail.get("key") or {}).get("key_path")
                    row["hive_id"] = hive_id
                    row["target_url"] = f"/registry/hives/{hive_id}/key/{key_id}"
                    rows.append(row)
                return {
                    "presentation_type": "table",
                    "title_hint": f"Registry key {detail.get('key', {}).get('name') or key_id}",
                    "rows": rows,
                    "columns": ["name", "type", "value", "raw_size", "truncated"],
                    "pagination": _pagination(len(rows), page, page_size),
                    "warnings": warnings,
                    "completeness": "complete",
                    "provenance": {"source": "registry index", "hive_id": hive_id, "key_id": key_id},
                    "evidence_id": record.evidence_id,
                }
            if hive_id:
                result = self.services.registry_browser.list_subkeys(
                    hive_id,
                    parent_key_id=_int_filter(filters, "parent_key_id"),
                    page=page,
                    page_size=page_size,
                ).to_dict()
                rows = []
                for item in result.get("items") or []:
                    row = dict(item)
                    row["hive_id"] = hive_id
                    row["target_url"] = f"/registry/hives/{hive_id}/key/{row.get('key_id')}"
                    rows.append(row)
                return {
                    "presentation_type": "table",
                    "title_hint": f"Registry hive {hive_id}",
                    "rows": rows,
                    "columns": ["name", "key_path", "depth", "last_write_time", "subkey_count", "value_count"],
                    "pagination": _pagination(
                        int(result.get("total") or len(rows)),
                        int(result.get("page") or page),
                        int(result.get("page_size") or page_size),
                        bool(result.get("has_more")),
                    ),
                    "warnings": warnings,
                    "completeness": "complete",
                    "provenance": {"source": "registry index", "hive_id": hive_id},
                    "evidence_id": record.evidence_id,
                }
            if query_text and self.platform is not None:
                search = self.platform.search_all_artifacts(
                    query=query_text,
                    case_id=session["case_id"],
                    evidence_id=record.evidence_id,
                    search_type="keyword",
                    subsystems=["registry"],
                    page=page,
                    page_size=page_size,
                )
                rows = []
                for hit in search.get("data", {}).get("items", []):
                    row = dict(hit)
                    rows.append(row)
                warnings.extend(search.get("warnings") or [])
                return {
                    "presentation_type": "table",
                    "title_hint": f"Registry search: {query_text}",
                    "rows": rows,
                    "columns": ["title", "artifact_type", "description", "timestamp", "target_url"],
                    "pagination": search.get("pagination") or _pagination(len(rows), page, page_size),
                    "warnings": warnings,
                    "completeness": search.get("completeness", "complete"),
                    "provenance": {"source": "registry index search", "query_method": "keyword"},
                    "evidence_id": record.evidence_id,
                }
            result = self.services.registry_browser.list_hives(
                record, page=page, page_size=page_size
            ).to_dict()
            rows = []
            for item in result.get("items") or []:
                row = dict(item)
                row["evidence_id"] = record.evidence_id
                row["target_url"] = f"/registry/hives/{row.get('hive_id')}"
                rows.append(row)
            return {
                "presentation_type": "table",
                "title_hint": "Registry hives",
                "rows": rows,
                "columns": ["hive_type", "name", "path", "state", "owner", "key_count", "value_count", "amcache_count"],
                "pagination": _pagination(
                    int(result.get("total") or len(rows)),
                    int(result.get("page") or page),
                    int(result.get("page_size") or page_size),
                    bool(result.get("has_more")),
                ),
                "warnings": warnings,
                "completeness": "complete",
                "provenance": {"source": "filesystem registry candidate discovery"},
                "evidence_id": record.evidence_id,
            }
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)

    def _resolve_evtx_events(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = self.services.evtx.query(
                record,
                log_ids=filters.get("log_ids") or None,
                channels=filters.get("channels") or None,
                providers=filters.get("providers") or None,
                event_ids=filters.get("event_ids") or None,
                levels=filters.get("levels") or None,
                user_sid=filters.get("user_sid") or None,
                computer=filters.get("computer") or None,
                process_id=_int_filter(filters, "process_id"),
                time_from=filters.get("time_from") or None,
                time_to=filters.get("time_to") or None,
                text=str(filters.get("q") or filters.get("text") or "").strip() or None,
                preset=filters.get("preset") or None,
                sort_dir=str(filters.get("sort_dir") or "asc"),
                page=page,
                page_size=page_size,
            ).to_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = []
        for event in result.get("events") or []:
            row = dict(event)
            if row.get("log_id") and row.get("record_id") is not None:
                row["target_url"] = f"/event-logs/{row['log_id']}/events/{row['record_id']}"
            row["evidence_id"] = record.evidence_id
            rows.append(row)
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        return {
            "presentation_type": "table",
            "title_hint": "Event Log events",
            "rows": rows,
            "columns": [
                "timestamp_utc",
                "channel",
                "provider_name",
                "event_id",
                "level_name",
                "computer",
                "user_sid",
                "summary",
            ],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                int(result.get("page") or page) * int(result.get("page_size") or page_size) < int(result.get("total") or 0),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("complete", True) else "partial",
            "provenance": {"source": "evtx index", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _resolve_shellbags_explorer(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        query_text = str(filters.get("q") or filters.get("query") or "").strip() or None
        try:
            if query_text or filters.get("user_sid") or filters.get("device_id") or filters.get("kind"):
                result = self.services.shellbags.search(
                    record.evidence_id,
                    query=query_text,
                    device_id=_int_filter(filters, "device_id"),
                    user_sid=filters.get("user_sid") or None,
                    hive_id=filters.get("hive_id") or None,
                    kind=filters.get("kind") or None,
                    time_from=filters.get("time_from") or None,
                    time_to=filters.get("time_to") or None,
                    page=page,
                    page_size=page_size,
                )
            else:
                result = self.services.shellbags.tree(
                    record.evidence_id,
                    parent_id=_int_filter(filters, "parent_id"),
                    hive_id=filters.get("hive_id") or None,
                    page=page,
                    page_size=page_size,
                )
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = []
        for item in result.get("items") or []:
            row = dict(item)
            node_id = row.get("node_id")
            if node_id is not None:
                row["target_url"] = f"/shellbags/nodes/{node_id}"
            row["evidence_id"] = record.evidence_id
            rows.append(row)
        return {
            "presentation_type": "table",
            "title_hint": "ShellBags explorer",
            "rows": rows,
            "columns": ["name", "path", "type_name", "user_sid", "drive", "key_last_write_utc", "node_id"],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                bool(result.get("has_more")),
            ),
            "warnings": warnings,
            "completeness": "complete",
            "provenance": {"source": "shellbags index", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _resolve_browser_history(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = self.services.browser_artifacts.query_history(
                record.evidence_id,
                profile_ids=filters.get("profile_ids") or None,
                query=str(filters.get("q") or filters.get("query") or "").strip() or None,
                domain=filters.get("domain") or None,
                time_from=filters.get("time_from") or None,
                time_to=filters.get("time_to") or None,
                include_query_string=_bool_filter(filters, "include_query_string", False),
                page=page,
                page_size=page_size,
                sort_dir=str(filters.get("sort_dir") or "desc"),
            ).to_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = self._browser_rows(result.get("items") or [], "visit", record.evidence_id)
        return {
            "presentation_type": "table",
            "title_hint": "Browser history",
            "rows": rows,
            "columns": ["visit_time", "browser", "user", "domain", "title", "url"],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                bool(result.get("has_more")),
            ),
            "warnings": warnings,
            "completeness": "complete",
            "provenance": {"source": "browser artifacts index", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _resolve_browser_downloads(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="disk")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = self.services.browser_artifacts.query_downloads(
                record.evidence_id,
                profile_ids=filters.get("profile_ids") or None,
                query=str(filters.get("q") or filters.get("query") or "").strip() or None,
                domain=filters.get("domain") or None,
                filename=filters.get("filename") or None,
                extension=filters.get("extension") or None,
                state=filters.get("state") or None,
                time_from=filters.get("time_from") or None,
                time_to=filters.get("time_to") or None,
                executable_only=_bool_filter(filters, "executable_only", False),
                include_query_string=_bool_filter(filters, "include_query_string", False),
                page=page,
                page_size=page_size,
                sort_dir=str(filters.get("sort_dir") or "desc"),
            ).to_dict()
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = self._browser_rows(result.get("items") or [], "download", record.evidence_id)
        return {
            "presentation_type": "table",
            "title_hint": "Browser downloads",
            "rows": rows,
            "columns": ["start_time", "browser", "user", "filename", "extension", "state", "domain", "target_path"],
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                bool(result.get("has_more")),
            ),
            "warnings": warnings,
            "completeness": "complete",
            "provenance": {"source": "browser artifacts index", "evidence_id": record.evidence_id},
            "evidence_id": record.evidence_id,
        }

    def _browser_rows(self, items: list[Any], record_type: str, evidence_id: str) -> list[dict[str, Any]]:
        rows = []
        for item in items:
            row = _to_dict(item)
            if not isinstance(row, dict):
                continue
            out = dict(row)
            out["evidence_id"] = evidence_id
            record_id = out.get("id") or out.get("record_id")
            if record_id is not None:
                out["target_url"] = f"/browser/records/{record_type}/{record_id}"
            rows.append(out)
        return rows

    def _memory_filter_payload(self, filters: dict[str, Any], kind: str) -> dict[str, Any]:
        accepted = (
            "pid",
            "pids",
            "process_name",
            "process_names",
            "process",
            "processes",
            "query",
            "q",
            "time_from",
            "time_to",
            "created_from",
            "created_to",
            "exited",
            "preset",
        ) if kind == "process" else (
            "pid",
            "pids",
            "owner",
            "owners",
            "process_name",
            "process_names",
            "process",
            "processes",
            "proto",
            "protocol",
            "protocols",
            "state",
            "states",
            "exclude_state",
            "excluded_states",
            "local_addr",
            "foreign_addr",
            "remote_addr",
            "local_port",
            "foreign_port",
            "remote_port",
            "time_from",
            "time_to",
            "created_from",
            "created_to",
            "address_scope",
            "remote_address_scope",
            "local_address_scope",
            "query",
            "q",
            "preset",
        )
        payload = {
            key: value
            for key, value in (filters or {}).items()
            if key in accepted and value not in (None, "", [], {})
        }
        return payload

    def _resolve_memory_processes(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="memory")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = self.services.memory.list_processes(
                record.evidence_id,
                job_id=filters.get("job_id") or None,
                plugin_id=filters.get("plugin_id") or None,
                query=str(filters.get("q") or filters.get("query") or "").strip() or None,
                pid=_int_filter(filters, "pid"),
                sort=str(filters.get("sort") or "pid"),
                sort_dir=str(filters.get("sort_dir") or "asc"),
                page=page,
                page_size=page_size,
                filters=self._memory_filter_payload(filters, "process") or None,
                preset=filters.get("preset") or None,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = []
        for item in result.get("items") or []:
            row = dict(item)
            row["evidence_id"] = record.evidence_id
            row["target_url"] = f"/evidence/{record.evidence_id}"
            rows.append(row)
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        return {
            "presentation_type": "table",
            "title_hint": "Memory processes",
            "rows": rows,
            "columns": ["pid", "image_name", "ppid", "create_time", "exit_time", "cmdline", "path"],
            "business_columns": ["pid", "image_name", "ppid", "create_time", "exit_time", "cmdline", "path"],
            "technical_columns": ["process_key", "offset", "plugin_id", "job_id", "execution_id", "search_text"],
            "default_sort": {"sort": "pid", "sort_dir": "asc"},
            "filters_applied": result.get("filters"),
            "preset": result.get("preset"),
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                int(result.get("page") or page) * int(result.get("page_size") or page_size) < int(result.get("total") or 0),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("analysis_status") == "completed" else "partial",
            "provenance": {
                "source": "memory process store",
                "evidence_id": record.evidence_id,
                "effective_job_ids": result.get("effective_job_ids") or [],
                "effective_execution_ids": result.get("effective_execution_ids") or [],
                "analysis_status": result.get("analysis_status"),
            },
            "evidence_id": record.evidence_id,
        }

    def _resolve_memory_process_tree(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="memory")
        if record is None:
            return self._empty_tree([], warnings)
        try:
            result = self.services.memory.process_tree(
                record.evidence_id, job_id=filters.get("job_id") or None
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_tree([], warnings, evidence_id=record.evidence_id)
        roots = result.get("roots") or []
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        return {
            "presentation_type": "process_tree",
            "title_hint": "Memory process tree",
            "roots": roots,
            "node_count": result.get("node_count", 0),
            "tree_source_plugin": result.get("source_plugin"),
            "pagination": _pagination(1, 1, 1),
            "warnings": warnings,
            "completeness": "complete" if result.get("analysis_status") == "completed" else "partial",
            "provenance": {
                "source": "memory process tree",
                "evidence_id": record.evidence_id,
                "job_id": result.get("job_id"),
            },
            "evidence_id": record.evidence_id,
        }

    def _resolve_memory_network(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="memory")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = self.services.memory.network_connections(
                record.evidence_id,
                job_id=filters.get("job_id") or None,
                query=str(filters.get("q") or filters.get("query") or "").strip() or None,
                proto=filters.get("proto") or None,
                pid=_int_filter(filters, "pid"),
                sort=str(filters.get("sort") or "pid"),
                sort_dir=str(filters.get("sort_dir") or "asc"),
                page=page,
                page_size=page_size,
                filters=self._memory_filter_payload(filters, "network") or None,
                preset=filters.get("preset") or None,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = []
        for item in result.get("items") or []:
            row = dict(item)
            row["evidence_id"] = record.evidence_id
            row["target_url"] = f"/evidence/{record.evidence_id}"
            rows.append(row)
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        return {
            "presentation_type": "table",
            "title_hint": "Memory network connections",
            "rows": rows,
            "columns": [
                "proto",
                "local_addr",
                "local_port",
                "foreign_addr",
                "foreign_port",
                "state",
                "pid",
                "owner",
                "remote_address_scope",
            ],
            "business_columns": [
                "proto",
                "local_addr",
                "local_port",
                "foreign_addr",
                "foreign_port",
                "state",
                "pid",
                "owner",
                "remote_address_scope",
            ],
            "technical_columns": ["offset", "local_scope", "foreign_scope", "plugin_id", "job_id", "execution_id"],
            "default_sort": {"sort": "pid", "sort_dir": "asc"},
            "filters_applied": result.get("filters"),
            "preset": result.get("preset"),
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                int(result.get("page") or page) * int(result.get("page_size") or page_size) < int(result.get("total") or 0),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("analysis_status") == "completed" else "partial",
            "provenance": {
                "source": "memory network store",
                "evidence_id": record.evidence_id,
                "effective_job_ids": result.get("effective_job_ids") or [],
                "effective_execution_ids": result.get("effective_execution_ids") or [],
                "analysis_status": result.get("analysis_status"),
            },
            "evidence_id": record.evidence_id,
        }

    def _resolve_memory_plugin_view(
        self, session, *, evidence_id, filters, page, page_size, plugin_id
    ) -> dict[str, Any]:
        filters = filters or {}
        record, warnings = self._require_evidence(session, evidence_id, kind="memory")
        if record is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = self.services.memory.query_results(
                record.evidence_id,
                job_id=filters.get("job_id") or None,
                plugin_id=plugin_id,
                query=str(filters.get("q") or filters.get("query") or "").strip() or None,
                pid=_int_filter(filters, "pid"),
                page=page,
                page_size=page_size,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size, evidence_id=record.evidence_id)
        rows = []
        for item in result.get("items") or []:
            row = dict(item)
            data = row.get("data") if isinstance(row.get("data"), dict) else {}
            merged = {**data, **{k: v for k, v in row.items() if k != "data"}}
            merged["evidence_id"] = record.evidence_id
            merged["target_url"] = f"/evidence/{record.evidence_id}"
            if plugin_id in {"windows.vadinfo", "windows.malfind"}:
                merged.setdefault("notes", data.get("notes"))
                hexdump = str(data.get("hexdump") or "")
                if hexdump:
                    merged.setdefault("hex_preview", hexdump[:160])
            rows.append(merged)
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        if plugin_id == "windows.dlllist":
            columns = ["pid", "process", "name", "base", "size", "path"]
            technical_columns = ["load_count", "load_time", "plugin_id", "job_id", "execution_id"]
        elif plugin_id in {"windows.vadinfo", "windows.malfind"}:
            columns = [
                "pid",
                "process",
                "start_vpn",
                "end_vpn",
                "protection",
                "file",
                "notes",
                "hex_preview",
            ]
            technical_columns = [
                "tag",
                "commit_charge",
                "private_memory",
                "hexdump",
                "disasm",
                "plugin_id",
                "job_id",
                "execution_id",
            ]
        else:
            columns = list(rows[0].keys())[:MAX_COLUMNS] if rows else ["name", "pid", "offset"]
            technical_columns = ["plugin_id", "job_id", "execution_id", "search_text"]
        return {
            "presentation_type": "table",
            "title_hint": f"Memory plugin {plugin_id}",
            "rows": rows,
            "columns": columns,
            "business_columns": columns,
            "technical_columns": technical_columns,
            "default_sort": {"sort": "record_index", "sort_dir": "asc"},
            "filters_applied": filters if filters else {},
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                int(result.get("page") or page) * int(result.get("page_size") or page_size) < int(result.get("total") or 0),
            ),
            "warnings": warnings,
            "completeness": "complete" if result.get("analysis_status") == "completed" else "partial",
            "provenance": {
                "source": "memory plugin records",
                "evidence_id": record.evidence_id,
                "plugin_id": plugin_id,
                "effective_job_ids": result.get("effective_job_ids") or [],
                "effective_execution_ids": result.get("effective_execution_ids") or [],
            },
            "evidence_id": record.evidence_id,
        }

    def _resolve_memory_dlls(self, session, *, evidence_id=None, filters=None, page=1, page_size=50):
        return self._resolve_memory_plugin_view(
            session,
            evidence_id=evidence_id,
            filters=filters or {},
            page=page,
            page_size=page_size,
            plugin_id="windows.dlllist",
        )

    def _resolve_memory_regions(self, session, *, evidence_id=None, filters=None, page=1, page_size=50):
        filters = filters or {}
        plugin_id = str(filters.get("plugin_id") or "windows.vadinfo")
        if plugin_id not in {"windows.vadinfo", "windows.malfind"}:
            plugin_id = "windows.vadinfo"
        return self._resolve_memory_plugin_view(
            session,
            evidence_id=evidence_id,
            filters=filters,
            page=page,
            page_size=page_size,
            plugin_id=plugin_id,
        )

    def _resolve_pcap_view(
        self,
        session,
        *,
        evidence_id,
        filters,
        page,
        page_size,
        fetcher,
        title,
        columns,
    ) -> dict[str, Any]:
        filters = filters or {}
        source, warnings = self._pcap_source(session, evidence_id, filters)
        if source is None:
            return self._empty_rows([], warnings, page, page_size)
        try:
            result = fetcher(source)
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size)
        rows = []
        for item in result.get("items") or []:
            row = dict(item)
            if source.get("case_id") and source.get("item_id"):
                row["target_url"] = f"/cases/{source['case_id']}/files/{source['item_id']}/analyze"
            rows.append(row)
        meta_warnings = result.get("warnings")
        if isinstance(meta_warnings, list):
            warnings.extend(str(w) for w in meta_warnings)
        elif meta_warnings:
            warnings.append(str(meta_warnings))
        return {
            "presentation_type": "table",
            "title_hint": title,
            "rows": rows,
            "columns": columns or (list(rows[0].keys())[:MAX_COLUMNS] if rows else []),
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or page),
                int(result.get("page_size") or page_size),
                bool(result.get("has_more")),
            ),
            "warnings": warnings,
            "completeness": "partial" if result.get("truncated") else "complete",
            "provenance": {
                "source": "pcap derived index",
                "case_id": source.get("case_id"),
                "item_id": source.get("item_id"),
                "filename": source.get("filename"),
            },
            "evidence_id": source.get("evidence_id"),
        }

    def _resolve_pcap_hosts(self, session, *, evidence_id=None, filters=None, page=1, page_size=50):
        filters = filters or {}
        return self._resolve_pcap_view(
            session,
            evidence_id=evidence_id,
            filters=filters,
            page=page,
            page_size=page_size,
            fetcher=lambda src: self.services.pcap.hosts(
                src["path"],
                query=filters.get("q") or filters.get("query"),
                page=page,
                page_size=page_size,
            ),
            title="PCAP hosts",
            columns=["address", "packets", "bytes", "session_count", "first_time", "last_time"],
        )

    def _resolve_pcap_flows(self, session, *, evidence_id=None, filters=None, page=1, page_size=50):
        filters = filters or {}
        return self._resolve_pcap_view(
            session,
            evidence_id=evidence_id,
            filters=filters,
            page=page,
            page_size=page_size,
            fetcher=lambda src: self.services.pcap.flows(
                src["path"],
                query=filters.get("q") or filters.get("query"),
                protocol=filters.get("protocol"),
                address=filters.get("address"),
                port=_int_filter(filters, "port"),
                page=page,
                page_size=page_size,
            ),
            title="PCAP flows",
            columns=["session_id", "protocol", "a_ip", "a_port", "b_ip", "b_port", "packets", "bytes", "first_time", "last_time", "tls_sni"],
        )

    def _resolve_pcap_dns(self, session, *, evidence_id=None, filters=None, page=1, page_size=50):
        filters = filters or {}
        return self._resolve_pcap_view(
            session,
            evidence_id=evidence_id,
            filters=filters,
            page=page,
            page_size=page_size,
            fetcher=lambda src: self.services.pcap.dns(
                src["path"],
                qname=filters.get("qname") or filters.get("q"),
                qtype=_int_filter(filters, "qtype"),
                response=(
                    None
                    if filters.get("response") is None
                    else _bool_filter(filters, "response")
                ),
                transport=filters.get("transport"),
                page=page,
                page_size=page_size,
            ),
            title="PCAP DNS",
            columns=["ordinal", "packet", "time", "src_ip", "dst_ip", "qname", "qtype_name", "rcode_name", "answers"],
        )

    def _resolve_pcap_http(self, session, *, evidence_id=None, filters=None, page=1, page_size=50):
        filters = filters or {}
        return self._resolve_pcap_view(
            session,
            evidence_id=evidence_id,
            filters=filters,
            page=page,
            page_size=page_size,
            fetcher=lambda src: self.services.pcap.files(
                src["path"],
                kind=filters.get("kind") or "file",
                query=filters.get("q") or filters.get("query"),
                page=page,
                page_size=page_size,
            ),
            title="PCAP HTTP objects",
            columns=["artifact_id", "kind", "name", "host", "url", "media_type", "size", "sha256", "status"],
        )

    def _resolve_timeline_events(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        warnings: list[str] = []
        if evidence_id:
            self.validate_evidence(session, evidence_id)
        if self.platform is None:
            return self._empty_rows([], ["Agent platform service is unavailable."], page, page_size)
        call_kwargs: dict[str, Any] = {
            "case_id": session["case_id"],
            "evidence_id": evidence_id or None,
            "time_from": filters.get("time_from") or None,
            "time_to": filters.get("time_to") or None,
            "source": filters.get("source") or None,
            "artifact_type": filters.get("artifact_type") or None,
            "kind": filters.get("kind") or None,
            "entity": filters.get("entity") or None,
            "host": filters.get("host") or None,
            "keyword": filters.get("keyword") or filters.get("q") or None,
            "path": filters.get("path") or None,
            "hash_value": filters.get("hash_value") or None,
            "timestamp_basis": filters.get("timestamp_basis") or None,
            "page": page,
            "page_size": page_size,
            "sort": filters.get("sort") or "desc",
        }
        try:
            result = self.platform.investigation_timeline(**call_kwargs)
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size)
        items = result.get("data", {}).get("items", [])
        allowed = set(session.get("evidence_ids") or [])
        if allowed and not evidence_id:
            before = len(items)
            items = [
                item for item in items
                if item.get("evidence_id") in allowed or item.get("evidence_id") is None
            ]
            if len(items) != before:
                warnings.append("Timeline rows outside the session evidence scope were excluded.")
        rows = [dict(item) for item in items]
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        return {
            "presentation_type": "timeline",
            "title_hint": "Unified investigation timeline",
            "rows": rows,
            "columns": ["occurred_at_utc", "source", "artifact_type", "kind", "title", "summary", "timestamp_basis"],
            "pagination": result.get("pagination") or _pagination(len(rows), page, page_size),
            "warnings": list(dict.fromkeys(warnings)),
            "completeness": result.get("completeness", "complete"),
            "provenance": {
                "source": "platform investigation_timeline",
                "sources_read": result.get("data", {}).get("sources_read") or [],
            },
            "evidence_id": evidence_id,
        }

    def _resolve_investigation_findings(
        self, session, *, evidence_id=None, filters=None, page=1, page_size=50
    ) -> dict[str, Any]:
        filters = filters or {}
        warnings: list[str] = []
        if evidence_id:
            self.validate_evidence(session, evidence_id)
        if self.platform is None:
            return self._empty_rows([], ["Agent platform service is unavailable."], page, page_size)
        try:
            result = self.platform.investigation_findings(
                case_id=session["case_id"],
                evidence_id=evidence_id or None,
                severity=filters.get("severity") or None,
                category=filters.get("category") or None,
                source=filters.get("source") or None,
                query=filters.get("query") or filters.get("q") or None,
                page=page,
                page_size=page_size,
            )
        except Exception as exc:  # noqa: BLE001
            warnings.append(str(exc))
            return self._empty_rows([], warnings, page, page_size)
        items = result.get("data", {}).get("items", [])
        allowed = set(session.get("evidence_ids") or [])
        if allowed and not evidence_id:
            items = [
                item for item in items
                if item.get("evidence_id") in allowed or item.get("evidence_id") is None
            ]
        rows = [dict(item) for item in items]
        warnings.extend(str(w) for w in (result.get("warnings") or []))
        return {
            "presentation_type": "findings_list",
            "title_hint": "Investigation findings",
            "rows": rows,
            "columns": ["finding_id", "severity", "category", "confidence", "title", "description", "limitations"],
            "pagination": result.get("pagination") or _pagination(len(rows), page, page_size),
            "warnings": list(dict.fromkeys(warnings)),
            "completeness": result.get("completeness", "complete"),
            "provenance": result.get("provenance") or {"source": "platform investigation_findings"},
            "evidence_id": evidence_id,
        }

    @staticmethod
    def _empty_rows(
        rows: list[dict[str, Any]],
        warnings: list[str],
        page: int,
        page_size: int,
        *,
        evidence_id: str | None = None,
    ) -> dict[str, Any]:
        return {
            "presentation_type": "table",
            "rows": rows,
            "columns": [],
            "pagination": _pagination(len(rows), page, page_size),
            "warnings": warnings,
            "completeness": "unknown",
            "provenance": {"source": "forensic stores", "read_only": True},
            "evidence_id": evidence_id,
        }

    @staticmethod
    def _empty_tree(
        roots: list[Any], warnings: list[str], *, evidence_id: str | None = None
    ) -> dict[str, Any]:
        return {
            "presentation_type": "process_tree",
            "roots": roots,
            "node_count": 0,
            "pagination": _pagination(1, 1, 1),
            "warnings": warnings,
            "completeness": "unknown",
            "provenance": {"source": "memory process tree", "evidence_id": evidence_id},
            "evidence_id": evidence_id,
        }

    # ------------------------------------------------------------------ artifact refs
    def normalize_artifact_ref(
        self, session: dict[str, Any], ref: ArtifactRef | dict[str, Any] | None
    ) -> dict[str, Any] | None:
        if ref is None:
            return None
        data = model_to_dict(ref) if isinstance(ref, ArtifactRef) else dict(ref)
        kind = str(data.get("kind") or "evidence").strip().lower()
        allowed_kinds = set(ARTIFACT_KINDS) | {"artifact"}
        if kind not in allowed_kinds:
            raise DFIRError(
                f"unsupported artifact kind: {kind}",
                code="invalid_artifact_kind",
                details={"allowed": sorted(allowed_kinds)},
            )
        data["kind"] = kind
        if kind == "evtx_event" and data.get("log_id"):
            log = self.services.evtx.status(str(data["log_id"]))
            if log.item_id:
                if log.case_id != session["case_id"]:
                    raise DFIRError("Event is outside the session case", code="evidence_outside_session_scope")
                if data.get("case_id") not in (None, log.case_id) or data.get("item_id") not in (None, log.item_id):
                    raise DFIRError("Event source does not match the attachment", code="evidence_outside_session_scope")
                if data.get("evidence_id"):
                    raise DFIRError("Attachment event cannot reference disk evidence", code="evidence_outside_session_scope")
                data.update(case_id=log.case_id, item_id=log.item_id)
                data["target_url"] = f"/cases/{log.case_id}/files/{log.item_id}/events?record_id={int(data.get('record_id') or 0)}"
            else:
                self.validate_evidence(session, log.evidence_id)
                if data.get("evidence_id") not in (None, log.evidence_id):
                    raise DFIRError("Event source does not match the evidence", code="evidence_outside_session_scope")
                data["evidence_id"] = log.evidence_id
        clean = clean_value(data, max_str=600, max_items=30, max_keys=40)
        if not isinstance(clean, dict):
            clean = {}
        evidence_id = clean.get("evidence_id")
        if evidence_id:
            if clean.get("case_id") and clean["case_id"] != session["case_id"]:
                raise DFIRError(
                    "artifact case_id does not match the session case",
                    code="evidence_outside_session_scope",
                )
            self.validate_evidence(session, str(evidence_id))
        if clean.get("case_id") and clean["case_id"] != session["case_id"]:
            raise DFIRError(
                "artifact case_id does not match the session case",
                code="evidence_outside_session_scope",
            )
        required_checks = {
            "filesystem_entry": ("evidence_id", "entry_id"),
            "case_file": ("item_id",),
            "memory_process": ("evidence_id",),
            "evtx_event": ("log_id", "record_id"),
            "registry_key": ("hive_id",),
            "registry_value": ("hive_id",),
            "shellbag_node": ("node_id",),
            "triage_job": ("job_id",),
            "browser_visit": ("record_id", "evidence_id"),
            "browser_download": ("record_id", "evidence_id"),
            "browser_cache": ("record_id", "evidence_id"),
            "memory_connection": ("evidence_id",),
            "memory_finding": ("evidence_id",),
            "recycle_bin": ("evidence_id", "entry_id"),
            "timeline_event": ("evidence_id", "record_id"),
            "finding": ("record_id",),
            "evidence": ("evidence_id",),
        }
        for key in required_checks.get(kind, ()):
            if clean.get(key) in (None, ""):
                raise DFIRError(
                    f"artifact kind {kind} requires {key}",
                    code="invalid_artifact_reference",
                    details={"kind": kind, "missing": key},
                )
        if kind in {"pcap_session", "pcap_packet", "pcap_dns", "pcap_tls", "pcap_http_object"}:
            if not (clean.get("item_id") or (clean.get("evidence_id") and clean.get("entry_id"))):
                raise DFIRError(
                    "PCAP artifact reference requires case_id+item_id or evidence_id+entry_id",
                    code="invalid_artifact_reference",
                    details={"kind": kind},
                )
        if kind == "pcap_packet":
            number = clean.get("ordinal") if clean.get("ordinal") is not None else (clean.get("filters") or {}).get("packet_number")
            if not isinstance(number, int) or isinstance(number, bool) or number < 1:
                raise DFIRError("pcap_packet requires a positive ordinal (packet number)", code="invalid_artifact_reference")
            clean["ordinal"] = number
        if kind == "pcap_session":
            value = clean.get("record_id") if clean.get("record_id") is not None else clean.get("ordinal")
            try:
                session_number = int(value)
            except (ValueError, TypeError) as exc:
                raise DFIRError("pcap_session requires its record_id", code="invalid_artifact_reference") from exc
            if session_number < 1 or isinstance(value, (bool, float)):
                raise DFIRError("pcap_session record_id must be positive", code="invalid_artifact_reference")
            clean["record_id"] = session_number
        target_url = clean.get("target_url")
        computed = self._artifact_url(session, clean)
        if not target_url or not str(target_url).startswith("/") or str(target_url).startswith("//"):
            target_url = computed
        clean["target_url"] = target_url
        return clean

    def _artifact_url(self, session: dict[str, Any], ref: dict[str, Any]) -> str:
        kind = ref.get("kind")
        eid = ref.get("evidence_id")
        if kind == "evidence":
            return f"/evidence/{eid}"
        if kind == "filesystem_entry":
            return f"/evidence/{eid}?entry={ref.get('entry_id')}"
        if kind == "case_file":
            return f"/cases/{session['case_id']}/files/{ref.get('item_id')}/preview"
        if kind == "evtx_event":
            return f"/event-logs/{ref.get('log_id')}/events/{ref.get('record_id')}"
        if kind in {"browser_visit", "browser_download", "browser_cache"}:
            record_type = {"browser_visit": "visit", "browser_download": "download", "browser_cache": "cache"}[kind]
            return f"/browser/records/{record_type}/{ref.get('record_id')}"
        if kind == "triage_job":
            return f"/triage/jobs/{ref.get('job_id') or ref.get('record_id')}"
        if kind in {"registry_key", "registry_value"}:
            return f"/registry/hives/{ref.get('hive_id')}/key/{ref.get('key_id') or ref.get('record_id')}"
        if kind == "shellbag_node":
            return f"/shellbags/nodes/{ref.get('node_id')}"
        if kind in {"memory_process", "memory_connection", "memory_finding", "memory_record"}:
            return f"/evidence/{eid}"
        if kind == "recycle_bin":
            return f"/evidence/{eid}/recycle/{ref.get('entry_id')}"
        if kind == "timeline_event":
            return f"/evidence/{eid}/timeline/event/{ref.get('record_id')}"
        if kind == "finding":
            return f"/investigation/findings?case_id={session['case_id']}&finding={ref.get('record_id') or ref.get('finding_id')}"
        if kind in {"pcap_session", "pcap_packet", "pcap_dns", "pcap_tls", "pcap_http_object"}:
            cid = ref.get("case_id") or session["case_id"]
            item_id = ref.get("item_id")
            if item_id:
                return f"/cases/{cid}/files/{item_id}/analyze"
            return f"/evidence/{eid}"
        if kind == "artifact":
            return f"/investigation/live?session={session['session_id']}"
        return f"/investigation/live?session={session['session_id']}"

    def resolve_artifact_detail(
        self, session: dict[str, Any], ref: dict[str, Any]
    ) -> dict[str, Any]:
        kind = ref.get("kind")
        evidence_id = ref.get("evidence_id")
        warnings: list[str] = []
        fields: dict[str, Any] = {}
        title = str(ref.get("label") or kind or "artifact")
        source = "artifact reference"

        def safe_get_evidence():
            record = self.services.evidence.get(str(evidence_id))
            if getattr(record, "case_id", "case01") != session["case_id"]:
                raise DFIRError("evidence outside session case", code="evidence_outside_session_scope")
            return record

        if kind == "evidence":
            record = safe_get_evidence()
            payload = record.to_dict()
            fields = {
                key: payload.get(key)
                for key in (
                    "evidence_id",
                    "filename",
                    "extension",
                    "format",
                    "source_size",
                    "source_sha256",
                    "status",
                    "registered_at",
                    "evidence_kind",
                    "media_size",
                )
            }
            title = f"Evidence {record.filename}"
        elif kind == "filesystem_entry":
            record = safe_get_evidence()
            entry = self.services.indexer.tree_entry(record, int(ref["entry_id"]))
            payload = entry.to_dict()
            fields = {
                key: payload.get(key)
                for key in (
                    "entry_id",
                    "inode",
                    "full_path",
                    "basename",
                    "extension",
                    "entry_type",
                    "size",
                    "allocated",
                    "deleted",
                    "created_time",
                    "modified_time",
                    "accessed_time",
                    "mft_modified_time",
                    "stored_sha1",
                    "stored_md5",
                )
            }
            title = f"File {entry.basename}"
        elif kind == "case_file":
            manifest = next(
                (m for m in self.services.cases.list_files(session["case_id"]) if m.get("id") == ref.get("item_id")),
                None,
            )
            if manifest is None:
                raise DFIRError("case file not found", code="artifact_not_found")
            fields = {
                key: manifest.get(key)
                for key in ("id", "name", "size", "sha256", "added_at")
            }
            title = f"Case file {manifest.get('name')}"
        elif kind == "memory_process":
            record = safe_get_evidence()
            if getattr(record, "evidence_kind", "disk") != "memory":
                raise DFIRError("artifact evidence is not a memory dump", code="evidence_kind_mismatch")
            detail = self.services.memory.process_details(
                record.evidence_id,
                process_key=ref.get("process_key") or ref.get("record_id"),
                pid=ref.get("pid"),
                offset=ref.get("filters", {}).get("offset") if isinstance(ref.get("filters"), dict) else None,
                job_id=ref.get("filters", {}).get("job_id") if isinstance(ref.get("filters"), dict) else None,
            )
            if not detail:
                raise DFIRError("memory process artifact not found", code="artifact_not_found")
            fields = {
                "evidence_id": record.evidence_id,
                "process": detail.get("process"),
                "counts": detail.get("counts"),
                "warnings": detail.get("warnings"),
                "limitations": detail.get("limitations"),
            }
            title = f"Memory process {(detail.get('process') or {}).get('image_name') or ref.get('process_key')}"
            warnings.extend(str(w) for w in (detail.get("warnings") or []))
        elif kind == "memory_connection":
            record = safe_get_evidence()
            result = self.services.memory.network_connections(
                record.evidence_id,
                pid=_int_filter(ref.get("filters") or {}, "pid", ref.get("pid")),
                page=1,
                page_size=200,
            )
            wanted = str(ref.get("record_id") or "")
            match = next(
                (item for item in result.get("items") or [] if str(item.get("id")) == wanted),
                None,
            )
            if match is None and ref.get("pid") is not None:
                match = next(
                    (item for item in result.get("items") or [] if item.get("pid") == ref.get("pid")),
                    None,
                )
            if match is None:
                raise DFIRError("memory connection not found", code="artifact_not_found")
            fields = dict(match)
            title = f"Memory connection {match.get('foreign_addr')}:{match.get('foreign_port')}"
        elif kind == "memory_finding":
            record = safe_get_evidence()
            result = self.services.memory.list_findings(
                record.evidence_id, page=1, page_size=200
            )
            wanted = str(ref.get("record_id") or "")
            match = next(
                (item for item in result.get("items") or [] if str(item.get("finding_id")) == wanted or str(item.get("id")) == wanted),
                None,
            )
            if match is None:
                raise DFIRError("memory finding not found", code="artifact_not_found")
            fields = dict(match)
            title = str(match.get("title") or "Memory finding")
        elif kind == "evtx_event":
            event = self.services.evtx.get_event(
                str(ref["log_id"]), int(ref["record_id"]), include_raw_xml=False
            )
            fields = {
                key: event.get(key)
                for key in (
                    "log_id",
                    "record_id",
                    "timestamp_utc",
                    "channel",
                    "provider_name",
                    "event_id",
                    "level_name",
                    "computer",
                    "user_sid",
                    "process_id",
                    "summary",
                    "message",
                    "event_data",
                    "warnings",
                )
            }
            title = f"Event {event.get('event_id')} ({event.get('channel')})"
        elif kind in {"registry_key", "registry_value"}:
            detail = self.services.registry_browser.get_key(
                str(ref["hive_id"]), int(ref["key_id"] or ref.get("record_id") or 0)
            )
            fields = {
                "key": detail.get("key"),
                "values": detail.get("values"),
                "hive_id": ref.get("hive_id"),
            }
            title = f"Registry key {(detail.get('key') or {}).get('key_path')}"
        elif kind == "shellbag_node":
            payload = self.services.shellbags.node(int(ref["node_id"]))
            fields = payload
            title = f"ShellBags node {payload.get('name') or ref['node_id']}"
        elif kind == "triage_job":
            job_id = str(ref.get("job_id") or ref.get("record_id"))
            result = self.services.triage.result(job_id)
            fields = {
                "job": result.get("job"),
                "findings_total": result.get("findings_total"),
                "yara_matches_total": result.get("yara_matches_total"),
            }
            title = f"Triage job {job_id}"
        elif kind in {"browser_visit", "browser_download", "browser_cache"}:
            record_type = {"browser_visit": "visit", "browser_download": "download", "browser_cache": "cache"}[kind]
            payload = self.services.browser_artifacts.get_record(record_type, int(ref["record_id"]))
            fields = payload
            title = f"Browser {record_type} {ref['record_id']}"
        elif kind == "recycle_bin":
            record = safe_get_evidence()
            meta = self.services.recycle_bin.metadata(record, int(ref["entry_id"]))
            fields = meta.to_dict() if hasattr(meta, "to_dict") else dict(meta)
            title = f"Recycle Bin entry {ref['entry_id']}"
        elif kind == "timeline_event":
            event = self.services.investigation.event(str(evidence_id), str(ref["record_id"]))
            fields = event
            title = str(event.get("title") or "Timeline event")
        elif kind == "finding":
            finding_id = str(ref.get("record_id") or ref.get("finding_id"))
            finding = self.service.store.get_finding(finding_id)
            if finding is None and self.platform is not None:
                result = self.platform.investigation_findings(
                    case_id=session["case_id"], query=finding_id, page=1, page_size=50
                )
                finding = next(
                    (f for f in result.get("data", {}).get("items", []) if f.get("finding_id") == finding_id),
                    None,
                )
            if finding is None:
                raise DFIRError("finding not found", code="artifact_not_found")
            fields = dict(finding)
            title = str(finding.get("title") or finding_id)
        elif kind in {"pcap_session", "pcap_packet", "pcap_dns", "pcap_tls", "pcap_http_object"}:
            ref_filters = dict(ref.get("filters") or {}) if isinstance(ref.get("filters"), dict) else {}
            if ref.get("item_id"):
                ref_filters["item_id"] = ref.get("item_id")
            if ref.get("entry_id") is not None:
                ref_filters["entry_id"] = ref.get("entry_id")
            source, src_warnings = self._pcap_source(session, evidence_id, ref_filters)
            warnings.extend(src_warnings)
            if source is None:
                raise DFIRError("PCAP source not found", code="artifact_not_found")
            record_id = ref.get("record_id") or ref.get("ordinal")
            if kind == "pcap_packet":
                match = self.services.pcap.packet_detail(source["path"], int(ref["ordinal"]))
            elif kind == "pcap_session":
                result = self.services.pcap.flows(source["path"], page=1, page_size=1, session_id=int(record_id))
                match = next((i for i in result.get("items") or [] if str(i.get("session_id")) == str(record_id)), None)
            elif kind == "pcap_dns":
                result = self.services.pcap.dns(source["path"], page=1, page_size=200)
                match = next((i for i in result.get("items") or [] if str(i.get("ordinal")) == str(record_id)), None)
            elif kind == "pcap_tls":
                result = self.services.pcap.tls(source["path"], page=1, page_size=200)
                match = next((i for i in result.get("items") or [] if str(i.get("session_id")) == str(record_id)), None)
            else:
                result = self.services.pcap.files(source["path"], page=1, page_size=200)
                match = next((i for i in result.get("items") or [] if str(i.get("artifact_id")) == str(record_id)), None)
            if match is None:
                raise DFIRError("PCAP artifact record not found", code="artifact_not_found")
            fields = dict(match)
            title = f"PCAP {kind} {record_id}"
        elif kind in {"artifact", "unknown"}:
            fields = {
                key: value
                for key, value in ref.items()
                if key not in {"filters", "target_url"} and value not in (None, "", [], {})
            }
            title = str(ref.get("label") or "Artifact reference")
        else:
            raise DFIRError(f"artifact detail is not implemented for kind {kind}", code="invalid_artifact_kind")

        clean_fields = clean_value(fields, max_str=1500, max_items=80, max_keys=80)
        if not isinstance(clean_fields, dict):
            clean_fields = {"value": clean_fields}
        return {
            "kind": kind,
            "title": title,
            "fields": clean_fields,
            "target_url": ref.get("target_url"),
            "evidence_id": evidence_id,
            "warnings": list(dict.fromkeys(warnings)),
            "provenance": {"source": source, "artifact_ref": clean_value(ref, max_str=300, max_items=20)},
        }

    # ------------------------------------------------------------------ presentation builders
    def _compact_rows(
        self,
        rows: list[dict[str, Any]],
        *,
        columns: list[str] | None = None,
        displayed_fields: list[str] | None = None,
        sort_by: str | None = None,
        sort_dir: str = "asc",
        highlight: list[str] | None = None,
    ) -> tuple[list[dict[str, Any]], list[str], list[str]]:
        cleaned_rows = []
        for row in rows[:MAX_LIVE_ROWS]:
            if not isinstance(row, dict):
                continue
            cleaned = clean_value(row, max_str=1200, max_items=40, max_keys=60)
            if isinstance(cleaned, dict):
                cleaned_rows.append(cleaned)
        column_list: list[str] = []
        if columns:
            column_list = [str(c) for c in columns[:MAX_COLUMNS] if str(c)]
        elif displayed_fields:
            column_list = [str(c) for c in displayed_fields[:MAX_COLUMNS] if str(c)]
        if not column_list:
            for row in cleaned_rows[:5]:
                for key in row.keys():
                    if key not in column_list and not str(key).startswith("_"):
                        column_list.append(str(key))
                    if len(column_list) >= MAX_COLUMNS:
                        break
                if len(column_list) >= MAX_COLUMNS:
                    break
        wanted = set(column_list)
        if displayed_fields:
            wanted |= {str(c) for c in displayed_fields if str(c)}
        projected = []
        for row in cleaned_rows:
            projected_row = {key: row.get(key) for key in column_list if key in row}
            if displayed_fields:
                for key in displayed_fields:
                    if key in row and key not in projected_row:
                        projected_row[str(key)] = row[key]
            if not projected_row:
                projected_row = {k: v for k, v in list(row.items())[:MAX_COLUMNS]}
            projected.append(projected_row)
        if sort_by:
            def sort_key(row: dict[str, Any]):
                value = row.get(sort_by)
                return (value is None, str(value or "").casefold())

            projected.sort(key=sort_key, reverse=str(sort_dir).lower() == "desc")
        highlights = [str(h).casefold() for h in (highlight or []) if str(h).strip()]
        if highlights:
            for row in projected:
                values = {
                    str(row.get(k) or "").casefold()
                    for k in (
                        "id",
                        "entry_id",
                        "record_id",
                        "source_record_id",
                        "process_key",
                        "pid",
                        "node_id",
                        "finding_id",
                        "filename",
                        "basename",
                        "path",
                        "name",
                        "title",
                        "target_url",
                    )
                    if row.get(k) not in (None, "")
                }
                if any(any(h == val or h in val for val in values) for h in highlights):
                    row["_highlighted"] = True
        return projected, column_list, highlights

    def _build_view_presentation(
        self,
        session: dict[str, Any],
        *,
        view: str,
        evidence_id: str | None,
        filters: dict[str, Any],
        title: str | None,
        subtitle: str | None,
        reason: str | None,
        presentation_mode: str,
        page: int,
        page_size: int,
        columns: list[str] | None = None,
        displayed_fields: list[str] | None = None,
        sort_by: str | None = None,
        sort_dir: str = "asc",
        highlight: list[str] | None = None,
        presentation_type: str | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        resolved = self.resolve_view(
            session, view, evidence_id=evidence_id, filters=filters, page=page, page_size=page_size
        )
        ptype = presentation_type or resolved.get("presentation_type") or VIEW_REGISTRY[view]["default_type"]
        payload: dict[str, Any] = {
            "view": view,
            "presentation_type": ptype,
            "evidence_id": evidence_id or resolved.get("evidence_id"),
            "filters": clean_value(filters, max_str=400, max_items=30),
            "data_source": resolved.get("data_source"),
            "pagination": resolved.get("pagination"),
            "completeness": resolved.get("completeness", "complete"),
            "warnings": list(resolved.get("warnings") or []),
            "provenance": resolved.get("provenance") or {},
            "cards": resolved.get("cards") or [],
            "highlights": [],
        }
        if ptype == "process_tree":
            payload["roots"] = clean_value(resolved.get("roots") or [], max_str=800, max_items=200, max_keys=30)
            payload["node_count"] = resolved.get("node_count", 0)
            payload["tree_source_plugin"] = resolved.get("tree_source_plugin")
        elif ptype == "summary_cards":
            rows = resolved.get("rows") or []
            projected, cols, highlights = self._compact_rows(
                rows,
                columns=columns,
                displayed_fields=displayed_fields,
                sort_by=sort_by,
                sort_dir=sort_dir,
                highlight=highlight,
            )
            payload["rows"] = projected
            payload["columns"] = cols
            payload["highlights"] = highlights
            payload["cards"] = clean_value(resolved.get("cards") or [], max_str=400, max_items=20)
        else:
            source_rows = resolved.get("rows")
            if source_rows is None and "items" in resolved:
                source_rows = resolved.get("items")
            if source_rows is None and "events" in resolved:
                source_rows = resolved.get("events")
            projected, cols, highlights = self._compact_rows(
                list(source_rows or []),
                columns=columns or resolved.get("columns"),
                displayed_fields=displayed_fields,
                sort_by=sort_by,
                sort_dir=sort_dir,
                highlight=highlight,
            )
            payload["rows"] = projected
            payload["columns"] = cols
            payload["highlights"] = highlights
        payload["row_count"] = len(payload.get("rows") or payload.get("roots") or [])
        meta = {
            "title": title or resolved.get("title_hint") or VIEW_REGISTRY[view]["label"],
            "subtitle": subtitle,
            "reason": reason,
            "view": view,
            "presentation_type": ptype,
            "presentation_mode": presentation_mode if presentation_mode in PRESENTATION_MODES else "panel",
            "evidence_id": payload.get("evidence_id"),
            "artifact_refs": [],
        }
        return payload, meta

    def build_table(self, session: dict[str, Any], request: ShowTableRequest) -> tuple[dict[str, Any], dict[str, Any]]:
        inline_rows = request.rows or (request.inline_data or {}).get("rows")
        if inline_rows is not None:
            if not isinstance(inline_rows, list) or len(inline_rows) > MAX_LIVE_ROWS:
                raise DFIRError(
                    f"inline table rows must be a list of at most {MAX_LIVE_ROWS} rows",
                    code="invalid_inline_data",
                )
            if any(not isinstance(row, dict) for row in inline_rows):
                raise DFIRError("each inline table row must be an object", code="invalid_inline_data")
            projected, cols, highlights = self._compact_rows(
                inline_rows,
                columns=request.columns or request.displayed_fields,
                displayed_fields=request.displayed_fields,
                sort_by=request.sort_by,
                sort_dir=request.sort_dir,
                highlight=request.highlight,
            )
            payload = {
                "presentation_type": "table",
                "view": None,
                "evidence_id": request.evidence_id,
                "filters": clean_value(request.filters, max_str=300, max_items=30),
                "rows": projected,
                "columns": cols,
                "row_count": len(projected),
                "highlights": highlights,
                "pagination": _pagination(len(projected), request.page, request.page_size or len(projected) or 1),
                "completeness": "complete",
                "warnings": [],
                "provenance": {"source": "bounded_inline_data", "validated": True},
                "data_source": {"kind": "inline", "rows": len(projected)},
            }
            return payload, {
                "title": request.title or "Compact table",
                "subtitle": request.subtitle,
                "reason": request.reason,
                "view": None,
                "presentation_type": "table",
                "presentation_mode": request.presentation_mode,
                "evidence_id": request.evidence_id,
                "artifact_refs": [],
            }
        view = request.view
        if not view:
            raise DFIRError(
                "workspace_show_table requires view or bounded inline rows",
                code="view_required",
            )
        return self._build_view_presentation(
            session,
            view=view,
            evidence_id=request.evidence_id,
            filters=request.filters,
            title=request.title,
            subtitle=request.subtitle,
            reason=request.reason,
            presentation_mode=request.presentation_mode,
            page=request.page,
            page_size=request.page_size,
            columns=request.columns,
            displayed_fields=request.displayed_fields,
            sort_by=request.sort_by,
            sort_dir=request.sort_dir,
            highlight=request.highlight,
            presentation_type="table",
        )

    def build_timeline(self, session: dict[str, Any], request: ShowTimelineRequest) -> tuple[dict[str, Any], dict[str, Any]]:
        events = request.events or (request.inline_data or {}).get("events")
        if events is not None:
            if not isinstance(events, list) or len(events) > MAX_LIVE_ROWS:
                raise DFIRError(
                    f"inline timeline events must be a list of at most {MAX_LIVE_ROWS} events",
                    code="invalid_inline_data",
                )
            if any(not isinstance(row, dict) for row in events):
                raise DFIRError("each inline timeline event must be an object", code="invalid_inline_data")
            rows, cols, highlights = self._compact_rows(
                events, highlight=request.highlight
            )
            payload = {
                "presentation_type": "timeline",
                "view": None,
                "evidence_id": request.evidence_id,
                "filters": {},
                "rows": rows,
                "columns": cols or ["timestamp", "title", "summary"],
                "row_count": len(rows),
                "highlights": highlights,
                "pagination": _pagination(len(rows), request.page, request.page_size or len(rows) or 1),
                "completeness": "complete",
                "warnings": [],
                "provenance": {"source": "bounded_inline_data", "validated": True},
                "data_source": {"kind": "inline", "rows": len(rows)},
            }
            return payload, {
                "title": request.title or "Timeline",
                "subtitle": request.subtitle,
                "reason": request.reason,
                "view": None,
                "presentation_type": "timeline",
                "presentation_mode": request.presentation_mode,
                "evidence_id": request.evidence_id,
                "artifact_refs": [],
            }
        view = self.validate_view(request.view)
        merged_filters = dict(request.filters or {})
        for key in (
            "time_from",
            "time_to",
            "source",
            "kind",
            "entity",
            "host",
            "keyword",
            "path",
            "hash_value",
            "timestamp_basis",
            "sort",
        ):
            value = getattr(request, key, None)
            if value not in (None, ""):
                merged_filters[key] = value
        return self._build_view_presentation(
            session,
            view=view,
            evidence_id=request.evidence_id,
            filters=merged_filters,
            title=request.title,
            subtitle=request.subtitle,
            reason=request.reason,
            presentation_mode=request.presentation_mode,
            page=request.page,
            page_size=request.page_size,
            highlight=request.highlight,
            presentation_type="timeline",
        )

    def build_graph(self, session: dict[str, Any], request: ShowGraphRequest) -> tuple[dict[str, Any], dict[str, Any]]:
        warnings: list[str] = []
        if request.view:
            self.validate_view(request.view)
        nodes = request.nodes
        edges = request.edges
        if nodes is None and isinstance(request.inline_data, dict) and request.inline_data.get("nodes"):
            try:
                nodes = [model_to_dict(item) if not isinstance(item, dict) else item for item in request.inline_data["nodes"]]
                edges = [model_to_dict(item) if not isinstance(item, dict) else item for item in request.inline_data.get("edges", [])]
            except Exception as exc:  # noqa: BLE001
                raise DFIRError("invalid inline graph data", code="invalid_inline_data") from exc
        if nodes is not None:
            if len(nodes) > MAX_INLINE_GRAPH_NODES:
                raise DFIRError(
                    f"inline graph may contain at most {MAX_INLINE_GRAPH_NODES} nodes",
                    code="invalid_inline_data",
                )
            if len(edges or []) > MAX_INLINE_GRAPH_EDGES:
                raise DFIRError(
                    f"inline graph may contain at most {MAX_INLINE_GRAPH_EDGES} edges",
                    code="invalid_inline_data",
                )
            node_dicts = []
            valid_ids = set()
            for node in nodes:
                raw = model_to_dict(node) if not isinstance(node, dict) else node
                node_id = str(raw.get("id") or "").strip()
                if not node_id:
                    raise DFIRError("graph node id is required", code="invalid_inline_data")
                valid_ids.add(node_id)
                node_dicts.append(
                    {
                        "id": node_id,
                        "label": bound_text(raw.get("label") or node_id, max_length=200),
                        "kind": bound_text(raw.get("kind") or "entity", max_length=60),
                        "group": str(raw.get("group") or ""),
                        "value": bound_text(raw.get("value") or "", max_length=200),
                        "metadata": bound_text(
                            json.dumps(raw.get("metadata") or {}, ensure_ascii=False, default=str),
                            max_length=600,
                        ),
                    }
                )
            edge_dicts = []
            for edge in edges or []:
                raw = model_to_dict(edge) if not isinstance(edge, dict) else edge
                source = str(raw.get("source") or "").strip()
                target = str(raw.get("target") or "").strip()
                if source not in valid_ids or target not in valid_ids:
                    raise DFIRError(
                        "graph edge references an unknown node",
                        code="invalid_inline_data",
                    )
                edge_dicts.append(
                    {
                        "source": source,
                        "target": target,
                        "label": bound_text(raw.get("label") or "", max_length=120),
                        "kind": bound_text(raw.get("kind") or "related", max_length=60),
                        "classification": str(raw.get("classification") or ""),
                    }
                )
            payload = {
                "presentation_type": "graph",
                "view": request.view,
                "evidence_id": request.evidence_id,
                "filters": clean_value(request.filters, max_str=300, max_items=30),
                "nodes": node_dicts,
                "edges": edge_dicts,
                "row_count": len(node_dicts),
                "pagination": _pagination(len(node_dicts), 1, max(1, len(node_dicts))),
                "completeness": "complete" if not warnings else "partial",
                "warnings": warnings,
                "provenance": {"source": "bounded_inline_data", "validated": True},
                "data_source": {"kind": "inline", "nodes": len(node_dicts), "edges": len(edge_dicts)},
            }
            return payload, {
                "title": request.title or "Relationship graph",
                "subtitle": request.subtitle,
                "reason": request.reason,
                "view": request.view,
                "presentation_type": "graph",
                "presentation_mode": request.presentation_mode,
                "evidence_id": request.evidence_id,
                "artifact_refs": [],
            }
        if request.entity_type and request.value:
            etype = request.entity_type.lower()
            if etype == "ip":
                kwargs = {"ip": request.value}
            elif etype == "domain":
                kwargs = {"domain": request.value}
            elif etype == "url":
                kwargs = {"url": request.value}
            elif etype in {"user", "sid"}:
                kwargs = {"sid" if etype == "sid" else "user": request.value}
            elif etype == "hash":
                return self._build_hash_graph(session, request, warnings)
            elif etype == "process":
                kwargs = {"process_key" if ":" in request.value else "pid" if request.value.isdigit() else "name": request.value}
            else:
                kwargs = {"value": request.value}
            if self.platform is None:
                raise DFIRError("Agent platform service is unavailable", code="platform_unavailable")
            if etype != "hash":
                result = self.platform.get_entity_relationships(
                    etype,
                    request.value,
                    case_id=session["case_id"],
                    evidence_id=request.evidence_id,
                    page=1,
                    page_size=max(1, min(100, request.limit * 2)),
                )
            else:
                result = {}
            items = result.get("data", {}).get("items", []) if isinstance(result, dict) else []
            allowed = set(session.get("evidence_ids") or [])
            if allowed:
                items = [i for i in items if not i.get("evidence_id") or i.get("evidence_id") in allowed]
            center_id = f"entity:{etype}:{request.value}"
            node_dicts = [
                {
                    "id": center_id,
                    "label": bound_text(request.value, max_length=200),
                    "kind": etype,
                    "group": "entity",
                    "value": request.value,
                    "metadata": "",
                }
            ]
            edge_dicts = []
            seen_ids = {center_id}
            for index, item in enumerate(items[: max(1, request.limit)]):
                subsystem = str(item.get("source_subsystem") or item.get("subsystem") or "artifact")
                record_id = str(item.get("source_record_id") or item.get("record_id") or index)
                node_id = f"{subsystem}:{item.get('artifact_type') or 'artifact'}:{record_id}"
                if node_id in seen_ids:
                    continue
                seen_ids.add(node_id)
                node_dicts.append(
                    {
                        "id": node_id,
                        "label": bound_text(item.get("title") or node_id, max_length=200),
                        "kind": str(item.get("artifact_type") or "artifact"),
                        "group": subsystem,
                        "value": str(item.get("source_record_id") or ""),
                        "metadata": bound_text(
                            json.dumps(
                                {
                                    "classification": item.get("classification"),
                                    "confidence": item.get("confidence"),
                                },
                                ensure_ascii=False,
                            ),
                            max_length=400,
                        ),
                    }
                )
                edge_dicts.append(
                    {
                        "source": center_id,
                        "target": node_id,
                        "label": bound_text(item.get("classification") or "related", max_length=80),
                        "kind": str(item.get("correlation_type") or "related"),
                        "classification": str(item.get("classification") or ""),
                    }
                )
            payload = {
                "presentation_type": "graph",
                "view": request.view,
                "evidence_id": request.evidence_id,
                "filters": clean_value(request.filters, max_str=300, max_items=30),
                "nodes": node_dicts,
                "edges": edge_dicts,
                "row_count": len(node_dicts),
                "pagination": _pagination(len(node_dicts), 1, max(1, len(node_dicts))),
                "completeness": "complete" if items else "partial",
                "warnings": warnings,
                "provenance": {
                    "source": "platform get_entity_relationships",
                    "entity_type": etype,
                    "value": request.value,
                },
                "data_source": {
                    "kind": "entity_relationships",
                    "entity_type": etype,
                    "value": request.value,
                    "evidence_id": request.evidence_id,
                },
            }
            return payload, {
                "title": request.title or f"Relationship graph: {request.value}",
                "subtitle": request.subtitle,
                "reason": request.reason,
                "view": request.view or "investigation.findings",
                "presentation_type": "graph",
                "presentation_mode": request.presentation_mode,
                "evidence_id": request.evidence_id,
                "artifact_refs": [],
            }
        if request.view:
            view = self.validate_view(request.view)
            resolved = self.resolve_view(
                session,
                view,
                evidence_id=request.evidence_id,
                filters=request.filters,
                page=1,
                page_size=MAX_LIVE_PAGE_SIZE,
            )
            if resolved.get("presentation_type") == "process_tree":
                node_dicts, edge_dicts = self._tree_to_graph(resolved.get("roots") or [])
                payload = {
                    "presentation_type": "graph",
                    "view": view,
                    "evidence_id": request.evidence_id or resolved.get("evidence_id"),
                    "filters": clean_value(request.filters, max_str=300, max_items=30),
                    "nodes": node_dicts,
                    "edges": edge_dicts,
                    "row_count": len(node_dicts),
                    "pagination": _pagination(len(node_dicts), 1, max(1, len(node_dicts))),
                    "completeness": resolved.get("completeness", "complete"),
                    "warnings": resolved.get("warnings") or [],
                    "provenance": resolved.get("provenance") or {},
                    "data_source": resolved.get("data_source"),
                }
                return payload, {
                    "title": request.title or "Process relationship graph",
                    "subtitle": request.subtitle,
                    "reason": request.reason,
                    "view": view,
                    "presentation_type": "graph",
                    "presentation_mode": request.presentation_mode,
                    "evidence_id": payload.get("evidence_id"),
                    "artifact_refs": [],
                }
            raise DFIRError(
                "graph requires inline nodes/edges, entity_type+value, or memory.process_tree view",
                code="graph_source_required",
            )
        raise DFIRError(
            "graph requires inline nodes/edges, entity_type+value, or a supported view",
            code="graph_source_required",
        )

    def _build_hash_graph(
        self, session: dict[str, Any], request: ShowGraphRequest, warnings: list[str]
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        if self.platform is None:
            raise DFIRError("Agent platform service is unavailable", code="platform_unavailable")
        result = self.platform.correlate_hash(
            str(request.value),
            case_id=session["case_id"],
            evidence_id=request.evidence_id,
            page=1,
            page_size=max(1, min(100, request.limit * 2)),
        )
        allowed = set(session.get("evidence_ids") or [])
        items = result.get("data", {}).get("items", [])
        if allowed:
            items = [i for i in items if not i.get("evidence_id") or i.get("evidence_id") in allowed]
        center_id = f"hash:{request.value}"
        nodes = [{"id": center_id, "label": bound_text(request.value, 200), "kind": "hash", "group": "entity", "value": request.value, "metadata": ""}]
        edges = []
        seen = {center_id}
        for index, item in enumerate(items[: max(1, request.limit)]):
            subsystem = str(item.get("source_subsystem") or "artifact")
            node_id = f"{subsystem}:{item.get('artifact_type') or 'artifact'}:{item.get('source_record_id') or index}"
            if node_id in seen:
                continue
            seen.add(node_id)
            nodes.append(
                {
                    "id": node_id,
                    "label": bound_text(item.get("title") or node_id, 200),
                    "kind": str(item.get("artifact_type") or "artifact"),
                    "group": subsystem,
                    "value": str(item.get("source_record_id") or ""),
                    "metadata": json.dumps({"classification": item.get("classification")}),
                }
            )
            edges.append(
                {
                    "source": center_id,
                    "target": node_id,
                    "label": bound_text(item.get("classification") or "related", 80),
                    "kind": "hash_match",
                    "classification": str(item.get("classification") or ""),
                }
            )
        payload = {
            "presentation_type": "graph",
            "view": request.view,
            "evidence_id": request.evidence_id,
            "filters": {"hash_value": request.value},
            "nodes": nodes,
            "edges": edges,
            "row_count": len(nodes),
            "pagination": _pagination(len(nodes), 1, max(1, len(nodes))),
            "completeness": "complete" if items else "partial",
            "warnings": warnings,
            "provenance": {"source": "platform correlate_hash", "hash": request.value},
            "data_source": {"kind": "hash_relationships", "value": request.value, "evidence_id": request.evidence_id},
        }
        return payload, {
            "title": request.title or f"Hash relationship graph: {request.value[:16]}",
            "subtitle": request.subtitle,
            "reason": request.reason,
            "view": request.view or "investigation.findings",
            "presentation_type": "graph",
            "presentation_mode": request.presentation_mode,
            "evidence_id": request.evidence_id,
            "artifact_refs": [],
        }

    @staticmethod
    def _tree_to_graph(roots: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        nodes: list[dict[str, Any]] = []
        edges: list[dict[str, Any]] = []
        seen: set[str] = set()

        def walk(node: dict[str, Any], parent_id: str | None) -> None:
            if len(nodes) >= MAX_INLINE_GRAPH_NODES:
                return
            node_id = str(
                node.get("process_key")
                or f"{node.get('pid')}:{node.get('offset')}"
                or node.get("pid")
                or len(nodes)
            )
            if node_id in seen:
                return
            seen.add(node_id)
            nodes.append(
                {
                    "id": node_id,
                    "label": bound_text(node.get("image_name") or node.get("name") or str(node.get("pid") or "process"), 180),
                    "kind": "memory_process",
                    "group": f"pid:{node.get('pid')}",
                    "value": str(node.get("pid") or ""),
                    "metadata": bound_text(
                        f"pid={node.get('pid')} ppid={node.get('ppid')} create={node.get('create_time') or 'n/a'}",
                        300,
                    ),
                }
            )
            if parent_id:
                edges.append(
                    {
                        "source": parent_id,
                        "target": node_id,
                        "label": "child",
                        "kind": "parent_child",
                        "classification": "strong_correlation",
                    }
                )
            for child in node.get("children") or node.get("__children") or []:
                if isinstance(child, dict):
                    walk(child, node_id)

        for root in roots:
            if isinstance(root, dict):
                walk(root, None)
        return nodes, edges

    def build_chart(self, session: dict[str, Any], request: ShowChartRequest) -> tuple[dict[str, Any], dict[str, Any]]:
        labels: list[str] = []
        series: list[dict[str, Any]] = []
        warnings: list[str] = []
        provenance: dict[str, Any] = {"source": "bounded_inline_data", "validated": True}
        data_source: dict[str, Any] = {"kind": "inline"}
        cards: list[dict[str, Any]] = []
        inline = request.inline_data if isinstance(request.inline_data, dict) else {}
        raw_labels = request.labels if request.labels is not None else inline.get("labels")
        raw_values = request.values if request.values is not None else inline.get("values")
        raw_series = request.series if request.series is not None else inline.get("series")
        raw_rows = request.rows if request.rows is not None else inline.get("rows")
        if raw_labels is not None or raw_values is not None or raw_series is not None or raw_rows is not None:
            if raw_rows is not None:
                if not isinstance(raw_rows, list) or len(raw_rows) > MAX_CHART_POINTS * 5:
                    raise DFIRError("chart rows exceed the allowed size", code="invalid_inline_data")
                for row in raw_rows:
                    if not isinstance(row, dict):
                        raise DFIRError("chart rows must be objects", code="invalid_inline_data")
                raw_labels = [str(row.get(request.label_field) or "")[:80] for row in raw_rows][:MAX_CHART_POINTS]
                raw_values = []
                for row in raw_rows[:MAX_CHART_POINTS]:
                    try:
                        raw_values.append(float(row.get(request.value_field) or 0))
                    except (TypeError, ValueError):
                        raw_values.append(0.0)
            if raw_series is not None:
                for item in raw_series[:8]:
                    data = model_to_dict(item) if not isinstance(item, dict) else item
                    values = data.get("values") or []
                    cleaned_values = []
                    for value in values[:MAX_CHART_POINTS]:
                        try:
                            number = float(value)
                        except (TypeError, ValueError):
                            number = 0.0
                        if number != number or number in (float("inf"), float("-inf")):
                            raise DFIRError("chart values must be finite numbers", code="invalid_inline_data")
                        cleaned_values.append(round(number, 4))
                    series.append(
                        {
                            "name": bound_text(data.get("name") or f"series-{len(series) + 1}", 80),
                            "values": cleaned_values,
                        }
                    )
                labels = [bound_text(label, 80) for label in (raw_labels or [])][:MAX_CHART_POINTS]
            if raw_values is not None and not series:
                cleaned = []
                for value in list(raw_values)[:MAX_CHART_POINTS]:
                    try:
                        number = float(value)
                    except (TypeError, ValueError):
                        raise DFIRError("chart values must be numbers", code="invalid_inline_data") from None
                    if number != number or number in (float("inf"), float("-inf")):
                        raise DFIRError("chart values must be finite numbers", code="invalid_inline_data")
                    cleaned.append(round(number, 4))
                labels = [bound_text(label, 80) for label in (raw_labels or [str(i + 1) for i in range(len(cleaned))])][:MAX_CHART_POINTS]
                series = [{"name": "value", "values": cleaned}]
            if not labels:
                labels = [str(i + 1) for i in range(max((len(s["values"]) for s in series), default=0))]
        else:
            view = request.view
            if not view:
                raise DFIRError(
                    "workspace_show_chart requires view or inline labels/values/series/rows",
                    code="view_required",
                )
            view = self.validate_view(view)
            resolved = self.resolve_view(
                session,
                view,
                evidence_id=request.evidence_id,
                filters=request.filters,
                page=1,
                page_size=MAX_LIVE_PAGE_SIZE,
            )
            rows = resolved.get("rows") or []
            group_by = request.group_by or (request.filters or {}).get("group_by")
            counts: dict[str, int] = {}
            if group_by:
                for row in rows:
                    key = str(row.get(group_by) or "unknown")[:80]
                    counts[key] = counts.get(key, 0) + 1
            else:
                label_field = request.label_field
                if not label_field or label_field == "label":
                    for candidate in ("category", "source", "protocol", "channel", "domain", "extension", "qname", "state", "image_name", "kind", "severity"):
                        if any(candidate in row for row in rows[:5]):
                            label_field = candidate
                            break
                numeric_field = request.value_field if request.value_field != "value" else None
                if numeric_field and any(numeric_field in row for row in rows[:5]):
                    for row in rows[:MAX_CHART_POINTS]:
                        labels.append(bound_text(row.get(label_field) or "", 80))
                        try:
                            val = float(row.get(numeric_field) or 0)
                        except (TypeError, ValueError):
                            val = 0.0
                        if len(series) == 0:
                            series.append({"name": numeric_field, "values": []})
                        series[0]["values"].append(round(val, 4))
                else:
                    for row in rows:
                        key = str(row.get(label_field) or "unknown")[:80]
                        counts[key] = counts.get(key, 0) + 1
            if counts:
                ordered = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:MAX_CHART_POINTS]
                labels = [k for k, _ in ordered]
                series = [{"name": request.group_by or "count", "values": [v for _, v in ordered]}]
            warnings.extend(resolved.get("warnings") or [])
            provenance = resolved.get("provenance") or {}
            data_source = resolved.get("data_source") or {"kind": "view", "view": view}
            cards = resolved.get("cards") or []
        if not series:
            labels = []
        payload = {
            "presentation_type": "chart",
            "view": request.view,
            "chart_type": request.chart_type,
            "evidence_id": request.evidence_id,
            "filters": clean_value(request.filters, max_str=300, max_items=30),
            "labels": labels[:MAX_CHART_POINTS],
            "series": series[:8],
            "row_count": len(labels),
            "pagination": _pagination(len(labels), 1, max(1, len(labels))),
            "completeness": "complete" if not warnings else "partial",
            "warnings": warnings,
            "provenance": provenance,
            "data_source": data_source,
            "cards": cards,
        }
        return payload, {
            "title": request.title or "Chart",
            "subtitle": request.subtitle,
            "reason": request.reason,
            "view": request.view,
            "presentation_type": "chart",
            "presentation_mode": request.presentation_mode,
            "evidence_id": request.evidence_id,
            "artifact_refs": [],
        }

    def build_file(self, session: dict[str, Any], request: ShowFileRequest) -> tuple[dict[str, Any], dict[str, Any]]:
        warnings: list[str] = []
        limit = max(1, min(int(request.limit or 65536), 256 * 1024))
        offset = max(0, int(request.offset or 0))
        if request.evidence_id and request.entry_id is not None:
            record = self.validate_evidence(session, request.evidence_id)
            if getattr(record, "evidence_kind", "disk") == "memory":
                raise DFIRError(
                    "file preview requires disk evidence; use memory views for memory dumps",
                    code="evidence_kind_mismatch",
                )
            try:
                result = self.services.preview.preview(
                    record,
                    int(request.entry_id),
                    mode=request.mode or "auto",
                    offset=offset,
                    limit=limit,
                ).to_dict()
            except Exception as exc:  # noqa: BLE001
                raise DFIRError(str(exc), code=getattr(exc, "code", "preview_unavailable")) from exc
            artifact_ref = self.normalize_artifact_ref(
                session,
                {
                    "kind": "filesystem_entry",
                    "evidence_id": record.evidence_id,
                    "entry_id": int(request.entry_id),
                },
            )
            preview = {
                key: result.get(key)
                for key in (
                    "filename",
                    "evidence_path",
                    "detected_type",
                    "preview_mode",
                    "encoding",
                    "offset",
                    "returned_bytes",
                    "total_size",
                    "truncated",
                    "content",
                    "mime_type",
                    "lines_returned",
                    "next_offset",
                    "has_more",
                    "sha256",
                    "state",
                    "warnings",
                )
            }
            warnings.extend(str(w) for w in (result.get("warnings") or []))
            provenance = {
                "source": "file preview (read-only derived copy)",
                "evidence_id": record.evidence_id,
                "entry_id": int(request.entry_id),
                "bounded": True,
            }
            title = request.title or f"File preview: {result.get('filename') or request.entry_id}"
        elif request.item_id:
            case_id = request.case_id or session["case_id"]
            if case_id != session["case_id"]:
                raise DFIRError("case file outside session case", code="evidence_outside_session_scope")
            if self.platform is not None:
                envelope_payload = self.platform.catalog.case_file_preview(
                    case_id, str(request.item_id), limit=limit
                )
                data = envelope_payload.get("data", {})
                preview = {
                    "filename": data.get("filename"),
                    "detected_type": data.get("kind"),
                    "preview_mode": data.get("kind"),
                    "content": data.get("preview"),
                    "size": data.get("size"),
                    "returned_bytes": data.get("bytes_returned"),
                    "truncated": data.get("truncated"),
                    "sha256": data.get("sha256"),
                    "kind": data.get("kind"),
                    "analysis": data.get("analysis"),
                }
                warnings.extend(str(w) for w in (envelope_payload.get("warnings") or []))
            else:
                raise DFIRError("Agent platform service is unavailable", code="platform_unavailable")
            artifact_ref = self.normalize_artifact_ref(
                session, {"kind": "case_file", "case_id": case_id, "item_id": str(request.item_id)}
            )
            provenance = {"source": "case file attachment preview", "case_id": case_id, "item_id": request.item_id, "bounded": True}
            title = request.title or f"File preview: {preview.get('filename') or request.item_id}"
        else:
            raise DFIRError(
                "workspace_show_file requires evidence_id+entry_id or case_id+item_id",
                code="file_reference_required",
            )
        payload = {
            "presentation_type": "file_preview",
            "view": None,
            "evidence_id": request.evidence_id,
            "filters": {},
            "preview": clean_value(preview, max_str=2400, max_items=40, max_keys=40),
            "row_count": 1,
            "pagination": _pagination(1, 1, 1),
            "completeness": "partial" if preview.get("truncated") else "complete",
            "warnings": list(dict.fromkeys(warnings)),
            "provenance": provenance,
            "artifact_refs": [artifact_ref] if artifact_ref else [],
            "data_source": {"kind": "file", "artifact_ref": artifact_ref},
        }
        return payload, {
            "title": title,
            "subtitle": None,
            "reason": request.reason,
            "view": None,
            "presentation_type": "file_preview",
            "presentation_mode": request.presentation_mode,
            "evidence_id": request.evidence_id,
            "artifact_refs": [artifact_ref] if artifact_ref else [],
        }

    def build_artifact(self, session: dict[str, Any], request: ShowArtifactRequest) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        artifacts: list[dict[str, Any]] = []
        ref = request.artifact
        if ref is None and request.artifact_kind:
            ref = ArtifactRef(kind=request.artifact_kind)
        if ref is not None:
            normalized = self.normalize_artifact_ref(session, ref)
            artifacts.append(normalized)  # type: ignore[arg-type]
        detail = None
        if artifacts:
            detail = self.resolve_artifact_detail(session, artifacts[0])
            if detail.get("target_url"):
                artifacts[0]["target_url"] = detail["target_url"]
        view = request.view
        if view:
            view = self.validate_view(view)
        inline = request.inline_data
        if view:
            view_payload, meta = self._build_view_presentation(
                session,
                view=view,
                evidence_id=request.evidence_id,
                filters=request.filters,
                title=request.title,
                subtitle=request.subtitle,
                reason=request.reason,
                presentation_mode=request.presentation_mode,
                page=request.page,
                page_size=request.page_size,
                displayed_fields=request.displayed_fields,
                sort_by=request.sort_by,
                sort_dir=request.sort_dir,
                highlight=request.highlight,
                presentation_type=None,
            )
            if detail:
                view_payload["artifact_detail"] = detail
                view_payload["presentation_type"] = view_payload.get("presentation_type") or "artifact"
            if inline is not None and not view_payload.get("rows"):
                bounded = bound_payload(inline, max_bytes=16 * 1024)
                view_payload["inline_data"] = bounded
                view_payload["provenance"] = {"source": "bounded_inline_data", "validated": True}
            if detail:
                meta["title"] = request.title or detail.get("title") or meta.get("title")
            meta["artifact_refs"] = [a for a in artifacts if a]
            return view_payload, meta, artifacts
        if detail:
            payload = {
                "presentation_type": "artifact",
                "view": None,
                "evidence_id": request.evidence_id or detail.get("evidence_id"),
                "filters": clean_value(request.filters, max_str=300, max_items=30),
                "artifact": artifacts[0],
                "artifact_detail": detail,
                "fields": detail.get("fields") or {},
                "row_count": len(detail.get("fields") or {}),
                "pagination": _pagination(1, 1, 1),
                "completeness": "partial" if detail.get("warnings") else "complete",
                "warnings": detail.get("warnings") or [],
                "provenance": detail.get("provenance") or {"source": "artifact detail"},
                "artifact_refs": artifacts,
                "data_source": {"kind": "artifact", "artifact_ref": artifacts[0]},
            }
            return payload, {
                "title": request.title or detail.get("title") or "Artifact detail",
                "subtitle": request.subtitle,
                "reason": request.reason,
                "view": None,
                "presentation_type": "artifact",
                "presentation_mode": request.presentation_mode,
                "evidence_id": payload.get("evidence_id"),
                "artifact_refs": artifacts,
            }, artifacts
        if inline is not None:
            bounded = bound_payload(inline, max_bytes=16 * 1024)
            payload = {
                "presentation_type": "key_value" if isinstance(bounded, dict) else "artifact",
                "view": None,
                "evidence_id": request.evidence_id,
                "filters": {},
                "fields": bounded if isinstance(bounded, dict) else {"value": bounded},
                "row_count": len(bounded) if isinstance(bounded, dict) else 1,
                "pagination": _pagination(1, 1, 1),
                "completeness": "complete",
                "warnings": ["Artifact content was provided as bounded inline agent summary, not resolved from a forensic store."],
                "provenance": {"source": "bounded_inline_data", "validated": True},
                "artifact_refs": [],
                "data_source": {"kind": "inline"},
            }
            return payload, {
                "title": request.title or "Artifact summary",
                "subtitle": request.subtitle,
                "reason": request.reason,
                "view": None,
                "presentation_type": payload["presentation_type"],
                "presentation_mode": request.presentation_mode,
                "evidence_id": request.evidence_id,
                "artifact_refs": [],
            }, []
        raise DFIRError(
            "workspace_show_artifact requires view, artifact reference, or bounded inline_data",
            code="artifact_reference_required",
        )

    def build_update_payload(
        self, session: dict[str, Any], request: PublishUpdateRequest
    ) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        refs = []
        for ref in request.related_refs:
            normalized = self.normalize_artifact_ref(session, ref)
            if normalized:
                refs.append(normalized)
        if request.suggested_view:
            self.validate_view(request.suggested_view)
        finding_ids = [str(x) for x in request.related_finding_ids if str(x).strip()][:30]
        missing_findings = []
        for fid in finding_ids:
            if not self.service.store.get_finding(fid):
                missing_findings.append(fid)
        if missing_findings:
            raise DFIRError(
                "related finding id(s) not found in this session",
                code="finding_not_found",
                details={"finding_ids": missing_findings},
            )
        payload = {
            "presentation_type": "update",
            "view": request.suggested_view,
            "kind": request.kind,
            "title": bound_text(request.title, max_length=300),
            "message": bound_text(request.message, max_length=8000),
            "related_finding_ids": finding_ids,
            "related_refs": refs,
            "suggested_view": request.suggested_view,
            "suggested_filters": clean_value(request.suggested_filters, max_str=300, max_items=30),
            "filters": clean_value(request.suggested_filters, max_str=300, max_items=30),
            "evidence_id": request.evidence_id,
            "reason": request.reason,
            "row_count": 1,
            "pagination": _pagination(1, 1, 1),
            "completeness": "complete",
            "warnings": [],
            "provenance": {"source": "agent published update"},
            "artifact_refs": refs,
        }
        return payload, {
            "title": request.title,
            "subtitle": request.kind,
            "reason": request.reason,
            "view": request.suggested_view,
            "presentation_type": "update",
            "presentation_mode": request.presentation_mode,
            "evidence_id": request.evidence_id,
            "artifact_refs": refs,
        }, refs

    def build_report_payload(
        self, session: dict[str, Any], request: PublishReportRequest
    ) -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        if len(request.sections) > MAX_REPORT_SECTIONS:
            raise DFIRError(
                f"report may contain at most {MAX_REPORT_SECTIONS} sections",
                code="invalid_report",
            )
        refs: list[dict[str, Any]] = []
        for ref in request.related_refs:
            normalized = self.normalize_artifact_ref(session, ref)
            if normalized:
                refs.append(normalized)
        sections = []
        for section in request.sections:
            section_refs = []
            for ref in section.artifact_refs:
                normalized = self.normalize_artifact_ref(session, ref)
                if normalized:
                    section_refs.append(normalized)
                    refs.append(normalized)
            sections.append(
                {
                    "heading": bound_text(section.heading, max_length=200),
                    "body": bound_text(section.body, max_length=12000),
                    "artifact_refs": section_refs,
                    "finding_ids": [str(x) for x in section.finding_ids if str(x).strip()][:30],
                }
            )
        finding_ids = [str(x) for x in request.finding_ids if str(x).strip()][:50]
        missing = [
            fid
            for fid in finding_ids
            if not self.service.store.get_finding(fid)
        ]
        if missing:
            raise DFIRError(
                "report finding id(s) not found in this session",
                code="finding_not_found",
                details={"finding_ids": missing},
            )
        payload = {
            "presentation_type": "report",
            "view": None,
            "title": bound_text(request.title, max_length=300),
            "executive_summary": bound_text(request.executive_summary, max_length=12000),
            "sections": sections,
            "finding_ids": finding_ids,
            "related_refs": refs,
            "limitations": bound_text(request.limitations, max_length=4000),
            "evidence_id": request.evidence_id,
            "row_count": len(sections),
            "pagination": _pagination(len(sections), 1, max(1, len(sections))),
            "completeness": "complete",
            "warnings": [],
            "provenance": {"source": "agent published investigation report"},
            "artifact_refs": refs,
        }
        return payload, {
            "title": request.title,
            "subtitle": "Investigation report",
            "reason": None,
            "view": None,
            "presentation_type": "report",
            "presentation_mode": request.presentation_mode,
            "evidence_id": request.evidence_id,
            "artifact_refs": refs,
        }, refs

    def validate_finding_fields(self, request: HighlightFindingRequest) -> dict[str, Any]:
        fields: dict[str, Any] = {}
        if request.verification is not None:
            fields['verification']=request.verification
        if request.title is not None:
            title = bound_text(request.title, max_length=300).strip()
            if not title:
                raise DFIRError("finding title cannot be empty", code="invalid_finding")
            fields["title"] = title
        if request.severity is not None:
            severity = str(request.severity).strip().lower()
            if severity not in SEVERITIES:
                raise DFIRError(
                    f"invalid severity: {request.severity}",
                    code="invalid_finding",
                    details={"allowed": list(SEVERITIES)},
                )
            fields["severity"] = severity
        if request.confidence is not None:
            confidence = str(request.confidence).strip().lower()
            if confidence not in CONFIDENCES:
                raise DFIRError(
                    f"invalid confidence: {request.confidence}",
                    code="invalid_finding",
                    details={"allowed": list(CONFIDENCES)},
                )
            fields["confidence"] = confidence
        if request.classification is not None:
            fields["classification"] = bound_text(request.classification, max_length=120)
        if request.behavior is not None:
            fields["behavior"] = bound_text(request.behavior, max_length=6000)
        if request.indicators is not None:
            fields["indicators"] = [model_to_dict(item) for item in request.indicators]
        if request.description is not None:
            fields["description"] = bound_text(request.description, max_length=6000)
        if request.limitations is not None:
            fields["limitations"] = bound_text(request.limitations, max_length=3000)
        if request.supporting_refs:
            fields["supporting_refs"] = [
                ref
                for ref in (self.normalize_artifact_ref(None, item) for item in [])
                if ref
            ]
        return fields


def safe_query(value: Any) -> str | None:
    text = str(value or "").strip()
    return text or None
