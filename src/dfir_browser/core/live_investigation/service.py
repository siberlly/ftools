"""Live AI Investigation Workspace orchestration layer."""
from __future__ import annotations

import hashlib
import json
import logging
import time
import uuid
from typing import Any, Callable

from ..errors import DFIRError
from ..models import TRUST_LABEL, utc_now_iso
from ..platform.common import normalize_status
from .events import (
    bound_payload,
    bound_text,
    clean_value,
    compact_arguments,
    extract_result_refs,
    is_job_status_tool,
    is_job_trigger_tool,
    sanitize_error,
)
from .models import (
    ACTIVE_SESSION_STATUSES,
    ARTIFACT_KINDS,
    CONFIDENCES,
    NOTE_KINDS,
    REQUEST_ACTIONS,
    REQUEST_STATUS_LABELS,
    REQUEST_STATUSES,
    REQUEST_TERMINAL_STATUSES,
    REQUEST_WAITING_STATUSES,
    SCHEMA_VERSION,
    SEVERITIES,
    TERMINAL_JOB_STATUSES,
    TERMINAL_SESSION_STATUSES,
    VIEW_MODES,
    HighlightFindingRequest,
    HumanRequestCreate,
    NoteCreate,
    PreferenceUpdate,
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
from .presenter import MAX_LIVE_PAGE_SIZE, WorkspacePresenter, _pagination
from .store import LiveInvestigationStore

logger = logging.getLogger("dfir_browser.live_investigation")

MAX_PRESENTATION_BYTES = 256 * 1024
MAX_SESSION_RESULT_REFS = 100
MAX_LIST_PAGE_SIZE = 100


def _now() -> str:
    return utc_now_iso()


def _hash_json(value: Any) -> str:
    raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha1(raw.encode("utf-8")).hexdigest()


def _elapsed_seconds(start: Any, end: Any) -> float | None:
    if not start or not end:
        return None
    from datetime import datetime, timezone

    try:
        first = datetime.fromisoformat(str(start).replace("Z", "+00:00"))
        second = datetime.fromisoformat(str(end).replace("Z", "+00:00"))
    except ValueError:
        return None
    if first.tzinfo is None:
        first = first.replace(tzinfo=timezone.utc)
    if second.tzinfo is None:
        second = second.replace(tzinfo=timezone.utc)
    return round((second - first).total_seconds(), 2)


class LiveInvestigationService:
    def __init__(self, services) -> None:
        self.services = services
        self.settings = services.settings
        self.store = LiveInvestigationStore(self.settings.live_investigation_database())
        self.presenter = WorkspacePresenter(self)

    # ------------------------------------------------------------------ helpers
    def _session_or_raise(self, session_id: str | None) -> dict[str, Any]:
        if not session_id or not str(session_id).strip():
            raise DFIRError("session_id is required", code="session_id_required")
        session = self.store.get_session(str(session_id).strip())
        if session is None:
            raise DFIRError(
                f"investigation session not found: {session_id}",
                code="session_not_found",
                details={"session_id": session_id},
            )
        return session

    def _require_open_session(self, session_id: str | None) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        if session["status"] in TERMINAL_SESSION_STATUSES:
            raise DFIRError(
                f"investigation session is {session['status']} and does not accept live updates",
                code="session_closed",
                details={"session_id": session["session_id"], "status": session["status"]},
            )
        return session

    def _snapshot_scope(
        self, case_id: str, evidence_ids: list[str] | None
    ) -> tuple[list[str], list[dict[str, Any]]]:
        try:
            self.services.cases.get(case_id)
        except Exception as exc:  # noqa: BLE001
            raise DFIRError(
                f"case not found: {case_id}",
                code="case_not_found",
                details={"case_id": case_id},
            ) from exc
        all_case_evidence = [
            ev for ev in self.services.evidence.list()
            if getattr(ev, "case_id", "case01") == case_id
        ]
        if evidence_ids is None:
            ids = [ev.evidence_id for ev in all_case_evidence]
        else:
            ids = []
            for raw in evidence_ids:
                eid = str(raw).strip()
                if eid and eid not in ids:
                    ids.append(eid)
        scope: list[dict[str, Any]] = []
        for eid in ids:
            try:
                record = self.services.evidence.get(eid)
            except Exception as exc:  # noqa: BLE001
                raise DFIRError(
                    f"evidence not found: {eid}",
                    code="evidence_not_found",
                    details={"evidence_id": eid},
                ) from exc
            if getattr(record, "case_id", "case01") != case_id:
                raise DFIRError(
                    "evidence does not belong to the requested case",
                    code="evidence_case_mismatch",
                    details={"evidence_id": eid, "case_id": case_id},
                )
            scope.append(
                {
                    "evidence_id": eid,
                    "filename": record.filename,
                    "source_sha256": record.source_sha256,
                    "evidence_kind": getattr(record, "evidence_kind", "disk"),
                    "exists": True,
                }
            )
        return ids, scope

    def evidence_state(self, session: dict[str, Any]) -> dict[str, Any]:
        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        overall = "current"
        for snapshot in session.get("evidence_scope") or []:
            eid = str(snapshot.get("evidence_id"))
            try:
                record = self.services.evidence.get(eid)
                exists = True
            except Exception:  # noqa: BLE001
                record = None
                exists = False
            current_sha = getattr(record, "source_sha256", None) if record else None
            snapshot_sha = snapshot.get("source_sha256")
            case_matches = (
                record is not None
                and getattr(record, "case_id", "case01") == session["case_id"]
            )
            if not exists:
                status = "unavailable"
                warnings.append(f"Evidence {eid} is no longer registered.")
                overall = "unavailable"
            elif not case_matches:
                status = "unavailable"
                warnings.append(f"Evidence {eid} no longer belongs to case {session['case_id']}.")
                overall = "unavailable"
            elif snapshot_sha and current_sha and current_sha != snapshot_sha:
                status = "stale"
                warnings.append(
                    f"Evidence {eid} source SHA-256 changed since the session was created."
                )
                if overall != "unavailable":
                    overall = "stale"
            else:
                status = "current"
            item = {
                "evidence_id": eid,
                "filename": snapshot.get("filename"),
                "evidence_kind": snapshot.get("evidence_kind"),
                "snapshot_sha256": snapshot_sha,
                "current_sha256": current_sha,
                "exists": exists,
                "case_matches": bool(case_matches),
                "status": status,
            }
            if record is not None:
                item["current_filename"] = record.filename
                item["current_evidence_kind"] = getattr(record, "evidence_kind", "disk")
            items.append(item)
        return {
            "status": overall,
            "items": items,
            "warnings": list(dict.fromkeys(warnings)),
            "summary": (
                "all evidence snapshots match"
                if overall == "current"
                else f"evidence scope is {overall}"
            ),
        }

    def evidence_fingerprint(self, session: dict[str, Any]) -> str:
        state = self.evidence_state(session)
        payload: dict[str, Any] = {
            "evidence": [
                {
                    "evidence_id": item["evidence_id"],
                    "status": item["status"],
                    "snapshot_sha256": item["snapshot_sha256"],
                    "current_sha256": item["current_sha256"],
                }
                for item in state["items"]
            ],
            "artifact_states": {},
            "case_files": [],
            "case_updated_at": None,
        }
        catalog = getattr(self.services.platform, "catalog", None)
        for item in state["items"]:
            eid = item["evidence_id"]
            kind = item.get("evidence_kind") or item.get("current_evidence_kind") or "disk"
            if item["status"] == "current" and catalog is not None:
                try:
                    payload["artifact_states"][eid] = catalog.artifact_state(
                        eid, evidence_kind=kind
                    )
                except Exception:  # noqa: BLE001
                    payload["artifact_states"][eid] = {"status": "unavailable"}
        try:
            case_record = self.services.cases.get(session["case_id"])
            payload["case_updated_at"] = case_record.updated_at
            for manifest in self.services.cases.list_files(session["case_id"]):
                entry = {
                    "id": manifest.get("id"),
                    "name": manifest.get("name"),
                    "size": manifest.get("size"),
                    "sha256": manifest.get("sha256"),
                    "added_at": manifest.get("added_at"),
                }
                try:
                    path, _ = self.services.cases.file_for_download(
                        session["case_id"], manifest["id"]
                    )
                    if catalog is not None and self.presenter._is_pcap_file(path):
                        entry["pcap_state"] = catalog._pcap_state(path)
                except Exception:  # noqa: BLE001
                    pass
                payload["case_files"].append(entry)
        except Exception:  # noqa: BLE001
            pass
        return _hash_json(payload)

    def _session_summary(self, session: dict[str, Any]) -> dict[str, Any]:
        state = self.evidence_state(session)
        latest = self.store.latest_event(session["session_id"])
        counts = self.store.session_counts(session["session_id"])
        return {
            "session_id": session["session_id"],
            "case_id": session["case_id"],
            "evidence_ids": session.get("evidence_ids") or [],
            "objective": session.get("objective") or "",
            "agent_id": session.get("agent_id") or "",
            "status": session["status"],
            "created_at": session.get("created_at"),
            "started_at": session.get("started_at"),
            "updated_at": session.get("updated_at"),
            "completed_at": session.get("completed_at"),
            "agent_last_seen_at": session.get("agent_last_seen_at"),
            "agent_connection": self.agent_connection(session),
            "current_view": session.get("current_view"),
            "summary": session.get("summary"),
            "warnings": session.get("warnings") or [],
            "counts": counts,
            "latest_event_id": latest.get("event_id") if latest else None,
            "latest_seq": latest.get("seq") if latest else 0,
            "evidence_state": {"status": state["status"], "warnings": state["warnings"]},
            "preferences": session.get("preferences") or {"mode": "follow", "preferences": {}},
            "pending_requests_count": self.store.count_requests(
                session["session_id"], statuses=REQUEST_WAITING_STATUSES
            ),
        }

    # ------------------------------------------------------------------ request responsiveness
    def mark_agent_active(
        self, session_id: str | None, *, agent_id: str | None = None
    ) -> dict[str, Any] | None:
        if not session_id:
            return None
        try:
            return self.store.touch_agent_activity(str(session_id), agent_id=agent_id)
        except Exception:  # noqa: BLE001 - presence tracking is best effort
            return None

    def agent_connection(self, session: dict[str, Any] | str) -> dict[str, Any]:
        if isinstance(session, str):
            session = self._session_or_raise(session)
        last_seen = session.get("agent_last_seen_at")
        seconds: float | None = None
        if last_seen:
            seconds = _elapsed_seconds(last_seen, _now())
            if seconds is None:
                seconds = None
        if last_seen is None or seconds is None:
            state = "unknown"
        elif seconds <= 120:
            state = "active"
        elif seconds <= 900:
            state = "idle"
        else:
            state = "stale"
        return {
            "state": state,
            "last_seen_at": last_seen,
            "seconds_since_last_seen": round(seconds, 2) if seconds is not None else None,
            "source": "mcp_session_and_tool_activity",
            "note": (
                "Derived from the last MCP session/tool activity for this session. "
                "A stdio MCP client cannot be woken between LLM turns; requests are "
                "delivered through the shared SQLite queue and the Agent polls for them."
            ),
        }

    def _request_view(self, request: dict[str, Any]) -> dict[str, Any]:
        item = dict(request)
        status = str(item.get("status") or "pending")
        item["status_label"] = REQUEST_STATUS_LABELS.get(status, status)
        item["terminal"] = status in REQUEST_TERMINAL_STATUSES
        created = item.get("created_at")
        if status in REQUEST_TERMINAL_STATUSES:
            end = item.get("completed_at") or item.get("responded_at")
        else:
            end = _now()
        if created:
            elapsed = _elapsed_seconds(created, end)
            item["waiting_seconds"] = round(elapsed, 2) if elapsed is not None else None
            item["elapsed_seconds"] = item["waiting_seconds"]
            item["waiting_for_agent"] = status in {"pending", "acknowledged"}
            item["processing"] = status in {"processing", "in_progress"}
        else:
            item["waiting_seconds"] = None
            item["waiting_for_agent"] = False
            item["processing"] = False
        return item

    def pending_request_digest(self, session_id: str) -> dict[str, Any]:
        self._session_or_raise(session_id)
        requests = self.store.list_requests(
            session_id, status=list(REQUEST_WAITING_STATUSES), limit=200
        )
        views = [self._request_view(item) for item in requests]
        status_counts: dict[str, int] = {}
        for item in views:
            key = str(item.get("status") or "pending")
            status_counts[key] = status_counts.get(key, 0) + 1
        oldest = min(
            (str(item.get("created_at") or "") for item in views if item.get("created_at")),
            default=None,
        )
        oldest_wait = _elapsed_seconds(oldest, _now()) if oldest else None
        actions: list[str] = []
        if views:
            actions.append("investigation_pending_requests")
            if any(item.get("status") == "pending" for item in views):
                actions.append("investigation_request_acknowledge")
            if any(item.get("status") in {"pending", "acknowledged"} for item in views):
                actions.append("investigation_request_claim")
            if any(item.get("status") in {"processing", "in_progress", "acknowledged"} for item in views):
                actions.append("investigation_request_respond")
        return {
            "pending_requests_count": len(views),
            "pending_request_ids": [item.get("request_id") for item in views],
            "pending_request_statuses": {
                item.get("request_id"): item.get("status") for item in views
            },
            "status_counts": status_counts,
            "oldest_created_at": oldest,
            "oldest_waiting_seconds": round(oldest_wait, 2) if oldest_wait is not None else None,
            "recommended_next_actions": actions,
            "delivery_mode": "polling_fallback",
            "push_supported": False,
            "note": (
                "Cross-process human requests are stored in SQLite. MCP stdio clients cannot "
                "receive a server push that wakes an LLM between turns; poll "
                "investigation_pending_requests between long tasks and before finishing a turn."
            ),
        }

    def recent_requests(self, session_id: str, *, limit: int = 30) -> list[dict[str, Any]]:
        self._session_or_raise(session_id)
        items = self.store.list_requests(session_id, limit=200)
        views = [self._request_view(item) for item in items[-max(1, int(limit)):]]
        views.sort(key=lambda item: str(item.get("updated_at") or item.get("created_at") or ""), reverse=True)
        return views

    # ------------------------------------------------------------------ optional auto_live mode
    def ensure_auto_live_session(
        self, tool_name: str, arguments: Any
    ) -> dict[str, Any] | None:
        """Create or reuse one auto-linked session for the tool's case/evidence scope."""
        data = model_to_dict(arguments or {})
        evidence_id = self._first_evidence_id(arguments)
        case_id = None
        if isinstance(data, dict):
            case_id = data.get("case_id")
            request = data.get("request")
            if not case_id and isinstance(request, dict):
                case_id = request.get("case_id")
            scope = data.get("scope")
            if not case_id and isinstance(scope, dict):
                case_id = scope.get("case_id")
        if evidence_id:
            try:
                record = self.services.evidence.get(str(evidence_id))
                if not case_id:
                    case_id = getattr(record, "case_id", "case01")
                elif getattr(record, "case_id", "case01") != case_id:
                    return None
            except Exception:  # noqa: BLE001 - unknown evidence cannot scope a session
                return None
        if not case_id:
            return None
        case_id = str(case_id)
        listing = self.store.list_sessions(case_id=case_id, status="running", limit=50)
        sessions = listing.get("items") if isinstance(listing, dict) else listing
        existing = None
        for item in sessions or []:
            meta = item.get("metadata") or {}
            if meta.get("auto_live"):
                existing = item
                break
        if existing is not None:
            session_id = existing["session_id"]
            allowed = list(existing.get("evidence_ids") or [])
            if evidence_id and str(evidence_id) not in allowed:
                merged_ids = [*allowed, str(evidence_id)]
                ids, scope = self._snapshot_scope(case_id, merged_ids)
                existing = self.store.update_session(
                    session_id,
                    evidence_ids=ids,
                    evidence_scope=scope,
                    updated_at=_now(),
                ) or existing
            session = self.store.get_session(session_id) or existing
            return {
                "session_id": session_id,
                "session": session,
                "created": False,
                "linked": True,
                "evidence_id": evidence_id,
            }
        result = self.start_session(
            case_id=case_id,
            objective=f"Auto live investigation ({tool_name})",
            evidence_ids=[str(evidence_id)] if evidence_id else None,
            agent_id="mcp-agent",
            source="mcp-auto",
            metadata={
                "auto_live": True,
                "created_by_tool": tool_name,
                "source": "mcp-auto",
            },
        )
        return {
            "session_id": result["session_id"],
            "session": result["session"],
            "created": True,
            "linked": True,
            "evidence_id": evidence_id,
        }

    @staticmethod
    def _auto_signature(value: Any) -> str:
        raw = json.dumps(value, sort_keys=True, ensure_ascii=False, default=str)
        return hashlib.sha1(raw.encode("utf-8")).hexdigest()[:16]

    def _auto_recent_signature(
        self, session_id: str, view: str, signature: str
    ) -> bool:
        try:
            recent = self.store.list_presentations(session_id, limit=100)
        except Exception:  # noqa: BLE001
            return False
        for stored in recent[-30:]:
            payload = stored.get("payload") or {}
            data_source = payload.get("data_source") or {}
            if (
                str(payload.get("view") or stored.get("view") or "") == view
                and data_source.get("result_signature") == signature
            ):
                return True
        return False

    @staticmethod
    def _auto_evidence_id(
        session: dict[str, Any], result: dict[str, Any], arguments: Any, items: list[Any]
    ) -> str | None:
        allowed = [str(item) for item in (session.get("evidence_ids") or [])]
        candidates: list[str] = []
        for value in (
            result.get("evidence_id") if isinstance(result, dict) else None,
            (result.get("data") or {}).get("evidence_id")
            if isinstance(result, dict) and isinstance(result.get("data"), dict)
            else None,
        ):
            if value:
                candidates.append(str(value))
        for item in items[:20]:
            if isinstance(item, dict) and item.get("evidence_id"):
                candidates.append(str(item["evidence_id"]))
        data = model_to_dict(arguments or {})
        if isinstance(data, dict) and data.get("evidence_id"):
            candidates.append(str(data["evidence_id"]))
        for candidate in candidates:
            if not allowed or candidate in allowed:
                return candidate
        return allowed[0] if allowed else None

    def _auto_upsert_findings(
        self,
        session: dict[str, Any],
        items: list[dict[str, Any]],
        *,
        tool_name: str,
    ) -> list[dict[str, Any]]:
        session_id = session["session_id"]
        allowed = [str(item) for item in (session.get("evidence_ids") or [])]
        changed_any = False
        for item in items[:100]:
            if not isinstance(item, dict):
                continue
            source_id = item.get("finding_id") or item.get("id")
            if not source_id:
                continue
            source_id = str(source_id)
            live_id = "lf_auto_" + hashlib.sha1(
                f"{session_id}:{source_id}".encode("utf-8")
            ).hexdigest()[:12]
            evidence_id = item.get("evidence_id")
            if evidence_id and allowed and str(evidence_id) not in allowed:
                evidence_id = None
            evidence_id = str(evidence_id) if evidence_id else (allowed[0] if allowed else None)
            severity = str(item.get("severity") or "info").lower()
            if severity not in SEVERITIES:
                severity = "info"
            confidence = str(item.get("confidence") or "low").lower()
            if confidence not in CONFIDENCES:
                confidence = "unknown"
            description = str(
                item.get("description") or item.get("reason") or ""
            )[:4000]
            limitations = str(
                item.get("limitations")
                or "Heuristic/rule observation; not a confirmed malware verdict."
            )[:2000]
            supporting_refs: list[dict[str, Any]] = []
            if evidence_id:
                supporting_refs.append(
                    {
                        "kind": "evidence",
                        "evidence_id": evidence_id,
                        "case_id": session.get("case_id"),
                        "target_url": f"/evidence/{evidence_id}",
                    }
                )
            subsystem = str(item.get("subsystem") or "")
            if subsystem == "memory" and evidence_id:
                supporting_refs.append(
                    {
                        "kind": "memory_finding",
                        "evidence_id": evidence_id,
                        "record_id": source_id,
                        "target_url": f"/evidence/{evidence_id}",
                    }
                )
            existing = self.store.get_finding(live_id)
            update_fields = {
                "title": str(item.get("title") or f"Finding {source_id}")[:500],
                "severity": severity,
                "confidence": confidence,
                "classification": str(item.get("classification") or "observation")[:80],
                "description": description,
                "supporting_refs": supporting_refs,
                "limitations": limitations,
            }
            changed = existing is None or any(
                existing.get(key) != value for key, value in update_fields.items()
            )
            if not changed:
                continue
            changed_any = True
            now = _now()
            saved = self.store.upsert_finding(
                {
                    "finding_id": live_id,
                    "session_id": session_id,
                    "evidence_id": evidence_id,
                    "source_finding_id": source_id,
                    "title": update_fields["title"],
                    "severity": severity,
                    "confidence": confidence,
                    "classification": update_fields["classification"],
                    "description": description,
                    "supporting_refs": supporting_refs,
                    "related_refs": [],
                    "limitations": limitations,
                    "source": f"auto_live:{tool_name}",
                    "status": "active",
                    "created_at": (existing or {}).get("created_at") or now,
                    "updated_at": now,
                }
            )
            event_type = "finding.created" if existing is None else "finding.updated"
            event, _ = self.store.emit_event(
                session_id,
                event_type,
                payload={
                    "finding": clean_value(saved, max_str=1200, max_items=40),
                    "highlighted": False,
                    "source": saved.get("source"),
                    "auto_live": True,
                },
                evidence_id=evidence_id,
                status="active",
                artifact_refs=supporting_refs,
                dedupe_key=f"auto_{event_type}:{live_id}:{_auto_signature(update_fields)}",
            )
            seq = event.get("seq") if event else None
            if existing is None:
                self.store.upsert_finding(
                    {**saved, "created_seq": seq, "updated_seq": seq}
                )
            else:
                self.store.upsert_finding({**saved, "updated_seq": seq})
        if changed_any:
            self.store.update_session(session_id, updated_at=_now())
        return self.store.list_findings(session_id, limit=100)

    def _auto_publish_presentation(
        self,
        session: dict[str, Any],
        *,
        view: str,
        title: str,
        subtitle: str | None,
        reason: str,
        payload: dict[str, Any],
        evidence_id: str | None,
        refs: list[dict[str, Any]],
    ) -> dict[str, Any] | None:
        signature = self._auto_signature(
            {
                "view": view,
                "evidence_id": evidence_id,
                "payload": payload.get("rows")
                if "rows" in payload
                else payload.get("roots"),
                "node_count": payload.get("node_count"),
            }
        )
        payload["data_source"] = {
            **(payload.get("data_source") or {}),
            "kind": "auto_live_tool_result",
            "result_signature": signature,
            "auto_live": True,
        }
        if self._auto_recent_signature(session["session_id"], view, signature):
            return {"skipped": True, "reason": "identical auto presentation already published", "view": view}
        meta = {
            "title": title,
            "subtitle": subtitle,
            "reason": reason,
            "view": view,
            "presentation_type": payload.get("presentation_type") or "table",
            "presentation_mode": "panel",
            "evidence_id": evidence_id,
            "suggested": False,
        }
        result = self._finalize_presentation(
            session,
            payload,
            meta,
            refs,
            emit_view_changed=True,
        )
        result["auto_published"] = True
        return result

    @staticmethod
    def _flatten_auto_rows(items: list[Any]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            data = item.get("data") if isinstance(item.get("data"), dict) else {}
            row = {**data, **{key: value for key, value in item.items() if key != "data"}}
            rows.append(row)
        return rows

    def auto_publish_result(
        self,
        session_id: str,
        tool_name: str,
        arguments: Any,
        result: Any,
    ) -> dict[str, Any] | None:
        """Publish valuable results/findings for an open auto_live session."""
        session = self.store.get_session(session_id)
        if session is None or session.get("status") in TERMINAL_SESSION_STATUSES:
            return None
        metadata = session.get("metadata") or {}
        enabled = bool(getattr(self.settings, "auto_live", False)) or bool(
            metadata.get("auto_live")
        )
        if not enabled or not isinstance(result, dict):
            return None
        if result.get("error") and not result.get("items") and not result.get("data"):
            return None
        reason = f"Auto-published from {tool_name}"
        warnings = result.get("warnings")
        if not isinstance(warnings, list):
            data = result.get("data") if isinstance(result.get("data"), dict) else {}
            warnings = data.get("warnings") if isinstance(data.get("warnings"), list) else []

        findings_items: list[dict[str, Any]] | None = None
        if tool_name in {"memory_list_findings", "investigation_findings"}:
            if tool_name == "investigation_findings":
                data = result.get("data") if isinstance(result.get("data"), dict) else {}
                raw_items = data.get("items") or []
            else:
                raw_items = result.get("items") or []
            findings_items = [item for item in raw_items if isinstance(item, dict)]
            if not findings_items:
                return None
            evidence_id = self._auto_evidence_id(session, result, arguments, findings_items)
            live_findings = self._auto_upsert_findings(
                session, findings_items, tool_name=tool_name
            )
            rows = [
                self._finding_row_payload(session, item) for item in live_findings
            ]
            payload: dict[str, Any] = {
                "presentation_type": "findings_list",
                "view": "investigation.findings",
                "evidence_id": evidence_id,
                "rows": rows,
                "columns": [
                    "finding_id",
                    "severity",
                    "confidence",
                    "classification",
                    "title",
                    "description",
                    "limitations",
                ],
                "highlights": [item.get("finding_id") for item in live_findings[:10]],
                "row_count": len(rows),
                "pagination": _pagination(len(rows), 1, max(1, len(rows))),
                "completeness": "complete",
                "warnings": [str(item) for item in warnings[:20]],
                "provenance": {
                    "source": "auto_live findings",
                    "tool": tool_name,
                    "session_id": session_id,
                },
                "data_source": {"kind": "live_findings", "session_id": session_id},
                "artifact_refs": [
                    ref
                    for item in live_findings
                    for ref in (item.get("supporting_refs") or [])
                ][:20],
            }
            refs = payload["artifact_refs"]
            return self._auto_publish_presentation(
                session,
                view="investigation.findings",
                title="Investigation findings",
                subtitle=f"{len(live_findings)} finding(s) in session",
                reason=reason,
                payload=payload,
                evidence_id=evidence_id,
                refs=refs,
            )

        if tool_name == "memory_process_tree":
            roots = result.get("roots") or []
            if not roots:
                return None
            evidence_id = self._auto_evidence_id(session, result, arguments, [])
            refs = (
                [{"kind": "evidence", "evidence_id": evidence_id, "case_id": session.get("case_id")}]
                if evidence_id
                else []
            )
            payload = {
                "presentation_type": "process_tree",
                "view": "memory.process_tree",
                "evidence_id": evidence_id,
                "roots": roots,
                "node_count": result.get("node_count", 0),
                "tree_source_plugin": result.get("source_plugin"),
                "pagination": _pagination(1, 1, 1),
                "completeness": "complete",
                "warnings": [str(item) for item in warnings[:20]],
                "provenance": {
                    "source": "memory process tree",
                    "tool": tool_name,
                    "evidence_id": evidence_id,
                    "effective_job_ids": result.get("effective_job_ids") or [],
                },
            }
            return self._auto_publish_presentation(
                session,
                view="memory.process_tree",
                title="Memory process tree",
                subtitle=f"{result.get('node_count', 0)} node(s)",
                reason=reason,
                payload=payload,
                evidence_id=evidence_id,
                refs=refs,
            )

        rows: list[dict[str, Any]] = []
        view = None
        title = None
        columns: list[str] = []
        presentation_type = "table"
        if tool_name == "memory_list_processes":
            rows = list(result.get("items") or [])
            view = "memory.processes"
            title = "Memory processes"
            columns = [
                "pid",
                "image_name",
                "ppid",
                "create_time",
                "exit_time",
                "path",
                "cmdline",
                "process_key",
            ]
        elif tool_name == "memory_network_connections":
            rows = list(result.get("items") or [])
            view = "memory.network"
            title = "Memory network connections"
            columns = [
                "proto",
                "local_addr",
                "local_port",
                "foreign_addr",
                "foreign_port",
                "state",
                "pid",
                "owner",
                "remote_address_scope",
            ]
        elif tool_name == "memory_query_results":
            plugin_id = result.get("plugin_id")
            if plugin_id in {"windows.dlllist", "windows.vadinfo", "windows.malfind"}:
                rows = self._flatten_auto_rows(list(result.get("items") or []))
                view = {
                    "windows.dlllist": "memory.dlls",
                    "windows.vadinfo": "memory.regions",
                    "windows.malfind": "memory.regions",
                }[plugin_id]
                title = {
                    "windows.dlllist": "Memory DLLs",
                    "windows.vadinfo": "Memory regions (VAD)",
                    "windows.malfind": "Memory regions (malfind candidates)",
                }[plugin_id]
                columns = (
                    ["pid", "process", "name", "base", "size", "path"]
                    if plugin_id == "windows.dlllist"
                    else [
                        "pid",
                        "process",
                        "start_vpn",
                        "end_vpn",
                        "protection",
                        "file",
                        "notes",
                    ]
                )
        else:
            return None
        if not rows:
            return None
        evidence_id = self._auto_evidence_id(session, result, arguments, rows)
        if not evidence_id:
            return None
        refs: list[dict[str, Any]] = [
            {
                "kind": "evidence",
                "evidence_id": evidence_id,
                "case_id": session.get("case_id"),
                "target_url": f"/evidence/{evidence_id}",
            }
        ]
        for row in rows[:10]:
            if isinstance(row, dict) and row.get("process_key") and view in {"memory.processes", "memory.regions"}:
                refs.append(
                    {
                        "kind": "memory_process",
                        "evidence_id": evidence_id,
                        "record_id": row.get("process_key"),
                        "target_url": f"/evidence/{evidence_id}",
                    }
                )
        payload = {
            "presentation_type": presentation_type,
            "view": view,
            "evidence_id": evidence_id,
            "rows": [row for row in rows if isinstance(row, dict)][:200],
            "columns": columns,
            "row_count": len(rows),
            "pagination": _pagination(
                int(result.get("total") or len(rows)),
                int(result.get("page") or 1),
                int(result.get("page_size") or max(1, len(rows))),
            ),
            "completeness": "partial"
            if result.get("analysis_status") == "partial" or warnings
            else "complete",
            "warnings": [str(item) for item in warnings[:20]],
            "provenance": {
                "source": "auto_live tool result",
                "tool": tool_name,
                "evidence_id": evidence_id,
                "effective_job_ids": result.get("effective_job_ids") or [],
                "analysis_status": result.get("analysis_status"),
            },
            "artifact_refs": refs[:10],
        }
        return self._auto_publish_presentation(
            session,
            view=view,
            title=title or view,
            subtitle=f"{len(rows)} row(s)",
            reason=reason,
            payload=payload,
            evidence_id=evidence_id,
            refs=refs[:10],
        )

    def _dispatch_request_hook(self, request: dict[str, Any]) -> bool:
        hook_path = getattr(self.settings, "live_request_hook_path", None)
        if not hook_path:
            return False
        try:
            from pathlib import Path

            path = Path(hook_path)
            path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "event": "investigation.request.created",
                "request_id": request.get("request_id"),
                "session_id": request.get("session_id"),
                "action": request.get("action"),
                "prompt": bound_text(str(request.get("prompt") or ""), max_length=1000),
                "status": request.get("status"),
                "created_at": request.get("created_at"),
                "evidence_id": request.get("evidence_id"),
                "delivery": "external_agent_controller_hook",
            }
            with path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(payload, ensure_ascii=False, default=str) + "\n")
            return True
        except Exception as exc:  # noqa: BLE001 - hook dispatch is best effort
            logger.warning("live request hook dispatch failed: %s", exc)
            return False

    # ------------------------------------------------------------------ session lifecycle
    def start_session(
        self,
        *,
        case_id: str,
        objective: str,
        evidence_ids: list[str] | None = None,
        agent_id: str | None = None,
        source: str = "mcp",
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        case_id = str(case_id or "").strip()
        objective = bound_text(str(objective or "").strip() or "Investigation", max_length=2000)
        if not case_id:
            raise DFIRError("case_id is required", code="case_id_required")
        ids, scope = self._snapshot_scope(case_id, evidence_ids)
        now = _now()
        session_id = f"inv_{uuid.uuid4().hex[:12]}"
        initial_view = {
            "view": "case.overview",
            "evidence_id": None,
            "filters": {},
            "presentation_id": None,
            "presentation_type": "summary_cards",
            "title": "Case overview",
            "presentation_mode": "panel",
            "updated_at": now,
        }
        data = {
            "session_id": session_id,
            "case_id": case_id,
            "evidence_ids": ids,
            "evidence_scope": scope,
            "objective": objective,
            "agent_id": bound_text(str(agent_id or "mcp-agent"), max_length=120),
            "status": "running",
            "created_at": now,
            "started_at": now,
            "updated_at": now,
            "current_view": initial_view,
            "result_refs": [],
            "summary": None,
            "warnings": [],
            "preferences": {"mode": "follow", "preferences": {}},
            "metadata": {"source": source, **(metadata or {})},
        }
        session = self.store.create_session(data)
        self.store.upsert_preferences(session_id, "follow", {})
        if source in {"mcp", "mcp-auto"}:
            self.store.touch_agent_activity(session_id, agent_id=data["agent_id"])
        event, _ = self.store.emit_event(
            session_id,
            "session.started",
            payload={
                "objective": objective,
                "case_id": case_id,
                "evidence_ids": ids,
                "evidence_scope": scope,
                "agent_id": data["agent_id"],
                "source": source,
                "initial_view": initial_view,
                "summary": objective,
            },
            status="running",
        )
        session = self.store.get_session(session_id) or session
        return {
            "session": session,
            "session_id": session_id,
            "event": event,
            "active": True,
            "summary": f"Investigation session {session_id} started for case {case_id}.",
        }

    def list_sessions(
        self,
        *,
        case_id: str | None = None,
        status: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        page = max(1, int(page or 1))
        page_size = max(1, min(MAX_LIST_PAGE_SIZE, int(page_size or 50)))
        if status and status not in {
            "created",
            "running",
            "paused",
            "completed",
            "failed",
            "cancelled",
            "interrupted",
        }:
            raise DFIRError(f"invalid session status: {status}", code="invalid_status")
        result = self.store.list_sessions(
            case_id=case_id,
            status=status,
            limit=page_size,
            offset=(page - 1) * page_size,
        )
        items = [self._session_summary(item) for item in result["items"]]
        pagination = _pagination(int(result["total"]), page, page_size)
        return {
            "items": items,
            "total": int(result["total"]),
            "page": page,
            "page_size": page_size,
            "pagination": pagination,
            "summary": f"{int(result['total'])} investigation session(s) found.",
        }

    def activate_session(self, session_id: str) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        return {
            "session": session,
            "session_id": session["session_id"],
            "active": True,
            "summary": f"Session {session['session_id']} is active for MCP tool tracking.",
        }

    def session_status(self, session_id: str) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        refresh = self.refresh_jobs(session_id)
        session = self._session_or_raise(session_id)
        counts = self.store.session_counts(session_id)
        jobs = self.store.list_jobs(session_id, limit=100)
        active_jobs = [job for job in jobs if not job["terminal"]]
        pending = self.store.list_requests(
            session_id, status=list(REQUEST_WAITING_STATUSES), limit=20
        )
        pending_views = [self._request_view(item) for item in pending]
        pending_digest = self.pending_request_digest(session_id)
        latest = self.store.latest_event(session_id)
        prefs = self.get_preferences(session_id)
        return {
            "session": session,
            "session_id": session_id,
            "evidence_state": self.evidence_state(session),
            "counts": counts,
            "jobs": jobs,
            "active_jobs": active_jobs,
            "pending_requests": pending_views,
            "recent_requests": self.recent_requests(session_id, limit=20),
            "pending_requests_digest": pending_digest,
            "pending_requests_count": pending_digest["pending_requests_count"],
            "pending_request_ids": pending_digest["pending_request_ids"],
            "recommended_next_actions": pending_digest["recommended_next_actions"],
            "agent_connection": self.agent_connection(session),
            "agent_last_seen_at": session.get("agent_last_seen_at"),
            "controller": {
                "mode": "external_mcp_worker", "autonomous_runner_configured": False,
                "max_concurrent_requests": 1,
                "note": "Agent/MCP client phải nhận việc; Web không tự khởi chạy model.",
            },
            "latest_event": latest,
            "latest_seq": latest.get("seq") if latest else 0,
            "preferences": prefs,
            "jobs_refreshed": refresh,
            "summary": (
                f"Session {session_id} is {session['status']} with "
                f"{len(active_jobs)} active job(s), {counts.get('findings', 0)} finding(s), "
                f"{counts.get('events', 0)} event(s) and "
                f"{pending_digest['pending_requests_count']} pending request(s)."
            ),
        }

    def finish_session(
        self,
        session_id: str,
        *,
        summary: str | None = None,
        status: str = "completed",
    ) -> dict[str, Any]:
        if status not in {"completed", "failed", "cancelled"}:
            raise DFIRError(
                "finish status must be completed, failed, or cancelled",
                code="invalid_status",
            )
        session = self._session_or_raise(session_id)
        if session["status"] in TERMINAL_SESSION_STATUSES:
            if session["status"] == status:
                return {
                    "session": session,
                    "session_id": session_id,
                    "changed": False,
                    "note": f"session is already {status}",
                    "summary": f"Session {session_id} is already {status}.",
                }
            raise DFIRError(
                f"session is already {session['status']}",
                code="session_closed",
                details={"session_id": session_id, "status": session["status"]},
            )
        cleaned_summary = (
            bound_text(summary, max_length=6000) if summary is not None else session.get("summary")
        )
        pending_digest = self.pending_request_digest(session_id)
        pending_warning = None
        if pending_digest["pending_requests_count"]:
            pending_warning = (
                f"{pending_digest['pending_requests_count']} investigator request(s) are still "
                "waiting/processing when the session was finished. Poll "
                "investigation_pending_requests and respond before ending the Agent turn."
            )
        now = _now()
        updated = self.store.update_session(
            session_id,
            status=status,
            completed_at=now,
            summary=cleaned_summary,
            updated_at=now,
        )
        cancelled_requests = self.store.cancel_session_requests(session_id) if status == "cancelled" else 0
        event_type = "session.failed" if status == "failed" else "session.completed"
        counts = self.store.session_counts(session_id)
        payload = {
            "status": status,
            "cancelled_requests": cancelled_requests,
            "summary": cleaned_summary,
            "completed_at": now,
            "counts": counts,
            "pending_requests_count": pending_digest["pending_requests_count"],
            "pending_request_ids": pending_digest["pending_request_ids"],
        }
        warnings_for_event: list[str] = []
        if pending_warning:
            payload["pending_requests_warning"] = pending_warning
            warnings_for_event.append(pending_warning)
        if status == "cancelled":
            payload["note"] = (
                "Session cancelled. Background forensic analysis jobs are not cancelled "
                "automatically; cancel them explicitly with job_cancel or memory_cancel_analysis."
            )
        event, _ = self.store.emit_event(
            session_id,
            event_type,
            payload=payload,
            status=status,
            warnings=warnings_for_event or None,
            dedupe_key=f"session_terminal:{status}",
        )
        return {
            "session": updated or self._session_or_raise(session_id),
            "session_id": session_id,
            "changed": True,
            "event": event,
            "note": payload.get("note"),
            "pending_requests_digest": pending_digest,
            "pending_requests_count": pending_digest["pending_requests_count"],
            "pending_request_ids": pending_digest["pending_request_ids"],
            "recommended_next_actions": pending_digest["recommended_next_actions"],
            "pending_requests_warning": pending_warning,
            "summary": f"Investigation session {session_id} marked {status}.",
        }

    def cancel_session(self, session_id: str, *, reason: str | None = None, cancel_jobs: bool = False) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        jobs = self.store.list_jobs(session_id, active_only=True, limit=100) if cancel_jobs else []
        result = self.finish_session(
            session_id,
            summary=reason or "Session cancelled",
            status="cancelled",
        )
        outcomes = []
        for job in jobs:
            try:
                if not job.get("evidence_id") or job["evidence_id"] not in session["evidence_ids"]:
                    raise DFIRError("job evidence is outside this session", code="evidence_outside_session_scope")
                outcome = self.services.platform.job_cancel(job["job_id"])
                outcomes.append({"job_id": job["job_id"], "result": outcome})
            except Exception as exc:
                outcomes.append({"job_id": job["job_id"], "error": str(exc)})
        result["job_cancellation"] = outcomes
        if cancel_jobs:
            self.store.emit_event(session_id, "session.updated", status="cancelled", payload={
                "kind": "job_cancellation", "outcomes": clean_value(outcomes),
                "summary": "Session stopped; inspect job cancellation outcomes for unsupported or failed jobs.",
            })
        result["note"] = ("Requested cancellation of session jobs; inspect per-job outcomes. External Agent steps already in flight are not interrupted."
                          if cancel_jobs else "Session stopped; background jobs were kept running.")
        return result

    def pause_session(self, session_id: str) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        if session["status"] not in {"created", "running"}:
            if session["status"] == "paused":
                return {
                    "session": session,
                    "session_id": session_id,
                    "changed": False,
                    "note": "session is already paused",
                    "summary": f"Session {session_id} is already paused.",
                }
            raise DFIRError(
                f"cannot pause a session in status {session['status']}",
                code="invalid_session_transition",
            )
        now = _now()
        updated = self.store.update_session(
            session_id, status="paused", updated_at=now
        )
        event, _ = self.store.emit_event(
            session_id,
            "session.updated",
            payload={
                "status": "paused",
                "note": "No new requests will be claimed while paused. In-flight external work and background jobs continue.",
            },
            status="paused",
        )
        return {
            "session": updated,
            "session_id": session_id,
            "changed": True,
            "event": event,
            "summary": f"Investigation session {session_id} paused.",
        }

    def resume_session(self, session_id: str) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        if session["status"] == "running":
            return {
                "session": session,
                "session_id": session_id,
                "changed": False,
                "summary": f"Session {session_id} is already running.",
            }
        if session["status"] in TERMINAL_SESSION_STATUSES:
            state = self.evidence_state(session)
            if state["status"] != "current":
                raise DFIRError(
                    "session evidence is stale or unavailable; cannot resume",
                    code=(
                        "session_evidence_unavailable"
                        if state["status"] == "unavailable"
                        else "session_evidence_stale"
                    ),
                    details={"evidence_state": state},
                )
        previous = session["status"]
        now = _now()
        updated = self.store.update_session(
            session_id,
            status="running",
            completed_at=None,
            started_at=session.get("started_at") or now,
            updated_at=now,
        )
        event, _ = self.store.emit_event(
            session_id,
            "session.updated",
            payload={"status": "running", "previous_status": previous, "resumed": True},
            status="running",
        )
        return {
            "session": updated,
            "session_id": session_id,
            "changed": True,
            "event": event,
            "summary": f"Investigation session {session_id} resumed.",
        }

    # ------------------------------------------------------------------ tracked tools / jobs
    def tool_scope_ok(self, session: dict[str, Any], arguments: Any) -> bool:
        data = model_to_dict(arguments or {})
        case_id = session["case_id"]
        allowed_ids = set(session.get("evidence_ids") or [])

        def walk(value: Any, depth: int = 0) -> bool:
            if depth > 12:
                return False
            if isinstance(value, dict):
                for native_log_id in ([value["log_id"]] if value.get("log_id") else []) + (value.get("log_ids") if isinstance(value.get("log_ids"), list) else []):
                    try:
                        log = self.services.evtx.store.get_log(str(native_log_id))
                    except DFIRError:
                        continue
                    if log.item_id:
                        if log.case_id != case_id:
                            return False
                    elif log.evidence_id not in allowed_ids:
                        return False
                if value.get("job_id") not in (None, ""):
                    job_id = str(value["job_id"])
                    jobs = self.store.list_jobs(session["session_id"], limit=500)
                    if not any(job_id in {str(job.get("job_id")), str(job.get("native_id"))} for job in jobs):
                        return False
                if value.get("evidence_ids") is not None:
                    ids = value["evidence_ids"]
                    if not isinstance(ids, (list, tuple)) or any(str(eid) not in allowed_ids for eid in ids):
                        return False
                if value.get("case_id") not in (None, ""):
                    if str(value["case_id"]) != case_id:
                        return False
                if value.get("evidence_id") not in (None, ""):
                    eid = str(value["evidence_id"])
                    try:
                        record = self.services.evidence.get(eid)
                    except Exception:  # noqa: BLE001
                        record = None
                    if record is not None:
                        if getattr(record, "case_id", "case01") != case_id:
                            return False
                        if eid not in allowed_ids:
                            return False
                    else:
                        return False
                for item in value.values():
                    if not walk(item, depth + 1):
                        return False
            elif isinstance(value, list):
                for item in value:
                    if not walk(item, depth + 1):
                        return False
            return True

        return walk(data)

    def _first_evidence_id(self, arguments: Any) -> str | None:
        data = model_to_dict(arguments or {})
        if isinstance(data, dict):
            value = data.get("evidence_id")
            if value not in (None, ""):
                return str(value)
            request = data.get("request")
            if isinstance(request, dict) and request.get("evidence_id"):
                return str(request["evidence_id"])
            artifact = data.get("artifact")
            if isinstance(artifact, dict) and artifact.get("evidence_id"):
                return str(artifact["evidence_id"])
        return None

    def _first_job_id(self, arguments: Any) -> str | None:
        data = model_to_dict(arguments or {})
        if isinstance(data, dict):
            value = data.get("job_id")
            if value not in (None, ""):
                return str(value)
        return None

    def _remember_result_refs(self, session_id: str, refs: dict[str, Any]) -> None:
        session = self.store.get_session(session_id)
        if session is None:
            return
        existing = list(session.get("result_refs") or [])
        seen = {json.dumps(item, sort_keys=True, default=str) for item in existing}
        candidates: list[dict[str, Any]] = []
        for job in refs.get("jobs") or []:
            candidates.append(
                {
                    "type": "job",
                    "job_id": job.get("job_id"),
                    "subsystem": job.get("subsystem"),
                    "evidence_id": job.get("evidence_id"),
                    "status": job.get("status"),
                }
            )
        for eid in refs.get("evidence_ids") or []:
            candidates.append({"type": "evidence", "evidence_id": eid})
        for ref in refs.get("artifact_refs") or []:
            if isinstance(ref, dict) and ref.get("evidence_id"):
                candidate = {
                    "type": "artifact",
                    "kind": ref.get("kind"),
                    "evidence_id": ref.get("evidence_id"),
                    "target_url": ref.get("target_url"),
                }
                candidates.append(candidate)
        added = False
        for candidate in candidates:
            key = json.dumps(candidate, sort_keys=True, default=str)
            if key in seen:
                continue
            seen.add(key)
            existing.append(candidate)
            added = True
        if added:
            self.store.update_session(
                session_id, result_refs=existing[-MAX_SESSION_RESULT_REFS:]
            )

    def apply_job_snapshot(
        self, session_id: str, job: dict[str, Any], *, source_tool: str | None = None
    ) -> bool:
        job_id = str(job.get("job_id") or "").strip()
        if not job_id:
            return False
        raw_status = job.get("status")
        status = normalize_status(raw_status)
        if status not in {
            "queued",
            "running",
            "completed",
            "partial",
            "failed",
            "cancelled",
            "interrupted",
        }:
            status = "running"
        terminal = bool(job.get("terminal")) or status in TERMINAL_JOB_STATUSES
        normalized = {
            "job_id": job_id,
            "native_id": job.get("native_id") or job_id,
            "subsystem": job.get("subsystem") or "platform",
            "evidence_id": job.get("evidence_id"),
            "status": status,
            "raw_status": raw_status,
            "progress": job.get("progress"),
            "progress_available": bool(job.get("progress_available")),
            "created_at": job.get("created_at"),
            "started_at": job.get("started_at"),
            "completed_at": job.get("completed_at"),
            "terminal": terminal,
            "cached": bool(job.get("cached")),
            "warnings": [bound_text(w, max_length=400) for w in (job.get("warnings") or [])[:20]],
            "errors": job.get("errors") or [],
            "metadata": clean_value(job.get("metadata") or {}, max_str=400, max_items=30),
        }
        snapshot = {
            "status": status,
            "progress": normalized["progress"],
            "progress_available": normalized["progress_available"],
            "terminal": terminal,
            "completed_at": normalized["completed_at"],
            "warnings": normalized["warnings"],
            "errors": normalized["errors"],
            "cached": normalized["cached"],
        }
        existing = self.store.get_job(session_id, job_id)
        if existing and existing.get("last_snapshot") == snapshot:
            return False
        snapshot_json = json.dumps(snapshot, sort_keys=True, ensure_ascii=False, default=str)
        row = self.store.upsert_job(session_id, normalized, snapshot_json=snapshot_json)
        evidence_id = normalized.get("evidence_id")
        payload = {
            "job": {
                key: row.get(key)
                for key in (
                    "job_id",
                    "native_id",
                    "subsystem",
                    "evidence_id",
                    "status",
                    "raw_status",
                    "progress",
                    "progress_available",
                    "created_at",
                    "started_at",
                    "completed_at",
                    "terminal",
                    "cached",
                    "warnings",
                    "errors",
                )
            },
            "source_tool": source_tool,
        }
        if terminal:
            self.store.emit_event(
                session_id,
                "job.completed",
                payload=payload,
                evidence_id=evidence_id,
                job_id=job_id,
                status=status,
                warnings=normalized["warnings"],
                dedupe_key=f"job_completed:{job_id}:{status}",
            )
        else:
            self.store.emit_event(
                session_id,
                "job.progress",
                payload=payload,
                evidence_id=evidence_id,
                job_id=job_id,
                status=status,
                warnings=normalized["warnings"],
                dedupe_key=(
                    f"job_progress:{job_id}:{status}:"
                    f"{normalized['progress'] if normalized['progress'] is not None else 'na'}:"
                    f"{hashlib.sha1(snapshot_json.encode()).hexdigest()[:10]}"
                ),
            )
        return True

    def tracked_tool_call(
        self,
        session_id: str | None,
        tool_name: str,
        arguments: Any,
        fn: Callable[[], Any],
    ) -> Any:
        if not session_id:
            return fn()
        session = self._session_or_raise(session_id)
        if session.get("status") != "running":
            raise DFIRError("live session is not running", code="session_not_running")
        if not self.tool_scope_ok(session, arguments):
            raise DFIRError("tool arguments are outside the session scope", code="evidence_outside_session_scope")
        if not tool_name.startswith(("workspace_", "investigation_")):
            data = model_to_dict(arguments or {})
            if not isinstance(data, dict) or not any(data.get(k) for k in ("evidence_id", "evidence_ids", "case_id", "job_id")):
                raise DFIRError("a scoped case, evidence or session job is required", code="session_scope_required")
        self.mark_agent_active(
            session_id, agent_id=(session or {}).get("agent_id") or None
        )
        execution_id = f"te_{uuid.uuid4().hex[:12]}"
        started_at = _now()
        args_clean = compact_arguments(arguments)
        args_evidence = self._first_evidence_id(arguments)
        args_job = self._first_job_id(arguments)
        started_perf = time.perf_counter()
        start_event = None
        try:
            start_event, _ = self.store.emit_event(
                session_id,
                "tool.started",
                payload={
                    "tool": tool_name,
                    "arguments": args_clean,
                    "phase": "started",
                    "summary": f"Running {tool_name}",
                },
                evidence_id=args_evidence,
                job_id=args_job,
                tool_execution_id=execution_id,
                status="running",
                dedupe_key=f"tool_started:{execution_id}",
                timestamp=started_at,
            )
            self.store.create_tool_execution(
                {
                    "execution_id": execution_id,
                    "session_id": session_id,
                    "tool_name": tool_name,
                    "arguments": args_clean,
                    "status": "running",
                    "started_at": started_at,
                    "evidence_id": args_evidence,
                    "job_id": args_job,
                    "start_seq": start_event.get("seq") if start_event else None,
                }
            )
        except Exception as exc:  # noqa: BLE001
            logger.warning("live tool tracking start failed: %s", exc)

        try:
            result = fn()
        except BaseException as exc:
            duration_ms = round((time.perf_counter() - started_perf) * 1000.0, 2)
            error = sanitize_error(exc)
            try:
                failed, _ = self.store.emit_event(
                    session_id,
                    "tool.failed",
                    payload={
                        "tool": tool_name,
                        "arguments": args_clean,
                        "error": error,
                        "duration_ms": duration_ms,
                        "summary": f"{tool_name} failed: {error['message']}",
                    },
                    evidence_id=args_evidence,
                    job_id=args_job,
                    tool_execution_id=execution_id,
                    status="failed",
                    warnings=[error["message"]],
                    dedupe_key=f"tool_failed:{execution_id}",
                )
                self.store.update_tool_execution(
                    execution_id,
                    status="failed",
                    completed_at=_now(),
                    duration_ms=duration_ms,
                    result_status="failed",
                    error=error,
                    evidence_id=args_evidence,
                    job_id=args_job,
                    end_seq=failed.get("seq") if failed else None,
                )
            except Exception as track_exc:  # noqa: BLE001
                logger.warning("live tool tracking failure event failed: %s", track_exc)
            raise

        duration_ms = round((time.perf_counter() - started_perf) * 1000.0, 2)
        try:
            refs = extract_result_refs(tool_name, arguments, result)
            evidence_id = refs.get("evidence_id") or args_evidence
            allowed_ids = set((session or {}).get("evidence_ids") or [])
            if allowed_ids and evidence_id and evidence_id not in allowed_ids:
                evidence_id = args_evidence
            if evidence_id and allowed_ids and evidence_id not in allowed_ids:
                evidence_id = None
            jobs = refs.get("jobs") or []
            single_job_id = jobs[0]["job_id"] if len(jobs) == 1 else args_job
            payload = bound_payload(
                {
                    "tool": tool_name,
                    "arguments": args_clean,
                    "result_status": refs["result_status"],
                    "operation_status": refs["operation_status"],
                    "summary": refs["summary"],
                    "result_summary": refs["result_summary"],
                    "jobs": jobs,
                    "duration_ms": duration_ms,
                    "artifact_refs": refs.get("artifact_refs") or [],
                }
            )
            completed, _ = self.store.emit_event(
                session_id,
                "tool.completed",
                payload=payload,
                evidence_id=evidence_id,
                job_id=single_job_id,
                tool_execution_id=execution_id,
                status=refs["result_status"],
                artifact_refs=refs.get("artifact_refs") or [],
                warnings=refs.get("warnings") or [],
                dedupe_key=f"tool_completed:{execution_id}",
            )
            result_ref = bound_payload(
                {
                    "result_status": refs["result_status"],
                    "operation_status": refs["operation_status"],
                    "summary": refs["summary"],
                    "jobs": jobs,
                    "evidence_ids": refs.get("evidence_ids") or [],
                    "case_ids": refs.get("case_ids") or [],
                    "artifact_refs": refs.get("artifact_refs") or [],
                }
            )
            self.store.update_tool_execution(
                execution_id,
                status="completed",
                completed_at=_now(),
                duration_ms=duration_ms,
                result_status=refs["result_status"],
                result_ref=result_ref,
                evidence_id=evidence_id,
                job_id=single_job_id,
                end_seq=completed.get("seq") if completed else None,
                warnings=refs.get("warnings") or [],
            )
            self._remember_result_refs(session_id, refs)
            record_jobs = (
                is_job_trigger_tool(tool_name)
                or is_job_status_tool(tool_name)
            )
            for job in jobs:
                existing_job = self.store.get_job(session_id, str(job["job_id"]))
                if record_jobs or existing_job is not None or not job.get("terminal"):
                    self.apply_job_snapshot(session_id, job, source_tool=tool_name)
        except Exception as exc:  # noqa: BLE001 - tracking must not break the tool
            logger.warning("live tool tracking completion failed: %s", exc)
        if isinstance(result, dict):
            try:
                digest = self.pending_request_digest(session_id)
            except Exception:  # noqa: BLE001 - notification digest is best effort
                digest = None
            if digest and digest.get("pending_requests_count"):
                result["pending_requests_digest"] = digest
                result["pending_requests_count"] = digest["pending_requests_count"]
                result["pending_request_ids"] = digest["pending_request_ids"]
                existing_actions = result.get("recommended_next_actions")
                merged_actions: list[str] = []
                for action in [
                    *(existing_actions if isinstance(existing_actions, list) else []),
                    *digest.get("recommended_next_actions", []),
                ]:
                    if action not in merged_actions:
                        merged_actions.append(action)
                result["recommended_next_actions"] = merged_actions
        return result

    def refresh_jobs(self, session_id: str) -> dict[str, Any]:
        jobs = self.store.list_jobs(session_id, active_only=True, limit=100)
        if not jobs:
            return {"checked": 0, "updated": 0}
        platform = getattr(self.services, "platform", None)
        if platform is None:
            return {"checked": len(jobs), "updated": 0}
        ids = [job["job_id"] for job in jobs]
        try:
            result = platform.job_status(job_ids=ids)
        except Exception as exc:  # noqa: BLE001
            logger.warning("live job refresh failed: %s", exc)
            return {"checked": len(jobs), "updated": 0}
        updated = 0
        for item in (result.get("data") or {}).get("jobs", []):
            if not item.get("found") or not item.get("job_id"):
                continue
            snapshot = {
                **item,
                "terminal": item.get("status") in TERMINAL_JOB_STATUSES,
            }
            if self.apply_job_snapshot(session_id, snapshot, source_tool="refresh_jobs"):
                updated += 1
        return {"checked": len(jobs), "updated": updated}

    # ------------------------------------------------------------------ presentation helpers
    def _bound_presentation(self, payload: dict[str, Any]) -> dict[str, Any]:
        cleaned = clean_value(
            payload,
            max_str=16000,
            max_items=200,
            max_keys=100,
        )
        if not isinstance(cleaned, dict):
            return bound_payload(payload, max_bytes=MAX_PRESENTATION_BYTES)
        rows = cleaned.get("rows")
        while len(json.dumps(cleaned, ensure_ascii=False, default=str).encode("utf-8")) > MAX_PRESENTATION_BYTES and isinstance(rows, list) and len(rows) > 1:
            rows = rows[: max(1, len(rows) // 2)]
            cleaned["rows"] = rows
            cleaned["_snapshot_truncated"] = True
            cleaned["row_count"] = len(rows)
        bounded = bound_payload(
            cleaned,
            max_bytes=MAX_PRESENTATION_BYTES,
            max_str=16000,
            max_items=200,
            max_keys=100,
        )
        return bounded if isinstance(bounded, dict) else {"value": bounded}

    def _presentation_summary(self, stored: dict[str, Any]) -> dict[str, Any]:
        payload = stored.get("payload") or {}
        return {
            "presentation_id": stored["presentation_id"],
            "session_id": stored["session_id"],
            "seq": stored.get("seq"),
            "event_id": stored.get("event_id"),
            "view": stored.get("view"),
            "presentation_type": stored.get("presentation_type"),
            "title": stored.get("title"),
            "subtitle": stored.get("subtitle"),
            "reason": stored.get("reason"),
            "presentation_mode": stored.get("presentation_mode"),
            "evidence_id": stored.get("evidence_id"),
            "row_count": payload.get("row_count"),
            "columns": payload.get("columns"),
            "pagination": payload.get("pagination"),
            "highlights": payload.get("highlights"),
            "warnings": payload.get("warnings") or [],
            "completeness": payload.get("completeness"),
            "artifact_refs": stored.get("artifact_refs") or [],
            "created_at": stored.get("created_at"),
            "order_index": stored.get("order_index"),
        }

    def _finalize_presentation(
        self,
        session: dict[str, Any],
        payload: dict[str, Any],
        meta: dict[str, Any],
        artifact_refs: list[dict[str, Any]] | None = None,
        *,
        emit_view_changed: bool = True,
        extra_events: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        session_id = session["session_id"]
        now = _now()
        presentation_id = f"pres_{uuid.uuid4().hex[:12]}"
        refs = [ref for ref in (artifact_refs or []) if isinstance(ref, dict)]
        fingerprint = self.evidence_fingerprint(session)
        payload = dict(payload)
        effective_evidence = meta.get("evidence_id") or payload.get("evidence_id")
        payload.update(
            {
                "presentation_id": presentation_id,
                "session_id": session_id,
                "title": meta.get("title") or payload.get("title") or "Workspace presentation",
                "subtitle": meta.get("subtitle"),
                "reason": meta.get("reason"),
                "presentation_mode": meta.get("presentation_mode") or "panel",
                "view": meta.get("view"),
                "presentation_type": meta.get("presentation_type") or payload.get("presentation_type"),
                "created_at": now,
                "fingerprint": fingerprint,
                "evidence_id": effective_evidence,
                "artifact_refs": refs,
                "trust": TRUST_LABEL,
            }
        )
        bounded = self._bound_presentation(payload)
        event_ids: list[str] = []
        last_seq = 0
        if emit_view_changed and meta.get("view"):
            view_event, _ = self.store.emit_event(
                session_id,
                "workspace.view_changed",
                payload={
                    "view": meta.get("view"),
                    "evidence_id": effective_evidence,
                    "filters": bounded.get("filters") if isinstance(bounded, dict) else {},
                    "title": payload["title"],
                    "presentation_id": presentation_id,
                    "presentation_type": payload["presentation_type"],
                    "presentation_mode": payload["presentation_mode"],
                    "reason": meta.get("reason"),
                    "suggested": bool(meta.get("suggested", False)),
                    "source": "live_investigation",
                },
                evidence_id=effective_evidence,
                status="active",
                artifact_refs=refs,
                dedupe_key=f"view_changed:{presentation_id}",
            )
            if view_event:
                event_ids.append(view_event["event_id"])
                last_seq = view_event["seq"]
        content_payload = {
            "presentation_id": presentation_id,
            "presentation_type": payload["presentation_type"],
            "view": meta.get("view"),
            "title": payload["title"],
            "subtitle": payload.get("subtitle"),
            "reason": meta.get("reason"),
            "presentation_mode": payload["presentation_mode"],
            "evidence_id": effective_evidence,
            "row_count": bounded.get("row_count") if isinstance(bounded, dict) else None,
            "columns": bounded.get("columns") if isinstance(bounded, dict) else None,
            "pagination": bounded.get("pagination") if isinstance(bounded, dict) else None,
            "highlights": bounded.get("highlights") if isinstance(bounded, dict) else None,
            "warnings": bounded.get("warnings") if isinstance(bounded, dict) else [],
            "completeness": bounded.get("completeness") if isinstance(bounded, dict) else None,
            "data_source": bounded.get("data_source") if isinstance(bounded, dict) else None,
            "artifact_refs": refs,
        }
        if payload.get("presentation_type") == "update":
            content_payload["preview"] = bound_text(
                payload.get("message") or "", max_length=600
            )
            content_payload["update_kind"] = payload.get("kind")
            content_payload["suggested_view"] = payload.get("suggested_view")
        elif payload.get("presentation_type") == "report":
            content_payload["preview"] = bound_text(
                payload.get("executive_summary") or "", max_length=600
            )
        content_event, _ = self.store.emit_event(
            session_id,
            "workspace.content_published",
            payload=content_payload,
            evidence_id=effective_evidence,
            status="published",
            artifact_refs=refs,
            warnings=bounded.get("warnings") if isinstance(bounded, dict) else [],
            dedupe_key=f"content_published:{presentation_id}",
        )
        if content_event:
            event_ids.append(content_event["event_id"])
            last_seq = content_event["seq"]
        if refs:
            discovered, _ = self.store.emit_event(
                session_id,
                "artifact.discovered",
                payload={
                    "presentation_id": presentation_id,
                    "title": payload["title"],
                    "artifacts": refs,
                    "summary": f"{len(refs)} artifact reference(s) published",
                },
                evidence_id=effective_evidence,
                status="discovered",
                artifact_refs=refs,
                dedupe_key=f"artifact_discovered:{presentation_id}",
            )
            if discovered:
                event_ids.append(discovered["event_id"])
                last_seq = discovered["seq"]
        for extra in extra_events or []:
            event_type = extra.get("event_type")
            if not event_type:
                continue
            extra_event, _ = self.store.emit_event(
                session_id,
                event_type,
                payload=extra.get("payload") or {},
                evidence_id=effective_evidence,
                status=extra.get("status"),
                artifact_refs=refs,
                warnings=extra.get("warnings"),
                dedupe_key=extra.get("dedupe_key") or f"{event_type}:{presentation_id}",
            )
            if extra_event:
                event_ids.append(extra_event["event_id"])
                last_seq = extra_event["seq"]
        stored = self.store.insert_presentation(
            {
                "presentation_id": presentation_id,
                "session_id": session_id,
                "seq": content_event["seq"] if content_event else last_seq,
                "event_id": content_event["event_id"] if content_event else None,
                "presentation_type": payload["presentation_type"],
                "view": meta.get("view"),
                "title": payload["title"],
                "subtitle": meta.get("subtitle"),
                "reason": meta.get("reason"),
                "presentation_mode": payload["presentation_mode"],
                "evidence_id": effective_evidence,
                "payload": bounded,
                "artifact_refs": refs,
                "created_at": now,
            }
        )
        current_view = {
            "view": meta.get("view") or session.get("current_view", {}).get("view") or "case.overview",
            "evidence_id": effective_evidence,
            "filters": bounded.get("filters") if isinstance(bounded, dict) else {},
            "presentation_id": presentation_id,
            "presentation_type": payload["presentation_type"],
            "title": payload["title"],
            "presentation_mode": payload["presentation_mode"],
            "updated_at": now,
        }
        updated_session = self.store.update_session(
            session_id, current_view=current_view, updated_at=now
        )
        return {
            "session_id": session_id,
            "presentation_id": presentation_id,
            "presentation": self._presentation_summary(stored),
            "event_ids": event_ids,
            "latest_seq": last_seq,
            "current_view": current_view,
            "session": updated_session,
            "summary": (
                f"Published {payload['presentation_type']} '{payload['title']}' "
                f"({bounded.get('row_count') if isinstance(bounded, dict) else 0} item(s))."
            ),
        }

    def workspace_current_state(self, session_id: str) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        refresh = self.refresh_jobs(session_id)
        session = self._session_or_raise(session_id)
        publications = self.store.list_presentations(session_id, limit=200)
        findings = self.store.list_findings(session_id, limit=100)
        jobs = self.store.list_jobs(session_id, limit=100)
        requests = self.store.list_requests(
            session_id, status=list(REQUEST_WAITING_STATUSES), limit=30
        )
        request_views = [self._request_view(item) for item in requests]
        pending_digest = self.pending_request_digest(session_id)
        notes = self.store.list_notes(session_id, limit=100)
        latest = publications[-1] if publications else None
        prefs = self.get_preferences(session_id)
        counts = self.store.session_counts(session_id)
        latest_event = self.store.latest_event(session_id)
        return {
            "controller": {"mode": "external_mcp_worker", "autonomous_runner_configured": False,
                           "max_concurrent_requests": 1},
            "session": session,
            "session_id": session_id,
            "evidence_state": self.evidence_state(session),
            "current_view": session.get("current_view"),
            "publications": [self._presentation_summary(item) for item in publications],
            "latest_presentation": (
                self._presentation_summary(latest) if latest else None
            ),
            "findings": findings,
            "active_jobs": [job for job in jobs if not job["terminal"]],
            "jobs": jobs,
            "pending_requests": request_views,
            "recent_requests": self.recent_requests(session_id, limit=30),
            "pending_requests_digest": pending_digest,
            "pending_requests_count": pending_digest["pending_requests_count"],
            "pending_request_ids": pending_digest["pending_request_ids"],
            "recommended_next_actions": pending_digest["recommended_next_actions"],
            "agent_connection": self.agent_connection(session),
            "agent_last_seen_at": session.get("agent_last_seen_at"),
            "notes": notes,
            "preferences": prefs,
            "counts": counts,
            "latest_event_id": latest_event.get("event_id") if latest_event else None,
            "latest_seq": latest_event.get("seq") if latest_event else 0,
            "jobs_refreshed": refresh,
            "summary": (
                f"Session {session_id}: {len(publications)} publication(s), "
                f"{len(findings)} finding(s), {len(requests)} pending request(s)."
            ),
        }

    def list_views(self) -> dict[str, Any]:
        return {
            "views": self.presenter.list_views(),
            "summary": f"{len(self.presenter.list_views())} live workspace view(s) registered.",
        }

    def artifact_log(self, session_id: str, artifact_ref: Any, *,
                     start_line: int = 1, limit: int = 200, query: str = "") -> dict[str, Any]:
        from ..log_reader import read_log

        session = self._session_or_raise(session_id)
        ref = self.presenter.normalize_artifact_ref(session, artifact_ref)
        if not ref:
            raise DFIRError("Artifact reference required", code="artifact_reference_required")
        if ref["kind"] == "case_file":
            path, item = self.services.cases.file_for_download(session["case_id"], ref["item_id"])
            title, sha256 = item["name"], item.get("sha256")
        elif ref["kind"] == "filesystem_entry":
            record = self.services.evidence.get(ref["evidence_id"])
            path, entry = self.services.preview.log_path(record, ref["entry_id"])
            title, sha256 = entry.full_path, None
        else:
            raise DFIRError("This artifact is not a text file", code="log_unsupported_artifact")
        result = read_log(path, start_line=start_line, limit=limit, query=query)
        return {"artifact": ref, "title": title, "sha256": sha256, **result}

    def artifact_detail(
        self,
        session_id: str,
        artifact_ref: Any,
    ) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        normalized = self.presenter.normalize_artifact_ref(session, artifact_ref)
        if normalized is None:
            raise DFIRError("artifact reference is required", code="artifact_reference_required")
        detail = self.presenter.resolve_artifact_detail(session, normalized)
        detail_payload = clean_value(detail, max_str=4000, max_items=100, max_keys=100)
        return {
            "session_id": session_id,
            "artifact": normalized,
            "detail": detail_payload,
            "summary": f"Resolved artifact reference {normalized.get('kind')}.",
        }

    def _saved_view_preferences(
        self, session_id: str, view: str
    ) -> dict[str, Any]:
        prefs = self.store.get_preferences(session_id)
        if not prefs:
            return {}
        preferences = prefs.get("preferences") if isinstance(prefs.get("preferences"), dict) else {}
        views = preferences.get("views") if isinstance(preferences.get("views"), dict) else {}
        entry = views.get(view) if isinstance(views.get(view), dict) else {}
        return dict(entry)

    def save_view_preferences(
        self,
        session_id: str,
        view: str,
        *,
        columns: list[str] | None = None,
        filters: dict[str, Any] | None = None,
        sort: str | None = None,
        sort_dir: str | None = None,
    ) -> dict[str, Any]:
        self._session_or_raise(session_id)
        view_name = str(view or "").strip()
        if not view_name:
            raise DFIRError("view is required", code="view_required")
        current = self.store.get_preferences(session_id)
        mode = (current or {}).get("mode") or "follow"
        preferences = dict((current or {}).get("preferences") or {})
        views = dict(preferences.get("views") or {})
        entry = dict(views.get(view_name) or {})
        if columns is not None:
            entry["columns"] = [str(item)[:120] for item in columns[:50] if str(item).strip()]
        if filters is not None:
            cleaned = clean_value(filters, max_str=300, max_items=60, max_keys=60)
            entry["filters"] = cleaned if isinstance(cleaned, dict) else {}
        if sort is not None:
            entry["sort"] = str(sort)[:120]
        if sort_dir is not None:
            entry["sort_dir"] = "desc" if str(sort_dir).lower() == "desc" else "asc"
        if entry:
            views[view_name] = entry
        preferences["views"] = views
        saved = self.store.upsert_preferences(session_id, mode, preferences)
        self.store.update_session(session_id, preferences=saved)
        return {
            **saved,
            "view": view_name,
            "view_preferences": entry,
            "summary": f"Saved view preferences for {view_name}.",
        }

    def get_view_data(
        self,
        session_id: str,
        view: str,
        *,
        evidence_id: str | None = None,
        filters: dict[str, Any] | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        saved = self._saved_view_preferences(session_id, view)
        merged_filters = {
            **(saved.get("filters") if isinstance(saved.get("filters"), dict) else {}),
            **(filters or {}),
        }
        if saved.get("sort") and not merged_filters.get("sort"):
            merged_filters["sort"] = saved["sort"]
        if saved.get("sort_dir") and not merged_filters.get("sort_dir"):
            merged_filters["sort_dir"] = saved["sort_dir"]
        resolved = self.presenter.resolve_view(
            session,
            view,
            evidence_id=evidence_id,
            filters=merged_filters,
            page=page,
            page_size=max(1, min(MAX_LIVE_PAGE_SIZE, int(page_size or 50))),
        )
        resolved["session_id"] = session_id
        resolved["evidence_state"] = self.evidence_state(session)
        if saved.get("columns") and resolved.get("presentation_type") == "table":
            saved_columns = [
                str(item) for item in saved.get("columns") or [] if str(item).strip()
            ]
            if saved_columns:
                resolved["columns"] = saved_columns[:50]
                resolved["columns_source"] = "saved_view_preference"
        resolved["view_preferences"] = saved
        resolved["bounded"] = clean_value(resolved, max_str=4000, max_items=200, max_keys=100)
        return resolved

    def get_presentation(
        self, session_id: str, presentation_id: str, *, include_payload: bool = True
    ) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        stored = self.store.get_presentation(presentation_id)
        if stored is None or stored.get("session_id") != session_id:
            raise DFIRError(
                "presentation not found in this session",
                code="presentation_not_found",
                details={"presentation_id": presentation_id, "session_id": session_id},
            )
        state = self.evidence_state(session)
        warnings: list[str] = []
        stored_payload = stored.get("payload") or {}
        stored_fp = stored_payload.get("fingerprint")
        if state["status"] == "unavailable":
            stale_status = "unavailable"
            warnings.extend(state["warnings"])
        elif stored_fp and stored_fp != self.evidence_fingerprint(session):
            stale_status = "stale"
            warnings.append(
                "Evidence scope or derived index state changed since this presentation was published; "
                "the bounded published snapshot is shown and may differ from current data."
            )
        else:
            stale_status = "current"
        summary = self._presentation_summary(stored)
        result: dict[str, Any] = {
            "presentation": summary,
            "session_id": session_id,
            "stale_status": stale_status,
            "warnings": list(dict.fromkeys(warnings)),
            "evidence_state": state,
        }
        if include_payload:
            result["payload"] = stored_payload
        return result

    def session_replay(self, session_id: str) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        events = self.store.list_events(session_id, limit=2000)
        tools = self.store.list_tool_executions(session_id, limit=1000)
        findings = self.store.list_findings(session_id, limit=500)
        publications = self.store.list_presentations(session_id, limit=500)
        requests = self.store.list_requests(session_id, limit=500)
        notes = self.store.list_notes(session_id, limit=500)
        prefs = self.get_preferences(session_id)
        return {
            "session": session,
            "session_id": session_id,
            "evidence_state": self.evidence_state(session),
            "events": events,
            "tool_executions": tools,
            "findings": findings,
            "publications": [self._presentation_summary(item) for item in publications],
            "publication_ids": [item["presentation_id"] for item in publications],
            "requests": requests,
            "notes": notes,
            "preferences": prefs,
            "counts": self.store.session_counts(session_id),
            "summary": (
                f"Replay for {session_id}: {len(events)} event(s), {len(tools)} tool execution(s), "
                f"{len(findings)} finding(s), {len(publications)} publication(s)."
            ),
        }

    # ------------------------------------------------------------------ presentation tools
    def show_artifact(
        self, request: ShowArtifactRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta, refs = self.presenter.build_artifact(session, request)
        return self._finalize_presentation(
            session,
            payload,
            meta,
            refs,
            emit_view_changed=bool(meta.get("view")),
        )

    def show_table(
        self, request: ShowTableRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        effective_request = request
        if not request.columns and request.view:
            saved = self._saved_view_preferences(session["session_id"], request.view)
            if saved.get("columns"):
                effective_request = request.model_copy(
                    update={"columns": list(saved["columns"])}
                )
        elif request.columns and request.view:
            self.save_view_preferences(
                session["session_id"], request.view, columns=request.columns
            )
        payload, meta = self.presenter.build_table(session, effective_request)
        return self._finalize_presentation(
            session,
            payload,
            meta,
            payload.get("artifact_refs") or [],
            emit_view_changed=bool(meta.get("view")),
        )

    def show_timeline(
        self, request: ShowTimelineRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta = self.presenter.build_timeline(session, request)
        return self._finalize_presentation(
            session,
            payload,
            meta,
            payload.get("artifact_refs") or [],
            emit_view_changed=bool(meta.get("view")),
        )

    def show_graph(
        self, request: ShowGraphRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta = self.presenter.build_graph(session, request)
        return self._finalize_presentation(
            session,
            payload,
            meta,
            payload.get("artifact_refs") or [],
            emit_view_changed=bool(meta.get("view")),
        )

    def show_chart(
        self, request: ShowChartRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta = self.presenter.build_chart(session, request)
        return self._finalize_presentation(
            session,
            payload,
            meta,
            payload.get("artifact_refs") or [],
            emit_view_changed=bool(meta.get("view")),
        )

    def show_file(
        self, request: ShowFileRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta = self.presenter.build_file(session, request)
        return self._finalize_presentation(
            session,
            payload,
            meta,
            payload.get("artifact_refs") or [],
            emit_view_changed=False,
        )

    def highlight_finding(
        self,
        request: HighlightFindingRequest,
        *,
        session_id: str | None = None,
        source: str = "agent",
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        fields = self.presenter.validate_finding_fields(request)
        supporting_refs = [
            ref
            for ref in (
                self.presenter.normalize_artifact_ref(session, ref)
                for ref in request.supporting_refs
            )
            if ref
        ]
        related_refs = [
            ref
            for ref in (
                self.presenter.normalize_artifact_ref(session, ref)
                for ref in request.related_refs
            )
            if ref
        ]
        evidence_id = request.evidence_id
        if evidence_id:
            self.presenter.validate_evidence(session, evidence_id)
        finding: dict[str, Any] | None = None
        updated = False
        requested_id = (request.finding_id or request.source_finding_id or "").strip() or None
        if requested_id:
            existing = self.store.get_finding(requested_id)
            if existing is not None:
                if existing["session_id"] != sid:
                    raise DFIRError(
                        "finding belongs to a different investigation session",
                        code="finding_outside_session_scope",
                    )
                finding = dict(existing)
                updated = True
            else:
                platform_item = self._platform_finding(session, requested_id)
                if platform_item is not None:
                    finding = self._finding_from_platform(session, platform_item, fields, source)
                    if request.supporting_refs:
                        finding["supporting_refs"] = self._merge_refs(
                            finding.get("supporting_refs") or [], supporting_refs
                        )
                    if request.related_refs:
                        finding["related_refs"] = self._merge_refs(
                            finding.get("related_refs") or [], related_refs
                        )
                    finding["source_finding_id"] = requested_id
                elif request.finding_id and fields.get("title"):
                    finding_id = requested_id if _valid_finding_id(requested_id) else None
                    finding = self._new_finding_dict(
                        session,
                        fields,
                        supporting_refs,
                        related_refs,
                        evidence_id,
                        source,
                        finding_id=finding_id,
                    )
                elif request.source_finding_id:
                    raise DFIRError(
                        f"source finding not found: {requested_id}",
                        code="finding_not_found",
                    )
                else:
                    raise DFIRError(
                        f"finding not found: {requested_id}",
                        code="finding_not_found",
                    )
        if finding is None:
            finding = self._new_finding_dict(
                session,
                fields,
                supporting_refs,
                related_refs,
                evidence_id,
                source,
            )
        elif updated:
            for key in ("title", "severity", "confidence", "classification", "description", "limitations", "behavior", "indicators"):
                if key in fields:
                    finding[key] = fields[key]
            if supporting_refs:
                finding["supporting_refs"] = self._merge_refs(
                    finding.get("supporting_refs") or [], supporting_refs
                )
            if related_refs:
                finding["related_refs"] = self._merge_refs(
                    finding.get("related_refs") or [], related_refs
                )
            if evidence_id:
                finding["evidence_id"] = evidence_id
        for key in ("behavior", "indicators", "verification"):
            if key in fields:
                finding[key] = fields[key]
        finding["updated_at"] = _now()
        saved = self.store.upsert_finding(finding)
        event_type = "finding.updated" if updated else "finding.created"
        event_payload = {
            "finding": clean_value(saved, max_str=1200, max_items=40),
            "highlighted": True,
            "source": saved.get("source"),
        }
        finding_event, _ = self.store.emit_event(
            sid,
            event_type,
            payload=event_payload,
            evidence_id=saved.get("evidence_id"),
            status="active",
            artifact_refs=(saved.get("supporting_refs") or []) + (saved.get("related_refs") or []),
            dedupe_key=f"{event_type}:{saved['finding_id']}:{saved.get('updated_at')}",
        )
        seq = finding_event.get("seq") if finding_event else None
        if updated:
            saved = self.store.upsert_finding(
                {**saved, "updated_seq": seq, "updated_at": saved["updated_at"]}
            )
        else:
            saved = self.store.upsert_finding(
                {**saved, "created_seq": seq, "updated_seq": seq}
            )
        findings = self.store.list_findings(sid, limit=100)
        rows = []
        for item in findings:
            row = self._finding_row_payload(session, item)
            rows.append(row)
        refs = []
        for item in findings:
            refs.extend(item.get("supporting_refs") or [])
        refs = self._merge_refs([], refs)[:50]
        payload = {
            "presentation_type": "findings_list",
            "view": "investigation.findings",
            "evidence_id": saved.get("evidence_id"),
            "filters": {
                "finding_id": saved["finding_id"],
                "highlighted_finding_id": saved["finding_id"],
            },
            "highlighted_finding_id": saved["finding_id"],
            "rows": rows,
            "columns": [
                "finding_id",
                "severity",
                "confidence",
                "classification",
                "title",
                "description",
                "limitations",
            ],
            "highlights": [saved["finding_id"]],
            "row_count": len(rows),
            "pagination": _pagination(len(rows), 1, max(1, len(rows))),
            "completeness": "complete",
            "warnings": [],
            "provenance": {"source": "live investigation findings", "session_id": sid},
            "artifact_refs": refs,
            "data_source": {"kind": "live_findings", "session_id": sid},
        }
        meta = {
            "title": "Investigation findings",
            "subtitle": f"Highlighted: {saved.get('title')}",
            "reason": request.reason,
            "view": "investigation.findings",
            "presentation_type": "findings_list",
            "presentation_mode": request.presentation_mode,
            "evidence_id": saved.get("evidence_id"),
            "suggested": False,
        }
        present = self._finalize_presentation(
            session,
            payload,
            meta,
            refs,
            emit_view_changed=True,
            extra_events=[
                {
                    "event_type": "workspace.view_changed",
                    "payload": {
                        "view": "investigation.findings",
                        "filters": {"finding_id": saved["finding_id"]},
                        "highlighted_finding_id": saved["finding_id"],
                        "title": "Investigation findings",
                        "presentation_id": None,
                    },
                    "status": "active",
                    "dedupe_key": f"finding_focus:{saved['finding_id']}",
                }
            ] if False else None,
        )
        return {
            "session_id": sid,
            "finding": self._finding_row_payload(session, saved),
            "finding_event": finding_event,
            "presentation_id": present["presentation_id"],
            "presentation": present["presentation"],
            "event_ids": present["event_ids"] + ([finding_event["event_id"]] if finding_event else []),
            "latest_seq": present["latest_seq"],
            "current_view": present["current_view"],
            "summary": (
                f"{'Updated' if updated else 'Created'} finding '{saved.get('title')}' "
                f"and highlighted it in the workspace."
            ),
        }

    def publish_update(
        self, request: PublishUpdateRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta, refs = self.presenter.build_update_payload(session, request)
        meta["suggested"] = bool(request.suggested_view)
        extra_events: list[dict[str, Any]] = []
        if request.kind == "warning":
            extra_events.append(
                {
                    "event_type": "investigation.warning",
                    "payload": {
                        "title": request.title,
                        "message": request.message,
                        "related_finding_ids": payload.get("related_finding_ids") or [],
                    },
                    "status": "warning",
                }
            )
        elif request.kind in {"summary", "milestone"}:
            extra_events.append(
                {
                    "event_type": "investigation.summary",
                    "payload": {
                        "title": request.title,
                        "message": request.message,
                        "related_finding_ids": payload.get("related_finding_ids") or [],
                        "suggested_view": request.suggested_view,
                    },
                    "status": "summary",
                }
            )
        else:
            extra_events.append(
                {
                    "event_type": "session.updated",
                    "payload": {
                        "kind": "published_update",
                        "title": request.title,
                        "update_kind": request.kind,
                    },
                    "status": "published",
                }
            )
        result = self._finalize_presentation(
            session,
            payload,
            meta,
            refs,
            emit_view_changed=bool(request.suggested_view),
            extra_events=extra_events,
        )
        result["title"] = request.title
        result["publication_kind"] = request.kind
        return result

    def publish_report(
        self, request: PublishReportRequest, *, session_id: str | None = None
    ) -> dict[str, Any]:
        sid = session_id or request.session_id
        session = self._require_open_session(sid)
        payload, meta, refs = self.presenter.build_report_payload(session, request)
        result = self._finalize_presentation(
            session,
            payload,
            meta,
            refs,
            emit_view_changed=False,
            extra_events=[
                {
                    "event_type": "investigation.summary",
                    "payload": {
                        "title": request.title,
                        "executive_summary": request.executive_summary[:1000],
                        "report": True,
                        "finding_ids": request.finding_ids,
                    },
                    "status": "report",
                }
            ],
        )
        result["title"] = request.title
        return result

    # ------------------------------------------------------------------ findings helpers
    def _merge_refs(
        self, existing: list[dict[str, Any]], new: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        merged = list(existing)
        seen = {json.dumps(item, sort_keys=True, default=str) for item in merged}
        for ref in new:
            if not isinstance(ref, dict):
                continue
            key = json.dumps(ref, sort_keys=True, default=str)
            if key in seen:
                continue
            seen.add(key)
            merged.append(ref)
        return merged[:50]

    def _finding_row_payload(
        self, session: dict[str, Any], finding: dict[str, Any]
    ) -> dict[str, Any]:
        row = dict(finding)
        row["target_url"] = (
            f"/investigation/live?session={session['session_id']}&finding={finding['finding_id']}"
        )
        return row

    def _new_finding_dict(
        self,
        session: dict[str, Any],
        fields: dict[str, Any],
        supporting_refs: list[dict[str, Any]],
        related_refs: list[dict[str, Any]],
        evidence_id: str | None,
        source: str,
        *,
        finding_id: str | None = None,
        source_finding_id: str | None = None,
    ) -> dict[str, Any]:
        title = fields.get("title")
        if not title:
            raise DFIRError(
                "finding title is required",
                code="finding_title_required",
            )
        now = _now()
        return {
            "finding_id": finding_id or f"lf_{uuid.uuid4().hex[:12]}",
            "session_id": session["session_id"],
            "evidence_id": evidence_id,
            "source_finding_id": source_finding_id,
            "title": title,
            "severity": fields.get("severity") or "info",
            "confidence": fields.get("confidence") or "low",
            "classification": fields.get("classification") or "observation",
            "description": fields.get("description") or "",
            "behavior": fields.get("behavior") or "",
            "indicators": fields.get("indicators") or [],
            "supporting_refs": supporting_refs,
            "related_refs": related_refs,
            "limitations": fields.get("limitations")
            or "Investigation finding; not a confirmed malware verdict. Verify supporting evidence.",
            "source": source,
            "status": "active",
            "verification":fields.get('verification') or 'unverified',
            "created_at": now,
            "updated_at": now,
        }

    def _platform_finding(
        self, session: dict[str, Any], finding_id: str
    ) -> dict[str, Any] | None:
        platform = getattr(self.services, "platform", None)
        if platform is None:
            return None
        try:
            result = platform.investigation_findings(
                case_id=session["case_id"],
                query=finding_id,
                page=1,
                page_size=100,
            )
        except Exception:  # noqa: BLE001
            return None
        items = (result.get("data") or {}).get("items", [])
        allowed = set(session.get("evidence_ids") or [])
        for item in items:
            if str(item.get("finding_id")) != finding_id:
                continue
            ev_id = item.get("evidence_id")
            if allowed and ev_id and ev_id not in allowed:
                continue
            return item
        return None

    def _finding_from_platform(
        self,
        session: dict[str, Any],
        item: dict[str, Any],
        fields: dict[str, Any],
        source: str,
    ) -> dict[str, Any]:
        evidence_id = item.get("evidence_id")
        refs: list[dict[str, Any]] = []
        if evidence_id:
            refs.append(
                self.presenter.normalize_artifact_ref(
                    session, {"kind": "evidence", "evidence_id": evidence_id}
                )
            )
        subsystem = str(item.get("subsystem") or "")
        supporting = item.get("supporting_evidence") or []
        first = supporting[0] if supporting and isinstance(supporting[0], dict) else {}
        job_id = item.get("job_id") or first.get("job_id")
        target_url = item.get("target_url")
        if subsystem == "memory" and evidence_id:
            refs.append(
                self.presenter.normalize_artifact_ref(
                    session,
                    {
                        "kind": "memory_finding",
                        "evidence_id": evidence_id,
                        "record_id": item.get("finding_id"),
                        "target_url": target_url,
                    },
                )
            )
        elif subsystem == "triage" and job_id:
            refs.append(
                self.presenter.normalize_artifact_ref(
                    session,
                    {
                        "kind": "triage_job",
                        "evidence_id": evidence_id,
                        "job_id": job_id,
                        "target_url": f"/triage/jobs/{job_id}",
                    },
                )
            )
        elif subsystem == "browser_artifacts" and first.get("download_id"):
            refs.append(
                self.presenter.normalize_artifact_ref(
                    session,
                    {
                        "kind": "browser_download",
                        "evidence_id": evidence_id,
                        "record_id": first.get("download_id"),
                        "target_url": f"/browser/records/download/{first.get('download_id')}",
                    },
                )
            )
        refs = self._merge_refs([], [r for r in refs if r])
        description = fields.get("description") or item.get("description") or ""
        limitations = fields.get("limitations") or item.get("limitations") or ""
        now = _now()
        return {
            "finding_id": f"lf_{uuid.uuid4().hex[:12]}",
            "session_id": session["session_id"],
            "evidence_id": evidence_id,
            "source_finding_id": item.get("finding_id"),
            "title": fields.get("title") or item.get("title") or f"Finding {item.get('finding_id')}",
            "severity": fields.get("severity") or str(item.get("severity") or "info").lower(),
            "confidence": fields.get("confidence") or str(item.get("confidence") or "low").lower(),
            "classification": fields.get("classification") or item.get("classification") or "observation",
            "description": description,
            "supporting_refs": refs,
            "related_refs": [],
            "limitations": limitations,
            "source": f"{source}:platform_finding",
            "status": "active",
            "created_at": now,
            "updated_at": now,
        }

    # ------------------------------------------------------------------ human-in-the-loop / notes
    def create_request(
        self,
        session_id: str,
        request: HumanRequestCreate,
        *,
        source: str = "web",
    ) -> dict[str, Any]:
        session = self._require_open_session(session_id)
        action = str(request.action or "custom").strip().lower()
        if action not in REQUEST_ACTIONS:
            raise DFIRError(
                f"unsupported request action: {request.action}",
                code="invalid_request_action",
                details={"allowed": list(REQUEST_ACTIONS)},
            )
        artifact_ref = None
        if request.artifact_ref is not None:
            artifact_ref = self.presenter.normalize_artifact_ref(session, request.artifact_ref)
        evidence_id = request.evidence_id
        if not evidence_id and artifact_ref:
            evidence_id = artifact_ref.get("evidence_id")
        if evidence_id:
            self.presenter.validate_evidence(session, evidence_id)
        prompt = bound_text(str(request.prompt or ""), max_length=4000)
        created = self.store.create_request(
            {
                "session_id": session_id,
                "evidence_id": evidence_id,
                "artifact_ref": artifact_ref or {},
                "action": action,
                "prompt": prompt,
                "status": "pending",
                "source": source,
            }
        )
        event, _ = self.store.emit_event(
            session_id,
            "session.updated",
            payload={
                "kind": "human_request",
                "request": clean_value(created, max_str=1200, max_items=30),
                "summary": f"Investigator requested action: {action}",
            },
            evidence_id=evidence_id,
            status="pending",
            artifact_refs=[artifact_ref] if artifact_ref else [],
        )
        if event:
            created = self.store.update_request(
                created["request_id"], created_event_seq=event["seq"]
            ) or created
        hook_dispatched = self._dispatch_request_hook(created)
        created_view = self._request_view(created)
        return {
            "request": created_view,
            "session_id": session_id,
            "event": event,
            "notification_hook_dispatched": hook_dispatched,
            "delivery_mode": (
                "external_agent_hook_and_polling_fallback"
                if hook_dispatched
                else "polling_fallback"
            ),
            "push_supported": False,
            "recommended_next_actions": [
                "investigation_pending_requests",
                "investigation_request_acknowledge",
                "investigation_request_claim",
            ],
            "summary": f"Queued investigator request {created['request_id']} ({action}).",
            "note": (
                "The request is stored in the shared SQLite queue. MCP stdio clients must poll "
                "for it; an external Agent Controller can watch the configured hook when enabled."
            ),
        }

    def list_requests(
        self,
        session_id: str,
        *,
        status: str | None = "pending",
        limit: int = 100,
    ) -> dict[str, Any]:
        self._session_or_raise(session_id)
        statuses: str | list[str] | None = status
        if status == "pending":
            statuses = list(REQUEST_WAITING_STATUSES)
        elif status in {"waiting", "waiting_for_agent"}:
            statuses = list(REQUEST_WAITING_STATUSES)
        elif status == "all":
            statuses = None
        if isinstance(status, str) and status and status != "all" and status not in REQUEST_STATUSES and status not in {"waiting", "waiting_for_agent"}:
            raise DFIRError(f"invalid request status: {status}", code="invalid_status")
        items = self.store.list_requests(session_id, status=statuses, limit=limit)
        views = [self._request_view(item) for item in items]
        digest = self.pending_request_digest(session_id)
        return {
            "session_id": session_id,
            "items": views,
            "total": len(views),
            "pending_count": sum(
                1 for item in views if item["status"] in REQUEST_WAITING_STATUSES
            ),
            "waiting_statuses": list(REQUEST_WAITING_STATUSES),
            "terminal_statuses": list(REQUEST_TERMINAL_STATUSES),
            "status_labels": REQUEST_STATUS_LABELS,
            "pending_requests_digest": digest,
            "pending_requests_count": digest["pending_requests_count"],
            "pending_request_ids": digest["pending_request_ids"],
            "recommended_next_actions": digest["recommended_next_actions"],
            "agent_connection": self.agent_connection(self._session_or_raise(session_id)),
            "delivery_mode": "polling_fallback",
            "push_supported": False,
            "summary": f"{len(views)} investigation request(s).",
        }

    def acknowledge_request(
        self, request_id: str, *, agent_id: str | None = None
    ) -> dict[str, Any]:
        request = self.store.get_request(request_id)
        if request is None:
            raise DFIRError(
                f"request not found: {request_id}",
                code="request_not_found",
                details={"request_id": request_id},
            )
        session = self._session_or_raise(request["session_id"])
        updated, changed, reason = self.store.acknowledge_request(
            request_id, agent_id=agent_id
        )
        self.mark_agent_active(request["session_id"], agent_id=agent_id)
        event = None
        if changed:
            event, _ = self.store.emit_event(
                request["session_id"],
                "session.updated",
                payload={
                    "kind": "human_request_update",
                    "request": clean_value(updated, max_str=1200, max_items=30),
                    "status": "acknowledged",
                    "summary": f"Agent acknowledged investigator request {request_id}",
                },
                evidence_id=request.get("evidence_id"),
                status="acknowledged",
            )
        view = self._request_view(updated or request)
        return {
            "request": view,
            "session_id": request["session_id"],
            "event": event,
            "changed": changed,
            "duplicate": not changed,
            "reason": reason,
            "agent_connection": self.agent_connection(session),
            "summary": (
                f"Request {request_id} acknowledged."
                if changed
                else f"Request {request_id} was already {reason}; duplicate acknowledgement ignored."
            ),
        }

    def controller_claim(
        self, session_id: str, worker_id: str, *, request_id: str | None = None,
        lease_seconds: int = 120,
    ) -> dict[str, Any]:
        session = self._require_open_session(session_id)
        worker_id = str(worker_id or "").strip()
        if not worker_id or len(worker_id) > 120:
            raise DFIRError("worker_id is required (maximum 120 characters)", code="invalid_worker")
        if not 10 <= lease_seconds <= 300:
            raise DFIRError("lease_seconds must be between 10 and 300", code="invalid_lease")
        request, token, reason = self.store.controller_claim(
            session_id, worker_id, request_id=request_id, lease_seconds=lease_seconds
        )
        if reason == "session_not_running":
            raise DFIRError("session is paused or closed", code="session_not_running")
        self.mark_agent_active(session_id, agent_id=worker_id)
        if request:
            self.store.emit_event(session_id, "session.updated", status="processing", payload={
                "kind": "human_request_update", "request": clean_value(request),
                "summary": f"Worker claimed request {request['request_id']}",
            })
        return {"session_id": session_id, "request": self._request_view(request) if request else None,
                "lease_token": token, "reason": reason, "changed": bool(request),
                "runner": "external_mcp_worker", "agent_connection": self.agent_connection(session)}

    def claim_request(self, request_id: str, *, agent_id: str | None = None) -> dict[str, Any]:
        request = self.store.get_request(request_id)
        if request is None:
            raise DFIRError("request not found", code="request_not_found")
        result = self.controller_claim(request["session_id"], agent_id or "external-agent", request_id=request_id)
        result["duplicate"] = not result["changed"]
        return result

    def controller_heartbeat(
        self, request_id: str, lease_token: str, *, checkpoint: dict[str, Any] | None = None,
        lease_seconds: int = 120,
    ) -> dict[str, Any]:
        if not 10 <= lease_seconds <= 300:
            raise DFIRError("lease_seconds must be between 10 and 300", code="invalid_lease")
        clean_checkpoint = clean_value(checkpoint, max_str=1000, max_items=30, max_keys=30) if checkpoint is not None else None
        if clean_checkpoint is not None and len(json.dumps(clean_checkpoint, ensure_ascii=False).encode()) > 16384:
            raise DFIRError("checkpoint exceeds 16 KiB", code="checkpoint_too_large")
        request, state = self.store.controller_update(request_id, lease_token, checkpoint=clean_checkpoint, lease_seconds=lease_seconds)
        if request is None:
            raise DFIRError("request lease is no longer valid", code=state)
        self.mark_agent_active(request["session_id"], agent_id=request.get("processing_by"))
        return {"request": self._request_view(request), "session_id": request["session_id"],
                "session_status": state, "continue_work": state == "running"}

    def respond_request(
        self, request_id: str, *, status: str = "completed", note: str = "",
        result_ref: Any = None, agent_id: str | None = None, lease_token: str | None = None,
    ) -> dict[str, Any]:
        request = self.store.get_request(request_id)
        if request is None:
            raise DFIRError("request not found", code="request_not_found")
        if status not in {"completed", "failed", "rejected"}:
            raise DFIRError("response status must be completed, failed or rejected", code="invalid_status")
        session = self._session_or_raise(request["session_id"])
        normalized_ref = self.presenter.normalize_artifact_ref(session, result_ref) if result_ref is not None else None
        updated, state = self.store.controller_update(
            request_id, str(lease_token or ""), status=status,
            note=bound_text(str(note or ""), max_length=4000), result_ref=normalized_ref,
        )
        if updated is None:
            raise DFIRError("request lease is no longer valid", code=state)
        if state == "duplicate":
            return {"request": self._request_view(updated), "session_id": request["session_id"],
                    "event": None, "changed": False, "duplicate": True}
        event, _ = self.store.emit_event(request["session_id"], "session.updated", status=status,
            payload={"kind": "human_request_update", "request": clean_value(updated),
                     "summary": f"Request {request_id} is {status}"})
        digest = self.pending_request_digest(request["session_id"])
        return {"request": self._request_view(updated), "session_id": request["session_id"],
                "event": event, "changed": True, "pending_requests_digest": digest,
                "pending_requests_count": digest["pending_requests_count"],
                "pending_request_ids": digest["pending_request_ids"],
                "agent_connection": self.agent_connection(session)}

    def control_request(self, session_id: str, request_id: str, *, retry: bool = False) -> dict[str, Any]:
        self._session_or_raise(session_id)
        updated = self.store.controller_cancel_or_retry(request_id, session_id, retry=retry)
        if updated is None:
            raise DFIRError("request cannot be retried or cancelled in its current state", code="invalid_request_transition")
        self.store.emit_event(session_id, "session.updated", status=updated["status"], payload={
            "kind": "human_request_update", "request": clean_value(updated),
            "summary": f"Request {request_id} {'requeued' if retry else 'cancelled'}",
        })
        return {"session_id": session_id, "request": self._request_view(updated),
                "note": "External work already in flight is not interrupted."}

    def add_note(
        self,
        session_id: str,
        note: NoteCreate,
        *,
        author: str = "investigator",
    ) -> dict[str, Any]:
        session = self._session_or_raise(session_id)
        kind = str(note.kind or "note").strip().lower()
        if kind not in NOTE_KINDS:
            raise DFIRError(f"invalid note kind: {note.kind}", code="invalid_note_kind")
        text = bound_text(str(note.text or ""), max_length=8000)
        if not text.strip() and kind == "note":
            raise DFIRError("note text is required", code="note_text_required")
        artifact_ref = (
            self.presenter.normalize_artifact_ref(session, note.artifact_ref)
            if note.artifact_ref is not None
            else None
        )
        evidence_id = note.evidence_id or (artifact_ref or {}).get("evidence_id")
        if evidence_id:
            self.presenter.validate_evidence(session, evidence_id)
        created = self.store.create_note(
            {
                "note_id": f"note_{uuid.uuid4().hex[:12]}",
                "session_id": session_id,
                "kind": kind,
                "text": text,
                "evidence_id": evidence_id,
                "artifact_ref": artifact_ref or {},
                "author": bound_text(str(author or "investigator"), max_length=120),
                "created_at": _now(),
            }
        )
        event, _ = self.store.emit_event(
            session_id,
            "session.updated",
            payload={
                "kind": "investigator_bookmark" if kind == "bookmark" else "investigator_note",
                "note": clean_value(created, max_str=1200, max_items=30),
                "summary": f"Investigator {kind} added",
            },
            evidence_id=evidence_id,
            status="recorded",
            artifact_refs=[artifact_ref] if artifact_ref else [],
        )
        return {
            "note": created,
            "session_id": session_id,
            "event": event,
            "summary": f"Investigator {kind} recorded.",
        }

    # ------------------------------------------------------------------ preferences
    def get_preferences(self, session_id: str) -> dict[str, Any]:
        self._session_or_raise(session_id)
        prefs = self.store.get_preferences(session_id)
        if prefs is None:
            return {
                "session_id": session_id,
                "mode": "follow",
                "preferences": {},
                "updated_at": None,
            }
        return prefs

    def set_preferences(
        self, session_id: str, update: PreferenceUpdate
    ) -> dict[str, Any]:
        self._session_or_raise(session_id)
        mode = str(update.mode or "follow").strip().lower()
        if mode not in VIEW_MODES:
            raise DFIRError(
                f"invalid workspace mode: {update.mode}",
                code="invalid_workspace_mode",
                details={"allowed": list(VIEW_MODES)},
            )
        preferences = clean_value(
            update.preferences or {}, max_str=300, max_items=40, max_keys=40
        )
        if not isinstance(preferences, dict):
            preferences = {}
        saved = self.store.upsert_preferences(session_id, mode, preferences)
        self.store.update_session(session_id, preferences=saved)
        return {
            **saved,
            "summary": f"Workspace mode set to {mode}.",
        }
