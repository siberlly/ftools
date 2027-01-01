"""Unified cross-source investigation timeline over existing indexed evidence."""
from __future__ import annotations

import hashlib
import json
from typing import Any

from ..investigation import _utc, normalize_windows_path
from .scope import CaseScopeResolver, scope_summary
from .common import (
    classify_pcap,
    envelope,
    epoch_to_utc,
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

SOURCE_ALIASES = {
    "filesystem": "filesystem",
    "fs": "filesystem",
    "evtx": "evtx",
    "event_logs": "evtx",
    "eventlog": "evtx",
    "event_log": "evtx",
    "browser": "browser",
    "browser_artifacts": "browser",
    "amcache": "amcache",
    "registry": "registry",
    "registry_keys": "registry",
    "shellbags": "shellbags",
    "memory": "memory",
    "pcap": "pcap",
    "triage": "triage",
    "recycle_bin": "recycle_bin",
    "recycle": "recycle_bin",
    "recyclebin": "recycle_bin",
}


def _basename(value: Any) -> str | None:
    if not value:
        return None
    text = str(value).replace("\\", "/").rstrip("/")
    return text.rsplit("/", 1)[-1] or None


def _raw_text(value: Any) -> str | None:
    if value is None or value == "":
        return None
    return str(value)


class PlatformTimeline:
    def __init__(self, services, catalog=None) -> None:
        self.services = services
        self.settings = services.settings
        self.catalog = catalog

    # ------------------------------------------------------------------ scope / helpers
    def _scope(self, *, case_id=None, evidence_id=None):
        return CaseScopeResolver(self.services).resolve(
            case_id=case_id, evidence_id=evidence_id, expand_case=False)

    def _pcap_sources(self, scope: dict[str, Any]) -> list[dict[str, Any]]:
        if not scope["include_case_files"]:
            return []
        rows: list[dict[str, Any]] = []
        for cid in scope["case_ids"]:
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
                    rows.append(
                        {
                            "case_id": cid,
                            "item_id": item["id"],
                            "filename": item.get("name"),
                            "sha256": item.get("sha256"),
                            "path": str(path),
                        }
                    )
        return rows

    def _event(
        self,
        *,
        source: str,
        artifact_type: str,
        record_id: Any,
        kind: str,
        timestamp: Any,
        timestamp_basis: str = "event_time",
        title: str = "",
        summary: str = "",
        path: str | None = None,
        filename: str | None = None,
        sha256: str | None = None,
        sha1: str | None = None,
        md5: str | None = None,
        actor: str | None = None,
        host: str | None = None,
        entity_ids: dict[str, Any] | None = None,
        evidence_id: str | None = None,
        case_id: str | None = None,
        source_url: str = "",
        provenance: dict[str, Any] | None = None,
        collection_time: str | None = None,
        analysis_time: str | None = None,
        raw_timestamp: Any = None,
        completeness: str = "complete",
        warnings: list[str] | None = None,
    ) -> dict[str, Any] | None:
        normalized = parse_utc(timestamp)
        if normalized is None:
            return None
        raw = _raw_text(raw_timestamp)
        if raw is None:
            raw = _raw_text(timestamp)
        entities = {
            key: value
            for key, value in (entity_ids or {}).items()
            if value is not None and value != ""
        }
        if path and "path" not in entities:
            entities["path"] = path
        if filename and "filename" not in entities:
            entities["filename"] = filename
        for key, value in (("sha256", sha256), ("sha1", sha1), ("md5", md5)):
            if value and key not in entities:
                entities[key] = value
        if actor and "actor" not in entities:
            entities["actor"] = actor
        if host and "host" not in entities:
            entities["host"] = host
        event_id = "tl_" + hashlib.sha1(
            f"{evidence_id}|{case_id}|{source}|{artifact_type}|{record_id}|{kind}|{normalized}".encode()
        ).hexdigest()[:16]
        return {
            "event_id": event_id,
            "occurred_at_utc": normalized,
            "raw_timestamp": raw,
            "timestamp_basis": timestamp_basis,
            "event_time": normalized if timestamp_basis == "event_time" else None,
            "collection_time": parse_utc(collection_time) or collection_time,
            "analysis_time": parse_utc(analysis_time) or analysis_time,
            "timestamp_kind": kind,
            "kind": kind,
            "source": source,
            "source_type": source,
            "artifact_type": artifact_type,
            "title": str(title or "")[:300],
            "summary": str(summary or "")[:400],
            "path": path,
            "filename": filename or _basename(path),
            "sha256": sha256,
            "sha1": sha1,
            "md5": md5,
            "actor": actor,
            "host": host,
            "entity_ids": entities,
            "evidence_id": evidence_id,
            "case_id": case_id,
            "source_record_id": str(record_id),
            "source_url": source_url,
            "target_url": source_url,
            "provenance": provenance or {},
            "completeness": completeness,
            "warnings": list(warnings or []),
        }

    # ------------------------------------------------------------------ source readers
    def _read_timeline_db(
        self,
        scope: dict[str, Any],
        ev: Any,
        hostnames: dict[str, str],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
        source_status: dict[str, Any],
    ) -> bool:
        eid = ev.evidence_id
        case_id = scope["ev_case"].get(eid)
        try:
            state_info = self.services.investigation.status(eid)
        except Exception:
            state_info = {"state": "not_indexed", "stale": False}
        state = state_info.get("state")
        stale = bool(state_info.get("stale"))
        if state not in {"ready", "partial"} or stale:
            source_status.setdefault("timeline_index", {})[eid] = {
                "state": state or "not_indexed",
                "stale": stale,
            }
            if stale:
                stats["warnings"].append(
                    f"Timeline index for {eid} is stale; existing timeline rows were not used and direct index reads were performed."
                )
            elif state in {"error", "failed", "interrupted"}:
                stats["warnings"].append(
                    f"Timeline index for {eid} is {state}; direct bounded index reads were performed."
                )
            return False
        generation = state_info.get("generation")
        con = ro_connect(self.settings.var_dir / "cases" / "timeline.db")
        if con is None:
            return False
        try:
            clauses = ["evidence_id=?", "source_type!='evtx'"]
            params: list[Any] = [eid]
            if generation is not None:
                clauses.append("generation=?")
                params.append(str(generation))
            time_sql,time_params=event_time_sql(scope,"occurred_at_utc")
            if time_sql:
                clauses.append(time_sql.removeprefix(" AND "));params.extend(time_params)
            sources=scope.get("timeline_sources")
            if sources:
                values,args=in_clause(sources);clauses.append(f"source_type IN {values}");params.extend(args)
            keyword=scope.get("timeline_keyword")
            if keyword:
                clauses.append("(title LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR filename LIKE ? ESCAPE '\\' OR actor LIKE ? ESCAPE '\\')")
                params.extend(["%"+escape_like(keyword)+"%"]*5)
            limit = 50000
            rows = fetch_all(
                con,
                f"SELECT * FROM timeline_events WHERE {' AND '.join(clauses)} "
                "ORDER BY occurred_at_utc DESC, event_id LIMIT ?",
                (*params, limit + 1),
            )
            meta_row = fetch_one(
                con,
                "SELECT updated_at FROM timeline_meta WHERE evidence_id=?",
                (eid,),
            )
        finally:
            con.close()
        truncated = len(rows) > limit
        if truncated:
            rows = rows[:limit]
            stats["warnings"].append(
                f"Timeline index rows for {eid} were truncated at {limit} events; narrow the time range or rebuild with filters."
            )
        collection = getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None)
        analysis = state_info.get("updated_at") or (meta_row or {}).get("updated_at")
        completeness = "partial" if state == "partial" or truncated else "complete"
        if state == "partial":
            stats["warnings"].append(
                f"Timeline index for {eid} is partial; some sources may be missing."
            )
        host = hostnames.get(eid)
        for row in rows:
            provenance = json_loads(row.get("provenance"), {}) or {}
            if not isinstance(provenance, dict):
                provenance = {"raw": provenance}
            provenance = {**provenance, "timeline_generation": row.get("generation")}
            source = str(row.get("source_type") or "timeline")
            mapping = {
                "filesystem": "filesystem_entry",
                "evtx": "evtx_event",
                "browser": "browser_event",
                "amcache": "amcache_record",
            }
            if source == "browser" and provenance.get("record_id") and row.get("source_url"):
                url = str(row.get("source_url"))
                if "/download/" in url:
                    mapping["browser"] = "browser_download"
                elif "/visit/" in url:
                    mapping["browser"] = "browser_visit"
                elif "/cache/" in url:
                    mapping["browser"] = "browser_cache"
            event = self._event(
                source=source,
                artifact_type=mapping.get(source, source),
                record_id=row.get("source_record_id"),
                kind=str(row.get("timestamp_kind") or "event"),
                timestamp=row.get("occurred_at_utc"),
                timestamp_basis="event_time",
                title=row.get("title") or "",
                summary=row.get("summary") or "",
                path=row.get("path"),
                filename=row.get("filename"),
                sha256=row.get("sha256"),
                sha1=row.get("sha1"),
                md5=row.get("md5"),
                actor=row.get("actor"),
                host=host if source in {"evtx", "browser", "amcache", "filesystem"} else host,
                entity_ids={"actor": row.get("actor")},
                evidence_id=eid,
                case_id=case_id,
                source_url=row.get("source_url") or "",
                provenance=provenance,
                collection_time=collection,
                analysis_time=analysis,
                raw_timestamp=row.get("raw_timestamp") or row.get("occurred_at_utc"),
                completeness=completeness,
            )
            if event is None:
                stats["skipped_missing_timestamps"] += 1
                continue
            out.append(event)
        stats["sources"].add("timeline_index")
        source_status.setdefault("timeline_index", {})[eid] = {
            "state": state,
            "stale": stale,
            "events_read": len(rows),
            "truncated": truncated,
        }
        return True

    def _read_filesystem_fallback(
        self,
        scope: dict[str, Any],
        ev: Any,
        hostname: str | None,
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        eid = ev.evidence_id
        case_id = scope["ev_case"].get(eid)
        collection = getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None)
        con = ro_connect(self.settings.index_database())
        if con is None:
            return
        try:
            row = fetch_one(
                con,
                "SELECT scan_id,status,stale,scanner_version,completed_at FROM evidence_indexes WHERE evidence_id=?",
                (eid,),
            )
            if not row or not row.get("scan_id"):
                stats["warnings"].append(
                    f"Filesystem index for {eid} is not built; filesystem MACB events are unavailable."
                )
                return
            status = "stale" if row.get("stale") else row.get("status")
            if normalize_status(status) not in {"completed", "partial"}:
                stats["warnings"].append(
                    f"Filesystem index for {eid} has status {status}; no filesystem events emitted."
                )
                return
            limit = 10000
            rows = fetch_all(
                con,
                "SELECT * FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
                "AND entry_type='file' ORDER BY COALESCE(modified_time,'') DESC, id LIMIT ?",
                (eid, row["scan_id"], limit + 1),
            )
            truncated = len(rows) > limit
            if truncated:
                rows = rows[:limit]
                stats["warnings"].append(
                    f"Filesystem fallback timeline bounded to {limit} entries for {eid}; some MACB events may be missing."
                )
            if status == "incomplete":
                stats["warnings"].append(
                    f"Filesystem index for {eid} is incomplete; filesystem events may be partial."
                )
            for entry in rows:
                path = entry.get("full_path")
                base = entry.get("basename") or _basename(path)
                for field, kind in (
                    ("created_time", "created"),
                    ("modified_time", "modified"),
                    ("accessed_time", "accessed"),
                    ("mft_modified_time", "metadata_changed"),
                ):
                    raw = entry.get(field)
                    if not raw:
                        continue
                    event = self._event(
                        source="filesystem",
                        artifact_type="filesystem_entry",
                        record_id=entry.get("id"),
                        kind=kind,
                        timestamp=raw,
                        raw_timestamp=raw,
                        title=base or str(path or ""),
                        summary=f"File {kind.replace('_', ' ')}: {path}",
                        path=path,
                        filename=base,
                        sha1=entry.get("stored_sha1"),
                        md5=entry.get("stored_md5"),
                        host=hostname,
                        entity_ids={"path": path, "filename": base},
                        evidence_id=eid,
                        case_id=case_id,
                        source_url=f"/evidence/{eid}/entry/{entry.get('id')}",
                        provenance={
                            "subsystem": "filesystem",
                            "database": "filesystem.db",
                            "table": "filesystem_entries",
                            "scan_id": row["scan_id"],
                            "parser": row.get("scanner_version"),
                            "fallback": "direct_index_read",
                        },
                        collection_time=collection,
                        analysis_time=row.get("completed_at"),
                        completeness="partial" if truncated or status == "incomplete" else "complete",
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
                if entry.get("deleted"):
                    pass
            stats["sources"].add("filesystem")
        finally:
            con.close()

    def _read_evtx_fallback(
        self,
        scope: dict[str, Any],
        ev: Any,
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        eid = ev.evidence_id if ev is not None else None
        case_id = scope["ev_case"].get(eid)
        collection = getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None)
        con = ro_connect(self.settings.evtx_database())
        if con is None:
            return
        try:
            logs=[row for row in scope["evtx_logs"] if row["status"] in ("ready","partial")
                and ((row.get("evidence_id")==eid) if ev is not None else bool(row.get("item_id")))]
            if not logs:
                return
            log_clause, log_params = in_clause([row["log_id"] for row in logs])
            log_map = {row["log_id"]: row for row in logs}
            limit = 20000
            time_sql,time_params=event_time_sql(scope,"timestamp_utc")
            keyword=scope.get("timeline_keyword")
            if keyword:
                time_sql+=" AND (search_text LIKE ? ESCAPE '\\' OR event_data_json LIKE ? ESCAPE '\\' OR summary LIKE ? ESCAPE '\\' OR message LIKE ? ESCAPE '\\')"
                time_params.extend(["%"+escape_like(keyword)+"%"]*4)
            rows = fetch_all(
                con,
                "SELECT id,log_id,record_id,event_id,timestamp_utc,timestamp_raw,channel,provider_name,computer,user_sid,process_id,"
                "substr(summary,1,600) AS summary,substr(message,1,600) AS message,"
                "CASE WHEN json_valid(event_data_json) THEN json_object("
                "'User',json_extract(event_data_json,'$.User'),"
                "'SubjectUserName',json_extract(event_data_json,'$.SubjectUserName'),"
                "'TargetUserName',json_extract(event_data_json,'$.TargetUserName'),"
                "'UserName',json_extract(event_data_json,'$.UserName'),"
                "'AccountName',json_extract(event_data_json,'$.AccountName')) ELSE '{}' END AS event_data_json,"
                f"truncated FROM evtx_events WHERE log_id IN {log_clause} {time_sql} "
                "ORDER BY COALESCE(timestamp_utc,'') DESC, id LIMIT ?",
                (*log_params, *time_params, limit + 1),
            )
            truncated = len(rows) > limit
            if truncated:
                rows = rows[:limit]
                stats["warnings"].append(
                    f"EVTX fallback timeline bounded to {limit} events for {eid}; narrow the time range if needed."
                )
            incomplete_logs = [row["log_id"] for row in logs if row["status"] == "partial"]
            if incomplete_logs:
                stats["warnings"].append(
                    f"{len(incomplete_logs)} EVTX log(s) for {eid} are partial; some events may be missing."
                )
            for row in rows:
                log = log_map.get(row.get("log_id"), {})
                event_id = row.get("event_id")
                kind = (
                    "service_installed"
                    if event_id == 7045
                    else "process_created"
                    if event_id == 4688
                    or (event_id == 1 and "sysmon" in str(row.get("provider_name") or "").casefold())
                    else "event"
                )
                host = row.get("computer")
                event_data=json_loads(row.get("event_data_json"),{})
                accounts={key:str(value) for key,value in event_data.items() if key.lower() in {"user","subjectusername","targetusername","username","accountname"} and value} if isinstance(event_data,dict) else {}
                event = self._event(
                    source="evtx",
                    artifact_type="evtx_event",
                    record_id=f"{row.get('log_id')}:{row.get('record_id')}",
                    kind=kind,
                    timestamp=row.get("timestamp_utc"),
                    raw_timestamp=row.get("timestamp_raw") or row.get("timestamp_utc"),
                    title=str(row.get("summary") or row.get("provider_name") or f"Event {event_id}"),
                    summary=str(row.get("message") or "")[:300],
                    actor=str(row.get("user_sid") or "") or None,
                    host=host,
                    entity_ids={
                        **accounts,
                        "actor": row.get("user_sid"),
                        "process": row.get("process_id"),
                        "host": host,
                    },
                    evidence_id=log.get("evidence_id") or None,
                    case_id=log.get("case_id") or case_id,
                    source_url=f"/event-logs/{row.get('log_id')}/events/{row.get('record_id')}",
                    provenance={
                        "subsystem": "event_logs",
                        "database": "evtx.db",
                        "table": "evtx_events",
                        "log_id": row.get("log_id"),
                        "case_id":log.get("case_id"), "item_id":log.get("item_id"),
                        "record_id": row.get("record_id"),
                        "channel": row.get("channel"),
                        "event_id": event_id,
                        "parser": log.get("parser_version"),
                        "fallback": "direct_index_read",
                    },
                    collection_time=collection,
                    analysis_time=log.get("completed_at"),
                    completeness="partial" if row.get("truncated") or log.get("status") == "partial" else "complete",
                )
                if event is None:
                    stats["skipped_missing_timestamps"] += 1
                else:
                    event["_source_keyword_match"]=bool(keyword)
                    out.append(event)
            stats["sources"].add("evtx")
        finally:
            con.close()

    def _read_browser_fallback(
        self,
        scope: dict[str, Any],
        ev: Any,
        hostname: str | None,
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        eid = ev.evidence_id
        case_id = scope["ev_case"].get(eid)
        collection = getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None)
        con = ro_connect(self.settings.browser_database())
        if con is None:
            return
        try:
            artifacts = fetch_all(
                con,
                "SELECT artifact_id,status,completed_at,parser_version FROM browser_artifacts "
                "WHERE evidence_id=? AND status IN ('ready','partial')",
                (eid,),
            )
            if not artifacts:
                return
            art_clause, art_params = in_clause([row["artifact_id"] for row in artifacts])
            art_map = {row["artifact_id"]: row for row in artifacts}
            tables = (
                ("browser_visits", "visit", [("visit_time", "visited")]),
                ("browser_downloads", "download", [("start_time", "downloaded"), ("end_time", "download_completed")]),
                (
                    "browser_cache",
                    "cache",
                    [("created_time", "cache_created"), ("accessed_time", "cache_accessed"), ("modified_time", "cache_modified")],
                ),
            )
            limit = 10000
            for table, kind_prefix, ts_fields in tables:
                rows = fetch_all(
                    con,
                    f"SELECT * FROM {table} WHERE artifact_id IN {art_clause} LIMIT ?",
                    (*art_params, limit + 1),
                )
                truncated = len(rows) > limit
                if truncated:
                    rows = rows[:limit]
                    stats["warnings"].append(
                        f"Browser fallback timeline bounded to {limit} rows for {table} in {eid}."
                    )
                for row in rows:
                    artifact = art_map.get(row.get("artifact_id"), {})
                    title = (
                        row.get("filename")
                        or row.get("title")
                        or row.get("url")
                        or "Browser artifact"
                    )
                    path = row.get("target_path") or row.get("local_path")
                    for field, kind in ts_fields:
                        raw = row.get(field)
                        if not raw:
                            continue
                        event = self._event(
                            source="browser",
                            artifact_type=f"browser_{kind_prefix}",
                            record_id=f"{table}:{row.get('id')}",
                            kind=kind,
                            timestamp=raw,
                            raw_timestamp=raw,
                            title=str(title),
                            summary=str(row.get("url") or path or "")[:300],
                            path=path,
                            filename=row.get("filename") or None,
                            md5=row.get("hash_value") if table == "browser_downloads" else None,
                            actor=row.get("user"),
                            host=hostname,
                            entity_ids={
                                "user": row.get("user"),
                                "domain": row.get("domain") or row.get("host"),
                                "url": row.get("url"),
                                "path": path,
                                "process": row.get("filename"),
                            },
                            evidence_id=eid,
                            case_id=case_id,
                            source_url=(
                                f"/browser/records/{kind_prefix}/{row.get('id')}"
                                if table != "browser_cache"
                                else f"/evidence/{eid}/browser"
                            ),
                            provenance={
                                "subsystem": "browser_artifacts",
                                "database": "browser_artifacts.db",
                                "table": table,
                                "record_id": row.get("id"),
                                "artifact_id": row.get("artifact_id"),
                                "parser": artifact.get("parser_version"),
                                "fallback": "direct_index_read",
                            },
                            collection_time=collection,
                            analysis_time=artifact.get("completed_at"),
                            completeness="partial" if truncated or artifact.get("status") == "partial" else "complete",
                        )
                        if event is None:
                            stats["skipped_missing_timestamps"] += 1
                        else:
                            out.append(event)
            stats["sources"].add("browser")
        finally:
            con.close()

    def _read_amcache_fallback(
        self,
        scope: dict[str, Any],
        ev: Any,
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        eid = ev.evidence_id
        case_id = scope["ev_case"].get(eid)
        collection = getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None)
        con = ro_connect(self.settings.registry_database())
        if con is None:
            return
        try:
            hives = fetch_all(
                con,
                "SELECT hive_id,finished_at,parser_version FROM registry_hives "
                "WHERE evidence_id=? AND state IN ('ready','partial')",
                (eid,),
            )
            if not hives:
                return
            hive_clause, hive_params = in_clause([row["hive_id"] for row in hives])
            hive_map = {row["hive_id"]: row for row in hives}
            limit = 10000
            rows = fetch_all(
                con,
                f"SELECT a.* FROM registry_amcache a WHERE a.hive_id IN {hive_clause} LIMIT ?",
                (*hive_params, limit + 1),
            )
            truncated = len(rows) > limit
            if truncated:
                rows = rows[:limit]
                stats["warnings"].append(
                    f"Amcache fallback timeline bounded to {limit} records for {eid}."
                )
            for row in rows:
                hive = hive_map.get(row.get("hive_id"), {})
                for field, kind in (
                    ("compile_timestamp", "compiled"),
                    ("key_mtime", "key_modified"),
                    ("first_run", "first_run"),
                    ("last_modified", "last_modified"),
                ):
                    raw = row.get(field)
                    if not raw:
                        continue
                    event = self._event(
                        source="amcache",
                        artifact_type="amcache_record",
                        record_id=f"{row.get('hive_id')}:{row.get('id')}:{kind}",
                        kind=kind,
                        timestamp=raw,
                        raw_timestamp=raw,
                        title=str(row.get("executable_name") or row.get("program_name") or "Amcache record"),
                        summary=str(row.get("executable_path") or row.get("source_key_path") or ""),
                        path=row.get("executable_path"),
                        filename=row.get("executable_name"),
                        sha1=row.get("hash_normalized") if row.get("hash_algorithm") == "sha1" else None,
                        md5=row.get("hash_normalized") if row.get("hash_algorithm") == "md5" else None,
                        entity_ids={
                            "path": row.get("executable_path"),
                            "process": row.get("executable_name"),
                            "hash": row.get("hash_normalized"),
                        },
                        evidence_id=eid,
                        case_id=case_id,
                        source_url=f"/registry/amcache/{row.get('hive_id')}/{row.get('id')}",
                        provenance={
                            "subsystem": "registry",
                            "database": "registry.db",
                            "table": "registry_amcache",
                            "hive_id": row.get("hive_id"),
                            "record_id": row.get("id"),
                            "parser": hive.get("parser_version"),
                            "fallback": "direct_index_read",
                        },
                        collection_time=collection,
                        analysis_time=hive.get("finished_at"),
                        completeness="partial" if truncated else "complete",
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
            stats["sources"].add("amcache")
        finally:
            con.close()

    def _read_registry_keys(
        self,
        scope: dict[str, Any],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        if not ev_ids:
            return
        con = ro_connect(self.settings.registry_database())
        if con is None:
            return
        ev_clause, ev_params = in_clause(ev_ids)
        try:
            hives = fetch_all(
                con,
                f"SELECT hive_id,evidence_id,finished_at,state FROM registry_hives "
                f"WHERE evidence_id IN {ev_clause} AND state IN ('ready','partial')",
                ev_params,
            )
            if not hives:
                return
            hive_clause, hive_params = in_clause([row["hive_id"] for row in hives])
            hive_map = {row["hive_id"]: row for row in hives}
            limit = 20000
            rows = fetch_all(
                con,
                f"SELECT id,hive_id,key_path,name,last_write_time FROM registry_keys "
                f"WHERE hive_id IN {hive_clause} AND last_write_time IS NOT NULL AND last_write_time != '' "
                "ORDER BY last_write_time DESC, id LIMIT ?",
                (*hive_params, limit + 1),
            )
            truncated = len(rows) > limit
            if truncated:
                rows = rows[:limit]
                stats["warnings"].append(
                    f"Registry key timeline bounded to {limit} last-write events."
                )
            ev_by_id = {ev.evidence_id: ev for ev in scope["disk_records"]}
            for row in rows:
                hive = hive_map.get(row["hive_id"], {})
                eid = hive.get("evidence_id")
                ev = ev_by_id.get(eid)
                collection = (
                    (getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None))
                    if ev
                    else None
                )
                event = self._event(
                    source="registry",
                    artifact_type="registry_key",
                    record_id=row["id"],
                    kind="key_modified",
                    timestamp=row.get("last_write_time"),
                    raw_timestamp=row.get("last_write_time"),
                    title=str(row.get("name") or ""),
                    summary=str(row.get("key_path") or ""),
                    entity_ids={"registry_key": row.get("key_path")},
                    evidence_id=eid,
                    case_id=scope["ev_case"].get(eid),
                    source_url=f"/registry/hives/{row['hive_id']}/key/{row['id']}",
                    provenance={
                        "subsystem": "registry",
                        "database": "registry.db",
                        "table": "registry_keys",
                        "hive_id": row["hive_id"],
                        "key_path": row.get("key_path"),
                    },
                    collection_time=collection,
                    analysis_time=hive.get("finished_at"),
                    completeness="partial" if truncated or hive.get("state") == "partial" else "complete",
                )
                if event is None:
                    stats["skipped_missing_timestamps"] += 1
                else:
                    out.append(event)
            stats["sources"].add("registry")
        finally:
            con.close()

    def _read_shellbags(
        self,
        scope: dict[str, Any],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        if not ev_ids:
            return
        con = ro_connect(self.settings.shellbag_database())
        if con is None:
            return
        ev_clause, ev_params = in_clause(ev_ids)
        try:
            metas = {
                row["evidence_id"]: row
                for row in fetch_all(
                    con,
                    f"SELECT evidence_id,state,updated_at FROM shellbag_meta WHERE evidence_id IN {ev_clause}",
                    ev_params,
                )
            }
            limit = 20000
            rows = fetch_all(
                con,
                f"SELECT node_id,evidence_id,hive_id,parent_id,name,path,device_path,"
                f"key_last_write_utc,embedded_timestamps_json,user_sid FROM shellbag_nodes "
                f"WHERE evidence_id IN {ev_clause} ORDER BY COALESCE(key_last_write_utc,'') DESC, node_id LIMIT ?",
                (*ev_params, limit + 1),
            )
            truncated = len(rows) > limit
            if truncated:
                rows = rows[:limit]
                stats["warnings"].append(
                    f"ShellBags timeline bounded to {limit} nodes."
                )
            ev_by_id = {ev.evidence_id: ev for ev in scope["disk_records"]}
            for row in rows:
                eid = row.get("evidence_id")
                ev = ev_by_id.get(eid)
                collection = (
                    (getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None))
                    if ev
                    else None
                )
                meta = metas.get(eid, {})
                base_kwargs = dict(
                    source="shellbags",
                    artifact_type="shellbag_node",
                    title=str(row.get("name") or ""),
                    summary=str(row.get("path") or row.get("device_path") or ""),
                    path=row.get("path") or row.get("device_path"),
                    filename=row.get("name"),
                    actor=row.get("user_sid"),
                    entity_ids={
                        "user": row.get("user_sid"),
                        "path": row.get("path") or row.get("device_path"),
                        "filename": row.get("name"),
                    },
                    evidence_id=eid,
                    case_id=scope["ev_case"].get(eid),
                    source_url=f"/shellbags/nodes/{row.get('node_id')}",
                    collection_time=collection,
                    analysis_time=meta.get("updated_at"),
                    completeness="partial" if truncated or meta.get("state") == "partial" else "complete",
                )
                if row.get("key_last_write_utc"):
                    event = self._event(
                        record_id=row.get("node_id"),
                        kind="key_modified",
                        timestamp=row.get("key_last_write_utc"),
                        raw_timestamp=row.get("key_last_write_utc"),
                        provenance={
                            "subsystem": "shellbags",
                            "database": "shellbags.db",
                            "table": "shellbag_nodes",
                            "hive_id": row.get("hive_id"),
                            "timestamp_field": "key_last_write_utc",
                        },
                        **base_kwargs,
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
                embedded = json_loads(row.get("embedded_timestamps_json"), []) or []
                if isinstance(embedded, dict):
                    embedded = list(embedded.values())
                if isinstance(embedded, list):
                    for index, raw in enumerate(embedded[:5]):
                        if not raw:
                            continue
                        event = self._event(
                            record_id=f"{row.get('node_id')}:embedded:{index}",
                            kind="embedded_timestamp",
                            timestamp=raw,
                            raw_timestamp=raw,
                            provenance={
                                "subsystem": "shellbags",
                                "database": "shellbags.db",
                                "table": "shellbag_nodes",
                                "hive_id": row.get("hive_id"),
                                "timestamp_field": "embedded_timestamps",
                                "embedded_index": index,
                            },
                            **base_kwargs,
                        )
                        if event is None:
                            stats["skipped_missing_timestamps"] += 1
                        else:
                            out.append(event)
            stats["sources"].add("shellbags")
        finally:
            con.close()

    def _read_memory(
        self,
        scope: dict[str, Any],
        hostnames: dict[str, str],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        if not scope["memory_records"]:
            return
        con = ro_connect(self.settings.memory_database())
        if con is None:
            return
        try:
            for ev in scope["memory_records"]:
                eid = ev.evidence_id
                try:
                    memory_scope = self.services.memory.effective_analysis(eid)
                except Exception:  # noqa: BLE001
                    memory_scope = None
                if (
                    not memory_scope
                    or memory_scope.get("analysis_status") not in {"completed", "partial"}
                    or not (memory_scope.get("effective_execution_ids") or [])
                ):
                    stats["warnings"].append(
                        f"Memory evidence {eid} has no completed/partial effective analysis; memory events are unavailable."
                    )
                    continue
                jid = memory_scope.get("latest_job_id") or (
                    (memory_scope.get("effective_job_ids") or [None])[0]
                )
                exec_clause, exec_params = in_clause(
                    memory_scope.get("effective_execution_ids") or []
                )
                finding_clause, finding_params = in_clause(
                    memory_scope.get("finding_job_ids") or []
                )
                collection = getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None)
                analysis = memory_scope.get("analysis_time")
                host = hostnames.get(eid)
                # Hostname from windows.info records when available.
                if not host:
                    info_rows = fetch_all(
                        con,
                        "SELECT data_json FROM memory_records WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} "
                        "AND plugin_id='windows.info' LIMIT 200",
                        (eid, *exec_params),
                    )
                    observed: set[str] = set()
                    for info in info_rows:
                        data = json_loads(info.get("data_json"), {}) or {}
                        if not isinstance(data, dict):
                            continue
                        variable = str(data.get("Variable") or data.get("variable") or "").strip().lower()
                        value = data.get("Value") or data.get("value")
                        if variable in {"hostname", "computer name", "computername", "machine name", "machinename"} and value:
                            observed.add(str(value))
                    if len(observed) == 1:
                        host = next(iter(observed))
                        hostnames[eid] = host
                    elif len(observed) > 1:
                        stats["warnings"].append(
                            f"Multiple host names observed in memory windows.info for {eid}; host filter may not match them."
                        )
                proc_limit = 20000
                procs = fetch_all(
                    con,
                    "SELECT * FROM memory_processes WHERE evidence_id=? "
                    f"AND execution_id IN {exec_clause} "
                    "ORDER BY COALESCE(create_time,'') DESC, id LIMIT ?",
                    (eid, *exec_params, proc_limit + 1),
                )
                if len(procs) > proc_limit:
                    procs = procs[:proc_limit]
                    stats["warnings"].append(
                        f"Memory process timeline bounded to {proc_limit} records for {eid}."
                    )
                for row in procs:
                    if not row.get("create_time") and not row.get("exit_time"):
                        stats["skipped_missing_timestamps"] += 1
                        continue
                    kwargs = dict(
                        source="memory",
                        artifact_type="memory_process",
                        record_id=row.get("process_key") or row.get("id"),
                        title=str(row.get("image_name") or ""),
                        summary=str(row.get("cmdline") or row.get("path") or "")[:300],
                        path=row.get("path"),
                        filename=row.get("image_name"),
                        host=host,
                        entity_ids={
                            "process": row.get("process_key"),
                            "filename": row.get("image_name"),
                            "path": row.get("path"),
                            "host": host,
                        },
                        evidence_id=eid,
                        case_id=scope["ev_case"].get(eid),
                        source_url=f"/evidence/{eid}",
                        provenance={
                            "subsystem": "memory",
                            "database": "memory.db",
                            "table": "memory_processes",
                            "job_id": row.get("job_id") or jid,
                            "job_ids": memory_scope.get("effective_job_ids") or [],
                            "execution_id": row.get("execution_id"),
                            "plugin_id": row.get("plugin_id"),
                            "pid": row.get("pid"),
                            "ppid": row.get("ppid"),
                            "offset": row.get("offset"),
                            "process_key": row.get("process_key"),
                            "effective_analysis": True,
                        },
                        collection_time=collection,
                        analysis_time=analysis,
                    )
                    for field, kind in (("create_time", "process_created"), ("exit_time", "process_exited")):
                        raw = row.get(field)
                        if not raw:
                            continue
                        event = self._event(
                            kind=kind,
                            timestamp=raw,
                            raw_timestamp=raw,
                            **kwargs,
                        )
                        if event is None:
                            stats["skipped_missing_timestamps"] += 1
                        else:
                            out.append(event)
                net_limit = 20000
                nets = fetch_all(
                    con,
                    "SELECT * FROM memory_network WHERE evidence_id=? "
                    f"AND execution_id IN {exec_clause} "
                    "ORDER BY COALESCE(created,'') DESC, id LIMIT ?",
                    (eid, *exec_params, net_limit + 1),
                )
                if len(nets) > net_limit:
                    nets = nets[:net_limit]
                    stats["warnings"].append(
                        f"Memory network timeline bounded to {net_limit} records for {eid}."
                    )
                for row in nets:
                    raw = row.get("created")
                    if not raw:
                        stats["skipped_missing_timestamps"] += 1
                        continue
                    event = self._event(
                        source="memory",
                        artifact_type="memory_connection",
                        record_id=row.get("id"),
                        kind="network_connection",
                        timestamp=raw,
                        raw_timestamp=raw,
                        title=f"{row.get('proto') or ''} {row.get('local_addr') or ''}:{row.get('local_port') or ''} → {row.get('foreign_addr') or ''}:{row.get('foreign_port') or ''}".strip(),
                        summary=f"state={row.get('state')} pid={row.get('pid')} owner={row.get('owner')}",
                        host=host,
                        entity_ids={
                            "ip": row.get("foreign_addr"),
                            "ip_local": row.get("local_addr"),
                            "process": row.get("owner"),
                        },
                        evidence_id=eid,
                        case_id=scope["ev_case"].get(eid),
                        source_url=f"/evidence/{eid}",
                        provenance={
                            "subsystem": "memory",
                            "database": "memory.db",
                            "table": "memory_network",
                            "job_id": row.get("job_id") or jid,
                            "job_ids": memory_scope.get("effective_job_ids") or [],
                            "execution_id": row.get("execution_id"),
                            "plugin_id": row.get("plugin_id"),
                            "pid": row.get("pid"),
                            "owner": row.get("owner"),
                            "effective_analysis": True,
                        },
                        collection_time=collection,
                        analysis_time=analysis,
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
                findings = fetch_all(
                    con,
                    "SELECT * FROM memory_findings WHERE evidence_id=? "
                    f"AND job_id IN {finding_clause} "
                    "ORDER BY priority, id LIMIT 2000",
                    (eid, *finding_params),
                ) if memory_scope.get("finding_job_ids") else []
                for row in findings:
                    raw = row.get("created_at") or analysis
                    if not raw:
                        stats["skipped_missing_timestamps"] += 1
                        continue
                    event = self._event(
                        source="memory",
                        artifact_type="memory_finding",
                        record_id=row.get("finding_id") or row.get("id"),
                        kind="finding_recorded",
                        timestamp=raw,
                        timestamp_basis="analysis_time",
                        raw_timestamp=raw,
                        title=str(row.get("title") or ""),
                        summary=str(row.get("reason") or "")[:300],
                        host=host,
                        entity_ids={
                            "finding": row.get("finding_id"),
                            "category": row.get("category"),
                            "severity": row.get("severity"),
                        },
                        evidence_id=eid,
                        case_id=scope["ev_case"].get(eid),
                        source_url=f"/evidence/{eid}",
                        provenance={
                            "subsystem": "memory",
                            "database": "memory.db",
                            "table": "memory_findings",
                            "job_id": row.get("job_id") or jid,
                            "job_ids": memory_scope.get("effective_job_ids") or [],
                            "classification": row.get("classification"),
                            "severity": row.get("severity"),
                            "heuristic": True,
                            "effective_analysis": True,
                        },
                        collection_time=collection,
                        analysis_time=analysis,
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
                stats["sources"].add("memory")
        finally:
            con.close()

    def _read_pcap(
        self,
        scope: dict[str, Any],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        captures = self._pcap_sources(scope)
        if not captures:
            return
        con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
        if con is None:
            stats["warnings"].append(
                "PCAP case files exist but the derived PCAP index database is missing; run pcap_summary first."
            )
            return
        try:
            for cap in captures:
                path = cap["path"]
                meta = fetch_one(
                    con,
                    "SELECT built_at,packet_count,truncated,warnings FROM inventory WHERE path=?",
                    (path,),
                ) or fetch_one(
                    con,
                    "SELECT built_at,warnings FROM artifact_meta WHERE path=?",
                    (path,),
                ) or fetch_one(
                    con,
                    "SELECT NULL AS built_at,sha256,format_version FROM captures WHERE path=?",
                    (path,),
                )
                if not meta:
                    stats["warnings"].append(
                        f"PCAP {cap['filename']} has no derived index; run pcap_summary before building a timeline."
                    )
                    continue
                analysis = meta.get("built_at")
                target = f"/cases/{cap['case_id']}/files/{cap['item_id']}/analyze"
                base = {
                    "case_id": cap["case_id"],
                    "item_id": cap["item_id"],
                    "capture": cap["filename"],
                    "capture_sha256": cap["sha256"],
                }
                window_sql,window_params=pcap_time_sql(scope,"first_time","last_time")
                sessions = fetch_all(
                    con,
                    f"SELECT * FROM sessions WHERE path=? {window_sql} ORDER BY COALESCE(first_time,last_time,0) DESC LIMIT 20001",
                    (path,*window_params),
                )
                if len(sessions)>20000:
                    stats["warnings"].append("PCAP sessions exceeded 20000 records within the selected time window; narrow time/source filters for complete coverage.")
                    sessions=sessions[:20000]
                for row in sessions:
                    for field, kind in (("first_time", "session_started"), ("last_time", "session_ended")):
                        raw = row.get(field)
                        if raw is None:
                            continue
                        event = self._event(
                            source="pcap",
                            artifact_type="pcap_session",
                            record_id=f"{cap['item_id']}:{row.get('session_id')}",
                            kind=kind,
                            timestamp=raw,
                            raw_timestamp=raw,
                            title=f"{row.get('protocol')} {row.get('a_ip')}:{row.get('a_port')} → {row.get('b_ip')}:{row.get('b_port')}",
                            summary=f"session {row.get('session_id')} packets={row.get('packets')} bytes={row.get('bytes')}",
                            evidence_id=None,
                            case_id=cap["case_id"],
                            source_url=target,
                            entity_ids={
                                "ip": row.get("a_ip"),
                                "ip_remote": row.get("b_ip"),
                                "domain": row.get("tls_sni"),
                            },
                            provenance={
                                "subsystem": "pcap",
                                "database": "pcap.db",
                                "table": "sessions",
                                "timestamp_column": field,
                                "timestamp_origin": "capture_epoch_utc",
                                **base,
                            },
                            analysis_time=analysis,
                            collection_time=None,
                            completeness="partial" if meta.get("truncated") else "complete",
                        )
                        if event is None:
                            stats["skipped_missing_timestamps"] += 1
                        else:
                            out.append(event)
                window_sql,window_params=pcap_time_sql(scope,"time","time")
                dns_rows = fetch_all(
                    con,
                    f"SELECT * FROM dns_records WHERE path=? {window_sql} ORDER BY COALESCE(time,0) DESC LIMIT 20001",
                    (path,*window_params),
                )
                if len(dns_rows)>20000:
                    stats["warnings"].append("PCAP dns_records exceeded 20000 records within the selected time window; narrow time/source filters for complete coverage.")
                    dns_rows=dns_rows[:20000]
                for row in dns_rows:
                    if row.get("time") is None:
                        stats["skipped_missing_timestamps"] += 1
                        continue
                    event = self._event(
                        source="pcap",
                        artifact_type="pcap_dns",
                        record_id=f"{cap['item_id']}:{row.get('ordinal')}",
                        kind="dns_response" if row.get("response") else "dns_query",
                        timestamp=row.get("time"),
                        raw_timestamp=row.get("time"),
                        title=str(row.get("qname") or ""),
                        summary=f"type={row.get('qtype_name')} rcode={row.get('rcode_name')} answers={str(row.get('answers') or '')[:120]}",
                        evidence_id=None,
                        case_id=cap["case_id"],
                        source_url=target,
                        entity_ids={
                            "domain": row.get("qname"),
                            "ip": row.get("src_ip"),
                            "ip_remote": row.get("dst_ip"),
                        },
                        provenance={
                            "subsystem": "pcap",
                            "database": "pcap.db",
                            "table": "dns_records",
                            "timestamp_column": "time",
                            "timestamp_origin": "capture_epoch_utc",
                            **base,
                        },
                        analysis_time=analysis,
                        completeness="partial" if row.get("truncated") or row.get("malformed") else "complete",
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
                window_sql,window_params=pcap_time_sql(scope,"time","time")
                tls_rows = fetch_all(
                    con,
                    f"SELECT * FROM tls_records WHERE path=? {window_sql} ORDER BY COALESCE(time,0) DESC LIMIT 20001",
                    (path,*window_params),
                )
                if len(tls_rows)>20000:
                    stats["warnings"].append("PCAP tls_records exceeded 20000 records within the selected time window; narrow time/source filters for complete coverage.")
                    tls_rows=tls_rows[:20000]
                for row in tls_rows:
                    if row.get("time") is None:
                        stats["skipped_missing_timestamps"] += 1
                        continue
                    event = self._event(
                        source="pcap",
                        artifact_type="pcap_tls",
                        record_id=f"{cap['item_id']}:{row.get('session_id')}",
                        kind="tls_handshake",
                        timestamp=row.get("time"),
                        raw_timestamp=row.get("time"),
                        title=str(row.get("sni") or "TLS handshake"),
                        summary=f"version={row.get('tls_version')} cipher={row.get('cipher_suite')}",
                        evidence_id=None,
                        case_id=cap["case_id"],
                        source_url=target,
                        entity_ids={"domain": row.get("sni"), "ip": row.get("client_ip"), "ip_remote": row.get("server_ip")},
                        provenance={
                            "subsystem": "pcap",
                            "database": "pcap.db",
                            "table": "tls_records",
                            "timestamp_column": "time",
                            "timestamp_origin": "capture_epoch_utc",
                            **base,
                        },
                        analysis_time=analysis,
                        completeness="partial" if row.get("warnings") else "complete",
                    )
                    if event is None:
                        stats["skipped_missing_timestamps"] += 1
                    else:
                        out.append(event)
                stats["sources"].add("pcap")
        finally:
            con.close()

    def _read_triage(
        self,
        scope: dict[str, Any],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        ev_ids = [ev.evidence_id for ev in scope["disk_records"]]
        if not ev_ids:
            return
        con = ro_connect(self.settings.triage_database())
        if con is None:
            return
        ev_clause, ev_params = in_clause(ev_ids)
        try:
            rows = fetch_all(
                con,
                f"SELECT * FROM triage_jobs WHERE evidence_id IN {ev_clause} "
                "AND status IN ('complete','completed','partial') ORDER BY COALESCE(finished_at,created_at) DESC LIMIT 5000",
                ev_params,
            )
            if not rows:
                return
            ev_by_id = {ev.evidence_id: ev for ev in scope["disk_records"]}
            for row in rows:
                eid = row.get("evidence_id")
                ev = ev_by_id.get(eid)
                collection = (
                    (getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None))
                    if ev
                    else None
                )
                raw = row.get("finished_at") or row.get("created_at")
                if not raw:
                    stats["skipped_missing_timestamps"] += 1
                    continue
                event = self._event(
                    source="triage",
                    artifact_type="triage_job",
                    record_id=row.get("job_id"),
                    kind="triage_completed" if row.get("status") != "partial" else "triage_partial",
                    timestamp=raw,
                    timestamp_basis="analysis_time",
                    raw_timestamp=raw,
                    title=f"Static triage {row.get('job_id')} ({row.get('file_type') or 'file'})",
                    summary=f"entry={row.get('entry_id')} sha256={row.get('sha256')} findings={row.get('findings_count')}",
                    sha256=row.get("sha256"),
                    md5=row.get("md5"),
                    sha1=row.get("sha1"),
                    entity_ids={"hash": row.get("sha256") or row.get("sha1") or row.get("md5")},
                    evidence_id=eid,
                    case_id=scope["ev_case"].get(eid) or row.get("case_id"),
                    source_url=f"/triage/jobs/{row.get('job_id')}",
                    provenance={
                        "subsystem": "triage",
                        "database": "triage.db",
                        "table": "triage_jobs",
                        "entry_id": row.get("entry_id"),
                        "status": row.get("status"),
                        "findings_count": row.get("findings_count"),
                    },
                    collection_time=collection,
                    analysis_time=row.get("finished_at"),
                    completeness="partial" if row.get("status") == "partial" else "complete",
                )
                if event is None:
                    stats["skipped_missing_timestamps"] += 1
                else:
                    out.append(event)
            stats["sources"].add("triage")
        finally:
            con.close()

    def _read_recycle_bin(
        self,
        scope: dict[str, Any],
        out: list[dict[str, Any]],
        stats: dict[str, Any],
    ) -> None:
        disk = scope["disk_records"]
        if not disk:
            return
        con = ro_connect(self.settings.index_database())
        if con is None:
            return
        candidates: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
        ev_by_id = {ev.evidence_id: ev for ev in disk}
        try:
            for ev in disk:
                eid = ev.evidence_id
                row = fetch_one(
                    con,
                    "SELECT scan_id,status,stale,completed_at FROM evidence_indexes WHERE evidence_id=?",
                    (eid,),
                )
                if not row or not row.get("scan_id"):
                    continue
                if normalize_status("stale" if row.get("stale") else row.get("status")) not in {"completed", "partial"}:
                    continue
                rows = fetch_all(
                    con,
                    "SELECT id,evidence_id,full_path,basename FROM filesystem_entries "
                    "WHERE evidence_id=? AND scan_id=? AND LOWER(full_path) LIKE '%recycle.bin%' "
                    "AND basename LIKE '$I%' LIMIT 200",
                    (eid, row["scan_id"]),
                )
                for entry in rows:
                    candidates.append((eid, entry, row))
        finally:
            con.close()
        if not candidates:
            return
        if len(candidates) > 200:
            candidates = candidates[:200]
            stats["warnings"].append(
                "Recycle Bin timeline bounded to 200 $I records; some deletions may be missing."
            )
        seen: set[tuple[str, int]] = set()
        for eid, entry, index_row in candidates:
            key = (eid, int(entry["id"]))
            if key in seen:
                continue
            seen.add(key)
            ev = ev_by_id.get(eid)
            try:
                meta = self.services.recycle_bin.metadata(ev, int(entry["id"]))
                data = meta.to_dict() if hasattr(meta, "to_dict") else dict(meta)
            except Exception:
                stats["skipped_missing_timestamps"] += 1
                continue
            raw = data.get("deleted_time_utc")
            if not raw:
                stats["skipped_missing_timestamps"] += 1
                continue
            original = data.get("original_path")
            event = self._event(
                source="recycle_bin",
                artifact_type="recycle_bin_entry",
                record_id=entry["id"],
                kind="deleted",
                timestamp=raw,
                raw_timestamp=data.get("deleted_time_raw") or raw,
                title=str(original or entry.get("full_path") or "$I record"),
                summary=f"Recycle Bin deletion record {entry.get('full_path')}",
                path=original,
                filename=_basename(original),
                actor=data.get("sid"),
                entity_ids={
                    "user": data.get("sid"),
                    "path": original,
                    "filename": _basename(original),
                },
                evidence_id=eid,
                case_id=scope["ev_case"].get(eid),
                source_url=f"/evidence/{eid}/recycle/{entry['id']}",
                provenance={
                    "subsystem": "recycle_bin",
                    "database": "filesystem.db",
                    "table": "filesystem_entries",
                    "entry_id": entry["id"],
                    "metadata_source": "recycle_bin_metadata",
                    "original_size": data.get("original_size"),
                    "version": data.get("version"),
                },
                collection_time=(
                    (getattr(ev, "source_mtime_iso", None) or getattr(ev, "registered_at", None))
                    if ev
                    else None
                ),
                analysis_time=index_row.get("completed_at"),
                completeness="partial" if data.get("warnings") else "complete",
            )
            if event is None:
                stats["skipped_missing_timestamps"] += 1
            else:
                out.append(event)
        stats["sources"].add("recycle_bin")

    # ------------------------------------------------------------------ public API
    def investigation_timeline(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        source: str | None = None,
        artifact_type: str | None = None,
        kind: str | None = None,
        entity: str | None = None,
        host: str | None = None,
        keyword: str | None = None,
        path: str | None = None,
        hash_value: str | None = None,
        timestamp_basis: str | None = None,
        page: int = 1,
        page_size: int = 50,
        sort: str = "desc",
        group_by: str | None = None,
        summary_only: bool | None = None, detail: bool = False,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        if group_by not in (None,"none","network"):
            from ..errors import DFIRError
            raise DFIRError("group_by must be none or network",code="invalid_argument")
        tf = parse_utc(time_from) if time_from else None
        tt = parse_utc(time_to) if time_to else None
        if time_from and not tf:
            from ..errors import DFIRError

            raise DFIRError("invalid time_from (expected ISO-8601)", code="invalid_time_range")
        if time_to and not tt:
            from ..errors import DFIRError

            raise DFIRError("invalid time_to (expected ISO-8601)", code="invalid_time_range")
        if tf and tt and tf > tt:
            from ..errors import DFIRError

            raise DFIRError("time_from must be earlier than time_to", code="invalid_time_range")
        if timestamp_basis and timestamp_basis not in {"event_time", "analysis_time", "collection_time"}:
            from ..errors import DFIRError

            raise DFIRError(
                "timestamp_basis must be event_time, analysis_time, or collection_time",
                code="invalid_timestamp_basis",
            )
        requested_sources: list[str] | None = None
        if source:
            requested_sources = []
            for part in str(source).split(","):
                key = SOURCE_ALIASES.get(part.strip().lower())
                if not key:
                    from ..errors import DFIRError

                    raise DFIRError(
                        f"unknown timeline source: {part}",
                        code="invalid_timeline_source",
                        details={"allowed": sorted(set(SOURCE_ALIASES.values()))},
                    )
                if key not in requested_sources:
                    requested_sources.append(key)

        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        events: list[dict[str, Any]] = []
        stats: dict[str, Any] = {
            "sources": set(),
            "warnings": [],
            "skipped_missing_timestamps": 0,
        }
        source_status: dict[str, Any] = {}
        hostnames: dict[str, str] = {}
        scope["timeline_time_from"]=tf;scope["timeline_time_to"]=tt
        scope["timeline_sources"]=requested_sources
        scope["timeline_keyword"]=keyword
        disk_sources={"filesystem","browser","amcache"}
        if not requested_sources or disk_sources.intersection(requested_sources):
            for ev in scope["disk_records"]:
                eid=ev.evidence_id
                timeline_ready=self._read_timeline_db(scope,ev,hostnames,events,stats,source_status)
                if not timeline_ready:
                    if not requested_sources or "filesystem" in requested_sources:self._read_filesystem_fallback(scope,ev,hostnames.get(eid),events,stats)
                    if not requested_sources or "browser" in requested_sources:self._read_browser_fallback(scope,ev,hostnames.get(eid),events,stats)
                    if not requested_sources or "amcache" in requested_sources:self._read_amcache_fallback(scope,ev,events,stats)
        if not requested_sources or "evtx" in requested_sources:
            for ev in scope["disk_records"]:self._read_evtx_fallback(scope,ev,events,stats)
            self._read_evtx_fallback(scope,None,events,stats)
        if not requested_sources or "registry" in requested_sources:self._read_registry_keys(scope,events,stats)
        if not requested_sources or "shellbags" in requested_sources:self._read_shellbags(scope,events,stats)
        if not requested_sources or "memory" in requested_sources:
            self._read_memory(scope, hostnames, events, stats)
        if not requested_sources or "pcap" in requested_sources:
            self._read_pcap(scope, events, stats)
        if not requested_sources or "triage" in requested_sources:
            self._read_triage(scope, events, stats)
        if not requested_sources or "recycle_bin" in requested_sources:
            self._read_recycle_bin(scope, events, stats)

        # Cross-evidence hostname propagation for events that had no host value.
        host_by_event_evidence = {
            eid: name for eid, name in hostnames.items() if name
        }

        filtered: list[dict[str, Any]] = []
        seen_ids: set[str] = set()
        wanted_entities = [entity] if entity else []
        host_excluded_no_identity = 0
        for event in events:
            event_id = event["event_id"]
            if event_id in seen_ids:
                continue
            seen_ids.add(event_id)
            if requested_sources and event["source"] not in requested_sources:
                continue
            if tf and event["occurred_at_utc"] < tf:
                continue
            if tt and event["occurred_at_utc"] > tt:
                continue
            if artifact_type and str(event.get("artifact_type") or "").casefold() != artifact_type.casefold():
                continue
            if kind and str(event.get("kind") or "").casefold() != kind.casefold():
                continue
            if timestamp_basis and event.get("timestamp_basis") != timestamp_basis:
                continue
            if host:
                ev_host = event.get("host")
                if not ev_host:
                    host_excluded_no_identity += 1
                    continue
                if str(ev_host).casefold() != host.casefold():
                    continue
            if wanted_entities:
                wanted_cf = str(wanted_entities[0]).casefold()
                values = [
                    str(value).casefold()
                    for value in (event.get("entity_ids") or {}).values()
                    if value is not None and value != ""
                ]
                matched = wanted_cf in values
                if not matched:
                    pathlike = "\\" in wanted_cf or "/" in wanted_cf
                    matched = pathlike and any(wanted_cf in value for value in values)
                if not matched:
                    continue
            if path:
                ev_path = str(event.get("path") or "").casefold()
                if str(path).casefold() not in ev_path:
                    continue
            if hash_value:
                want_hash = str(hash_value).strip().casefold()
                present = {
                    str(event.get(k) or "").strip().casefold()
                    for k in ("sha256", "sha1", "md5")
                    if event.get(k)
                }
                if want_hash not in present:
                    continue
            if keyword and not event.get("_source_keyword_match"):
                want = str(keyword).casefold()
                haystack = " ".join(
                    [
                        str(event.get("_search_text") or ""),
                        str(event.get("title") or ""),
                        str(event.get("summary") or ""),
                        str(event.get("path") or ""),
                        str(event.get("filename") or ""),
                        " ".join(
                            str(v)
                            for v in (event.get("entity_ids") or {}).values()
                            if v is not None
                        ),
                    ]
                ).casefold()
                if want not in haystack:
                    continue
            # Attach host for sources that had none, when the evidence host is unique.
            if not event.get("host") and event.get("evidence_id") in host_by_event_evidence:
                event["host"] = host_by_event_evidence[event["evidence_id"]]
            event.pop("_search_text",None)
            event.pop("_source_keyword_match",None)
            filtered.append(event)

        raw_event_count=len(filtered)
        if group_by=="network":
            filtered=group_network_events(filtered)
        filtered.sort(
            key=lambda e: (
                e.get("source") or "",
                e.get("artifact_type") or "",
                str(e.get("source_record_id") or ""),
                e.get("event_id") or "",
            )
        )
        filtered.sort(
            key=lambda e: e.get("occurred_at_utc") or "",
            reverse=str(sort or "desc").lower() != "asc",
        )
        page_items, pagination = paginate(filtered, page=page, page_size=page_size)
        counts_by_source: dict[str, int] = {}
        counts_by_artifact: dict[str, int] = {}
        counts_by_basis: dict[str, int] = {}
        for event in filtered:
            counts_by_source[event["source"]] = counts_by_source.get(event["source"], 0) + 1
            counts_by_artifact[event["artifact_type"]] = counts_by_artifact.get(event["artifact_type"], 0) + 1
            counts_by_basis[event["timestamp_basis"]] = counts_by_basis.get(event["timestamp_basis"], 0) + 1
        warnings = list(dict.fromkeys(stats["warnings"]))
        if host and not any(e.get("host") for e in events):
            warnings.append(
                "Host filter was supplied but no event carried a host identity; all events were excluded."
            )
        elif host and host_excluded_no_identity:
            warnings.append(
                f"{host_excluded_no_identity} event(s) lacked an explicit host identity and were excluded by the host filter; host identity is only available when present in indexed evidence."
            )
        if not filtered:
            warnings.append("No timeline events matched the selected filters and scope.")
        completeness = (
            "partial"
            if warnings
            or stats["skipped_missing_timestamps"]
            else "complete"
        )
        data = {
            "source_scope":scope_summary(scope),
            "items": page_items,
            "group_by":group_by or "none", "raw_event_count":raw_event_count,
            "grouping_semantics":"Sessions collapse start/end/TLS by capture and session ID; DNS collapses domain/type/endpoints within one UTC minute. Groups retain first/last timestamps and sample source IDs." if group_by=="network" else None,
            "counts": {
                "total": len(filtered),
                "by_source": counts_by_source,
                "by_artifact_type": counts_by_artifact,
                "by_timestamp_basis": counts_by_basis,
            },
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "case_ids": scope["case_ids"],
                "evidence_ids": scope["evidence_ids"],
            },
            "filters": {
                "time_from": tf,
                "time_to": tt,
                "source": requested_sources,
                "artifact_type": artifact_type,
                "kind": kind,
                "entity": entity,
                "host": host,
                "keyword": keyword,
                "path": path,
                "hash_value": hash_value,
                "timestamp_basis": timestamp_basis,
            },
            "time_basis": {
                "occurred_at_utc": "Normalized UTC timestamp of the underlying record (raw_timestamp retained).",
                "event_time": "Time the event occurred according to the evidence source.",
                "collection_time": "Evidence acquisition/registration time when available.",
                "analysis_time": "Time the analysis/index/finding was produced.",
            },
            "skipped_missing_timestamps": stats["skipped_missing_timestamps"],
            "sources_read": sorted(stats["sources"]),
            "source_status": source_status,
        }
        use_summary=(compact if summary_only is None else summary_only) and not detail
        if use_summary:
            data["items"]=[]
            data["summary_only"]=True
            from collections import Counter
            buckets=Counter(str(e.get("occurred_at_utc") or "")[:13]+":00:00Z" for e in filtered)
            data["hour_buckets"]=[{"hour":key,"events":value} for key,value in sorted(buckets.items())[:72]]
            data["hour_buckets_truncated"]=len(buckets)>72
            parameters={"case_id":case_id,"evidence_id":evidence_id,"time_from":time_from,"time_to":time_to,
                "source":source,"artifact_type":artifact_type,"kind":kind,"entity":entity,"host":host,
                "keyword":keyword,"path":path,"hash_value":hash_value,"timestamp_basis":timestamp_basis,
                "group_by":group_by,"sort":sort,"compact":True,"detail":True,"page_size":25}
            data["detail_request"]={"tool":"investigation_timeline","arguments":{k:v for k,v in parameters.items() if v is not None}}
            pagination={"page":1,"pages":1,"page_size":0,"total":len(filtered),"has_more":False,"summary_only":True}
        elif compact:
            keep={"event_id","occurred_at_utc","kind","source","artifact_type","title","path","host","actor","evidence_id","case_id","source_record_id","target_url","event_group"}
            data["items"]=[{k:v for k,v in e.items() if k in keep and v is not None} for e in page_items]
        return envelope(
            status="ok" if filtered else "partial",
            data=data,
            summary=(
                f"{len(filtered)} timeline event(s) from {len(counts_by_source)} source(s); "
                f"page {pagination['page']}/{pagination['pages']}."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            pagination=pagination,
            completeness=completeness,
            warnings=warnings,
            provenance={
                "engine": "platform-timeline-v1",
                "sources": sorted(stats["sources"]),
                "read_only": True,
                "timestamp_normalization": "ISO-8601 UTC; raw timestamp preserved per event; missing timestamps are skipped and counted, never fabricated.",
                "ordering": "occurred_at_utc then stable source/artifact/record id tie-breakers",
            },
            next_actions=["investigation_findings", "get_entity_relationships", "query_timeline"],
            compact=compact,
            fields=fields,
        )


def group_network_events(events):
    """Explicit view aggregation; original indexed events remain unchanged."""
    grouped={};result=[]
    for original in events:
        event=dict(original)
        if event.get("source")!="pcap":
            result.append(event);continue
        artifact=event.get("artifact_type")
        record=str(event.get("source_record_id") or "")
        if artifact in ("pcap_session","pcap_tls"):
            key=(event.get("case_id"),"session",record)
        elif artifact=="pcap_dns":
            entity=event.get("entity_ids") or {}
            key=(event.get("case_id"),"dns",record.rsplit(":",1)[0],event.get("title"),
                str(event.get("summary") or "").split(" ",1)[0],
                tuple(sorted(str(entity.get(k) or "") for k in ("ip","ip_remote"))),
                str(event.get("occurred_at_utc") or "")[:16])
        else:
            result.append(event);continue
        timestamp=event.get("occurred_at_utc")
        if key not in grouped:
            group={"count":1,"first_time":timestamp,"last_time":timestamp,
                "source_record_ids":[record],"artifact_types":[artifact],"kinds":[event.get("kind")]}
            event["event_group"]=group;grouped[key]=event;result.append(event)
        else:
            group=grouped[key]["event_group"];group["count"]+=1
            group["first_time"]=min(group["first_time"],timestamp)
            group["last_time"]=max(group["last_time"],timestamp)
            if record not in group["source_record_ids"] and len(group["source_record_ids"])<20:group["source_record_ids"].append(record)
            if artifact not in group["artifact_types"]:group["artifact_types"].append(artifact)
            if event.get("kind") not in group["kinds"]:group["kinds"].append(event.get("kind"))
    return result


def event_time_sql(scope,column):
    clauses=[];params=[]
    for key,operator in (("timeline_time_from",">="),("timeline_time_to","<=")):
        if scope.get(key):
            clauses.append(f"julianday({column}) {operator} julianday(?)");params.append(scope[key])
    return (" AND "+" AND ".join(clauses) if clauses else ""),params


def pcap_time_sql(scope,first,last):
    from datetime import datetime
    clauses=[];params=[]
    for key,column,operator in (("timeline_time_from",last,">="),("timeline_time_to",first,"<=")):
        if scope.get(key):
            clauses.append(f"{column}{operator}?")
            params.append(datetime.fromisoformat(scope[key].replace("Z","+00:00")).timestamp())
    return (" AND "+" AND ".join(clauses) if clauses else ""),params
