"""Cross-subsystem artifact search over existing SQLite indexes (read-only)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from ..errors import DFIRError
from .scope import CaseScopeResolver, scope_summary
from .common import (
    classify_pcap,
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
    timestamp_sort_key,
)

SUBSYSTEMS = (
    "filesystem",
    "registry",
    "event_logs",
    "browser_artifacts",
    "shellbags",
    "memory",
    "pcap",
    "triage",
)
SUBSYSTEM_ALIASES = {
    "evtx": "event_logs",
    "eventlog": "event_logs",
    "event_logs": "event_logs",
    "registry": "registry",
    "amcache": "registry",
    "browser": "browser_artifacts",
    "browser_artifacts": "browser_artifacts",
    "shellbags": "shellbags",
    "filesystem": "filesystem",
    "fs": "filesystem",
    "memory": "memory",
    "pcap": "pcap",
    "triage": "triage",
}
SEARCH_TYPES = (
    "keyword",
    "filename",
    "path",
    "ip",
    "domain",
    "url",
    "hash",
    "username",
    "process",
)
SOURCE_LIMIT = 200


class PlatformSearch:
    def __init__(self, services, catalog) -> None:
        self.services = services
        self.settings = services.settings
        self.catalog = catalog

    def _scope(self, *, case_id=None, evidence_id=None):
        return CaseScopeResolver(self.services).resolve(
            case_id=case_id, evidence_id=evidence_id, expand_case=False)

    @staticmethod
    def _hit(
        *,
        subsystem: str,
        artifact_type: str,
        source_record_id: Any,
        title: str,
        description: str = "",
        timestamp: Any = None,
        provenance: dict[str, Any] | None = None,
        query_method: str = "",
        target_url: str = "",
        evidence_id: str | None = None,
        case_id: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        hit = {
            "artifact_type": artifact_type,
            "subsystem": subsystem,
            "evidence_id": evidence_id,
            "case_id": case_id,
            "source_record_id": str(source_record_id),
            "timestamp": parse_utc(timestamp) or (str(timestamp) if timestamp else None),
            "raw_timestamp": timestamp if timestamp is None else str(timestamp),
            "title": title,
            "description": description,
            "query_method": query_method,
            "provenance": provenance or {},
            "target_url": target_url,
        }
        if extra:
            hit.update(extra)
        return hit

    @staticmethod
    def _like(q: str) -> str:
        return "%" + escape_like(q) + "%"

    @staticmethod
    def _time_clause(column: str, time_from: str | None, time_to: str | None) -> tuple[list[str], list[Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if time_from:
            clauses.append(f"{column} >= ?")
            params.append(time_from)
        if time_to:
            clauses.append(f"{column} <= ?")
            params.append(time_to)
        return clauses, params

    def _match_time(self, timestamp: Any, time_from: str | None, time_to: str | None) -> bool:
        if not time_from and not time_to:
            return True
        parsed = parse_utc(timestamp)
        if not parsed:
            return False
        if time_from and parsed < time_from:
            return False
        if time_to and parsed > time_to:
            return False
        return True

    # ------------------------------------------------------------------ per-subsystem queries
    def _search_filesystem(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = [
            ev.evidence_id
            for ev in scope["evidence_records"]
            if getattr(ev, "evidence_kind", "disk") != "memory"
        ]
        if not ev_ids:
            return [], {"status": "skipped", "reason": "no disk evidence in scope"}
        if search_type in {"ip", "domain", "url"}:
            return [], {"status": "skipped", "reason": f"search_type {search_type} not applicable to filesystem"}
        con = ro_connect(self.settings.index_database())
        if con is None:
            return [], {"status": "skipped", "reason": "filesystem index database missing"}
        hits: list[dict[str, Any]] = []
        indexed = 0
        try:
            like = self._like(q)
            for eid in ev_ids:
                row = fetch_one(
                    con,
                    "SELECT scan_id,status,stale FROM evidence_indexes WHERE evidence_id=?",
                    (eid,),
                )
                if not row or normalize_status("stale" if row.get("stale") else row.get("status")) not in {"completed", "partial"}:
                    continue
                indexed += 1
                scan_id = row["scan_id"]
                if search_type == "hash":
                    if len(q) == 40:
                        where = "stored_sha1 = ? COLLATE NOCASE"
                    elif len(q) == 32:
                        where = "stored_md5 = ? COLLATE NOCASE"
                    else:
                        where = "(stored_sha1 LIKE ? ESCAPE '\\' OR stored_md5 LIKE ? ESCAPE '\\')"
                    params = [eid, scan_id, q] if "= ?" in where else [eid, scan_id, like, like]
                    method = "filesystem_entries.stored_sha1/stored_md5"
                elif search_type == "filename":
                    where = "basename LIKE ? ESCAPE '\\'"
                    params = [eid, scan_id, like]
                    method = "filesystem_entries.basename LIKE"
                elif search_type in {"path", "username"}:
                    where = "full_path LIKE ? ESCAPE '\\'"
                    params = [eid, scan_id, like]
                    method = "filesystem_entries.full_path LIKE"
                elif search_type == "process":
                    where = "basename LIKE ? ESCAPE '\\'"
                    params = [eid, scan_id, like]
                    method = "filesystem_entries.basename LIKE (process image name)"
                else:
                    where = "(basename LIKE ? ESCAPE '\\' OR full_path LIKE ? ESCAPE '\\')"
                    params = [eid, scan_id, like, like]
                    method = "filesystem_entries.basename/full_path LIKE"
                rows = fetch_all(
                    con,
                    f"SELECT id,evidence_id,scan_id,full_path,basename,extension,inode,entry_type,"
                    f"allocated,deleted,size,created_time,modified_time,accessed_time,mft_modified_time,"
                    f"stored_md5,stored_sha1 FROM filesystem_entries "
                    f"WHERE evidence_id=? AND scan_id=? AND entry_type='file' AND {where} "
                    "ORDER BY COALESCE(modified_time,'') DESC, id LIMIT ?",
                    (*params, limit),
                )
                for r in rows:
                    hits.append(
                        self._hit(
                            subsystem="filesystem",
                            artifact_type="filesystem_entry",
                            evidence_id=eid,
                            case_id=next(
                                (getattr(e, "case_id", "case01") for e in scope["evidence_records"] if e.evidence_id == eid),
                                None,
                            ),
                            source_record_id=r["id"],
                            timestamp=r.get("modified_time"),
                            title=str(r.get("basename") or ""),
                            description=str(r.get("full_path") or ""),
                            query_method=method,
                            provenance={
                                "subsystem": "filesystem",
                                "database": "filesystem.db",
                                "table": "filesystem_entries",
                                "scan_id": r.get("scan_id"),
                                "fields": ["basename", "full_path", "stored_sha1", "stored_md5"],
                            },
                            target_url=f"/evidence/{eid}/entry/{r['id']}",
                            extra={
                                "metadata": {
                                    "full_path": r.get("full_path"),
                                    "extension": r.get("extension"),
                                    "inode": r.get("inode"),
                                    "entry_type": r.get("entry_type"),
                                    "allocated": bool(r.get("allocated")),
                                    "deleted": bool(r.get("deleted")),
                                    "size": r.get("size"),
                                    "created_time": r.get("created_time"),
                                    "modified_time": r.get("modified_time"),
                                    "accessed_time": r.get("accessed_time"),
                                    "mft_modified_time": r.get("mft_modified_time"),
                                    "stored_md5": r.get("stored_md5"),
                                    "stored_sha1": r.get("stored_sha1"),
                                },
                                "source_url": f"/evidence/{eid}/entry/{r['id']}",
                            },
                        )
                    )
        finally:
            con.close()
        if indexed == 0:
            return [], {"status": "skipped", "reason": "filesystem index not ready"}
        return hits, {"status": "searched", "indexed_evidence": indexed, "hits": len(hits)}

    def _search_registry(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = scope["evidence_ids"]
        if not ev_ids:
            return [], {"status": "skipped", "reason": "no evidence in scope"}
        if search_type in {"process"}:
            # Only Amcache executable fields are relevant.
            pass
        con = ro_connect(self.settings.registry_database())
        if con is None:
            return [], {"status": "skipped", "reason": "registry database missing"}
        hits: list[dict[str, Any]] = []
        indexed = 0
        try:
            like = self._like(q)
            ev_map = {e.evidence_id: getattr(e, "case_id", "case01") for e in scope["evidence_records"]}
            for eid in ev_ids:
                hives = fetch_all(
                    con,
                    "SELECT hive_id,evidence_id FROM registry_hives WHERE evidence_id=? AND state IN ('ready','partial')",
                    (eid,),
                )
                if not hives:
                    continue
                indexed += 1
                hive_ids = [h["hive_id"] for h in hives]
                hive_clause, hive_params = in_clause(hive_ids)
                # Keys
                if search_type in {"keyword", "filename", "path", "username", "process"}:
                    key_cols = ["key_path", "name"] if search_type in {"keyword", "filename", "path"} else ["key_path"]
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in key_cols)
                    rows = fetch_all(
                        con,
                        f"SELECT id,hive_id,key_path,name,last_write_time FROM registry_keys "
                        f"WHERE hive_id IN {hive_clause} AND ({cond}) ORDER BY COALESCE(last_write_time,'') DESC, id LIMIT ?",
                        (*hive_params, *([like] * len(key_cols)), limit),
                    )
                    for r in rows:
                        hits.append(
                            self._hit(
                                subsystem="registry",
                                artifact_type="registry_key",
                                evidence_id=eid,
                                case_id=ev_map.get(eid),
                                source_record_id=r["id"],
                                timestamp=r.get("last_write_time"),
                                title=str(r.get("name") or r.get("key_path") or ""),
                                description=str(r.get("key_path") or ""),
                                query_method=f"registry_keys.{'/'.join(key_cols)} LIKE",
                                provenance={
                                    "subsystem": "registry",
                                    "database": "registry.db",
                                    "table": "registry_keys",
                                    "hive_id": r.get("hive_id"),
                                    "fields": key_cols,
                                },
                                target_url=f"/registry/hives/{r['hive_id']}/key/{r['id']}",
                                extra={"metadata": {"key_path": r.get("key_path"), "last_write_time": r.get("last_write_time")}},
                            )
                        )
                # Values
                if search_type in {"keyword", "filename", "path", "username", "process", "url", "domain", "ip", "hash"}:
                    val_cols = ["name", "text_value"]
                    cond = " OR ".join(f"v.{c} LIKE ? ESCAPE '\\'" for c in val_cols)
                    time_clauses, time_params = self._time_clause("k.last_write_time", time_from, time_to)
                    extra_where = (" AND " + " AND ".join(time_clauses)) if time_clauses else ""
                    rows = fetch_all(
                        con,
                        f"SELECT v.id,v.hive_id,v.key_id,v.key_path,v.name,v.type_name,v.text_value,"
                        f"k.last_write_time FROM registry_values v LEFT JOIN registry_keys k ON k.id=v.key_id "
                        f"WHERE v.hive_id IN {hive_clause} AND ({cond}){extra_where} "
                        "ORDER BY v.id LIMIT ?",
                        (*hive_params, *([like] * len(val_cols)), *time_params, limit),
                    )
                    for r in rows:
                        hits.append(
                            self._hit(
                                subsystem="registry",
                                artifact_type="registry_value",
                                evidence_id=eid,
                                case_id=ev_map.get(eid),
                                source_record_id=r["id"],
                                timestamp=r.get("last_write_time"),
                                title=f"{r.get('name')} ({r.get('key_path')})",
                                description=str(r.get("text_value") or "")[:300],
                                query_method="registry_values.name/text_value LIKE",
                                provenance={
                                    "subsystem": "registry",
                                    "database": "registry.db",
                                    "table": "registry_values",
                                    "hive_id": r.get("hive_id"),
                                    "key_id": r.get("key_id"),
                                    "fields": val_cols,
                                },
                                target_url=f"/registry/hives/{r['hive_id']}/key/{r.get('key_id')}",
                                extra={
                                    "metadata": {
                                        "key_path": r.get("key_path"),
                                        "name": r.get("name"),
                                        "type_name": r.get("type_name"),
                                        "last_write_time": r.get("last_write_time"),
                                    }
                                },
                            )
                        )
                # Amcache
                am_cols_map = {
                    "hash": ["hash_normalized", "hash_raw"],
                    "filename": ["executable_name", "executable_path", "program_name"],
                    "path": ["executable_path"],
                    "process": ["executable_name", "executable_path"],
                    "keyword": ["executable_name", "executable_path", "program_name", "publisher", "product_name", "file_id_raw"],
                    "username": [],
                    "domain": ["executable_path", "publisher"],
                    "url": ["executable_path"],
                    "ip": [],
                }
                am_cols = am_cols_map.get(search_type, [])
                if am_cols:
                    cond = " OR ".join(f"a.{c} LIKE ? ESCAPE '\\'" for c in am_cols)
                    time_col = "COALESCE(a.last_modified,a.first_run,a.key_mtime)"
                    time_clauses, time_params = self._time_clause(time_col, time_from, time_to)
                    extra_where = (" AND " + " AND ".join(time_clauses)) if time_clauses else ""
                    rows = fetch_all(
                        con,
                        f"SELECT a.id,a.hive_id,a.program_name,a.executable_name,a.executable_path,a.hash_normalized,"
                        f"a.first_run,a.last_modified,a.key_mtime FROM registry_amcache a "
                        f"WHERE a.hive_id IN {hive_clause} AND ({cond}){extra_where} ORDER BY a.id LIMIT ?",
                        (*hive_params, *([like] * len(am_cols)), *time_params, limit),
                    )
                    for r in rows:
                        ts = r.get("last_modified") or r.get("first_run") or r.get("key_mtime")
                        hits.append(
                            self._hit(
                                subsystem="registry",
                                artifact_type="amcache_record",
                                evidence_id=eid,
                                case_id=ev_map.get(eid),
                                source_record_id=r["id"],
                                timestamp=ts,
                                title=str(r.get("program_name") or r.get("executable_name") or ""),
                                description=str(r.get("executable_path") or ""),
                                query_method=f"registry_amcache.{'/'.join(am_cols)} LIKE",
                                provenance={
                                    "subsystem": "registry",
                                    "database": "registry.db",
                                    "table": "registry_amcache",
                                    "hive_id": r.get("hive_id"),
                                    "fields": am_cols,
                                },
                                target_url=f"/registry/amcache/{r['hive_id']}/{r['id']}",
                                extra={
                                    "metadata": {
                                        "executable_path": r.get("executable_path"),
                                        "hash_normalized": r.get("hash_normalized"),
                                        "first_run": r.get("first_run"),
                                        "last_modified": r.get("last_modified"),
                                    }
                                },
                            )
                        )
        finally:
            con.close()
        if indexed == 0:
            return [], {"status": "skipped", "reason": "no indexed registry hives in scope"}
        return hits, {"status": "searched", "indexed_evidence": indexed, "hits": len(hits)}

    def _search_evtx(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = scope["evidence_ids"]
        if not scope["evtx_log_ids"]:
            return [], {"status": "skipped", "reason": "no evidence in scope"}
        con = ro_connect(self.settings.evtx_database())
        if con is None:
            return [], {"status": "skipped", "reason": "EVTX database missing"}
        try:
            logs = [r for r in scope["evtx_logs"] if r["log_id"] in scope["evtx_log_ids"]]
            if not logs:
                return [], {"status": "skipped", "reason": "no indexed EVTX logs in scope"}
            log_ids = [r["log_id"] for r in logs]
            log_to_ev = {r["log_id"]: r.get("evidence_id") or None for r in logs}
            log_map = {r["log_id"]:r for r in logs}
            log_clause, log_params = in_clause(log_ids)
            ev_map = {e.evidence_id: getattr(e, "case_id", "case01") for e in scope["evidence_records"]}
            like = self._like(q)
            clauses = ["(e.search_text LIKE ? ESCAPE '\\' OR e.message LIKE ? ESCAPE '\\' OR e.event_data_json LIKE ? ESCAPE '\\')"]
            params: list[Any] = [like, like, like]
            tc, tp = self._time_clause("e.timestamp_utc", time_from, time_to)
            clauses.extend(tc)
            params.extend(tp)
            rows = fetch_all(
                con,
                f"SELECT e.id,e.log_id,e.record_id,e.timestamp_utc,e.channel,e.provider_name,e.event_id,"
                f"e.level_name,e.computer,e.user_sid,e.summary,e.message,e.event_data_json "
                f"FROM evtx_events e WHERE e.log_id IN {log_clause} AND {' AND '.join(clauses)} "
                "ORDER BY COALESCE(e.timestamp_utc,'') DESC, e.id LIMIT ?",
                (*log_params, *params, limit),
            )
            hits: list[dict[str, Any]] = []
            for r in rows:
                eid = log_to_ev.get(r["log_id"])
                hits.append(
                    self._hit(
                        subsystem="event_logs",
                        artifact_type="evtx_event",
                        evidence_id=eid,
                        case_id=ev_map.get(eid) or log_map[r["log_id"]].get("case_id"),
                        source_record_id=f"{r['log_id']}:{r['record_id']}",
                        timestamp=r.get("timestamp_utc"),
                        title=str(r.get("summary") or r.get("provider_name") or "EVTX event"),
                        description=str(r.get("message") or "")[:300],
                        query_method="evtx_events.search_text/message/event_data_json LIKE",
                        provenance={
                            "subsystem": "event_logs",
                            "database": "evtx.db",
                            "table": "evtx_events",
                            "log_id": r.get("log_id"),
                            "case_id":log_map[r["log_id"]].get("case_id"), "item_id":log_map[r["log_id"]].get("item_id"),
                            "record_id": r.get("record_id"),
                            "fields": ["search_text", "message", "event_data_json"],
                        },
                        target_url=f"/event-logs/{r['log_id']}/events/{r['record_id']}",
                        extra={
                            "metadata": {
                                "channel": r.get("channel"),
                                "provider": r.get("provider_name"),
                                "event_id": r.get("event_id"),
                                "level": r.get("level_name"),
                                "computer": r.get("computer"),
                                "user_sid": r.get("user_sid"),
                            }
                        },
                    )
                )
            return hits, {"status": "searched", "indexed_logs": len(logs), "hits": len(hits)}
        finally:
            con.close()

    def _search_browser(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = scope["evidence_ids"]
        if not ev_ids:
            return [], {"status": "skipped", "reason": "no evidence in scope"}
        con = ro_connect(self.settings.browser_database())
        if con is None:
            return [], {"status": "skipped", "reason": "browser artifact database missing"}
        try:
            ev_clause, ev_params = in_clause(ev_ids)
            artifacts = fetch_all(
                con,
                f"SELECT artifact_id,evidence_id FROM browser_artifacts WHERE evidence_id IN {ev_clause} AND status IN ('ready','partial')",
                ev_params,
            )
            if not artifacts:
                return [], {"status": "skipped", "reason": "no indexed browser artifacts in scope"}
            art_ids = [r["artifact_id"] for r in artifacts]
            art_to_ev = {r["artifact_id"]: r["evidence_id"] for r in artifacts}
            art_clause, art_params = in_clause(art_ids)
            ev_map = {e.evidence_id: getattr(e, "case_id", "case01") for e in scope["evidence_records"]}
            like = self._like(q)
            hits: list[dict[str, Any]] = []

            table_configs = {
                "browser_visits": {
                    "url_cols": ["url", "url_norm", "referrer_url"],
                    "domain_cols": ["domain", "host"],
                    "ip_cols": ["host", "domain", "url"],
                    "filename_cols": ["title"],
                    "path_cols": ["url", "url_norm"],
                    "hash_cols": [],
                    "user_cols": ["user"],
                    "process_cols": ["title"],
                    "keyword_cols": ["url", "title", "domain", "host", "search_text"],
                    "time_col": "visit_time",
                    "artifact_type": "browser_visit",
                    "target": "visit",
                    "title_cols": ["title", "url"],
                },
                "browser_downloads": {
                    "url_cols": ["url", "url_norm", "final_url", "referrer"],
                    "domain_cols": ["domain", "host"],
                    "ip_cols": ["host", "domain", "url", "final_url"],
                    "filename_cols": ["filename", "target_path"],
                    "path_cols": ["target_path", "url"],
                    "hash_cols": ["hash_value"],
                    "user_cols": ["user"],
                    "process_cols": ["filename", "target_path"],
                    "keyword_cols": ["url", "filename", "target_path", "domain", "host", "search_text"],
                    "time_col": "start_time",
                    "artifact_type": "browser_download",
                    "target": "download",
                    "title_cols": ["filename", "url"],
                },
                "browser_cache": {
                    "url_cols": ["url", "url_norm"],
                    "domain_cols": ["domain"],
                    "ip_cols": ["domain", "url"],
                    "filename_cols": ["local_path"],
                    "path_cols": ["local_path", "url"],
                    "hash_cols": [],
                    "user_cols": ["user"],
                    "process_cols": ["local_path"],
                    "keyword_cols": ["url", "local_path", "domain", "search_text"],
                    "time_col": "accessed_time",
                    "artifact_type": "browser_cache_record",
                    "target": "cache",
                    "title_cols": ["url", "local_path"],
                },
            }
            for table, cfg in table_configs.items():
                if search_type == "keyword":
                    col_key = "keyword_cols"
                elif search_type == "username":
                    col_key = "user_cols"
                else:
                    col_key = f"{search_type}_cols"
                cols = cfg.get(col_key, [])
                if not cols:
                    continue
                cond = " OR ".join(f"v.{c} LIKE ? ESCAPE '\\'" for c in cols)
                tc, tp = self._time_clause(f"v.{cfg['time_col']}", time_from, time_to)
                extra_where = (" AND " + " AND ".join(tc)) if tc else ""
                select_cols = "*" if table == "browser_visits" else "*"
                rows = fetch_all(
                    con,
                    f"SELECT v.* FROM {table} v WHERE v.artifact_id IN {art_clause} AND ({cond}){extra_where} "
                    f"ORDER BY COALESCE(v.{cfg['time_col']},'') DESC, v.id LIMIT ?",
                    (*art_params, *([like] * len(cols)), *tp, limit),
                )
                for r in rows:
                    aid = r.get("artifact_id")
                    eid = art_to_ev.get(aid)
                    title = ""
                    for c in cfg["title_cols"]:
                        if r.get(c):
                            title = str(r.get(c))
                            break
                    hits.append(
                        self._hit(
                            subsystem="browser_artifacts",
                            artifact_type=cfg["artifact_type"],
                            evidence_id=eid,
                            case_id=ev_map.get(eid),
                            source_record_id=r["id"],
                            timestamp=r.get(cfg["time_col"]),
                            title=title,
                            description=str(r.get("url") or r.get("target_path") or r.get("local_path") or "")[:300],
                            query_method=f"{table}.{'/'.join(cols)} LIKE",
                            provenance={
                                "subsystem": "browser_artifacts",
                                "database": "browser_artifacts.db",
                                "table": table,
                                "artifact_id": aid,
                                "fields": cols,
                            },
                            target_url=f"/browser/records/{cfg['target']}/{r['id']}",
                            extra={
                                "metadata": {
                                    "url": r.get("url"),
                                    "domain": r.get("domain") or r.get("host"),
                                    "user": r.get("user"),
                                    "browser": r.get("browser"),
                                    "filename": r.get("filename"),
                                    "target_path": r.get("target_path"),
                                    "hash_value": r.get("hash_value"),
                                    "time": r.get(cfg["time_col"]),
                                }
                            },
                        )
                    )
            return hits, {"status": "searched", "indexed_artifacts": len(artifacts), "hits": len(hits)}
        finally:
            con.close()

    def _search_shellbags(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = scope["evidence_ids"]
        if not ev_ids:
            return [], {"status": "skipped", "reason": "no evidence in scope"}
        if search_type in {"ip", "domain", "url", "hash", "process"}:
            return [], {"status": "skipped", "reason": f"search_type {search_type} not applicable to shellbags"}
        con = ro_connect(self.settings.shellbag_database())
        if con is None:
            return [], {"status": "skipped", "reason": "shellbags database missing"}
        try:
            ev_clause, ev_params = in_clause(ev_ids)
            exists = fetch_one(
                con,
                f"SELECT COUNT(*) AS n FROM shellbag_nodes WHERE evidence_id IN {ev_clause}",
                ev_params,
            )
            if not exists or not exists.get("n"):
                return [], {"status": "skipped", "reason": "no indexed shellbags in scope"}
            cols_map = {
                "filename": ["name"],
                "path": ["path", "device_path", "registry_key_path"],
                "username": ["user_sid"],
                "keyword": ["name", "path", "device_path", "registry_key_path", "volume_label"],
            }
            cols = cols_map.get(search_type, [])
            if not cols:
                return [], {"status": "skipped", "reason": f"search_type {search_type} not applicable"}
            like = self._like(q)
            cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
            tc, tp = self._time_clause("key_last_write_utc", time_from, time_to)
            extra_where = (" AND " + " AND ".join(tc)) if tc else ""
            rows = fetch_all(
                con,
                f"SELECT * FROM shellbag_nodes WHERE evidence_id IN {ev_clause} AND ({cond}){extra_where} "
                "ORDER BY COALESCE(key_last_write_utc,'') DESC, node_id LIMIT ?",
                (*ev_params, *([like] * len(cols)), *tp, limit),
            )
            ev_map = {e.evidence_id: getattr(e, "case_id", "case01") for e in scope["evidence_records"]}
            hits = [
                self._hit(
                    subsystem="shellbags",
                    artifact_type="shellbag_node",
                    evidence_id=r.get("evidence_id"),
                    case_id=ev_map.get(r.get("evidence_id")),
                    source_record_id=r.get("node_id"),
                    timestamp=r.get("key_last_write_utc"),
                    title=str(r.get("name") or ""),
                    description=str(r.get("path") or ""),
                    query_method=f"shellbag_nodes.{'/'.join(cols)} LIKE",
                    provenance={
                        "subsystem": "shellbags",
                        "database": "shellbags.db",
                        "table": "shellbag_nodes",
                        "fields": cols,
                    },
                    target_url=f"/evidence/{r.get('evidence_id')}",
                    extra={
                        "metadata": {
                            "path": r.get("path"),
                            "device_path": r.get("device_path"),
                            "user_sid": r.get("user_sid"),
                            "device_id": r.get("device_id"),
                            "key_last_write_utc": r.get("key_last_write_utc"),
                        }
                    },
                )
                for r in rows
            ]
            return hits, {"status": "searched", "hits": len(hits)}
        finally:
            con.close()

    def _search_memory(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = scope["evidence_ids"]
        if not ev_ids:
            return [], {"status": "skipped", "reason": "no evidence in scope"}
        con = ro_connect(self.settings.memory_database())
        if con is None:
            return [], {"status": "skipped", "reason": "memory database missing"}
        try:
            ev_map = {e.evidence_id: getattr(e, "case_id", "case01") for e in scope["evidence_records"]}
            hits: list[dict[str, Any]] = []
            searched_jobs = 0
            like = self._like(q)
            for eid in ev_ids:
                try:
                    analysis = self.services.memory.effective_analysis(eid)
                except Exception:  # noqa: BLE001
                    analysis = None
                if (
                    not analysis
                    or analysis.get("analysis_status") not in {"completed", "partial"}
                    or not (analysis.get("effective_execution_ids") or [])
                ):
                    continue
                searched_jobs += max(1, len(analysis.get("effective_job_ids") or []))
                exec_clause, exec_params = in_clause(
                    analysis.get("effective_execution_ids") or []
                )
                finding_clause, finding_params = in_clause(
                    analysis.get("finding_job_ids") or []
                )
                jid = analysis.get("latest_job_id") or (
                    (analysis.get("effective_job_ids") or [None])[0]
                )
                # Processes
                p_cols = {
                    "filename": ["image_name", "path"],
                    "path": ["path", "cmdline"],
                    "process": ["image_name", "path", "cmdline", "search_text"],
                    "username": ["search_text"],
                    "ip": ["search_text"],
                    "domain": ["search_text"],
                    "url": ["search_text"],
                    "hash": ["search_text"],
                    "keyword": ["image_name", "path", "cmdline", "audit_text", "search_text"],
                }.get(search_type, [])
                if p_cols:
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in p_cols)
                    rows = fetch_all(
                        con,
                        f"SELECT * FROM memory_processes WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND ({cond}) "
                        "ORDER BY COALESCE(create_time,'') DESC, id LIMIT ?",
                        (eid, *exec_params, *([like] * len(p_cols)), limit),
                    )
                    for r in rows:
                        hits.append(
                            self._hit(
                                subsystem="memory",
                                artifact_type="memory_process",
                                evidence_id=eid,
                                case_id=ev_map.get(eid),
                                source_record_id=r.get("process_key") or r.get("id"),
                                timestamp=r.get("create_time"),
                                title=str(r.get("image_name") or ""),
                                description=str(r.get("cmdline") or r.get("path") or "")[:300],
                                query_method=f"memory_processes.{'/'.join(p_cols)} LIKE",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_processes",
                                    "job_id": r.get("job_id") or jid,
                                    "job_ids": analysis.get("effective_job_ids") or [],
                                    "execution_id": r.get("execution_id"),
                                    "plugin_id": r.get("plugin_id"),
                                    "fields": p_cols,
                                    "effective_analysis": True,
                                },
                                target_url=f"/evidence/{eid}",
                                extra={
                                    "metadata": {
                                        "pid": r.get("pid"),
                                        "ppid": r.get("ppid"),
                                        "offset": r.get("offset"),
                                        "process_key": r.get("process_key"),
                                        "create_time": r.get("create_time"),
                                        "exit_time": r.get("exit_time"),
                                        "path": r.get("path"),
                                    }
                                },
                            )
                        )
                # Network connections
                n_cols = {
                    "ip": ["local_addr", "foreign_addr", "search_text"],
                    "domain": ["foreign_addr", "search_text"],
                    "url": ["foreign_addr", "search_text"],
                    "process": ["owner", "search_text"],
                    "keyword": ["local_addr", "foreign_addr", "owner", "state", "search_text"],
                }.get(search_type, [])
                if n_cols:
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in n_cols)
                    rows = fetch_all(
                        con,
                        f"SELECT * FROM memory_network WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND ({cond}) "
                        "ORDER BY COALESCE(created,'') DESC, id LIMIT ?",
                        (eid, *exec_params, *([like] * len(n_cols)), limit),
                    )
                    for r in rows:
                        hits.append(
                            self._hit(
                                subsystem="memory",
                                artifact_type="memory_connection",
                                evidence_id=eid,
                                case_id=ev_map.get(eid),
                                source_record_id=r.get("id"),
                                timestamp=r.get("created"),
                                title=f"{r.get('proto') or ''} {r.get('local_addr') or ''}:{r.get('local_port') or ''} → {r.get('foreign_addr') or ''}:{r.get('foreign_port') or ''}".strip(),
                                description=f"state={r.get('state')} pid={r.get('pid')} owner={r.get('owner')}",
                                query_method=f"memory_network.{'/'.join(n_cols)} LIKE",
                                provenance={
                                    "subsystem": "memory",
                                    "database": "memory.db",
                                    "table": "memory_network",
                                    "job_id": r.get("job_id") or jid,
                                    "job_ids": analysis.get("effective_job_ids") or [],
                                    "execution_id": r.get("execution_id"),
                                    "plugin_id": r.get("plugin_id"),
                                    "fields": n_cols,
                                    "effective_analysis": True,
                                },
                                target_url=f"/evidence/{eid}",
                                extra={
                                    "metadata": {
                                        "pid": r.get("pid"),
                                        "owner": r.get("owner"),
                                        "proto": r.get("proto"),
                                        "state": r.get("state"),
                                    }
                                },
                            )
                        )
                # Records (cmdline, dll, handles, etc.)
                r_cols = ["name", "process_name", "search_text", "plugin_id"]
                cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in r_cols)
                rows = fetch_all(
                    con,
                    f"SELECT * FROM memory_records WHERE evidence_id=? "
                    f"AND execution_id IN {exec_clause} AND ({cond}) "
                    "ORDER BY id LIMIT ?",
                    (eid, *exec_params, *([like] * len(r_cols)), limit),
                )
                for r in rows:
                    hits.append(
                        self._hit(
                            subsystem="memory",
                            artifact_type="memory_record",
                            evidence_id=eid,
                            case_id=ev_map.get(eid),
                            source_record_id=r.get("id"),
                            timestamp=None,
                            title=str(r.get("name") or r.get("process_name") or r.get("record_type") or ""),
                            description=str(r.get("search_text") or "")[:300],
                            query_method=f"memory_records.{'/'.join(r_cols)} LIKE",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_records",
                                "job_id": r.get("job_id") or jid,
                                "job_ids": analysis.get("effective_job_ids") or [],
                                "execution_id": r.get("execution_id"),
                                "plugin_id": r.get("plugin_id"),
                                "fields": r_cols,
                                "effective_analysis": True,
                            },
                            target_url=f"/evidence/{eid}",
                            extra={
                                "metadata": {
                                    "record_type": r.get("record_type"),
                                    "plugin_id": r.get("plugin_id"),
                                    "pid": r.get("pid"),
                                    "process_name": r.get("process_name"),
                                }
                            },
                        )
                    )
                # Findings
                f_cols = ["title", "reason", "category", "source_plugin"]
                cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in f_cols)
                rows = fetch_all(
                    con,
                    f"SELECT * FROM memory_findings WHERE evidence_id=? "
                    f"AND job_id IN {finding_clause} AND ({cond}) "
                    "ORDER BY priority, id LIMIT ?",
                    (eid, *finding_params, *([like] * len(f_cols)), limit),
                ) if analysis.get("finding_job_ids") else []
                for r in rows:
                    hits.append(
                        self._hit(
                            subsystem="memory",
                            artifact_type="memory_finding",
                            evidence_id=eid,
                            case_id=ev_map.get(eid),
                            source_record_id=r.get("finding_id") or r.get("id"),
                            timestamp=r.get("created_at"),
                            title=str(r.get("title") or ""),
                            description=str(r.get("reason") or "")[:300],
                            query_method=f"memory_findings.{'/'.join(f_cols)} LIKE",
                            provenance={
                                "subsystem": "memory",
                                "database": "memory.db",
                                "table": "memory_findings",
                                "job_id": r.get("job_id") or jid,
                                "job_ids": analysis.get("effective_job_ids") or [],
                                "fields": f_cols,
                                "effective_analysis": True,
                            },
                            target_url=f"/evidence/{eid}",
                            extra={
                                "metadata": {
                                    "severity": r.get("severity"),
                                    "classification": r.get("classification"),
                                    "confidence": r.get("confidence"),
                                }
                            },
                        )
                    )
            if searched_jobs == 0:
                return [], {"status": "skipped", "reason": "no completed memory analysis in scope"}
            return hits, {"status": "searched", "analyzed_evidence": searched_jobs, "hits": len(hits)}
        finally:
            con.close()

    def _search_triage(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        ev_ids = scope["evidence_ids"]
        if not ev_ids:
            return [], {"status": "skipped", "reason": "no evidence in scope"}
        con = ro_connect(self.settings.triage_database())
        if con is None:
            return [], {"status": "skipped", "reason": "triage database missing"}
        try:
            ev_clause, ev_params = in_clause(ev_ids)
            jobs = fetch_all(
                con,
                f"SELECT * FROM triage_jobs WHERE evidence_id IN {ev_clause} AND status IN ('complete','completed','partial') "
                "ORDER BY created_at DESC LIMIT 300",
                ev_params,
            )
            if not jobs:
                return [], {"status": "skipped", "reason": "no completed triage jobs in scope"}
            ev_map = {e.evidence_id: getattr(e, "case_id", "case01") for e in scope["evidence_records"]}
            job_map = {j["job_id"]: j for j in jobs}
            like = self._like(q)
            hits: list[dict[str, Any]] = []
            # Job-level hash match
            if search_type in {"hash", "keyword"}:
                jobs_by_hash = [
                    j for j in jobs
                    if q.casefold() in {str(j.get("sha256") or "").casefold(), str(j.get("md5") or "").casefold(), str(j.get("sha1") or "").casefold()}
                    or (search_type == "keyword" and q.casefold() in f"{j.get('file_type') or ''} {j.get('mime_type') or ''}".casefold())
                ]
                for j in jobs_by_hash[:limit]:
                    hits.append(
                        self._hit(
                            subsystem="triage",
                            artifact_type="triage_job",
                            evidence_id=j.get("evidence_id"),
                            case_id=ev_map.get(j.get("evidence_id")),
                            source_record_id=j.get("job_id"),
                            timestamp=j.get("finished_at") or j.get("created_at"),
                            title=f"Triage job {j.get('job_id')} ({j.get('file_type') or 'file'})",
                            description=f"sha256={j.get('sha256')}",
                            query_method="triage_jobs.sha256/md5/sha1/file_type/mime_type",
                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_jobs"},
                            target_url=f"/evidence/{j.get('evidence_id')}",
                            extra={"metadata": {"entry_id": j.get("entry_id"), "sha256": j.get("sha256"), "size": j.get("size")}},
                        )
                    )
            # Strings
            string_cols = ["value"]
            if search_type in {"filename", "path", "ip", "domain", "url", "hash", "username", "process", "keyword"}:
                clause_ids = [j["job_id"] for j in jobs]
                job_clause, job_params = in_clause(clause_ids)
                t_clauses = ["s.value LIKE ? ESCAPE '\\'"]
                rows = fetch_all(
                    con,
                    f"SELECT s.id,s.job_id,s.encoding,s.offset,s.value FROM triage_strings s "
                    f"WHERE s.job_id IN {job_clause} AND {t_clauses[0]} ORDER BY s.id LIMIT ?",
                    (*job_params, like, limit),
                )
                for r in rows:
                    j = job_map.get(r["job_id"])
                    if not j:
                        continue
                    hits.append(
                        self._hit(
                            subsystem="triage",
                            artifact_type="triage_string",
                            evidence_id=j.get("evidence_id"),
                            case_id=ev_map.get(j.get("evidence_id")),
                            source_record_id=r["id"],
                            timestamp=j.get("finished_at") or j.get("created_at"),
                            title=str(r.get("value") or "")[:120],
                            description=f"encoding={r.get('encoding')} offset={r.get('offset')}",
                            query_method="triage_strings.value LIKE",
                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_strings", "job_id": r["job_id"]},
                            target_url=f"/evidence/{j.get('evidence_id')}",
                            extra={"metadata": {"value": str(r.get("value") or "")[:300], "encoding": r.get("encoding"), "offset": r.get("offset")}},
                        )
                    )
                # Findings
                rows = fetch_all(
                    con,
                    f"SELECT f.id,f.job_id,f.category,f.value,f.rule_id,f.reason FROM triage_findings f "
                    f"WHERE f.job_id IN {job_clause} AND (f.value LIKE ? ESCAPE '\\' OR f.rule_id LIKE ? ESCAPE '\\' OR f.reason LIKE ? ESCAPE '\\') "
                    "ORDER BY f.id LIMIT ?",
                    (*job_params, like, like, like, limit),
                )
                for r in rows:
                    j = job_map.get(r["job_id"])
                    if not j:
                        continue
                    hits.append(
                        self._hit(
                            subsystem="triage",
                            artifact_type="triage_finding",
                            evidence_id=j.get("evidence_id"),
                            case_id=ev_map.get(j.get("evidence_id")),
                            source_record_id=r["id"],
                            timestamp=j.get("finished_at") or j.get("created_at"),
                            title=f"Triage finding: {r.get('rule_id')}",
                            description=str(r.get("reason") or "")[:200],
                            query_method="triage_findings.value/rule_id/reason LIKE",
                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_findings", "job_id": r["job_id"]},
                            target_url=f"/evidence/{j.get('evidence_id')}",
                            extra={"metadata": {"category": r.get("category"), "value": str(r.get("value") or "")[:200]}},
                        )
                    )
                # YARA
                rows = fetch_all(
                    con,
                    f"SELECT m.id,m.job_id,m.rule,m.namespace,m.meta_json FROM triage_yara_matches m "
                    f"WHERE m.job_id IN {job_clause} AND (m.rule LIKE ? ESCAPE '\\' OR m.meta_json LIKE ? ESCAPE '\\') "
                    "ORDER BY m.id LIMIT ?",
                    (*job_params, like, like, limit),
                )
                for r in rows:
                    j = job_map.get(r["job_id"])
                    if not j:
                        continue
                    hits.append(
                        self._hit(
                            subsystem="triage",
                            artifact_type="triage_yara_match",
                            evidence_id=j.get("evidence_id"),
                            case_id=ev_map.get(j.get("evidence_id")),
                            source_record_id=r["id"],
                            timestamp=j.get("finished_at") or j.get("created_at"),
                            title=f"YARA: {r.get('rule')}",
                            description=str(r.get("namespace") or ""),
                            query_method="triage_yara_matches.rule/meta_json LIKE",
                            provenance={"subsystem": "triage", "database": "triage.db", "table": "triage_yara_matches", "job_id": r["job_id"]},
                            target_url=f"/evidence/{j.get('evidence_id')}",
                            extra={"metadata": {"rule": r.get("rule"), "namespace": r.get("namespace")}},
                        )
                    )
            return hits, {"status": "searched", "triage_jobs": len(jobs), "hits": len(hits)}
        finally:
            con.close()

    def _search_pcap(
        self,
        scope: dict[str, Any],
        *,
        q: str,
        search_type: str,
        time_from: str | None,
        time_to: str | None,
        limit: int,
    ) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if not scope["case_ids"] or not scope["include_case_files"]:
            return [], {"status": "skipped", "reason": "no case scope available for PCAP attachments"}
        pcap_files = []
        for cid in scope["case_ids"]:
            try:
                for item in self.services.cases.list_files(cid):
                    try:
                        path, _ = self.services.cases.file_for_download(cid, item["id"])
                    except Exception:
                        continue
                    if classify_pcap(path):
                        pcap_files.append((cid, item, path))
            except Exception:
                continue
        if not pcap_files:
            return [], {"status": "skipped", "reason": "no PCAP case files in scope"}
        con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
        if con is None:
            return [], {"status": "skipped", "reason": "PCAP derived database missing or not indexed"}
        like = self._like(q)
        hits: list[dict[str, Any]] = []
        indexed_captures = 0
        try:
            for cid, item, path in pcap_files:
                p = str(path)
                capture = fetch_one(con, "SELECT path FROM captures WHERE path=?", (p,)) or fetch_one(
                    con, "SELECT path FROM inventory WHERE path=?", (p,)
                ) or fetch_one(con, "SELECT path FROM artifact_meta WHERE path=?", (p,))
                if not capture:
                    continue
                indexed_captures += 1
                target = f"/cases/{cid}/files/{item['id']}/analyze"
                base_prov = {"subsystem": "pcap", "database": "pcap.db", "case_id": cid, "item_id": item["id"]}

                def add(table: str, row: dict[str, Any], *, artifact_type: str, title: str, description: str, ts: Any, cols: list[str], record_id: Any) -> None:
                    hits.append(
                        self._hit(
                            subsystem="pcap",
                            artifact_type=artifact_type,
                            case_id=cid,
                            evidence_id=None,
                            source_record_id=record_id,
                            timestamp=ts,
                            title=title,
                            description=description[:300],
                            query_method=f"{table}.{'/'.join(cols)} LIKE",
                            provenance={**base_prov, "table": table, "fields": cols},
                            target_url=target,
                            extra={"metadata": {"case_file": item.get("name"), "capture_sha256": item.get("sha256"), **{k: row.get(k) for k in row if k in {"address", "protocol", "tls_sni", "qname", "url", "host", "sha256", "filename", "name", "username", "subject"}}}},
                        )
                    )

                if search_type in {"ip", "keyword", "domain", "url", "username"}:
                    cols = ["address"]
                    rows = fetch_all(con, f"SELECT * FROM hosts WHERE path=? AND address LIKE ? ESCAPE '\\' LIMIT ?", (p, like, limit))
                    for r in rows:
                        add("hosts", r, artifact_type="pcap_host", title=str(r.get("address") or ""), description="PCAP host inventory", ts=r.get("last_time"), cols=cols, record_id=r.get("address"))
                if search_type in {"ip", "domain", "keyword", "url", "process"}:
                    cols = ["a_ip", "b_ip", "tls_sni", "protocol"] if search_type != "domain" else ["tls_sni"]
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
                    rows = fetch_all(con, f"SELECT * FROM sessions WHERE path=? AND ({cond}) LIMIT ?", (p, *([like] * len(cols)), limit))
                    for r in rows:
                        add("sessions", r, artifact_type="pcap_session", title=f"{r.get('protocol')} {r.get('a_ip')}:{r.get('a_port')} → {r.get('b_ip')}:{r.get('b_port')}", description=f"session {r.get('session_id')} sni={r.get('tls_sni')}", ts=r.get("last_time") or r.get("first_time"), cols=cols, record_id=r.get("session_id"))
                if search_type in {"domain", "ip", "url", "keyword"}:
                    cols = ["qname", "answers"]
                    rows = fetch_all(con, f"SELECT * FROM dns_records WHERE path=? AND (qname LIKE ? ESCAPE '\\' OR answers LIKE ? ESCAPE '\\') LIMIT ?", (p, like, like, limit))
                    for r in rows:
                        add("dns_records", r, artifact_type="pcap_dns", title=str(r.get("qname") or ""), description=f"type={r.get('qtype_name')} rcode={r.get('rcode_name')}", ts=r.get("time"), cols=cols, record_id=r.get("ordinal"))
                if search_type in {"domain", "keyword", "url"}:
                    cols = ["sni", "certificates"]
                    rows = fetch_all(con, f"SELECT * FROM tls_records WHERE path=? AND (sni LIKE ? ESCAPE '\\' OR certificates LIKE ? ESCAPE '\\') LIMIT ?", (p, like, like, limit))
                    for r in rows:
                        add("tls_records", r, artifact_type="pcap_tls", title=str(r.get("sni") or "TLS handshake"), description=f"version={r.get('tls_version')} cipher={r.get('cipher_suite')}", ts=r.get("time"), cols=cols, record_id=r.get("session_id"))
                if search_type in {"filename", "path", "url", "hash", "domain", "ip", "keyword", "process"}:
                    cols = {
                        "hash": ["sha256"],
                        "filename": ["name"],
                        "path": ["name", "url"],
                        "url": ["url"],
                        "domain": ["host", "url"],
                        "ip": ["host", "url"],
                        "process": ["name"],
                        "keyword": ["name", "url", "host", "sha256", "media_type"],
                    }[search_type]
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
                    rows = fetch_all(con, f"SELECT * FROM artifact_files WHERE path=? AND ({cond}) LIMIT ?", (p, *([like] * len(cols)), limit))
                    for r in rows:
                        add("artifact_files", r, artifact_type="pcap_http_object", title=str(r.get("name") or r.get("url") or ""), description=f"url={r.get('url')} sha256={r.get('sha256')}", ts=None, cols=cols, record_id=r.get("artifact_id"))
                if search_type in {"username", "domain", "url", "keyword"}:
                    cols = ["sender", "recipients", "subject", "body_preview"]
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
                    rows = fetch_all(con, f"SELECT * FROM artifact_messages WHERE path=? AND ({cond}) LIMIT ?", (p, *([like] * len(cols)), limit))
                    for r in rows:
                        add("artifact_messages", r, artifact_type="pcap_message", title=str(r.get("subject") or r.get("sender") or ""), description=str(r.get("body_preview") or ""), ts=r.get("date"), cols=cols, record_id=r.get("ordinal"))
                if search_type in {"ip", "domain", "url", "username", "keyword"}:
                    cols = ["name", "value", "host"]
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
                    rows = fetch_all(con, f"SELECT * FROM artifact_parameters WHERE path=? AND ({cond}) LIMIT ?", (p, *([like] * len(cols)), limit))
                    for r in rows:
                        add("artifact_parameters", r, artifact_type="pcap_parameter", title=str(r.get("name") or ""), description=f"{r.get('name')}={r.get('value')} host={r.get('host')}", ts=None, cols=cols, record_id=r.get("ordinal"))
                if search_type in {"username", "keyword"}:
                    cols = ["username", "protocol", "method"]
                    cond = " OR ".join(f"{c} LIKE ? ESCAPE '\\'" for c in cols)
                    rows = fetch_all(con, f"SELECT * FROM artifact_credentials WHERE path=? AND ({cond}) LIMIT ?", (p, *([like] * len(cols)), limit))
                    for r in rows:
                        add("artifact_credentials", r, artifact_type="pcap_credential", title=f"{r.get('protocol')} credential for {r.get('username')}", description="secret redacted in search results", ts=None, cols=cols, record_id=r.get("ordinal"))
            if indexed_captures == 0:
                return [], {"status": "skipped", "reason": "PCAP captures exist but none are indexed yet"}
            return hits, {"status": "searched", "indexed_captures": indexed_captures, "hits": len(hits)}
        finally:
            con.close()

    # ------------------------------------------------------------------ public
    def search_all_artifacts(
        self,
        *,
        query: str | None = None,
        case_id: str | None = None,
        evidence_id: str | None = None,
        search_type: str = "keyword",
        time_from: str | None = None,
        time_to: str | None = None,
        subsystems: list[str] | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        stype = str(search_type or "keyword").strip().lower()
        if stype == "process_name":
            stype = "process"
        if stype not in SEARCH_TYPES:
            raise DFIRError(
                f"unsupported search_type: {search_type}",
                code="invalid_search_type",
                details={"allowed": list(SEARCH_TYPES)},
            )
        q = str(query or "").strip()
        tf = parse_utc(time_from) if time_from else None
        tt = parse_utc(time_to) if time_to else None
        if time_from and not tf:
            raise DFIRError("invalid time_from (expected ISO-8601)", code="invalid_time_range")
        if time_to and not tt:
            raise DFIRError("invalid time_to (expected ISO-8601)", code="invalid_time_range")
        if tf and tt and tf > tt:
            raise DFIRError("time_from must be earlier than time_to", code="invalid_time_range")
        if not q and not (time_from or time_to):
            raise DFIRError(
                "query is required unless a time range is provided",
                code="search_query_required",
            )
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        if subsystems:
            requested: list[str] = []
            for item in subsystems:
                key = SUBSYSTEM_ALIASES.get(str(item).strip().lower())
                if not key:
                    raise DFIRError(
                        f"unknown subsystem: {item}",
                        code="invalid_subsystem",
                        details={"allowed": list(SUBSYSTEMS)},
                    )
                if key not in requested:
                    requested.append(key)
        else:
            requested = list(SUBSYSTEMS)

        per_source_limit = min(
            SOURCE_LIMIT, max(50, int(page_size) * max(1, int(page)) * 2)
        )
        searchers = {
            "filesystem": self._search_filesystem,
            "registry": self._search_registry,
            "event_logs": self._search_evtx,
            "browser_artifacts": self._search_browser,
            "shellbags": self._search_shellbags,
            "memory": self._search_memory,
            "pcap": self._search_pcap,
            "triage": self._search_triage,
        }
        all_hits: list[dict[str, Any]] = []
        searched: dict[str, Any] = {}
        skipped: dict[str, Any] = {}
        truncated_sources: list[str] = []
        warnings: list[str] = []
        for name in requested:
            fn = searchers.get(name)
            if fn is None:
                skipped[name] = {"status": "skipped", "reason": "unknown subsystem"}
                continue
            try:
                hits, meta = fn(
                    scope,
                    q=q,
                    search_type=stype,
                    time_from=tf,
                    time_to=tt,
                    limit=per_source_limit,
                )
            except Exception as exc:  # noqa: BLE001 - search continues per subsystem
                skipped[name] = {"status": "error", "reason": str(exc)[:200]}
                warnings.append(f"{name} search failed: {exc}")
                continue
            if meta.get("status") == "skipped":
                skipped[name] = meta
            else:
                if len(hits) >= per_source_limit:
                    truncated_sources.append(name)
                searched[name] = meta
            all_hits.extend(hits)

        # Time range enforcement (subsystem clauses already applied where possible).
        if tf or tt:
            all_hits = [
                h
                for h in all_hits
                if self._match_time(h.get("timestamp"), tf, tt)
            ]
        # Stable ordering: newest timestamp first, missing timestamps last.
        with_ts = [h for h in all_hits if h.get("timestamp")]
        without_ts = [h for h in all_hits if not h.get("timestamp")]
        with_ts.sort(
            key=lambda h: (
                str(h.get("timestamp") or ""),
                h.get("subsystem") or "",
                str(h.get("source_record_id") or ""),
                str(h.get("evidence_id") or h.get("case_id") or ""),
            ),
            reverse=True,
        )
        without_ts.sort(
            key=lambda h: (
                h.get("subsystem") or "",
                h.get("artifact_type") or "",
                str(h.get("source_record_id") or ""),
            )
        )
        merged = with_ts + without_ts
        page_items, pagination = paginate(merged, page=page, page_size=page_size)
        counts: dict[str, int] = {}
        for h in merged:
            key = str(h.get("subsystem"))
            counts[key] = counts.get(key, 0) + 1
        if truncated_sources:
            warnings.append(
                "Per-subsystem result cap reached for: "
                + ", ".join(truncated_sources)
                + "; refine the query for complete results in those subsystems."
            )
        if skipped:
            warnings.append(
                "Some subsystems were not searched: "
                + "; ".join(f"{k} ({v.get('reason')})" for k, v in skipped.items())
            )
        completeness = "partial" if truncated_sources or any(
            v.get("status") == "error" for v in skipped.values()
        ) else "complete"
        data = {
            "search_type": stype,
            "source_scope":scope_summary(scope),
            "query": q,
            "time_from": tf,
            "time_to": tt,
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "evidence_ids": scope["evidence_ids"],
                "case_ids": scope["case_ids"],
            },
            "items": page_items,
            "counts_by_subsystem": counts,
            "searched_subsystems": searched,
            "skipped_subsystems": skipped,
            "per_subsystem_limit": per_source_limit,
            "truncated_subsystems": truncated_sources,
        }
        return envelope(
            status="ok",
            data=data,
            summary=(
                f"{len(merged)} hit(s) for {stype} search across "
                f"{len(searched)} searched subsystem(s); "
                f"page {pagination['page']}/{pagination['pages']}."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            pagination=pagination,
            completeness=completeness,
            warnings=list(dict.fromkeys(warnings)),
            provenance={
                "query": {
                    "search_type": stype,
                    "query": q,
                    "time_from": tf,
                    "time_to": tt,
                },
                "subsystems": searched,
                "skipped": skipped,
                "read_only": True,
                "method": "indexed SQLite queries per subsystem; no evidence modification",
            },
            next_actions=["get_related_artifacts", "investigation_findings", "investigation_timeline"],
            compact=compact,
            fields=fields,
        )
