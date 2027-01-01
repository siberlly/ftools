"""High-level read-only investigation summaries over existing results."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ..models import TRUST_LABEL
from .scope import CaseScopeResolver, scope_summary, attachment_evtx_coverage
from .common import (
    classify_pcap,
    envelope,
    fetch_all,
    fetch_one,
    in_clause,
    json_loads,
    normalize_status,
    paginate,
    parse_utc,
    ro_connect,
    severity_rank,
)

_APP_PATH_HINTS = ("program files", "system32", "windows\\system32")


class PlatformSummaries:
    def __init__(self, services, catalog) -> None:
        self.services = services
        self.settings = services.settings
        self.catalog = catalog

    # ------------------------------------------------------------------ scope helpers
    def _scope(self, *, case_id=None, evidence_id=None):
        return CaseScopeResolver(self.services).resolve(
            case_id=case_id, evidence_id=evidence_id, expand_case=False)

    def _memory_evidence_ids(self, scope: dict[str, Any]) -> list[str]:
        return [
            ev.evidence_id
            for ev in scope["evidence_records"]
            if getattr(ev, "evidence_kind", "disk") == "memory"
        ]

    def _disk_evidence_ids(self, scope: dict[str, Any]) -> list[str]:
        return [
            ev.evidence_id
            for ev in scope["evidence_records"]
            if getattr(ev, "evidence_kind", "disk") != "memory"
        ]

    def _case_pcap_files(self, case_ids: list[str]) -> list[dict[str, Any]]:
        rows: list[dict[str, Any]] = []
        for cid in case_ids:
            try:
                for item in self.services.cases.list_files(cid):
                    try:
                        path, _ = self.services.cases.file_for_download(cid, item["id"])
                    except Exception:
                        continue
                    if classify_pcap(path):
                        rows.append(
                            {
                                "case_id": cid,
                                "item_id": item["id"],
                                "name": item.get("name"),
                                "size": item.get("size"),
                                "sha256": item.get("sha256"),
                                "path": path,
                            }
                        )
            except Exception:
                continue
        return rows

    # ------------------------------------------------------------------ readiness
    def investigation_readiness(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        listing = self.catalog.evidence_list(
            case_id=case_id,
            include_case_files=not compact,
            page=1,
            page_size=500,
        )
        items = listing["data"]["items"]
        if evidence_id:
            items = [
                i
                for i in items
                if i.get("evidence_id") == evidence_id
            ]
        # Include memory evidence directly from records if registry/list diverges.
        seen_ids = {i["id"] for i in items}
        for ev in scope["evidence_records"]:
            if ev.evidence_id in seen_ids:
                continue
            state = self.catalog.artifact_state(ev.evidence_id, evidence_kind=getattr(ev, "evidence_kind", "disk"))
            items.append(
                {
                    "id": ev.evidence_id,
                    "evidence_id": ev.evidence_id,
                    "case_id": getattr(ev, "case_id", "case01"),
                    "evidence_type": "memory_dump" if getattr(ev, "evidence_kind", "disk") == "memory" else "disk_image",
                    "filename": ev.filename,
                    "artifact_states": state,
                    "artifact_summary": self.catalog._state_lists(state, "memory_dump" if getattr(ev, "evidence_kind", "disk") == "memory" else "disk_image"),
                    "capabilities": [],
                }
            )
        engine_available = None
        engine_version = None
        try:
            engine = self.services.memory.engine.probe_engine()
            engine_available = bool(engine.available)
            engine_version = engine.version
        except Exception:
            engine_available = None

        readiness_items: list[dict[str, Any]] = []
        subsystem_totals: dict[str, dict[str, int]] = {}
        for item in items:
            states = item.get("artifact_states") or {}
            etype = item.get("evidence_type")
            available: list[str] = []
            analyzed: list[str] = []
            blocking: list[str] = []
            next_actions: list[str] = []
            for name, raw in states.items():
                if not isinstance(raw, dict) or not raw.get("applicable", True):
                    continue
                st = normalize_status(raw.get("raw_status") or raw.get("status"))
                bucket = subsystem_totals.setdefault(
                    name, {"completed": 0, "partial": 0, "running": 0, "failed": 0, "not_started": 0}
                )
                if st in bucket:
                    bucket[st] += 1
                if st == "completed":
                    available.append(name)
                    analyzed.append(name)
                elif st == "partial":
                    available.append(name)
                    analyzed.append(name)
                    blocking.append(f"{name}: partial results")
                elif st in {"running", "queued"}:
                    blocking.append(f"{name}: {st}")
                elif st == "failed":
                    blocking.append(f"{name}: failed")
                else:
                    next_actions.append(self._start_action(name, item))
            if etype == "memory_dump" and engine_available is False:
                blocking.append("memory: Volatility 3 engine unavailable")
            analysis_supported = None
            blocked_reason = None
            if etype == "memory_dump":
                record = next((r for r in scope["memory_records"] if r.evidence_id==item.get("evidence_id")),None)
                if record is not None:
                    image = self.services.memory._image_info(record)
                    analysis_supported = image.os_hint != "linux" and image.supported
                    blocked_reason = "linux memory execution not verified" if image.os_hint=="linux" else None
                    if blocked_reason:
                        blocking=[x for x in blocking if not x.startswith("memory:")]
                        blocking.append(blocked_reason)
                        next_actions=[x for x in next_actions if x!="memory_start_analysis"]
                        available=[x for x in available if x!="memory"]
                        analyzed=[x for x in analyzed if x!="memory"]
            if etype == "pcap" and "pcap" in states:
                st = normalize_status((states.get("pcap") or {}).get("status"))
                if st != "completed":
                    next_actions.append("pcap_summary")
            status = "ready"
            if any("failed" in b for b in blocking):
                status = "needs_attention"
            if not available and etype in {"disk_image", "memory_dump"}:
                status = "not_ready"
            elif blocking and not available:
                status = "not_ready"
            elif blocking:
                status = "partial"
            readiness_items.append(
                {
                    "id": item.get("id"),
                    "evidence_id": item.get("evidence_id"),
                    "case_id": item.get("case_id"),
                    "evidence_type": etype,
                    "analysis_supported":analysis_supported,"analysis_blocked_reason":blocked_reason,
                    "filename": item.get("filename"),
                    "status": status,
                    "ready_subsystems": list(dict.fromkeys(available)),
                    "analyzed_subsystems": list(dict.fromkeys(analyzed)),
                    "blocking_issues": list(dict.fromkeys(blocking)),
                    "next_actions": list(dict.fromkeys(a for a in next_actions if a)),
                }
            )
        overall = "ready"
        if not readiness_items:
            overall = "no_evidence"
        elif all(i["status"] == "not_ready" for i in readiness_items):
            overall = "not_ready"
        elif any(i["status"] != "ready" for i in readiness_items):
            overall = "partial"
        next_actions = sorted(
            {a for item in readiness_items for a in item["next_actions"]}
        )
        warnings: list[str] = []
        if engine_available is False:
            warnings.append("Volatility 3 engine is unavailable; memory analysis cannot start.")
        pcap_files = self._case_pcap_files(scope["case_ids"] if scope["include_case_files"] else [])
        if pcap_files:
            for cap in pcap_files:
                st = (self.catalog._pcap_state(cap["path"]) or {}).get("status")
                if st == "not_indexed":
                    warnings.append(f"PCAP case file {cap['name']} has no derived PCAP index yet.")
                    next_actions.append("pcap_summary")
        data = {
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "case_ids": scope["case_ids"],
                "evidence_count": len(scope["evidence_ids"]),
                "case_file_count": len(scope["case_files"]),
                "pcap_case_file_count": len(pcap_files),
            },
            "source_scope":scope_summary(scope),
            "event_log_coverage": {
                "case_files_total":sum(str(f.get("name") or "").lower().endswith(".evtx") for f in scope["case_files"]),
                "case_files_indexed":sum(bool(l.get("item_id")) and l["status"] in ("ready","partial") for l in scope["evtx_logs"]),
                "case_files_partial":sum(bool(l.get("item_id")) and l["status"]=="partial" for l in scope["evtx_logs"]),
                "registered_evidence_indexed_logs":sum(bool(l.get("evidence_id")) and l["status"] in ("ready","partial") for l in scope["evtx_logs"]),
                "note":"Counts are logs, distinct from subsystem_totals which count evidence items."},
            "case_attachment_evtx_coverage":attachment_evtx_coverage(scope),
            "coverage_semantics":{
                "not_indexed":"No usable index recorded; this does not assert parser availability or a clean source.",
                "unsupported":"Execution is explicitly unsupported or unverified; retrying indexing does not enable it.",
                "partial":"Coverage or results may be incomplete; review warnings and source details."},
            "overall_status": overall,
            "memory_engine": {"available": engine_available, "version": engine_version},
            "items": readiness_items,
            "subsystem_totals": subsystem_totals,
            "pcap_case_files": [
                {
                    "case_id": f["case_id"],
                    "item_id": f["item_id"],
                    "name": f["name"],
                    "state": self.catalog._pcap_state(f["path"]),
                }
                for f in pcap_files
            ],
        }
        return envelope(
            status="ok",
            data=data,
            summary=(
                f"Investigation readiness: {overall}; "
                f"{len(readiness_items)} evidence item(s), "
                f"{sum(1 for i in readiness_items if i['status'] == 'ready')} ready."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="complete" if overall in {"ready"} else "partial",
            warnings=list(dict.fromkeys(warnings)),
            provenance={"sources": ["registry.json", "filesystem/artifact SQLite state"]},
            next_actions=sorted(set(next_actions)),
            compact=compact,
            fields=fields,
        )

    @staticmethod
    def _start_action(subsystem: str, item: dict[str, Any]) -> str | None:
        return {
            "filesystem": "filesystem_index_start",
            "registry": "registry_index_start",
            "event_logs": "evtx_index_start",
            "browser_artifacts": "browser_index_start",
            "shellbags": "shellbags_index_start",
            "triage": "start_file_triage",
            "timeline": "start_timeline_index",
            "memory": "memory_start_analysis",
            "pcap": "pcap_summary",
        }.get(subsystem)

    # ------------------------------------------------------------------ system profile
    def system_profile(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        top_n: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        ev_ids = scope["evidence_ids"]
        ev_clause, ev_params = in_clause(ev_ids)
        sources_used: list[str] = []
        limitations: list[str] = []
        warnings: list[str] = []

        os_info: dict[str, Any] = {
            "name": None,
            "version": None,
            "kernel_build": None,
            "kernel_version": None,
            "architecture": None,
            "source": None,
        }
        hostnames: dict[str, list[str]] = {}
        users: dict[str, dict[str, Any]] = {}
        apps: dict[str, dict[str, Any]] = {}
        network_observations: dict[str, dict[str, Any]] = {}
        system_times: list[dict[str, Any]] = []

        # Memory-derived OS/kernel data from latest completed/partial job.
        for eid in self._memory_evidence_ids(scope):
            try:
                overview = self.services.memory.overview(eid)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"memory overview unavailable for {eid}: {exc}")
                continue
            os_meta = overview.get("os") or {}
            if os_meta.get("os_detection_claimed"):
                os_info.update(
                    {
                        "name": os_meta.get("os_candidate"),
                        "kernel_build": os_meta.get("kernel_build"),
                        "kernel_version": os_meta.get("kernel_version"),
                        "architecture": os_meta.get("architecture"),
                        "source": "memory.windows.info",
                    }
                )
                sources_used.append("memory@windows.info")
            else:
                limitations.append(
                    f"OS not determined from memory evidence {eid}: no successful windows.info rows."
                )
            # SystemTime / hostname if present in effective windows.info records.
            con = ro_connect(self.settings.memory_database())
            try:
                effective = self.services.memory.effective_analysis(eid)
                info_exec_ids = [
                    item["execution_id"]
                    for item in (effective.get("executions") or [])
                    if item.get("plugin_id") == "windows.info"
                ]
                if con and info_exec_ids:
                    exec_clause, exec_params = in_clause(info_exec_ids)
                    rows = fetch_all(
                        con,
                        "SELECT data_json FROM memory_records WHERE evidence_id=? "
                        f"AND execution_id IN {exec_clause} AND plugin_id='windows.info' LIMIT 100",
                        (eid, *exec_params),
                    )
                    for row in rows:
                        data = json_loads(row.get("data_json"), {}) or {}
                        var = str(data.get("Variable") or data.get("variable") or "").strip()
                        val = data.get("Value") or data.get("value")
                        if var.lower() in {"systemtime", "system time"} and val:
                            system_times.append(
                                {"label": "memory_system_time", "timestamp": parse_utc(val) or str(val), "source": f"memory:{eid}"}
                            )
                        if var.lower() in {
                            "hostname",
                            "computer name",
                            "computername",
                            "machine name",
                            "machinename",
                        } and val:
                            hostnames.setdefault(str(val), []).append(f"memory:{eid}")
            finally:
                if con:
                    con.close()

        # EVTX: hostnames, SIDs, account names.
        con = ro_connect(self.settings.evtx_database())
        if con:
            try:
                if scope["evtx_log_ids"]:
                    for row in fetch_all(
                        con,
                        f"SELECT DISTINCT computer FROM evtx_events e JOIN evtx_logs l ON l.log_id=e.log_id "
                        f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND computer IS NOT NULL AND computer != '' LIMIT 20",
                        in_clause(scope['evtx_log_ids'])[1],
                    ):
                        hostnames.setdefault(str(row["computer"]), []).append("event_logs")
                    for row in fetch_all(
                        con,
                        f"SELECT DISTINCT user_sid FROM evtx_events e JOIN evtx_logs l ON l.log_id=e.log_id "
                        f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND user_sid IS NOT NULL AND user_sid != '' LIMIT 200",
                        in_clause(scope['evtx_log_ids'])[1],
                    ):
                        sid = str(row["user_sid"])
                        users.setdefault(
                            f"sid:{sid}",
                            {"identifier": sid, "kind": "sid", "sources": [], "display_name": None},
                        )["sources"].append("event_logs")
                    # Extract common account fields from a bounded sample.
                    for row in fetch_all(
                        con,
                        f"SELECT e.event_data_json FROM evtx_events e JOIN evtx_logs l ON l.log_id=e.log_id "
                        f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND e.event_data_json IS NOT NULL "
                        f"AND (e.event_data_json LIKE '%UserName%' OR e.event_data_json LIKE '%AccountName%' OR e.event_data_json LIKE '%\"User\"%') LIMIT 2000",
                        in_clause(scope['evtx_log_ids'])[1],
                    ):
                        data = json_loads(row.get("event_data_json"), {}) or {}
                        if isinstance(data, dict):
                            for key, val in data.items():
                                if key in {
                                    "SubjectUserName",
                                    "TargetUserName",
                                    "UserName",
                                    "AccountName",
                                    "User",
                                } and val and str(val) not in {"-", "SYSTEM"}:
                                    name = str(val)
                                    entry = users.setdefault(
                                        f"user:{name.casefold()}",
                                        {"identifier": name, "kind": "username", "sources": [], "display_name": name},
                                    )
                                    entry["sources"].append("event_logs")
                    sources_used.append("event_logs")
            finally:
                con.close()

        # Browser profiles / users.
        con = ro_connect(self.settings.browser_database())
        if con:
            try:
                if ev_ids:
                    for table, col in (
                        ("browser_visits", "visit_time"),
                        ("browser_downloads", "start_time"),
                        ("browser_cache", "accessed_time"),
                    ):
                        rows = fetch_all(
                            con,
                            f"SELECT DISTINCT v.user AS user FROM {table} v "
                            f"JOIN browser_artifacts a ON a.artifact_id=v.artifact_id "
                            f"WHERE a.evidence_id IN {ev_clause} AND v.user IS NOT NULL AND v.user != '' LIMIT 100",
                            ev_params,
                        )
                        for row in rows:
                            name = str(row["user"])
                            entry = users.setdefault(
                                f"user:{name.casefold()}",
                                {"identifier": name, "kind": "username", "sources": [], "display_name": name},
                            )
                            entry["sources"].append("browser_artifacts")
                    sources_used.append("browser_artifacts")
            finally:
                con.close()

        # ShellBags SIDs and registry hive owners.
        con = ro_connect(self.settings.shellbag_database())
        if con:
            try:
                if ev_ids:
                    for row in fetch_all(
                        con,
                        f"SELECT DISTINCT user_sid FROM shellbag_nodes WHERE evidence_id IN {ev_clause} "
                        "AND user_sid IS NOT NULL AND user_sid != '' LIMIT 100",
                        ev_params,
                    ):
                        sid = str(row["user_sid"])
                        users.setdefault(
                            f"sid:{sid}",
                            {"identifier": sid, "kind": "sid", "sources": [], "display_name": None},
                        )["sources"].append("shellbags")
                    sources_used.append("shellbags")
            finally:
                con.close()
        con = ro_connect(self.settings.registry_database())
        if con:
            try:
                if ev_ids:
                    for row in fetch_all(
                        con,
                        f"SELECT DISTINCT owner FROM registry_hives WHERE evidence_id IN {ev_clause} "
                        "AND owner IS NOT NULL AND owner != '' LIMIT 100",
                        ev_params,
                    ):
                        name = str(row["owner"])
                        entry = users.setdefault(
                            f"user:{name.casefold()}",
                            {"identifier": name, "kind": "username", "sources": [], "display_name": name},
                        )
                        entry["sources"].append("registry_hives")
                    sources_used.append("registry_hives")
                    # Installed applications from Amcache (bounded).
                    for row in fetch_all(
                        con,
                        f"SELECT a.program_name,a.executable_name,a.publisher,a.product_version,a.hive_id "
                        f"FROM registry_amcache a JOIN registry_hives h ON h.hive_id=a.hive_id "
                        f"WHERE h.evidence_id IN {ev_clause} AND a.program_name IS NOT NULL "
                        "AND a.program_name != '' LIMIT ?",
                        (*ev_params, max(1, min(500, top_n * 5))),
                    ):
                        name = str(row["program_name"])
                        app = apps.setdefault(
                            name.casefold(),
                            {
                                "name": name,
                                "version": row.get("product_version"),
                                "publisher": row.get("publisher"),
                                "executable": row.get("executable_name"),
                                "source": "registry_amcache",
                            },
                        )
                        if not app.get("version"):
                            app["version"] = row.get("product_version")
                        if not app.get("publisher"):
                            app["publisher"] = row.get("publisher")
                    if apps:
                        sources_used.append("registry_amcache")
            finally:
                con.close()

        # Memory network observations from effective netscan executions.
        for eid in self._memory_evidence_ids(scope):
            con = ro_connect(self.settings.memory_database())
            if not con:
                continue
            try:
                effective = self.services.memory.effective_analysis(eid)
                netscan_exec_ids = [
                    item["execution_id"]
                    for item in (effective.get("executions") or [])
                    if item.get("plugin_id") == "windows.netscan"
                ]
                if netscan_exec_ids:
                    exec_clause, exec_params = in_clause(netscan_exec_ids)
                    rows = fetch_all(
                        con,
                        "SELECT local_addr, foreign_addr, proto FROM memory_network "
                        f"WHERE evidence_id=? AND execution_id IN {exec_clause} LIMIT 2000",
                        (eid, *exec_params),
                    )
                    for row in rows:
                        for addr, direction in ((row.get("local_addr"), "local"), (row.get("foreign_addr"), "remote")):
                            if addr and addr not in {"0.0.0.0", "::", "*"}:
                                entry = network_observations.setdefault(
                                    str(addr), {"address": str(addr), "sources": [], "directions": []}
                                )
                                entry["sources"].append("memory.windows.netscan")
                                if direction not in entry["directions"]:
                                    entry["directions"].append(direction)
                        sources_used.append("memory.windows.netscan") if row else None
            finally:
                con.close()

        # PCAP hosts (existing derived index only, no scan).
        for cap in self._case_pcap_files(scope["case_ids"] if scope["include_case_files"] else []):
            con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
            if not con:
                continue
            try:
                rows = fetch_all(
                    con,
                    "SELECT address FROM hosts WHERE path=? LIMIT 500",
                    (str(cap["path"]),),
                )
                for row in rows:
                    addr = str(row.get("address") or "")
                    if not addr:
                        continue
                    entry = network_observations.setdefault(
                        addr, {"address": addr, "sources": [], "directions": []}
                    )
                    entry["sources"].append("pcap.hosts")
                if rows:
                    sources_used.append("pcap.hosts")
            finally:
                con.close()

        # Evidence timestamps + timeline range.
        for ev in scope["evidence_records"]:
            system_times.append(
                {
                    "label": "evidence_registered",
                    "timestamp": parse_utc(ev.registered_at) or ev.registered_at,
                    "source": f"evidence:{ev.evidence_id}",
                }
            )
            if ev.source_mtime_iso:
                system_times.append(
                    {
                        "label": "evidence_source_mtime",
                        "timestamp": parse_utc(ev.source_mtime_iso) or ev.source_mtime_iso,
                        "source": f"evidence:{ev.evidence_id}",
                    }
                )
        for ev in scope["evidence_records"]:
            try:
                timeline_status = self.services.investigation.status(ev.evidence_id)
                if timeline_status.get("state") in {"ready", "partial"}:
                    con = ro_connect(self.settings.var_dir / "cases" / "timeline.db")
                    if con:
                        try:
                            row = fetch_one(
                                con,
                                "SELECT MIN(occurred_at_utc) AS first_at, MAX(occurred_at_utc) AS last_at, COUNT(*) AS n "
                                "FROM timeline_events WHERE evidence_id=?",
                                (ev.evidence_id,),
                            )
                            if row and row.get("first_at"):
                                system_times.append(
                                    {"label": "timeline_first_event", "timestamp": row["first_at"], "source": "timeline"}
                                )
                                system_times.append(
                                    {"label": "timeline_last_event", "timestamp": row["last_at"], "source": "timeline"}
                                )
                                sources_used.append("timeline")
                        finally:
                            con.close()
            except Exception:
                pass

        hostname_value = None
        if len(hostnames) == 1:
            hostname_value = {"value": next(iter(hostnames)), "sources": sorted(set(next(iter(hostnames.values()))))}
        elif len(hostnames) > 1:
            limitations.append(
                "Multiple host names were observed across the selected evidence; no single hostname was inferred."
            )
        if hostname_value is None:
            limitations.append("Hostname not determined from available indexed evidence.")
        if os_info["name"] is None:
            limitations.append("Operating system not determined from available indexed evidence.")
        if not users:
            limitations.append("User accounts/SIDs not determined from available indexed evidence.")
        if not apps:
            limitations.append("Installed applications not determined (Amcache data not indexed or empty).")
        if not network_observations:
            limitations.append("No network addresses/interfaces found in indexed memory or PCAP data.")
            limitations.append("Network interface names are not reliably present in the current evidence schemas.")

        normalized_users = []
        for entry in users.values():
            normalized_users.append(
                {
                    "identifier": entry["identifier"],
                    "kind": entry["kind"],
                    "display_name": entry.get("display_name"),
                    "sources": sorted(set(entry["sources"])),
                }
            )
        normalized_users.sort(key=lambda x: x["identifier"])
        data = {
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "evidence_ids": ev_ids,
                "case_ids": scope["case_ids"],
            },
            "os": os_info,
            "hostname": hostname_value,
            "observed_hostnames": [
                {"name": name, "sources": sorted(set(src))} for name, src in sorted(hostnames.items())
            ],
            "user_accounts": normalized_users[:200],
            "network_interfaces": [],
            "observed_network_addresses": sorted(
                network_observations.values(), key=lambda x: x["address"]
            )[:200],
            "system_timestamps": sorted(
                system_times, key=lambda x: x.get("timestamp") or ""
            )[-100:],
            "evidence_sources": [
                {
                    "id": item["id"],
                    "evidence_type": item["evidence_type"],
                    "case_id": item["case_id"],
                    "filename": item["filename"],
                    "size": item.get("size"),
                    "sha256": item.get("sha256"),
                    "status": item.get("status"),
                }
                for item in self.catalog.evidence_list(
                    case_id=case_id, include_case_files=not compact, page=1, page_size=500
                )["data"]["items"]
                if not evidence_id or item.get("evidence_id") == evidence_id
            ],
            "installed_applications": sorted(
                apps.values(), key=lambda x: str(x["name"]).casefold()
            )[: max(1, top_n)],
            "sources_used": sorted(set(sources_used)),
            "limitations": list(dict.fromkeys(limitations)),
        }
        data["source_scope"]=scope_summary(scope)
        if compact:
            budget=max(1,min(top_n,20))
            samples={}
            for key in ("observed_hostnames","user_accounts","observed_network_addresses","system_timestamps","installed_applications","evidence_sources"):
                values=data[key];data[key]=values[:budget]
                samples[key]={"total_observed":len(values),"returned":len(data[key]),"has_more":len(values)>budget}
            data["sections"]=samples
            data["detail_actions"]=[{"tool":"system_profile","arguments":{"evidence_id":r.evidence_id,"compact":False,"top_n":10}} for r in scope["evidence_records"][:20]]
        return envelope(
            status="ok" if os_info["name"] or normalized_users or apps else "partial",
            data=data,
            summary=(
                f"System profile: OS {os_info['name'] or 'unknown'}, "
                f"{len(normalized_users)} user identifier(s), "
                f"{len(apps)} application(s), "
                f"{len(network_observations)} network address(es)."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="partial" if (os_info["name"] is None or not apps) else "complete",
            warnings=list(dict.fromkeys(warnings)),
            provenance={
                "sources": sorted(set(sources_used)),
                "time_basis": "UTC timestamps; raw timestamps preserved where available",
                "inference_policy": "Only explicit indexed fields; missing values are reported as unknown.",
            },
            next_actions=["user_activity_summary", "investigation_findings", "investigation_timeline"],
            compact=compact,
            fields=fields,
        )

    # ------------------------------------------------------------------ user activity
    def user_activity_summary(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        user: str | None = None,
        top_n: int = 10,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        ev_ids = scope["evidence_ids"]
        ev_clause, ev_params = in_clause(ev_ids)
        top_n = max(1, min(100, int(top_n or 10)))
        activity: dict[str, dict[str, Any]] = {}
        sources: set[str] = set()
        warnings: list[str] = []

        def add_user(identifier: str, source: str, kind: str = "username", **extra: Any) -> dict[str, Any]:
            key = f"{kind}:{identifier.casefold()}"
            entry = activity.setdefault(
                key,
                {
                    "identifier": identifier,
                    "kind": kind,
                    "sources": [],
                    "browser_visits": 0,
                    "browser_downloads": 0,
                    "browser_cache_records": 0,
                    "event_count": 0,
                    "shellbag_nodes": 0,
                    "domains": {},
                    "top_executables": [],
                },
            )
            if source not in entry["sources"]:
                entry["sources"].append(source)
            for k, v in extra.items():
                if isinstance(v, dict) and isinstance(entry.get(k), dict):
                    entry[k].update(v)
                elif isinstance(v, list):
                    entry[k].extend(v)
                elif isinstance(v, int):
                    entry[k] = int(entry.get(k) or 0) + v
                elif v is not None and entry.get(k) is None:
                    entry[k] = v
            return entry

        con = ro_connect(self.settings.browser_database())
        if con:
            try:
                if ev_ids:
                    for table, counter, time_col in (
                        ("browser_visits", "browser_visits", "visit_time"),
                        ("browser_downloads", "browser_downloads", "start_time"),
                        ("browser_cache", "browser_cache_records", "accessed_time"),
                    ):
                        rows = fetch_all(
                            con,
                            f"SELECT LOWER(v.user) AS user_key, v.user AS user_name, COUNT(*) AS n, "
                            f"MIN(v.{time_col}) AS first_at, MAX(v.{time_col}) AS last_at "
                            f"FROM {table} v JOIN browser_artifacts a ON a.artifact_id=v.artifact_id "
                            f"WHERE a.evidence_id IN {ev_clause} AND v.user IS NOT NULL AND v.user != '' "
                            "GROUP BY LOWER(v.user) LIMIT 200",
                            ev_params,
                        )
                        for row in rows:
                            if not row.get("user_name"):
                                continue
                            if user and user.casefold() not in str(row["user_name"]).casefold():
                                continue
                            add_user(
                                str(row["user_name"]),
                                "browser_artifacts",
                                **{
                                    counter: int(row["n"] or 0),
                                    "first_seen": row.get("first_at"),
                                    "last_seen": row.get("last_at"),
                                },
                            )
                    # Top domains and executable downloads per user (bounded).
                    for row in fetch_all(
                        con,
                        f"SELECT v.user AS user_name, d.domain AS domain, COUNT(*) AS n "
                        f"FROM browser_visits v JOIN browser_artifacts a ON a.artifact_id=v.artifact_id "
                        f"JOIN browser_downloads d ON d.artifact_id=a.artifact_id AND d.user=v.user "
                        f"WHERE a.evidence_id IN {ev_clause} AND d.domain IS NOT NULL AND d.domain != '' "
                        "GROUP BY v.user, d.domain ORDER BY n DESC LIMIT 100",
                        ev_params,
                    ):
                        if not row.get("user_name") or (user and user.casefold() not in str(row["user_name"]).casefold()):
                            continue
                        entry = add_user(str(row["user_name"]), "browser_artifacts")
                        entry["domains"][str(row["domain"])] = int(row["n"] or 0)
                    sources.add("browser_artifacts")
            finally:
                con.close()

        con = ro_connect(self.settings.evtx_database())
        if con:
            try:
                if scope["evtx_log_ids"]:
                    rows = fetch_all(
                        con,
                        f"SELECT e.user_sid AS sid, COUNT(*) AS n, MIN(e.timestamp_utc) AS first_at, MAX(e.timestamp_utc) AS last_at "
                        f"FROM evtx_events e JOIN evtx_logs l ON l.log_id=e.log_id "
                        f"WHERE l.log_id IN {in_clause(scope['evtx_log_ids'])[0]} AND e.user_sid IS NOT NULL AND e.user_sid != '' "
                        "GROUP BY e.user_sid LIMIT 200",
                        in_clause(scope['evtx_log_ids'])[1],
                    )
                    for row in rows:
                        sid = str(row["sid"])
                        if user and user.casefold() not in sid.casefold():
                            continue
                        add_user(
                            sid,
                            "event_logs",
                            kind="sid",
                            event_count=int(row["n"] or 0),
                            first_seen=row.get("first_at"),
                            last_seen=row.get("last_at"),
                        )
                    accounts=fetch_all(con,
                        f"SELECT j.value AS account, COUNT(DISTINCT e.id) AS n, MIN(e.timestamp_utc) AS first_at, MAX(e.timestamp_utc) AS last_at "
                        f"FROM evtx_events e JOIN json_each(CASE WHEN json_valid(e.event_data_json) THEN e.event_data_json ELSE '{{}}' END) j "
                        f"WHERE e.log_id IN {in_clause(scope['evtx_log_ids'])[0]} "
                        "AND lower(j.key) IN ('subjectusername','targetusername','username','accountname','user','samaccountname') "
                        "AND j.type='text' AND j.value NOT IN ('','-') GROUP BY lower(j.value) ORDER BY n DESC LIMIT 200",
                        in_clause(scope['evtx_log_ids'])[1])
                    for account in accounts:
                        name=str(account["account"])
                        if user and user.casefold() not in name.casefold():continue
                        add_user(name,"event_logs",kind="username",event_count=int(account["n"]),
                            first_seen=account["first_at"],last_seen=account["last_at"])
                    sources.add("event_logs")
            finally:
                con.close()

        con = ro_connect(self.settings.shellbag_database())
        if con:
            try:
                if ev_ids:
                    rows = fetch_all(
                        con,
                        f"SELECT user_sid AS sid, COUNT(*) AS n, MAX(key_last_write_utc) AS last_at "
                        f"FROM shellbag_nodes WHERE evidence_id IN {ev_clause} AND user_sid IS NOT NULL AND user_sid != '' "
                        "GROUP BY user_sid LIMIT 200",
                        ev_params,
                    )
                    for row in rows:
                        sid = str(row["sid"])
                        if user and user.casefold() not in sid.casefold():
                            continue
                        add_user(
                            sid,
                            "shellbags",
                            kind="sid",
                            shellbag_nodes=int(row["n"] or 0),
                            last_seen=row.get("last_at"),
                        )
                    sources.add("shellbags")
            finally:
                con.close()

        items = []
        for entry in activity.values():
            entry["domains"] = dict(
                sorted(entry.get("domains", {}).items(), key=lambda kv: -kv[1])[:top_n]
            )
            items.append(entry)
        items.sort(
            key=lambda x: -(
                x.get("browser_visits", 0)
                + x.get("browser_downloads", 0)
                + x.get("event_count", 0)
                + x.get("shellbag_nodes", 0)
            )
        )
        items = items[:top_n]
        return envelope(
            status="ok" if items else "partial",
            data={"items": items, "filter_user": user, "sources_searched": sorted(sources)},
            summary=(
                f"{len(items)} user identifier(s) observed in indexed browser/EVTX/ShellBags data."
                if items
                else "No user activity identifiers found in indexed data; run relevant index/analysis first."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="complete" if items else "unknown",
            warnings=list(dict.fromkeys(warnings)),
            provenance={"sources": sorted(sources), "read_only": True},
            next_actions=["investigation_findings", "system_profile", "search_all_artifacts"],
            compact=compact,
            fields=fields,
        )

    # ------------------------------------------------------------------ memory triage summary
    def memory_triage_summary(
        self,
        *,
        evidence_id: str | None = None,
        case_id: str | None = None,
        job_id: str | None = None,
        top_n: int = 10,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        memory_ids = self._memory_evidence_ids(scope)
        top_n = max(1, min(100, int(top_n or 10)))
        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        next_actions: list[str] = []
        for eid in memory_ids:
            try:
                overview = self.services.memory.overview(eid, job_id=job_id if evidence_id else None)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"memory overview unavailable for {eid}: {exc}")
                continue
            status = overview.get("analysis_status")
            latest_job = overview.get("job") or {}
            state = self.catalog.artifact_state(eid, evidence_kind="memory").get("memory") or {}
            item: dict[str, Any] = {
                "evidence_id": eid,
                "analysis_status": status,
                "job_id": latest_job.get("job_id"),
                "os": overview.get("os") or {},
                "engine": {
                    k: (overview.get("memory") or {}).get("engine", {}).get(k)
                    for k in ("available", "version", "version_supported", "error")
                },
                "symbols": {
                    k: (overview.get("memory") or {}).get("symbols", {}).get(k)
                    for k in ("offline", "auto_download_enabled", "file_count", "warning", "auto_download_note")
                },
                "counts": overview.get("counts") or {},
                "warnings": list(overview.get("warnings") or []),
                "limitations": list(overview.get("limitations") or []),
            }
            capability=overview.get("memory") or {}
            item["analysis_supported"]=capability.get("analysis_supported")
            item["analysis_blocked_reason"]=capability.get("analysis_blocked_reason")
            if status in {"completed", "partial"}:
                job_ref = job_id if evidence_id == eid else None
                effective = self.services.memory.effective_analysis(
                    eid, job_id=job_ref
                )
                item["effective_analysis"] = {
                    "scope": effective.get("scope"),
                    "analysis_status": effective.get("analysis_status"),
                    "effective_job_ids": effective.get("effective_job_ids") or [],
                    "effective_execution_ids": effective.get("effective_execution_ids") or [],
                    "plugin_coverage": effective.get("plugin_coverage") or {},
                }
                try:
                    procs = self.services.memory.list_processes(
                        eid, job_id=job_ref, page=1, page_size=1
                    )
                    item["process_count"] = procs.get("total", 0)
                except Exception:
                    item["process_count"] = None
                try:
                    tree = self.services.memory.process_tree(eid, job_id=job_ref)
                    item["tree_roots"] = len(tree.get("roots") or [])
                    item["tree_nodes"] = tree.get("node_count", 0)
                    item["tree_source_plugin"] = tree.get("source_plugin")
                    item["tree_warnings"] = list(tree.get("warnings") or [])[:10]
                except Exception:
                    item["tree_roots"] = None
                try:
                    net = self.services.memory.network_connections(
                        eid, job_id=job_ref, page=1, page_size=top_n
                    )
                    item["network_total"] = net.get("total", 0)
                    item["top_network_connections"] = net.get("items", [])[:top_n]
                except Exception:
                    item["network_total"] = None
                    item["top_network_connections"] = []
                try:
                    findings = self.services.memory.list_findings(
                        eid, job_id=job_ref, page=1, page_size=top_n
                    )
                    item["findings_total"] = findings.get("total", 0)
                    item["findings_by_severity"] = findings.get("counts_by_severity") or {}
                    item["findings"] = [
                        {
                            "finding_id": f.get("finding_id"),
                            "severity": f.get("severity"),
                            "category": f.get("category"),
                            "title": f.get("title"),
                            "classification": f.get("classification"),
                            "confidence": f.get("confidence"),
                            "limitations": f.get("limitations"),
                        }
                        for f in (findings.get("items") or [])[:top_n]
                    ]
                except Exception:
                    item["findings_total"] = None
                item["interpretation_limits"] = [
                    "Memory findings are heuristic observations, not confirmed malware verdicts.",
                    "PID reuse and PPID-only links can be ambiguous; process_key uses PID+offset where available.",
                ]
            else:
                next_actions.append("memory_start_analysis")
                if state.get("status") == "not_started":
                    warnings.append(f"Memory evidence {eid} has not been analyzed yet.")
                if latest_job.get("error_code") == "memory_missing_symbols":
                    next_actions.append("memory_inspect")
            items.append(item)
        if not memory_ids:
            warnings.append("No memory dump evidence found in the selected case/evidence scope.")
        if items and all(i.get("analysis_supported") is False for i in items):
            next_actions=[a for a in next_actions if a!="memory_start_analysis"]
            next_actions.extend(["memory_inspect","memory_list_plugins"])
        data = {
            "items": items,
            "scope": {"case_id": case_id, "evidence_id": evidence_id, "memory_evidence_ids": memory_ids},
        }
        return envelope(
            status="ok" if items else "partial",
            data=data,
            summary=(
                f"{len(items)} memory evidence item(s) summarized; "
                f"{sum(1 for i in items if (i.get('analysis_status') in {'completed','partial'}))} analyzed."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="complete" if items and all(i.get("analysis_status") in {"completed", "partial"} for i in items) else "partial",
            warnings=list(dict.fromkeys(warnings)),
            provenance={"sources": ["memory.db", "Volatility 3 stored results"], "read_only": True},
            next_actions=sorted(set(next_actions)) or ["memory_list_findings", "correlate_process"],
            compact=compact,
            fields=fields,
        )

    @staticmethod
    def _severity_counts(findings: list[dict[str, Any]]) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in findings:
            key = str(f.get("severity") or "unknown")
            out[key] = out.get(key, 0) + 1
        return out

    # ------------------------------------------------------------------ network activity
    def network_activity_summary(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        top_n: int = 10,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        top_n = max(1, min(100, int(top_n or 10)))
        sources: list[str] = []
        warnings: list[str] = []
        pcap_captures: list[dict[str, Any]] = []
        host_counts: dict[str, dict[str, Any]] = {}
        protocol_counts: dict[str, int] = {}
        domain_counts: dict[str, int] = {}
        tls_sni_counts: dict[str, int] = {}
        memory_network: dict[str, Any] = {}
        next_actions: list[str] = []

        # Memory netscan stored results from effective executions.
        for eid in self._memory_evidence_ids(scope):
            con = ro_connect(self.settings.memory_database())
            if not con:
                continue
            try:
                effective = self.services.memory.effective_analysis(eid)
                netscan_exec_ids = [
                    item["execution_id"]
                    for item in (effective.get("executions") or [])
                    if item.get("plugin_id") == "windows.netscan"
                ]
                if not netscan_exec_ids:
                    memory_network[eid] = {
                        "status": effective.get("analysis_status") or "not_analyzed",
                        "total": 0,
                        "top_remote": [],
                        "effective_job_ids": effective.get("effective_job_ids") or [],
                    }
                    if effective.get("analysis_status") in {"not_analyzed", None}:
                        next_actions.append("memory_start_analysis")
                    continue
                exec_clause, exec_params = in_clause(netscan_exec_ids)
                rows = fetch_all(
                    con,
                    "SELECT foreign_addr,foreign_port,proto,state,pid,owner,created FROM memory_network "
                    f"WHERE evidence_id=? AND execution_id IN {exec_clause} LIMIT 5000",
                    (eid, *exec_params),
                )
                remote: dict[str, int] = {}
                states: dict[str, int] = {}
                protos: dict[str, int] = {}
                for row in rows:
                    addr = row.get("foreign_addr") or "unknown"
                    if row.get("foreign_port"):
                        addr = f"{addr}:{row['foreign_port']}"
                    remote[addr] = remote.get(addr, 0) + 1
                    if row.get("state"):
                        states[str(row["state"])] = states.get(str(row["state"]), 0) + 1
                    if row.get("proto"):
                        protos[str(row["proto"])] = protos.get(str(row["proto"]), 0) + 1
                memory_network[eid] = {
                    "status": "completed",
                    "job_id": (effective.get("executions") or [{}])[0].get("job_id"),
                    "effective_job_ids": effective.get("effective_job_ids") or [],
                    "total": len(rows),
                    "protocols": protos,
                    "states": states,
                    "top_remote": [
                        {"endpoint": k, "connections": v}
                        for k, v in sorted(remote.items(), key=lambda kv: -kv[1])[:top_n]
                    ],
                }
                sources.append("memory.windows.netscan")
            finally:
                con.close()

        # PCAP case files: read existing derived index only.
        pcap_files = self._case_pcap_files(scope["case_ids"] if scope["include_case_files"] else [])
        if not pcap_files and case_id is None and evidence_id is None:
            pcap_files = self._case_pcap_files(scope["case_ids"] if scope["include_case_files"] else [])
        for cap in pcap_files:
            state = self.catalog._pcap_state(cap["path"])
            capture_entry = {
                "case_id": cap["case_id"],
                "item_id": cap["item_id"],
                "filename": cap["name"],
                "size": cap["size"],
                "sha256": cap["sha256"],
                "index_state": state,
            }
            if state.get("status") != "indexed":
                capture_entry["status"] = "not_indexed"
                warnings.append(f"PCAP {cap['name']} has not been indexed; run pcap_summary first.")
                next_actions.append("pcap_summary")
                pcap_captures.append(capture_entry)
                continue
            con = ro_connect(getattr(self.services.pcap, "database", self.settings.var_dir / "index" / "pcap.db"))
            if not con:
                pcap_captures.append(capture_entry)
                continue
            try:
                path = str(cap["path"])
                hosts = fetch_all(
                    con,
                    "SELECT address,packets,bytes,sent_packets,recv_packets,session_count FROM hosts WHERE path=? LIMIT 1000",
                    (path,),
                )
                for row in hosts:
                    addr = str(row.get("address") or "")
                    if not addr:
                        continue
                    entry = host_counts.setdefault(
                        addr, {"address": addr, "packets": 0, "bytes": 0, "sessions": 0, "sources": []}
                    )
                    entry["packets"] += int(row.get("packets") or 0)
                    entry["bytes"] += int(row.get("bytes") or 0)
                    entry["sessions"] += int(row.get("session_count") or 0)
                    entry["sources"].append(f"pcap:{cap['name']}")
                sessions = fetch_all(
                    con,
                    "SELECT protocol,tls_sni,count(*) AS n FROM sessions WHERE path=? GROUP BY protocol",
                    (path,),
                )
                for row in sessions:
                    proto = str(row.get("protocol") or "unknown")
                    protocol_counts[proto] = protocol_counts.get(proto, 0) + int(row.get("n") or 0)
                for row in fetch_all(
                    con,
                    "SELECT tls_sni,count(*) AS n FROM sessions WHERE path=? AND tls_sni IS NOT NULL AND tls_sni != '' GROUP BY tls_sni LIMIT 200",
                    (path,),
                ):
                    sni = str(row["tls_sni"])
                    tls_sni_counts[sni] = tls_sni_counts.get(sni, 0) + int(row.get("n") or 0)
                dns_rows = fetch_all(
                    con,
                    "SELECT qname,count(*) AS n FROM dns_records WHERE path=? AND qname IS NOT NULL AND qname != '' GROUP BY qname LIMIT 500",
                    (path,),
                )
                for row in dns_rows:
                    qname = str(row["qname"])
                    domain_counts[qname] = domain_counts.get(qname, 0) + int(row.get("n") or 0)
                capture_entry.update(
                    {
                        "status": "indexed",
                        "hosts": len(hosts),
                        "dns_queries": sum(domain_counts.values()),
                        "protocols": {
                            str(r.get("protocol") or "unknown"): int(r.get("n") or 0)
                            for r in sessions
                        },
                    }
                )
                pcap_captures.append(capture_entry)
                sources.append(f"pcap:{cap['name']}")
            finally:
                con.close()

        data = {
            "scope": {
                "case_id": case_id,
                "evidence_id": evidence_id,
                "evidence_ids": scope["evidence_ids"],
                "case_ids": scope["case_ids"],
            },
            "pcap_captures": pcap_captures,
            "memory_network": memory_network,
            "top_hosts": sorted(
                host_counts.values(), key=lambda x: (-x["bytes"], x["address"])
            )[:top_n],
            "protocol_counts": dict(sorted(protocol_counts.items(), key=lambda kv: -kv[1])[:top_n]),
            "top_dns_names": [
                {"name": k, "count": v}
                for k, v in sorted(domain_counts.items(), key=lambda kv: -kv[1])[:top_n]
            ],
            "top_tls_sni": [
                {"sni": k, "sessions": v}
                for k, v in sorted(tls_sni_counts.items(), key=lambda kv: -kv[1])[:top_n]
            ],
            "sources_used": sorted(set(sources)),
        }
        has_data = bool(pcap_captures or memory_network or host_counts)
        return envelope(
            status="ok" if has_data else "partial",
            data=data,
            summary=(
                f"{len(pcap_captures)} PCAP capture(s), {len(memory_network)} memory source(s), "
                f"{len(host_counts)} host(s) summarized."
                if has_data
                else "No indexed network activity found in the selected scope."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="partial" if warnings else "complete",
            warnings=list(dict.fromkeys(warnings)),
            provenance={"sources": sorted(set(sources)), "read_only": True},
            next_actions=sorted(set(next_actions)) or ["pcap_summary", "memory_network_connections"],
            compact=compact,
            fields=fields,
        )

    # ------------------------------------------------------------------ filesystem activity
    def filesystem_activity_summary(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        top_n: int = 10,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        top_n = max(1, min(100, int(top_n or 10)))
        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        next_actions: list[str] = []
        con = ro_connect(self.settings.index_database())
        try:
            for eid in self._disk_evidence_ids(scope):
                row = fetch_one(
                    con,
                    "SELECT * FROM evidence_indexes WHERE evidence_id=?",
                    (eid,),
                ) if con else None
                if not row:
                    items.append(
                        {
                            "evidence_id": eid,
                            "status": "not_indexed",
                            "message": "Filesystem index has not been built.",
                        }
                    )
                    next_actions.append("filesystem_index_start")
                    continue
                scan_id = row.get("scan_id")
                status = "stale" if row.get("stale") else row.get("status")
                if not scan_id or normalize_status(status) not in {"completed", "partial"}:
                    items.append(
                        {
                            "evidence_id": eid,
                            "status": status,
                            "scan_id": scan_id,
                            "entries_indexed": row.get("entries_indexed"),
                        }
                    )
                    next_actions.append("filesystem_index_start")
                    continue
                base_params = [eid, scan_id]
                counts = fetch_one(
                    con,
                    "SELECT COUNT(*) AS total, "
                    "SUM(CASE WHEN entry_type='file' THEN 1 ELSE 0 END) AS files, "
                    "SUM(CASE WHEN entry_type='directory' THEN 1 ELSE 0 END) AS directories, "
                    "SUM(CASE WHEN deleted=1 THEN 1 ELSE 0 END) AS deleted, "
                    "SUM(CASE WHEN allocated=1 THEN 1 ELSE 0 END) AS allocated, "
                    "MIN(modified_time) AS first_modified, MAX(modified_time) AS last_modified "
                    "FROM filesystem_entries WHERE evidence_id=? AND scan_id=?",
                    base_params,
                ) or {}
                extensions = fetch_all(
                    con,
                    "SELECT extension, COUNT(*) AS n FROM filesystem_entries "
                    "WHERE evidence_id=? AND scan_id=? AND entry_type='file' AND extension != '' "
                    "GROUP BY extension ORDER BY n DESC LIMIT ?",
                    (*base_params, top_n),
                )
                recent = fetch_all(
                    con,
                    "SELECT id,basename,full_path,modified_time,size,deleted,allocated "
                    "FROM filesystem_entries WHERE evidence_id=? AND scan_id=? AND entry_type='file' "
                    "AND modified_time IS NOT NULL AND modified_time != '' "
                    "ORDER BY modified_time DESC LIMIT ?",
                    (*base_params, top_n),
                )
                deleted_recent = fetch_all(
                    con,
                    "SELECT id,basename,full_path,modified_time,size FROM filesystem_entries "
                    "WHERE evidence_id=? AND scan_id=? AND deleted=1 ORDER BY modified_time DESC LIMIT ?",
                    (*base_params, top_n),
                )
                if status == "stale":
                    warnings.append(f"Filesystem index for {eid} is stale; counts may not match evidence.")
                items.append(
                    {
                        "evidence_id": eid,
                        "status": status,
                        "scan_id": scan_id,
                        "counts": {
                            "total": int(counts.get("total") or 0),
                            "files": int(counts.get("files") or 0),
                            "directories": int(counts.get("directories") or 0),
                            "deleted": int(counts.get("deleted") or 0),
                            "allocated": int(counts.get("allocated") or 0),
                        },
                        "first_modified": counts.get("first_modified"),
                        "last_modified": counts.get("last_modified"),
                        "top_extensions": [
                            {"extension": r.get("extension"), "count": int(r.get("n") or 0)}
                            for r in extensions
                        ],
                        "recent_modified_files": recent,
                        "recent_deleted_files": deleted_recent,
                    }
                )
        finally:
            if con:
                con.close()
        if not items:
            warnings.append("No disk evidence found in the selected scope.")
        return envelope(
            status="ok" if any(i.get("counts") for i in items) else "partial",
            data={
                "items": items,
                "scope": {"case_id": case_id, "evidence_id": evidence_id, "evidence_ids": scope["evidence_ids"]},
            },
            summary=f"{len(items)} filesystem index summary item(s).",
            case_id=case_id,
            evidence_id=evidence_id,
            completeness="complete" if items and all(i.get("counts") for i in items) else "partial",
            warnings=list(dict.fromkeys(warnings)),
            provenance={"sources": ["filesystem.db"], "read_only": True},
            next_actions=sorted(set(next_actions)) or ["search_all_artifacts", "start_timeline_index"],
            compact=compact,
            fields=fields,
        )

    # ------------------------------------------------------------------ investigation findings
    def investigation_findings(
        self,
        *,
        case_id: str | None = None,
        evidence_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        source: str | None = None,
        query: str | None = None,
        page: int = 1,
        page_size: int = 50,
        compact: bool = False,
        fields: list[str] | None = None,
    ) -> dict[str, Any]:
        scope = self._scope(case_id=case_id, evidence_id=evidence_id)
        ev_ids = scope["evidence_ids"]
        ev_clause, ev_params = in_clause(ev_ids)
        findings: list[dict[str, Any]] = []
        sources_used: list[str] = []
        warnings: list[str] = []

        # Memory findings from the shared evidence-centric effective result set.
        for eid in self._memory_evidence_ids(scope):
            try:
                effective = self.services.memory.effective_analysis(eid)
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"memory effective analysis unavailable for {eid}: {exc}")
                continue
            if effective.get("analysis_status") not in {"completed", "partial"}:
                continue
            try:
                result = self.services.memory.list_findings(
                    eid, page=1, page_size=500
                )
            except Exception as exc:  # noqa: BLE001
                warnings.append(f"memory findings unavailable for {eid}: {exc}")
                continue
            rows = result.get("items") or []
            for row in rows:
                supporting = row.get("supporting") or row.get("supporting_evidence") or []
                job_ids = row.get("job_ids") or (
                    [row.get("job_id")] if row.get("job_id") else []
                )
                findings.append(
                    {
                        "finding_id": row.get("finding_id"),
                        "category": row.get("category"),
                        "severity": str(row.get("severity") or "medium").lower(),
                        "confidence": row.get("confidence"),
                        "classification": row.get("classification"),
                        "title": row.get("title"),
                        "description": row.get("reason") or row.get("description"),
                        "supporting_evidence": supporting,
                        "related_records": supporting,
                        "matching_conditions": row.get("matching_conditions") or [],
                        "recommended_investigation_actions": row.get(
                            "recommended_investigation_actions"
                        )
                        or [],
                        "limitations": row.get("limitations")
                        or "Heuristic observation, not a malware verdict.",
                        "evidence_id": eid,
                        "case_id": next(
                            (
                                getattr(e, "case_id", "case01")
                                for e in scope["evidence_records"]
                                if e.evidence_id == eid
                            ),
                            None,
                        ),
                        "subsystem": "memory",
                        "source_plugin": row.get("source_plugin"),
                        "source_plugins": row.get("source_plugins")
                        or ([row.get("source_plugin")] if row.get("source_plugin") else []),
                        "job_id": row.get("job_id"),
                        "job_ids": job_ids,
                        "merged_across_jobs": bool(row.get("merged_across_jobs")),
                        "occurrence_count": row.get("occurrence_count") or 1,
                        "timestamp": row.get("created_at"),
                        "target_url": f"/evidence/{eid}",
                        "provenance": {
                            "database": "memory.db",
                            "table": "memory_findings",
                            "job_id": row.get("job_id"),
                            "job_ids": job_ids,
                            "finding_key": row.get("finding_key"),
                            "effective_analysis": True,
                            "effective_job_ids": effective.get("effective_job_ids") or [],
                        },
                    }
                )
            if rows:
                sources_used.append("memory")

        # Static triage findings + YARA matches (latest successful job per entry).
        tri_con = ro_connect(self.settings.triage_database())
        if tri_con:
            try:
                if ev_ids:
                    jobs = fetch_all(
                        tri_con,
                        f"SELECT * FROM triage_jobs WHERE evidence_id IN {ev_clause} AND status IN ('complete','completed','partial') "
                        "ORDER BY created_at DESC LIMIT 500",
                        ev_params,
                    )
                    by_entry: dict[tuple[str, int], dict[str, Any]] = {}
                    for job in jobs:
                        key = (str(job["evidence_id"]), int(job["entry_id"]))
                        if key not in by_entry:
                            by_entry[key] = job
                    for (eid, entry_id), job in list(by_entry.items())[:200]:
                        yara = fetch_all(
                            tri_con,
                            "SELECT * FROM triage_yara_matches WHERE job_id=? ORDER BY id LIMIT 100",
                            (job["job_id"],),
                        )
                        for row in yara:
                            findings.append(
                                {
                                    "finding_id": f"triage_yara:{job['job_id']}:{row.get('id')}",
                                    "category": "yara_match",
                                    "severity": "medium",
                                    "confidence": "medium",
                                    "classification": "rule_match",
                                    "title": f"YARA rule matched: {row.get('rule')}",
                                    "description": f"YARA rule {row.get('rule')} matched static triage for entry {entry_id}.",
                                    "supporting_evidence": [{"job_id": job["job_id"], "entry_id": entry_id, "rule": row.get("rule")}],
                                    "related_records": [{"type": "triage_job", "job_id": job["job_id"]}],
                                    "limitations": "YARA match is a rule-based indicator, not proof of malicious behavior.",
                                    "evidence_id": eid,
                                    "subsystem": "triage",
                                    "source_plugin": "triage.yara",
                                    "job_id": job["job_id"],
                                    "timestamp": job.get("finished_at") or job.get("created_at"),
                                    "target_url": f"/evidence/{eid}",
                                    "provenance": {"database": "triage.db", "table": "triage_yara_matches"},
                                }
                            )
                        tf = fetch_all(
                            tri_con,
                            "SELECT * FROM triage_findings WHERE job_id=? ORDER BY id LIMIT 100",
                            (job["job_id"],),
                        )
                        for row in tf:
                            findings.append(
                                {
                                    "finding_id": f"triage_finding:{job['job_id']}:{row.get('id')}",
                                    "category": str(row.get("category") or "triage_indicator"),
                                    "severity": "low",
                                    "confidence": "low",
                                    "classification": "heuristic_indicator",
                                    "title": f"Static triage indicator: {row.get('rule_id')}",
                                    "description": f"{row.get('reason')}: {str(row.get('value') or '')[:200]}",
                                    "supporting_evidence": [
                                        {
                                            "job_id": job["job_id"],
                                            "entry_id": entry_id,
                                            "offset": row.get("offset"),
                                            "value": str(row.get("value") or "")[:200],
                                        }
                                    ],
                                    "related_records": [{"type": "triage_job", "job_id": job["job_id"]}],
                                    "limitations": "String/rule indicator only; verify with other evidence.",
                                    "evidence_id": eid,
                                    "subsystem": "triage",
                                    "source_plugin": "triage",
                                    "job_id": job["job_id"],
                                    "timestamp": job.get("finished_at") or job.get("created_at"),
                                    "target_url": f"/evidence/{eid}",
                                    "provenance": {"database": "triage.db", "table": "triage_findings"},
                                }
                            )
                    if jobs:
                        sources_used.append("triage")
            finally:
                tri_con.close()

        # Browser executable download observations (explicit indexed fields only).
        bro_con = ro_connect(self.settings.browser_database())
        if bro_con:
            try:
                if ev_ids:
                    rows = fetch_all(
                        bro_con,
                        f"SELECT d.id,a.evidence_id,d.filename,d.extension,d.target_path,d.start_time,d.url "
                        f"FROM browser_downloads d JOIN browser_artifacts a ON a.artifact_id=d.artifact_id "
                        f"WHERE a.evidence_id IN {ev_clause} "
                        "AND LOWER(d.extension) IN ('exe','dll','ps1','bat','cmd','scr','com','msi','js','vbs','lnk') "
                        "ORDER BY d.start_time DESC LIMIT 200",
                        ev_params,
                    )
                    for row in rows:
                        findings.append(
                            {
                                "finding_id": f"browser_exec_download:{row['id']}",
                                "category": "executable_download",
                                "severity": "info",
                                "confidence": "low",
                                "classification": "observation",
                                "title": f"Executable/script download observed: {row.get('filename')}",
                                "description": (
                                    f"Browser download record shows extension {row.get('extension')} "
                                    f"for target {row.get('target_path') or row.get('filename')}."
                                ),
                                "supporting_evidence": [
                                    {
                                        "download_id": row["id"],
                                        "filename": row.get("filename"),
                                        "target_path": row.get("target_path"),
                                        "url": row.get("url"),
                                    }
                                ],
                                "related_records": [{"type": "browser_download", "id": row["id"]}],
                                "limitations": "Observation only; a download is not proof of execution or maliciousness.",
                                "evidence_id": row.get("evidence_id"),
                                "subsystem": "browser_artifacts",
                                "source_plugin": "browser.downloads",
                                "timestamp": row.get("start_time"),
                                "target_url": f"/browser/records/download/{row['id']}",
                                "provenance": {"database": "browser_artifacts.db", "table": "browser_downloads"},
                            }
                        )
                    if rows:
                        sources_used.append("browser_artifacts")
            finally:
                bro_con.close()

        from .rule_observations import evtx_observations
        event_findings,event_warnings=evtx_observations(self.services,scope,include_case_files=evidence_id is None)
        findings.extend(event_findings);warnings.extend(event_warnings)
        if event_findings:sources_used.append("evtx")

        # Filtering
        if severity:
            wanted = {s.strip().lower() for s in str(severity).split(",") if s.strip()}
            findings = [f for f in findings if str(f.get("severity") or "").lower() in wanted]
        if category:
            findings = [
                f for f in findings if str(f.get("category") or "").casefold() == category.casefold()
            ]
        if source:
            wanted_src = source.casefold()
            findings = [
                f
                for f in findings
                if wanted_src in {str(f.get("subsystem") or "").casefold(), str(f.get("source_plugin") or "").casefold()}
            ]
        if query:
            q = query.casefold()
            findings = [
                f
                for f in findings
                if q in f"{f.get('title')} {f.get('description')} {f.get('category')} {f.get('finding_id')}".casefold()
            ]
        findings.sort(
            key=lambda f: (
                severity_rank(f.get("severity")),
                *(
                    (0, t)
                    if (t := parse_utc(f.get("timestamp"))) is not None
                    else (1, "")
                ),
            )
        )
        page_items, pagination = paginate(findings, page=page, page_size=page_size)
        by_severity: dict[str, int] = {}
        by_subsystem: dict[str, int] = {key:0 for key in ("memory","triage","browser_artifacts","evtx","pcap","filesystem")}
        for f in findings:
            by_severity[str(f.get("severity"))] = by_severity.get(str(f.get("severity")), 0) + 1
            by_subsystem[str(f.get("subsystem"))] = by_subsystem.get(str(f.get("subsystem")), 0) + 1
        limitations = [
            "Heuristic suspicion/rule matches/observations are NOT confirmed malware verdicts.",
            "Findings summarize existing results only; summary tools do not start forensic engines.",
            "Correlate each finding with supporting records, provenance and limitations before conclusions.",
        ]
        if not findings:
            warnings.append("No findings found in the selected scope and filters.")
        return envelope(
            status="ok",
            data={
                "items": page_items,
                "counts": {"total": len(findings), "by_severity": by_severity, "by_subsystem": by_subsystem},
                "rule_coverage":{"evtx":"Indexed Security events 1102/4697/4698/4720/5140 grouped by log and event ID; observations only",
                    "pcap":"No automatic PCAP suspicion rules in this endpoint; use pcap_flows/pcap_tls and correlation",
                    "filesystem":"No automatic rename/extension suspicion rules in this endpoint; use filesystem_search and file triage"},
            },
            summary=(
                f"{len(findings)} finding(s) aggregated from {len(sources_used)} subsystem(s); "
                f"page {pagination['page']}/{pagination['pages']}."
            ),
            case_id=case_id,
            evidence_id=evidence_id,
            pagination=pagination,
            completeness="complete" if findings else "unknown",
            limitations=limitations,
            warnings=list(dict.fromkeys(warnings)),
            provenance={
                "sources": sorted(set(sources_used)),
                "read_only": True,
                "policy": "heuristic findings are investigation leads, not verdicts",
            },
            next_actions=["search_all_artifacts", "investigation_timeline", "correlate_process"],
            compact=compact,
            fields=fields,
        )
