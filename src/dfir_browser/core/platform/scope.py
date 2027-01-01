"""Shared case/evidence scope and attachment-aware EVTX source selection."""
from collections import defaultdict

from ..errors import DFIRError
from .common import in_clause, ro_connect


class CaseScopeResolver:
    def __init__(self, services):
        self.services = services

    def resolve(self, *, case_id=None, evidence_id=None, expand_case=False):
        if case_id:
            self.services.cases.get(case_id)
        anchor = self.services.evidence.get(evidence_id) if evidence_id else None
        if anchor and case_id and anchor.case_id != case_id:
            raise DFIRError("Evidence does not belong to the requested case", code="case_evidence_mismatch")
        if anchor and not (case_id and expand_case):
            records = [anchor]
        else:
            records = [r for r in self.services.evidence.list() if not case_id or r.case_id == case_id]
        cases = [case_id] if case_id else ([anchor.case_id] if anchor else [c.case_id for c in self.services.cases.list()])
        include_files = not evidence_id or bool(case_id and expand_case)
        files = []
        if include_files:
            for cid in cases:
                files.extend({**item, "case_id": cid} for item in self.services.cases.list_files(cid))
        scope = {
            "case_id": case_id, "evidence_id": evidence_id, "case_ids": cases,
            "evidence_records": records, "evidence_ids": [r.evidence_id for r in records],
            "ev_case": {r.evidence_id: r.case_id for r in records},
            "disk_records": [r for r in records if getattr(r, "evidence_kind", "disk") != "memory"],
            "memory_records": [r for r in records if getattr(r, "evidence_kind", "disk") == "memory"],
            "case_files": files, "include_case_files": include_files,
        }
        logs = self.evtx_logs(scope)
        scope["evtx_logs"] = logs
        scope["evtx_log_ids"] = [r["log_id"] for r in logs if r["status"] in {"ready", "partial"}]
        return scope

    def evtx_logs(self, scope):
        connection = ro_connect(self.services.settings.evtx_database())
        if connection is None:
            return []
        try:
            # Match manifest identity as well as case_id; orphaned attachments and
            # logs belonging to another case must not enter a case-wide query.
            clauses, params = [], []
            values, args = in_clause(scope["evidence_ids"])
            clauses.append(f"evidence_id IN {values}"); params.extend(args)
            files_by_case = defaultdict(list)
            for item in scope["case_files"]:
                files_by_case[item["case_id"]].append(item["id"])
            for cid, identifiers in files_by_case.items():
                for start in range(0, len(identifiers), 400):
                    values, args = in_clause(identifiers[start:start + 400])
                    clauses.append(f"(case_id=? AND item_id IN {values})")
                    params.extend([cid, *args])
            table = connection.execute("SELECT 1 FROM sqlite_master WHERE name='evtx_logs'").fetchone()
            if not table:
                return []
            columns = {r[1] for r in connection.execute("PRAGMA table_info(evtx_logs)")}
            if "case_id" not in columns:
                clauses, params = [f"evidence_id IN {in_clause(scope['evidence_ids'])[0]}"], scope["evidence_ids"]
            return [dict(r) for r in connection.execute("SELECT * FROM evtx_logs WHERE " + " OR ".join(clauses), params)]
        finally:
            connection.close()


def scope_summary(scope):
    return {"registered_evidence": len(scope["evidence_ids"]), "case_files": len(scope["case_files"]),
        "indexed_evtx_logs": len(scope["evtx_log_ids"]), "include_case_files": scope["include_case_files"]}


def attachment_evtx_coverage(scope):
    known = {(row.get("case_id"), row["item_id"]): row["status"]
             for row in scope["evtx_logs"] if row.get("item_id")}
    states = {key: 0 for key in ("not_indexed", "queued", "running", "ready", "partial", "failed", "interrupted", "unknown")}
    for item in scope["case_files"]:
        identity = (item["case_id"], item["id"])
        if identity not in known and not str(item.get("name") or "").lower().endswith(".evtx"):
            continue
        status = known.get(identity, "not_indexed")
        states[status if status in states else "unknown"] += 1
    return {"total": sum(states.values()), "queryable": states["ready"] + states["partial"], "by_status": states,
            "discovery_basis":"Manifest .evtx names and existing log identities; discovery does not validate parsing."}
