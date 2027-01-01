"""Read-only, source-backed event observations, without maliciousness verdicts."""
from .common import fetch_all, in_clause, ro_connect


SECURITY_EVENTS = {
    1102: "Security audit log cleared",
    4697: "Service installation recorded",
    4698: "Scheduled task creation recorded",
    4720: "User account creation recorded",
    5140: "Network share access recorded",
}


def evtx_observations(services, scope, *, include_case_files=True):
    connection=ro_connect(services.settings.evtx_database())
    if connection is None:
        return [], []
    try:
        if not connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='evtx_events'").fetchone():
            return [], []
        log_clause,log_params=in_clause(scope["evtx_log_ids"])
        rows=fetch_all(connection,f"""
            SELECT l.log_id,l.evidence_id,l.case_id,l.item_id,e.event_id,e.channel,e.provider_name,
                COUNT(*) AS occurrences,MIN(e.record_id) AS sample_record_id,
                MIN(e.timestamp_utc) AS first_time,MAX(e.timestamp_utc) AS last_time
            FROM evtx_events e JOIN evtx_logs l ON l.log_id=e.log_id
            WHERE l.log_id IN {log_clause}
                AND l.status IN ('ready','partial') AND e.event_id IN (1102,4697,4698,4720,5140)
                AND lower(e.channel)='security'
                AND lower(e.provider_name) IN ('microsoft-windows-security-auditing','microsoft-windows-eventlog')
            GROUP BY l.log_id,e.event_id,e.channel,e.provider_name ORDER BY first_time DESC LIMIT 501
        """,log_params)
        findings=[]
        for row in rows[:500]:
            log_id=row["log_id"];record_id=row["sample_record_id"];event_id=row["event_id"]
            reference={"kind":"evtx_event","log_id":log_id,"record_id":record_id}
            if row.get("item_id"):
                reference.update(case_id=row["case_id"],item_id=row["item_id"])
            else:
                reference["evidence_id"]=row["evidence_id"]
            findings.append({"finding_id":f"evtx_observation:{log_id}:{event_id}",
                "category":"windows_security_event", "severity":"info" if event_id==5140 else "medium",
                "confidence":"high", "classification":"observation",
                "title":SECURITY_EVENTS[event_id],
                "description":f"Event ID {event_id}: {row['occurrences']} indexed record(s) in this log. Review the source event data and surrounding activity.",
                "occurrences":row["occurrences"],"first_time":row["first_time"],"last_time":row["last_time"],
                "timestamp":row["first_time"],"subsystem":"evtx","source_plugin":"evtx.security_observations",
                "evidence_id":row.get("evidence_id") or None,"case_id":row.get("case_id"),
                "supporting_evidence":[reference],"supporting_refs":[reference],
                "target_url":f"/event-logs/{log_id}/events/{record_id}",
                "limitations":"Event occurrence is an observation, not proof of maliciousness. Counts cover indexed records only; the linked record is one representative sample.",
                "provenance":{"database":"evtx.db","table":"evtx_events","log_id":log_id}})
        return findings, (["EVTX observations were limited to 500 log/event groups."] if len(rows)>500 else [])
    finally:
        connection.close()
