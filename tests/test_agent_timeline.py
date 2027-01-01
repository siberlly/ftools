from __future__ import annotations

import pytest

from dfir_browser.core.errors import DFIRError
from platform_helpers import (
    EVIDENCE,
    EVIDENCE_OTHER_CASE,
    EVIDENCE_SIBLING,
    EVIL_PATH,
    MEMORY,
    PCAP_TIME_ISO,
    SHA1,
    SID,
    USER,
    seed_services,
)


@pytest.fixture
def seeded(tmp_path, monkeypatch):
    services, ctx = seed_services(tmp_path, monkeypatch=monkeypatch)
    try:
        yield services, ctx
    finally:
        services.cleanup()


def test_unified_timeline_all_sources_raw_timestamps_and_basis(seeded):
    services, _ = seeded
    p = services.platform

    result = p.investigation_timeline(
        case_id="case01", page_size=500, source=None
    )
    assert result["schema_version"] == "agent-platform-1.0"
    assert result["data"]["counts"]["total"] > 20
    items = result["data"]["items"]
    sources = {i["source"] for i in items}
    assert {
        "filesystem",
        "evtx",
        "browser",
        "registry",
        "shellbags",
        "memory",
        "pcap",
        "triage",
        "recycle_bin",
    } <= sources
    assert EVIDENCE_OTHER_CASE not in {i["evidence_id"] for i in items}
    assert EVIDENCE_SIBLING in {i["evidence_id"] for i in items}

    for event in items:
        assert event["occurred_at_utc"].endswith("Z")
        assert event["raw_timestamp"] is not None
        assert event["timestamp_basis"] in {
            "event_time",
            "analysis_time",
            "collection_time",
        }
        assert "event_time" in event
        assert "collection_time" in event
        assert "analysis_time" in event
        assert event["event_id"].startswith("tl_")
        assert event["source"] == event["source_type"]
        assert event["artifact_type"]
        assert event["provenance"]
        assert event["completeness"] in {"complete", "partial"}

    # Timeline-index rows are used when ready and preserve the original raw timestamp.
    raw_event = next(
        i
        for i in items
        if i["source"] == "filesystem"
        and i["evidence_id"] == EVIDENCE
        and i["source_record_id"] == "1"
        and i["timestamp_kind"] == "modified"
    )
    assert raw_event["raw_timestamp"] == "RAW-MODIFIED"
    assert raw_event["occurred_at_utc"] == "2024-01-10T10:00:00.000000Z"
    assert raw_event["analysis_time"] == "2024-01-10T23:10:00.000000Z"
    assert raw_event["collection_time"]
    assert raw_event["sha1"] == SHA1
    assert raw_event["target_url"] == f"/evidence/{EVIDENCE}/entry/1"

    # Post-RC2 stale generation for the sibling triggers fallback direct reads.
    sibling_events = [
        i for i in items if i["evidence_id"] == EVIDENCE_SIBLING and i["source"] == "filesystem"
    ]
    assert sibling_events
    assert all(i["provenance"].get("fallback") == "direct_index_read" for i in sibling_events)
    assert result["data"]["source_status"]["timeline_index"][EVIDENCE_SIBLING]["stale"] is True
    assert any("stale" in w.lower() for w in result["warnings"])
    sibling_meta = result["data"]["source_status"]["timeline_index"][EVIDENCE]
    assert sibling_meta["state"] == "ready" and sibling_meta["stale"] is False

    # Memory create/exit, network and heuristic finding events.
    mem_events = [i for i in items if i["source"] == "memory"]
    kinds = {i["kind"] for i in mem_events}
    assert {"process_created", "process_exited", "network_connection", "finding_recorded"} <= kinds
    assert any(i["title"] == "ghost.exe" for i in mem_events) is False
    finding_event = next(i for i in mem_events if i["artifact_type"] == "memory_finding")
    assert finding_event["timestamp_basis"] == "analysis_time"
    assert finding_event["provenance"]["heuristic"] is True
    assert finding_event["host"] == "HOST-MEM"
    network_event = next(
        i for i in mem_events if i["artifact_type"] == "memory_connection" and i["provenance"]["pid"] == 612
    )
    assert network_event["entity_ids"]["ip"] == "1.1.1.1"

    # PCAP epoch timestamps are normalized to UTC while the raw numeric value is kept.
    pcap_events = [i for i in items if i["source"] == "pcap"]
    assert pcap_events
    assert any(i["artifact_type"] == "pcap_session" for i in pcap_events)
    assert any(i["artifact_type"] == "pcap_dns" for i in pcap_events)
    assert any(i["artifact_type"] == "pcap_tls" for i in pcap_events)
    dns_event = next(i for i in pcap_events if i["artifact_type"] == "pcap_dns")
    assert dns_event["occurred_at_utc"].startswith("2023-11-14T22:13:2")
    assert float(dns_event["raw_timestamp"]) >= 1_700_000_000
    assert dns_event["entity_ids"]["domain"] == "example.test"

    # Registry last-write, ShellBags, triage and Recycle Bin deletion events.
    reg_event = next(i for i in items if i["source"] == "registry")
    assert reg_event["kind"] == "key_modified"
    assert reg_event["artifact_type"] == "registry_key"
    assert reg_event["occurred_at_utc"] == "2024-01-10T10:07:00.000000Z"
    sb_events = [i for i in items if i["source"] == "shellbags"]
    assert any(i["kind"] == "embedded_timestamp" for i in sb_events)
    triage_event = next(i for i in items if i["source"] == "triage")
    assert triage_event["timestamp_basis"] == "analysis_time"
    assert triage_event["sha256"]
    recycle_event = next(i for i in items if i["source"] == "recycle_bin")
    assert recycle_event["kind"] == "deleted"
    assert recycle_event["occurred_at_utc"] == "2024-01-10T10:06:30.000000Z"
    assert recycle_event["raw_timestamp"] == "133500000000000000"
    assert recycle_event["entity_ids"]["path"].endswith("evil.exe")

    # Missing timestamps are skipped and counted, never fabricated.
    skipped = result["data"]["skipped_missing_timestamps"]
    assert skipped >= 1
    ghost_events = [i for i in items if i.get("title") == "ghost.exe"]
    assert ghost_events == []
    assert result["completeness"] == "partial"


def test_unified_timeline_filters_scope_pagination_and_stability(seeded):
    services, _ = seeded
    p = services.platform

    memory_only = p.investigation_timeline(
        case_id="case01", source="memory", page_size=200
    )
    assert memory_only["data"]["items"]
    assert {i["source"] for i in memory_only["data"]["items"]} == {"memory"}
    assert all(i["evidence_id"] == MEMORY for i in memory_only["data"]["items"])

    evtx_alias = p.investigation_timeline(
        case_id="case01", source="event_logs", page_size=200
    )
    assert {i["source"] for i in evtx_alias["data"]["items"]} == {"evtx"}

    analysis_only = p.investigation_timeline(
        case_id="case01", timestamp_basis="analysis_time", page_size=200
    )
    assert analysis_only["data"]["items"]
    assert {i["timestamp_basis"] for i in analysis_only["data"]["items"]} == {"analysis_time"}
    assert {i["source"] for i in analysis_only["data"]["items"]} <= {"memory", "triage"}

    by_source_kind = p.investigation_timeline(
        case_id="case01", source="memory", kind="process_created", page_size=200
    )
    assert by_source_kind["data"]["items"]
    assert all(i["kind"] == "process_created" for i in by_source_kind["data"]["items"])
    assert any(i["title"] == "evil.exe" for i in by_source_kind["data"]["items"])

    by_artifact = p.investigation_timeline(
        case_id="case01", artifact_type="memory_connection", page_size=200
    )
    assert by_artifact["data"]["items"]
    assert {i["artifact_type"] for i in by_artifact["data"]["items"]} == {"memory_connection"}

    by_entity = p.investigation_timeline(
        case_id="case01", entity=SID, page_size=200
    )
    assert by_entity["data"]["items"]
    for item in by_entity["data"]["items"]:
        values = {str(v).casefold() for v in item["entity_ids"].values()}
        assert SID.casefold() in values

    by_user = p.investigation_timeline(case_id="case01", entity=USER, page_size=200)
    assert by_user["data"]["items"]
    assert any(i["source"] == "browser" for i in by_user["data"]["items"])

    by_keyword = p.investigation_timeline(
        case_id="case01", keyword="evil.exe", page_size=200
    )
    assert by_keyword["data"]["items"]
    keyword_hits = by_keyword["data"]["items"]
    assert any(i["source"] == "filesystem" for i in keyword_hits)
    assert any(i["source"] == "memory" for i in keyword_hits)

    by_path = p.investigation_timeline(
        case_id="case01", path=EVIL_PATH, page_size=200
    )
    assert by_path["data"]["items"]
    assert any(i["source"] == "filesystem" for i in by_path["data"]["items"])

    by_hash = p.investigation_timeline(
        case_id="case01", hash_value=SHA1, page_size=200
    )
    assert by_hash["data"]["items"]
    assert all(i["sha1"] == SHA1 for i in by_hash["data"]["items"])

    by_host = p.investigation_timeline(
        case_id="case01", host="HOST-MEM", page_size=200
    )
    assert by_host["data"]["items"]
    assert {i["host"] for i in by_host["data"]["items"]} == {"HOST-MEM"}
    assert {i["source"] for i in by_host["data"]["items"]} <= {"memory"}
    assert any("lacked an explicit host identity" in w for w in by_host["warnings"])

    time_range = p.investigation_timeline(
        case_id="case01",
        time_from="2024-01-10T10:05:00Z",
        time_to="2024-01-10T10:06:30Z",
        page_size=500,
    )
    assert time_range["data"]["items"]
    for item in time_range["data"]["items"]:
        assert "2024-01-10T10:05:00.000000Z" <= item["occurred_at_utc"] <= "2024-01-10T10:06:30.000000Z"

    pcap_range = p.investigation_timeline(
        case_id="case01",
        source="pcap",
        time_from="2023-11-14T22:13:00Z",
        time_to="2023-11-14T22:14:00Z",
        page_size=200,
    )
    assert pcap_range["data"]["items"]
    assert all(i["source"] == "pcap" for i in pcap_range["data"]["items"])

    # Pagination is stable and deterministic.
    page1 = p.investigation_timeline(case_id="case01", page=1, page_size=5)
    page2 = p.investigation_timeline(case_id="case01", page=2, page_size=5)
    page1_again = p.investigation_timeline(case_id="case01", page=1, page_size=5)
    ids1 = [e["event_id"] for e in page1["data"]["items"]]
    ids2 = [e["event_id"] for e in page2["data"]["items"]]
    assert ids1 == [e["event_id"] for e in page1_again["data"]["items"]]
    assert set(ids1).isdisjoint(ids2)
    assert page1["pagination"]["has_more"] is True
    assert page1["pagination"]["pages"] > 1

    asc = p.investigation_timeline(case_id="case01", sort="asc", page_size=500)
    desc = p.investigation_timeline(case_id="case01", sort="desc", page_size=500)
    asc_times = [e["occurred_at_utc"] for e in asc["data"]["items"]]
    desc_times = [e["occurred_at_utc"] for e in desc["data"]["items"]]
    assert asc_times == sorted(asc_times)
    assert desc_times == sorted(desc_times, reverse=True)

    # Strict evidence scope excludes sibling evidence, memory and case PCAP files.
    isolated = p.investigation_timeline(evidence_id=EVIDENCE, page_size=500)
    isolated_sources = {i["source"] for i in isolated["data"]["items"]}
    assert "memory" not in isolated_sources
    assert "pcap" not in isolated_sources
    assert all(i["evidence_id"] == EVIDENCE for i in isolated["data"]["items"])
    assert all(i["evidence_id"] != EVIDENCE_SIBLING for i in isolated["data"]["items"])

    projected = p.investigation_timeline(
        case_id="case01", fields=["source", "occurred_at_utc"]
    )
    assert projected["data"]["items"]
    assert set(projected["data"]["items"][0]) == {"source", "occurred_at_utc"}

    with pytest.raises(DFIRError) as bad_source:
        p.investigation_timeline(case_id="case01", source="mystery")
    assert bad_source.value.code == "invalid_timeline_source"
    with pytest.raises(DFIRError) as bad_time:
        p.investigation_timeline(case_id="case01", time_from="nope")
    assert bad_time.value.code == "invalid_time_range"
    with pytest.raises(DFIRError) as bad_range:
        p.investigation_timeline(
            case_id="case01",
            time_from="2024-01-02T00:00:00Z",
            time_to="2024-01-01T00:00:00Z",
        )
    assert bad_range.value.code == "invalid_time_range"
    with pytest.raises(DFIRError) as bad_basis:
        p.investigation_timeline(case_id="case01", timestamp_basis="guess")
    assert bad_basis.value.code == "invalid_timestamp_basis"
    with pytest.raises(DFIRError) as mismatch:
        p.investigation_timeline(evidence_id=EVIDENCE, case_id="case02")
    assert mismatch.value.code == "case_evidence_mismatch"
