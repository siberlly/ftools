from __future__ import annotations

import json

import pytest

from dfir_browser.core.errors import DFIRError
from platform_helpers import (
    EVIDENCE,
    EVIDENCE_OTHER_CASE,
    EVIDENCE_SIBLING,
    EVIL_PATH,
    MD5,
    MEMORY,
    SHA1,
    SHA256,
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


def _by_subsystem(result):
    counts = {}
    for item in result["data"]["items"]:
        counts.setdefault(item["source_subsystem"], []).append(item)
    return counts


def _find(items, subsystem, artifact_type=None, classification=None):
    matches = [i for i in items if i["source_subsystem"] == subsystem]
    if artifact_type:
        matches = [i for i in matches if i["artifact_type"] == artifact_type]
    if classification:
        matches = [i for i in matches if i["classification"] == classification]
    return matches


def test_correlate_file_evidence_scope_and_case_scope(seeded):
    services, _ = seeded
    p = services.platform

    # Strict evidence scope: same evidence only.
    strict = p.correlate_file(evidence_id=EVIDENCE, entry_id=1, page_size=200)
    items = strict["data"]["items"]
    assert strict["data"]["subject"]["path"] == EVIL_PATH
    assert strict["data"]["subject"]["triage_job_id"] == "triage1"
    for item in items:
        assert item["evidence_id"] in {EVIDENCE, None}
        assert item["reason"]
        assert item["matching_fields"]
        assert item["confidence"] >= 0
        assert "limitations" in item
        assert item["relationship_id"].startswith("rel_")
        assert item["provenance"]
    # Direct hash matches: duplicate file + triage + Amcache + browser download hash.
    assert _find(items, "filesystem", "filesystem_entry", "direct_match")
    assert _find(items, "triage", "triage_job", "direct_match")
    assert _find(items, "registry", "amcache_record", "direct_match")
    assert _find(items, "browser_artifacts", "browser_download", "direct_match")
    # Strong explicit-path correlations.
    assert _find(items, "registry", "registry_value", "strong_correlation")
    assert _find(items, "event_logs", "evtx_event", "strong_correlation")
    assert _find(items, "shellbags", "shellbag_node", "strong_correlation")
    assert _find(items, "recycle_bin", "recycle_bin_entry", "strong_correlation")
    # Strict evidence scope does not pull sibling evidence, memory or PCAP case files.
    assert not _find(items, "memory")
    assert not _find(items, "pcap")
    assert all(i["evidence_id"] != EVIDENCE_SIBLING for i in items)
    assert all(i["evidence_id"] != EVIDENCE_OTHER_CASE for i in items)
    assert strict["data"]["counts"]["by_classification"]["direct_match"] >= 4
    assert strict["data"]["methods_used"]

    # Explicit case-wide context: siblings, memory and PCAP are included and flagged.
    wide = p.correlate_file(
        evidence_id=EVIDENCE, case_id="case01", entry_id=1, page_size=200
    )
    wide_items = wide["data"]["items"]
    memory_links = _find(wide_items, "memory", "memory_process")
    assert memory_links
    assert any(link["classification"] == "strong_correlation" for link in memory_links)
    assert any(link["cross_evidence"] for link in memory_links)
    pcap_links = _find(wide_items, "pcap", "pcap_http_object")
    assert any(link["classification"] == "direct_match" for link in pcap_links)
    sibling_links = [i for i in wide_items if i["evidence_id"] == EVIDENCE_SIBLING]
    assert sibling_links
    assert all(link["cross_evidence"] for link in sibling_links)
    assert any("different evidence items" in " ".join(link["limitations"]) for link in sibling_links)
    assert not any(i["evidence_id"] == EVIDENCE_OTHER_CASE for i in wide_items)
    # Cross-evidence path matches stay strong but carry the scope limitation.
    assert any(
        link["classification"] == "strong_correlation" and link["cross_evidence"]
        for link in sibling_links
    )

    # Subject resolved from path/filename/hash instead of entry_id.
    by_path = p.correlate_file(evidence_id=EVIDENCE, path=EVIL_PATH, page_size=100)
    assert by_path["data"]["items"]
    assert any(i["source_subsystem"] == "filesystem" for i in by_path["data"]["items"])
    by_name = p.correlate_file(evidence_id=EVIDENCE, filename="evil.exe", page_size=100)
    assert by_name["data"]["items"]
    by_hash = p.correlate_file(evidence_id=EVIDENCE, hash_value=SHA1, page_size=100)
    assert by_hash["data"]["items"]
    assert len(by_hash["data"]["items"]) >= 2

    # Validation and missing-subject behaviour.
    with pytest.raises(DFIRError) as bad_hash:
        p.correlate_file(evidence_id=EVIDENCE, hash_value="not-a-hash")
    assert bad_hash.value.code == "invalid_hash"
    with pytest.raises(DFIRError) as no_subject:
        p.correlate_file(evidence_id=EVIDENCE)
    assert no_subject.value.code == "file_subject_required"
    with pytest.raises(DFIRError) as no_evidence:
        p.correlate_file(entry_id=1)
    assert no_evidence.value.code == "evidence_id_required"
    missing = p.correlate_file(evidence_id=EVIDENCE, entry_id=9999, filename="ghost.bin")
    assert "not found" in " ".join(missing["warnings"]).lower() or missing["status"] == "partial"
    lonely = p.correlate_file(evidence_id=EVIDENCE, filename="never-seen.bin")
    assert lonely["warnings"]
    assert lonely["status"] == "partial"

    # Pagination and field/compact shaping.
    one = p.correlate_file(evidence_id=EVIDENCE, entry_id=1, page=1, page_size=2)
    assert len(one["data"]["items"]) == 2
    assert one["pagination"]["has_more"] is True
    shaped = p.correlate_file(
        evidence_id=EVIDENCE,
        entry_id=1,
        fields=["classification", "source_subsystem"],
    )
    assert shaped["data"]["items"]
    assert set(shaped["data"]["items"][0]) == {"classification", "source_subsystem"}


def test_get_related_artifacts_merges_legacy_and_engine(seeded):
    services, _ = seeded
    p = services.platform
    related = p.get_related_artifacts(EVIDENCE, 1, limit=200)
    data = related["data"]
    assert data["counts"]["total"] >= 5
    assert data["subject_path"] == EVIL_PATH
    assert "legacy_sources" in data
    assert data["methods_used"]
    assert any(i["classification"] == "direct_match" for i in data["items"])
    assert any(i["source_subsystem"] == "registry" for i in data["items"])
    assert data["counts"]["by_subsystem"]


def test_correlate_hash_scopes_and_weak_vs_direct(seeded):
    services, _ = seeded
    p = services.platform

    sha1 = p.correlate_hash(SHA1, case_id="case01", page_size=200)
    items = sha1["data"]["items"]
    assert items
    assert all(i["classification"] == "direct_match" for i in items)
    assert _find(items, "filesystem", "filesystem_entry")
    assert _find(items, "triage", "triage_job")
    assert _find(items, "registry", "amcache_record")
    assert not any(i["evidence_id"] == EVIDENCE_OTHER_CASE for i in items)

    sha256 = p.correlate_hash(SHA256, case_id="case01", page_size=200)
    items = sha256["data"]["items"]
    assert _find(items, "triage", "triage_job")
    assert _find(items, "browser_artifacts", "browser_download")
    assert _find(items, "pcap", "pcap_http_object")
    assert "virusTotal" in " ".join(sha256["warnings"]).lower() or "virustotal" in " ".join(sha256["warnings"]).lower()

    md5 = p.correlate_hash(MD5, evidence_id=EVIDENCE, page_size=200)
    assert _find(md5["data"]["items"], "filesystem", "filesystem_entry")
    assert all(i["evidence_id"] == EVIDENCE for i in md5["data"]["items"])

    case02 = p.correlate_hash(SHA1, case_id="case02", page_size=200)
    case02_items = case02["data"]["items"]
    assert case02_items
    assert all(i["evidence_id"] == EVIDENCE_OTHER_CASE for i in case02_items)
    assert not any(i["evidence_id"] == EVIDENCE for i in case02_items)

    with pytest.raises(DFIRError) as bad:
        p.correlate_hash("xyz")
    assert bad.value.code == "invalid_hash"

    empty = p.correlate_hash("f" * 64, case_id="case01")
    assert empty["status"] == "partial"
    assert empty["data"]["items"] == []
    assert empty["warnings"]
    with pytest.raises(DFIRError) as mismatch:
        p.correlate_hash(SHA1, evidence_id=EVIDENCE, case_id="case02")
    assert mismatch.value.code == "case_evidence_mismatch"


def test_correlate_process_parent_children_network_and_pid_reuse(seeded):
    services, _ = seeded
    p = services.platform

    explorer = p.correlate_process(evidence_id=MEMORY, process_key="1234:0x3000")
    assert explorer["data"]["pid_reuse_detected"] is False
    items = explorer["data"]["items"]
    parents = _find(items, "memory", "memory_process", "strong_correlation")
    assert any(i["matching_fields"].get("parent_process_key") == "612:0x2000" for i in parents)
    children = [
        i
        for i in parents
        if i["source_record_id"] in {"4444:0xdead", "4444:0xbeef"}
    ]
    assert len(children) == 2
    connections = _find(items, "memory", "memory_connection")
    assert connections
    assert all(c["classification"] == "strong_correlation" for c in connections)
    assert any("192.168.1.10" in c["matching_fields"].get("foreign", "") for c in connections)

    evil = p.correlate_process(evidence_id=MEMORY, process_key="4444:0xdead")
    assert evil["data"]["pid_reuse_detected"] is True
    assert evil["warnings"]
    items = evil["data"]["items"]
    ambiguous = _find(items, "memory", "memory_process", "ambiguous_match")
    assert any(i["source_record_id"] == "4444:0xbeef" for i in ambiguous)
    assert any("PID reuse" in " ".join(i["limitations"]) for i in ambiguous)
    net = _find(items, "memory", "memory_connection")
    assert net and all(c["classification"] == "ambiguous_match" for c in net)
    finding = _find(items, "memory", "memory_finding")
    assert finding and finding[0]["classification"] == "strong_correlation"
    assert "heuristic" in " ".join(finding[0]["limitations"]).lower()
    # Evidence-only memory scope does not reach disk artifacts.
    assert not _find(items, "filesystem")
    assert not _find(items, "event_logs")

    # Case-wide context links the memory process to disk, triage, EVTX and Amcache.
    wide = p.correlate_process(
        evidence_id=MEMORY,
        case_id="case01",
        process_key="4444:0xdead",
        page_size=200,
    )
    wide_items = wide["data"]["items"]
    fs_links = _find(wide_items, "filesystem", "filesystem_entry")
    assert fs_links and all(i["cross_evidence"] for i in fs_links)
    assert any(i["classification"] == "strong_correlation" for i in fs_links)
    triage_links = _find(wide_items, "triage", "triage_job")
    assert triage_links
    evtx_links = _find(wide_items, "event_logs", "evtx_event")
    assert evtx_links
    assert any(i["classification"] == "strong_correlation" for i in evtx_links)
    assert _find(wide_items, "registry", "amcache_record")
    assert _find(wide_items, "browser_artifacts", "browser_download")

    # PID-only query reports multiple candidates and PID reuse ambiguity.
    pid_only = p.correlate_process(evidence_id=MEMORY, pid=4444, page_size=100)
    assert pid_only["data"]["pid_reuse_detected"] is True
    assert len(pid_only["data"]["subject_candidates"]) == 2
    assert "PID" in " ".join(pid_only["warnings"])

    unique_pid = p.correlate_process(evidence_id=MEMORY, pid=612)
    assert unique_pid["data"]["subject"]["image_name"] == "smss.exe"
    assert _find(unique_pid["data"]["items"], "memory", "memory_connection")

    with pytest.raises(DFIRError) as missing_subject:
        p.correlate_process(evidence_id=MEMORY)
    assert missing_subject.value.code == "process_subject_required"

    no_memory = p.correlate_process(evidence_id=EVIDENCE, pid=1234)
    assert no_memory["status"] == "partial"
    assert "memory" in " ".join(no_memory["warnings"]).lower()
    not_found = p.correlate_process(evidence_id=MEMORY, process_key="nope")
    assert not_found["status"] == "partial"
    assert not_found["data"]["items"] == []


def test_correlate_network_domain_url_and_private_ip(seeded):
    services, _ = seeded
    p = services.platform

    public = p.correlate_network(ip="1.1.1.1", case_id="case01", page_size=200)
    mem_items = _find(public["data"]["items"], "memory", "memory_connection")
    assert mem_items
    assert mem_items[0]["classification"] == "direct_match"
    assert mem_items[0]["matching_fields"]["foreign_addr"] == "1.1.1.1"
    assert mem_items[0]["metadata"]["related_processes"]

    private = p.correlate_network(ip="192.168.1.10", case_id="case01")
    assert private["data"]["items"]
    assert all(i["classification"] == "ambiguous_match" for i in private["data"]["items"])
    assert any("Private" in " ".join(i["limitations"]) for i in private["data"]["items"])

    pcap_ip = p.correlate_network(ip="8.8.8.8", case_id="case01", page_size=200)
    pcap_items = _find(pcap_ip["data"]["items"], "pcap")
    assert pcap_items
    assert any(i["classification"] == "direct_match" for i in pcap_items)
    assert {i["artifact_type"] for i in pcap_items} >= {"pcap_host", "pcap_session"}

    domain = p.correlate_network(domain="example.test", case_id="case01", page_size=200)
    items = domain["data"]["items"]
    assert _find(items, "pcap", "pcap_dns")
    assert _find(items, "pcap", "pcap_tls")
    assert _find(items, "pcap", "pcap_http_object")
    browser_items = _find(items, "browser_artifacts")
    assert browser_items
    assert any(i["classification"] == "direct_match" for i in browser_items)
    assert any(i["source_subsystem"] == "event_logs" for i in items)

    url = p.correlate_network(
        url="http://example.test/evil.exe", case_id="case01", page_size=200
    )
    url_items = url["data"]["items"]
    assert any(i["artifact_type"] == "pcap_http_object" and i["classification"] == "direct_match" for i in url_items)
    assert any(i["artifact_type"] == "browser_download" and i["classification"] == "direct_match" for i in url_items)

    port = p.correlate_network(
        ip="8.8.8.8", port=53, case_id="case01", page_size=200
    )
    assert _find(port["data"]["items"], "pcap", "pcap_session")

    with pytest.raises(DFIRError) as missing:
        p.correlate_network(case_id="case01")
    assert missing.value.code == "network_indicator_required"

    # Private/loopback references are always flagged.
    loopback = p.correlate_network(ip="127.0.0.1", case_id="case01")
    assert loopback["data"]["subject"]["private_ip"] is False
    assert loopback["data"]["subject"]["address_scope"]=="loopback"


def test_correlate_user_and_entity_dispatch(seeded):
    services, _ = seeded
    p = services.platform

    user = p.correlate_user(user=USER, case_id="case01", page_size=200)
    items = user["data"]["items"]
    assert _find(items, "browser_artifacts")
    assert _find(items, "registry", "registry_hive")
    assert _find(items, "filesystem", "filesystem_entry")
    assert _find(items, "event_logs", "evtx_event")
    assert _find(items, "shellbags", "shellbag_node")
    assert _find(items, "pcap", "pcap_credential")
    assert _find(items, "memory", "memory_process")
    serialized = json.dumps(user)
    assert "hunter2-synthetic-secret" not in serialized
    assert "secret" not in {
        key.lower() for item in items for key in item.get("metadata", {})
    }
    assert any(i["classification"] == "direct_match" for i in items)

    sid = p.correlate_user(sid=SID, case_id="case01", page_size=200)
    sid_items = sid["data"]["items"]
    assert _find(sid_items, "event_logs", "evtx_event", "direct_match")
    assert _find(sid_items, "shellbags", "shellbag_node", "direct_match")
    # SID passed as user is auto-detected.
    auto = p.correlate_user(user=SID, case_id="case01")
    assert auto["data"]["subject"]["sid"] == SID

    with pytest.raises(DFIRError) as missing:
        p.correlate_user(case_id="case01")
    assert missing.value.code == "user_identifier_required"

    dispatch_results = {
        "hash": p.get_entity_relationships("hash", SHA1, case_id="case01"),
        "file": p.get_entity_relationships("file", EVIL_PATH, evidence_id=EVIDENCE),
        "process": p.get_entity_relationships(
            "process", "4444:0xdead", evidence_id=MEMORY
        ),
        "ip": p.get_entity_relationships("ip", "1.1.1.1", case_id="case01"),
        "domain": p.get_entity_relationships(
            "domain", "example.test", case_id="case01"
        ),
        "url": p.get_entity_relationships(
            "url", "http://example.test/evil.exe", case_id="case01"
        ),
        "user": p.get_entity_relationships("user", USER, case_id="case01"),
        "sid": p.get_entity_relationships("sid", SID, case_id="case01"),
        "network": p.get_entity_relationships("network", "1.1.1.1", case_id="case01"),
    }
    for kind, result in dispatch_results.items():
        assert result["data"]["items"], kind
        assert result["data"]["entity"], kind
        assert result["schema_version"] == "agent-platform-1.0"
        assert result["trust"] == "untrusted_evidence_data"

    entry_dispatch = p.get_entity_relationships(
        "file", None, evidence_id=EVIDENCE, entry_id=1
    )
    assert entry_dispatch["data"]["items"]
    assert entry_dispatch["data"]["entity"]["entry_id"] == 1
    pid_dispatch = p.get_entity_relationships("process", None, evidence_id=MEMORY, pid=612)
    assert pid_dispatch["data"]["subject"]["pid"] == 612

    with pytest.raises(DFIRError) as bad_entity:
        p.get_entity_relationships("mystery", "x")
    assert bad_entity.value.code == "invalid_entity_type"
    with pytest.raises(DFIRError) as missing_value:
        p.get_entity_relationships("hash", None)
    assert missing_value.value.code == "entity_value_required"
