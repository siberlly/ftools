from __future__ import annotations

import asyncio
import json

from dfir_browser.core.errors import DFIRError
from dfir_browser.core.index_models import (
    IndexStartResult,
    IndexStatus,
    PaginatedEntries,
    TRUST_LABEL as INDEX_TRUST_LABEL,
)
from dfir_browser.core.models import (
    DirectoryListing,
    EvidenceRecord,
    ExtractionResult,
    Layout,
    MetadataResult,
    TRUST_LABEL,
    utc_now_iso,
)
from dfir_browser.mcp_server import _fail, mcp

EXPECTED_TOOLS = {
    'query_start',
    'query_status',
    'query_results',
    'query_cancel',
    'query_resume',
    'pcap_packet_details',
    'asset_assertion_add',
    'asset_list',

    "filesystem_preview_hex",
    "memory_jobs_list",
    "evtx_index_batch",
    "file_read", "file_search_content", "filesystem_search_content", "invoke_tool",
    "investigation_controller_claim",
    "investigation_controller_heartbeat",
    "investigation_controller_call",
    "evidence_register",
    "evidence_inspect",
    "evidence_verify_integrity",
    "filesystem_list",
    "filesystem_stat",
    "filesystem_extract",
    "filesystem_index_start",
    "filesystem_index_status",
    "filesystem_list_deleted",
    "filesystem_search",
    "filesystem_list_tree_children",
    "filesystem_tree_ancestors",
    "start_file_triage",
    "get_file_triage",
    "lookup_file_hash_virustotal",
    "registry_list_hives",
    "registry_index_start",
    "registry_index_status",
    "registry_list_subkeys",
    "registry_get_key",
    "registry_search",
    "amcache_search",
    "amcache_compare_triage",
    "amcache_lookup_virustotal",
    "evtx_list_logs",
    "evtx_index_start",
    "evtx_index_status",
    "evtx_query_events",
    "evtx_get_event",
    "evtx_get_context",
    "evtx_activity_summary",
    "browser_list_artifacts",
    "browser_index_start",
    "browser_index_status",
    "browser_list_profiles",
    "browser_query_downloads",
    "browser_query_history",
    "browser_query_cache",
    "browser_search_all",
    "browser_get_record",
    "browser_correlate_download",
    "browser_activity_summary",
    "start_timeline_index",
    "get_timeline_index_status",
    "query_timeline",
    "get_timeline_event",
    "find_related_artifacts",
    "preview_file_content",
    "recycle_bin_metadata",
    "browser_credential_stores",
    "browser_credentials_analysis",
    "browser_credentials_reveal",

    "preview_sqlite_table",

    "shellbags_get_node",
    "shellbags_index_start",
    "shellbags_index_status",
    "shellbags_list_devices",
    "shellbags_search",
    "shellbags_tree",

    "pcap_summary",
    "pcap_packets",
    "pcap_packet_detail",
    "pcap_follow_stream",
    "pcap_http_objects",
    "pcap_hosts",
    "pcap_flows",
    "pcap_dns",
    "pcap_tls",
    "pcap_artifact_summary",
    "pcap_files",
    "pcap_images",
    "pcap_messages",
    "pcap_credentials",
    "pcap_parameters",
    "pcap_keywords",
    "memory_register",
    "memory_inspect",
    "memory_list_plugins",
    "memory_start_analysis",
    "memory_job_status",
    "memory_cancel_analysis",
    "memory_query_results",
    "memory_list_processes",
    "memory_process_tree",
    "memory_process_details",
    "memory_network_connections",
    "memory_list_findings",
    "memory_describe_plugin",
    "memory_engine_status",
    "memory_job_diagnostics",
    "memory_investigate",
    "memory_filter_presets",
    "memory_save_filter_preset",
    "memory_delete_filter_preset",
    "server_info",
    "case_list",
    "case_create",
    "case_inspect",
    "case_open",
    "case_update",
    "case_archive",
    "case_delete",
    "case_file_list",
    "case_file_info",
    "case_file_register",
    "case_file_preview",
    "case_file_delete",
    "evidence_list",
    "evidence_overview",
    "investigation_readiness",
    "system_profile",
    "user_activity_summary",
    "memory_triage_summary",
    "network_activity_summary",
    "filesystem_activity_summary",
    "investigation_findings",
    "search_all_artifacts",
    "job_list",
    "job_status",
    "job_cancel",
    "job_retry",
    "analysis_plan",
    "analysis_start",
    "workflow_list",
    "workflow_describe",
    "correlate_file",
    "correlate_process",
    "correlate_network",
    "correlate_user",
    "correlate_hash",
    "get_related_artifacts",
    "get_entity_relationships",
    "investigation_timeline",
    "investigation_session_start",
    "investigation_session_list",
    "investigation_session_status",
    "investigation_session_finish",
    "investigation_session_cancel",
    "investigation_session_pause",
    "investigation_session_resume",
    "investigation_session_activate",
    "investigation_pending_requests",
    "investigation_request_respond",
    "investigation_request_acknowledge",
    "investigation_request_claim",
    "workspace_current_state",
    "workspace_show_artifact",
    "workspace_show_table",
    "workspace_show_timeline",
    "workspace_show_graph",
    "workspace_show_chart",
    "workspace_show_file",
    "workspace_highlight_finding",
    "workspace_publish_update",
    "workspace_publish_report",
    "workspace_set_view_preferences",
    "search_tools",
    "tool_categories",
    "describe_tool",
    "recommended_tools",
}


def tools_by_name():
    tools = asyncio.run(mcp.list_tools())
    return {tool.name: tool for tool in tools}


def test_tool_set_includes_timeline_and_related_artifacts() -> None:
    assert set(tools_by_name()) == EXPECTED_TOOLS
    assert len(EXPECTED_TOOLS) == 178


def test_tool_annotations() -> None:
    tools = tools_by_name()
    for name in (
        "evidence_inspect",
        "filesystem_list",
        "filesystem_stat",
        "filesystem_index_status",
        "filesystem_list_deleted",
        "filesystem_search",
        "filesystem_list_tree_children",
        "filesystem_tree_ancestors",
        "get_file_triage",
        "registry_list_hives",
        "registry_index_status",
        "registry_list_subkeys",
        "registry_get_key",
        "registry_search",
        "amcache_search",
        "amcache_compare_triage",
        "evtx_list_logs",
        "evtx_index_status",
        "evtx_query_events",
        "evtx_get_event",
        "evtx_get_context",
        "evtx_activity_summary",
        "memory_inspect",
        "memory_list_plugins",
        "memory_job_status",
        "memory_query_results",
        "memory_list_processes",
        "memory_process_tree",
        "memory_process_details",
        "memory_network_connections",
        "memory_list_findings",
        "memory_describe_plugin",
        "memory_engine_status",
        "memory_job_diagnostics",
        "memory_filter_presets",
        "server_info",
        "case_list",
        "case_inspect",
        "case_file_list",
        "case_file_info",
        "case_file_preview",
        "evidence_list",
        "evidence_overview",
        "investigation_readiness",
        "system_profile",
        "user_activity_summary",
        "memory_triage_summary",
        "network_activity_summary",
        "filesystem_activity_summary",
        "investigation_findings",
        "search_all_artifacts",
        "job_list",
        "job_status",
        "workflow_list",
        "workflow_describe",
        "analysis_plan",
        "correlate_file",
        "correlate_process",
        "correlate_network",
        "correlate_user",
        "correlate_hash",
        "get_related_artifacts",
        "get_entity_relationships",
        "investigation_timeline",
        "search_tools",
        "tool_categories",
        "describe_tool",
        "recommended_tools",
    ):
        annotations = tools[name].annotations
        assert annotations is not None
        assert annotations.readOnlyHint is True
        assert annotations.destructiveHint is False

    for name in (
        "evidence_register",
        "filesystem_extract",
        "start_file_triage",
        "lookup_file_hash_virustotal",
        "registry_index_start",
        "amcache_lookup_virustotal",
        "evtx_index_start",
        "browser_credentials_reveal",
        "evidence_verify_integrity",
        "memory_register",
        "memory_start_analysis",
        "memory_cancel_analysis",
        "memory_investigate",
        "memory_save_filter_preset",
        "memory_delete_filter_preset",
        "case_create",
        "case_update",
        "case_archive",
        "case_open",
        "case_file_register",
        "job_cancel",
        "job_retry",
        "analysis_start",
    ):
        annotations = tools[name].annotations
        assert annotations is not None
        assert annotations.readOnlyHint is False
        assert annotations.destructiveHint is False

    for name in ("case_delete", "case_file_delete"):
        annotations = tools[name].annotations
        assert annotations is not None
        assert annotations.readOnlyHint is False
        assert annotations.destructiveHint is True
        assert annotations.idempotentHint is False

    index_start = tools["filesystem_index_start"].annotations
    assert index_start is not None
    assert index_start.readOnlyHint is False
    assert index_start.destructiveHint is False
    assert index_start.idempotentHint is True

    assert tools["evidence_register"].annotations.idempotentHint is False
    assert tools["filesystem_extract"].annotations.idempotentHint is False
    assert tools["start_file_triage"].annotations.idempotentHint is False
    assert tools["browser_credentials_reveal"].annotations.idempotentHint is False
    assert tools["lookup_file_hash_virustotal"].annotations.idempotentHint is False
    assert tools["lookup_file_hash_virustotal"].annotations.openWorldHint is True
    assert tools["filesystem_list"].annotations.idempotentHint is True
    for name in ("pcap_summary", "pcap_packets", "pcap_packet_detail",
                 "pcap_follow_stream", "pcap_http_objects", "pcap_hosts",
                 "pcap_flows", "pcap_dns", "pcap_tls",
                 "pcap_artifact_summary", "pcap_files", "pcap_images",
                 "pcap_messages", "pcap_credentials", "pcap_parameters",
                 "pcap_keywords"):
        assert tools[name].annotations.readOnlyHint is False
        assert tools[name].annotations.idempotentHint is True


def test_descriptions_warn_about_untrusted_data_and_side_effects() -> None:
    tools = tools_by_name()
    for tool in tools.values():
        description = (tool.description or "").upper()
        assert "UNTRUSTED" in description
        assert "INSTRUCTIONS" in description
    assert "STATE" in (tools["evidence_register"].description or "").upper()
    assert "NOT READ-ONLY" in (
        tools["filesystem_extract"].description or ""
    ).upper()
    assert "TRUNCATED" in (
        tools["filesystem_list"].description or ""
    ).upper()
    assert "REBUILD" in (
        tools["filesystem_index_start"].description or ""
    ).upper()
    assert "PAGINATED" in (
        tools["filesystem_list_deleted"].description or ""
    ).upper()
    assert "PARAMETERIZED" in (
        tools["filesystem_search"].description or ""
    ).upper()


def test_fail_returns_structured_error_json() -> None:
    error = DFIRError(
        "no mapping", code="ewf_mapping_missing", details={"source": "/x.E01"}
    )
    tool_error = _fail(error)
    payload = json.loads(str(tool_error))
    assert payload["error"]["code"] == "ewf_mapping_missing"
    assert payload["error"]["message"] == "no mapping"
    assert payload["error"]["details"] == {"source": "/x.E01"}
    invalid = json.loads(str(_fail(ValueError("bad limit"))))
    assert invalid["error"]["code"] == "invalid_argument"
    assert invalid["error"]["message"] == "bad limit"
    os_error = json.loads(str(_fail(OSError("disk failure"))))
    assert os_error["error"]["code"] == "os_error"
    assert os_error["error"]["message"] == "disk failure"


def test_structured_models_carry_trust_label() -> None:
    listing = DirectoryListing(
        evidence_id="ev_0123456789ab",
        inode=5,
        offset_sectors=0,
        breadcrumb=[{"inode": 5, "name": "/"}],
        entries=[],
        warnings=[],
        tool_version="tsk",
        complete=True,
        truncated=False,
    )
    assert listing.to_dict()["trust"] == TRUST_LABEL

    metadata = MetadataResult(
        evidence_id="ev_0123456789ab",
        inode=60734,
        summary={},
        raw="raw",
        raw_truncated=False,
        warnings=[],
        tool_version="tsk",
    )
    assert metadata.to_dict()["trust"] == TRUST_LABEL

    extraction = ExtractionResult(
        evidence_id="ev_0123456789ab",
        case_id="case01",
        inode=60021,
        name="BOOTNXT",
        output_path="/tmp/out",
        relative_path="cases/case01/exports/out",
        size=1,
        sha256="a" * 64,
        source_size=1,
        tool_version="tsk",
        extracted_at=utc_now_iso(),
        untrusted=True,
    )
    payload = extraction.to_dict()
    assert payload["trust"] == TRUST_LABEL
    assert payload["untrusted"] is True

    record = EvidenceRecord(
        evidence_id="ev_0123456789ab",
        resolved_source_path="/home/ubuntu/test/disk.E01",
        filename="disk.E01",
        extension=".e01",
        source_sha256="a" * 64,
        source_size=1,
        source_mtime_ns=1,
        format="FTK Imager",
        media_size=1,
        sector_size=512,
        md5=None,
        sha1=None,
        ewfinfo_version=None,
        ewfinfo_duration_ms=0.0,
        ewfinfo_command={},
        raw_exposure_path="/home/ubuntu/mnt/ewf/ewf1",
        exposure_mode="explicit",
        exposure_verified_at=utc_now_iso(),
        exposure_details={},
        layout=Layout(
            scope="volume", filesystem="NTFS", offset_sectors=0, method="fsstat"
        ),
        registered_at=utc_now_iso(),
        status="ready",
        warnings=[],
    )
    assert record.to_dict()["trust"] == TRUST_LABEL


def test_index_models_carry_trust_label() -> None:
    status = IndexStatus(
        evidence_id="ev_0123456789ab",
        found=True,
        status="ready",
        stale=False,
        queryable=True,
        complete=True,
    )
    assert status.to_dict()["trust"] == INDEX_TRUST_LABEL

    paginated = PaginatedEntries(
        results=[],
        total=0,
        page=1,
        page_size=100,
        index_status=status,
        complete=True,
    )
    assert paginated.to_dict()["trust"] == INDEX_TRUST_LABEL

    start = IndexStartResult(
        started=True, scan_id="scan1", status=status
    )
    assert start.to_dict()["trust"] == INDEX_TRUST_LABEL
