from __future__ import annotations

import io
import struct

import pytest
from mcp.server.fastmcp.exceptions import ToolError

import dfir_browser.mcp_server as mcp_server
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def _capture() -> bytes:
    ip = bytes.fromhex("450000280000000040060000c0000201c6336402")
    tcp = struct.pack("!HH", 12345, 80) + bytes(16)
    frame = bytes(12) + b"\x08\x00" + ip + tcp
    return (b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 65535, 1)
            + struct.pack("<IIII", 1_700_000_000, 0, len(frame), len(frame)) + frame)


def test_mcp_pcap_evidence_and_case_sources(tmp_path, monkeypatch):
    data = _capture()
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        entry = entry_id(services, BINARY_PATH)
        source = {"evidence_id": record.evidence_id, "entry_id": entry}
        summary = mcp_server.pcap_summary(**source)
        assert summary["packets"] == 1
        assert summary["trust"] == "untrusted_evidence_data"
        page = mcp_server.pcap_packets(**source, limit=1)
        assert page["rows"][0]["number"] == 1
        assert mcp_server.pcap_packet_detail(1, **source)["number"] == 1
        assert mcp_server.pcap_http_objects(**source)["total"] == 0

        item = services.cases.add_file("case01", "capture.pcap", io.BytesIO(data))
        case = {"case_id": "case01", "item_id": item["id"]}
        assert mcp_server.pcap_summary(**case)["packets"] == 1
        assert mcp_server.pcap_packets(**case)["rows"][0]["number"] == 1
        with pytest.raises(ToolError):
            mcp_server.pcap_summary(**source, **case)
        with pytest.raises(ToolError):
            mcp_server.pcap_packets(**case, limit=201)
        with pytest.raises(ToolError):
            mcp_server.pcap_packet_detail(2, **case)
    finally:
        services.cleanup()
