from __future__ import annotations

import io

import pytest
from mcp.server.fastmcp.exceptions import ToolError

import dfir_browser.mcp_server as mcp_server
from pcap_helpers import (
    CLIENT, SERVER, basic_auth, classic_capture, dns_query, http_request,
    http_response, smtp_session, tcp_frame, udp_frame,
)
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def _capture() -> bytes:
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(16))
    frames = [
        tcp_frame(sport=40000, dport=80, seq=1,
                  payload=http_request("GET", "/doc.html?q=alpha",
                                       headers={"Authorization": basic_auth("eve:pa55")})),
        tcp_frame(SERVER, CLIENT, 80, 40000, 500,
                  http_response(200, "text/html", b"<html>doc</html>")),
        tcp_frame(sport=40001, dport=80, seq=1, payload=http_request("GET", "/pic.png")),
        tcp_frame(SERVER, CLIENT, 80, 40001, 500,
                  http_response(200, "image/png", png)),
        tcp_frame(sport=40500, dport=25, seq=1, payload=smtp_session()),
        udp_frame(payload=dns_query("mx.example.test")),
    ]
    return classic_capture(frames)


def _source(tmp_path):
    data = _capture()
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    return services, {"evidence_id": record.evidence_id,
                      "entry_id": entry_id(services, BINARY_PATH)}


def test_mcp_artifact_tools_evidence_source(tmp_path, monkeypatch):
    services, source = _source(tmp_path)
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        summary = mcp_server.pcap_artifact_summary(**source)
        assert summary["trust"] == "untrusted_evidence_data"
        sections = summary["sections"]
        assert sections["images"]["count"] == 1
        assert sections["files"]["count"] == 1
        assert sections["messages"]["count"] >= 2

        files = mcp_server.pcap_files(**source)
        assert files["total"] == 1 and files["items"][0]["name"] == "doc.html"
        assert len(files["items"][0]["sha256"]) == 64

        images = mcp_server.pcap_images(**source)
        assert [i["name"] for i in images["items"]] == ["pic.png"]

        messages = mcp_server.pcap_messages(**source)
        assert messages["total"] >= 2
        assert any(m["protocol"] == "SMTP" for m in messages["items"])

        creds = mcp_server.pcap_credentials(**source)
        assert creds["total"] >= 2
        # MCP listing never returns secrets.
        assert all(item["secret"] is None for item in creds["items"])
        assert "pa55" not in str(creds) and "hunter2" not in str(creds)

        params = mcp_server.pcap_parameters(**source, source="http_query")
        assert any(p["name"] == "q" and p["value"] == "alpha" for p in params["items"])

        dns_params = mcp_server.pcap_parameters(**source, source="dns")
        assert any(p["name"] == "mx.example.test" for p in dns_params["items"])

        keywords = mcp_server.pcap_keywords("mx.example", **source)
        assert keywords["total"] >= 1
    finally:
        services.cleanup()


def test_mcp_artifact_validation(tmp_path, monkeypatch):
    services, source = _source(tmp_path)
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        with pytest.raises(ToolError):
            mcp_server.pcap_files(**source, page_size=1000)
        with pytest.raises(ToolError):
            mcp_server.pcap_parameters(**source, source="bogus")
        with pytest.raises(ToolError):
            mcp_server.pcap_keywords("   ", **source)
        with pytest.raises(ToolError):
            mcp_server.pcap_files(**source, kind="weird")
    finally:
        services.cleanup()


def test_mcp_artifact_tools_case_source(tmp_path, monkeypatch):
    data = _capture()
    services, _ = build_preview_services(tmp_path, {})
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        item = services.cases.add_file("case01", "traffic.pcap", io.BytesIO(data))
        source = {"case_id": "case01", "item_id": item["id"]}
        assert mcp_server.pcap_images(**source)["total"] == 1
        assert mcp_server.pcap_messages(**source)["total"] >= 2
        assert mcp_server.pcap_credentials(**source)["total"] >= 1
        assert mcp_server.pcap_artifact_summary(**source)["sections"]["dns"]["count"] == 1
    finally:
        services.cleanup()
