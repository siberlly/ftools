from __future__ import annotations

import io

import pytest
from mcp.server.fastmcp.exceptions import ToolError

import dfir_browser.mcp_server as mcp_server
from pcap_helpers import (
    CLIENT, DNS_SERVER, SERVER, classic_capture, client_hello, dns_query,
    dns_response, pcapng_capture, server_hello, tcp_frame, udp_frame,
)
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def _capture(pcapng: bool = False) -> bytes:
    frames = [
        tcp_frame(sport=40003, dport=443, seq=1, payload=client_hello("mcp.test"),
                  flags=0x02),
        tcp_frame(SERVER, CLIENT, 443, 40003, 1, server_hello(), flags=0x12),
        udp_frame(payload=dns_query("mcp.test")),
        udp_frame(DNS_SERVER, CLIENT, 53, 5000, dns_response("mcp.test")),
    ]
    return pcapng_capture(frames) if pcapng else classic_capture(frames)


def test_mcp_inventory_tools_for_evidence_source(tmp_path, monkeypatch):
    data = _capture()
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        entry = entry_id(services, BINARY_PATH)
        source = {"evidence_id": record.evidence_id, "entry_id": entry}

        hosts = mcp_server.pcap_hosts(**source)
        assert hosts["trust"] == "untrusted_evidence_data"
        assert {row["address"] for row in hosts["items"]} == {
            "192.0.2.10", "198.51.100.20", "8.8.8.8"}
        assert hosts["total"] == 3

        flows = mcp_server.pcap_flows(**source, protocol="tcp")
        assert flows["total"] == 1
        assert flows["items"][0]["tls_sni"] == "mcp.test"

        dns = mcp_server.pcap_dns(**source, qname="mcp.test")
        assert dns["total"] == 2
        assert {item["direction"] for item in dns["items"]} == {"query", "response"}

        tls = mcp_server.pcap_tls(**source, sni="mcp")
        assert tls["total"] == 1
        assert tls["items"][0]["sni"] == "mcp.test"
        assert tls["items"][0]["encrypted"] is False

        with pytest.raises(ToolError):
            mcp_server.pcap_hosts(**source, page_size=1000)
        with pytest.raises(ToolError):
            mcp_server.pcap_flows(**source, protocol="sctp")
    finally:
        services.cleanup()


def test_mcp_inventory_tools_for_case_source(tmp_path, monkeypatch):
    data = _capture()
    services, _ = build_preview_services(tmp_path, {})
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        item = services.cases.add_file("case01", "traffic.pcap", io.BytesIO(data))
        source = {"case_id": "case01", "item_id": item["id"]}
        assert mcp_server.pcap_hosts(**source)["total"] == 3
        assert mcp_server.pcap_flows(**source, address="198.51.100.20")["total"] == 1
        assert mcp_server.pcap_dns(**source, response=True)["total"] == 1
        assert mcp_server.pcap_tls(**source)["total"] == 1
    finally:
        services.cleanup()


def test_mcp_inventory_tools_pcapng(tmp_path, monkeypatch):
    data = _capture(pcapng=True)
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        source = {"evidence_id": record.evidence_id,
                  "entry_id": entry_id(services, BINARY_PATH)}
        assert mcp_server.pcap_hosts(**source)["total"] == 3
        assert mcp_server.pcap_dns(**source)["total"] == 2
    finally:
        services.cleanup()
