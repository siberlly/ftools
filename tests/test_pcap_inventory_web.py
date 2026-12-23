from __future__ import annotations

import io

from fastapi.testclient import TestClient

from dfir_browser.web.app import create_app
from pcap_helpers import (
    CLIENT, DNS_SERVER, SERVER, classic_capture, client_hello, dns_query,
    dns_response, server_hello, tcp_frame, udp_frame,
)
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def _capture() -> bytes:
    frames = [
        tcp_frame(sport=40003, dport=443, seq=1, payload=client_hello("web.test"),
                  flags=0x02),
        tcp_frame(SERVER, CLIENT, 443, 40003, 1, server_hello(), flags=0x12),
        udp_frame(payload=dns_query("web.test")),
        udp_frame(DNS_SERVER, CLIENT, 53, 5000, dns_response("web.test")),
    ]
    return classic_capture(frames)


def test_evidence_inventory_endpoints(tmp_path):
    data = _capture()
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    try:
        base = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap"
        with TestClient(create_app(services.settings, services)) as client:
            hosts = client.get(base + "/hosts")
            assert hosts.status_code == 200
            assert hosts.json()["total"] == 3

            flows = client.get(base + "/flows", params={"protocol": "tcp"})
            assert flows.status_code == 200
            assert flows.json()["items"][0]["tls_sni"] == "web.test"

            dns = client.get(base + "/dns", params={"qname": "web.test"})
            assert dns.status_code == 200 and dns.json()["total"] == 2

            tls = client.get(base + "/tls")
            assert tls.status_code == 200
            assert tls.json()["items"][0]["sni"] == "web.test"

            bad = client.get(base + "/hosts", params={"page_size": 9999})
            assert bad.status_code == 400
            bad_filter = client.get(base + "/flows", params={"protocol": "sctp"})
            assert bad_filter.status_code == 400

            page = client.get(base + "/analyze")
            assert page.status_code == 200
            assert 'data-analysis-tab="hosts"' in page.text
            assert 'data-analysis-tab="dns"' in page.text
            assert 'data-analysis-tab="tls"' in page.text
            assert 'data-pcap-hosts-url=' in page.text
    finally:
        services.cleanup()


def test_case_inventory_endpoints(tmp_path):
    data = _capture()
    services, _ = build_preview_services(tmp_path, {})
    try:
        item = services.cases.add_file("case01", "traffic.pcap", io.BytesIO(data))
        base = f"/cases/case01/files/{item['id']}/pcap"
        with TestClient(create_app(services.settings, services)) as client:
            assert client.get(base + "/hosts").json()["total"] == 3
            assert client.get(base + "/flows").json()["total"] >= 1
            assert client.get(base + "/dns").json()["total"] == 2
            assert client.get(base + "/tls").json()["items"][0]["sni"] == "web.test"
            page = client.get(f"/cases/case01/files/{item['id']}/analyze")
            assert 'data-pcap-flows-url=' in page.text
    finally:
        services.cleanup()
