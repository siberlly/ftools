from __future__ import annotations

import io

from fastapi.testclient import TestClient

from dfir_browser.web.app import create_app
from pcap_helpers import (
    CLIENT, SERVER, basic_auth, classic_capture, dns_query, http_request,
    http_response, smtp_session, tcp_frame, udp_frame,
)
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def _capture() -> bytes:
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(16))
    frames = [
        tcp_frame(sport=40000, dport=80, seq=1,
                  payload=http_request("GET", "/page.html?ref=mail")),
        tcp_frame(SERVER, CLIENT, 80, 40000, 500,
                  http_response(200, "text/html", b"<html>page</html>")),
        tcp_frame(sport=40001, dport=80, seq=1,
                  payload=http_request("GET", "/img.png")),
        tcp_frame(SERVER, CLIENT, 80, 40001, 500,
                  http_response(200, "image/png", png)),
        tcp_frame(sport=40500, dport=25, seq=1, payload=smtp_session()),
        udp_frame(payload=dns_query("lookup.example.test")),
    ]
    return classic_capture(frames)


def test_artifact_sections_render_and_serve(tmp_path):
    data = _capture()
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    try:
        base = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap/artifacts"
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get(base.replace("/pcap/artifacts", "/pcap/analyze"))
            assert page.status_code == 200
            for tab in ("images", "messages", "credentials", "parameters", "keywords"):
                assert f'data-analysis-tab="{tab}"' in page.text
            assert "data-pcap-artifacts-base" in page.text

            summary = client.get(base)
            assert summary.status_code == 200
            sections = summary.json()["sections"]
            assert sections["images"]["count"] == 1
            assert sections["files"]["count"] == 1
            assert sections["messages"]["count"] >= 2
            assert sections["credentials"]["count"] >= 1
            assert sections["dns"]["count"] == 1

            files = client.get(base + "/files")
            assert files.json()["total"] == 1
            images = client.get(base + "/files", params={"kind": "image"})
            assert [i["name"] for i in images.json()["items"]] == ["img.png"]

            messages = client.get(base + "/messages")
            assert messages.json()["total"] >= 2

            creds = client.get(base + "/credentials")
            assert creds.json()["total"] >= 1
            assert all(item["secret"] is None for item in creds.json()["items"])

            params = client.get(base + "/parameters", params={"source": "http_query"})
            assert any(p["name"] == "ref" for p in params.json()["items"])

            keywords = client.get(base + "/keywords", params={"query": "lookup"})
            assert keywords.json()["total"] >= 1
            assert any(hit["value"] == "lookup.example.test"
                       for hit in keywords.json()["items"])

            bad = client.get(base + "/parameters", params={"source": "bogus"})
            assert bad.status_code == 400
    finally:
        services.cleanup()


def test_credential_reveal_local_only_and_redacted_by_default(tmp_path):
    data = _capture()
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    try:
        base = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap/artifacts"
        with TestClient(create_app(services.settings, services)) as client:
            listing = client.get(base + "/credentials").json()
            assert "hunter2" not in client.get(base + "/credentials").text
            assert "hunter2" not in str(listing)
            # The default test client is loopback, but reveal requires explicit confirmation.
            unconfirmed = client.get(base + "/credentials/1")
            assert unconfirmed.status_code == 400
            assert "confirm=1" in unconfirmed.json()["error"]
            revealed = client.get(base + "/credentials/1", params={"confirm": 1})
            assert revealed.status_code == 200
            assert revealed.headers["cache-control"] == "no-store"
            assert revealed.json()["secret"] in {"hunter2", "s3cret", "fr4nk"} or \
                revealed.json()["secret"]
            audit_text = services.settings.audit_file().read_text(encoding="utf-8")
            assert "pcap_credential_reveal" in audit_text
            assert "hunter2" not in audit_text
    finally:
        services.cleanup()


def test_case_artifact_endpoints(tmp_path):
    data = _capture()
    services, _ = build_preview_services(tmp_path, {})
    try:
        item = services.cases.add_file("case01", "traffic.pcap", io.BytesIO(data))
        base = f"/cases/case01/files/{item['id']}/pcap/artifacts"
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get(f"/cases/case01/files/{item['id']}/analyze")
            assert page.status_code == 200
            assert "data-analysis-tab=\"messages\"" in page.text
            assert client.get(base).json()["sections"]["images"]["count"] == 1
            assert client.get(base + "/files", params={"kind": "image"}).json()["total"] == 1
            assert client.get(base + "/messages").json()["total"] >= 2
            assert client.get(base + "/parameters").status_code == 200
            assert client.get(base + "/keywords", params={"query": "page"}).json()["total"] >= 1
    finally:
        services.cleanup()
