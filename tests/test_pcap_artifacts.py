from __future__ import annotations

import json

import pytest

from dfir_browser.core.pcap_artifacts import build_artifacts, dns_parameters
from dfir_browser.core.pcap_service import PcapService
from dfir_browser.core.pcap_text import analyze_flows, parse_email
from pcap_helpers import (
    CLIENT, SERVER, application_data, basic_auth, classic_capture, client_hello,
    dns_query, http_request, http_response, smtp_session, tcp_frame, udp_frame,
)


def _write(tmp_path, frames, name="capture.pcap"):
    path = tmp_path / name
    path.write_bytes(classic_capture(frames))
    return path


def _http_frames():
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(24))
    return [
        tcp_frame(sport=40000, dport=80, seq=1,
                  payload=http_request("GET", "/index.html?q=search&lang=en")),
        tcp_frame(SERVER, CLIENT, 80, 40000, 500,
                  http_response(200, "text/html", b"<html>hi</html>")),
        tcp_frame(sport=40001, dport=80, seq=1,
                  payload=http_request("GET", "/logo.png")),
        tcp_frame(SERVER, CLIENT, 80, 40001, 500,
                  http_response(200, "image/png", png)),
        tcp_frame(sport=40002, dport=80, seq=1,
                  payload=http_request("POST", "/login",
                                       headers={"Content-Type": "application/x-www-form-urlencoded",
                                                "Authorization": basic_auth("bob:s3cret")},
                                       body=b"user=bob&password=s3cret")),
        tcp_frame(SERVER, CLIENT, 80, 40002, 500,
                  http_response(200, "text/plain", b"welcome")),
    ]


def test_files_and_images_have_hashes_and_provenance(tmp_path):
    path = _write(tmp_path, _http_frames())
    result = build_artifacts(path)
    assert [f["name"] for f in result["files"]] == ["index.html", "login.txt"]
    assert [i["name"] for i in result["images"]] == ["logo.png"]
    for item in result["files"] + result["images"]:
        assert len(item["sha256"]) == 64
        assert item["session_id"] is not None
        assert item["first_packet"] is not None
        assert item["complete"] in (True, False)
    image = result["images"][0]
    assert image["media_type"] == "image/png"


def test_http_query_and_form_parameters(tmp_path):
    path = _write(tmp_path, _http_frames())
    result = build_artifacts(path)
    names = {(p["source"], p["name"], p["value"]) for p in result["parameters"]}
    assert ("http_query", "q", "search") in names
    assert ("http_query", "lang", "en") in names
    assert ("http_form", "user", "bob") in names
    assert ("http_form", "password", "[redacted]") in names
    # Parameters carry packet provenance.
    assert all(p["packet"] >= 1 for p in result["parameters"] if p["source"] != "dns")


def test_http_basic_credentials_are_extracted(tmp_path):
    path = _write(tmp_path, _http_frames())
    result = build_artifacts(path)
    http = [c for c in result["credentials"] if c["protocol"] == "HTTP"]
    assert len(http) == 1
    assert http[0]["username"] == "bob"
    assert http[0]["secret"] == "s3cret"
    assert http[0]["confidence"] == "high"


def test_messages_from_http_transactions(tmp_path):
    path = _write(tmp_path, _http_frames())
    result = build_artifacts(path)
    http_messages = [m for m in result["messages"] if m["protocol"] == "HTTP"]
    assert len(http_messages) == 3
    assert any("/index.html" in m["subject"] for m in http_messages)
    assert any(m["body_preview"] == "welcome" for m in http_messages)


def test_smtp_message_and_credentials(tmp_path):
    client_stream = smtp_session(username="alice", secret="hunter2",
                                 subject="Quarterly report", body="please review")
    frames = [
        tcp_frame(sport=40500, dport=25, seq=1, payload=client_stream),
    ]
    path = _write(tmp_path, frames, "smtp.pcap")
    result = build_artifacts(path)
    assert len(result["messages"]) == 1
    message = result["messages"][0]
    assert message["protocol"] == "SMTP"
    assert message["subject"] == "Quarterly report"
    assert "please review" in message["body_preview"]
    assert message["complete"] is True
    creds = [c for c in result["credentials"] if c["protocol"] == "SMTP"]
    assert len(creds) == 1
    assert creds[0]["username"] == "alice"
    assert creds[0]["secret"] == "hunter2"


def test_ftp_and_pop3_credentials():
    flows = {
        1: {"endpoints": (( "192.0.2.10", 40001), ("198.51.100.20", 21)),
            "parts": ([("USER frank\r\nPASS fr4nk\r\n".encode(), )], []),
            "sizes": [0, 0], "first_packet": 1, "incomplete": False, "session_id": 1},
    }
    # Build the canonical parts structure: two directions of (seq, payload) lists.
    flows[1]["parts"] = (
        [(1, b"USER frank\r\nPASS fr4nk\r\n")],
        [(1, b"230 logged in\r\n")],
    )
    result = analyze_flows(flows)
    assert len(result["credentials"]) == 1
    cred = result["credentials"][0]
    assert cred["protocol"] == "FTP"
    assert cred["username"] == "frank"
    assert cred["secret"] == "fr4nk"


def test_imap_login_credentials():
    client = b'a1 LOGIN "user@example.test" "pa ss"\r\n'
    flows = {
        1: {"endpoints": (("192.0.2.10", 40100), ("198.51.100.20", 143)),
            "parts": ([(1, client)], [(1, b"a1 OK done\r\n")]),
            "sizes": [0, 0], "first_packet": 1, "incomplete": False, "session_id": 1},
    }
    result = analyze_flows(flows)
    cred = [c for c in result["credentials"] if c["protocol"] == "IMAP"][0]
    assert cred["username"] == "user@example.test"
    assert cred["secret"] == "pa ss"


def test_implicit_tls_service_is_marked_unsupported():
    flows = {
        1: {"endpoints": (("192.0.2.10", 40555), ("198.51.100.20", 993)),
            "parts": ([(1, b"encrypted")], [(1, b"encrypted")]),
            "sizes": [0, 0], "first_packet": 1, "incomplete": False, "session_id": 1},
    }
    result = analyze_flows(flows)
    assert any(item["protocol"] == "IMAP" and item["port"] == 993
               for item in result["unsupported"])
    assert result["credentials"] == []


def test_parse_email_metadata():
    parsed = parse_email(b"From: Alice <a@x.test>\r\nTo: Bob <b@y.test>, c@z.test\r\n"
                         b"Subject: Hi\r\nDate: Wed, 1 Jan 2020\r\n\r\nbody")
    assert parsed["sender"] == "Alice <a@x.test>"
    assert "Bob <b@y.test>" in parsed["recipients"]
    assert parsed["subject"] == "Hi"
    assert parsed["body_preview"] == "body"


def test_dns_parameters_from_inventory_rows():
    rows = [
        {"packet": 1, "qname": "a.example.test", "qtype": 1, "qtype_name": "A",
         "response": False, "dst_ip": "8.8.8.8", "session_id": 3},
        {"packet": 2, "qname": "a.example.test", "qtype": 1, "qtype_name": "A",
         "response": True, "dst_ip": "192.0.2.10", "session_id": 3},
    ]
    params = dns_parameters(rows)
    assert len(params) == 1
    assert params[0]["name"] == "a.example.test"
    assert params[0]["value"] == "A"
    assert params[0]["packet"] == 1


def test_service_redacts_secret_in_listing_and_reveals_explicitly(tmp_path):
    frames = _http_frames() + [
        tcp_frame(sport=40500, dport=25, seq=1, payload=smtp_session()),
    ]
    path = _write(tmp_path, frames)
    service = PcapService(tmp_path / "pcap.db")
    listing = service.credentials(path)
    assert listing["total"] >= 2
    assert all(item["secret"] is None and item["redacted"] for item in listing["items"])
    serialized = json.dumps(listing)
    assert "s3cret" not in serialized and "hunter2" not in serialized
    revealed = service.reveal_credential(path, 1)
    assert revealed["secret"] in ("s3cret", "hunter2")


def test_keyword_search_reports_provenance(tmp_path):
    frames = _http_frames() + [udp_frame(payload=dns_query("needle.example.test"))]
    path = _write(tmp_path, frames)
    service = PcapService(tmp_path / "pcap.db")
    result = service.keywords(path, "needle")
    assert result["total"] >= 1
    assert all("packet" in hit for hit in result["items"])
    dns_hit = [h for h in result["items"] if h["section"] == "dns"][0]
    assert dns_hit["value"] == "needle.example.test"
    assert dns_hit["packet"] >= 1
    # Empty keyword is rejected rather than returning everything.
    with pytest.raises(ValueError):
        service.keywords(path, "  ")


def test_artifact_counts_and_empty_sections(tmp_path):
    frames = [
        tcp_frame(sport=40600, dport=443, seq=1, payload=client_hello("secure.test")),
        tcp_frame(SERVER, CLIENT, 443, 40600, 1, application_data(), flags=0x12),
    ]
    path = _write(tmp_path, frames)
    service = PcapService(tmp_path / "pcap.db")
    summary = service.artifact_summary(path)
    assert summary["sections"]["files"]["count"] == 0
    assert summary["sections"]["files"]["state"] == "empty"
    assert summary["sections"]["messages"]["state"] == "empty"
    assert summary["sections"]["hosts"]["count"] >= 2


def test_service_artifacts_are_not_rebuilt_without_change(tmp_path, monkeypatch):
    path = _write(tmp_path, _http_frames())
    service = PcapService(tmp_path / "pcap.db")
    assert service.files(path)["total"] == 2
    monkeypatch.setattr(
        "dfir_browser.core.pcap_service.build_artifacts",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected rebuild")),
    )
    assert service.images(path)["total"] == 1
    assert service.messages(path)["total"] >= 1


def test_pagination_and_validation(tmp_path):
    path = _write(tmp_path, _http_frames())
    service = PcapService(tmp_path / "pcap.db")
    page = service.files(path, page_size=1)
    assert page["total"] == 2 and len(page["items"]) == 1 and page["has_more"] is True
    with pytest.raises(ValueError):
        service.files(path, kind="bogus")
    with pytest.raises(ValueError):
        service.parameters(path, source="bogus")
    with pytest.raises(ValueError):
        service.messages(path, page=0)
