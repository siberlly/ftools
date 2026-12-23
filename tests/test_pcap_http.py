from __future__ import annotations

import gzip
import io
import json
import re
import struct

from fastapi.testclient import TestClient

from dfir_browser.core.pcap_http import export_http_objects, extract_http_objects, preview_object
from dfir_browser.web.app import create_app
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def _frame(src: bytes, dst: bytes, sport: int, dport: int, seq: int, payload: bytes) -> bytes:
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, 0, 0x5018, 4096, 0, 0)
    ip = bytes.fromhex("4500") + struct.pack("!H", 20 + len(tcp) + len(payload))
    ip += bytes.fromhex("0000000040060000") + src + dst
    return bytes(12) + b"\x08\x00" + ip + tcp + payload


def _capture(frames: list[bytes]) -> bytes:
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 65535, 1)
    records = [struct.pack("<IIII", 1_700_000_000, 0, len(frame), len(frame)) + frame
               for frame in frames]
    return header + b"".join(records)


def _http_capture() -> tuple[bytes, bytes, bytes]:
    client = bytes([192, 0, 2, 1])
    server = bytes([198, 51, 100, 2])
    css = b"body { color: red; }\n"
    png = b"\x89PNG\r\n\x1a\n" + bytes(range(32))
    compressed = gzip.compress(css)
    request1 = b"GET /assets/site.css HTTP/1.1\r\nHost: example.test\r\n\r\n"
    request2 = b"GET /logo.png HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response1 = (b"HTTP/1.1 200 OK\r\nContent-Type: text/css\r\n"
                 b"Content-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
                 + f"{len(compressed):x}\r\n".encode() + compressed + b"\r\n0\r\n\r\n")
    response2 = (b"HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n"
                 + f"Content-Length: {len(png)}\r\n\r\n".encode() + png)
    frames = [
        _frame(client, server, 12345, 80, 100, request1),
        _frame(server, client, 80, 12345, 500, response1),
        _frame(server, client, 80, 12345, 500, response1),  # retransmission
        _frame(client, server, 12345, 80, 100 + len(request1), request2),
        _frame(server, client, 80, 12345, 500 + len(response1), response2),
    ]
    return _capture(frames), css, png


def test_extract_http_css_and_image(tmp_path):
    capture, css, png = _http_capture()
    path = tmp_path / "http.pcap"
    path.write_bytes(capture)
    result = extract_http_objects(path)
    assert not result["limited"]
    assert len(result["objects"]) == 2
    stylesheet, image = result["objects"]
    assert stylesheet["name"] == "site.css"
    assert stylesheet["url"] == "http://example.test/assets/site.css"
    assert stylesheet["body"] == css
    assert stylesheet["complete"] and stylesheet["decoded"]
    assert preview_object(stylesheet)["preview_text"] == css.decode()
    assert image["name"] == "logo.png"
    assert image["body"] == png
    assert preview_object(image)["preview_kind"] == "image"


def test_http_file_endpoints_for_evidence(tmp_path):
    capture, css, png = _http_capture()
    services, record = build_preview_services(tmp_path, {50012: capture})
    stub_preview_extract(services, {50012: capture})
    try:
        base = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap/files"
        with TestClient(create_app(services.settings, services)) as client:
            listing = client.get(base)
            assert listing.status_code == 200
            assert [row["name"] for row in listing.json()["files"]] == ["site.css", "logo.png"]
            detail = client.get(base + "/1")
            assert detail.status_code == 200
            assert "body { color: red; }" in detail.json()["preview_text"]
            download = client.get(base + "/1?mode=download")
            assert download.content == css
            assert download.headers["x-content-type-options"] == "nosniff"
            image = client.get(base + "/2?mode=image")
            assert image.content == png
            assert image.headers["content-type"] == "image/png"
            assert client.get(base + "/1?mode=image").status_code == 400
            assert client.get(base + "/3").status_code == 404
    finally:
        services.cleanup()


def test_http_file_endpoints_for_case_attachment(tmp_path):
    capture, css, _png = _http_capture()
    services, _ = build_preview_services(tmp_path, {})
    try:
        item = services.cases.add_file("case01", "traffic.pcap", io.BytesIO(capture))
        base = f"/cases/case01/files/{item['id']}/pcap/files"
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get(f"/cases/case01/files/{item['id']}/analyze")
            assert page.status_code == 200
            assert 'data-analysis-panel="files"' in page.text
            listing = client.get(base)
            assert listing.status_code == 200
            assert len(listing.json()["files"]) == 2
            assert client.get(base + "/1?mode=download").content == css
    finally:
        services.cleanup()


def test_export_http_objects_writes_files_and_manifest(tmp_path):
    capture, css, png = _http_capture()
    path = tmp_path / "http.pcap"
    path.write_bytes(capture)
    base = tmp_path / "exports" / "pcap"
    result = export_http_objects(path, base)
    assert result["count"] == 2
    directory = result["directory"]
    manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
    assert [row["saved_as"] for row in manifest] == ["0001_site.css", "0002_logo.png"]
    assert (directory / "0001_site.css").read_bytes() == css
    assert (directory / "0002_logo.png").read_bytes() == png
    assert all(len(row["sha256"]) == 64 for row in manifest)
    again = export_http_objects(path, base)
    assert again["directory"] != directory


def test_case_capture_export_requires_click_and_csrf(tmp_path):
    capture, css, _png = _http_capture()
    services, _ = build_preview_services(tmp_path, {})
    try:
        item = services.cases.add_file("case01", "traffic.pcap", io.BytesIO(capture))
        exports = services.policy.case_exports_dir("case01")
        base = f"/cases/case01/files/{item['id']}/pcap"
        with TestClient(create_app(services.settings, services)) as client:
            home = client.get("/")
            token = re.search(r'name="csrf_token" value="([^"]+)"', home.text).group(1)
            before = sorted(exports.rglob("*"))
            assert client.get(base + "/files").status_code == 200
            assert sorted(exports.rglob("*")) == before  # listing writes nothing
            assert client.post(base + "/export", data={}).status_code == 403
            response = client.post(base + "/export", data={"csrf_token": token})
            assert response.status_code == 200
            body = response.json()
            assert body["ok"] and body["exported"] == 2
            directory = exports / body["directory"]
            assert (directory / "0001_site.css").read_bytes() == css
            assert (directory / "manifest.json").is_file()
    finally:
        services.cleanup()


def test_evidence_capture_export_writes_to_case_exports(tmp_path):
    capture, css, _png = _http_capture()
    services, record = build_preview_services(tmp_path, {50012: capture})
    stub_preview_extract(services, {50012: capture})
    try:
        exports = services.policy.case_exports_dir(record.case_id)
        base = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap"
        with TestClient(create_app(services.settings, services)) as client:
            home = client.get("/")
            token = re.search(r'name="csrf_token" value="([^"]+)"', home.text).group(1)
            response = client.post(base + "/export", data={"csrf_token": token})
            assert response.status_code == 200
            body = response.json()
            assert body["exported"] == 2
            directory = exports / body["directory"]
            assert (directory / "0001_site.css").read_bytes() == css
    finally:
        services.cleanup()
