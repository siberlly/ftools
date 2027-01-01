from __future__ import annotations

import io

import pytest
from fastapi.testclient import TestClient

from dfir_browser.core.errors import DFIRError
from dfir_browser.core.log_reader import read_log
from dfir_browser.web.app import create_app
from platform_helpers import EVIDENCE, EVIDENCE_OTHER_CASE, EVIDENCE_SIBLING, seed_services


def test_physical_lines_search_pagination_and_unicode(tmp_path):
    path = tmp_path / "access.log"
    path.write_text("".join(f"row {n}: {'203.0.113.45' if n % 7 == 0 else 'bình thường'}\n"
                            for n in range(1, 5002)), encoding="utf-8")
    first = read_log(path, start_line=2198, limit=2)
    assert [r["line"] for r in first["rows"]] == [2198, 2199]
    assert first["next_line"] == 2200 and first["has_more"]
    found = read_log(path, start_line=first["next_line"], query="203.0.113.45", limit=2)
    assert [r["line"] for r in found["rows"]] == [2205, 2212]
    end = read_log(path, start_line=5001)
    assert end["eof"] and len(end["rows"]) == 1
    assert read_log(path, query="BÌNH", limit=1)["rows"][0]["line"] == 1
    path.write_text("replaced\n", encoding="utf-8")
    assert read_log(path)["rows"][0]["text"] == "replaced"


def test_bom_long_lines_and_bounded_response(tmp_path):
    path = tmp_path / "unicode.log"
    path.write_text("dòng một\r\ndòng hai\r\n", encoding="utf-16")
    assert read_log(path, start_line=2)["rows"] == [{"line": 2, "text": "dòng hai", "truncated": False}]
    path.write_text("a" * 200000 + "\nnext\n", encoding="utf-8")
    result = read_log(path)
    assert result["rows"][0]["truncated"] and len(result["rows"][0]["text"]) == 8192
    assert result["rows"][1]["line"] == 2 and result["rows"][1]["text"] == "next"
    path.write_text(("b" * 9000 + "\n") * 100, encoding="utf-8")
    bounded = read_log(path, limit=500)
    assert len(bounded["rows"]) <= 33 and bounded["has_more"]


def test_binary_and_invalid_inputs_rejected(tmp_path):
    path = tmp_path / "binary"
    path.write_bytes(b"\x00\x01\x02\xff")
    with pytest.raises(DFIRError, match="binary"):
        read_log(path)
    for args in ({"start_line": 0}, {"limit": 501}, {"query": "x" * 301}):
        with pytest.raises(DFIRError):
            read_log(path, **args)


def test_scan_budget_can_continue_from_checkpoint(tmp_path, monkeypatch):
    import dfir_browser.core.log_reader as reader
    path = tmp_path / "large.log"
    path.write_text(("x" * 100 + "\n") * 5000 + "needle\n", encoding="utf-8")
    monkeypatch.setattr(reader, "MAX_SCAN_BYTES", 130000)
    start = 1
    for _ in range(8):
        result = read_log(path, start_line=start, query="needle")
        if result["rows"]:
            assert result["rows"][0]["line"] == 5001
            break
        assert result["has_more"] and result["next_line"] > start
        start = result["next_line"]
    else:
        pytest.fail("Search did not advance through bounded pages")


def test_log_endpoints_scope_citations_and_binary(tmp_path, monkeypatch):
    services, _ = seed_services(tmp_path, monkeypatch=monkeypatch)
    try:
        item = services.cases.add_file("case01", "fw01.log", io.BytesIO(
            b'first\n203.0.113.45 DPT=443\n<script>alert("evidence")</script>\n'))
        live = services.live_investigation
        session = live.start_session(case_id="case01", objective="Read cited evidence", evidence_ids=[EVIDENCE])
        sid = session["session"]["session_id"]
        with TestClient(create_app(services.settings, services)) as client:
            url = f"/api/live/sessions/{sid}/artifact/log"
            result = client.get(url, params={"kind": "case_file", "item_id": item["id"], "start_line": 2})
            assert result.status_code == 200, result.text
            assert result.json()["rows"][0]["line"] == 2
            assert result.json()["sha256"] == item["sha256"]
            assert result.headers["cache-control"] == "no-store"
            assert client.get(url, params={"kind": "case_file", "item_id": item["id"], "case_id": "other"}).status_code == 409
            for eid in (EVIDENCE_OTHER_CASE, EVIDENCE_SIBLING):
                denied = client.get(url, params={"kind": "filesystem_entry", "evidence_id": eid, "entry_id": 1})
                assert denied.status_code == 409
            path = tmp_path / "source.log"
            path.write_text("original line\nexact citation\n", encoding="utf-8")
            from types import SimpleNamespace
            monkeypatch.setattr(type(services.preview), "log_path", lambda self, record, entry_id: (path, SimpleNamespace(full_path="var/log/source.log")))
            fs = client.get(url, params={"kind": "filesystem_entry", "evidence_id": EVIDENCE, "entry_id": 1, "start_line": 2})
            assert fs.status_code == 200 and fs.json()["rows"][0]["text"] == "exact citation"
            direct = client.get(f"/api/evidence/{EVIDENCE}/entries/1/log", params={"start_line": 2})
            assert direct.status_code == 200 and direct.json()["rows"][0]["text"] == "exact citation"
            full_page = client.get(f"/evidence/{EVIDENCE}/entries/1/log?line=2")
            assert full_page.status_code == 200 and "data-log-reader-url" in full_page.text
            standalone = client.get(f"/api/cases/case01/files/{item['id']}/log", params={"query": "DPT=443"})
            assert standalone.json()["rows"][0]["line"] == 2
            page = client.get(f"/cases/case01/files/{item['id']}/preview")
            assert 'data-log-reader-url=' in page.text and '<script>alert("evidence")</script>' not in page.text
            binary = services.cases.add_file("case01", "binary.dat", io.BytesIO(b"\x00\x01\x02"))
            response = client.get(url, params={"kind": "case_file", "item_id": binary["id"]})
            assert response.status_code == 400 and response.json()["error"]["code"] == "log_binary_file"
    finally:
        services.cleanup()
