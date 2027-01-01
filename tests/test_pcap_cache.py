from __future__ import annotations

import sqlite3
import struct
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from dfir_browser.core import pcap_artifacts, pcap_inventory, pcap_service
from dfir_browser.core.pcap_service import (
    CAPTURE_INDEX_VERSION,
    PcapService,
)
from pcap_helpers import (
    CLIENT, SERVER, classic_capture, http_request, http_response,
    tcp_frame, udp_frame, dns_query,
)


def _frames() -> list[bytes]:
    return [
        tcp_frame(sport=40000, dport=80, seq=1,
                  payload=http_request("GET", "/index.html")),
        tcp_frame(SERVER, CLIENT, 80, 40000, 500,
                  http_response(200, "text/plain", b"ok")),
        udp_frame(payload=dns_query("cache.example.test")),
    ]


def _capture_bytes() -> bytes:
    return classic_capture(_frames())


def test_first_request_indexes_and_second_request_hits_all_layers(tmp_path, monkeypatch):
    path = tmp_path / "capture.pcap"
    path.write_bytes(_capture_bytes())
    db_path = tmp_path / "index" / "pcap.db"
    service = PcapService(db_path)

    calls = {"digest": 0, "inventory": 0, "artifacts": 0}
    original_digest = service._digest

    def counted_digest(p):
        calls["digest"] += 1
        return original_digest(p)

    original_inventory = pcap_service.build_inventory
    original_artifacts = pcap_service.build_artifacts

    def counted_inventory(p):
        calls["inventory"] += 1
        return original_inventory(p)

    def counted_artifacts(p, **kwargs):
        calls["artifacts"] += 1
        return original_artifacts(p, **kwargs)

    monkeypatch.setattr(service, "_digest", counted_digest)
    monkeypatch.setattr(pcap_service, "build_inventory", counted_inventory)
    monkeypatch.setattr(pcap_service, "build_artifacts", counted_artifacts)

    summary1 = service.summary(path)
    inventory1 = service.inventory(path)
    artifacts1 = service.artifact_summary(path)
    assert calls == {"digest": 3, "inventory": 1, "artifacts": 1}

    # Every layer must now be a pure cache hit.
    assert service.summary(path) == summary1
    assert service.inventory(path) == inventory1
    assert service.artifact_summary(path) == artifacts1
    assert service.packet_page(path, protocol="UDP")["rows"][0]["number"] == 3
    assert calls == {"digest": 3, "inventory": 1, "artifacts": 1}


def test_changed_capture_invalidates_every_layer(tmp_path, monkeypatch):
    path = tmp_path / "capture.pcap"
    path.write_bytes(_capture_bytes())
    service = PcapService(tmp_path / "index" / "pcap.db")
    original_digest = service._digest
    digests: list[str] = []

    def counted_digest(p):
        value = original_digest(p)
        digests.append(value)
        return value

    monkeypatch.setattr(service, "_digest", counted_digest)

    first_summary = service.summary(path)
    service.inventory(path)
    service.artifact_summary(path)
    assert len(digests) == 3
    assert first_summary["packets"] == 3

    # Replace the capture with a different packet count and size.
    frames = _frames() + [udp_frame(payload=dns_query("second.example.test"))]
    path.write_bytes(classic_capture(frames))
    second_summary = service.summary(path)
    inventory = service.inventory(path)
    artifacts = service.artifact_summary(path)
    assert second_summary["packets"] == 4
    assert inventory["packet_count"] == 4
    assert artifacts["packet_count"] == 4
    assert len(digests) == 6
    assert service.packet_page(path)["rows"][-1]["number"] == 4


def test_parser_version_invalidates_cached_rows(tmp_path, monkeypatch):
    path = tmp_path / "capture.pcap"
    path.write_bytes(_capture_bytes())
    db_path = tmp_path / "index" / "pcap.db"
    service = PcapService(db_path)

    service.summary(path)
    service.inventory(path)
    service.artifact_summary(path)
    key = str(path.resolve())

    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT format_version FROM captures WHERE path=?", (key,)
        ).fetchone()[0] == CAPTURE_INDEX_VERSION
        db.execute("UPDATE captures SET format_version=0 WHERE path=?", (key,))
        db.execute("UPDATE inventory SET format_version=0 WHERE path=?", (key,))
        db.execute("UPDATE artifact_meta SET format_version=0 WHERE path=?", (key,))

    calls = {"digest": 0}
    original_digest = service._digest

    def counted_digest(p):
        calls["digest"] += 1
        return original_digest(p)

    monkeypatch.setattr(service, "_digest", counted_digest)
    assert service.summary(path)["packets"] == 3
    assert service.inventory(path)["packet_count"] == 3
    assert service.artifact_summary(path)["packet_count"] == 3
    assert calls["digest"] == 3

    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT format_version FROM captures WHERE path=?", (key,)
        ).fetchone()[0] == CAPTURE_INDEX_VERSION
        assert db.execute(
            "SELECT format_version FROM inventory WHERE path=?", (key,)
        ).fetchone()[0] == pcap_inventory.INVENTORY_VERSION
        assert db.execute(
            "SELECT format_version FROM artifact_meta WHERE path=?", (key,)
        ).fetchone()[0] == pcap_artifacts.ARTIFACT_VERSION


def test_concurrent_requests_build_once_and_return_identical_results(tmp_path, monkeypatch):
    path = tmp_path / "capture.pcap"
    path.write_bytes(_capture_bytes())
    service = PcapService(tmp_path / "index" / "pcap.db")

    calls = {"inventory": 0, "artifacts": 0}
    guard = threading.Lock()
    original_inventory = pcap_service.build_inventory
    original_artifacts = pcap_service.build_artifacts

    def slow_inventory(p):
        with guard:
            calls["inventory"] += 1
        time.sleep(0.05)
        return original_inventory(p)

    def slow_artifacts(p, **kwargs):
        with guard:
            calls["artifacts"] += 1
        time.sleep(0.05)
        return original_artifacts(p, **kwargs)

    monkeypatch.setattr(pcap_service, "build_inventory", slow_inventory)
    monkeypatch.setattr(pcap_service, "build_artifacts", slow_artifacts)

    def work(_):
        inventory = service.inventory(path)
        artifacts = service.artifact_summary(path)
        summary = service.summary(path)
        return inventory["packet_count"], artifacts["packet_count"], summary["packets"]

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(work, range(6)))

    assert results == [(3, 3, 3)] * 6
    assert calls == {"inventory": 1, "artifacts": 1}
    assert service.artifact_summary(path)["packet_count"] == 3
    assert calls == {"inventory": 1, "artifacts": 1}


def test_cache_result_matches_fresh_rebuild(tmp_path):
    path = tmp_path / "capture.pcap"
    path.write_bytes(_capture_bytes())
    cached = PcapService(tmp_path / "cached" / "pcap.db")
    first = {
        "summary": cached.summary(path),
        "inventory": cached.inventory(path),
        "artifacts": cached.artifact_summary(path),
    }
    # Warm call must equal the post-build value.
    assert {
        "summary": cached.summary(path),
        "inventory": cached.inventory(path),
        "artifacts": cached.artifact_summary(path),
    } == first

    fresh = PcapService(tmp_path / "fresh" / "pcap.db")
    rebuilt = {
        "summary": fresh.summary(path),
        "inventory": fresh.inventory(path),
        "artifacts": fresh.artifact_summary(path),
    }
    for key in first:
        a, b = dict(first[key]), dict(rebuilt[key])
        a.pop("built_at", None)
        b.pop("built_at", None)
        assert a == b


def test_legacy_capture_schema_is_migrated_and_rebuilt(tmp_path):
    path = tmp_path / "capture.pcap"
    path.write_bytes(_capture_bytes())
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as db:
        db.execute(
            """
            CREATE TABLE captures (
              path TEXT PRIMARY KEY, size INTEGER NOT NULL,
              mtime_ns INTEGER NOT NULL, ctime_ns INTEGER NOT NULL,
              sha256 TEXT NOT NULL, summary TEXT NOT NULL, http_metadata TEXT
            )
            """
        )
        db.execute(
            "INSERT INTO captures VALUES (?,?,?,?,?,?,NULL)",
            (str(path.resolve()), 1, 1, 1, "old", "{}"),
        )
    service = PcapService(db_path)
    with sqlite3.connect(db_path) as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(captures)")}
        assert "format_version" in columns
        # Legacy row is tagged with format_version 0, so it is not trusted.
        assert db.execute(
            "SELECT format_version FROM captures WHERE path=?",
            (str(path.resolve()),),
        ).fetchone()[0] == 0
    assert service.summary(path)["packets"] == 3
    with sqlite3.connect(db_path) as db:
        assert db.execute(
            "SELECT format_version FROM captures WHERE path=?",
            (str(path.resolve()),),
        ).fetchone()[0] == CAPTURE_INDEX_VERSION
