from __future__ import annotations

import time
from pathlib import Path

from fastapi.testclient import TestClient

from dfir_browser.core.browser_artifacts.backends import (
    BACKENDS,
    FirefoxDownloadsBackend,
)
from dfir_browser.web.app import create_app

from browser_helpers import (
    EVIDENCE as BROWSER_EVIDENCE,
    FIREFOX_PATH,
    build_browser_services,
    entry_id,
    stub_browser_extract,
    synthetic_firefox_places,
)
from registry_helpers import (
    amcache_key_records,
    build_registry_services,
    make_hive_row,
    normal_key_records,
)


def test_firefox_places_opens_history_when_downloads_empty(tmp_path):
    services, record = build_browser_services(tmp_path)
    try:
        places = tmp_path / "places.sqlite"
        synthetic_firefox_places(places)
        stub_browser_extract(services, {420: places.read_bytes()})
        eid = entry_id(services, FIREFOX_PATH)
        result = services.browser_artifacts.start_index(record, eid)
        artifact_id = result["artifact"]["artifact_id"]
        for _ in range(100):
            status = services.browser_artifacts.status(artifact_id)
            if status["status"] in {"ready", "partial", "failed"}:
                break
            time.sleep(0.05)
        assert status["status"] == "ready"
        state = services.browser_artifacts.artifact_tab_state(
            record.evidence_id, artifact_id
        )
        assert state["counts"]["history"] > 0
        assert state["counts"]["downloads"] == 0
        assert state["default_tab"] == "history"
        assert state["tab_states"]["downloads"] == "empty"
        assert state["downloads_supported"] is False
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get(f"/browser/artifacts/{artifact_id}")
            assert page.status_code == 200
            body = page.text
            assert 'id="btab-history" class="tab active"' in body
            assert 'aria-selected="true"' in body
            assert f"Lịch sử ({state['counts']['history']})" in body
            assert "Tải xuống (0)" in body
            assert "tải xuống của Firefox chưa được hỗ trợ" in body
            assert 'data-default-tab="history"' in body
            assert 'hx-get="/evidence/' in body and "/browser/history?" in body
            assert "<details class=\"browser-summary-details\">" in body
            history = client.get(
                f"/evidence/{BROWSER_EVIDENCE}/browser/history?artifact_id={artifact_id}"
            )
            assert '<details class="browser-filter-details">' in history.text
            downloads = client.get(
                f"/evidence/{BROWSER_EVIDENCE}/browser/downloads?artifact_id={artifact_id}"
            )
            assert '<details class="browser-filter-details">' in downloads.text
    finally:
        services.cleanup()


def test_firefox_downloads_backend_is_not_registered():
    # It remains intentionally unregistered until schema/fixtures are verified.
    assert FirefoxDownloadsBackend is not None
    assert "firefox_downloads" not in BACKENDS
    assert set(BACKENDS) == {"chromium_history", "firefox_places", "webcache"}


def test_registry_separates_validation_and_indexing_labels(tmp_path):
    services, record = build_registry_services(tmp_path)
    try:
        entry = services.indexer.resolve_entry_path(
            record, "Windows/appcompat/Programs/Amcache.hve"
        )
        store = services.registry_store
        hive = make_hive_row(entryid=entry.id)
        store.upsert_hive(hive)
        records = normal_key_records() + amcache_key_records()
        keys, values, amcache, error = store.index_hive(hive.hive_id, iter(records))
        assert error is None
        hive.key_count, hive.value_count, hive.amcache_count = keys, values, len(amcache)
        store.finish_hive(hive)
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get(f"/evidence/{record.evidence_id}/registry")
        assert page.status_code == 200
        body = page.text
        assert "Xác thực header" in body
        assert "Trạng thái index" in body
        assert "Header hợp lệ" in body
        assert "Chưa xác thực header" in body
        assert "Chưa index" in body
        assert "unverified" not in body.lower()
    finally:
        services.cleanup()
