from __future__ import annotations

from dataclasses import replace

import pytest

from dfir_browser.core.index_models import (
    EntryNotFoundError,
    IndexNotFoundError,
    IndexStaleError,
    InvalidPageSizeError,
    InvalidSearchQueryError,
)
from dfir_browser.core.indexer import FilesystemIndexer
from dfir_browser.core.services import build_services
from test_tree_store import DIRECTORY, FILE, EVIDENCE, SCAN, build_store, row
from test_web_tree import install_index, make_record, make_settings


@pytest.fixture
def indexed(tmp_path):
    rows = [
        row("Users", DIRECTORY),
        row("Users/Public Docs", DIRECTORY),
        row("Users/Public Docs/report 2026.txt", FILE),
        row("Users/Public Docs/100%_safe.txt", FILE),
        row("Users/Public Docs/100xxsafe.txt", FILE),
        row("Users/Public Docs/điều tra.txt", FILE),
        row("Users/Public Docs/secret.txt", FILE, deleted=True, allocated=False),
        row("Users/Public Docs/deleted-dir", DIRECTORY, deleted=True, allocated=False),
        row("Users/Public Docs/deleted-dir/child.txt", FILE),
        row("Windows", DIRECTORY),
        row("windows", DIRECTORY),
        row("windows/lower.txt", FILE),
        row("Windows/upper.txt", FILE),
        row("slash\\name.txt", FILE),
        row("duplicate.txt", FILE, inode=10),
        row("duplicate.txt", FILE, inode=11, deleted=True, allocated=False),
        *[row(f"many{i:02}.txt", FILE) for i in range(8)],
    ]
    indexer = object.__new__(FilesystemIndexer)
    indexer.store = build_store(tmp_path, rows)
    indexer._tree_status = lambda record: (None, SCAN)
    return indexer, make_record()


def test_windows_normalization_and_exact_case_first(indexed):
    indexer, record = indexed
    result = indexer.tree_path(record, r"C:\users\Public Docs\..\Public Docs\rep")
    assert result["path"] == "/users/Public Docs/rep"
    assert [item["path"] for item in result["suggestions"]] == [
        "/Users/Public Docs/report 2026.txt"
    ]
    assert indexer.tree_path(record, r"C:\WINDOWS\UPPER.TXT", complete=False)["path"] == "/Windows/upper.txt"
    assert indexer.tree_path(record, "/windows/lower.txt", complete=False)["path"] == "/windows/lower.txt"
    assert indexer.tree_path(record, "/../../Users/./", complete=False)["path"] == "/Users/"
    assert indexer.tree_path(record, "/../../", complete=False) == {
        "entry_id": 0, "path": "/", "type": "directory"
    }


def test_literal_prefix_unicode_filters_and_no_child_leak(indexed):
    indexer, record = indexed
    result = indexer.tree_path(record, "/Users/Public Docs/100%_")
    assert [item["name"] for item in result["suggestions"]] == ["100%_safe.txt"]
    assert indexer.tree_path(record, "/Users/Public Docs/điều")["suggestions"][0]["name"] == "điều tra.txt"
    hidden = indexer.tree_path(record, "/Users/Public Docs/", include_deleted=False)
    names = {item["name"] for item in hidden["suggestions"]}
    assert "secret.txt" not in names and "deleted-dir" not in names
    dirs = indexer.tree_path(record, "/Users/Public Docs/", directories_only=True)
    assert [item["name"] for item in dirs["suggestions"]] == ["deleted-dir"]
    with pytest.raises(EntryNotFoundError):
        indexer.tree_path(record, "/Users/Public Docs/secret.txt", complete=False, include_deleted=False)
    with pytest.raises(EntryNotFoundError):
        indexer.tree_path(record, "/Users/Public Docs/deleted-dir/child.txt", complete=False, include_deleted=False)
    with pytest.raises(EntryNotFoundError):
        indexer.tree_path(record, "/Users/Public Docs/report 2026.txt", complete=False, directories_only=True)
    with pytest.raises(EntryNotFoundError):
        indexer.tree_path(record, "/Users/Public Docs/report 2026.txt/", complete=False)


def test_linux_case_and_backslash_are_literal(indexed):
    indexer, record = indexed
    record = replace(record, layout=replace(record.layout, filesystem="Ext4"))
    assert indexer.tree_path(record, "/users")["suggestions"] == []
    assert indexer.tree_path(record, "/Users/Public Docs/REPORT")["suggestions"] == []
    with pytest.raises(EntryNotFoundError):
        indexer.tree_path(record, "/users", complete=False)
    assert indexer.tree_path(record, "/slash\\name.txt", complete=False)["path"] == "/slash\\name.txt"


def test_limit_path_validation_and_scoping(indexed):
    indexer, record = indexed
    result = indexer.tree_path(record, "/many", limit=3)
    assert len(result["suggestions"]) == 3 and result["has_more"] is True
    assert indexer.tree_path(record, "/many", limit=50)["has_more"] is False
    duplicates = indexer.tree_path(record, "/duplicate", limit=1)
    assert len(duplicates["suggestions"]) == 1 and duplicates["has_more"] is True
    assert len(indexer.tree_path(record, "/duplicate")["suggestions"]) == 2
    for path in ("x" * 4097, "bad\x00path"):
        with pytest.raises(InvalidSearchQueryError):
            indexer.tree_path(record, path)
    for limit in (0, 51):
        with pytest.raises(InvalidPageSizeError):
            indexer.tree_path(record, "/", limit=limit)
    other = replace(record, evidence_id="ev_111111111111")
    assert indexer.tree_path(other, "/")["suggestions"] == []
    with pytest.raises(EntryNotFoundError):
        indexer.tree_path(other, "/Users", complete=False)


def test_not_ready_uses_existing_tree_status(tmp_path):
    services = build_services(make_settings(tmp_path))
    try:
        with pytest.raises(IndexNotFoundError):
            services.indexer.tree_path(make_record(), "/")
    finally:
        services.cleanup()


def test_stale_index_is_rejected(tmp_path):
    install_index(tmp_path, [row("Users", DIRECTORY)])
    services = build_services(make_settings(tmp_path))
    services.indexer._fls_version_cache = ""
    try:
        record = make_record()
        stale_record = replace(record, source_sha256="b" * 64)
        with pytest.raises(IndexStaleError):
            services.indexer.tree_path(stale_record, "/")
    finally:
        services.cleanup()
