from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from dfir_browser.core.index_models import FileSearchQuery, utc_now_iso
from dfir_browser.core.index_store import IndexStore, escape_like

EV = "ev_0123456789ab"
SCAN = "scan_fts"
IDENTITY = {
    "source_sha256": "a" * 64,
    "raw_exposure_path": "/raw/exposure",
    "filesystem": "NTFS",
    "offset_sectors": 0,
    "fls_version": "4.12",
    "index_schema_version": 4,
    "scanner_version": "fls-r-p-l-v2",
}


def row(full_path: str, *, evidence_id: str = EV, scan_id: str = SCAN, inode: int = 1, deleted: bool = False):
    parent, _, base = full_path.rpartition("/")
    ext = base.rsplit(".", 1)[-1].lower() if "." in base else ""
    return (
        evidence_id, scan_id, full_path, parent, base, ext, inode, 1, 128,
        "-/r" if deleted else "-/-", "file", 0 if deleted else 1,
        1 if deleted else 0, 10, "2020-01-01T00:00:00",
        "2020-01-01T00:00:00", "2020-01-01T00:00:00",
        "2020-01-01T00:00:00", "hash", None,
    )


PATHS = [
    "Users/Home/file.txt",
    "Users/home/rafael/Report Final.docx",
    "Users/other/100%_done.txt",
    "Users/other/a_b.txt",
    "Users/用户目录/报告会.docx",
    "Users/Home/UPPER.TXT",
    "Users/other/quote\"name.txt",
    "Users/other/ab.txt",
]


def _build(tmp_path: Path):
    store = IndexStore(tmp_path / "filesystem.db")
    store.ensure_schema()
    store.begin_scan(EV, SCAN, IDENTITY, utc_now_iso())
    store.insert_entries([row(p, inode=i + 1) for i, p in enumerate(PATHS)])
    store.link_tree(EV, SCAN)
    store.finish_scan(
        EV, SCAN, status="ready", entries_seen=len(PATHS),
        entries_indexed=len(PATHS), parse_errors=0, deleted_files=0,
        deleted_directories=0, allocated_files=len(PATHS),
        allocated_directories=0, error_code=None, error_message=None,
    )
    return store


def _legacy_ids(db_path: Path, query: str) -> list[int]:
    pattern = "%" + escape_like(query) + "%"
    with sqlite3.connect(db_path) as db:
        rows = db.execute(
            "SELECT id FROM filesystem_entries WHERE evidence_id=? AND scan_id=? "
            "AND (full_path LIKE ? ESCAPE '\\' OR basename LIKE ? ESCAPE '\\') "
            "ORDER BY full_path COLLATE NOCASE ASC, id",
            (EV, SCAN, pattern, pattern),
        ).fetchall()
    return [int(r[0]) for r in rows]


@pytest.mark.parametrize(
    "query",
    [
        "home", "HOME", "Report Final", "100%", "%_", "a_b", "用户目录",
        "报告会", "ab", "a", "a/b", "quote\"name", ".txt", "UPPER",
    ],
)
def test_fts_contains_search_matches_legacy_like_semantics(tmp_path, query):
    store = _build(tmp_path)
    legacy = _legacy_ids(store.path, query)
    rows, total = store.search(
        EV, SCAN, query=query, exact=False, extension=None,
        deleted_only=False, allocated_only=False, entry_type=None,
        sort="path", sort_dir="asc", page=1, page_size=100,
    )
    assert total == len(legacy)
    assert [entry.id for entry in rows] == legacy
    # Also verify through the service-level query object used by the UI/MCP.
    service_query = FileSearchQuery.create(
        query=query, default_page_size=100, max_page_size=500
    )
    rows2, total2 = store.search(
        EV, SCAN, query=service_query.query, exact=False,
        extension=None, deleted_only=False, allocated_only=False,
        entry_type=None, sort="path", sort_dir="asc", page=1,
        page_size=100,
    )
    assert total2 == total
    assert [e.id for e in rows2] == legacy


def test_fts_triggers_stay_synced_across_rebuilds_and_evidence(tmp_path):
    store = _build(tmp_path)
    with sqlite3.connect(store.path) as db:
        fts_count = db.execute(
            "SELECT COUNT(*) FROM filesystem_entries_fts "
            "WHERE filesystem_entries_fts MATCH ?",
            ('"Users"',),
        ).fetchone()[0]
        assert fts_count == len(PATHS)
    # Build a new generation for the same evidence; old rows and FTS rows are removed.
    store.begin_scan(EV, "scan_new", IDENTITY, utc_now_iso())
    store.insert_entries([row("NewHome/only.txt", scan_id="scan_new", inode=99)])
    store.link_tree(EV, "scan_new")
    store.finish_scan(
        EV, "scan_new", status="ready", entries_seen=1, entries_indexed=1,
        parse_errors=0, deleted_files=0, deleted_directories=0,
        allocated_files=1, allocated_directories=0, error_code=None,
        error_message=None,
    )
    old_rows, old_total = store.search(
        EV, SCAN, query="home", exact=False, extension=None,
        deleted_only=False, allocated_only=False, entry_type=None,
        sort="path", sort_dir="asc", page=1, page_size=100,
    )
    assert old_total == 0 and old_rows == []
    new_rows, new_total = store.search(
        EV, "scan_new", query="NewHome", exact=False, extension=None,
        deleted_only=False, allocated_only=False, entry_type=None,
        sort="path", sort_dir="asc", page=1, page_size=100,
    )
    assert new_total == 1 and new_rows[0].basename == "only.txt"
    with sqlite3.connect(store.path) as db:
        assert db.execute(
            "SELECT COUNT(*) FROM filesystem_entries_fts WHERE filesystem_entries_fts MATCH ?",
            ('"NewHome"',),
        ).fetchone()[0] == 1
        assert db.execute(
            "SELECT COUNT(*) FROM filesystem_entries_fts WHERE filesystem_entries_fts MATCH ?",
            ('"Users"',),
        ).fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM filesystem_entries").fetchone()[0] == 1


def test_legacy_db_is_backfilled_with_fts_and_isolated_by_scan(tmp_path):
    store = _build(tmp_path)
    # Remove FTS artifacts to simulate a pre-FTS database.
    with sqlite3.connect(store.path) as db:
        db.execute("DROP TRIGGER IF EXISTS filesystem_entries_fts_ai")
        db.execute("DROP TRIGGER IF EXISTS filesystem_entries_fts_ad")
        db.execute("DROP TABLE IF EXISTS filesystem_entries_fts")
    reopened = IndexStore(store.path)
    reopened.ensure_schema()
    assert reopened.fts_enabled is True
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT COUNT(*) FROM filesystem_entries_fts").fetchone()[0] == len(PATHS)
    # Calling ensure_schema twice must not duplicate rows.
    reopened.ensure_schema()
    with sqlite3.connect(store.path) as db:
        assert db.execute("SELECT COUNT(*) FROM filesystem_entries_fts").fetchone()[0] == len(PATHS)
    rows, total = reopened.search(
        EV, SCAN, query="home", exact=False, extension=None,
        deleted_only=False, allocated_only=False, entry_type=None,
        sort="path", sort_dir="asc", page=1, page_size=100,
    )
    assert total == 3
    # Another evidence with the same path must never leak into results.
    reopened.begin_scan("ev_ffffffffffff", "scan_other", IDENTITY, utc_now_iso())
    reopened.insert_entries([row("Users/Home/foreign.txt", evidence_id="ev_ffffffffffff", scan_id="scan_other", inode=777)])
    reopened.link_tree("ev_ffffffffffff", "scan_other")
    reopened.finish_scan(
        "ev_ffffffffffff", "scan_other", status="ready", entries_seen=1,
        entries_indexed=1, parse_errors=0, deleted_files=0,
        deleted_directories=0, allocated_files=1, allocated_directories=0,
        error_code=None, error_message=None,
    )
    rows, total = reopened.search(
        EV, SCAN, query="home", exact=False, extension=None,
        deleted_only=False, allocated_only=False, entry_type=None,
        sort="path", sort_dir="asc", page=1, page_size=100,
    )
    assert all("foreign" not in entry.basename for entry in rows)
    assert total == 3


def test_fts_short_query_falls_back_without_error(tmp_path):
    store = _build(tmp_path)
    rows, total = store.search(
        EV, SCAN, query="ab", exact=False, extension=None,
        deleted_only=False, allocated_only=False, entry_type=None,
        sort="path", sort_dir="asc", page=1, page_size=100,
    )
    assert total == 1 and rows[0].basename == "ab.txt"
