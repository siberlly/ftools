from __future__ import annotations

from pathlib import Path
import re
import shutil

import pytest

from dfir_browser.core.cases import CaseError, CaseManager
from dfir_browser.core.evidence import Registry
from dfir_browser.core.models import EvidenceRecord, Layout
from dfir_browser.core.policy import SecurityPolicy


def manager(tmp_path: Path) -> tuple[CaseManager, Registry]:
    allowed = tmp_path / "evidence"
    allowed.mkdir()
    policy = SecurityPolicy((allowed,), tmp_path / "var")
    registry = Registry(tmp_path / "var" / "registry.json")
    return CaseManager(tmp_path / "var" / "cases.json", policy, registry), registry


def test_case_lifecycle_and_usage(tmp_path: Path) -> None:
    cases, registry = manager(tmp_path)
    assert cases.active().case_id == "case01"
    created = cases.create("lab-01", "Lab 01", "Synthetic exercise")
    assert created.case_id == "lab-01"
    assert cases.active().case_id == "lab-01"

    export = cases.policy.case_exports_dir("lab-01") / "sample.bin"
    export.write_bytes(b"fixture")
    assert cases.usage("lab-01") == {"bytes": 7, "files": 1, "evidence_count": 0}

    cases.open("case01")
    archived = cases.set_archived("lab-01", True)
    assert archived.status == "archived"
    assert cases.set_archived("lab-01", False).status == "active"
    cases.delete("lab-01")
    with pytest.raises(CaseError):
        cases.get("lab-01")


def test_nonempty_case_cannot_be_deleted(tmp_path: Path) -> None:
    cases, registry = manager(tmp_path)
    cases.create("lab-02", "Lab 02")
    registry.upsert({"evidence_id": "ev_000000000001", "case_id": "lab-02"})
    cases.open("case01")
    with pytest.raises(CaseError, match="only empty cases"):
        cases.delete("lab-02")


def test_delete_rejects_case_symlink_without_deleting_target(tmp_path: Path) -> None:
    cases, _ = manager(tmp_path)
    cases.create("target", "Target")
    cases.create("alias", "Alias")
    cases.open("case01")
    target = cases.policy.var_dir / "cases" / "target"
    alias = cases.policy.var_dir / "cases" / "alias"
    marker = target / "marker"
    marker.write_text("keep")
    shutil.rmtree(alias)
    alias.symlink_to(target, target_is_directory=True)
    with pytest.raises(CaseError, match="symlink"):
        cases.delete("alias")
    assert marker.read_text() == "keep"
    assert cases.get("alias").case_id == "alias"


def test_legacy_evidence_defaults_to_default_case() -> None:
    record = EvidenceRecord.from_dict(
        {
            "evidence_id": "ev_000000000001",
            "resolved_source_path": "/evidence/sample.raw",
            "layout": Layout("volume", "NTFS", 0, "test").to_dict(),
        }
    )
    assert record.case_id == "case01"


def test_create_with_name_only_generates_case_id(tmp_path: Path) -> None:
    cases, _ = manager(tmp_path)
    created = cases.create(name="Điều tra mạng 2026")
    assert created.case_id == "dieu-tra-mang-2026"
    assert created.name == "Điều tra mạng 2026"
    assert created.description == ""
    assert cases.active().case_id == "dieu-tra-mang-2026"

    duplicate = cases.create("Điều tra mạng 2026")
    assert duplicate.case_id == "dieu-tra-mang-2026-2"
    assert cases.active().case_id == "dieu-tra-mang-2026-2"

    assert cases.create(name="!!!").case_id == "case"
    assert cases.create(name="###").case_id == "case-2"

    long_id = cases.create(name="A" * 120).case_id
    assert len(long_id) <= 64
    assert re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", long_id)
    with pytest.raises(CaseError):
        cases.create(name="   ")


def test_update_case_name_and_description(tmp_path: Path) -> None:
    cases, _ = manager(tmp_path)
    created = cases.create(name="Lab 01")
    updated = cases.update(created.case_id, name="Lab 01 renamed", description="note")
    assert updated.name == "Lab 01 renamed"
    assert updated.description == "note"
    assert cases.get(created.case_id).name == "Lab 01 renamed"
    assert cases.update(created.case_id, name="Lab 01").name == "Lab 01"
    with pytest.raises(CaseError):
        cases.update(created.case_id, name="   ")
    with pytest.raises(CaseError):
        cases.update("missing", name="nope")
