from __future__ import annotations

import hashlib
import os
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from dfir_browser.core.command import CommandResult
from dfir_browser.core.config import Settings
from dfir_browser.core.maintenance import cleanup_derived_files
from dfir_browser.core.services import build_services
from preview_helpers import build_preview_services, EVIDENCE


def _raw_services(tmp_path: Path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    settings = Settings.from_env(
        var_dir=tmp_path / "var",
        allowed_roots=(allowed,),
        ewf_automount=False,
        auto_index=False,
        command_timeout=5.0,
    )
    services = build_services(settings)
    raw = allowed / "sample.raw"
    raw.write_bytes(b"A" * 4096)
    record = services.evidence.register(str(raw))
    return services, record, raw


def test_verify_integrity_distinguishes_source_exposure_and_media(tmp_path):
    services, record, raw = _raw_services(tmp_path)
    try:
        result = services.evidence.verify(record.evidence_id)
        verification = result["verification"]
        assert verification["overall_status"] == "source_and_exposure_verified"
        assert verification["media_integrity_claimed"] is False
        levels = verification["levels"]
        assert levels["source_container"]["status"] == "verified"
        assert levels["source_container"]["actual_sha256"] == hashlib.sha256(raw.read_bytes()).hexdigest()
        assert levels["raw_exposure"]["status"] == "verified"
        assert levels["media_integrity"]["status"] == "not_applicable"
        assert verification["tool_versions"]
        # Persisted on the evidence record, and audited.
        stored = services.evidence.get(record.evidence_id)
        assert stored.last_verification is not None
        assert stored.last_verification["overall_status"] == "source_and_exposure_verified"
        audit_text = services.settings.audit_file().read_text(encoding="utf-8")
        assert "evidence_verify" in audit_text

        # Modify raw source with same size (mtime/sha change): detection must fail.
        raw.write_bytes(b"B" * 4096)
        failed = services.evidence.verify(record.evidence_id)["verification"]
        assert failed["levels"]["source_container"]["status"] == "mismatch"
        assert failed["overall_status"] == "failed"
        assert failed["media_integrity_claimed"] is False
    finally:
        services.cleanup()


def test_ewf_media_verification_is_optional_and_never_inferred(tmp_path, monkeypatch):
    services, record, raw = _raw_services(tmp_path)
    try:
        dummy = SimpleNamespace(
            extension=".e01", md5="0" * 32, sha1="1" * 40,
            evidence_id=record.evidence_id,
        )
        # Default is disabled: not_run, never verified.
        off = services.evidence._verify_media_integrity(dummy, raw)
        assert off["status"] == "not_run"

        enabled = Settings.from_env(
            var_dir=services.settings.var_dir,
            allowed_roots=services.settings.allowed_roots,
            ewfverify_enabled=True,
            auto_index=False,
        )
        services.settings = enabled
        services.evidence.settings = enabled
        monkeypatch.setattr("dfir_browser.core.evidence.shutil.which", lambda _cmd: "/usr/bin/ewfverify")

        def good_run(argv, **kwargs):
            return CommandResult(
                argv=list(argv), stdout=(
                    "ewfverify: SUCCESS\n"
                    f"MD5 hash calculated over data:\t{'0' * 32}\n"
                    f"SHA1 hash calculated over data:\t{'1' * 40}\n"
                ),
                stderr="", exit_code=0, duration_ms=1.0,
            )
        monkeypatch.setattr(services.evidence.runner, "run", good_run)
        ok = services.evidence._verify_media_integrity(dummy, raw)
        assert ok["status"] == "verified"
        assert ok["calculated_md5"] == "0" * 32

        def bad_run(argv, **kwargs):
            return CommandResult(
                argv=list(argv), stdout=(
                    "ewfverify: SUCCESS\n"
                    f"MD5 hash calculated over data:\t{'f' * 32}\n"
                    f"SHA1 hash calculated over data:\t{'1' * 40}\n"
                ),
                stderr="", exit_code=0, duration_ms=1.0,
            )
        monkeypatch.setattr(services.evidence.runner, "run", bad_run)
        mismatch = services.evidence._verify_media_integrity(dummy, raw)
        assert mismatch["status"] == "mismatch"
        assert "md5" in mismatch["mismatched_digests"]
    finally:
        services.cleanup()


def test_preview_large_working_copy_tampering_is_detected(tmp_path):
    services, _ = build_preview_services(tmp_path, {})
    try:
        exports = services.policy.case_exports_dir("case01")
        content = b"A" * (9 * 1024 * 1024)  # above legacy 8 MiB threshold
        copy_path = exports / "inode_100_20240101T000000Z_big.bin"
        copy_path.write_bytes(content)
        digest = hashlib.sha256(content).hexdigest()
        stat = copy_path.stat()
        sidecar = copy_path.with_name(copy_path.name + ".provenance.json")
        sidecar.write_text(
            __import__("json").dumps({
                "inode": 100,
                "evidence_id": EVIDENCE,
                "size": len(content),
                "sha256": digest,
                "working_copy_stat": {
                    "size": stat.st_size,
                    "mtime_ns": stat.st_mtime_ns,
                    "ctime_ns": stat.st_ctime_ns,
                },
            }),
            encoding="utf-8",
        )
        record = SimpleNamespace(case_id="case01", evidence_id=EVIDENCE)
        entry = SimpleNamespace(inode=100, backend_type="tsk", source_ref=None)
        reused = services.preview._existing_copy(record, entry)
        assert reused is not None and reused.path == copy_path.resolve()
        # Modify same-size content and restore mtime; ctime still changes.
        copy_path.write_bytes(b"B" * len(content))
        os.utime(copy_path, ns=(stat.st_atime_ns, stat.st_mtime_ns))
        assert services.preview._existing_copy(record, entry) is None
    finally:
        services.cleanup()


def test_derived_cleanup_only_touches_known_derived_locations(tmp_path):
    services, _ = build_preview_services(tmp_path, {})
    try:
        settings = services.settings
        case_root = settings.var_dir / "cases" / "case01"
        exports = case_root / "exports"
        cred = exports / "credentials"
        cred.mkdir(parents=True)
        old = time.time() - 7200
        expired = cred / ("reveal_ev_0123456789ab_20240101T000000Z_" + "a" * 32 + ".csv")
        recent = cred / ("reveal_ev_0123456789ab_20240101T000000Z_" + "b" * 32 + ".json")
        expired.write_text("secret-old")
        recent.write_text("secret-new")
        os.utime(expired, (old, old))
        old_browser = exports / "browser" / "ba_old"
        old_browser.mkdir(parents=True)
        (old_browser / "History").write_bytes(b"old")
        os.utime(old_browser / "History", (old, old))
        os.utime(old_browser, (old, old))
        new_browser = exports / "browser" / "ba_new"
        new_browser.mkdir(parents=True)
        (new_browser / "History").write_bytes(b"new")
        user_export = exports / "inode_1_20240101T000000Z_user.bin"
        user_export.write_bytes(b"user export")
        os.utime(user_export, (old, old))
        case_file = case_root / "files" / "item"
        case_file.parent.mkdir(parents=True)
        case_file.write_bytes(b"case file")
        os.utime(case_file, (old, old))
        # Dry-run reports but deletes nothing.
        dry = cleanup_derived_files(settings, retention_seconds=3600, dry_run=True)
        assert dry["removed_count"] >= 2
        assert expired.exists() and (old_browser / "History").exists()
        applied = cleanup_derived_files(settings, retention_seconds=3600, dry_run=False)
        assert not expired.exists()
        assert recent.exists()
        assert not old_browser.exists()
        assert (new_browser / "History").exists()
        assert user_export.exists()
        assert case_file.exists()
        assert applied["errors"] == []
    finally:
        services.cleanup()


def test_verify_web_route_requires_csrf_and_persists_result(tmp_path):
    import re
    from fastapi.testclient import TestClient
    from dfir_browser.web.app import create_app

    services, record, raw = _raw_services(tmp_path)
    try:
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get(f"/evidence/{record.evidence_id}")
            assert page.status_code == 200
            assert "Kiểm tra toàn vẹn" in page.text
            token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
            denied = client.post(f"/evidence/{record.evidence_id}/verify")
            assert denied.status_code == 403
            response = client.post(
                f"/evidence/{record.evidence_id}/verify",
                data={"csrf_token": token},
                headers={"origin": f"http://testserver"},
                follow_redirects=False,
            )
            assert response.status_code == 303
            after = client.get(f"/evidence/{record.evidence_id}")
            assert "source_and_exposure_verified" in after.text
            assert "Chưa xác minh toàn vẹn media EWF" in after.text
    finally:
        services.cleanup()
