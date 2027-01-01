"""Optional real-fixture integration test for the memory forensics subsystem.

Uses the local Breach memory dump fixture when present (read-only). It verifies
the real detector, real Volatility 3 CLI invocation, evidence hash stability and
honest missing-symbol handling. It does not download symbols or modify evidence.
"""
from __future__ import annotations

import dataclasses
import hashlib
import shutil
import time
from pathlib import Path

import pytest

from dfir_browser.core.config import Settings
from dfir_browser.core.services import build_services

FIXTURE = Path("/home/ubuntu/test/Breach/memdump.mem")
FIXTURE_SHA256 = (
    "ce6af78989ff959b0e25fec79f20942b036c82d7ba929aa36d528567e155b8fc"
)


def _find_vol() -> str | None:
    found = shutil.which("vol")
    if found:
        return found
    candidate = Path("/home/ubuntu/.local/bin/vol")
    if candidate.is_file() and candidate.stat().st_mode & 0o111:
        return str(candidate)
    return None


@pytest.mark.skipif(
    not FIXTURE.is_file(), reason=f"memory dump fixture not found: {FIXTURE}"
)
def test_real_memory_dump_detector_engine_and_missing_symbols(tmp_path):
    vol = _find_vol()
    if vol is None:
        pytest.skip("Volatility 3 CLI (vol) not installed")
    fixture = FIXTURE
    before_stat = fixture.stat()
    var_dir = tmp_path / "var"
    base = Settings.from_env()
    settings = dataclasses.replace(
        base,
        var_dir=var_dir,
        allowed_roots=(fixture.parent,),
        memory_db_path=var_dir / "cases" / "memory.db",
        memory_symbol_dir=var_dir / "memory" / "symbols",
        memory_cache_dir=var_dir / "memory" / "cache",
        memory_vol_command=(vol,),
        index_db_path=var_dir / "index" / "filesystem.db",
        triage_db_path=var_dir / "cases" / "triage.db",
        virustotal_db_path=var_dir / "cases" / "virustotal.db",
        evtx_db_path=var_dir / "cases" / "evtx.db",
        browser_db_path=var_dir / "cases" / "browser_artifacts.db",
        shellbag_db_path=var_dir / "cases" / "shellbags.db",
        registry_db_path=var_dir / "cases" / "registry.db",
        audit_log_path=var_dir / "audit" / "commands.jsonl",
        secret_key_path=var_dir / "secret.key",
        auto_index=False,
        memory_allow_symbol_download=False,
    )
    services = build_services(settings)
    try:
        registered = services.memory.register_evidence(str(fixture))
        evidence = registered["evidence"]
        assert evidence["evidence_kind"] == "memory"
        assert evidence["source_sha256"] == FIXTURE_SHA256
        assert evidence["layout"]["details"]["memory_format"] == "raw_memory"
        assert registered["memory"]["image"]["supported"] is True
        assert registered["memory"]["engine"]["available"] is True
        assert registered["memory"]["engine"]["version"] == "2.28.2"
        assert registered["memory"]["symbols"]["offline"] is True
        eid = evidence["evidence_id"]

        started = services.memory.start_analysis(eid, plugins=["windows.info"])
        assert started["started"] is True
        job_id = started["job"]["job_id"]
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            status = services.memory.job_status(job_id)
            if status["job"]["status"] not in ("queued", "running"):
                break
            time.sleep(0.1)
        status = services.memory.job_status(job_id)
        # With only the offline empty symbol dir, Volatility reports missing
        # symbols for ntkrpamp.pdb; if matching symbols are installed locally a
        # real Windows info result is also acceptable and asserted as Windows.
        assert status["job"]["status"] in {"missing_symbols", "completed"}
        overview = services.memory.overview(eid)
        if status["job"]["status"] == "missing_symbols":
            assert status["executions"][0]["status"] == "missing_symbols"
            assert status["executions"][0]["error_code"] == "memory_missing_symbols"
            assert overview["analysis_status"] == "missing_symbols"
            assert overview["os"]["os_detection_claimed"] is False
            processes = services.memory.list_processes(eid)
            assert processes["analysis_status"] == "missing_symbols"
            assert processes["items"] == []
        else:
            assert overview["analysis_status"] == "completed"
            assert overview["os"]["os_detection_claimed"] is True
            assert overview["os"]["os_candidate"] == "Windows"

        after_stat = fixture.stat()
        assert after_stat.st_size == before_stat.st_size
        assert after_stat.st_mtime_ns == before_stat.st_mtime_ns
        digest = hashlib.sha256()
        with fixture.open("rb") as handle:
            for chunk in iter(lambda: handle.read(16 * 1024 * 1024), b""):
                digest.update(chunk)
        assert digest.hexdigest() == FIXTURE_SHA256
        assert not any(
            (var_dir / "cases").rglob(fixture.name)
        ), "memory dump must not be copied into the case exports"
    finally:
        services.cleanup()
