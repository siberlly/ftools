from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from dfir_browser.core.job_locks import JobLocks
from dfir_browser.core.triage import FileTriageService
from dfir_browser.core.triage_models import TriageJob, utc_now_iso
from dfir_browser.core.triage_store import TriageStore, new_job_id

from browser_helpers import CHROMIUM_PATH, EVIDENCE, build_browser_services, entry_id
from triage_helpers import build_services as build_triage_services


def test_job_locks_are_cross_process_and_released_on_crash(tmp_path):
    locks = JobLocks(tmp_path, "test")
    ready = tmp_path / "ready"
    code = (
        "import time, sys; "
        "from pathlib import Path; "
        "from dfir_browser.core.job_locks import JobLocks; "
        f"locks = JobLocks({str(tmp_path)!r}, 'test'); "
        "fd = locks.try_acquire('shared-key'); "
        "assert fd is not None; "
        f"Path({str(ready)!r}).write_text(str(__import__('os').getpid())); "
        "time.sleep(30)"
    )
    child = subprocess.Popen([sys.executable, "-c", code])
    try:
        deadline = time.time() + 10
        while not ready.exists() and time.time() < deadline:
            if child.poll() is not None:
                raise AssertionError("child exited before acquiring lock")
            time.sleep(0.05)
        assert ready.exists()
        assert locks.try_acquire("shared-key") is None
        # A different key is independent.
        other = locks.try_acquire("other-key")
        assert other is not None
        locks.release(other)
    finally:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=5)
    # The OS released the crashed/terminated process's lock.
    descriptor = locks.try_acquire("shared-key")
    assert descriptor is not None
    locks.release(descriptor)


def test_browser_duplicate_start_is_rejected_while_another_owner_runs(tmp_path):
    services, record = build_browser_services(tmp_path)
    try:
        service = services.browser_artifacts
        eid = entry_id(services, CHROMIUM_PATH)
        artifact_id = f"ba_{__import__('hashlib').sha256(f'{EVIDENCE}:{eid}'.encode()).hexdigest()[:16]}"
        # Simulate a live owner in another process/process-like lock holder.
        descriptor = service.job_locks.try_acquire(artifact_id)
        assert descriptor is not None
        try:
            result = service.start_index(record, eid, rebuild=True)
            assert result["started"] is False
            assert "another process" in result["note"]
            assert artifact_id not in service._futures
        finally:
            service.job_locks.release(descriptor)
    finally:
        services.cleanup()


def test_triage_selective_recovery_leaves_live_owner_running(tmp_path):
    services, record, entry_id_value = build_triage_services(tmp_path, b"sample payload")
    try:
        store = TriageStore(services.settings.triage_database())
        store.ensure_schema()
        job_id = new_job_id()
        store.create_job(
            TriageJob(
                job_id=job_id,
                evidence_id=record.evidence_id,
                entry_id=entry_id_value,
                inode=900,
                case_id="case01",
                profile_version=services.settings.triage_profile_version,
                status="running",
                phase="strings",
                created_at=utc_now_iso(),
            )
        )
        descriptor = services.triage.job_locks.try_acquire(job_id)
        assert descriptor is not None
        try:
            # New service initialization must NOT mark a live owner's job interrupted.
            live = FileTriageService(
                settings=services.settings,
                policy=services.policy,
                filesystem=services.filesystem,
                evidence=services.evidence,
                indexer=services.indexer,
                audit=services.audit,
                store=store,
            )
            assert store.get_job(job_id).status == "running"
            live.cleanup()
        finally:
            services.triage.job_locks.release(descriptor)
        # After owner release, a restart recovers the orphaned job.
        recovered = FileTriageService(
            settings=services.settings,
            policy=services.policy,
            filesystem=services.filesystem,
            evidence=services.evidence,
            indexer=services.indexer,
            audit=services.audit,
            store=store,
        )
        job = store.get_job(job_id)
        assert job.status == "interrupted"
        assert job.error_code == "triage_interrupted"
        recovered.cleanup()
    finally:
        services.cleanup()


def test_cases_concurrent_processes_do_not_lose_updates(tmp_path):
    """Two processes creating distinct cases both persist (cross-process flock)."""
    settings_var = tmp_path / "var"
    settings_var.mkdir()
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    script = tmp_path / "create_case.py"
    script.write_text(
        "import sys; from policy import SecurityPolicy; from cases import CaseManager; "
        "from evidence import Registry; "
        "var = __import__('pathlib').Path(sys.argv[1]); case_id = sys.argv[2]; "
        "policy = SecurityPolicy([sys.argv[3]], var); "
        "registry = Registry(var / 'registry.json'); "
        "manager = CaseManager(var / 'cases.json', policy, registry); "
        "manager.create(case_id, 'Case ' + case_id)"
    )
    # Simpler: invoke python with PYTHONPATH pointing to src and create cases
    # without importing test-only modules/module names above.
    script.write_text(
        "import sys\n"
        "from pathlib import Path\n"
        "from dfir_browser.core.cases import CaseManager\n"
        "from dfir_browser.core.evidence import Registry\n"
        "from dfir_browser.core.policy import SecurityPolicy\n"
        "var = Path(sys.argv[1]); case_id = sys.argv[2]; allowed = Path(sys.argv[3])\n"
        "policy = SecurityPolicy([allowed], var)\n"
        "manager = CaseManager(var / 'cases.json', policy, Registry(var / 'registry.json'))\n"
        "manager.create(case_id, 'Case ' + case_id)\n"
    )
    procs = [
        subprocess.Popen(
            [sys.executable, str(script), str(settings_var), cid, str(allowed)]
        )
        for cid in ("case_a", "case_b")
    ]
    for proc in procs:
        assert proc.wait(timeout=15) == 0
    data = json.loads((settings_var / "cases.json").read_text(encoding="utf-8"))
    assert {"case01", "case_a", "case_b"} <= set(data["cases"])
