from __future__ import annotations

import copy
import dataclasses
import hashlib
import json
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

import pytest

from dfir_browser.core.job_locks import JobLocks
from dfir_browser.core.memory.errors import MemoryJobNotFound, MemoryValidationError
from dfir_browser.core.memory.plugins import DEFAULT_PLUGINS
from dfir_browser.core.memory.service import MemoryService
from dfir_browser.core.memory.store import MemoryStore
from dfir_browser.core.models import TRUST_LABEL

from memory_helpers import (
    DEFAULT_ROWS,
    build_memory_services,
    update_fake_config,
)

ALL_WINDOWS_PLUGINS = [
    "windows.info",
    "windows.pslist",
    "windows.psscan",
    "windows.pstree",
    "windows.cmdline",
    "windows.netscan",
    "windows.dlllist",
    "windows.handles",
    "windows.modules",
    "windows.driverscan",
    "windows.vadinfo",
    "windows.malfind",
    "windows.filescan",
    "windows.callbacks",
    "windows.svcscan",
    "windows.cmdscan",
    "windows.envars",
]


def wait_job(services, job_id: str, timeout: float = 25.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = services.memory.job_status(job_id)
        if status["job"]["status"] not in ("queued", "running"):
            return status
        time.sleep(0.05)
    raise AssertionError(f"memory job {job_id} did not finish")


def register(services, path: Path) -> str:
    return services.memory.register_evidence(str(path))["evidence"]["evidence_id"]


def test_full_analysis_queries_findings_and_process_details(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register(services, path)
        before = hashlib.sha256(path.read_bytes()).hexdigest()
        started = services.memory.start_analysis(
            eid, plugins=ALL_WINDOWS_PLUGINS
        )
        assert started["started"] is True
        job_id = started["job"]["job_id"]
        status = wait_job(services, job_id)
        assert status["job"]["status"] == "completed", status["job"]
        assert status["job"]["completed_plugins"] == len(ALL_WINDOWS_PLUGINS)
        assert status["job"]["failed_plugins"] == 0
        assert len(status["executions"]) == len(ALL_WINDOWS_PLUGINS)
        assert all(e["status"] == "completed" for e in status["executions"])
        assert hashlib.sha256(path.read_bytes()).hexdigest() == before

        overview = services.memory.overview(eid)
        assert overview["trust"] == TRUST_LABEL
        assert overview["analysis_status"] == "completed"
        assert overview["os"]["os_detection_claimed"] is True
        assert overview["os"]["os_candidate"] == "Windows"
        assert "7601" in overview["os"]["kernel_build"]
        assert overview["os"]["architecture"] == "AMD64"
        assert overview["counts"]["processes"]["windows.pslist"] == 3
        assert overview["counts"]["processes"]["windows.psscan"] == 4
        assert overview["counts"]["network"] == 1
        assert overview["counts"]["findings"] == 2
        assert overview["memory"]["plugins"]

        processes = services.memory.list_processes(eid)
        assert processes["plugin_id"] == "windows.pslist"
        assert processes["total"] == 3
        assert [item["image_name"] for item in processes["items"]] == [
            "System",
            "smss.exe",
            "explorer.exe",
        ]
        psscan = services.memory.list_processes(eid, plugin_id="windows.psscan")
        assert psscan["total"] == 4
        assert "hidden.exe" in [item["image_name"] for item in psscan["items"]]
        filtered = services.memory.list_processes(
            eid, plugin_id="windows.psscan", query="hidden", sort="pid", sort_dir="desc"
        )
        assert filtered["total"] == 1
        assert filtered["items"][0]["pid"] == 4444
    finally:
        services.cleanup()


def test_full_analysis_queries_and_details(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register(services, path)
        started = services.memory.start_analysis(eid, plugins=ALL_WINDOWS_PLUGINS)
        job_id = started["job"]["job_id"]
        assert wait_job(services, job_id)["job"]["status"] == "completed"

        # Not mixing evidence: a job id from another evidence is rejected.
        other_path = tmp_path / "allowed" / "other.raw"
        other_path.write_bytes(b"B" * 12288)
        other_eid = register(services, other_path)
        with pytest.raises(MemoryValidationError) as mismatch:
            services.memory.query_results(other_eid, job_id=job_id, plugin_id="windows.pslist")
        assert mismatch.value.code == "memory_job_evidence_mismatch"

        # Process detail includes related artifacts.
        detail = services.memory.process_details(eid, pid=1234)
        assert detail["process"]["process_key"].startswith("pid:1234:offset:0x")
        assert len(detail["cmdline"]) == 1
        assert detail["cmdline"][0]["data"]["args"] == "C:\\Windows\\explorer.exe"
        assert len(detail["dlls"]) == 1
        assert detail["dlls"][0]["data"]["name"] == "kernel32.dll"
        assert len(detail["handles"]) == 1
        assert len(detail["vad_regions"]) == 1
        assert len(detail["malfind"]) == 1
        assert len(detail["network"]) == 1
        assert detail["findings"]
        assert any("PID reuse" in warning for warning in detail["warnings"])
        assert detail["trust"] == TRUST_LABEL

        # psscan-only process exists via psscan detail.
        hidden = services.memory.process_details(eid, pid=4444)
        assert hidden["process"]["image_name"] == "hidden.exe"
        assert hidden["findings"]

        tree = services.memory.process_tree(eid)
        assert tree["source_plugin"] == "windows.pstree"
        assert tree["node_count"] == 3
        assert tree["roots"][0]["image_name"] == "System"
        assert tree["roots"][0]["children"][0]["image_name"] == "smss.exe"
        assert tree["roots"][0]["children"][0]["children"][0]["image_name"] == "explorer.exe"

        network = services.memory.network_connections(eid)
        assert network["total"] == 1
        assert network["items"][0]["proto"] == "TCPv4"
        assert network["items"][0]["foreign_port"] == 443
        assert services.memory.network_connections(eid, proto="UDP")["total"] == 0
        assert services.memory.network_connections(eid, pid=1234)["total"] == 1

        findings = services.memory.list_findings(eid)
        assert findings["total"] == 2
        categories = {item["category"] for item in findings["items"]}
        assert categories == {"hidden_process_candidate", "malfind_candidate"}
        for finding in findings["items"]:
            assert finding["severity"] in {"high", "medium", "low"}
            assert finding["reason"]
            assert finding["source_plugin"].startswith("windows.")
            assert finding["supporting"]
            assert finding["confidence"]
            assert finding["limitations"]
            assert "not a malware verdict" in finding["limitations"].lower() or "not evidence of malware" in finding["limitations"].lower()
            assert finding["classification"] == "heuristic_suspicion"
            assert "malware" not in finding["title"].lower()
        high = services.memory.list_findings(eid, severity="high")
        assert high["total"] == 1
        assert high["items"][0]["category"] == "malfind_candidate"

        # Plugin query results and pagination/limits.
        dlls = services.memory.query_results(eid, plugin_id="windows.dlllist")
        assert dlls["total"] == 1
        assert dlls["items"][0]["data"]["name"] == "kernel32.dll"
        pslist = services.memory.query_results(
            eid, plugin_id="windows.pslist", page=1, page_size=2
        )
        assert pslist["total"] == 3
        assert pslist["total_pages"] == 2
        assert len(pslist["items"]) == 2
        page2 = services.memory.query_results(
            eid, plugin_id="windows.pslist", page=2, page_size=2
        )
        assert len(page2["items"]) == 1
        summary = services.memory.query_results(eid)
        assert summary["plugin_id"] is None
        assert summary["executions"]
        assert summary["counts"]["network"] == 1
        with pytest.raises(MemoryValidationError) as page_error:
            services.memory.list_processes(eid, page_size=9999)
        assert page_error.value.code == "memory_invalid_page_size"
    finally:
        services.cleanup()


def test_pid_reuse_uses_process_key_and_warns(tmp_path):
    fixtures = copy.deepcopy(DEFAULT_ROWS)
    fixtures["windows.pslist.PsList"] = [
        {"PID": 777, "PPID": 4, "ImageFileName": "old.exe", "Offset(V)": 0x1111000, "Threads": 1, "Handles": 1, "SessionId": 1, "Wow64": False, "CreateTime": "2020-01-01T00:00:00", "ExitTime": None},
        {"PID": 777, "PPID": 4, "ImageFileName": "new.exe", "Offset(V)": 0x2222000, "Threads": 1, "Handles": 1, "SessionId": 1, "Wow64": False, "CreateTime": "2020-01-02T00:00:00", "ExitTime": None},
    ]
    services, path, config_path, calls = build_memory_services(tmp_path, fixtures=fixtures)
    try:
        eid = register(services, path)
        started = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        assert wait_job(services, started["job"]["job_id"])["job"]["status"] == "completed"
        listing = services.memory.list_processes(eid)
        assert listing["total"] == 2
        keys = {item["process_key"] for item in listing["items"]}
        assert keys == {"pid:777:offset:0x1111000", "pid:777:offset:0x2222000"}
        by_pid = services.memory.process_details(eid, pid=777)
        assert by_pid["match_count"] == 2
        assert any("PID reuse" in warning for warning in by_pid["warnings"])
        assert len(by_pid["candidates"]) == 2
        exact = services.memory.process_details(
            eid, process_key="pid:777:offset:0x2222000"
        )
        assert exact["process"]["image_name"] == "new.exe"
        assert exact["match_count"] == 1
    finally:
        services.cleanup()


def test_cache_hit_and_invalidation(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register(services, path)
        first = services.memory.start_analysis(eid, plugins=list(DEFAULT_PLUGINS))
        assert first["started"] is True
        job_id = first["job"]["job_id"]
        assert wait_job(services, job_id)["job"]["status"] == "completed"
        first_calls = len(calls.read_text().splitlines())
        assert first_calls == len(DEFAULT_PLUGINS)

        cached = services.memory.start_analysis(eid, plugins=list(DEFAULT_PLUGINS))
        assert cached["started"] is False
        assert cached["cached"] is True
        assert cached["job"]["job_id"] == job_id
        assert len(calls.read_text().splitlines()) == first_calls

        # Changing parameters invalidates the cache.
        changed = services.memory.start_analysis(
            eid,
            plugins=["windows.pslist"],
            params={"windows.pslist": {"pid": [1234]}},
        )
        assert changed["started"] is True
        changed_id = changed["job"]["job_id"]
        assert changed_id != job_id
        assert wait_job(services, changed_id)["job"]["status"] == "completed"
        # Evidence-centric default keeps the complete full scan from the earlier job;
        # an explicit job_id shows only the targeted scan scope.
        assert services.memory.list_processes(eid)["total"] == 3
        assert services.memory.list_processes(eid, job_id=changed_id)["total"] == 1
        calls_after_params = len(calls.read_text().splitlines())
        assert calls_after_params > first_calls

        # rebuild=True bypasses a matching cache.
        rebuilt = services.memory.start_analysis(
            eid,
            plugins=["windows.pslist"],
            params={"windows.pslist": {"pid": [1234]}},
            rebuild=True,
        )
        assert rebuilt["started"] is True
        assert rebuilt["job"]["job_id"] != changed_id
        assert wait_job(services, rebuilt["job"]["job_id"])["job"]["status"] == "completed"
        calls_after_rebuild = len(calls.read_text().splitlines())
        assert calls_after_rebuild > calls_after_params

        # Volatility version change invalidates the cache.
        update_fake_config(config_path, version="2.29.0")
        services.memory.engine.probe_engine(force=True)
        version_job = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        assert version_job["started"] is True
        assert version_job["job"]["job_id"] != rebuilt["job"]["job_id"]
        assert wait_job(services, version_job["job"]["job_id"])["job"]["status"] == "completed"

        # Symbol identity change invalidates the cache.
        update_fake_config(config_path, version="2.28.2")
        services.memory.engine.probe_engine(force=True)
        before_symbols = services.memory.symbols.identity()
        symbol_file = services.memory.symbols.symbol_dir / "windows" / "test.json"
        symbol_file.parent.mkdir(parents=True, exist_ok=True)
        symbol_file.write_text('{"symbols": []}', encoding="utf-8")
        assert services.memory.symbols.identity() != before_symbols
        symbol_job = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        assert symbol_job["started"] is True
        assert symbol_job["job"]["job_id"] != version_job["job"]["job_id"]
        assert wait_job(services, symbol_job["job"]["job_id"])["job"]["status"] == "completed"

        # Evidence hash change invalidates cache.
        path.write_bytes(b"Z" * 12288)
        services.evidence.register(str(path), evidence_kind="memory")
        modified = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        assert modified["started"] is True
        assert modified["job"]["job_id"] != symbol_job["job"]["job_id"]
        assert modified["job"]["source_sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
        assert wait_job(services, modified["job"]["job_id"])["job"]["status"] == "completed"
    finally:
        services.cleanup()


def test_automatic_symbol_download_modes_and_clean_diagnostics(tmp_path):
    behaviors = {"windows.info.Info": {"action": "missing_symbols_noisy"}}
    offline_services, offline_path, _config, offline_calls = build_memory_services(
        tmp_path / "offline", behaviors=behaviors, allow_symbol_download=False
    )
    try:
        eid = register(offline_services, offline_path)
        started = offline_services.memory.start_analysis(eid, plugins=["windows.info"])
        status = wait_job(offline_services, started["job"]["job_id"])
        assert status["job"]["status"] == "missing_symbols"
        execution = status["executions"][0]
        assert execution["error_code"] == "memory_missing_symbols"
        assert "automatic symbol download is disabled" in execution["error_message"]
        assert "ntkrnlmp.pdb" in execution["error_message"]
        assert "OfflineException" in execution["error_message"]
        assert "Progress:    0.00" not in execution["error_message"]
        assert not any(
            "stdout was not valid JSON" in warning
            for warning in (execution.get("warnings") or [])
        )
        argv = json.loads(offline_calls.read_text().splitlines()[0])["argv"]
        assert "--offline" in argv
        assert "--cache-path" in argv and "-s" in argv
    finally:
        offline_services.cleanup()

    auto_services, auto_path, _config, auto_calls = build_memory_services(
        tmp_path / "auto", behaviors=behaviors, allow_symbol_download=True
    )
    try:
        eid = register(auto_services, auto_path)
        started = auto_services.memory.start_analysis(eid, plugins=["windows.info"])
        status = wait_job(auto_services, started["job"]["job_id"])
        assert status["job"]["status"] == "missing_symbols"
        execution = status["executions"][0]
        assert "automatic symbol download did not succeed" in execution["error_message"]
        assert "ntkrnlmp.pdb" in execution["error_message"]
        assert not any(
            "stdout was not valid JSON" in warning
            for warning in (execution.get("warnings") or [])
        )
        argv = json.loads(auto_calls.read_text().splitlines()[0])["argv"]
        assert "--offline" not in argv
        assert "--cache-path" in argv and "-s" in argv
        diagnostics = auto_services.memory.symbols.diagnostics()
        assert diagnostics["auto_download_enabled"] is True
        assert "Microsoft symbol server" in diagnostics["auto_download_source"]
        assert "--offline" not in auto_services.memory.symbols.global_arguments()
    finally:
        auto_services.cleanup()


def test_symbols_downloaded_during_job_refresh_identity_and_cache(tmp_path):
    services, path, config_path, _calls = build_memory_services(tmp_path)
    try:
        update_fake_config(config_path, write_symbol_on_plugin="windows.pslist")
        eid = register(services, path)
        before_identity = services.memory.symbols.identity()
        started = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        job_id = started["job"]["job_id"]
        status = wait_job(services, job_id)
        assert status["job"]["status"] == "completed"
        downloaded = (
            services.memory.symbols.symbol_dir
            / "windows"
            / "ntkrnlmp.pdb"
            / "TESTGUID-1.json"
        )
        assert downloaded.exists()
        after_identity = services.memory.symbols.identity()
        assert after_identity != before_identity
        stored_job = services.memory.store.get_job(job_id)
        assert stored_job["symbol_identity"] == after_identity
        assert stored_job["job_cache_key"]
        again = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        assert again["started"] is False
        assert again["cached"] is True
        assert again["job"]["job_id"] == job_id
    finally:
        services.cleanup()


def test_missing_symbols_and_failure_states_are_explicit(tmp_path):
    behaviors = {"windows.info.Info": {"action": "missing_symbols"}}
    services, path, config_path, calls = build_memory_services(tmp_path, behaviors=behaviors)
    try:
        eid = register(services, path)
        started = services.memory.start_analysis(eid)
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "missing_symbols"
        assert status["job"]["error_code"] == "memory_missing_symbols"
        info_exec = status["executions"][0]
        assert info_exec["plugin_id"] == "windows.info"
        assert info_exec["status"] == "missing_symbols"
        assert status["executions"][1]["status"] == "skipped"
        overview = services.memory.overview(eid)
        assert overview["analysis_status"] == "missing_symbols"
        assert overview["os"]["os_detection_claimed"] is False
        assert overview["os"]["os_candidate"] is None
        processes = services.memory.list_processes(eid)
        assert processes["analysis_status"] == "missing_symbols"
        assert processes["items"] == []
        assert processes["warnings"]
        findings = services.memory.list_findings(eid)
        assert findings["items"] == []
        assert findings["analysis_status"] == "missing_symbols"
    finally:
        services.cleanup()

    for action, expected in (
        ("unsupported_image", "unsupported_image"),
        ("invalid_image", "invalid_image"),
        ("plugin_failed", "plugin_failed"),
        ("empty_output", "plugin_failed"),
        ("bad_json", "plugin_failed"),
    ):
        services, path, config_path, calls = build_memory_services(
            tmp_path / action, behaviors={"windows.info.Info": {"action": action}}
        )
        try:
            eid = register(services, path)
            started = services.memory.start_analysis(eid, plugins=["windows.info"])
            status = wait_job(services, started["job"]["job_id"])
            assert status["job"]["status"] == expected, (action, status["job"])
            assert status["executions"][0]["status"] != "completed"
            results = services.memory.query_results(eid, plugin_id="windows.info")
            assert results["analysis_status"] != "completed"
            assert results["analysis_status"] in {
                "plugin_failed",
                "unsupported_image",
                "invalid_image",
            }
            assert results["items"] == []
        finally:
            services.cleanup()

    # A plugin that exits non-zero with JSON rows is partial, not silently completed.
    services, path, config_path, calls = build_memory_services(
        tmp_path / "partial",
        behaviors={
            "windows.info.Info": {
                "action": "partial",
                "rows": [{"Variable": "NTBuildLab", "Value": "19041"}],
            }
        },
    )
    try:
        eid = register(services, path)
        started = services.memory.start_analysis(eid, plugins=["windows.info"])
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "partial"
        assert status["executions"][0]["status"] == "partial"
        assert status["executions"][0]["rows_stored"] == 1
        assert status["executions"][0]["warnings"]
    finally:
        services.cleanup()


def test_timeout_cancellation_and_process_cleanup(tmp_path):
    behaviors = {"windows.netscan.NetScan": {"action": "sleep", "seconds": 5}}
    services, path, config_path, calls = build_memory_services(tmp_path, behaviors=behaviors)
    try:
        eid = register(services, path)
        settings = dataclasses.replace(services.settings, memory_plugin_timeout=0.4)
        services.settings = settings
        services.memory.settings = settings
        services.memory.engine.settings = settings
        started_at = time.monotonic()
        started = services.memory.start_analysis(eid, plugins=["windows.netscan"])
        status = wait_job(services, started["job"]["job_id"], timeout=10)
        elapsed = time.monotonic() - started_at
        assert status["job"]["status"] == "timeout"
        assert status["executions"][0]["status"] == "timeout"
        assert elapsed < 4.0
        assert status["executions"][0]["error_code"] == "memory_timeout"

        # Cancellation kills a running plugin process group and marks job cancelled.
        settings_long = dataclasses.replace(services.settings, memory_plugin_timeout=20.0)
        services.settings = settings_long
        services.memory.settings = settings_long
        services.memory.engine.settings = settings_long
        started = services.memory.start_analysis(eid, plugins=["windows.netscan"], rebuild=True)
        job_id = started["job"]["job_id"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            status = services.memory.job_status(job_id)
            execs = status["executions"]
            if execs and execs[0]["status"] == "running":
                break
            time.sleep(0.05)
        assert execs and execs[0]["status"] == "running"
        cancelled_at = time.monotonic()
        result = services.memory.cancel_analysis(job_id)
        assert result["cancelled"] is True
        status = wait_job(services, job_id, timeout=10)
        assert status["job"]["status"] == "cancelled"
        assert status["executions"][0]["status"] == "cancelled"
        assert time.monotonic() - cancelled_at < 4.0
        # Lock released: the next job can start.
        update_fake_config(config_path, behaviors={})
        follow = services.memory.start_analysis(eid, plugins=["windows.pslist"], rebuild=True)
        assert follow["started"] is True
        assert wait_job(services, follow["job"]["job_id"])["job"]["status"] == "completed"
        # Cancel on a finished job is a no-op and does not claim cancellation.
        noop = services.memory.cancel_analysis(follow["job"]["job_id"])
        assert noop["cancelled"] is False
    finally:
        services.cleanup()


def test_duplicate_job_coordination_and_cross_process_locks(tmp_path):
    behaviors = {"windows.netscan.NetScan": {"action": "sleep", "seconds": 3}}
    services, path, config_path, calls = build_memory_services(tmp_path, behaviors=behaviors)
    try:
        eid = register(services, path)
        started = services.memory.start_analysis(eid, plugins=["windows.netscan"])
        job_id = started["job"]["job_id"]
        assert started["started"] is True
        # Duplicate request in the same process does not start another job.
        duplicate = services.memory.start_analysis(eid, plugins=["windows.netscan"])
        assert duplicate["started"] is False
        assert duplicate["job"]["job_id"] == job_id
        services.memory.cancel_analysis(job_id)
        wait_job(services, job_id, timeout=10)

        # Another process holding the evidence lock blocks duplicate work.
        lock_child_ready = tmp_path / "lock_ready"
        code = (
            "import time; from pathlib import Path; "
            "from dfir_browser.core.job_locks import JobLocks; "
            f"locks = JobLocks({str(services.settings.var_dir)!r}, 'memory'); "
            f"fd = locks.try_acquire({eid!r}); assert fd is not None; "
            f"Path({str(lock_child_ready)!r}).write_text('locked'); "
            "time.sleep(30)"
        )
        child = subprocess.Popen([sys.executable, "-c", code])
        try:
            deadline = time.monotonic() + 10
            while not lock_child_ready.exists() and time.monotonic() < deadline:
                if child.poll() is not None:
                    raise AssertionError("child exited before holding memory lock")
                time.sleep(0.05)
            assert lock_child_ready.exists()
            blocked = services.memory.start_analysis(eid, plugins=["windows.pslist"], rebuild=True)
            assert blocked["started"] is False
            assert "another process" in blocked["note"] or "already running" in blocked["note"]
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
        update_fake_config(config_path, behaviors={})
        unblocked = services.memory.start_analysis(eid, plugins=["windows.pslist"], rebuild=True)
        assert unblocked["started"] is True
        assert wait_job(services, unblocked["job"]["job_id"])["job"]["status"] == "completed"
    finally:
        services.cleanup()


def test_selective_recovery_and_cross_process_cancel(tmp_path):
    behaviors = {"windows.netscan.NetScan": {"action": "sleep", "seconds": 5}}
    services, path, config_path, calls = build_memory_services(tmp_path, behaviors=behaviors)
    try:
        eid = register(services, path)
        settings_long = dataclasses.replace(services.settings, memory_plugin_timeout=20.0)
        services.settings = settings_long
        services.memory.settings = settings_long
        services.memory.engine.settings = settings_long
        started = services.memory.start_analysis(eid, plugins=["windows.netscan"])
        job_id = started["job"]["job_id"]
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if services.memory.job_status(job_id)["executions"][0]["status"] == "running":
                break
            time.sleep(0.05)

        other = MemoryService(
            settings=services.settings,
            policy=services.policy,
            evidence=services.evidence,
            runner=services.runner,
            audit=services.audit,
            store=MemoryStore(services.settings.memory_database()),
        )
        try:
            # A second service instance must not mark the live owner's job interrupted.
            assert other.store.get_job(job_id)["status"] == "running"
            # Cross-process cancellation through the DB flag is observed by the owner.
            other.cancel_analysis(job_id)
            status = wait_job(services, job_id, timeout=10)
            assert status["job"]["status"] == "cancelled"
            assert status["executions"][0]["status"] == "cancelled"
        finally:
            other.cleanup()
    finally:
        services.cleanup()

    # Orphaned running job (lock free) is marked interrupted on a new service.
    services, path, config_path, calls = build_memory_services(tmp_path / "recover")
    try:
        eid = register(services, path)
        store = MemoryStore(services.settings.memory_database())
        job = store.create_job(
            {
                "job_id": "memjob_orphan00001",
                "evidence_id": eid,
                "status": "running",
                "phase": "running",
                "plugins": ["windows.pslist"],
                "params": {},
                "total_plugins": 1,
                "started_at": "2020-01-01T00:00:00Z",
            }
        )
        store.create_execution(
            {
                "execution_id": "memexec_orphan0001",
                "job_id": job["job_id"],
                "evidence_id": eid,
                "plugin_id": "windows.pslist",
                "plugin_name": "windows.pslist.PsList",
                "status": "running",
                "phase": "running",
            }
        )
        recovered = MemoryService(
            settings=services.settings,
            policy=services.policy,
            evidence=services.evidence,
            runner=services.runner,
            audit=services.audit,
            store=MemoryStore(services.settings.memory_database()),
        )
        try:
            marked = recovered.store.get_job(job["job_id"])
            assert marked["status"] == "interrupted"
            assert marked["error_code"] == "memory_interrupted"
            execs = recovered.store.list_executions(job["job_id"])
            assert execs[0]["status"] == "interrupted"
        finally:
            recovered.cleanup()
    finally:
        services.cleanup()


def test_store_wal_and_not_analyzed_semantics(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register(services, path)
        db = services.settings.memory_database()
        with sqlite3.connect(db) as connection:
            assert connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
            assert connection.execute("PRAGMA user_version").fetchone()[0] == 1
        # Reopening/migration is idempotent.
        MemoryStore(db).ensure_schema()
        no_job = services.memory.overview(eid)
        assert no_job["analysis_status"] == "not_analyzed"
        assert no_job["os"]["os_detection_claimed"] is False
        processes = services.memory.list_processes(eid)
        assert processes["analysis_status"] == "not_analyzed"
        assert processes["items"] == []
        assert any("Not" in warning or "not" in warning or "No memory analysis" in warning for warning in processes["warnings"])
        findings = services.memory.list_findings(eid)
        assert findings["analysis_status"] == "not_analyzed"
        with pytest.raises(MemoryJobNotFound):
            services.memory.job_status("memjob_missing")
    finally:
        services.cleanup()
