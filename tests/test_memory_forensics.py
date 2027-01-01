from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import sqlite3
import struct
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import dfir_browser.mcp_server as mcp_server
from dfir_browser.core.errors import DFIRError
from dfir_browser.core.evidence import EvidenceError
from dfir_browser.core.job_locks import JobLocks
from dfir_browser.core.memory.detector import (
    SUPPORTED_MEMORY_FORMATS,
    classify_medium,
    inspect_memory_image,
)
from dfir_browser.core.memory.errors import (
    MemoryJobNotFound,
    MemoryProcessNotFound,
    MemoryValidationError,
)
from dfir_browser.core.memory.models import COMPLETED
from dfir_browser.core.memory.parser import (
    extract_overview_fields,
    parse_plugin_output,
    parse_volatility_json,
)
from dfir_browser.core.memory.plugins import MemoryPluginRegistry
from dfir_browser.core.memory.runner import MemoryRunner, classify_failure
from dfir_browser.core.memory.service import MemoryService
from dfir_browser.core.memory.store import MemoryStore
from dfir_browser.core.models import TRUST_LABEL
from dfir_browser.core.policy import PolicyError
from dfir_browser.web.app import create_app
from dfir_browser.mcp_server import (
    _fail,
    memory_cancel_analysis,
    memory_inspect,
    memory_job_status,
    memory_list_findings,
    memory_list_plugins,
    memory_list_processes,
    memory_network_connections,
    memory_process_details,
    memory_process_tree,
    memory_query_results,
    memory_register,
    memory_start_analysis,
)

from memory_helpers import (
    DEFAULT_ROWS,
    FAKE_VOL_PLUGINS,
    build_memory_services,
    make_memory_file,
    update_fake_config,
)

CSRF_RE_PATTERN = r'name="csrf_token" value="([^"]+)"'


def wait_job(services, job_id: str, timeout: float = 20.0) -> dict:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        status = services.memory.job_status(job_id)
        if status["job"]["status"] not in ("queued", "running"):
            return status
        time.sleep(0.05)
    raise AssertionError(f"memory job {job_id} did not finish")


def register_memory(services, path: Path, **kwargs) -> str:
    data = services.memory.register_evidence(str(path), **kwargs)
    return data["evidence"]["evidence_id"]


# ----------------------------------------------------------------------
# detector / registration
# ----------------------------------------------------------------------
def test_detector_uses_magic_and_does_not_rely_on_extension(tmp_path):
    cases = [
        ("crash64.dmp", b"PAGEDU64" + b"\x00" * 4096, "windows_crash_dump", True, "windows"),
        ("crash32.dmp", b"PAGEDUMP" + b"\x00" * 4096, "windows_crash_dump", True, "windows"),
        ("mini.dmp", b"MDMP" + b"\x00" * 4096, "windows_minidump", False, "windows"),
        ("dump.lime", struct.pack("<I", 0x4C694D45) + b"\x00" * 4096, "lime", True, "linux"),
        ("core.elf", b"\x7fELF\x02\x01\x01" + b"\x00" * 4096, "elf_core", True, "linux"),
        ("core32.elf", b"\x7fELF\x01\x01\x01" + b"\x00" * 4096, "elf32_core", False, "linux"),
        ("snap.vmem", b"\xd0\xbe\xd2\xbe" + b"\x00" * 4096, "vmware_vmem", True, None),
    ]
    for name, content, fmt, supported, os_hint in cases:
        path = tmp_path / name
        path.write_bytes(content)
        info = inspect_memory_image(path)
        assert info.format == fmt, name
        assert info.supported is supported, name
        assert info.magic_hex
        assert info.confidence == "verified_magic"
        assert info.os_hint == os_hint
    raw = tmp_path / "plain.mem"
    raw.write_bytes(b"\x11" * 8192)
    auto = inspect_memory_image(raw)
    assert auto.format == "unknown"
    assert auto.requires_explicit_kind is True
    assert auto.supported is False
    explicit = inspect_memory_image(raw, explicit_kind=True)
    assert explicit.format == "raw_memory"
    assert explicit.supported is True
    assert explicit.confidence == "unverified_raw"
    assert any("no mandatory signature" in warning for warning in explicit.warnings)
    assert "windows_crash_dump" in SUPPORTED_MEMORY_FORMATS
    assert "raw_memory" in SUPPORTED_MEMORY_FORMATS
    assert classify_medium(b"\xd4\xc3\xb2\xa1" + b"\x00" * 16, ".pcap") == "network_capture"
    assert classify_medium(b"EVF\x09\x0d\x0a\xff\x00", ".e01") == "disk_image"


def test_registration_routes_disk_memory_network_and_attachment(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    allowed = services.settings.allowed_roots[0]
    try:
        # .raw without memory magic remains a disk image (backward compatibility).
        disk = make_memory_file(allowed, "disk.raw", content=b"\x00" * 4096)
        record = services.evidence.register(str(disk))
        assert record.evidence_kind == "disk"
        assert record.format == "raw"

        # Explicit memory kind accepts raw memory and records SHA-256 without copying.
        rec = services.evidence.register(str(disk), evidence_kind="memory")
        assert rec.evidence_kind == "memory"
        assert rec.format == "memory"
        assert rec.layout.scope == "memory"
        assert rec.layout.method == "memory_detector"
        assert rec.layout.details["memory_format"] == "raw_memory"
        assert rec.source_sha256 == hashlib.sha256(disk.read_bytes()).hexdigest()
        assert rec.raw_exposure_path == str(disk.resolve())
        assert rec.exposure_mode == "direct"
        assert rec.status == "ready"
        # No dump copy is placed under case exports.
        exports = tmp_path / "var" / "cases" / "case01" / "exports"
        assert not exports.exists() or not any(exports.rglob("disk.raw"))
        services.memory.sync_evidence(rec)

        # Ambiguous .mem without recognizable header requires explicit selection.
        mem = make_memory_file(allowed, "ambiguous.mem", content=b"X" * 8192)
        with pytest.raises(EvidenceError) as auto_error:
            services.evidence.register(str(mem))
        assert auto_error.value.code == "memory_type_ambiguous"
        rec_mem = services.evidence.register(str(mem), evidence_kind="memory")
        assert rec_mem.evidence_kind == "memory"
        assert rec_mem.layout.details["supported"] is True
        # .dmp with Windows complete crash dump magic is auto-detected as memory.
        dmp = make_memory_file(allowed, "crash.dmp", content=b"PAGEDU64" + b"\x00" * 8192)
        rec_dmp = services.evidence.register(str(dmp))
        assert rec_dmp.evidence_kind == "memory"
        assert rec_dmp.layout.details["memory_format"] == "windows_crash_dump"
        assert rec_dmp.layout.details["supported"] is True
        # MDMP is explicitly marked unsupported, not silently accepted as supported.
        mdmp = make_memory_file(allowed, "mini.dmp", content=b"MDMP" + b"\x00" * 8192)
        rec_mdmp = services.evidence.register(str(mdmp), evidence_kind="memory")
        assert rec_mdmp.evidence_kind == "memory"
        assert rec_mdmp.layout.details["supported"] is False
        assert rec_mdmp.status == "memory_format_unsupported"
        # ELF64/LiME magic works even with .raw extension (magic beats extension).
        elf = make_memory_file(allowed, "elf.raw", content=b"\x7fELF\x02\x01\x01" + b"\x00" * 4096)
        rec_elf = services.evidence.register(str(elf))
        assert rec_elf.evidence_kind == "memory"
        assert rec_elf.layout.details["memory_format"] == "elf_core"
        elf_native = make_memory_file(allowed, "linux.elf", content=b"\x7fELF\x02\x01\x01" + b"\x00" * 8192)
        rec_native = services.evidence.register(str(elf_native), evidence_kind="memory")
        assert rec_native.evidence_kind == "memory"
        assert rec_native.layout.details["memory_format"] == "elf_core"

        # Network captures are distinguished and routed to case files, not memory/disk evidence.
        pcap = make_memory_file(allowed, "capture.pcap", content=b"\xd4\xc3\xb2\xa1" + b"\x00" * 64)
        with pytest.raises(PolicyError) as pcap_error:
            services.evidence.register(str(pcap))
        assert "network captures" in str(pcap_error.value).lower()

        # Path outside allowlist is rejected.
        outside = tmp_path / "outside.raw"
        outside.write_bytes(b"\x00" * 4096)
        with pytest.raises(PolicyError):
            services.evidence.register(str(outside), evidence_kind="memory")

        # Memory evidence is never accepted by TSK filesystem indexing.
        with pytest.raises(DFIRError) as index_error:
            services.indexer.start_scan(rec.evidence_id)
        assert index_error.value.code == "memory_not_indexable"
        assert calls.exists() is False  # no Volatility invocation during registration
    finally:
        services.cleanup()


# ----------------------------------------------------------------------
# plugin registry / parameter validation / argv
# ----------------------------------------------------------------------
def test_plugin_registry_allowlist_and_typed_parameters():
    registry = MemoryPluginRegistry()
    ids = {spec.plugin_id for spec in registry.list_specs()}
    for required in (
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
    ):
        assert required in ids
        assert registry.get(required).plugin_name.startswith("windows.")
    linux_specs = [spec for spec in registry.list_specs() if "linux" in spec.supported_os]
    assert linux_specs
    assert all(spec.linux_verified is False and spec.verified is False for spec in linux_specs)

    pslist = registry.get("windows.pslist")
    assert registry.validate_params(pslist, {"pid": "1234, 4,1234", "physical": "1"}) == {
        "pid": [4, 1234],
        "physical": True,
    }
    assert registry.validate_params(pslist, None) == {}
    with pytest.raises(MemoryValidationError) as err:
        registry.resolve("windows.arbitrary.Plugin")
    assert err.value.code == "memory_plugin_unavailable"
    with pytest.raises(MemoryValidationError):
        registry.validate_params(pslist, {"pid": "not-a-number"})
    with pytest.raises(MemoryValidationError):
        registry.validate_params(pslist, {"pid": -1})
    with pytest.raises(MemoryValidationError):
        registry.validate_params(pslist, {"pid": [1] * 65})
    with pytest.raises(MemoryValidationError):
        registry.validate_params(pslist, {"dump": True})
    with pytest.raises(MemoryValidationError):
        registry.validate_params(pslist, {"physical": "maybe"})
    info = registry.get("windows.info")
    with pytest.raises(MemoryValidationError):
        registry.validate_params(info, {"pid": 4})

    argv = registry.build_argv(
        pslist,
        image_path="/allowed/dump.raw",
        params={"pid": [4, 1234], "physical": True},
        command_prefix=["/usr/bin/vol"],
        symbol_args=["--offline", "--cache-path", "/tmp/cache", "-s", "/tmp/symbols"],
    )
    assert argv[0] == "/usr/bin/vol"
    assert "--offline" in argv
    assert "-r" in argv and argv[argv.index("-r") + 1] == "json"
    assert "-f" in argv and argv[argv.index("-f") + 1] == "/allowed/dump.raw"
    assert "windows.pslist.PsList" in argv
    assert argv[argv.index("--pid") + 1 : argv.index("--pid") + 3] == ["4", "1234"]
    assert "--physical" in argv
    for forbidden in ("-p", "--plugin-dirs", "-e", "--extend", "-u", "--remote-isf-url"):
        assert forbidden not in argv


def test_linux_execution_is_disabled_until_verified(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register_memory(services, path)
        with pytest.raises(MemoryValidationError) as err:
            services.memory.start_analysis(eid, plugins=["linux.pslist"])
        assert err.value.code == "memory_linux_unverified"
        listing = services.memory.list_plugins(supported_os="linux")
        assert listing["linux_support"]["verified_against_fixture"] is False
        assert all(p["linux_verified"] is False for p in listing["plugins"])
    finally:
        services.cleanup()


def test_engine_probe_and_unavailable_subset(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register_memory(services, path)
        listing = services.memory.list_plugins()
        engine = listing["engine"]
        assert engine["available"] is True
        assert engine["version"] == "2.28.2"
        assert engine["version_supported"] is True
        assert "windows.info.Info" in engine["installed_plugins"]
        by_id = {item["plugin_id"]: item for item in listing["plugins"]}
        assert by_id["windows.pslist"]["available"] is True
        assert by_id["windows.pslist"]["priority"] == 0
        assert by_id["linux.banners"]["available"] is False
        assert by_id["linux.banners"]["linux_verified"] is False
        # Engine version mismatch is reported explicitly.
        update_fake_config(config_path, version="2.27.0")
        refreshed = services.memory.engine.probe_engine(force=True)
        assert refreshed.available is True
        assert refreshed.version_supported is False
        assert services.memory.inspect(eid)["memory"]["engine"]["version_supported"] is False
        # Pinned-version requirement makes the unsupported engine unavailable.
        pinned_settings = dataclasses.replace(
            services.settings, memory_require_pinned_version=True
        )
        services.memory.engine.settings = pinned_settings
        refreshed = services.memory.engine.probe_engine(force=True)
        assert refreshed.available is False
        assert "verified set" in (refreshed.error or "")
    finally:
        services.cleanup()


def test_engine_unavailable_is_explicit_not_empty_success(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register_memory(services, path)
        missing_settings = dataclasses.replace(
            services.settings, memory_vol_command=("definitely-not-a-volatility-binary",)
        )
        services.memory.engine.settings = missing_settings
        services.memory.engine.probe_engine(force=True)
        inspected = services.memory.inspect(eid)
        assert inspected["memory"]["engine"]["available"] is False
        assert inspected["analysis_status"] == "not_analyzed"
        started = services.memory.start_analysis(eid)
        assert started["started"] is False
        assert started["job"]["status"] == "engine_unavailable"
        assert started["job"]["error_code"] == "memory_engine_unavailable"
        processes = services.memory.list_processes(eid)
        assert processes["analysis_status"] == "engine_unavailable"
        assert processes["items"] == []
        assert processes["total"] == 0
        assert any("engine_unavailable" in warning for warning in processes["warnings"])
        # No fake Volatility invocation occurred.
        assert not calls.exists() or not calls.read_text().strip()
    finally:
        services.cleanup()


# ----------------------------------------------------------------------
# parser
# ----------------------------------------------------------------------
def test_structured_json_parser_and_normalization():
    assert parse_volatility_json('[{"PID": 4}]') == [{"PID": 4}]
    for bad in ("", "not json", "{}", '[1]', '["x"]'):
        with pytest.raises(Exception):
            parse_volatility_json(bad)
    rows = [
        {
            "PID": 100,
            "PPID": 4,
            "ImageFileName": "parent.exe",
            "Offset(V)": 0x1000,
            "Threads": 5,
            "Handles": 10,
            "SessionId": 1,
            "Wow64": True,
            "CreateTime": "2020-01-01T00:00:00",
            "ExitTime": None,
            "__children": [
                {
                    "PID": 200,
                    "PPID": 100,
                    "ImageFileName": "child.exe",
                    "Offset(V)": 0x2000,
                    "Threads": 1,
                    "Handles": 2,
                    "SessionId": 1,
                    "Wow64": False,
                    "CreateTime": None,
                    "ExitTime": None,
                }
            ],
        }
    ]
    parsed = parse_plugin_output("windows.pstree", rows)
    assert len(parsed.records) == 2
    parent, child = parsed.records
    assert parent.record_type == "process"
    assert parent.process_key == "pid:100:offset:0x1000"
    assert parent.fields["wow64"] is True
    assert child.tree_depth == 1
    assert child.parent_process_key == parent.process_key
    assert child.parent_pid == 100
    truncated = parse_plugin_output("windows.pslist", rows, max_records=1)
    assert truncated.truncated is True
    assert len(truncated.records) == 1
    assert truncated.warnings

    dll = parse_plugin_output(
        "windows.dlllist",
        [{"PID": 1, "Process": "a.exe", "Base": 0x1000, "Size": 0x200, "Name": "a.dll", "Path": "C:\\a.dll", "LoadCount": 1, "LoadTime": "t"}],
    ).records[0]
    assert dll.record_type == "dll"
    assert dll.fields["base"] == "0x1000"
    assert dll.fields["load_count"] == 1
    network = parse_plugin_output(
        "windows.netscan",
        [{"Offset": 0x10, "Proto": "TCPv4", "LocalAddr": "10.0.0.1", "LocalPort": 80, "ForeignAddr": "1.2.3.4", "ForeignPort": 443, "State": "ESTABLISHED", "PID": 9, "Owner": "x.exe", "Created": "t"}],
    ).records[0]
    assert network.record_type == "network"
    assert network.fields["proto"] == "TCPv4"
    assert network.fields["offset"] == "0x10"
    malfind = parse_plugin_output(
        "windows.malfind",
        [{"PID": 9, "Process": "x.exe", "Start VPN": 0x100, "End VPN": 0x200, "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 5, "PrivateMemory": 1, "File output": None, "Notes": "MZ", "Hexdump": "4d 5a", "Disasm": "push"}],
    ).records[0]
    assert malfind.record_type == "malfind"
    assert malfind.fields["protection"] == "PAGE_EXECUTE_READWRITE"
    assert malfind.fields["start_vpn"] == "0x100"
    info_rows = [{"Variable": "NTBuildLab", "Value": "19041"}, {"Variable": "PE Machine", "Value": "AMD64"}]
    info = parse_plugin_output("windows.info", info_rows)
    fields = extract_overview_fields(info.records)
    assert fields["os_detection_claimed"] is True
    assert fields["os_candidate"] == "Windows"
    assert fields["kernel_build"] == "19041"
    assert fields["architecture"] == "AMD64"
    assert extract_overview_fields([])["os_detection_claimed"] is False
    assert extract_overview_fields([])["os_candidate"] is None


def test_runner_error_classification():
    cases = [
        ({"exit_code": 1, "stdout": "", "stderr": "Unsatisfied requirement kernel.symbol_table_name: A symbol table requirement was not fulfilled"}, "missing_symbols"),
        ({"exit_code": 1, "stdout": "", "stderr": "No suitable translation layer found; unsupported image"}, "unsupported_image"),
        ({"exit_code": 1, "stdout": "", "stderr": "The file is not a valid memory image: truncated header"}, "invalid_image"),
        ({"exit_code": 1, "stdout": "", "stderr": "Invalid plugin specified"}, "plugin_unavailable"),
        ({"exit_code": 1, "stdout": "", "stderr": "RuntimeError: boom"}, "plugin_failed"),
        ({"exit_code": None, "stdout": "", "stderr": "failed to execute vol: no such file or directory"}, "engine_unavailable"),
    ]
    for kwargs, expected in cases:
        status, code, message = classify_failure(**kwargs)
        assert status == expected, (kwargs, status)
        assert code.startswith("memory_")
        assert message
    status, _, _ = classify_failure(
        exit_code=1,
        stdout="",
        stderr="Unsatisfied requirement kernel.layer_name: translation layer requirement was not fulfilled",
        image_info=None,
    )
    assert status == "invalid_image"


def test_runner_uses_offline_symbols_audit_and_never_modifies_source(tmp_path):
    from dfir_browser.core.memory.symbols import MemorySymbolManager

    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register_memory(services, path)
        before_hash = hashlib.sha256(path.read_bytes()).hexdigest()
        before_mode = path.stat().st_mode
        started = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "completed"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == before_hash
        assert path.stat().st_mode == before_mode
        argv_lines = [json.loads(line)["argv"] for line in calls.read_text().splitlines()]
        assert len(argv_lines) == 1
        argv = argv_lines[0]
        assert "--offline" in argv
        assert "--cache-path" in argv
        assert "-s" in argv
        assert "-r" in argv and argv[argv.index("-r") + 1] == "json"
        assert argv[argv.index("-f") + 1] == str(path.resolve())
        for forbidden in ("-p", "--plugin-dirs", "-e", "--extend", "-u", "--remote-isf-url"):
            assert forbidden not in argv
        audit_path = services.settings.audit_file()
        assert audit_path.exists()
        audit_text = audit_path.read_text()
        assert "windows.pslist.PsList" in audit_text
        assert path.read_bytes() not in audit_text.encode()
        # Default symbols are offline; explicit opt-in removes --offline.
        symbols = MemorySymbolManager(
            dataclasses.replace(services.settings, memory_allow_symbol_download=True)
        )
        assert symbols.offline is False
        assert "--offline" not in symbols.global_arguments()
        status_payload = symbols.diagnostics()
        assert status_payload["allow_network_symbol_download"] is True
        assert "never uploaded" in status_payload["no_upload_note"]
        assert "import_hint" in status_payload
    finally:
        services.cleanup()


def test_small_truncated_dump_detector_and_invalid_image(tmp_path):
    services, path, config_path, calls = build_memory_services(
        tmp_path, behaviors={"windows.info.Info": {"action": "invalid_image"}}
    )
    try:
        allowed = services.settings.allowed_roots[0]
        tiny = make_memory_file(allowed, "tiny.mem", content=b"\x00" * 16)
        info = inspect_memory_image(tiny, explicit_kind=True)
        assert info.format == "raw_memory"
        assert any("extremely small" in warning for warning in info.warnings)
        rec = services.evidence.register(str(tiny), evidence_kind="memory")
        assert rec.evidence_kind == "memory"
        services.memory.sync_evidence(rec)
        started = services.memory.start_analysis(
            rec.evidence_id, plugins=["windows.info"]
        )
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "invalid_image"
        assert status["executions"][0]["status"] == "invalid_image"
        overview = services.memory.overview(rec.evidence_id)
        assert overview["analysis_status"] == "invalid_image"
        assert overview["os"]["os_detection_claimed"] is False
        results = services.memory.query_results(
            rec.evidence_id, plugin_id="windows.info"
        )
        assert results["analysis_status"] == "invalid_image"
        assert results["items"] == []
    finally:
        services.cleanup()


def test_record_limit_and_output_size_limits_mark_partial_or_failure(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        eid = register_memory(services, path)
        limited = dataclasses.replace(services.settings, memory_max_records=2)
        services.settings = limited
        services.memory.settings = limited
        services.memory.engine.settings = limited
        started = services.memory.start_analysis(eid, plugins=["windows.psscan"])
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "partial"
        exec_row = status["executions"][0]
        assert exec_row["status"] == "partial"
        assert exec_row["rows_stored"] == 2
        assert exec_row["truncated"] is True
        assert any("configured record limit" in warning for warning in exec_row["warnings"])
        listing = services.memory.list_processes(eid, plugin_id="windows.psscan")
        assert listing["total"] == 2
        assert listing["analysis_status"] == "partial"

        tiny_output = dataclasses.replace(services.settings, memory_max_output_bytes=32)
        services.settings = tiny_output
        services.memory.settings = tiny_output
        services.memory.engine.settings = tiny_output
        started = services.memory.start_analysis(
            eid, plugins=["windows.info"], rebuild=True
        )
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "plugin_failed"
        assert status["executions"][0]["status"] == "plugin_failed"
        assert status["executions"][0]["truncated"] is True
    finally:
        services.cleanup()


def test_plugin_unavailable_from_engine_help(tmp_path):
    plugins = [name for name in FAKE_VOL_PLUGINS if name != "windows.pslist.PsList"]
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        update_fake_config(config_path, plugins=plugins)
        services.memory.engine.probe_engine(force=True)
        eid = register_memory(services, path)
        started = services.memory.start_analysis(eid, plugins=["windows.pslist"])
        status = wait_job(services, started["job"]["job_id"])
        assert status["job"]["status"] == "plugin_unavailable"
        assert status["executions"][0]["status"] == "plugin_unavailable"
        listing = services.memory.list_plugins()
        pslist = next(p for p in listing["plugins"] if p["plugin_id"] == "windows.pslist")
        assert pslist["available"] is False
        assert any("not installed" in reason for reason in pslist["available_reasons"])
    finally:
        services.cleanup()


def test_runner_timeout_and_cancel_do_not_return_empty_success(tmp_path):
    from dfir_browser.core.command import CommandRunner

    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        # CommandRunner cancellation kills the process group without marking ok.
        marker = tmp_path / "cancel_started"
        script = tmp_path / "sleep_proc.py"
        script.write_text(
            "import pathlib, time\n"
            f"pathlib.Path({str(marker)!r}).write_text('started')\n"
            "time.sleep(30)\n",
            encoding="utf-8",
        )
        runner = CommandRunner(timeout=30)
        import threading

        event = threading.Event()

        def trigger():
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if marker.exists():
                    event.set()
                    return
                time.sleep(0.02)

        thread = threading.Thread(target=trigger, daemon=True)
        thread.start()
        result = runner.run(
            [sys.executable, str(script)], timeout=30, cancel_event=event, audit=False
        )
        assert result.cancelled is True
        assert result.ok is False
        assert result.timed_out is False
        assert "cancelled" in result.stderr
        assert result.duration_ms < 5000
    finally:
        services.cleanup()
