from __future__ import annotations

import json
import re
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp.exceptions import ToolError

import dfir_browser.mcp_server as mcp_server
from dfir_browser.web.app import create_app

from memory_helpers import build_memory_services, make_memory_file, update_fake_config
from test_memory_jobs import ALL_WINDOWS_PLUGINS, wait_job

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def csrf_for(client: TestClient, path: str = "/") -> str:
    response = client.get(path)
    assert response.status_code == 200
    match = CSRF_RE.search(response.text)
    assert match, response.text[:500]
    return match.group(1)


def test_memory_registration_form_kinds_and_disk_backward_compatibility(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        with TestClient(create_app(services.settings, services)) as client:
            home = client.get("/")
            assert "Loại bằng chứng" in home.text
            assert '<option value="memory">Dump bộ nhớ</option>' in home.text
            token = CSRF_RE.search(home.text).group(1)

            # Ambiguous .mem in auto mode fails with an explicit guide.
            mem = make_memory_file(
                services.settings.allowed_roots[0],
                "ambiguous.mem",
                content=b"Q" * 8192,
            )
            response = client.post(
                "/evidence",
                data={"case_id": "case01", "path": str(mem), "evidence_kind": "auto", "csrf_token": token},
            )
            assert response.status_code == 400
            assert "ambiguous" in response.text.lower()
            assert "explicitly" in response.text.lower()

            # Choosing memory explicitly accepts raw memory.
            response = client.post(
                "/evidence",
                data={"case_id": "case01", "path": str(mem), "evidence_kind": "memory", "csrf_token": token},
                follow_redirects=False,
            )
            assert response.status_code == 303
            eid = response.headers["location"].rsplit("/", 1)[-1]
            page = client.get(f"/evidence/{eid}")
            assert page.status_code == 200
            assert "Không gian phân tích bộ nhớ" in page.text
            assert 'class="workspace-tab-layout"' in page.text
            assert 'class="workspace-tab-main"' in page.text
            assert "Loại bằng chứng" not in page.text
            assert ">Không gian phân tích</h2>" not in page.text
            assert "Dump bộ nhớ" in page.text
            assert "/static/memory.js" in page.text
            for tab in (
                "Tổng quan",
                "Tiến trình",
                "Cây tiến trình",
                "Mạng",
                "DLLs",
                "Driver",
                "Handle",
                "Vùng bộ nhớ",
                "Phát hiện",
                "Kết quả plugin",
            ):
                assert tab in page.text
            # No filesystem tree and no TSK browse for memory evidence.
            browse = client.get(f"/evidence/{eid}/browse")
            assert browse.status_code in (200, 400)
            assert "memory evidence" in browse.text.lower()

            # Crash dump auto-detects as memory without manual selection.
            dmp = make_memory_file(
                services.settings.allowed_roots[0],
                "crash.dmp",
                content=b"PAGEDU64" + b"\x00" * 8192,
            )
            response = client.post(
                "/evidence",
                data={"case_id": "case01", "path": str(dmp), "evidence_kind": "auto", "csrf_token": token},
                follow_redirects=False,
            )
            assert response.status_code == 303
            dmp_page = client.get(response.headers["location"])
            assert "Không gian phân tích bộ nhớ" in dmp_page.text
            assert "windows_crash_dump" in dmp_page.text

            # .raw without magic stays a disk image in auto mode.
            raw = make_memory_file(
                services.settings.allowed_roots[0],
                "disk.raw",
                content=b"\x00" * 4096,
            )
            response = client.post(
                "/evidence",
                data={"case_id": "case01", "path": str(raw), "evidence_kind": "auto", "csrf_token": token},
                follow_redirects=False,
            )
            assert response.status_code == 303
            disk_page = client.get(response.headers["location"])
            assert "Không gian phân tích" in disk_page.text
            assert "Không gian phân tích bộ nhớ" not in disk_page.text

            # Choosing disk for a memory-only extension is rejected.
            response = client.post(
                "/evidence",
                data={"case_id": "case01", "path": str(mem), "evidence_kind": "disk", "csrf_token": token},
            )
            assert response.status_code == 400
            assert "disk image extension" in response.text.lower()
    finally:
        services.cleanup()


def test_web_memory_workspace_analysis_tabs_and_process_detail(tmp_path):
    services, path, config_path, calls = build_memory_services(tmp_path)
    try:
        with TestClient(create_app(services.settings, services)) as client:
            token = csrf_for(client, "/")
            response = client.post(
                "/evidence",
                data={"case_id": "case01", "path": str(path), "evidence_kind": "memory", "csrf_token": token},
                follow_redirects=False,
            )
            assert response.status_code == 303
            eid = response.headers["location"].rsplit("/", 1)[-1]
            page = client.get(f"/evidence/{eid}")
            assert page.status_code == 200

            overview = client.get(f"/evidence/{eid}/memory/tab/overview")
            assert overview.status_code == 200
            assert "Điều khiển thực thi plugin" in overview.text
            assert "Chưa phân tích" in overview.text
            assert "Volatility 3" in overview.text
            assert "2.28.2" in overview.text
            # Opening the evidence page did not run any plugin automatically.
            assert not calls.exists()

            for tab in (
                "processes",
                "process-tree",
                "network",
                "dlls",
                "drivers",
                "handles",
                "regions",
                "findings",
                "plugins",
            ):
                tab_response = client.get(f"/evidence/{eid}/memory/tab/{tab}")
                assert tab_response.status_code == 200, tab
                assert "Chưa phân tích" in tab_response.text or "chưa có phân tích" in tab_response.text

            # CSRF required for starting analysis.
            denied = client.post(
                f"/evidence/{eid}/memory/analysis",
                data={"plugins": ["windows.pslist"]},
            )
            assert denied.status_code == 403

            # Start all Windows plugins through the shared form path.
            response = client.post(
                f"/evidence/{eid}/memory/analysis",
                data={
                    "csrf_token": token,
                    "pid": "",
                    "plugins": list(ALL_WINDOWS_PLUGINS),
                },
                follow_redirects=False,
            )
            assert response.status_code == 303
            job = services.memory.store.latest_job(eid)
            assert job is not None
            status = wait_job(services, job["job_id"])
            assert status["job"]["status"] == "completed"

            overview = client.get(f"/evidence/{eid}/memory/tab/overview")
            assert overview.status_code == 200
            assert "completed" in overview.text
            assert "Windows" in overview.text
            assert "7601" in overview.text
            assert "Thực thi plugin" in overview.text
            assert "Operating system" not in overview.text  # no fabricated copy

            processes = client.get(f"/evidence/{eid}/memory/tab/processes")
            assert "explorer.exe" in processes.text
            assert "smss.exe" in processes.text
            psscan = client.get(
                f"/evidence/{eid}/memory/tab/processes?plugin_id=windows.psscan"
            )
            assert "hidden.exe" in psscan.text
            filtered = client.get(
                f"/evidence/{eid}/memory/tab/processes?plugin_id=windows.psscan&q=hidden"
            )
            assert "hidden.exe" in filtered.text
            assert "explorer.exe" not in filtered.text
            assert "/memory/process?" in processes.text

            tree = client.get(f"/evidence/{eid}/memory/tab/process-tree")
            assert tree.status_code == 200
            assert "System" in tree.text
            assert "explorer.exe" in tree.text
            assert "windows.pstree" in tree.text

            network = client.get(f"/evidence/{eid}/memory/tab/network")
            assert "93.184.216.34" in network.text
            assert "ESTABLISHED" in network.text

            dlls = client.get(f"/evidence/{eid}/memory/tab/dlls")
            assert "kernel32.dll" in dlls.text
            drivers = client.get(f"/evidence/{eid}/memory/tab/drivers")
            assert "testdrv.sys" in drivers.text
            handles = client.get(f"/evidence/{eid}/memory/tab/handles")
            assert "HarddiskVolume1" in handles.text
            regions = client.get(f"/evidence/{eid}/memory/tab/regions")
            assert "PAGE_READWRITE" in regions.text
            malfind = client.get(
                f"/evidence/{eid}/memory/tab/regions?plugin_id=windows.malfind"
            )
            assert "PAGE_EXECUTE_READWRITE" in malfind.text
            findings = client.get(f"/evidence/{eid}/memory/tab/findings")
            assert "hidden.exe" in findings.text
            assert "heuristic_suspicion" in findings.text
            assert "not a malware verdict" in findings.text.lower()
            plugin_results = client.get(
                f"/evidence/{eid}/memory/tab/plugins?plugin_id=windows.filescan"
            )
            assert "notes.txt" in plugin_results.text
            plugin_summary = client.get(f"/evidence/{eid}/memory/tab/plugins")
            assert "windows.pslist" in plugin_summary.text

            detail = client.get(f"/evidence/{eid}/memory/process?pid=1234")
            assert detail.status_code == 200
            assert "explorer.exe" in detail.text
            assert "C:\\Windows\\explorer.exe" in detail.text
            assert "kernel32.dll" in detail.text
            assert "HarddiskVolume1" in detail.text
            assert "93.184.216.34" in detail.text
            assert "PAGE_EXECUTE_READWRITE" in detail.text
            assert "PID reuse" in detail.text
            missing_detail = client.get(f"/evidence/{eid}/memory/process?pid=999999")
            assert missing_detail.status_code == 200
            assert "no process" in missing_detail.text.lower()

            # Cross-evidence job guard and CSRF guard on cancellation.
            other = make_memory_file(
                services.settings.allowed_roots[0],
                "other.raw",
                content=b"R" * 8192,
            )
            other_eid = services.memory.register_evidence(str(other))["evidence"]["evidence_id"]
            bad_cancel = client.post(
                f"/evidence/{other_eid}/memory/jobs/{job['job_id']}/cancel",
                data={"csrf_token": "wrong"},
            )
            assert bad_cancel.status_code == 403
            mismatch = client.post(
                f"/evidence/{other_eid}/memory/jobs/{job['job_id']}/cancel",
                data={"csrf_token": token},
            )
            assert mismatch.status_code == 400
            assert "does not belong" in mismatch.text
    finally:
        services.cleanup()


def test_web_memory_cancel_and_engine_unavailable_state(tmp_path):
    behaviors = {"windows.netscan.NetScan": {"action": "sleep", "seconds": 5}}
    services, path, config_path, calls = build_memory_services(tmp_path, behaviors=behaviors)
    try:
        eid = services.memory.register_evidence(str(path))["evidence"]["evidence_id"]
        with TestClient(create_app(services.settings, services)) as client:
            token = csrf_for(client, "/")
            # Start a sleeping job through the service API (same core as MCP/Web).
            started = services.memory.start_analysis(eid, plugins=["windows.netscan"])
            job_id = started["job"]["job_id"]
            deadline = time.monotonic() + 5
            while time.monotonic() < deadline:
                if services.memory.job_status(job_id)["executions"][0]["status"] == "running":
                    break
                time.sleep(0.05)
            response = client.post(
                f"/evidence/{eid}/memory/jobs/{job_id}/cancel",
                data={"csrf_token": token},
                follow_redirects=False,
            )
            assert response.status_code == 303
            status = wait_job(services, job_id)
            assert status["job"]["status"] == "cancelled"
            assert status["executions"][0]["status"] == "cancelled"

            # Engine unavailable is shown as an explicit warning, not fake data.
            missing = __import__("dataclasses").replace(
                services.settings,
                memory_vol_command=("definitely-not-volatile",),
            )
            services.settings = missing
            services.memory.settings = missing
            services.memory.engine.settings = missing
            services.memory.engine.probe_engine(force=True)
            page = client.get(f"/evidence/{eid}")
            assert page.status_code == 200
            assert "Volatility 3 không khả dụng" in page.text
            overview = client.get(f"/evidence/{eid}/memory/tab/overview")
            assert "điều khiển phân tích bị tắt" in overview.text
            assert "Chạy các plugin đã chọn" in overview.text
            assert re.search(r'<button[^>]*disabled[^>]*>Chạy các plugin đã chọn</button>', overview.text)
    finally:
        services.cleanup()


def test_mcp_memory_tools_end_to_end(tmp_path, monkeypatch):
    services, path, config_path, calls = build_memory_services(tmp_path)
    monkeypatch.setattr(mcp_server, "_services", services, raising=False)
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        registered = mcp_server.memory_register(str(path), case_id="case01")
        assert registered["trust"] == mcp_server.TRUST_LABEL
        eid = registered["evidence"]["evidence_id"]
        assert registered["evidence"]["evidence_kind"] == "memory"
        assert registered["memory"]["engine"]["available"] is True
        assert registered["analysis_status"] == "not_analyzed"

        inspected = mcp_server.memory_inspect(eid)
        assert inspected["trust"] == mcp_server.TRUST_LABEL
        assert inspected["memory"]["image"]["format"] == "raw_memory"
        assert inspected["memory"]["symbols"]["offline"] is True
        # Compact default omits the full plugin catalog; plugin docs live in dedicated tools.
        assert "plugins" not in inspected["memory"]
        assert inspected["memory"]["plugin_catalog"]["total"] >= 17
        assert inspected["memory"]["plugin_catalog"]["describe_with"] == "memory_describe_plugin"
        described = mcp_server.memory_describe_plugin("windows.pslist")
        assert described["plugin"]["plugin_id"] == "windows.pslist"
        assert described["parameter_schema"]
        detailed = mcp_server.memory_inspect(eid, detailed=True)
        assert any(p["plugin_id"] == "windows.pslist" for p in detailed["memory"]["plugins"])
        engine_status = mcp_server.memory_engine_status(evidence_id=eid)
        assert engine_status["engine"]["available"] is True
        assert engine_status["engine_resolution"]["resolved_executable"]

        plugins = mcp_server.memory_list_plugins(category="process")
        assert plugins["trust"] == mcp_server.TRUST_LABEL
        assert all(p["category"] == "process" for p in plugins["plugins"])
        available = mcp_server.memory_list_plugins(available_only=True)
        assert any(p["plugin_id"] == "windows.info" for p in available["plugins"])
        linux = mcp_server.memory_list_plugins(supported_os="linux")
        assert linux["linux_support"]["verified_against_fixture"] is False

        started = mcp_server.memory_start_analysis(
            eid,
            plugins=[
                "windows.info",
                "windows.pslist",
                "windows.psscan",
                "windows.pstree",
                "windows.cmdline",
                "windows.netscan",
                "windows.dlllist",
                "windows.vadinfo",
                "windows.malfind",
            ],
        )
        assert started["started"] is True
        assert started["trust"] == mcp_server.TRUST_LABEL
        job_id = started["job"]["job_id"]
        status = wait_job(services, job_id)
        assert status["job"]["status"] == "completed"

        status_tool = mcp_server.memory_job_status(job_id)
        assert status_tool["trust"] == mcp_server.TRUST_LABEL
        assert status_tool["job"]["status"] == "completed"
        assert len(status_tool["executions"]) == 9

        query_summary = mcp_server.memory_query_results(eid)
        assert query_summary["trust"] == mcp_server.TRUST_LABEL
        assert query_summary["counts"]["processes"]["windows.pslist"] == 3
        assert query_summary["items"] == []

        results = mcp_server.memory_query_results(
            eid, plugin_id="windows.dlllist", page=1, page_size=1
        )
        assert results["trust"] == mcp_server.TRUST_LABEL
        assert results["total"] == 1
        assert results["items"][0]["data"]["name"] == "kernel32.dll"

        processes = mcp_server.memory_list_processes(eid, plugin_id="windows.psscan")
        assert processes["trust"] == mcp_server.TRUST_LABEL
        assert processes["total"] == 4
        assert any(item["image_name"] == "hidden.exe" for item in processes["items"])

        tree = mcp_server.memory_process_tree(eid)
        assert tree["trust"] == mcp_server.TRUST_LABEL
        assert tree["source_plugin"] == "windows.pstree"
        assert tree["node_count"] == 3

        detail = mcp_server.memory_process_details(eid, pid=1234)
        assert detail["trust"] == mcp_server.TRUST_LABEL
        assert detail["process"]["image_name"] == "explorer.exe"
        assert detail["dlls"]
        assert detail["malfind"]
        assert detail["network"]

        network = mcp_server.memory_network_connections(eid)
        assert network["trust"] == mcp_server.TRUST_LABEL
        assert network["total"] == 1

        findings = mcp_server.memory_list_findings(eid)
        assert findings["trust"] == mcp_server.TRUST_LABEL
        assert findings["total"] == 2
        assert all(item["classification"] == "heuristic_suspicion" for item in findings["items"])

        cancel = mcp_server.memory_cancel_analysis(job_id)
        assert cancel["cancelled"] is False
        assert cancel["trust"] == mcp_server.TRUST_LABEL

        # Disk tools must reject memory evidence.
        with pytest.raises(ToolError) as disk_error:
            mcp_server.filesystem_list(eid)
        assert "memory_not_indexable" in str(disk_error.value)

        # Invalid plugin, invalid params and oversized page size are explicit errors.
        with pytest.raises(ToolError) as plugin_error:
            mcp_server.memory_start_analysis(eid, plugins=["windows.nope"])
        assert "memory_plugin_unavailable" in str(plugin_error.value)
        with pytest.raises(ToolError) as param_error:
            mcp_server.memory_start_analysis(
                eid,
                plugins=["windows.pslist"],
                params={"windows.pslist": {"bogus": 1}},
            )
        assert "memory_invalid_parameters" in str(param_error.value)
        with pytest.raises(ToolError) as page_error:
            mcp_server.memory_list_processes(eid, page_size=10000)
        assert "memory_invalid_page_size" in str(page_error.value)

        # Cross-evidence job mismatch and path allowlist rejection.
        other = make_memory_file(
            services.settings.allowed_roots[0], "other.raw", content=b"V" * 8192
        )
        other_eid = mcp_server.memory_register(str(other), case_id="case01")["evidence"]["evidence_id"]
        with pytest.raises(ToolError) as mismatch:
            mcp_server.memory_query_results(
                other_eid, job_id=job_id, plugin_id="windows.pslist"
            )
        assert "memory_job_evidence_mismatch" in str(mismatch.value)
        outside = tmp_path / "outside.mem"
        outside.write_bytes(b"\x00" * 8192)
        with pytest.raises(ToolError) as outside_error:
            mcp_server.memory_register(str(outside), case_id="case01")
        assert "policy_error" in str(outside_error.value)
        with pytest.raises(ToolError) as not_found:
            mcp_server.memory_process_details(eid, process_key="pid:999:offset:none")
        assert "memory_process_not_found" in str(not_found.value)
    finally:
        services.cleanup()
