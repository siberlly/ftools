#!/usr/bin/env python3
"""Real end-to-end latency benchmark: MCP publish -> browser DOM render.

Uses a synthetic seeded fixture server, a separate MCP-driven driver process,
and a real Chromium browser via Playwright. Reports only measured values.
"""
from __future__ import annotations

import json
import platform
import socket
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from platform_helpers import EVIDENCE, MEMORY  # noqa: E402


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _read_line(proc: subprocess.Popen) -> dict:
    line = proc.stdout.readline()
    if not line:
        raise RuntimeError("driver process closed stdout")
    return json.loads(line)


def _stats(values: list[float]) -> dict:
    return {
        "samples": len(values),
        "min_ms": round(min(values), 2),
        "median_ms": round(statistics.median(values), 2),
        "mean_ms": round(statistics.mean(values), 2),
        "max_ms": round(max(values), 2),
    }


def _run_publish(driver, page, command_id: int, tool: str, args: dict, title: str) -> dict:
    driver.stdin.write(json.dumps({"id": command_id, "tool": tool, "args": args}) + "\n")
    driver.stdin.flush()
    before = _read_line(driver)
    while before.get("phase") != "before":
        before = _read_line(driver)
    started = time.perf_counter()
    page.wait_for_function(
        "(title) => { const el = document.querySelector('#live-presentation h2');"
        " return !!(el && el.innerText && el.innerText.includes(title)); }",
        arg=title,
        timeout=30000,
    )
    rendered = time.perf_counter()
    result = _read_line(driver)
    while result.get("phase") != "result":
        result = _read_line(driver)
    return {
        "publish_to_render_ms": round((rendered - started) * 1000, 2),
        "mcp_tool_ms": float(result.get("tool_elapsed_ms") or 0.0),
        "ok": bool(result.get("ok")),
        "title": title,
    }


def main() -> None:
    try:
        from playwright.sync_api import sync_playwright
    except Exception as exc:  # pragma: no cover
        raise SystemExit(f"Playwright is required: {exc}")

    output_path = (
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else ROOT / "docs" / "LIVE_AI_INVESTIGATION_BENCHMARKS.json"
    )
    tmp = Path(tempfile.mkdtemp(prefix="live_bench_"))
    port = _free_port()
    server_log = (tmp / "server.log").open("w", encoding="utf-8")
    server = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "tests" / "live_e2e_server.py"),
            str(tmp),
            str(port),
        ],
        cwd=str(ROOT),
        stdout=server_log,
        stderr=subprocess.STDOUT,
        text=True,
    )
    url = f"http://127.0.0.1:{port}"
    driver = None
    try:
        for _ in range(150):
            if server.poll() is not None:
                raise RuntimeError("server exited early")
            try:
                with urllib.request.urlopen(url + "/healthz", timeout=0.5) as response:
                    if response.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        else:
            raise RuntimeError("server did not become healthy")
        meta = json.loads((tmp / "live_meta.json").read_text(encoding="utf-8"))
        driver = subprocess.Popen(
            [
                sys.executable,
                str(ROOT / "scripts" / "live_workspace_driver.py"),
                meta["var_dir"],
                meta["root"],
            ],
            cwd=str(ROOT),
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
        ready = _read_line(driver)
        assert ready.get("phase") == "ready", ready

        driver.stdin.write(
            json.dumps(
                {
                    "id": 0,
                    "tool": "investigation_session_start",
                    "args": {
                        "case_id": "case01",
                        "objective": "Live workspace latency benchmark",
                        "evidence_ids": [EVIDENCE, MEMORY],
                        "agent_id": "benchmark-driver",
                    },
                }
            )
            + "\n"
        )
        driver.stdin.flush()
        _read_line(driver)
        start_result = _read_line(driver)
        session_id = start_result["session_id"]

        sse_samples: list[dict] = []
        polling_samples: list[dict] = []
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            user_agent = browser.new_page().evaluate("() => navigator.userAgent")
            try:
                context = browser.new_context(
                    viewport={"width": 1500, "height": 1000}, locale="vi-VN"
                )
                page = context.new_page()
                page.set_default_timeout(20000)
                page.goto(
                    f"{url}/investigation/live?session={session_id}",
                    wait_until="domcontentloaded",
                    timeout=20000,
                )
                page.wait_for_selector("#live-presentation h2", timeout=15000)
                page.wait_for_function(
                    "() => { const el = document.getElementById('live-connection-state');"
                    " return !!(el && el.innerText.includes('SSE')); }",
                    timeout=15000,
                )
                for index in range(1, 6):
                    title = f"Benchmark SSE {index}"
                    sample = _run_publish(
                        driver,
                        page,
                        100 + index,
                        "workspace_show_table",
                        {
                            "request": {
                                "view": "memory.processes",
                                "evidence_id": MEMORY,
                                "title": title,
                            }
                        },
                        title,
                    )
                    sse_samples.append(sample)
                    page.wait_for_timeout(250)
                context.close()

                polling_context = browser.new_context(
                    viewport={"width": 1500, "height": 1000}, locale="vi-VN"
                )
                polling_page = polling_context.new_page()
                polling_page.set_default_timeout(20000)
                polling_page.route(
                    "**/api/live/sessions/*/stream*", lambda route: route.abort()
                )
                polling_page.goto(
                    f"{url}/investigation/live?session={session_id}",
                    wait_until="domcontentloaded",
                    timeout=20000,
                )
                polling_page.wait_for_selector("#live-presentation h2", timeout=15000)
                polling_page.wait_for_function(
                    "() => { const el = document.getElementById('live-connection-state');"
                    " return !!(el && el.innerText.includes('Polling')); }",
                    timeout=15000,
                )
                for index in range(1, 4):
                    title = f"Benchmark Polling {index}"
                    sample = _run_publish(
                        driver,
                        polling_page,
                        200 + index,
                        "workspace_show_table",
                        {
                            "request": {
                                "view": "memory.processes",
                                "evidence_id": MEMORY,
                                "title": title,
                            }
                        },
                        title,
                    )
                    polling_samples.append(sample)
                    polling_page.wait_for_timeout(300)
                polling_context.close()
            finally:
                browser.close()

        driver.stdin.write(json.dumps({"tool": "__quit__"}) + "\n")
        driver.stdin.flush()
        driver.wait(timeout=15)

        sse_latencies = [item["publish_to_render_ms"] for item in sse_samples]
        polling_latencies = [item["publish_to_render_ms"] for item in polling_samples]
        payload = {
            "schema_version": "live-investigation-1.0",
            "measured_at": datetime.now(timezone.utc).isoformat(),
            "method": (
                "Measured from immediately before the workspace_show_table MCP tool "
                "invocation (persistent separate MCP-driven process) until Playwright "
                "detected the new presentation title rendered in #live-presentation h2. "
                "Values include MCP tool execution, SQLite WAL event persistence, SSE "
                "or polling fallback delivery, Follow Agent 350 ms navigation debounce "
                "and browser DOM rendering. Loopback single host; synthetic fixture."
            ),
            "environment": {
                "python": platform.python_version(),
                "platform": platform.platform(),
                "browser_user_agent": user_agent,
                "transport": "loopback HTTP + SSE; polling fallback with SSE blocked",
            },
            "fixture": "synthetic seed_services (tests/platform_helpers.py); no real evidence or LLM",
            "sse": {
                "samples": sse_samples,
                "latency": _stats(sse_latencies),
                "mcp_tool": _stats([item["mcp_tool_ms"] for item in sse_samples]),
            },
            "polling_fallback": {
                "samples": polling_samples,
                "latency": _stats(polling_latencies),
                "mcp_tool": _stats([item["mcp_tool_ms"] for item in polling_samples]),
            },
            "notes": [
                "No external LLM / DeepSeek V4.1 Flash benchmark was run.",
                "UI latency intentionally includes the 350 ms Agent navigation debounce and the server SSE pump interval (0.4 s).",
                "Polling fallback latency includes the browser fallback poll interval (1.5 s).",
                "Results are single-host measurements for this machine/session and are not a performance guarantee.",
            ],
        }
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    finally:
        if driver is not None:
            if driver.poll() is None:
                try:
                    driver.stdin.write(json.dumps({"tool": "__quit__"}) + "\n")
                    driver.stdin.flush()
                except Exception:
                    pass
                driver.terminate()
                try:
                    driver.wait(timeout=6)
                except Exception:
                    driver.kill()
        server.terminate()
        try:
            server.wait(timeout=8)
        except Exception:
            server.kill()
        server_log.close()


if __name__ == "__main__":
    main()
