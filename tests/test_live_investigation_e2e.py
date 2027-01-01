from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
import urllib.request
import uuid
from pathlib import Path

import pytest

try:
    from playwright.sync_api import sync_playwright
except Exception as exc:  # pragma: no cover - environment dependent
    pytest.skip(f"Playwright is not available: {exc}", allow_module_level=True)

ROOT = Path(__file__).resolve().parents[1]
PYTHON = sys.executable


def test_live_review_has_no_ai_commands_and_supports_mobile(live_server):
    from playwright.sync_api import expect
    driver = _start_driver(live_server, [_seed_session_steps(live_server["meta"], "Trang kiểm chứng kết quả", sleep_after_ms=0)], name="review-layout")
    sid = _wait_session(driver); _finish_driver(driver)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context, page, errors, console_errors = _open_live_page(browser, live_server, sid)
        try:
            expect(page.locator("#live-request-composer")).to_have_count(0)
            expect(page.locator("#live-new-session-form")).to_have_count(0)
            expect(page.locator("#live-review-heading")).to_have_text("IOC & phát hiện")
            expect(page.locator("#live-review-search")).to_be_visible()
            page.set_viewport_size({"width":390,"height":844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors, errors
        finally:
            context.close(); browser.close()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


@pytest.fixture(scope="module")
def live_server(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("live_e2e_server")
    port = _free_port()
    log_path = tmp / "server.log"
    log_handle = log_path.open("w", encoding="utf-8")
    proc = subprocess.Popen(
        [
            PYTHON,
            str(Path(__file__).with_name("live_e2e_server.py")),
            str(tmp),
            str(port),
        ],
        cwd=str(ROOT),
        stdout=log_handle,
        stderr=subprocess.STDOUT,
        text=True,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        for _ in range(120):
            if proc.poll() is not None:
                time.sleep(0.1)
                raise AssertionError(
                    f"live E2E server exited early: {log_path.read_text(encoding='utf-8')[-3000:]}"
                )
            try:
                with urllib.request.urlopen(url + "/healthz", timeout=0.5) as response:
                    if response.status == 200:
                        break
            except Exception:
                time.sleep(0.2)
        else:
            raise AssertionError(
                f"live E2E server did not become healthy: {log_path.read_text(encoding='utf-8')[-3000:]}"
            )
        meta_path = tmp / "live_meta.json"
        for _ in range(50):
            if meta_path.exists():
                break
            time.sleep(0.1)
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        yield {
            "url": url,
            "tmp": tmp,
            "meta": meta,
            "proc": proc,
            "log": log_path,
        }
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:
            proc.kill()
            proc.wait(timeout=5)
        log_handle.close()


def _start_driver(server, steps, *, name="workflow", session_id=None):
    tmp = Path(server["tmp"])
    tag = f"{name}-{uuid.uuid4().hex[:8]}"
    steps_path = tmp / f"steps-{tag}.json"
    session_file = tmp / f"session-{tag}.txt"
    steps_path.write_text(json.dumps(steps, ensure_ascii=False), encoding="utf-8")
    if session_id:
        session_file.write_text(session_id, encoding="utf-8")
    meta = server["meta"]
    proc = subprocess.Popen(
        [
            PYTHON,
            str(Path(__file__).with_name("live_e2e_driver.py")),
            str(steps_path),
            str(meta["var_dir"]),
            str(meta["root"]),
            str(session_file),
            session_id or "",
        ],
        cwd=str(ROOT),
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    return proc, session_file


def _wait_session(driver, timeout=20):
    proc, session_file = driver
    deadline = time.time() + timeout
    while time.time() < deadline:
        if session_file.exists():
            text = session_file.read_text(encoding="utf-8").strip()
            if text:
                return text
        if proc.poll() is not None:
            output = proc.stdout.read() if proc.stdout else ""
            raise AssertionError(f"driver exited early ({proc.returncode}): {output[-3000:]}")
        time.sleep(0.05)
    raise AssertionError("driver did not create a live session in time")


def _finish_driver(driver, timeout=40):
    proc, _ = driver
    output, _ = proc.communicate(timeout=timeout)
    assert proc.returncode == 0, f"driver failed ({proc.returncode}): {output[-4000:]}"
    return output


def _open_live_page(browser, server, session_id, *, block_stream=False):
    context = browser.new_context(viewport={"width": 1500, "height": 1000}, locale="vi-VN")
    page = context.new_page()
    page.set_default_timeout(12000)
    errors: list[str] = []
    console_errors: list[str] = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on(
        "console",
        lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
    )
    if block_stream:
        page.route("**/api/live/sessions/*/stream*", lambda route: route.abort())
    page.goto(
        f"{server['url']}/investigation/live?session={session_id}",
        wait_until="domcontentloaded",
        timeout=15000,
    )
    page.wait_for_selector("#live-presentation h2", timeout=12000)
    return context, page, errors, console_errors


def _wait_text(page, selector, text, timeout=15000):
    page.wait_for_function(
        "([sel, txt]) => { const el = document.querySelector(sel);"
        " return !!(el && el.innerText && el.innerText.includes(txt)); }",
        arg=[selector, text],
        timeout=timeout,
    )


def _wait_connection(page, text="SSE", timeout=12000):
    _wait_text(page, "#live-connection-state", text, timeout=timeout)


def _wait_for_dom(page, expression, arg=None, timeout=15000):
    page.wait_for_function(expression, arg=arg, timeout=timeout)


def _seed_session_steps(meta, objective, evidence_ids=None, sleep_after_ms=2300):
    return {
        "tool": "investigation_session_start",
        "args": {
            "case_id": "case01",
            "objective": objective,
            "evidence_ids": evidence_ids
            if evidence_ids is not None
            else [meta["evidence_id"], meta["memory_id"]],
            "agent_id": "playwright-e2e",
        },
        "sleep_after_ms": sleep_after_ms,
    }


def test_e2e_click_ai_citation_read_search_expand_and_completed_request(live_server):
    from playwright.sync_api import expect
    meta = live_server["meta"]
    ref = {"kind": "case_file", "case_id": "case01", "item_id": meta["case_files"]["notes.txt"],
           "label": "Nguồn ghi chú", "filters": {"line_number": 1}}
    driver = _start_driver(live_server, [
        _seed_session_steps(meta, "Đọc chứng cứ từ câu trả lời", sleep_after_ms=0),
        {"tool": "workspace_publish_report", "args": {"request": {
            "title": "Báo cáo có nguồn", "executive_summary": "Đối chiếu văn bản gốc",
            "sections": [{"heading": "Chứng cứ gốc", "body": "Mở ghi chú để kiểm tra", "artifact_refs": [ref]}]
        }}}
    ], name="log-reader")
    sid = _wait_session(driver)
    _finish_driver(driver)
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        context, page, errors, console_errors = _open_live_page(browser, live_server, sid)
        try:
            page.locator("#live-updates-panel .live-update-card").first.click()
            page.locator("#live-presentation .lr-report-sources > summary").first.click()
            page.locator("#live-presentation .lr-source").first.get_by_role("button", name="Xem chứng cứ đầy đủ").click()
            reader = page.locator("#live-details .log-reader")
            expect(reader.locator(".log-reader-content").first).to_contain_text("synthetic attachment note")
            expect(reader.locator('tr[data-line="1"]')).to_have_class("log-reader-cited")
            reader.get_by_role("searchbox").fill("synthetic")
            reader.get_by_role("button", name="Tìm trong log").click()
            expect(reader.locator("mark").first).to_have_text("synthetic")
            reader.get_by_role("button", name="Mở rộng", exact=True).click()
            expect(reader).to_have_class("log-reader log-reader-expanded")
            page.keyboard.press("Escape")
            expect(reader).to_have_class("log-reader")
            reader.get_by_role("spinbutton").fill("1")
            reader.get_by_role("button", name="Đến dòng").click()
            expect(reader.get_by_role("searchbox")).to_have_value("")
            token = page.locator("#live-root").get_attribute("data-csrf-token")
            created = page.request.post(live_server["url"] + "/api/live/sessions/" + sid + "/requests", data={"prompt":"Kiểm tra nguồn của ghi chú"}, headers={"X-CSRF-Token":token})
            assert created.ok, created.text()
            request_id = created.json()["request"]["request_id"]
            response_driver = _start_driver(live_server, [{"tool": "investigation_request_respond", "args": {
                "request_id": request_id, "status": "completed", "note": "Đã xác nhận nội dung ghi chú", "result_ref": ref
            }}], name="log-response", session_id=sid)
            _finish_driver(response_driver)
            result = page.locator('#live-findings-panel [data-finding-id="' + request_id + '"]')
            expect(result.get_by_role("button", name="Xem chứng cứ đầy đủ")).to_be_visible(timeout=15000)
            result.get_by_role("button", name="Xem chứng cứ đầy đủ").click()
            expect(page.locator("#live-details .log-reader-content").first).to_contain_text("synthetic attachment note")
            page.set_viewport_size({"width": 390, "height": 844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors, errors
            assert not console_errors, console_errors
        finally:
            context.close()
            browser.close()


def test_e2e_review_ioc_behavior_original_log_packet_and_file(live_server):
    from playwright.sync_api import expect
    meta=live_server["meta"]
    refs=[
        {"kind":"case_file","case_id":"case01","item_id":meta["case_files"]["notes.txt"],"label":"Ghi chú liên quan","filters":{"line_number":1},"description":"Đối chiếu dòng được tham chiếu."},
        {"kind":"pcap_packet","case_id":"case01","item_id":meta["case_files"]["capture.pcap"],"ordinal":1,"label":"Gói tin được tham chiếu"},
        {"kind":"filesystem_entry","evidence_id":meta["evidence_id"],"entry_id":1,"label":"Tệp cần xem xét"},
    ]
    driver=_start_driver(live_server,[
        _seed_session_steps(meta,"Kiểm chứng IOC và nguồn",sleep_after_ms=0),
        {"tool":"workspace_highlight_finding","args":{"request":{
            "title":"Nguồn bên ngoài cần đối chiếu", "severity":"medium","confidence":"high",
            "behavior":"Agent nhận định có hoạt động cần xem xét; kiểm tra các nguồn gốc bên dưới.",
            "indicators":[{"type":"ip","value":"203.0.113.45"}],"supporting_refs":refs,
        }}}
    ],name="review-proof")
    sid=_wait_session(driver);_finish_driver(driver)
    with sync_playwright() as playwright:
        browser=playwright.chromium.launch()
        context,page,errors,console_errors=_open_live_page(browser,live_server,sid)
        try:
            card=page.locator("#live-findings-panel .lr-finding").first
            expect(card.locator(".lr-indicator")).to_contain_text("203.0.113.45")
            expect(card.locator(".lr-observation")).to_contain_text("Agent nhận định")
            sources=card.locator(".lr-source")
            sources.nth(0).scroll_into_view_if_needed()
            expect(sources.nth(0).locator('tr[data-line="1"]')).to_contain_text("synthetic attachment note")
            expect(sources.nth(0).locator('tr[data-line="1"]')).to_have_class("lr-cited-line")
            sources.nth(1).scroll_into_view_if_needed()
            expect(sources.nth(1)).to_contain_text("Gói tin #1")
            expect(sources.nth(1)).to_contain_text("Thời gian UTC")
            sources.nth(2).scroll_into_view_if_needed()
            expect(sources.nth(2)).to_contain_text("Kích thước")
            expect(page.get_by_role("button",name="Phân tích file này",exact=True)).to_have_count(0)
            page.locator("#live-review-search").fill("not-found-value")
            expect(page.locator("#live-findings-panel .lr-finding")).to_have_count(0)
            page.locator("#live-review-search").fill("203.0.113.45")
            expect(page.locator("#live-findings-panel .lr-finding")).to_have_count(1)
            page.set_viewport_size({"width":390,"height":844})
            assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
            assert not errors,errors
            assert not console_errors,console_errors
        finally:
            context.close();browser.close()


def test_e2e_memory_analysis_process_tree_network_and_findings(live_server):
    meta = live_server["meta"]
    steps = [
        _seed_session_steps(meta, "Quy trình điều tra bộ nhớ"),
        {
            "tool": "memory_list_processes",
            "args": {"evidence_id": meta["memory_id"], "page": 1, "page_size": 10},
            "sleep_after_ms": 700,
        },
        {
            "tool": "workspace_show_artifact",
            "args": {
                "request": {
                    "view": "memory.process_tree",
                    "evidence_id": meta["memory_id"],
                    "title": "Cây tiến trình bộ nhớ",
                    "reason": "Phát hiện tiến trình đáng ngờ",
                }
            },
            "sleep_after_ms": 1700,
        },
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "memory.network",
                    "evidence_id": meta["memory_id"],
                    "title": "Kết nối mạng bộ nhớ",
                    "reason": "Tương quan kết nối mạng",
                }
            },
            "sleep_after_ms": 1700,
        },
        {
            "tool": "workspace_highlight_finding",
            "args": {
                "request": {
                    "finding_id": "memfinding1",
                    "reason": "Đánh dấu finding bộ nhớ để xem xét",
                }
            },
            "sleep_after_ms": 1300,
        },
    ]
    driver = _start_driver(live_server, steps, name="memory")
    try:
        session_id = _wait_session(driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context, page, errors, console_errors = _open_live_page(
                browser, live_server, session_id
            )
            try:
                _wait_text(page, "#live-objective", "Quy trình điều tra bộ nhớ")
                _wait_connection(page, "SSE")
                _wait_text(page, "#live-presentation h2", "Cây tiến trình bộ nhớ")
                _wait_text(page, "#live-presentation .live-tree", "evil.exe")
                _wait_text(page, "#live-presentation h2", "Kết nối mạng bộ nhớ")
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation tbody tr').length > 0",
                )
                _wait_text(
                    page,
                    "#live-findings-panel",
                    "Psscan-only process candidate: evil.exe",
                )
                _wait_text(page, "#live-activity-feed", "memory_list_processes")
                _wait_text(page, "#live-activity-feed", "workspace_show_table")
                assert page.locator('[data-live-mode="follow"]').get_attribute("aria-pressed") == "true"
                assert page.locator("#live-jump-agent").is_visible()

                page.locator("#live-findings-panel .live-finding-card").first.get_by_role("button", name="Chi tiết phát hiện & ghi chú").click()
                _wait_for_dom(
                    page,
                    "() => !document.getElementById('live-details').hidden"
                    " && document.querySelector('#live-details h3')"
                    " && document.querySelector('#live-details h3').innerText.includes('Psscan-only')",
                )
                assert page.locator("#live-details .lr-source").count() >= 1
                page.locator("#live-details .lr-source").first.get_by_role("button", name="Xem chứng cứ đầy đủ").click()
                _wait_text(page, "#live-details h3", "Chứng cứ ·")
                _wait_text(page, "#live-details", meta["memory_id"])
                assert page.locator('#live-details button:has-text("Thêm finding")').count() >= 1
                assert page.locator("#live-details button:has-text('Bookmark')").count() >= 1
                assert page.locator("#live-details button:has-text('Ghi chú điều tra')").count() >= 1
                assert not errors, errors
                assert not console_errors, console_errors
            finally:
                context.close()
                browser.close()
        _finish_driver(driver)
    finally:
        if driver[0].poll() is None:
            driver[0].terminate()


def test_e2e_disk_search_file_preview_related_artifacts_and_request_queue(live_server):
    meta = live_server["meta"]
    notes_id = meta["case_files"]["notes.txt"]
    steps = [
        _seed_session_steps(meta, "Quy trình điều tra đĩa"),
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "filesystem.search",
                    "evidence_id": meta["evidence_id"],
                    "filters": {"q": "evil.exe"},
                    "title": "Tìm kiếm file trên đĩa",
                    "reason": "Tìm artifact liên quan đến evil.exe",
                }
            },
            "sleep_after_ms": 1800,
        },
        {
            "tool": "workspace_show_file",
            "args": {
                "request": {
                    "item_id": notes_id,
                    "title": "Xem trước notes.txt",
                    "reason": "Kiểm tra tệp đính kèm liên quan",
                }
            },
            "sleep_after_ms": 1700,
        },
        {
            "tool": "workspace_show_graph",
            "args": {
                "request": {
                    "title": "Artifact liên quan",
                    "nodes": [
                        {"id": "file-evil", "label": "evil.exe", "kind": "filesystem_entry", "group": "filesystem"},
                        {"id": "file-notes", "label": "notes.txt", "kind": "case_file", "group": "attachment"},
                    ],
                    "edges": [
                        {
                            "source": "file-evil",
                            "target": "file-notes",
                            "label": "liên quan",
                            "kind": "related",
                            "classification": "weak_correlation",
                        }
                    ],
                }
            },
            "sleep_after_ms": 1600,
        },
        {
            "tool": "workspace_publish_update",
            "args": {
                "request": {
                    "title": "Hồ sơ artifact liên quan",
                    "message": "evil.exe và tệp đính kèm notes.txt cần được kiểm tra cùng nhau.",
                    "kind": "summary",
                    "related_refs": [
                        {
                            "kind": "filesystem_entry",
                            "evidence_id": meta["evidence_id"],
                            "entry_id": 1,
                            "label": "evil.exe",
                        },
                        {
                            "kind": "case_file",
                            "case_id": "case01",
                            "item_id": notes_id,
                            "label": "notes.txt",
                        },
                    ],
                }
            },
            "sleep_after_ms": 1300,
        },
    ]
    driver = _start_driver(live_server, steps, name="disk")
    try:
        session_id = _wait_session(driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context, page, errors, console_errors = _open_live_page(
                browser, live_server, session_id
            )
            try:
                _wait_text(page, "#live-objective", "Quy trình điều tra đĩa")
                _wait_connection(page, "SSE")
                _wait_text(page, "#live-presentation h2", "Tìm kiếm file trên đĩa")
                _wait_text(page, "#live-presentation tbody", "evil.exe")
                page.locator("#live-presentation tbody tr").first.click()
                _wait_for_dom(
                    page,
                    "() => !document.getElementById('live-details').hidden",
                )
                assert page.locator('#live-details button:has-text("Phân tích file này")').count() == 0
                token = page.locator("#live-root").get_attribute("data-csrf-token")
                legacy = page.request.post(live_server["url"] + "/api/live/sessions/" + session_id + "/requests", data={"action":"analyze_file", "prompt":"Phân tích file evil.exe"}, headers={"X-CSRF-Token":token})
                assert legacy.ok, legacy.text()
                request_id = legacy.json()["request"]["request_id"]

                _wait_text(page, "#live-presentation h2", "Xem trước notes.txt")
                _wait_text(page, "#live-presentation .live-preview-text", "synthetic attachment note")

                _wait_text(page, "#live-presentation h2", "Artifact liên quan")
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation .live-graph-node').length >= 2",
                )
                page.locator("#live-presentation .live-graph-node").first.click()
                _wait_for_dom(
                    page,
                    "() => !document.getElementById('live-details').hidden",
                )
                _wait_text(page, "#live-updates-panel", "Hồ sơ artifact liên quan")

                # The MCP-driven process picks up and responds to the Web request.
                response_steps = [
                    {"tool": "investigation_pending_requests", "args": {"status": "pending"}},
                    {
                        "tool": "investigation_request_respond",
                        "args": {
                            "request_id": request_id,
                            "status": "completed",
                            "note": "Đã kiểm tra file từ tiến trình agent",
                        },
                    },
                    {"tool": "investigation_pending_requests", "args": {"status": "pending"}},
                ]
                responder = _start_driver(
                    live_server,
                    response_steps,
                    name="respond",
                    session_id=session_id,
                )
                _finish_driver(responder, timeout=30)
                _wait_for_dom(
                    page,
                    "() => document.getElementById('live-requests-panel') === null",
                )
                assert not errors, errors
                assert not console_errors, console_errors
            finally:
                context.close()
                browser.close()
        _finish_driver(driver)
    finally:
        if driver[0].poll() is None:
            driver[0].terminate()


def test_e2e_pcap_network_visualization_report_replay_manual_and_preferences(live_server):
    meta = live_server["meta"]
    pcap_id = meta["case_files"]["capture.pcap"]
    steps = [
        _seed_session_steps(meta, "Quy trình điều tra PCAP"),
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "pcap.flows",
                    "filters": {"item_id": pcap_id},
                    "title": "Luồng mạng trong PCAP",
                    "reason": "Phân tích lưu lượng mạng",
                }
            },
            "sleep_after_ms": 1800,
        },
        {
            "tool": "workspace_show_graph",
            "args": {
                "request": {
                    "entity_type": "ip",
                    "value": "198.51.100.20",
                    "title": "Mạng PCAP — quan hệ IP",
                    "limit": 20,
                }
            },
            "sleep_after_ms": 1800,
        },
        {
            "tool": "workspace_publish_report",
            "args": {
                "request": {
                    "title": "Báo cáo điều tra mạng",
                    "executive_summary": "Lưu lượng PCAP cho thấy kết nối ra ngoài cần xác minh.",
                    "sections": [
                        {
                            "heading": "Luồng mạng",
                            "body": "Đối chiếu các luồng TCP/UDP với host liên quan.",
                            "artifact_refs": [
                                {
                                    "kind": "case_file",
                                    "case_id": "case01",
                                    "item_id": pcap_id,
                                    "label": "capture.pcap",
                                }
                            ],
                        }
                    ],
                    "limitations": "Dữ liệu synthetic fixture; cần xác minh trên bằng chứng thật.",
                }
            },
            "sleep_after_ms": 1600,
        },
    ]
    driver = _start_driver(live_server, steps, name="pcap")
    try:
        session_id = _wait_session(driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context, page, errors, console_errors = _open_live_page(
                browser, live_server, session_id
            )
            try:
                _wait_text(page, "#live-objective", "Quy trình điều tra PCAP")
                _wait_connection(page, "SSE")
                _wait_text(page, "#live-presentation h2", "Luồng mạng trong PCAP")
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation tbody tr').length > 0",
                )
                _wait_text(page, "#live-presentation h2", "Mạng PCAP — quan hệ IP")
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation .live-graph-node').length >= 2",
                )
                _wait_text(page, "#live-presentation h2", "Báo cáo điều tra mạng")
                _wait_text(page, "#live-presentation", "Luồng mạng")
                _wait_text(page, "#live-presentation", "Dữ liệu synthetic fixture")
                _wait_text(page, "#live-updates-panel", "Báo cáo điều tra mạng")

                # Presentation mode replays publications in Agent order.
                page.locator('[data-live-mode="presentation"]').click()
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('.live-replay-order button').length >= 3",
                )
                page.locator(".live-replay-order button").first.click()
                _wait_text(page, "#live-replay-content", "Luồng mạng trong PCAP")
                page.locator(".live-replay-order button").last.click()
                _wait_text(page, "#live-replay-content", "Báo cáo điều tra mạng")

                # Manual Navigation mode and persisted preference.
                page.locator('[data-live-mode="manual"]').click()
                _wait_text(page, "#live-manual-banner", "Manual Navigation")
                page.wait_for_timeout(650)
                page.reload(wait_until="domcontentloaded")
                page.wait_for_selector("#live-presentation h2", timeout=12000)
                _wait_text(page, "#live-objective", "Quy trình điều tra PCAP")
                assert page.locator('[data-live-mode="manual"]').get_attribute("aria-pressed") == "true"

                manual_steps = [
                    {
                        "tool": "workspace_show_table",
                        "args": {
                            "request": {
                                "view": "memory.processes",
                                "evidence_id": meta["memory_id"],
                                "title": "View mới từ Agent",
                            }
                        },
                        "sleep_after_ms": 1700,
                    }
                ]
                manual_driver = _start_driver(
                    live_server,
                    manual_steps,
                    name="manual-agent",
                    session_id=session_id,
                )
                _wait_for_dom(
                    page,
                    "() => { const el = document.getElementById('live-agent-banner');"
                    " return el && !el.hidden && el.innerText.includes('Manual'); }",
                )
                _wait_text(page, "#live-agent-banner", "Memory processes")
                current_title = page.locator("#live-presentation h2").first.inner_text()
                assert "View mới từ Agent" not in current_title
                page.locator("#live-jump-agent").click()
                _wait_text(page, "#live-presentation h2", "View mới từ Agent")
                _finish_driver(manual_driver, timeout=30)
                assert not errors, errors
                assert not console_errors, console_errors
            finally:
                context.close()
                browser.close()
        _finish_driver(driver)
    finally:
        if driver[0].poll() is None:
            driver[0].terminate()


def test_e2e_follow_mode_preserves_manual_view_debounce_and_jump(live_server):
    meta = live_server["meta"]
    steps = [
        _seed_session_steps(meta, "Kiểm tra Follow Agent", sleep_after_ms=2500),
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "memory.processes",
                    "evidence_id": meta["memory_id"],
                    "title": "Agent memory view",
                }
            },
            "sleep_after_ms": 2200,
        },
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "memory.processes",
                    "evidence_id": meta["memory_id"],
                    "title": "Burst 1",
                }
            },
            "sleep_after_ms": 40,
        },
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "memory.network",
                    "evidence_id": meta["memory_id"],
                    "title": "Burst 2",
                }
            },
            "sleep_after_ms": 1300,
        },
    ]
    driver = _start_driver(live_server, steps, name="follow")
    try:
        session_id = _wait_session(driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context, page, errors, console_errors = _open_live_page(
                browser, live_server, session_id
            )
            try:
                _wait_text(page, "#live-objective", "Kiểm tra Follow Agent")
                _wait_connection(page, "SSE")
                assert page.locator('[data-live-mode="follow"]').get_attribute("aria-pressed") == "true"

                # Open the optional explorer; manual navigation in Follow mode locks out auto-overwrite.
                page.locator(".lr-explorer > summary").click()
                page.locator("#live-view-select").select_option("memory.processes")
                _wait_text(page, "#live-presentation h2", "Memory processes")
                page.locator("#live-filter-input").fill("explorer")
                page.locator("#live-filter-input").press("Enter")
                page.wait_for_timeout(250)
                _wait_text(page, "#live-presentation h2", "Memory processes")

                _wait_for_dom(
                    page,
                    "() => { const el = document.getElementById('live-agent-banner');"
                    " return el && !el.hidden && el.innerText.includes('Agent memory view'); }",
                )
                assert "Agent memory view" not in page.locator("#live-presentation h2").first.inner_text()
                _wait_text(page, "#live-agent-banner", "filter")
                page.locator("#live-jump-agent").click()
                _wait_text(page, "#live-presentation h2", "Agent memory view")

                # Two rapid publications are coalesced; the last one wins.
                _wait_text(page, "#live-presentation h2", "Burst 2")
                page.wait_for_timeout(700)
                assert page.locator("#live-presentation h2").first.inner_text() == "Burst 2"
                assert not errors, errors
                assert not console_errors, console_errors
            finally:
                context.close()
                browser.close()
        _finish_driver(driver)
    finally:
        if driver[0].poll() is None:
            driver[0].terminate()


def test_e2e_timeline_distribution_chart_and_local_investigator_actions(live_server):
    meta = live_server["meta"]
    steps = [
        _seed_session_steps(meta, "Timeline và biểu đồ", sleep_after_ms=2300),
        {
            "tool": "workspace_show_timeline",
            "args": {
                "request": {
                    "evidence_id": meta["evidence_id"],
                    "title": "Timeline sự kiện",
                    "page_size": 20,
                }
            },
            "sleep_after_ms": 4500,
        },
        {
            "tool": "workspace_show_chart",
            "args": {
                "request": {
                    "view": "memory.network",
                    "evidence_id": meta["memory_id"],
                    "chart_type": "distribution",
                    "group_by": "proto",
                    "title": "Biểu đồ giao thức mạng",
                }
            },
            "sleep_after_ms": 1400,
        },
    ]
    driver = _start_driver(live_server, steps, name="timeline-chart")
    try:
        session_id = _wait_session(driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context, page, errors, console_errors = _open_live_page(
                browser, live_server, session_id
            )
            try:
                _wait_text(page, "#live-objective", "Timeline và biểu đồ")
                _wait_connection(page, "SSE")
                _wait_text(page, "#live-presentation h2", "Timeline sự kiện")
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation .live-timeline-item').length > 0",
                )
                page.locator("#live-presentation .live-timeline-item").first.click()
                _wait_for_dom(
                    page,
                    "() => !document.getElementById('live-details').hidden",
                )
                page.locator('#live-details button:has-text("Thêm finding")').click()
                page.locator("#live-details [data-live-finding-form] input[type='text']").fill(
                    "Finding từ timeline"
                )
                page.locator("#live-details [data-live-finding-form] select").first.select_option("high")
                page.locator("#live-details [data-live-finding-form] textarea").first.fill(
                    "Nhận định từ timeline kiểm thử"
                )
                page.locator("#live-details [data-live-finding-form] button[type='submit']").click()
                _wait_text(page, "#live-findings-panel", "Finding từ timeline")

                page.locator('#live-details button:has-text("Ghi chú điều tra")').click()
                page.locator("#live-details [data-live-note-form] textarea").fill(
                    "Ghi chú kiểm thử từ timeline"
                )
                page.locator("#live-details [data-live-note-form] button[type='submit']").click()
                page.locator(".live-notes-panel summary").click()
                _wait_text(page, "#live-notes-panel", "Ghi chú kiểm thử từ timeline")

                page.locator('#live-details button:has-text("Bookmark")').click()
                _wait_text(page, "#live-notes-panel", "Bookmarked")

                _wait_text(page, "#live-presentation h2", "Biểu đồ giao thức mạng")
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation .live-chart-svg rect').length > 0",
                )
                assert not errors, errors
                assert not console_errors, console_errors
            finally:
                context.close()
                browser.close()
        _finish_driver(driver)
    finally:
        if driver[0].poll() is None:
            driver[0].terminate()


def test_e2e_manual_session_create_switch_and_sidebar(live_server):
    meta = live_server["meta"]
    base_driver = _start_driver(
        live_server,
        [_seed_session_steps(meta, "Phiên của Agent", sleep_after_ms=50)],
        name="base-session",
    )
    try:
        _wait_session(base_driver)
        _finish_driver(base_driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context = browser.new_context(
                viewport={"width": 1500, "height": 1000}, locale="vi-VN"
            )
            page = context.new_page()
            page.set_default_timeout(12000)
            errors: list[str] = []
            console_errors: list[str] = []
            page.on("pageerror", lambda exc: errors.append(str(exc)))
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text)
                if msg.type == "error"
                else None,
            )
            try:
                page.goto(
                    f"{live_server['url']}/investigation/live",
                    wait_until="domcontentloaded",
                    timeout=15000,
                )
                page.wait_for_selector("#live-presentation h2", timeout=12000)
                page.wait_for_function(
                    "() => document.querySelectorAll('#live-session-list .live-session-item').length >= 1",
                    timeout=12000,
                )
                new_driver = _start_driver(live_server, [_seed_session_steps(meta, "Phiên do Agent tạo", sleep_after_ms=0)], name="agent-new-session")
                new_sid = _wait_session(new_driver); _finish_driver(new_driver)
                page.goto(live_server["url"] + "/investigation/live?session=" + new_sid, wait_until="networkidle")
                _wait_text(page, "#live-objective", "Phiên do Agent tạo")
                _wait_text(page, "#live-agent-label", "playwright-e2e")
                page.wait_for_function(
                    "() => new URL(window.location.href).searchParams.get('session')",
                    timeout=8000,
                )
                new_url = page.url
                assert "session=" in new_url
                _wait_for_dom(
                    page,
                    "() => { const active = document.querySelector('#live-session-list .live-session-item.active');"
                    " return !!(active && active.innerText.includes('Phiên do Agent tạo')); }",
                )
                active_link = page.locator("#live-session-list .live-session-item.active")
                assert active_link.count() == 1
                page.locator("#live-session-list .live-session-item:not(.active)").first.click()
                page.wait_for_function(
                    "(old) => window.location.href !== old",
                    arg=new_url,
                    timeout=8000,
                )
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-session-list .live-session-item.active').length === 1",
                )
                page.wait_for_function(
                    "() => document.getElementById('live-objective').innerText !== 'Phiên do Agent tạo'",
                    timeout=8000,
                )
                switched_obj = page.locator("#live-objective").inner_text()
                assert switched_obj != "Phiên do Agent tạo"
                page.locator(
                    "#live-session-list .live-session-item:has-text('Phiên do Agent tạo')"
                ).click()
                _wait_text(page, "#live-objective", "Phiên do Agent tạo")
                assert not errors, errors
                assert not console_errors, console_errors
            finally:
                context.close()
                browser.close()
    finally:
        if base_driver[0].poll() is None:
            base_driver[0].terminate()


def test_e2e_polling_fallback_when_sse_unavailable(live_server):
    meta = live_server["meta"]
    steps = [
        _seed_session_steps(meta, "Kiểm tra polling fallback", sleep_after_ms=2300),
        {
            "tool": "workspace_show_table",
            "args": {
                "request": {
                    "view": "memory.processes",
                    "evidence_id": meta["memory_id"],
                    "title": "Polling update",
                }
            },
            "sleep_after_ms": 1000,
        },
    ]
    driver = _start_driver(live_server, steps, name="polling")
    try:
        session_id = _wait_session(driver)
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            context, page, errors, console_errors = _open_live_page(
                browser, live_server, session_id, block_stream=True
            )
            try:
                _wait_text(page, "#live-objective", "Kiểm tra polling fallback")
                _wait_connection(page, "Polling dự phòng")
                _wait_text(page, "#live-presentation h2", "Polling update", timeout=12000)
                _wait_for_dom(
                    page,
                    "() => document.querySelectorAll('#live-presentation tbody tr').length > 0",
                )
                assert not errors, errors
            finally:
                context.close()
                browser.close()
        _finish_driver(driver)
    finally:
        if driver[0].poll() is None:
            driver[0].terminate()
