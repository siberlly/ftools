from concurrent.futures import ThreadPoolExecutor
import json
import os
import subprocess
import sys

import pytest

from dfir_browser.core.errors import DFIRError
from dfir_browser.core.live_investigation.models import HumanRequestCreate
from dfir_browser.core.live_investigation.store import LiveInvestigationStore
from platform_helpers import EVIDENCE, MEMORY, seed_services


@pytest.fixture
def live(tmp_path, monkeypatch):
    services, _ = seed_services(tmp_path, monkeypatch=monkeypatch)
    try:
        yield services.live_investigation
    finally:
        services.cleanup()


def create(live):
    sid = live.start_session(case_id="case01", objective="Test", evidence_ids=[EVIDENCE])["session_id"]
    rid = live.create_request(sid, HumanRequestCreate(action="custom", prompt="inspect"))["request"]["request_id"]
    return sid, rid


def test_concurrent_claim_fencing_restart_checkpoint_and_retry(live):
    sid, rid = create(live)
    with ThreadPoolExecutor(max_workers=8) as pool:
        claims = list(pool.map(lambda n: live.controller_claim(sid, f"worker-{n}"), range(8)))
    owners = [claim for claim in claims if claim["request"]]
    assert len(owners) == 1
    first = owners[0]["lease_token"]
    assert first and "lease_token" not in live.store.get_request(rid)
    heartbeat = live.controller_heartbeat(rid, first, checkpoint={"step": "inventory"})
    assert heartbeat["continue_work"] is True
    restarted = LiveInvestigationStore(live.store.path)
    assert restarted.get_request(rid)["checkpoint"] == {"step": "inventory"}
    with restarted._connect() as con:
        con.execute("UPDATE live_requests SET lease_expires_at='2000-01-01T00:00:00Z' WHERE request_id=?", (rid,))
        con.commit()
    second = live.controller_claim(sid, "restarted")
    assert second["request"]["attempt"] == 2 and second["request"]["checkpoint"] == {"step": "inventory"}
    with pytest.raises(DFIRError, match="lease"):
        live.respond_request(rid, status="completed", lease_token=first)
    result = live.respond_request(rid, status="failed", note="incomplete", lease_token=second["lease_token"])
    assert result["request"]["status"] == "failed"
    assert live.control_request(sid, rid, retry=True)["request"]["status"] == "pending"
    assert live.controller_claim(sid, "worker-again")["request"]["attempt"] == 3


def test_pause_cancel_and_strict_scope(live):
    sid, rid = create(live)
    claim = live.controller_claim(sid, "worker")
    live.pause_session(sid)
    assert live.controller_heartbeat(rid, claim["lease_token"])["continue_work"] is False
    with pytest.raises(DFIRError) as paused:
        live.tracked_tool_call(sid, "filesystem_search", {"evidence_id": EVIDENCE}, lambda: pytest.fail("ran"))
    assert paused.value.code == "session_not_running"
    live.resume_session(sid)
    with pytest.raises(DFIRError) as outside:
        live.tracked_tool_call(sid, "memory_list_processes", {"evidence_id": MEMORY}, lambda: pytest.fail("ran"))
    assert outside.value.code == "evidence_outside_session_scope"
    cancelled = live.control_request(sid, rid)
    assert cancelled["request"]["status"] == "cancelled"
    with pytest.raises(DFIRError):
        live.respond_request(rid, lease_token=claim["lease_token"])
    live.control_request(sid, rid, retry=True)
    live.pause_session(sid)
    with pytest.raises(DFIRError):
        live.controller_claim(sid, "worker")
    live.resume_session(sid)
    live.cancel_session(sid)
    assert live.store.get_request(rid)["status"] == "cancelled"


def test_separate_processes_claim_only_one_request(live):
    sid, rid = create(live)
    code = (
        "import json,sys; from dfir_browser.core.live_investigation.store import LiveInvestigationStore; "
        "store=LiveInvestigationStore(sys.argv[1]); "
        "r,t,why=store.controller_claim(sys.argv[2],sys.argv[3]); "
        "print(json.dumps({'claimed':bool(t),'reason':why}))"
    )
    env = {**os.environ, "PYTHONPATH": str(__import__('pathlib').Path(__file__).resolve().parents[1] / "src")}
    workers = [subprocess.Popen(
        [sys.executable, "-c", code, str(live.store.path), sid, f"process-{i}"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env,
    ) for i in range(3)]
    results = []
    for process in workers:
        out, err = process.communicate(timeout=30)
        assert process.returncode == 0, err
        results.append(json.loads(out))
    assert sum(result["claimed"] for result in results) == 1
    assert live.store.get_request(rid)["attempt"] == 1


def test_controller_call_rejects_wrong_scope_and_accepts_valid_lease(live, monkeypatch):
    from dfir_browser import mcp_server
    from mcp.server.fastmcp.exceptions import ToolError
    sid, rid = create(live)
    monkeypatch.setattr(mcp_server, "get_services", lambda: live.services)
    token = live.controller_claim(sid, "worker")["lease_token"]
    result = mcp_server.investigation_controller_call(
        sid, rid, token, "filesystem_search", {"evidence_id": EVIDENCE, "query": "evil"},
    )
    assert result["data"]["request_id"] == rid
    with pytest.raises(ToolError):
        mcp_server.investigation_controller_call(
            sid, rid, token, "memory_list_processes", {"evidence_id": MEMORY},
        )
    live.control_request(sid, rid)
    with pytest.raises(ToolError):
        mcp_server.investigation_controller_call(
            sid, rid, token, "filesystem_search", {"evidence_id": EVIDENCE, "query": "evil"},
        )


def test_cancel_jobs_only_targets_tracked_evidence(live, monkeypatch):
    sid, rid = create(live)
    monkeypatch.setattr(live.store, "list_jobs", lambda *a, **kw: [
        {"job_id": "fs:owned", "evidence_id": EVIDENCE},
        {"job_id": "memory:other", "evidence_id": MEMORY},
    ])
    calls = []
    monkeypatch.setattr(live.services.platform, "job_cancel", lambda jid: calls.append(jid) or {"status": "ok"})
    result = live.cancel_session(sid, cancel_jobs=True)
    assert calls == ["fs:owned"]
    assert len(result["job_cancellation"]) == 2
    assert "error" in result["job_cancellation"][1]
    assert live.store.get_request(rid)["status"] == "cancelled"


def test_web_retry_and_worker_state(live):
    import re
    from fastapi.testclient import TestClient
    from dfir_browser.web.app import create_app
    sid, rid = create(live)
    token = live.controller_claim(sid, "worker")["lease_token"]
    live.respond_request(rid, lease_token=token, status="failed", note="retry fixture")
    with TestClient(create_app(live.settings, live.services)) as client:
        page = client.get(f"/investigation/live?session={sid}")
        assert page.status_code == 200
        assert "Trao đổi trực tiếp với Agent" in page.text
        assert 'id="live-request-composer"' not in page.text
        csrf = re.search(r'data-csrf-token="([^"]+)"', page.text).group(1)
        url = f"/api/live/sessions/{sid}/requests/{rid}/retry"
        assert client.post(url, json={}).status_code == 403
        retry = client.post(url, json={}, headers={"X-CSRF-Token": csrf})
        assert retry.status_code == 200
        assert retry.json()["request"]["status"] == "pending"
        state = client.get(f"/api/live/sessions/{sid}").json()
        assert state["controller"]["mode"] == "external_mcp_worker"
        assert state["controller"]["autonomous_runner_configured"] is False
        assert "lease_token" not in str(state)
