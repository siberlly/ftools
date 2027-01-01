from __future__ import annotations

import io
import re

import pytest
from fastapi.testclient import TestClient
from mcp.server.fastmcp.exceptions import ToolError

from dfir_browser import mcp_server
from dfir_browser.core.cases import CaseError
from dfir_browser.core.evidence import EvidenceError
from dfir_browser.web.app import create_app
from memory_helpers import build_memory_services


def test_rendered_destination_survives_case_switch(tmp_path):
    services, memory_path, _, _ = build_memory_services(tmp_path)
    try:
        with TestClient(create_app(services.settings, services)) as client:
            page = client.get("/")
            token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
            for action in ("/evidence", "/cases/files/upload", "/cases/files/path"):
                form = page.text.split(f'action="{action}"', 1)[1].split("</form>", 1)[0]
                assert 'name="case_id" value="case01"' in form
            services.cases.create("other", "Other")
            source = memory_path.parent / "notes.txt"
            source.write_text("notes")
            data = {"case_id": "case01", "csrf_token": token}
            assert client.post("/cases/files/upload", data=data, files={"upload": ("a.txt", b"a")}, follow_redirects=False).status_code == 303
            assert client.post("/cases/files/path", data={**data, "path": str(source)}, follow_redirects=False).status_code == 303
            assert client.post("/evidence", data={**data, "path": str(source)}, follow_redirects=False).status_code == 303
            result = client.post("/evidence", data={**data, "path": str(memory_path), "evidence_kind": "memory"}, follow_redirects=False)
            assert result.status_code == 303
            assert len(services.cases.list_files("case01")) == 3
            assert services.cases.list_files("other") == []
            assert services.evidence.list()[0].case_id == "case01"
            assert client.post("/cases/files/path", data={"csrf_token": token, "path": str(source)}).status_code == 422
            services.cases.create("attachment-only", "Attachment only")
            services.cases.add_file("attachment-only", "x.txt", io.BytesIO(b"x"))
            services.cases.open("other")
            home = client.get("/")
            assert 'action="/cases/attachment-only/delete"' not in home.text
    finally:
        services.cleanup()


def test_archived_rejects_all_writes_and_missing_case(tmp_path):
    services, memory_path, _, _ = build_memory_services(tmp_path)
    try:
        item = services.cases.add_file("case01", "x.txt", io.BytesIO(b"x"))
        services.cases.create("other", "Other")
        services.cases.set_archived("case01", True)
        with pytest.raises(CaseError, match="archived"):
            services.cases.add_file("case01", "x.txt", io.BytesIO(b"x"))
        with pytest.raises(CaseError, match="archived"):
            services.cases.delete_file("case01", item["id"])
        for case_id in ("case01", "missing"):
            with pytest.raises(CaseError):
                services.evidence.register(str(memory_path), case_id=case_id, evidence_kind="memory")
        assert services.cases.list_files("case01")[0]["id"] == item["id"]
        assert services.evidence.list() == []
    finally:
        services.cleanup()


def test_mcp_scope_and_cross_case_ownership(tmp_path, monkeypatch):
    services, memory_path, _, _ = build_memory_services(tmp_path)
    monkeypatch.setattr(mcp_server, "get_services", lambda: services)
    try:
        services.cases.create("other", "Other")
        disk_path = memory_path.parent / "disk.raw"
        disk_path.write_bytes(b"\0" * 4096)
        disk = mcp_server.evidence_register(str(disk_path), "other", evidence_kind="disk")
        assert disk["case_id"] == "other"
        assert disk["evidence_kind"] == "disk"
        with pytest.raises(ToolError, match="already registered to case other"):
            mcp_server.evidence_register(str(disk_path), "case01", evidence_kind="disk")
        result = mcp_server.evidence_register(str(memory_path), "other", evidence_kind="memory")
        assert result["case_id"] == "other"
        with pytest.raises(ToolError, match="already registered to case other"):
            mcp_server.memory_register(str(memory_path), "case01")
        assert all(record.case_id == "other" for record in services.evidence.list())
        services.cases.open("case01")
        services.cases.set_archived("other", True)
        with pytest.raises(ToolError, match="archived"):
            mcp_server.evidence_register(str(memory_path), "other", evidence_kind="memory")
        with pytest.raises(ToolError, match="not found"):
            mcp_server.memory_register(str(memory_path), "missing")
        with pytest.raises(TypeError):
            mcp_server.evidence_register(str(memory_path))
    finally:
        services.cleanup()


def test_registry_registration_rejects_owner_change_atomically(tmp_path):
    from dfir_browser.core.evidence import Registry
    registry = Registry(tmp_path / "registry.json")
    registry.register({"evidence_id": "same", "case_id": "case01"})
    with pytest.raises(EvidenceError, match="already registered"):
        registry.register({"evidence_id": "same", "case_id": "other"})
    assert registry.get("same")["case_id"] == "case01"
