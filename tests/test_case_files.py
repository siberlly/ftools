from __future__ import annotations

import io
import re
import struct
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dfir_browser.core.cases import CaseError, CaseManager
from dfir_browser.core.evidence import Registry
from dfir_browser.core.policy import SecurityPolicy, PolicyError
from dfir_browser.web.app import create_app
from preview_helpers import build_preview_services


def test_any_file_type_can_be_added_and_removed(tmp_path):
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    policy = SecurityPolicy([allowed], tmp_path / "var")
    cases = CaseManager(tmp_path / "var" / "cases.json", policy,
                        Registry(tmp_path / "var" / "registry.json"))
    source = allowed / "capture.pcapng"
    source.write_bytes(b"\x0a\x0d\x0d\x0a synthetic")
    assert policy.validate_case_file_path(str(source)) == source
    item = cases.add_file("case01", source.name, io.BytesIO(source.read_bytes()))
    stored, metadata = cases.file_for_download("case01", item["id"])
    assert stored.read_bytes() == source.read_bytes()
    assert metadata["name"] == source.name
    with pytest.raises(CaseError, match="remove case files"):
        cases.create("other", "Other")
        cases.delete("case01")
    cases.delete_file("case01", item["id"])
    assert cases.list_files("case01") == []
    with pytest.raises(PolicyError):
        policy.validate_case_file_path(str(tmp_path / "outside.bin"))
    listing = policy.browse_directory(str(allowed), evidence_only=False)
    assert any(row["name"] == "capture.pcapng" for row in listing["entries"])


def test_case_upload_and_download_web(tmp_path):
    services, _ = build_preview_services(tmp_path, {})
    try:
        with TestClient(create_app(services.settings, services)) as client:
            assert services.policy.case_file_roots[0] == Path.home()
            picker = client.get("/picker?kind=case")
            assert picker.status_code == 200
            assert f'data-picker-path="{Path.home()}"' in picker.text
            evidence_picker = client.get("/picker")
            assert evidence_picker.status_code == 200
            assert f'data-picker-path="{Path.home()}"' in evidence_picker.text
            home = client.get("/")
            token = re.search(r'name="csrf_token" value="([^"]+)"', home.text).group(1)
            response = client.post("/cases/files/upload", data={"csrf_token": token, "case_id": "case01"},
                                   files={"upload": ("sample.any", b"arbitrary content")},
                                   follow_redirects=False)
            assert response.status_code == 303
            item = services.cases.list_files("case01")[0]
            download = client.get(f"/cases/case01/files/{item['id']}/download")
            assert download.content == b"arbitrary content"
            assert download.headers["x-content-type-options"] == "nosniff"
            preview = client.get(f"/cases/case01/files/{item['id']}/preview")
            assert preview.status_code == 200
            assert "arbitrary content" in preview.text
            remove = client.post(f"/cases/case01/files/{item['id']}/delete",
                                 data={"csrf_token": token}, follow_redirects=False)
            assert remove.status_code == 303
            assert services.cases.list_files("case01") == []
            pcap = (b"\xd4\xc3\xb2\xa1" + struct.pack("<HHiiII", 2, 4, 0, 0, 65535, 1)
                    + struct.pack("<IIII", 1, 0, 14, 14) + bytes(14))
            added = client.post("/cases/files/upload", data={"csrf_token": token, "case_id": "case01"},
                                files={"upload": ("traffic.pcap", pcap)}, follow_redirects=False)
            assert added.status_code == 303
            capture = services.cases.list_files("case01")[0]
            page = client.get(f"/cases/case01/files/{capture['id']}/preview")
            assert page.status_code == 200
            assert "Phân tích gói tin" in page.text
            summary = client.get(f"/cases/case01/files/{capture['id']}/analysis/summary")
            assert summary.status_code == 200
            assert summary.json()["packets"] == 1
            packets = client.get(f"/cases/case01/files/{capture['id']}/pcap/packets")
            assert packets.status_code == 200
            assert len(packets.json()["rows"]) == 1
    finally:
        services.cleanup()
