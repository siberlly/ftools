from __future__ import annotations

import re
import io
from pathlib import Path

from fastapi.testclient import TestClient

from dfir_browser.core.config import Settings
from dfir_browser.web.app import create_app

CSRF_RE = re.compile(r'name="csrf_token" value="([^"]+)"')


def _settings(tmp_path: Path) -> Settings:
    allowed = tmp_path / "allowed"
    allowed.mkdir()
    return Settings.from_env(
        var_dir=tmp_path / "var",
        allowed_roots=(allowed,),
        ewf_mappings={},
        ewf_automount=False,
        auto_index=False,
        allowed_hosts=("testserver", "127.0.0.1", "localhost"),
        allowed_origins=("http://testserver",),
    )


def _token(client: TestClient) -> str:
    page = client.get("/")
    assert page.status_code == 200
    match = CSRF_RE.search(page.text)
    assert match, page.text
    return match.group(1)


def test_create_case_with_only_name_from_web(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        page = client.get("/")
        create_form = page.text.split('action="/cases"', 1)[1].split("</form>", 1)[0]
        assert 'name="case_id"' not in create_form
        assert 'name="description"' not in page.text
        response = client.post(
            "/cases",
            data={"name": "Điều tra mạng", "csrf_token": _token(client)},
            follow_redirects=False,
        )
        assert response.status_code == 303
        services = client.app.state.services
        created = services.cases.active()
        assert created.case_id == "dieu-tra-mang"
        assert created.name == "Điều tra mạng"
        home = client.get("/")
        assert "Điều tra mạng" in home.text
        assert "dieu-tra-mang" in home.text


def test_rename_and_archive_case_from_web(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        token = _token(client)
        assert client.post(
            "/cases",
            data={"name": "Lab 01", "csrf_token": token},
            follow_redirects=False,
        ).status_code == 303
        assert client.post(
            "/cases",
            data={"name": "Lab 02", "csrf_token": token},
            follow_redirects=False,
        ).status_code == 303
        services = client.app.state.services
        assert services.cases.active().case_id == "lab-02"
        renamed = client.post(
            "/cases/lab-02/rename",
            data={"name": "Lab 02 renamed", "csrf_token": token},
            follow_redirects=False,
        )
        assert renamed.status_code == 303
        assert services.cases.get("lab-02").name == "Lab 02 renamed"
        home = client.get("/")
        assert 'value="Lab 02 renamed"' in home.text

        archived = client.post(
            "/cases/lab-01/archive",
            data={"restore": "0", "csrf_token": token},
            follow_redirects=False,
        )
        assert archived.status_code == 303
        home = client.get("/")
        assert "Đã lưu trữ (1)" in home.text
        archived_page = client.get(archived.headers["location"])
        assert "Khôi phục" in archived_page.text
        assert 'action="/evidence"' not in archived_page.text


def test_create_case_rejects_blank_name(tmp_path: Path) -> None:
    settings = _settings(tmp_path)
    with TestClient(create_app(settings)) as client:
        response = client.post(
            "/cases",
            data={"name": "   ", "csrf_token": _token(client)},
            follow_redirects=False,
        )
        assert response.status_code == 400
        assert "case name or description is invalid" in response.text


def test_view_case_is_scoped_to_url_without_changing_other_tabs(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        services = client.app.state.services
        services.cases.create("case-a", "Case A")
        services.cases.add_file("case-a", "only-in-a.txt", io.BytesIO(b"a"))
        services.cases.create("case-b", "Case B")
        services.cases.add_file("case-b", "only-in-b.txt", io.BytesIO(b"b"))

        page_a = client.get("/?case_id=case-a")
        assert page_a.status_code == 200
        assert "only-in-a.txt" in page_a.text
        assert "only-in-b.txt" not in page_a.text
        form = page_a.text.split('action="/cases/files/upload"', 1)[1].split("</form>", 1)[0]
        assert 'name="case_id" value="case-a"' in form
        assert services.cases.active().case_id == "case-b"

        page_b = client.get("/?case_id=case-b")
        assert "only-in-b.txt" in page_b.text
        assert "only-in-a.txt" not in page_b.text
        assert client.get("/?case_id=missing").status_code == 404


def test_upload_returns_to_destination_case_after_another_case_is_opened(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        services = client.app.state.services
        services.cases.create("case-a", "Case A")
        token = _token(client)
        services.cases.create("case-b", "Case B")
        uploaded = client.post(
            "/cases/files/upload",
            data={"case_id": "case-a", "csrf_token": token},
            files={"upload": ("destination-a.txt", b"a")},
            follow_redirects=False,
        )
        assert uploaded.status_code == 303
        assert uploaded.headers["location"] == "/?case_id=case-a#case-files"
        assert "destination-a.txt" in client.get(uploaded.headers["location"]).text
        assert services.cases.list_files("case-b") == []


def test_archived_case_can_be_viewed_without_opening_it(tmp_path: Path) -> None:
    with TestClient(create_app(_settings(tmp_path))) as client:
        services = client.app.state.services
        services.cases.add_file("case01", "archived-note.txt", io.BytesIO(b"note"))
        services.cases.create("current", "Current case")
        services.cases.set_archived("case01", True)
        page = client.get("/?case_id=case01")
        assert page.status_code == 200
        assert "archived-note.txt" in page.text
        assert 'action="/cases/files/upload"' not in page.text
        assert 'action="/cases/files/path"' not in page.text
        assert services.cases.active().case_id == "current"
