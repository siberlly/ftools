from __future__ import annotations

import base64
import re
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from dfir_browser.core.config import ConfigurationError, Settings
from dfir_browser.web.app import create_app
from dfir_browser.web.security import AuthProtection, is_loopback_host
from test_web import EVIDENCE_ID, make_settings


def _settings(tmp_path: Path, **overrides) -> Settings:
    base = dict(
        var_dir=tmp_path / "var",
        allowed_roots=(tmp_path,),
        ewf_mappings={},
        ewf_automount=False,
        auto_index=False,
        allowed_hosts=("testserver", "127.0.0.1", "localhost"),
        allowed_origins=("http://testserver",),
    )
    base.update(overrides)
    return Settings.from_env(**base)


def _basic(user: str, password: str) -> dict[str, str]:
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    return {"Authorization": f"Basic {token}"}


def test_loopback_detection():
    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("::1")
    assert is_loopback_host("localhost")
    assert not is_loopback_host("192.168.1.5")
    assert not is_loopback_host("0.0.0.0")


def test_unauthenticated_non_loopback_bind_is_refused(tmp_path):
    # AuthProtection validates before create_app uses services.
    settings = _settings(tmp_path, host="0.0.0.0")
    with pytest.raises(ConfigurationError, match="non-loopback"):
        AuthProtection(settings)


def test_basic_auth_requires_valid_credentials_and_sets_headers(tmp_path, monkeypatch):
    settings = _settings(
        tmp_path, auth_mode="basic", auth_username="analyst", auth_password="s3cret-pass"
    )
    monkeypatch.setattr("dfir_browser.web.app.build_services", lambda s: None)
    # Build a minimal app using fake services from test_web helper pattern.
    from test_web import make_fake_client

    # Reuse the full fake client path by constructing settings like make_fake_client,
    # then overwrite auth fields by building a new app around the same services.
    client0, _ = make_fake_client(tmp_path)
    services = client0.app.state.services
    settings = _settings(
        tmp_path, auth_mode="basic", auth_username="analyst", auth_password="s3cret-pass"
    )
    app = create_app(settings, services=services)
    client = TestClient(app)
    assert client.get("/healthz").status_code == 200
    denied = client.get("/")
    assert denied.status_code == 401
    assert "Basic" in denied.headers.get("www-authenticate", "")
    wrong = client.get("/", headers=_basic("analyst", "wrong"))
    assert wrong.status_code == 401
    ok = client.get("/", headers=_basic("analyst", "s3cret-pass"))
    assert ok.status_code == 200
    assert ok.headers["x-content-type-options"] == "nosniff"
    assert ok.headers["x-frame-options"] == "DENY"
    assert "default-src 'self'" in ok.headers["content-security-policy"]


def test_proxy_auth_only_trusts_configured_proxy_and_header(tmp_path):
    from test_web import make_fake_client

    client0, _ = make_fake_client(tmp_path)
    services = client0.app.state.services
    settings = _settings(
        tmp_path,
        auth_mode="proxy",
        trusted_proxy_ips=("testclient",),
        proxy_user_header="X-Remote-User",
    )
    client = TestClient(create_app(settings, services=services))
    assert client.get("/").status_code == 401
    # Generic forwarded headers must not authenticate.
    assert client.get("/", headers={"X-Forwarded-User": "evil"}).status_code == 401
    ok = client.get("/", headers={"X-Remote-User": "analyst@example"})
    assert ok.status_code == 200
    # A proxy not in the configured IP/CIDR list is rejected even with header.
    untrusted = _settings(
        tmp_path,
        auth_mode="proxy",
        trusted_proxy_ips=("10.0.0.1",),
    )
    client2 = TestClient(create_app(untrusted, services=services))
    assert client2.get("/", headers={"X-Remote-User": "analyst"}).status_code == 401


def test_auth_configuration_validation(tmp_path):
    with pytest.raises(ConfigurationError, match="DFIR_AUTH_USER"):
        AuthProtection(_settings(tmp_path, auth_mode="basic"))
    with pytest.raises(ConfigurationError, match="DFIR_TRUSTED_PROXY_IPS"):
        AuthProtection(_settings(tmp_path, auth_mode="proxy"))
    with pytest.raises(ConfigurationError, match="wildcard"):
        AuthProtection(
            _settings(tmp_path, auth_mode="proxy", trusted_proxy_ips=("*",))
        )
    with pytest.raises(ConfigurationError, match="DFIR_AUTH_MODE"):
        AuthProtection(_settings(tmp_path, auth_mode="bogus"))


def test_run_server_defaults_to_loopback_and_requires_auth_for_lan():
    script = Path(__file__).resolve().parents[1] / "run_server.sh"
    text = script.read_text()
    assert 'export DFIR_HOST="${DFIR_HOST:-127.0.0.1}"' in text
    assert 'Refusing LAN bind without authentication' in text
    assert 'DFIR_ALLOWED_HOSTS="${DFIR_ALLOWED_HOSTS:-127.0.0.1,localhost}"' in text
    assert 'DFIR_ALLOWED_HOSTS:-*' not in text


def test_csrf_mode_off_bypasses_validation_and_shows_warning(tmp_path):
    settings = _settings(tmp_path, csrf_mode="off")
    with TestClient(create_app(settings)) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "TEMPORARY SECURITY WARNING" in page.text
        assert "CSRF verification mode is" in page.text
        assert "&#39;off&#39;" in page.text
        # No token, no matching Origin: still allowed because mode=off.
        response = client.post(
            "/cases",
            data={"case_id": "tmp-off", "name": "Temporary off"},
            headers={"Origin": "http://evil.example"},
            follow_redirects=False,
        )
        assert response.status_code == 303
        assert "Temporary off" in client.get("/").text


def test_csrf_mode_origin_only_keeps_origin_check(tmp_path):
    settings = _settings(tmp_path, csrf_mode="origin_only")
    with TestClient(create_app(settings)) as client:
        page = client.get("/")
        assert page.status_code == 200
        assert "TEMPORARY SECURITY WARNING" in page.text
        assert "origin_only" in page.text
        bad = client.post(
            "/cases",
            data={"case_id": "origin-bad", "name": "Bad origin"},
            headers={"Origin": "http://evil.example"},
            follow_redirects=False,
        )
        assert bad.status_code == 403
        good = client.post(
            "/cases",
            data={"case_id": "origin-good", "name": "Good origin"},
            headers={"Origin": "http://testserver"},
            follow_redirects=False,
        )
        assert good.status_code == 303


def test_csrf_mode_token_only_skips_origin_but_requires_token(tmp_path):
    settings = _settings(tmp_path, csrf_mode="token_only")
    with TestClient(create_app(settings)) as client:
        page = client.get("/")
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        missing = client.post(
            "/cases",
            data={"case_id": "token-missing", "name": "Missing token"},
            headers={"Origin": "http://evil.example"},
        )
        assert missing.status_code == 403
        ok = client.post(
            "/cases",
            data={
                "case_id": "token-ok",
                "name": "Token ok",
                "csrf_token": token,
            },
            headers={"Origin": "http://evil.example"},
            follow_redirects=False,
        )
        assert ok.status_code == 303


def test_invalid_csrf_mode_configuration(tmp_path, monkeypatch):
    monkeypatch.setenv("DFIR_CSRF_MODE", "bogus")
    with pytest.raises(ConfigurationError, match="DFIR_CSRF_MODE"):
        Settings.from_env()


def test_run_server_temporarily_defaults_csrf_off_with_warning():
    script = Path(__file__).resolve().parents[1] / "run_server.sh"
    text = script.read_text()
    assert 'export DFIR_CSRF_MODE="${DFIR_CSRF_MODE:-off}"' in text
    assert "DFIR_CSRF_MODE=full to restore" in text
