from __future__ import annotations

import base64
import binascii
import hmac
import ipaddress
import os
import re
import secrets
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import Request

from ..core.config import ConfigurationError
from ..core.errors import DFIRError

SESSION_COOKIE = "dfir_session"
SESSION_MAX_AGE_SECONDS = 12 * 60 * 60
_SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


class CsrfRejected(DFIRError):
    default_code = "csrf_rejected"


@dataclass(frozen=True, slots=True)
class CsrfSession:
    session_id: str
    cookie_value: str
    token: str


def load_or_create_secret(path: Path | str) -> bytes:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.exists():
        data = path.read_bytes().strip()
        if len(data) < 32:
            raise ConfigurationError(
                f"web secret file is too short or corrupt: {path}"
            )
        return data

    secret = secrets.token_bytes(32)
    try:
        descriptor = os.open(
            path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
        )
    except FileExistsError:
        data = path.read_bytes().strip()
        if len(data) < 32:
            raise ConfigurationError(
                f"web secret file is too short or corrupt: {path}"
            )
        return data
    try:
        remaining = secret
        while remaining:
            written = os.write(descriptor, remaining)
            remaining = remaining[written:]
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    os.chmod(path, 0o600)
    return secret


def _canonical_origin(value: str, error_type: type[DFIRError]) -> str:
    if not isinstance(value, str) or not value.strip():
        raise error_type("empty origin")
    if value.strip().lower() == "null":
        raise error_type("null origin is not allowed")
    parsed = urlsplit(value.strip())
    if not parsed.scheme or not parsed.netloc:
        raise error_type(f"invalid origin: {value!r}")
    return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}"


class CSRFProtection:
    """Double-submit CSRF protection bound to a signed session cookie.

    The token is an HMAC over a random session id. Both the cookie and the
    token are signed with a server-side secret stored under ``var/``.
    """

    VALID_MODES = ("full", "off", "origin_only", "token_only")

    def __init__(
        self,
        secret: bytes,
        allowed_origins: tuple[str, ...],
        mode: str = "full",
    ) -> None:
        if len(secret) < 32:
            raise ConfigurationError("CSRF secret must be at least 32 bytes")
        if not allowed_origins:
            raise ConfigurationError("at least one allowed origin is required")
        normalized_mode = str(mode or "full").strip().lower()
        if normalized_mode not in self.VALID_MODES:
            raise ConfigurationError(
                "csrf mode must be one of: full, off, origin_only, token_only"
            )
        self.mode = normalized_mode
        self._secret = secret
        self.allowed_origins = frozenset(
            _canonical_origin(origin, ConfigurationError)
            for origin in allowed_origins
        )

    def _sign(self, value: str) -> str:
        return hmac.new(self._secret, value.encode("utf-8"), sha256).hexdigest()

    def _cookie_value(self, session_id: str) -> str:
        return f"{session_id}.{self._sign('session:' + session_id)}"

    def _token_value(self, session_id: str) -> str:
        return f"{session_id}.{self._sign('csrf:' + session_id)}"

    def _verify_cookie(self, value: str | None) -> str | None:
        if not value:
            return None
        session_id, separator, signature = value.rpartition(".")
        if not separator or not _SESSION_ID_RE.fullmatch(session_id):
            return None
        expected = self._sign("session:" + session_id)
        if not hmac.compare_digest(signature, expected):
            return None
        return session_id

    def ensure_session(self, request: Request) -> CsrfSession:
        session_id = self._verify_cookie(request.cookies.get(SESSION_COOKIE))
        if session_id is None:
            session_id = secrets.token_urlsafe(32)
        return CsrfSession(
            session_id=session_id,
            cookie_value=self._cookie_value(session_id),
            token=self._token_value(session_id),
        )

    def _check_origin(self, request: Request) -> None:
        origin = request.headers.get("origin")
        if origin is not None:
            canonical = _canonical_origin(origin, CsrfRejected)
            if canonical not in self.allowed_origins:
                raise CsrfRejected(
                    "request origin is not allowed",
                    details={"origin": canonical},
                )
            return
        referer = request.headers.get("referer")
        if referer is not None:
            canonical = _canonical_origin(referer, CsrfRejected)
            if canonical not in self.allowed_origins:
                raise CsrfRejected(
                    "request referer origin is not allowed",
                    details={"referer_origin": canonical},
                )

    def validate(self, request: Request, token: str | None) -> CsrfSession:
        if self.mode == "off":
            # Explicit temporary bypass: no Origin/Referer or token validation.
            return self.ensure_session(request)
        if self.mode != "token_only":
            self._check_origin(request)
        if self.mode == "origin_only":
            # Origin/Referer is still enforced, but cookie/token binding is skipped.
            return self.ensure_session(request)
        session_id = self._verify_cookie(request.cookies.get(SESSION_COOKIE))
        if session_id is None:
            raise CsrfRejected("missing or invalid session cookie")
        if not token:
            raise CsrfRejected("missing CSRF token")
        token_session, separator, signature = token.rpartition(".")
        if (
            not separator
            or not _SESSION_ID_RE.fullmatch(token_session)
            or not hmac.compare_digest(token_session, session_id)
        ):
            raise CsrfRejected("CSRF token is not bound to this session")
        expected = self._sign("csrf:" + session_id)
        if not hmac.compare_digest(signature, expected):
            raise CsrfRejected("invalid CSRF token")
        return CsrfSession(
            session_id=session_id,
            cookie_value=self._cookie_value(session_id),
            token=self._token_value(session_id),
        )


LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1", "testserver", "testclient"}


def is_loopback_host(value: str | None) -> bool:
    host = (value or "").strip().strip("[]").lower()
    if not host:
        return False
    if host in LOOPBACK_HOSTS:
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class AuthRejected(DFIRError):
    default_code = "authentication_required"


class AuthProtection:
    """Single-user authentication for optional LAN exposure.

    ``none`` is only valid with a loopback bind.  ``basic`` validates HTTP
    Basic credentials on every request.  ``proxy`` accepts a configured user
    header only from explicitly configured proxy IPs/CIDRs and never trusts
    generic Forwarded/X-Forwarded-* headers.
    """

    def __init__(self, settings) -> None:
        self.settings = settings
        self.mode = str(getattr(settings, "auth_mode", "none") or "none").lower()
        if self.mode not in {"none", "basic", "proxy"}:
            raise ConfigurationError(
                "DFIR_AUTH_MODE must be one of: none, basic, proxy"
            )
        self.username = str(getattr(settings, "auth_username", "") or "")
        self.password = str(getattr(settings, "auth_password", "") or "")
        self.proxy_header = (
            str(getattr(settings, "proxy_user_header", "X-Remote-User") or "")
            .strip()
            or "X-Remote-User"
        )
        self._proxy_entries = tuple(
            str(item).strip()
            for item in (getattr(settings, "trusted_proxy_ips", ()) or ())
            if str(item).strip()
        )
        self._proxy_networks = []
        for entry in self._proxy_entries:
            try:
                self._proxy_networks.append(ipaddress.ip_network(entry, strict=False))
            except ValueError:
                # Exact hostname tokens (for example "testclient") are allowed
                # only as exact matches, never as wildcard/network matches.
                if any(ch in entry for ch in "*?"):
                    raise ConfigurationError(
                        f"trusted proxy entry must not be a wildcard: {entry!r}"
                    )
        if self.mode == "basic":
            if not self.username or not self.password:
                raise ConfigurationError(
                    "DFIR_AUTH_MODE=basic requires DFIR_AUTH_USER and DFIR_AUTH_PASSWORD"
                )
        elif self.mode == "proxy":
            if not self._proxy_entries:
                raise ConfigurationError(
                    "DFIR_AUTH_MODE=proxy requires DFIR_TRUSTED_PROXY_IPS"
                )
        host = str(getattr(settings, "host", "127.0.0.1") or "127.0.0.1")
        if self.mode == "none" and not is_loopback_host(host):
            raise ConfigurationError(
                "Refusing unauthenticated non-loopback bind: set "
                "DFIR_AUTH_MODE=basic with DFIR_AUTH_USER/DFIR_AUTH_PASSWORD, "
                "or DFIR_AUTH_MODE=proxy with DFIR_TRUSTED_PROXY_IPS"
            )

    @property
    def enabled(self) -> bool:
        return self.mode != "none"

    @property
    def challenge(self) -> str:
        return 'Basic realm="DFIR Browser", charset="UTF-8"'

    def _client_host(self, request: Request) -> str:
        return (request.client.host if request.client else "") or ""

    def _trusted_proxy(self, request: Request) -> bool:
        host = self._client_host(request)
        if host in self._proxy_entries:
            return True
        try:
            address = ipaddress.ip_address(host)
        except ValueError:
            return False
        return any(address in network for network in self._proxy_networks)

    def check(self, request: Request) -> str | None:
        if self.mode == "none":
            return None
        if self.mode == "basic":
            header = request.headers.get("authorization", "")
            scheme, separator, token = header.partition(" ")
            if not separator or scheme.lower() != "basic" or not token:
                raise AuthRejected("HTTP Basic authentication is required")
            try:
                decoded = base64.b64decode(token.strip(), validate=True).decode(
                    "utf-8", "replace"
                )
            except (binascii.Error, ValueError):
                raise AuthRejected("invalid HTTP Basic credentials")
            username, sep, password = decoded.partition(":")
            if not sep:
                raise AuthRejected("invalid HTTP Basic credentials")
            ok_user = hmac.compare_digest(username, self.username)
            ok_pass = hmac.compare_digest(password, self.password)
            if not (ok_user and ok_pass):
                raise AuthRejected("invalid HTTP Basic credentials")
            return username
        # proxy mode
        if not self._trusted_proxy(request):
            raise AuthRejected("request did not come from a configured trusted proxy")
        user = (request.headers.get(self.proxy_header) or "").strip()
        if not user or len(user) > 128 or any(ord(ch) < 32 for ch in user):
            raise AuthRejected("trusted proxy did not provide an authenticated user")
        return user
