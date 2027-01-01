from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import time
from html import escape
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlencode

from fastapi import FastAPI, File, Form, Query, Request, Response, UploadFile
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.middleware.trustedhost import TrustedHostMiddleware

from ..core.audit import correlation_scope
from ..core.config import Settings
from ..core.filesystem import root_inode_for_layout
from ..core.errors import DFIRError
from ..core.index_models import (
    DeletedFilesQuery,
    EntryNotFoundError,
    FileSearchQuery,
    IndexStatus,
    PaginatedEntries,
)
from ..core.models import DirectoryListing, EvidenceRecord, human_size
from ..core.policy import EVIDENCE_EXTENSIONS, MEMORY_EXTENSIONS, PolicyError
from ..core.triage_models import TriageNotFoundError
from ..core.virustotal import VirusTotalError, VirusTotalNotConfigured
from ..core.registry.models import (
    HiveNotFoundError,
    HiveNotReadyError,
    RegistryError as RegistryBrowserError,
)
from ..core.evtx.models import (
    EventQuery as EvtxEventQuery,
    EvtxLogNotFound,
    EvtxLogNotReady,
)
from ..core.evtx.presets import list_presets
from ..core.registry.detector import classify_entry as classify_hive_entry
from ..core.platform.search import SUBSYSTEMS as PLATFORM_SUBSYSTEMS
from ..core.live_investigation.events import sse_frame
from ..core.live_investigation.models import (
    SCHEMA_VERSION as LIVE_SCHEMA_VERSION,
    ArtifactRef,
    HighlightFindingRequest,
    HumanRequestCreate,
    NoteCreate,
    PreferenceUpdate,
    model_to_dict,
)
from ..core.services import Services, build_services, configure_logging
from .live_hub import LiveEventHub
from .presentation import evidence_notices
from .security import (
    SESSION_COOKIE,
    SESSION_MAX_AGE_SECONDS,
    AuthProtection,
    AuthRejected,
    CSRFProtection,
    CsrfRejected,
    CsrfSession,
    is_loopback_host,
    load_or_create_secret,
)

logger = logging.getLogger("dfir_browser.web")

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

USER_ERRORS = (DFIRError, OSError)


def _cleanup_expired_credential_reveals(directory: Path, ttl_seconds: int) -> None:
    """Delete only expired server-generated reveal exports; never user files."""
    if not directory.is_dir():
        return
    cutoff = time.time() - max(1, int(ttl_seconds))
    pattern = re.compile(r"^reveal_.+_[A-Za-z0-9_-]{24,64}\.(csv|json)$")
    for item in directory.iterdir():
        try:
            if item.is_symlink() or not item.is_file():
                continue
            if not pattern.fullmatch(item.name):
                continue
            if item.stat().st_mtime < cutoff:
                item.unlink()
        except OSError:
            continue


def _pcap_http_files(path: Path, pcap_service) -> JSONResponse:
    return JSONResponse({"ok": True, **pcap_service.http_metadata(path)})


def _pcap_artifact_listing(path: Path, kind: str, pcap_service, params: dict) -> JSONResponse:
    try:
        payload = getattr(pcap_service, kind)(path, **params)
    except (ValueError, *USER_ERRORS) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, **payload})


def _is_loopback(request: Request) -> bool:
    client = request.client.host if request.client else ""
    return client in ("127.0.0.1", "::1", "localhost", "testclient")


def _pcap_inventory(path: Path, kind: str, pcap_service, params: dict) -> JSONResponse:
    try:
        method = getattr(pcap_service, kind)
        payload = method(path, **params)
    except (ValueError, *USER_ERRORS) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    return JSONResponse({"ok": True, **payload})


def _pcap_export(path: Path, base: Path, exports_root: Path, pcap_service) -> JSONResponse:
    result = pcap_service.export_http_objects(path, base)
    directory = result["directory"]
    try:
        relative = directory.relative_to(exports_root.resolve()).as_posix()
    except ValueError:
        relative = directory.name
    return JSONResponse({"ok": True, "exported": result["count"], "directory": relative,
                         "files": result["objects"], "limited": result["limited"]})


def _pcap_export_token(value: str) -> str:
    import re

    return re.sub(r"[^A-Za-z0-9_-]+", "_", value)[:80] or "capture"


def _pcap_http_file(path: Path, object_id: int, mode: str, pcap_service) -> Response:
    from ..core.pcap_http import RASTER_TYPES, preview_object

    if mode not in ("preview", "image", "download"):
        return JSONResponse({"ok": False, "error": "unsupported file mode"}, status_code=400)
    result = pcap_service.http_objects(path)
    if object_id < 1 or object_id > len(result["objects"]):
        return JSONResponse({"ok": False, "error": "HTTP file does not exist"}, status_code=404)
    obj = result["objects"][object_id - 1]
    if mode == "preview":
        return JSONResponse({"ok": True, **preview_object(obj)})
    headers = {"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
               "Content-Security-Policy": "sandbox"}
    if mode == "image":
        if obj["media_type"] not in RASTER_TYPES:
            return JSONResponse({"ok": False, "error": "inline preview supports raster images only"},
                                status_code=400)
        return Response(content=obj["body"], media_type=obj["media_type"], headers=headers)
    headers["Content-Disposition"] = "attachment; filename*=UTF-8''" + quote(obj["name"])
    return Response(content=obj["body"], media_type="application/octet-stream", headers=headers)


def _pcap_reveal_credential(
    request: Request,
    path: Path,
    ordinal: int,
    pcap_service,
    *,
    confirm: bool = False,
    audit=None,
    evidence_id: str | None = None,
    source_context: str = "entry",
) -> JSONResponse:
    if not _is_loopback(request):
        return JSONResponse(
            {"ok": False, "error": "credential reveal is limited to local (loopback) clients"},
            status_code=403,
        )
    if not confirm:
        return JSONResponse(
            {"ok": False, "error": "confirmation required: repeat with confirm=1"},
            status_code=400,
            headers={"Cache-Control": "no-store"},
        )
    try:
        payload = pcap_service.reveal_credential(path, ordinal)
    except (ValueError, *USER_ERRORS) as exc:
        return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
    if audit is not None:
        try:
            audit.event(
                "pcap_credential_reveal",
                evidence_id=evidence_id,
                details={
                    "ordinal": ordinal,
                    "protocol": payload.get("protocol"),
                    "source": source_context,
                },
            )
        except Exception:  # noqa: BLE001 - audit must not block reveal
            pass
    return JSONResponse(
        {"ok": True, **payload},
        headers={"Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"},
    )


def _csrf_forbidden(exc: Exception) -> HTMLResponse:
    logger.warning("web request rejected by CSRF/origin policy: %s", exc)
    return HTMLResponse(
        "<!doctype html><html><head><meta charset='utf-8'>"
        "<title>Request rejected</title></head><body>"
        "<h1>403 Request rejected</h1>"
        "<p>CSRF token, session cookie, or request origin validation failed.</p>"
        "<p><a href='/'>Back</a></p>"
        "</body></html>",
        status_code=403,
    )


def _error_payload(exc: Exception) -> dict[str, Any]:
    if isinstance(exc, DFIRError):
        return exc.to_dict()
    return {"code": "error", "message": str(exc), "details": {}}


def _not_ready_payload(status: IndexStatus) -> dict[str, Any]:
    code = {
        "running": "index_running",
        "failed": "index_failed",
        "incomplete": "index_incomplete",
    }.get(status.status, "index_not_ready")
    if status.stale:
        code = "index_stale"
    return {
        "code": code,
        "message": status.warning or f"filesystem index is not ready: {status.status}",
        "details": {"status": status.status, "stale": status.stale},
    }


def _tree_query(
    evidence_id: str,
    entry_id: int,
    *,
    include_deleted: bool,
    directories_only: bool,
    filter_text: str | None = None,
) -> str:
    values: dict[str, Any] = {
        "include_deleted": "1" if include_deleted else "0",
        "directories_only": "1" if directories_only else "0",
    }
    if filter_text:
        values["filter"] = filter_text
    return f"/evidence/{evidence_id}/entry/{entry_id}?" + urlencode(values)


def _attach_tree_urls(
    page,
    evidence_id: str,
    entry_id: int,
    *,
    include_deleted: bool,
    directories_only: bool,
    filter_text: str | None,
) -> None:
    def build(page_no: int, sort: str, sort_dir: str) -> str:
        values: dict[str, Any] = {
            "include_deleted": "1" if include_deleted else "0",
            "directories_only": "1" if directories_only else "0",
            "page": page_no,
            "sort": sort,
            "sort_dir": sort_dir,
        }
        if filter_text:
            values["filter"] = filter_text
        return f"/evidence/{evidence_id}/entry/{entry_id}?" + urlencode(values)

    page.prev_url = (
        build(page.page - 1, page.sort, page.sort_dir) if page.page > 1 else None
    )
    page.next_url = (
        build(page.page + 1, page.sort, page.sort_dir) if page.has_more else None
    )
    page.sort_urls = {
        field: build(
            1,
            field,
            "desc"
            if page.sort == field and page.sort_dir == "asc"
            else "asc",
        )
        for field in ("path", "type", "size", "modified", "status")
    }


def _clean_params(params: dict[str, Any]) -> dict[str, str]:
    cleaned: dict[str, str] = {}
    for key, value in params.items():
        if value is None:
            continue
        if isinstance(value, bool):
            if not value:
                continue
            cleaned[key] = "1"
        elif value == "":
            continue
        else:
            cleaned[key] = str(value)
    return cleaned


def _url(evidence_id: str, route: str, params: dict[str, Any]) -> str:
    query = urlencode(_clean_params(params))
    return f"/evidence/{evidence_id}/{route}" + (f"?{query}" if query else "")


def _paginate(
    result: PaginatedEntries,
    evidence_id: str,
    route: str,
    filters: dict[str, Any],
) -> PaginatedEntries:
    base = dict(filters)
    result.prev_url = (
        _url(evidence_id, route, {**base, "page": result.page - 1})
        if result.page > 1
        else None
    )
    result.next_url = (
        _url(evidence_id, route, {**base, "page": result.page + 1})
        if result.page * result.page_size < result.total
        else None
    )
    result.sort_urls = {}
    for field in ("path", "basename", "modified", "created", "size", "deleted"):
        direction = (
            "desc"
            if result.sort == field and result.sort_dir == "asc"
            else "asc"
        )
        result.sort_urls[field] = _url(
            evidence_id,
            route,
            {**base, "sort": field, "sort_dir": direction, "page": 1},
        )
    return result


def _paginate_tree(
    listing: DirectoryListing, evidence_id: str
) -> DirectoryListing:
    if listing.total is None or listing.page_size <= 0:
        return listing
    base = {"path": listing.path} if listing.path else {}
    listing.prev_url = (
        _url(evidence_id, "browse", {**base, "page": listing.page - 1})
        if listing.page > 1
        else None
    )
    listing.next_url = (
        _url(evidence_id, "browse", {**base, "page": listing.page + 1})
        if listing.page * listing.page_size < listing.total
        else None
    )
    return listing


def create_app(
    settings: Settings | None = None, services: Services | None = None
) -> FastAPI:
    settings = settings or Settings.from_env()
    services = services or build_services(settings)

    allowed_origins = settings.allowed_origins or (
        f"http://127.0.0.1:{settings.port}",
        f"http://localhost:{settings.port}",
        "http://testserver",
    )
    csrf = CSRFProtection(
        load_or_create_secret(settings.secret_key_file()),
        tuple(allowed_origins),
        mode=str(getattr(settings, "csrf_mode", "full") or "full"),
    )
    if csrf.mode != "full":
        logger.warning(
            "CSRF protection mode is %s (temporary bypass; set DFIR_CSRF_MODE=full to restore)",
            csrf.mode,
        )
    auth = AuthProtection(settings)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        try:
            yield
        finally:
            cleanup = getattr(services, "cleanup", None)
            if callable(cleanup):
                cleanup()

    app = FastAPI(
        title="DFIR Browser",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    app.state.services = services
    app.state.auth = auth
    app.add_middleware(
        TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts)
    )
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    templates = Jinja2Templates(directory=str(TEMPLATES_DIR))
    templates.env.filters["filesize"] = human_size

    def evtx_path_hint(event) -> str:
        data = getattr(event, "event_data", None) or {}
        for key in (
            "Image",
            "NewProcessName",
            "ProcessName",
            "TargetFilename",
            "ScriptBlockText",
            "CommandLine",
        ):
            value = data.get(key)
            if isinstance(value, str) and value.strip():
                text = value.strip()
                if text.startswith("\\") or (len(text) > 2 and text[1] == ":"):
                    return text[:180]
        return ""

    templates.env.globals["evtx_path_hint"] = evtx_path_hint

    def index_parse_error_lines(
        evidence_id: str, scan_id: str | None, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Skipped fls lines for the index status card (bounded, read-only)."""
        if not scan_id:
            return []
        try:
            rows = services.index_store.list_parse_errors(
                evidence_id, scan_id, limit=max(1, min(int(limit), 100))
            )
        except Exception:  # noqa: BLE001 - the status card must still render
            return []
        out = []
        for row in rows:
            data = dict(row) if not isinstance(row, dict) else row
            raw = str(data.get("raw_line") or "")
            out.append(
                {
                    "line_no": data.get("line_no"),
                    "error": data.get("error"),
                    "raw_line": raw[:300],
                    "truncated": len(raw) > 300,
                }
            )
        return out

    templates.env.globals["index_parse_error_lines"] = index_parse_error_lines

    def index_unresolved_lines(
        evidence_id: str, scan_id: str | None, limit: int = 20
    ) -> list[dict[str, Any]]:
        """Bounded unresolved fls records (raw path retained, no invented name)."""
        if not scan_id:
            return []
        try:
            rows = services.index_store.list_unresolved(
                evidence_id, scan_id, limit=max(1, min(int(limit), 100))
            )
        except Exception:  # noqa: BLE001 - the status card must still render
            return []
        out = []
        for row in rows:
            data = dict(row)
            raw = str(data.get("raw_line") or "")
            out.append(
                {
                    "line_no": data.get("line_no"),
                    "raw_path": str(data.get("raw_path") or "")[:300],
                    "reason": data.get("reason"),
                    "inode": data.get("inode"),
                    "fls_type": data.get("fls_type"),
                    "size": data.get("size"),
                    "raw_line": raw[:300],
                    "truncated": len(raw) > 300,
                }
            )
        return out

    templates.env.globals["index_unresolved_lines"] = index_unresolved_lines

    @app.middleware("http")
    async def authentication_middleware(request: Request, call_next):
        if request.url.path == "/healthz":
            return await call_next(request)
        try:
            user = auth.check(request)
        except AuthRejected as exc:
            logger.warning("web request rejected by authentication: %s", exc)
            headers = {"Cache-Control": "no-store"}
            if auth.mode == "basic":
                headers["WWW-Authenticate"] = auth.challenge
            body = (
                "<!doctype html><html><head><meta charset='utf-8'>"
                "<title>Authentication required</title></head><body>"
                "<h1>401 Authentication required</h1>"
                f"<p>{escape(str(exc))}</p></body></html>"
            )
            return HTMLResponse(body, status_code=401, headers=headers)
        request.state.auth_user = user
        return await call_next(request)

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        # Same-origin forms need a non-opaque Origin for full CSRF validation.
        # Referrers are still withheld from cross-origin destinations.
        response.headers.setdefault("Referrer-Policy", "same-origin")
        response.headers.setdefault(
            "Permissions-Policy", "geolocation=(), microphone=(), camera=()"
        )
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self'; style-src 'self' "
            "'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'; "
            "form-action 'self'",
        )
        return response

    @app.middleware("http")
    async def correlation_middleware(request: Request, call_next):
        with correlation_scope("http") as request_id:
            response = await call_next(request)
            response.headers["X-Request-ID"] = request_id
            return response

    def _deployment_security_warning(request: Request) -> str | None:
        if settings.auth_mode != "none":
            return None
        client_host = request.client.host if request.client else ""
        if not is_loopback_host(settings.host) or not is_loopback_host(client_host):
            return (
                "Deployment security warning: this request is unauthenticated. "
                "Bind to loopback or configure DFIR_AUTH_MODE=basic/proxy and "
                "restrict DFIR_ALLOWED_HOSTS/DFIR_ALLOWED_ORIGINS."
            )
        return None

    def render(
        request: Request,
        name: str,
        context: dict[str, Any],
        *,
        status_code: int = 200,
        session: CsrfSession | None = None,
    ) -> HTMLResponse:
        session = session or csrf.ensure_session(request)
        context = dict(context)
        context["csrf_token"] = session.token
        security_warning = _deployment_security_warning(request)
        if getattr(settings, "csrf_mode", "full") != "full":
            csrf_warning = (
                "TEMPORARY SECURITY WARNING: CSRF verification mode is "
                f"'{settings.csrf_mode}'. Restore DFIR_CSRF_MODE=full as soon "
                "as the 403 issue is resolved."
            )
            security_warning = (
                f"{security_warning} {csrf_warning}"
                if security_warning
                else csrf_warning
            )
        context.setdefault("security_warning", security_warning)
        response = templates.TemplateResponse(
            request=request,
            name=name,
            context=context,
            status_code=status_code,
        )
        response.set_cookie(
            SESSION_COOKIE,
            session.cookie_value,
            max_age=SESSION_MAX_AGE_SECONDS,
            httponly=True,
            samesite="strict",
            secure=False,
            path="/",
        )
        return response

    def get_record(evidence_id: str) -> EvidenceRecord:
        return services.evidence.get(evidence_id)

    def index_status(record: EvidenceRecord) -> IndexStatus:
        return services.indexer.status_for_record(record)

    def live_listing(
        record: EvidenceRecord,
        status: IndexStatus,
        inode: int | None = None,
    ) -> DirectoryListing:
        root_inode = root_inode_for_layout(record.layout)
        effective_inode = root_inode if inode is None else inode
        exposure = services.evidence.ensure_image(record)
        listing = services.filesystem.list_directory(
            exposure,
            record.evidence_id,
            inode=effective_inode,
            offset_sectors=record.layout.offset_sectors,
            root_inode=root_inode,
        )
        status_label = "stale" if status.stale else status.status
        listing.source = "live"
        listing.index_status = status_label
        listing.warning = (
            "Filesystem index is not ready "
            f"({status_label}); this is a live fls result."
        )
        listing.warnings = list(
            dict.fromkeys([*listing.warnings, listing.warning])
        )
        return listing

    def index_listing(
        record: EvidenceRecord,
        path: str,
        page: int = 1,
        page_size: int | None = None,
    ) -> DirectoryListing:
        listing = services.indexer.list_directory(
            record, path, page=page, page_size=page_size
        )
        return _paginate_tree(listing, record.evidence_id)

    def index_required(
        request: Request, status: IndexStatus, message: str
    ) -> HTMLResponse:
        return render(
            request,
            "partials/index_required.html",
            {"status": status, "message": message},
        )

    def index_context(error: str | None = None, case_id: str | None = None) -> dict[str, Any]:
        evidences: list[EvidenceRecord] = []
        registry_error = None
        active_case = None
        global_active_case = None
        if hasattr(services, "cases"):
            global_active_case = services.cases.active()
            try:
                active_case = services.cases.get(case_id) if case_id else global_active_case
            except USER_ERRORS as exc:
                registry_error = str(exc)
                active_case = global_active_case
        try:
            evidences = services.evidence.list()
            if active_case is not None:
                evidences = [item for item in evidences if item.case_id == active_case.case_id]
        except USER_ERRORS as exc:
            registry_error = str(exc)
            logger.error("cannot read evidence registry: %s", exc)
        cases = []
        archived_cases = []
        if hasattr(services, "cases"):
            for item in services.cases.list():
                data = item.to_dict()
                data["usage"] = services.cases.usage(item.case_id)
                data["attachment_count"] = len(services.cases.list_files(item.case_id))
                cases.append(data)
            active_case_data = active_case.to_dict()
            archived_cases = [
                item for item in cases if item["status"] == "archived"
            ]
            cases = [item for item in cases if item["status"] != "archived"]
            archived_cases.sort(
                key=lambda item: item.get("updated_at") or "", reverse=True
            )
            cases.sort(key=lambda item: item.get("updated_at") or "", reverse=True)
            cases.sort(
                key=lambda item: item["case_id"] != active_case_data["case_id"]
            )
        else:
            active_case_data = {"case_id": "case01", "name": "Default case", "status": "active"}
            cases = [{**active_case_data, "description": "", "attachment_count": 0, "usage": {"evidence_count": len(evidences), "files": 0, "bytes": 0}}]
        return {
            "evidences": evidences,
            "cases": cases,
            "archived_cases": archived_cases,
            "active_case": active_case_data,
            "global_active_case_id": global_active_case.case_id if global_active_case else active_case_data["case_id"],
            "case_files": services.cases.list_files(active_case_data["case_id"]) if hasattr(services, "cases") else [],
            "allowed_roots": [str(root) for root in settings.allowed_roots],
            "error": error or registry_error,
        }

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, case_id: str | None = None) -> HTMLResponse:
        if case_id and hasattr(services, "cases"):
            try:
                services.cases.get(case_id)
            except USER_ERRORS as exc:
                return render(request, "index.html", index_context(error=str(exc)), status_code=404)
        return render(request, "index.html", index_context(case_id=case_id))

    @app.get("/picker", response_class=HTMLResponse)
    def evidence_picker(request: Request, path: str | None = None, kind: str = "evidence") -> HTMLResponse:
        try:
            if kind == "case":
                selected_path = path or str(services.policy.case_file_roots[0])
            else:
                home = Path.home().resolve()
                selected_path = path or (str(home) if home in services.policy.allowed_roots else None)
            listing = services.policy.browse_directory(
                selected_path, evidence_only=kind != "case", show_all_files=True
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/picker_listing.html",
                {"listing": None, "error": str(exc), "path": path or "", "kind": kind},
            )
        return render(
            request,
            "partials/picker_listing.html",
            {"listing": listing, "error": None, "path": listing["path"], "kind": kind,
             "home_path": str(Path.home().resolve())},
        )

    @app.post("/cases/files/upload")
    def upload_case_file(request: Request, upload: UploadFile = File(...),
                         case_id: str = Form(...),
                         csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            services.cases.add_file(case_id, upload.filename or "", upload.file)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(error=str(exc), case_id=case_id), status_code=400)
        finally:
            upload.file.close()
        return RedirectResponse(url="/?" + urlencode({"case_id": case_id}) + "#case-files", status_code=303)

    @app.post("/cases/files/path")
    def add_case_file_path(request: Request, path: str = Form(...),
                           case_id: str = Form(...),
                           csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            source = services.policy.validate_case_file_path(path)
            with source.open("rb") as handle:
                services.cases.add_file(case_id, source.name, handle)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(error=str(exc), case_id=case_id), status_code=400)
        return RedirectResponse(url="/?" + urlencode({"case_id": case_id}) + "#case-files", status_code=303)

    @app.get("/cases/{case_id}/files/{item_id}/download")
    def download_case_file(case_id: str, item_id: str) -> Response:
        try:
            path, item = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=404)
        return FileResponse(path, filename=item["name"], media_type="application/octet-stream",
                            headers={"X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"})

    @app.get("/api/cases/{case_id}/files/{item_id}/log")
    def case_file_log(case_id: str, item_id: str, start_line: int = 1,
                      limit: int = 200, query: str = "") -> JSONResponse:
        from ..core.log_reader import read_log
        try:
            path, item = services.cases.file_for_download(case_id, item_id)
            return JSONResponse({"ok": True, "title": item["name"], "sha256": item.get("sha256"),
                                 **read_log(path, start_line=start_line, limit=limit, query=query)},
                                headers={"Cache-Control": "no-store"})
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)

    @app.get("/cases/{case_id}/files/{item_id}/preview", response_class=HTMLResponse)
    def preview_case_file(request: Request, case_id: str, item_id: str) -> HTMLResponse:
        from ..core.pcap import MAGICS, PCAPNG_MAGIC
        from ..core.preview import decode_bytes, hexdump, looks_binary

        try:
            path, item = services.cases.file_for_download(case_id, item_id)
            with path.open("rb") as handle:
                data = handle.read(64 * 1024)
            if data.startswith(b"ElfFile\x00") or item["name"].lower().endswith(".evtx"):
                return RedirectResponse(url=f"/cases/{case_id}/files/{item_id}/events", status_code=303)
            is_capture = data[:4] in MAGICS or data.startswith(PCAPNG_MAGIC)
            if is_capture:
                return RedirectResponse(
                    url=f"/cases/{case_id}/files/{item_id}/analyze", status_code=303
                )
            if looks_binary(data):
                content, count, warnings = hexdump(data), 0, []
                kind = "Hex preview"
            else:
                content, _, warnings = decode_bytes(data, final=len(data) == item["size"])
                count = 0
                kind = "Text preview"
            return render(request, "case_file_preview.html", {
                "case_id": case_id, "item": item, "content": content,
                "kind": kind, "warnings": warnings,
                "truncated": len(data) < item["size"], "is_text": kind == "Text preview",
            })
        except (ValueError, *USER_ERRORS) as exc:
            return HTMLResponse(f"Preview unavailable: {escape(str(exc))}", status_code=400)

    @app.get("/cases/{case_id}/files/{item_id}/analyze", response_class=HTMLResponse)
    def analyze_case_capture(request: Request, case_id: str, item_id: str) -> Response:
        from ..core.pcap import MAGICS, PCAPNG_MAGIC

        try:
            path, item = services.cases.file_for_download(case_id, item_id)
            with path.open("rb") as handle:
                signature = handle.read(4)
            if signature not in {*MAGICS, PCAPNG_MAGIC}:
                raise ValueError("file is not a PCAP or PCAPNG capture")
        except (ValueError, *USER_ERRORS) as exc:
            return HTMLResponse(f"Capture analysis unavailable: {escape(str(exc))}", status_code=400)
        base = f"/cases/{case_id}/files/{item_id}"
        return render(request, "pcap_analysis.html", {
            "filename": item["name"], "file_size": item["size"],
            "back_url": "/#case-files", "download_url": base + "/download",
            "summary_url": base + "/analysis/summary",
            "packets_url": base + "/pcap/packets",
            "files_url": base + "/pcap/files",
            "export_url": base + "/pcap/export",
            "hosts_url": base + "/pcap/hosts",
            "flows_url": base + "/pcap/flows",
            "dns_url": base + "/pcap/dns",
            "tls_url": base + "/pcap/tls",
            "artifacts_base": base + "/pcap/artifacts",
        })

    @app.get("/cases/{case_id}/files/{item_id}/analysis/summary")
    def case_capture_summary(case_id: str, item_id: str) -> JSONResponse:
        from ..core.pcap import analyze_capture

        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            result = services.pcap.summary(path)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **result})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/packets")
    def case_file_packets(case_id: str, item_id: str, cursor: int = 0,
                          limit: int = 100, protocol: str = "",
                          address: str = "", port: int | None = None,
                          query: str = "") -> JSONResponse:
        from ..core.pcap import packet_page

        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            payload = services.pcap.packet_page(path, cursor=cursor, limit=limit,
                                  protocol=protocol, address=address, port=port,
                                  query=query)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/packets/{number}")
    def case_packet_detail(case_id: str, item_id: str, number: int) -> JSONResponse:
        from ..core.pcap_detail import packet_detail

        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            payload = services.pcap.packet_detail(path, number)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/streams/{number}")
    def case_follow_stream(case_id: str, item_id: str, number: int) -> JSONResponse:
        from ..core.pcap_detail import follow_tcp_stream

        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            payload = services.pcap.follow_stream(path, number)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/files")
    def case_http_files(case_id: str, item_id: str) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            return _pcap_http_files(path, services.pcap)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.get("/cases/{case_id}/files/{item_id}/pcap/files/{object_id}")
    def case_http_file(case_id: str, item_id: str, object_id: int,
                       mode: str = "preview") -> Response:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            return _pcap_http_file(path, object_id, mode, services.pcap)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.post("/cases/{case_id}/files/{item_id}/pcap/export")
    def case_export_http_files(request: Request, case_id: str, item_id: str,
                               csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
            exports = services.policy.case_exports_dir(case_id)
            return _pcap_export(path, exports / "pcap" / item_id, exports, services.pcap)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.get("/cases/{case_id}/files/{item_id}/pcap/hosts")
    def case_pcap_hosts(case_id: str, item_id: str, query: str | None = None,
                        page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_inventory(path, "hosts", services.pcap,
                               {"query": query, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/flows")
    def case_pcap_flows(case_id: str, item_id: str, query: str | None = None,
                        protocol: str | None = None, address: str | None = None,
                        port: int | None = None, page: int = 1,
                        page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_inventory(path, "flows", services.pcap, {
            "query": query, "protocol": protocol, "address": address, "port": port,
            "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/dns")
    def case_pcap_dns(case_id: str, item_id: str, qname: str | None = None,
                      qtype: int | None = None, response: bool | None = None,
                      transport: str | None = None, page: int = 1,
                      page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_inventory(path, "dns", services.pcap, {
            "qname": qname, "qtype": qtype, "response": response,
            "transport": transport, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/tls")
    def case_pcap_tls(case_id: str, item_id: str, sni: str | None = None,
                      page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_inventory(path, "tls", services.pcap,
                               {"sni": sni, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts")
    def case_pcap_artifacts(case_id: str, item_id: str) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_artifact_listing(path, "artifact_summary", services.pcap, {})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts/files")
    def case_pcap_artifacts_files(case_id: str, item_id: str, kind: str = "file",
                                  query: str | None = None, page: int = 1,
                                  page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_artifact_listing(path, "files", services.pcap, {
            "kind": kind, "query": query, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts/messages")
    def case_pcap_artifacts_messages(case_id: str, item_id: str,
                                     query: str | None = None, protocol: str | None = None,
                                     page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_artifact_listing(path, "messages", services.pcap, {
            "query": query, "protocol": protocol, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts/credentials")
    def case_pcap_artifacts_credentials(case_id: str, item_id: str,
                                        protocol: str | None = None, page: int = 1,
                                        page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_artifact_listing(path, "credentials", services.pcap, {
            "protocol": protocol, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts/credentials/{ordinal}")
    def case_pcap_reveal_credential(request: Request, case_id: str, item_id: str,
                                    ordinal: int, confirm: int = 0) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_reveal_credential(
            request, path, ordinal, services.pcap, confirm=bool(confirm),
            audit=getattr(services, "audit", None), source_context="case_file",
        )

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts/parameters")
    def case_pcap_artifacts_parameters(case_id: str, item_id: str,
                                       source: str | None = None, query: str | None = None,
                                       page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_artifact_listing(path, "parameters", services.pcap, {
            "source": source, "query": query, "page": page, "page_size": page_size})

    @app.get("/cases/{case_id}/files/{item_id}/pcap/artifacts/keywords")
    def case_pcap_artifacts_keywords(case_id: str, item_id: str, query: str,
                                     page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path, _ = services.cases.file_for_download(case_id, item_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=404)
        return _pcap_artifact_listing(path, "keywords", services.pcap, {
            "query": query, "page": page, "page_size": page_size})

    @app.post("/cases/{case_id}/files/{item_id}/delete")
    def delete_case_file(request: Request, case_id: str, item_id: str,
                         csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            services.cases.delete_file(case_id, item_id)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(error=str(exc), case_id=case_id), status_code=400)
        return RedirectResponse(url="/?" + urlencode({"case_id": case_id}) + "#case-files", status_code=303)

    @app.get("/picker/api")
    def evidence_picker_api(path: str | None = None, kind: str = "evidence") -> JSONResponse:
        try:
            if kind == "case":
                selected_path = path or str(services.policy.case_file_roots[0])
            else:
                home = Path.home().resolve()
                selected_path = path or (str(home) if home in services.policy.allowed_roots else None)
            listing = services.policy.browse_directory(
                selected_path, evidence_only=kind != "case", show_all_files=True
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        listing["ok"] = True
        return JSONResponse(listing)

    MEMORY_TABS = (
        ("overview", "Tổng quan"),
        ("processes", "Tiến trình"),
        ("process-tree", "Cây tiến trình"),
        ("network", "Mạng"),
        ("dlls", "DLLs"),
        ("drivers", "Driver"),
        ("handles", "Handle"),
        ("regions", "Vùng bộ nhớ"),
        ("findings", "Phát hiện"),
        ("plugins", "Kết quả plugin"),
    )

    def memory_service():
        memory = getattr(services, "memory", None)
        if memory is None:
            raise DFIRError(
                "memory forensics subsystem is unavailable",
                code="memory_unavailable",
            )
        return memory

    def _render_memory_page(
        request: Request, record: EvidenceRecord, *, error: str | None = None,
        status_code: int = 200,
    ) -> HTMLResponse:
        try:
            info = memory_service().inspect(record.evidence_id)
        except USER_ERRORS as exc:
            info = None
            error = error or str(exc)
        return render(
            request,
            "memory.html",
            {
                "record": record,
                "memory_info": info,
                "memory_tabs": MEMORY_TABS,
                "error": error,
            },
            status_code=status_code,
        )

    def _empty_memory_tab(evidence_id: str, tab: str) -> dict[str, Any]:
        return {
            "trust": "untrusted_evidence_data",
            "evidence_id": evidence_id,
            "job_id": None,
            "analysis_status": "not_analyzed",
            "items": [],
            "total": 0,
            "page": 1,
            "page_size": 100,
            "total_pages": 0,
            "warnings": [],
            "limitations": [],
            "_tab": tab,
        }

    def _memory_tab_context(
        request: Request, evidence_id: str, tab: str, *, job_id: str | None = None
    ) -> tuple[HTMLResponse, dict[str, Any] | None]:
        record = get_record(evidence_id)
        memory = memory_service()
        params = request.query_params
        query = (params.get("q") or "").strip()
        job_ref = job_id or (params.get("job_id") or "").strip() or None
        raw_page = params.get("page") or "1"
        try:
            page = int(raw_page)
        except ValueError as exc:
            raise ValueError("page must be an integer") from exc
        raw_page_size = params.get("page_size")
        page_size = None
        if raw_page_size:
            try:
                page_size = int(raw_page_size)
            except ValueError as exc:
                raise ValueError("page_size must be an integer") from exc
        raw_pid = params.get("pid")
        pid = None
        if raw_pid:
            try:
                pid = int(raw_pid)
            except ValueError as exc:
                raise ValueError("pid must be an integer") from exc
        sort = params.get("sort") or None
        sort_dir = params.get("sort_dir") or "asc"
        plugin_param = (params.get("plugin_id") or "").strip() or None
        data: dict[str, Any]
        if tab == "overview":
            data = memory.overview(evidence_id, job_ref)
        elif tab == "processes":
            data = memory.list_processes(
                evidence_id,
                job_id=job_ref,
                plugin_id=plugin_param,
                query=query,
                pid=pid,
                sort=sort or "pid",
                sort_dir=sort_dir,
                page=page,
                page_size=page_size,
            )
        elif tab == "process-tree":
            data = memory.process_tree(evidence_id, job_id=job_ref)
        elif tab == "network":
            data = memory.network_connections(
                evidence_id,
                job_id=job_ref,
                query=query,
                proto=(params.get("proto") or "").strip() or None,
                pid=pid,
                sort=sort or "pid",
                sort_dir=sort_dir,
                page=page,
                page_size=page_size,
            )
        elif tab in {"dlls", "drivers", "handles"}:
            plugin_map = {
                "dlls": "windows.dlllist",
                "drivers": "windows.driverscan",
                "handles": "windows.handles",
            }
            data = memory.query_results(
                evidence_id,
                job_id=job_ref,
                plugin_id=plugin_map[tab],
                query=query,
                pid=pid,
                page=page,
                page_size=page_size,
            )
        elif tab == "regions":
            region_plugin = (
                plugin_param
                if plugin_param in {"windows.vadinfo", "windows.malfind"}
                else "windows.vadinfo"
            )
            data = memory.query_results(
                evidence_id,
                job_id=job_ref,
                plugin_id=region_plugin,
                query=query,
                pid=pid,
                page=page,
                page_size=page_size,
            )
        elif tab == "findings":
            data = memory.list_findings(
                evidence_id,
                job_id=job_ref,
                query=query,
                severity=(params.get("severity") or "").strip() or None,
                page=page,
                page_size=page_size,
            )
        elif tab == "plugins":
            data = memory.query_results(
                evidence_id,
                job_id=job_ref,
                plugin_id=plugin_param,
                query=query,
                pid=pid,
                page=page,
                page_size=page_size,
            )
        else:
            raise ValueError(f"unknown memory tab: {tab}")
        try:
            plugin_listing = memory.list_plugins()
        except USER_ERRORS:
            plugin_listing = {"plugins": [], "engine": {"available": False}}
        context = {
            "record": record,
            "active_tab": tab,
            "memory_tabs": MEMORY_TABS,
            "data": data,
            "query": query,
            "page": page,
            "page_size": page_size,
            "job_id": job_ref,
            "plugin_id": plugin_param,
            "pid": pid,
            "plugins": plugin_listing.get("plugins") or [],
            "engine": plugin_listing.get("engine") or {},
        }
        return context, None

    @app.post("/evidence", response_class=HTMLResponse)
    def register_evidence(
        request: Request,
        path: str = Form(...),
        case_id: str = Form(...),
        evidence_kind: str = Form("auto"),
        csrf_token: str | None = Form(None),
    ) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        kind = (evidence_kind or "auto").strip().lower()
        extension = Path(path).suffix.lower()
        try:
            if kind not in {"auto", "disk", "memory"}:
                raise PolicyError("evidence kind must be auto, disk or memory")
            should_try_evidence = (
                kind == "memory"
                or extension in EVIDENCE_EXTENSIONS
                or extension in MEMORY_EXTENSIONS
            )
            if not should_try_evidence:
                if not hasattr(services, "cases"):
                    raise PolicyError("case files are unavailable")
                source = services.policy.validate_case_file_path(path)
                with source.open("rb") as handle:
                    services.cases.add_file(case_id, source.name, handle)
                return RedirectResponse(url="/?" + urlencode({"case_id": case_id}) + "#case-files", status_code=303)
            if kind == "memory":
                record = services.evidence.register(
                    path, case_id=case_id, evidence_kind="memory"
                )
                if getattr(record, "evidence_kind", "disk") == "memory" and hasattr(
                    services, "memory"
                ):
                    services.memory.sync_evidence(record)
            elif kind == "disk":
                record = services.evidence.register(
                    path, case_id=case_id, evidence_kind="disk"
                )
            else:
                # Auto keeps the historical disk default for .raw/.img and
                # detects memory only by magic; ambiguous memory extensions
                # must be selected as memory explicitly.
                record = services.evidence.register(path, case_id=case_id)
                if getattr(record, "evidence_kind", "disk") == "memory" and hasattr(
                    services, "memory"
                ):
                    services.memory.sync_evidence(record)
        except USER_ERRORS as exc:
            logger.warning("evidence registration rejected: %s", exc)
            return render(
                request,
                "index.html",
                index_context(error=str(exc), case_id=case_id),
                status_code=400,
            )
        if settings.auto_index and getattr(record, "evidence_kind", "disk") != "memory":
            try:
                services.indexer.start_scan(record.evidence_id)
            except USER_ERRORS as exc:
                logger.warning(
                    "automatic index start failed for %s: %s",
                    record.evidence_id,
                    exc,
                )
        return RedirectResponse(
            url=f"/evidence/{record.evidence_id}", status_code=303
        )

    @app.post("/cases")
    def create_case(
        request: Request,
        case_id: str = Form(""),
        name: str = Form(...),
        description: str = Form(""),
        csrf_token: str | None = Form(None),
    ) -> Response:
        try:
            csrf.validate(request, csrf_token)
            created = services.cases.create(case_id.strip() or None, name, description)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(str(exc)), status_code=400)
        return RedirectResponse(url="/?" + urlencode({"case_id": created.case_id}), status_code=303)

    @app.post("/cases/{case_id}/rename")
    def rename_case(
        request: Request,
        case_id: str,
        name: str = Form(...),
        csrf_token: str | None = Form(None),
    ) -> Response:
        try:
            csrf.validate(request, csrf_token)
            services.cases.update(case_id, name=name)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(str(exc), case_id=case_id), status_code=400)
        return RedirectResponse(url="/?" + urlencode({"case_id": case_id}), status_code=303)

    @app.post("/cases/{case_id}/open")
    def open_case(request: Request, case_id: str, csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
            services.cases.open(case_id)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(str(exc), case_id=case_id), status_code=400)
        return RedirectResponse(url="/?" + urlencode({"case_id": case_id}), status_code=303)

    @app.post("/cases/{case_id}/archive")
    def archive_case(request: Request, case_id: str, restore: int = Form(0), csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
            services.cases.set_archived(case_id, not bool(restore))
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(str(exc), case_id=case_id), status_code=400)
        return RedirectResponse(url="/?" + urlencode({"case_id": case_id}), status_code=303)

    @app.post("/cases/{case_id}/delete")
    def delete_case(request: Request, case_id: str, csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
            services.cases.delete(case_id)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        except USER_ERRORS as exc:
            return render(request, "index.html", index_context(str(exc)), status_code=400)
        return RedirectResponse(url="/", status_code=303)

    @app.get("/evidence/{evidence_id}", response_class=HTMLResponse)
    def evidence_detail(
        request: Request,
        evidence_id: str,
        entry_id: int | None = Query(None, alias="entry"),
        include_deleted: bool = True,
        directories_only: bool = False,
        view: str = "tree",
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
        except USER_ERRORS as exc:
            return render(
                request,
                "error.html",
                {"title": "Evidence not found", "error": str(exc)},
                status_code=404,
            )

        if getattr(record, "evidence_kind", "disk") == "memory":
            return _render_memory_page(request, record)
        view_routes = {
            "tree": "tree", "search": "search", "timeline": "timeline",
            "entries": "entries?path=", "deleted": "deleted", "registry": "registry",
            "event-logs": "event-logs", "shellbags": "shellbags", "browser": "browser",
        }
        if view not in view_routes:
            return render(request, "error.html", {
                "title": "Không tìm thấy công cụ phân tích",
                "error": "Chọn một công cụ trong danh sách phân tích của chứng cứ.",
            }, status_code=400)
        status = index_status(record)
        params: dict[str, Any] = {}
        if entry_id is not None:
            params["entry_id"] = entry_id
        if not include_deleted:
            params["include_deleted"] = "0"
        if directories_only:
            params["directories_only"] = "1"
        tree_url = f"/evidence/{evidence_id}/tree"
        if params:
            tree_url += "?" + urlencode(params)
        case_name = record.case_id
        if hasattr(services, "cases"):
            try:
                case_name = services.cases.get(record.case_id).name
            except USER_ERRORS:
                pass
        return render(
            request,
            "evidence.html",
            {
                "record": record,
                "exposure_path": record.raw_exposure_path,
                "status": status,
                "auto_index": settings.auto_index,
                "tree_url": tree_url,
                "analysis_view": view,
                "analysis_view_url": tree_url if view == "tree" else f"/evidence/{evidence_id}/{view_routes[view]}",
                "evidence_case_name": case_name,
                **evidence_notices(record),
            },
        )

    @app.get(
        "/evidence/{evidence_id}/memory/tab/{tab}", response_class=HTMLResponse
    )
    def memory_tab(
        request: Request, evidence_id: str, tab: str
    ) -> HTMLResponse:
        try:
            context, _ = _memory_tab_context(request, evidence_id, tab)
        except (ValueError, *USER_ERRORS) as exc:
            return render(
                request,
                "partials/memory_error.html",
                {"error": str(exc)},
            )
        return render(request, "partials/memory_tab.html", context)

    @app.get("/evidence/{evidence_id}/memory/process", response_class=HTMLResponse)
    def memory_process_detail(
        request: Request, evidence_id: str
    ) -> HTMLResponse:
        params = request.query_params
        try:
            record = get_record(evidence_id)
            data = memory_service().process_details(
                evidence_id,
                process_key=(params.get("process_key") or "").strip() or None,
                pid=int(params["pid"]) if params.get("pid") else None,
                offset=(params.get("offset") or "").strip() or None,
                job_id=(params.get("job_id") or "").strip() or None,
            )
        except (ValueError, *USER_ERRORS) as exc:
            return render(
                request,
                "partials/memory_process_detail.html",
                {"record": get_record(evidence_id), "error": str(exc), "data": None},
            )
        return render(
            request,
            "partials/memory_process_detail.html",
            {"record": record, "data": data, "error": None},
        )

    @app.post("/evidence/{evidence_id}/memory/analysis", response_class=HTMLResponse)
    def memory_start_analysis(
        request: Request,
        evidence_id: str,
        plugins: list[str] = Form(default=[]),
        pid: str | None = Form(None),
        csrf_token: str | None = Form(None),
    ) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        record = get_record(evidence_id)
        try:
            if getattr(record, "evidence_kind", "disk") != "memory":
                raise DFIRError(
                    "memory analysis only accepts memory dump evidence",
                    code="memory_evidence_required",
                )
            memory = memory_service()
            selected = [item for item in plugins if item]
            params: dict[str, Any] = {}
            if pid and pid.strip():
                selected_specs = [
                    memory.registry.resolve(item) for item in selected
                ]
                for spec in selected_specs:
                    if any(param.name == "pid" for param in spec.parameters):
                        params[spec.plugin_id] = {"pid": pid.strip()}
            memory.start_analysis(
                evidence_id,
                plugins=selected or None,
                params=params or None,
            )
        except USER_ERRORS as exc:
            return _render_memory_page(
                request, record, error=str(exc), status_code=400
            )
        return RedirectResponse(url=f"/evidence/{evidence_id}", status_code=303)

    @app.post(
        "/evidence/{evidence_id}/memory/jobs/{job_id}/cancel",
        response_class=HTMLResponse,
    )
    def memory_cancel(
        request: Request,
        evidence_id: str,
        job_id: str,
        csrf_token: str | None = Form(None),
    ) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            status = memory_service().job_status(job_id)
            if status["job"]["evidence_id"] != evidence_id:
                raise DFIRError(
                    "memory job does not belong to this evidence",
                    code="memory_job_evidence_mismatch",
                )
            memory_service().cancel_analysis(job_id)
        except USER_ERRORS as exc:
            return _render_memory_page(
                request, get_record(evidence_id), error=str(exc), status_code=400
            )
        return RedirectResponse(url=f"/evidence/{evidence_id}", status_code=303)

    @app.get("/evidence/{evidence_id}/browse", response_class=HTMLResponse)
    def browse(
        request: Request,
        evidence_id: str,
        path: str | None = None,
        inode: int | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            if getattr(record, "evidence_kind", "disk") == "memory":
                raise DFIRError(
                    "memory evidence is not browsed through TSK filesystem tools",
                    code="memory_not_indexable",
                )
            status = index_status(record)
            root_inode = root_inode_for_layout(record.layout)
            effective_inode = root_inode if inode is None else inode
            if services.indexer.is_queryable(status):
                target_path = path
                if target_path is None:
                    target_path = (
                        ""
                        if effective_inode == root_inode
                        else services.indexer.resolve_directory_path(
                            record, effective_inode
                        )
                    )
                if target_path is not None:
                    listing = index_listing(
                        record, target_path, page, page_size
                    )
                    return render(
                        request, "partials/tree.html", {"listing": listing}
                    )
            if path not in (None, ""):
                return index_required(
                    request,
                    status,
                    "Path browsing requires a ready filesystem index. "
                    f"Current index status: {status.status}.",
                )
            if record.extension == ".ad1" or not record.layout.filesystem:
                return index_required(
                    request,
                    status,
                    "AD1 logical evidence requires a ready filesystem index; "
                    "live TSK browsing is unavailable for logical images.",
                )
            listing = live_listing(record, status, inode=effective_inode)
            return render(
                request, "partials/tree.html", {"listing": listing}
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )

    @app.post("/evidence/{evidence_id}/verify", response_class=HTMLResponse)
    def verify_evidence(
        request: Request,
        evidence_id: str,
        csrf_token: str | None = Form(None),
    ) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            result = services.evidence.verify(evidence_id)
        except USER_ERRORS as exc:
            if request.headers.get("hx-request") == "true":
                return render(
                    request,
                    "partials/verify_result.html",
                    {"error": str(exc), "result": None, "evidence_id": evidence_id},
                )
            return render(
                request,
                "error.html",
                {"title": "Verification failed", "error": str(exc)},
                status_code=400,
            )
        if request.headers.get("hx-request") == "true":
            return render(
                request,
                "partials/verify_result.html",
                {"error": None, "result": result, "evidence_id": evidence_id},
            )
        return RedirectResponse(url=f"/evidence/{evidence_id}", status_code=303)

    @app.get(
        "/evidence/{evidence_id}/stat/{inode}", response_class=HTMLResponse
    )
    def stat_entry(
        request: Request,
        evidence_id: str,
        inode: int,
        focus: str | None = None,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            if record.extension == ".ad1" or not record.layout.filesystem:
                raise DFIRError(
                    "TSK inode metadata is not available for AD1 logical evidence",
                    code="ad1_tsk_unsupported",
                )
            exposure = services.evidence.ensure_image(record)
            metadata = services.filesystem.stat(
                exposure,
                record.evidence_id,
                inode=inode,
                offset_sectors=record.layout.offset_sectors,
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/stat.html",
            {"metadata": metadata, "focus": focus},
        )

    @app.post(
        "/evidence/{evidence_id}/extract", response_class=HTMLResponse
    )
    def extract_entry(
        request: Request,
        evidence_id: str,
        inode: int = Form(...),
        case_id: str = Form(...),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            if record.extension == ".ad1" or not record.layout.filesystem:
                raise DFIRError(
                    "TSK inode extraction is not available for AD1 logical evidence; "
                    "use the indexed entry extract action",
                    code="ad1_tsk_unsupported",
                )
            exposure = services.evidence.ensure_image(record)
            result = services.filesystem.extract(
                exposure,
                record.evidence_id,
                inode=inode,
                case_id=case_id,
                offset_sectors=record.layout.offset_sectors,
            )
        except USER_ERRORS as exc:
            logger.warning("extraction rejected: %s", exc)
            return render(
                request,
                "partials/extract.html",
                {"result": None, "error": str(exc)},
            )
        return render(
            request,
            "partials/extract.html",
            {"result": result, "error": None},
        )

    @app.get(
        "/evidence/{evidence_id}/index/status", response_class=HTMLResponse
    )
    def index_status_partial(
        request: Request, evidence_id: str
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/index_status.html",
            {"status": status, "error": None, "auto_index": settings.auto_index},
        )

    @app.post(
        "/evidence/{evidence_id}/index", response_class=HTMLResponse
    )
    def start_index(
        request: Request,
        evidence_id: str,
        rebuild: bool = Form(False),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/error.html",
                {"error": str(exc)},
                status_code=404,
            )
        error: str | None = None
        try:
            result = services.indexer.start_scan(
                evidence_id, rebuild=rebuild
            )
            status = result.status
        except USER_ERRORS as exc:
            logger.warning("index start rejected: %s", exc)
            status = index_status(record)
            error = str(exc)
        if request.headers.get("hx-request") != "true":
            return RedirectResponse(
                url=f"/evidence/{evidence_id}", status_code=303
            )
        return render(
            request,
            "partials/index_status.html",
            {"status": status, "error": error, "auto_index": settings.auto_index},
        )

    @app.get(
        "/evidence/{evidence_id}/entries", response_class=HTMLResponse
    )
    def all_entries(
        request: Request,
        evidence_id: str,
        path: str = "",
        page: int = 1,
        page_size: int | None = None,
        sort: str = "path",
        sort_dir: str = "asc",
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return index_required(
                    request,
                    status,
                    "The recursive file table requires a ready filesystem index.",
                )
            result = services.indexer.list_all_under(
                record,
                path,
                page=page,
                page_size=page_size,
                sort=sort,
                sort_dir=sort_dir,
            )
            _paginate(result, evidence_id, "entries", {"path": path})
            return render(
                request,
                "partials/entries_table.html",
                {
                    "result": result,
                    "evidence_id": evidence_id,
                    "status": status,
                    "title": (
                        f"Tất cả mục trong /{path}" if path else "Tất cả mục"
                    ),
                    "mode": "all",
                    "error": None,
                },
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )

    @app.get(
        "/evidence/{evidence_id}/deleted", response_class=HTMLResponse
    )
    def deleted_entries(
        request: Request,
        evidence_id: str,
        include_directories: bool = False,
        extension: str | None = None,
        q: str | None = None,
        page: int = 1,
        page_size: int | None = None,
        sort: str = "path",
        sort_dir: str = "asc",
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return index_required(
                    request,
                    status,
                    "The Deleted Files view requires a ready filesystem index.",
                )
            form = {
                "include_directories": include_directories,
                "extension": extension or "",
                "q": q or "",
                "sort": sort,
                "sort_dir": sort_dir,
            }
            error = None
            result = None
            try:
                query = DeletedFilesQuery.create(
                    include_directories=include_directories,
                    extension=extension,
                    search=q,
                    page=page,
                    page_size=page_size,
                    sort=sort,
                    sort_dir=sort_dir,
                    default_page_size=settings.index_page_size_default,
                    max_page_size=settings.index_page_size_max,
                )
                result = services.indexer.list_deleted(record, query)
                _paginate(
                    result,
                    evidence_id,
                    "deleted",
                    {
                        "include_directories": include_directories,
                        "extension": extension or "",
                        "q": q or "",
                    },
                )
            except USER_ERRORS as exc:
                error = str(exc)
            return render(
                request,
                "partials/deleted.html",
                {
                    "result": result,
                    "error": error,
                    "status": status,
                    "evidence_id": evidence_id,
                    "form": form,
                    "mode": "deleted",
                },
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )

    @app.get(
        "/evidence/{evidence_id}/search", response_class=HTMLResponse
    )
    def search_entries(
        request: Request,
        evidence_id: str,
        q: str = "",
        exact: bool = False,
        extension: str | None = None,
        deleted_only: bool = False,
        allocated_only: bool = False,
        entry_type: str | None = None,
        page: int = 1,
        page_size: int | None = None,
        sort: str = "path",
        sort_dir: str = "asc",
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return index_required(
                    request,
                    status,
                    "Search requires a ready filesystem index.",
                )
            form = {
                "q": q,
                "exact": exact,
                "extension": extension or "",
                "deleted_only": deleted_only,
                "allocated_only": allocated_only,
                "entry_type": entry_type or "",
                "sort": sort,
                "sort_dir": sort_dir,
            }
            error = None
            result = None
            if q.strip():
                try:
                    query = FileSearchQuery.create(
                        query=q,
                        exact=exact,
                        extension=extension,
                        deleted_only=deleted_only,
                        allocated_only=allocated_only,
                        entry_type=entry_type,
                        page=page,
                        page_size=page_size,
                        sort=sort,
                        sort_dir=sort_dir,
                        default_page_size=settings.index_page_size_default,
                        max_page_size=settings.index_page_size_max,
                    )
                    result = services.indexer.search(record, query)
                    _paginate(
                        result,
                        evidence_id,
                        "search",
                        {
                            "q": q,
                            "exact": exact,
                            "extension": extension or "",
                            "deleted_only": deleted_only,
                            "allocated_only": allocated_only,
                            "entry_type": entry_type or "",
                        },
                    )
                except USER_ERRORS as exc:
                    error = str(exc)
            return render(
                request,
                "partials/search.html",
                {
                    "result": result,
                    "error": error,
                    "status": status,
                    "evidence_id": evidence_id,
                    "form": form,
                    "mode": "search",
                },
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )

    # ------------------------------------------------------------------
    # Filesystem tree (explorer-style, lazy loaded from the SQLite index)
    # ------------------------------------------------------------------

    def tree_available(
        request: Request, record: EvidenceRecord
    ) -> tuple[IndexStatus, HTMLResponse | None]:
        status = index_status(record)
        if services.indexer.is_queryable(status):
            return status, None
        return status, render(
            request,
            "partials/tree_unavailable.html",
            {"status": status},
        )

    @app.get("/evidence/{evidence_id}/tree", response_class=HTMLResponse)
    def tree_view(
        request: Request,
        evidence_id: str,
        entry_id: int | None = None,
        include_deleted: bool = True,
        directories_only: bool = False,
        path: str | None = None,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/error.html",
                {"error": str(exc)},
                status_code=404,
            )
        status = index_status(record)
        if not services.indexer.is_queryable(status):
            return render(
                request, "partials/tree_unavailable.html", {"status": status}
            )
        selected: dict[str, Any] | None = None
        if entry_id:
            try:
                entry = services.indexer.tree_entry(record, entry_id)
                selected = entry.to_tree_node().to_dict()
            except USER_ERRORS as exc:
                selected = {"error": str(exc)}
        elif path:
            try:
                resolved = services.indexer.resolve_entry_path(record, path)
                selected = resolved.to_tree_node().to_dict()
            except USER_ERRORS as exc:
                selected = {"error": str(exc)}
        return render(
            request,
            "partials/tree_explorer.html",
            {
                "record": record,
                "status": status,
                "auto_index": settings.auto_index,
                "include_deleted": include_deleted,
                "directories_only": directories_only,
                "selected": selected,
            },
        )

    @app.get("/evidence/{evidence_id}/tree/children")
    def tree_children(
        request: Request,
        evidence_id: str,
        parent_id: str = "0",
        include_deleted: bool = True,
        directories_only: bool = False,
        page: int = 1,
        page_size: int | None = None,
        sort: str = "path",
        sort_dir: str = "asc",
        filter: str | None = None,
    ) -> JSONResponse:
        try:
            record = get_record(evidence_id)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=404
            )
        status = index_status(record)
        if not services.indexer.is_queryable(status):
            return JSONResponse(
                {
                    "ok": False,
                    "error": _not_ready_payload(status),
                },
                status_code=409,
            )
        try:
            result = services.indexer.tree_page(
                record,
                parent_id,
                include_deleted=include_deleted,
                directories_only=directories_only,
                filter_text=filter,
                page=page,
                page_size=page_size,
                sort=sort,
                sort_dir=sort_dir,
            )
            payload = result.to_dict()
            entry_ids = [child["entry_id"] for child in payload["children"]]
            try:
                latest = services.triage.latest_for_entries(
                    record.evidence_id, entry_ids
                )
            except Exception:  # noqa: BLE001 - badge enrichment is optional
                latest = {}
            for child in payload["children"]:
                info = latest.get(child["entry_id"])
                if info:
                    child["triage"] = info
            payload["ok"] = True
            return JSONResponse(payload)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    @app.get("/evidence/{evidence_id}/tree/path")
    def tree_path_lookup(
        evidence_id: str,
        path: str = Query("/", max_length=4096),
        complete: bool = True,
        include_deleted: bool = True,
        directories_only: bool = False,
    ) -> JSONResponse:
        try:
            record = get_record(evidence_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=404)
        status = index_status(record)
        if not services.indexer.is_queryable(status):
            return JSONResponse({"ok": False, "error": _not_ready_payload(status)}, status_code=409)
        try:
            result = services.indexer.tree_path(
                record, path, complete=complete,
                include_deleted=include_deleted, directories_only=directories_only,
            )
            return JSONResponse({**result, "ok": True})
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)

    @app.get("/evidence/{evidence_id}/tree/reveal")
    def tree_reveal(
        request: Request, evidence_id: str, entry_id: str
    ) -> JSONResponse:
        try:
            record = get_record(evidence_id)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=404
            )
        status = index_status(record)
        if not services.indexer.is_queryable(status):
            return JSONResponse(
                {"ok": False, "error": _not_ready_payload(status)},
                status_code=409,
            )
        try:
            payload = services.indexer.tree_reveal(record, entry_id)
            payload["ok"] = True
            return JSONResponse(payload)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    # ------------------------------------------------------------------
    # read-only file content preview
    # ------------------------------------------------------------------

    def _registry_link(record, entry) -> dict[str, Any] | None:
        """Describe registry-hive actions for one entry without parsing it."""
        if entry is None or entry.entry_type != "file":
            return None
        candidate = None
        try:
            candidate = classify_hive_entry(entry, evidence_id=record.evidence_id)
        except Exception:  # noqa: BLE001 - classification is best effort
            candidate = None
        indexed = None
        try:
            indexed = services.registry_browser.store.find_hive_by_entry(
                record.evidence_id, entry.id
            )
        except Exception:  # noqa: BLE001 - registry index is optional
            indexed = None
        if candidate is None and indexed is None:
            return None
        hive_type = (
            indexed.hive_type
            if indexed is not None
            else (candidate.hive_type if candidate else "other")
        )
        state = indexed.state if indexed is not None else None
        return {
            "is_hive": True,
            "hive_id": indexed.hive_id if indexed is not None else None,
            "hive_type": hive_type,
            "state": state,
            "openable": state in {"ready", "partial"},
            "key_count": indexed.key_count if indexed is not None else None,
            "value_count": indexed.value_count if indexed is not None else None,
            "sensitive": bool(
                indexed.sensitive if indexed is not None else candidate.sensitive
            ),
            "evidence_id": record.evidence_id,
            "entry_id": entry.id,
        }

    def _recycle_directory_hints(record, page_result) -> dict[int, dict[str, Any]]:
        """Deletion times for the $I/$R rows of one directory listing."""
        try:
            entries = [
                services.indexer.tree_entry(record, child.entry_id)
                for child in (page_result.children or [])
            ]
            return services.recycle_bin.directory_hints(record, entries)
        except Exception:  # noqa: BLE001 - a listing must never fail on this
            return {}

    def _recycle_metadata(record, entry) -> dict[str, Any] | None:
        if entry is None or entry.entry_type != "file":
            return None
        try:
            from ..core.recycle import classify as classify_recycle

            if classify_recycle(entry) is None:
                return None
            return services.recycle_bin.metadata(record, entry.id).to_dict()
        except USER_ERRORS as exc:
            return {
                "is_recycle_entry": True,
                "state": "error",
                "warnings": [str(exc)],
            }
        except Exception:  # noqa: BLE001 - the panel must never break Browse
            return None

    def _preview_payload(
        record, entry_id: str, mode: str, offset: int, limit: int | None
    ) -> dict[str, Any]:
        result = services.preview.preview(
            record, entry_id, mode=mode, offset=offset, limit=limit
        )
        return result.to_dict()

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/log", response_class=HTMLResponse)
    def entry_log_page(request: Request, evidence_id: str, entry_id: int) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            entry = services.preview.resolve_entry(record, entry_id)
            return render(request, "log_reader.html", {
                "evidence_id": evidence_id, "entry_id": entry_id, "title": entry.full_path,
            })
        except (ValueError, *USER_ERRORS) as exc:
            return HTMLResponse(f"Log unavailable: {escape(str(exc))}", status_code=400)

    @app.get("/api/evidence/{evidence_id}/entries/{entry_id}/log")
    def entry_log_json(evidence_id: str, entry_id: int, start_line: int = 1,
                       limit: int = 200, query: str = "") -> JSONResponse:
        from ..core.log_reader import read_log
        try:
            record = get_record(evidence_id)
            path, entry = services.preview.log_path(record, entry_id)
            return JSONResponse({"ok": True, "title": entry.full_path,
                                 **read_log(path, start_line=start_line, limit=limit, query=query)},
                                headers={"Cache-Control": "no-store"})
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/preview")
    def entry_preview_json(
        evidence_id: str,
        entry_id: str,
        offset: int = 0,
        limit: int | None = None,
        mode: str = "auto",
    ) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            payload = _preview_payload(record, entry_id, mode, offset, limit)
        except USER_ERRORS as exc:
            code = getattr(exc, "code", "")
            not_found = code.endswith("not_found") or code.endswith("not_found_error")
            status_code = 404 if not_found else 400
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)},
                status_code=status_code,
            )
        payload["ok"] = True
        return JSONResponse(payload)

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/packets")
    def entry_pcap_packets(
        evidence_id: str, entry_id: str, cursor: int = 0, limit: int = 100,
        protocol: str = "", address: str = "", port: int | None = None,
        query: str = "",
    ) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            payload = services.preview.pcap_page(
                record, entry_id, cursor=cursor, limit=limit,
                protocol=protocol, address=address, port=port, query=query,
            )
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/packets/{number}")
    def entry_packet_detail(evidence_id: str, entry_id: str, number: int) -> JSONResponse:
        from ..core.pcap_detail import packet_detail

        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
            payload = services.pcap.packet_detail(path, number)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/streams/{number}")
    def entry_follow_stream(evidence_id: str, entry_id: str, number: int) -> JSONResponse:
        from ..core.pcap_detail import follow_tcp_stream

        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
            payload = services.pcap.follow_stream(path, number)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/files")
    def entry_http_files(evidence_id: str, entry_id: str) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
            return _pcap_http_files(path, services.pcap)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/files/{object_id}")
    def entry_http_file(evidence_id: str, entry_id: str, object_id: int,
                        mode: str = "preview") -> Response:
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
            return _pcap_http_file(path, object_id, mode, services.pcap)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.post("/evidence/{evidence_id}/entries/{entry_id}/pcap/export")
    def entry_export_http_files(request: Request, evidence_id: str, entry_id: str,
                                csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
            exports = services.policy.case_exports_dir(record.case_id)
            token = _pcap_export_token(f"{evidence_id}_{entry_id}")
            return _pcap_export(path, exports / "pcap" / token, exports, services.pcap)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/hosts")
    def entry_pcap_hosts(evidence_id: str, entry_id: str, query: str | None = None,
                         page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_inventory(path, "hosts", services.pcap,
                               {"query": query, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/flows")
    def entry_pcap_flows(evidence_id: str, entry_id: str, query: str | None = None,
                         protocol: str | None = None, address: str | None = None,
                         port: int | None = None, page: int = 1,
                         page_size: int = 100) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_inventory(path, "flows", services.pcap, {
            "query": query, "protocol": protocol, "address": address, "port": port,
            "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/dns")
    def entry_pcap_dns(evidence_id: str, entry_id: str, qname: str | None = None,
                       qtype: int | None = None, response: bool | None = None,
                       transport: str | None = None, page: int = 1,
                       page_size: int = 100) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_inventory(path, "dns", services.pcap, {
            "qname": qname, "qtype": qtype, "response": response,
            "transport": transport, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/tls")
    def entry_pcap_tls(evidence_id: str, entry_id: str, sni: str | None = None,
                       page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_inventory(path, "tls", services.pcap,
                               {"sni": sni, "page": page, "page_size": page_size})

    def _entry_capture_path(evidence_id: str, entry_id: str) -> Path:
        record = get_record(evidence_id)
        path, _ = services.preview.pcap_path(record, entry_id)
        return path

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts")
    def entry_pcap_artifacts(evidence_id: str, entry_id: str) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_artifact_listing(path, "artifact_summary", services.pcap, {})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts/files")
    def entry_pcap_artifacts_files(evidence_id: str, entry_id: str, kind: str = "file",
                                   query: str | None = None, page: int = 1,
                                   page_size: int = 100) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_artifact_listing(path, "files", services.pcap, {
            "kind": kind, "query": query, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts/messages")
    def entry_pcap_artifacts_messages(evidence_id: str, entry_id: str,
                                      query: str | None = None, protocol: str | None = None,
                                      page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_artifact_listing(path, "messages", services.pcap, {
            "query": query, "protocol": protocol, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts/credentials")
    def entry_pcap_artifacts_credentials(evidence_id: str, entry_id: str,
                                         protocol: str | None = None, page: int = 1,
                                         page_size: int = 100) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_artifact_listing(path, "credentials", services.pcap, {
            "protocol": protocol, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts/credentials/{ordinal}")
    def entry_pcap_reveal_credential(request: Request, evidence_id: str, entry_id: str,
                                     ordinal: int, confirm: int = 0) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_reveal_credential(
            request, path, ordinal, services.pcap, confirm=bool(confirm),
            audit=getattr(services, "audit", None), evidence_id=evidence_id,
        )

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts/parameters")
    def entry_pcap_artifacts_parameters(evidence_id: str, entry_id: str,
                                        source: str | None = None, query: str | None = None,
                                        page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_artifact_listing(path, "parameters", services.pcap, {
            "source": source, "query": query, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/artifacts/keywords")
    def entry_pcap_artifacts_keywords(evidence_id: str, entry_id: str, query: str,
                                      page: int = 1, page_size: int = 100) -> JSONResponse:
        try:
            path = _entry_capture_path(evidence_id, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse({"ok": False, "error": _error_payload(exc)}, status_code=400)
        return _pcap_artifact_listing(path, "keywords", services.pcap, {
            "query": query, "page": page, "page_size": page_size})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/analyze", response_class=HTMLResponse)
    def analyze_evidence_capture(request: Request, evidence_id: str, entry_id: str) -> Response:
        try:
            record = get_record(evidence_id)
            path, entry = services.preview.pcap_path(record, entry_id)
        except USER_ERRORS as exc:
            return HTMLResponse(f"Capture analysis unavailable: {escape(str(exc))}", status_code=400)
        base = f"/evidence/{evidence_id}/entries/{entry_id}"
        return render(request, "pcap_analysis.html", {
            "filename": entry.basename, "file_size": path.stat().st_size,
            "back_url": f"/evidence/{evidence_id}", "download_url": base + "/download",
            "summary_url": base + "/pcap/analysis/summary",
            "packets_url": base + "/pcap/packets",
            "files_url": base + "/pcap/files",
            "export_url": base + "/pcap/export",
            "hosts_url": base + "/pcap/hosts",
            "flows_url": base + "/pcap/flows",
            "dns_url": base + "/pcap/dns",
            "tls_url": base + "/pcap/tls",
            "artifacts_base": base + "/pcap/artifacts",
        })

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/pcap/analysis/summary")
    def evidence_capture_summary(evidence_id: str, entry_id: str) -> JSONResponse:
        from ..core.pcap import analyze_capture

        try:
            record = get_record(evidence_id)
            path, _ = services.preview.pcap_path(record, entry_id)
            payload = services.pcap.summary(path)
        except (ValueError, *USER_ERRORS) as exc:
            return JSONResponse({"ok": False, "error": str(exc)}, status_code=400)
        return JSONResponse({"ok": True, **payload})

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/download")
    def entry_download(evidence_id: str, entry_id: str) -> Response:
        try:
            record = get_record(evidence_id)
            path, name, size = services.preview.download_copy(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        safe = (
            "".join(
                char
                for char in name.replace("\\", "_").replace("/", "_")
                if char.isprintable() and char not in {'"', "\r", "\n"}
            ).strip()
            or "evidence.bin"
        )
        return FileResponse(
            path=str(path),
            media_type="application/octet-stream",
            filename=safe,
            headers={
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
                "Content-Length": str(size),
            },
        )

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/sqlite")
    def entry_sqlite_rows(
        evidence_id: str,
        entry_id: str,
        table: str,
        offset: int = 0,
        limit: int | None = None,
    ) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            payload = services.preview.sqlite_rows(
                record, entry_id, table, offset=offset, limit=limit
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        payload["ok"] = True
        return JSONResponse(payload)

    @app.get(
        "/evidence/{evidence_id}/entries/{entry_id}/sqlite/panel",
        response_class=HTMLResponse,
    )
    def entry_sqlite_panel(
        request: Request,
        evidence_id: str,
        entry_id: str,
        table: str,
        offset: int = 0,
        limit: int | None = None,
    ) -> HTMLResponse:
        context: dict[str, Any] = {
            "evidence_id": evidence_id,
            "entry_id": entry_id,
            "table": table,
            "rows": None,
            "error": None,
        }
        try:
            get_record(evidence_id)
            context["rows"] = services.preview.sqlite_rows(
                record=get_record(evidence_id),
                entry_id=entry_id,
                table=table,
                offset=offset,
                limit=limit,
            )
        except USER_ERRORS as exc:
            context["error"] = str(exc)
        return render(request, "partials/preview_sqlite_rows.html", context)

    @app.get("/evidence/{evidence_id}/entries/{entry_id}/image")
    def entry_preview_image(
        evidence_id: str, entry_id: str
    ) -> Response:
        try:
            record = get_record(evidence_id)
            info, data = services.preview.image_bytes(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        filename = str(info.get("format") or "image")
        return Response(
            content=data,
            media_type=info["media_type"],
            headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Cache-Control": "no-store",
                "Content-Disposition": f'inline; filename="evidence-image.{filename}"',
            },
        )

    @app.get(
        "/evidence/{evidence_id}/entries/{entry_id}/preview/panel",
        response_class=HTMLResponse,
    )
    def entry_preview_panel(
        request: Request,
        evidence_id: str,
        entry_id: str,
        offset: int = 0,
        limit: int | None = None,
        mode: str = "auto",
    ) -> HTMLResponse:
        context: dict[str, Any] = {
            "evidence_id": evidence_id,
            "entry_id": entry_id,
            "render_offset": offset,
            "render_limit": limit,
            "mode": mode,
            "preview": None,
            "error": None,
            "error_code": None,
        }
        try:
            record = get_record(evidence_id)
            payload = _preview_payload(record, entry_id, mode, offset, limit)
            context["preview"] = payload
            context["entry"] = services.indexer.tree_entry(record, entry_id)
            context["registry"] = _registry_link(record, context["entry"])
        except USER_ERRORS as exc:
            context["error"] = str(exc)
            context["error_code"] = getattr(exc, "code", "preview_error")
        return render(request, "partials/preview_panel.html", context)

    @app.get(
        "/evidence/{evidence_id}/entry/{entry_id}", response_class=HTMLResponse
    )
    def tree_entry_panel(
        request: Request,
        evidence_id: str,
        entry_id: str,
        include_deleted: bool = True,
        directories_only: bool = False,
        page: int = 1,
        page_size: int | None = None,
        sort: str = "path",
        sort_dir: str = "asc",
        filter: str | None = None,
        reveal: int = 0,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return render(
                    request,
                    "partials/tree_unavailable.html",
                    {"status": status},
                )
            if entry_id == "0":
                root_page = services.indexer.tree_page(
                    record,
                    0,
                    include_deleted=include_deleted,
                    directories_only=directories_only,
                    filter_text=filter,
                    page=page,
                    page_size=page_size,
                    sort=sort,
                    sort_dir=sort_dir,
                )
                _attach_tree_urls(
                    root_page,
                    evidence_id,
                    0,
                    include_deleted=include_deleted,
                    directories_only=directories_only,
                    filter_text=filter,
                )
                volume_name = record.layout.details.get(
                    "volume_name"
                ) or record.filename
                return render(
                    request,
                    "partials/tree_directory.html",
                    {
                        "entry": {
                            "entry_id": 0,
                            "name": volume_name,
                            "path": "/",
                            "type": "directory",
                            "allocated": True,
                            "deleted": False,
                            "mft": record.layout.details.get("root_inode")
                            or root_inode_for_layout(record.layout),
                            "filesystem": record.layout.filesystem,
                            "scope": record.layout.scope,
                            "root_inode": root_inode_for_layout(record.layout),
                        },
                        "page": root_page,
                        "reveal": bool(reveal),
                        "is_root": True,
                    },
                )
            entry = services.indexer.tree_entry(record, entry_id)
            if entry.entry_type == "directory":
                page_result = services.indexer.tree_page(
                    record,
                    entry.id,
                    include_deleted=include_deleted,
                    directories_only=directories_only,
                    filter_text=filter,
                    page=page,
                    page_size=page_size,
                    sort=sort,
                    sort_dir=sort_dir,
                )
                _attach_tree_urls(
                    page_result,
                    evidence_id,
                    entry.id,
                    include_deleted=include_deleted,
                    directories_only=directories_only,
                    filter_text=filter,
                )
                recycle_hints = _recycle_directory_hints(record, page_result)
                return render(
                    request,
                    "partials/tree_directory.html",
                    {
                        "entry": entry.to_tree_node().to_dict(),
                        "page": page_result,
                        "reveal": bool(reveal),
                        "recycle_hints": recycle_hints,
                    },
                )
            metadata = None
            metadata_error = None
            if entry.backend_type != "ad1":
                try:
                    exposure = services.evidence.ensure_image(record)
                    metadata = services.filesystem.stat(
                        exposure,
                        record.evidence_id,
                        inode=entry.inode,
                        offset_sectors=record.layout.offset_sectors,
                    )
                except USER_ERRORS as exc:
                    metadata_error = str(exc)
            latest_triage = None
            try:
                latest_triage = services.triage.latest_for_entry(
                    record.evidence_id, entry.id
                )
            except Exception:  # noqa: BLE001 - triage badge is optional
                latest_triage = None
            context = {
                "record": record,
                "entry": entry.to_dict(),
                "reveal": bool(reveal),
                "metadata": metadata,
                "metadata_error": metadata_error,
                "latest_triage": latest_triage,
                "registry_link": _registry_link(record, entry),
                "recycle_meta": _recycle_metadata(record, entry),
                "preview_default_limit": services.settings.preview_default_limit,
                "related": (services.investigation.related(record.evidence_id, entry.id)
                            if getattr(services, "investigation", None) else {"items": [], "sources": {}}),
            }
            try:
                context.update(_vt_context(record, entry))
            except USER_ERRORS:
                pass
            return render(request, "partials/tree_file.html", context)
        except EntryNotFoundError as exc:
            return render(
                request,
                "partials/tree_entry_error.html",
                {"error": str(exc)},
                status_code=404,
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/tree_entry_error.html",
                {"error": str(exc)},
                status_code=400,
            )

    # ------------------------------------------------------------------
    # ShellBags explorer
    # ------------------------------------------------------------------
    def _shellbag_context(request: Request, evidence_id: str) -> dict[str, Any]:
        record = get_record(evidence_id)
        state = services.shellbags.state(evidence_id)
        if (
            state["state"] == "not_indexed"
            and getattr(services.settings, "shellbag_auto_index", True)
        ):
            try:
                services.shellbags.start(record)
            except USER_ERRORS as exc:
                logger.warning("shellbags auto index failed: %s", exc)
            state = services.shellbags.state(evidence_id)
        return {"record": record, "state": state}

    @app.get("/evidence/{evidence_id}/shellbags", response_class=HTMLResponse)
    def shellbags_tab(request: Request, evidence_id: str) -> HTMLResponse:
        try:
            context = _shellbag_context(request, evidence_id)
            context["devices"] = services.shellbags.devices(evidence_id)
            context["hives"] = services.shellbags.hives(evidence_id)
            context["tree"] = services.shellbags.tree(
                evidence_id, parent_id=None
            )
        except USER_ERRORS as exc:
            return render(request, "partials/error.html", {"error": str(exc)})
        return render(request, "partials/shellbags.html", context)

    @app.post(
        "/evidence/{evidence_id}/shellbags/index", response_class=HTMLResponse
    )
    def shellbags_index(
        request: Request,
        evidence_id: str,
        rebuild: str = Form("0"),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            services.shellbags.start(
                record, rebuild=str(rebuild).lower() in {"1", "true", "on"}
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/shellbags_status.html",
                {"state": services.shellbags.state(evidence_id), "error": str(exc)},
            )
        return render(
            request,
            "partials/shellbags_status.html",
            {"state": services.shellbags.state(evidence_id), "error": None},
        )

    @app.get(
        "/evidence/{evidence_id}/shellbags/status", response_class=HTMLResponse
    )
    def shellbags_status(request: Request, evidence_id: str) -> HTMLResponse:
        try:
            state = services.shellbags.state(evidence_id)
        except USER_ERRORS as exc:
            state = {"state": "failed", "errors": [str(exc)]}
        return render(
            request, "partials/shellbags_status.html", {"state": state}
        )

    @app.get(
        "/evidence/{evidence_id}/shellbags/tree", response_class=HTMLResponse
    )
    def shellbags_tree(
        request: Request,
        evidence_id: str,
        parent_id: int | None = None,
        hive_id: str | None = None,
        page: int = 1,
    ) -> HTMLResponse:
        try:
            tree = services.shellbags.tree(
                evidence_id, parent_id=parent_id, hive_id=hive_id, page=page
            )
            devices = services.shellbags.devices(evidence_id)
        except USER_ERRORS as exc:
            return render(request, "partials/error.html", {"error": str(exc)})
        return render(
            request,
            "partials/shellbags_tree.html",
            {"tree": tree, "devices": devices, "evidence_id": evidence_id},
        )

    @app.get(
        "/evidence/{evidence_id}/shellbags/search", response_class=HTMLResponse
    )
    def shellbags_search(
        request: Request,
        evidence_id: str,
        q: str | None = None,
        kind: str | None = None,
        user_sid: str | None = None,
        device_id: int | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        page: int = 1,
    ) -> HTMLResponse:
        form = {
            "q": q or "",
            "kind": kind or "",
            "user_sid": user_sid or "",
            "device_id": device_id or "",
            "time_from": time_from or "",
            "time_to": time_to or "",
        }
        result = None
        error = None
        try:
            result = services.shellbags.search(
                evidence_id,
                query=q or None,
                kind=kind or None,
                user_sid=user_sid or None,
                device_id=device_id,
                time_from=time_from or None,
                time_to=time_to or None,
                page=page,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/shellbags_search.html",
            {
                "result": result,
                "error": error,
                "form": form,
                "evidence_id": evidence_id,
            },
        )

    @app.get(
        "/evidence/{evidence_id}/shellbags/devices", response_class=HTMLResponse
    )
    def shellbags_devices(request: Request, evidence_id: str) -> HTMLResponse:
        try:
            devices = services.shellbags.devices(evidence_id)
        except USER_ERRORS as exc:
            return render(request, "partials/error.html", {"error": str(exc)})
        return render(
            request,
            "partials/shellbags_devices.html",
            {"devices": devices, "evidence_id": evidence_id},
        )

    @app.get("/shellbags/nodes/{node_id}", response_class=HTMLResponse)
    def shellbag_node_detail(request: Request, node_id: int) -> HTMLResponse:
        try:
            node = services.shellbags.node(node_id)
        except USER_ERRORS as exc:
            return render(
                request, "partials/shellbags_detail_error.html", {"error": str(exc)}
            )
        return render(
            request, "partials/shellbags_detail.html", {"node": node}
        )

    @app.get(
        "/evidence/{evidence_id}/shellbags/export", response_class=Response
    )
    def shellbags_export(
        evidence_id: str,
        format: str = "json",
        q: str | None = None,
        kind: str | None = None,
        user_sid: str | None = None,
        device_id: int | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
    ) -> Response:
        try:
            get_record(evidence_id)
            media_type, filename, body = services.shellbags.export(
                evidence_id,
                fmt=format,
                query=q or None,
                kind=kind or None,
                user_sid=user_sid or None,
                device_id=device_id,
                time_from=time_from or None,
                time_to=time_to or None,
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        return Response(
            content=body,
            media_type=media_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )

    @app.get("/evidence/{evidence_id}/shellbags/api/tree")
    def shellbags_api_tree(
        evidence_id: str,
        parent_id: int | None = None,
        hive_id: str | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> JSONResponse:
        try:
            get_record(evidence_id)
            return JSONResponse(
                services.shellbags.tree(
                    evidence_id,
                    parent_id=parent_id,
                    hive_id=hive_id,
                    page=page,
                    page_size=page_size,
                )
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    @app.get("/evidence/{evidence_id}/shellbags/api/devices")
    def shellbags_api_devices(evidence_id: str) -> JSONResponse:
        try:
            get_record(evidence_id)
            return JSONResponse(services.shellbags.devices(evidence_id))
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    @app.get("/evidence/{evidence_id}/shellbags/api/search")
    def shellbags_api_search(
        evidence_id: str,
        q: str | None = None,
        kind: str | None = None,
        user_sid: str | None = None,
        device_id: int | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> JSONResponse:
        try:
            get_record(evidence_id)
            return JSONResponse(
                services.shellbags.search(
                    evidence_id,
                    query=q or None,
                    kind=kind or None,
                    user_sid=user_sid or None,
                    device_id=device_id,
                    time_from=time_from or None,
                    time_to=time_to or None,
                    page=page,
                    page_size=page_size,
                )
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    @app.get("/shellbags/api/nodes/{node_id}")
    def shellbags_api_node(node_id: int) -> JSONResponse:
        try:
            payload = services.shellbags.node(node_id)
            payload["ok"] = True
            return JSONResponse(payload)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=404
            )

    @app.get(
        "/evidence/{evidence_id}/recycle/{entry_id}", response_class=HTMLResponse
    )
    def recycle_metadata_panel(
        request: Request, evidence_id: str, entry_id: str
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            result = services.recycle_bin.metadata(record, entry_id)
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/recycle_panel.html",
                {"recycle": None, "error": str(exc)},
            )
        return render(
            request,
            "partials/recycle_panel.html",
            {"recycle": result.to_dict(), "error": None},
        )

    @app.get("/evidence/{evidence_id}/recycle/{entry_id}/json")
    def recycle_metadata_json(evidence_id: str, entry_id: str) -> JSONResponse:
        try:
            record = get_record(evidence_id)
            result = services.recycle_bin.metadata(record, entry_id)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        data = result.to_dict()
        data["ok"] = True
        return JSONResponse(data)

    @app.get("/evidence/{evidence_id}/related/{entry_id}")
    def related_artifacts(evidence_id: str, entry_id: int, limit: int = 100):
        return services.investigation.related(evidence_id, entry_id, limit)

    @app.get("/evidence/{evidence_id}/timeline", response_class=HTMLResponse)
    def timeline_panel(request: Request, evidence_id: str, page: int = 1,
                       source: str | None = None, kind: str | None = None,
                       keyword: str | None = None, time_from: str | None = None,
                       time_to: str | None = None, path: str | None = None,
                       hash_value: str | None = None):
        status = services.investigation.status(evidence_id)
        result = services.investigation.query(evidence_id, page=page, source=source, kind=kind, keyword=keyword,
                                              time_from=time_from, time_to=time_to, path=path, hash_value=hash_value)
        return render(request, "partials/timeline.html", {"evidence_id": evidence_id, "status": status, "result": result,
                      "filters": {"source": source or "", "kind": kind or "", "keyword": keyword or ""}})

    @app.post("/evidence/{evidence_id}/timeline/index")
    def timeline_start(
        request: Request,
        evidence_id: str,
        rebuild: bool = Form(False),
        csrf_token: str | None = Form(None),
    ):
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            get_record(evidence_id)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=404
            )
        return services.investigation.start(evidence_id, rebuild)

    @app.get("/evidence/{evidence_id}/timeline/status")
    def timeline_status(evidence_id: str):
        return services.investigation.status(evidence_id)

    @app.get("/evidence/{evidence_id}/timeline/query")
    def timeline_query(evidence_id: str, time_from: str | None = None, time_to: str | None = None,
                       source: str | None = None, kind: str | None = None, keyword: str | None = None,
                       path: str | None = None, hash_value: str | None = None, page: int = 1,
                       page_size: int = 100, sort: str = "desc"):
        return services.investigation.query(evidence_id, time_from=time_from, time_to=time_to,
            source=source, kind=kind, keyword=keyword, path=path, hash_value=hash_value,
            page=page, page_size=page_size, sort=sort)

    @app.get("/evidence/{evidence_id}/timeline/event/{event_id}")
    def timeline_event(evidence_id: str, event_id: str):
        return services.investigation.event(evidence_id, event_id)

    @app.get("/registry/amcache/{hive_id}/{record_id}", response_class=HTMLResponse)
    def amcache_record_page(request: Request, hive_id: str, record_id: int):
        payload = services.registry_browser.amcache_record(hive_id, record_id)
        return render(request, "partials/amcache_record.html", {"record": payload})

    @app.post(
        "/evidence/{evidence_id}/entry/{entry_id}/extract",
        response_class=HTMLResponse,
    )
    def tree_entry_extract(
        request: Request,
        evidence_id: str,
        entry_id: str,
        case_id: str = Form(...),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            entry = services.indexer.tree_entry(record, entry_id)
            if entry.entry_type == "directory":
                raise DFIRError(
                    "refusing to extract a directory as a file",
                    code="directory_extraction",
                )
            if entry.inode is None and entry.backend_type != "ad1":
                raise DFIRError(
                    "this entry has no MFT/inode and cannot be extracted",
                    code="entry_without_inode",
                )
            result = services.filesystem.extract_entry(record, entry, case_id)
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/extract.html",
                {"result": None, "error": str(exc)},
            )
        return render(
            request,
            "partials/extract.html",
            {"result": result, "error": None},
        )

    # ------------------------------------------------------------------
    # static file triage (read-only extracted copy, background jobs)
    # ------------------------------------------------------------------

    def _triage_entry(record, entry_id: str):
        return services.indexer.tree_entry(record, int(entry_id))

    def _triage_render(
        request: Request,
        job_id: str,
        *,
        strings_page: int = 1,
        strings_page_size: int = 50,
        status_code: int = 200,
    ) -> HTMLResponse:
        result = services.triage.result(job_id)
        job = result["job"]
        entry = None
        try:
            record = services.evidence.get(job["evidence_id"])
            entry = services.indexer.tree_entry(
                record, job["entry_id"]
            ).to_dict()
        except USER_ERRORS:
            entry = None
        strings = None
        if job["status"] in ("complete", "partial"):
            try:
                strings = services.triage.strings(
                    job_id,
                    page=strings_page,
                    page_size=strings_page_size,
                )
            except USER_ERRORS:
                strings = None
        latest_triage = None
        summary_entry = entry
        summary_record = None
        if entry is not None:
            try:
                summary_record = services.evidence.get(job["evidence_id"])
                latest_triage = services.triage.latest_for_entry(
                    job["evidence_id"], job["entry_id"]
                )
            except USER_ERRORS:
                latest_triage = None
        return render(
            request,
            "partials/triage_job.html",
            {
                "job": job,
                "entry": entry,
                "result": result,
                "strings": strings,
                "latest_triage": latest_triage,
                "summary_entry": summary_entry,
                "summary_record": summary_record,
            },
            status_code=status_code,
        )

    @app.get(
        "/evidence/{evidence_id}/entries/{entry_id}/triage/panel",
        response_class=HTMLResponse,
    )
    def triage_panel(
        request: Request, evidence_id: str, entry_id: str
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return render(
                    request,
                    "partials/tree_unavailable.html",
                    {"status": status},
                )
            entry = services.indexer.tree_entry(record, int(entry_id))
            latest = services.triage.latest_for_entry(
                record.evidence_id, entry.id
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/tree_entry_error.html",
                {"error": str(exc)},
                status_code=400,
            )
        context = {
            "record": record,
            "entry": entry.to_dict(),
            "latest_triage": latest,
        }
        try:
            context.update(_vt_context(record, entry))
        except USER_ERRORS:
            pass
        return render(request, "partials/triage_panel.html", context)

    @app.post(
        "/evidence/{evidence_id}/entries/{entry_id}/triage",
        response_class=HTMLResponse,
    )
    def start_triage(
        request: Request,
        evidence_id: str,
        entry_id: str,
        case_id: str = Form("case01"),
        force: str = Form("0"),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            job = services.triage.start(
                record,
                int(entry_id),
                case_id=case_id,
                force=str(force).lower() in {"1", "true", "yes", "on"},
            )
        except USER_ERRORS as exc:
            logger.warning("triage start rejected: %s", exc)
            return render(
                request,
                "partials/triage_start_error.html",
                {"error": str(exc)},
                status_code=400,
            )
        if request.headers.get("hx-request") != "true":
            return RedirectResponse(
                url=f"/evidence/{evidence_id}?entry={job.entry_id}",
                status_code=303,
            )
        return _triage_render(request, job.job_id)

    @app.get("/triage/jobs/{job_id}", response_class=HTMLResponse)
    def triage_job(
        request: Request,
        job_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> HTMLResponse:
        try:
            return _triage_render(
                request,
                job_id,
                strings_page=page,
                strings_page_size=page_size,
            )
        except TriageNotFoundError as exc:
            return render(
                request,
                "partials/triage_job_missing.html",
                {"error": str(exc)},
                status_code=404,
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/triage_job_missing.html",
                {"error": str(exc)},
                status_code=400,
            )

    @app.get("/triage/jobs/{job_id}/results", response_class=HTMLResponse)
    def triage_results(
        request: Request,
        job_id: str,
        page: int = 1,
        page_size: int = 50,
    ) -> HTMLResponse:
        return triage_job(request, job_id, page, page_size)

    @app.get(
        "/triage/jobs/{job_id}/strings", response_class=HTMLResponse
    )
    def triage_strings(
        request: Request,
        job_id: str,
        page: int = 1,
        page_size: int = 50,
        encoding: str | None = None,
        q: str | None = None,
    ) -> HTMLResponse:
        try:
            strings = services.triage.strings(
                job_id,
                page=page,
                page_size=page_size,
                encoding=encoding or None,
                query=q,
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/triage_job_missing.html",
                {"error": str(exc)},
                status_code=400,
            )
        return render(
            request, "partials/triage_strings.html", {"strings": strings}
        )

    # ------------------------------------------------------------------
    # VirusTotal hash lookup (hash only; never uploads evidence)
    # ------------------------------------------------------------------

    def _vt_context(record, entry) -> dict[str, Any]:
        vt_hash = None
        try:
            vt_hash = services.virustotal.known_hash_for_entry(
                record.evidence_id, entry.id
            )
        except USER_ERRORS:
            vt_hash = None
        cached = None
        if vt_hash:
            try:
                cached = services.virustotal.cached_result(vt_hash)
            except USER_ERRORS:
                cached = None
        return {
            "record": record,
            "entry": entry.to_dict(),
            "vt_status": services.virustotal.status(),
            "vt_hash": vt_hash,
            "vt_result": cached,
            "vt_error": None,
        }

    @app.get("/settings/integrations", response_class=HTMLResponse)
    def integrations_page(request: Request) -> HTMLResponse:
        return render(
            request,
            "settings.html",
            {"vt_status": services.virustotal.status(), "notice": None},
        )

    @app.post(
        "/settings/integrations/virustotal", response_class=HTMLResponse
    )
    def save_virustotal_key(
        request: Request,
        api_key: str = Form(""),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        notice = "VirusTotal API key saved."
        status = None
        try:
            status = services.virustotal.save_key(api_key)
        except USER_ERRORS as exc:
            notice = f"Could not save the key: {exc}"
        return render(
            request,
            "partials/virustotal_settings.html",
            {
                "vt_status": status or services.virustotal.status(),
                "notice": notice,
            },
        )

    @app.post(
        "/settings/integrations/virustotal/remove",
        response_class=HTMLResponse,
    )
    def remove_virustotal_key(
        request: Request, csrf_token: str | None = Form(None)
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        notice = "Stored VirusTotal key removed."
        status = None
        try:
            status = services.virustotal.remove_key()
        except USER_ERRORS as exc:
            notice = f"Could not remove the key: {exc}"
        return render(
            request,
            "partials/virustotal_settings.html",
            {
                "vt_status": status or services.virustotal.status(),
                "notice": notice,
            },
        )

    @app.post(
        "/settings/integrations/virustotal/test",
        response_class=HTMLResponse,
    )
    def test_virustotal_key(
        request: Request,
        hash_value: str = Form(""),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            result = services.virustotal.lookup_hash(hash_value)
        except VirusTotalError as exc:
            return render(
                request,
                "partials/virustotal_error.html",
                {"vt_error": exc.to_dict()},
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/virustotal_error.html",
                {
                    "vt_error": {
                        "code": "virustotal_error",
                        "message": str(exc),
                        "details": {},
                    }
                },
            )
        return render(
            request,
            "partials/virustotal_report.html",
            {"vt_result": result},
        )

    def _vt_entry(evidence_id: str, entry_id: str):
        record = get_record(evidence_id)
        entry = services.indexer.tree_entry(record, int(entry_id))
        return record, entry

    @app.post(
        "/evidence/{evidence_id}/entries/{entry_id}/virustotal",
        response_class=HTMLResponse,
    )
    def virustotal_lookup(
        request: Request,
        evidence_id: str,
        entry_id: str,
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        return _run_virustotal_lookup(
            request, evidence_id, entry_id, csrf_token, force_refresh=False
        )

    @app.post(
        "/evidence/{evidence_id}/entries/{entry_id}/virustotal/refresh",
        response_class=HTMLResponse,
    )
    def virustotal_refresh(
        request: Request,
        evidence_id: str,
        entry_id: str,
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        return _run_virustotal_lookup(
            request, evidence_id, entry_id, csrf_token, force_refresh=True
        )

    @app.get(
        "/evidence/{evidence_id}/entries/{entry_id}/virustotal",
        response_class=HTMLResponse,
    )
    def virustotal_panel(
        request: Request, evidence_id: str, entry_id: str
    ) -> HTMLResponse:
        try:
            record, entry = _vt_entry(evidence_id, entry_id)
            if entry.entry_type != "file":
                raise DFIRError(
                    "VirusTotal lookup only applies to files",
                    code="virustotal_directory_rejected",
                )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/tree_entry_error.html",
                {"error": str(exc)},
                status_code=400,
            )
        return render(
            request, "partials/virustotal_panel.html", _vt_context(record, entry)
        )

    def _run_virustotal_lookup(
        request: Request,
        evidence_id: str,
        entry_id: str,
        csrf_token: str | None,
        *,
        force_refresh: bool,
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record, entry = _vt_entry(evidence_id, entry_id)
            result = services.virustotal.lookup_entry(
                record, entry.id, force_refresh=force_refresh
            )
        except VirusTotalError as exc:
            try:
                record, entry = _vt_entry(evidence_id, entry_id)
                context = _vt_context(record, entry)
            except USER_ERRORS:
                context = {
                    "record": None,
                    "entry": {"entry_id": int(entry_id) if entry_id.isdigit() else 0},
                    "vt_status": services.virustotal.status(),
                    "vt_hash": None,
                    "vt_result": None,
                }
            context["vt_error"] = exc.to_dict()
            return render(
                request, "partials/virustotal_panel.html", context
            )
        except USER_ERRORS as exc:
            try:
                record, entry = _vt_entry(evidence_id, entry_id)
                context = _vt_context(record, entry)
            except USER_ERRORS:
                context = {
                    "record": None,
                    "entry": {"entry_id": int(entry_id) if entry_id.isdigit() else 0},
                    "vt_status": services.virustotal.status(),
                    "vt_hash": None,
                    "vt_result": None,
                }
            context["vt_error"] = {
                "code": "virustotal_error",
                "message": str(exc),
                "details": {},
            }
            return render(
                request, "partials/virustotal_panel.html", context
            )
        record, entry = _vt_entry(evidence_id, entry_id)
        context = _vt_context(record, entry)
        context["vt_hash"] = result.get("hash")
        context["vt_result"] = result
        return render(
            request, "partials/virustotal_panel.html", context
        )

    # ------------------------------------------------------------------
    # registry hive browser and Amcache
    # ------------------------------------------------------------------

    def _registry_json_error(exc: Exception, status_code: int = 400) -> JSONResponse:
        payload = _error_payload(exc)
        return JSONResponse({"ok": False, "error": payload}, status_code=status_code)

    def _registry_hive(hive_id: str):
        return services.registry_browser.status(hive_id)

    @app.get(
        "/evidence/{evidence_id}/registry", response_class=HTMLResponse
    )
    def registry_tab(
        request: Request,
        evidence_id: str,
        include_deleted: bool = False,
        page: int = 1,
        highlight: int | None = None,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return render(
                    request,
                    "partials/index_required.html",
                    {
                        "status": status,
                        "message": "Registry hives require a ready filesystem index.",
                    },
                )
            result = services.registry_browser.list_hives(
                record, include_deleted=include_deleted, page=page
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/registry.html",
            {
                "record": record,
                "result": result,
                "include_deleted": include_deleted,
                "highlight": highlight,
            },
        )

    @app.post(
        "/evidence/{evidence_id}/registry/{entry_id}/index",
        response_class=HTMLResponse,
    )
    def registry_index_start(
        request: Request,
        evidence_id: str,
        entry_id: str,
        recover_with_logs: str = Form("0"),
        rebuild: str = Form("0"),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            result = services.registry_browser.start_index(
                record,
                int(entry_id),
                recover_with_logs=str(recover_with_logs).lower()
                in {"1", "true", "on"},
                rebuild=str(rebuild).lower() in {"1", "true", "on"},
            )
        except USER_ERRORS as exc:
            logger.warning("registry index start rejected: %s", exc)
            return render(
                request,
                "partials/registry_status.html",
                {
                    "hive": {
                        "hive_id": "",
                        "state": "failed",
                        "phase": "ready",
                        "error_message": str(exc),
                        "error_code": getattr(exc, "code", "registry_error"),
                    },
                    "start_error": str(exc),
                },
            )
        if request.headers.get("hx-request") != "true":
            return RedirectResponse(
                url=f"/evidence/{evidence_id}?tab=registry", status_code=303
            )
        return render(
            request,
            "partials/registry_status.html",
            {"hive": result["hive"], "started": result["started"], "cached": result["cached"]},
        )

    @app.get(
        "/registry/hives/{hive_id}/status", response_class=HTMLResponse
    )
    def registry_hive_status(request: Request, hive_id: str) -> HTMLResponse:
        try:
            hive = _registry_hive(hive_id)
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/registry_status.html",
                {"hive": None, "start_error": str(exc)},
                status_code=404,
            )
        return render(
            request,
            "partials/registry_status.html",
            {"hive": hive.to_dict()},
        )

    @app.get("/registry/hives/{hive_id}", response_class=HTMLResponse)
    def registry_hive_browser(
        request: Request, hive_id: str
    ) -> HTMLResponse:
        try:
            hive = _registry_hive(hive_id)
            if hive.state not in {"ready", "partial"}:
                return render(
                    request,
                    "partials/registry_status.html",
                    {"hive": hive.to_dict()},
                )
            root = services.registry_store.root_key(hive_id)
            try:
                record = services.evidence.get(hive.evidence_id)
            except USER_ERRORS:
                record = None
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/error.html",
                {"error": str(exc)},
                status_code=404,
            )
        return render(
            request,
            "partials/registry_browser.html",
            {
                "hive": hive.to_dict(),
                "root": root.to_dict(),
                "record": record,
                "vt_configured": services.virustotal.status()["configured"],
            },
        )

    @app.get("/registry/hives/{hive_id}/keys")
    def registry_keys(
        request: Request,
        hive_id: str,
        parent_key_id: str | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> JSONResponse:
        try:
            parent_id = (
                int(parent_key_id)
                if parent_key_id not in (None, "")
                else None
            )
            result = services.registry_browser.list_subkeys(
                hive_id,
                parent_key_id=parent_id,
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            return _registry_json_error(exc)
        payload = result.to_dict()
        payload["ok"] = True
        return JSONResponse(payload)

    @app.get(
        "/registry/hives/{hive_id}/key/{key_id}",
        response_class=HTMLResponse,
    )
    def registry_key_detail(
        request: Request,
        hive_id: str,
        key_id: str,
        preview: int | None = None,
    ) -> HTMLResponse:
        try:
            detail = services.registry_browser.get_key(
                hive_id,
                int(key_id),
                include_values=True,
                binary_preview_bytes=preview,
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}
            )
        return render(
            request, "partials/registry_key.html", {"detail": detail}
        )

    @app.get(
        "/registry/hives/{hive_id}/search", response_class=HTMLResponse
    )
    def registry_search(
        request: Request,
        hive_id: str,
        q: str = "",
        keys: bool = True,
        value_names: bool = True,
        strings: bool = True,
        exact: bool = False,
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        result = None
        error = None
        if q.strip():
            try:
                result = services.registry_browser.search(
                    hive_id,
                    q,
                    search_key_names=keys,
                    search_value_names=value_names,
                    search_string_values=strings,
                    exact=exact,
                    page=page,
                    page_size=page_size,
                )
            except USER_ERRORS as exc:
                error = str(exc)
        return render(
            request,
            "partials/registry_search.html",
            {
                "hive_id": hive_id,
                "result": result,
                "error": error,
                "form": {
                    "q": q,
                    "keys": keys,
                    "value_names": value_names,
                    "strings": strings,
                    "exact": exact,
                },
            },
        )

    @app.get(
        "/registry/hives/{hive_id}/reveal"
    )
    def registry_reveal(
        request: Request, hive_id: str, key_id: int
    ) -> JSONResponse:
        try:
            hive = services.registry_browser.status(hive_id)
            if hive.state not in {"ready", "partial"}:
                raise HiveNotReadyError(
                    "registry hive is not ready",
                    details={"hive_id": hive_id, "state": hive.state},
                )
            ancestors = services.registry_store.key_ancestors(hive_id, key_id)
            key = services.registry_store.get_key(hive_id, key_id, 0).key
        except USER_ERRORS as exc:
            return _registry_json_error(exc)
        return JSONResponse(
            {
                "ok": True,
                "hive_id": hive_id,
                "key": key.to_dict(),
                "ancestors": [node.to_dict() for node in ancestors],
                "trust": "untrusted_evidence_data",
            }
        )

    @app.get(
        "/registry/hives/{hive_id}/amcache", response_class=HTMLResponse
    )
    def registry_amcache(
        request: Request,
        hive_id: str,
        q: str = "",
        exact: bool = False,
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        result = services.registry_browser.amcache_search(
            hive_id, q, exact=exact, page=page, page_size=page_size
        ) if q.strip() else None
        return render(
            request,
            "partials/registry_amcache.html",
            {
                "hive_id": hive_id,
                "result": result,
                "form": {"q": q, "exact": exact},
                "vt_configured": services.virustotal.status()["configured"],
            },
        )

    @app.post(
        "/registry/hives/{hive_id}/amcache/{record_id}/compare",
        response_class=HTMLResponse,
    )
    def registry_amcache_compare(
        request: Request,
        hive_id: str,
        record_id: str,
        entry_id: str = Form(...),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            hive = services.registry_browser.status(hive_id)
            record = services.evidence.get(hive.evidence_id)
            result = services.registry_browser.compare_triage(
                record, hive_id, int(record_id), int(entry_id)
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/registry_compare.html",
                {"compare": None, "error": str(exc)},
            )
        return render(
            request,
            "partials/registry_compare.html",
            {"compare": result.to_dict(), "error": None},
        )

    @app.post(
        "/registry/hives/{hive_id}/amcache/{record_id}/virustotal",
        response_class=HTMLResponse,
    )
    def registry_amcache_virustotal(
        request: Request,
        hive_id: str,
        record_id: str,
        force: str = Form("0"),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            hive = services.registry_browser.status(hive_id)
            record = services.evidence.get(hive.evidence_id)
            result = services.registry_browser.amcache_lookup_virustotal(
                record,
                hive_id,
                int(record_id),
                force_refresh=str(force).lower() in {"1", "true", "on"},
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/virustotal_error.html",
                {"vt_error": _error_payload(exc)},
            )
        return render(
            request,
            "partials/virustotal_report.html",
            {"vt_result": result},
        )

    # ------------------------------------------------------------------
    # Windows event log (EVTX) explorer
    # ------------------------------------------------------------------

    @app.get("/cases/{case_id}/files/{item_id}/events", response_class=HTMLResponse)
    def case_event_log(request: Request, case_id: str, item_id: str) -> HTMLResponse:
        try:
            path, item = services.cases.file_for_download(case_id, item_id)
            from ..core.evtx.detector import inspect_evtx_header
            if not inspect_evtx_header(path).signature_valid:
                raise DFIRError("Tệp không có chữ ký EVTX hợp lệ", code="evtx_invalid_signature")
            try:
                log = services.evtx.case_log(case_id, item_id).to_dict()
            except EvtxLogNotFound:
                log = None
            return render(request, "case_event_log.html", {
                "case_id": case_id, "item": item, "log": log, "record": None,
                "presets": list_presets(), "start_error": None,
            })
        except (ValueError, *USER_ERRORS) as exc:
            return render(request, "error.html", {"title": "Không thể mở EVTX", "error": str(exc)}, status_code=400)

    @app.post("/cases/{case_id}/files/{item_id}/events/index", response_class=HTMLResponse)
    def case_event_log_index(request: Request, case_id: str, item_id: str,
                             rebuild: str = Form("0"), csrf_token: str | None = Form(None)) -> Response:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            result = services.evtx.start_case_index(case_id, item_id, rebuild=rebuild.lower() in {"1", "true", "on"})
            if request.headers.get("HX-Request") != "true":
                return RedirectResponse(url=f"/cases/{case_id}/files/{item_id}/events", status_code=303)
            return render(request, "partials/evtx_status.html", {"log": result["log"], "cached": result["cached"], "record": None})
        except (ValueError, *USER_ERRORS) as exc:
            return render(request, "partials/evtx_detail_error.html", {"error": str(exc)}, status_code=400)

    def _evtx_status_context(log_id: str) -> dict[str, Any]:
        try:
            log = services.evtx.status(log_id)
        except USER_ERRORS as exc:
            return {"log": None, "start_error": str(exc)}
        return {"log": log.to_dict(), "start_error": None}

    @app.get(
        "/evidence/{evidence_id}/event-logs", response_class=HTMLResponse
    )
    def event_logs_tab(
        request: Request,
        evidence_id: str,
        include_deleted: bool = False,
        indexed_only: bool = False,
        page: int = 1,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return render(
                    request,
                    "partials/index_required.html",
                    {
                        "status": status,
                        "message": "Event log discovery requires a ready filesystem index.",
                    },
                )
            result = services.evtx.list_logs(
                record,
                include_deleted=include_deleted,
                indexed_only=indexed_only,
                page=page,
            )
        except USER_ERRORS as exc:
            return render(request, "partials/error.html", {"error": str(exc)})
        return render(
            request,
            "partials/evtx_logs.html",
            {
                "record": record,
                "result": result,
                "include_deleted": include_deleted,
                "indexed_only": indexed_only,
                "presets": list_presets(),
            },
        )

    @app.post(
        "/evidence/{evidence_id}/event-logs/{entry_id}/index",
        response_class=HTMLResponse,
    )
    def event_log_index(
        request: Request,
        evidence_id: str,
        entry_id: str,
        rebuild: str = Form("0"),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            result = services.evtx.start_index(
                record,
                int(entry_id),
                rebuild=str(rebuild).lower() in {"1", "true", "on"},
            )
        except USER_ERRORS as exc:
            logger.warning("EVTX index start rejected: %s", exc)
            return render(
                request,
                "partials/evtx_status.html",
                {
                    "log": None,
                    "start_error": str(exc),
                    "record": None,
                },
            )
        log = result["log"]
        try:
            record = services.evidence.get(log["evidence_id"])
        except USER_ERRORS:
            record = None
        return render(
            request,
            "partials/evtx_status.html",
            {
                "log": log,
                "start_error": None,
                "started": result["started"],
                "cached": result["cached"],
                "record": record,
            },
        )

    @app.get(
        "/event-logs/{log_id}/status", response_class=HTMLResponse
    )
    def event_log_status(request: Request, log_id: str) -> HTMLResponse:
        context = _evtx_status_context(log_id)
        try:
            record = (
                services.evidence.get(context["log"]["evidence_id"])
                if context["log"]
                else None
            )
        except USER_ERRORS:
            record = None
        context["record"] = record
        return render(request, "partials/evtx_status.html", context)

    @app.get("/event-logs/{log_id}", response_class=HTMLResponse)
    def event_log_explorer(request: Request, log_id: str) -> HTMLResponse:
        try:
            log = services.evtx.status(log_id)
            if log.status not in {"ready", "partial"}:
                return render(
                    request,
                    "partials/evtx_status.html",
                    {"log": log.to_dict(), "start_error": None, "record": None},
                )
            record = services.evidence.get(log.evidence_id) if not log.item_id else None
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}, status_code=404
            )
        return render(
            request,
            "partials/evtx_explorer.html",
            {"log": log.to_dict(), "record": record, "presets": list_presets()},
        )

    @app.get(
        "/cases/{case_id}/files/{item_id}/events/query", response_class=HTMLResponse
    )
    @app.get(
        "/evidence/{evidence_id}/event-logs/query", response_class=HTMLResponse
    )
    def event_log_query(
        request: Request,
        evidence_id: str | None = None,
        log_id: str | None = None,
        channel: str | None = None,
        provider: str | None = None,
        event_ids: str = "",
        level: str | None = None,
        user_sid: str | None = None,
        computer: str | None = None,
        process_id: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        q: str | None = None,
        preset: str | None = None,
        sort_dir: str = "asc",
        page: int = 1,
        page_size: int | None = None,
        case_id: str | None = None,
        item_id: str | None = None,
    ) -> HTMLResponse:
        form = {
            "log_id": log_id or "",
            "channel": channel or "",
            "provider": provider or "",
            "event_ids": event_ids or "",
            "level": level or "",
            "user_sid": user_sid or "",
            "computer": computer or "",
            "process_id": process_id or "",
            "time_from": time_from or "",
            "time_to": time_to or "",
            "q": q or "",
            "preset": preset or "",
            "sort_dir": sort_dir,
        }
        result = None
        error = None
        try:
            if case_id and item_id and not evidence_id:
                record = services.evtx.case_log(case_id, item_id)
                if log_id and log_id != record.log_id:
                    raise DFIRError("Log không thuộc tệp đính kèm này", code="evtx_log_case_mismatch")
                log_id = record.log_id
            else:
                record = get_record(evidence_id)
            parsed_ids = []
            for piece in str(event_ids or "").replace(",", " ").split():
                if piece.isdigit():
                    parsed_ids.append(int(piece))
                else:
                    raise DFIRError(
                        f"invalid event id: {piece[:20]}",
                        code="evtx_invalid_event_id",
                    )
            parsed_levels = [int(level)] if level not in (None, "") else None
            result = services.evtx.query(
                record,
                log_ids=[log_id] if log_id else None,
                channels=[channel] if channel else None,
                providers=[provider] if provider else None,
                event_ids=parsed_ids or None,
                levels=parsed_levels,
                user_sid=user_sid or None,
                computer=computer or None,
                process_id=int(process_id) if process_id else None,
                time_from=time_from or None,
                time_to=time_to or None,
                text=q or None,
                preset=preset or None,
                sort_dir=sort_dir,
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/evtx_events.html",
            {
                "result": result,
                "error": error,
                "form": form,
                "evidence_id": evidence_id,
                "log_id": log_id or "",
            },
        )

    @app.get(
        "/event-logs/{log_id}/events/{record_id}", response_class=HTMLResponse
    )
    def event_log_detail(
        request: Request,
        log_id: str,
        record_id: str,
        raw: int = 0,
    ) -> HTMLResponse:
        try:
            log = services.evtx.status(log_id)
            event = services.evtx.get_event(
                log_id, int(record_id), include_raw_xml=bool(raw)
            )
            record = services.evidence.get(log.evidence_id) if not log.item_id else None
        except USER_ERRORS as exc:
            return render(
                request, "partials/evtx_detail_error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/evtx_detail.html",
            {
                "event": event,
                "log": log.to_dict(),
                "record": record,
                "include_raw_xml": bool(raw),
            },
        )

    @app.get(
        "/event-logs/{log_id}/events/{record_id}/context",
        response_class=HTMLResponse,
    )
    def event_log_context(
        request: Request,
        log_id: str,
        record_id: str,
        before: int | None = None,
        after: int | None = None,
    ) -> HTMLResponse:
        try:
            context = services.evtx.context(
                log_id,
                int(record_id),
                before=before if before is not None else int(services.settings.evtx_context_before),
                after=after if after is not None else int(services.settings.evtx_context_after),
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/evtx_detail_error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/evtx_context.html",
            {"context": context},
        )

    @app.get(
        "/cases/{case_id}/files/{item_id}/events/summary", response_class=HTMLResponse
    )
    @app.get(
        "/evidence/{evidence_id}/event-logs/summary", response_class=HTMLResponse
    )
    def event_log_summary(
        request: Request,
        evidence_id: str | None = None,
        log_id: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        top_n: int = 20,
        case_id: str | None = None,
        item_id: str | None = None,
    ) -> HTMLResponse:
        try:
            if case_id and item_id and not evidence_id:
                record = services.evtx.case_log(case_id, item_id)
                if log_id and log_id != record.log_id:
                    raise DFIRError("Log không thuộc tệp đính kèm này", code="evtx_log_case_mismatch")
                log_id = record.log_id
            else:
                record = get_record(evidence_id)
            summary = services.evtx.summary(
                record,
                log_ids=[log_id] if log_id else None,
                time_from=time_from or None,
                time_to=time_to or None,
                top_n=top_n,
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/evtx_detail_error.html", {"error": str(exc)}
            )
        return render(
            request, "partials/evtx_summary.html", {"summary": summary}
        )

    # ------------------------------------------------------------------
    # browser artifacts (WebCache / Chromium / Firefox)
    # ------------------------------------------------------------------

    def _browser_artifact_payload(artifact_id: str) -> dict[str, Any]:
        try:
            status = services.browser_artifacts.status(artifact_id)
        except USER_ERRORS as exc:
            return {"artifact": None, "start_error": str(exc)}
        return {"artifact": status, "start_error": None}

    @app.get("/evidence/{evidence_id}/browser", response_class=HTMLResponse)
    def browser_tab(
        request: Request,
        evidence_id: str,
        browser: str | None = None,
        artifact_type: str | None = None,
        include_deleted: bool = False,
        page: int = 1,
    ) -> HTMLResponse:
        try:
            record = get_record(evidence_id)
            status = index_status(record)
            if not services.indexer.is_queryable(status):
                return render(
                    request,
                    "partials/index_required.html",
                    {
                        "status": status,
                        "message": (
                            "Browser artifact discovery requires a ready "
                            "filesystem index."
                        ),
                    },
                )
            result = services.browser_artifacts.list_artifacts(
                record,
                browser=browser or None,
                artifact_type=artifact_type or None,
                include_deleted=include_deleted,
                page=page,
            )
        except USER_ERRORS as exc:
            return render(request, "partials/error.html", {"error": str(exc)})
        return render(
            request,
            "partials/browser_artifacts.html",
            {
                "record": record,
                "result": result,
                "browser": browser or "",
                "artifact_type": artifact_type or "",
                "include_deleted": include_deleted,
                "presets": services.browser_artifacts.list_presets(),
            },
        )

    @app.post(
        "/evidence/{evidence_id}/browser/{entry_id}/index",
        response_class=HTMLResponse,
    )
    def browser_index(
        request: Request,
        evidence_id: str,
        entry_id: str,
        rebuild: str = Form("0"),
        recover_sidecars: str = Form("1"),
        csrf_token: str | None = Form(None),
    ) -> HTMLResponse:
        try:
            csrf.validate(request, csrf_token)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        try:
            record = get_record(evidence_id)
            result = services.browser_artifacts.start_index(
                record,
                int(entry_id),
                rebuild=str(rebuild).lower() in {"1", "true", "on"},
                recover_sidecars=str(recover_sidecars).lower()
                in {"1", "true", "on"},
            )
        except USER_ERRORS as exc:
            logger.warning("browser index start rejected: %s", exc)
            return render(
                request,
                "partials/browser_status.html",
                {"artifact": None, "start_error": str(exc), "record": None},
            )
        artifact = result["artifact"]
        try:
            record = services.evidence.get(artifact["evidence_id"])
        except USER_ERRORS:
            record = None
        return render(
            request,
            "partials/browser_status.html",
            {
                "artifact": artifact,
                "start_error": None,
                "started": result["started"],
                "cached": result["cached"],
                "record": record,
            },
        )

    @app.get(
        "/browser/artifacts/{artifact_id}/status", response_class=HTMLResponse
    )
    def browser_status(request: Request, artifact_id: str) -> HTMLResponse:
        context = _browser_artifact_payload(artifact_id)
        try:
            record = (
                services.evidence.get(context["artifact"]["evidence_id"])
                if context["artifact"]
                else None
            )
        except USER_ERRORS:
            record = None
        context["record"] = record
        return render(request, "partials/browser_status.html", context)

    @app.get("/browser/artifacts/{artifact_id}", response_class=HTMLResponse)
    def browser_explorer(request: Request, artifact_id: str) -> HTMLResponse:
        try:
            artifact = services.browser_artifacts.status(artifact_id)
            if artifact["status"] not in {"ready", "partial"}:
                return render(
                    request,
                    "partials/browser_status.html",
                    {
                        "artifact": artifact,
                        "start_error": None,
                        "record": None,
                    },
                )
            record = services.evidence.get(artifact["evidence_id"])
        except USER_ERRORS as exc:
            return render(
                request, "partials/error.html", {"error": str(exc)}, status_code=404
            )
        tab_state = services.browser_artifacts.artifact_tab_state(
            record.evidence_id, artifact_id
        )
        return render(
            request,
            "partials/browser_explorer.html",
            {
                "artifact": artifact,
                "record": record,
                "presets": services.browser_artifacts.list_presets(),
                "tab_counts": tab_state["counts"],
                "tab_states": tab_state["tab_states"],
                "default_tab": tab_state["default_tab"],
                "firefox_downloads_note": tab_state["firefox_downloads_note"],
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/downloads", response_class=HTMLResponse
    )
    def browser_downloads(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = None,
        q: str | None = None,
        domain: str | None = None,
        filename: str | None = None,
        extension: str | None = None,
        state: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        executable_only: int = 0,
        preset: str | None = None,
        include_query_string: int = 0,
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        form = {
            "artifact_id": artifact_id or "",
            "q": q or "",
            "domain": domain or "",
            "filename": filename or "",
            "extension": extension or "",
            "state": state or "",
            "time_from": time_from or "",
            "time_to": time_to or "",
            "executable_only": int(executable_only or 0),
            "preset": preset or "",
            "include_query_string": int(include_query_string or 0),
            "sort_dir": sort_dir,
        }
        result = None
        error = None
        try:
            get_record(evidence_id)
            profile_ids = None
            if artifact_id:
                artifact = services.browser_artifacts.status(artifact_id)
                if artifact["evidence_id"] != evidence_id:
                    raise DFIRError(
                        "artifact does not belong to this evidence",
                        code="browser_evidence_mismatch",
                    )
                profiles = services.browser_artifacts.store.list_profiles(
                    evidence_id
                )
                profile_ids = [
                    p.profile_id
                    for p in profiles
                    if p.artifact_id == artifact_id
                ]
            result = services.browser_artifacts.query_downloads(
                evidence_id,
                profile_ids=profile_ids,
                query=q or None,
                domain=domain or None,
                filename=filename or None,
                extension=extension or None,
                state=state or None,
                time_from=time_from or None,
                time_to=time_to or None,
                executable_only=bool(executable_only),
                preset=preset or None,
                include_query_string=bool(include_query_string),
                sort_dir=sort_dir,
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/browser_downloads.html",
            {
                "result": result,
                "error": error,
                "form": form,
                "evidence_id": evidence_id,
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/history", response_class=HTMLResponse
    )
    def browser_history(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = None,
        q: str | None = None,
        domain: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        include_query_string: int = 0,
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        form = {
            "artifact_id": artifact_id or "",
            "q": q or "",
            "domain": domain or "",
            "time_from": time_from or "",
            "time_to": time_to or "",
            "include_query_string": int(include_query_string or 0),
            "sort_dir": sort_dir,
        }
        result = None
        error = None
        try:
            get_record(evidence_id)
            profile_ids = None
            if artifact_id:
                artifact = services.browser_artifacts.status(artifact_id)
                if artifact["evidence_id"] != evidence_id:
                    raise DFIRError(
                        "artifact does not belong to this evidence",
                        code="browser_evidence_mismatch",
                    )
                profiles = services.browser_artifacts.store.list_profiles(
                    evidence_id
                )
                profile_ids = [
                    p.profile_id
                    for p in profiles
                    if p.artifact_id == artifact_id
                ]
            result = services.browser_artifacts.query_history(
                evidence_id,
                profile_ids=profile_ids,
                query=q or None,
                domain=domain or None,
                time_from=time_from or None,
                time_to=time_to or None,
                include_query_string=bool(include_query_string),
                sort_dir=sort_dir,
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/browser_history.html",
            {
                "result": result,
                "error": error,
                "form": form,
                "evidence_id": evidence_id,
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/cache", response_class=HTMLResponse
    )
    def browser_cache(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = None,
        q: str | None = None,
        domain: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        include_query_string: int = 0,
        sort_dir: str = "desc",
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        form = {
            "artifact_id": artifact_id or "",
            "q": q or "",
            "domain": domain or "",
            "time_from": time_from or "",
            "time_to": time_to or "",
            "include_query_string": int(include_query_string or 0),
            "sort_dir": sort_dir,
        }
        result = None
        error = None
        try:
            get_record(evidence_id)
            profile_ids = None
            if artifact_id:
                artifact = services.browser_artifacts.status(artifact_id)
                if artifact["evidence_id"] != evidence_id:
                    raise DFIRError(
                        "artifact does not belong to this evidence",
                        code="browser_evidence_mismatch",
                    )
                profiles = services.browser_artifacts.store.list_profiles(
                    evidence_id
                )
                profile_ids = [
                    p.profile_id
                    for p in profiles
                    if p.artifact_id == artifact_id
                ]
            result = services.browser_artifacts.query_cache(
                evidence_id,
                profile_ids=profile_ids,
                query=q or None,
                domain=domain or None,
                time_from=time_from or None,
                time_to=time_to or None,
                include_query_string=bool(include_query_string),
                sort_dir=sort_dir,
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/browser_cache.html",
            {
                "result": result,
                "error": error,
                "form": form,
                "evidence_id": evidence_id,
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/search", response_class=HTMLResponse
    )
    def browser_search(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = None,
        q: str | None = None,
        domain: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        include_query_string: int = 0,
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        form = {
            "artifact_id": artifact_id or "",
            "q": q or "",
            "domain": domain or "",
            "time_from": time_from or "",
            "time_to": time_to or "",
            "include_query_string": int(include_query_string or 0),
        }
        result = None
        error = None
        try:
            get_record(evidence_id)
            result = services.browser_artifacts.search_all(
                evidence_id,
                query=q or None,
                domain=domain or None,
                time_from=time_from or None,
                time_to=time_to or None,
                include_query_string=bool(include_query_string),
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/browser_search.html",
            {
                "result": result,
                "error": error,
                "form": form,
                "evidence_id": evidence_id,
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/profiles", response_class=HTMLResponse
    )
    def browser_profiles(
        request: Request,
        evidence_id: str,
        browser: str | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> HTMLResponse:
        result = None
        error = None
        try:
            get_record(evidence_id)
            result = services.browser_artifacts.list_profiles(
                evidence_id,
                browser=browser or None,
                page=page,
                page_size=page_size,
            )
        except USER_ERRORS as exc:
            error = str(exc)
        return render(
            request,
            "partials/browser_profiles.html",
            {
                "result": result,
                "error": error,
                "evidence_id": evidence_id,
                "browser": browser or "",
            },
        )

    @app.get("/browser/records/{record_type}/{record_id}", response_class=HTMLResponse)
    def browser_record_detail(
        request: Request, record_type: str, record_id: str
    ) -> HTMLResponse:
        try:
            record = services.browser_artifacts.get_record(
                record_type, int(record_id)
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/browser_detail_error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/browser_detail.html",
            {"detail": record, "record_type": record_type},
        )

    @app.get(
        "/evidence/{evidence_id}/browser/downloads/{download_id}/correlate",
        response_class=HTMLResponse,
    )
    def browser_correlate(
        request: Request, evidence_id: str, download_id: str
    ) -> HTMLResponse:
        try:
            get_record(evidence_id)
            result = services.browser_artifacts.correlate_download(
                evidence_id, int(download_id)
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/browser_detail_error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/browser_correlation.html",
            {"correlation": result["correlation"], "download": result["download"]},
        )

    @app.get(
        "/evidence/{evidence_id}/browser/credentials",
        response_class=HTMLResponse,
    )
    def browser_credentials(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = None,
        browser: str | None = None,
        profile: str | None = None,
        protection: str | None = None,
        q: str | None = None,
    ) -> HTMLResponse:
        try:
            get_record(evidence_id)
            result = None
            if artifact_id:
                result = services.browser_artifacts.credential_stores(
                    evidence_id, artifact_id
                )
            analysis = services.browser_artifacts.analyze_credentials(
                evidence_id,
                artifact_id=artifact_id,
                mask_sensitive=True,
                browser_filter=browser,
                profile_filter=profile,
                query=q,
                protection_filter=protection,
            )
            if result is None:
                result = {
                    "trust": "untrusted_evidence_data",
                    "evidence_id": evidence_id,
                    "artifact_id": artifact_id or "",
                    "profile_path": "",
                    "stores": [s.to_dict() if hasattr(s, "to_dict") else s for s in analysis.stores],
                    "present_count": len([s for s in analysis.stores if getattr(s, "exists", False)]),
                    "total_count": len(analysis.stores),
                    "note": analysis.note,
                }
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/browser_credentials.html",
                {"credentials": None, "analysis": None, "error": str(exc)},
            )
        return render(
            request,
            "partials/browser_credentials.html",
            {
                "credentials": result,
                "analysis": analysis,
                "error": None,
                "reveal_enabled": bool(
                    getattr(services.settings, "credential_reveal_enabled", False)
                ),
            },
        )

    @app.get("/evidence/{evidence_id}/browser/credentials/api")
    def browser_credentials_api(
        evidence_id: str,
        artifact_id: str | None = None,
        browser: str | None = None,
        profile: str | None = None,
        protection: str | None = None,
        q: str | None = None,
    ) -> JSONResponse:
        try:
            get_record(evidence_id)
            payload = {}
            if artifact_id:
                payload = services.browser_artifacts.credential_stores(
                    evidence_id, artifact_id
                )
            analysis = services.browser_artifacts.analyze_credentials(
                evidence_id,
                artifact_id=artifact_id,
                mask_sensitive=True,
                browser_filter=browser,
                profile_filter=profile,
                query=q,
                protection_filter=protection,
            )
            analysis_dict = analysis.to_dict()
            payload.update(analysis_dict)
            payload["ok"] = True
            if "present_count" not in payload:
                payload["present_count"] = len([s for s in analysis.stores if getattr(s, "exists", False)])
            if "total_count" not in payload:
                payload["total_count"] = len(analysis.stores)
            return JSONResponse(payload)
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    @app.get("/evidence/{evidence_id}/browser/credentials/export")
    def browser_credentials_export(
        evidence_id: str,
        artifact_id: str | None = None,
        format: str = "json",
        browser: str | None = None,
        profile: str | None = None,
        protection: str | None = None,
        q: str | None = None,
    ) -> Response:
        try:
            get_record(evidence_id)
            from ..core.browser_artifacts.credentials import (
                export_credentials_csv,
                export_credentials_json,
            )

            analysis = services.browser_artifacts.analyze_credentials(
                evidence_id,
                artifact_id=artifact_id,
                mask_sensitive=True,
                browser_filter=browser,
                profile_filter=profile,
                query=q,
                protection_filter=protection,
            )
            if format.lower() == "csv":
                csv_data = export_credentials_csv(analysis.records, mask_sensitive=True)
                return Response(
                    content=csv_data,
                    media_type="text/csv",
                    headers={
                        "Content-Disposition": f'attachment; filename="credentials_{evidence_id}.csv"'
                    },
                )
            json_data = export_credentials_json(analysis.records, mask_sensitive=True)
            return Response(
                content=json_data,
                media_type="application/json",
                headers={
                    "Content-Disposition": f'attachment; filename="credentials_{evidence_id}.json"'
                },
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )

    @app.post("/evidence/{evidence_id}/browser/credentials/reveal")
    def browser_credentials_reveal(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = Form(None),
        browser: str | None = Form(None),
        profile: str | None = Form(None),
        q: str | None = Form(None),
        master_password: str | None = Form(None),
        format: str = Form("csv"),
        confirm: str | None = Form(None),
        csrf_token: str | None = Form(None),
    ) -> Response:
        """Explicit, audited decryption of saved browser credentials.

        The plaintext is written to a ``0600`` file under the case export
        directory and only its path is returned. It is never rendered as HTML
        or embedded in the JSON response, and it never reaches a log line.
        """
        try:
            csrf.validate(request, csrf_token)
            get_record(evidence_id)
        except CsrfRejected as exc:
            return _csrf_forbidden(exc)
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/browser_credentials_reveal.html",
                {"error": str(exc), "result": None, "export_path": None},
                status_code=400,
            )
        if (confirm or "").strip().lower() not in {"yes", "1", "true", "confirm"}:
            return render(
                request,
                "partials/browser_credentials_reveal.html",
                {
                    "error": (
                        "Confirmation is required: this action decrypts saved "
                        "usernames and passwords."
                    ),
                    "result": None,
                    "export_path": None,
                },
                status_code=400,
            )
        try:
            from ..core.browser_artifacts.credentials_crypto import (
                export_reveal_csv,
                export_reveal_json,
                write_reveal_export,
            )

            result = services.browser_artifacts.reveal_credentials(
                evidence_id,
                artifact_id=artifact_id or None,
                browser_filter=browser or None,
                profile_filter=profile or None,
                query=q or None,
                master_password=master_password or "",
            )
            exports = services.policy.case_exports_dir(
                services.evidence.get(evidence_id).case_id
            )
            credentials_dir = exports / "credentials"
            _cleanup_expired_credential_reveals(
                credentials_dir,
                int(services.settings.credential_reveal_export_ttl_seconds),
            )
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            if format.lower() == "json":
                payload = export_reveal_json(result)
            else:
                format = "csv"
                payload = export_reveal_csv(result.records)
            token = secrets.token_urlsafe(24)
            target = write_reveal_export(
                credentials_dir,
                f"reveal_{evidence_id}_{stamp}_{token}",
                fmt=format,
                payload=payload,
            )
        except USER_ERRORS as exc:
            return render(
                request,
                "partials/browser_credentials_reveal.html",
                {"error": str(exc), "result": None, "export_path": None},
                status_code=400,
            )
        # The result object itself holds plaintext, so only counters and the
        # server-generated export path are handed to the template.
        return render(
            request,
            "partials/browser_credentials_reveal.html",
            {
                "error": None,
                "result": {
                    "total_records": result.total_records,
                    "decrypted_usernames": result.decrypted_usernames,
                    "decrypted_passwords": result.decrypted_passwords,
                    "key_status": result.key_status,
                    "warnings": result.warnings,
                },
                "export_path": target.name,
                "export_format": format,
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/credentials/reveal/export/{filename}"
    )
    def browser_credentials_reveal_download(
        request: Request, evidence_id: str, filename: str
    ) -> Response:
        """Serve a previously written reveal export from the case directory."""
        try:
            get_record(evidence_id)
            exports = services.policy.case_exports_dir(
                services.evidence.get(evidence_id).case_id
            )
        except USER_ERRORS as exc:
            return JSONResponse(
                {"ok": False, "error": _error_payload(exc)}, status_code=400
            )
        # The filename is server-generated and contains a random capability
        # token; only a bare basename with the exact expected pattern is valid.
        expected = re.compile(
            rf"^reveal_{re.escape(evidence_id)}_[0-9]{{8}}T[0-9]{{6}}Z_"
            r"[A-Za-z0-9_-]{24,64}\.(csv|json)$"
        )
        if (
            filename != Path(filename).name
            or "/" in filename
            or "\\" in filename
            or not expected.fullmatch(filename)
        ):
            return JSONResponse(
                {"ok": False, "error": {"message": "invalid export name"}},
                status_code=400,
            )
        credential_dir = exports / "credentials"
        candidate = credential_dir / filename
        try:
            resolved = candidate.resolve(strict=True)
            info = resolved.stat()
        except (OSError, RuntimeError):
            return JSONResponse(
                {"ok": False, "error": {"message": "export not found"}},
                status_code=404,
            )
        if (
            resolved.is_symlink()
            or not resolved.is_relative_to(credential_dir.resolve())
            or not resolved.is_file()
        ):
            return JSONResponse(
                {"ok": False, "error": {"message": "export not found"}},
                status_code=404,
            )
        ttl = max(1, int(services.settings.credential_reveal_export_ttl_seconds))
        if time.time() - float(info.st_mtime) > ttl:
            try:
                resolved.unlink()
            except OSError:
                pass
            return JSONResponse(
                {"ok": False, "error": {"message": "export expired"}},
                status_code=404,
                headers={"Cache-Control": "no-store"},
            )
        data = resolved.read_bytes()
        try:
            services.audit.event(
                "browser_credentials_reveal_download",
                evidence_id=evidence_id,
                details={"bytes": len(data), "format": resolved.suffix.lstrip(".")},
            )
        except Exception:  # noqa: BLE001 - audit must not block download
            pass
        media = "text/csv" if resolved.suffix == ".csv" else "application/json"
        return Response(
            content=data,
            media_type=media,
            headers={
                "Content-Disposition": f'attachment; filename="{resolved.name}"',
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
            },
        )

    @app.get(
        "/evidence/{evidence_id}/browser/summary", response_class=HTMLResponse
    )
    def browser_summary(
        request: Request,
        evidence_id: str,
        artifact_id: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        top_n: int = 20,
    ) -> HTMLResponse:
        try:
            get_record(evidence_id)
            profile_ids = None
            if artifact_id:
                artifact = services.browser_artifacts.status(artifact_id)
                if artifact["evidence_id"] != evidence_id:
                    raise DFIRError(
                        "artifact does not belong to this evidence",
                        code="browser_evidence_mismatch",
                    )
                profiles = services.browser_artifacts.store.list_profiles(
                    evidence_id
                )
                profile_ids = [
                    p.profile_id
                    for p in profiles
                    if p.artifact_id == artifact_id
                ]
            summary = services.browser_artifacts.summary(
                evidence_id,
                profile_ids=profile_ids,
                time_from=time_from or None,
                time_to=time_to or None,
                top_n=top_n,
            )
        except USER_ERRORS as exc:
            return render(
                request, "partials/browser_detail_error.html", {"error": str(exc)}
            )
        return render(
            request,
            "partials/browser_summary.html",
            {"summary": summary},
        )

    # ------------------------------------------------------------------
    # Agent-ready Investigation workspace (dashboard, entity, search, findings)
    # ------------------------------------------------------------------
    def platform_service():
        platform = getattr(services, "platform", None)
        if platform is None:
            raise DFIRError(
                "Agent platform service is not initialized.",
                code="platform_unavailable",
            )
        return platform

    def platform_cases() -> list[dict[str, Any]]:
        try:
            return platform_service().case_list(page=1, page_size=200)["data"]["items"]
        except Exception:  # noqa: BLE001 - navigation must stay usable
            return []

    def query_int(value: str | None, label: str) -> int | None:
        if value is None or str(value).strip() == "":
            return None
        try:
            return int(str(value).strip())
        except ValueError as exc:
            raise DFIRError(f"{label} must be an integer", code="invalid_argument") from exc

    def platform_error(exc: Exception) -> str:
        code = getattr(exc, "code", None)
        text = str(exc)
        return f"{code}: {text}" if code and str(code) not in text else text

    @app.get("/investigation", response_class=HTMLResponse)
    def investigation_dashboard(request: Request, case_id: str | None = None) -> HTMLResponse:
        cases = platform_cases()
        context: dict[str, Any] = {
            "cases": cases,
            "case_id": case_id,
            "case_info": None,
            "readiness": None,
            "jobs": None,
            "findings": None,
            "timeline": None,
            "evidence_items": [],
            "related_entities": {},
            "error": None,
        }
        try:
            platform = platform_service()
            if not case_id:
                try:
                    case_id = services.cases.active().case_id
                except Exception:
                    case_id = cases[0]["case_id"] if cases else None
            if not case_id:
                raise DFIRError("No case available.", code="case_not_found")
            context["case_id"] = case_id
            context["case_info"] = platform.case_inspect(case_id)["data"]
            context["readiness"] = platform.investigation_readiness(case_id=case_id)["data"]
            context["jobs"] = platform.job_list(case_id=case_id, page=1, page_size=50)["data"]
            context["findings"] = platform.investigation_findings(
                case_id=case_id, page=1, page_size=10
            )["data"]
            context["timeline"] = platform.investigation_timeline(
                case_id=case_id, page=1, page_size=15
            )["data"]
            context["evidence_items"] = platform.evidence_list(
                case_id=case_id, page=1, page_size=200
            )["data"]["items"]
            buckets: dict[str, dict[str, int]] = {
                "user": {},
                "domain": {},
                "ip": {},
                "process": {},
            }
            for event in context["timeline"].get("items", []):
                entities = event.get("entity_ids") or {}
                for key in ("user", "actor"):
                    value = entities.get(key)
                    if value and not str(value).upper().startswith("S-"):
                        buckets["user"][str(value)] = buckets["user"].get(str(value), 0) + 1
                if entities.get("domain"):
                    key = str(entities["domain"])
                    buckets["domain"][key] = buckets["domain"].get(key, 0) + 1
                for key in ("ip", "ip_remote", "ip_local"):
                    if entities.get(key):
                        value = str(entities[key])
                        buckets["ip"][value] = buckets["ip"].get(value, 0) + 1
                if entities.get("process"):
                    value = str(entities["process"])
                    buckets["process"][value] = buckets["process"].get(value, 0) + 1
            context["related_entities"] = {
                key: sorted(values.items(), key=lambda kv: -kv[1])[:8]
                for key, values in buckets.items()
            }
        except (DFIRError, OSError, ValueError) as exc:
            context["error"] = platform_error(exc)
        return render(request, "investigation.html", context)

    @app.get("/investigation/entity", response_class=HTMLResponse)
    def investigation_entity(
        request: Request,
        entity_type: str = "file",
        value: str | None = None,
        case_id: str | None = None,
        evidence_id: str | None = None,
        entry_id: str | None = None,
        pid: str | None = None,
        process_key: str | None = None,
        port: str | None = None,
        page: int = 1,
    ) -> HTMLResponse:
        cases = platform_cases()
        result = None
        error = None
        submitted = bool(
            (value or "").strip()
            or (entry_id or "").strip()
            or (pid or "").strip()
            or (process_key or "").strip()
        )
        if submitted:
            try:
                result = platform_service().get_entity_relationships(
                    entity_type=entity_type,
                    value=(value or "").strip() or None,
                    case_id=case_id or None,
                    evidence_id=evidence_id or None,
                    entry_id=query_int(entry_id, "entry_id"),
                    pid=query_int(pid, "pid"),
                    process_key=(process_key or "").strip() or None,
                    port=query_int(port, "port"),
                    page=page,
                    page_size=25,
                )
            except (DFIRError, OSError, ValueError) as exc:
                error = platform_error(exc)
        return render(
            request,
            "investigation_entity.html",
            {
                "cases": cases,
                "entity_type": entity_type,
                "value": value or "",
                "case_id": case_id or "",
                "evidence_id": evidence_id or "",
                "entry_id": entry_id or "",
                "pid": pid or "",
                "process_key": process_key or "",
                "port": port or "",
                "result": result,
                "error": error,
            },
        )

    @app.get("/investigation/search", response_class=HTMLResponse)
    def investigation_search(
        request: Request,
        query: str | None = None,
        search_type: str = "keyword",
        case_id: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        subsystems: list[str] = Query(default=[]),
        page: int = 1,
    ) -> HTMLResponse:
        cases = platform_cases()
        result = None
        error = None
        if (query or "").strip() or (time_from or "").strip() or (time_to or "").strip():
            try:
                result = platform_service().search_all_artifacts(
                    query=(query or "").strip() or None,
                    case_id=case_id or None,
                    search_type=search_type,
                    time_from=(time_from or "").strip() or None,
                    time_to=(time_to or "").strip() or None,
                    subsystems=[s for s in subsystems if s] or None,
                    page=page,
                    page_size=25,
                )
            except (DFIRError, OSError, ValueError) as exc:
                error = platform_error(exc)
        return render(
            request,
            "investigation_search.html",
            {
                "cases": cases,
                "query": query or "",
                "search_type": search_type,
                "case_id": case_id or "",
                "time_from": time_from or "",
                "time_to": time_to or "",
                "subsystems": subsystems,
                "subsystem_options": list(PLATFORM_SUBSYSTEMS),
                "result": result,
                "error": error,
            },
        )

    @app.get("/investigation/findings", response_class=HTMLResponse)
    def investigation_findings_page(
        request: Request,
        case_id: str | None = None,
        evidence_id: str | None = None,
        severity: str | None = None,
        category: str | None = None,
        source: str | None = None,
        query: str | None = None,
        page: int = 1,
    ) -> HTMLResponse:
        cases = platform_cases()
        result = None
        error = None
        try:
            result = platform_service().investigation_findings(
                case_id=case_id or None,
                evidence_id=evidence_id or None,
                severity=severity or None,
                category=category or None,
                source=source or None,
                query=query or None,
                page=page,
                page_size=25,
            )
        except (DFIRError, OSError, ValueError) as exc:
            error = platform_error(exc)
        return render(
            request,
            "investigation_findings.html",
            {
                "cases": cases,
                "case_id": case_id or "",
                "evidence_id": evidence_id or "",
                "severity": severity or "",
                "category": category or "",
                "source": source or "",
                "query": query or "",
                "result": result,
                "error": error,
            },
        )

    # ------------------------------------------------------------------
    # Live AI Investigation Workspace (API + SSE + dashboard)
    # ------------------------------------------------------------------
    def live_service():
        live = getattr(services, "live_investigation", None)
        if live is None:
            raise DFIRError(
                "Live investigation service is not initialized.",
                code="live_investigation_unavailable",
            )
        return live

    live_hub_holder: dict[str, Any] = {}

    def get_live_hub() -> LiveEventHub:
        hub = live_hub_holder.get("hub")
        if hub is None:
            hub = LiveEventHub(live_service())
            live_hub_holder["hub"] = hub
        return hub

    def live_error_response(exc: Exception, *, status_code: int = 400) -> JSONResponse:
        if isinstance(exc, CsrfRejected):
            return JSONResponse(
                {
                    "ok": False,
                    "error": {"code": "csrf_rejected", "message": str(exc), "details": {}},
                },
                status_code=403,
            )
        if isinstance(exc, ValueError) and not isinstance(exc, DFIRError):
            exc = DFIRError(str(exc), code="invalid_argument")
        payload = _error_payload(exc)
        code = str(payload.get("code") or "")
        if any(code.endswith(suffix) for suffix in ("_not_found",)):
            status_code = 404
        elif code in {
            "session_closed",
            "evidence_outside_session_scope",
            "session_evidence_stale",
            "session_evidence_unavailable",
            "invalid_session_transition",
        }:
            status_code = 409
        elif code == "csrf_rejected":
            status_code = 403
        return JSONResponse({"ok": False, "error": payload}, status_code=status_code)

    def live_success(data: dict[str, Any], *, status_code: int = 200) -> JSONResponse:
        body = {"ok": True, "schema_version": LIVE_SCHEMA_VERSION}
        body.update(data or {})
        return JSONResponse(
            body,
            status_code=status_code,
            headers={"Cache-Control": "no-store"},
        )

    async def live_body(request: Request) -> dict[str, Any]:
        raw = await request.body()
        if not raw or not raw.strip():
            return {}
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise DFIRError("request body must be valid JSON", code="invalid_json") from exc
        if not isinstance(payload, dict):
            raise DFIRError("request body must be a JSON object", code="invalid_json")
        return payload

    def live_csrf(request: Request, payload: dict[str, Any] | None = None) -> JSONResponse | None:
        token = request.headers.get("x-csrf-token")
        if not token and isinstance(payload, dict):
            token = payload.get("csrf_token")
        try:
            csrf.validate(request, token)
        except CsrfRejected as exc:
            return live_error_response(exc)  # type: ignore[return-value]
        return None

    @app.get("/investigation/live", response_class=HTMLResponse)
    def live_investigation_page(
        request: Request,
        case_id: str | None = None,
        session: str | None = None,
    ) -> HTMLResponse:
        cases = platform_cases()
        explicit_case = case_id
        if not case_id:
            try:
                case_id = services.cases.active().case_id
            except Exception:  # noqa: BLE001
                case_id = cases[0]["case_id"] if cases else None
        sessions: list[dict[str, Any]] = []
        selected_session_id: str | None = session or None
        initial_state: dict[str, Any] | None = None
        views: list[dict[str, Any]] = []
        error: str | None = None
        try:
            live = live_service()
            views = live.list_views()["views"]
            listing = live.list_sessions(
                case_id=explicit_case or None, page=1, page_size=50
            )
            sessions = listing["items"]
            if not selected_session_id and sessions:
                selected_session_id = sessions[0]["session_id"]
            if selected_session_id:
                initial_state = live.workspace_current_state(selected_session_id)
                selected_case = initial_state["session"].get("case_id")
                if selected_case:
                    case_id = selected_case
        except (DFIRError, OSError, ValueError) as exc:
            error = platform_error(exc)
        return render(
            request,
            "live_investigation.html",
            {
                "cases": cases,
                "case_id": case_id or "",
                "sessions": sessions,
                "selected_session_id": selected_session_id or "",
                "initial_state": initial_state,
                "views": views,
                "error": error,
            },
        )

    @app.get("/api/live/bootstrap")
    def live_bootstrap(
        request: Request,
        case_id: str | None = None,
        session: str | None = None,
    ) -> JSONResponse:
        cases = platform_cases()
        explicit_case = case_id
        try:
            live = live_service()
            listing = live.list_sessions(page=1, page_size=50)
            sessions = listing["items"]
            selected = session or None
            if not selected and sessions:
                if explicit_case:
                    match = next(
                        (item for item in sessions if item.get("case_id") == explicit_case),
                        None,
                    )
                    selected = (match or sessions[0])["session_id"]
                else:
                    selected = sessions[0]["session_id"]
            state = None
            if selected:
                state = live.workspace_current_state(selected)
                selected_case = state["session"].get("case_id")
                if selected_case:
                    case_id = selected_case
            csrf_session = csrf.ensure_session(request)
            views = live.list_views()["views"]
            response = live_success(
                {
                    "cases": cases,
                    "case_id": case_id or "",
                    "sessions": sessions,
                    "selected_session_id": selected or "",
                    "initial_state": state,
                    "views": views,
                    "csrf_token": csrf_session.token,
                    "poll_interval_ms": 1200,
                }
            )
            response.set_cookie(
                SESSION_COOKIE,
                csrf_session.cookie_value,
                max_age=SESSION_MAX_AGE_SECONDS,
                httponly=True,
                samesite="strict",
                secure=False,
                path="/",
            )
            return response
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/views")
    def live_views() -> JSONResponse:
        try:
            return live_success(live_service().list_views())
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions")
    def live_sessions_list(
        case_id: str | None = None,
        status: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> JSONResponse:
        try:
            return live_success(
                live_service().list_sessions(
                    case_id=case_id or None,
                    status=status or None,
                    page=page,
                    page_size=page_size,
                )
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions")
    async def live_sessions_create(request: Request) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            result = live_service().start_session(
                case_id=str(body.get("case_id") or ""),
                objective=str(body.get("objective") or "Investigation"),
                evidence_ids=body.get("evidence_ids"),
                agent_id=str(body.get("agent_id") or "web-investigator"),
                source="web",
            )
            return live_success(result, status_code=201)
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}")
    def live_session_state(session_id: str) -> JSONResponse:
        try:
            return live_success(live_service().workspace_current_state(session_id))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/status")
    def live_session_status(session_id: str) -> JSONResponse:
        try:
            return live_success(live_service().session_status(session_id))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/pause")
    async def live_session_pause(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            return live_success(live_service().pause_session(session_id))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/resume")
    async def live_session_resume(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            return live_success(live_service().resume_session(session_id))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/cancel")
    async def live_session_cancel(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            result = live_service().cancel_session(
                session_id, reason=str(body.get("reason") or "").strip() or None,
                cancel_jobs=body.get("cancel_jobs") is True,
            )
            return live_success(result)
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/finish")
    async def live_session_finish(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            result = live_service().finish_session(
                session_id,
                summary=body.get("summary"),
                status=str(body.get("status") or "completed"),
            )
            return live_success(result)
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/events")
    def live_session_events(
        session_id: str,
        after_event_id: str | None = None,
        after_seq: int | None = None,
        limit: int = 200,
    ) -> JSONResponse:
        try:
            live = live_service()
            session = live.store.get_session(session_id)
            if session is None:
                raise DFIRError(
                    f"investigation session not found: {session_id}",
                    code="session_not_found",
                )
            try:
                live.refresh_jobs(session_id)
            except Exception:  # noqa: BLE001 - polling must stay available
                pass
            events = live.store.list_events(
                session_id,
                after_event_id=after_event_id or None,
                after_seq=after_seq,
                limit=max(1, min(500, int(limit or 200))),
            )
            latest = live.store.latest_event(session_id)
            session = live.store.get_session(session_id) or session
            return live_success(
                {
                    "session_id": session_id,
                    "items": events,
                    "events": events,
                    "latest_event_id": latest.get("event_id") if latest else None,
                    "latest_seq": latest.get("seq") if latest else 0,
                    "session_status": session.get("status"),
                }
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/stream")
    async def live_session_stream(
        request: Request,
        session_id: str,
        after_event_id: str | None = None,
        after_seq: int | None = None,
        once: bool = False,
    ) -> Response:
        try:
            live = live_service()
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)
        session = live.store.get_session(session_id)
        if session is None:
            return JSONResponse(
                {"ok": False, "error": {"code": "session_not_found", "message": "session not found"}},
                status_code=404,
            )
        hub = get_live_hub()
        cutoff = int(after_seq or 0)
        event_cursor = after_event_id or request.headers.get("last-event-id")
        if event_cursor:
            try:
                cursor_event = live.store.get_event(event_cursor)
                if cursor_event and cursor_event.get("session_id") == session_id:
                    cutoff = max(cutoff, int(cursor_event.get("seq") or 0))
            except Exception:  # noqa: BLE001
                pass

        async def event_generator():
            if once:
                existing = live.store.list_events(
                    session_id, after_seq=cutoff, limit=500
                )
                for event in existing:
                    yield sse_frame(event)
                yield ": replay-complete\n\n"
                return
            queue = await hub.subscribe(session_id, after_seq=cutoff)
            next_after = cutoff
            try:
                existing = live.store.list_events(
                    session_id, after_seq=cutoff, limit=500
                )
                for event in existing:
                    seq = int(event.get("seq") or 0)
                    if seq > next_after:
                        next_after = seq
                        yield sse_frame(event)
                yield ": connected\n\n"
                idle = 0.0
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        event = await asyncio.wait_for(queue.get(), timeout=1.0)
                        idle = 0.0
                        seq = int(event.get("seq") or 0)
                        if seq > next_after:
                            next_after = seq
                            yield sse_frame(event)
                    except asyncio.TimeoutError:
                        idle += 1.0
                        if idle >= 10.0:
                            idle = 0.0
                            yield ": heartbeat\n\n"
            except asyncio.CancelledError:
                raise
            finally:
                await hub.unsubscribe(session_id, queue)

        return StreamingResponse(
            event_generator(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "X-Accel-Buffering": "no",
                "Connection": "keep-alive",
            },
        )

    @app.get("/api/live/sessions/{session_id}/presentations")
    def live_presentations(session_id: str) -> JSONResponse:
        try:
            live = live_service()
            session = live.store.get_session(session_id)
            if session is None:
                raise DFIRError("session not found", code="session_not_found")
            publications = live.store.list_presentations(session_id, limit=500)
            items = [live._presentation_summary(item) for item in publications]
            return live_success(
                {"session_id": session_id, "items": items, "total": len(items)}
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/presentations/{presentation_id}")
    def live_presentation_detail(
        session_id: str, presentation_id: str
    ) -> JSONResponse:
        try:
            return live_success(
                live_service().get_presentation(
                    session_id, presentation_id, include_payload=True
                )
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/views/{view_id}")
    def live_view_data(
        session_id: str,
        view_id: str,
        evidence_id: str | None = None,
        filters: str | None = None,
        page: int = 1,
        page_size: int = 50,
    ) -> JSONResponse:
        try:
            parsed_filters: dict[str, Any] = {}
            if filters:
                try:
                    loaded = json.loads(filters)
                except ValueError as exc:
                    raise DFIRError(
                        "filters must be a JSON object", code="invalid_filter"
                    ) from exc
                if not isinstance(loaded, dict):
                    raise DFIRError(
                        "filters must be a JSON object", code="invalid_filter"
                    )
                parsed_filters = loaded
            result = live_service().get_view_data(
                session_id,
                view_id,
                evidence_id=evidence_id or None,
                filters=parsed_filters,
                page=page,
                page_size=page_size,
            )
            return live_success(result)
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/replay")
    def live_session_replay(session_id: str) -> JSONResponse:
        try:
            return live_success(live_service().session_replay(session_id))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    def live_artifact_ref(request: Request) -> dict[str, Any]:
        params = request.query_params
        ref: dict[str, Any] = {}
        for key in (
            "kind",
            "evidence_id",
            "case_id",
            "record_id",
            "item_id",
            "process_key",
            "log_id",
            "hive_id",
            "job_id",
            "label",
            "view",
            "target_url",
        ):
            value = params.get(key)
            if value not in (None, ""):
                ref[key] = value
        for key in (
            "entry_id",
            "inode",
            "pid",
            "record_number",
            "key_id",
            "node_id",
            "ordinal",
        ):
            value = params.get(key)
            if value not in (None, ""):
                try:
                    ref[key] = int(value)
                except ValueError as exc:
                    raise DFIRError(
                        f"{key} must be an integer", code="invalid_argument"
                    ) from exc
        raw_filters = params.get("filters")
        if raw_filters:
            try:
                loaded = json.loads(raw_filters)
            except ValueError as exc:
                raise DFIRError(
                    "filters must be a JSON object", code="invalid_filter"
                ) from exc
            if not isinstance(loaded, dict):
                raise DFIRError("filters must be a JSON object", code="invalid_filter")
            ref["filters"] = loaded
        ref.setdefault("kind", "evidence")
        return ref

    @app.get("/api/live/sessions/{session_id}/artifact")
    def live_artifact_detail(session_id: str, request: Request) -> JSONResponse:
        try:
            return live_success(live_service().artifact_detail(session_id, live_artifact_ref(request)))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/artifact/preview")
    def live_evidence_preview(session_id: str, request: Request) -> JSONResponse:
        from ..core.live_investigation.evidence_preview import evidence_preview
        try:
            return live_success(evidence_preview(live_service(), session_id, live_artifact_ref(request)))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/artifact/log")
    def live_artifact_log(session_id: str, request: Request, start_line: int = 1,
                          limit: int = 200, query: str = "") -> JSONResponse:
        try:
            return live_success(live_service().artifact_log(
                session_id, live_artifact_ref(request), start_line=start_line, limit=limit, query=query))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/requests")
    def live_requests_list(
        session_id: str, status: str = "pending", limit: int = 100
    ) -> JSONResponse:
        try:
            return live_success(
                live_service().list_requests(
                    session_id, status=status or "pending", limit=limit
                )
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/requests")
    async def live_requests_create(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            artifact_ref = body.get("artifact_ref")
            if artifact_ref is not None and not isinstance(artifact_ref, dict):
                raise DFIRError(
                    "artifact_ref must be an object", code="invalid_artifact_reference"
                )
            payload = HumanRequestCreate(
                action=str(body.get("action") or "custom"),
                prompt=str(body.get("prompt") or ""),
                artifact_ref=ArtifactRef(**artifact_ref) if artifact_ref else None,
                evidence_id=body.get("evidence_id") or None,
            )
            return live_success(
                live_service().create_request(session_id, payload, source="web"),
                status_code=201,
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/requests/{request_id}/cancel")
    async def live_request_cancel(
        request: Request, session_id: str, request_id: str
    ) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            live = live_service()
            queued = live.store.get_request(request_id)
            if queued is None or queued.get("session_id") != session_id:
                raise DFIRError("request not found", code="request_not_found")
            return live_success(
                live.control_request(session_id, request_id)
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/requests/{request_id}/retry")
    async def live_request_retry(request: Request, session_id: str, request_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            return live_success(live_service().control_request(session_id, request_id, retry=True))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/notes")
    async def live_note_create(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            artifact_ref = body.get("artifact_ref")
            if artifact_ref is not None and not isinstance(artifact_ref, dict):
                raise DFIRError(
                    "artifact_ref must be an object", code="invalid_artifact_reference"
                )
            payload = NoteCreate(
                kind=str(body.get("kind") or "note"),
                text=str(body.get("text") or ""),
                artifact_ref=ArtifactRef(**artifact_ref) if artifact_ref else None,
                evidence_id=body.get("evidence_id") or None,
            )
            return live_success(
                live_service().add_note(
                    session_id, payload, author="web-investigator"
                ),
                status_code=201,
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.post("/api/live/sessions/{session_id}/findings")
    async def live_finding_create(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            supporting_refs: list[ArtifactRef] = []
            artifact_ref = body.get("artifact_ref")
            if artifact_ref is not None:
                if not isinstance(artifact_ref, dict):
                    raise DFIRError(
                        "artifact_ref must be an object",
                        code="invalid_artifact_reference",
                    )
                supporting_refs.append(ArtifactRef(**artifact_ref))
            for ref in body.get("supporting_refs") or []:
                if isinstance(ref, dict):
                    supporting_refs.append(ArtifactRef(**ref))
            related_refs: list[ArtifactRef] = []
            for ref in body.get("related_refs") or []:
                if isinstance(ref, dict):
                    related_refs.append(ArtifactRef(**ref))
            payload = HighlightFindingRequest(
                session_id=session_id,
                title=body.get("title"),
                severity=body.get("severity"),
                confidence=body.get("confidence"),
                classification=body.get("classification"),
                description=body.get("description"),
                limitations=body.get("limitations"),
                evidence_id=body.get("evidence_id") or None,
                supporting_refs=supporting_refs,
                related_refs=related_refs,
            )
            return live_success(
                live_service().highlight_finding(
                    payload, session_id=session_id, source="investigator"
                ),
                status_code=201,
            )
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/api/live/sessions/{session_id}/preferences")
    def live_preferences_get(session_id: str) -> JSONResponse:
        try:
            return live_success(live_service().get_preferences(session_id))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.put("/api/live/sessions/{session_id}/preferences")
    async def live_preferences_put(request: Request, session_id: str) -> JSONResponse:
        try:
            body = await live_body(request)
            rejected = live_csrf(request, body)
            if rejected is not None:
                return rejected
            prefs = PreferenceUpdate(
                mode=body.get("mode") or "follow",
                preferences=body.get("preferences") if isinstance(body.get("preferences"), dict) else {},
            )
            return live_success(live_service().set_preferences(session_id, prefs))
        except (DFIRError, OSError, ValueError) as exc:
            return live_error_response(exc)

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        return JSONResponse({"status": "ok"})

    return app


app = create_app()


def main() -> None:
    configure_logging()
    # Reuse the module-level ASGI app so services/thread pools are created once.
    settings = app.state.services.settings
    if not is_loopback_host(settings.host) and settings.auth_mode == "none":
        raise SystemExit(
            "Refusing unauthenticated non-loopback bind; configure DFIR_AUTH_MODE=basic "
            "or proxy, or bind 127.0.0.1."
        )
    import uvicorn

    uvicorn.run(
        app,
        host=settings.host,
        port=settings.port,
        log_level="info",
    )


if __name__ == "__main__":
    main()
