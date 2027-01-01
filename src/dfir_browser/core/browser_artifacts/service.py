from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import sqlite3
import stat
import threading
import time
from concurrent.futures import Future, ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..audit import get_correlation_id
from ..config import Settings
from ..errors import DFIRError
from ..filesystem import FilesystemService
from ..index_store import IndexStore
from ..job_locks import JobLocks, recover_inactive_jobs
from ..indexer import FilesystemIndexer
from .backends import backend_for, normalize_url
from .correlation import correlate
from .detector import (
    classify_entry,
    inspect_artifact_header,
    sidecar_names,
    user_from_path,
)
from .index import BrowserStore
from .models import (
    BROWSER_SCHEMA_VERSION,
    ActivitySummary,
    ArtifactCandidate,
    BackendUnavailable,
    BrowserArtifactRejected,
    BrowserProfileRow,
    CredentialRevealResult,
    RecordPage,
    SourceArtifact,
    artifact_id_for,
    profile_id_for,
)
from .presets import apply_post_filter, get_preset, list_presets
from .redaction import redact_text

logger = logging.getLogger("dfir_browser.browser_artifacts")



def _now() -> str:
    return (
        datetime.now(timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


def _sha256_file(path: Path) -> tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
            size += len(block)
    return digest.hexdigest(), size


def _limit_warning(name: str, value: Any, limit: int) -> str:
    return f"{name} exceeded {limit} characters and was truncated"


class BrowserArtifactService:
    def __init__(
        self,
        *,
        settings: Settings,
        policy,
        filesystem: FilesystemService,
        evidence,
        indexer: FilesystemIndexer,
        index_store: IndexStore,
        audit,
        store: BrowserStore,
    ) -> None:
        self.settings = settings
        self.policy = policy
        self.filesystem = filesystem
        self.evidence = evidence
        self.indexer = indexer
        self.index_store = index_store
        self.audit = audit
        self.store = store
        self._lock = threading.Lock()
        self._futures: dict[str, Future[None]] = {}
        self._executor = ThreadPoolExecutor(
            max_workers=max(1, int(settings.browser_max_concurrent_jobs)),
            thread_name_prefix="dfir-browser",
        )
        self.store.ensure_schema()
        self.job_locks = JobLocks(settings.var_dir, "browser_artifacts")
        interrupted = recover_inactive_jobs(
            self.store.list_active_artifacts(),
            self.job_locks,
            self.store.mark_interrupted_artifact,
            "process restarted before the browser index finished",
        )
        if interrupted:
            logger.warning(
                "marked %s browser artifact(s) interrupted after restart",
                interrupted,
            )

    def cleanup(self) -> None:
        with self._lock:
            futures = list(self._futures.values())
        for future in futures:
            future.cancel()
        self._executor.shutdown(wait=False, cancel_futures=True)

    # ------------------------------------------------------------------
    # validation helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _validate_page(page: int, page_size: int | None, settings: Settings):
        try:
            page_number = int(page)
        except (TypeError, ValueError):
            raise BrowserArtifactRejected(
                "page must be an integer", code="browser_invalid_page"
            )
        if page_number < 1:
            raise BrowserArtifactRejected(
                "page must be >= 1", code="browser_invalid_page"
            )
        if page_size is None:
            size = int(settings.browser_page_size_default)
        else:
            try:
                size = int(page_size)
            except (TypeError, ValueError):
                raise BrowserArtifactRejected(
                    "page_size must be an integer", code="browser_invalid_page_size"
                )
        if size < 1 or size > int(settings.browser_page_size_max):
            raise BrowserArtifactRejected(
                "page_size is outside the allowed range",
                code="browser_invalid_page_size",
                details={"max": settings.browser_page_size_max},
            )
        return page_number, size

    def _validate_query(self, query: str | None) -> str | None:
        if query is None:
            return None
        text = str(query).strip()
        if not text:
            return None
        if len(text) > int(self.settings.browser_max_query_length):
            raise BrowserArtifactRejected(
                "query exceeds the configured maximum length",
                code="browser_query_too_long",
                details={"max": self.settings.browser_max_query_length},
            )
        return text

    def _validate_time(self, value: str | None) -> str | None:
        if not value:
            return None
        from .timestamp import from_iso

        stamp = from_iso(value)
        if stamp.utc is None:
            raise BrowserArtifactRejected(
                "invalid time filter",
                code="browser_invalid_time",
                details={"value": value[:64]},
            )
        return stamp.utc

    def _artifact_id_for_entry(self, evidence_id: str, entry_id: int) -> str:
        return artifact_id_for(evidence_id, entry_id)

    # ------------------------------------------------------------------
    # discovery
    # ------------------------------------------------------------------
    def _scan_id(self, record) -> str:
        status = self.indexer.status_for_record(record)
        if not self.indexer.is_queryable(status):
            raise BrowserArtifactRejected(
                "filesystem index must be ready to discover browser artifacts",
                code="index_not_ready",
                details={"status": status.status, "stale": status.stale},
            )
        row = self.index_store.get_index_row(record.evidence_id)
        if row is None or not row.get("scan_id"):
            raise BrowserArtifactRejected("filesystem index has no active scan")
        return str(row["scan_id"])

    def _indexed_artifacts(self, evidence_id: str) -> dict[int, SourceArtifact]:
        return {a.entry_id: a for a in self.store.list_artifacts(evidence_id)}

    def discover(
        self,
        record,
        *,
        browser: str | None = None,
        artifact_type: str | None = None,
        include_deleted: bool = False,
    ) -> list[ArtifactCandidate]:
        scan_id = self._scan_id(record)
        entries = self.index_store.find_browser_artifact_candidates(
            record.evidence_id, scan_id, include_deleted=include_deleted
        )
        indexed = self._indexed_artifacts(record.evidence_id)
        candidates: list[ArtifactCandidate] = []
        for entry in entries:
            candidate = classify_entry(entry, evidence_id=record.evidence_id)
            if candidate is None:
                continue
            candidate.artifact_id = self._artifact_id_for_entry(
                record.evidence_id, entry.id
            )
            known = indexed.get(entry.id)
            if known is not None:
                candidate.artifact_id = known.artifact_id
                candidate.state = known.status
                candidate.index_status = known.status
                candidate.records_indexed = known.records_indexed
                candidate.parse_errors = known.parse_errors
                candidate.backend = known.backend
                candidate.sidecars = known.sidecars
                candidate.signature_status = (
                    "valid" if known.status in {"ready", "partial"} else "unverified"
                )
            else:
                candidate.sidecars = [
                    name for name, _, _ in self._resolve_sidecars(record, entry)
                ]
            candidate.parser_supported = backend_for(
                candidate.artifact_type
            ).supported
            if candidate.artifact_type == "webcache":
                candidate.parser_supported = self._webcache_available()
            if browser and candidate.browser != browser:
                continue
            if artifact_type and candidate.artifact_type != artifact_type:
                continue
            candidates.append(candidate)
        candidates.sort(
            key=lambda item: (
                0 if item.browser == "webcache" else 1,
                0 if item.browser == "chromium" else 1,
                item.user or "",
                item.path.lower(),
            )
        )
        return candidates

    @staticmethod
    def _webcache_available() -> bool:
        try:
            import dissect.esedb  # noqa: F401

            return True
        except Exception:
            return False

    def _resolve_sidecars(self, record, entry) -> list[tuple[str, int | None, str]]:
        scan_id = self._scan_id(record)
        parent = entry.parent_path
        out: list[tuple[str, int | None, str]] = []
        for name in sidecar_names(entry):
            rows = self.index_store.find_entries_by_basename(
                record.evidence_id, scan_id, name, 5
            )
            for row in rows:
                if row.full_path == f"{parent}/{name}":
                    out.append((name, row.id, row.full_path))
                    break
        return out

    EXPECTED_ARTIFACT_TYPES = (
        ("webcache", "IE / Legacy Edge WebCacheV01.dat"),
        ("chromium_history", "Edge / Chrome User Data <profile>/History"),
        ("firefox_places", "Firefox places.sqlite"),
    )

    def coverage(
        self, record, *, candidates: list[ArtifactCandidate] | None = None
    ) -> list[dict[str, Any]]:
        """Report every expected artifact type as present/indexed/not_present."""
        items = (
            candidates
            if candidates is not None
            else self.discover(record, include_deleted=True)
        )
        by_type: dict[str, list[ArtifactCandidate]] = {}
        for item in items:
            by_type.setdefault(item.artifact_type, []).append(item)
        coverage: list[dict[str, Any]] = []
        for artifact_type, label in self.EXPECTED_ARTIFACT_TYPES:
            found = by_type.get(artifact_type, [])
            indexed = [i for i in found if i.state in {"ready", "partial"}]
            if not found:
                status = "not_present"
            elif indexed:
                status = "indexed"
            else:
                status = "present"
            coverage.append(
                {
                    "artifact_type": artifact_type,
                    "label": label,
                    "status": status,
                    "candidates": len(found),
                    "indexed": len(indexed),
                    "browsers": sorted({i.browser for i in found}),
                    "users": sorted({i.user for i in found if i.user}),
                    "parser_supported": all(
                        i.parser_supported for i in found
                    )
                    if found
                    else True,
                }
            )
        return coverage

    def list_artifacts(
        self,
        record,
        *,
        browser: str | None = None,
        artifact_type: str | None = None,
        include_deleted: bool = False,
        page: int = 1,
        page_size: int | None = None,
    ) -> RecordPage:
        page, size = self._validate_page(page, page_size, self.settings)
        candidates = self.discover(
            record,
            browser=browser,
            artifact_type=artifact_type,
            include_deleted=include_deleted,
        )
        total = len(candidates)
        start = (page - 1) * size
        page_obj = _CandidatePage(
            items=candidates[start : start + size],
            total=total,
            page=page,
            page_size=size,
        )
        page_obj.coverage = self.coverage(record, candidates=candidates)
        return page_obj

    # ------------------------------------------------------------------
    # indexing
    # ------------------------------------------------------------------
    def start_index(
        self,
        record,
        entry_id: int,
        *,
        recover_sidecars: bool = True,
        rebuild: bool = False,
    ) -> dict[str, Any]:
        scan_id = self._scan_id(record)
        entry = self.indexer.tree_entry(record, entry_id)
        if entry.entry_type != "file":
            raise BrowserArtifactRejected(
                "browser indexing only accepts files",
                code="browser_directory_rejected",
            )
        if entry.inode is None and entry.backend_type != "ad1":
            raise BrowserArtifactRejected(
                "entry has no MFT/inode and cannot be extracted",
                code="browser_entry_without_inode",
            )
        candidate = classify_entry(entry, evidence_id=record.evidence_id)
        if candidate is None:
            raise BrowserArtifactRejected(
                "entry does not look like a supported browser artifact",
                code="browser_not_candidate",
            )
        backend_cls = backend_for(candidate.artifact_type)
        if not backend_cls.supported:
            raise BackendUnavailable(
                "no parser backend is available for this artifact type",
                details={"artifact_type": candidate.artifact_type},
            )
        if (
            candidate.artifact_type == "webcache"
            and not self._webcache_available()
        ):
            raise BackendUnavailable(
                "WebCache ESE backend is unavailable",
                details={
                    "backend": "dissect.esedb",
                    "hint": "pip install dissect.esedb==3.18",
                },
            )
        size_limit = int(self.settings.browser_max_artifact_size)
        if entry.size is not None and int(entry.size) > size_limit:
            raise BrowserArtifactRejected(
                "artifact exceeds the configured maximum size",
                code="browser_artifact_too_large",
                details={"size": entry.size, "limit": size_limit},
            )
        artifact_id = self._artifact_id_for_entry(record.evidence_id, entry.id)
        existing = self.store.find_by_entry(record.evidence_id, entry.id)
        if (
            existing is not None
            and not rebuild
            and existing.status in {"ready", "partial"}
            and existing.schema_version == BROWSER_SCHEMA_VERSION
            and existing.parser_version == self.settings.browser_parser_version
            and self._cached_copy_valid(existing, entry)
        ):
            return {
                "started": False,
                "cached": True,
                "artifact": existing.to_dict(),
                "note": "existing browser index is valid; nothing was re-extracted",
            }
        limit = max(1, int(self.settings.browser_max_concurrent_jobs)) + max(
            0, int(self.settings.browser_max_queued_jobs)
        )
        with self._lock:
            running_future = self._futures.get(artifact_id)
            if running_future is not None and not running_future.done():
                return {
                    "started": False,
                    "cached": False,
                    "artifact": existing.to_dict() if existing is not None else None,
                    "note": "browser index already running in this process",
                }
            lock_fd = self.job_locks.try_acquire(artifact_id)
            if lock_fd is None:
                return {
                    "started": False,
                    "cached": False,
                    "artifact": existing.to_dict() if existing is not None else None,
                    "note": "browser index is already running in another process",
                }
            active = self._active_jobs()
            if active >= limit:
                self.job_locks.release(lock_fd)
                raise BrowserArtifactRejected(
                    "too many browser index jobs are queued or running",
                    code="browser_queue_full",
                    details={"limit": limit},
                )
        sidecars = self._resolve_sidecars(record, entry) if recover_sidecars else []
        artifact = SourceArtifact(
            artifact_id=artifact_id,
            evidence_id=record.evidence_id,
            entry_id=entry.id,
            inode=entry.inode,
            evidence_path=entry.full_path,
            filename=entry.basename,
            browser=candidate.browser,
            artifact_type=candidate.artifact_type,
            user=candidate.user,
            profile_name=candidate.profile_name,
            size=entry.size,
            sha256=None,
            sidecars=[name for name, _, _ in sidecars],
            sidecars_used=[],
            extract_relpath=None,
            backend=backend_cls.name,
            parser_version=self.settings.browser_parser_version,
            schema_version=BROWSER_SCHEMA_VERSION,
            status="queued",
            phase="queued",
            warnings=list(candidate.warnings),
            created_at=_now(),
        )
        if existing is not None:
            artifact.created_at = existing.created_at
        try:
            self.store.upsert_artifact(artifact)
            with self._lock:
                future = self._executor.submit(
                    self._run_index,
                    artifact_id,
                    record.evidence_id,
                    entry.id,
                    recover_sidecars,
                )
                self._futures[artifact_id] = future
                future.add_done_callback(
                    lambda _f, key=artifact_id, fd=lock_fd: self._finish_job(
                        key, fd
                    )
                )
        except Exception:
            self.job_locks.release(lock_fd)
            raise
        self.audit.event(
            "browser_index_start",
            evidence_id=record.evidence_id,
            request_id=get_correlation_id(),
            details={
                "artifact_id": artifact_id,
                "entry_id": entry.id,
                "inode": entry.inode,
                "browser": candidate.browser,
                "artifact_type": candidate.artifact_type,
                "rebuild": bool(rebuild),
                "recover_sidecars": bool(recover_sidecars),
            },
        )
        return {
            "started": True,
            "cached": False,
            "artifact": artifact.to_dict(),
            "note": "browser index job started",
        }

    def _active_jobs(self) -> int:
        with self.store._connect() as connection:
            return int(
                connection.execute(
                    "SELECT COUNT(*) AS n FROM browser_artifacts "
                    "WHERE status IN ('queued','running')"
                ).fetchone()["n"]
            )

    def _forget(self, artifact_id: str) -> None:
        with self._lock:
            self._futures.pop(artifact_id, None)

    def _finish_job(self, artifact_id: str, lock_fd: int) -> None:
        self._forget(artifact_id)
        self.job_locks.release(lock_fd)

    def artifact_tab_state(self, evidence_id: str, artifact_id: str) -> dict[str, Any]:
        artifact = self.store.get_artifact(artifact_id)
        if artifact.evidence_id != evidence_id:
            raise BrowserArtifactRejected(
                "browser artifact does not belong to this evidence",
                code="browser_evidence_mismatch",
            )
        counts = self.store.artifact_tab_counts(evidence_id, artifact_id)
        supported = backend_for(artifact.artifact_type).supported
        if artifact.artifact_type == "webcache":
            supported = supported and self._webcache_available()
        states: dict[str, str] = {}
        for tab in ("downloads", "history", "cache", "profiles"):
            if counts.get(tab, 0) > 0:
                states[tab] = "populated"
            elif not supported and tab in {"downloads", "history", "cache"}:
                states[tab] = "not_supported"
            elif artifact.status == "failed":
                states[tab] = "parse_failed"
            else:
                states[tab] = "empty"
        # Downloads is the primary view where available; otherwise open the
        # first populated tab (for example Firefox places.sqlite has history,
        # not downloads).
        default_tab = "downloads"
        for tab in ("downloads", "history", "cache", "profiles"):
            if counts.get(tab, 0) > 0:
                default_tab = tab
                break
        return {
            "counts": counts,
            "tab_states": states,
            "default_tab": default_tab,
            "downloads_supported": artifact.artifact_type != "firefox_places" and supported,
            "firefox_downloads_note": (
                "Firefox places.sqlite chứa lịch sử; tải xuống của Firefox chưa được "
                "hỗ trợ vì FirefoxDownloadsBackend chưa được đăng ký."
                if artifact.artifact_type == "firefox_places" else ""
            ),
        }

    def status(self, artifact_id: str) -> dict[str, Any]:
        artifact = self.store.get_artifact(artifact_id)
        data = artifact.to_dict()
        data["elapsed_seconds"] = self._elapsed(artifact)
        return data

    @staticmethod
    def _elapsed(artifact: SourceArtifact) -> float | None:
        if not artifact.started_at:
            return None
        end = artifact.completed_at or _now()
        try:
            start = datetime.fromisoformat(artifact.started_at.replace("Z", "+00:00"))
            finish = datetime.fromisoformat(end.replace("Z", "+00:00"))
        except ValueError:
            return None
        if start.tzinfo is None:
            start = start.replace(tzinfo=timezone.utc)
        if finish.tzinfo is None:
            finish = finish.replace(tzinfo=timezone.utc)
        return round((finish - start).total_seconds(), 2)

    def _cached_copy_valid(self, artifact: SourceArtifact, entry=None) -> bool:
        if not artifact.extract_relpath:
            return False
        if entry is not None:
            if (
                artifact.evidence_id != entry.evidence_id
                or artifact.evidence_path != entry.full_path
                or (artifact.inode is not None and artifact.inode != entry.inode)
            ):
                return False
        try:
            path = self._validate_extracted(
                str(self.settings.var_dir / artifact.extract_relpath),
                self.evidence.get(artifact.evidence_id).case_id,
            )
        except DFIRError:
            return False
        try:
            if artifact.sha256:
                sha, size = _sha256_file(path)
                return sha == artifact.sha256 and (
                    artifact.size is None or size == artifact.size
                )
        except OSError:
            return False
        return path.exists()

    def _run_index(
        self,
        artifact_id: str,
        evidence_id: str,
        entry_id: int,
        recover_sidecars: bool,
    ) -> None:
        started = time.monotonic()
        deadline = started + float(self.settings.browser_parser_timeout)
        artifact: SourceArtifact | None = None
        try:
            artifact = self.store.get_artifact(artifact_id)
            artifact.started_at = _now()
            self.store.update_phase(artifact_id, "extracting")
            record = self.evidence.get(evidence_id)
            entry = self.indexer.tree_entry(record, entry_id)
            workdir = self._workdir(artifact_id, record.case_id)
            primary, reused, note = self._prepare_copy(
                artifact, record, entry, workdir, recover_sidecars
            )
            size = primary.stat().st_size
            if size > int(self.settings.browser_max_artifact_size):
                self._fail(
                    artifact,
                    code="browser_artifact_too_large",
                    message=f"file size {size} exceeds the configured maximum",
                )
                return
            self.store.update_phase(artifact_id, "validating")
            sha256, hashed = _sha256_file(primary)
            header = inspect_artifact_header(primary)
            expected = "ese" if artifact.artifact_type == "webcache" else "sqlite"
            warnings = list(artifact.warnings)
            if note:
                warnings.append(note)
            artifact.sha256 = sha256
            artifact.size = hashed
            artifact.extract_relpath = str(
                primary.resolve().relative_to(self.settings.var_dir.resolve())
            )
            if not header.signature_valid:
                self._fail(
                    artifact,
                    code="browser_invalid_signature",
                    message=header.detail or "unrecognized database signature",
                )
                return
            if header.format != expected:
                self._fail(
                    artifact,
                    code="browser_signature_mismatch",
                    message=(
                        f"expected a {expected} database but found {header.format}"
                    ),
                )
                return
            artifact.warnings = warnings
            self.store.update_phase(artifact_id, "parsing")
            profile_id = profile_id_for(
                evidence_id,
                artifact.browser,
                artifact.user,
                artifact.profile_name,
            )
            backend = backend_for(artifact.artifact_type)(
                primary,
                settings=self.settings,
                profile_id=profile_id,
                artifact_id=artifact_id,
            )
            outcome = backend.parse(deadline)
            self.store.update_phase(artifact_id, "indexing")
            warnings.extend(outcome.warnings)
            for visit in outcome.visits:
                visit.user = artifact.user
            for download in outcome.downloads:
                download.user = artifact.user
            for cache in outcome.cache:
                cache.user = artifact.user
            visits = outcome.visits[: int(self.settings.browser_max_records)]
            downloads = outcome.downloads[: int(self.settings.browser_max_records)]
            cache = outcome.cache[: int(self.settings.browser_max_records)]
            counts = self.store.insert_records(
                visits=visits, downloads=downloads, cache=cache
            )
            profile = BrowserProfileRow(
                profile_id=profile_id,
                evidence_id=evidence_id,
                artifact_id=artifact_id,
                user=artifact.user or outcome.profile.get("user"),
                browser=artifact.browser,
                profile_name=artifact.profile_name
                or outcome.profile.get("profile_name"),
                source_path=artifact.evidence_path,
                artifact_types=[artifact.artifact_type],
                warnings=list(dict.fromkeys(warnings)),
            )
            self.store.upsert_profile(profile)
            if outcome.errors:
                self.store.insert_errors(artifact_id, outcome.errors)
            times = [
                item.visit_time_utc
                for item in visits
                if item.visit_time_utc
            ] + [
                item.start_time_utc
                for item in downloads
                if item.start_time_utc
            ] + [
                item.accessed_time_utc
                for item in cache
                if item.accessed_time_utc
            ]
            artifact.records_seen = outcome.records_seen
            artifact.records_indexed = (
                counts["visits"] + counts["downloads"] + counts["cache"]
            )
            artifact.parse_errors = len(outcome.errors)
            artifact.first_record_time = min(times) if times else None
            artifact.last_record_time = max(times) if times else None
            artifact.phase = "ready"
            artifact.completed_at = _now()
            if artifact.parse_errors and artifact.records_indexed:
                artifact.status = "partial"
                artifact.error_code = "browser_parse_errors"
                artifact.error_message = (
                    f"{artifact.parse_errors} record(s) could not be parsed"
                )
            elif not artifact.records_indexed and artifact.parse_errors:
                artifact.status = "failed"
                artifact.error_code = "browser_no_records"
                artifact.error_message = "no usable records were parsed"
            else:
                artifact.status = "ready"
            if artifact.artifact_type == "webcache":
                artifact.sidecars_used = []
                if artifact.sidecars:
                    warnings.append(
                        "ESE transaction logs were detected but are not replayed; "
                        "the base database was parsed as-is"
                    )
            else:
                artifact.sidecars_used = [
                    name for name in artifact.sidecars
                    if (workdir / name).exists()
                ]
            artifact.warnings = list(dict.fromkeys(warnings))
            self.store.finish_artifact(artifact)
        except BackendUnavailable as exc:
            if artifact is None:
                artifact = self.store.get_artifact(artifact_id)
            self._fail(artifact, code=exc.code, message=str(exc))
        except DFIRError as exc:
            if artifact is None:
                artifact = self.store.get_artifact(artifact_id)
            self._fail(
                artifact,
                code=getattr(exc, "code", "browser_error"),
                message=str(exc),
            )
        except Exception as exc:  # noqa: BLE001 - job isolation
            logger.exception("browser index %s failed", artifact_id)
            if artifact is None:
                try:
                    artifact = self.store.get_artifact(artifact_id)
                except Exception:
                    artifact = None
            if artifact is not None:
                self._fail(
                    artifact,
                    code="browser_internal_error",
                    message=redact_text(str(exc))[:500],
                )
        finally:
            self.audit.event(
                "browser_index_finish",
                evidence_id=evidence_id,
                request_id=get_correlation_id(),
                details={
                    "artifact_id": artifact_id,
                    "entry_id": entry_id,
                    "status": artifact.status if artifact else "unknown",
                    "records_seen": artifact.records_seen if artifact else 0,
                    "records_indexed": artifact.records_indexed if artifact else 0,
                    "parse_errors": artifact.parse_errors if artifact else 0,
                    "duration_ms": round((time.monotonic() - started) * 1000.0, 1),
                },
            )

    def _workdir(self, artifact_id: str, case_id: str) -> Path:
        directory = self.policy.case_exports_dir(case_id) / "browser" / artifact_id
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(directory, 0o700)
        except OSError:
            pass
        return directory

    def _prepare_copy(
        self,
        artifact: SourceArtifact,
        record,
        entry,
        workdir: Path,
        recover_sidecars: bool,
    ) -> tuple[Path, bool, str | None]:
        if artifact.extract_relpath and artifact.sha256:
            candidate = self.settings.var_dir / artifact.extract_relpath
            try:
                resolved = self._validate_extracted(str(candidate), record.case_id)
                sha256, size = _sha256_file(resolved)
            except (DFIRError, OSError):
                note = "previous working copy was missing or unsafe; re-extracted"
            else:
                if sha256 == artifact.sha256 and (
                    artifact.size is None or size == artifact.size
                ):
                    return resolved, True, "reused the existing working copy"
                note = "previous working copy changed; re-extracted"
        else:
            note = None
        extraction = self.filesystem.extract_entry(record, entry, record.case_id)
        source = Path(extraction.output_path)
        for stale in workdir.iterdir():
            if stale.is_file() and not stale.is_symlink():
                stale.unlink()
        destination = workdir / entry.basename
        shutil.move(str(source), str(destination))
        os.chmod(destination, 0o600)
        if recover_sidecars and artifact.artifact_type != "webcache":
            self._copy_sidecars(record, entry, workdir)
        return destination, False, note

    def _copy_sidecars(self, record, entry, workdir: Path) -> None:
        scan_id = self._scan_id(record)
        for name in sidecar_names(entry):
            rows = self.index_store.find_entries_by_basename(
                record.evidence_id, scan_id, name, 5
            )
            match = next(
                (row for row in rows
                 if row.full_path == f"{entry.parent_path}/{name}"),
                None,
            )
            if match is None or (match.inode is None and match.backend_type != "ad1"):
                continue
            try:
                extraction = self.filesystem.extract_entry(record, match, record.case_id)
                target = workdir / name
                if target.exists():
                    target.unlink()
                shutil.move(str(extraction.output_path), str(target))
                os.chmod(target, 0o600)
            except Exception as exc:  # noqa: BLE001 - sidecars are best effort
                logger.warning(
                    "browser sidecar %s could not be extracted: %s", name, exc
                )

    def _validate_extracted(self, path: str, case_id: str) -> Path:
        exports = self.policy.case_exports_dir(case_id)
        candidate = Path(path)
        try:
            info = os.lstat(candidate)
        except OSError as exc:
            raise BrowserArtifactRejected(
                "working copy is not accessible",
                code="browser_extract_missing",
                details={"error": str(exc)},
            ) from exc
        if stat.S_ISLNK(info.st_mode):
            raise BrowserArtifactRejected(
                "working copy must not be a symlink",
                code="browser_symlink_rejected",
            )
        try:
            resolved = candidate.resolve(strict=True)
        except OSError as exc:
            raise BrowserArtifactRejected(
                "working copy is not accessible",
                code="browser_extract_missing",
                details={"error": str(exc)},
            ) from exc
        if not resolved.is_relative_to(exports.resolve()):
            raise BrowserArtifactRejected(
                "working copy is outside the case export directory",
                code="browser_extract_outside_case",
            )
        if not resolved.is_file():
            raise BrowserArtifactRejected(
                "working copy is not a regular file",
                code="browser_extract_not_file",
            )
        return resolved

    def _fail(self, artifact: SourceArtifact, *, code: str, message: str) -> None:
        artifact.status = "failed"
        artifact.phase = "ready"
        artifact.error_code = code
        artifact.error_message = message[:500]
        artifact.completed_at = _now()
        artifact.warnings = list(
            dict.fromkeys([*artifact.warnings, message[:300]])
        )
        self.store.finish_artifact(artifact)

    # ------------------------------------------------------------------
    # queries
    # ------------------------------------------------------------------
    def _profiles_for(self, evidence_id: str, profile_ids: list[str] | None):
        known = {p.profile_id for p in self.store.list_profiles(evidence_id)}
        if not profile_ids:
            return None
        return [pid for pid in profile_ids if pid in known]

    def query_downloads(
        self,
        evidence_id: str,
        *,
        profile_ids: list[str] | None = None,
        query: str | None = None,
        domain: str | None = None,
        filename: str | None = None,
        extension: str | None = None,
        state: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        executable_only: bool = False,
        include_query_string: bool = False,
        page: int = 1,
        page_size: int | None = None,
        sort_dir: str = "desc",
        preset: str | None = None,
    ) -> RecordPage:
        page, size = self._validate_page(page, page_size, self.settings)
        text = self._validate_query(query)
        start = self._validate_time(time_from)
        end = self._validate_time(time_to)
        if start and end and start > end:
            raise BrowserArtifactRejected(
                "time_from must be before time_to",
                code="browser_invalid_time_range",
            )
        if sort_dir not in {"asc", "desc"}:
            raise BrowserArtifactRejected(
                "sort_dir must be asc or desc", code="browser_invalid_sort"
            )
        preset_obj = None
        if preset:
            preset_obj = get_preset(preset)
            if preset_obj is None:
                raise BrowserArtifactRejected(
                    "unknown preset", code="browser_unknown_preset"
                )
            if preset_obj.filters.get("executable_only"):
                executable_only = True
            if preset_obj.filters.get("states"):
                state = None
        result = self.store.query_downloads(
            evidence_id=evidence_id,
            profile_ids=self._profiles_for(evidence_id, profile_ids),
            query=text,
            domain=domain,
            filename=filename,
            extension=extension,
            state=state,
            time_from=start,
            time_to=end,
            executable_only=executable_only,
            include_query_string=include_query_string,
            page=page,
            page_size=size,
            sort_dir=sort_dir,
        )
        if preset_obj is not None:
            result = self._filter_preset(result, preset_obj, evidence_id, size)
        return result

    def _filter_preset(self, result, preset, evidence_id: str, page_size: int):
        post = preset.filters.get("post_filter")
        states = preset.filters.get("states")
        items = result.items
        if states:
            allowed = {s.lower() for s in states}
            items = [
                item for item in items
                if (item.get("state") or "unknown").lower() in allowed
            ]
        if post:
            if post == "deleted_target":
                items = [
                    item for item in items
                    if self._target_deleted(evidence_id, item)
                ]
            elif post == "recent_window":
                stamps = [i.get("start_time_utc") for i in items if i.get("start_time_utc")]
                latest = max(stamps) if stamps else None
                if latest:
                    from datetime import timedelta

                    moment = datetime.fromisoformat(latest.replace("Z", "+00:00"))
                    cutoff = (
                        moment - timedelta(hours=24)
                    ).isoformat(timespec="microseconds").replace("+00:00", "Z")
                    items = [
                        item for item in items
                        if item.get("start_time_utc") and item["start_time_utc"] >= cutoff
                    ]
            else:
                prepared = []
                for item in items:
                    enriched = dict(item)
                    enriched["host"] = normalize_url(item.get("url"), 2048)["host"]
                    prepared.append(enriched)
                items = [
                    item for item in prepared if apply_post_filter(post, item)
                ]
        return RecordPage(
            kind=result.kind,
            items=items[:page_size],
            total=len(items),
            page=result.page,
            page_size=result.page_size,
            sort_dir=result.sort_dir,
            warnings=[
                *result.warnings,
                f"preset {preset.rule_id}: indicator only, not a malware verdict",
            ],
        )

    def _target_deleted(self, evidence_id: str, item: dict[str, Any]) -> bool:
        try:
            result = self.correlate_download(
                evidence_id, int(item["download_id"])
            )
        except Exception:
            return False
        return any(hit.get("deleted") for hit in result["correlation"]["hits"])

    def query_history(
        self,
        evidence_id: str,
        *,
        profile_ids: list[str] | None = None,
        query: str | None = None,
        domain: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        include_query_string: bool = False,
        page: int = 1,
        page_size: int | None = None,
        sort_dir: str = "desc",
    ) -> RecordPage:
        page, size = self._validate_page(page, page_size, self.settings)
        text = self._validate_query(query)
        start = self._validate_time(time_from)
        end = self._validate_time(time_to)
        if sort_dir not in {"asc", "desc"}:
            raise BrowserArtifactRejected(
                "sort_dir must be asc or desc", code="browser_invalid_sort"
            )
        return self.store.query_visits(
            evidence_id=evidence_id,
            profile_ids=self._profiles_for(evidence_id, profile_ids),
            query=text,
            domain=domain,
            time_from=start,
            time_to=end,
            include_query_string=include_query_string,
            page=page,
            page_size=size,
            sort_dir=sort_dir,
        )

    def query_cache(
        self,
        evidence_id: str,
        *,
        profile_ids: list[str] | None = None,
        query: str | None = None,
        domain: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        include_query_string: bool = False,
        page: int = 1,
        page_size: int | None = None,
        sort_dir: str = "desc",
    ) -> RecordPage:
        page, size = self._validate_page(page, page_size, self.settings)
        text = self._validate_query(query)
        start = self._validate_time(time_from)
        end = self._validate_time(time_to)
        if sort_dir not in {"asc", "desc"}:
            raise BrowserArtifactRejected(
                "sort_dir must be asc or desc", code="browser_invalid_sort"
            )
        return self.store.query_cache(
            evidence_id=evidence_id,
            profile_ids=self._profiles_for(evidence_id, profile_ids),
            query=text,
            domain=domain,
            time_from=start,
            time_to=end,
            include_query_string=include_query_string,
            page=page,
            page_size=size,
            sort_dir=sort_dir,
        )

    def get_record(self, record_type: str, record_id: int) -> dict[str, Any]:
        try:
            numeric = int(record_id)
        except (TypeError, ValueError):
            raise BrowserArtifactRejected(
                "record_id must be an integer", code="browser_invalid_record_id"
            )
        if numeric < 1:
            raise BrowserArtifactRejected(
                "record_id must be positive", code="browser_invalid_record_id"
            )
        return self.store.get_record(record_type, numeric)

    def list_profiles(
        self,
        evidence_id: str,
        *,
        browser: str | None = None,
        page: int = 1,
        page_size: int | None = None,
    ) -> RecordPage:
        page, size = self._validate_page(page, page_size, self.settings)
        profiles = self.store.list_profiles(evidence_id, browser)
        total = len(profiles)
        start = (page - 1) * size
        return RecordPage(
            kind="profiles",
            items=profiles[start : start + size],
            total=total,
            page=page,
            page_size=size,
        )

    # ------------------------------------------------------------------
    # credential stores (metadata only)
    # ------------------------------------------------------------------
    def credential_stores(
        self, evidence_id: str, artifact_id: str
    ) -> dict[str, Any]:
        """Report credential-store files next to one browser artifact.

        Only presence, size, record counts and host/field names are returned.
        Passwords, cookie values, keys and tokens are never read.
        """
        from .credentials import (
            CREDENTIAL_FILES,
            analyze_store,
            empty_report,
        )

        artifact = self.store.get_artifact(artifact_id)
        if artifact.evidence_id != evidence_id:
            raise BrowserArtifactRejected(
                "browser artifact does not belong to this evidence",
                code="browser_evidence_mismatch",
            )
        scan_id = self._scan_id(self.evidence.get(evidence_id))
        parent = artifact.evidence_path.rsplit("/", 1)[0]
        record = self.evidence.get(evidence_id)
        partition_offset = getattr(record, "offset_sectors", None)
        if partition_offset is None and getattr(record, "layout", None):
            partition_offset = getattr(record.layout, "offset_sectors", None)
        if partition_offset is None and hasattr(record, "exposure_details"):
            partition_offset = record.exposure_details.get("partition_start_sectors")

        reports: list[dict[str, Any]] = []
        for name in CREDENTIAL_FILES:
            relative = f"{parent}/{name}"
            entries = self.index_store.find_entries_by_exact_path(
                evidence_id, scan_id, relative
            )
            if not entries:
                rep = empty_report(name, relative)
                rep.partition_offset = partition_offset
                rep.evidence_id = evidence_id
                reports.append(rep.to_dict())
                continue
            entry = entries[0]
            try:
                extraction = self.filesystem.extract_entry(record, entry, record.case_id)
                report = empty_report(name, entry.full_path)
                report.exists = True
                report.warnings = []
                report.size = int(entry.size) if entry.size is not None else None
                report.source_path = entry.full_path
                report.inode = entry.inode
                report.partition_offset = partition_offset
                report.offset_unit = "sectors"
                report.sha256 = getattr(extraction, "sha256", None)
                report.evidence_id = evidence_id
                report.extracted_at = getattr(extraction, "extracted_at", None)
                report.provenance = extraction.to_dict() if hasattr(extraction, "to_dict") else {}
                analyzed = analyze_store(Path(extraction.output_path), report)
            except Exception as exc:  # noqa: BLE001 - panel must not fail
                report = empty_report(name, entry.full_path)
                report.exists = True
                report.source_path = entry.full_path
                report.inode = entry.inode
                report.partition_offset = partition_offset
                report.warnings.append(f"could not inspect: {exc}")
                analyzed = report
            reports.append(analyzed.to_dict())
        present = [item for item in reports if item["exists"]]
        return {
            "trust": "untrusted_evidence_data",
            "evidence_id": evidence_id,
            "artifact_id": artifact_id,
            "profile_path": parent,
            "stores": reports,
            "present_count": len(present),
            "total_count": len(reports),
            "note": (
                "Metadata only. Saved passwords, cookie values, keys and tokens "
                "are never decrypted or displayed."
            ),
        }

    def analyze_credentials(
        self,
        evidence_id: str,
        *,
        artifact_id: str | None = None,
        mask_sensitive: bool = True,
        browser_filter: str | None = None,
        profile_filter: str | None = None,
        query: str | None = None,
        protection_filter: str | None = None,
    ) -> CredentialAnalysisResult:
        """Analyze saved browser credentials across profiles in this evidence.

        Forensic rules strictly enforced:
        - Passwords, encryption keys and raw secrets are never decrypted, executed or displayed.
        - Usernames are masked by default (mask_sensitive=True).
        - Protection status is verified against supporting evidence (or marked UNKNOWN).
        - Complete provenance (source path, inode, partition offset, SHA-256) is recorded.
        """
        from .credentials import (
            CREDENTIAL_FILES,
            SQLITE_STORES,
            analyze_store,
            empty_report,
            inspect_local_state,
            parse_chromium_logins,
            parse_firefox_logins,
            METADATA_ONLY_NOTE,
        )
        from .detector import identify_browser_details, user_from_path
        from .models import CredentialAnalysisResult, CredentialRecord

        record = self.evidence.get(evidence_id)
        scan_id = self._scan_id(record)
        partition_offset = getattr(record, "offset_sectors", None)
        if partition_offset is None and getattr(record, "layout", None):
            partition_offset = getattr(record.layout, "offset_sectors", None)
        if partition_offset is None and hasattr(record, "exposure_details"):
            partition_offset = record.exposure_details.get("partition_start_sectors")

        profile_paths: list[str] = []
        if artifact_id:
            artifact = self.store.get_artifact(artifact_id)
            if artifact.evidence_id != evidence_id:
                raise BrowserArtifactRejected(
                    "browser artifact does not belong to this evidence",
                    code="browser_evidence_mismatch",
                )
            parent = artifact.evidence_path.rsplit("/", 1)[0]
            profile_paths.append(parent)
        else:
            seen_parents: set[str] = set()
            for art in self.store.list_artifacts(evidence_id):
                parent = art.evidence_path.rsplit("/", 1)[0]
                if parent not in seen_parents:
                    seen_parents.add(parent)
                    profile_paths.append(parent)

            candidates = self.index_store.find_browser_artifact_candidates(
                evidence_id, scan_id, include_deleted=False
            )
            for c in candidates:
                parent = c.full_path.rsplit("/", 1)[0]
                if parent not in seen_parents:
                    seen_parents.add(parent)
                    profile_paths.append(parent)

            if hasattr(self.index_store, "find_credential_artifact_candidates"):
                cred_candidates = self.index_store.find_credential_artifact_candidates(
                    evidence_id, scan_id, include_deleted=False
                )
                for c in cred_candidates:
                    parent = c.full_path.rsplit("/", 1)[0]
                    if parent not in seen_parents:
                        seen_parents.add(parent)
                        profile_paths.append(parent)

        all_records: list[CredentialRecord] = []
        stores_reports: list[Any] = []
        warnings: list[str] = []
        browsers_found: set[str] = set()
        profiles_found: set[str] = set()

        for prof_path in profile_paths:
            brand, engine, detected_profile, brand_label = identify_browser_details(prof_path)
            profile_name = detected_profile or prof_path.rsplit("/", 1)[-1]
            os_user = user_from_path(prof_path)

            if brand != "unknown":
                browsers_found.add(brand_label)
            if profile_name:
                profiles_found.add(profile_name)

            local_state_info = None
            if engine == "chromium":
                user_data_path = prof_path.rsplit("/", 1)[0] if "/User Data/" in prof_path else prof_path
                ls_candidates = [f"{user_data_path}/Local State", f"{prof_path}/Local State"]
                for ls_path in ls_candidates:
                    ls_entries = self.index_store.find_entries_by_exact_path(evidence_id, scan_id, ls_path)
                    if ls_entries:
                        try:
                            ls_ext = self.filesystem.extract_entry(record, ls_entries[0], record.case_id)
                            local_state_info = inspect_local_state(Path(ls_ext.output_path))
                            break
                        except Exception as exc:
                            warnings.append(f"could not inspect Local State at {ls_path}: {exc}")

            has_key4 = False
            has_key3 = False
            if engine == "gecko" or brand == "firefox":
                k4_entries = self.index_store.find_entries_by_exact_path(evidence_id, scan_id, f"{prof_path}/key4.db")
                has_key4 = bool(k4_entries)
                k3_entries = self.index_store.find_entries_by_exact_path(evidence_id, scan_id, f"{prof_path}/key3.db")
                has_key3 = bool(k3_entries)

            for name in CREDENTIAL_FILES:
                relpath = f"{prof_path}/{name}"
                entries = self.index_store.find_entries_by_exact_path(evidence_id, scan_id, relpath)
                if not entries:
                    continue
                entry = entries[0]
                report = empty_report(name, entry.full_path)
                report.exists = True
                report.size = int(entry.size) if entry.size is not None else None
                report.source_path = entry.full_path
                report.inode = entry.inode
                report.partition_offset = partition_offset
                report.offset_unit = "sectors"
                report.evidence_id = evidence_id

                extracted_path = None
                try:
                    if name in SQLITE_STORES:
                        for s_suffix in ("-wal", "-shm"):
                            sidecar_rel = f"{prof_path}/{name}{s_suffix}"
                            sc_entries = self.index_store.find_entries_by_exact_path(evidence_id, scan_id, sidecar_rel)
                            if sc_entries:
                                try:
                                    self.filesystem.extract_entry(record, sc_entries[0], record.case_id)
                                except Exception:
                                    pass

                    extraction = self.filesystem.extract_entry(record, entry, record.case_id)
                    report.exists = True
                    report.warnings = []
                    report.sha256 = getattr(extraction, "sha256", None)
                    report.extracted_at = getattr(extraction, "extracted_at", None)
                    report.provenance = extraction.to_dict() if hasattr(extraction, "to_dict") else {}
                    extracted_path = Path(extraction.output_path)
                    analyzed = analyze_store(extracted_path, report)
                except Exception as exc:
                    report.warnings.append(f"could not extract or inspect store: {exc}")
                    analyzed = report

                stores_reports.append(analyzed)

                if extracted_path and extracted_path.is_file():
                    context = {
                        "brand": brand,
                        "brand_label": brand_label,
                        "engine": engine,
                        "profile": profile_name,
                        "user": os_user,
                        "source_path": entry.full_path,
                        "entry_id": entry.id,
                        "inode": entry.inode,
                        "partition_offset": partition_offset,
                        "offset_unit": "sectors",
                        "sha256": report.sha256,
                        "evidence_id": evidence_id,
                        "extracted_at": report.extracted_at,
                        "provenance": report.provenance,
                    }
                    if name in {"Login Data", "Login Data For Account"}:
                        cr_records = parse_chromium_logins(
                            extracted_path,
                            context,
                            mask_sensitive=mask_sensitive,
                            local_state_info=local_state_info,
                        )
                        all_records.extend(cr_records)
                    elif name in {"logins.json", "logins-backup.json"}:
                        ff_records = parse_firefox_logins(
                            extracted_path,
                            context,
                            mask_sensitive=mask_sensitive,
                            has_key4=has_key4,
                            has_key3=has_key3,
                        )
                        all_records.extend(ff_records)

        filtered: list[CredentialRecord] = []
        for r in all_records:
            if browser_filter:
                bf = browser_filter.strip().lower()
                if bf not in r.brand.lower() and bf not in r.browser.lower() and bf not in r.engine.lower():
                    continue
            if profile_filter:
                pf = profile_filter.strip().lower()
                if pf not in r.profile.lower():
                    continue
            if protection_filter:
                pt = protection_filter.strip().upper()
                if pt != r.protection_status.upper():
                    continue
            if query:
                q = query.strip().lower()
                matched = (
                    q in r.website.lower()
                    or (r.action_url and q in r.action_url.lower())
                    or (r.username_masked and q in r.username_masked.lower())
                    or (r.username_raw and q in r.username_raw.lower())
                    or q in r.profile.lower()
                )
                if not matched:
                    continue
            filtered.append(r)

        prot_counts: dict[str, int] = {}
        for r in filtered:
            prot_counts[r.protection_status] = prot_counts.get(r.protection_status, 0) + 1

        overall_prov = {
            "evidence_id": evidence_id,
            "partition_offset": partition_offset,
            "offset_unit": "sectors",
            "profiles_inspected": len(profile_paths),
            "stores_found": len([s for s in stores_reports if getattr(s, "exists", False)]),
            "timestamp": _now(),
        }

        return CredentialAnalysisResult(
            evidence_id=evidence_id,
            records=filtered,
            stores=stores_reports,
            total_records=len(filtered),
            browsers_found=sorted(browsers_found),
            profiles_found=sorted(profiles_found),
            protection_summary=prot_counts,
            warnings=warnings,
            note=METADATA_ONLY_NOTE,
            provenance=overall_prov,
        )

    # ------------------------------------------------------------------
    # explicit credential reveal (opt-in, audited, never inline HTML)
    # ------------------------------------------------------------------
    def reveal_credentials(
        self,
        evidence_id: str,
        *,
        artifact_id: str | None = None,
        browser_filter: str | None = None,
        profile_filter: str | None = None,
        query: str | None = None,
        master_password: str = "",
    ) -> CredentialRevealResult:
        """Decrypt saved usernames and passwords for an explicit analyst request.

        This is the only service entry point that returns credential plaintext.
        It is gated by ``settings.credential_reveal_enabled`` (environment
        ``DFIR_CREDENTIAL_REVEAL``, default off), records one audit event with
        counts and identifiers only, and never puts a secret in an error, a log
        line or the audit log.

        Callers must not render the result as HTML; the web layer writes it to a
        ``0600`` file under the case export directory and returns the path.
        """
        from .credentials import empty_report
        from .credentials_crypto import (
            MAX_RECORDS,
            STATUS_OK,
            FirefoxKey,
            RevealedCredential,
            load_chromium_key,
            load_firefox_key,
        )
        from .detector import identify_browser_details
        from .models import CredentialRevealResult

        if not getattr(self.settings, "credential_reveal_enabled", False):
            raise BrowserArtifactRejected(
                "credential reveal is disabled; set DFIR_CREDENTIAL_REVEAL=1 on "
                "the analysis host to enable explicit decryption",
                code="credential_reveal_disabled",
            )

        record = self.evidence.get(evidence_id)
        scan_id = self._scan_id(record)
        partition_offset = getattr(record, "offset_sectors", None)
        if partition_offset is None and getattr(record, "layout", None):
            partition_offset = getattr(record.layout, "offset_sectors", None)
        if partition_offset is None and hasattr(record, "exposure_details"):
            partition_offset = record.exposure_details.get("partition_start_sectors")

        limit = max(
            1,
            min(
                int(getattr(self.settings, "credential_reveal_max_records", MAX_RECORDS)),
                MAX_RECORDS,
            ),
        )
        max_chars = int(getattr(self.settings, "credential_reveal_max_chars", 4096))

        profile_paths = self._credential_profile_paths(
            evidence_id, scan_id, artifact_id
        )

        records: list[RevealedCredential] = []
        key_status: list[dict[str, str]] = []
        warnings: list[str] = []
        browsers_found: set[str] = set()
        profiles_found: set[str] = set()
        truncated = False

        for prof_path in profile_paths:
            brand, engine, detected_profile, brand_label = identify_browser_details(
                prof_path
            )
            profile_name = detected_profile or prof_path.rsplit("/", 1)[-1]
            os_user = user_from_path(prof_path)
            if brand != "unknown":
                browsers_found.add(brand_label)
            if profile_name:
                profiles_found.add(profile_name)

            chromium_key = None
            firefox_key = FirefoxKey(
                "unavailable", "not a Firefox profile", None, None
            )
            if engine == "chromium":
                user_data_path = (
                    prof_path.rsplit("/", 1)[0]
                    if "/User Data/" in prof_path
                    else prof_path
                )
                local_state = None
                for candidate in (
                    f"{user_data_path}/Local State",
                    f"{prof_path}/Local State",
                ):
                    entries = self.index_store.find_entries_by_exact_path(
                        evidence_id, scan_id, candidate
                    )
                    if not entries:
                        continue
                    try:
                        extraction = self.filesystem.extract_entry(
                            record, entries[0], record.case_id
                        )
                        local_state = Path(extraction.output_path)
                        break
                    except Exception as exc:  # noqa: BLE001 - panel must not fail
                        warnings.append(
                            "Local State could not be extracted: "
                            f"{type(exc).__name__}"
                        )
                chromium_key = load_chromium_key(local_state)
                key_status.append(
                    {
                        "profile": profile_name,
                        "browser": brand_label,
                        "key": "oscrypt",
                        "status": chromium_key.status,
                        "details": chromium_key.details,
                    }
                )
            elif engine == "gecko":
                key4_path = None
                entries = self.index_store.find_entries_by_exact_path(
                    evidence_id, scan_id, f"{prof_path}/key4.db"
                )
                if entries:
                    try:
                        extraction = self.filesystem.extract_entry(
                            record, entries[0], record.case_id
                        )
                        key4_path = Path(extraction.output_path)
                    except Exception as exc:  # noqa: BLE001
                        warnings.append(
                            f"key4.db could not be extracted: {type(exc).__name__}"
                        )
                firefox_key = load_firefox_key(key4_path, master_password)
                key_status.append(
                    {
                        "profile": profile_name,
                        "browser": brand_label,
                        "key": "nss-sdrm",
                        "status": firefox_key.status,
                        "details": firefox_key.details,
                    }
                )

            for name in ("Login Data", "Login Data For Account", "logins.json"):
                relpath = f"{prof_path}/{name}"
                entries = self.index_store.find_entries_by_exact_path(
                    evidence_id, scan_id, relpath
                )
                if not entries:
                    continue
                entry = entries[0]
                report = empty_report(name, entry.full_path)
                report.exists = True
                report.size = int(entry.size) if entry.size is not None else None
                report.source_path = entry.full_path
                report.inode = entry.inode
                report.partition_offset = partition_offset
                report.evidence_id = evidence_id

                extracted_path = None
                try:
                    extraction = self.filesystem.extract_entry(
                        record, entry, record.case_id
                    )
                    extracted_path = Path(extraction.output_path)
                    report.sha256 = getattr(extraction, "sha256", None)
                except Exception as exc:  # noqa: BLE001
                    warnings.append(
                        f"{name} could not be extracted: {type(exc).__name__}"
                    )

                if extracted_path is None or not extracted_path.is_file():
                    continue

                context = {
                    "brand": brand,
                    "engine": engine,
                    "profile": profile_name,
                    "user": os_user,
                    "source_path": entry.full_path,
                    "source_name": name,
                    "inode": entry.inode,
                    "partition_offset": partition_offset,
                    "sha256": report.sha256,
                    "evidence_id": evidence_id,
                }
                if name in {"Login Data", "Login Data For Account"}:
                    new_records = self._reveal_chromium_rows(
                        extracted_path,
                        context,
                        chromium_key,
                        limit - len(records),
                        max_chars,
                    )
                else:
                    new_records = self._reveal_firefox_rows(
                        extracted_path,
                        context,
                        firefox_key,
                        limit - len(records),
                        max_chars,
                    )
                for item in new_records:
                    if browser_filter:
                        needle = browser_filter.strip().lower()
                        if (
                            needle not in item.brand.lower()
                            and needle not in item.engine.lower()
                        ):
                            continue
                    if profile_filter:
                        if profile_filter.strip().lower() not in item.profile.lower():
                            continue
                    if query:
                        haystack = " ".join(
                            filter(
                                None,
                                [
                                    item.website,
                                    item.action_url,
                                    item.username,
                                    item.profile,
                                ],
                            )
                        ).lower()
                        if query.strip().lower() not in haystack:
                            continue
                    records.append(item)
                if len(records) >= limit:
                    truncated = True
                    break

        decrypted_users = sum(1 for r in records if r.username_status == STATUS_OK)
        decrypted_passes = sum(1 for r in records if r.password_status == STATUS_OK)

        self.audit.event(
            "browser_credentials_reveal",
            evidence_id=evidence_id,
            request_id=get_correlation_id(),
            details={
                "artifact_id": artifact_id,
                "profiles_inspected": len(profile_paths),
                "records": len(records),
                "decrypted_usernames": decrypted_users,
                "decrypted_passwords": decrypted_passes,
                "key_status": [
                    {"profile": item["profile"], "status": item["status"]}
                    for item in key_status
                ],
                "truncated": truncated,
            },
        )

        if truncated:
            warnings.append(
                f"record limit ({limit}) reached; the reveal is truncated"
            )

        return CredentialRevealResult(
            evidence_id=evidence_id,
            records=records,
            key_status=key_status,
            total_records=len(records),
            decrypted_usernames=decrypted_users,
            decrypted_passwords=decrypted_passes,
            browsers_found=sorted(browsers_found),
            profiles_found=sorted(profiles_found),
            warnings=warnings,
            note=(
                "Plaintext credentials produced by an explicit, audited "
                "analyst request. Passwords are never written to the audit "
                "log or application log."
            ),
        )

    def _credential_profile_paths(
        self, evidence_id: str, scan_id: str, artifact_id: str | None
    ) -> list[str]:
        """Profile directories that can hold credential stores for this evidence."""
        profile_paths: list[str] = []
        seen: set[str] = set()
        if artifact_id:
            artifact = self.store.get_artifact(artifact_id)
            if artifact.evidence_id != evidence_id:
                raise BrowserArtifactRejected(
                    "browser artifact does not belong to this evidence",
                    code="browser_evidence_mismatch",
                )
            parent = artifact.evidence_path.rsplit("/", 1)[0]
            profile_paths.append(parent)
            return profile_paths
        for artifact in self.store.list_artifacts(evidence_id):
            parent = artifact.evidence_path.rsplit("/", 1)[0]
            if parent not in seen:
                seen.add(parent)
                profile_paths.append(parent)
        for candidate in self.index_store.find_browser_artifact_candidates(
            evidence_id, scan_id, include_deleted=False
        ):
            parent = candidate.full_path.rsplit("/", 1)[0]
            if parent not in seen:
                seen.add(parent)
                profile_paths.append(parent)
        if hasattr(self.index_store, "find_credential_artifact_candidates"):
            for candidate in self.index_store.find_credential_artifact_candidates(
                evidence_id, scan_id, include_deleted=False
            ):
                parent = candidate.full_path.rsplit("/", 1)[0]
                if parent not in seen:
                    seen.add(parent)
                    profile_paths.append(parent)
        return profile_paths

    def _reveal_chromium_rows(
        self,
        path: Path,
        context: dict[str, Any],
        key,
        remaining: int,
        max_chars: int,
    ) -> list[Any]:
        """Decrypt Chromium `Login Data` rows."""
        from .credentials_crypto import (
            STATUS_OK,
            STATUS_SKIPPED,
            RevealedCredential,
            clip_text,
            decrypt_chromium_blob,
            determine_status_label,
        )
        from .timestamp import from_chromium

        results: list[Any] = []
        if remaining <= 0:
            return results
        try:
            connection = sqlite3.connect(
                f"file:{path}?mode=ro&immutable=1", uri=True, timeout=5.0
            )
        except sqlite3.Error:
            return results
        connection.row_factory = sqlite3.Row
        try:
            tables = {
                row["name"]
                for row in connection.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'"
                )
            }
            if "logins" not in tables:
                return results
            columns = {
                row["name"]
                for row in connection.execute("PRAGMA table_info(logins)")
            }

            def column(name: str, fallback: str) -> str:
                return f'"{name}"' if name in columns else f"{fallback} AS {name}"

            query = (
                "SELECT "
                + ", ".join(
                    [
                        column("origin_url", "NULL"),
                        column("action_url", "NULL"),
                        column("username_value", "NULL"),
                        column("password_value", "NULL"),
                        column("date_created", "NULL"),
                        column("date_last_used", "NULL"),
                        column("date_password_modified", "NULL"),
                        column("times_used", "0"),
                    ]
                )
                + " FROM logins ORDER BY date_created DESC"
            )
            for row in connection.execute(query).fetchmany(remaining):
                raw_user = row["username_value"]
                username = clip_text(raw_user, max_chars)
                blob = bytes(row["password_value"]) if row["password_value"] else b""
                status, plaintext, detail = decrypt_chromium_blob(blob, key.key)
                password = (
                    clip_text(plaintext, max_chars) if status == STATUS_OK else None
                )
                created = from_chromium(row["date_created"])
                used = from_chromium(row["date_last_used"])
                changed = (
                    from_chromium(row["date_password_modified"])
                    if row["date_password_modified"]
                    else None
                )
                results.append(
                    RevealedCredential(
                        website=str(row["origin_url"] or row["action_url"] or "unknown"),
                        action_url=clip_text(row["action_url"], 4096),
                        brand=context.get("brand") or "chromium",
                        engine=context.get("engine") or "chromium",
                        profile=context.get("profile") or "Default",
                        os_user=context.get("user"),
                        username=username,
                        password=password,
                        username_status=(
                            STATUS_OK if username else STATUS_SKIPPED
                        ),
                        password_status=status,
                        username_detail=(
                            "stored in plaintext (Chromium username_value)"
                            if username
                            else "no username stored"
                        ),
                        password_detail=detail,
                        protection_status=determine_status_label(blob, key.status),
                        created_time_utc=created.utc,
                        last_used_time_utc=used.utc,
                        password_changed_utc=changed.utc if changed else None,
                        times_used=int(row["times_used"] or 0),
                        source_path=context.get("source_path", ""),
                        source_artifact_name=context.get("source_name", path.name),
                        inode=context.get("inode"),
                        partition_offset=context.get("partition_offset"),
                        sha256=context.get("sha256"),
                        evidence_id=context.get("evidence_id", ""),
                    )
                )
        except sqlite3.Error:
            return results
        finally:
            connection.close()
        return results

    def _reveal_firefox_rows(
        self,
        path: Path,
        context: dict[str, Any],
        key,
        remaining: int,
        max_chars: int,
    ) -> list[Any]:
        """Decrypt Firefox ``logins.json`` entries through NSS SDRM."""
        from .credentials_crypto import (
            STATUS_OK,
            STATUS_SKIPPED,
            RevealedCredential,
            clip_text,
            decrypt_firefox_value,
            determine_status_label,
            read_bounded_file,
        )
        from .timestamp import from_unix_milliseconds

        results: list[Any] = []
        if remaining <= 0:
            return results
        try:
            raw = read_bounded_file(path, 8 * 1024 * 1024)
            data = json.loads(raw.decode("utf-8", "replace"))
        except (OSError, ValueError):
            return results
        logins = data.get("logins") if isinstance(data, dict) else None
        if not isinstance(logins, list):
            return results
        algorithm = getattr(key, "algorithm", None)
        key_bytes = getattr(key, "key", None)
        for item in logins[:remaining]:
            if not isinstance(item, dict):
                continue
            enc_user = item.get("encryptedUsername")
            enc_pass = item.get("encryptedPassword")
            if item.get("encType") == 0:
                # Explicitly unencrypted profile: the values are plaintext.
                username = clip_text(enc_user, max_chars)
                password = clip_text(enc_pass, max_chars)
                user_status = STATUS_OK if username else STATUS_SKIPPED
                pass_status = STATUS_OK if password else STATUS_SKIPPED
                user_detail = "unencrypted (encType=0)"
                pass_detail = "unencrypted (encType=0)"
            else:
                user_status, user_bytes, user_detail = decrypt_firefox_value(
                    enc_user or "", key_bytes, algorithm
                )
                pass_status, pass_bytes, pass_detail = decrypt_firefox_value(
                    enc_pass or "", key_bytes, algorithm
                )
                username = clip_text(user_bytes, max_chars) if user_status == STATUS_OK else None
                password = clip_text(pass_bytes, max_chars) if pass_status == STATUS_OK else None
            created = from_unix_milliseconds(item.get("timeCreated"))
            used = from_unix_milliseconds(item.get("timeLastUsed"))
            changed = (
                from_unix_milliseconds(item.get("timePasswordChanged"))
                if item.get("timePasswordChanged")
                else None
            )
            results.append(
                RevealedCredential(
                    website=str(item.get("hostname") or item.get("formSubmitURL") or "unknown"),
                    action_url=clip_text(item.get("formSubmitURL"), 4096),
                    brand=context.get("brand") or "firefox",
                    engine=context.get("engine") or "gecko",
                    profile=context.get("profile") or "Default",
                    os_user=context.get("user"),
                    username=username,
                    password=password,
                    username_status=user_status,
                    password_status=pass_status,
                    username_detail=user_detail,
                    password_detail=pass_detail,
                    protection_status=determine_status_label(None, key.status),
                    created_time_utc=created.utc,
                    last_used_time_utc=used.utc,
                    password_changed_utc=changed.utc if changed else None,
                    times_used=int(item.get("timesUsed") or 0),
                    source_path=context.get("source_path", ""),
                    source_artifact_name=context.get("source_name", path.name),
                    inode=context.get("inode"),
                    partition_offset=context.get("partition_offset"),
                    sha256=context.get("sha256"),
                    evidence_id=context.get("evidence_id", ""),
                )
            )
        return results

    # ------------------------------------------------------------------
    # correlation and summary
    # ------------------------------------------------------------------
    def search_all(
        self,
        evidence_id: str,
        *,
        query: str | None = None,
        domain: str | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        include_query_string: bool = False,
        page: int = 1,
        page_size: int | None = None,
    ) -> dict[str, Any]:
        page, size = self._validate_page(page, page_size, self.settings)
        text = self._validate_query(query)
        start = self._validate_time(time_from)
        end = self._validate_time(time_to)
        sections = {}
        for name, call in (
            ("downloads", self.query_downloads),
            ("history", self.query_history),
            ("cache", self.query_cache),
        ):
            sections[name] = call(
                evidence_id,
                query=text,
                domain=domain,
                time_from=start,
                time_to=end,
                include_query_string=include_query_string,
                page=page,
                page_size=size,
            ).to_dict()
        total = sum(section["total"] for section in sections.values())
        return {
            "trust": "untrusted_evidence_data",
            "query": text,
            "domain": domain,
            "total": total,
            "page": page,
            "page_size": size,
            "sections": sections,
            "warnings": [],
        }

    def correlate_download(
        self, evidence_id: str, download_id: int, *, limit: int = 50
    ) -> dict[str, Any]:
        store = self.store
        download = store.get_download(int(download_id))
        if download.get("source_artifact_id"):
            artifact = store.get_artifact(download["source_artifact_id"])
            if artifact.evidence_id != evidence_id:
                raise BrowserArtifactRejected(
                    "download does not belong to this evidence",
                    code="browser_evidence_mismatch",
                )
        record = self.evidence.get(evidence_id)
        scan_id = self._scan_id(record)
        result = correlate(
            target_path=download.get("target_path"),
            filename=download.get("filename"),
            download_size=download.get("received_bytes"),
            lookup_exact=lambda rel: self.index_store.find_entries_by_exact_path(
                evidence_id, scan_id, rel
            ),
            lookup_basename=lambda name, cap: self.index_store.find_entries_by_basename(
                evidence_id, scan_id, name, cap
            ),
            limit=max(1, min(int(limit), 100)),
        )
        return {
            "download": download,
            "correlation": result.to_dict(),
        }

    def summary(
        self,
        evidence_id: str,
        *,
        profile_ids: list[str] | None = None,
        time_from: str | None = None,
        time_to: str | None = None,
        top_n: int = 20,
    ) -> ActivitySummary:
        start = self._validate_time(time_from)
        end = self._validate_time(time_to)
        top_n = max(1, min(int(top_n or 20), 100))
        profiles = self._profiles_for(evidence_id, profile_ids)
        with self.store._connect() as connection:
            where, params = _scope(evidence_id, profiles, start, end)
            total_visits = int(
                connection.execute(
                    "SELECT COUNT(*) AS n FROM browser_visits" + where, params
                ).fetchone()["n"]
            )
            total_downloads = int(
                connection.execute(
                    "SELECT COUNT(*) AS n FROM browser_downloads" + where, params
                ).fetchone()["n"]
            )
            total_cache = int(
                connection.execute(
                    "SELECT COUNT(*) AS n FROM browser_cache" + where, params
                ).fetchone()["n"]
            )
            bounds = _time_bounds(connection, where, params)
            users = _group(connection, "browser_visits", "user", where, params)
            browsers = _group(connection, "browser_visits", "browser", where, params)
            domain_rows = connection.execute(
                "SELECT domain, COUNT(*) AS n FROM browser_visits"
                + _and(where, "domain IS NOT NULL")
                + f" GROUP BY domain ORDER BY n DESC LIMIT {top_n}",
                params,
            ).fetchall()
            extension_rows = connection.execute(
                "SELECT extension, COUNT(*) AS n FROM browser_downloads"
                + _and(where, "extension IS NOT NULL")
                + f" GROUP BY extension ORDER BY n DESC LIMIT {top_n}",
                params,
            ).fetchall()
            state_rows = connection.execute(
                "SELECT COALESCE(state, 'unknown') AS state, COUNT(*) AS n "
                "FROM browser_downloads" + where + " GROUP BY state"
                f" ORDER BY n DESC LIMIT {top_n}",
                params,
            ).fetchall()
            bytes_row = connection.execute(
                "SELECT COALESCE(SUM(received_bytes), 0) AS n FROM browser_downloads"
                + where,
                params,
            ).fetchone()
            executable = int(
                connection.execute(
                    "SELECT COUNT(*) AS n FROM browser_downloads"
                    + _and(
                        where,
                        "extension IN ('exe','dll','msi','scr','com','bat','cmd',"
                        "'ps1','js','vbs','hta','zip','rar','7z','iso','img')",
                    ),
                    params,
                ).fetchone()["n"]
            )
            day_rows = connection.execute(
                "SELECT substr(visit_time, 1, 10) AS day, COUNT(*) AS n "
                "FROM browser_visits"
                + _and(where, "visit_time IS NOT NULL")
                + " GROUP BY day ORDER BY day",
                params,
            ).fetchall()
            profile_rows = connection.execute(
                "SELECT p.profile_id, p.user, p.browser, "
                "(SELECT COUNT(*) FROM browser_visits v WHERE v.profile_id = p.profile_id) "
                "AS visits, "
                "(SELECT COUNT(*) FROM browser_downloads d WHERE d.profile_id = p.profile_id) "
                "AS downloads "
                "FROM browser_profiles p WHERE p.evidence_id = ?",
                (evidence_id,),
            ).fetchall()
        notable_rows = self.store.query_downloads(
            evidence_id=evidence_id,
            profile_ids=profiles,
            query=None,
            domain=None,
            filename=None,
            extension=None,
            state=None,
            time_from=start,
            time_to=end,
            executable_only=True,
            include_query_string=False,
            page=1,
            page_size=min(top_n, 25),
            sort_dir="desc",
        )
        notable = [
            {
                "download_id": item.get("download_id"),
                "filename": item.get("filename"),
                "url": item.get("url"),
                "domain": None,
                "state": item.get("state"),
                "start_time_utc": item.get("start_time_utc"),
                "user": item.get("user"),
                "browser": item.get("browser"),
            }
            for item in notable_rows.items
        ]
        return ActivitySummary(
            total_visits=total_visits,
            total_downloads=total_downloads,
            total_cache=total_cache,
            time_from=bounds[0],
            time_to=bounds[1],
            users=users,
            browsers=browsers,
            profiles={
                str(row["profile_id"]): int((row["visits"] or 0) + (row["downloads"] or 0))
                for row in profile_rows
            },
            top_domains=[
                {"domain": row["domain"], "count": int(row["n"])}
                for row in domain_rows
            ],
            top_extensions=[
                {"extension": row["extension"], "count": int(row["n"])}
                for row in extension_rows
            ],
            download_states={
                str(row["state"]): int(row["n"]) for row in state_rows
            },
            total_download_bytes=int(bytes_row["n"] or 0),
            executable_downloads=executable,
            correlated_downloads=0,
            deleted_targets=0,
            by_day={str(row["day"]): int(row["n"]) for row in day_rows},
            notable=notable,
        )

    def list_presets(self) -> list[dict[str, Any]]:
        return list_presets()


def _scope(
    evidence_id: str,
    profile_ids: list[str] | None,
    start: str | None,
    end: str | None,
):
    if profile_ids == []:
        return " WHERE 1 = 0", []
    # Always scope the summary to one evidence; the index stores several.
    clauses = [
        "artifact_id IN (SELECT artifact_id FROM browser_artifacts "
        "WHERE evidence_id = ?)"
    ]
    params: list[Any] = [evidence_id]
    if profile_ids:
        clauses.append(
            "profile_id IN (" + ", ".join("?" for _ in profile_ids) + ")"
        )
        params.extend(profile_ids)
    return ("", params) if not clauses else (" WHERE " + " AND ".join(clauses), params)


def _and(where: str, condition: str) -> str:
    return where + (" AND " if where else " WHERE ") + condition


def _group(connection, table: str, column: str, where: str, params) -> dict[str, int]:
    rows = connection.execute(
        f"SELECT COALESCE({column}, 'unknown') AS k, COUNT(*) AS n "
        f"FROM {table}{where} GROUP BY k ORDER BY n DESC",
        params,
    ).fetchall()
    return {str(row["k"]): int(row["n"]) for row in rows}


def _time_bounds(connection, where: str, params):
    parts: list[str] = []
    for table, column in (
        ("browser_visits", "visit_time"),
        ("browser_downloads", "start_time"),
        ("browser_cache", "accessed_time"),
    ):
        clause = where + (" AND " if where else " WHERE ") + f"{column} IS NOT NULL"
        row = connection.execute(
            f"SELECT MIN({column}) AS lo, MAX({column}) AS hi FROM {table}"
            f"{clause}",
            params,
        ).fetchone()
        if row and row["lo"]:
            parts.append(row["lo"])
        if row and row["hi"]:
            parts.append(row["hi"])
    if not parts:
        return None, None
    return min(parts), max(parts)


class _CandidatePage:
    def __init__(self, *, items, total: int, page: int, page_size: int) -> None:
        self.items = items
        self.total = total
        self.page = page
        self.page_size = page_size
        self.coverage: list[dict[str, Any]] = []

    @property
    def pages(self) -> int:
        return 0 if self.page_size <= 0 else (self.total + self.page_size - 1) // self.page_size

    def to_dict(self) -> dict[str, Any]:
        return {
            "trust": "untrusted_evidence_data",
            "kind": "artifacts",
            "items": [item.to_dict() for item in self.items],
            "total": self.total,
            "page": self.page,
            "page_size": self.page_size,
            "pages": self.pages,
            "has_more": self.page * self.page_size < self.total,
            "complete": self.page * self.page_size >= self.total,
            "truncated": False,
            "coverage": self.coverage,
            "warnings": [],
        }
