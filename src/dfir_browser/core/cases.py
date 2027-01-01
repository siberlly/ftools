from __future__ import annotations

import fcntl
import json
import os
import hashlib
import re
import shutil
import tempfile
import threading
import unicodedata
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .errors import DFIRError
from .models import utc_now_iso

CASE_ID_MAX_LENGTH = 64
CASE_ID_SLUG_MAX_LENGTH = 48


def _case_id_slug(name: str) -> str:
    normalized = unicodedata.normalize("NFKD", str(name))
    ascii_text = "".join(
        char for char in normalized if not unicodedata.combining(char)
    )
    ascii_text = ascii_text.replace("đ", "d").replace("Đ", "D")
    slug = re.sub(r"[^A-Za-z0-9]+", "-", ascii_text).strip("-").lower()
    slug = slug[:CASE_ID_SLUG_MAX_LENGTH].strip("-")
    return slug or "case"


class CaseError(DFIRError):
    default_code = "case_error"


@dataclass(slots=True)
class CaseRecord:
    case_id: str
    name: str
    description: str
    status: str
    created_at: str
    updated_at: str
    archived_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "CaseRecord":
        now = utc_now_iso()
        return cls(str(value["case_id"]), str(value.get("name") or value["case_id"]), str(value.get("description") or ""), str(value.get("status") or "active"), str(value.get("created_at") or now), str(value.get("updated_at") or now), value.get("archived_at"))


class CaseManager:
    """Atomic single-user case registry; evidence remains read-only."""

    def __init__(self, path: Path, policy, evidence_registry) -> None:
        self.path = Path(path)
        self.lock_path = self.path.with_suffix(".lock")
        self.policy = policy
        self.evidence_registry = evidence_registry
        self._lock = threading.RLock()
        self._ensure_default()

    @contextmanager
    def _file_lock(self, exclusive: bool):
        """Cross-process lock for cases.json (atomic writes still apply)."""
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            descriptor = os.open(self.lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.chmod(self.lock_path, 0o600)
                fcntl.flock(
                    descriptor,
                    fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH,
                )
                yield
            finally:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(descriptor)

    def _read(self) -> dict[str, Any]:
        if not self.path.exists():
            return {"version": 1, "active_case_id": "case01", "cases": {}}
        try:
            value = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CaseError(f"cannot read case registry: {exc}", code="case_registry_corrupt") from exc
        if not isinstance(value, dict) or not isinstance(value.get("cases"), dict):
            raise CaseError("case registry is malformed", code="case_registry_corrupt")
        return value

    def _write(self, value: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd, temporary = tempfile.mkstemp(prefix=".cases.", suffix=".tmp", dir=self.path.parent)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(value, handle, indent=2, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary, self.path)
            os.chmod(self.path, 0o600)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def _ensure_default(self) -> None:
        with self._file_lock(exclusive=True):
            value = self._read()
            if "case01" not in value.setdefault("cases", {}):
                now = utc_now_iso()
                value["cases"]["case01"] = CaseRecord("case01", "Default case", "Migrated legacy workspace", "active", now, now).to_dict()
            value.setdefault("active_case_id", "case01")
            self._write(value)

    def list(self) -> list[CaseRecord]:
        with self._file_lock(exclusive=False):
            records = [CaseRecord.from_dict(item) for item in self._read()["cases"].values()]
        return sorted(records, key=lambda item: item.updated_at, reverse=True)

    def get(self, case_id: str) -> CaseRecord:
        case_id = self.policy.validate_case_id(case_id)
        with self._file_lock(exclusive=False):
            item = self._read()["cases"].get(case_id)
        if item is None:
            raise CaseError("case not found", code="case_not_found")
        return CaseRecord.from_dict(item)

    def require_writable(self, case_id: str) -> CaseRecord:
        record = self.get(case_id)
        if record.status != "active":
            raise CaseError("restore this archived case before modifying it", code="case_archived")
        return record

    def active(self) -> CaseRecord:
        with self._file_lock(exclusive=False):
            value = self._read()
            case_id = value.get("active_case_id", "case01")
            item = value["cases"].get(case_id)
        if item is None:
            raise CaseError("case not found", code="case_not_found")
        return CaseRecord.from_dict(item)

    def _unique_case_id(self, name: str, existing: dict[str, Any]) -> str:
        base = _case_id_slug(name)
        if base not in existing:
            return base
        for suffix in range(2, 1000):
            tail = f"-{suffix}"
            candidate = f"{base[:CASE_ID_MAX_LENGTH - len(tail)].rstrip('-_')}{tail}"
            if candidate not in existing:
                return candidate
        while True:
            candidate = f"{base[:46].rstrip('-_')}-{uuid.uuid4().hex[:10]}"
            if candidate not in existing:
                return candidate

    def create(
        self,
        case_id: str | None = None,
        name: str | None = None,
        description: str = "",
    ) -> CaseRecord:
        if name is None:
            name, case_id = case_id, None
        name = str(name or "").strip()
        description = str(description or "").strip()
        if not name or len(name) > 120 or len(description) > 1000:
            raise CaseError("case name or description is invalid", code="case_invalid")
        explicit_id = case_id is not None and str(case_id).strip() != ""
        if explicit_id:
            case_id = self.policy.validate_case_id(str(case_id).strip())
        with self._file_lock(exclusive=True):
            value = self._read()
            cases = value["cases"]
            if explicit_id and case_id in cases:
                raise CaseError("case id already exists", code="case_exists")
            if not explicit_id:
                case_id = self._unique_case_id(name, cases)
            now = utc_now_iso()
            record = CaseRecord(case_id, name, description, "active", now, now)
            cases[case_id] = record.to_dict()
            value["active_case_id"] = case_id
            self._write(value)
        self.policy.case_exports_dir(case_id)
        return record

    def update(
        self,
        case_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> CaseRecord:
        case_id = self.policy.validate_case_id(case_id)
        updates: dict[str, Any] = {}
        if name is not None:
            cleaned_name = str(name).strip()
            if not cleaned_name or len(cleaned_name) > 120:
                raise CaseError("case name is invalid", code="case_invalid")
            updates["name"] = cleaned_name
        if description is not None:
            cleaned_description = str(description).strip()
            if len(cleaned_description) > 1000:
                raise CaseError("case description is invalid", code="case_invalid")
            updates["description"] = cleaned_description
        with self._file_lock(exclusive=True):
            value = self._read()
            item = value["cases"].get(case_id)
            if item is None:
                raise CaseError("case not found", code="case_not_found")
            if updates:
                item.update(updates, updated_at=utc_now_iso())
                self._write(value)
        return self.get(case_id)

    def open(self, case_id: str) -> CaseRecord:
        record = self.get(case_id)
        if record.status == "archived":
            raise CaseError("restore this archived case before opening it", code="case_archived")
        with self._file_lock(exclusive=True):
            value = self._read()
            value["active_case_id"] = case_id
            value["cases"][case_id]["updated_at"] = utc_now_iso()
            self._write(value)
        return self.get(case_id)

    def set_archived(self, case_id: str, archived: bool) -> CaseRecord:
        self.get(case_id)
        with self._file_lock(exclusive=True):
            value = self._read()
            if archived and value.get("active_case_id") == case_id:
                replacement = next((key for key, item in value["cases"].items() if key != case_id and item.get("status") == "active"), None)
                if replacement is None:
                    raise CaseError("create another active case first", code="case_last_active")
                value["active_case_id"] = replacement
            now = utc_now_iso()
            value["cases"][case_id].update(status="archived" if archived else "active", archived_at=now if archived else None, updated_at=now)
            self._write(value)
        return self.get(case_id)

    def evidence_count(self, case_id: str) -> int:
        return sum(str(item.get("case_id") or "case01") == case_id for item in self.evidence_registry.list_all())

    def usage(self, case_id: str) -> dict[str, int]:
        root = self.policy.var_dir / "cases" / case_id
        total = files = 0
        if root.exists():
            for path in root.rglob("*"):
                try:
                    if path.is_file() and not path.is_symlink():
                        total += path.stat().st_size
                        files += 1
                except OSError:
                    continue
        return {"bytes": total, "files": files, "evidence_count": self.evidence_count(case_id)}

    def _files_dir(self, case_id: str) -> Path:
        self.get(case_id)
        exports = self.policy.case_exports_dir(case_id)
        files_dir = exports.parent / "files"
        if files_dir.is_symlink():
            raise CaseError("case files directory must not be a symlink", code="case_unsafe_path")
        files_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        resolved = files_dir.resolve()
        if resolved.parent != exports.parent:
            raise CaseError("case files directory escapes its case", code="case_unsafe_path")
        return resolved

    def list_files(self, case_id: str) -> list[dict[str, Any]]:
        files_dir = self._files_dir(case_id)
        manifest = files_dir / "manifest.json"
        if not manifest.exists():
            return []
        try:
            items = json.loads(manifest.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CaseError("case file manifest is unreadable", code="case_files_corrupt") from exc
        if not isinstance(items, list):
            raise CaseError("case file manifest is invalid", code="case_files_corrupt")
        return items

    def add_file(self, case_id: str, filename: str, source, *, max_bytes: int = 1024 * 1024 * 1024) -> dict[str, Any]:
        self.require_writable(case_id)
        files_dir = self._files_dir(case_id)
        display_name = Path(filename.replace("\\", "/")).name.strip()
        if (not display_name or display_name in {".", ".."} or len(display_name) > 255
                or any(ord(char) < 32 for char in display_name)):
            raise CaseError("file name is invalid", code="case_file_invalid")
        safe_name = re.sub(r"[^A-Za-z0-9._-]+", "_", display_name).strip("._-")[:120] or "file"
        with self._lock:
            item_id = uuid.uuid4().hex
            stored = f"{item_id}_{safe_name}"
            fd, temporary = tempfile.mkstemp(prefix=".upload.", dir=files_dir)
            size = 0
            digest = hashlib.sha256()
            try:
                with os.fdopen(fd, "wb") as output:
                    while True:
                        chunk = source.read(1024 * 1024)
                        if not chunk:
                            break
                        size += len(chunk)
                        if size > max_bytes:
                            raise CaseError("file exceeds 1 GiB case upload limit", code="case_file_too_large")
                        output.write(chunk)
                        digest.update(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                destination = files_dir / stored
                os.replace(temporary, destination)
                item = {"id": item_id, "name": display_name, "stored": stored,
                        "size": size, "sha256": digest.hexdigest(), "added_at": utc_now_iso()}
                try:
                    items = self.list_files(case_id)
                    items.append(item)
                    manifest = files_dir / "manifest.json"
                    manifest_fd, manifest_temp = tempfile.mkstemp(prefix=".manifest.", dir=files_dir)
                    try:
                        with os.fdopen(manifest_fd, "w", encoding="utf-8") as handle:
                            json.dump(items, handle)
                            handle.flush()
                            os.fsync(handle.fileno())
                        os.replace(manifest_temp, manifest)
                    finally:
                        if os.path.exists(manifest_temp):
                            os.unlink(manifest_temp)
                except Exception:
                    destination.unlink(missing_ok=True)
                    raise
                return item
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)

    def file_for_download(self, case_id: str, item_id: str) -> tuple[Path, dict[str, Any]]:
        if not re.fullmatch(r"[0-9a-f]{32}", item_id):
            raise CaseError("invalid file id", code="case_file_invalid")
        files_dir = self._files_dir(case_id)
        item = next((row for row in self.list_files(case_id) if row.get("id") == item_id), None)
        if item is None:
            raise CaseError("case file not found", code="case_file_not_found")
        path = files_dir / item["stored"]
        if path.is_symlink() or not path.resolve(strict=True).is_relative_to(files_dir):
            raise CaseError("case file path is unsafe", code="case_unsafe_path")
        return path, item

    def delete_file(self, case_id: str, item_id: str) -> None:
        self.require_writable(case_id)
        with self._lock:
            path, item = self.file_for_download(case_id, item_id)
            files_dir = path.parent
            remaining = [row for row in self.list_files(case_id) if row.get("id") != item_id]
            manifest = files_dir / "manifest.json"
            fd, temporary = tempfile.mkstemp(prefix=".manifest.", dir=files_dir)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as handle:
                    json.dump(remaining, handle)
                    handle.flush()
                    os.fsync(handle.fileno())
                tombstone = files_dir / f".deleting.{item_id}"
                os.replace(path, tombstone)
                try:
                    os.replace(temporary, manifest)
                except OSError:
                    os.replace(tombstone, path)
                    raise
                tombstone.unlink(missing_ok=True)
            finally:
                if os.path.exists(temporary):
                    os.unlink(temporary)

    def delete(self, case_id: str) -> None:
        case_id = self.policy.validate_case_id(case_id)
        if self.evidence_count(case_id):
            raise CaseError("only empty cases can be deleted; archive this case instead", code="case_not_empty")
        root = self.policy.var_dir / "cases" / case_id
        if root.is_symlink():
            raise CaseError("case directory must not be a symlink", code="case_unsafe_path")
        if self.list_files(case_id):
            raise CaseError("remove case files before deleting this case", code="case_not_empty")
        with self._file_lock(exclusive=True):
            value = self._read()
            if value.get("active_case_id") == case_id:
                raise CaseError("open another case before deleting this one", code="case_is_active")
            if case_id not in value["cases"]:
                raise CaseError("case not found", code="case_not_found")
            if root.is_symlink():
                raise CaseError("case directory must not be a symlink", code="case_unsafe_path")
            if root.exists():
                cases_root = (self.policy.var_dir / "cases").resolve()
                if not root.resolve().parent == cases_root:
                    raise CaseError("case directory escapes cases root", code="case_unsafe_path")
                try:
                    shutil.rmtree(root)
                except OSError as exc:
                    raise CaseError(f"cannot remove case directory: {exc}", code="case_delete_failed") from exc
            del value["cases"][case_id]
            self._write(value)
