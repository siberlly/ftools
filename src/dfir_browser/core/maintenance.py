"""Bounded cleanup of derived temporary files (never evidence or case files).

Only known server-derived locations are considered:
* expired browser credential reveal exports in ``cases/<case>/exports/credentials``
* stale working-copy directories under ``exports/browser`` and ``exports/shellbags``

User extraction exports directly under ``exports/`` and every file under
``cases/<case>/files`` are never touched.
"""
from __future__ import annotations

import os
import re
import time
from pathlib import Path
from typing import Any

from .config import Settings

REVEAL_RE = re.compile(r"^reveal_.+_[A-Za-z0-9_-]{24,64}\.(csv|json)$")


def _regular_file(path: Path) -> bool:
    try:
        return not path.is_symlink() and path.is_file()
    except OSError:
        return False


def cleanup_derived_files(
    settings: Settings,
    *,
    retention_seconds: int | None = None,
    now: float | None = None,
    dry_run: bool = True,
) -> dict[str, Any]:
    now_value = time.time() if now is None else float(now)
    retention = (
        int(settings.derived_retention_seconds)
        if retention_seconds is None
        else int(retention_seconds)
    )
    retention = max(60, retention)
    reveal_ttl = max(1, int(settings.credential_reveal_export_ttl_seconds))
    removed: list[dict[str, Any]] = []
    errors: list[str] = []
    cases_root = settings.var_dir / "cases"
    if not cases_root.is_dir():
        return {"dry_run": dry_run, "removed": removed, "errors": errors,
                "removed_count": 0, "removed_bytes": 0, "retention_seconds": retention}

    def remove(path: Path, reason: str) -> None:
        try:
            size = path.stat().st_size
        except OSError:
            size = 0
        if not dry_run:
            try:
                path.unlink()
            except OSError as exc:
                errors.append(f"{path.name}: {exc}")
                return
        removed.append({
            "path": str(path.relative_to(settings.var_dir)),
            "bytes": size,
            "reason": reason,
        })

    for case_dir in sorted(cases_root.iterdir()):
        if not case_dir.is_dir() or case_dir.is_symlink():
            continue
        exports = case_dir / "exports"
        if exports.is_symlink() or not exports.is_dir():
            continue
        cred_dir = exports / "credentials"
        if cred_dir.is_dir() and not cred_dir.is_symlink():
            for item in sorted(cred_dir.iterdir()):
                if not REVEAL_RE.fullmatch(item.name) or not _regular_file(item):
                    continue
                try:
                    age = now_value - item.stat().st_mtime
                except OSError:
                    continue
                if age > reveal_ttl:
                    remove(item, "expired credential reveal export")
        # Stale derived workdirs (browser artifact working copies and shellbag hives).
        for subdir in ("browser", "shellbags"):
            root = exports / subdir
            if root.is_symlink() or not root.is_dir():
                continue
            for directory in sorted(root.iterdir()):
                if directory.is_symlink() or not directory.is_dir():
                    continue
                try:
                    newest = max(
                        (p.stat().st_mtime for p in directory.rglob("*") if _regular_file(p)),
                        default=directory.stat().st_mtime,
                    )
                except OSError as exc:
                    errors.append(f"{directory.name}: {exc}")
                    continue
                if now_value - newest <= retention:
                    continue
                candidates = sorted(directory.rglob("*"), reverse=True)
                for item in candidates:
                    if _regular_file(item):
                        remove(item, f"stale {subdir} working copy")
                if not dry_run:
                    try:
                        for d in sorted(
                            (p for p in directory.rglob("*") if p.is_dir()),
                            key=lambda p: len(p.parts), reverse=True,
                        ):
                            d.rmdir()
                        directory.rmdir()
                    except OSError as exc:
                        errors.append(f"{directory.name}: {exc}")
    total_bytes = sum(item["bytes"] for item in removed)
    return {
        "dry_run": dry_run,
        "removed": removed,
        "removed_count": len(removed),
        "removed_bytes": total_bytes,
        "errors": errors,
        "retention_seconds": retention,
    }
