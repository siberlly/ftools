#!/usr/bin/env python3
"""Clean expiring credential reveal exports and stale derived working copies.

Default is dry-run. Only server-derived locations under var/cases/*/exports
are considered; evidence and case files are never touched.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from dfir_browser.core.config import Settings
from dfir_browser.core.maintenance import cleanup_derived_files


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="delete instead of dry-run")
    parser.add_argument("--retention-days", type=int, default=None)
    args = parser.parse_args()
    settings = Settings.from_env()
    retention = (
        args.retention_days * 86400
        if args.retention_days is not None
        else settings.derived_retention_seconds
    )
    result = cleanup_derived_files(
        settings, retention_seconds=retention, dry_run=not args.apply
    )
    print(json.dumps(result, indent=2))
    return 1 if result["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
