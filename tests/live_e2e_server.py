"""Seeded server launcher for Live AI Investigation Workspace browser E2E tests."""
from __future__ import annotations

import dataclasses
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from platform_helpers import EVIDENCE, MEMORY, seed_services  # noqa: E402
from dfir_browser.web.app import create_app  # noqa: E402
import uvicorn  # noqa: E402


def main() -> None:
    tmp = Path(sys.argv[1])
    port = int(sys.argv[2])
    services, _ = seed_services(tmp)
    settings = dataclasses.replace(
        services.settings,
        port=port,
        allowed_origins=(
            f"http://127.0.0.1:{port}",
            f"http://localhost:{port}",
            "http://testserver",
        ),
    )
    services.settings = settings
    meta = {
        "var_dir": str(settings.var_dir),
        "root": str(tmp),
        "case_id": "case01",
        "evidence_id": EVIDENCE,
        "memory_id": MEMORY,
        "case_files": {
            item["name"]: item["id"]
            for item in services.cases.list_files("case01")
        },
        "port": port,
    }
    (tmp / "live_meta.json").write_text(json.dumps(meta), encoding="utf-8")
    app = create_app(settings=settings, services=services)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")


if __name__ == "__main__":
    main()
