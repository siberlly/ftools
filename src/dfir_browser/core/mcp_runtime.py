"""Process-local identity for distinguishing running MCP code and schemas."""
from __future__ import annotations

import hashlib
import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

CONTRACT_VERSION = "investigation-mcp-4"


class RuntimeIdentity:
    def __init__(self, source_root: Path | None = None):
        root = source_root or Path(__file__).resolve().parents[1]
        digest = hashlib.sha256()
        count = 0
        for path in sorted(root.rglob("*.py")):
            relative = path.relative_to(root).as_posix().encode()
            payload = path.read_bytes()
            digest.update(len(relative).to_bytes(8, "big") + relative)
            digest.update(len(payload).to_bytes(8, "big") + payload)
            count += 1
        # Captured once at process startup, never recomputed from changed files.
        self.source_sha256 = digest.hexdigest()
        self.build_id = "py-" + self.source_sha256[:20]
        self.source_files = count
        self.instance_id = uuid.uuid4().hex
        self.started_at = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
        self.process_id = os.getpid()

    def describe(self, registry, public_tools, response_mode):
        public = sorted(public_tools if public_tools is not None else registry)
        schema = {
            "profile_public_tools": public,
            "response_mode": response_mode,
            "tools": {name: {"input_schema": tool.parameters, "description": tool.description,
                              "annotations": tool.annotations.model_dump(mode="json", exclude_none=True)
                              if getattr(tool,"annotations",None) is not None else None}
                      for name, tool in sorted(registry.items())},
        }
        encoded = json.dumps(schema, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode()
        return {
            "contract_version": CONTRACT_VERSION,
            "build_id": self.build_id,
            "source_sha256": self.source_sha256,
            "build_scope": "dfir_browser_python_sources_at_process_start",
            "source_files": self.source_files,
            "instance_id": self.instance_id,
            "started_at": self.started_at,
            "process_id": self.process_id,
            "schema_hash": hashlib.sha256(encoded).hexdigest(),
            "schema_hash_scope": "active_registry_inputs_descriptions_annotations_exposure_and_response_mode",
            "features": ["unified_next_call", "typed_search_limits", "text_sensitivity_labels",
                         "explicit_text_redaction", "separate_inventory_counts",'indexed_packet_filters',
                         'resumable_query_jobs','triage_sections','binary_stream_ranges','asset_assertions','finding_verification'],
            "limitations": ["Identity metadata is not signed build attestation or an evidence integrity check."],
        }
