"""Built-in memory filter presets. Presets are transparent filters, not verdicts."""
from __future__ import annotations

from typing import Any

PRESET_DEFINITIONS: dict[str, dict[str, Any]] = {
    "public_remote_endpoints": {
        "kind": "network",
        "label": "Public remote endpoints",
        "description": "Network records whose foreign endpoint address scope is public.",
        "filters": {"address_scope": "public"},
        "limitations": [
            "A public remote endpoint is common for legitimate traffic; it is not a malicious IP indicator.",
        ],
    },
    "non_listening_connections": {
        "kind": "network",
        "label": "Non-listening connections",
        "description": "Network records excluding LISTENING/LISTEN socket states.",
        "filters": {"excluded_states": ["LISTENING", "LISTEN"]},
        "limitations": [
            "Socket state semantics come from the Volatility netscan plugin and may be incomplete.",
        ],
    },
    "selected_processes": {
        "kind": "process",
        "label": "Selected processes",
        "description": "Applies caller-selected PID(s) and/or process names.",
        "filters": {},
        "requires_any": ["pids", "process_names"],
        "limitations": [
            "Selection scope is supplied by the caller; no process names are treated as suspicious by default.",
        ],
    },
    "processes_requiring_review": {
        "kind": "process",
        "label": "Processes requiring review",
        "description": "Processes referenced by effective heuristic findings; no process name is hard-coded.",
        "filters": {},
        "dynamic": "effective_finding_pids",
        "limitations": [
            "Derived only from existing heuristic findings; absence does not imply the process is benign.",
        ],
    },
}


def preset_catalog() -> dict[str, dict[str, Any]]:
    return {
        name: {**definition, "source": "builtin"} for name, definition in PRESET_DEFINITIONS.items()
    }


def merge_filters(kind: str, base: dict[str, Any], overrides: dict[str, Any] | None) -> dict[str, Any]:
    merged = dict(base or {})
    for key, value in (overrides or {}).items():
        if value is None or value == "":
            continue
        merged[key] = value
    return merged
