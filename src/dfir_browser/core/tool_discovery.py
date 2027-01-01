"""Registry-driven MCP tool discovery helpers.

Discovery metadata is computed from the actual registered FastMCP tools at call
time; there is no hand-maintained tool list that can go stale.
"""
from __future__ import annotations

from typing import Any

from .platform.workflows import WORKFLOWS


CATEGORY_RULES: tuple[tuple[tuple[str, ...], str], ...] = (
    (("asset_",),"assets"),
    (("query_",),"queries"),
    (("memory_",), "memory"),
    (("pcap_",), "pcap"),
    (("browser_",), "browser"),
    (("registry_", "amcache_"), "registry"),
    (("evtx_",), "event_logs"),
    (("shellbags_",), "shellbags"),
    (("filesystem_", "preview_", "recycle_bin_", "file_read", "file_search_content"), "filesystem"),
    (("start_file_triage", "get_file_triage", "lookup_file_hash_virustotal"), "triage"),
    (("evidence_",), "evidence"),
    (("case_",), "case"),
    (
        (
            "investigation_session_",
            "investigation_pending_requests",
            "investigation_request_",
            "workspace_",
        ),
        "live_investigation",
    ),
    (("investigation_", "correlate_", "get_related_artifacts", "get_entity_relationships", "search_all_artifacts", "system_profile", "user_activity_summary"), "investigation"),
    (("job_", "analysis_", "workflow_"), "workflows"),
    (("server_info", "search_tools", "describe_tool", "tool_categories", "recommended_tools", "invoke_tool"), "meta"),
)


def categorize_tool(name: str, description: str = "") -> str:
    lowered = str(name or "").lower()
    for prefixes, category in CATEGORY_RULES:
        for prefix in prefixes:
            if lowered == prefix or lowered.startswith(prefix):
                return category
    text = str(description or "").lower()
    for keyword, category in (
        ("memory", "memory"),
        ("pcap", "pcap"),
        ("registry", "registry"),
        ("event", "event_logs"),
        ("browser", "browser"),
        ("shellbag", "shellbags"),
        ("triage", "triage"),
        ("filesystem", "filesystem"),
        ("case", "case"),
    ):
        if keyword in text:
            return category
    return "other"


def compact_parameter_schema(parameters: dict[str, Any] | None) -> dict[str, Any]:
    schema = parameters if isinstance(parameters, dict) else {}
    properties = schema.get("properties") if isinstance(schema.get("properties"), dict) else {}
    required = [str(item) for item in (schema.get("required") or [])]
    compact = []
    for name, prop in properties.items():
        if not isinstance(prop, dict):
            continue
        types: list[str] = []
        if prop.get("type"):
            types.append(str(prop["type"]))
        for option in prop.get("anyOf") or []:
            if isinstance(option, dict) and option.get("type"):
                types.append(str(option["type"]))
        value_type = "|".join(dict.fromkeys(types)) or "any"
        entry: dict[str, Any] = {
            "name": str(name),
            "type": value_type,
            "required": str(name) in required,
        }
        if "default" in prop:
            entry["default"] = prop.get("default")
        if prop.get("enum"):
            entry["enum"] = list(prop["enum"])
        if prop.get("description"):
            entry["description"] = str(prop["description"])[:300]
        compact.append(entry)
    return {
        "required": required,
        "parameters": compact,
        "count": len(compact),
    }


def _annotations(tool: Any) -> dict[str, Any] | None:
    annotations = getattr(tool, "annotations", None)
    if annotations is None:
        return None
    return {
        "readOnlyHint": getattr(annotations, "readOnlyHint", None),
        "destructiveHint": getattr(annotations, "destructiveHint", None),
        "idempotentHint": getattr(annotations, "idempotentHint", None),
        "openWorldHint": getattr(annotations, "openWorldHint", None),
    }


def _tool_entry(tool: Any, *, description_limit: int = 240) -> dict[str, Any]:
    name = str(getattr(tool, "name", ""))
    description = str(getattr(tool, "description", "") or "")
    schema = compact_parameter_schema(getattr(tool, "parameters", None))
    return {
        "name": name,
        "category": categorize_tool(name, description),
        "description": description[:description_limit],
        "annotations": _annotations(tool),
        "required_parameters": schema["required"],
        "parameter_count": schema["count"],
    }


def _registry_items(tools_by_name: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        _tool_entry(tool)
        for name, tool in sorted(tools_by_name.items())
    ]


def search_tools(
    tools_by_name: dict[str, Any],
    query: str = "",
    *,
    category: str | None = None,
    limit: int = 20,
    offset: int = 0,
    profile: str | None = None,
) -> dict[str, Any]:
    limit = max(1, min(100, int(limit or 20)))
    if offset < 0:
        raise ValueError("offset must be nonnegative")
    text = str(query or "").strip().lower()
    tokens = [token for token in text.replace("_", " ").replace("-", " ").split() if token]
    results: list[tuple[int, dict[str, Any]]] = []
    for name, tool in sorted(tools_by_name.items()):
        entry = _tool_entry(tool)
        if category and entry["category"] != str(category).strip().lower():
            continue
        score = 0
        reasons: list[str] = []
        lowered_name = name.lower()
        lowered_description = entry["description"].lower()
        if not tokens:
            score = 1
            reasons.append("listed")
        else:
            for token in tokens:
                if lowered_name == token:
                    score += 100
                    reasons.append(f"name exact: {token}")
                elif token in lowered_name:
                    score += 45
                    reasons.append(f"name: {token}")
                if token in entry["category"]:
                    score += 25
                    reasons.append(f"category: {entry['category']}")
                if token in lowered_description:
                    score += 12
                    reasons.append(f"description: {token}")
        if not tokens or score > 0:
            item = dict(entry)
            item["score"] = score
            item["matched_on"] = list(dict.fromkeys(reasons))[:6]
            results.append((score, item))
    results.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
    total = len(results)
    page = [item for _, item in results[offset:offset+limit]]
    return {
        "schema_version": "agent-tool-discovery-1.0",
        "query": query,
        "category": category,
        "tool_profile": profile,
        "total_matched": total,
        "returned": len(page),
        "offset": offset,
        "next_offset": offset+len(page) if offset+len(page)<total else None,
        "has_more": offset+len(page)<total,
        "tools": page,
        "note": (
            "Results come from the live registry. In compact profile, use describe_tool with "
            "include_schema=true then invoke_tool; only the small public catalog enters initial "
            "tool discovery. Full-profile client-side tool selection depends on the client."
        ),
    }


def tool_categories(
    tools_by_name: dict[str, Any], *, profile: str | None = None
) -> dict[str, Any]:
    categories: dict[str, dict[str, Any]] = {}
    for name, tool in sorted(tools_by_name.items()):
        entry = _tool_entry(tool)
        bucket = categories.setdefault(
            entry["category"], {"count": 0, "tools": []}
        )
        bucket["count"] += 1
        bucket["tools"].append(name)
    ordered = dict(sorted(categories.items(), key=lambda kv: (-kv[1]["count"], kv[0])))
    return {
        "schema_version": "agent-tool-discovery-1.0",
        "tool_profile": profile,
        "total_tools": len(tools_by_name),
        "category_count": len(ordered),
        "categories": ordered,
        "note": (
            "Categories come from the registry; compact profile invokes discovered tools with invoke_tool."
        ),
    }


def describe_tool(
    tools_by_name: dict[str, Any], name: str, *, profile: str | None = None
) -> dict[str, Any]:
    tool = tools_by_name.get(str(name))
    if tool is None:
        return {
            "found": False,
            "name": name,
            "error": {
                "code": "tool_not_found",
                "message": f"MCP tool not found: {name}",
            },
            "tool_profile": profile,
        }
    description = str(getattr(tool, "description", "") or "")
    entry = _tool_entry(tool, description_limit=4000)
    return {
        "schema_version": "agent-tool-discovery-1.0",
        "found": True,
        "tool": {
            **entry,
            "description": description,
            "parameter_schema": compact_parameter_schema(
                getattr(tool, "parameters", None)
            ),
            "raw_parameter_schema_available": bool(getattr(tool, "parameters", None)),
        },
        "tool_profile": profile,
        "related_tools": [
            item["name"]
            for item in _registry_items(tools_by_name)
            if item["category"] == entry["category"] and item["name"] != name
        ][:20],
        "note": (
            "Parameter schemas are compacted from the live MCP registry; call the tool with "
            "detailed=true/fields where supported to reduce context further."
        ),
    }


_OBJECTIVE_SYNONYMS: dict[str, tuple[str, ...]] = {
    "memory": ("memory",),
    "ram": ("memory",),
    "process": ("memory",),
    "quick": ("memory", "investigation", "live_investigation", "evidence", "meta"),
    "triage": ("memory", "triage", "evidence", "investigation"),
    "deep": ("memory", "workflows", "live_investigation"),
    "targeted": ("memory", "investigation"),
    "network": ("pcap", "memory", "investigation"),
    "pcap": ("pcap",),
    "disk": ("filesystem", "registry", "event_logs", "browser", "shellbags", "triage"),
    "filesystem": ("filesystem",),
    "malware": ("triage", "memory", "registry", "pcap", "event_logs", "browser", "investigation"),
    "file": ("triage", "filesystem", "investigation"),
    "registry": ("registry",),
    "event": ("event_logs",),
    "evtx": ("event_logs",),
    "browser": ("browser",),
    "shellbags": ("shellbags",),
    "incident": ("investigation", "workflows", "live_investigation"),
    "timeline": ("investigation", "workflows"),
    "correlate": ("investigation",),
    "human": ("live_investigation",),
    "request": ("live_investigation",),
    "live": ("live_investigation",),
    "case": ("case", "evidence", "meta"),
    "setup": ("case", "evidence", "meta"),
}


def recommended_tools(
    tools_by_name: dict[str, Any],
    objective: str,
    *,
    limit: int = 12,
    profile: str | None = None,
) -> dict[str, Any]:
    """Recommend existing registered tools for an investigation objective."""
    limit = max(1, min(50, int(limit or 12)))
    objective_text = str(objective or "").strip()
    lowered = objective_text.lower()
    tokens = [
        token
        for token in lowered.replace("_", " ").replace("-", " ").split()
        if token
    ]
    inferred_categories: list[str] = []
    for token in tokens:
        for category in _OBJECTIVE_SYNONYMS.get(token, ()):
            if category not in inferred_categories:
                inferred_categories.append(category)
    workflow_matches: list[str] = []
    workflow_tool_names: list[str] = []
    for workflow_name, definition in WORKFLOWS.items():
        name_tokens = set(workflow_name.lower().split("_"))
        if workflow_name.lower() == lowered or name_tokens.issubset(set(tokens)):
            workflow_matches.append(workflow_name)
            for step in definition.get("steps") or []:
                tool_name = step.get("tool")
                if tool_name in tools_by_name and tool_name not in workflow_tool_names:
                    workflow_tool_names.append(tool_name)
    scored: list[tuple[int, dict[str, Any], list[str]]] = []
    for name, tool in sorted(tools_by_name.items()):
        entry = _tool_entry(tool)
        score = 0
        reasons: list[str] = []
        if name in workflow_tool_names:
            score += 90
            reasons.append("workflow step tool")
        if entry["category"] in inferred_categories:
            score += 35
            reasons.append(f"category: {entry['category']}")
        for token in tokens:
            if token in name.lower():
                score += 30
                reasons.append(f"name: {token}")
            if token in entry["description"].lower():
                score += 8
                reasons.append(f"description: {token}")
        if (
            entry["category"] == "memory"
            and any(token in {"memory", "quick", "standard", "deep", "targeted", "triage"} for token in tokens)
        ):
            score += 25
            reasons.append("memory investigation objective")
        if entry["category"] == "live_investigation" and any(
            token in {"human", "request", "live", "incident", "memory"} for token in tokens
        ):
            score += 15
            reasons.append("live workspace objective")
        if score > 0:
            scored.append((score, entry, list(dict.fromkeys(reasons))[:6]))
    scored.sort(key=lambda item: (-item[0], item[1]["name"]))
    page = []
    for score, entry, reasons in scored[:limit]:
        page.append({**entry, "score": score, "why_recommended": reasons})
    return {
        "schema_version": "agent-tool-discovery-1.0",
        "objective": objective_text,
        "tool_profile": profile,
        "workflow_matches": workflow_matches,
        "inferred_categories": inferred_categories,
        "recommended_tools": page,
        "returned": len(page),
        "has_more": len(scored) > len(page),
        "supported_objectives": [
            *[f"workflow:{name}" for name in WORKFLOWS],
            "memory:quick_triage",
            "memory:standard",
            "memory:deep",
            "memory:targeted_process",
            "live:human_in_the_loop",
            "disk:triage",
            "network:pcap",
            "incident:timeline_reconstruction",
        ],
        "note": (
            "Recommendations are computed against the live MCP registry, with workflow step "
            "tools validated against registered names. The server cannot inject tools into LLM "
            "context without client load_tools support."
        ),
    }
