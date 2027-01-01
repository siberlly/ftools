"""Evidence-based memory heuristic findings.

All findings are investigation indicators, not malware verdicts. Conditions are
transparent and no process name (such as oneetx/rundll32) is treated as
malicious by default.
"""
from __future__ import annotations

import hashlib
import re
from typing import Any

from .filters import classify_address_scope, normalize_timestamp

_DEFAULT_LIMITATIONS = (
    "Heuristic observation derived from memory plugin output; not a malware verdict. "
    "Corroborate with supporting records and other artifacts."
)

_UNUSUAL_PATH = re.compile(
    r"(?i)(?:\\windows\\temp\\|\\appdata\\local\\temp\\|\\appdata\\roaming\\|"
    r"\\appdata\\local\\|\\programdata\\|\\users\\public\\|(?:^|[\\/])temp[\\/]|"
    r"(?:^|[\\/])tmp[\\/])"
)
_CMD_ENCODED = re.compile(
    r"(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b.*"
    r"(?:-enc\b|-encodedcommand|frombase64string|downloadstring|invoke-expression|\biex\b)"
)
_CMD_TEMP = re.compile(
    r"(?i)(?:\\windows\\temp\\|\\appdata\\local\\temp\\|/tmp/|/var/tmp/)"
)
_CMD_BASE64 = re.compile(r"[A-Za-z0-9+/]{120,}={0,2}")


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:12]


def _record_data(item: dict[str, Any]) -> dict[str, Any]:
    data = item.get("data")
    if isinstance(data, dict):
        return data
    return item


def _lookup(item: dict[str, Any], *names: str) -> Any:
    data = _record_data(item)
    for name in names:
        if name in data:
            return data[name]
        if name.lower() in data:
            return data[name.lower()]
    folded = {str(k).casefold(): v for k, v in data.items()}
    for name in names:
        if name.casefold() in folded:
            return folded[name.casefold()]
    for name in names:
        value = item.get(name)
        if value is not None:
            return value
    return None


def _pid(item: dict[str, Any]) -> int | None:
    value = _lookup(item, "pid", "PID")
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _find_id(prefix: str, key: str) -> str:
    return f"{prefix}_{_sha(key)}"


def _finding(
    *,
    finding_key: str,
    prefix: str,
    severity: str,
    priority: int,
    category: str,
    title: str,
    reason: str,
    source_plugin: str,
    source_plugins: list[str],
    supporting: list[dict[str, Any]],
    confidence: str,
    limitations: str,
    matching_conditions: list[str],
    recommended_actions: list[str],
) -> dict[str, Any]:
    return {
        "finding_id": _find_id(prefix, finding_key),
        "finding_key": finding_key,
        "severity": severity,
        "priority": priority,
        "category": category,
        "title": title,
        "reason": reason,
        "classification": "heuristic_suspicion",
        "source_plugin": source_plugin,
        "source_plugins": source_plugins,
        "supporting": supporting,
        "supporting_records": supporting,
        "confidence": confidence,
        "limitations": limitations,
        "matching_conditions": matching_conditions,
        "recommended_investigation_actions": recommended_actions,
    }


def _basename(value: Any) -> str:
    text = str(value or "").strip().strip('"')
    if not text:
        return ""
    normalized = text.replace("/", "\\")
    return normalized.rsplit("\\", 1)[-1].casefold()


def _first_command_token(cmdline: Any) -> str:
    text = str(cmdline or "").strip()
    if not text:
        return ""
    if text.startswith('"'):
        end = text.find('"', 1)
        return text[1:end] if end > 0 else text[1:].split(" ", 1)[0]
    return text.split(" ", 1)[0]


def _process_path_candidates(row: dict[str, Any]) -> list[str]:
    candidates = []
    path = row.get("path")
    if path:
        candidates.append(str(path))
    cmd = row.get("cmdline")
    if cmd:
        token = _first_command_token(cmd)
        if token:
            candidates.append(token)
    return candidates


def generate_findings(
    *,
    processes_by_plugin: dict[str, list[dict[str, Any]]],
    network_rows: list[dict[str, Any]],
    malfind_rows: list[dict[str, Any]],
    vad_rows: list[dict[str, Any]],
    cmdline_rows: list[dict[str, Any]],
    max_findings: int = 2000,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    keys_seen: set[str] = set()

    def add(finding: dict[str, Any]) -> None:
        if len(findings) >= max_findings:
            return
        key = finding["finding_key"]
        if key in keys_seen:
            return
        keys_seen.add(key)
        findings.append(finding)

    pslist = processes_by_plugin.get("windows.pslist", [])
    psscan = processes_by_plugin.get("windows.psscan", [])
    pstree = processes_by_plugin.get("windows.pstree", [])
    all_processes = [*pslist, *psscan, *pstree]
    process_by_pid: dict[int, list[dict[str, Any]]] = {}
    for row in all_processes:
        pid = _pid(row)
        if pid is not None:
            process_by_pid.setdefault(pid, []).append(row)

    # Process enumeration discrepancy (psscan vs pslist).
    if pslist and psscan:
        pslist_keys = {(row.get("pid"), row.get("offset")) for row in pslist}
        for item in psscan:
            pid = item.get("pid")
            if pid is None:
                continue
            key_pair = (pid, item.get("offset"))
            if key_pair in pslist_keys:
                continue
            process_key = item.get("process_key") or f"pid:{pid}:offset:{item.get('offset') or 'unknown'}"
            finding_key = f"hidden_process_candidate:{pid}:{item.get('offset') or 'unknown'}"
            add(
                _finding(
                    finding_key=finding_key,
                    prefix="psscan_only",
                    severity="medium",
                    priority=2,
                    category="hidden_process_candidate",
                    title="Process observed by psscan but not pslist",
                    reason=(
                        f"PID {pid} ({item.get('image_name') or 'unknown'}) at offset "
                        f"{item.get('offset') or 'unknown'} appears in the psscan pool scan "
                        "but not in the active pslist walk."
                    ),
                    source_plugin="windows.psscan",
                    source_plugins=["windows.psscan", "windows.pslist"],
                    supporting=[
                        {
                            "plugin": "windows.psscan",
                            "process_key": process_key,
                            "pid": pid,
                            "ppid": item.get("ppid"),
                            "offset": item.get("offset"),
                            "image_name": item.get("image_name"),
                        }
                    ],
                    confidence="low",
                    limitations=(
                        "psscan-only entries can be terminated/exited processes or scan artifacts; "
                        "PID reuse is also possible. This is not evidence of malware."
                    ),
                    matching_conditions=[
                        f"pid={pid} offset={item.get('offset')} present in windows.psscan records",
                        "same pid+offset absent from windows.pslist records",
                    ],
                    recommended_actions=[
                        "Inspect command line, VAD regions and network connections for this process_key",
                        "Correlate process creation/exit times with timeline and other evidence",
                    ],
                )
            )

    # Malfind candidates.
    for item in malfind_rows:
        data = _record_data(item)
        pid = _pid(item)
        if pid is None:
            continue
        process_key = item.get("process_key") or f"pid:{pid}"
        finding_key = (
            f"malfind_candidate:{pid}:{data.get('start_vpn') or '?'}:"
            f"{data.get('end_vpn') or '?'}:{data.get('protection') or '?'}"
        )
        add(
            _finding(
                finding_key=finding_key,
                prefix="malfind",
                severity="high",
                priority=1,
                category="malfind_candidate",
                title="Potentially injected/executable private memory region",
                reason=(
                    f"windows.malfind flagged process PID {pid} "
                    f"({item.get('process_name') or data.get('process') or 'unknown'}) region "
                    f"{data.get('start_vpn') or '?'}-{data.get('end_vpn') or '?'} "
                    f"protection {data.get('protection') or '?'}."
                ),
                source_plugin="windows.malfind",
                source_plugins=["windows.malfind"],
                supporting=[
                    {
                        "plugin": "windows.malfind",
                        "process_key": process_key,
                        "pid": pid,
                        "process_name": item.get("process_name") or data.get("process"),
                        "start_vpn": data.get("start_vpn"),
                        "end_vpn": data.get("end_vpn"),
                        "protection": data.get("protection"),
                        "tag": data.get("tag"),
                        "hexdump_preview": str(data.get("hexdump") or "")[:128] or None,
                    }
                ],
                confidence="medium",
                limitations=(
                    "malfind uses VAD/protection heuristics and can produce false positives "
                    "(JIT/legitimate executable memory). Candidate only, not a malware verdict."
                ),
                matching_conditions=[
                    "windows.malfind returned a region for this process",
                    f"protection={data.get('protection')} start={data.get('start_vpn')} end={data.get('end_vpn')}",
                ],
                recommended_actions=[
                    "Review the hexdump/disassembly and executable mappings for this region",
                    "Correlate process path, command line, DLLs and network activity",
                ],
            )
        )

    # Unexpected process ancestry: missing parent PID or exited parent before child creation.
    known_pids = {pid for pid in process_by_pid}
    for row in all_processes:
        pid = _pid(row)
        ppid = row.get("ppid")
        if pid is None:
            continue
        offset = row.get("offset") or "unknown"
        process_key = row.get("process_key") or f"pid:{pid}:offset:{offset}"
        if ppid not in (None, 0) and int(ppid) not in known_pids:
            finding_key = f"unexpected_process_ancestry:missing_ppid:{pid}:{offset}:{ppid}"
            add(
                _finding(
                    finding_key=finding_key,
                    prefix="ancestry",
                    severity="low",
                    priority=3,
                    category="unexpected_process_ancestry",
                    title="Process references a parent PID absent from process records",
                    reason=(
                        f"PID {pid} ({row.get('image_name') or 'unknown'}) lists PPID {ppid}, "
                        "which is not present in the collected process list/tree/scan records."
                    ),
                    source_plugin=str(row.get("plugin_id") or "windows.pslist"),
                    source_plugins=[str(row.get("plugin_id") or "windows.pslist")],
                    supporting=[
                        {
                            "plugin": row.get("plugin_id"),
                            "process_key": process_key,
                            "pid": pid,
                            "ppid": ppid,
                            "offset": row.get("offset"),
                            "image_name": row.get("image_name"),
                        }
                    ],
                    confidence="low",
                    limitations=(
                        "A missing parent can result from process exit, PID reuse, partial plugin "
                        "coverage or exited-process state; it is not proof of malicious ancestry."
                    ),
                    matching_conditions=[
                        f"pid={pid} has ppid={ppid}",
                        f"ppid {ppid} absent from observed process PID set",
                    ],
                    recommended_actions=[
                        "Check psscan/pstree for exited or hidden parent candidates",
                        "Correlate process creation time with parent lifetime and timeline events",
                    ],
                )
            )
        parent_rows = process_by_pid.get(int(ppid)) if ppid not in (None, 0, "") else None
        if parent_rows:
            parent_exit = next(
                (
                    normalize_timestamp(item.get("exit_time"))
                    for item in parent_rows
                    if item.get("exit_time")
                ),
                None,
            )
            child_create = normalize_timestamp(row.get("create_time"))
            if parent_exit and child_create and parent_exit <= child_create:
                finding_key = f"unexpected_process_ancestry:exited_parent:{pid}:{offset}:{ppid}"
                add(
                    _finding(
                        finding_key=finding_key,
                        prefix="ancestry",
                        severity="low",
                        priority=3,
                        category="unexpected_process_ancestry",
                        title="Process parent appears exited before child creation time",
                        reason=(
                            f"PID {pid} ({row.get('image_name') or 'unknown'}) has parent PID {ppid} "
                            f"with exit time {parent_exit} before child creation time {child_create}. "
                            "This can indicate PID reuse or timestamp/clock ambiguity."
                        ),
                        source_plugin=str(row.get("plugin_id") or "windows.pslist"),
                        source_plugins=[str(row.get("plugin_id") or "windows.pslist")],
                        supporting=[
                            {
                                "plugin": row.get("plugin_id"),
                                "process_key": process_key,
                                "pid": pid,
                                "ppid": ppid,
                                "child_create_time": child_create,
                                "parent_exit_time": parent_exit,
                            }
                        ],
                        confidence="low",
                        limitations=(
                            "Timestamps come from plugin output and can be affected by clock skew, "
                            "PID reuse or partial records; treat as a cross-record indicator only."
                        ),
                        matching_conditions=[
                            f"parent ppid={ppid} exit_time <= child pid={pid} create_time",
                        ],
                        recommended_actions=[
                            "Check whether the same PID appears with multiple offsets (PID reuse)",
                            "Compare with system clock/timeline assumptions",
                        ],
                    )
                )

    # Unusual executable locations.
    for row in all_processes:
        pid = _pid(row)
        if pid is None:
            continue
        offset = row.get("offset") or "unknown"
        process_key = row.get("process_key") or f"pid:{pid}:offset:{offset}"
        candidates = _process_path_candidates(row)
        matched_path = next((value for value in candidates if _UNUSUAL_PATH.search(value)), None)
        if not matched_path:
            continue
        finding_key = f"unusual_executable_location:{pid}:{offset}:{matched_path.casefold()}"
        add(
            _finding(
                finding_key=finding_key,
                prefix="location",
                severity="low",
                priority=3,
                category="unusual_executable_location",
                title="Executable path observed in a non-standard or user-writable location",
                reason=(
                    f"PID {pid} ({row.get('image_name') or 'unknown'}) references path "
                    f"{matched_path!r}, which lies in Temp/AppData/ProgramData/Public-type location."
                ),
                source_plugin=str(row.get("plugin_id") or "windows.pslist"),
                source_plugins=[str(row.get("plugin_id") or "windows.pslist")],
                supporting=[
                    {
                        "plugin": row.get("plugin_id"),
                        "process_key": process_key,
                        "pid": pid,
                        "image_name": row.get("image_name"),
                        "path": row.get("path"),
                        "cmdline": row.get("cmdline"),
                    }
                ],
                confidence="low",
                limitations=(
                    "Many legitimate applications install or run from user-writable locations. "
                    "This is a location indicator, not evidence of malicious behavior."
                ),
                matching_conditions=[
                    f"process path or command-line executable token matches unusual-location pattern: {matched_path}",
                ],
                recommended_actions=[
                    "Verify file hash/signature and installation provenance for the path",
                    "Check parent process and command line for context",
                ],
            )
        )

    # Command-line indicators.
    cmdline_by_pid: dict[int, list[dict[str, Any]]] = {}
    for item in cmdline_rows:
        data = _record_data(item)
        pid = _pid(item)
        if pid is not None:
            cmdline_by_pid.setdefault(pid, []).append(item)
        args = str(data.get("args") or data.get("CommandLine") or "")
        if not args:
            continue
        process_key = item.get("process_key") or f"pid:{pid}"
        matched_rules: list[tuple[str, str]] = []
        if _CMD_ENCODED.search(args):
            matched_rules.append(
                ("cmdline_encoded_or_download", "Encoded/obfuscated or download-style PowerShell command line")
            )
        if _CMD_TEMP.search(args):
            matched_rules.append(
                ("cmdline_temp_path", "Command line references a temporary directory path")
            )
        if _CMD_BASE64.search(args):
            matched_rules.append(
                ("cmdline_long_base64", "Command line contains a long base64-like token")
            )
        for rule_id, title in matched_rules:
            finding_key = f"command_line_indicator:{pid}:{process_key}:{rule_id}"
            add(
                _finding(
                    finding_key=finding_key,
                    prefix="cmdline",
                    severity="low",
                    priority=3,
                    category="command_line_indicator",
                    title=title,
                    reason=(
                        f"windows.cmdline record for PID {pid} "
                        f"({item.get('process_name') or data.get('process') or 'unknown'}) "
                        f"matched indicator rule {rule_id}."
                    ),
                    source_plugin="windows.cmdline",
                    source_plugins=["windows.cmdline"],
                    supporting=[
                        {
                            "plugin": "windows.cmdline",
                            "process_key": process_key,
                            "pid": pid,
                            "process": item.get("process_name") or data.get("process"),
                            "args_preview": args[:512],
                            "rule_id": rule_id,
                        }
                    ],
                    confidence="low" if len(matched_rules) == 1 else "medium",
                    limitations=(
                        "Command-line keyword patterns are common in administrative and scripting "
                        "activity; context and corroborating artifacts are required."
                    ),
                    matching_conditions=[f"windows.cmdline args match {rule_id} pattern"],
                    recommended_actions=[
                        "Review the full command line and parent process context",
                        "Correlate persisted scripts/services and network activity",
                    ],
                )
            )

    # Suspicious VAD region characteristics.
    for item in vad_rows:
        data = _record_data(item)
        pid = _pid(item)
        if pid is None:
            continue
        protection = str(data.get("protection") or "").upper()
        private_memory = data.get("private_memory")
        file_mapping = data.get("file")
        if "EXECUTE" not in protection or not private_memory or file_mapping:
            continue
        process_key = item.get("process_key") or f"pid:{pid}"
        start = data.get("start_vpn") or "?"
        end = data.get("end_vpn") or "?"
        finding_key = f"suspicious_memory_region:{pid}:{start}:{end}:{protection}"
        add(
            _finding(
                finding_key=finding_key,
                prefix="region",
                severity="medium",
                priority=2,
                category="suspicious_memory_region",
                title="Private executable memory region observed in VAD records",
                reason=(
                    f"windows.vadinfo shows PID {pid} region {start}-{end} with "
                    f"protection {protection} and private memory without a mapped file."
                ),
                source_plugin="windows.vadinfo",
                source_plugins=["windows.vadinfo"],
                supporting=[
                    {
                        "plugin": "windows.vadinfo",
                        "process_key": process_key,
                        "pid": pid,
                        "start_vpn": data.get("start_vpn"),
                        "end_vpn": data.get("end_vpn"),
                        "protection": protection,
                        "private_memory": private_memory,
                        "tag": data.get("tag"),
                    }
                ],
                confidence="low",
                limitations=(
                    "Executable private regions are common for JIT engines and legitimate "
                    "allocations; this is a region characteristic, not a malware verdict."
                ),
                matching_conditions=[
                    f"protection includes EXECUTE ({protection})",
                    "private_memory is set and no mapped file is listed",
                ],
                recommended_actions=[
                    "Run or review windows.malfind for this process and inspect region bytes",
                    "Check whether the region belongs to a JIT/runtime component",
                ],
            )
        )

    # Unusual process-network relationships.
    psscan_only_pids = {
        int(item["supporting"][0]["pid"])
        for item in findings
        if item.get("category") == "hidden_process_candidate"
        and item.get("supporting")
        and isinstance(item["supporting"][0], dict)
        and item["supporting"][0].get("pid") is not None
    }
    for row in network_rows:
        pid = _pid(row)
        if pid is None:
            continue
        foreign = row.get("foreign_addr")
        scope = classify_address_scope(foreign)
        owner = str(row.get("owner") or "")
        candidates = process_by_pid.get(pid) or []
        image_names = {str(item.get("image_name") or "").casefold() for item in candidates if item.get("image_name")}
        process_key = candidates[0].get("process_key") if candidates else None
        conditions: list[str] = []
        reasons: list[str] = []
        if owner and len(image_names) == 1 and owner.casefold() not in image_names:
            conditions.append("netscan owner name differs from process image name for same PID")
            reasons.append(f"netscan owner {owner!r} differs from process image")
        if candidates:
            unusual = next(
                (
                    value
                    for item in candidates
                    for value in _process_path_candidates(item)
                    if _UNUSUAL_PATH.search(value)
                ),
                None,
            )
            if unusual and scope == "public":
                conditions.append("process executable path is unusual-location and remote endpoint scope is public")
                reasons.append(f"process path {unusual!r} with public remote endpoint {foreign}:{row.get('foreign_port')}")
        if pid in psscan_only_pids and scope == "public":
            conditions.append("process has a psscan-only enumeration finding and remote endpoint scope is public")
            reasons.append(f"psscan-only process candidate with public remote endpoint {foreign}:{row.get('foreign_port')}")
        if not conditions:
            continue
        finding_key = (
            f"unusual_process_network_relationship:{pid}:{row.get('proto')}:"
            f"{foreign}:{row.get('foreign_port')}"
        )
        add(
            _finding(
                finding_key=finding_key,
                prefix="network",
                severity="low",
                priority=3,
                category="unusual_process_network_relationship",
                title="Process-network relationship requires review",
                reason="; ".join(reasons),
                source_plugin="windows.netscan",
                source_plugins=["windows.netscan"],
                supporting=[
                    {
                        "plugin": "windows.netscan",
                        "pid": pid,
                        "owner": row.get("owner"),
                        "proto": row.get("proto"),
                        "local_addr": row.get("local_addr"),
                        "local_port": row.get("local_port"),
                        "foreign_addr": foreign,
                        "foreign_port": row.get("foreign_port"),
                        "state": row.get("state"),
                        "remote_address_scope": scope,
                        "process_key": process_key,
                    }
                ],
                confidence="low",
                limitations=(
                    "A public remote IP is not a malicious IP indicator and outbound connections "
                    "are normal. This finding requires review of the specific process/endpoint context."
                ),
                matching_conditions=conditions,
                recommended_actions=[
                    "Identify the remote service/domain and whether the connection was expected",
                    "Review process path, command line, start time and related findings",
                ],
            )
        )

    # Cross-artifact inconsistencies: command line vs process identity.
    for item in cmdline_rows:
        data = _record_data(item)
        pid = _pid(item)
        if pid is None:
            continue
        candidates = process_by_pid.get(pid) or []
        if len(candidates) != 1:
            continue
        row = candidates[0]
        image = _basename(row.get("image_name"))
        args = str(data.get("args") or data.get("CommandLine") or "")
        token = _first_command_token(args)
        token_name = _basename(token)
        if not image or not token_name or image == token_name:
            continue
        finding_key = f"cross_artifact:cmdline_image_mismatch:{pid}:{image}:{token_name}"
        add(
            _finding(
                finding_key=finding_key,
                prefix="inconsistency",
                severity="low",
                priority=3,
                category="cross_artifact_inconsistency",
                title="Command-line executable token differs from process image name",
                reason=(
                    f"windows.cmdline executable token basename {token_name!r} differs from "
                    f"process image name {image!r} for PID {pid}."
                ),
                source_plugin="windows.cmdline",
                source_plugins=["windows.cmdline", str(row.get("plugin_id") or "windows.pslist")],
                supporting=[
                    {
                        "plugin": "windows.cmdline",
                        "process_key": row.get("process_key"),
                        "pid": pid,
                        "cmdline_preview": args[:512],
                        "process_image_name": row.get("image_name"),
                    }
                ],
                confidence="low",
                limitations=(
                    "Command-line wrapping, launchers, script interpreters and PID reuse can cause "
                    "different names; verify before drawing conclusions."
                ),
                matching_conditions=[
                    f"cmdline first token basename={token_name}",
                    f"process image name={image}",
                ],
                recommended_actions=[
                    "Inspect the full command line and process path",
                    "Check PID reuse candidates and parent process",
                ],
            )
        )

    # Cross-artifact inconsistencies: process path basename differs from image name.
    for row in all_processes:
        pid = _pid(row)
        if pid is None:
            continue
        image = _basename(row.get("image_name"))
        path_name = _basename(row.get("path"))
        if not image or not path_name or image == path_name:
            continue
        offset = row.get("offset") or "unknown"
        process_key = row.get("process_key") or f"pid:{pid}:offset:{offset}"
        finding_key = f"cross_artifact:path_image_mismatch:{pid}:{offset}:{image}:{path_name}"
        add(
            _finding(
                finding_key=finding_key,
                prefix="inconsistency",
                severity="low",
                priority=3,
                category="cross_artifact_inconsistency",
                title="Process image name differs from its mapped executable path basename",
                reason=(
                    f"PID {pid} image name {image!r} differs from mapped path basename "
                    f"{path_name!r}."
                ),
                source_plugin=str(row.get("plugin_id") or "windows.pslist"),
                source_plugins=[str(row.get("plugin_id") or "windows.pslist")],
                supporting=[
                    {
                        "plugin": row.get("plugin_id"),
                        "process_key": process_key,
                        "pid": pid,
                        "image_name": row.get("image_name"),
                        "path": row.get("path"),
                    }
                ],
                confidence="low",
                limitations=(
                    "Image name truncation (15-char comm field in some plugins), launchers and "
                    "path redirection can explain differences; verify with full path/VAD data."
                ),
                matching_conditions=[f"image_name basename={image} != path basename={path_name}"],
                recommended_actions=[
                    "Compare with windows.dlllist, windows.vadinfo and command line",
                    "Verify whether the process was renamed or is a wrapper/launcher",
                ],
            )
        )

    # Cross-artifact inconsistency: process with ExitTime present in active pslist walk.
    for row in pslist:
        if not row.get("exit_time"):
            continue
        pid = _pid(row)
        if pid is None:
            continue
        offset = row.get("offset") or "unknown"
        process_key = row.get("process_key") or f"pid:{pid}:offset:{offset}"
        finding_key = f"cross_artifact:exited_process_in_pslist:{pid}:{offset}"
        add(
            _finding(
                finding_key=finding_key,
                prefix="inconsistency",
                severity="info",
                priority=4,
                category="cross_artifact_inconsistency",
                title="Process with recorded exit time appears in the active pslist walk",
                reason=(
                    f"PID {pid} ({row.get('image_name') or 'unknown'}) has ExitTime "
                    f"{row.get('exit_time')} but was listed by windows.pslist."
                ),
                source_plugin="windows.pslist",
                source_plugins=["windows.pslist"],
                supporting=[
                    {
                        "plugin": "windows.pslist",
                        "process_key": process_key,
                        "pid": pid,
                        "offset": row.get("offset"),
                        "image_name": row.get("image_name"),
                        "exit_time": row.get("exit_time"),
                    }
                ],
                confidence="low",
                limitations=(
                    "ExitTime can be populated during teardown or from reused memory structures; "
                    "this is an observation for review, not a malicious indicator."
                ),
                matching_conditions=["windows.pslist record has non-null exit_time"],
                recommended_actions=[
                    "Compare pslist/psscan/pstree records and creation/exit timestamps",
                    "Check PID reuse with process_key offsets",
                ],
            )
        )

    findings.sort(key=lambda item: (int(item.get("priority") or 2), item.get("created_at") or ""))
    return findings
