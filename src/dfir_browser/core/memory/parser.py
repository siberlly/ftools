"""Structured parser for Volatility 3 JSON renderer output.

Volatility's ``-r json`` renderer emits a JSON array of objects with optional
``__children`` arrays.  Parsing is column/key based (never regex over pretty
tables).  Every output value is untrusted evidence data.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Iterator

from .errors import MemoryParserError
from .models import ParsedRecord, canonical_process_key

_MAX_TEXT = 8_192
_MAX_TREE_DEPTH = 64


@dataclass(slots=True)
class ParseResult:
    plugin_id: str
    records: list[ParsedRecord] = field(default_factory=list)
    rows_seen: int = 0
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)


def parse_volatility_json(stdout: str) -> list[dict[str, Any]]:
    text = (stdout or "").strip()
    if not text:
        raise MemoryParserError(
            "Volatility produced no JSON output",
            code="memory_empty_output",
        )
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise MemoryParserError(
            f"Volatility output is not valid JSON: {exc.msg}",
            code="memory_invalid_json",
            details={"line": exc.lineno, "column": exc.colno},
        ) from exc
    if not isinstance(data, list):
        raise MemoryParserError(
            "Volatility JSON output root must be an array",
            code="memory_invalid_json",
        )
    for index, item in enumerate(data):
        if not isinstance(item, dict):
            raise MemoryParserError(
                "Volatility JSON rows must be objects",
                code="memory_invalid_json",
                details={"row": index},
            )
    return data


def _walk(
    rows: list[dict[str, Any]],
    *,
    depth: int = 0,
    parent: dict[str, Any] | None = None,
    counter: list[int],
    max_records: int | None,
) -> Iterator[tuple[int, dict[str, Any], dict[str, Any] | None]]:
    for row in rows:
        if max_records is not None and counter[0] >= max_records:
            return
        if depth > _MAX_TREE_DEPTH:
            continue
        counter[0] += 1
        clean = {key: value for key, value in row.items() if key != "__children"}
        yield depth, clean, parent
        children = row.get("__children")
        if isinstance(children, list):
            yield from _walk(
                [item for item in children if isinstance(item, dict)],
                depth=depth + 1,
                parent=clean,
                counter=counter,
                max_records=max_records,
            )


def _lookup(row: dict[str, Any], *candidates: str) -> Any:
    for candidate in candidates:
        if candidate in row:
            return row[candidate]
    folded = {str(key).casefold(): value for key, value in row.items()}
    for candidate in candidates:
        key = candidate.casefold()
        if key in folded:
            return folded[key]
    return None


def _find_offset(row: dict[str, Any]) -> Any:
    if "Offset" in row:
        return row["Offset"]
    for key, value in row.items():
        if str(key).startswith("Offset"):
            return value
    return None


def _int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            return int(text, 0)
        except ValueError:
            return None
    return None


def _hex(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"0x{value:x}"
    text = str(value)
    return text[:_MAX_TEXT] if text else None


def _bool(value: Any) -> bool | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no", ""}:
        return False
    return None


def _text(value: Any, limit: int = _MAX_TEXT) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (dict, list)):
        try:
            text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
        except (TypeError, ValueError):
            text = str(value)
    else:
        text = str(value)
    return text[:limit]


def _clean_value(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        text = _text(value, limit=_MAX_TEXT)
        return text
    if isinstance(value, str):
        return value[:_MAX_TEXT]
    return value


def _search_text(parts: dict[str, Any]) -> str:
    values: list[str] = []
    for value in parts.values():
        if value is None or value == "":
            continue
        text = _text(value, limit=512)
        if text:
            values.append(text)
    return " ".join(values)[:4096]


def _process_record(
    plugin_id: str,
    index: int,
    row: dict[str, Any],
    *,
    depth: int = 0,
    parent: dict[str, Any] | None = None,
) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    ppid = _int(_lookup(row, "PPID", "Ppid"))
    image_name = _text(_lookup(row, "ImageFileName", "Image", "Name", "COMM"))
    offset = _hex(_find_offset(row))
    process_key = canonical_process_key(pid, offset)
    parent_pid = None
    parent_offset = None
    parent_key = None
    if parent is not None:
        parent_pid = _int(_lookup(parent, "PID", "Pid"))
        parent_offset = _hex(_find_offset(parent))
        parent_key = canonical_process_key(parent_pid, parent_offset)
    elif ppid is not None:
        parent_pid = ppid
    fields = {
        "threads": _int(_lookup(row, "Threads", "threads")),
        "handles": _int(_lookup(row, "Handles", "handles")),
        "session_id": _int(_lookup(row, "SessionId", "SessionID", "session_id")),
        "wow64": _bool(_lookup(row, "Wow64", "wow64")),
        "create_time": _text(_lookup(row, "CreateTime", "create_time")),
        "exit_time": _text(_lookup(row, "ExitTime", "exit_time")),
        "audit": _text(_lookup(row, "Audit", "audit")),
        "cmdline": _text(_lookup(row, "Cmd", "CommandLine", "cmdline", "CMD")),
        "path": _text(_lookup(row, "Path", "path")),
        "parent_process_key": parent_key,
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="process",
        record_index=index,
        fields=fields,
        pid=pid,
        ppid=ppid,
        process_key=process_key,
        process_name=image_name,
        image_name=image_name,
        offset=offset,
        name=image_name,
        tree_depth=depth,
        parent_pid=parent_pid,
        parent_offset=parent_offset,
        parent_process_key=parent_key,
        raw=row,
        search_text=_search_text(
            {
                "pid": pid,
                "ppid": ppid,
                "image": image_name,
                "offset": offset,
                "cmd": fields.get("cmdline"),
                "path": fields.get("path"),
            }
        ),
    )


def _network_record(
    plugin_id: str, index: int, row: dict[str, Any]
) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    fields = {
        "offset": _hex(_lookup(row, "Offset", "offset")),
        "proto": _text(_lookup(row, "Proto", "Protocol", "proto")),
        "local_addr": _text(_lookup(row, "LocalAddr", "LocalAddress", "local_addr")),
        "local_port": _int(_lookup(row, "LocalPort", "local_port")),
        "foreign_addr": _text(
            _lookup(row, "ForeignAddr", "RemoteAddr", "foreign_addr")
        ),
        "foreign_port": _int(_lookup(row, "ForeignPort", "RemotePort", "foreign_port")),
        "state": _text(_lookup(row, "State", "state")),
        "pid": pid,
        "owner": _text(_lookup(row, "Owner", "owner", "Process")),
        "created": _text(_lookup(row, "Created", "created")),
        "plugin": plugin_id,
    }
    offset = fields["offset"]
    return ParsedRecord(
        record_type="network",
        record_index=index,
        fields=fields,
        pid=pid,
        process_name=fields["owner"],
        offset=offset,
        name=fields["owner"] or fields["proto"],
        raw=row,
        search_text=_search_text(fields),
    )


def _info_record(plugin_id: str, index: int, row: dict[str, Any]) -> ParsedRecord:
    variable = _text(_lookup(row, "Variable", "variable", "Name", "Key")) or ""
    value = _text(_lookup(row, "Value", "value", "Data", "Detail")) or ""
    fields = {"variable": variable, "value": value, "plugin": plugin_id}
    return ParsedRecord(
        record_type="info",
        record_index=index,
        fields=fields,
        name=variable,
        raw=row,
        search_text=_search_text({"variable": variable, "value": value}),
    )


def _dll_record(plugin_id: str, index: int, row: dict[str, Any]) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    name = _text(_lookup(row, "Name", "name"))
    fields = {
        "pid": pid,
        "process": _text(_lookup(row, "Process", "process")),
        "base": _hex(_lookup(row, "Base", "base")),
        "size": _hex(_lookup(row, "Size", "size")),
        "name": name,
        "path": _text(_lookup(row, "Path", "path")),
        "load_count": _int(_lookup(row, "LoadCount", "load_count")),
        "load_time": _text(_lookup(row, "LoadTime", "load_time")),
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="dll",
        record_index=index,
        fields=fields,
        pid=pid,
        process_name=fields["process"],
        offset=fields["base"],
        name=name,
        raw=row,
        search_text=_search_text(fields),
    )


def _handle_record(plugin_id: str, index: int, row: dict[str, Any]) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    fields = {
        "pid": pid,
        "process": _text(_lookup(row, "Process", "process")),
        "offset": _hex(_lookup(row, "Offset", "offset")),
        "handle_value": _hex(_lookup(row, "HandleValue", "handle_value")),
        "type": _text(_lookup(row, "Type", "type")),
        "granted_access": _hex(
            _lookup(row, "GrantedAccess", "granted_access")
        ),
        "name": _text(_lookup(row, "Name", "name")),
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="handle",
        record_index=index,
        fields=fields,
        pid=pid,
        process_name=fields["process"],
        offset=fields["offset"],
        name=fields["name"] or fields["type"],
        raw=row,
        search_text=_search_text(fields),
    )


def _module_record(
    plugin_id: str, index: int, row: dict[str, Any], *, driver: bool = False
) -> ParsedRecord:
    name = _text(
        _lookup(
            row,
            "Driver Name" if driver else "Name",
            "Name",
            "name",
        )
    )
    fields = {
        "offset": _hex(_lookup(row, "Offset", "offset")),
        "base": _hex(_lookup(row, "Base", "Start", "base")),
        "start": _hex(_lookup(row, "Start", "Base", "start")),
        "size": _hex(_lookup(row, "Size", "size")),
        "name": name,
        "service_key": _text(_lookup(row, "Service Key", "service_key")),
        "driver_name": _text(_lookup(row, "Driver Name", "driver_name")),
        "path": _text(_lookup(row, "Path", "path")),
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="driver" if driver else "kernel_module",
        record_index=index,
        fields=fields,
        offset=fields["offset"] or fields["base"],
        name=name,
        raw=row,
        search_text=_search_text(fields),
    )


def _vad_record(
    plugin_id: str, index: int, row: dict[str, Any], *, malfind: bool = False
) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    fields = {
        "pid": pid,
        "process": _text(_lookup(row, "Process", "process")),
        "offset": _hex(_lookup(row, "Offset", "offset")),
        "start_vpn": _hex(_lookup(row, "Start VPN", "StartVPN", "start_vpn")),
        "end_vpn": _hex(_lookup(row, "End VPN", "EndVPN", "end_vpn")),
        "tag": _text(_lookup(row, "Tag", "tag")),
        "protection": _text(_lookup(row, "Protection", "protection")),
        "commit_charge": _int(_lookup(row, "CommitCharge", "commit_charge")),
        "private_memory": _int(_lookup(row, "PrivateMemory", "private_memory")),
        "parent": _hex(_lookup(row, "Parent", "parent")),
        "file": _text(_lookup(row, "File", "file")),
        "file_output": _text(_lookup(row, "File output", "file_output")),
        "plugin": plugin_id,
    }
    if malfind:
        fields.update(
            {
                "notes": _text(_lookup(row, "Notes", "notes")),
                "hexdump": _text(_lookup(row, "Hexdump", "hexdump"), limit=2048),
                "disasm": _text(_lookup(row, "Disasm", "disasm"), limit=4096),
            }
        )
    return ParsedRecord(
        record_type="malfind" if malfind else "vad",
        record_index=index,
        fields=fields,
        pid=pid,
        process_name=fields["process"],
        offset=fields["offset"],
        name=fields["tag"],
        raw=row,
        search_text=_search_text(fields),
    )


def _file_object_record(
    plugin_id: str, index: int, row: dict[str, Any]
) -> ParsedRecord:
    fields = {
        "offset": _hex(_lookup(row, "Offset", "offset")),
        "name": _text(_lookup(row, "Name", "name")),
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="file_object",
        record_index=index,
        fields=fields,
        offset=fields["offset"],
        name=fields["name"],
        raw=row,
        search_text=_search_text(fields),
    )


def _callback_record(
    plugin_id: str, index: int, row: dict[str, Any]
) -> ParsedRecord:
    fields = {
        "callback_type": _text(_lookup(row, "Type", "callback_type")),
        "callback": _hex(_lookup(row, "Callback", "callback")),
        "module": _text(_lookup(row, "Module", "module")),
        "symbol": _text(_lookup(row, "Symbol", "symbol")),
        "detail": _text(_lookup(row, "Detail", "detail")),
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="callback",
        record_index=index,
        fields=fields,
        name=fields["module"] or fields["symbol"] or fields["callback_type"],
        raw=row,
        search_text=_search_text(fields),
    )


def _service_record(
    plugin_id: str, index: int, row: dict[str, Any]
) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    fields = {
        "offset": _hex(_lookup(row, "Offset", "offset")),
        "order": _int(_lookup(row, "Order", "order")),
        "pid": pid,
        "start": _text(_lookup(row, "Start", "start")),
        "state": _text(_lookup(row, "State", "state")),
        "type": _text(_lookup(row, "Type", "type")),
        "name": _text(_lookup(row, "Name", "name")),
        "display": _text(_lookup(row, "Display", "display")),
        "binary": _text(_lookup(row, "Binary", "binary")),
        "binary_registry": _text(
            _lookup(row, "Binary (Registry)", "binary_registry")
        ),
        "dll": _text(_lookup(row, "Dll", "dll")),
        "plugin": plugin_id,
    }
    return ParsedRecord(
        record_type="service",
        record_index=index,
        fields=fields,
        pid=pid,
        offset=fields["offset"],
        name=fields["name"],
        raw=row,
        search_text=_search_text(fields),
    )


def _cmdline_record(
    plugin_id: str, index: int, row: dict[str, Any]
) -> ParsedRecord:
    pid = _int(_lookup(row, "PID", "Pid"))
    process = _text(_lookup(row, "Process", "ImageFileName", "process"))
    args = _text(_lookup(row, "Args", "CommandLine", "Command", "args"))
    fields = {"pid": pid, "process": process, "args": args, "plugin": plugin_id}
    return ParsedRecord(
        record_type="cmdline",
        record_index=index,
        fields=fields,
        pid=pid,
        process_name=process,
        name=process,
        raw=row,
        search_text=_search_text(fields),
    )


def _generic_record(
    plugin_id: str,
    index: int,
    row: dict[str, Any],
    *,
    record_type: str | None = None,
    depth: int = 0,
    parent: dict[str, Any] | None = None,
) -> ParsedRecord:
    fields: dict[str, Any] = {"plugin": plugin_id}
    for key, value in row.items():
        if key == "__children":
            continue
        fields[str(key)] = _clean_value(value)
    pid = _int(_lookup(row, "PID", "Pid", "pid"))
    ppid = _int(_lookup(row, "PPID", "Ppid"))
    process = _text(_lookup(row, "Process", "ImageFileName", "Name", "name"))
    offset = _hex(_find_offset(row))
    name = _text(_lookup(row, "Name", "name", "Variable", "VariableName"))
    return ParsedRecord(
        record_type=record_type or plugin_id,
        record_index=index,
        fields=fields,
        pid=pid,
        ppid=ppid,
        process_key=canonical_process_key(pid, offset) if record_type == "process" else None,
        process_name=process,
        image_name=process,
        offset=offset,
        name=name,
        tree_depth=depth,
        parent_pid=_int(_lookup(parent, "PID", "Pid")) if parent else ppid,
        parent_offset=_hex(_find_offset(parent)) if parent else None,
        raw=row,
        search_text=_search_text(fields),
    )


def parse_plugin_output(
    plugin_id: str,
    rows: list[dict[str, Any]],
    *,
    max_records: int | None = None,
) -> ParseResult:
    result = ParseResult(plugin_id=plugin_id)
    counter = [0]
    if max_records is not None and max_records >= 0:
        # Count rows including children for truncation detection.
        total = 0

        def _count(items: list[dict[str, Any]], depth: int = 0) -> None:
            nonlocal total
            if depth > _MAX_TREE_DEPTH:
                return
            for item in items:
                total += 1
                children = item.get("__children")
                if isinstance(children, list):
                    _count(
                        [child for child in children if isinstance(child, dict)],
                        depth + 1,
                    )

        _count(rows)
        if total > max_records:
            result.truncated = True
            result.warnings.append(
                f"plugin returned {total} records; stored first {max_records} "
                "(configured record limit)"
            )
    for index, (depth, row, parent) in enumerate(
        _walk(
            rows,
            depth=0,
            parent=None,
            counter=counter,
            max_records=max_records,
        )
    ):
        if plugin_id == "windows.info":
            record = _info_record(plugin_id, index, row)
        elif plugin_id in {"windows.pslist", "windows.psscan", "windows.pstree"}:
            record = _process_record(
                plugin_id, index, row, depth=depth, parent=parent
            )
        elif plugin_id == "windows.netscan":
            record = _network_record(plugin_id, index, row)
        elif plugin_id == "windows.cmdline":
            record = _cmdline_record(plugin_id, index, row)
        elif plugin_id == "windows.dlllist":
            record = _dll_record(plugin_id, index, row)
        elif plugin_id == "windows.handles":
            record = _handle_record(plugin_id, index, row)
        elif plugin_id == "windows.modules":
            record = _module_record(plugin_id, index, row)
        elif plugin_id == "windows.driverscan":
            record = _module_record(plugin_id, index, row, driver=True)
        elif plugin_id == "windows.vadinfo":
            record = _vad_record(plugin_id, index, row)
        elif plugin_id == "windows.malfind":
            record = _vad_record(plugin_id, index, row, malfind=True)
        elif plugin_id == "windows.filescan":
            record = _file_object_record(plugin_id, index, row)
        elif plugin_id == "windows.callbacks":
            record = _callback_record(plugin_id, index, row)
        elif plugin_id == "windows.svcscan":
            record = _service_record(plugin_id, index, row)
        elif plugin_id == "windows.cmdscan":
            record = _generic_record(
                plugin_id, index, row, record_type="command"
            )
        elif plugin_id == "windows.envars":
            record = _generic_record(plugin_id, index, row, record_type="env")
        elif plugin_id in {"linux.pslist", "linux.pstree"}:
            record = _generic_record(
                plugin_id,
                index,
                row,
                record_type="linux_process",
                depth=depth,
                parent=parent,
            )
        elif plugin_id == "linux.lsmod":
            record = _generic_record(
                plugin_id, index, row, record_type="linux_module"
            )
        elif plugin_id == "linux.sockstat":
            record = _generic_record(
                plugin_id, index, row, record_type="linux_socket"
            )
        elif plugin_id == "linux.kmsg":
            record = _generic_record(
                plugin_id, index, row, record_type="linux_kmsg"
            )
        else:
            record = _generic_record(plugin_id, index, row, depth=depth, parent=parent)
        result.records.append(record)
    result.rows_seen = counter[0]
    return result


def extract_overview_fields(records: list[ParsedRecord]) -> dict[str, Any]:
    """Derive OS/kernel/architecture facts only from actual info rows."""
    info: dict[str, str] = {}
    for record in records:
        if record.record_type == "info":
            variable = str(record.fields.get("variable") or "").strip()
            value = str(record.fields.get("value") or "").strip()
            if variable:
                info[variable] = value
    lowered = {key.casefold(): value for key, value in info.items()}
    os_candidate = None
    if any(
        key in lowered
        for key in (
            "ntbuildlab",
            "kddebuggerdatablock",
            "ntproducttype",
            "kernal base",
            "kernel base",
            "major/minor",
        )
    ):
        os_candidate = "Windows"
    kernel_build = lowered.get("ntbuildlab") or lowered.get("build")
    arch = None
    machine = lowered.get("pe machine") or lowered.get("machinetype")
    if machine:
        arch = machine
    version = None
    if lowered.get("ntmajorversion") or lowered.get("major/minor"):
        major = lowered.get("ntmajorversion") or ""
        minor = lowered.get("ntminorversion") or ""
        version = (
            f"{major}.{minor}" if major and minor else lowered.get("major/minor")
        )
    return {
        "os_candidate": os_candidate,
        "kernel_build": kernel_build,
        "kernel_version": version,
        "architecture": arch,
        "memory_layer": {
            "kernel_base": lowered.get("kernel base"),
            "dtb": lowered.get("dtb"),
            "symbols": lowered.get("symbols"),
        },
        "variables": info,
        "os_detection_claimed": os_candidate is not None,
    }
