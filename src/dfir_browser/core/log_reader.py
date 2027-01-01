"""Bounded, read-only line browsing of trusted resolved working-copy paths."""
from __future__ import annotations

from collections import OrderedDict
from pathlib import Path
from threading import RLock

from .errors import DFIRError

_CHECKPOINTS: OrderedDict = OrderedDict()
_LOCK = RLock()
MAX_SCAN_BYTES = 64 * 1024 * 1024
MAX_LINE_CHARS = 65536


def read_log(path: Path, *, start_line: int = 1, limit: int = 200,
             query: str = "", case_sensitive: bool = False,
             max_scan_bytes: int = MAX_SCAN_BYTES) -> dict:
    """Literal case-insensitive search, preserving original physical line numbers.

    Sparse seek checkpoints avoid rescanning large logs on every page. Each call
    bounds scanning, response size and pathological single-line lengths.
    """
    if start_line < 1 or not 1 <= limit <= 500 or len(query) > 300:
        raise DFIRError("Invalid log range or search (1–500 rows, query ≤300 characters)",
                        code="invalid_argument")
    scan_budget = min(MAX_SCAN_BYTES, max(1, int(max_scan_bytes)))
    stat = path.stat()
    key = (str(path), stat.st_size, stat.st_mtime_ns, stat.st_ino)
    with path.open("rb") as handle:
        sample = handle.read(8192)
    encoding = "utf-8-sig"
    if sample.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        encoding = "utf-32"
    elif sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        encoding = "utf-16"
    decoded = sample.decode(encoding, errors="replace")
    if "\x00" in decoded or (decoded and sum(ord(c) < 32 and c not in "\r\n\t" for c in decoded) / len(decoded) > .05):
        raise DFIRError("File is binary; use the original artifact viewer instead",
                        code="log_binary_file")
    with _LOCK:
        points = _CHECKPOINTS.setdefault(key, {1: 0})
        _CHECKPOINTS.move_to_end(key)
        while len(_CHECKPOINTS) > 16:
            _CHECKPOINTS.popitem(last=False)
        line = max(n for n in points if n <= start_line)
        offset = points[line]
    rows = []
    rendered_chars = 0
    scan_start_line = line
    new_points = {}
    needle = query if case_sensitive else query.casefold()
    scan_bytes = 0
    clipped_line = False
    eof = False
    with path.open("r", encoding=encoding, errors="replace", newline=None) as handle:
        handle.seek(offset)
        while (len(rows) < limit and scan_bytes < scan_budget
               and line - scan_start_line < 250000 and rendered_chars < 256 * 1024):
            text = handle.readline(MAX_LINE_CHARS + 1)
            if not text:
                eof = True
                break
            scan_bytes += len(text.encode("utf-8", errors="replace"))
            # Never treat chunks of a very long physical line as separate lines.
            clipped = len(text) > MAX_LINE_CHARS
            match = not needle or needle in (text if case_sensitive else text.casefold())
            carry = text[-len(query):] if query else ""
            while text and not text.endswith("\n") and len(text) == MAX_LINE_CHARS + 1:
                tail = handle.readline(MAX_LINE_CHARS + 1)
                scan_bytes += len(tail.encode("utf-8", errors="replace"))
                if needle and needle in ((carry + tail) if case_sensitive else (carry + tail).casefold()):
                    match = True
                carry = tail[-len(query):] if query else ""
                if scan_bytes >= scan_budget:
                    raise DFIRError("A single log line exceeds the scan limit; use byte preview",
                                    code="log_line_too_large")
                if not tail or tail.endswith("\n") or len(tail) < MAX_LINE_CHARS + 1:
                    break
            if line >= start_line and match:
                display = text.rstrip("\r\n")[:8192]
                clipped = clipped or len(text.rstrip("\r\n")) > 8192
                rows.append({"line": line, "text": display, "truncated": clipped})
                rendered_chars += len(display)
                clipped_line = clipped_line or clipped
            line += 1
            if line % 1000 == 1:
                new_points[line] = handle.tell()
        next_offset = handle.tell()
        if not eof:
            eof = not bool(handle.read(1))
    with _LOCK:
        if key in _CHECKPOINTS:
            # At most 8192 checkpoints per cached file.
            _CHECKPOINTS[key].update(dict(list(new_points.items())[:max(0, 8192 - len(_CHECKPOINTS[key]))]))
    return {"rows": rows, "start_line": start_line, "next_line": line,
            "has_more": not eof, "eof": eof, "size": stat.st_size,
            "encoding": encoding, "query": query,
            "scan_limited": not eof and (scan_bytes >= scan_budget or line - scan_start_line >= 250000),
            "scanned_bytes": scan_bytes, "line_truncated": clipped_line,
            "scanned_through_line": line - 1,
            "next_offset": next_offset, "trust": "untrusted_evidence_data"}
