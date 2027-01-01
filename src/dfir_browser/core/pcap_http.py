"""Read-only, bounded extraction of HTTP response bodies from PCAP captures."""

from __future__ import annotations

import hashlib
import json
import mimetypes
import os
import re
import zlib
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote, urlsplit

from .pcap import iter_capture_packets
from .pcap_detail import FRAME_LIMIT, _decode
from .pcap_session import SessionTracker

MAX_FLOWS = 4096
MAX_CAPTURED_PAYLOAD = 64 * 1024 * 1024
MAX_FLOW_DIRECTION = 8 * 1024 * 1024
MAX_OBJECT = 8 * 1024 * 1024
MAX_OBJECTS = 2000
MAX_HEADER = 64 * 1024
MAX_TEXT_PREVIEW = 128 * 1024
MAX_REQUEST_PREVIEW = 64 * 1024
HTTP_METHODS = {b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS"}
RASTER_TYPES = {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp",
                "image/avif", "image/x-icon", "image/vnd.microsoft.icon"}


def _headers(data: bytes, pos: int):
    end = data.find(b"\r\n\r\n", pos, min(len(data), pos + MAX_HEADER + 4))
    separator = 4
    if end < 0:
        end = data.find(b"\n\n", pos, min(len(data), pos + MAX_HEADER + 2))
        separator = 2
    if end < 0:
        return None
    lines = data[pos:end].replace(b"\r\n", b"\n").split(b"\n")
    if not lines:
        return None
    fields = {}
    for line in lines[1:]:
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        fields[key.strip().lower().decode("ascii", "ignore")] = value.strip().decode("latin-1", "replace")[:4096]
    return lines[0].strip(), fields, end + separator


def _chunks(data: bytes, pos: int):
    body = bytearray()
    while pos < len(data):
        end = data.find(b"\n", pos, min(len(data), pos + 128))
        if end < 0:
            return bytes(body), len(data), False
        token = data[pos:end].strip().split(b";", 1)[0]
        try:
            size = int(token, 16)
        except ValueError:
            return bytes(body), len(data), False
        pos = end + 1
        if size == 0:
            if data[pos:pos + 2] == b"\r\n":
                return bytes(body), pos + 2, True
            if data[pos:pos + 1] == b"\n":
                return bytes(body), pos + 1, True
            trailer = data.find(b"\r\n\r\n", pos, min(len(data), pos + MAX_HEADER))
            if trailer >= 0:
                return bytes(body), trailer + 4, True
            return bytes(body), len(data), False
        if pos + size > len(data) or len(body) + size > MAX_OBJECT:
            return bytes(body), len(data), False
        body.extend(data[pos:pos + size])
        pos += size
        if data[pos:pos + 2] == b"\r\n":
            pos += 2
        elif data[pos:pos + 1] == b"\n":
            pos += 1
        else:
            return bytes(body), len(data), False
    return bytes(body), len(data), False


def _messages(data: bytes, *, response: bool):
    result = []
    pos = 0
    while pos < len(data) and len(result) < MAX_OBJECTS:
        parsed = _headers(data, pos)
        if parsed is None:
            break
        start, fields, body_start = parsed
        if response:
            if not start.startswith(b"HTTP/"):
                break
            pieces = start.split(b" ", 2)
            status = int(pieces[1]) if len(pieces) > 1 and pieces[1].isdigit() else 0
        else:
            pieces = start.split(b" ", 2)
            if len(pieces) < 3 or pieces[0] not in HTTP_METHODS or not pieces[2].startswith(b"HTTP/"):
                break
            status = 0
        no_body = response and (status < 200 or status in (204, 304))
        transfer = fields.get("transfer-encoding", "").lower()
        if no_body:
            body, next_pos, complete = b"", body_start, True
        elif "chunked" in transfer:
            body, next_pos, complete = _chunks(data, body_start)
        elif "content-length" in fields:
            try:
                length = int(fields["content-length"].strip())
            except ValueError:
                break
            if length < 0 or length > MAX_FLOW_DIRECTION:
                break
            next_pos = min(len(data), body_start + length)
            body = data[body_start:next_pos]
            complete = next_pos == body_start + length
        elif response:
            body, next_pos, complete = data[body_start:], len(data), True
        else:
            body, next_pos, complete = b"", body_start, True
        result.append({"start": start, "headers": fields, "body": body,
                       "complete": complete, "status": status})
        if next_pos <= pos or not complete:
            break
        pos = next_pos
    return result


def _reassemble(parts: list[tuple[int, bytes]]) -> tuple[bytes, bool]:
    if not parts:
        return b"", False
    parts.sort(key=lambda item: item[0])
    base = parts[0][0]
    expected = 0
    output = bytearray()
    for seq, payload in parts:
        offset = seq - base
        if offset > expected:
            return bytes(output), True
        overlap = expected - offset
        if overlap < len(payload):
            output.extend(payload[overlap:])
            expected += len(payload) - overlap
    return bytes(output), False


def _decode_content(body: bytes, encoding: str) -> tuple[bytes, bool]:
    encoding = encoding.lower().strip()
    if encoding not in ("gzip", "deflate"):
        return body, True
    try:
        if encoding == "gzip":
            decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
        else:
            decoder = zlib.decompressobj()
        decoded = decoder.decompress(body, MAX_OBJECT + 1)
        if len(decoded) > MAX_OBJECT or not decoder.eof:
            return body, False
        return decoded, True
    except zlib.error:
        if encoding == "deflate":
            try:
                decoder = zlib.decompressobj(-zlib.MAX_WBITS)
                decoded = decoder.decompress(body, MAX_OBJECT + 1)
                return (decoded, True) if len(decoded) <= MAX_OBJECT and decoder.eof else (body, False)
            except zlib.error:
                pass
        return body, False


def _name(target: str, headers: dict, media_type: str, ordinal: int) -> str:
    disposition = headers.get("content-disposition", "")
    match = re.search(r"filename\*?\s*=\s*(?:UTF-8''|\")?([^\";]+)", disposition, re.I)
    supplied = unquote(match.group(1)) if match else ""
    try:
        path = urlsplit(target).path if target else ""
    except ValueError:
        path = ""
    candidate = supplied or unquote(path.rsplit("/", 1)[-1])
    candidate = candidate.replace("\\", "/").rsplit("/", 1)[-1]
    candidate = "".join(char for char in candidate if char.isprintable() and char not in '"<>|:*?')[:150].strip(" .")
    if not candidate:
        candidate = "index" if path.endswith("/") else f"http-object-{ordinal}"
    if "." not in candidate:
        extension = mimetypes.guess_extension(media_type) or ""
        if media_type == "text/html":
            extension = ".html"
        candidate += extension
    return candidate


def _media_kind(media_type: str) -> str:
    if media_type in RASTER_TYPES:
        return "image"
    return "file"


def _make_object(response: dict, request: dict | None, ordinal: int, flow: dict, incomplete: bool):
    headers = response["headers"]
    body = response["body"]
    if not body:
        return None
    raw_type = headers.get("content-type", "application/octet-stream")
    media_type = raw_type.split(";", 1)[0].strip().lower()[:100] or "application/octet-stream"
    encoding = headers.get("content-encoding", "").lower()
    body, decoded = _decode_content(body[:MAX_OBJECT + 1], encoding)
    clipped = len(body) > MAX_OBJECT
    body = body[:MAX_OBJECT]
    request_line = request["start"].decode("latin-1", "replace") if request else ""
    target = request_line.split(" ", 2)[1] if request and len(request_line.split(" ", 2)) >= 2 else ""
    host = request["headers"].get("host", "") if request else ""
    url = target if target.startswith(("http://", "https://")) else f"http://{host}{target}" if host else target
    name = _name(target, headers, media_type, ordinal)
    if media_type == "application/octet-stream" and "content-type" not in headers:
        media_type = mimetypes.guess_type(name)[0] or media_type
    return {"id": ordinal, "name": name, "url": url, "host": host,
            "media_type": media_type, "kind": _media_kind(media_type),
            "size": len(body), "sha256": hashlib.sha256(body).hexdigest(),
            "status": response["status"],
            "complete": response["complete"] and not incomplete and not clipped and decoded,
            "content_encoding": encoding or None,
            "decoded": decoded, "flow": flow["label"],
            "session_id": flow.get("session_id"),
            "request_line": request_line[:512],
            "session_first_packet": flow.get("first_packet"),
            "body": body}


def _collect_flows(path: Path) -> tuple[dict, int, bool]:
    """Stream a capture and group bounded TCP payload per session direction."""
    flows: dict[int, dict] = {}
    tracker = SessionTracker(max_sessions=MAX_FLOWS)
    total_payload = 0
    skipped_flows = 0
    limit_reached = False
    for number, (_stamp, _length, captured, frame, link_type) in enumerate(
            iter_capture_packets(path, frame_limit=FRAME_LIMIT), 1):
        decoded = _decode(frame, link_type)
        tcp = decoded["tcp"]
        if tcp is None:
            continue
        a = (tcp["src"], tcp["sport"])
        b = (tcp["dst"], tcp["dport"])
        session = tracker.observe("TCP", a, b, packet=number, stamp=None,
                                  flags=set(tcp["flags"]), seq=tcp["seq"])
        if session is None:
            skipped_flows += 1
            continue
        if not tcp["payload"]:
            continue
        key = session.session_id
        if key not in flows:
            if len(flows) >= MAX_FLOWS:
                skipped_flows += 1
                continue
            flows[key] = {"endpoints": (session.a, session.b), "parts": ([], []),
                          "sizes": [0, 0], "first_packet": session.first_packet,
                          "incomplete": False, "session_id": session.session_id}
        flow = flows[key]
        direction = 0 if a == flow["endpoints"][0] else 1
        payload = tcp["payload"]
        available = min(MAX_FLOW_DIRECTION - flow["sizes"][direction],
                        MAX_CAPTURED_PAYLOAD - total_payload)
        if available <= 0:
            flow["incomplete"] = True
            limit_reached = True
            if total_payload >= MAX_CAPTURED_PAYLOAD:
                break
            continue
        if len(payload) > available or len(frame) < captured:
            flow["incomplete"] = True
            limit_reached = True
        payload = payload[:available]
        flow["parts"][direction].append((tcp["seq"] + (1 if "SYN" in tcp["flags"] else 0), payload))
        flow["sizes"][direction] += len(payload)
        total_payload += len(payload)
    return flows, skipped_flows, limit_reached


def _derive_flows(flows: dict, limit_reached: bool) -> tuple[list[dict], list[dict], bool]:
    """Derive response objects and request/response transactions from one flow pass."""
    objects: list[dict] = []
    transactions: list[dict] = []
    for flow in sorted(flows.values(), key=lambda item: item["first_packet"]):
        if len(transactions) >= MAX_OBJECTS or len(objects) >= MAX_OBJECTS:
            limit_reached = True
            break
        streams = [_reassemble(parts) for parts in flow["parts"]]
        requests_by_direction = [_messages(data, response=False) for data, _gap in streams]
        for client_direction in (0, 1):
            requests = requests_by_direction[client_direction]
            if not requests:
                continue
            server_direction = 1 - client_direction
            responses = _messages(streams[server_direction][0], response=True)
            label = f"{flow['endpoints'][client_direction][0]}:{flow['endpoints'][client_direction][1]} → "
            label += f"{flow['endpoints'][server_direction][0]}:{flow['endpoints'][server_direction][1]}"
            incomplete = flow["incomplete"] or streams[server_direction][1]
            meta = {"label": label, "session_id": flow["session_id"],
                    "first_packet": flow["first_packet"]}
            for index, request in enumerate(requests):
                if len(transactions) >= MAX_OBJECTS:
                    limit_reached = True
                    break
                response = responses[index] if index < len(responses) else None
                transactions.append(_make_transaction(
                    request, response, len(transactions) + 1, meta, incomplete))
                if response is None or response["status"] < 200:
                    continue
                if len(objects) >= MAX_OBJECTS:
                    limit_reached = True
                    break
                obj = _make_object(response, request, len(objects) + 1, meta, incomplete)
                if obj:
                    objects.append(obj)
            break
    return objects, transactions, limit_reached


def collect_tcp_flows(path: Path) -> tuple[dict, int, bool]:
    """Public wrapper around the bounded per-session TCP payload collector.

    Returns ``(flows, skipped_flows, limited)``. Each flow holds two reassembly
    part lists keyed by direction, so callers can derive HTTP objects,
    transactions and cleartext-protocol messages from a single streaming pass.
    """
    return _collect_flows(path)


def extract_http_objects(path: Path) -> dict:
    """Return bounded HTTP response objects. Bytes are kept in memory only for this call."""
    flows, skipped_flows, limit_reached = _collect_flows(path)
    objects, _transactions, limit_reached = _derive_flows(flows, limit_reached)
    return {"objects": objects, "scanned_flows": len(flows),
            "skipped_flows": skipped_flows, "limited": limit_reached,
            "note": "Only HTTP response bodies are listed. TLS/HTTPS traffic needs decrypted data."}


def _request_parts(request: dict) -> tuple[str, str]:
    pieces = request["start"].split(b" ", 2)
    method = pieces[0].decode("latin-1", "replace") if pieces else ""
    target = pieces[1].decode("latin-1", "replace") if len(pieces) > 1 else ""
    return method, target


def _make_transaction(request: dict, response: dict | None, ordinal: int,
                      flow: dict, incomplete: bool) -> dict:
    method, target = _request_parts(request)
    req_headers = request["headers"]
    host = req_headers.get("host", "")
    if target.startswith(("http://", "https://")):
        url = target
        try:
            host = host or urlsplit(target).netloc
        except ValueError:
            pass
    else:
        url = f"http://{host}{target}" if host else target
    req_body = request["body"][:MAX_REQUEST_PREVIEW]
    req_clipped = len(request["body"]) > MAX_REQUEST_PREVIEW
    result = {
        "ordinal": ordinal, "method": method[:16], "target": target[:2048],
        "host": host[:255], "url": url[:2048],
        "request_headers": {key: value[:4096] for key, value in req_headers.items()},
        "request_body": req_body, "request_complete": request["complete"] and not req_clipped,
        "session_id": flow.get("session_id"), "session_first_packet": flow.get("first_packet"),
        "flow": flow.get("label", ""), "complete": False,
        "status": None, "response_headers": {}, "response_body": b"",
        "content_type": "", "content_encoding": "",
    }
    if response is None:
        return result
    resp_headers = response["headers"]
    raw_type = resp_headers.get("content-type", "")
    media_type = raw_type.split(";", 1)[0].strip().lower()[:100]
    encoding = resp_headers.get("content-encoding", "").lower()
    body, decoded = _decode_content(response["body"][:MAX_OBJECT + 1], encoding)
    body = body[:MAX_OBJECT]
    result.update({
        "status": response["status"],
        "response_headers": {key: value[:4096] for key, value in resp_headers.items()},
        "response_body": body, "content_type": media_type,
        "content_encoding": encoding,
        "complete": response["complete"] and not incomplete and decoded,
    })
    return result


def extract_http_transactions(path: Path) -> dict:
    """Return bounded request/response pairs (both bodies capped).

    Requests without a captured or complete body are still listed so callers can
    see the URI, headers and method. Response bodies are decompressed with the
    same bounded decoder used for file extraction.
    """
    flows, skipped_flows, limit_reached = _collect_flows(path)
    _objects, transactions, limit_reached = _derive_flows(flows, limit_reached)
    return {"transactions": transactions, "scanned_flows": len(flows),
            "skipped_flows": skipped_flows, "limited": limit_reached,
            "note": "HTTP request/response pairs from unencrypted TCP payload."}


def object_metadata(obj: dict) -> dict:
    return {key: value for key, value in obj.items() if key != "body"}


def preview_text(media_type: str) -> bool:
    return (media_type.startswith("text/") or media_type.endswith(("+json", "+xml")) or media_type in
            ("application/json", "application/javascript", "application/x-javascript",
             "application/ecmascript", "application/xml", "application/xhtml+xml",
             "application/x-www-form-urlencoded", "image/svg+xml"))


def preview_object(obj: dict) -> dict:
    media_type = obj["media_type"]
    body = obj["body"]
    text = preview_text(media_type)
    kind = "image" if media_type in RASTER_TYPES else "text" if text else "binary"
    return {**object_metadata(obj), "preview_kind": kind,
            "preview_text": body[:MAX_TEXT_PREVIEW].decode("utf-8", "replace") if text else None,
            "preview_truncated": text and len(body) > MAX_TEXT_PREVIEW}


def _unique_export_dir(base: Path) -> Path:
    base.mkdir(parents=True, exist_ok=True, mode=0o700)
    resolved = base.resolve()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for attempt in range(1000):
        name = f"export-{stamp}" if attempt == 0 else f"export-{stamp}-{attempt}"
        candidate = resolved / name
        try:
            candidate.mkdir(mode=0o700)
        except FileExistsError:
            continue
        return candidate
    raise OSError("could not allocate a unique export directory")


def _write_file(path: Path, data: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        path.unlink(missing_ok=True)
        raise


def export_http_objects(path: Path, base: Path) -> dict:
    """Reconstruct HTTP response bodies and write them to a fresh directory.

    Nothing is written until this is called explicitly; the listing and preview
    helpers keep reconstructed bodies in memory only.
    """
    result = extract_http_objects(path)
    directory = _unique_export_dir(base)
    manifest = []
    for obj in result["objects"]:
        name = f"{obj['id']:04d}_{obj['name']}"
        _write_file(directory / name, obj["body"])
        manifest.append({**object_metadata(obj), "saved_as": name,
                         "sha256": hashlib.sha256(obj["body"]).hexdigest()})
    manifest_path = directory / "manifest.json"
    descriptor = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        json.dump(manifest, handle, indent=2, sort_keys=True)
        handle.write("\n")
        handle.flush()
        os.fsync(handle.fileno())
    return {"directory": directory, "count": len(manifest), "objects": manifest,
            "scanned_flows": result["scanned_flows"],
            "skipped_flows": result["skipped_flows"], "limited": result["limited"]}
