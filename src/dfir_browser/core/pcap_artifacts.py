"""Derive NetworkMiner-style artifacts from a capture's cleartext traffic.

This module never re-implements transport reassembly or HTTP parsing. It consumes
the bounded per-session TCP payload collector shared with the HTTP extractor
(:mod:`pcap_http`) and derives:

* **files** and **images** from reconstructed HTTP response objects,
* **messages** from HTTP request/response pairs and SMTP/POP3 mail,
* **credentials** from cleartext protocols (HTTP Basic, FTP, POP3, IMAP, SMTP),
* **parameters** from HTTP query strings, form bodies and DNS metadata.

Only bounded metadata is produced; HTTP bodies are dropped after hashing and
size accounting. DNS parameters are passed in from the already-persisted DNS
inventory so DNS is parsed exactly once. Everything here is untrusted data.
"""

from __future__ import annotations

import base64
import binascii
from urllib.parse import parse_qsl, urlsplit

from .pcap_http import _derive_flows, collect_tcp_flows
from .pcap_text import analyze_flows

ARTIFACT_VERSION = 1

MAX_FILES = 2000
MAX_IMAGES = 2000
MAX_MESSAGES = 1000
MAX_CREDENTIALS = 1000
MAX_PARAMETERS = 5000
MAX_PARAMS_PER_ITEM = 100
MAX_PARAM_VALUE = 1024
MAX_PARAM_NAME = 128
MAX_HTTP_MESSAGE_PREVIEW = 8192

SENSITIVE_PARAMETER_NAMES = (
    "password", "passwd", "pwd", "secret", "token", "api_key",
    "apikey", "access_key", "auth", "authorization", "credential",
)


def _parameter_value(name: str, value: str) -> str:
    normalized = name.lower().replace("-", "_")
    if any(marker in normalized for marker in SENSITIVE_PARAMETER_NAMES):
        return "[redacted]"
    return value[:MAX_PARAM_VALUE]

NOTE = (
    "Files, images, messages, credentials and parameters are derived from "
    "unencrypted traffic using bounded parsers. Empty or unsupported sections "
    "are reported explicitly; no values are fabricated."
)


def _decode_basic(value: str) -> tuple[str, str] | None:
    piece = value.strip()
    if piece.lower().startswith("basic "):
        piece = piece[6:].strip()
    try:
        raw = base64.b64decode(piece, validate=False)
    except (binascii.Error, ValueError):
        return None
    if b":" not in raw:
        return None
    username, secret = raw.split(b":", 1)
    return (username.decode("latin-1", "replace"),
            secret.decode("latin-1", "replace"))


def _http_credentials(transactions: list[dict]) -> list[dict]:
    results: list[dict] = []
    for tx in transactions:
        if len(results) >= MAX_CREDENTIALS:
            break
        headers = tx["request_headers"]
        for header in ("authorization", "proxy-authorization"):
            value = headers.get(header, "")
            if not value.lower().startswith("basic "):
                continue
            decoded = _decode_basic(value)
            if decoded is None:
                results.append({
                    "protocol": "HTTP", "method": "Basic", "username": "",
                    "secret": None, "secret_present": False,
                    "confidence": "low", "packet": tx["session_first_packet"] or 0,
                    "session_id": tx["session_id"], "first_packet": tx["session_first_packet"],
                    "warnings": ["Authorization header could not be decoded"],
                })
                continue
            username, secret = decoded
            results.append({
                "protocol": "HTTP", "method": "Basic",
                "username": username[:255], "secret": secret,
                "secret_present": bool(secret), "confidence": "high",
                "packet": tx["session_first_packet"] or 0,
                "session_id": tx["session_id"],
                "first_packet": tx["session_first_packet"],
                "warnings": [f"from {header} header on {tx['method']} {tx['target'][:120]}"],
            })
    return results


def _bounded_params(pairs, source: str, protocol: str, *, host: str,
                    session_id, packet, warnings: list[str]) -> list[dict]:
    results: list[dict] = []
    if not pairs:
        return results
    if len(pairs) > MAX_PARAMS_PER_ITEM:
        warnings.append(f"only {MAX_PARAMS_PER_ITEM} of {len(pairs)} parameters kept")
        pairs = pairs[:MAX_PARAMS_PER_ITEM]
    for name, value in pairs:
        results.append({
            "source": source, "protocol": protocol,
            "name": str(name)[:MAX_PARAM_NAME],
            "value": _parameter_value(str(name), str(value)),
            "host": (host or "")[:255], "session_id": session_id,
            "packet": packet or 0,
        })
    return results


def _http_parameters(transactions: list[dict]) -> tuple[list[dict], list[str]]:
    parameters: list[dict] = []
    warnings: list[str] = []
    for tx in transactions:
        if len(parameters) >= MAX_PARAMETERS:
            warnings.append(f"parameter list capped at {MAX_PARAMETERS}")
            break
        target = tx["target"]
        try:
            split = urlsplit(target)
            query_pairs = parse_qsl(split.query, keep_blank_values=True, max_num_fields=MAX_PARAMS_PER_ITEM)
        except ValueError:
            query_pairs = []
        parameters.extend(_bounded_params(
            query_pairs, "http_query", "HTTP", host=tx["host"],
            session_id=tx["session_id"], packet=tx["session_first_packet"],
            warnings=warnings))
        request_type = tx["request_headers"].get("content-type", "")
        if "application/x-www-form-urlencoded" in request_type.lower() and tx["request_body"]:
            form = tx["request_body"].decode("latin-1", "replace")
            try:
                form_pairs = parse_qsl(form, keep_blank_values=True,
                                       max_num_fields=MAX_PARAMS_PER_ITEM)
            except ValueError:
                form_pairs = []
            parameters.extend(_bounded_params(
                form_pairs, "http_form", "HTTP", host=tx["host"],
                session_id=tx["session_id"], packet=tx["session_first_packet"],
                warnings=warnings))
        if len(parameters) >= MAX_PARAMETERS:
            break
    return parameters[:MAX_PARAMETERS], warnings


def dns_parameters(dns_records: list[dict]) -> list[dict]:
    """Represent DNS questions/answers as bounded parameter rows.

    ``dns_records`` are rows from the persisted DNS inventory. Only one row per
    query is emitted (the query, or the response when no query was captured).
    """
    results: list[dict] = []
    seen: set[tuple] = set()
    for record in dns_records:
        if record.get("response"):
            continue
        qname = record.get("qname") or ""
        if not qname:
            continue
        key = (qname, record.get("qtype"), record.get("packet"))
        if key in seen:
            continue
        seen.add(key)
        value = record.get("qtype_name") or (str(record.get("qtype")) if record.get("qtype") is not None else "")
        results.append({
            "source": "dns", "protocol": "DNS",
            "name": qname[:MAX_PARAM_NAME], "value": value[:MAX_PARAM_VALUE],
            "host": (record.get("dst_ip") or "")[:255],
            "session_id": record.get("session_id"),
            "packet": record.get("packet") or 0,
        })
        if len(results) >= MAX_PARAMETERS:
            break
    return results


def _http_messages(transactions: list[dict]) -> list[dict]:
    messages: list[dict] = []
    for tx in transactions:
        if len(messages) >= MAX_MESSAGES:
            break
        method = tx["method"]
        target = tx["target"]
        status = tx.get("status")
        if status is not None:
            summary = f"{method} {target} → HTTP {status}"
        else:
            summary = f"{method} {target} (no response captured)"
        body = tx["response_body"]
        preview = body[:MAX_HTTP_MESSAGE_PREVIEW].decode("utf-8", "replace")
        messages.append({
            "protocol": "HTTP", "source": "HTTP request/response",
            "direction": "client_to_server" if status is None else "request_response",
            "sender": f"{tx['host']}:{method}"[:255],
            "recipients": [],
            "subject": summary[:512],
            "date": "",
            "message_id": "",
            "body_preview": preview,
            "body_truncated": len(body) > MAX_HTTP_MESSAGE_PREVIEW,
            "complete": bool(tx.get("complete")),
            "session_id": tx["session_id"],
            "packet": tx["session_first_packet"] or 0,
            "raw_size": len(body),
        })
    return messages


def build_artifacts(path, *, dns_records: list[dict] | None = None) -> dict:
    """Return bounded files, images, messages, credentials and parameters.

    DNS parameters are derived from ``dns_records`` (already-parsed inventory
    rows) so DNS is never parsed twice.
    """
    flows, skipped_flows, limited = collect_tcp_flows(path)
    objects, transactions, limited = _derive_flows(flows, limited)
    text = analyze_flows(flows)

    files: list[dict] = []
    images: list[dict] = []
    for obj in objects:
        record = {
            "artifact_id": obj["id"], "kind": obj["kind"][:16],
            "name": obj["name"][:255],
            "url": obj["url"][:2048], "host": obj["host"][:255],
            "media_type": obj["media_type"], "size": obj["size"],
            "sha256": obj["sha256"], "complete": bool(obj["complete"]),
            "decoded": bool(obj["decoded"]), "status": obj["status"],
            "content_encoding": obj["content_encoding"],
            "session_id": obj["session_id"],
            "first_packet": obj["session_first_packet"],
        }
        if obj["kind"] == "image":
            if len(images) < MAX_IMAGES:
                images.append(record)
        elif len(files) < MAX_FILES:
            files.append(record)

    parameter_warnings: list[str] = []
    parameters, param_warnings = _http_parameters(transactions)
    parameter_warnings.extend(param_warnings)
    parameters.extend(dns_parameters(dns_records or []))
    parameters = parameters[:MAX_PARAMETERS]

    credentials = _http_credentials(transactions) + text["credentials"]
    credentials = credentials[:MAX_CREDENTIALS]

    messages = _http_messages(transactions) + text["messages"]
    messages = messages[:MAX_MESSAGES]

    warnings = list(dict.fromkeys(
        list(text["warnings"]) + parameter_warnings
    ))
    if limited:
        warnings.append("HTTP reconstruction reached a safety limit; some objects may be omitted.")
    if skipped_flows:
        warnings.append(f"{skipped_flows} flow(s) exceeded the session cap and were skipped.")

    counts = {
        "files": len(files), "images": len(images), "messages": len(messages),
        "credentials": len(credentials), "parameters": len(parameters),
    }
    return {
        "format_version": ARTIFACT_VERSION,
        "files": files, "images": images, "messages": messages,
        "credentials": credentials, "parameters": parameters,
        "unsupported": text["unsupported"],
        "counts": counts, "warnings": warnings,
        "limited": limited or text["truncated"],
        "scanned_flows": len(flows), "skipped_flows": skipped_flows,
        "note": NOTE,
    }
