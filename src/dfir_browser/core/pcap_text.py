"""Bounded parsing of cleartext application protocols for messages and credentials.

Only protocols whose cleartext grammar is reliably identifiable are decoded:
FTP, SMTP, POP3 and IMAP command channels. Message bodies are extracted for SMTP
``DATA`` blocks and POP3 ``+OK ... octets`` responses. IMAP message literals are
recognised but deliberately not parsed (they are marked unsupported) while IMAP
``LOGIN`` credentials are still recovered.

Every value produced here is untrusted capture data. All buffers are bounded and
secrets are only ever held in memory to be persisted for optional, local reveal.
Nothing is decrypted; implicit-TLS service ports are reported as unsupported.
"""

from __future__ import annotations

import base64
import binascii
from email.utils import getaddresses

from .pcap_http import _reassemble, collect_tcp_flows

MAX_TEXT_FLOWS = 4096
MAX_MESSAGES = 1000
MAX_CREDENTIALS = 1000
MAX_LINE = 4096
MAX_MESSAGE_PREVIEW = 16 * 1024
MAX_SECRET = 512
MAX_USERNAME = 255
MAX_ADDRESSES = 40
MAX_BODY_LINES = 4000

# Service ports mapping to a protocol whose cleartext grammar we parse.
SERVICE_PORTS = {
    20: "FTP", 21: "FTP",
    25: "SMTP", 587: "SMTP", 2525: "SMTP",
    110: "POP3",
    143: "IMAP",
}
# Implicit TLS ports: the payload is encrypted, never decoded.
ENCRYPTED_PORTS = {
    465: "SMTP", 993: "IMAP", 995: "POP3", 992: "TELNET",
}
# Protocols we deliberately mark unsupported for message extraction.
UNSUPPORTED_MESSAGE_PROTOCOLS = {
    143: "IMAP FETCH literals are not parsed; only LOGIN credentials are recovered",
    6667: "IRC message text is not parsed",
    5222: "XMPP streams are not parsed",
    23: "Telnet data streams are not parsed",
}


def _text(data: bytes) -> str:
    return data.decode("latin-1", "replace")


def _bounded(value: str, limit: int) -> tuple[str, bool]:
    if len(value) <= limit:
        return value, False
    return value[:limit], True


def _classify(endpoints: tuple, ports: tuple[int, int]) -> tuple[str | None, int | None]:
    """Return the protocol and the server endpoint index for a flow."""
    for index, port in enumerate(ports):
        if port in SERVICE_PORTS:
            return SERVICE_PORTS[port], index
    return None, None


def parse_email(raw: bytes) -> dict | None:
    """Parse an RFC822-style message into bounded header/body metadata."""
    if not raw:
        return None
    marker = b"\r\n\r\n"
    head_end = raw.find(marker)
    separator = len(marker)
    if head_end < 0:
        marker = b"\n\n"
        head_end = raw.find(marker)
        separator = len(marker)
        if head_end < 0:
            return None
    header_block = raw[:head_end].replace(b"\r\n", b"\n")
    body = raw[head_end + separator:]
    fields: dict[str, str] = {}
    unfolded: list[str] = []
    for line in header_block.split(b"\n"):
        if line[:1] in (b" ", b"\t") and unfolded:
            unfolded[-1] += " " + _text(line).strip()
        else:
            unfolded.append(_text(line))
    for line in unfolded:
        if ":" not in line:
            continue
        key, value = line.split(":", 1)
        key = key.strip().lower()[:64]
        if key and key not in fields:
            fields[key] = value.strip()[:2048]
    if not fields:
        return None
    senders = _addresses(fields.get("from", ""))
    recipients = (_addresses(fields.get("to", ""))
                  + _addresses(fields.get("cc", ""))
                  + _addresses(fields.get("bcc", "")))
    preview, truncated = _bounded(_text(body), MAX_MESSAGE_PREVIEW)
    return {
        "sender": senders[0] if senders else fields.get("from", "")[:MAX_USERNAME],
        "recipients": recipients[:MAX_ADDRESSES],
        "subject": fields.get("subject", "")[:512],
        "date": fields.get("date", "")[:128],
        "message_id": fields.get("message-id", "")[:512],
        "body_preview": preview,
        "body_truncated": truncated,
        "headers": {key: fields[key] for key in ("from", "to", "cc", "subject", "date",
                                                 "message-id", "content-type")
                    if key in fields},
    }


def _addresses(value: str) -> list[str]:
    if not value:
        return []
    try:
        pairs = getaddresses([value])
    except (ValueError, IndexError):
        return []
    result = []
    for name, address in pairs[:MAX_ADDRESSES]:
        formatted = f"{name} <{address}>" if name and address else (address or name)
        if formatted:
            result.append(formatted[:MAX_USERNAME])
    return result


def _looks_like_email(raw: bytes) -> bool:
    head = raw[:4096].lower()
    return (b"from:" in head or b"subject:" in head or b"received:" in head
            or b"message-id:" in head or b"to:" in head)


def _smtp_messages(client: bytes, *, packet: int = 0, session_id: int | None = None) -> list[dict]:
    """Extract DATA blocks from a client-to-server SMTP stream."""
    results: list[dict] = []
    envelope_from = ""
    envelope_to: list[str] = []
    pos = 0
    size = len(client)
    while pos < size and len(results) < MAX_MESSAGES:
        line_end = client.find(b"\n", pos, min(size, pos + MAX_LINE + 1))
        if line_end < 0:
            break
        line = client[pos:line_end].strip(b"\r")
        upper = line.upper()
        if upper.startswith(b"MAIL FROM:"):
            envelope_from = _text(line[10:]).strip().strip("<>")[:MAX_USERNAME]
        elif upper.startswith(b"RCPT TO:"):
            target = _text(line[8:]).strip().strip("<>")[:MAX_USERNAME]
            if target and len(envelope_to) < MAX_ADDRESSES:
                envelope_to.append(target)
        elif upper == b"DATA":
            body_start = line_end + 1
            end = client.find(b"\r\n.\r\n", body_start)
            terminator = 5
            if end < 0:
                end = client.find(b"\n.\n", body_start)
                terminator = 3
            if end < 0:
                raw = client[body_start:]
                complete = False
                next_pos = size
            else:
                raw = client[body_start:end]
                complete = True
                next_pos = end + terminator
            raw = raw.replace(b"\r\n..", b"\r\n.")
            parsed = parse_email(raw)
            if parsed is not None:
                results.append({"protocol": "SMTP", "source": "SMTP DATA",
                                "direction": "client_to_server", "complete": complete,
                                "envelope_from": envelope_from,
                                "envelope_to": envelope_to[:MAX_ADDRESSES],
                                "raw_size": len(raw), "packet": packet,
                                "session_id": session_id, **parsed})
            pos = next_pos
            continue
        pos = line_end + 1
    return results


def _pop3_messages(server: bytes, *, packet: int = 0,
                   session_id: int | None = None) -> list[dict]:
    """Extract ``+OK <n> octets`` message blocks from a server SMTP/POP3 stream."""
    results: list[dict] = []
    pos = 0
    size = len(server)
    while pos < size and len(results) < MAX_MESSAGES:
        line_end = server.find(b"\n", pos, min(size, pos + MAX_LINE + 1))
        if line_end < 0:
            break
        line = server[pos:line_end].strip(b"\r")
        lower = line.lower()
        if lower.startswith(b"+ok") and b"octets" in lower:
            body_start = line_end + 1
            end = server.find(b"\r\n.\r\n", body_start)
            terminator = 5
            if end < 0:
                end = server.find(b"\n.\n", body_start)
                terminator = 3
            if end < 0:
                raw = server[body_start:]
                complete = False
                next_pos = size
            else:
                raw = server[body_start:end]
                complete = True
                next_pos = end + terminator
            raw = raw.replace(b"\r\n..", b"\r\n.")
            if _looks_like_email(raw):
                parsed = parse_email(raw)
                if parsed is not None:
                    results.append({"protocol": "POP3", "source": "POP3 RETR",
                                    "direction": "server_to_client", "complete": complete,
                                    "envelope_from": "", "envelope_to": [],
                                    "raw_size": len(raw), "packet": packet,
                                    "session_id": session_id, **parsed})
            pos = next_pos
            continue
        pos = line_end + 1
    return results


def _iter_lines(data: bytes):
    pos = 0
    size = len(data)
    while pos < size:
        line_end = data.find(b"\n", pos, min(size, pos + MAX_LINE + 1))
        if line_end < 0:
            yield data[pos:pos + MAX_LINE]
            return
        yield data[pos:line_end].strip(b"\r")
        pos = line_end + 1


def _b64(value: str) -> bytes | None:
    try:
        return base64.b64decode(value.strip(), validate=False)
    except (binascii.Error, ValueError):
        return None


def _credential(protocol: str, method: str, username: str, secret: str | None,
                *, packet: int, session_id: int, first_packet: int,
                confidence: str = "high", warning: str = "") -> dict:
    username, user_truncated = _bounded(username.strip("\x00 ") , MAX_USERNAME)
    secret_value, secret_truncated = (None, False) if secret is None else _bounded(secret, MAX_SECRET)
    warnings = []
    if user_truncated:
        warnings.append("username was truncated")
    if secret_truncated:
        warnings.append("secret was truncated")
    if warning:
        warnings.append(warning)
    return {
        "protocol": protocol, "method": method, "username": username,
        "secret": secret_value, "secret_present": bool(secret_value),
        "confidence": confidence, "packet": packet,
        "session_id": session_id, "first_packet": first_packet,
        "warnings": warnings,
    }


def _ftp_pop3_credentials(protocol: str, client: bytes, *, packet: int,
                          session_id: int, first_packet: int) -> list[dict]:
    results: list[dict] = []
    pending_user: str | None = None
    for line in _iter_lines(client):
        if not line:
            continue
        split = line.split(b" ", 1)
        command = split[0].upper()
        argument = _text(split[1]) if len(split) > 1 else ""
        if command == b"USER":
            pending_user = argument
        elif command == b"PASS" and pending_user is not None:
            if len(results) < MAX_CREDENTIALS:
                results.append(_credential(protocol, "USER/PASS", pending_user,
                                           argument, packet=packet,
                                           session_id=session_id,
                                           first_packet=first_packet))
            pending_user = None
    return results


def _imap_credentials(client: bytes, *, packet: int, session_id: int,
                      first_packet: int) -> list[dict]:
    results: list[dict] = []
    for line in _iter_lines(client):
        pieces = line.split(b" ")
        if len(pieces) < 4:
            continue
        command = pieces[1].upper()
        if command != b"LOGIN":
            continue
        username = _unquote(pieces[2])
        secret = _unquote(b" ".join(pieces[3:]))
        if len(results) < MAX_CREDENTIALS:
            results.append(_credential("IMAP", "LOGIN", username, secret,
                                       packet=packet, session_id=session_id,
                                       first_packet=first_packet))
    return results


def _unquote(raw: bytes) -> str:
    text = _text(raw)
    if len(text) >= 2 and text[0] == '"' and text[-1] == '"':
        text = text[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    return text


def _smtp_credentials(client: bytes, *, packet: int, session_id: int,
                      first_packet: int) -> list[dict]:
    results: list[dict] = []
    lines = list(_iter_lines(client))
    index = 0
    while index < len(lines) and len(results) < MAX_CREDENTIALS:
        line = lines[index]
        upper = line.upper()
        if upper.startswith(b"AUTH PLAIN"):
            pieces = line.split(None, 2)
            payload = pieces[2] if len(pieces) > 2 else b""
            decoded = _b64(_text(payload))
            if decoded and b"\x00" in decoded:
                parts = decoded.split(b"\x00")
                username = _text(parts[1]) if len(parts) > 1 else ""
                secret = _text(parts[2]) if len(parts) > 2 else ""
                results.append(_credential("SMTP", "AUTH PLAIN", username, secret,
                                           packet=packet, session_id=session_id,
                                           first_packet=first_packet))
            else:
                results.append(_credential("SMTP", "AUTH PLAIN", "", None,
                                           packet=packet, session_id=session_id,
                                           first_packet=first_packet,
                                           confidence="low",
                                           warning="AUTH PLAIN payload was not decodable"))
            index += 1
            continue
        if upper.startswith(b"AUTH LOGIN"):
            pieces = line.split(None, 2)
            username = secret = None
            if len(pieces) > 2:
                decoded = _b64(_text(pieces[2]))
                username = _text(decoded) if decoded else None
                if decoded is not None and index + 1 < len(lines):
                    secret_decoded = _b64(_text(lines[index + 1]))
                    secret = _text(secret_decoded) if secret_decoded else None
                    index += 1
            elif index + 2 < len(lines):
                user_decoded = _b64(_text(lines[index + 1]))
                secret_decoded = _b64(_text(lines[index + 2]))
                username = _text(user_decoded) if user_decoded else None
                secret = _text(secret_decoded) if secret_decoded else None
                index += 2
            results.append(_credential("SMTP", "AUTH LOGIN", username or "", secret,
                                       packet=packet, session_id=session_id,
                                       first_packet=first_packet,
                                       confidence="high" if secret else "low",
                                       warning="" if secret else
                                       "AUTH LOGIN exchange was incomplete"))
            index += 1
            continue
        if upper.startswith(b"AUTH CRAM-MD5"):
            results.append(_credential("SMTP", "AUTH CRAM-MD5", "", None,
                                       packet=packet, session_id=session_id,
                                       first_packet=first_packet, confidence="low",
                                       warning="challenge-response secret is not recoverable"))
            index += 1
            continue
        index += 1
    return results


def analyze_flows(flows: dict) -> dict:
    """Derive messages, credentials and unsupported-protocol notes from TCP flows."""
    messages: list[dict] = []
    credentials: list[dict] = []
    unsupported: list[dict] = []
    warnings: list[str] = []
    scanned = 0
    for flow in sorted(flows.values(), key=lambda item: item["first_packet"]):
        if scanned >= MAX_TEXT_FLOWS:
            warnings.append(f"cleartext protocol scan capped at {MAX_TEXT_FLOWS} flows")
            break
        endpoints = flow["endpoints"]
        ports = (endpoints[0][1], endpoints[1][1])
        encrypted = next((ENCRYPTED_PORTS[p] for p in ports if p in ENCRYPTED_PORTS), None)
        if encrypted is not None and not any(p in SERVICE_PORTS for p in ports):
            unsupported.append({"protocol": encrypted,
                                "port": next(p for p in ports if p in ENCRYPTED_PORTS),
                                "reason": "implicit TLS; application data is encrypted"})
            continue
        protocol, server_index = _classify(endpoints, ports)
        if protocol is None:
            continue
        scanned += 1
        streams = [_reassemble(parts) for parts in flow["parts"]]
        client_index = 1 - server_index if server_index is not None else 0
        client_data = streams[client_index][0]
        server_data = streams[server_index][0] if server_index is not None else b""
        packet = flow["first_packet"]
        session_id = flow["session_id"]
        if protocol == "SMTP":
            messages.extend(_smtp_messages(
                client_data, packet=packet, session_id=session_id))
            credentials.extend(_smtp_credentials(
                client_data, packet=packet, session_id=session_id, first_packet=packet))
        elif protocol == "POP3":
            messages.extend(_pop3_messages(
                server_data, packet=packet, session_id=session_id))
            credentials.extend(_ftp_pop3_credentials(
                "POP3", client_data, packet=packet, session_id=session_id,
                first_packet=packet))
        elif protocol == "FTP":
            credentials.extend(_ftp_pop3_credentials(
                "FTP", client_data, packet=packet, session_id=session_id,
                first_packet=packet))
        elif protocol == "IMAP":
            credentials.extend(_imap_credentials(
                client_data, packet=packet, session_id=session_id, first_packet=packet))
        if server_index is not None:
            port = endpoints[server_index][1]
            reason = UNSUPPORTED_MESSAGE_PROTOCOLS.get(port)
            if reason:
                unsupported.append({"protocol": protocol, "port": port, "reason": reason})
    if messages:
        warnings.append("Message bodies are untrusted capture text and may be truncated.")
    return {
        "messages": messages[:MAX_MESSAGES],
        "credentials": credentials[:MAX_CREDENTIALS],
        "unsupported": _dedupe_unsupported(unsupported),
        "warnings": warnings,
        "truncated": len(messages) > MAX_MESSAGES or len(credentials) > MAX_CREDENTIALS,
    }


def _dedupe_unsupported(entries: list[dict]) -> list[dict]:
    seen = set()
    result = []
    for entry in entries:
        key = (entry["protocol"], entry["port"], entry["reason"])
        if key in seen:
            continue
        seen.add(key)
        result.append(entry)
    return result


def extract_text_sessions(path) -> dict:
    """Convenience wrapper that collects flows then analyses cleartext protocols."""
    flows, _skipped, _limited = collect_tcp_flows(path)
    return analyze_flows(flows)
