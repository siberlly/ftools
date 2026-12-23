"""Bounded, read-only DNS message decoding for capture inventory.

The decoder never follows external references and never performs name
resolution. Names, addresses and text are untrusted capture data.
"""

from __future__ import annotations

import ipaddress
import struct

MAX_NAME_LENGTH = 255
MAX_LABELS = 128
MAX_QUESTIONS = 8
MAX_ANSWERS = 50
MAX_TXT_PARTS = 16
MAX_RDATA_BYTES = 4096

TYPE_NAMES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 13: "HINFO",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 35: "NAPTR", 41: "OPT",
    43: "DS", 46: "RRSIG", 47: "NSEC", 48: "DNSKEY", 64: "SVCB",
    65: "HTTPS", 255: "ANY", 257: "CAA",
}

RCODE_NAMES = {
    0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN",
    4: "NOTIMP", 5: "REFUSED", 6: "YXDOMAIN", 7: "YXRRSET",
}


class DnsFormatError(ValueError):
    """A structurally invalid DNS message."""


def type_name(value: int) -> str:
    return TYPE_NAMES.get(value, f"TYPE{value}")


def _read_name(data: bytes, pos: int, depth: int = 0) -> tuple[str, int]:
    if depth > 20:
        raise DnsFormatError("compression pointer loop")
    labels: list[str] = []
    length = 0
    jumps = 0
    origin = pos
    while 0 <= pos < len(data):
        size = data[pos]
        if size == 0:
            pos += 1
            break
        if size & 0xC0 == 0xC0:
            if pos + 1 >= len(data):
                raise DnsFormatError("truncated compression pointer")
            pointer = ((size & 0x3F) << 8) | data[pos + 1]
            if jumps > 8 or pointer >= len(data):
                raise DnsFormatError("invalid compression pointer")
            pos += 2
            suffix, _ = _read_name(data, pointer, depth + 1)
            if suffix:
                labels.append(suffix)
            break
        if size & 0xC0:
            raise DnsFormatError("unsupported label type")
        if pos + 1 + size > len(data):
            raise DnsFormatError("truncated label")
        label = data[pos + 1:pos + 1 + size].decode("latin-1", "replace")
        labels.append(label)
        length += size + 1
        if length > MAX_NAME_LENGTH or len(labels) > MAX_LABELS:
            raise DnsFormatError("name exceeds bounds")
        pos += 1 + size
        jumps += 1
    else:
        raise DnsFormatError("truncated name")
    return ".".join(part for part in labels if part), (pos if pos > origin else origin)


def _decode_rdata(data: bytes, rr_type: int, pos: int, length: int) -> object:
    end = min(len(data), pos + length)
    raw = data[pos:end]
    try:
        if rr_type == 1 and len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        if rr_type == 28 and len(raw) == 16:
            return str(ipaddress.IPv6Address(raw))
        if rr_type in (2, 5, 12):
            name, _ = _read_name(data, pos)
            return name
        if rr_type == 15 and len(raw) >= 3:
            preference = struct.unpack_from("!H", raw, 0)[0]
            name, _ = _read_name(data, pos + 2)
            return {"preference": preference, "exchange": name}
        if rr_type == 33 and len(raw) >= 7:
            priority, weight, port = struct.unpack_from("!HHH", raw, 0)
            name, _ = _read_name(data, pos + 6)
            return {"priority": priority, "weight": weight, "port": port, "target": name}
        if rr_type == 16:
            parts: list[str] = []
            offset = 0
            while offset < len(raw) and len(parts) < MAX_TXT_PARTS:
                size = raw[offset]
                offset += 1
                parts.append(raw[offset:offset + size].decode("utf-8", "replace"))
                offset += size
            return "".join(parts)
    except (DnsFormatError, ValueError):
        return raw[:MAX_RDATA_BYTES].hex()
    if len(raw) <= MAX_RDATA_BYTES:
        return raw.hex()
    return raw[:MAX_RDATA_BYTES].hex()


def parse_message(data: bytes, *, message_offset: int = 0) -> dict | None:
    """Decode one DNS message starting at ``message_offset``.

    Returns ``None`` when the message is too short to be DNS. Structural
    problems are reported through ``malformed`` and ``warnings`` instead of
    raising, because a capture is hostile input.
    """
    if message_offset < 0 or message_offset + 12 > len(data):
        return None
    offset = message_offset
    try:
        identifier, flags, qdcount, ancount, nscount, arcount = struct.unpack_from(
            "!HHHHHH", data, offset
        )
    except struct.error:
        return None
    warnings: list[str] = []
    response = bool(flags & 0x8000)
    truncated = bool(flags & 0x0200)
    opcode = (flags >> 11) & 0x0F
    rcode = flags & 0x0F
    pos = offset + 12
    questions: list[dict] = []
    answers: list[dict] = []
    malformed = False
    try:
        for _ in range(min(qdcount, MAX_QUESTIONS)):
            name, pos = _read_name(data, pos)
            if pos + 4 > len(data):
                raise DnsFormatError("truncated question")
            qtype, qclass = struct.unpack_from("!HH", data, pos)
            pos += 4
            questions.append({"name": name, "type": qtype,
                              "type_name": type_name(qtype), "class": qclass})
        if qdcount > MAX_QUESTIONS:
            warnings.append(f"only {MAX_QUESTIONS} of {qdcount} questions decoded")
        for _ in range(min(ancount, MAX_ANSWERS)):
            name, pos = _read_name(data, pos)
            if pos + 10 > len(data):
                raise DnsFormatError("truncated answer")
            rr_type, rr_class, ttl, rdlength = struct.unpack_from("!HHIH", data, pos)
            pos += 10
            if pos + rdlength > len(data):
                raise DnsFormatError("truncated answer data")
            value = _decode_rdata(data, rr_type, pos, rdlength)
            pos += rdlength
            answers.append({"name": name, "type": rr_type,
                            "type_name": type_name(rr_type), "class": rr_class,
                            "ttl": ttl, "data": value})
        if ancount > MAX_ANSWERS:
            warnings.append(f"only {MAX_ANSWERS} of {ancount} answers decoded")
    except DnsFormatError as exc:
        malformed = True
        warnings.append(str(exc))
    if truncated:
        warnings.append("DNS message has the truncated flag set")
    complete = not malformed and not truncated
    return {
        "transaction_id": identifier,
        "response": response,
        "opcode": opcode,
        "rcode": rcode,
        "rcode_name": RCODE_NAMES.get(rcode, f"RCODE{rcode}"),
        "truncated": truncated,
        "malformed": malformed,
        "complete": complete,
        "questions": questions,
        "answers": answers,
        "warnings": warnings,
        "qname": questions[0]["name"] if questions else "",
        "qtype": questions[0]["type"] if questions else None,
        "question_count": qdcount,
        "answer_count": ancount,
    }


def iter_tcp_messages(buffer: bytes) -> tuple[list[dict], bool]:
    """Decode length-prefixed DNS messages carried over TCP.

    Returns the decoded records and a flag indicating incomplete trailing
    bytes (which are not an error).
    """
    records: list[dict] = []
    pos = 0
    while pos + 2 <= len(buffer):
        length = struct.unpack_from("!H", buffer, pos)[0]
        pos += 2
        if length == 0 or pos + length > len(buffer):
            return records, True
        parsed = parse_message(buffer, message_offset=pos)
        if parsed is not None:
            records.append(parsed)
        pos += length
    return records, pos != len(buffer)
