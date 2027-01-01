"""Bounded Wireshark-style display filters for packet browsing.

The filter is evaluated against a per-packet context built from the captured
frame prefix. It supports protocol keywords, dotted fields, comparison
operators, ``contains``/``matches``, parentheses and ``&&``/``||``/``!``.
Unknown fields and malformed expressions raise :class:`FilterError` so callers
can return a clear message instead of silently matching nothing.
"""

from __future__ import annotations

import ipaddress
import re
import struct

from .pcap_detail import _decode

_MISSING = object()
_WORD = re.compile(r"[A-Za-z0-9_.:/\-]+")

PROTOCOL_KEYWORDS = frozenset({
    "tcp", "udp", "icmp", "icmpv6", "ip", "ipv6", "arp", "http", "dns", "eth", "vlan",
})

FIELDS = frozenset({
    "frame.number", "frame.len", "frame.cap_len",
    "eth.src", "eth.dst", "eth.type",
    "vlan.id",
    "ip.src", "ip.dst", "ip.addr", "ip.proto", "ip.ttl", "ip.len", "ip.id",
    "ipv6.src", "ipv6.dst", "ipv6.addr", "ipv6.nxt", "ipv6.hlim", "ipv6.plen",
    "tcp.srcport", "tcp.dstport", "tcp.port", "tcp.seq", "tcp.ack", "tcp.len",
    "tcp.window", "tcp.payload", "tcp.payload_utf16le", "tcp.flags", "tcp.flags.syn", "tcp.flags.ack", "tcp.flags.fin",
    "tcp.flags.rst", "tcp.flags.psh", "tcp.flags.urg", "tcp.flags.ece",
    "tcp.flags.cwr",
    "udp.srcport", "udp.dstport", "udp.port", "udp.length", "udp.checksum",
    "icmp.type", "icmp.code", "icmpv6.type", "icmpv6.code",
    "arp.opcode", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
    "http.request", "http.response", "http.request.method", "http.request.uri",
    "http.host", "http.user_agent", "http.content_type", "http.response.code",
    "dns.id", "dns.flags.response", "dns.qry.name", "dns.qry.type",
}) | PROTOCOL_KEYWORDS

_HTTP_METHODS = {b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE",
                 b"OPTIONS", b"CONNECT", b"TRACE"}

_COMPARISONS = {"eq", "ne", "gt", "lt", "ge", "le", "contains", "matches"}
_LOGICAL = {"and", "or", "not"}


class FilterError(ValueError):
    """A display filter that is malformed or references an unknown field."""


def _tokenize(text: str) -> list[tuple[str, object]]:
    tokens: list[tuple[str, object]] = []
    pos, size = 0, len(text)
    while pos < size:
        char = text[pos]
        if char.isspace():
            pos += 1
        elif char == "(":
            tokens.append(("lparen", None)); pos += 1
        elif char == ")":
            tokens.append(("rparen", None)); pos += 1
        elif text.startswith("&&", pos):
            tokens.append(("and", None)); pos += 2
        elif text.startswith("||", pos):
            tokens.append(("or", None)); pos += 2
        elif text.startswith("==", pos):
            tokens.append(("op", "eq")); pos += 2
        elif text.startswith("!=", pos):
            tokens.append(("op", "ne")); pos += 2
        elif text.startswith(">=", pos):
            tokens.append(("op", "ge")); pos += 2
        elif text.startswith("<=", pos):
            tokens.append(("op", "le")); pos += 2
        elif char == ">":
            tokens.append(("op", "gt")); pos += 1
        elif char == "<":
            tokens.append(("op", "lt")); pos += 1
        elif char == "~":
            tokens.append(("op", "matches")); pos += 1
        elif char == "!":
            tokens.append(("not", None)); pos += 1
        elif char == '"':
            pos += 1
            buffer: list[str] = []
            while pos < size:
                current = text[pos]
                if current == "\\" and pos + 1 < size:
                    escaped = text[pos + 1]
                    buffer.append({"n": "\n", "t": "\t", '"': '"', "\\": "\\"}.get(escaped, escaped))
                    pos += 2
                    continue
                if current == '"':
                    pos += 1
                    break
                buffer.append(current)
                pos += 1
            else:
                raise FilterError("unterminated string literal")
            tokens.append(("string", "".join(buffer)))
        else:
            match = _WORD.match(text, pos)
            if not match:
                raise FilterError(f"unexpected character {char!r}")
            word = match.group(0)
            pos = match.end()
            keyword = word.lower()
            if keyword in _LOGICAL:
                tokens.append((keyword, None))
            elif keyword in _COMPARISONS:
                tokens.append(("op", keyword))
            else:
                tokens.append(("word", word))
    return tokens


def _literal(token: tuple[str, object]):
    kind, value = token
    if kind == "string":
        return str(value)
    text = str(value)
    try:
        return int(text, 16) if text.lower().startswith("0x") else int(text, 10)
    except ValueError:
        return text


def _field(name: str) -> str:
    lowered = name.lower()
    if lowered not in FIELDS:
        raise FilterError(f"unknown field: {name}")
    return lowered


class _Parser:
    def __init__(self, tokens: list[tuple[str, object]]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self) -> tuple[str | None, object]:
        return self.tokens[self.index] if self.index < len(self.tokens) else (None, None)

    def take(self) -> tuple[str | None, object]:
        token = self.peek()
        self.index += 1
        return token

    def expect(self, kind: str, message: str) -> tuple[str, object]:
        token = self.take()
        if token[0] != kind:
            raise FilterError(message)
        return token  # type: ignore[return-value]

    def parse(self):
        if not self.tokens:
            raise FilterError("empty display filter")
        node = self.parse_or()
        if self.index != len(self.tokens):
            raise FilterError("unexpected token near the end of the filter")
        return node

    def parse_or(self):
        node = self.parse_and()
        while self.peek()[0] == "or":
            self.take()
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self):
        node = self.parse_not()
        while self.peek()[0] == "and":
            self.take()
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self):
        if self.peek()[0] == "not":
            self.take()
            return ("not", self.parse_not())
        return self.parse_primary()

    def parse_primary(self):
        kind, value = self.peek()
        if kind == "lparen":
            self.take()
            node = self.parse_or()
            self.expect("rparen", "missing closing parenthesis")
            return node
        if kind != "word":
            raise FilterError("expected a field name or protocol")
        self.take()
        if self.peek()[0] == "op":
            operator = str(self.take()[1])
            value_token = self.take()
            if value_token[0] not in ("word", "string"):
                raise FilterError(f"missing value after {operator}")
            expected = _literal(value_token)
            if operator == "matches":
                try:
                    expected = re.compile(str(expected))
                except re.error as exc:
                    raise FilterError(f"invalid regular expression: {exc}") from exc
            return ("cmp", _field(str(value)), operator, expected)
        return ("bare", _field(str(value)))


def _number(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        try:
            return int(value, 16) if value.lower().startswith("0x") else int(value, 10)
        except ValueError:
            return None
    return None


def _equals(actual, expected) -> bool:
    if isinstance(expected, re.Pattern):
        return False
    if isinstance(expected, str) and "/" in expected and isinstance(actual, str):
        try:
            network = ipaddress.ip_network(expected, strict=False)
            address = ipaddress.ip_address(actual)
        except ValueError:
            pass
        else:
            return address in network if address.version == network.version else False
    left, right = _number(actual), _number(expected)
    if left is not None and right is not None:
        return left == right
    return str(actual).lower() == str(expected).lower()


def _compare_single(actual, operator: str, expected) -> bool:
    if operator in ("eq", "ne"):
        result = _equals(actual, expected)
        return result if operator == "eq" else not result
    if operator == "contains":
        return str(expected).lower() in str(actual).lower()
    if operator == "matches":
        return bool(expected.search(str(actual))) if isinstance(expected, re.Pattern) else False
    left, right = _number(actual), _number(expected)
    if left is None or right is None:
        left, right = str(actual), str(expected)
    if operator == "gt":
        return left > right
    if operator == "lt":
        return left < right
    if operator == "ge":
        return left >= right
    return left <= right


def _compare(actual, operator: str, expected) -> bool:
    if actual is _MISSING or actual is None:
        return False
    if isinstance(actual, (list, tuple)):
        if not actual:
            return False
        if operator == "ne":
            return all(_compare_single(item, "ne", expected) for item in actual)
        return any(_compare_single(item, operator, expected) for item in actual)
    return _compare_single(actual, operator, expected)


def _http_fields(payload: bytes) -> dict:
    if not payload:
        return {}
    line_end = payload.find(b"\n")
    first = payload[:line_end if line_end >= 0 else len(payload)].strip(b"\r")
    fields: dict = {}
    if first.startswith(b"HTTP/"):
        pieces = first.split(b" ", 2)
        fields["http.response"] = True
        if len(pieces) > 1 and pieces[1].isdigit():
            fields["http.response.code"] = int(pieces[1])
    else:
        pieces = first.split(b" ", 2)
        if len(pieces) >= 3 and pieces[0] in _HTTP_METHODS and pieces[2].startswith(b"HTTP/"):
            fields["http.request"] = True
            fields["http.request.method"] = pieces[0].decode("latin-1", "replace")
            fields["http.request.uri"] = pieces[1].decode("latin-1", "replace")
    if not fields.get("http.request") and not fields.get("http.response"):
        return {}
    fields["http"] = True
    for line in payload[:8192].replace(b"\r\n", b"\n").split(b"\n")[1:]:
        if not line:
            break
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        key = key.strip().lower()
        text = value.strip().decode("latin-1", "replace")
        if key == b"host":
            fields["http.host"] = text
        elif key == b"user-agent":
            fields["http.user_agent"] = text
        elif key == b"content-type":
            fields["http.content_type"] = text
    return fields


def _dns_fields(payload: bytes) -> dict:
    if len(payload) < 12:
        return {}
    identifier, flags, questions = struct.unpack("!HHH", payload[:6])
    fields: dict = {"dns": True, "dns.id": identifier,
                    "dns.flags.response": 1 if flags & 0x8000 else 0}
    if questions >= 1:
        pos, labels = 12, []
        while pos < len(payload) and len(labels) < 32:
            length = payload[pos]
            if length == 0:
                pos += 1
                break
            if length & 0xC0 or pos + 1 + length > len(payload):
                break
            labels.append(payload[pos + 1:pos + 1 + length].decode("latin-1", "replace"))
            pos += 1 + length
        if pos + 2 <= len(payload):
            fields["dns.qry.type"] = struct.unpack("!H", payload[pos:pos + 2])[0]
        if labels:
            fields["dns.qry.name"] = ".".join(labels)
    return fields


def _context(frame: bytes, link_type: int, number: int, length: int, captured: int) -> dict:
    context: dict = {"frame.number": number, "frame.len": length, "frame.cap_len": captured}
    decoded = _decode(frame, link_type)
    for layer in decoded.get("layers", []):
        name, fields = layer["name"], layer["fields"]
        if name == "Ethernet":
            context["eth"] = True
            context["eth.src"] = fields.get("Source MAC")
            context["eth.dst"] = fields.get("Destination MAC")
            ethertype = fields.get("EtherType", "")
            try:
                context["eth.type"] = int(str(ethertype), 16)
            except ValueError:
                pass
        elif name == "VLAN":
            context["vlan"] = True
            context["vlan.id"] = fields.get("ID")
        elif name == "IPv4":
            context["ip"] = True
            context["ip.src"] = fields.get("Source")
            context["ip.dst"] = fields.get("Destination")
            context["ip.addr"] = [fields.get("Source"), fields.get("Destination")]
            for key, source in (("ip.proto", "Protocol"), ("ip.ttl", "TTL"),
                                ("ip.len", "Total length"), ("ip.id", "Identification")):
                if source in fields:
                    context[key] = fields[source]
        elif name == "IPv6":
            context["ipv6"] = True
            context["ipv6.src"] = fields.get("Source")
            context["ipv6.dst"] = fields.get("Destination")
            context["ipv6.addr"] = [fields.get("Source"), fields.get("Destination")]
            for key, source in (("ipv6.nxt", "Next header"), ("ipv6.hlim", "Hop limit"),
                                ("ipv6.plen", "Payload length")):
                if source in fields:
                    context[key] = fields[source]
        elif name == "UDP":
            context["udp"] = True
            context["udp.srcport"] = fields.get("Source port")
            context["udp.dstport"] = fields.get("Destination port")
            context["udp.port"] = [fields.get("Source port"), fields.get("Destination port")]
            context["udp.length"] = fields.get("Length")
            checksum = fields.get("Checksum")
            if isinstance(checksum, str):
                try:
                    context["udp.checksum"] = int(checksum, 16)
                except ValueError:
                    pass
        elif name in ("ICMP", "ICMPv6"):
            prefix = "icmpv6" if name == "ICMPv6" else "icmp"
            context[prefix] = True
            context[f"{prefix}.type"] = fields.get("Type")
            context[f"{prefix}.code"] = fields.get("Code")

    tcp = decoded.get("tcp")
    if tcp:
        context["tcp"] = True
        context["tcp.srcport"] = tcp["sport"]
        context["tcp.dstport"] = tcp["dport"]
        context["tcp.port"] = [tcp["sport"], tcp["dport"]]
        context["tcp.seq"] = tcp["seq"]
        context["tcp.ack"] = tcp.get("ack", 0)
        context["tcp.window"] = tcp.get("window", 0)
        payload = tcp.get("payload") or b""
        context["tcp.len"] = len(payload)
        context["tcp.payload"] = payload.decode("latin-1")
        context["tcp.payload_utf16le"] = [payload[alignment:].decode("utf-16-le", "replace") for alignment in (0, 1)]
        flags = {flag.upper() for flag in tcp.get("flags", [])}
        for flag, key in (("SYN", "syn"), ("ACK", "ack"), ("FIN", "fin"), ("RST", "rst"),
                          ("PSH", "psh"), ("URG", "urg"), ("ECE", "ece"), ("CWR", "cwr")):
            context[f"tcp.flags.{key}"] = 1 if flag in flags else 0
        context["tcp.flags"] = sum(
            1 << bit for bit, flag in enumerate(("FIN", "SYN", "RST", "PSH", "ACK", "URG"))
            if flag in flags)
        context.update(_http_fields(payload))
        payload_bytes = payload
    else:
        payload_bytes = decoded.get("payload") or b""

    if context.get("udp") and 53 in (context.get("udp.srcport"), context.get("udp.dstport")):
        context.update(_dns_fields(payload_bytes))

    if link_type == 1 and len(frame) >= 42 and frame[12:14] == b"\x08\x06":
        context["arp"] = True
        context["arp.opcode"] = struct.unpack_from("!H", frame, 20)[0]
        try:
            context["arp.src.proto_ipv4"] = str(ipaddress.IPv4Address(frame[28:32]))
            context["arp.dst.proto_ipv4"] = str(ipaddress.IPv4Address(frame[38:42]))
        except ValueError:
            pass
    return context


def _evaluate(node, context: dict) -> bool:
    operator = node[0]
    if operator == "and":
        return _evaluate(node[1], context) and _evaluate(node[2], context)
    if operator == "or":
        return _evaluate(node[1], context) or _evaluate(node[2], context)
    if operator == "not":
        return not _evaluate(node[1], context)
    if operator == "bare":
        value = context.get(node[1], _MISSING)
        return value is not _MISSING and bool(value)
    return _compare(context.get(node[1], _MISSING), node[2], node[3])


def compile_filter(query: str):
    """Compile a display filter into a packet predicate.

    Returns ``None`` for an empty filter. Raises :class:`FilterError` for
    malformed input or unknown fields.
    """
    if not query or not query.strip():
        return None
    tree = _Parser(_tokenize(query)).parse()

    def predicate(frame: bytes, link_type: int, number: int, length: int, captured: int) -> bool:
        return _evaluate(tree, _context(frame, link_type, number, length, captured))

    def constraints(node):
        if node[0]=='and':return constraints(node[1])+constraints(node[2])
        if node[0]=='bare' and node[1] in ('tcp','udp'):
            return [('protocol=?',[node[1].upper()])]
        if node[0]!='cmp':return []
        _,field,operator,expected=node
        if type(expected) is not int:return []
        operators={'eq':'=','ne':'!=','lt':'<','gt':'>','le':'<=','ge':'>='}
        if field=='frame.number' and operator in operators:
            return [(f'number {operators[operator]} ?',[expected])]
        if operator=='eq' and field in ('tcp.port','tcp.srcport','tcp.dstport','udp.port','udp.srcport','udp.dstport'):
            protocol=field.split('.')[0].upper()
            column='sport' if field.endswith('srcport') else 'dport' if field.endswith('dstport') else None
            return [(f'(protocol=? AND {column}=?)',[protocol,expected])] if column else [('(protocol=? AND (sport=? OR dport=?))',[protocol,expected,expected])]
        return []
    predicate.index_constraints=constraints(tree)
    return predicate
