"""Bounded, read-only summaries of PCAP and PCAPNG capture files."""

from __future__ import annotations

import ipaddress
import struct
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

MAGICS = {
    b"\xd4\xc3\xb2\xa1": ("<", 1_000_000),
    b"\xa1\xb2\xc3\xd4": (">", 1_000_000),
    b"\x4d\x3c\xb2\xa1": ("<", 1_000_000_000),
    b"\xa1\xb2\x3c\x4d": (">", 1_000_000_000),
}
PCAPNG_MAGIC = b"\x0a\x0d\x0d\x0a"


def _packet(frame: bytes, link_type: int) -> str:
    if link_type == 1:  # Ethernet
        if len(frame) < 14:
            return "truncated Ethernet"
        ethertype = int.from_bytes(frame[12:14], "big")
        pos = 14
        for _ in range(2):
            if ethertype not in (0x8100, 0x88A8) or len(frame) < pos + 4:
                break
            ethertype = int.from_bytes(frame[pos + 2:pos + 4], "big")
            pos += 4
    elif link_type == 101:  # raw IP
        pos = 0
        ethertype = 0x0800 if frame and frame[0] >> 4 == 4 else 0x86DD
    else:
        return f"link type {link_type}"
    if ethertype == 0x0800 and len(frame) >= pos + 20:
        ihl = (frame[pos] & 15) * 4
        if frame[pos] >> 4 != 4 or ihl < 20 or len(frame) < pos + ihl:
            return "invalid IPv4"
        src = str(ipaddress.IPv4Address(frame[pos + 12:pos + 16]))
        dst = str(ipaddress.IPv4Address(frame[pos + 16:pos + 20]))
        proto = frame[pos + 9]
        nonfirst_fragment = bool(int.from_bytes(frame[pos + 6:pos + 8], "big") & 0x1FFF)
        pos += ihl
    elif ethertype == 0x86DD and len(frame) >= pos + 40:
        if frame[pos] >> 4 != 6:
            return "invalid IPv6"
        src = str(ipaddress.IPv6Address(frame[pos + 8:pos + 24]))
        dst = str(ipaddress.IPv6Address(frame[pos + 24:pos + 40]))
        proto = frame[pos + 6]
        nonfirst_fragment = False
        pos += 40
    else:
        return f"EtherType 0x{ethertype:04x}"
    names = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}
    name = names.get(proto, f"IP protocol {proto}")
    if proto in (6, 17) and not nonfirst_fragment and len(frame) >= pos + 4:
        sport, dport = struct.unpack_from("!HH", frame, pos)
        return f"{name} {src}:{sport} → {dst}:{dport}"
    return f"{name} {src} → {dst}"


def _timestamp(value: float) -> str:
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds")
    except (OverflowError, ValueError, OSError):
        return str(value)


def _classic(data: bytes, max_packets: int) -> tuple[str, int, list[str]]:
    if len(data) < 24 or data[:4] not in MAGICS:
        raise ValueError("invalid or incomplete PCAP header")
    endian, resolution = MAGICS[data[:4]]
    major, minor, _zone, _sigfigs, snaplen, link_type = struct.unpack_from(
        endian + "HHiiII", data, 4
    )
    if major != 2 or minor != 4 or snaplen == 0:
        raise ValueError("unsupported PCAP header")
    lines = [f"PCAP {major}.{minor} · link type {link_type} · snaplen {snaplen}",
             "#  UTC time                         Length  Protocol / endpoints"]
    pos = 24
    count = 0
    warnings = []
    while pos + 16 <= len(data) and count < max_packets:
        seconds, fraction, captured, original = struct.unpack_from(endian + "IIII", data, pos)
        if captured > snaplen or captured > original:
            warnings.append(f"invalid packet length at byte {pos}")
            break
        if pos + 16 + captured > len(data):
            break
        frame = data[pos + 16:pos + 16 + captured]
        stamp = _timestamp(seconds + fraction / resolution)
        count += 1
        lines.append(f"{count:<3}{stamp:<33}{original:<8}{_packet(frame, link_type)}")
        pos += 16 + captured
    if pos < len(data) and count < max_packets:
        warnings.append("last packet in preview is incomplete")
    if count == max_packets and pos < len(data):
        warnings.append(f"showing at most {max_packets} packets")
    return "\n".join(lines), count, warnings


def _options(data: bytes, endian: str) -> dict[int, bytes]:
    values = {}
    pos = 0
    while pos + 4 <= len(data):
        code, length = struct.unpack_from(endian + "HH", data, pos)
        pos += 4
        if code == 0:
            break
        if pos + length > len(data):
            break
        values[code] = data[pos:pos + length]
        pos += (length + 3) & ~3
    return values


def _pcapng(data: bytes, max_packets: int) -> tuple[str, int, list[str]]:
    if len(data) < 28 or data[:4] != PCAPNG_MAGIC:
        raise ValueError("invalid or incomplete PCAPNG section header")
    lines = ["PCAPNG capture", "#  UTC time                         Length  Protocol / endpoints"]
    warnings: list[str] = []
    interfaces: list[tuple[int, float, int]] = []
    endian: str | None = None
    pos = 0
    count = 0
    while pos + 12 <= len(data) and count < max_packets:
        if data[pos:pos + 4] == PCAPNG_MAGIC:
            if pos + 12 > len(data):
                break
            byte_order = data[pos + 8:pos + 12]
            if byte_order == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif byte_order == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                warnings.append(f"invalid PCAPNG byte order at byte {pos}")
                break
            interfaces = []
        if endian is None:
            warnings.append(f"missing PCAPNG section at byte {pos}")
            break
        block_type, block_len = struct.unpack_from(endian + "II", data, pos)
        if block_len < 12 or block_len % 4:
            warnings.append(f"invalid PCAPNG block length at byte {pos}")
            break
        if pos + block_len > len(data):
            break
        if struct.unpack_from(endian + "I", data, pos + block_len - 4)[0] != block_len:
            warnings.append(f"PCAPNG block length mismatch at byte {pos}")
            break
        body = data[pos + 8:pos + block_len - 4]
        if block_type == 0x0A0D0D0A:
            if len(body) < 16 or struct.unpack_from(endian + "HH", body, 4)[0] != 1:
                warnings.append(f"unsupported PCAPNG section at byte {pos}")
                break
        elif block_type == 1:
            if len(body) < 8:
                warnings.append(f"short PCAPNG interface at byte {pos}")
                break
            link_type = struct.unpack_from(endian + "H", body, 0)[0]
            opts = _options(body[8:], endian)
            raw_resolution = (opts.get(9) or b"\x06")[0]
            resolution = float((2 if raw_resolution & 0x80 else 10) ** (raw_resolution & 0x7f))
            offset_bytes = opts.get(14, b"")
            time_offset = struct.unpack(endian + "q", offset_bytes)[0] if len(offset_bytes) == 8 else 0
            interfaces.append((link_type, resolution, time_offset))
        elif block_type == 6:  # Enhanced Packet Block
            if len(body) < 20:
                warnings.append(f"short PCAPNG packet at byte {pos}")
                break
            interface_id, high, low, captured, original = struct.unpack_from(endian + "IIIII", body)
            if interface_id >= len(interfaces) or captured > original or 20 + captured > len(body):
                warnings.append(f"invalid PCAPNG packet at byte {pos}")
                break
            link_type, resolution, time_offset = interfaces[interface_id]
            stamp = _timestamp(((high << 32) | low) / resolution + time_offset)
            count += 1
            lines.append(f"{count:<3}{stamp:<33}{original:<8}{_packet(body[20:20 + captured], link_type)}")
        elif block_type == 3:  # Simple Packet Block has no timestamp
            if len(body) < 4 or not interfaces:
                warnings.append(f"invalid PCAPNG simple packet at byte {pos}")
                break
            original = struct.unpack_from(endian + "I", body)[0]
            frame = body[4:4 + min(original, len(body) - 4)]
            count += 1
            lines.append(f"{count:<3}{'time unavailable':<33}{original:<8}{_packet(frame, interfaces[0][0])}")
        pos += block_len
    if pos < len(data) and not warnings:
        warnings.append("capture preview ends before the next complete block or packet")
    return "\n".join(lines), count, warnings


def summarize(data: bytes, *, max_packets: int = 500) -> tuple[str, int, list[str]]:
    """Summarize complete records in a bounded prefix; never decode payloads."""
    if data.startswith(PCAPNG_MAGIC):
        return _pcapng(data, max_packets)
    return _classic(data, max_packets)


def packet_page(
    path: Path, *, cursor: int = 0, limit: int = 100,
    protocol: str = "", address: str = "", port: int | None = None,
    query: str = "",
) -> dict:
    """Stream a bounded page of packet summaries from a capture file.

    Cursor is a packet ordinal. A page scans at most 10,000 packets; clients can
    continue even when a filter produces no matches in that window. ``query`` is
    a Wireshark-style display filter evaluated per packet.
    """
    if cursor < 0 or limit < 1 or limit > 500:
        raise ValueError("invalid packet cursor or page size")
    protocol = protocol.upper()
    if protocol and protocol not in {"TCP", "UDP", "ICMP", "ICMPV6"}:
        raise ValueError("unsupported protocol filter")
    if len(address) > 45:
        raise ValueError("address filter is too long")
    if address:
        address = str(ipaddress.ip_address(address))
    if port is not None and not 0 <= port <= 65535:
        raise ValueError("invalid port filter")
    if len(query) > 512:
        raise ValueError("display filter is too long")
    predicate = None
    if query.strip():
        from .pcap_filter import compile_filter

        try:
            predicate = compile_filter(query)
        except ValueError as exc:
            raise ValueError(str(exc)) from exc
    prefix = 65536 if predicate is not None and "tcp.payload" in query.lower() else 2048 if predicate is not None else 256
    rows = []
    scanned = 0
    ordinal = 0
    with open(path, "rb") as handle:
        magic = handle.read(4)
        handle.seek(0)
        if magic in MAGICS:
            endian, resolution = MAGICS[magic]
            header = handle.read(24)
            if len(header) != 24:
                raise ValueError("incomplete PCAP header")
            major, minor, _, _, snaplen, link_type = struct.unpack_from(endian + "HHiiII", header, 4)
            if (major, minor) != (2, 4) or not snaplen:
                raise ValueError("unsupported PCAP header")
            while scanned < 10_000 and len(rows) < limit:
                record = handle.read(16)
                if not record:
                    break
                if len(record) != 16:
                    raise ValueError("incomplete PCAP packet header")
                seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
                if captured > snaplen or captured > original:
                    raise ValueError("invalid PCAP packet length")
                frame = handle.read(min(captured, prefix))
                if len(frame) != min(captured, prefix):
                    raise ValueError("incomplete PCAP packet")
                handle.seek(captured - len(frame), 1)
                ordinal += 1
                if ordinal <= cursor:
                    continue
                scanned += 1
                summary = _packet(frame, link_type)
                if (predicate is None or predicate(frame, link_type, ordinal, original, captured)) \
                        and _matches(summary, protocol, address, port):
                    rows.append(_page_row(ordinal, _timestamp(seconds + fraction / resolution),
                                          original, summary, frame, link_type))
        elif magic == PCAPNG_MAGIC:
            endian = None
            interfaces: list[tuple[int, float, int]] = []
            while scanned < 10_000 and len(rows) < limit:
                start = handle.tell()
                block_header = handle.read(12)
                if not block_header:
                    break
                if len(block_header) != 12:
                    raise ValueError("incomplete PCAPNG block header")
                if block_header[:4] == PCAPNG_MAGIC:
                    byte_order = block_header[8:12]
                    endian = "<" if byte_order == b"\x4d\x3c\x2b\x1a" else ">" if byte_order == b"\x1a\x2b\x3c\x4d" else None
                    interfaces = []
                if endian is None:
                    raise ValueError("invalid PCAPNG section")
                kind, length = struct.unpack_from(endian + "II", block_header)
                if length < 12 or length % 4:
                    raise ValueError("invalid PCAPNG block length")
                handle.seek(start)
                if kind in (1, 3, 6, 0x0A0D0D0A):
                    if length > 4 * 1024 * 1024:
                        raise ValueError("PCAPNG block exceeds 4 MiB page limit")
                    block = handle.read(length)
                    if len(block) != length or struct.unpack_from(endian + "I", block, length - 4)[0] != length:
                        raise ValueError("incomplete or malformed PCAPNG block")
                    body = block[8:-4]
                    if kind == 1:
                        if len(body) < 8:
                            raise ValueError("invalid PCAPNG interface")
                        opts = _options(body[8:], endian)
                        raw = (opts.get(9) or b"\x06")[0]
                        resolution = float((2 if raw & 0x80 else 10) ** (raw & 0x7f))
                        offset_data = opts.get(14, b"")
                        time_offset = struct.unpack(endian + "q", offset_data)[0] if len(offset_data) == 8 else 0
                        interfaces.append((struct.unpack_from(endian + "H", body)[0], resolution, time_offset))
                    elif kind in (3, 6):
                        if kind == 6:
                            if len(body) < 20:
                                raise ValueError("invalid PCAPNG packet")
                            interface_id, high, low, captured, original = struct.unpack_from(endian + "IIIII", body)
                            if interface_id >= len(interfaces) or captured > original or 20 + captured > len(body):
                                raise ValueError("invalid PCAPNG packet")
                            link_type, resolution, time_offset = interfaces[interface_id]
                            stamp = _timestamp(((high << 32) | low) / resolution + time_offset)
                            frame = body[20:20 + min(captured, prefix)]
                        else:
                            if len(body) < 4 or not interfaces:
                                raise ValueError("invalid PCAPNG simple packet")
                            original = struct.unpack_from(endian + "I", body)[0]
                            captured = min(original, len(body) - 4)
                            frame = body[4:4 + min(captured, prefix)]
                            link_type = interfaces[0][0]
                            stamp = "time unavailable"
                        ordinal += 1
                        if ordinal <= cursor:
                            continue
                        scanned += 1
                        summary = _packet(frame, link_type)
                        if (predicate is None or predicate(frame, link_type, ordinal, original, captured)) \
                                and _matches(summary, protocol, address, port):
                            rows.append(_page_row(ordinal, stamp, original, summary, frame, link_type))
                else:
                    handle.seek(start + length - 4)
                    trailer = handle.read(4)
                    if len(trailer) != 4 or struct.unpack(endian + "I", trailer)[0] != length:
                        raise ValueError("incomplete PCAPNG block")
        else:
            raise ValueError("unsupported capture format")
        has_more = handle.tell() < path.stat().st_size
    return {"rows": rows, "next_cursor": ordinal, "has_more": has_more,
            "scanned": scanned}


def _matches(summary: str, protocol: str, address: str, port: int | None) -> bool:
    if protocol and not summary.upper().startswith(protocol + " "):
        return False
    endpoints = summary.split(" ", 1)[-1].split(" → ")
    has_ports = summary.startswith(("TCP ", "UDP ")) and len(endpoints) == 2
    addresses = [endpoint.rsplit(":", 1)[0] if has_ports else endpoint for endpoint in endpoints]
    if address and address not in addresses:
        return False
    if port is not None:
        if not has_ports:
            return False
        ports = [endpoint.rsplit(":", 1)[-1] for endpoint in endpoints]
        if str(port) not in ports:
            return False
    return True


def iter_capture_packets(path: Path, *, frame_limit: int = 256, with_offsets: bool = False):
    """Yield packets from the whole capture while retaining only frame headers."""
    total = path.stat().st_size
    with path.open("rb") as handle:
        magic = handle.read(4)
        handle.seek(0)
        if magic in MAGICS:
            endian, resolution = MAGICS[magic]
            header = handle.read(24)
            if len(header) != 24:
                raise ValueError("incomplete PCAP header")
            major, minor, _, _, snaplen, link_type = struct.unpack_from(endian + "HHiiII", header, 4)
            if (major, minor) != (2, 4) or not snaplen:
                raise ValueError("unsupported PCAP header")
            while handle.tell() < total:
                record_offset = handle.tell()
                record = handle.read(16)
                if len(record) != 16:
                    raise ValueError("incomplete PCAP packet header")
                seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
                if captured > snaplen or captured > original or handle.tell() + captured > total:
                    raise ValueError("invalid or incomplete PCAP packet")
                frame = handle.read(min(captured, frame_limit))
                handle.seek(captured - len(frame), 1)
                packet = (seconds + fraction / resolution, original, captured, frame, link_type)
                yield (*packet, record_offset + 16) if with_offsets else packet
            return
        if magic != PCAPNG_MAGIC:
            raise ValueError("unsupported capture format")
        endian = None
        interfaces: list[tuple[int, float, int]] = []
        while handle.tell() < total:
            start = handle.tell()
            block_header = handle.read(12)
            if len(block_header) != 12:
                raise ValueError("incomplete PCAPNG block header")
            if block_header[:4] == PCAPNG_MAGIC:
                byte_order = block_header[8:12]
                endian = "<" if byte_order == b"\x4d\x3c\x2b\x1a" else ">" if byte_order == b"\x1a\x2b\x3c\x4d" else None
                interfaces = []
            if endian is None:
                raise ValueError("invalid PCAPNG section")
            kind, length = struct.unpack_from(endian + "II", block_header)
            if length < 12 or length % 4 or start + length > total:
                raise ValueError("invalid PCAPNG block length")
            handle.seek(start)
            if kind in (1, 3, 6, 0x0A0D0D0A):
                if length > 4 * 1024 * 1024:
                    raise ValueError("PCAPNG block exceeds 4 MiB analysis limit")
                block = handle.read(length)
                if len(block) != length or struct.unpack_from(endian + "I", block, length - 4)[0] != length:
                    raise ValueError("malformed PCAPNG block")
                body = block[8:-4]
                if kind == 0x0A0D0D0A:
                    if len(body) < 16 or struct.unpack_from(endian + "HH", body, 4)[0] != 1:
                        raise ValueError("unsupported PCAPNG section")
                elif kind == 1:
                    if len(body) < 8:
                        raise ValueError("invalid PCAPNG interface")
                    opts = _options(body[8:], endian)
                    raw = (opts.get(9) or b"\x06")[0]
                    resolution = float((2 if raw & 0x80 else 10) ** (raw & 0x7f))
                    offset_data = opts.get(14, b"")
                    time_offset = struct.unpack(endian + "q", offset_data)[0] if len(offset_data) == 8 else 0
                    interfaces.append((struct.unpack_from(endian + "H", body)[0], resolution, time_offset))
                elif kind == 6:
                    if len(body) < 20:
                        raise ValueError("invalid PCAPNG packet")
                    interface_id, high, low, captured, original = struct.unpack_from(endian + "IIIII", body)
                    if interface_id >= len(interfaces) or captured > original or 20 + captured > len(body):
                        raise ValueError("invalid PCAPNG packet")
                    link_type, resolution, time_offset = interfaces[interface_id]
                    packet = (((high << 32) | low) / resolution + time_offset, original, captured, body[20:20 + min(captured, frame_limit)], link_type)
                    yield (*packet, start + 28) if with_offsets else packet
                elif kind == 3:
                    if len(body) < 4 or not interfaces:
                        raise ValueError("invalid PCAPNG simple packet")
                    original = struct.unpack_from(endian + "I", body)[0]
                    captured = min(original, len(body) - 4)
                    packet = (None, original, captured, body[4:4 + min(captured, frame_limit)], interfaces[0][0])
                    yield (*packet, start + 12) if with_offsets else packet
            else:
                handle.seek(start + length - 4)
                trailer = handle.read(4)
                if len(trailer) != 4 or struct.unpack(endian + "I", trailer)[0] != length:
                    raise ValueError("malformed PCAPNG block")


def _packet_fields(frame: bytes, link_type: int) -> tuple[str, str | None, str | None, int | None, int | None]:
    """Extract header fields for aggregate statistics; payload stays unread."""
    if link_type == 1:
        if len(frame) < 14:
            return "Truncated", None, None, None, None
        ethertype = int.from_bytes(frame[12:14], "big")
        pos = 14
        for _ in range(2):
            if ethertype not in (0x8100, 0x88A8) or len(frame) < pos + 4:
                break
            ethertype = int.from_bytes(frame[pos + 2:pos + 4], "big")
            pos += 4
    elif link_type == 101:
        pos = 0
        ethertype = 0x0800 if frame and frame[0] >> 4 == 4 else 0x86DD
    else:
        return f"Link type {link_type}", None, None, None, None
    if ethertype == 0x0800 and len(frame) >= pos + 20:
        ihl = (frame[pos] & 15) * 4
        if frame[pos] >> 4 != 4 or ihl < 20 or len(frame) < pos + ihl:
            return "Invalid IPv4", None, None, None, None
        src = str(ipaddress.IPv4Address(frame[pos + 12:pos + 16]))
        dst = str(ipaddress.IPv4Address(frame[pos + 16:pos + 20]))
        protocol = frame[pos + 9]
        fragmented = bool(int.from_bytes(frame[pos + 6:pos + 8], "big") & 0x1FFF)
        pos += ihl
    elif ethertype == 0x86DD and len(frame) >= pos + 40 and frame[pos] >> 4 == 6:
        src = str(ipaddress.IPv6Address(frame[pos + 8:pos + 24]))
        dst = str(ipaddress.IPv6Address(frame[pos + 24:pos + 40]))
        protocol = frame[pos + 6]
        fragmented = False
        pos += 40
    else:
        return f"EtherType 0x{ethertype:04x}", None, None, None, None
    name = {6: "TCP", 17: "UDP", 1: "ICMP", 58: "ICMPv6"}.get(protocol, f"IP {protocol}")
    if protocol in (6, 17) and not fragmented and len(frame) >= pos + 4:
        source_port, target_port = struct.unpack_from("!HH", frame, pos)
        return name, src, dst, source_port, target_port
    return name, src, dst, None, None


def _page_row(number: int, stamp: str, length: int, summary: str,
              frame: bytes, link_type: int) -> dict:
    protocol, source, destination, sport, dport = _packet_fields(frame, link_type)
    if source is None and summary.startswith("EtherType 0x0806"):
        protocol = "ARP"
    info = _packet_info(frame, link_type, protocol, sport, dport) or summary
    if protocol == "TCP" and (info.startswith("HTTP/") or
            info.startswith(("GET ", "POST ", "PUT ", "PATCH ", "DELETE ",
                             "HEAD ", "OPTIONS ", "CONNECT "))):
        protocol = "HTTP"
    return {"number": number, "time": stamp, "length": length,
            "summary": summary, "source": source or "—",
            "destination": destination or "—", "protocol": protocol, "info": info}


def _packet_info(frame: bytes, link_type: int, protocol: str,
                 sport: int | None, dport: int | None) -> str | None:
    if protocol not in {"TCP", "UDP"} or sport is None or dport is None:
        return None
    pos = 0
    if link_type == 1:
        pos = 14
        kind = int.from_bytes(frame[12:14], "big")
        for _ in range(2):
            if kind not in (0x8100, 0x88A8) or len(frame) < pos + 4:
                break
            kind = int.from_bytes(frame[pos + 2:pos + 4], "big")
            pos += 4
    if len(frame) <= pos:
        return None
    version = frame[pos] >> 4
    if version == 4:
        pos += (frame[pos] & 15) * 4
    elif version == 6:
        pos += 40
    else:
        return None
    if protocol == "UDP":
        return f"{sport} → {dport}"
    if len(frame) < pos + 20:
        return None
    flags = frame[pos + 13]
    flag_text = ", ".join(name for bit, name in ((2, "SYN"), (16, "ACK"),
        (8, "PSH"), (1, "FIN"), (4, "RST")) if flags & bit)
    seq, ack = struct.unpack_from("!II", frame, pos + 4)
    header_length = (frame[pos + 12] >> 4) * 4
    payload = frame[pos + header_length:] if header_length >= 20 else b""
    first_line = payload.split(b"\n", 1)[0].strip(b"\r")[:100]
    if first_line.startswith(b"HTTP/") or any(first_line.startswith(method + b" ") for method in
            (b"GET", b"POST", b"PUT", b"PATCH", b"DELETE", b"HEAD", b"OPTIONS", b"CONNECT")):
        return first_line.decode("ascii", "replace")
    return f"{sport} → {dport} [{flag_text or '—'}] Seq={seq} Ack={ack}"


def analyze_capture(path: Path) -> dict:
    """Analyze every packet with bounded aggregate maps and no payload decoding."""
    protocols: Counter[str] = Counter()
    sources: Counter[str] = Counter()
    destinations: Counter[str] = Counter()
    flows: Counter[str] = Counter()
    total_packets = total_bytes = 0
    first = last = None
    group_limit = 20_000
    omitted_groups = 0
    for timestamp, length, _captured, frame, link_type in iter_capture_packets(path):
        total_packets += 1
        total_bytes += length
        if timestamp is not None:
            first = timestamp if first is None else min(first, timestamp)
            last = timestamp if last is None else max(last, timestamp)
        protocol, src, dst, source_port, target_port = _packet_fields(frame, link_type)
        protocols[protocol] += 1
        for counter, value in ((sources, src), (destinations, dst)):
            if value:
                if value in counter or len(counter) < group_limit:
                    counter[value] += 1
                else:
                    omitted_groups += 1
        if src and dst:
            left = f"{src}:{source_port}" if source_port is not None else src
            right = f"{dst}:{target_port}" if target_port is not None else dst
            flow = f"{left} → {right} ({protocol})"
            if flow in flows or len(flows) < group_limit:
                flows[flow] += 1
            else:
                omitted_groups += 1
    def top(counter: Counter[str]) -> list[dict]:
        return [{"name": name, "packets": count} for name, count in counter.most_common(20)]
    return {
        "packets": total_packets, "bytes": total_bytes,
        "first_time": _timestamp(first) if first is not None else None,
        "last_time": _timestamp(last) if last is not None else None,
        "duration_seconds": round(last - first, 3) if first is not None and last is not None else None,
        "protocols": top(protocols), "sources": top(sources),
        "destinations": top(destinations), "flows": top(flows),
        "omitted_groups": omitted_groups,
    }
