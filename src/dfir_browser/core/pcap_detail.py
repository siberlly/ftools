"""Bounded packet inspection and TCP payload reassembly for capture analysis."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path

from .pcap import _timestamp, iter_capture_packets

FRAME_LIMIT = 1024 * 1024
DISPLAY_LIMIT = 4096
STREAM_LIMIT = 1024 * 1024


def _address(raw: bytes) -> str:
    return str(ipaddress.ip_address(raw))


def _decode(frame: bytes, link_type: int) -> dict:
    layers: list[dict] = []
    result: dict = {"layers": layers, "payload": b"", "tcp": None, "warning": None}
    if link_type == 1:
        if len(frame) < 14:
            result["warning"] = "Truncated Ethernet header"
            return result
        kind = int.from_bytes(frame[12:14], "big")
        pos = 14
        layers.append({"name": "Ethernet", "fields": {
            "Source MAC": frame[6:12].hex(":"), "Destination MAC": frame[:6].hex(":"),
            "EtherType": f"0x{kind:04x}"}})
        for _ in range(2):
            if kind not in (0x8100, 0x88A8) or len(frame) < pos + 4:
                break
            tag, kind = struct.unpack_from("!HH", frame, pos)
            layers.append({"name": "VLAN", "fields": {"ID": tag & 0x0FFF, "EtherType": f"0x{kind:04x}"}})
            pos += 4
    elif link_type == 101:
        pos = 0
        kind = 0x0800 if frame and frame[0] >> 4 == 4 else 0x86DD
        layers.append({"name": "Raw IP", "fields": {"Link type": link_type}})
    else:
        result["warning"] = f"Packet detail does not support link type {link_type}"
        return result

    if kind == 0x0800:
        if len(frame) < pos + 20 or frame[pos] >> 4 != 4:
            result["warning"] = "Truncated or invalid IPv4 header"
            return result
        start = pos
        ihl = (frame[pos] & 15) * 4
        if ihl < 20 or len(frame) < pos + ihl:
            result["warning"] = "Truncated or invalid IPv4 options"
            return result
        total = struct.unpack_from("!H", frame, pos + 2)[0]
        flags_offset = struct.unpack_from("!H", frame, pos + 6)[0]
        proto = frame[pos + 9]
        src, dst = _address(frame[pos + 12:pos + 16]), _address(frame[pos + 16:pos + 20])
        layers.append({"name": "IPv4", "fields": {
            "Source": src, "Destination": dst, "Total length": total,
            "Header length": ihl, "TTL": frame[pos + 8], "Protocol": proto,
            "Identification": struct.unpack_from("!H", frame, pos + 4)[0],
            "Fragment offset": flags_offset & 0x1FFF}})
        pos += ihl
        end = min(len(frame), start + total) if total >= ihl else len(frame)
        if flags_offset & 0x1FFF:
            result["warning"] = "Non-initial IP fragment; transport header unavailable"
            return result
    elif kind == 0x86DD:
        if len(frame) < pos + 40 or frame[pos] >> 4 != 6:
            result["warning"] = "Truncated or invalid IPv6 header"
            return result
        start = pos
        proto = frame[pos + 6]
        payload_length = struct.unpack_from("!H", frame, pos + 4)[0]
        src, dst = _address(frame[pos + 8:pos + 24]), _address(frame[pos + 24:pos + 40])
        layers.append({"name": "IPv6", "fields": {
            "Source": src, "Destination": dst, "Payload length": payload_length,
            "Next header": proto, "Hop limit": frame[pos + 7]}})
        pos += 40
        end = min(len(frame), start + 40 + payload_length) if payload_length else len(frame)
        if proto in (0, 43, 44, 50, 51, 60):
            result["warning"] = "IPv6 extension headers are not decoded"
            return result
    else:
        result["warning"] = f"EtherType 0x{kind:04x} is not decoded"
        return result

    if proto == 6:
        if end < pos + 20:
            result["warning"] = "Truncated TCP header"
            return result
        sport, dport, seq, ack = struct.unpack_from("!HHII", frame, pos)
        header_len = (frame[pos + 12] >> 4) * 4
        if header_len < 20 or end < pos + header_len:
            result["warning"] = "Truncated or invalid TCP options"
            return result
        flags = frame[pos + 13]
        names = [name for mask, name in ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"),
                 (0x08, "PSH"), (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")) if flags & mask]
        layers.append({"name": "TCP", "fields": {
            "Source port": sport, "Destination port": dport, "Sequence": seq,
            "Acknowledgment": ack, "Header length": header_len,
            "Flags": ", ".join(names) or "None", "Window": struct.unpack_from("!H", frame, pos + 14)[0]}})
        payload = frame[pos + header_len:end]
        result["tcp"] = {"src": src, "dst": dst, "sport": sport, "dport": dport,
                         "seq": seq, "ack": ack, "flags": names, "payload": payload,
                         "window": struct.unpack_from("!H", frame, pos + 14)[0],
                         "header_len": header_len}
    elif proto == 17:
        if end < pos + 8:
            result["warning"] = "Truncated UDP header"
            return result
        sport, dport, length, checksum = struct.unpack_from("!HHHH", frame, pos)
        layers.append({"name": "UDP", "fields": {"Source port": sport,
            "Destination port": dport, "Length": length, "Checksum": f"0x{checksum:04x}"}})
        payload = frame[pos + 8:min(end, pos + length)]
    elif proto in (1, 58):
        if end < pos + 4:
            result["warning"] = "Truncated ICMP header"
            return result
        layers.append({"name": "ICMPv6" if proto == 58 else "ICMP", "fields": {
            "Type": frame[pos], "Code": frame[pos + 1]}})
        payload = frame[pos + 4:end]
    else:
        payload = frame[pos:end]
    result["payload"] = payload
    return result


def _hex_dump(data: bytes) -> str:
    return "\n".join(f"{offset:08x}  {chunk.hex(' '):<47}  " +
                     "".join(chr(byte) if 32 <= byte < 127 else "." for byte in chunk)
                     for offset in range(0, len(data), 16) if (chunk := data[offset:offset + 16]))


def packet_detail(path: Path, number: int) -> dict:
    if number < 1:
        raise ValueError("packet number must be positive")
    for ordinal, (stamp, length, captured, frame, link_type) in enumerate(
            iter_capture_packets(path, frame_limit=FRAME_LIMIT), 1):
        if ordinal != number:
            continue
        return packet_detail_frame(number, _timestamp(stamp) if stamp is not None else None,
                                   length, captured, frame, link_type)
    raise ValueError(f"packet {number} does not exist")


def packet_detail_frame(number: int, stamp: str | None, length: int,
                        captured: int, frame: bytes, link_type: int) -> dict:
    decoded = _decode(frame, link_type)
    payload = decoded["payload"]
    from .pcap_smb2 import decode_smb2
    application=decode_smb2(payload) if decoded['tcp'] is not None else None
    return {"number": number, "time": stamp, "length": length,
            "captured_length": captured, "link_type": link_type,
            "layers": decoded["layers"], "payload_length": len(payload),
            "payload_text": payload[:DISPLAY_LIMIT].decode("utf-8", "replace"),
            "hex_dump": _hex_dump(frame[:DISPLAY_LIMIT]),
            "display_truncated": captured > DISPLAY_LIMIT,
            "capture_truncated": len(frame) < captured,
            "has_tcp_stream": decoded["tcp"] is not None,
            "warning": decoded["warning"],"application":application}


def follow_tcp_stream(path: Path, number: int, *, first_packet: int = 1,
                      last_packet: int | None = None, preview_mode: str = 'text',
                      byte_offset: int = 0, byte_length: int = 4096, direction: str = 'both',
                      target_frame=None,packet_source=None) -> dict:
    if preview_mode not in ('text','hex','base64') or byte_offset<0 or not 1<=byte_length<=8192 or direction not in ('both','a_to_b','b_to_a'):
        raise ValueError('Invalid stream preview mode, byte range or direction')
    selected_direction=direction
    if number < 1:
        raise ValueError("packet number must be positive")
    target = _decode(*target_frame)['tcp'] if target_frame is not None else None
    if target_frame is None:
        for ordinal, (_stamp, _length, _captured, frame, link_type) in enumerate(
                iter_capture_packets(path, frame_limit=256), 1):
            if ordinal == number:
                target = _decode(frame, link_type)["tcp"]
                break
    if target is None:
        raise ValueError("selected packet is not TCP or has an unsupported header")
    a = (target["src"], target["sport"])
    b = (target["dst"], target["dport"])
    segments: list[list[tuple[int, bytes]]] = [[], []]
    totals = [0, 0]
    packets = [0, 0]
    clipped = False
    source=packet_source() if packet_source is not None else enumerate(iter_capture_packets(path,frame_limit=FRAME_LIMIT),1)
    for _ordinal, (_stamp, _length, captured, frame, link_type) in source:
        if _ordinal < first_packet:
            continue
        if last_packet is not None and _ordinal > last_packet:
            break
        tcp = _decode(frame, link_type)["tcp"]
        if tcp is None:
            continue
        endpoints = ((tcp["src"], tcp["sport"]), (tcp["dst"], tcp["dport"]))
        direction = 0 if endpoints == (a, b) else 1 if endpoints == (b, a) else None
        if direction is None:
            continue
        packets[direction] += 1
        data = tcp["payload"]
        if len(frame) < captured:
            clipped = True
        if not data:
            continue
        remaining = STREAM_LIMIT - totals[direction]
        if len(segments[direction])>=8192:
            clipped=True
            continue
        if remaining <= 0:
            clipped = True
            continue
        if len(data) > remaining:
            clipped = True
        data = data[:remaining]
        segments[direction].append((tcp["seq"], data))
        totals[direction] += len(data)

    directions = []
    for index, ((src, sport), (dst, dport)) in enumerate(((a, b), (b, a))):
        direction_name='a_to_b' if index==0 else 'b_to_a'
        if selected_direction!='both' and selected_direction!=direction_name:continue
        parts = segments[index]
        gaps = 0
        if parts:
            anchor=parts[0][0]
            base=(anchor+min(((seq-anchor+2**31)%2**32)-2**31 for seq,_ in parts))%2**32
            parts.sort(key=lambda part: (part[0] - base) & 0xFFFFFFFF)
        assembled = bytearray()
        expected = 0
        ranges=[];missing=[]
        for seq, data in parts:
            offset = (seq - base) & 0xFFFFFFFF
            if offset > expected:
                gaps += 1
                missing.append({'start':expected,'end':offset})
                assembled.extend(b"\n[missing TCP bytes]\n")
                expected = offset
            overlap = expected - offset
            if overlap < len(data):
                captured=data[overlap:]
                ranges.append((expected,captured))
                assembled.extend(captured)
                expected += len(captured)
        raw = bytes(assembled)
        first_line = raw.split(b"\n", 1)[0].strip(b"\r")[:200]
        http = first_line.startswith(b"HTTP/") or any(first_line.startswith(method + b" ") for method in
              (b"GET", b"POST", b"PUT", b"PATCH", b"DELETE", b"HEAD", b"OPTIONS", b"CONNECT", b"TRACE"))
        row={"label": f"{src}:{sport} → {dst}:{dport}", 'direction':direction_name,
             "packets": packets[index], "payload_bytes":sum(len(data) for _,data in ranges),
             "http": http, "gaps": gaps,'missing_ranges':missing[:32],'missing_ranges_truncated':len(missing)>32,'stream_span':expected,
             'offset_basis':'Earliest captured payload sequence in this direction; not a complete application-file offset.'}
        if preview_mode=='text':
            row['text']=raw.decode('utf-8','replace')
            row['text_gap_markers']=bool(missing)
        else:
            import base64
            window_end=byte_offset+byte_length
            row['ranges']=[]
            for offset,data in ranges:
                begin=max(offset,byte_offset);end=min(offset+len(data),window_end)
                if begin>=end:continue
                if len(row['ranges'])>=64:
                    row['range_item_limited']=True
                    row['next_offset']=begin
                    break
                selected=data[begin-offset:end-offset]
                encoded=selected.hex() if preview_mode=='hex' else base64.b64encode(selected).decode('ascii')
                row['ranges'].append({'offset':begin,'length':len(selected),'encoding':preview_mode,'data':encoded})
            row.setdefault('next_offset',window_end if window_end<expected else None)
            row['returned_bytes']=sum(chunk['length'] for chunk in row['ranges'])
            row['byte_range']={'offset':byte_offset,'length':byte_length}
        directions.append(row)
    return {"packet": number, "directions": directions, "truncated": clipped,
            "note": "TCP payloads are ordered by sequence per direction; missing bytes and capture limits may affect HTTP content."}
