"""Bounded host, flow, DNS and TLS inventory for one capture file.

This module performs a single streaming pass with a hard frame limit. It never
writes to the capture, never reassembles beyond a bounded per-session buffer and
never decrypts TLS. Every value derived here is untrusted capture data.
"""

from __future__ import annotations

import ipaddress
import json
from collections import Counter
from pathlib import Path

from . import pcap
from .pcap_detail import FRAME_LIMIT, _decode
from .pcap_dns import iter_tcp_messages, parse_message
from .pcap_session import SessionTracker
from .pcap_tls import is_tls_hello, parse_tls_stream

INVENTORY_VERSION = 2

MAX_HOSTS = 50_000
MAX_SESSIONS = 50_000
MAX_DNS_RECORDS = 50_000
MAX_TLS_RECORDS = 20_000
MAX_TLS_BUFFER = 1024 * 1024
MAX_DNS_STREAM_BUFFER = 256 * 1024
MAX_TOTAL_STREAM_BUFFER = 128 * 1024 * 1024
MAX_ANSWERS_STORED = 25

_PROTOCOL_FAMILY = {
    "TCP": "tcp", "UDP": "udp", "ICMP": "icmp", "ICMPv6": "icmpv6",
}


def _family(protocol: str) -> str:
    return _PROTOCOL_FAMILY.get(protocol, "other")


def _host_key(address: str) -> str:
    try:
        return str(ipaddress.ip_address(address))
    except ValueError:
        return address[:64]


class _Host:
    __slots__ = (
        "address", "first_packet", "last_packet", "first_time", "last_time",
        "packets", "bytes", "sent_packets", "sent_bytes", "recv_packets",
        "recv_bytes", "tcp_packets", "udp_packets", "icmp_packets",
        "other_packets", "session_ids",
    )

    def __init__(self, address: str) -> None:
        self.address = address
        self.first_packet = None
        self.last_packet = None
        self.first_time = None
        self.last_time = None
        self.packets = 0
        self.bytes = 0
        self.sent_packets = 0
        self.sent_bytes = 0
        self.recv_packets = 0
        self.recv_bytes = 0
        self.tcp_packets = 0
        self.udp_packets = 0
        self.icmp_packets = 0
        self.other_packets = 0
        self.session_ids: set[int] = set()

    def record(self, *, packet: int, stamp: float | None, length: int,
               family: str, direction: str) -> None:
        self.packets += 1
        self.bytes += length
        if direction == "sent":
            self.sent_packets += 1
            self.sent_bytes += length
        else:
            self.recv_packets += 1
            self.recv_bytes += length
        if family == "tcp":
            self.tcp_packets += 1
        elif family == "udp":
            self.udp_packets += 1
        elif family in ("icmp", "icmpv6"):
            self.icmp_packets += 1
        else:
            self.other_packets += 1
        if self.first_packet is None:
            self.first_packet = packet
            self.first_time = stamp
        self.last_packet = packet
        if stamp is not None:
            self.last_time = stamp

    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "first_packet": self.first_packet,
            "last_packet": self.last_packet,
            "first_time": self.first_time,
            "last_time": self.last_time,
            "packets": self.packets,
            "bytes": self.bytes,
            "sent_packets": self.sent_packets,
            "sent_bytes": self.sent_bytes,
            "recv_packets": self.recv_packets,
            "recv_bytes": self.recv_bytes,
            "tcp_packets": self.tcp_packets,
            "udp_packets": self.udp_packets,
            "icmp_packets": self.icmp_packets,
            "other_packets": self.other_packets,
            "session_count": len(self.session_ids),
        }


def build_inventory(path: Path) -> dict:
    """Return hosts, sessions, DNS and TLS records for the whole capture."""
    path = Path(path)
    tracker = SessionTracker(max_sessions=MAX_SESSIONS)
    hosts: dict[str, _Host] = {}
    sessions: dict[int, dict] = {}
    dns_records: list[dict] = []
    tls_records: list[dict] = []
    tls_buffers: dict[tuple[int, int], bytearray] = {}
    dns_buffers: dict[tuple[int, int], bytearray] = {}
    buffered_bytes = 0
    warnings: list[str] = []
    state = {"truncated": False, "host_overflow": False}
    packet_count = 0
    unknown_protocol: Counter[str] = Counter()

    def get_host(address: str) -> _Host | None:
        key = _host_key(address)
        entry = hosts.get(key)
        if entry is None:
            if len(hosts) >= MAX_HOSTS:
                state["truncated"] = True
                state["host_overflow"] = True
                return None
            entry = _Host(key)
            hosts[key] = entry
        return entry

    iterator = pcap.iter_capture_packets(path, frame_limit=FRAME_LIMIT)

    for number, (stamp, length, captured, frame, link_type) in enumerate(iterator, 1):
        packet_count = number
        protocol, src, dst, sport, dport = pcap._packet_fields(frame, link_type)
        family = _family(protocol)
        if src is None or dst is None:
            if protocol not in ("Truncated", "Invalid IPv4", "Invalid IPv6"):
                unknown_protocol[protocol] += 1
            continue
        source_host = get_host(src)
        target_host = get_host(dst)
        if source_host is not None:
            source_host.record(packet=number, stamp=stamp, length=length,
                               family=family, direction="sent")
        if target_host is not None:
            target_host.record(packet=number, stamp=stamp, length=length,
                               family=family, direction="received")
        if sport is None or dport is None:
            continue
        session_protocol = "TCP" if protocol == "TCP" else "UDP" if protocol == "UDP" else None
        if session_protocol is None:
            continue
        decoded = _decode(frame, link_type)
        tcp = decoded.get("tcp")
        payload = decoded.get("payload") or b""
        flags = set(tcp["flags"]) if tcp else set()
        session = tracker.observe(session_protocol, (src, sport), (dst, dport),
                                  packet=number, stamp=stamp, flags=flags, seq=tcp["seq"] if tcp else None)
        if session is None:
            continue
        if source_host is not None:
            source_host.session_ids.add(session.session_id)
        if target_host is not None:
            target_host.session_ids.add(session.session_id)
        entry = sessions.get(session.session_id)
        if entry is None:
            entry = {
                "session_id": session.session_id,
                "protocol": session.protocol,
                "a_ip": session.a[0], "a_port": session.a[1],
                "b_ip": session.b[0], "b_port": session.b[1],
                "first_packet": session.first_packet,
                "last_packet": number,
                "first_time": session.first_time,
                "last_time": stamp,
                "packets": 0, "bytes": 0,
                "a_packets": 0, "b_packets": 0,
                "closed": False, "saw_syn": False, "saw_fin": False,
                "saw_rst": False,
                "tls_sni": None, "tls_version": None,
            }
            sessions[session.session_id] = entry
        entry["packets"] += 1
        entry["bytes"] += length
        entry["last_packet"] = number
        if stamp is not None:
            entry["last_time"] = stamp
        direction = session.direction((src, sport))
        if direction == 0:
            entry["a_packets"] += 1
        else:
            entry["b_packets"] += 1
        entry["closed"] = session.closed
        entry["saw_syn"] = session.saw_syn
        entry["saw_fin"] = session.saw_fin
        entry["saw_rst"] = session.saw_rst

        # DNS over UDP is decoded immediately.
        if session_protocol == "UDP" and 53 in (sport, dport) and payload:
            message = parse_message(payload)
            if message is not None:
                if len(dns_records) < MAX_DNS_RECORDS:
                    dns_records.append(_dns_record(message, number, stamp, src, dst,
                                                   "UDP", session.session_id, direction))
                else:
                    state["truncated"] = True

        # DNS over TCP is length-prefixed; accumulate per direction.
        if session_protocol == "TCP" and 53 in (sport, dport) and payload:
            key = (session.session_id, direction)
            buffer = dns_buffers.get(key)
            if buffer is None:
                if len(dns_buffers) < MAX_SESSIONS * 2:
                    buffer = bytearray()
                    dns_buffers[key] = buffer
                else:
                    state["truncated"] = True
            if buffer is not None:
                if (len(buffer) + len(payload) <= MAX_DNS_STREAM_BUFFER
                        and buffered_bytes + len(payload) <= MAX_TOTAL_STREAM_BUFFER):
                    buffer.extend(payload)
                    buffered_bytes += len(payload)
                else:
                    state["truncated"] = True

        # TLS handshake metadata (never decryption).
        if session_protocol == "TCP" and payload:
            key = (session.session_id, direction)
            existing = tls_buffers.get(key)
            if existing is not None:
                if (len(existing) + len(payload) <= MAX_TLS_BUFFER
                        and buffered_bytes + len(payload) <= MAX_TOTAL_STREAM_BUFFER):
                    existing.extend(payload)
                    buffered_bytes += len(payload)
                else:
                    state["truncated"] = True
            elif is_tls_hello(payload):
                if (len(tls_buffers) < MAX_TLS_RECORDS * 2
                        and len(payload) <= MAX_TLS_BUFFER
                        and buffered_bytes + len(payload) <= MAX_TOTAL_STREAM_BUFFER):
                    tls_buffers[key] = bytearray(payload)
                    buffered_bytes += len(payload)
                else:
                    state["truncated"] = True

    # Finish TCP DNS reassembly.
    for (session_id, direction), buffer in dns_buffers.items():
        messages, _incomplete = iter_tcp_messages(bytes(buffer))
        session_entry = sessions.get(session_id)
        if session_entry is None:
            continue
        src_ip, dst_ip = _direction_endpoints(session_entry, direction)
        for message in messages:
            if len(dns_records) >= MAX_DNS_RECORDS:
                state["truncated"] = True
                break
            dns_records.append(_dns_record(
                message, session_entry["first_packet"],
                session_entry["first_time"], src_ip, dst_ip,
                "TCP", session_id, direction,
            ))

    # Merge TLS handshake buffers per session.
    per_session: dict[int, dict[str, dict]] = {}
    for (session_id, direction), buffer in tls_buffers.items():
        role = "client" if direction == 0 else "server"
        per_session.setdefault(session_id, {})[role] = parse_tls_stream(bytes(buffer))
    for session_id, parts in per_session.items():
        entry = sessions.get(session_id)
        if entry is None:
            continue
        record = _merge_tls(entry, parts)
        if record is None:
            continue
        if len(tls_records) >= MAX_TLS_RECORDS:
            state["truncated"] = True
            break
        tls_records.append(record)
        if record["sni"]:
            entry["tls_sni"] = record["sni"]
        if record["tls_version"]:
            entry["tls_version"] = record["tls_version"]

    if tracker.truncated:
        state["truncated"] = True
        warnings.append(f"session cap of {MAX_SESSIONS} reached; later flows were folded")
    if state["host_overflow"]:
        warnings.append(f"host cap of {MAX_HOSTS} reached; later addresses were omitted")
    if unknown_protocol:
        warnings.append(
            "some packets used unsupported link/transport decoding: " +
            ", ".join(f"{name} ({count})" for name, count in unknown_protocol.most_common(5))
        )

    return {
        "format_version": INVENTORY_VERSION,
        "packet_count": packet_count,
        "hosts": sorted((item.to_dict() for item in hosts.values()),
                        key=lambda item: (-item["packets"], item["address"])),
        "sessions": sorted(sessions.values(), key=lambda item: item["first_packet"]),
        "dns": dns_records,
        "tls": tls_records,
        "warnings": warnings,
        "truncated": state["truncated"],
        "note": (
            "Hosts, flows, DNS and TLS metadata are reconstructed from captured "
            "packets. They are untrusted evidence data and may be incomplete "
            "where the capture is truncated or uses unsupported decoding."
        ),
    }


def _direction_endpoints(session: dict, direction: int) -> tuple[str, str]:
    if direction == 0:
        return session["a_ip"], session["b_ip"]
    return session["b_ip"], session["a_ip"]


def _dns_record(message: dict, packet: int, stamp: float | None, src: str,
                dst: str, transport: str, session_id: int, direction: int) -> dict:
    answers = message["answers"][:MAX_ANSWERS_STORED]
    return {
        "packet": packet,
        "time": stamp,
        "src_ip": src,
        "dst_ip": dst,
        "transport": transport,
        "session_id": session_id,
        "direction": "response" if message["response"] else "query",
        "transaction_id": message["transaction_id"],
        "response": bool(message["response"]),
        "opcode": message["opcode"],
        "rcode": message["rcode"],
        "rcode_name": message["rcode_name"],
        "qname": message["qname"][:255],
        "qtype": message["qtype"],
        "qtype_name": message["questions"][0]["type_name"] if message["questions"] else None,
        "question_count": message["question_count"],
        "answer_count": message["answer_count"],
        "answers": json.dumps(answers, separators=(",", ":")),
        "answers_truncated": message["answer_count"] > len(answers),
        "complete": message["complete"],
        "truncated": bool(message["truncated"]),
        "malformed": bool(message["malformed"]),
        "warnings": json.dumps(message["warnings"]),
    }


def _merge_tls(entry: dict, parts: dict[str, dict]) -> dict | None:
    client = parts.get("client") or {}
    server = parts.get("server") or {}
    if not client and not server:
        return None
    certificates = server.get("certificates") or client.get("certificates") or []
    sni = client.get("sni") or server.get("sni") or entry.get("tls_sni")
    tls_version = server.get("tls_version") or client.get("tls_version")
    alpn = server.get("alpn") or client.get("alpn") or []
    combined_warnings = list(dict.fromkeys(
        list(client.get("warnings", [])) + list(server.get("warnings", []))
    ))
    if not entry["saw_syn"]:
        combined_warnings.append("no SYN observed; client/server role derived from first packet")
    encrypted = bool(client.get("encrypted") or server.get("encrypted"))
    complete = bool(client.get("complete") or server.get("complete")) and not combined_warnings
    return {
        "session_id": entry["session_id"],
        "packet": entry["first_packet"],
        "time": entry["first_time"],
        "client_ip": entry["a_ip"],
        "client_port": entry["a_port"],
        "server_ip": entry["b_ip"],
        "server_port": entry["b_port"],
        "sni": sni[:255] if sni else None,
        "tls_version": tls_version,
        "alpn": json.dumps(alpn[:16], separators=(",", ":")),
        "cipher_suite": server.get("cipher_suite"),
        "certificate_count": len(certificates),
        "certificates": json.dumps(certificates, separators=(",", ":")),
        "encrypted": encrypted,
        "complete": complete,
        "warnings": json.dumps(combined_warnings),
        "handshake_types": json.dumps(list(dict.fromkeys(
            list(client.get("handshake_types", [])) + list(server.get("handshake_types", []))
        )), separators=(",", ":")),
        "note": (
            "Cleartext TLS handshake metadata only. Application data is "
            "encrypted and was not decrypted."
        ),
    }
