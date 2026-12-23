"""Synthetic PCAP/PCAPNG builders for capture-inventory tests.

Every byte is generated here; no real capture content is committed. The helpers
build classic PCAP records (little/big endian) and PCAPNG enhanced/simple packet
blocks so the same inventory code is exercised through both container formats.
"""
from __future__ import annotations

import struct

CLIENT = bytes([192, 0, 2, 10])
SERVER = bytes([198, 51, 100, 20])
DNS_SERVER = bytes([8, 8, 8, 8])


def tcp_frame(src=CLIENT, dst=SERVER, sport=40000, dport=80, seq=1,
              payload=b"", flags=0x18, ack=0, window=4096) -> bytes:
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, ack, (5 << 12) | flags,
                      window, 0, 0)
    ip = bytes.fromhex("4500") + struct.pack("!H", 20 + len(tcp) + len(payload))
    ip += bytes.fromhex("0000000040060000") + src + dst
    return bytes(12) + b"\x08\x00" + ip + tcp + payload


def udp_frame(src=CLIENT, dst=DNS_SERVER, sport=5000, dport=53,
              payload=b"") -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    ip = bytes.fromhex("4500") + struct.pack("!H", 20 + len(udp) + len(payload))
    ip += bytes.fromhex("0000000040110000") + src + dst
    return bytes(12) + b"\x08\x00" + ip + udp + payload


def ipv4_tcp_frame(src, dst, sport, dport, seq, payload=b"", flags=0x18) -> bytes:
    return tcp_frame(src, dst, sport, dport, seq, payload, flags)


def classic_capture(frames: list[bytes], *, endian: str = "<",
                    base_time: int = 1_700_000_000) -> bytes:
    magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
    header = magic + struct.pack(endian + "HHiiII", 2, 4, 0, 0, 65535, 1)
    records = [
        struct.pack(endian + "IIII", base_time + index, 0, len(frame), len(frame))
        + frame
        for index, frame in enumerate(frames)
    ]
    return header + b"".join(records)


def _block(kind: int, body: bytes, endian: str = "<") -> bytes:
    length = 12 + len(body)
    assert length % 4 == 0, "PCAPNG blocks must be 4-byte aligned"
    return (struct.pack(endian + "II", kind, length) + body
            + struct.pack(endian + "I", length))


def pcapng_capture(frames: list[bytes], *, endian: str = "<",
                   base_time: int = 1_700_000_000) -> bytes:
    byte_order = struct.pack(endian + "I", 0x1A2B3C4D)
    section = _block(0x0A0D0D0A, byte_order + struct.pack(endian + "HHq", 1, 0, -1),
                     endian)
    interface = _block(1, struct.pack(endian + "HHI", 1, 0, 65535), endian)
    blocks = [section, interface]
    for index, frame in enumerate(frames):
        micros = (base_time + index) * 1_000_000
        high, low = micros >> 32, micros & 0xFFFFFFFF
        body = struct.pack(endian + "IIIII", 0, high, low, len(frame), len(frame))
        body += frame
        if len(body) % 4:
            body += bytes(4 - len(body) % 4)
        blocks.append(_block(6, body, endian))
    return b"".join(blocks)


def dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        encoded = label.encode("latin-1")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def dns_query(name: str = "example.test", qtype: int = 1,
              transaction: int = 0x1234) -> bytes:
    header = struct.pack("!HHHHHH", transaction, 0x0100, 1, 0, 0, 0)
    return header + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(name: str = "example.test", qtype: int = 1,
                 address: bytes = bytes([93, 184, 216, 34]),
                 transaction: int = 0x1234, rcode: int = 0) -> bytes:
    header = struct.pack("!HHHHHH", transaction, 0x8180 | rcode, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", qtype, 1, 300, 4) + address
    return header + dns_name(name) + struct.pack("!HH", qtype, 1) + answer


def client_hello(sni: str | None = "example.test",
                 alpn: bytes | None = b"h2") -> bytes:
    extensions = b""
    if sni is not None:
        name = sni.encode("latin-1")
        entry = b"\x00" + struct.pack("!H", len(name)) + name
        data = struct.pack("!H", len(entry)) + entry
        extensions += struct.pack("!HH", 0x0000, len(data)) + data
    if alpn is not None:
        protocol_list = bytes([len(alpn)]) + alpn
        data = struct.pack("!H", len(protocol_list)) + protocol_list
        extensions += struct.pack("!HH", 0x0010, len(data)) + data
    supported = struct.pack("!H", 0x0304) + struct.pack("!H", 0x0303)
    version_data = bytes([len(supported)]) + supported
    extensions += struct.pack("!HH", 0x002B, len(version_data)) + version_data
    body = (b"\x03\x03" + bytes(32) + b"\x00" + struct.pack("!H", 2)
            + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(extensions))
            + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def server_hello(version: int = 0x0303, cipher: int = 0x1301) -> bytes:
    body = (struct.pack("!H", version) + bytes(32) + b"\x00"
            + struct.pack("!H", cipher) + b"\x00" + struct.pack("!H", 0))
    handshake = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def application_data(payload: bytes = b"\x17\x03\x03 encrypted") -> bytes:
    return b"\x17\x03\x03" + struct.pack("!H", len(payload)) + payload


def http_request(method: str = "GET", target: str = "/", host: str = "example.test",
                 headers: dict[str, str] | None = None, body: bytes = b"") -> bytes:
    lines = [f"{method} {target} HTTP/1.1", f"Host: {host}"]
    for key, value in (headers or {}).items():
        lines.append(f"{key}: {value}")
    if body:
        lines.append(f"Content-Length: {len(body)}")
    lines.append("")
    return ("\r\n".join(lines) + "\r\n").encode("latin-1") + body


def http_response(status: int = 200, content_type: str = "text/plain",
                  body: bytes = b"OK", extra: dict[str, str] | None = None) -> bytes:
    lines = [f"HTTP/1.1 {status} OK", f"Content-Type: {content_type}",
             f"Content-Length: {len(body)}"]
    for key, value in (extra or {}).items():
        lines.append(f"{key}: {value}")
    lines.append("")
    return ("\r\n".join(lines) + "\r\n").encode("latin-1") + body


def basic_auth(value: str) -> str:
    import base64
    return "Basic " + base64.b64encode(value.encode("latin-1")).decode("ascii")


def smtp_session(username: str = "alice", secret: str = "hunter2",
                 sender: str = "alice@example.test", recipient: str = "bob@example.test",
                 subject: str = "Hello", body: str = "Test message body") -> bytes:
    """Client-to-server SMTP stream with AUTH PLAIN and one DATA message."""
    import base64
    token = base64.b64encode(b"\x00" + username.encode() + b"\x00"
                             + secret.encode()).decode("ascii")
    message = (f"From: {sender}\r\nTo: {recipient}\r\nSubject: {subject}\r\n\r\n"
               + body + "\r\n")
    stream = (
        f"EHLO client\r\nAUTH PLAIN {token}\r\n"
        f"MAIL FROM:<{sender}>\r\nRCPT TO:<{recipient}>\r\nDATA\r\n"
    ).encode("latin-1") + message.encode("latin-1") + b".\r\nQUIT\r\n"
    return stream

