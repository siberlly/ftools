from __future__ import annotations

import struct

import pytest
from fastapi.testclient import TestClient

from dfir_browser.core.pcap import analyze_capture, packet_page, summarize
from dfir_browser.core.pcap_detail import follow_tcp_stream, packet_detail
from dfir_browser.core.pcap_service import PcapService
from dfir_browser.web.app import create_app
from preview_helpers import BINARY_PATH, build_preview_services, entry_id, stub_preview_extract


def capture(frame: bytes, *, endian: str = "<") -> bytes:
    magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
    header = magic + struct.pack(endian + "HHiiII", 2, 4, 0, 0, 65535, 1)
    record = struct.pack(endian + "IIII", 1_700_000_000, 500_000, len(frame), len(frame))
    return header + record + frame


def test_pcap_service_reuses_index_and_reads_packet_by_offset(tmp_path, monkeypatch):
    ip = bytes.fromhex("4500001c0000000040110000c0000201c6336402")
    frame = bytes(12) + b"\x08\x00" + ip + struct.pack("!HHHH", 53, 5353, 8, 0)
    path = tmp_path / "capture.pcap"
    path.write_bytes(capture(frame))
    service = PcapService(tmp_path / "index.sqlite")
    assert service.summary(path)["packets"] == 1
    assert service.packet_page(path)["rows"][0]["number"] == 1
    assert service.packet_detail(path, 1)["layers"][0]["name"] == "Ethernet"
    monkeypatch.setattr("dfir_browser.core.pcap_service.pcap.iter_capture_packets",
                        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("unexpected rescan")))
    assert service.summary(path)["packets"] == 1
    assert service.packet_page(path, protocol="UDP")["rows"][0]["number"] == 1
    assert service.packet_detail(path, 1)["number"] == 1


def test_pcap_summary_and_preview(tmp_path):
    ip = bytes.fromhex("450000280000000040060000c0000201c6336402")
    tcp = struct.pack("!HH", 12345, 443) + bytes(16)
    frame = bytes(12) + b"\x08\x00" + ip + tcp
    data = capture(frame)
    content, count, warnings = summarize(data)
    assert count == 1 and not warnings
    assert "TCP 192.0.2.1:12345 → 198.51.100.2:443" in content
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    try:
        result = services.preview.preview(record, entry_id(services, BINARY_PATH))
        assert result.preview_mode == "pcap"
        assert result.detected_type == "pcap_capture"
        assert "TCP 192.0.2.1:12345" in result.content
        assert services.preview.preview(record, entry_id(services, BINARY_PATH), mode="hex").preview_mode == "hex"
        with TestClient(create_app(services.settings, services)) as client:
            url = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap/packets"
            response = client.get(url, params={"protocol": "TCP", "port": 443})
            assert response.status_code == 200
            assert response.json()["rows"][0]["number"] == 1
            filtered = client.get(url, params={"query": "ip.dst == 198.51.100.2 && ip.src == 192.0.2.1"})
            assert filtered.status_code == 200
            assert filtered.json()["rows"][0]["number"] == 1
            assert client.get(url, params={"query": "no.such.field == 1"}).status_code == 400
            analysis = client.get(url.replace("/pcap/packets", "/pcap/analyze"))
            assert analysis.status_code == 200
            assert "Phân tích gói tin" in analysis.text
            assert 'role="tablist" aria-label="Các mục phân tích capture"' in analysis.text
            assert 'analysis-workspace-layout' in analysis.text
            assert 'analysis-tab-content' in analysis.text
            assert 'data-analysis-panel="packets"' in analysis.text
            assert 'data-analysis-panel="protocols" hidden' in analysis.text
            summary = client.get(url.replace("/pcap/packets", "/pcap/analysis/summary"))
            assert summary.status_code == 200
            assert summary.json()["packets"] == 1
    finally:
        services.cleanup()


def test_pcap_truncated_and_invalid():
    frame = bytes(14)
    content, count, warnings = summarize(capture(frame, endian=">")[:-3])
    assert count == 0 and warnings
    with pytest.raises(ValueError):
        summarize(b"not a capture")


def _block(kind: int, body: bytes, endian: str = "<") -> bytes:
    length = 12 + len(body)
    assert length % 4 == 0
    return struct.pack(endian + "II", kind, length) + body + struct.pack(endian + "I", length)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_enhanced_packet_and_preview(tmp_path, endian):
    byte_order = struct.pack(endian + "I", 0x1A2B3C4D)
    section = _block(0x0A0D0D0A, byte_order + struct.pack(endian + "HHq", 1, 0, -1), endian)
    interface = _block(1, struct.pack(endian + "HHI", 101, 0, 65535), endian)
    ip = bytes.fromhex("4500001c0000000040110000c0000201c6336402")
    udp = struct.pack("!HHHH", 53, 5353, 8, 0)
    frame = ip + udp
    packet = _block(6, struct.pack(endian + "IIIII", 0, 0, 2_000_000, len(frame), len(frame)) + frame, endian)
    data = section + interface + packet
    content, count, warnings = summarize(data)
    assert count == 1 and not warnings
    assert "UDP 192.0.2.1:53 → 198.51.100.2:5353" in content
    path = tmp_path / "capture.pcapng"
    path.write_bytes(data)
    page = packet_page(path, protocol="UDP", address="198.51.100.2", port=5353)
    assert len(page["rows"]) == 1
    assert page["rows"][0]["number"] == 1
    assert not page["has_more"]
    assert analyze_capture(path)["protocols"][0] == {"name": "UDP", "packets": 1}
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    try:
        result = services.preview.preview(record, entry_id(services, BINARY_PATH))
        assert result.detected_type == "pcapng_capture"
        assert result.preview_mode == "pcap"
    finally:
        services.cleanup()


def test_pcapng_rejects_bad_block_length():
    section = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    broken = section[:-4] + struct.pack("<I", 999)
    _content, count, warnings = summarize(broken)
    assert count == 0
    assert "mismatch" in warnings[0]


def test_packet_pages_and_filters(tmp_path):
    ip = bytes.fromhex("4500001c0000000040110000c0000201c6336402")
    frame = bytes(12) + b"\x08\x00" + ip + struct.pack("!HHHH", 53, 5353, 8, 0)
    data = capture(frame)
    data += data[24:] * 2
    path = tmp_path / "capture.pcap"
    path.write_bytes(data)
    first = packet_page(path, limit=1, protocol="UDP", address="192.0.2.1", port=53)
    assert [row["number"] for row in first["rows"]] == [1]
    assert first["rows"][0]["source"] == "192.0.2.1"
    assert first["rows"][0]["destination"] == "198.51.100.2"
    assert first["rows"][0]["protocol"] == "UDP"
    assert first["rows"][0]["info"] == "53 → 5353"
    assert first["has_more"]
    second = packet_page(path, cursor=first["next_cursor"], limit=1)
    assert [row["number"] for row in second["rows"]] == [2]
    assert packet_page(path, protocol="TCP")["rows"] == []
    analysis = analyze_capture(path)
    assert analysis["packets"] == 3
    assert analysis["protocols"][0] == {"name": "UDP", "packets": 3}
    assert analysis["sources"][0]["name"] == "192.0.2.1"
    assert analysis["flows"][0]["packets"] == 3
    with pytest.raises(ValueError):
        packet_page(path, port=65536)
    assert [row["number"] for row in packet_page(path, query="udp.port == 53")["rows"]] == [1, 2, 3]
    assert packet_page(path, query="udp.port == 5353 && ip.src == 192.0.2.1")["rows"]
    assert packet_page(path, query="ip.addr == 198.51.100.0/24")["rows"]
    assert packet_page(path, query="not udp")["rows"] == []
    with pytest.raises(ValueError):
        packet_page(path, query="unknown.field == 1")
    with pytest.raises(ValueError):
        packet_page(path, query="udp.port ==")


def _tcp_segment(src, dst, sport, dport, seq, payload, flags=0x18):
    tcp = struct.pack("!HHIIHHHH", sport, dport, seq, 0, (5 << 12) | flags, 4096, 0, 0)
    ip = bytes.fromhex("4500") + struct.pack("!H", 20 + len(tcp) + len(payload))
    ip += bytes.fromhex("0000000040060000") + src + dst
    return bytes(12) + b"\x08\x00" + ip + tcp + payload


def _udp_datagram(src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    ip = bytes.fromhex("4500") + struct.pack("!H", 20 + len(udp) + len(payload))
    ip += bytes.fromhex("0000000040110000") + src + dst
    return bytes(12) + b"\x08\x00" + ip + udp + payload


def test_wireshark_style_display_filters(tmp_path):
    client = bytes([192, 0, 2, 1])
    server = bytes([198, 51, 100, 2])
    request = b"GET /a.txt HTTP/1.1\r\nHost: example.test\r\nUser-Agent: probe\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK"
    query = (struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
             + b"\x07example\x04test\x00" + struct.pack("!HH", 1, 1))
    frames = [
        _tcp_segment(client, server, 40000, 80, 1, b"", flags=0x02),
        _tcp_segment(client, server, 40000, 80, 2, request),
        _tcp_segment(server, client, 80, 40000, 1, response),
        _udp_datagram(client, bytes([8, 8, 8, 8]), 5000, 53, query),
    ]
    path = tmp_path / "mixed.pcap"
    path.write_bytes(capture(frames[0])[:24] + b"".join(capture(frame)[24:] for frame in frames))

    def numbers(expression):
        return [row["number"] for row in packet_page(path, limit=50, query=expression)["rows"]]

    assert numbers("http.request") == [2]
    assert numbers('http.request.method == "GET" && http.host contains "example"') == [2]
    assert numbers('http.response.code == 200 && http.content_type == "text/plain"') == [3]
    assert numbers('http.request.uri contains "/a.txt"') == [2]
    assert numbers("tcp.flags.syn == 1 && tcp.flags.ack == 0") == [1]
    assert numbers('dns.qry.name == "example.test"') == [4]
    assert numbers("dns.qry.type == 1") == [4]
    assert numbers("tcp.port == 80") == [1, 2, 3]
    assert numbers("ip.addr == 192.0.2.0/24") == [1, 2, 3, 4]
    assert numbers("frame.len > 0 && !udp") == [1, 2, 3]
    with pytest.raises(ValueError):
        packet_page(path, query='http.host matches "["')


def test_analysis_scans_beyond_preview_prefix(tmp_path):
    frame = bytes(14)
    single = capture(frame)
    path = tmp_path / "large.pcap"
    path.write_bytes(single[:24] + single[24:] * 2500)
    assert path.stat().st_size > 64 * 1024
    assert analyze_capture(path)["packets"] == 2500


def test_packet_detail_and_follow_http_stream(tmp_path):
    def tcp_frame(src, dst, sport, dport, seq, payload):
        tcp = struct.pack("!HHIIHHHH", sport, dport, seq, 0, 0x5018, 4096, 0, 0)
        ip = bytes.fromhex("4500") + struct.pack("!H", 20 + len(tcp) + len(payload))
        ip += bytes.fromhex("0000000040060000") + src + dst
        return bytes(12) + b"\x08\x00" + ip + tcp + payload

    client = bytes([192, 0, 2, 1])
    server = bytes([198, 51, 100, 2])
    request = b"GET /index.html HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"
    frames = [
        tcp_frame(client, server, 12345, 80, 100, request),
        tcp_frame(client, server, 12345, 80, 100, request),  # retransmission
        tcp_frame(server, client, 80, 12345, 500, response),
    ]
    first = capture(frames[0])
    path = tmp_path / "http.pcap"
    path.write_bytes(first[:24] + b"".join(capture(frame)[24:] for frame in frames))
    listed = packet_page(path)
    assert listed["rows"][0]["protocol"] == "HTTP"
    assert listed["rows"][0]["info"] == "GET /index.html HTTP/1.1"
    detail = packet_detail(path, 1)
    assert detail["has_tcp_stream"]
    assert detail["layers"][-1]["fields"]["Destination port"] == 80
    assert "GET /index.html" in detail["payload_text"]
    assert "47 45 54" in detail["hex_dump"]
    stream = follow_tcp_stream(path, 1)
    assert stream["directions"][0]["text"] == request.decode()
    assert stream["directions"][1]["text"] == response.decode()
    assert all(direction["http"] for direction in stream["directions"])
    with pytest.raises(ValueError):
        packet_detail(path, 4)


def test_packet_detail_and_stream_evidence_routes(tmp_path):
    ip = bytes.fromhex("450000280000000040060000c0000201c6336402")
    tcp = struct.pack("!HHIIHHHH", 12345, 80, 100, 0, 0x5010, 4096, 0, 0)
    data = capture(bytes(12) + b"\x08\x00" + ip + tcp)
    services, record = build_preview_services(tmp_path, {50012: data})
    stub_preview_extract(services, {50012: data})
    try:
        with TestClient(create_app(services.settings, services)) as client:
            base = f"/evidence/{record.evidence_id}/entries/{entry_id(services, BINARY_PATH)}/pcap"
            detail = client.get(base + "/packets/1")
            assert detail.status_code == 200
            assert detail.json()["layers"][-1]["name"] == "TCP"
            stream = client.get(base + "/streams/1")
            assert stream.status_code == 200
            assert stream.json()["directions"][0]["packets"] == 1
            assert client.get(base + "/streams/2").status_code == 400
    finally:
        services.cleanup()
