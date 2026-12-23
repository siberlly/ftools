from __future__ import annotations

import json
import struct

import pytest

from dfir_browser.core.pcap_dns import parse_message
from dfir_browser.core.pcap_inventory import build_inventory
from dfir_browser.core.pcap_service import PcapService
from dfir_browser.core.pcap_tls import parse_tls_stream
from pcap_helpers import (
    CLIENT, DNS_SERVER, SERVER, application_data, classic_capture, client_hello,
    dns_name, dns_query, dns_response, pcapng_capture, server_hello, tcp_frame,
    udp_frame,
)


def _write(tmp_path, frames, name="capture.pcap", *, pcapng=False):
    data = pcapng_capture(frames) if pcapng else classic_capture(frames)
    path = tmp_path / name
    path.write_bytes(data)
    return path


def test_inventory_hosts_flows_and_provenance(tmp_path):
    frames = [
        tcp_frame(seq=1, payload=b"GET / HTTP/1.1\r\nHost: example.test\r\n\r\n"),
        tcp_frame(SERVER, CLIENT, 80, 40000, 500,
                  b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"),
        udp_frame(payload=dns_query()),
    ]
    inventory = build_inventory(_write(tmp_path, frames))
    assert inventory["packet_count"] == 3
    hosts = {row["address"]: row for row in inventory["hosts"]}
    assert set(hosts) == {"192.0.2.10", "198.51.100.20", "8.8.8.8"}
    client = hosts["192.0.2.10"]
    assert client["packets"] == 3
    assert client["sent_packets"] == 2 and client["recv_packets"] == 1
    assert client["tcp_packets"] == 2 and client["udp_packets"] == 1
    # Packet provenance: first/last packet numbers are 1-based capture offsets.
    assert client["first_packet"] == 1 and client["last_packet"] == 3
    assert client["first_time"] is not None
    flow = inventory["sessions"][0]
    assert flow["a_ip"] == "192.0.2.10" and flow["b_ip"] == "198.51.100.20"
    assert flow["packets"] == 2 and flow["saw_syn"] is False
    assert not inventory["truncated"]


def test_tuple_reuse_splits_into_separate_sessions(tmp_path):
    frames = [
        tcp_frame(seq=1, payload=b"first", flags=0x18),
        tcp_frame(seq=6, payload=b"first-more", flags=0x18),
        # A fresh SYN (no ACK) on the same 4-tuple starts a new connection.
        tcp_frame(seq=1, payload=b"", flags=0x02),
        tcp_frame(seq=2, payload=b"second", flags=0x18),
    ]
    inventory = build_inventory(_write(tmp_path, frames))
    sessions = inventory["sessions"]
    assert len(sessions) == 2
    first, second = sessions
    assert first["packets"] == 2 and first["saw_syn"] is False
    assert second["packets"] == 2 and second["saw_syn"] is True
    assert first["session_id"] != second["session_id"]
    assert first["first_packet"] == 1 and second["first_packet"] == 3


def test_dns_query_and_answer_records(tmp_path):
    frames = [
        udp_frame(payload=dns_query("malware.test")),
        udp_frame(DNS_SERVER, CLIENT, 53, 5000,
                  dns_response("malware.test", address=bytes([203, 0, 113, 9]))),
    ]
    inventory = build_inventory(_write(tmp_path, frames))
    records = inventory["dns"]
    assert [record["direction"] for record in records] == ["query", "response"]
    assert records[0]["qname"] == "malware.test" and records[0]["response"] is False
    answer = json.loads(records[1]["answers"])
    assert answer[0]["data"] == "203.0.113.9" and answer[0]["type_name"] == "A"
    assert records[1]["complete"] and records[1]["rcode_name"] == "NOERROR"
    assert records[1]["packet"] == 2


def test_dns_over_tcp_length_prefixed(tmp_path):
    query = dns_query("tcp.test")
    framed = struct.pack("!H", len(query)) + query
    frames = [tcp_frame(sport=40001, dport=53, seq=1, payload=framed)]
    inventory = build_inventory(_write(tmp_path, frames))
    assert len(inventory["dns"]) == 1
    record = inventory["dns"][0]
    assert record["transport"] == "TCP" and record["qname"] == "tcp.test"


def test_dns_truncated_and_malformed_are_flagged():
    assert parse_message(b"\x00\x01") is None
    broken = dns_query()[:-2]
    parsed = parse_message(broken)
    assert parsed is not None
    assert parsed["malformed"] or parsed["warnings"]


def test_dns_compression_pointer_loop_is_rejected():
    header = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0)
    # A pointer that immediately points back to itself.
    looping = header + b"\xc0\x0c" + struct.pack("!HH", 1, 1)
    parsed = parse_message(looping)
    assert parsed is not None
    assert parsed["malformed"] is True
    assert not parsed["complete"]


def test_dns_oversized_question_count_is_bounded():
    header = struct.pack("!HHHHHH", 1, 0x0100, 500, 0, 0, 0)
    question = dns_name("a.test") + struct.pack("!HH", 1, 1)
    parsed = parse_message(header + question * 500)
    assert parsed is not None
    assert any("questions" in warning for warning in parsed["warnings"])
    assert len(parsed["questions"]) == 8


def test_inventory_handles_ipv6_hosts(tmp_path):
    src = bytes.fromhex("20010db8000000000000000000000001")
    dst = bytes.fromhex("20010db8000000000000000000000002")
    udp = struct.pack("!HHHH", 5000, 53, 8, 0)
    ip6 = b"\x60\x00\x00\x00" + struct.pack("!H", len(udp)) + b"\x11\x40" + src + dst
    frame = bytes(12) + b"\x86\xdd" + ip6 + udp
    inventory = build_inventory(_write(tmp_path, [frame], "v6.pcap"))
    addresses = {row["address"] for row in inventory["hosts"]}
    assert addresses == {"2001:db8::1", "2001:db8::2"}
    assert inventory["sessions"][0]["protocol"] == "UDP"


def test_inventory_never_contains_tls_application_payload(tmp_path):
    secret = b"SECRET-APPLICATION-DATA"
    frames = [
        tcp_frame(sport=40004, dport=443, seq=1, payload=client_hello("quiet.test"),
                  flags=0x02),
        tcp_frame(sport=40004, dport=443, seq=100,
                  payload=b"\x17\x03\x03" + struct.pack("!H", len(secret)) + secret),
    ]
    inventory = build_inventory(_write(tmp_path, frames))
    encoded = json.dumps(inventory)
    assert "SECRET-APPLICATION-DATA" not in encoded
    assert inventory["tls"][0]["encrypted"] is True


def test_tls_handshake_metadata_without_decryption(tmp_path):
    frames = [
        tcp_frame(sport=40002, dport=443, seq=1, payload=client_hello("secure.test"),
                  flags=0x02),
        tcp_frame(SERVER, CLIENT, 443, 40002, 1, server_hello(), flags=0x12),
        tcp_frame(SERVER, CLIENT, 443, 40002, 100, application_data(), flags=0x18),
    ]
    inventory = build_inventory(_write(tmp_path, frames))
    assert len(inventory["tls"]) == 1
    record = inventory["tls"][0]
    assert record["sni"] == "secure.test"
    assert record["tls_version"] == "TLS 1.2"
    assert record["cipher_suite"] == "TLS_AES_128_GCM_SHA256"
    assert record["encrypted"] is True
    # No application payload is ever surfaced.
    assert "encrypted" in record["note"].lower()
    session = inventory["sessions"][0]
    assert session["tls_sni"] == "secure.test"


def test_tls_parser_never_decrypts_application_data():
    result = parse_tls_stream(application_data(b"\x00" * 32))
    assert result["encrypted"] is True
    assert result["sni"] is None
    assert result["certificates"] == []


def test_tls_certificate_metadata_when_available():
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime as dt

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cert.test")])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1234)
        .not_valid_before(dt.datetime(2020, 1, 1))
        .not_valid_after(dt.datetime(2030, 1, 1))
        .sign(key, hashes.SHA256())
    )
    der = cert.public_bytes(serialization.Encoding.DER)
    from dfir_browser.core.pcap_tls import _parse_certificate

    meta = _parse_certificate(der)
    assert meta["subject"].endswith("CN=cert.test")
    assert meta["issuer"].endswith("CN=cert.test")
    assert meta["self_signed"] is True
    assert len(meta["sha256"]) == 64
    assert meta["not_after"].startswith("2030-01-01")


def test_pcapng_inventory_matches_classic(tmp_path):
    frames = [
        tcp_frame(seq=1, payload=b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        udp_frame(payload=dns_query("ng.test")),
    ]
    classic = build_inventory(_write(tmp_path, frames, "a.pcap"))
    ng = build_inventory(_write(tmp_path, frames, "a.pcapng", pcapng=True))
    assert ng["packet_count"] == classic["packet_count"] == 2
    assert [h["address"] for h in ng["hosts"]] == [h["address"] for h in classic["hosts"]]
    assert [d["qname"] for d in ng["dns"]] == [d["qname"] for d in classic["dns"]]


def test_service_persists_and_pages_inventory(tmp_path):
    frames = [
        tcp_frame(seq=1, payload=b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"),
        tcp_frame(seq=1, payload=b"", flags=0x02),
        tcp_frame(seq=2, payload=b"again"),
        udp_frame(payload=dns_query("a.test")),
        udp_frame(DNS_SERVER, CLIENT, 53, 5000, dns_response("a.test")),
    ]
    path = _write(tmp_path, frames)
    service = PcapService(tmp_path / "pcap.db")
    meta = service.inventory(path)
    assert meta["packet_count"] == 5
    assert meta["host_count"] == 3
    assert meta["session_count"] >= 3
    assert meta["dns_count"] == 2

    first = service.flows(path, page_size=2)
    assert first["total"] >= 3 and len(first["items"]) == 2
    assert first["has_more"] is True
    assert first["items"][0]["label"].count("→") == 1
    second = service.flows(path, page=2, page_size=2)
    assert second["page"] == 2

    hosts = service.hosts(path, query="192.0.2")
    assert hosts["total"] == 1
    dns = service.dns(path, qname="a.test", response=True)
    assert dns["total"] == 1
    assert dns["items"][0]["answers"][0]["data"] == "93.184.216.34"
    assert service.tls(path)["total"] == 0


def test_service_filters_and_validation(tmp_path):
    path = _write(tmp_path, [tcp_frame(seq=1, payload=b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")])
    service = PcapService(tmp_path / "pcap.db")
    assert service.flows(path, protocol="tcp")["total"] == 1
    with pytest.raises(ValueError):
        service.flows(path, protocol="sctp")
    with pytest.raises(ValueError):
        service.flows(path, address="not-an-ip")
    with pytest.raises(ValueError):
        service.hosts(path, page=0)
    with pytest.raises(ValueError):
        service.hosts(path, page_size=10_000)
    with pytest.raises(ValueError):
        service.dns(path, qname="x" * 300)


def test_service_reuses_inventory_without_rescan(tmp_path, monkeypatch):
    path = _write(tmp_path, [udp_frame(payload=dns_query())])
    service = PcapService(tmp_path / "pcap.db")
    assert service.hosts(path)["total"] >= 1
    monkeypatch.setattr(
        "dfir_browser.core.pcap_service.build_inventory",
        lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected rebuild")),
    )
    assert service.dns(path)["total"] == 1
    assert service.flows(path)["total"] == 1


def test_http_objects_are_session_isolated_and_carry_provenance(tmp_path):
    from dfir_browser.core.pcap_http import extract_http_objects

    request_one = b"GET /one.txt HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response_one = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nONE"
    request_two = b"GET /two.txt HTTP/1.1\r\nHost: example.test\r\n\r\n"
    response_two = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\n\r\nTWO"
    frames = [
        tcp_frame(sport=40000, dport=80, seq=1, payload=request_one),
        tcp_frame(SERVER, CLIENT, 80, 40000, 500, response_one),
        # Reused 4-tuple: a fresh SYN starts a second, isolated HTTP session.
        tcp_frame(sport=40000, dport=80, seq=1, payload=b"", flags=0x02),
        tcp_frame(sport=40000, dport=80, seq=2, payload=request_two),
        tcp_frame(SERVER, CLIENT, 80, 40000, 900, response_two),
    ]
    result = extract_http_objects(_write(tmp_path, frames, "http.pcap"))
    objects = result["objects"]
    assert [obj["url"] for obj in objects] == [
        "http://example.test/one.txt", "http://example.test/two.txt"]
    bodies = {obj["name"]: obj["body"] for obj in objects}
    assert bodies == {"one.txt": b"ONE", "two.txt": b"TWO"}
    # Provenance: each object points back to its own session and packet range.
    assert objects[0]["session_id"] != objects[1]["session_id"]
    assert objects[0]["session_first_packet"] == 1
    assert objects[1]["session_first_packet"] == 3
    assert objects[0]["request_line"].startswith("GET /one.txt")
