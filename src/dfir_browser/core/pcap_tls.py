"""Bounded, read-only TLS handshake metadata extraction.

Only cleartext handshake records are inspected. Records are never decrypted,
session keys are never derived, and application data is never read beyond its
content type. Certificate bytes are parsed defensively and are never returned;
only subject/issuer/validity/SAN/fingerprint metadata is exposed.
"""

from __future__ import annotations

import hashlib
import struct

MAX_RECORD = 18432
MAX_HANDSHAKE = 256 * 1024
MAX_CERTIFICATES = 8
MAX_CERT_BYTES = 128 * 1024
MAX_EXTENSION_BYTES = 64 * 1024
MAX_SAN_ENTRIES = 64

VERSION_NAMES = {
    0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
    0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}

CIPHER_SUITES = {
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x003C: "TLS_RSA_WITH_AES_128_CBC_SHA256",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
}

CONTENT_TYPES = {
    20: "change_cipher_spec", 21: "alert", 22: "handshake",
    23: "application_data", 24: "heartbeat",
}

HANDSHAKE_NAMES = {
    1: "client_hello", 2: "server_hello", 11: "certificate",
    12: "server_key_exchange", 13: "certificate_request",
    14: "server_hello_done", 16: "client_key_exchange",
    20: "finished", 24: "key_update",
}


class TlsFormatError(ValueError):
    """Structurally invalid TLS data."""


def version_name(code: int) -> str:
    return VERSION_NAMES.get(code, f"0x{code:04x}")


def cipher_name(code: int) -> str:
    return CIPHER_SUITES.get(code, f"0x{code:04x}")


def is_tls_hello(data: bytes) -> bool:
    """True when the buffer begins with a TLS handshake record header."""
    return (len(data) >= 6 and data[0] == 0x16
            and 0x03 <= data[1] <= 0x03 and data[2] <= 0x04
            and 0 < struct.unpack_from("!H", data, 3)[0] <= MAX_RECORD)


def _records(data: bytes):
    """Yield (content_type, version, fragment) for complete TLS records."""
    pos = 0
    while pos + 5 <= len(data):
        content_type = data[pos]
        version = struct.unpack_from("!H", data, pos + 1)[0]
        length = struct.unpack_from("!H", data, pos + 3)[0]
        if version >> 8 != 0x03 or length == 0 or length > MAX_RECORD:
            return
        if pos + 5 + length > len(data):
            return
        yield content_type, version, data[pos + 5:pos + 5 + length]
        pos += 5 + length


def _handshake_messages(buffer: bytes):
    pos = 0
    while pos + 4 <= len(buffer):
        msg_type = buffer[pos]
        length = int.from_bytes(buffer[pos + 1:pos + 4], "big")
        pos += 4
        if length > MAX_HANDSHAKE or pos + length > len(buffer):
            return
        yield msg_type, buffer[pos:pos + length]
        pos += length


def _extensions(data: bytes) -> list[tuple[int, bytes]]:
    result: list[tuple[int, bytes]] = []
    pos = 0
    while pos + 4 <= len(data):
        ext_type, length = struct.unpack_from("!HH", data, pos)
        pos += 4
        if length > MAX_EXTENSION_BYTES or pos + length > len(data):
            break
        result.append((ext_type, data[pos:pos + length]))
        pos += length
    return result


def _parse_server_name(ext: bytes) -> str | None:
    if len(ext) < 2:
        return None
    total = struct.unpack_from("!H", ext, 0)[0]
    pos = 2
    end = min(len(ext), 2 + total)
    while pos + 3 <= end:
        name_type = ext[pos]
        length = struct.unpack_from("!H", ext, pos + 1)[0]
        pos += 3
        if pos + length > end:
            break
        if name_type == 0:
            return ext[pos:pos + length].decode("latin-1", "replace")[:255]
        pos += length
    return None


def _parse_alpn(ext: bytes) -> list[str]:
    protocols: list[str] = []
    if len(ext) < 2:
        return protocols
    total = struct.unpack_from("!H", ext, 0)[0]
    pos = 2
    end = min(len(ext), 2 + total)
    while pos < end and len(protocols) < 16:
        length = ext[pos]
        pos += 1
        if length == 0 or pos + length > end:
            break
        protocols.append(ext[pos:pos + length].decode("latin-1", "replace")[:64])
        pos += length
    return protocols


def _parse_client_hello(body: bytes) -> dict:
    result: dict = {"sni": None, "alpn": [], "supported_versions": [],
                    "warnings": []}
    pos = 2 + 32  # legacy_version + random
    if len(body) < pos + 1:
        result["warnings"].append("truncated ClientHello")
        return result
    session_length = body[pos]
    pos += 1 + session_length
    if pos + 2 > len(body):
        return result
    cipher_length = struct.unpack_from("!H", body, pos)[0]
    pos += 2 + cipher_length
    if pos >= len(body):
        return result
    compression_length = body[pos]
    pos += 1 + compression_length
    if pos + 2 > len(body):
        return result
    ext_length = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    extensions = _extensions(body[pos:pos + ext_length])
    for ext_type, ext in extensions:
        if ext_type == 0x0000:
            result["sni"] = _parse_server_name(ext)
        elif ext_type == 0x0010:
            result["alpn"] = _parse_alpn(ext)
        elif ext_type == 0x002B and len(ext) >= 1:
            size = ext[0]
            for offset in range(1, min(len(ext), 1 + size), 2):
                if offset + 2 > len(ext):
                    break
                result["supported_versions"].append(
                    version_name(struct.unpack_from("!H", ext, offset)[0]))
    return result


def _parse_server_hello(body: bytes) -> dict:
    result: dict = {"version": None, "cipher_suite": None, "alpn": []}
    if len(body) < 2 + 32 + 1:
        return result
    result["version"] = version_name(struct.unpack_from("!H", body, 0)[0])
    pos = 2 + 32
    session_length = body[pos]
    pos += 1 + session_length
    if pos + 3 > len(body):
        return result
    result["cipher_suite"] = cipher_name(struct.unpack_from("!H", body, pos)[0])
    pos += 3  # cipher suite + compression method
    if pos + 2 > len(body):
        return result
    ext_length = struct.unpack_from("!H", body, pos)[0]
    pos += 2
    for ext_type, ext in _extensions(body[pos:pos + ext_length]):
        if ext_type == 0x002B and len(ext) >= 2:
            result["version"] = version_name(struct.unpack_from("!H", ext, 0)[0])
        elif ext_type == 0x0010:
            result["alpn"] = _parse_alpn(ext)
    return result


def _certificate_entries(body: bytes) -> list[bytes]:
    """Extract DER certificate blobs from a TLS 1.2/1.3 Certificate message."""
    entries: list[bytes] = []
    if len(body) < 3:
        return entries
    total = int.from_bytes(body[0:3], "big")
    pos = 3
    end = min(len(body), 3 + total)
    while pos + 3 <= end and len(entries) < MAX_CERTIFICATES:
        size = int.from_bytes(body[pos:pos + 3], "big")
        pos += 3
        if size == 0 or size > MAX_CERT_BYTES or pos + size > end:
            break
        entries.append(body[pos:pos + size])
        pos += size
        # TLS 1.3 adds a per-certificate extensions block after the DER blob.
        if pos + 2 <= end:
            ext_len = struct.unpack_from("!H", body, pos)[0]
            if ext_len <= end - (pos + 2):
                pos += 2 + ext_len
    return entries


def _parse_certificate(der: bytes) -> dict | None:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric import (
            dsa, ec, ed25519, ed448, rsa,
        )
        from cryptography.hazmat.primitives import hashes
        from cryptography.x509.oid import ExtensionOID
    except Exception:  # noqa: BLE001 - optional dependency at runtime
        return None
    try:
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001 - malformed certificate is evidence data
        return {"parse_error": "certificate could not be parsed",
                "sha256": hashlib.sha256(der).hexdigest(), "size": len(der)}
    try:
        subject = cert.subject.rfc4514_string()
    except Exception:  # noqa: BLE001
        subject = ""
    try:
        issuer = cert.issuer.rfc4514_string()
    except Exception:  # noqa: BLE001
        issuer = ""
    sans: list[str] = []
    try:
        extension = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        for name in extension.get_values_for_type(x509.DNSName)[:MAX_SAN_ENTRIES]:
            sans.append(str(name)[:255])
        for address in extension.get_values_for_type(
            x509.IPAddress
        )[:MAX_SAN_ENTRIES]:
            sans.append(str(address))
    except Exception:  # noqa: BLE001 - SAN is optional
        pass
    key = cert.public_key()
    key_type, key_bits = "unknown", None
    if isinstance(key, rsa.RSAPublicKey):
        key_type, key_bits = "RSA", key.key_size
    elif isinstance(key, ec.EllipticCurvePublicKey):
        key_type, key_bits = "EC", key.key_size
    elif isinstance(key, dsa.DSAPublicKey):
        key_type, key_bits = "DSA", key.key_size
    elif isinstance(key, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        key_type = "Ed25519" if isinstance(key, ed25519.Ed25519PublicKey) else "Ed448"
    try:
        not_before = cert.not_valid_before_utc.isoformat()  # type: ignore[attr-defined]
        not_after = cert.not_valid_after_utc.isoformat()  # type: ignore[attr-defined]
    except AttributeError:  # older cryptography
        not_before = cert.not_valid_before.isoformat()
        not_after = cert.not_valid_after.isoformat()
    except Exception:  # noqa: BLE001
        not_before = not_after = None
    try:
        signature_algorithm = cert.signature_algorithm_oid.dotted_string
    except Exception:  # noqa: BLE001
        signature_algorithm = None
    return {
        "subject": subject,
        "issuer": issuer,
        "serial": format(cert.serial_number, "x"),
        "not_before": not_before,
        "not_after": not_after,
        "sans": sans,
        "public_key_type": key_type,
        "public_key_bits": key_bits,
        "signature_algorithm_oid": signature_algorithm,
        "sha256": hashlib.sha256(der).hexdigest(),
        "size": len(der),
        "self_signed": subject == issuer and bool(subject),
    }


def parse_tls_stream(data: bytes) -> dict:
    """Inspect TLS handshake records in one reassembled stream direction.

    ``data`` is the reassembled payload from a single direction. Parsing stops
    at the first encrypted application-data record; nothing is decrypted.
    """
    result: dict = {
        "tls_version": None,
        "sni": None,
        "alpn": [],
        "client_hello": False,
        "server_hello": False,
        "client_hello_seen": False,
        "server_hello_seen": False,
        "certificates": [],
        "certificate_count": 0,
        "encrypted": False,
        "complete": False,
        "warnings": [],
        "handshake_types": [],
    }
    handshake_buffer = bytearray()
    consumed = 0
    for content_type, version, fragment in _records(data):
        consumed += 5 + len(fragment)
        if content_type == 23:
            result["encrypted"] = True
            break
        if content_type != 22:
            continue
        if len(handshake_buffer) + len(fragment) > MAX_HANDSHAKE:
            result["warnings"].append("handshake data exceeds the analysis limit")
            break
        handshake_buffer.extend(fragment)
        for msg_type, body in _handshake_messages(bytes(handshake_buffer)):
            result["handshake_types"].append(HANDSHAKE_NAMES.get(msg_type, str(msg_type)))
            if msg_type == 1:
                parsed = _parse_client_hello(body)
                result["client_hello"] = True
                result["client_hello_seen"] = True
                result["sni"] = result["sni"] or parsed.get("sni")
                if parsed.get("alpn"):
                    result["alpn"] = parsed["alpn"]
                if parsed.get("supported_versions"):
                    result["tls_version"] = parsed["supported_versions"][-1]
                result["warnings"].extend(parsed.get("warnings", []))
            elif msg_type == 2:
                parsed = _parse_server_hello(body)
                result["server_hello"] = True
                result["server_hello_seen"] = True
                if parsed.get("version"):
                    result["tls_version"] = parsed["version"]
                if parsed.get("alpn"):
                    result["alpn"] = parsed["alpn"]
                result["cipher_suite"] = parsed.get("cipher_suite")
            elif msg_type == 11:
                for der in _certificate_entries(body):
                    meta = _parse_certificate(der)
                    if meta is None:
                        result["warnings"].append(
                            "certificate parser unavailable; metadata omitted"
                        )
                        continue
                    if len(result["certificates"]) >= MAX_CERTIFICATES:
                        result["warnings"].append("certificate list is truncated")
                        break
                    result["certificates"].append(meta)
        handshake_buffer.clear()
        if result["encrypted"]:
            break
    result["certificate_count"] = len(result["certificates"])
    if not result["client_hello_seen"] and not result["server_hello_seen"]:
        if not result["encrypted"]:
            result["warnings"].append("no cleartext TLS handshake found")
    result["complete"] = bool(
        (result["client_hello_seen"] or result["server_hello_seen"])
        and not result["encrypted"]
        and not result["warnings"]
    )
    if result["encrypted"]:
        result["note"] = (
            "TLS application data is encrypted and was not decrypted; only "
            "cleartext handshake metadata is reported."
        )
    return result
