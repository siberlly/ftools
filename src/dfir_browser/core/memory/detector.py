"""Memory image header detection and evidence-kind classification.

Detection never relies on the file extension alone.  Extension is only used to
decide whether a file is *ambiguous* and therefore needs an explicit memory
evidence selection.  Raw memory images have no mandatory header; the caller
must explicitly choose the memory evidence kind for those files.
"""
from __future__ import annotations

import struct
from pathlib import Path

from .models import MEMORY_EXTENSIONS, MemoryImageInfo

# Verified against Volatility 3 Framework 2.28.2 layer implementations:
# windows crash layers (crash.py), ELF64 layer (elf.py), LiME (lime.py),
# VMware snapshot metadata (vmware.py).
_CRASH_PAGE = b"PAGE"
_CRASH_DUMP32 = b"DUMP"
_CRASH_DUMP64 = b"DU64"
_MDMP = b"MDMP"
_LIME_MAGIC = struct.pack("<I", 0x4C694D45)  # b"EMiL"
_ELF_MAGIC = b"\x7fELF"
_VMWARE_MAGICS = {
    b"\xd0\xbe\xd2\xbe",
    b"\xd1\xba\xd1\xba",
    b"\xd2\xbe\xd2\xbe",
    b"\xd3\xbe\xd3\xbe",
}
_PCAP_MAGICS = {
    b"\xd4\xc3\xb2\xa1",
    b"\xa1\xb2\xc3\xd4",
    b"\x4d\x3c\xb2\xa1",
    b"\xa1\xb2\x3c\x4d",
    b"\x0a\x0d\x0d\x0a",
}
_E01_MAGIC = b"EVF\x09\x0d\x0a\xff\x00"

SUPPORTED_MEMORY_FORMATS = {
    "windows_crash_dump": "Windows complete crash dump (PAGEDUMP/PAGEDU64)",
    "lime": "LiME container (EMiL)",
    "elf_core": "ELF64 core dump",
    "vmware_vmem": "VMware memory snapshot metadata",
    "raw_memory": "Raw physical memory (no signature)",
}


def read_header(path: Path, limit: int = 64) -> bytes:
    try:
        with path.open("rb") as handle:
            return handle.read(limit)
    except OSError:
        return b""


def classify_medium(header: bytes, extension: str) -> str:
    """Classify the broad evidence medium from magic first, extension second."""
    if header.startswith(_E01_MAGIC) or extension == ".ad1":
        return "disk_image"
    if header[:4] in _PCAP_MAGICS or extension in {".pcap", ".pcapng", ".cap"}:
        return "network_capture"
    if (
        _is_crash(header)
        or header.startswith(_LIME_MAGIC)
        or header.startswith(_ELF_MAGIC)
        or header[:4] in _VMWARE_MAGICS
        or header.startswith(_MDMP)
    ):
        return "memory_dump"
    if extension in {".e01"}:
        return "disk_image"
    return "unknown"


def _is_crash(header: bytes) -> bool:
    return (
        len(header) >= 8
        and header[:4] == _CRASH_PAGE
        and header[4:8] in {_CRASH_DUMP32, _CRASH_DUMP64}
    )


def inspect_memory_image(
    path: Path | str, *, explicit_kind: bool = False
) -> MemoryImageInfo:
    path = Path(path)
    extension = path.suffix.lower()
    header = read_header(path)
    magic_hex = header[:16].hex()
    warnings: list[str] = []
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    if size < 64:
        warnings.append(
            "file is extremely small for a memory image (less than 64 bytes); "
            "analysis will likely classify it as an invalid image"
        )
    if extension not in MEMORY_EXTENSIONS:
        warnings.append(
            f"extension {extension or '(none)'} is not a known memory dump extension; "
            "explicit memory kind was requested"
        )

    if _is_crash(header):
        kind = "64-bit" if header[4:8] == _CRASH_DUMP64 else "32-bit"
        return MemoryImageInfo(
            path=str(path),
            extension=extension,
            format="windows_crash_dump",
            format_label=f"Windows complete crash dump ({kind})",
            magic_hex=magic_hex,
            os_hint="windows",
            confidence="verified_magic",
            supported=True,
            requires_explicit_kind=False,
            warnings=warnings,
        )
    if header.startswith(_MDMP):
        warnings.append(
            "Windows minidump (MDMP) is not supported by Volatility 3 Windows crash "
            "dump layers; only complete memory dumps (PAGE/DUMP, PAGE/DU64) are supported"
        )
        return MemoryImageInfo(
            path=str(path),
            extension=extension,
            format="windows_minidump",
            format_label="Windows minidump (MDMP) — unsupported",
            magic_hex=magic_hex,
            os_hint="windows",
            confidence="verified_magic",
            supported=False,
            requires_explicit_kind=False,
            warnings=warnings,
        )
    if header.startswith(_LIME_MAGIC):
        return MemoryImageInfo(
            path=str(path),
            extension=extension,
            format="lime",
            format_label=SUPPORTED_MEMORY_FORMATS["lime"],
            magic_hex=magic_hex,
            os_hint="linux",
            confidence="verified_magic",
            supported=True,
            requires_explicit_kind=False,
            warnings=warnings,
        )
    if header.startswith(_ELF_MAGIC):
        if len(header) >= 5 and header[4] == 2:
            return MemoryImageInfo(
                path=str(path),
                extension=extension,
                format="elf_core",
                format_label=SUPPORTED_MEMORY_FORMATS["elf_core"],
                magic_hex=magic_hex,
                os_hint="linux",
                confidence="verified_magic",
                supported=True,
                requires_explicit_kind=False,
                warnings=warnings,
            )
        warnings.append(
            "32-bit ELF core is not handled by Volatility 3 Elf64Layer; "
            "only ELF64 core images are marked supported"
        )
        return MemoryImageInfo(
            path=str(path),
            extension=extension,
            format="elf32_core",
            format_label="ELF32 core dump — unsupported",
            magic_hex=magic_hex,
            os_hint="linux",
            confidence="verified_magic",
            supported=False,
            requires_explicit_kind=False,
            warnings=warnings,
        )
    if len(header) >= 4 and header[:4] in _VMWARE_MAGICS:
        return MemoryImageInfo(
            path=str(path),
            extension=extension,
            format="vmware_vmem",
            format_label=SUPPORTED_MEMORY_FORMATS["vmware_vmem"],
            magic_hex=magic_hex,
            os_hint=None,
            confidence="verified_magic",
            supported=True,
            requires_explicit_kind=False,
            warnings=warnings,
        )

    if explicit_kind:
        if title := _raw_warning(extension):
            warnings.append(title)
        return MemoryImageInfo(
            path=str(path),
            extension=extension,
            format="raw_memory",
            format_label=SUPPORTED_MEMORY_FORMATS["raw_memory"],
            magic_hex=magic_hex,
            os_hint=None,
            confidence="unverified_raw",
            supported=True,
            requires_explicit_kind=False,
            warnings=warnings,
        )
    return MemoryImageInfo(
        path=str(path),
        extension=extension,
        format="unknown",
        format_label="Unrecognized memory header",
        magic_hex=magic_hex,
        os_hint=None,
        confidence="unrecognized",
        supported=False,
        requires_explicit_kind=True,
        warnings=warnings
        + [
            "no recognized memory image signature; if this is a raw memory dump, "
            "select evidence kind 'memory' explicitly"
        ],
    )


def _raw_warning(extension: str) -> str | None:
    if extension in {".raw", ".img", ".mem"}:
        return (
            "raw memory has no mandatory signature; format was accepted because "
            "the memory evidence kind was selected explicitly; Volatility must "
            "validate the image during analysis"
        )
    if extension:
        return (
            f"unrecognized memory header for extension {extension}; treated as a "
            "raw memory candidate selected explicitly; analysis will validate it"
        )
    return None
