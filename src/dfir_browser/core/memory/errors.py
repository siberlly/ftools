from __future__ import annotations

from ..errors import DFIRError


class MemoryForensicsError(DFIRError):
    """Base error for the optional memory forensics subsystem."""

    default_code = "memory_error"


class MemoryEvidenceError(MemoryForensicsError):
    default_code = "memory_evidence_error"


class MemoryEngineError(MemoryForensicsError):
    default_code = "memory_engine_unavailable"


class MemoryValidationError(MemoryForensicsError):
    default_code = "memory_validation_error"


class MemoryJobNotFound(MemoryForensicsError):
    default_code = "memory_job_not_found"


class MemoryProcessNotFound(MemoryForensicsError):
    default_code = "memory_process_not_found"


class MemoryParserError(MemoryForensicsError):
    default_code = "memory_parser_error"
