from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from ..models import TRUST_LABEL, utc_now_iso

MEMORY_SCHEMA_VERSION = 1
MEMORY_PARSER_VERSION = "memory-forensics-v1"
VERIFIED_VOLATILITY_VERSION = "2.28.2"
SUPPORTED_VOLATILITY_VERSIONS = ("2.28.2",)

MEMORY_EXTENSIONS = {".raw", ".mem", ".dmp", ".vmem", ".img", ".lime", ".elf"}

ENGINE_UNAVAILABLE = "engine_unavailable"
UNSUPPORTED_IMAGE = "unsupported_image"
MISSING_SYMBOLS = "missing_symbols"
INVALID_IMAGE = "invalid_image"
PLUGIN_UNAVAILABLE = "plugin_unavailable"
PLUGIN_FAILED = "plugin_failed"
TIMEOUT = "timeout"
CANCELLED = "cancelled"
PARTIAL = "partial"
COMPLETED = "completed"
QUEUED = "queued"
RUNNING = "running"
SKIPPED = "skipped"
FAILED = "failed"
INTERRUPTED = "interrupted"

FAILURE_STATUSES = {
    ENGINE_UNAVAILABLE,
    UNSUPPORTED_IMAGE,
    MISSING_SYMBOLS,
    INVALID_IMAGE,
    PLUGIN_UNAVAILABLE,
    PLUGIN_FAILED,
    TIMEOUT,
}

# Result completeness is tracked independently from execution status.
COMPLETENESS_COMPLETE = "complete"
COMPLETENESS_NO_RECORDS = "no_records_returned"
COMPLETENESS_UNKNOWN = "unknown"
COMPLETENESS_PARTIAL = "partial_data"
COMPLETENESS_FAILED = "failed"
COMPLETENESS_UNSUPPORTED = "unsupported_process_or_architecture"
COMPLETENESS_REQUIREMENT_UNMET = "plugin_requirement_unmet"
COMPLETENESS_UNREADABLE = "unreadable_memory"
COMPLETENESS_MISSING_SYMBOLS = "missing_symbols"
COMPLETENESS_PARSER_FAILURE = "parser_failure"
COMPLETENESS_TRUNCATED = "truncated"

EMPTY_RESULT_CAUSES = (
    COMPLETENESS_NO_RECORDS,
    COMPLETENESS_UNSUPPORTED,
    COMPLETENESS_REQUIREMENT_UNMET,
    COMPLETENESS_UNREADABLE,
    COMPLETENESS_MISSING_SYMBOLS,
    COMPLETENESS_PARTIAL,
    COMPLETENESS_PARSER_FAILURE,
    COMPLETENESS_UNKNOWN,
)

COMPLETENESS_VALUES = (
    COMPLETENESS_COMPLETE,
    COMPLETENESS_NO_RECORDS,
    COMPLETENESS_UNKNOWN,
    COMPLETENESS_PARTIAL,
    COMPLETENESS_FAILED,
    COMPLETENESS_UNSUPPORTED,
    COMPLETENESS_REQUIREMENT_UNMET,
    COMPLETENESS_UNREADABLE,
    COMPLETENESS_MISSING_SYMBOLS,
    COMPLETENESS_PARSER_FAILURE,
    COMPLETENESS_TRUNCATED,
)
FATAL_STATUSES = {
    ENGINE_UNAVAILABLE,
    UNSUPPORTED_IMAGE,
    MISSING_SYMBOLS,
    INVALID_IMAGE,
    PLUGIN_UNAVAILABLE,
    TIMEOUT,
    CANCELLED,
}

JOB_STATUSES = {
    QUEUED,
    RUNNING,
    COMPLETED,
    PARTIAL,
    FAILED,
    CANCELLED,
    TIMEOUT,
    ENGINE_UNAVAILABLE,
    UNSUPPORTED_IMAGE,
    MISSING_SYMBOLS,
    INVALID_IMAGE,
    PLUGIN_UNAVAILABLE,
    PLUGIN_FAILED,
}

ACTIVE_JOB_STATUSES = ("queued", "running")


def _now() -> str:
    return utc_now_iso()


@dataclass(slots=True)
class MemoryImageInfo:
    path: str
    extension: str
    format: str
    format_label: str
    magic_hex: str
    os_hint: str | None
    confidence: str
    supported: bool
    requires_explicit_kind: bool
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"trust": TRUST_LABEL, **asdict(self)}


@dataclass(slots=True)
class MemoryParameter:
    name: str
    value_type: str
    description: str
    required: bool = False
    default: Any = None
    minimum: int | None = None
    maximum: int | None = None
    max_items: int | None = None

    def to_schema(self) -> dict[str, Any]:
        data: dict[str, Any] = {
            "name": self.name,
            "type": self.value_type,
            "description": self.description,
            "required": self.required,
            "default": self.default,
        }
        if self.minimum is not None:
            data["minimum"] = self.minimum
        if self.maximum is not None:
            data["maximum"] = self.maximum
        if self.max_items is not None:
            data["max_items"] = self.max_items
        return data


@dataclass(slots=True)
class MemoryPluginSpec:
    plugin_id: str
    plugin_name: str
    display_name: str
    description: str
    supported_os: tuple[str, ...]
    category: str
    priority: int
    parameters: tuple[MemoryParameter, ...] = ()
    timeout: float | None = None
    output_schema: dict[str, Any] = field(default_factory=dict)
    verified: bool = True
    linux_verified: bool = False

    def to_dict(
        self,
        *,
        engine_available: bool,
        installed_plugins: set[str] | None,
        version_supported: bool,
    ) -> dict[str, Any]:
        available = bool(
            engine_available
            and self.plugin_name in (installed_plugins or set())
        )
        reasons: list[str] = []
        if not engine_available:
            reasons.append("Volatility 3 engine is unavailable")
        elif installed_plugins is not None and self.plugin_name not in installed_plugins:
            reasons.append(f"plugin {self.plugin_name} is not installed")
        if not version_supported and engine_available:
            reasons.append(
                f"engine version is not in the verified set {list(SUPPORTED_VOLATILITY_VERSIONS)}"
            )
        return {
            "plugin_id": self.plugin_id,
            "plugin_name": self.plugin_name,
            "display_name": self.display_name,
            "description": self.description,
            "supported_os": list(self.supported_os),
            "category": self.category,
            "priority": self.priority,
            "parameters": [p.to_schema() for p in self.parameters],
            "timeout_seconds": self.timeout,
            "output_schema": self.output_schema,
            "available": available,
            "execution_allowed": bool(
                available and (self.linux_verified or "linux" not in self.supported_os)
            ),
            "available_reasons": reasons,
            "verified": self.verified,
            "linux_verified": self.linux_verified,
        }


@dataclass(slots=True)
class MemoryEngineInfo:
    available: bool
    version: str | None
    version_supported: bool
    command: list[str]
    error: str | None
    installed_plugins: list[str]
    checked_at: str
    resolved_executable: str | None = None
    resolution_source: str | None = None
    candidate_paths: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class MemoryJob:
    job_id: str
    evidence_id: str
    status: str
    phase: str
    plugins: list[str]
    params: dict[str, Any]
    source_sha256: str | None
    volatility_version: str | None
    symbol_identity: str | None
    job_cache_key: str | None
    progress_percent: float = 0.0
    progress_mode: str = "determinate"
    stage: str | None = None
    last_activity_at: str | None = None
    current_pid: int | None = None
    resource_usage: dict[str, Any] = field(default_factory=dict)
    total_plugins: int = 0
    completed_plugins: int = 0
    failed_plugins: int = 0
    current_plugin: str | None = None
    cancel_requested: bool = False
    error_code: str | None = None
    error_message: str | None = None
    warnings: list[str] = field(default_factory=list)
    created_at: str = ""
    started_at: str | None = None
    completed_at: str | None = None
    execution_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["trust"] = TRUST_LABEL
        return data


@dataclass(slots=True)
class MemoryExecution:
    execution_id: str
    job_id: str
    evidence_id: str
    plugin_id: str
    plugin_name: str
    status: str
    phase: str
    params: dict[str, Any] = field(default_factory=dict)
    cache_key: str | None = None
    command: dict[str, Any] = field(default_factory=dict)
    exit_code: int | None = None
    duration_ms: float | None = None
    rows_seen: int = 0
    rows_stored: int = 0
    truncated: bool = False
    warnings: list[str] = field(default_factory=list)
    completeness: str = COMPLETENESS_UNKNOWN
    completeness_cause: str | None = None
    result_diagnostics: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
    stdout_excerpt: str | None = None
    stderr_excerpt: str | None = None
    volatility_version: str | None = None
    symbol_identity: str | None = None
    started_at: str | None = None
    completed_at: str | None = None
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["trust"] = TRUST_LABEL
        return data


@dataclass(slots=True)
class ParsedRecord:
    record_type: str
    record_index: int
    fields: dict[str, Any]
    pid: int | None = None
    ppid: int | None = None
    process_key: str | None = None
    process_name: str | None = None
    image_name: str | None = None
    offset: str | None = None
    name: str | None = None
    tree_depth: int = 0
    parent_pid: int | None = None
    parent_offset: str | None = None
    parent_process_key: str | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    search_text: str = ""

    def data_json(self) -> dict[str, Any]:
        return {
            "record_type": self.record_type,
            "pid": self.pid,
            "ppid": self.ppid,
            "process_key": self.process_key,
            "image_name": self.image_name,
            "offset": self.offset,
            "name": self.name,
            **self.fields,
        }


def canonical_process_key(pid: Any, offset: Any) -> str | None:
    try:
        pid_int = int(pid) if pid is not None else None
    except (TypeError, ValueError):
        pid_int = None
    if pid_int is None:
        return None
    off = str(offset) if offset not in (None, "") else "unknown"
    return f"pid:{pid_int}:offset:{off}"
