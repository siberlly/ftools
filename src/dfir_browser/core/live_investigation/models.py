"""Typed models and constants for the Live AI Investigation Workspace."""
from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

SCHEMA_VERSION = "live-investigation-1.0"

SESSION_STATUSES = (
    "created",
    "running",
    "paused",
    "completed",
    "failed",
    "cancelled",
    "interrupted",
)
ACTIVE_SESSION_STATUSES = ("created", "running", "paused")
TERMINAL_SESSION_STATUSES = ("completed", "failed", "cancelled", "interrupted")

EVENT_TYPES = (
    "session.started",
    "session.updated",
    "session.completed",
    "session.failed",
    "tool.started",
    "tool.completed",
    "tool.failed",
    "job.progress",
    "job.completed",
    "artifact.discovered",
    "finding.created",
    "finding.updated",
    "workspace.view_changed",
    "workspace.content_published",
    "investigation.summary",
    "investigation.warning",
)

JOB_STATUSES = (
    "queued",
    "running",
    "completed",
    "partial",
    "failed",
    "cancelled",
    "interrupted",
)
TERMINAL_JOB_STATUSES = ("completed", "partial", "failed", "cancelled", "interrupted")

PRESENTATION_TYPES = (
    "summary_cards",
    "table",
    "timeline",
    "graph",
    "process_tree",
    "chart",
    "key_value",
    "file_preview",
    "findings_list",
    "report",
    "artifact",
    "update",
)

PRESENTATION_MODES = ("panel", "full", "sidebar")
SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low", "unknown")
REQUEST_ACTIONS = (
    "analyze_file",
    "investigate_process",
    "trace_ip",
    "trace_domain",
    "correlate_event",
    "search_related",
    "review_finding",
    "custom",
)
REQUEST_STATUSES = (
    "pending",
    "acknowledged",
    "processing",
    "in_progress",
    "completed",
    "rejected",
    "cancelled",
    "failed",
)
REQUEST_WAITING_STATUSES = ("pending", "acknowledged", "processing", "in_progress")
REQUEST_TERMINAL_STATUSES = ("completed", "rejected", "cancelled", "failed")
REQUEST_STATUS_LABELS = {
    "pending": "waiting_for_agent",
    "acknowledged": "agent_acknowledged",
    "processing": "processing",
    "in_progress": "processing",
    "completed": "completed",
    "rejected": "rejected",
    "cancelled": "cancelled",
    "failed": "failed",
}
NOTE_KINDS = ("note", "bookmark")
VIEW_MODES = ("follow", "manual", "presentation")

ARTIFACT_KINDS = (
    "evidence",
    "filesystem_entry",
    "case_file",
    "memory_process",
    "memory_connection",
    "memory_finding",
    "memory_record",
    "evtx_event",
    "registry_key",
    "registry_value",
    "amcache_record",
    "shellbag_node",
    "browser_visit",
    "browser_download",
    "browser_cache",
    "triage_job",
    "pcap_session",
    "pcap_packet",
    "pcap_dns",
    "pcap_tls",
    "pcap_http_object",
    "recycle_bin",
    "timeline_event",
    "finding",
    "unknown",
)


class ArtifactRef(BaseModel):
    """Reference to original evidence. For text citations set filters.line_number
    to the physical 1-based source line; optionally filters.query for log search.
    """

    model_config = ConfigDict(extra="forbid")

    kind: str = "evidence"
    evidence_id: str | None = None
    case_id: str | None = None
    record_id: str | int | None = None
    item_id: str | None = None
    entry_id: int | None = None
    inode: int | None = None
    process_key: str | None = None
    pid: int | None = None
    log_id: str | None = None
    record_number: int | None = None
    hive_id: str | None = None
    key_id: int | None = None
    node_id: int | None = None
    job_id: str | None = None
    ordinal: int | None = None
    view: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    target_url: str | None = None
    label: str | None = None
    description: str | None = Field(default=None, max_length=1200)


class ShowArtifactRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    view: str | None = None
    evidence_id: str | None = None
    title: str | None = None
    subtitle: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    artifact: ArtifactRef | None = None
    artifact_kind: str | None = None
    displayed_fields: list[str] | None = None
    sort_by: str | None = None
    sort_dir: Literal["asc", "desc"] = "asc"
    highlight: list[str] | None = None
    page: int = 1
    page_size: int = 100
    inline_data: dict[str, Any] | None = None


class ShowTableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    view: str | None = None
    evidence_id: str | None = None
    title: str | None = None
    subtitle: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    columns: list[str] | None = None
    displayed_fields: list[str] | None = None
    sort_by: str | None = None
    sort_dir: Literal["asc", "desc"] = "asc"
    highlight: list[str] | None = None
    page: int = 1
    page_size: int = 100
    rows: list[dict[str, Any]] | None = None
    inline_data: dict[str, Any] | None = None


class ShowTimelineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    view: str = "timeline.events"
    evidence_id: str | None = None
    title: str | None = None
    subtitle: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    time_from: str | None = None
    time_to: str | None = None
    source: str | None = None
    kind: str | None = None
    entity: str | None = None
    host: str | None = None
    keyword: str | None = None
    path: str | None = None
    hash_value: str | None = None
    timestamp_basis: str | None = None
    sort: Literal["asc", "desc"] = "desc"
    page: int = 1
    page_size: int = 100
    events: list[dict[str, Any]] | None = None
    inline_data: dict[str, Any] | None = None
    highlight: list[str] | None = None


class GraphNode(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    label: str | None = None
    kind: str = "entity"
    group: str | None = None
    value: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)
    artifact_ref: ArtifactRef | None = None


class GraphEdge(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str
    target: str
    label: str | None = None
    kind: str = "related"
    classification: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ShowGraphRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    view: str | None = None
    evidence_id: str | None = None
    title: str | None = None
    subtitle: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    nodes: list[GraphNode] | None = None
    edges: list[GraphEdge] | None = None
    entity_type: str | None = None
    value: str | None = None
    limit: int = 60
    inline_data: dict[str, Any] | None = None


class ChartSeries(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str
    values: list[float] = Field(default_factory=list)


class ShowChartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    view: str | None = None
    evidence_id: str | None = None
    title: str | None = None
    subtitle: str | None = None
    filters: dict[str, Any] = Field(default_factory=dict)
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    chart_type: Literal["bar", "line", "distribution", "donut"] = "bar"
    labels: list[str] | None = None
    values: list[float] | None = None
    series: list[ChartSeries] | None = None
    rows: list[dict[str, Any]] | None = None
    label_field: str = "label"
    value_field: str = "value"
    group_by: str | None = None
    limit: int = 40
    inline_data: dict[str, Any] | None = None


class ShowFileRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    evidence_id: str | None = None
    entry_id: int | None = None
    case_id: str | None = None
    item_id: str | None = None
    title: str | None = None
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    mode: Literal["auto", "text", "hex", "sqlite", "registry", "image", "pcap"] | None = "auto"
    offset: int = 0
    limit: int = 65536


class FindingIndicator(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["ip", "domain", "url", "hash", "file", "process", "user", "other"] = "other"
    value: str = Field(min_length=1, max_length=2048)
    label: str | None = Field(default=None, max_length=200)


class HighlightFindingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    finding_id: str | None = None
    source_finding_id: str | None = None
    title: str | None = None
    severity: str | None = None
    confidence: str | None = None
    classification: str | None = None
    verification: Literal['observed','inferred','unverified','contradicted'] | None = None
    description: str | None = None
    behavior: str | None = Field(default=None, max_length=6000)
    indicators: list[FindingIndicator] | None = Field(default=None, max_length=20)
    supporting_refs: list[ArtifactRef] = Field(default_factory=list)
    related_refs: list[ArtifactRef] = Field(default_factory=list)
    limitations: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"
    reason: str | None = None
    evidence_id: str | None = None


class ReportSection(BaseModel):
    model_config = ConfigDict(extra="forbid")

    heading: str
    body: str = ""
    artifact_refs: list[ArtifactRef] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)


class PublishUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    title: str
    message: str
    kind: Literal["info", "warning", "summary", "milestone"] = "info"
    related_finding_ids: list[str] = Field(default_factory=list)
    related_refs: list[ArtifactRef] = Field(default_factory=list)
    suggested_view: str | None = None
    suggested_filters: dict[str, Any] = Field(default_factory=dict)
    evidence_id: str | None = None
    reason: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"


class PublishReportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    session_id: str | None = None
    title: str
    executive_summary: str = ""
    sections: list[ReportSection] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    related_refs: list[ArtifactRef] = Field(default_factory=list)
    limitations: str = ""
    evidence_id: str | None = None
    presentation_mode: Literal["panel", "full", "sidebar"] = "panel"


class HumanRequestCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: str = "custom"
    prompt: str = ""
    artifact_ref: ArtifactRef | None = None
    evidence_id: str | None = None


class NoteCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["note", "bookmark"] = "note"
    text: str = ""
    artifact_ref: ArtifactRef | None = None
    evidence_id: str | None = None


class PreferenceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Literal["follow", "manual", "presentation"] = "follow"
    preferences: dict[str, Any] = Field(default_factory=dict)


def model_to_dict(value: Any) -> Any:
    """Convert Pydantic models and nested containers to plain JSON-safe data."""
    if isinstance(value, BaseModel):
        return value.model_dump(mode="json")
    if isinstance(value, dict):
        return {str(k): model_to_dict(v) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [model_to_dict(item) for item in value]
    return value
