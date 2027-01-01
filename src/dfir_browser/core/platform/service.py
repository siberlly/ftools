"""Composition root for the agent-ready platform layer."""
from __future__ import annotations

from typing import Any

from .catalog import PlatformCatalog
from .correlation import PlatformCorrelation
from .jobs import PlatformJobs
from .search import PlatformSearch
from .summaries import PlatformSummaries
from .timeline import PlatformTimeline
from .workflows import WORKFLOWS


class PlatformService:
    """Facade combining discovery, summaries, search, jobs, correlation and timeline."""

    def __init__(self, services) -> None:
        self.services = services
        self.catalog = PlatformCatalog(services)
        self.summaries = PlatformSummaries(services, self.catalog)
        self.search = PlatformSearch(services, self.catalog)
        self.jobs = PlatformJobs(services, self.catalog, self.summaries)
        self.correlation = PlatformCorrelation(services, self.catalog)
        self.timeline = PlatformTimeline(services, self.catalog)
        self.workflows = WORKFLOWS

    # Phase 1 — discovery / case & evidence management
    def server_info(self) -> dict[str, Any]:
        return self.catalog.server_info()

    def case_list(self, **kwargs: Any) -> dict[str, Any]:
        return self.catalog.case_list(**kwargs)

    def case_create(
        self,
        case_id: str | None = None,
        name: str | None = None,
        description: str = "",
    ) -> dict[str, Any]:
        return self.catalog.case_create(case_id, name, description)

    def case_inspect(self, case_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.catalog.case_inspect(case_id, **kwargs)

    def case_open(self, case_id: str) -> dict[str, Any]:
        return self.catalog.case_open(case_id)

    def case_update(
        self,
        case_id: str,
        *,
        name: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        return self.catalog.case_update(
            case_id, name=name, description=description
        )

    def case_archive(
        self, case_id: str, *, archived: bool = True
    ) -> dict[str, Any]:
        return self.catalog.case_archive(case_id, archived=archived)

    def case_delete(self, case_id: str) -> dict[str, Any]:
        return self.catalog.case_delete(case_id)

    def case_file_list(self, case_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.catalog.case_file_list(case_id, **kwargs)

    def case_file_info(self, case_id: str, item_id: str) -> dict[str, Any]:
        return self.catalog.case_file_info(case_id, item_id)

    def case_file_register(self, case_id: str, path: str, filename: str | None = None) -> dict[str, Any]:
        return self.catalog.case_file_register(case_id, path, filename)

    def case_file_preview(self, case_id: str, item_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.catalog.case_file_preview(case_id, item_id, **kwargs)

    def case_file_delete(self, case_id: str, item_id: str) -> dict[str, Any]:
        return self.catalog.case_file_delete(case_id, item_id)

    def evidence_list(self, **kwargs: Any) -> dict[str, Any]:
        return self.catalog.evidence_list(**kwargs)

    def evidence_overview(self, **kwargs: Any) -> dict[str, Any]:
        return self.catalog.evidence_overview(**kwargs)

    # Phase 2 — smart investigation summaries / global search
    def investigation_readiness(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.investigation_readiness(**kwargs)

    def system_profile(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.system_profile(**kwargs)

    def user_activity_summary(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.user_activity_summary(**kwargs)

    def memory_triage_summary(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.memory_triage_summary(**kwargs)

    def network_activity_summary(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.network_activity_summary(**kwargs)

    def filesystem_activity_summary(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.filesystem_activity_summary(**kwargs)

    def investigation_findings(self, **kwargs: Any) -> dict[str, Any]:
        return self.summaries.investigation_findings(**kwargs)

    def search_all_artifacts(self, **kwargs: Any) -> dict[str, Any]:
        return self.search.search_all_artifacts(**kwargs)

    # Phase 3/6 — unified jobs + workflows
    def job_list(self, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.job_list(**kwargs)

    def job_status(self, job_ids: str | list[str] | None = None, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.job_status(job_ids, **kwargs)

    def job_cancel(self, job_id: str) -> dict[str, Any]:
        return self.jobs.job_cancel(job_id)

    def job_retry(self, job_id: str, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.job_retry(job_id, **kwargs)

    def analysis_plan(self, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.analysis_plan(**kwargs)

    def analysis_start(self, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.analysis_start(**kwargs)

    def workflow_list(self, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.workflow_list(**kwargs)

    def workflow_describe(self, workflow: str, **kwargs: Any) -> dict[str, Any]:
        return self.jobs.workflow_describe(workflow, **kwargs)

    # Phase 4 — cross-artifact correlation
    def correlate_file(self, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.correlate_file(**kwargs)

    def correlate_process(self, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.correlate_process(**kwargs)

    def correlate_network(self, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.correlate_network(**kwargs)

    def correlate_user(self, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.correlate_user(**kwargs)

    def correlate_hash(self, hash_value: str, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.correlate_hash(hash_value, **kwargs)

    def get_related_artifacts(self, evidence_id: str, entry_id: int, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.get_related_artifacts(evidence_id, entry_id, **kwargs)

    def get_entity_relationships(self, entity_type: str, value: str | None = None, **kwargs: Any) -> dict[str, Any]:
        return self.correlation.get_entity_relationships(entity_type, value, **kwargs)

    # Phase 5 — unified investigation timeline
    def investigation_timeline(self, **kwargs: Any) -> dict[str, Any]:
        return self.timeline.investigation_timeline(**kwargs)
