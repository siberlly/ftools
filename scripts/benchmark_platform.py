#!/usr/bin/env python3
"""Benchmark the Agent-ready DFIR platform layer on the synthetic fixture.

Measures one cross-evidence investigation scenario, search/correlation/timeline
latency, response size, cache reuse and process resource usage. All fixture data
is synthetic (tests/platform_helpers.py); results do not represent real evidence
or real LLM function-calling performance.
"""
from __future__ import annotations

import argparse
import json
import resource
import statistics
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "tests"))

from platform_helpers import (  # noqa: E402
    EVIDENCE,
    MEMORY,
    SHA1,
    SHA256,
    USER,
    seed_services,
)

# Minimum distinct legacy MCP tools needed to cover the same subsystem queries
# without the platform aggregation/correlation tools (catalog-based estimate;
# only the platform path is executed in this benchmark).
LEGACY_EQUIVALENT_TOOLS = [
    "evidence_inspect",
    "filesystem_index_status",
    "filesystem_list_deleted",
    "filesystem_search",
    "registry_list_hives",
    "registry_search",
    "amcache_search",
    "evtx_list_logs",
    "evtx_query_events",
    "evtx_activity_summary",
    "browser_list_artifacts",
    "browser_query_downloads",
    "browser_query_history",
    "browser_search_all",
    "browser_activity_summary",
    "shellbags_search",
    "shellbags_list_devices",
    "memory_job_status",
    "memory_list_processes",
    "memory_process_tree",
    "memory_network_connections",
    "memory_list_findings",
    "start_timeline_index",
    "query_timeline",
    "get_file_triage",
    "recycle_bin_metadata",
    "pcap_summary",
    "pcap_hosts",
    "pcap_flows",
    "pcap_dns",
    "pcap_tls",
    "pcap_artifact_summary",
    "find_related_artifacts",
]


def _json_size(payload) -> int:
    return len(json.dumps(payload, ensure_ascii=False, default=str).encode("utf-8"))


def _timed(callable_):
    started = time.perf_counter_ns()
    result = callable_()
    elapsed_ms = (time.perf_counter_ns() - started) / 1_000_000
    return result, elapsed_ms


def scenario_calls(platform):
    return [
        ("server_info", lambda: platform.server_info()),
        ("case_list", lambda: platform.case_list()),
        ("case_inspect", lambda: platform.case_inspect("case01")),
        ("evidence_list", lambda: platform.evidence_list(case_id="case01")),
        ("investigation_readiness", lambda: platform.investigation_readiness(case_id="case01")),
        ("system_profile", lambda: platform.system_profile(case_id="case01")),
        ("user_activity_summary", lambda: platform.user_activity_summary(case_id="case01")),
        ("memory_triage_summary", lambda: platform.memory_triage_summary(case_id="case01")),
        ("network_activity_summary", lambda: platform.network_activity_summary(case_id="case01")),
        (
            "filesystem_activity_summary",
            lambda: platform.filesystem_activity_summary(case_id="case01"),
        ),
        (
            "investigation_findings",
            lambda: platform.investigation_findings(case_id="case01"),
        ),
        (
            "search_all_artifacts",
            lambda: platform.search_all_artifacts(
                query="evil.exe", case_id="case01", page_size=100
            ),
        ),
        ("job_list", lambda: platform.job_list(case_id="case01")),
        (
            "correlate_file",
            lambda: platform.correlate_file(
                evidence_id=EVIDENCE, case_id="case01", entry_id=1, page_size=100
            ),
        ),
        (
            "correlate_hash",
            lambda: platform.correlate_hash(SHA256, case_id="case01"),
        ),
        (
            "correlate_process",
            lambda: platform.correlate_process(
                evidence_id=MEMORY, case_id="case01", process_key="4444:0xdead"
            ),
        ),
        (
            "correlate_network",
            lambda: platform.correlate_network(domain="example.test", case_id="case01"),
        ),
        (
            "correlate_user",
            lambda: platform.correlate_user(user=USER, case_id="case01"),
        ),
        (
            "investigation_timeline",
            lambda: platform.investigation_timeline(case_id="case01", page_size=200),
        ),
    ]


def run(args) -> dict:
    fixture_started = time.perf_counter_ns()
    with tempfile.TemporaryDirectory(prefix="dfir-platform-bench-") as tmp:
        services, _ = seed_services(Path(tmp))
        try:
            platform = services.platform
            setup_ms = (time.perf_counter_ns() - fixture_started) / 1_000_000
            rusage_before = resource.getrusage(resource.RUSAGE_SELF)
            cpu_started = time.process_time()

            calls_plan = scenario_calls(platform)
            # Warm-up once so filesystem page cache / SQLite WAL state is realistic.
            for _, call in calls_plan:
                call()

            scenario_runs = []
            for _ in range(args.iterations):
                per_call = []
                sizes = []
                started = time.perf_counter_ns()
                for name, call in calls_plan:
                    payload, elapsed = _timed(call)
                    per_call.append({"tool": name, "ms": round(elapsed, 3)})
                    sizes.append(_json_size(payload))
                total_ms = (time.perf_counter_ns() - started) / 1_000_000
                scenario_runs.append(
                    {
                        "total_ms": round(total_ms, 3),
                        "calls": per_call,
                        "response_bytes": {
                            "mean": round(statistics.mean(sizes), 1),
                            "max": max(sizes),
                            "total": sum(sizes),
                        },
                    }
                )

            search_queries = [
                {"query": "evil.exe", "search_type": "keyword"},
                {"query": SHA256, "search_type": "hash"},
                {"query": "93.184.216.34", "search_type": "ip"},
                {"query": "example.test", "search_type": "domain"},
                {"query": "alice", "search_type": "username"},
            ]
            search_runs = []
            for _ in range(args.iterations):
                for item in search_queries:
                    result, elapsed = _timed(
                        lambda item=item: platform.search_all_artifacts(
                            query=item["query"],
                            search_type=item["search_type"],
                            case_id="case01",
                            page_size=100,
                        )
                    )
                    search_runs.append(
                        {
                            "query": item["query"][:24],
                            "search_type": item["search_type"],
                            "ms": round(elapsed, 3),
                            "hits": result["pagination"]["total"],
                            "response_bytes": _json_size(result),
                        }
                    )

            correlation_calls = [
                (
                    "correlate_file",
                    lambda: platform.correlate_file(
                        evidence_id=EVIDENCE,
                        case_id="case01",
                        entry_id=1,
                        page_size=100,
                    ),
                ),
                ("correlate_hash", lambda: platform.correlate_hash(SHA1, case_id="case01")),
                (
                    "correlate_process",
                    lambda: platform.correlate_process(
                        evidence_id=MEMORY, case_id="case01", process_key="4444:0xdead"
                    ),
                ),
                (
                    "correlate_network",
                    lambda: platform.correlate_network(
                        ip="93.184.216.34", case_id="case01"
                    ),
                ),
                (
                    "correlate_user",
                    lambda: platform.correlate_user(user=USER, case_id="case01"),
                ),
            ]
            correlation_runs = []
            for _ in range(args.iterations):
                for name, call in correlation_calls:
                    result, elapsed = _timed(call)
                    correlation_runs.append(
                        {
                            "operation": name,
                            "ms": round(elapsed, 3),
                            "links": result["data"]["counts"]["total"],
                            "response_bytes": _json_size(result),
                        }
                    )

            timeline_runs = []
            timeline_ids = None
            for _ in range(args.iterations):
                result, elapsed = _timed(
                    lambda: platform.investigation_timeline(
                        case_id="case01", page_size=500
                    )
                )
                ids = [e["event_id"] for e in result["data"]["items"]]
                if timeline_ids is None:
                    timeline_ids = ids
                timeline_runs.append(
                    {
                        "ms": round(elapsed, 3),
                        "events": result["data"]["counts"]["total"],
                        "stable_ordering": ids == timeline_ids,
                        "response_bytes": _json_size(result),
                    }
                )

            plan = platform.analysis_plan(workflow="disk_triage", evidence_id=EVIDENCE)
            disk_steps = plan["data"]["steps"]
            cached_ratio = len(plan["data"]["cached_steps"]) / max(1, len(disk_steps))
            first_net = platform.analysis_start(
                workflow="network_investigation", case_id="case01"
            )
            second_net = platform.analysis_start(
                workflow="network_investigation", case_id="case01"
            )
            network_cached = [
                item.get("cached") for item in first_net["data"]["started"]
            ] + [item.get("cached") for item in second_net["data"]["started"]]
            jobs = platform.job_list(case_id="case01")["data"]["items"]
            cached_jobs = sum(1 for job in jobs if job.get("cached"))

            rusage_after = resource.getrusage(resource.RUSAGE_SELF)
            cpu_seconds = time.process_time() - cpu_started
            scenario_total = [run_["total_ms"] for run_ in scenario_runs]
            search_ms = [run_["ms"] for run_ in search_runs]
            correlation_ms = [run_["ms"] for run_ in correlation_runs]
            timeline_ms = [run_["ms"] for run_ in timeline_runs]
            response_sizes = [
                run_["response_bytes"]["mean"] for run_ in scenario_runs
            ]
            return {
                "fixture": "synthetic (tests/platform_helpers.py)",
                "iterations": args.iterations,
                "fixture_setup_ms": round(setup_ms, 3),
                "tool_calls": {
                    "platform_investigation_scenario": len(calls_plan),
                    "platform_distinct_tools_used": len(dict(calls_plan)),
                    "legacy_equivalent_minimum_distinct_tools": len(LEGACY_EQUIVALENT_TOOLS),
                    "legacy_equivalent_tools": LEGACY_EQUIVALENT_TOOLS,
                    "reduction_pct": round(
                        (1 - len(dict(calls_plan)) / len(LEGACY_EQUIVALENT_TOOLS)) * 100,
                        1,
                    ),
                },
                "workflow_time_ms": {
                    "mean": round(statistics.mean(scenario_total), 3),
                    "median": round(statistics.median(scenario_total), 3),
                    "min": round(min(scenario_total), 3),
                    "max": round(max(scenario_total), 3),
                },
                "per_call_ms": scenario_runs[0]["calls"],
                "response_size_bytes": {
                    "mean_per_scenario_total": round(
                        statistics.mean(response_sizes), 1
                    ),
                    "max_single_response": max(
                        run_["response_bytes"]["max"] for run_ in scenario_runs
                    ),
                },
                "search_latency_ms": {
                    "mean": round(statistics.mean(search_ms), 3),
                    "median": round(statistics.median(search_ms), 3),
                    "max": round(max(search_ms), 3),
                    "runs": search_runs[: args.iterations],
                },
                "correlation_latency_ms": {
                    "mean": round(statistics.mean(correlation_ms), 3),
                    "median": round(statistics.median(correlation_ms), 3),
                    "max": round(max(correlation_ms), 3),
                    "runs": correlation_runs[: args.iterations],
                },
                "timeline_latency_ms": {
                    "mean": round(statistics.mean(timeline_ms), 3),
                    "median": round(statistics.median(timeline_ms), 3),
                    "max": round(max(timeline_ms), 3),
                    "runs": timeline_runs,
                },
                "cache_reuse": {
                    "analysis_plan_cached_ratio": round(cached_ratio, 3),
                    "network_analysis_start_cached_flags": network_cached,
                    "network_analysis_cache_hit_rate": round(
                        sum(1 for flag in network_cached if flag) / max(1, len(network_cached)),
                        3,
                    ),
                    "jobs_cached_count": cached_jobs,
                    "jobs_total": len(jobs),
                },
                "resource_usage": {
                    "cpu_seconds": round(cpu_seconds, 3),
                    "max_rss_kb": int(rusage_after.ru_maxrss),
                    "max_rss_delta_kb": int(rusage_after.ru_maxrss - rusage_before.ru_maxrss),
                },
                "limitations": [
                    "Synthetic fixture records only; not a real evidence benchmark.",
                    "Legacy equivalent tool count is a catalog-based coverage estimate, not executed.",
                    "No LLM/DeepSeek function-calling benchmark was performed.",
                    "Single-process timing on one machine; no statistical confidence interval.",
                ],
            }
        finally:
            services.cleanup()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--output", default="")
    args = parser.parse_args()
    if args.iterations < 1:
        parser.error("--iterations must be >= 1")
    result = run(args)
    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
