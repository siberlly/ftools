"""Allowlisted, shell-free Volatility 3 CLI runner with structured output."""
from __future__ import annotations

import re
import shutil
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from ..command import CommandResult, CommandRunner
from ..config import Settings
from ..models import utc_now_iso
from .discovery import resolve_vol_command
from .errors import MemoryParserError
from .models import (
    CANCELLED,
    COMPLETENESS_COMPLETE,
    COMPLETENESS_FAILED,
    COMPLETENESS_MISSING_SYMBOLS,
    COMPLETENESS_NO_RECORDS,
    COMPLETENESS_PARSER_FAILURE,
    COMPLETENESS_PARTIAL,
    COMPLETENESS_REQUIREMENT_UNMET,
    COMPLETENESS_TRUNCATED,
    COMPLETENESS_UNKNOWN,
    COMPLETENESS_UNREADABLE,
    COMPLETENESS_UNSUPPORTED,
    ENGINE_UNAVAILABLE,
    INVALID_IMAGE,
    MISSING_SYMBOLS,
    PARTIAL,
    PLUGIN_FAILED,
    PLUGIN_UNAVAILABLE,
    SUPPORTED_VOLATILITY_VERSIONS,
    TIMEOUT,
    UNSUPPORTED_IMAGE,
    COMPLETED,
    MemoryEngineInfo,
    MemoryImageInfo,
    MemoryPluginSpec,
)
from .parser import parse_volatility_json
from .plugins import MemoryPluginRegistry
from .symbols import MemorySymbolManager

_VERSION_RE = re.compile(r"Volatility 3 Framework\s+([0-9]+(?:\.[0-9]+)+)")
_PLUGIN_RE = re.compile(
    r"^\s+((?:windows|linux|mac)\.[A-Za-z0-9_.]+)\s+", re.MULTILINE
)
_EXCERPT_LIMIT = 4_096
_DIAGNOSTIC_KEYWORDS = (
    "offlineexception",
    "unable to access",
    "unable to validate",
    "unsatisfied requirement",
    "symbol table",
    "symbol file",
    "symbols",
    "pdb",
    "error",
    "exception",
    "failed",
    "not found",
    "missing",
    "invalid",
    "unsupported",
)


def _meaningful_diagnostic(stdout: str, stderr: str, limit: int = 600) -> str:
    """Strip Volatility banner/progress noise and keep actionable error lines."""
    lines: list[str] = []
    for raw in re.split(r"[\r\n]+", f"{stderr or ''}\n{stdout or ''}"):
        line = " ".join(raw.split())
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("progress:"):
            continue
        if line.startswith("Volatility 3 Framework"):
            continue
        if lowered.startswith("stacking attempts finished"):
            continue
        lines.append(line)
    selected = [
        line
        for line in lines
        if any(keyword in line.lower() for keyword in _DIAGNOSTIC_KEYWORDS)
    ]
    if not selected:
        selected = lines[-3:]
    unique: list[str] = []
    seen: set[str] = set()
    for line in selected:
        if line in seen:
            continue
        seen.add(line)
        unique.append(line)
    summary = " | ".join(unique[-4:])
    return summary[:limit]


def _meaningful_warnings(stdout: str, stderr: str, limit: int = 8) -> list[str]:
    warnings: list[str] = []
    for raw in re.split(r"[\r\n]+", f"{stderr or ''}\n{stdout or ''}"):
        line = " ".join(raw.split())
        if not line:
            continue
        lowered = line.lower()
        if lowered.startswith("progress:") or line.startswith("Volatility 3 Framework"):
            continue
        if lowered.startswith("stacking attempts finished"):
            continue
        if "warning" in lowered or "unable to" in lowered or "could not" in lowered:
            if lowered.startswith("warning volatility3.framework.plugins: automagic exception occurred:"):
                continue
            if line not in warnings:
                warnings.append(line[:600])
        if len(warnings) >= limit:
            break
    return warnings


def classify_empty_result(
    *,
    plugin_id: str,
    stdout: str,
    stderr: str,
    rows_empty: bool,
) -> tuple[str, str]:
    """Classify an empty result without guessing WOW64/unsupported causes."""
    text = f"{stderr or ''}\n{stdout or ''}".casefold()
    if "unsatisfied requirement" in text or "requirement was not fulfilled" in text:
        return COMPLETENESS_REQUIREMENT_UNMET, "volatility_requirement_not_met"
    if "missing symbol" in text or "symbol file" in text and ("not found" in text or "missing" in text):
        return COMPLETENESS_MISSING_SYMBOLS, "missing_symbols"
    if any(
        token in text
        for token in (
            "cannot read memory",
            "unable to read memory",
            "unreadable memory",
            "failed to read memory",
            "memory read failed",
        )
    ):
        return COMPLETENESS_UNREADABLE, "unreadable_memory"
    if any(
        token in text
        for token in (
            "unsupported architecture",
            "unsupported process architecture",
            "32-bit process is not supported",
            "process is not supported",
            "no suitable translation",
            "unsupported image",
        )
    ):
        return COMPLETENESS_UNSUPPORTED, "unsupported_process_or_architecture"
    if "truncated" in text or "partial output" in text:
        return COMPLETENESS_PARTIAL, "partial_data"
    if rows_empty:
        # The plugin exited successfully and returned an empty array. Without an
        # explicit diagnostic we must not claim the process is unsupported.
        return COMPLETENESS_NO_RECORDS, "cause_not_determined"
    return COMPLETENESS_UNKNOWN, "unknown"


@dataclass(slots=True)
class MemoryRunResult:
    plugin_id: str
    status: str
    exit_code: int | None = None
    duration_ms: float = 0.0
    timed_out: bool = False
    cancelled: bool = False
    rows: list[dict[str, Any]] = field(default_factory=list)
    stdout_truncated: bool = False
    stderr_truncated: bool = False
    stdout_excerpt: str | None = None
    stderr_excerpt: str | None = None
    warnings: list[str] = field(default_factory=list)
    completeness: str = COMPLETENESS_UNKNOWN
    completeness_cause: str | None = None
    result_diagnostics: dict[str, Any] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
    command: dict[str, Any] = field(default_factory=dict)
    volatility_version: str | None = None
    symbol_identity: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "plugin_id": self.plugin_id,
            "status": self.status,
            "exit_code": self.exit_code,
            "duration_ms": round(self.duration_ms, 2),
            "timed_out": self.timed_out,
            "cancelled": self.cancelled,
            "rows": len(self.rows),
            "stdout_truncated": self.stdout_truncated,
            "stderr_truncated": self.stderr_truncated,
            "stdout_excerpt": self.stdout_excerpt,
            "stderr_excerpt": self.stderr_excerpt,
            "warnings": list(self.warnings),
            "completeness": self.completeness,
            "completeness_cause": self.completeness_cause,
            "result_diagnostics": self.result_diagnostics,
            "error_code": self.error_code,
            "error_message": self.error_message,
            "command": self.command,
            "volatility_version": self.volatility_version,
            "symbol_identity": self.symbol_identity,
        }


def classify_failure(
    *,
    exit_code: int | None,
    stdout: str,
    stderr: str,
    image_info: MemoryImageInfo | None = None,
) -> tuple[str, str, str]:
    """Map Volatility diagnostics to explicit failure states."""
    text = f"{stderr or ''}\n{stdout or ''}".casefold()
    if exit_code is None or "failed to execute" in text or "no such file or directory" in text:
        return (
            ENGINE_UNAVAILABLE,
            "memory_engine_unavailable",
            "Volatility 3 command could not be executed",
        )
    if "invalid plugin" in text or "plugin not found" in text or "no plugin named" in text:
        return (
            PLUGIN_UNAVAILABLE,
            "memory_plugin_unavailable",
            "Volatility reported that the plugin is unavailable",
        )
    has_translation = (
        "translation layer requirement" in text
        or "cannot find a translation layer" in text
        or "no suitable translation" in text
        or "stacking attempts finished" in text
    )
    has_symbol = (
        "symbol table requirement" in text
        or "symbol file" in text
        or "isf" in text and ("not found" in text or "missing" in text)
        or "pdb" in text and ("not found" in text or "missing" in text or "unable" in text)
        or "missing symbol" in text
        or "symbol not found" in text
    )
    if has_symbol and "invalid plugin" not in text:
        if has_translation and (image_info is None or not image_info.supported):
            return (
                INVALID_IMAGE
                if image_info is None or image_info.format == "unknown"
                else UNSUPPORTED_IMAGE,
                "memory_invalid_image",
                "Volatility could not create a translation layer for the image",
            )
        return (
            MISSING_SYMBOLS,
            "memory_missing_symbols",
            "Required Volatility symbols were not found locally",
        )
    if (
        "unsupported" in text
        or "not supported" in text
        or "no suitable" in text
        or ("version" in text and "kernel" in text)
    ):
        return (
            UNSUPPORTED_IMAGE,
            "memory_unsupported_image",
            "Image or kernel version is not supported by the installed Volatility layers/symbols",
        )
    if has_translation:
        if image_info is not None and image_info.supported:
            return (
                UNSUPPORTED_IMAGE,
                "memory_unsupported_image",
                "No Volatility translation layer satisfied the image header",
            )
        return (
            INVALID_IMAGE,
            "memory_invalid_image",
            "The file is not a valid memory image for Volatility",
        )
    if any(
        token in text
        for token in (
            "invalid image",
            "truncated",
            "malformed",
            "bad signature",
            "bad magic",
            "cannot read",
            "failed to read",
            "not a valid",
        )
    ):
        return (
            INVALID_IMAGE,
            "memory_invalid_image",
            "The memory image is invalid or truncated",
        )
    return (
        PLUGIN_FAILED,
        "memory_plugin_failed",
        "Volatility plugin failed",
    )


class MemoryRunner:
    """Resolve Volatility 3 and execute only allowlisted plugins."""

    def __init__(
        self,
        settings: Settings,
        command_runner: CommandRunner,
        symbols: MemorySymbolManager,
        registry: MemoryPluginRegistry,
    ) -> None:
        self.settings = settings
        self.command_runner = command_runner
        self.symbols = symbols
        self.registry = registry
        self._engine_info: MemoryEngineInfo | None = None
        self._engine_lock = threading.Lock()

    def _resolve_command(self) -> dict[str, Any]:
        return resolve_vol_command(self.settings)

    def _command_prefix(self) -> tuple[list[str], str | None]:
        resolution = self._resolve_command()
        return resolution["command_prefix"], resolution["error"]

    def probe_engine(self, *, force: bool = False) -> MemoryEngineInfo:
        with self._engine_lock:
            if self._engine_info is not None and not force:
                return self._engine_info
            resolution = self._resolve_command()
            prefix = list(resolution["command_prefix"])
            error = resolution["error"]
            resolved_executable = resolution.get("resolved_executable")
            resolution_source = resolution.get("resolution_source")
            candidate_paths = list(resolution.get("candidate_paths") or [])
            if error:
                info = MemoryEngineInfo(
                    available=False,
                    version=None,
                    version_supported=False,
                    command=prefix,
                    error=error,
                    installed_plugins=[],
                    checked_at=utc_now_iso(),
                    resolved_executable=resolved_executable,
                    resolution_source=resolution_source,
                    candidate_paths=candidate_paths,
                )
                self._engine_info = info
                return info
            try:
                result = self.command_runner.run(
                    [*prefix, "--help"],
                    timeout=min(float(self.settings.command_timeout), 20.0),
                    audit=False,
                    max_output_bytes=min(int(self.settings.memory_max_output_bytes), 2 * 1024 * 1024),
                )
            except Exception as exc:  # noqa: BLE001 - optional subsystem probe
                info = MemoryEngineInfo(
                    available=False,
                    version=None,
                    version_supported=False,
                    command=prefix,
                    error=f"failed to probe Volatility 3: {exc}",
                    installed_plugins=[],
                    checked_at=utc_now_iso(),
                    resolved_executable=resolved_executable,
                    resolution_source=resolution_source,
                    candidate_paths=candidate_paths,
                )
                self._engine_info = info
                return info
            output = f"{result.stdout}\n{result.stderr}"
            version_match = _VERSION_RE.search(output)
            version = version_match.group(1) if version_match else None
            plugins = sorted(set(_PLUGIN_RE.findall(output)))
            if not result.ok or not version:
                info = MemoryEngineInfo(
                    available=False,
                    version=version,
                    version_supported=version in SUPPORTED_VOLATILITY_VERSIONS,
                    command=prefix,
                    error=(
                        f"Volatility 3 probe failed (exit {result.exit_code}): "
                        f"{(result.stderr or result.stdout or 'no output')[:300]}"
                    ),
                    installed_plugins=plugins,
                    checked_at=utc_now_iso(),
                    resolved_executable=resolved_executable,
                    resolution_source=resolution_source,
                    candidate_paths=candidate_paths,
                )
                self._engine_info = info
                return info
            supported = version in SUPPORTED_VOLATILITY_VERSIONS
            require_pinned = bool(
                getattr(self.settings, "memory_require_pinned_version", False)
            )
            available = supported or not require_pinned
            info = MemoryEngineInfo(
                available=available,
                version=version,
                version_supported=supported,
                command=prefix,
                error=(
                    None
                    if available
                    else (
                        f"Volatility version {version} is not in the verified set "
                        f"{list(SUPPORTED_VOLATILITY_VERSIONS)}"
                    )
                ),
                installed_plugins=plugins,
                checked_at=utc_now_iso(),
                resolved_executable=resolved_executable,
                resolution_source=resolution_source,
                candidate_paths=candidate_paths,
            )
            self._engine_info = info
            return info

    def run_plugin(
        self,
        spec: MemoryPluginSpec,
        *,
        image_path: str,
        params: dict[str, Any],
        cancel_event: threading.Event | None = None,
        evidence_id: str | None = None,
        image_info: MemoryImageInfo | None = None,
        timeout: float | None = None,
        on_process_start=None,
        progress_callback=None,
    ) -> MemoryRunResult:
        engine = self.probe_engine()
        symbol_identity = self.symbols.identity()
        if not engine.available:
            return MemoryRunResult(
                plugin_id=spec.plugin_id,
                status=ENGINE_UNAVAILABLE,
                error_code="memory_engine_unavailable",
                error_message=engine.error or "Volatility 3 engine is unavailable",
                completeness=COMPLETENESS_FAILED,
                completeness_cause="engine_unavailable",
                volatility_version=engine.version,
                symbol_identity=symbol_identity,
            )
        if engine.installed_plugins and spec.plugin_name not in engine.installed_plugins:
            return MemoryRunResult(
                plugin_id=spec.plugin_id,
                status=PLUGIN_UNAVAILABLE,
                error_code="memory_plugin_unavailable",
                error_message=(
                    f"plugin {spec.plugin_name} is not installed in Volatility "
                    f"{engine.version}"
                ),
                completeness=COMPLETENESS_FAILED,
                completeness_cause="plugin_unavailable",
                volatility_version=engine.version,
                symbol_identity=symbol_identity,
            )
        resolution = self._resolve_command()
        prefix = list(resolution["command_prefix"])
        error = resolution["error"]
        if error:
            return MemoryRunResult(
                plugin_id=spec.plugin_id,
                status=ENGINE_UNAVAILABLE,
                error_code="memory_engine_unavailable",
                error_message=error,
                completeness=COMPLETENESS_FAILED,
                completeness_cause="engine_unavailable",
                volatility_version=engine.version,
                symbol_identity=symbol_identity,
            )
        validated = self.registry.validate_params(spec, params)
        argv = self.registry.build_argv(
            spec,
            image_path=image_path,
            params=validated,
            command_prefix=prefix,
            symbol_args=self.symbols.global_arguments(),
        )
        effective_timeout = float(
            timeout
            or spec.timeout
            or getattr(self.settings, "memory_plugin_timeout", 300.0)
        )
        parsed_progress: list[float] = []

        def _progress_hook(_stream: str, chunk: str) -> None:
            if progress_callback is None:
                return
            matches = re.findall(r"Progress:\s*([0-9]+(?:\.[0-9]+)?)", chunk)
            if not matches:
                return
            try:
                value = float(matches[-1])
            except ValueError:
                return
            if not parsed_progress or abs(value - parsed_progress[-1]) >= 0.5:
                parsed_progress.append(value)
                progress_callback(max(0.0, min(100.0, value)))

        result: CommandResult = self.command_runner.run(
            argv,
            timeout=effective_timeout,
            evidence_id=evidence_id,
            audit=True,
            max_output_bytes=int(self.settings.memory_max_output_bytes),
            cancel_event=cancel_event,
            on_process_start=on_process_start,
            progress_callback=_progress_hook if progress_callback is not None else None,
        )
        run = MemoryRunResult(
            plugin_id=spec.plugin_id,
            status=PLUGIN_FAILED,
            exit_code=result.exit_code,
            duration_ms=result.duration_ms,
            timed_out=result.timed_out,
            cancelled=result.cancelled,
            stdout_truncated=result.stdout_truncated,
            stderr_truncated=result.stderr_truncated,
            stdout_excerpt=(result.stdout or "")[:_EXCERPT_LIMIT] or None,
            stderr_excerpt=(result.stderr or "")[:_EXCERPT_LIMIT] or None,
            command=result.to_dict(include_output=False),
            volatility_version=engine.version,
            symbol_identity=symbol_identity,
        )

        def _finish_diagnostics(*, rows_count: int) -> None:
            run.result_diagnostics = {
                "exit_code": run.exit_code,
                "timed_out": run.timed_out,
                "cancelled": run.cancelled,
                "rows_returned": rows_count,
                "stdout_nonempty": bool((result.stdout or "").strip()),
                "stderr_nonempty": bool((result.stderr or "").strip()),
                "stdout_truncated": run.stdout_truncated,
                "stderr_truncated": run.stderr_truncated,
                "completeness": run.completeness,
                "completeness_cause": run.completeness_cause,
                "diagnostic": _meaningful_diagnostic(result.stdout, result.stderr)
                if not result.ok
                else None,
                "progress_samples": len(parsed_progress),
            }

        if result.cancelled:
            run.status = CANCELLED
            run.error_code = "memory_cancelled"
            run.error_message = "analysis was cancelled"
            run.completeness = COMPLETENESS_FAILED
            run.completeness_cause = "cancelled"
            _finish_diagnostics(rows_count=0)
            return run
        if result.timed_out:
            run.status = TIMEOUT
            run.error_code = "memory_timeout"
            run.error_message = f"plugin timed out after {effective_timeout:g}s"
            run.completeness = COMPLETENESS_FAILED
            run.completeness_cause = "timeout"
            _finish_diagnostics(rows_count=0)
            return run

        rows: list[dict[str, Any]] = []
        parse_error: str | None = None
        if (result.stdout or "").strip():
            try:
                rows = parse_volatility_json(result.stdout)
            except MemoryParserError as exc:
                parse_error = str(exc)
        if result.ok:
            run.warnings.extend(_meaningful_warnings(result.stdout, result.stderr))
            if parse_error is not None:
                run.status = PLUGIN_FAILED
                run.error_code = "memory_parser_error"
                run.error_message = parse_error
                run.completeness = COMPLETENESS_PARSER_FAILURE
                run.completeness_cause = "parser_error"
                if result.stdout_truncated:
                    run.warnings.append(
                        "Volatility JSON output was truncated by the output size limit"
                    )
                _finish_diagnostics(rows_count=0)
                return run
            if result.stdout_truncated:
                run.warnings.append(
                    "Volatility JSON output was truncated by the output size limit"
                )
            if not rows and not (result.stdout or "").strip():
                run.status = PLUGIN_FAILED
                run.error_code = "memory_empty_output"
                run.error_message = "Volatility exited 0 but produced no JSON output"
                run.completeness = COMPLETENESS_FAILED
                run.completeness_cause = "empty_stdout"
                _finish_diagnostics(rows_count=0)
                return run
            run.rows = rows
            truncated_output = bool(result.stdout_truncated or result.stderr_truncated)
            run.status = PARTIAL if truncated_output else COMPLETED
            if truncated_output:
                run.completeness = (
                    COMPLETENESS_TRUNCATED if result.stdout_truncated else COMPLETENESS_PARTIAL
                )
                run.completeness_cause = "output_truncated"
                run.warnings.append("plugin output was truncated; results may be incomplete")
            elif not rows:
                completeness, cause = classify_empty_result(
                    plugin_id=spec.plugin_id,
                    stdout=result.stdout,
                    stderr=result.stderr,
                    rows_empty=True,
                )
                run.completeness = completeness
                run.completeness_cause = cause
                if completeness == COMPLETENESS_NO_RECORDS:
                    run.warnings.append(
                        "Plugin executed successfully and returned no records; "
                        "result completeness is no_records_returned with cause not determined."
                    )
            else:
                run.completeness = COMPLETENESS_COMPLETE
                run.completeness_cause = None
            _finish_diagnostics(rows_count=len(rows))
            return run

        run.warnings.extend(_meaningful_warnings(result.stdout, result.stderr))
        if rows:
            run.rows = rows
            run.status = PARTIAL
            run.completeness = COMPLETENESS_PARTIAL
            run.completeness_cause = "partial_output"
            run.warnings.append(
                f"plugin exited with code {result.exit_code} but produced JSON rows"
            )
            run.error_code = "memory_partial_output"
            run.error_message = (result.stderr or "").strip()[:500] or "partial plugin output"
            _finish_diagnostics(rows_count=len(rows))
            return run
        status, code, message = classify_failure(
            exit_code=result.exit_code,
            stdout=result.stdout,
            stderr=result.stderr,
            image_info=image_info,
        )
        if status == MISSING_SYMBOLS:
            if self.symbols.allow_download:
                message = (
                    "Required Volatility symbols were not found and automatic "
                    "symbol download did not succeed"
                )
            else:
                message = (
                    "Required Volatility symbols were not found locally "
                    "(automatic symbol download is disabled)"
                )
        detail = _meaningful_diagnostic(result.stdout, result.stderr)
        run.status = status
        run.error_code = code
        run.error_message = f"{message}: {detail}" if detail else message
        run.completeness = {
            MISSING_SYMBOLS: COMPLETENESS_MISSING_SYMBOLS,
            UNSUPPORTED_IMAGE: COMPLETENESS_UNSUPPORTED,
            INVALID_IMAGE: COMPLETENESS_UNREADABLE,
            PLUGIN_UNAVAILABLE: COMPLETENESS_FAILED,
            ENGINE_UNAVAILABLE: COMPLETENESS_FAILED,
            TIMEOUT: COMPLETENESS_FAILED,
        }.get(status, COMPLETENESS_FAILED)
        run.completeness_cause = code
        _finish_diagnostics(rows_count=0)
        # Failed Volatility commands print banner/progress diagnostics to stdout,
        # not JSON. Do not append a misleading JSON parser warning in that case.
        return run
