"""Static allowlist and typed parameter schemas for Volatility plugins."""
from __future__ import annotations

from typing import Any

from .errors import MemoryValidationError
from .models import MemoryEngineInfo, MemoryParameter, MemoryPluginSpec

PID_PARAM = MemoryParameter(
    name="pid",
    value_type="integer_list",
    description="Optional PID filter (integer or list of integers; max 64 PIDs).",
    minimum=0,
    maximum=4_194_304,
    max_items=64,
)
PHYSICAL_PARAM = MemoryParameter(
    name="physical",
    value_type="boolean",
    description="Display physical offsets instead of virtual offsets when supported.",
    default=False,
)
INCLUDE_CORRUPT_PARAM = MemoryParameter(
    name="include_corrupt",
    value_type="boolean",
    description="Include netscan entries that fail validation (explicitly marked by Volatility).",
    default=False,
)

PROCESS_SCHEMA = {
    "type": "array",
    "items": {
        "type": "object",
        "fields": [
            "pid",
            "ppid",
            "image_name",
            "offset",
            "threads",
            "handles",
            "session_id",
            "wow64",
            "create_time",
            "exit_time",
        ],
    },
}
NETWORK_SCHEMA = {
    "type": "array",
    "items": {
        "type": "object",
        "fields": [
            "offset",
            "proto",
            "local_addr",
            "local_port",
            "foreign_addr",
            "foreign_port",
            "state",
            "pid",
            "owner",
            "created",
        ],
    },
}
GENERIC_SCHEMA = {"type": "array", "items": {"type": "object"}}


def _spec(
    plugin_id: str,
    plugin_name: str,
    display_name: str,
    description: str,
    *,
    category: str,
    priority: int,
    parameters: tuple[MemoryParameter, ...] = (),
    timeout: float | None = None,
    output_schema: dict[str, Any] | None = None,
    supported_os: tuple[str, ...] = ("windows",),
    verified: bool = True,
    linux_verified: bool = False,
) -> MemoryPluginSpec:
    return MemoryPluginSpec(
        plugin_id=plugin_id,
        plugin_name=plugin_name,
        display_name=display_name,
        description=description,
        supported_os=supported_os,
        category=category,
        priority=priority,
        parameters=parameters,
        timeout=timeout,
        output_schema=output_schema or GENERIC_SCHEMA,
        verified=verified,
        linux_verified=linux_verified,
    )


# These names were verified against Volatility 3 Framework 2.28.2's CLI
# plugin list (vol --help).  Plugin class names are used for invocation.
SPECS: tuple[MemoryPluginSpec, ...] = (
    _spec(
        "windows.info",
        "windows.info.Info",
        "OS & kernel info",
        "Windows OS, kernel build, architecture and memory layer information.",
        category="core",
        priority=0,
        timeout=120.0,
        output_schema={"type": "array", "items": {"Variable": "str", "Value": "str"}},
    ),
    _spec(
        "windows.pslist",
        "windows.pslist.PsList",
        "Process list (pslist)",
        "Active processes walked from the Windows process list.",
        category="process",
        priority=0,
        parameters=(PID_PARAM, PHYSICAL_PARAM),
        output_schema=PROCESS_SCHEMA,
    ),
    _spec(
        "windows.psscan",
        "windows.psscan.PsScan",
        "Process pool scan (psscan)",
        "Process objects found by scanning pool tags; includes terminated/hidden candidates.",
        category="process",
        priority=0,
        parameters=(PID_PARAM, PHYSICAL_PARAM),
        output_schema=PROCESS_SCHEMA,
    ),
    _spec(
        "windows.pstree",
        "windows.pstree.PsTree",
        "Process tree",
        "Process hierarchy with parent/child relationships.",
        category="process",
        priority=0,
        parameters=(PID_PARAM, PHYSICAL_PARAM),
        output_schema=PROCESS_SCHEMA,
    ),
    _spec(
        "windows.cmdline",
        "windows.cmdline.CmdLine",
        "Command lines",
        "Process command-line arguments.",
        category="process",
        priority=0,
        parameters=(PID_PARAM,),
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.netscan",
        "windows.netscan.NetScan",
        "Network connections",
        "Network endpoint objects found by scanning memory.",
        category="network",
        priority=0,
        parameters=(INCLUDE_CORRUPT_PARAM,),
        output_schema=NETWORK_SCHEMA,
    ),
    _spec(
        "windows.dlllist",
        "windows.dlllist.DllList",
        "DLL list",
        "Loaded DLL modules per process.",
        category="process",
        priority=1,
        parameters=(PID_PARAM,),
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.handles",
        "windows.handles.Handles",
        "Process handles",
        "Open handles per process.",
        category="process",
        priority=1,
        parameters=(PID_PARAM,),
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.modules",
        "windows.modules.Modules",
        "Kernel modules",
        "Loaded kernel modules and their address ranges.",
        category="kernel",
        priority=1,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.driverscan",
        "windows.driverscan.DriverScan",
        "Driver scan",
        "Driver objects found by scanning pool tags.",
        category="kernel",
        priority=1,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.vadinfo",
        "windows.vadinfo.VadInfo",
        "VAD regions",
        "Virtual address descriptor regions per process.",
        category="memory",
        priority=1,
        parameters=(PID_PARAM,),
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.malfind",
        "windows.malfind.Malfind",
        "Malfind candidates",
        "Memory regions with potentially injected/private executable content (candidate only, not a malware verdict).",
        category="memory",
        priority=1,
        parameters=(PID_PARAM,),
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.filescan",
        "windows.filescan.FileScan",
        "File objects",
        "File objects found by scanning pool tags.",
        category="files",
        priority=2,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.callbacks",
        "windows.callbacks.Callbacks",
        "Kernel callbacks",
        "Registered kernel callback routines.",
        category="kernel",
        priority=2,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.svcscan",
        "windows.svcscan.SvcScan",
        "Services",
        "Windows service records.",
        category="service",
        priority=2,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.cmdscan",
        "windows.cmdscan.CmdScan",
        "Console command history",
        "Console command history candidates recovered from memory.",
        category="process",
        priority=2,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "windows.envars",
        "windows.envars.Envars",
        "Environment variables",
        "Per-process environment variables.",
        category="process",
        priority=2,
        output_schema=GENERIC_SCHEMA,
    ),
    _spec(
        "linux.banners",
        "linux.banners.Banners",
        "Linux banners",
        "Linux kernel banner/capability probe (not present in all Volatility 3 versions).",
        category="linux",
        priority=2,
        supported_os=("linux",),
        verified=False,
        linux_verified=False,
    ),
    _spec(
        "linux.pslist",
        "linux.pslist.PsList",
        "Linux process list",
        "Linux process list capability (Linux support is not verified in this release).",
        category="linux",
        priority=2,
        supported_os=("linux",),
        verified=False,
        linux_verified=False,
    ),
    _spec(
        "linux.pstree",
        "linux.pstree.PsTree",
        "Linux process tree",
        "Linux process tree capability (Linux support is not verified in this release).",
        category="linux",
        priority=2,
        supported_os=("linux",),
        verified=False,
        linux_verified=False,
    ),
    _spec(
        "linux.lsmod",
        "linux.lsmod.Lsmod",
        "Linux kernel modules",
        "Linux loaded modules capability (Linux support is not verified in this release).",
        category="linux",
        priority=2,
        supported_os=("linux",),
        verified=False,
        linux_verified=False,
    ),
    _spec(
        "linux.sockstat",
        "linux.sockstat.Sockstat",
        "Linux sockets",
        "Linux network socket capability (Linux support is not verified in this release).",
        category="linux",
        priority=2,
        supported_os=("linux",),
        verified=False,
        linux_verified=False,
    ),
    _spec(
        "linux.kmsg",
        "linux.kmsg.Kmsg",
        "Linux kernel log",
        "Linux kernel log buffer capability (Linux support is not verified in this release).",
        category="linux",
        priority=2,
        supported_os=("linux",),
        verified=False,
        linux_verified=False,
    ),
)

DEFAULT_PLUGINS = (
    "windows.info",
    "windows.pslist",
    "windows.psscan",
    "windows.pstree",
    "windows.cmdline",
    "windows.netscan",
)
CORE_PLUGINS = DEFAULT_PLUGINS
ADVANCED_PLUGINS = (
    "windows.dlllist",
    "windows.handles",
    "windows.modules",
    "windows.driverscan",
    "windows.vadinfo",
    "windows.malfind",
)
ADDITIONAL_PLUGINS = (
    "windows.filescan",
    "windows.callbacks",
    "windows.svcscan",
    "windows.cmdscan",
    "windows.envars",
)
PROCESS_PLUGINS = ("windows.pslist", "windows.psscan", "windows.pstree")
NETWORK_PLUGINS = ("windows.netscan",)


class MemoryPluginRegistry:
    def __init__(self) -> None:
        self._by_id = {spec.plugin_id: spec for spec in SPECS}
        self._by_name = {spec.plugin_name: spec for spec in SPECS}
        self._id_by_short_name = {
            spec.plugin_name.rsplit(".", 1)[0]: spec.plugin_id for spec in SPECS
        }

    def list_specs(self) -> list[MemoryPluginSpec]:
        return list(SPECS)

    def resolve(self, identifier: str) -> MemoryPluginSpec:
        if not isinstance(identifier, str) or not identifier.strip():
            raise MemoryValidationError(
                "plugin id must be a non-empty string",
                code="memory_invalid_plugin",
            )
        key = identifier.strip()
        spec = self._by_id.get(key)
        if spec is None:
            spec = self._by_name.get(key)
        if spec is None:
            spec = self._by_id.get(self._id_by_short_name.get(key, ""))
        if spec is None:
            raise MemoryValidationError(
                f"plugin is not in the allowlist: {key}",
                code="memory_plugin_unavailable",
                details={"plugin": key, "allowed": sorted(self._by_id)},
            )
        return spec

    def get(self, plugin_id: str) -> MemoryPluginSpec:
        return self.resolve(plugin_id)

    def validate_params(
        self, spec: MemoryPluginSpec, params: dict[str, Any] | None
    ) -> dict[str, Any]:
        if params is None:
            params = {}
        if not isinstance(params, dict):
            raise MemoryValidationError(
                "plugin parameters must be an object",
                code="memory_invalid_parameters",
                details={"plugin": spec.plugin_id},
            )
        allowed = {param.name: param for param in spec.parameters}
        unknown = sorted(set(params) - set(allowed))
        if unknown:
            raise MemoryValidationError(
                f"unsupported parameters for {spec.plugin_id}: {', '.join(unknown)}",
                code="memory_invalid_parameters",
                details={"plugin": spec.plugin_id, "unknown": unknown},
            )
        normalized: dict[str, Any] = {}
        for name, parameter in allowed.items():
            if name not in params or params[name] is None:
                if parameter.required:
                    raise MemoryValidationError(
                        f"missing required parameter {name}",
                        code="memory_invalid_parameters",
                        details={"plugin": spec.plugin_id, "parameter": name},
                    )
                continue
            value = self._normalize_param(spec, parameter, params[name])
            if value is not None:
                normalized[name] = value
        return normalized

    @staticmethod
    def _normalize_param(
        spec: MemoryPluginSpec, parameter: MemoryParameter, value: Any
    ) -> Any:
        where = {"plugin": spec.plugin_id, "parameter": parameter.name}
        if parameter.value_type == "integer_list":
            if isinstance(value, bool):
                raise MemoryValidationError(
                    f"{parameter.name} must be integer(s), not boolean",
                    code="memory_invalid_parameters",
                    details=where,
                )
            if isinstance(value, int):
                raw_values: list[Any] = [value]
            elif isinstance(value, str):
                raw_values = [
                    item.strip()
                    for item in value.split(",")
                    if item.strip() != ""
                ]
            elif isinstance(value, (list, tuple)):
                raw_values = list(value)
            else:
                raise MemoryValidationError(
                    f"{parameter.name} must be an integer or list of integers",
                    code="memory_invalid_parameters",
                    details=where,
                )
            if parameter.max_items is not None and len(raw_values) > parameter.max_items:
                raise MemoryValidationError(
                    f"{parameter.name} exceeds {parameter.max_items} values",
                    code="memory_invalid_parameters",
                    details=where,
                )
            result: list[int] = []
            for item in raw_values:
                if isinstance(item, bool):
                    raise MemoryValidationError(
                        f"{parameter.name} contains a boolean",
                        code="memory_invalid_parameters",
                        details=where,
                    )
                try:
                    number = int(item)
                except (TypeError, ValueError) as exc:
                    raise MemoryValidationError(
                        f"{parameter.name} contains a non-integer value",
                        code="memory_invalid_parameters",
                        details=where,
                    ) from exc
                if parameter.minimum is not None and number < parameter.minimum:
                    raise MemoryValidationError(
                        f"{parameter.name} is below the minimum {parameter.minimum}",
                        code="memory_invalid_parameters",
                        details=where,
                    )
                if parameter.maximum is not None and number > parameter.maximum:
                    raise MemoryValidationError(
                        f"{parameter.name} exceeds the maximum {parameter.maximum}",
                        code="memory_invalid_parameters",
                        details=where,
                    )
                result.append(number)
            if not result:
                return None
            return sorted(set(result))
        if parameter.value_type == "boolean":
            if isinstance(value, bool):
                return value
            if isinstance(value, int) and value in (0, 1):
                return bool(value)
            if isinstance(value, str):
                lowered = value.strip().lower()
                if lowered in {"1", "true", "yes", "on"}:
                    return True
                if lowered in {"0", "false", "no", "off", ""}:
                    return False
            raise MemoryValidationError(
                f"{parameter.name} must be a boolean",
                code="memory_invalid_parameters",
                details=where,
            )
        if parameter.value_type == "string":
            if not isinstance(value, str) or len(value) > 256 or "\x00" in value:
                raise MemoryValidationError(
                    f"{parameter.name} must be a string up to 256 characters",
                    code="memory_invalid_parameters",
                    details=where,
                )
            return value
        raise MemoryValidationError(
            f"unsupported parameter schema type: {parameter.value_type}",
            code="memory_invalid_parameters",
            details=where,
        )

    def build_argv(
        self,
        spec: MemoryPluginSpec,
        *,
        image_path: str,
        params: dict[str, Any],
        command_prefix: list[str],
        symbol_args: list[str],
    ) -> list[str]:
        """Build a shell-free argv from the allowlisted spec only.

        Callers cannot inject plugin dirs, extensions, remote URLs, output
        paths or arbitrary CLI options.
        """
        argv = [
            *command_prefix,
            *symbol_args,
            "-r",
            "json",
            "-f",
            str(image_path),
            spec.plugin_name,
        ]
        if "pid" in params:
            argv.append("--pid")
            argv.extend(str(pid) for pid in params["pid"])
        if params.get("physical"):
            argv.append("--physical")
        if params.get("include_corrupt"):
            argv.append("--include-corrupt")
        return argv
