"""Volatility 3 runtime discovery for interactive and non-interactive shells."""
from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path
from typing import Any


def resolve_project_root(settings) -> Path:
    configured = getattr(settings, "project_root", None)
    if configured:
        return Path(configured)
    env_root = os.environ.get("DFIR_PROJECT_ROOT")
    if env_root:
        return Path(env_root).expanduser().resolve()
    cwd = Path.cwd()
    if (cwd / ".venv").exists() or (cwd / "pyproject.toml").exists():
        return cwd.resolve()
    module_path = Path(__file__).resolve()
    for parent in module_path.parents:
        if (parent / ".venv").exists() or (parent / "pyproject.toml").exists():
            return parent
    return cwd.resolve()


def _is_executable_file(path: Path) -> bool:
    try:
        return path.is_file() and os.access(path, os.X_OK)
    except OSError:
        return False


def _executable_candidates(settings) -> list[tuple[str, list[str]]]:
    root = resolve_project_root(settings)
    candidates: list[tuple[str, list[str]]] = []
    for label, path in (
        ("project_virtualenv", root / ".venv" / "bin" / "vol"),
        ("project_virtualenv_windows", root / ".venv" / "Scripts" / "vol.exe"),
        ("python_prefix", Path(sys.prefix) / "bin" / "vol"),
        ("python_executable_dir", Path(sys.executable).resolve().parent / "vol"),
    ):
        candidates.append((label, [str(path)]))
    configured_path = getattr(settings, "memory_vol_path", None)
    if configured_path:
        candidates.append(("configured_executable_path", [str(configured_path)]))
    return candidates


def _local_candidates() -> list[tuple[str, list[str]]]:
    home = Path.home()
    paths = [
        ("local_bin", home / ".local" / "bin" / "vol"),
        (
            "local_pipx_volatility3",
            home / ".local" / "pipx" / "venvs" / "volatility3" / "bin" / "vol",
        ),
        (
            "local_share_pipx_volatility3",
            home / ".local" / "share" / "pipx" / "venvs" / "volatility3" / "bin" / "vol",
        ),
        ("usr_local_bin", Path("/usr/local/bin/vol")),
        ("opt_volatility3", Path("/opt/volatility3/bin/vol")),
        ("opt_homebrew", Path("/opt/homebrew/bin/vol")),
        ("usr_bin", Path("/usr/bin/vol")),
    ]
    return [(label, [str(path)]) for label, path in paths]


def resolve_vol_command(settings) -> dict[str, Any]:
    """Resolve the Volatility executable using a deterministic order.

    Order:
      1. Explicit DFIR_MEMORY_VOL_COMMAND (or a non-default configured command)
      2. Project virtual environment
      3. Configured executable path (DFIR_MEMORY_VOL_PATH)
      4. PATH lookup
      5. Controlled local installation paths
    """
    configured = list(getattr(settings, "memory_vol_command", None) or ("vol",))
    explicit = bool(getattr(settings, "memory_vol_command_explicit", False)) or configured != ["vol"]
    searched: list[str] = []
    if explicit:
        first = configured[0]
        if len(configured) == 1:
            searched.append(first)
            if Path(first).is_file() and _is_executable_file(Path(first)):
                return {
                    "command_prefix": [str(Path(first).resolve())],
                    "resolved_executable": str(Path(first).resolve()),
                    "resolution_source": "explicit_command",
                    "candidate_paths": searched,
                    "error": None,
                }
            resolved = shutil.which(first)
            if resolved:
                return {
                    "command_prefix": [resolved],
                    "resolved_executable": resolved,
                    "resolution_source": "explicit_command",
                    "candidate_paths": searched,
                    "error": None,
                }
            return {
                "command_prefix": configured,
                "resolved_executable": None,
                "resolution_source": "explicit_command",
                "candidate_paths": searched,
                "error": (
                    "DFIR_MEMORY_VOL_COMMAND executable not found: "
                    f"{first} (checked path and PATH)"
                ),
            }
        if first != "vol" or Path(first).is_file():
            searched.append(first)
            if Path(first).is_file() and _is_executable_file(Path(first)):
                resolved_first = str(Path(first).resolve())
                return {
                    "command_prefix": [resolved_first, *configured[1:]],
                    "resolved_executable": resolved_first,
                    "resolution_source": "explicit_command",
                    "candidate_paths": searched,
                    "error": None,
                }
            resolved = shutil.which(first)
            if resolved:
                return {
                    "command_prefix": [resolved, *configured[1:]],
                    "resolved_executable": resolved,
                    "resolution_source": "explicit_command",
                    "candidate_paths": searched,
                    "error": None,
                }
            return {
                "command_prefix": configured,
                "resolved_executable": None,
                "resolution_source": "explicit_command",
                "candidate_paths": searched,
                "error": f"DFIR_MEMORY_VOL_COMMAND executable not found: {first}",
            }
        # Explicit command "vol" with extra arguments: resolve the binary below
        # but preserve the extra arguments.
        extra_args = configured[1:]
    else:
        extra_args = []

    for label, command in _executable_candidates(settings):
        searched.append(command[0])
        if _is_executable_file(Path(command[0])):
            resolved = str(Path(command[0]).resolve())
            return {
                "command_prefix": [resolved, *extra_args],
                "resolved_executable": resolved,
                "resolution_source": label,
                "candidate_paths": searched,
                "error": None,
            }

    searched.append("PATH:vol")
    found = shutil.which("vol")
    if found:
        return {
            "command_prefix": [found, *extra_args],
            "resolved_executable": found,
            "resolution_source": "PATH",
            "candidate_paths": searched,
            "error": None,
        }

    for label, command in _local_candidates():
        searched.append(command[0])
        if _is_executable_file(Path(command[0])):
            resolved = str(Path(command[0]).resolve())
            return {
                "command_prefix": [resolved, *extra_args],
                "resolved_executable": resolved,
                "resolution_source": label,
                "candidate_paths": searched,
                "error": None,
            }

    return {
        "command_prefix": configured,
        "resolved_executable": None,
        "resolution_source": None,
        "candidate_paths": searched,
        "error": (
            "Volatility 3 executable not found. Resolution order checked: "
            "explicit DFIR_MEMORY_VOL_COMMAND, project virtualenv, configured "
            "DFIR_MEMORY_VOL_PATH, PATH 'vol', and local install paths "
            f"({len(searched)} checked). Install volatility3==2.28.2 or set "
            "DFIR_MEMORY_VOL_COMMAND."
        ),
    }
