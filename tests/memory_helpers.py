"""Synthetic memory-dump fixture and fake Volatility 3 CLI for unit tests.

These tests exercise the real subprocess runner/parser/store/service path with a
mocked Volatility CLI output.  They are NOT evidence that Volatility analyzed a
real RAM dump.
"""
from __future__ import annotations

import dataclasses
import json
import os
import stat
import sys
import textwrap
from pathlib import Path

from dfir_browser.core.config import Settings
from dfir_browser.core.services import build_services

FAKE_VOL_PLUGINS = [
    "windows.info.Info",
    "windows.pslist.PsList",
    "windows.psscan.PsScan",
    "windows.pstree.PsTree",
    "windows.cmdline.CmdLine",
    "windows.netscan.NetScan",
    "windows.dlllist.DllList",
    "windows.handles.Handles",
    "windows.modules.Modules",
    "windows.driverscan.DriverScan",
    "windows.vadinfo.VadInfo",
    "windows.malfind.Malfind",
    "windows.filescan.FileScan",
    "windows.callbacks.Callbacks",
    "windows.svcscan.SvcScan",
    "windows.cmdscan.CmdScan",
    "windows.envars.Envars",
    "linux.pslist.PsList",
    "linux.pstree.PsTree",
    "linux.lsmod.Lsmod",
    "linux.sockstat.Sockstat",
    "linux.kmsg.Kmsg",
]

DEFAULT_ROWS = {
    "windows.info.Info": [
        {"Variable": "Kernel Base", "Value": "0xf8060000"},
        {"Variable": "DTB", "Value": "0x187000"},
        {"Variable": "Symbols", "Value": "ntkrnlmp.pdb/GUID"},
        {"Variable": "NTBuildLab", "Value": "7601.17514.amd64fre.win7sp1"},
        {"Variable": "Major/Minor", "Value": "15.7601"},
        {"Variable": "MachineType", "Value": "34404"},
        {"Variable": "PE Machine", "Value": "AMD64"},
    ],
    "windows.pslist.PsList": [
        {
            "PID": 4,
            "PPID": 0,
            "ImageFileName": "System",
            "Offset(V)": 0xFFFFFA8001000,
            "Threads": 90,
            "Handles": 500,
            "SessionId": 0,
            "Wow64": False,
            "CreateTime": "2020-01-01T00:00:00",
            "ExitTime": None,
            "__children": [],
        },
        {
            "PID": 612,
            "PPID": 4,
            "ImageFileName": "smss.exe",
            "Offset(V)": 0xFFFFFA8002000,
            "Threads": 2,
            "Handles": 30,
            "SessionId": 0,
            "Wow64": False,
            "CreateTime": "2020-01-01T00:00:01",
            "ExitTime": None,
            "__children": [],
        },
        {
            "PID": 1234,
            "PPID": 612,
            "ImageFileName": "explorer.exe",
            "Offset(V)": 0xFFFFFA8003000,
            "Threads": 25,
            "Handles": 600,
            "SessionId": 1,
            "Wow64": False,
            "CreateTime": "2020-01-01T00:01:00",
            "ExitTime": None,
            "__children": [],
        },
    ],
    "windows.psscan.PsScan": [
        {"PID": 4, "PPID": 0, "ImageFileName": "System", "Offset(V)": 0xFFFFFA8001000, "Threads": 90, "Handles": 500, "SessionId": 0, "Wow64": False, "CreateTime": "2020-01-01T00:00:00", "ExitTime": None},
        {"PID": 612, "PPID": 4, "ImageFileName": "smss.exe", "Offset(V)": 0xFFFFFA8002000, "Threads": 2, "Handles": 30, "SessionId": 0, "Wow64": False, "CreateTime": "2020-01-01T00:00:01", "ExitTime": None},
        {"PID": 1234, "PPID": 612, "ImageFileName": "explorer.exe", "Offset(V)": 0xFFFFFA8003000, "Threads": 25, "Handles": 600, "SessionId": 1, "Wow64": False, "CreateTime": "2020-01-01T00:01:00", "ExitTime": None},
        {"PID": 4444, "PPID": 612, "ImageFileName": "hidden.exe", "Offset(V)": 0xFFFFFA800DEAD, "Threads": 3, "Handles": 10, "SessionId": 1, "Wow64": False, "CreateTime": "2020-01-01T00:05:00", "ExitTime": None},
    ],
    "windows.pstree.PsTree": [
        {
            "PID": 4,
            "PPID": 0,
            "ImageFileName": "System",
            "Offset(V)": 0xFFFFFA8001000,
            "Threads": 90,
            "Handles": 500,
            "SessionId": 0,
            "Wow64": False,
            "CreateTime": "2020-01-01T00:00:00",
            "ExitTime": None,
            "Audit": None,
            "Cmd": None,
            "Path": None,
            "__children": [
                {
                    "PID": 612,
                    "PPID": 4,
                    "ImageFileName": "smss.exe",
                    "Offset(V)": 0xFFFFFA8002000,
                    "Threads": 2,
                    "Handles": 30,
                    "SessionId": 0,
                    "Wow64": False,
                    "CreateTime": "2020-01-01T00:00:01",
                    "ExitTime": None,
                    "Audit": None,
                    "Cmd": None,
                    "Path": None,
                    "__children": [
                        {
                            "PID": 1234,
                            "PPID": 612,
                            "ImageFileName": "explorer.exe",
                            "Offset(V)": 0xFFFFFA8003000,
                            "Threads": 25,
                            "Handles": 600,
                            "SessionId": 1,
                            "Wow64": False,
                            "CreateTime": "2020-01-01T00:01:00",
                            "ExitTime": None,
                            "Audit": None,
                            "Cmd": "C:\\Windows\\explorer.exe",
                            "Path": "C:\\Windows\\explorer.exe",
                            "__children": [],
                        }
                    ],
                }
            ],
        }
    ],
    "windows.cmdline.CmdLine": [
        {"PID": 4, "Process": "System", "Args": ""},
        {"PID": 1234, "Process": "explorer.exe", "Args": "C:\\Windows\\explorer.exe"},
    ],
    "windows.netscan.NetScan": [
        {"Offset": 0xFFFFFA8009000, "Proto": "TCPv4", "LocalAddr": "10.0.0.5", "LocalPort": 49152, "ForeignAddr": "93.184.216.34", "ForeignPort": 443, "State": "ESTABLISHED", "PID": 1234, "Owner": "explorer.exe", "Created": "2020-01-01T00:02:00"},
    ],
    "windows.dlllist.DllList": [
        {"PID": 1234, "Process": "explorer.exe", "Base": 0x7FFE0000, "Size": 0x100000, "Name": "kernel32.dll", "Path": "C:\\Windows\\System32\\kernel32.dll", "LoadCount": 1, "LoadTime": "2020-01-01T00:01:01", "File output": None},
    ],
    "windows.handles.Handles": [
        {"PID": 1234, "Process": "explorer.exe", "Offset": 0xFFFFFA800A000, "HandleValue": 0x44, "Type": "File", "GrantedAccess": 0x120089, "Name": "\\Device\\HarddiskVolume1\\Windows"},
    ],
    "windows.modules.Modules": [
        {"Offset": 0xFFFFF8000000, "Base": 0xFFFFF8000000, "Size": 0x500000, "Name": "ntkrnlmp.exe", "Path": "\\SystemRoot\\system32\\ntoskrnl.exe", "File output": None},
    ],
    "windows.driverscan.DriverScan": [
        {"Offset": 0xFFFFFA800B000, "Start": 0xFFFFF8001000, "Size": 0x20000, "Service Key": "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\testdrv", "Driver Name": "testdrv.sys", "Name": "\\Driver\\testdrv"},
    ],
    "windows.vadinfo.VadInfo": [
        {"PID": 1234, "Process": "explorer.exe", "Offset": 0xFFFFFA800C000, "Start VPN": 0x10000, "End VPN": 0x20000, "Tag": "VadS", "Protection": "PAGE_READWRITE", "CommitCharge": 10, "PrivateMemory": 1, "Parent": 0x0, "File": None, "File output": None},
    ],
    "windows.malfind.Malfind": [
        {"PID": 1234, "Process": "explorer.exe", "Start VPN": 0x30000, "End VPN": 0x31000, "Tag": "VadS", "Protection": "PAGE_EXECUTE_READWRITE", "CommitCharge": 5, "PrivateMemory": 1, "File output": None, "Notes": "MZ header", "Hexdump": "4d 5a 90 00", "Disasm": "push 0"},
    ],
    "windows.filescan.FileScan": [
        {"Offset": 0xFFFFFA800D000, "Name": "\\Device\\HarddiskVolume1\\Users\\IEUser\\notes.txt"},
    ],
    "windows.callbacks.Callbacks": [
        {"Type": "PsLoadImageNotify", "Callback": 0xFFFFF8001234, "Module": "ntkrnlmp.exe", "Symbol": "PspLoadImageNotifyRoutine", "Detail": "test"},
    ],
    "windows.svcscan.SvcScan": [
        {"Offset": 0xFFFFFA800E000, "Order": 0, "PID": 612, "Start": "SERVICE_AUTO_START", "State": "SERVICE_RUNNING", "Type": "SERVICE_WIN32_OWN_PROCESS", "Name": "MpsSvc", "Display": "Windows Firewall", "Binary": "C:\\Windows\\System32\\svchost.exe -k LocalServiceNoNetwork", "Binary (Registry)": None, "Dll": None},
    ],
    "windows.cmdscan.CmdScan": [
        {"ImageFileName": "cmd.exe", "PID": 1234, "Command": "dir C:\\Users", "Offset": 0xFFFFFA800F000},
    ],
    "windows.envars.Envars": [
        {"PID": 1234, "Process": "explorer.exe", "Variable": "TEMP", "Value": "C:\\Users\\IEUser\\AppData\\Local\\Temp"},
    ],
    "linux.lsmod.Lsmod": [],
    "linux.pslist.PsList": [],
    "linux.pstree.PsTree": [],
    "linux.sockstat.Sockstat": [],
    "linux.kmsg.Kmsg": [],
}

FAKE_VOL_SOURCE = r'''#!/usr/bin/env python3
from __future__ import annotations
import json, os, sys, time
from pathlib import Path

CONFIG = Path(__file__).with_name("fake_vol_config.json")

def load_config():
    try:
        return json.loads(CONFIG.read_text())
    except Exception:
        return {}

def log_call(argv, config):
    path = config.get("calls")
    if path:
        try:
            with open(path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps({"argv": argv}) + "\n")
        except OSError:
            pass

def main():
    argv = sys.argv[1:]
    config = load_config()
    if "--help" in argv:
        version = config.get("version", "2.28.2")
        print(f"Volatility 3 Framework {version}")
        print("usage: vol [-h] PLUGIN ...")
        print("Plugins:")
        for name in config.get("plugins", []):
            print(f"    {name}    synthetic test plugin")
        return 0
    log_call(argv, config)
    plugin = ""
    image = ""
    for idx, item in enumerate(argv):
        if item == "-f" and idx + 1 < len(argv):
            image = argv[idx + 1]
        if item.startswith(("windows.", "linux.", "mac.")):
            plugin = item
    behaviors = config.get("behaviors", {})
    behavior = behaviors.get(plugin) or behaviors.get("*") or behaviors.get(os.path.basename(image), "")
    write_symbol_on = config.get("write_symbol_on_plugin")
    if write_symbol_on and (plugin == write_symbol_on or plugin.startswith(write_symbol_on + ".")):
        for idx, item in enumerate(argv):
            if item == "-s" and idx + 1 < len(argv):
                symbol_root = argv[idx + 1].split(";")[0]
                target = (
                    Path(symbol_root)
                    / "windows"
                    / "ntkrnlmp.pdb"
                    / "TESTGUID-1.json"
                )
                try:
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(
                        '{"metadata":{"windows":{"pdb":{"GUID":"TESTGUID",'
                        '"age":1,"database":"ntkrnlmp.pdb"}}},"symbols":{}}',
                        encoding="utf-8",
                    )
                except OSError:
                    pass
                break
    if behavior:
        if isinstance(behavior, dict):
            action = behavior.get("action")
            if action == "sleep":
                time.sleep(float(behavior.get("seconds", 5)))
                return 0
            if action == "missing_symbols":
                sys.stderr.write("Unsatisfied requirement plugins.Info.kernel.symbol_table_name:\nA symbol table requirement was not fulfilled. Please verify that you have the correct symbol file for the requirement\n")
                return 1
            if action == "missing_symbols_noisy":
                sys.stdout.write(
                    "Volatility 3 Framework 2.28.2\n"
                    "Progress:    0.00\t\tScanning FileLayer using PageMapScanner\n"
                    "Progress:  100.00\t\tStacking attempts finished\n"
                )
                sys.stderr.write(
                    "WARNING volatility3.framework.plugins: Automagic exception occurred: "
                    "volatility3.framework.exceptions.OfflineException: Volatility 3 is offline: "
                    "unable to access http://msdl.microsoft.com/download/symbols/"
                    "ntkrnlmp.pdb/68A17FAF3012B7846079AEECDBE0A5831/ntkrnlmp.pdb\n"
                    "Unable to validate the plugin requirements: "
                    "['plugins.Info.kernel.symbol_table_name']\n"
                )
                return 1
            if action == "unsupported_image":
                sys.stderr.write("No suitable translation layer could be found for this memory image; unsupported image\n")
                return 1
            if action == "invalid_image":
                sys.stderr.write("The file is not a valid memory image: truncated or malformed header\n")
                return 1
            if action == "plugin_failed":
                sys.stderr.write("RuntimeError: synthetic plugin failure\n")
                return 1
            if action == "empty_output":
                return 0
            if action == "progress":
                progress_values = behavior.get("progress", [10, 50, 90])
                interval = float(behavior.get("interval", 0.05))
                for value in progress_values:
                    sys.stderr.write(
                        f"Progress: {float(value):.2f}\t\tScanning synthetic memory\n"
                    )
                    sys.stderr.flush()
                    time.sleep(interval)
                sys.stdout.write(json.dumps(behavior.get("rows", [])))
                return 0
            if action == "bad_json":
                sys.stdout.write("not json at all\n")
                return 0
            if action == "plugin_unavailable":
                sys.stderr.write("Invalid plugin specified\n")
                return 1
            if action == "partial":
                sys.stdout.write(json.dumps(behavior.get("rows", [])))
                sys.stderr.write("Warning: partial output synthetic\n")
                return 1
        elif behavior == "sleep":
            time.sleep(float(config.get("sleep_seconds", 5)))
            return 0
    pids = []
    idx = 0
    while idx < len(argv):
        if argv[idx] == "--pid":
            idx += 1
            while idx < len(argv) and not argv[idx].startswith("-"):
                try:
                    pids.append(int(argv[idx]))
                except ValueError:
                    pass
                idx += 1
        else:
            idx += 1
    fixtures = config.get("fixtures", {})
    if plugin in fixtures:
        rows = fixtures[plugin]
        if pids:
            rows = [
                row for row in rows
                if isinstance(row, dict) and row.get("PID") in pids
            ]
        sys.stdout.write(json.dumps(rows))
        return 0
    sys.stderr.write(f"plugin not mocked: {plugin}\n")
    return 1

if __name__ == "__main__":
    raise SystemExit(main())
'''


def write_fake_vol(tmp_path: Path, *, version: str = "2.28.2", plugins=None, fixtures=None, behaviors=None) -> tuple[str, Path, Path]:
    tool_dir = tmp_path / "fake_vol"
    tool_dir.mkdir(parents=True, exist_ok=True)
    script = tool_dir / "fake_vol.py"
    script.write_text(FAKE_VOL_SOURCE, encoding="utf-8")
    script.chmod(script.stat().st_mode | stat.S_IXUSR)
    calls = tool_dir / "calls.jsonl"
    config = {
        "version": version,
        "plugins": list(plugins if plugins is not None else FAKE_VOL_PLUGINS),
        "fixtures": fixtures if fixtures is not None else DEFAULT_ROWS,
        "behaviors": behaviors or {},
        "calls": str(calls),
        "sleep_seconds": 5,
    }
    config_path = tool_dir / "fake_vol_config.json"
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")
    return str(script), config_path, calls


def update_fake_config(config_path: Path, **updates) -> None:
    config = json.loads(config_path.read_text(encoding="utf-8"))
    config.update(updates)
    config_path.write_text(json.dumps(config, indent=2), encoding="utf-8")


def make_memory_file(
    allowed: Path,
    name: str = "sample.raw",
    *,
    content: bytes | None = None,
) -> Path:
    path = allowed / name
    path.parent.mkdir(parents=True, exist_ok=True)
    if content is None:
        content = b"\x00" * (4096 * 3)
        path.write_bytes(content)
    else:
        path.write_bytes(content)
    return path


def build_memory_services(tmp_path: Path, *, versions: tuple[str, ...] = ("2.28.2",), behaviors=None, fixtures=None, allow_symbol_download: bool | None = None):
    allowed = tmp_path / "allowed"
    allowed.mkdir(parents=True, exist_ok=True)
    script, config_path, calls = write_fake_vol(
        tmp_path,
        version=versions[0] if versions else "2.28.2",
        fixtures=fixtures,
        behaviors=behaviors,
    )
    var_dir = tmp_path / "var"
    base = Settings.from_env()
    settings = dataclasses.replace(
        base,
        var_dir=var_dir,
        allowed_roots=(allowed,),
        index_db_path=var_dir / "index" / "filesystem.db",
        triage_db_path=var_dir / "cases" / "triage.db",
        virustotal_db_path=var_dir / "cases" / "virustotal.db",
        virustotal_secret_dir=var_dir / "secrets",
        registry_db_path=var_dir / "cases" / "registry.db",
        evtx_db_path=var_dir / "cases" / "evtx.db",
        browser_db_path=var_dir / "cases" / "browser_artifacts.db",
        shellbag_db_path=var_dir / "cases" / "shellbags.db",
        memory_db_path=var_dir / "cases" / "memory.db",
        memory_symbol_dir=var_dir / "memory" / "symbols",
        memory_cache_dir=var_dir / "memory" / "cache",
        **(
            {"memory_allow_symbol_download": allow_symbol_download}
            if allow_symbol_download is not None
            else {}
        ),
        memory_vol_command=(sys.executable, script),
        audit_log_path=var_dir / "audit" / "commands.jsonl",
        secret_key_path=var_dir / "secret.key",
        auto_index=False,
    )
    services = build_services(settings)
    memory_path = make_memory_file(allowed)
    return services, memory_path, config_path, calls
