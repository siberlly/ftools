"""Local-first Volatility symbol management and diagnostics."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

from ..config import Settings

_SYMBOL_SUFFIXES = (".json", ".json.xz", ".zip")
_MAX_FILES_SCANNED = 20_000


class MemorySymbolManager:
    """Inspect configured symbol directories without network access by default."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.symbol_dir = Path(settings.memory_symbol_directory())
        self.cache_dir = Path(settings.memory_cache_directory())
        self.allow_download = bool(settings.memory_allow_symbol_download)
        for directory in (self.symbol_dir, self.cache_dir):
            try:
                directory.mkdir(parents=True, exist_ok=True, mode=0o700)
                os.chmod(directory, 0o700)
            except OSError:
                pass

    @property
    def offline(self) -> bool:
        return not self.allow_download

    def symbol_directories(self) -> list[Path]:
        dirs = [self.symbol_dir]
        cached_symbols = self.cache_dir / "symbols"
        if cached_symbols.is_dir() and cached_symbols not in dirs:
            dirs.append(cached_symbols)
        return dirs

    def _scan_local_symbols(self) -> dict[str, Any]:
        files: list[tuple[str, int, int]] = []
        windows = 0
        linux = 0
        truncated = False
        for root in self.symbol_directories():
            if not root.is_dir():
                continue
            for current, dirs, names in os.walk(root):
                dirs.sort()
                names.sort()
                depth = Path(current).relative_to(root).parts
                if len(depth) > 8:
                    dirs[:] = []
                    continue
                for name in names:
                    if not name.lower().endswith(_SYMBOL_SUFFIXES):
                        continue
                    if len(files) >= _MAX_FILES_SCANNED:
                        truncated = True
                        break
                    path = Path(current) / name
                    try:
                        st = path.stat()
                    except OSError:
                        continue
                    if not path.is_file():
                        continue
                    files.append((str(path), st.st_size, st.st_mtime_ns))
                    rel = str(path).lower()
                    if "windows" in rel or ".pdb" in rel or "ntkrnl" in rel:
                        windows += 1
                    if "linux" in rel or "vmlinux" in rel or "ubuntu-" in rel:
                        linux += 1
                if truncated:
                    break
            if truncated:
                break
        return {
            "file_count": len(files),
            "windows_symbol_files": windows,
            "linux_symbol_files": linux,
            "total_bytes": sum(item[1] for item in files),
            "scanned_truncated": truncated,
            "_files": files,
        }

    def identity(self) -> str:
        local = self._scan_local_symbols()
        payload = {
            "symbol_dirs": [str(path) for path in self.symbol_directories()],
            "cache_dir": str(self.cache_dir),
            "allow_download": self.allow_download,
            "files": local["_files"],
        }
        return hashlib.sha256(
            json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(
                "utf-8"
            )
        ).hexdigest()

    def status(self) -> dict[str, Any]:
        local = self._scan_local_symbols()
        local.pop("_files", None)
        status = {
            "offline": self.offline,
            "allow_network_symbol_download": self.allow_download,
            "symbol_directories": [
                {"path": str(path), "exists": path.is_dir()}
                for path in self.symbol_directories()
            ],
            "cache_directory": str(self.cache_dir),
            "symbol_identity": self.identity(),
            **local,
            "import_hint": (
                (
                    "Tự động tải symbol đang bật: khi chạy plugin Windows, Volatility 3 "
                    "sẽ tải PDB kernel khớp từ Microsoft symbol server, chuyển thành ISF "
                    "và lưu trong thư mục symbol. RAM dump không bao giờ bị upload. "
                    "Đặt DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD=0 để quay lại chế độ offline."
                )
                if self.allow_download
                else (
                    "Đặt file ISF của Volatility 3 (JSON, JSON.XZ hoặc ZIP) trong thư mục "
                    "symbol hoặc đặt DFIR_MEMORY_SYMBOL_DIR. Với Windows, cần file ISF khớp "
                    "đúng PDB GUID/age của kernel. Chế độ offline đang bật; đặt "
                    "DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD=1 để bật tự động tải symbol."
                )
            ),
            "auto_download_enabled": self.allow_download,
            "auto_download_source": (
                "Microsoft symbol server via Volatility 3 (PDB -> ISF)"
                if self.allow_download
                else None
            ),
            "auto_download_target": (
                str(self.symbol_dir / "windows") if self.allow_download else None
            ),
        }
        if not local["file_count"]:
            if self.allow_download:
                status["auto_download_note"] = (
                    "Chưa có symbol local; khi chạy phân tích, symbol kernel còn thiếu sẽ "
                    "được tự động tải từ Microsoft symbol server (chỉ tải symbol, không "
                    "upload RAM dump)."
                )
            else:
                status["warning"] = (
                    "Không tìm thấy file symbol JSON/JSON.XZ/ZIP local. Phân tích Windows "
                    "có thể báo missing_symbols cho tới khi import symbol khớp hoặc bật "
                    "DFIR_MEMORY_ALLOW_SYMBOL_DOWNLOAD=1."
                )
        return status

    def diagnostics(self) -> dict[str, Any]:
        status = self.status()
        status["auto_download_enabled"] = self.allow_download
        status["auto_download_source"] = (
            "Microsoft symbol server via Volatility 3 (PDB downloaded and converted to ISF)"
            if self.allow_download
            else None
        )
        status["auto_download_target"] = (
            str(self.symbol_dir / "windows") if self.allow_download else None
        )
        status["network_policy"] = (
            "offline only; --offline is passed to Volatility (automatic symbol download disabled)"
            if self.offline
            else (
                "automatic symbol download enabled; Volatility 3 may download matching "
                "kernel PDB/ISF symbols from Microsoft's symbol server when a plugin runs"
            )
        )
        status["no_upload_note"] = (
            "The memory dump itself is never uploaded; symbol lookup only requests "
            "symbol metadata keyed by kernel identifiers when network access is enabled."
        )
        return status

    def global_arguments(self) -> list[str]:
        args: list[str] = []
        if self.offline:
            args.append("--offline")
        if self.cache_dir:
            args.extend(["--cache-path", str(self.cache_dir)])
        dirs = [str(path) for path in self.symbol_directories() if path.is_dir()]
        if dirs:
            args.extend(["-s", ";".join(dirs)])
        return args
