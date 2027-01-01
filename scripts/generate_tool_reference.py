#!/usr/bin/env python3
"""Generate a compact Markdown reference from the registered MCP schemas.

Imports tool declarations only: does not initialize Services or read evidence.
Run with the project's Python environment from any working directory.
"""
from __future__ import annotations

import argparse
import os
from collections import defaultdict
from pathlib import Path

from dfir_browser.core.mcp_transport import COMPACT_TOOLS
from dfir_browser.core.tool_discovery import categorize_tool
from dfir_browser.mcp_server import mcp


def render() -> str:
    groups = defaultdict(list)
    tools = mcp._tool_manager._tools
    for name, tool in sorted(tools.items()):
        groups[categorize_tool(name, tool.description)].append((name, tool))
    rows = [
        '# MCP tool catalog', '',
        'Tệp sinh từ registry và input schema trong code; không chép tay danh sách tool.', '',
        f'Tổng: **{len(tools)} tool đăng ký**; **{len(COMPACT_TOOLS & set(tools))} tool public trong profile compact**.', '',
        'Tạo lại: `.venv/bin/python scripts/generate_tool_reference.py`.',
        'Kiểm tra không có sai lệch: thêm `--check`.', '',
        '`*` sau tham số nghĩa là schema đánh dấu bắt buộc. Các điều kiện chọn một trong',
        'nhiều scope/selector vẫn cần xem `describe_tool(include_schema=true)` và description.',
        'RO là annotation readOnlyHint=true; WRITE/SENSITIVE không có nghĩa được ghi vào',
        'ảnh chứng cứ. Các tool này có thể đổi case, ghi derived data hoặc tiết lộ dữ liệu.',
        'Annotation không thay thế policy thực thi. Cột compact chỉ biểu thị public exposure;',
        'tool còn lại có thể gọi qua invoke_tool khi profile/policy cho phép.', '',
        '[Hướng dẫn MCP](../DFIR_BROWSER_MCP.md) · [Mục lục](../README.md)', '',
    ]
    for category, entries in sorted(groups.items()):
        rows.extend([f'## {category} ({len(entries)})', '',
                     '| Tool | Tham số | Annotation | Compact |',
                     '| --- | --- | --- | --- |'])
        for name, tool in entries:
            required = set(tool.parameters.get('required') or [])
            args = ', '.join(f'`{key}{"*" if key in required else ""}`'
                             for key in tool.parameters.get('properties', {})) or '—'
            annotation = getattr(tool, 'annotations', None)
            access = 'RO' if getattr(annotation, 'readOnlyHint', None) is True else 'WRITE/SENSITIVE'
            rows.append(f'| `{name}` | {args} | {access} | {"Có" if name in COMPACT_TOOLS else "—"} |')
        rows.append('')
    return '\n'.join(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    target = Path(__file__).resolve().parents[1] / 'docs/reference/TOOL_CATALOG.md'
    content = render()
    if args.check:
        if not target.exists() or target.read_text() != content:
            raise SystemExit('Tool reference differs from the active source registry; regenerate it.')
        print('Tool reference matches the source registry.')
        return
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    print(os.path.relpath(target, Path.cwd()))


if __name__ == '__main__':
    main()
