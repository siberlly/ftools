"""Presentation of evidence messages without changing forensic records."""
from __future__ import annotations

import re

from ..core.models import EvidenceRecord


def evidence_notices(record: EvidenceRecord) -> dict[str, list]:
    """Separate known successful access messages from actionable warnings.

    Match only messages emitted for successful mount/layout detection. Unknown
    messages remain warnings, and the original text is retained for diagnostics.
    """
    info = []
    warnings = []
    for message in record.warnings:
        if record.exposure_mode == "managed" and re.fullmatch(
            r"created managed read-only EWF exposure .+ with ewfmount", message
        ):
            info.append({
                "title": "Ảnh đĩa đã được mở",
                "message": "Ảnh E01 đang được truy cập ở chế độ chỉ đọc.",
                "detail": message,
            })
        elif record.layout.scope == "partition" and record.layout.filesystem and re.fullmatch(
            r"whole-disk image: no filesystem at sector 0; a partition table with "
            r"[1-9][0-9]* data partition\(s\) was found, so the layout detector will select the data partition",
            message,
        ):
            info.append({
                "title": "Đã nhận diện phân vùng",
                "message": "Ảnh toàn ổ đĩa có bảng phân vùng; ứng dụng đã chọn phân vùng để phân tích.",
                "detail": message,
            })
        else:
            warnings.append(message)
    return {"evidence_info_notices": info, "evidence_warning_notices": warnings}
