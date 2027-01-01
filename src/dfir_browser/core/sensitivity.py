"""Conservative preview labels and explicit text-only redaction.

This is a heuristic over filenames and returned text, not a secret scanner or
an authorization boundary. Original evidence and source IDs are never changed.
"""
from __future__ import annotations

import re

_ASSIGNMENT = re.compile(
    r"\b(?:password|passwd|pwd|secret(?:[_-]?key)?|api[_-]?key|access[_-]?token|"
    r"refresh[_-]?token|client[_-]?secret|private[_-]?key)\b[\"']?\s*[:=]\s*\S", re.I)
_BEARER = re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{8,}", re.I)


def _texts(rows):
    for row in rows:
        if isinstance(row.get("text"), str):
            yield row["text"]
        yield from _texts(row.get("context") or [])


def sensitivity_metadata(path, rows, *, redact=False):
    name = str(path).replace("\\", "/").rsplit("/", 1)[-1].casefold()
    reasons = []
    if name == ".env" or name.startswith(".env.") or name.endswith((".cred", ".credentials")):
        reasons.append("credential_filename")
    if name in {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "sam", "security"} or name.endswith((".key", ".pem")):
        reasons.append("potential_secret_filename")
    for text in _texts(rows):
        if _ASSIGNMENT.search(text):
            reasons.append("secret_assignment_in_returned_text")
        if _BEARER.search(text):
            reasons.append("bearer_value_in_returned_text")
        if re.search(r"-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----", text):
            reasons.append("private_key_header_in_returned_text")
    reasons = list(dict.fromkeys(reasons))
    warnings = []
    if reasons:
        warnings.append("Potential sensitive evidence: filename/returned-text heuristic matched. This is not a complete secret scan.")
    if redact:
        warnings.append("Returned source text is redacted. Filenames, source references and original call arguments are not redacted; original viewers can reveal original evidence.")
    return {
        "sensitive": bool(reasons), "sensitivity_reasons": reasons,
        "sensitivity_scope": "filename_and_returned_text_heuristic_only",
        "redacted": bool(redact), "warnings": warnings,
    }


def redact_rows(rows):
    result = []
    for row in rows:
        item = dict(row)
        if isinstance(item.get("text"), str):
            item["text"] = "[REDACTED]"
            item["redacted"] = True
        if isinstance(item.get("context"), list):
            item["context"] = redact_rows(item["context"])
        result.append(item)
    return result


def audit_sensitive_read(services, metadata, *, evidence_id=None, case_id=None,
                         entry_id=None, item_id=None, start_line=1, returned=0):
    if metadata["sensitive"]:
        services.audit.event("sensitive_evidence_read", evidence_id=evidence_id,
            details={"case_id":case_id,"entry_id":entry_id,"item_id":item_id,
                     "start_line":start_line,"returned":returned,
                     "redacted":metadata["redacted"],"reasons":metadata["sensitivity_reasons"]})
