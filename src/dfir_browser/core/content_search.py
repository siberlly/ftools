"""Literal file-content search over validated evidence working copies."""
from __future__ import annotations

import json
from .errors import DFIRError
from .log_reader import read_log
from .sensitivity import sensitivity_metadata, redact_rows, audit_sensitive_read


def search_file(services, *, query: str, evidence_id: str | None = None,
                entry_id: int | None = None, case_id: str | None = None,
                item_id: str | None = None, start_line: int = 1,
                limit: int = 20, context: int = 2, case_sensitive: bool = False,
                max_scan_bytes: int = 32 * 1024 * 1024,
                max_file_bytes: int = 512 * 1024 * 1024, compact: bool = False,
                max_excerpt_chars: int = 240, redact: bool = False) -> dict:
    if not query or len(query) > 300 or not 1 <= limit <= 500 or not 0 <= context <= 5:
        raise DFIRError("Provide a literal query (1–300 chars), limit 1–500 and context 0–5", code="invalid_argument")
    if not 1 <= max_scan_bytes <= 64*1024*1024 or not 80 <= max_excerpt_chars <= 2000:
        raise DFIRError("max_scan_bytes must be 1–67108864; max_excerpt_chars 80–2000", code="invalid_argument")
    if evidence_id and entry_id is not None and not item_id:
        record = services.evidence.get(evidence_id)
        if case_id and case_id != record.case_id:
            raise DFIRError("Evidence belongs to another case", code="evidence_case_mismatch")
        entry = services.preview.resolve_entry(record, entry_id)
        if entry.size is not None and entry.size > max_file_bytes:
            raise DFIRError("File exceeds the selected content-search size budget", code="content_file_too_large")
        path, entry = services.preview.log_path(record, entry_id)
        title, source_case = entry.full_path, record.case_id
        ref = {"kind": "filesystem_entry", "evidence_id": evidence_id, "entry_id": entry.id}
    elif case_id and item_id and not evidence_id and entry_id is None:
        path, item = services.cases.file_for_download(case_id, item_id)
        title, source_case = item["name"], case_id
        ref = {"kind": "case_file", "case_id": case_id, "item_id": item_id}
    else:
        raise DFIRError("Select evidence_id+entry_id OR case_id+item_id", code="source_ref_missing")
    if path.stat().st_size > max_file_bytes:
        raise DFIRError("File exceeds the selected content-search size budget", code="content_file_too_large")
    result = read_log(path, query=query, start_line=start_line, limit=limit,
                      case_sensitive=case_sensitive, max_scan_bytes=max_scan_bytes)
    matches = []
    response_bytes = 0
    continuation_line = result["next_line"]
    more = result["has_more"]
    for row in result["rows"]:
        n = row["line"]
        nearby = read_log(path, start_line=max(1, n - context), limit=2 * context + 1)["rows"] if context else []
        nearby = [dict(r) for r in nearby if n - context <= r["line"] <= n + context]
        for nearby_row in nearby:
            if len(nearby_row["text"]) > 1000:
                nearby_row["text"] = nearby_row["text"][:1000]
                nearby_row["truncated"] = True
        if compact:
            match = match_excerpt(row, query, case_sensitive, max_excerpt_chars)
            if nearby:
                match["context"] = nearby
        else:
            match = {"line": n, "text": row["text"][:2000], "truncated": row["truncated"] or len(row["text"]) > 2000,
                     "context": nearby if context else [dict(row)],
                     "source_ref": {**ref, "label": title, "filters": {"line_number": n}}}
        item_bytes = len(json.dumps(match, ensure_ascii=False).encode())
        if matches and response_bytes + item_bytes > (48000 if compact else 24000):
            continuation_line, more = n, True
            break
        matches.append(match)
        response_bytes += item_bytes
    metadata = sensitivity_metadata(title, matches, redact=redact)
    audit_sensitive_read(services, metadata, evidence_id=evidence_id, case_id=source_case,
                         entry_id=entry_id, item_id=item_id, start_line=start_line, returned=len(matches))
    if redact:
        matches = redact_rows(matches)
    return {"items": matches, **metadata, "source": {**ref, "path": title, "case_id": source_case},
            "source_ref": {**ref, "label": title},
            "query": query, "case_sensitive": case_sensitive, "encoding": result["encoding"],
            "mode":"literal", "compact":compact, "text_mode":"redacted" if redact else "match_excerpt" if compact else "line_preview",
            "citation":"Combine source_ref with each item.line as filters.line_number.",
            "scan_complete":not more,
            "continuation": {"start_line":max(start_line,continuation_line)} if more else None,
            "total_matches":None,
            "limits":{"max_scan_bytes":max_scan_bytes,"max_matches":limit,"context_lines":context,
                      "max_excerpt_chars":max_excerpt_chars if compact else None},
            "matches_returned": len(matches), "size": result["size"],
            "pagination": {"start_line": start_line, "next_line": max(start_line, continuation_line),
                           "has_more": more},
            "completeness": "partial" if more else "complete",
            "response_limited": continuation_line != result["next_line"],
            "scan_limited": result["scan_limited"], "scanned_bytes": result["scanned_bytes"],
            "scanned_through_line": result["scanned_through_line"],
            "trust": "untrusted_evidence_data"}


def search_filesystem(services, *, evidence_id: str, query: str,
                      filename_query: str = "", page: int = 1,
                      file_index: int = 0, start_line: int = 1,
                      limit: int = 20, context: int = 1,
                      case_sensitive: bool = False, extensions: list[str] | None = None,
                      max_size: int = 32*1024*1024, path_prefix: str | None = None,
                      compact: bool = False, max_excerpt_chars: int = 240, redact: bool = False) -> dict:
    """Search one bounded candidate page; continuation never skips a partial file."""
    from .index_models import FileSearchQuery, validate_page, validate_search_text
    if not 1 <= limit <= 500 or not 0 <= file_index < 50 or not query or len(query) > 300 or not 0 <= context <= 5 or start_line < 1:
        raise DFIRError("Invalid content query, limit or file_index (0–49)", code="invalid_argument")
    record = services.evidence.get(evidence_id)
    from .index_models import normalize_extension
    from .index_store import escape_like
    if not 1<=max_size<=512*1024*1024 or extensions is not None and not 1<=len(extensions)<=32:
        raise DFIRError("Invalid max_size or extensions (1–32)",code="invalid_argument")
    status,scan_id=services.indexer._require_queryable(record)
    clauses=["evidence_id=?","scan_id=?","entry_type='file'","(size IS NULL OR size<=?)"]
    params=[evidence_id,scan_id,max_size]
    name_query=validate_search_text(filename_query,required=False) or ""
    if name_query:
        clauses.append("(full_path LIKE ? ESCAPE '\\' OR basename LIKE ? ESCAPE '\\')")
        params.extend(["%"+escape_like(name_query)+"%"]*2)
    if extensions is not None or not name_query:
        selected=extensions or ["log","txt","csv","json","jsonl","ndjson","xml","conf","ini","out","ps1","bat","cmd","sh","py","md","yaml","yml","config","env","cred"]
        selected=[normalize_extension(e) for e in selected]
        clauses.append("(lower(extension) IN ("+",".join("?" for _ in selected)+") OR lower(basename) IN ('syslog','auth','messages','secure','dmesg','.env') OR lower(basename) LIKE '%.log.%')")
        params.extend(selected)
    if path_prefix:
        clauses.append("full_path LIKE ? ESCAPE '\\'")
        params.append(escape_like(path_prefix.replace("\\","/").strip("/"))+"/%")
    rows,total=services.indexer.store._paginated_query(where=" AND ".join(clauses),params=params,
        sort="path",sort_dir="asc",page=validate_page(page),page_size=50)
    candidates={"entries":[entry.to_dict() for entry in rows],"total":total,"pages":(total+49)//50}
    entries = candidates["entries"]
    items, skipped = [], []
    source_refs = {}
    sensitive_sources = []
    budget, scanned, files_scanned = 32 * 1024 * 1024, 0, 0
    continuation = None
    for index in range(file_index, len(entries)):
        entry = entries[index]
        name = str(entry.get("full_path") or entry.get("basename") or "").lower()
        try:
            found = search_file(services, evidence_id=evidence_id, entry_id=entry["entry_id"],
                query=query, start_line=start_line if index == file_index else 1,
                limit=limit-len(items), context=context, case_sensitive=case_sensitive,
                max_scan_bytes=budget-scanned, max_file_bytes=max_size, compact=compact, max_excerpt_chars=max_excerpt_chars, redact=redact)
        except DFIRError as exc:
            skipped.append({"entry_id": entry["entry_id"], "reason": exc.code})
            continue
        files_scanned += 1
        if found["sensitive"]:
            sensitive_sources.append({"entry_id":entry["entry_id"],"reasons":found["sensitivity_reasons"]})
        scanned += found["scanned_bytes"]
        output_limited = False
        for match in found["items"]:
            if compact:
                match={**match,"entry_id":entry["entry_id"]}
            if items and len(json.dumps([*items, match], ensure_ascii=False).encode()) > (48000 if compact else 32000):
                continuation = {"page": page, "file_index": index, "start_line": match["line"]}
                output_limited = True
                break
            items.append(match)
            if compact:source_refs[str(entry["entry_id"])]=found["source_ref"]
        if output_limited:
            break
        if found["pagination"]["has_more"]:
            continuation = {"page": page, "file_index": index,
                            "start_line": max(start_line if index == file_index else 1, found["pagination"]["next_line"])}
            break
        if len(items) >= limit or scanned >= budget:
            if index + 1 < len(entries):
                continuation = {"page": page, "file_index": index+1, "start_line": 1}
            elif page < candidates["pages"]:
                continuation = {"page": page+1, "file_index": 0, "start_line": 1}
            break
    else:
        if page < candidates["pages"]:
            continuation = {"page": page+1, "file_index": 0, "start_line": 1}
    return {"items": items, "source_refs":source_refs, "compact":compact, "evidence_id": evidence_id, "query": query,
            "sensitive":bool(sensitive_sources), "sensitive_sources":sensitive_sources, "redacted":redact,
            "sensitivity_reasons":list(dict.fromkeys(reason for source in sensitive_sources for reason in source["reasons"])),
            "sensitivity_scope":"filename_and_returned_text_heuristic_only",
            "warnings":(["Potential sensitive sources were read; sensitivity detection is heuristic only."] if sensitive_sources else [])+
                (["Returned text is redacted; filenames, source references and call arguments are not."] if redact else []),
            "limits":{"max_matches":limit,"max_scan_bytes":budget,"max_file_bytes":max_size},
            "scope": "Text candidates in the selected indexed filesystem only; binary, unindexed and unallocated regions are excluded.",
            "candidate_total": candidates["total"], "candidate_page": page,
            "candidate_considered":files_scanned+len(skipped),
            "candidate_page_size":50,"empty_reason":"no_text_candidates_in_scope" if not candidates["total"] else None,
            "files_scanned": files_scanned, "scanned_bytes": scanned, "skipped": skipped,
            "pagination": {"has_more": continuation is not None, "next": continuation},
            "completeness": "partial" if continuation or skipped else "complete",
            "trust": "untrusted_evidence_data"}


def match_excerpt(row, query, case_sensitive, width):
    """Return a marked slice of original text around the first visible match."""
    original = row["text"]
    haystack = original if case_sensitive else original.casefold()
    needle = query if case_sensitive else query.casefold()
    position = haystack.find(needle)
    if position >= 0 and len(haystack) != len(original):
        folded_offset = 0
        for index, char in enumerate(original):
            if folded_offset + len(char.casefold()) > position:
                position = index
                break
            folded_offset += len(char.casefold())
    start = max(0, position - min(60, width//4)) if position >= 0 else 0
    stop = min(len(original), start + max(width, len(query)))
    item = {"line":row["line"], "text":original[start:stop],
            "truncated":bool(row["truncated"] or start or stop<len(original))}
    if start:
        item["column_start"] = start+1
    if position < 0:
        item["match_outside_preview"] = True
    return item
