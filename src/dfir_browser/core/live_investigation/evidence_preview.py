"""Resolve review snippets from original scoped sources, never AI-provided quotes."""
from __future__ import annotations

import re

from ..errors import DFIRError
from ..log_reader import read_log
from .events import clean_value


def evidence_preview(live, session_id: str, artifact_ref: dict) -> dict:
    session = live._session_or_raise(session_id)
    ref = live.presenter.normalize_artifact_ref(session, artifact_ref)
    if not ref:
        raise DFIRError("Source reference required", code="artifact_reference_required")
    if ref["kind"] != "evtx_event":
        ref["target_url"] = live.presenter._artifact_url(session, ref)
    services = live.services
    filters = ref.get("filters") or {}
    result = {"artifact": ref, "kind": "artifact", "title": ref.get("label") or ref["kind"],
              "rows": [], "fields": {}, "warnings": [], "source_status": "resolved"}
    kind = ref["kind"]
    if kind == "evtx_event":
        event = services.evtx.get_event(ref["log_id"], int(ref["record_id"]), include_raw_xml=False)
        result.update(kind="event", title=f"Event ID {event.get('event_id')} · bản ghi {ref['record_id']}",
            fields={k:event.get(k) for k in ("timestamp_utc","event_id","record_id","channel","provider_name","computer","user_sid","summary","event_data")})
    elif kind.startswith("pcap_"):
        if kind != "pcap_packet":
            detail = live.presenter.resolve_artifact_detail(session, ref)
            result.update(kind="network", fields=detail["fields"], title=detail["title"], warnings=detail.get("warnings", []))
        else:
            source, warnings = live.presenter._pcap_source(session, ref.get("evidence_id"), {
                **filters, "item_id":ref.get("item_id"), "entry_id":ref.get("entry_id")})
            if not source:
                raise DFIRError("Capture source not found", code="artifact_not_found")
            result.update(_packet(services, source["path"], ref["ordinal"]))
            result["fields"]["capture"] = source["filename"]
            result["warnings"].extend(warnings)
    elif kind in {"filesystem_entry", "case_file"}:
        if kind == "case_file":
            path, item = services.cases.file_for_download(session["case_id"], ref["item_id"])
            name = item["name"]
            fields = {"path": name, "size":item["size"], "sha256":item.get("sha256")}
        else:
            record = services.evidence.get(ref["evidence_id"])
            entry = services.indexer.tree_entry(record, ref["entry_id"])
            name, path = entry.full_path, None
            fields = {"path":entry.full_path, "filename":entry.basename, "size":entry.size,
                      "inode":entry.inode, "allocated":entry.allocated, "deleted":entry.deleted}
        result.update(kind="file", title=name, fields=fields)
        lowered = name.lower()
        if lowered.endswith((".pcap", ".pcapng")):
            result["kind"] = "network"
            number = filters.get("packet_number") if filters.get("packet_number") is not None else ref.get("ordinal")
            if number is not None:
                if path is None:
                    path, _ = services.preview.pcap_path(record, ref["entry_id"])
                result.update(_packet(services, path, _positive(number, "packet_number")))
                result["fields"]["capture"] = name
            else:
                result["warnings"].append("Nguồn capture chưa chỉ định gói tin cụ thể. Mở capture để đối chiếu; Agent nên đính kèm số packet hoặc phiên kết nối.")
        else:
            legacy = re.search(r"(?:dòng|line)\s+(\d+)", ref.get("label") or "", re.I)
            line = next((filters[k] for k in ("line_number", "start_line", "line") if filters.get(k) is not None), int(legacy[1]) if legacy else None)
            is_log = lowered.endswith((".log", ".txt", ".csv", ".jsonl", ".ndjson")) or ".log." in lowered
            if line is not None or is_log:
                if path is None:
                    path, _ = services.preview.log_path(record, ref["entry_id"])
                cited = _positive(line, "line_number") if line is not None else None
                start = max(1, cited-2) if cited else 1
                end = _positive(filters.get("end_line") if filters.get("end_line") is not None else cited or 1, "end_line")
                if cited and end < cited:
                    raise DFIRError("end_line precedes line_number", code="invalid_argument")
                try:
                    page = read_log(path, start_line=start, limit=min(20, max(5, end-start+3)))
                except DFIRError as exc:
                    if exc.code != "log_binary_file":
                        raise
                    result["warnings"].append("Tệp nhị phân; dùng bộ đọc gốc để kiểm chứng.")
                else:
                    result.update(kind="log", rows=page["rows"], cited_line=cited,
                                  cited_end=min(end, (cited or 1)+15), encoding=page["encoding"],
                                  locator=f"Dòng {cited}" if cited else "Đầu tệp · chưa có dòng trích dẫn")
                    if cited:
                        if kind == "filesystem_entry":
                            ref["target_url"] = f"/evidence/{ref['evidence_id']}/entries/{ref['entry_id']}/log?line={cited}"
                        else:
                            ref["target_url"] += f"?line={cited}"
                    for row in result["rows"]:
                        if len(row["text"]) > 2000:
                            row["text"] = row["text"][:2000]
                            row["truncated"] = True
                    if not cited:
                        result["warnings"].append("Agent chưa chỉ định số dòng; phần này là đầu tệp, không phải một dòng đã được trích dẫn.")
                    elif not any(row["line"] == cited for row in page["rows"]):
                        result["warnings"].append("Không đọc được dòng được tham chiếu trong phạm vi này.")
    else:
        detail = live.presenter.resolve_artifact_detail(session, ref)
        result.update(fields=detail.get("fields", {}), title=detail.get("title"), warnings=detail.get("warnings", []))
    # Preserve source text bounds without ever accepting an excerpt from a label.
    return clean_value(result, max_str=2000, max_items=40, max_keys=60)


def _positive(value, name):
    try:
        number = int(value)
    except (TypeError, ValueError) as exc:
        raise DFIRError(f"{name} must be a positive integer", code="invalid_argument") from exc
    if number < 1 or isinstance(value, (bool, float)):
        raise DFIRError(f"{name} must be a positive integer", code="invalid_argument")
    return number


def _packet(services, path, number):
    packet = services.pcap.packet_detail(path, number)
    fields = {"packet_number":packet["number"], "time":packet["time"], "length":packet["length"]}
    for layer in packet.get("layers", []):
        header = layer.get("fields", {})
        if layer["name"] in {"IPv4", "IPv6"}:
            fields.update(source_ip=header.get("Source"), destination_ip=header.get("Destination"))
        elif layer["name"] in {"TCP", "UDP"}:
            fields.update(protocol=layer["name"], source_port=header.get("Source port"), destination_port=header.get("Destination port"))
            if header.get("Flags"):
                fields["flags"] = header["Flags"]
        elif layer["name"] in {"ICMP", "ICMPv6"}:
            fields.update(protocol=layer["name"], message_type=header.get("Type"), message_code=header.get("Code"))
    return {"kind":"network", "title":f"Gói tin #{number}", "locator":f"Packet {number}",
            "fields":fields, "warnings":[packet["warning"]] if packet.get("warning") else []}
