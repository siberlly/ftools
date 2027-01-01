"""Synthetic multi-subsystem fixture for agent platform tests.

Every record is generated here; no real evidence content is committed.
"""
from __future__ import annotations

import io
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace

from dfir_browser.core.config import Settings
from dfir_browser.core.index_models import INDEX_SCHEMA_VERSION
from dfir_browser.core.models import EvidenceRecord, Layout
from dfir_browser.core.services import build_services

from pcap_helpers import (
    CLIENT,
    DNS_SERVER,
    SERVER,
    classic_capture,
    client_hello,
    dns_query,
    dns_response,
    ipv4_tcp_frame,
    server_hello,
    udp_frame,
)

EVIDENCE = "ev_000000000001"
EVIDENCE_SIBLING = "ev_000000000002"
EVIDENCE_OTHER_CASE = "ev_000000000003"
MEMORY = "ev_000000000004"

SHA1 = "1" * 40
MD5 = "2" * 32
SHA256 = "3" * 64
SIBLING_SHA1 = "4" * 40
SID = "S-1-5-21-1000"
USER = "alice"
PCAP_TIME_ISO = "2023-11-14T22:13:20.000000Z"

EVIL_PATH = "/Users/alice/evil.exe"
EVIL_WIN_PATH = r"C:\Users\alice\evil.exe"
RECYCLE_PATH = "/Users/alice/$Recycle.Bin/S-1-5-21-1000/$IDELETED.EXE"
CASE_FILE_PATH = "/Users/alice/notes.txt"


def _mtime_ns(iso: str) -> int:
    moment = datetime.fromisoformat(iso.replace("Z", "+00:00"))
    return int(moment.timestamp() * 1_000_000_000)


def _record(
    evidence_id: str,
    filename: str,
    extension: str,
    *,
    case_id: str = "case01",
    kind: str = "disk",
    sha: str = "a" * 64,
    registered_at: str = "2024-01-01T00:00:00Z",
    source_mtime: str = "2024-01-02T00:00:00Z",
) -> EvidenceRecord:
    is_memory = kind == "memory"
    return EvidenceRecord(
        evidence_id=evidence_id,
        resolved_source_path=f"/evidence/{filename}",
        filename=filename,
        extension=extension,
        source_sha256=sha,
        source_size=4096,
        source_mtime_ns=_mtime_ns(source_mtime),
        format="memory" if is_memory else "EWF",
        media_size=4096,
        sector_size=512,
        md5=None,
        sha1=None,
        ewfinfo_version=None if is_memory else "20200101",
        ewfinfo_duration_ms=0.0,
        ewfinfo_command={},
        raw_exposure_path=None if is_memory else "/raw/exposure",
        exposure_mode="direct" if is_memory else "explicit",
        exposure_verified_at=None if is_memory else registered_at,
        exposure_details={},
        layout=Layout(
            scope="memory" if is_memory else "volume",
            filesystem=None if is_memory else "NTFS",
            offset_sectors=0,
            method="memory" if is_memory else "fsstat",
            details={"memory_format": "raw"} if is_memory else {},
        ),
        registered_at=registered_at,
        status="ready",
        case_id=case_id,
        warnings=[],
        evidence_kind=kind,
    )


def _insert_fs_entry(
    con: sqlite3.Connection,
    entry_id: int,
    evidence_id: str,
    scan_id: str,
    full_path: str,
    *,
    entry_type: str = "file",
    deleted: bool = False,
    size: int = 500,
    created: str = "2024-01-10T10:00:00Z",
    modified: str = "2024-01-10T10:00:00Z",
    accessed: str = "2024-01-10T10:01:00Z",
    mft_modified: str = "2024-01-10T10:00:00Z",
    stored_sha1: str | None = SHA1,
    stored_md5: str | None = MD5,
) -> None:
    basename = full_path.rstrip("/").rsplit("/", 1)[-1]
    parent = full_path.rsplit("/", 1)[0] if "/" in full_path else ""
    extension = basename.rsplit(".", 1)[-1].lower() if "." in basename else ""
    con.execute(
        "INSERT INTO filesystem_entries("
        "id,evidence_id,scan_id,full_path,parent_path,basename,extension,inode,sequence,"
        "attribute_id,fls_type,entry_type,allocated,deleted,size,created_time,modified_time,"
        "accessed_time,mft_modified_time,raw_line_hash,stored_md5,stored_sha1,parent_id,has_children"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            entry_id,
            evidence_id,
            scan_id,
            full_path,
            parent,
            basename,
            extension,
            1000 + entry_id,
            1,
            128,
            "-/r" if deleted else "-/-",
            entry_type,
            0 if deleted else 1,
            1 if deleted else 0,
            0 if entry_type == "directory" else size,
            created,
            modified,
            accessed,
            mft_modified,
            f"hash-{entry_id}",
            stored_md5,
            stored_sha1,
            None,
            0,
        ),
    )


def _seed_index(
    con: sqlite3.Connection,
    evidence_id: str,
    scan_id: str,
    status: str = "ready",
    *,
    source_sha: str = "a" * 64,
    stale: int = 0,
    completed_at: str = "2024-01-11T00:00:00Z",
    scanner_version: str = "fls-r-p-l-v2",
    fls_version: str = "",
) -> None:
    con.execute(
        "INSERT INTO evidence_indexes("
        "evidence_id,source_sha256,raw_exposure_path,filesystem,offset_sectors,fls_version,"
        "index_schema_version,scanner_version,status,stale,scan_id,started_at,completed_at,"
        "entries_seen,entries_indexed,parse_errors,unresolved,deleted_files,deleted_directories,"
        "allocated_files,allocated_directories"
        ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (
            evidence_id,
            source_sha,
            "/raw/exposure",
            "NTFS",
            0,
            fls_version,
            INDEX_SCHEMA_VERSION,
            scanner_version,
            status,
            stale,
            scan_id,
            "2024-01-10T23:59:00Z",
            completed_at,
            4,
            4,
            0,
            0,
            1,
            0,
            3,
            0,
        ),
    )


def seed_services(tmp_path: Path, *, monkeypatch=None):
    settings = Settings(
        var_dir=tmp_path / "var",
        allowed_roots=(tmp_path,),
        auto_index=False,
    )
    services = build_services(settings)
    services.cases.create("case02", "Case 02", "Second synthetic case")
    for record in (
        _record(EVIDENCE, "disk1.E01", ".e01"),
        _record(EVIDENCE_SIBLING, "disk2.E01", ".e01", sha="b" * 64),
        _record(EVIDENCE_OTHER_CASE, "disk3.E01", ".e01", case_id="case02", sha="c" * 64),
        _record(MEMORY, "memory.raw", ".raw", kind="memory", sha="d" * 64, registered_at="2024-01-10T10:30:00Z", source_mtime="2024-01-10T10:25:00Z"),
    ):
        services.evidence.registry.upsert(record.to_dict())

    # ---- filesystem index ----
    fls_version = services.indexer._fls_version() or ""
    con = sqlite3.connect(settings.index_database())
    try:
        _seed_index(con, EVIDENCE, "scan1", source_sha="a" * 64, scanner_version=settings.index_scanner_version, fls_version=fls_version)
        _insert_fs_entry(con, 1, EVIDENCE, "scan1", EVIL_PATH, stored_sha1=SHA1, stored_md5=MD5)
        _insert_fs_entry(
            con, 2, EVIDENCE, "scan1", "/Windows/System32/other.exe",
            modified="2024-01-11T09:00:00Z", created="2024-01-11T09:00:00Z",
            stored_sha1="5" * 40, stored_md5="6" * 32,
        )
        _insert_fs_entry(
            con, 3, EVIDENCE, "scan1", "/Users/alice/notes.txt",
            modified="2024-01-12T09:00:00Z", created="2024-01-12T09:00:00Z", deleted=True, size=64,
            stored_sha1="7" * 40, stored_md5="8" * 32,
        )
        _insert_fs_entry(
            con, 4, EVIDENCE, "scan1", "/Users/Shared/copy_evil.exe",
            modified="2024-01-10T10:02:00Z", created="2024-01-10T10:02:00Z", stored_sha1=SHA1, stored_md5=MD5,
        )
        _insert_fs_entry(
            con, 5, EVIDENCE, "scan1", RECYCLE_PATH,
            modified="2024-01-10T10:06:30Z", created="2024-01-10T10:06:30Z", size=64,
            stored_sha1="9" * 40, stored_md5="0" * 32,
        )
        _seed_index(con, EVIDENCE_SIBLING, "scan2", source_sha="b" * 64, scanner_version=settings.index_scanner_version, fls_version=fls_version)
        _insert_fs_entry(
            con, 101, EVIDENCE_SIBLING, "scan2", EVIL_PATH,
            modified="2024-01-10T12:00:00Z", created="2024-01-10T12:00:00Z",
            stored_sha1=SIBLING_SHA1, stored_md5="e" * 32,
        )
        _seed_index(con, EVIDENCE_OTHER_CASE, "scan3", source_sha="c" * 64, scanner_version=settings.index_scanner_version, fls_version=fls_version)
        _insert_fs_entry(
            con, 201, EVIDENCE_OTHER_CASE, "scan3", EVIL_PATH,
            modified="2024-01-10T13:00:00Z", created="2024-01-10T13:00:00Z",
            stored_sha1=SHA1, stored_md5=MD5,
        )
        con.commit()
    finally:
        con.close()

    # ---- registry / Amcache ----
    con = sqlite3.connect(settings.registry_database())
    try:
        con.execute(
            "INSERT INTO registry_hives(hive_id,evidence_id,entry_id,inode,path,name,hive_type,"
            "owner,state,phase,dirty,parser_version,schema_version,key_count,value_count,"
            "amcache_count,created_at,started_at,finished_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("hive1", EVIDENCE, 10, 2001, r"\Users\alice\NTUSER.DAT", "NTUSER.DAT", "ntuser", USER, "ready", "ready", 0, "synthetic-reg", 1, 1, 1, 1, "2024-01-10T23:00:00Z", "2024-01-10T23:00:01Z", "2024-01-10T23:05:00Z"),
        )
        con.execute(
            "INSERT INTO registry_keys(id,hive_id,parent_id,key_path,name,depth,last_write_time,subkey_count,value_count,has_children) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (1, "hive1", None, r"\Users\alice\Software\Microsoft\Windows\CurrentVersion\Run", "Run", 1, "2024-01-10T10:07:00Z", 0, 1, 0),
        )
        con.execute(
            "INSERT INTO registry_values(id,hive_id,key_id,key_path,name,type_name,text_value) VALUES(?,?,?,?,?,?,?)",
            (1, "hive1", 1, r"\Users\alice\Software\Microsoft\Windows\CurrentVersion\Run", "evil", "REG_SZ", EVIL_WIN_PATH),
        )
        con.execute(
            "INSERT INTO registry_amcache(hive_id,source_key_path,schema,program_name,executable_name,"
            "executable_path,hash_algorithm,hash_normalized,hash_valid,normalization_method,size,"
            "publisher,product_version,compile_timestamp,key_mtime,first_run,last_modified) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("hive1", r"\Root\InventoryApplicationFile", "synthetic", "Evil App", "evil.exe", EVIL_WIN_PATH, "sha1", SHA1, 1, "synthetic", 500, "Evil Corp", "1.0", "2024-01-01T00:00:00Z", "2024-01-10T10:04:00Z", "2024-01-10T10:04:00Z", "2024-01-10T10:04:00Z"),
        )
        con.commit()
    finally:
        con.close()

    # ---- EVTX ----
    con = sqlite3.connect(settings.evtx_database())
    try:
        con.execute(
            "INSERT INTO evtx_logs(log_id,evidence_id,entry_id,evidence_path,filename,detected_channel,"
            "parser,parser_version,index_schema,status,phase,records_seen,records_indexed,parse_errors,"
            "created_at,started_at,completed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("log1", EVIDENCE, 20, r"\Windows\System32\winevt\Logs\Security.evtx", "Security.evtx", "Security", "synthetic", "1", 1, "ready", "ready", 3, 3, 0, "2024-01-10T23:00:00Z", "2024-01-10T23:00:01Z", "2024-01-10T23:06:00Z"),
        )
        events = [
            ("Security", "Microsoft-Windows-Security-Auditing", 4688, "2024-01-10T10:05:01Z", "HOST-EVTX", SID, 4444, {"NewProcessName": EVIL_WIN_PATH, "ProcessId": "4444", "SubjectUserName": "alice", "CommandLine": '"C:\\Users\\alice\\evil.exe" -run'}, "Process evil.exe created", "Process Creation", "evil.exe C:\\Users\\alice\\evil.exe 4444 alice"),
            ("Microsoft-Windows-PowerShell/Operational", "Microsoft-Windows-PowerShell", 4104, "2024-01-10T10:08:00Z", "HOST-EVTX", SID, 4444, {"ScriptBlockText": "Start-Process C:\\Users\\alice\\evil.exe"}, "evil.exe script block", "PowerShell ScriptBlock", "evil.exe powershell alice"),
            ("Security", "Microsoft-Windows-Security-Auditing", 5156, "2024-01-10T10:06:00Z", "HOST-EVTX", SID, 4444, {"Application": EVIL_PATH, "DestinationAddress": "93.184.216.34", "DestinationPort": "443", "Url": "http://example.test/evil.exe"}, "Outbound connection observed", "Connection", "93.184.216.34 example.test evil.exe"),
        ]
        for record_id, (channel, provider, event_id, ts, computer, sid, pid, data, message, summary, search_text) in enumerate(events, 1):
            con.execute(
                "INSERT INTO evtx_events(log_id,record_id,timestamp_utc,timestamp_raw,channel,provider_name,"
                "event_id,computer,user_sid,process_id,event_data_json,message,summary,search_text) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                ("log1", record_id, ts, f"raw-{ts}", channel, provider, event_id, computer, sid, pid, json.dumps(data), message, summary, search_text),
            )
        con.commit()
    finally:
        con.close()

    # ---- browser ----
    con = sqlite3.connect(settings.browser_database())
    try:
        con.execute(
            "INSERT INTO browser_artifacts(artifact_id,evidence_id,entry_id,evidence_path,filename,browser,"
            "artifact_type,user,profile_name,backend,parser_version,schema_version,status,phase,"
            "records_seen,records_indexed,completed_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("art1", EVIDENCE, 30, r"\Users\alice\AppData\Local\Google\Chrome\User Data\Default\History", "History", "chrome", "chromium_history", USER, "Default", "sqlite", "synthetic", 1, "ready", "ready", 3, 3, "2024-01-10T23:07:00Z"),
        )
        con.execute(
            "INSERT INTO browser_visits(id,profile_id,artifact_id,user,browser,url,url_norm,scheme,host,domain,title,visit_time,search_text) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (1, "prof1", "art1", USER, "chrome", "http://93.184.216.34/path/evil.exe", "http://93.184.216.34/path/evil.exe", "http", "93.184.216.34", "93.184.216.34", "Download page", "2024-01-10T10:09:00Z", "evil.exe download page alice"),
        )
        con.execute(
            "INSERT INTO browser_downloads(id,profile_id,artifact_id,user,browser,start_time,end_time,url,url_norm,host,domain,final_url,target_path,filename,extension,state,hash_value,hash_algorithm,mime_type,search_text) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (1, "prof1", "art1", USER, "chrome", "2024-01-10T10:09:30Z", "2024-01-10T10:09:40Z", "http://example.test/evil.exe", "http://example.test/evil.exe", "example.test", "example.test", "http://example.test/evil.exe", "/Users/alice/evil.exe", "evil.exe", "exe", "complete", SHA256, "sha256", "application/octet-stream", "evil.exe download alice"),
        )
        con.execute(
            "INSERT INTO browser_cache(id,profile_id,artifact_id,user,browser,url,url_norm,domain,local_path,accessed_time,created_time,modified_time,search_text) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (1, "prof1", "art1", USER, "chrome", "http://cdn.example.test/evil.exe", "http://cdn.example.test/evil.exe", "example.test", "/Users/alice/evil.exe", "2024-01-10T10:09:10Z", "2024-01-10T10:09:05Z", "2024-01-10T10:09:05Z", "evil.exe cache alice"),
        )
        con.commit()
    finally:
        con.close()

    # ---- ShellBags ----
    con = sqlite3.connect(settings.shellbag_database())
    try:
        con.execute(
            "INSERT INTO shellbag_meta(evidence_id,state,progress,hives,nodes,devices,errors_json,warnings_json,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (EVIDENCE, "ready", 100, 1, 2, 1, "[]", "[]", "2024-01-10T23:08:00Z"),
        )
        con.execute(
            "INSERT INTO shellbag_nodes(node_id,evidence_id,hive_id,parent_id,depth,name,path,item_type,type_name,is_dir,is_device,device_id,drive,volume_label,device_path,size_bytes,key_last_write_utc,embedded_timestamps_json,registry_key_path,registry_value_name,registry_key_id,user_sid,mru_rank,warnings_json) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (1, EVIDENCE, "hive1", None, 0, USER, r"C:\Users\alice", 0, "folder", 1, 0, None, None, None, None, None, "2024-01-10T10:10:00Z", "[]", r"\ShellNoRoam\BagMRU", "0", 1, SID, 1, "[]"),
        )
        con.execute(
            "INSERT INTO shellbag_nodes(node_id,evidence_id,hive_id,parent_id,depth,name,path,item_type,type_name,is_dir,is_device,device_id,drive,volume_label,device_path,size_bytes,key_last_write_utc,embedded_timestamps_json,registry_key_path,registry_value_name,registry_key_id,user_sid,mru_rank,warnings_json) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (2, EVIDENCE, "hive1", 1, 1, "evil.exe", r"C:\Users\alice\evil.exe", 0, "file", 0, 0, None, None, None, None, 500, "2024-01-10T10:10:30Z", '["2024-01-09T12:00:00Z"]', r"\ShellNoRoam\BagMRU", "1", 2, SID, 2, "[]"),
        )
        con.commit()
    finally:
        con.close()

    # ---- triage ----
    con = sqlite3.connect(settings.triage_database())
    try:
        con.execute(
            "INSERT INTO triage_jobs(job_id,evidence_id,entry_id,inode,case_id,profile_version,status,phase,"
            "created_at,started_at,finished_at,sha256,md5,sha1,size,file_type,mime_type,findings_count,"
            "strings_count,warnings_json,errors_json) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("triage1", EVIDENCE, 1, 1001, "case01", "synthetic", "complete", "ready", "2024-01-10T10:15:00Z", "2024-01-10T10:15:01Z", "2024-01-10T10:15:30Z", SHA256, MD5, SHA1, 500, "PE32 executable", "application/x-dosexec", 1, 2, "[]", "[]"),
        )
        con.execute("INSERT INTO triage_strings(job_id,encoding,offset,value) VALUES(?,?,?,?)", ("triage1", "ascii", 10, "evil.exe connect 93.184.216.34 example.test"))
        con.execute("INSERT INTO triage_yara_matches(job_id,rule,namespace,tags_json,meta_json,strings_json) VALUES(?,?,?,?,?,?)", ("triage1", "Synthetic_Evil_Rule", "test", "[]", "{}", "[]"))
        con.execute("INSERT INTO triage_findings(job_id,category,value,encoding,offset,rule_id,reason) VALUES(?,?,?,?,?,?,?)", ("triage1", "executable", "MZ", "ascii", 0, "pe_header", "MZ header found"))
        con.commit()
    finally:
        con.close()

    # ---- memory ----
    con = sqlite3.connect(settings.memory_database())
    try:
        con.execute(
            "INSERT INTO memory_evidence(evidence_id,source_path,filename,extension,evidence_kind,memory_format,"
            "format_supported,magic_hex,os_hint,source_sha256,source_size,source_mtime_ns,case_id,provenance_json,updated_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (MEMORY, "/evidence/memory.raw", "memory.raw", ".raw", "memory", "raw", 1, "454c46", "windows", "d" * 64, 4096, _mtime_ns("2024-01-10T10:25:00Z"), "case01", "{}", "2024-01-10T10:30:00Z"),
        )
        con.execute(
            "INSERT INTO memory_jobs(job_id,evidence_id,status,phase,plugins_json,params_json,source_sha256,"
            "volatility_version,symbol_identity,job_cache_key,progress_percent,total_plugins,completed_plugins,"
            "failed_plugins,current_plugin,cancel_requested,warnings_json,created_at,started_at,completed_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("memjob_test001", MEMORY, "completed", "ready", json.dumps(["windows.info", "windows.pslist", "windows.pstree", "windows.netscan"]), "{}", "d" * 64, "2.28.2", "sym1", "cache1", 100, 4, 4, 0, None, 0, "[]", "2024-01-10T10:20:00Z", "2024-01-10T10:20:05Z", "2024-01-10T10:21:00Z"),
        )
        executions = [
            ("ex_info", "windows.info", "Info", 5, 5),
            ("ex_pslist", "windows.pslist", "PsList", 4, 4),
            ("ex_pstree", "windows.pstree", "PsTree", 0, 0),
            ("ex_netscan", "windows.netscan", "NetScan", 2, 2),
            ("ex_psscan", "windows.psscan", "PsScan", 1, 1),
        ]
        for execution_id, plugin_id, plugin_name, rows_seen, rows_stored in executions:
            con.execute(
                "INSERT INTO memory_plugin_executions(execution_id,job_id,evidence_id,plugin_id,"
                "plugin_name,status,phase,params_json,cache_key,rows_seen,rows_stored,truncated,"
                "warnings_json,started_at,completed_at,cached) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (execution_id, "memjob_test001", MEMORY, plugin_id, plugin_name, "completed", "ready", "{}", f"cache_{execution_id}", rows_seen, rows_stored, 0, "[]", "2024-01-10T10:20:06Z", "2024-01-10T10:20:30Z", 0),
            )
        processes = [
            ("1234:0x3000", 1234, 612, "explorer.exe", "0x3000", "2024-01-10T10:00:00Z", None, r"C:\Windows\explorer.exe", r"C:\Windows\explorer.exe", "612:0x2000", 612, "0x2000", "pslist", 1),
            ("612:0x2000", 612, 4, "smss.exe", "0x2000", "2024-01-10T09:59:00Z", None, r"C:\Windows\System32\smss.exe", r"C:\Windows\System32\smss.exe", None, 4, None, "pslist", 2),
            ("4444:0xdead", 4444, 1234, "evil.exe", "0xdead", "2024-01-10T10:05:00Z", "2024-01-10T10:06:00Z", '"C:\\Users\\alice\\evil.exe" -run', EVIL_WIN_PATH, "1234:0x3000", 1234, "0x3000", "pslist", 3),
            ("4444:0xbeef", 4444, 1234, "dup.exe", "0xbeef", "2024-01-10T11:00:00Z", None, r"C:\Temp\dup.exe", r"C:\Temp\dup.exe", "1234:0x3000", 1234, "0x3000", "psscan", 4),
            ("9999:0x0", 9999, None, "ghost.exe", "0x0", None, None, None, None, None, None, None, "pslist", 5),
        ]
        for process_key, pid, ppid, image, offset, create, exit_time, cmd, path, parent_key, parent_pid, parent_off, plugin, index in processes:
            search = " ".join(str(x) for x in [process_key, pid, ppid, image, path, cmd, "alice"] if x)
            con.execute(
                "INSERT INTO memory_processes(evidence_id,job_id,execution_id,plugin_id,record_index,"
                "process_key,pid,ppid,image_name,offset,threads,handles,session_id,wow64,create_time,exit_time,"
                "cmdline,path,audit_text,tree_depth,parent_pid,parent_offset,parent_process_key,raw_json,search_text) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (MEMORY, "memjob_test001", f"ex_{plugin}", f"windows.{plugin}", index, process_key, pid, ppid, image, offset, 10, 100, 1, 0, create, exit_time, cmd, path, None, 1, parent_pid, parent_off, parent_key, "{}", search),
            )
        network = [
            ("TCPv4", "10.0.0.5", 49152, "93.184.216.34", 443, "ESTABLISHED", 4444, "evil.exe", "2024-01-10T10:05:30Z"),
            ("TCPv4", "10.0.0.5", 49153, "192.168.1.10", 445, "ESTABLISHED", 1234, "explorer.exe", "2024-01-10T10:06:00Z"),
            ("TCPv4", "10.0.0.5", 49154, "1.1.1.1", 443, "ESTABLISHED", 612, "smss.exe", "2024-01-10T10:06:10Z"),
        ]
        for index, (proto, local, lport, foreign, fport, state, pid, owner, created) in enumerate(network, 1):
            con.execute(
                "INSERT INTO memory_network(evidence_id,job_id,execution_id,plugin_id,record_index,offset,"
                "proto,local_addr,local_port,foreign_addr,foreign_port,state,pid,owner,created,raw_json,search_text) "
                "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (MEMORY, "memjob_test001", "ex_netscan", "windows.netscan", index, f"0x{index}", proto, local, lport, foreign, fport, state, pid, owner, created, "{}", f"{proto} {local} {foreign} {owner}"),
            )
        con.execute(
            "INSERT INTO memory_findings(finding_id,evidence_id,job_id,severity,priority,category,title,reason,"
            "classification,source_plugin,supporting_json,confidence,limitations,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            ("memfinding1", MEMORY, "memjob_test001", "high", 0, "psscan_only", "Psscan-only process candidate: evil.exe", "Process evil.exe found in psscan but not pslist", "heuristic_suspicion", "windows.psscan", json.dumps(["memory_process:4444:0xdead"]), "medium", "Not a malware verdict; heuristic observation.", "2024-01-10T10:21:00Z"),
        )
        info_rows = [
            {"variable": "ComputerName", "value": "HOST-MEM"},
            {"variable": "NTBuildLab", "value": "19041.1.amd64fre"},
            {"variable": "Major/Minor", "value": "10.0"},
            {"variable": "MachineType", "value": "AMD64"},
            {"variable": "SystemTime", "value": "2024-01-10T10:20:00Z"},
        ]
        for index, row in enumerate(info_rows, 1):
            con.execute(
                "INSERT INTO memory_records(evidence_id,job_id,execution_id,plugin_id,record_index,record_type,"
                "name,data_json,search_text) VALUES(?,?,?,?,?,?,?,?,?)",
                (MEMORY, "memjob_test001", "ex_info", "windows.info", index, "info", row["variable"], json.dumps(row), " ".join(row.values())),
            )
        con.commit()
    finally:
        con.close()

    # ---- PCAP case file (real synthetic capture + derived index) ----
    frames = [
        udp_frame(CLIENT, DNS_SERVER, 5000, 53, dns_query("example.test")),
        udp_frame(DNS_SERVER, CLIENT, 53, 5000, dns_response("example.test", address=bytes([198, 51, 100, 20]))),
        ipv4_tcp_frame(CLIENT, SERVER, 40000, 443, 1, payload=client_hello("example.test")),
        ipv4_tcp_frame(SERVER, CLIENT, 443, 40000, 1, payload=server_hello()),
    ]
    capture_bytes = classic_capture(frames, base_time=1_700_000_000)
    capture_path = tmp_path / "capture.pcap"
    capture_path.write_bytes(capture_bytes)
    item = services.cases.add_file("case01", "capture.pcap", io.BytesIO(capture_bytes))
    stored, _ = services.cases.file_for_download("case01", item["id"])
    services.pcap.summary(stored)
    services.pcap.inventory(stored)
    services.pcap.artifact_summary(stored)
    pcap_key = str(stored.resolve())
    pcap_con = sqlite3.connect(services.pcap.database)
    try:
        pcap_con.execute(
            "INSERT OR REPLACE INTO artifact_files(path,artifact_id,kind,name,url,host,media_type,size,"
            "sha256,complete,decoded,status,content_encoding,session_id,first_packet) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (pcap_key, 1, "file", "evil.exe", "http://example.test/evil.exe", "example.test", "application/octet-stream", 2, SHA256, 1, 1, 200, None, None, 1),
        )
        pcap_con.execute(
            "INSERT OR REPLACE INTO artifact_credentials(path,ordinal,protocol,method,username,secret,"
            "secret_present,confidence,session_id,packet,warnings) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
            (pcap_key, 1, "HTTP", "Basic", USER, "hunter2-synthetic-secret", 1, "high", None, 1, "[]"),
        )
        pcap_con.commit()
    finally:
        pcap_con.close()

    # ---- text case attachment ----
    text_source = tmp_path / "notes.txt"
    text_source.write_text("synthetic attachment note", encoding="utf-8")
    services.cases.add_file("case01", "notes.txt", io.BytesIO(text_source.read_bytes()))

    # ---- recycle bin mock ----
    recycle_payload = {
        "evidence_id": EVIDENCE,
        "entry_id": 5,
        "is_recycle_entry": True,
        "filename": "$IDELETED.EXE",
        "evidence_path": RECYCLE_PATH,
        "kind": "info",
        "sid": SID,
        "recycled_name": "DELETED.EXE",
        "info_entry_id": 5,
        "content_entry_id": None,
        "version": 2,
        "original_path": EVIL_WIN_PATH,
        "original_size": 500,
        "deleted_time_utc": "2024-01-10T10:06:30Z",
        "deleted_time_raw": "133500000000000000",
        "deletion_source": "$I",
        "warnings": [],
        "state": "ready",
    }
    if monkeypatch is not None:
        monkeypatch.setattr(
            services.recycle_bin,
            "metadata",
            lambda record, entry_id: SimpleNamespace(to_dict=lambda: dict(recycle_payload)),
        )
    else:
        services.recycle_bin.metadata = lambda record, entry_id: SimpleNamespace(to_dict=lambda: dict(recycle_payload))

    # ---- timeline index (ready generation for ev_disk1) ----
    generations = services.investigation._generations(EVIDENCE)
    timeline_con = sqlite3.connect(settings.var_dir / "cases" / "timeline.db")
    try:
        timeline_con.execute(
            "INSERT OR REPLACE INTO timeline_meta(evidence_id,state,generations,skipped,errors,updated_at,progress,generation,pending_generation) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (EVIDENCE, "ready", json.dumps(generations, sort_keys=True), 0, "{}", "2024-01-10T23:10:00Z", 100, "gen1", None),
        )
        timeline_events = [
            ("evt-filesystem-1", "filesystem", "1", "2024-01-10T10:00:00.000000Z", "modified", "evil.exe", f"File modified: {EVIL_PATH}", EVIL_PATH, "evil.exe", None, SHA1, MD5, None, f"/evidence/{EVIDENCE}/entry/1", json.dumps({"scan_id": "scan1"}), "gen1", "RAW-MODIFIED"),
            ("evt-evtx-1", "evtx", "log1:1", "2024-01-10T10:05:01.000000Z", "process_created", "Process Creation", "Process evil.exe created", None, None, None, None, None, SID, "/event-logs/log1/events/1", json.dumps({"log_id": "log1", "record_id": 1}), "gen1", "raw-2024-01-10T10:05:01Z"),
            ("evt-browser-1", "browser", "1", "2024-01-10T10:09:00.000000Z", "visited", "Download page", "http://93.184.216.34/path/evil.exe", None, "evil.exe", None, None, None, USER, "/browser/records/visit/1", json.dumps({"artifact_id": "art1", "record_id": 1}), "gen1", "2024-01-10T10:09:00Z"),
        ]
        timeline_con.executemany(
            "INSERT OR IGNORE INTO timeline_events(evidence_id,event_id,source_type,source_record_id,occurred_at_utc,timestamp_kind,title,summary,path,filename,sha256,sha1,md5,actor,source_url,provenance,generation,raw_timestamp) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(EVIDENCE, *row) for row in timeline_events],
        )
        # Make ev_disk2's stored generation stale so the unified timeline
        # exercises the stale warning and bounded direct fallback path.
        stale_generations = json.dumps({"filesystem": [], "amcache": [], "evtx": [], "browser": []})
        timeline_con.execute(
            "INSERT OR REPLACE INTO timeline_meta(evidence_id,state,generations,skipped,errors,updated_at,progress,generation,pending_generation) "
            "VALUES(?,?,?,?,?,?,?,?,?)",
            (EVIDENCE_SIBLING, "ready", stale_generations, 0, "{}", "2024-01-10T12:30:00Z", 100, "old-gen", None),
        )
        timeline_con.commit()
    finally:
        timeline_con.close()

    return services, {
        "text_source": text_source,
        "capture_path": capture_path,
        "pcap_item": item,
    }
