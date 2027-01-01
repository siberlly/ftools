"""Shared, persistent PCAP metadata index for the web UI and MCP tools.

Two derived layers are stored per capture:

* ``captures``/``packets`` — the original packet summary index used by packet
  browsing and per-packet detail.
* ``inventory``/``hosts``/``sessions``/``dns_records``/``tls_records`` — the
  NetworkMiner-style host, flow, DNS and TLS inventory with packet provenance.

Both layers are rebuilt lazily from the capture and are keyed by path plus the
file size/mtime/ctime identity. Nothing here modifies the capture.
"""

from __future__ import annotations

import fcntl
import hashlib
import ipaddress
import json
import os
import sqlite3
import threading
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from . import pcap
from .pcap_artifacts import ARTIFACT_VERSION, build_artifacts
from .pcap_detail import FRAME_LIMIT, follow_tcp_stream, packet_detail_frame
from .pcap_http import export_http_objects, extract_http_objects, object_metadata
from .pcap_inventory import INVENTORY_VERSION, build_inventory

MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 100
MAX_QUERY_LENGTH = 256
CAPTURE_INDEX_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS captures (
    path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL, sha256 TEXT NOT NULL, summary TEXT NOT NULL,
    http_metadata TEXT, format_version INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS packets (
    path TEXT NOT NULL, number INTEGER NOT NULL, offset INTEGER NOT NULL,
    captured INTEGER NOT NULL, link_type INTEGER NOT NULL,
    src TEXT, dst TEXT, sport INTEGER, dport INTEGER,
    protocol TEXT NOT NULL, row_json TEXT NOT NULL,
    PRIMARY KEY(path, number)
);
CREATE INDEX IF NOT EXISTS packets_endpoints ON packets(path, src, dst);

CREATE TABLE IF NOT EXISTS inventory (
    path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL, sha256 TEXT NOT NULL, built_at TEXT NOT NULL,
    format_version INTEGER NOT NULL, packet_count INTEGER NOT NULL,
    truncated INTEGER NOT NULL, warnings TEXT NOT NULL, note TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    path TEXT NOT NULL, address TEXT NOT NULL,
    first_packet INTEGER, last_packet INTEGER, first_time REAL, last_time REAL,
    packets INTEGER NOT NULL, bytes INTEGER NOT NULL,
    sent_packets INTEGER NOT NULL, sent_bytes INTEGER NOT NULL,
    recv_packets INTEGER NOT NULL, recv_bytes INTEGER NOT NULL,
    tcp_packets INTEGER NOT NULL, udp_packets INTEGER NOT NULL,
    icmp_packets INTEGER NOT NULL, other_packets INTEGER NOT NULL,
    session_count INTEGER NOT NULL,
    PRIMARY KEY(path, address)
);
CREATE INDEX IF NOT EXISTS hosts_packets ON hosts(path, packets);
CREATE TABLE IF NOT EXISTS sessions (
    path TEXT NOT NULL, session_id INTEGER NOT NULL, protocol TEXT NOT NULL,
    a_ip TEXT NOT NULL, a_port INTEGER NOT NULL,
    b_ip TEXT NOT NULL, b_port INTEGER NOT NULL,
    first_packet INTEGER NOT NULL, last_packet INTEGER NOT NULL,
    first_time REAL, last_time REAL,
    packets INTEGER NOT NULL, bytes INTEGER NOT NULL,
    a_packets INTEGER NOT NULL, b_packets INTEGER NOT NULL,
    closed INTEGER NOT NULL, saw_syn INTEGER NOT NULL, saw_fin INTEGER NOT NULL,
    saw_rst INTEGER NOT NULL, tls_sni TEXT, tls_version TEXT,
    PRIMARY KEY(path, session_id)
);
CREATE INDEX IF NOT EXISTS sessions_a ON sessions(path, a_ip, a_port);
CREATE INDEX IF NOT EXISTS sessions_b ON sessions(path, b_ip, b_port);
CREATE TABLE IF NOT EXISTS dns_records (
    path TEXT NOT NULL, ordinal INTEGER NOT NULL,
    packet INTEGER NOT NULL, time REAL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
    transport TEXT NOT NULL, session_id INTEGER, direction TEXT NOT NULL,
    transaction_id INTEGER NOT NULL, response INTEGER NOT NULL,
    opcode INTEGER NOT NULL, rcode INTEGER NOT NULL, rcode_name TEXT NOT NULL,
    qname TEXT NOT NULL, qtype INTEGER, qtype_name TEXT,
    question_count INTEGER NOT NULL, answer_count INTEGER NOT NULL,
    answers TEXT NOT NULL, answers_truncated INTEGER NOT NULL,
    complete INTEGER NOT NULL, truncated INTEGER NOT NULL, malformed INTEGER NOT NULL,
    warnings TEXT NOT NULL,
    PRIMARY KEY(path, ordinal)
);
CREATE INDEX IF NOT EXISTS dns_qname ON dns_records(path, qname);
CREATE TABLE IF NOT EXISTS tls_records (
    path TEXT NOT NULL, session_id INTEGER NOT NULL,
    packet INTEGER NOT NULL, time REAL,
    client_ip TEXT NOT NULL, client_port INTEGER NOT NULL,
    server_ip TEXT NOT NULL, server_port INTEGER NOT NULL,
    sni TEXT, tls_version TEXT, alpn TEXT NOT NULL, cipher_suite TEXT,
    certificate_count INTEGER NOT NULL, certificates TEXT NOT NULL,
    encrypted INTEGER NOT NULL, complete INTEGER NOT NULL,
    warnings TEXT NOT NULL, handshake_types TEXT NOT NULL, note TEXT NOT NULL,
    PRIMARY KEY(path, session_id)
);
CREATE INDEX IF NOT EXISTS tls_sni ON tls_records(path, sni);

CREATE TABLE IF NOT EXISTS artifact_meta (
    path TEXT PRIMARY KEY, size INTEGER NOT NULL, mtime_ns INTEGER NOT NULL,
    ctime_ns INTEGER NOT NULL, sha256 TEXT NOT NULL, built_at TEXT NOT NULL,
    format_version INTEGER NOT NULL, counts TEXT NOT NULL,
    unsupported TEXT NOT NULL, warnings TEXT NOT NULL,
    limited INTEGER NOT NULL, note TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS artifact_files (
    path TEXT NOT NULL, artifact_id INTEGER NOT NULL, kind TEXT NOT NULL,
    name TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL,
    media_type TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
    complete INTEGER NOT NULL, decoded INTEGER NOT NULL, status INTEGER,
    content_encoding TEXT, session_id INTEGER, first_packet INTEGER,
    PRIMARY KEY(path, artifact_id)
);
CREATE INDEX IF NOT EXISTS artifact_files_kind ON artifact_files(path, kind);
CREATE TABLE IF NOT EXISTS artifact_messages (
    path TEXT NOT NULL, ordinal INTEGER NOT NULL, protocol TEXT NOT NULL,
    source TEXT NOT NULL, direction TEXT NOT NULL, sender TEXT NOT NULL,
    recipients TEXT NOT NULL, subject TEXT NOT NULL, date TEXT NOT NULL,
    message_id TEXT NOT NULL, body_preview TEXT NOT NULL,
    body_truncated INTEGER NOT NULL, complete INTEGER NOT NULL,
    session_id INTEGER, packet INTEGER NOT NULL, raw_size INTEGER NOT NULL,
    PRIMARY KEY(path, ordinal)
);
CREATE TABLE IF NOT EXISTS artifact_credentials (
    path TEXT NOT NULL, ordinal INTEGER NOT NULL, protocol TEXT NOT NULL,
    method TEXT NOT NULL, username TEXT NOT NULL, secret TEXT,
    secret_present INTEGER NOT NULL, confidence TEXT NOT NULL,
    session_id INTEGER, packet INTEGER NOT NULL, warnings TEXT NOT NULL,
    PRIMARY KEY(path, ordinal)
);
CREATE TABLE IF NOT EXISTS artifact_parameters (
    path TEXT NOT NULL, ordinal INTEGER NOT NULL, source TEXT NOT NULL,
    protocol TEXT NOT NULL, name TEXT NOT NULL, value TEXT NOT NULL,
    host TEXT NOT NULL, session_id INTEGER, packet INTEGER NOT NULL,
    PRIMARY KEY(path, ordinal)
);
CREATE INDEX IF NOT EXISTS artifact_parameters_source ON artifact_parameters(path, source);
CREATE TABLE IF NOT EXISTS artifact_unsupported (
    path TEXT NOT NULL, protocol TEXT NOT NULL, port INTEGER NOT NULL,
    reason TEXT NOT NULL, PRIMARY KEY(path, protocol, port)
);
"""


class PcapService:
    def __init__(self, database: Path):
        self.database = Path(database)
        self.database.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.lock_dir = self.database.parent / "pcap_locks"
        self.lock_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._lock = threading.RLock()
        self._key_locks: dict[str, threading.RLock] = {}
        with self._connect() as db:
            db.executescript(_SCHEMA)
            self._migrate_schema(db)

    @staticmethod
    def _migrate_schema(db: sqlite3.Connection) -> None:
        columns = {
            str(row[1]) for row in db.execute("PRAGMA table_info(captures)")
        }
        if "format_version" not in columns:
            db.execute(
                "ALTER TABLE captures ADD COLUMN format_version INTEGER NOT NULL DEFAULT 0"
            )

    @contextmanager
    def _connect(self):
        db = sqlite3.connect(self.database, timeout=30)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=NORMAL")
            db.execute("PRAGMA busy_timeout=10000")
            db.execute("PRAGMA foreign_keys=ON")
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def _identity(path: Path) -> tuple[str, tuple[int, int, int]]:
        path = path.resolve(strict=True)
        stat = path.stat()
        return str(path), (stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)

    def _key_lock(self, key: str) -> threading.RLock:
        with self._lock:
            lock = self._key_locks.get(key)
            if lock is None:
                lock = threading.RLock()
                self._key_locks[key] = lock
            return lock

    @contextmanager
    def _locked_source(self, key: str):
        """Serialize one capture across threads and processes.

        ``flock`` is released automatically when a process exits, so a crash
        cannot leave a permanent lock behind.  The lock file lives under the
        derived index directory, never beside the evidence.
        """
        lock_path = self.lock_dir / (
            hashlib.sha256(key.encode("utf-8")).hexdigest() + ".lock"
        )
        with self._key_lock(key):
            descriptor = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.chmod(lock_path, 0o600)
                fcntl.flock(descriptor, fcntl.LOCK_EX)
                yield
            finally:
                try:
                    fcntl.flock(descriptor, fcntl.LOCK_UN)
                finally:
                    os.close(descriptor)

    @staticmethod
    def _row_matches(
        row, identity: tuple[int, int, int], version: int
    ) -> bool:
        # Keep the comparison explicit.  sqlite3.Row is never equal to a
        # tuple, so a future row_factory change must not silently break cache
        # hits (verified regression: Row == tuple is False).
        if row is None:
            return False
        values = tuple(row)
        if len(values) < 4:
            return False
        return (
            (int(values[0]), int(values[1]), int(values[2])) == tuple(identity)
            and int(values[3]) == int(version)
        )

    def _digest(self, path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as handle:
            for chunk in iter(lambda: handle.read(4 * 1024 * 1024), b""):
                digest.update(chunk)
        return digest.hexdigest()

    # ------------------------------------------------------------------ packets
    def _ensure(self, path: Path) -> str:
        key, identity = self._identity(path)
        with self._locked_source(key), self._connect() as db:
            old = db.execute(
                "SELECT size, mtime_ns, ctime_ns, format_version "
                "FROM captures WHERE path=?",
                (key,),
            ).fetchone()
            if self._row_matches(old, identity, CAPTURE_INDEX_VERSION):
                return key
            digest = self._digest(path)
            rows = []
            packet_count = 0
            db.execute("DELETE FROM packets WHERE path=?", (key,))
            protocols, sources, destinations, flows = (Counter() for _ in range(4))
            first = last = None
            total_bytes = 0
            omitted = 0
            for number, (stamp, length, captured, frame, link_type, offset) in enumerate(
                pcap.iter_capture_packets(path, frame_limit=2048, with_offsets=True), 1
            ):
                packet_count = number
                total_bytes += length
                if stamp is not None:
                    first = stamp if first is None else min(first, stamp)
                    last = stamp if last is None else max(last, stamp)
                protocol, src, dst, sport, dport = pcap._packet_fields(frame, link_type)
                protocols[protocol] += 1
                for counter, value in ((sources, src), (destinations, dst)):
                    if value:
                        if value in counter or len(counter) < 20_000:
                            counter[value] += 1
                        else:
                            omitted += 1
                if src and dst:
                    left = f"{src}:{sport}" if sport is not None else src
                    right = f"{dst}:{dport}" if dport is not None else dst
                    flow = f"{left} → {right} ({protocol})"
                    if flow in flows or len(flows) < 20_000:
                        flows[flow] += 1
                    else:
                        omitted += 1
                summary = pcap._packet(frame, link_type)
                display = pcap._page_row(
                    number,
                    pcap._timestamp(stamp) if stamp is not None else "time unavailable",
                    length, summary, frame, link_type,
                )
                rows.append((key, number, offset, captured, link_type, src, dst,
                             sport, dport, protocol, json.dumps(display)))
                if len(rows) >= 1000:
                    db.executemany("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
                    rows.clear()

            def top(counter):
                return [{"name": name, "packets": count}
                        for name, count in counter.most_common(20)]

            result = {"packets": packet_count, "bytes": total_bytes,
                      "first_time": pcap._timestamp(first) if first is not None else None,
                      "last_time": pcap._timestamp(last) if last is not None else None,
                      "duration_seconds": round(last - first, 3) if first is not None and last is not None else None,
                      "protocols": top(protocols), "sources": top(sources),
                      "destinations": top(destinations), "flows": top(flows),
                      "omitted_groups": omitted}
            current = path.stat()
            if (current.st_size, current.st_mtime_ns, current.st_ctime_ns) != identity:
                raise ValueError("capture changed while it was being indexed")
            db.executemany("INSERT INTO packets VALUES (?,?,?,?,?,?,?,?,?,?,?)", rows)
            db.execute(
                "INSERT OR REPLACE INTO captures "
                "(path, size, mtime_ns, ctime_ns, sha256, summary, "
                "http_metadata, format_version) "
                "VALUES (?,?,?,?,?,?,NULL,?)",
                (key, *identity, digest, json.dumps(result), CAPTURE_INDEX_VERSION),
            )
            return key

    def summary(self, path: Path) -> dict:
        key = self._ensure(path)
        with self._connect() as db:
            summary=json.loads(db.execute(
                "SELECT summary FROM captures WHERE path=?", (key,)
            ).fetchone()[0])
            summary["omitted_groups_note"]="Number of packet contributions omitted after bounded distinct-address/flow counters filled; not a count of sessions."
            summary["flows_note"]="Summary flows are directional endpoint counters. Use pcap_flows for bidirectional sessions with per-direction packet totals."
            return summary

    def packet_page(self, path: Path, *, cursor=0, limit=100, protocol="",
                    address="", port=None, query="",_predicate=None) -> dict:
        if cursor < 0 or limit < 1 or limit > 500:
            raise ValueError("invalid packet cursor or page size")
        if protocol and protocol.upper() not in {"TCP", "UDP", "ICMP", "ICMPV6"}:
            raise ValueError("unsupported protocol filter")
        if address:
            address = str(ipaddress.ip_address(address))
        if port is not None and not 0 <= port <= 65535:
            raise ValueError("invalid port filter")
        key = self._ensure(path)
        predicate = _predicate
        if query.strip():
            if len(query) > 512:
                raise ValueError("display filter is too long")
            from .pcap_filter import compile_filter
            if predicate is None:predicate = compile_filter(query)
        with self._connect() as db:
            clauses=['path=?','number>?'];values=[key,cursor]
            if protocol:clauses.append('UPPER(protocol)=?');values.append(protocol.upper())
            if address:clauses.append('(src=? OR dst=?)');values.extend([address,address])
            if port is not None:clauses.append('(sport=? OR dport=?)');values.extend([port,port])
            for sql,params in getattr(predicate,'index_constraints',[]):
                clauses.append(sql);values.extend(params)
            where=' AND '.join(clauses)
            candidates = db.execute(
                "SELECT number, src, dst, sport, dport, protocol, row_json,offset,captured,link_type FROM packets "
                f"WHERE {where} ORDER BY number LIMIT 10000", values
            ).fetchall()
            total_packets = db.execute("SELECT MAX(number) FROM packets WHERE path=?", (key,)).fetchone()[0] or 0
            matches = []
            scanned = 0
            frames_read = bytes_read = 0
            with Path(key).open('rb') as capture:
                for number, src, dst, sport, dport, proto, raw, offset, captured, link_type in candidates:
                    scanned += 1
                    if ((protocol and proto.upper() != protocol.upper())
                            or (address and address not in (src, dst))
                            or (port is not None and port not in (sport, dport))):
                        continue
                    row = json.loads(raw)
                    if predicate is not None:
                        prefix = 65536 if 'tcp.payload' in query.lower() else 2048
                        capture.seek(offset)
                        frame = capture.read(min(captured, prefix))
                        if len(frame) != min(captured, prefix):
                            raise ValueError('capture changed after indexing')
                        frames_read += 1
                        bytes_read += len(frame)
                        if not predicate(frame, link_type, number, row['length'], captured):
                            continue
                    matches.append(row)
                    if len(matches) >= limit:
                        break
            next_cursor = candidates[scanned - 1][0] if scanned else cursor
            more_values=list(values);more_values[1]=next_cursor
            has_more = db.execute(f"SELECT 1 FROM packets WHERE {where} LIMIT 1",more_values).fetchone() is not None
        return {"rows": matches, "next_cursor": next_cursor,
                "has_more": has_more, "scanned": scanned,
                "execution":"indexed_offsets", "frames_read":frames_read,"bytes_read":bytes_read,
                "total_packets":total_packets,'index_constraints':len(clauses)-2}

    def packet_detail(self, path: Path, number: int) -> dict:
        if number < 1:
            raise ValueError("packet number must be positive")
        key = self._ensure(path)
        with self._connect() as db:
            record = db.execute(
                "SELECT offset, captured, link_type, row_json FROM packets "
                "WHERE path=? AND number=?", (key, number),
            ).fetchone()
        if record is None:
            raise ValueError(f"packet {number} does not exist")
        offset, captured, link_type, raw = record
        row = json.loads(raw)
        with Path(key).open("rb") as handle:
            handle.seek(offset)
            frame = handle.read(min(captured, FRAME_LIMIT))
        if len(frame) != min(captured, FRAME_LIMIT):
            raise ValueError("capture changed after indexing")
        stamp = None if row["time"] == "time unavailable" else row["time"]
        return packet_detail_frame(number, stamp, row["length"], captured,
                                   frame, link_type)

    def packet_details(self,path,numbers,*,include_payload=False):
        if not 1<=len(numbers)<=20 or len(set(numbers))!=len(numbers) or any(type(n) is not int or n<1 for n in numbers):
            raise ValueError('Provide 1–20 distinct positive packet numbers')
        key=self._ensure(path)
        with self._connect() as db:
            records={r[0]:r[1:] for r in db.execute('SELECT number,offset,captured,link_type,row_json FROM packets WHERE path=? AND number IN ('+','.join('?' for _ in numbers)+')',[key,*numbers])}
        items=[]
        with Path(key).open('rb') as capture:
            for number in numbers:
                if number not in records:
                    items.append({'number':number,'error':{'code':'packet_not_found'}});continue
                offset,captured,link_type,raw=records[number];row=json.loads(raw)
                capture.seek(offset);frame=capture.read(min(captured,FRAME_LIMIT))
                if len(frame)!=min(captured,FRAME_LIMIT):raise ValueError('Capture changed after indexing')
                detail=packet_detail_frame(number,row.get('time'),row['length'],captured,frame,link_type)
                if not include_payload:
                    detail.pop('payload_text',None);detail.pop('hex_dump',None)
                items.append(detail)
        return {'items':items,'returned':len(items),'include_payload':include_payload,'execution':'indexed_offsets_single_handle'}

    def follow_stream(self, path: Path, number: int | None = None, *, session_id: int | None = None,
                      preview_mode='text',byte_offset=0,byte_length=4096,direction='both') -> dict:
        if (number is None) == (session_id is None):
            raise ValueError("Provide exactly one packet number (number) OR session_id from pcap_flows")
        key = self._ensure_inventory(path)
        if number is not None:
            self._ensure(path)
        with self._connect() as db:
            if session_id is not None:
                if session_id < 1:
                    raise ValueError("session_id must be positive")
                row = db.execute("SELECT session_id, protocol, first_packet, last_packet FROM sessions WHERE path=? AND session_id=?", (key, session_id)).fetchone()
            else:
                if number < 1:
                    raise ValueError("packet number must be positive")
                packet = db.execute("SELECT src,dst,sport,dport,protocol FROM packets WHERE path=? AND number=?", (key, number)).fetchone()
                if packet is None:
                    raise ValueError(f"packet {number} does not exist")
                src,dst,sport,dport,protocol = packet
                if protocol != "TCP":
                    raise ValueError("selected packet is not TCP")
                row = db.execute("SELECT session_id,protocol,first_packet,last_packet FROM sessions WHERE path=? AND protocol='TCP' AND first_packet<=? AND last_packet>=? AND ((a_ip=? AND a_port=? AND b_ip=? AND b_port=?) OR (b_ip=? AND b_port=? AND a_ip=? AND a_port=?)) ORDER BY first_packet DESC LIMIT 1", (key,number,number,src,sport,dst,dport,src,sport,dst,dport)).fetchone()
        if row is None:
            raise ValueError("TCP session not found in the bounded inventory; select a session_id returned by pcap_flows")
        identifier,protocol,first,last = row
        if protocol != "TCP":
            raise ValueError("selected session is not TCP")
        self._ensure(path)
        selected=number if number is not None else first
        identity=self._identity(path)
        with self._connect() as db:
            target=db.execute('SELECT offset,captured,link_type,src,dst,sport,dport FROM packets WHERE path=? AND number=?',(key,selected)).fetchone()
        if target is None:raise ValueError('Selected packet missing from index')
        offset,captured,link_type,src,dst,sport,dport=target
        with Path(key).open('rb') as capture:
            capture.seek(offset);frame=capture.read(min(captured,256))
        scope={'max_read_bytes':32*1024*1024,'bytes_read':0,'limited':False}
        def packets():
            with self._connect() as db,Path(key).open('rb') as capture:
                for ordinal,offset,captured,link in db.execute('SELECT number,offset,captured,link_type FROM packets WHERE path=? AND number>=? AND number<=? AND protocol=\'TCP\' AND ((src=? AND sport=? AND dst=? AND dport=?) OR (dst=? AND dport=? AND src=? AND sport=?)) ORDER BY number',
                        (key,first,last,src,sport,dst,dport,src,sport,dst,dport)):
                    size=min(captured,FRAME_LIMIT)
                    if scope['bytes_read']+size>scope['max_read_bytes']:
                        scope['limited']=True;break
                    capture.seek(offset);raw=capture.read(size)
                    if len(raw)!=size:raise ValueError('Capture changed after indexing')
                    scope['bytes_read']+=len(raw)
                    yield ordinal,(None,captured,captured,raw,link)
        result = follow_tcp_stream(path, selected, first_packet=first,last_packet=last,
            preview_mode=preview_mode,byte_offset=byte_offset,byte_length=byte_length,direction=direction,
            target_frame=(frame,link_type),packet_source=packets)
        if self._identity(path)!=identity:raise ValueError('Capture changed while reading stream')
        result['truncated']=result['truncated'] or scope['limited']
        result['stream_read_limits']=scope
        return {**result,"session_id":identifier,"first_packet":first,"last_packet":last,
                "scope":"One indexed TCP session generation; reused endpoint tuples are excluded. Payload is not decrypted."}

    def http_objects(self, path: Path) -> dict:
        key = self._ensure(path)
        return extract_http_objects(Path(key))

    def export_http_objects(self, path: Path, base: Path) -> dict:
        key = self._ensure(path)
        return export_http_objects(Path(key), base)

    def http_metadata(self, path: Path) -> dict:
        key = self._ensure(path)
        with self._key_lock(key), self._connect() as db:
            cached = db.execute(
                "SELECT http_metadata FROM captures WHERE path=?", (key,)
            ).fetchone()[0]
            if cached is not None:
                metadata = json.loads(cached)
                if metadata.get("format_version") == ARTIFACT_VERSION:
                    return metadata
            result = self.http_objects(path)
            metadata = {"format_version": ARTIFACT_VERSION,
                        "files": [object_metadata(obj) for obj in result["objects"]],
                        "scanned_flows": result["scanned_flows"],
                        "skipped_flows": result["skipped_flows"],
                        "limited": result["limited"], "note": result["note"]}
            db.execute("UPDATE captures SET http_metadata=? WHERE path=?",
                       (json.dumps(metadata), key))
            return metadata

    # ---------------------------------------------------------------- inventory
    def _ensure_inventory(self, path: Path) -> str:
        key, identity = self._identity(path)
        with self._locked_source(key), self._connect() as db:
            old = db.execute(
                "SELECT size, mtime_ns, ctime_ns, format_version "
                "FROM inventory WHERE path=?",
                (key,),
            ).fetchone()
            if self._row_matches(old, identity, INVENTORY_VERSION):
                return key
            digest = self._digest(path)
            result = build_inventory(Path(key))
            current = path.stat()
            if (current.st_size, current.st_mtime_ns, current.st_ctime_ns) != identity:
                raise ValueError("capture changed while it was being indexed")
            for table in ("hosts", "sessions", "dns_records", "tls_records"):
                db.execute(f"DELETE FROM {table} WHERE path=?", (key,))
            db.executemany(
                "INSERT INTO hosts VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(key, h["address"], h["first_packet"], h["last_packet"],
                  h["first_time"], h["last_time"], h["packets"], h["bytes"],
                  h["sent_packets"], h["sent_bytes"], h["recv_packets"],
                  h["recv_bytes"], h["tcp_packets"], h["udp_packets"],
                  h["icmp_packets"], h["other_packets"], h["session_count"])
                 for h in result["hosts"]],
            )
            db.executemany(
                "INSERT INTO sessions VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(key, s["session_id"], s["protocol"], s["a_ip"], s["a_port"],
                  s["b_ip"], s["b_port"], s["first_packet"], s["last_packet"],
                  s["first_time"], s["last_time"], s["packets"], s["bytes"],
                  s["a_packets"], s["b_packets"], int(s["closed"]),
                  int(s["saw_syn"]), int(s["saw_fin"]), int(s["saw_rst"]),
                  s["tls_sni"], s["tls_version"])
                 for s in result["sessions"]],
            )
            db.executemany(
                "INSERT INTO dns_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(key, ordinal, r["packet"], r["time"], r["src_ip"], r["dst_ip"],
                  r["transport"], r["session_id"], r["direction"],
                  r["transaction_id"], int(r["response"]), r["opcode"], r["rcode"],
                  r["rcode_name"], r["qname"], r["qtype"], r["qtype_name"],
                  r["question_count"], r["answer_count"], r["answers"],
                  int(r["answers_truncated"]), int(r["complete"]),
                  int(r["truncated"]), int(r["malformed"]), r["warnings"])
                 for ordinal, r in enumerate(result["dns"], 1)],
            )
            db.executemany(
                "INSERT INTO tls_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                [(key, r["session_id"], r["packet"], r["time"], r["client_ip"],
                  r["client_port"], r["server_ip"], r["server_port"], r["sni"],
                  r["tls_version"], r["alpn"], r["cipher_suite"],
                  r["certificate_count"], r["certificates"], int(r["encrypted"]),
                  int(r["complete"]), r["warnings"], r["handshake_types"], r["note"])
                 for r in result["tls"]],
            )
            db.execute(
                "REPLACE INTO inventory VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (key, *identity, digest,
                 datetime.now(timezone.utc).isoformat(), result["format_version"],
                 result["packet_count"], int(result["truncated"]),
                 json.dumps(result["warnings"]), result["note"]),
            )
            return key

    def _inventory_meta(self, key: str, db) -> dict:
        row = db.execute(
            "SELECT packet_count, truncated, warnings, note, format_version, built_at "
            "FROM inventory WHERE path=?", (key,),
        ).fetchone()
        if row is None:
            return {"packet_count": 0, "truncated": False, "warnings": [],
                    "note": "", "format_version": 0, "built_at": None}
        return {"packet_count": row[0], "truncated": bool(row[1]),
                "warnings": json.loads(row[2]), "note": row[3],
                "format_version": row[4], "built_at": row[5]}

    def inventory(self, path: Path) -> dict:
        key = self._ensure_inventory(path)
        with self._connect() as db:
            meta = self._inventory_meta(key, db)
            return {
                "packet_count": meta["packet_count"],
                "truncated": meta["truncated"],
                "warnings": meta["warnings"],
                "note": meta["note"],
                "host_count": db.execute(
                    "SELECT COUNT(*) FROM hosts WHERE path=?", (key,)
                ).fetchone()[0],
                "session_count": db.execute(
                    "SELECT COUNT(*) FROM sessions WHERE path=?", (key,)
                ).fetchone()[0],
                "dns_count": db.execute(
                    "SELECT COUNT(*) FROM dns_records WHERE path=?", (key,)
                ).fetchone()[0],
                "tls_count": db.execute(
                    "SELECT COUNT(*) FROM tls_records WHERE path=?", (key,)
                ).fetchone()[0],
            }

    @staticmethod
    def _page_args(page: int, page_size: int) -> tuple[int, int, int]:
        if page < 1:
            raise ValueError("page must be positive")
        if page_size < 1 or page_size > MAX_PAGE_SIZE:
            raise ValueError(f"page_size must be between 1 and {MAX_PAGE_SIZE}")
        return (page - 1) * page_size, page_size, page

    @staticmethod
    def _like(value: str) -> str:
        escaped = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        return f"%{escaped}%"

    @staticmethod
    def _validate_query(query: str | None) -> str | None:
        if query is None:
            return None
        query = query.strip()
        if not query:
            return None
        if len(query) > MAX_QUERY_LENGTH:
            raise ValueError(f"query must be at most {MAX_QUERY_LENGTH} characters")
        return query

    def hosts(self, path: Path, *, query: str | None = None, page: int = 1,
              page_size: int = DEFAULT_PAGE_SIZE, time_from: str | None = None, time_to: str | None = None) -> dict:
        key = self._ensure_inventory(path)
        offset, limit, page = self._page_args(page, page_size)
        query = self._validate_query(query)
        where, params = "path=?", [key]
        clauses = [where]
        _time_clauses(clauses,params,time_from,time_to,"first_time","last_time")
        where = " AND ".join(clauses)
        if query:
            where += " AND address LIKE ? ESCAPE '\\'"
            params.append(self._like(query))
        with self._connect() as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM hosts WHERE {where}", params
            ).fetchone()[0]
            rows = db.execute(
                "SELECT address, first_packet, last_packet, first_time, last_time, "
                "packets, bytes, sent_packets, sent_bytes, recv_packets, recv_bytes, "
                "tcp_packets, udp_packets, icmp_packets, other_packets, session_count "
                f"FROM hosts WHERE {where} ORDER BY packets DESC, address LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            meta = self._inventory_meta(key, db)
        columns = ["address", "first_packet", "last_packet", "first_time",
                   "last_time", "packets", "bytes", "sent_packets", "sent_bytes",
                   "recv_packets", "recv_bytes", "tcp_packets", "udp_packets",
                   "icmp_packets", "other_packets", "session_count"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["first_time"] = _iso(item["first_time"])
            item["last_time"] = _iso(item["last_time"])
        return {**meta, "time_filter_semantics":"interval_overlap; counters cover the full host/session lifetime", "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}

    def flows(self, path: Path, *, query: str | None = None, protocol: str | None = None,
              address: str | None = None, port: int | None = None,
              page: int = 1, page_size: int = DEFAULT_PAGE_SIZE, session_id: int | None = None, time_from: str | None = None, time_to: str | None = None, sort: str = "session_id", min_bytes: int = 0) -> dict:
        order={"session_id":"session_id ASC","bytes":"bytes DESC, session_id ASC","packets":"packets DESC, session_id ASC","first_time":"first_time DESC, session_id ASC","last_time":"last_time DESC, session_id ASC"}.get(sort)
        if not order or min_bytes<0:raise ValueError("Invalid sort or min_bytes")
        key = self._ensure_inventory(path)
        offset, limit, page = self._page_args(page, page_size)
        query = self._validate_query(query)
        clauses, params = ["path=?"], [key]
        if session_id is not None:
            if session_id < 1:
                raise ValueError("session_id must be positive")
            clauses.append("session_id=?")
            params.append(session_id)
        if query:
            clauses.append(
                "(a_ip LIKE ? ESCAPE '\\' OR b_ip LIKE ? ESCAPE '\\' "
                "OR tls_sni LIKE ? ESCAPE '\\')"
            )
            params.extend([self._like(query)] * 3)
        if protocol:
            protocol = protocol.upper()
            if protocol not in ("TCP", "UDP"):
                raise ValueError("protocol filter must be tcp or udp")
            clauses.append("protocol=?")
            params.append(protocol)
        if address:
            try:
                normalized = str(ipaddress.ip_address(address))
            except ValueError as exc:
                raise ValueError("invalid address filter") from exc
            clauses.append("(a_ip=? OR b_ip=?)")
            params.extend([normalized, normalized])
        if port is not None:
            if not 0 <= port <= 65535:
                raise ValueError("invalid port filter")
            clauses.append("(a_port=? OR b_port=?)")
            params.extend([port, port])
        _time_clauses(clauses,params,time_from,time_to,"first_time","last_time")
        clauses.append("bytes>=?");params.append(min_bytes)
        where = " AND ".join(clauses)
        with self._connect() as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM sessions WHERE {where}", params
            ).fetchone()[0]
            rows = db.execute(
                "SELECT session_id, protocol, a_ip, a_port, b_ip, b_port, "
                "first_packet, last_packet, first_time, last_time, packets, bytes, "
                "a_packets, b_packets, closed, saw_syn, saw_fin, saw_rst, "
                "tls_sni, tls_version "
                f"FROM sessions WHERE {where} ORDER BY {order} LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            meta = self._inventory_meta(key, db)
        columns = ["session_id", "protocol", "a_ip", "a_port", "b_ip", "b_port",
                   "first_packet", "last_packet", "first_time", "last_time",
                   "packets", "bytes", "a_packets", "b_packets", "closed",
                   "saw_syn", "saw_fin", "saw_rst", "tls_sni", "tls_version"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["closed"] = bool(item["closed"])
            item["saw_syn"] = bool(item["saw_syn"])
            item["saw_fin"] = bool(item["saw_fin"])
            item["saw_rst"] = bool(item["saw_rst"])
            item["first_time"] = _iso(item["first_time"])
            item["last_time"] = _iso(item["last_time"])
            item["label"] = f"{item['a_ip']}:{item['a_port']} → {item['b_ip']}:{item['b_port']}"
        return {**meta, "time_filter_semantics":"interval_overlap; counters cover the full host/session lifetime", "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}

    def dns(self, path: Path, *, qname: str | None = None, qtype: int | None = None,
            response: bool | None = None, transport: str | None = None,
            page: int = 1, page_size: int = DEFAULT_PAGE_SIZE, exact: bool = False, time_from: str | None = None, time_to: str | None = None) -> dict:
        key = self._ensure_inventory(path)
        offset, limit, page = self._page_args(page, page_size)
        qname = self._validate_query(qname)
        clauses, params = ["path=?"], [key]
        if qname:
            clauses.append("qname = ? COLLATE NOCASE" if exact else "qname LIKE ? ESCAPE '\\'")
            params.append(qname if exact else self._like(qname))
        if qtype is not None:
            if not 0 <= qtype <= 65535:
                raise ValueError("invalid qtype filter")
            clauses.append("qtype=?")
            params.append(qtype)
        if response is not None:
            clauses.append("response=?")
            params.append(int(response))
        if transport:
            transport = transport.upper()
            if transport not in ("TCP", "UDP"):
                raise ValueError("transport filter must be tcp or udp")
            clauses.append("transport=?")
            params.append(transport)
        _time_clauses(clauses,params,time_from,time_to,"time","time")
        where = " AND ".join(clauses)
        with self._connect() as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM dns_records WHERE {where}", params
            ).fetchone()[0]
            rows = db.execute(
                "SELECT ordinal, packet, time, src_ip, dst_ip, transport, session_id, "
                "direction, transaction_id, response, opcode, rcode, rcode_name, "
                "qname, qtype, qtype_name, question_count, answer_count, answers, "
                "answers_truncated, complete, truncated, malformed, warnings "
                f"FROM dns_records WHERE {where} ORDER BY ordinal LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            meta = self._inventory_meta(key, db)
        columns = ["ordinal", "packet", "time", "src_ip", "dst_ip", "transport",
                   "session_id", "direction", "transaction_id", "response", "opcode",
                   "rcode", "rcode_name", "qname", "qtype", "qtype_name",
                   "question_count", "answer_count", "answers",
                   "answers_truncated", "complete", "truncated", "malformed",
                   "warnings"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["time"] = _iso(item["time"])
            item["response"] = bool(item["response"])
            item["answers_truncated"] = bool(item["answers_truncated"])
            item["complete"] = bool(item["complete"])
            item["truncated"] = bool(item["truncated"])
            item["malformed"] = bool(item["malformed"])
            item["answers"] = json.loads(item["answers"])
            item["warnings"] = json.loads(item["warnings"])
        return {**meta, "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}

    def tls(self, path: Path, *, sni: str | None = None, page: int = 1,
            page_size: int = DEFAULT_PAGE_SIZE, server_ip: str | None = None, time_from: str | None = None, time_to: str | None = None) -> dict:
        key = self._ensure_inventory(path)
        offset, limit, page = self._page_args(page, page_size)
        sni = self._validate_query(sni)
        clauses, params = ["path=?"], [key]
        if sni:
            clauses.append("sni LIKE ? ESCAPE '\\'")
            params.append(self._like(sni))
        if server_ip:
            clauses.append("server_ip=?");params.append(server_ip)
        _time_clauses(clauses,params,time_from,time_to,"time","time")
        where = " AND ".join(clauses)
        with self._connect() as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM tls_records WHERE {where}", params
            ).fetchone()[0]
            rows = db.execute(
                "SELECT session_id, packet, time, client_ip, client_port, server_ip, "
                "server_port, sni, tls_version, alpn, cipher_suite, certificate_count, "
                "certificates, encrypted, complete, warnings, handshake_types, note "
                f"FROM tls_records WHERE {where} ORDER BY packet LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            meta = self._inventory_meta(key, db)
        columns = ["session_id", "packet", "time", "client_ip", "client_port",
                   "server_ip", "server_port", "sni", "tls_version", "alpn",
                   "cipher_suite", "certificate_count", "certificates", "encrypted",
                   "complete", "warnings", "handshake_types", "note"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["time"] = _iso(item["time"])
            item["encrypted"] = bool(item["encrypted"])
            item["complete"] = bool(item["complete"])
            item["alpn"] = json.loads(item["alpn"])
            item["certificates"] = json.loads(item["certificates"])
            item["warnings"] = json.loads(item["warnings"])
            item["handshake_types"] = json.loads(item["handshake_types"])
        for item in items:
            item["sni_status"] = "observed" if item.get("sni") else "not_observed"
            if not item.get("sni"):
                item["sni_note"] = "No SNI decoded from captured cleartext ClientHello; check handshake_types, complete and warnings. Absence does not prove the host used no SNI."
        return {**meta, "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}


    # ----------------------------------------------------------------- artifacts
    def _dns_rows(self, key: str, db) -> list[dict]:
        rows = db.execute(
            "SELECT packet, time, src_ip, dst_ip, qname, qtype, qtype_name, "
            "response, session_id FROM dns_records WHERE path=? ORDER BY ordinal",
            (key,),
        ).fetchall()
        columns = ["packet", "time", "src_ip", "dst_ip", "qname", "qtype",
                   "qtype_name", "response", "session_id"]
        return [dict(zip(columns, row)) for row in rows]

    def _ensure_artifacts(self, path: Path) -> str:
        for _attempt in range(4):
            key = self._ensure_inventory(path)
            key_after, identity = self._identity(path)
            if key_after != key:
                continue
            with self._locked_source(key), self._connect() as db:
                key_now, identity_now = self._identity(path)
                if key_now != key or identity_now != identity:
                    continue
                old = db.execute(
                    "SELECT size, mtime_ns, ctime_ns, format_version "
                    "FROM artifact_meta WHERE path=?",
                    (key,),
                ).fetchone()
                if self._row_matches(old, identity, ARTIFACT_VERSION):
                    return key
                dns_rows = self._dns_rows(key, db)
                digest = self._digest(path)
                result = build_artifacts(Path(key), dns_records=dns_rows)
                current = path.stat()
                if (current.st_size, current.st_mtime_ns, current.st_ctime_ns) != identity:
                    raise ValueError("capture changed while it was being indexed")
                for table in ("artifact_files", "artifact_messages",
                              "artifact_credentials", "artifact_parameters",
                              "artifact_unsupported"):
                    db.execute(f"DELETE FROM {table} WHERE path=?", (key,))
                db.executemany(
                    "INSERT INTO artifact_files VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    [(key, f["artifact_id"], f["kind"],
                      f["name"], f["url"], f["host"], f["media_type"], f["size"],
                      f["sha256"], int(f["complete"]), int(f["decoded"]), f["status"],
                      f["content_encoding"], f["session_id"], f["first_packet"])
                     for f in result["files"] + result["images"]],
                )
                db.executemany(
                    "INSERT INTO artifact_messages VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    [(key, ordinal, m["protocol"], m["source"], m["direction"],
                      m.get("sender", ""), json.dumps(m.get("recipients", [])),
                      m.get("subject", ""), m.get("date", ""),
                      m.get("message_id", ""), m.get("body_preview", ""),
                      int(m.get("body_truncated", False)),
                      int(m.get("complete", False)), m.get("session_id"),
                      m.get("packet", 0), m.get("raw_size", 0))
                     for ordinal, m in enumerate(result["messages"], 1)],
                )
                db.executemany(
                    "INSERT INTO artifact_credentials VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    [(key, ordinal, c["protocol"], c["method"], c["username"],
                      c["secret"], int(c["secret_present"]), c["confidence"],
                      c["session_id"], c["packet"], json.dumps(c["warnings"]))
                     for ordinal, c in enumerate(result["credentials"], 1)],
                )
                db.executemany(
                    "INSERT INTO artifact_parameters VALUES (?,?,?,?,?,?,?,?,?)",
                    [(key, ordinal, p["source"], p["protocol"], p["name"], p["value"],
                      p["host"], p["session_id"], p["packet"])
                     for ordinal, p in enumerate(result["parameters"], 1)],
                )
                db.executemany(
                    "INSERT INTO artifact_unsupported VALUES (?,?,?,?)",
                    [(key, u["protocol"], u["port"], u["reason"])
                     for u in result["unsupported"]],
                )
                db.execute(
                    "REPLACE INTO artifact_meta VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (key, *identity, digest, datetime.now(timezone.utc).isoformat(),
                     result["format_version"], json.dumps(result["counts"]),
                     json.dumps(result["unsupported"]), json.dumps(result["warnings"]),
                     int(result["limited"]), result["note"]),
                )
                return key

        raise ValueError("capture changed while it was being indexed")
    def _artifact_meta(self, key: str, db) -> dict:
        row = db.execute(
            "SELECT counts, unsupported, warnings, limited, note, built_at "
            "FROM artifact_meta WHERE path=?", (key,),
        ).fetchone()
        if row is None:
            return {"counts": {}, "unsupported": [], "warnings": [],
                    "limited": False, "note": "", "built_at": None}
        return {"counts": json.loads(row[0]), "unsupported": json.loads(row[1]),
                "warnings": json.loads(row[2]), "limited": bool(row[3]),
                "note": row[4], "built_at": row[5]}

    def artifact_summary(self, path: Path) -> dict:
        """Return per-section counts and explicit empty/unsupported labels."""
        key = self._ensure_artifacts(path)
        with self._connect() as db:
            meta = self._artifact_meta(key, db)
            inventory = self._inventory_meta(key, db)
        counts = dict(meta["counts"])
        sections = {
            "hosts": self._count(key, "hosts"),
            "sessions": self._count(key, "sessions"),
            "files": counts.get("files", 0),
            "images": counts.get("images", 0),
            "messages": counts.get("messages", 0),
            "credentials": counts.get("credentials", 0),
            "parameters": counts.get("parameters", 0),
            "dns": self._count(key, "dns_records"),
        }
        labels = {}
        for name, value in sections.items():
            if value:
                labels[name] = {"count": value, "state": "populated"}
            elif name in ("messages", "credentials", "parameters"):
                labels[name] = {"count": 0, "state": "empty",
                                "detail": "No cleartext records of this kind were found."}
            else:
                labels[name] = {"count": 0, "state": "empty",
                                "detail": "No records were reconstructed for this section."}
        return {
            "packet_count": inventory["packet_count"],
            "truncated": meta["limited"] or inventory["truncated"],
            "warnings": list(dict.fromkeys(meta["warnings"] + inventory["warnings"])),
            "note": meta["note"], "built_at": meta["built_at"],
            "sections": labels, "unsupported": meta["unsupported"],
            "counts": counts,
        }

    def _count(self, key: str, table: str) -> int:
        with self._connect() as db:
            return db.execute(
                f"SELECT COUNT(*) FROM {table} WHERE path=?", (key,)
            ).fetchone()[0]

    def images(self, path: Path, *, query: str | None = None, page: int = 1,
               page_size: int = DEFAULT_PAGE_SIZE) -> dict:
        return self.files(path, kind="image", query=query, page=page,
                          page_size=page_size)

    def files(self, path: Path, *, kind: str | None = "file",
              query: str | None = None, page: int = 1,
              page_size: int = DEFAULT_PAGE_SIZE) -> dict:
        key = self._ensure_artifacts(path)
        offset, limit, page = self._page_args(page, page_size)
        query = self._validate_query(query)
        if kind not in (None, "file", "image"):
            raise ValueError("kind must be file or image")
        clauses, params = ["path=?"], [key]
        if kind:
            clauses.append("kind=?")
            params.append(kind)
        if query:
            clauses.append("(name LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\' "
                           "OR host LIKE ? ESCAPE '\\' OR media_type LIKE ? ESCAPE '\\' "
                           "OR sha256 LIKE ? ESCAPE '\\')")
            params.extend([self._like(query)] * 5)
        where = " AND ".join(clauses)
        with self._connect() as db:
            total = db.execute(
                f"SELECT COUNT(*) FROM artifact_files WHERE {where}", params
            ).fetchone()[0]
            rows = db.execute(
                "SELECT artifact_id, kind, name, url, host, media_type, size, sha256, "
                "complete, decoded, status, content_encoding, session_id, first_packet "
                f"FROM artifact_files WHERE {where} ORDER BY artifact_id LIMIT ? OFFSET ?",
                (*params, limit, offset),
            ).fetchall()
            meta = self._artifact_meta(key, db)
        columns = ["artifact_id", "kind", "name", "url", "host", "media_type",
                   "size", "sha256", "complete", "decoded", "status",
                   "content_encoding", "session_id", "first_packet"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["complete"] = bool(item["complete"])
            item["decoded"] = bool(item["decoded"])
        return {**meta, "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}

    def _paged_table(self, key: str, where: str, params: list,
                     count_sql: str, select_sql: str, limit: int, offset: int):
        with self._connect() as db:
            total = db.execute(count_sql, params).fetchone()[0]
            rows = db.execute(select_sql, (*params, limit, offset)).fetchall()
            meta = self._artifact_meta(key, db)
        return meta, total, rows

    def messages(self, path: Path, *, query: str | None = None,
                 protocol: str | None = None, page: int = 1,
                 page_size: int = DEFAULT_PAGE_SIZE) -> dict:
        key = self._ensure_artifacts(path)
        offset, limit, page = self._page_args(page, page_size)
        query = self._validate_query(query)
        clauses, params = ["path=?"], [key]
        if query:
            clauses.append("(subject LIKE ? ESCAPE '\\' OR body_preview LIKE ? ESCAPE '\\' "
                           "OR sender LIKE ? ESCAPE '\\' OR recipients LIKE ? ESCAPE '\\')")
            params.extend([self._like(query)] * 4)
        if protocol:
            clauses.append("protocol=?")
            params.append(protocol.upper())
        where = " AND ".join(clauses)
        meta, total, rows = self._paged_table(
            key, where, params,
            f"SELECT COUNT(*) FROM artifact_messages WHERE {where}",
            "SELECT ordinal, protocol, source, direction, sender, recipients, subject, "
            "date, message_id, body_preview, body_truncated, complete, session_id, "
            f"packet, raw_size FROM artifact_messages WHERE {where} "
            "ORDER BY ordinal LIMIT ? OFFSET ?",
            limit, offset,
        )
        columns = ["ordinal", "protocol", "source", "direction", "sender",
                   "recipients", "subject", "date", "message_id", "body_preview",
                   "body_truncated", "complete", "session_id", "packet", "raw_size"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["recipients"] = json.loads(item["recipients"])
            item["body_truncated"] = bool(item["body_truncated"])
            item["complete"] = bool(item["complete"])
        return {**meta, "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}

    def credentials(self, path: Path, *, protocol: str | None = None,
                    page: int = 1, page_size: int = DEFAULT_PAGE_SIZE) -> dict:
        """Credential metadata with secrets redacted (never returned here)."""
        key = self._ensure_artifacts(path)
        offset, limit, page = self._page_args(page, page_size)
        clauses, params = ["path=?"], [key]
        if protocol:
            clauses.append("protocol=?")
            params.append(protocol.upper())
        where = " AND ".join(clauses)
        meta, total, rows = self._paged_table(
            key, where, params,
            f"SELECT COUNT(*) FROM artifact_credentials WHERE {where}",
            "SELECT ordinal, protocol, method, username, secret_present, confidence, "
            "session_id, packet, warnings "
            f"FROM artifact_credentials WHERE {where} ORDER BY ordinal LIMIT ? OFFSET ?",
            limit, offset,
        )
        columns = ["ordinal", "protocol", "method", "username", "secret_present",
                   "confidence", "session_id", "packet", "warnings"]
        items = [dict(zip(columns, row)) for row in rows]
        for item in items:
            item["secret_present"] = bool(item["secret_present"])
            item["warnings"] = json.loads(item["warnings"])
            item["secret"] = None
            item["redacted"] = True
        return {**meta, "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total,
                "note": "Credential secrets are redacted. They are only revealed by "
                        "an explicit local web action, never by this listing."}

    def reveal_credential(self, path: Path, ordinal: int) -> dict:
        """Return one credential with its secret for an explicit local reveal."""
        if ordinal < 1:
            raise ValueError("credential ordinal must be positive")
        key = self._ensure_artifacts(path)
        with self._connect() as db:
            row = db.execute(
                "SELECT ordinal, protocol, method, username, secret, secret_present, "
                "confidence, session_id, packet, warnings FROM artifact_credentials "
                "WHERE path=? AND ordinal=?", (key, ordinal),
            ).fetchone()
        if row is None:
            raise ValueError("credential does not exist")
        return {
            "ordinal": row[0], "protocol": row[1], "method": row[2],
            "username": row[3], "secret": row[4],
            "secret_present": bool(row[5]), "confidence": row[6],
            "session_id": row[7], "packet": row[8], "warnings": json.loads(row[9]),
            "note": "Revealed on explicit request. Treat as sensitive evidence data.",
        }

    def parameters(self, path: Path, *, source: str | None = None,
                   query: str | None = None, page: int = 1,
                   page_size: int = DEFAULT_PAGE_SIZE) -> dict:
        key = self._ensure_artifacts(path)
        offset, limit, page = self._page_args(page, page_size)
        query = self._validate_query(query)
        clauses, params = ["path=?"], [key]
        if source:
            source = source.lower()
            if source not in ("http_query", "http_form", "dns"):
                raise ValueError("source must be http_query, http_form or dns")
            clauses.append("source=?")
            params.append(source)
        if query:
            clauses.append("(name LIKE ? ESCAPE '\\' OR value LIKE ? ESCAPE '\\' "
                           "OR host LIKE ? ESCAPE '\\')")
            params.extend([self._like(query)] * 3)
        where = " AND ".join(clauses)
        meta, total, rows = self._paged_table(
            key, where, params,
            f"SELECT COUNT(*) FROM artifact_parameters WHERE {where}",
            "SELECT ordinal, source, protocol, name, value, host, session_id, packet "
            f"FROM artifact_parameters WHERE {where} ORDER BY ordinal LIMIT ? OFFSET ?",
            limit, offset,
        )
        columns = ["ordinal", "source", "protocol", "name", "value", "host",
                   "session_id", "packet"]
        items = [dict(zip(columns, row)) for row in rows]
        return {**meta, "items": items, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(items) < total}

    def keywords(self, path: Path, query: str, *, page: int = 1,
                 page_size: int = DEFAULT_PAGE_SIZE, time_from: str | None = None, time_to: str | None = None, distinct: bool = False) -> dict:
        """Search indexed artifact metadata and bounded text.

        Each hit reports its source kind, the matching field/value and packet /
        session provenance. Named sensitive parameters are redacted at ingestion.
        """
        key = self._ensure_artifacts(path)
        offset, limit, page = self._page_args(page, page_size)
        query = (query or "").strip()
        if not query:
            raise ValueError("keyword query must not be empty")
        if len(query) > MAX_QUERY_LENGTH:
            raise ValueError(f"query must be at most {MAX_QUERY_LENGTH} characters")
        like = self._like(query)
        hits: list[dict] = []
        with self._connect() as db:
            for row in db.execute(
                "SELECT artifact_id, kind, name, url, host, sha256, session_id, first_packet "
                "FROM artifact_files WHERE path=? AND (name LIKE ? ESCAPE '\\' "
                "OR url LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' "
                "OR media_type LIKE ? ESCAPE '\\' OR sha256 LIKE ? ESCAPE '\\') "
                "ORDER BY artifact_id LIMIT 1000",
                (key, like, like, like, like, like),
            ):
                hits.append({"section": "files" if row[1] == "file" else "images",
                             "kind": row[1], "field": "name/url/host",
                             "value": row[2], "detail": row[3], "sha256": row[5],
                             "session_id": row[6], "packet": row[7]})
            for row in db.execute(
                "SELECT ordinal, protocol, subject, body_preview, sender, session_id, packet "
                "FROM artifact_messages WHERE path=? AND (subject LIKE ? ESCAPE '\\' "
                "OR body_preview LIKE ? ESCAPE '\\' OR sender LIKE ? ESCAPE '\\' "
                "OR recipients LIKE ? ESCAPE '\\') ORDER BY ordinal LIMIT 1000",
                (key, like, like, like, like),
            ):
                hits.append({"section": "messages", "kind": row[1],
                             "field": "subject/body/sender", "value": row[2],
                             "detail": row[3][:200], "session_id": row[5],
                             "packet": row[6], "ordinal": row[0]})
            for row in db.execute(
                "SELECT ordinal, source, name, value, host, session_id, packet "
                "FROM artifact_parameters WHERE path=? AND (name LIKE ? ESCAPE '\\' "
                "OR value LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\') "
                "ORDER BY ordinal LIMIT 1000",
                (key, like, like, like),
            ):
                hits.append({"section": "parameters", "kind": row[1],
                             "field": "name/value/host", "value": row[2],
                             "detail": row[3][:200], "session_id": row[5],
                             "packet": row[6], "ordinal": row[0]})
            for row in db.execute(
                "SELECT ordinal, protocol, method, username, session_id, packet "
                "FROM artifact_credentials WHERE path=? AND (username LIKE ? ESCAPE '\\' "
                "OR protocol LIKE ? ESCAPE '\\' OR method LIKE ? ESCAPE '\\') "
                "ORDER BY ordinal LIMIT 1000",
                (key, like, like, like),
            ):
                hits.append({"section": "credentials", "kind": row[1],
                             "field": "username/protocol", "value": row[3],
                             "detail": row[2], "session_id": row[4],
                             "packet": row[5], "ordinal": row[0]})
            for row in db.execute(
                "SELECT packet, qname, qtype_name, dst_ip, session_id "
                "FROM dns_records WHERE path=? AND qname LIKE ? ESCAPE '\\' "
                "ORDER BY ordinal LIMIT 1000",
                (key, like),
            ):
                hits.append({"section": "dns", "kind": "DNS", "field": "qname",
                             "value": row[1], "detail": row[2], "session_id": row[4],
                             "packet": row[0]})
        candidate_count=len(hits)
        if time_from or time_to:
            lower,upper=_time_bounds(time_from,time_to)
            self._ensure(path)
            numbers=sorted({h["packet"] for h in hits if h.get("packet")})
            timestamps={}
            with self._connect() as db:
                for index in range(0,len(numbers),300):
                    chunk=numbers[index:index+300]
                    for number,row in db.execute("SELECT number,row_json FROM packets WHERE path=? AND number IN ("+",".join("?" for _ in chunk)+")",[key,*chunk]):
                        raw=json.loads(row).get("time")
                        try:stamp=datetime.fromisoformat(raw.replace("Z","+00:00")).timestamp()
                        except (ValueError,AttributeError,TypeError):continue
                        timestamps[number]=stamp
            hits=[h for h in hits if h.get("packet") in timestamps
                and (lower is None or timestamps[h["packet"]]>=lower)
                and (upper is None or timestamps[h["packet"]]<=upper)]
        if distinct:
            grouped={}
            for hit in hits:
                fingerprint=tuple(str(hit.get(k) or "") for k in ("section","kind","field","value","detail"))
                if fingerprint in grouped:
                    grouped[fingerprint]["occurrences"]+=1
                else:grouped[fingerprint]={**hit,"occurrences":1}
            hits=list(grouped.values())
        total = len(hits)
        window = hits[offset:offset + limit]
        return {"query": query, "distinct":distinct, "candidate_hits":candidate_count,
                "search_scope":"artifact_metadata_and_bounded_previews_only", "raw_tcp_payload_searched":False,
                "payload_search":{"tool":"pcap_packets","query_examples":['tcp.payload contains "MSSQLSvc"','tcp.payload_utf16le contains "oduconfig"'],
                    "limits":"Per-packet captured frame prefix up to 64 KiB; no cross-packet reassembly or decryption. Follow pagination.next_call even for empty windows."},
                "limitations":["Search considers at most 1000 matching records per artifact section before time filtering/deduplication; total is within this candidate set."], "items": window, "total": total, "page": page,
                "page_size": page_size, "has_more": offset + len(window) < total,
                "note": "Keyword search over bounded artifact metadata and preview "
                "text. Named sensitive parameters are redacted; other captured "
                "text may still contain sensitive data."}


def _time_bounds(time_from, time_to):
    values=[]
    for text in (time_from,time_to):
        if text is None:
            values.append(None);continue
        try:
            stamp=datetime.fromisoformat(text.replace("Z","+00:00"))
            if stamp.tzinfo is None: raise ValueError("timezone required")
            values.append(stamp.timestamp())
        except (ValueError,TypeError,AttributeError) as exc:
            raise ValueError("Time filters require ISO-8601 timestamps with timezone") from exc
    if all(v is not None for v in values) and values[0]>values[1]:
        raise ValueError("time_from must not exceed time_to")
    return values


def _time_clauses(clauses,params,time_from,time_to,first="time",last="time"):
    lower,upper=_time_bounds(time_from,time_to)
    if lower is not None:
        clauses.append(f"{last}>=?");params.append(lower)
    if upper is not None:
        clauses.append(f"{first}<=?");params.append(upper)


def _iso(value: float | None) -> str | None:
    if value is None:
        return None
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds")
    except (OverflowError, ValueError, OSError):
        return None
