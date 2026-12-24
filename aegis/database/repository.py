"""Persistence operations for events. Original records are stored verbatim in raw_events."""
from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Optional

from aegis.security.log_parser import read_records
from aegis.security.normalization import normalize
from aegis.security.schemas import NormalizedEvent


def ingest_file(con: sqlite3.Connection, path: str | Path, dataset: str | None = None,
                source: str = "", license_: str = "") -> dict:
    """Parse, normalize and store a log file. Returns counts. Idempotent per (dataset, line)."""
    p = Path(path)
    dataset = dataset or p.stem
    con.execute("INSERT OR IGNORE INTO datasets(name, source, license) VALUES (?,?,?)", (dataset, source, license_))
    ok = err = conflicts = 0
    con.execute("DELETE FROM ingest_errors WHERE dataset=?", (dataset,))  # errors reflect latest ingest only
    for line_no, rec, error in read_records(p):
        if error or rec is None:
            err += 1
            con.execute("INSERT INTO ingest_errors(dataset, line_no, message) VALUES (?,?,?)",
                        (dataset, line_no, error))
            continue
        raw_json = json.dumps(rec, default=str, sort_keys=True)
        digest = hashlib.sha256(raw_json.encode("utf-8")).hexdigest()
        existing = con.execute("SELECT id, raw_sha256 FROM raw_events WHERE dataset=? AND line_no=?",
                               (dataset, line_no)).fetchone()
        if existing is not None:
            if existing["raw_sha256"] and existing["raw_sha256"] != digest:
                # Same dataset/line but different content: never overwrite original evidence.
                conflicts += 1
                err += 1
                con.execute("INSERT INTO ingest_errors(dataset, line_no, message) VALUES (?,?,?)",
                            (dataset, line_no, "conflict: raw record differs from stored original; kept original"))
            continue  # already ingested identically
        cur = con.execute("INSERT INTO raw_events(dataset, line_no, raw_json, raw_sha256) VALUES (?,?,?,?)",
                          (dataset, line_no, raw_json, digest))
        raw_id = cur.lastrowid
        _insert_event(con, normalize(rec, dataset, line_no, f"raw_events:{raw_id}"), raw_id)
        ok += 1
    con.execute("UPDATE datasets SET n_ok=(SELECT COUNT(*) FROM events WHERE dataset=?), "
                "n_error=(SELECT COUNT(*) FROM ingest_errors WHERE dataset=?) WHERE name=?", (dataset, dataset, dataset))
    con.commit()
    return {"dataset": dataset, "ingested": ok, "errors": err, "conflicts": conflicts}


def verify_integrity(con: sqlite3.Connection, dataset: Optional[str] = None) -> dict:
    """Check every event links to an existing raw record and raw hashes still match their content."""
    q = " WHERE r.dataset=?" if dataset else ""
    a = (dataset,) if dataset else ()
    bad_hash = [r["id"] for r in con.execute(f"SELECT r.id, r.raw_json, r.raw_sha256 FROM raw_events r{q}", a)
                if r["raw_sha256"] and hashlib.sha256(r["raw_json"].encode("utf-8")).hexdigest() != r["raw_sha256"]]
    orphans = con.execute("SELECT COUNT(*) FROM events e LEFT JOIN raw_events r ON e.raw_id=r.id WHERE r.id IS NULL"
                          + (" AND e.dataset=?" if dataset else ""), a).fetchone()[0]
    unnormalized = con.execute("SELECT COUNT(*) FROM raw_events r LEFT JOIN events e ON e.raw_id=r.id "
                               "WHERE e.event_uid IS NULL" + (" AND r.dataset=?" if dataset else ""), a).fetchone()[0]
    return {"hash_mismatches": bad_hash, "orphan_events": orphans, "raw_without_event": unnormalized,
            "ok": not bad_hash and orphans == 0 and unnormalized == 0}


def _insert_event(con: sqlite3.Connection, e: NormalizedEvent, raw_id: int) -> None:
    con.execute(
        """INSERT OR REPLACE INTO events(event_uid, dataset, raw_id, ts, event_id, hostname, username,
           process_name, process_id, parent_process, parent_process_id, command_line, source_ip, dest_ip,
           dest_port, provider, channel, category, metadata_json) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (e.event_uid, e.dataset, raw_id, e.timestamp.isoformat() if e.timestamp else None, e.event_id,
         e.hostname, e.username, e.process_name, e.process_id, e.parent_process, e.parent_process_id,
         e.command_line, e.source_ip, e.dest_ip, e.dest_port, e.provider, e.channel, e.category,
         json.dumps(e.metadata, default=str)))


def _row_to_event(r: sqlite3.Row) -> NormalizedEvent:
    d = dict(r)
    d["timestamp"] = d.pop("ts")
    d["record_ref"] = f"raw_events:{d.pop('raw_id')}"
    d["metadata"] = json.loads(d.pop("metadata_json") or "{}")
    return NormalizedEvent(**d)


def query_events(con: sqlite3.Connection, dataset: Optional[str] = None, *, event_id: Optional[int] = None,
                 username: Optional[str] = None, hostname: Optional[str] = None, ip: Optional[str] = None,
                 category: Optional[str] = None, limit: int = 10000) -> list[NormalizedEvent]:
    """Structured (exact-match) event query, ordered by timestamp. All values are parameterized."""
    where, args = [], []
    for col, val in (("dataset", dataset), ("event_id", event_id), ("username", username),
                     ("hostname", hostname.lower() if hostname else None), ("category", category)):
        if val is not None:
            where.append(f"{col}=?")
            args.append(val)
    if ip:
        where.append("(source_ip=? OR dest_ip=?)")
        args += [ip, ip]
    sql = "SELECT * FROM events" + (" WHERE " + " AND ".join(where) if where else "")
    sql += " ORDER BY ts, event_uid LIMIT ?"
    return [_row_to_event(r) for r in con.execute(sql, (*args, limit))]


def get_event(con: sqlite3.Connection, event_uid: str) -> Optional[NormalizedEvent]:
    r = con.execute("SELECT * FROM events WHERE event_uid=?", (event_uid,)).fetchone()
    return _row_to_event(r) if r else None


def get_raw(con: sqlite3.Connection, event_uid: str) -> Optional[dict]:
    r = con.execute("SELECT raw_json FROM raw_events r JOIN events e ON e.raw_id=r.id WHERE e.event_uid=?",
                    (event_uid,)).fetchone()
    return json.loads(r[0]) if r else None


def count_events(con: sqlite3.Connection, dataset: Optional[str] = None) -> int:
    if dataset:
        return con.execute("SELECT COUNT(*) FROM events WHERE dataset=?", (dataset,)).fetchone()[0]
    return con.execute("SELECT COUNT(*) FROM events").fetchone()[0]
