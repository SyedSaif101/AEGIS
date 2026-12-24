"""SQLite connection management and schema. DB file lives on E: (see aegis.config)."""
from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path

from aegis.config import get_settings

SCHEMA = """
CREATE TABLE IF NOT EXISTS datasets (
  name TEXT PRIMARY KEY, source TEXT, license TEXT, ingested_at TEXT DEFAULT CURRENT_TIMESTAMP,
  n_ok INTEGER DEFAULT 0, n_error INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS raw_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, dataset TEXT NOT NULL REFERENCES datasets(name),
  line_no INTEGER NOT NULL, raw_json TEXT NOT NULL, raw_sha256 TEXT NOT NULL DEFAULT '', UNIQUE(dataset, line_no));
CREATE TABLE IF NOT EXISTS events (
  event_uid TEXT PRIMARY KEY, dataset TEXT NOT NULL REFERENCES datasets(name),
  raw_id INTEGER NOT NULL REFERENCES raw_events(id),
  ts TEXT, event_id INTEGER, hostname TEXT, username TEXT, process_name TEXT, process_id INTEGER,
  parent_process TEXT, parent_process_id INTEGER, command_line TEXT, source_ip TEXT, dest_ip TEXT,
  dest_port INTEGER, provider TEXT, channel TEXT, category TEXT, metadata_json TEXT);
CREATE INDEX IF NOT EXISTS ix_ev_dataset_ts ON events(dataset, ts);
CREATE INDEX IF NOT EXISTS ix_ev_eid ON events(event_id);
CREATE INDEX IF NOT EXISTS ix_ev_user ON events(username);
CREATE INDEX IF NOT EXISTS ix_ev_host ON events(hostname);
CREATE INDEX IF NOT EXISTS ix_ev_srcip ON events(source_ip);
CREATE INDEX IF NOT EXISTS ix_ev_dstip ON events(dest_ip);
CREATE TABLE IF NOT EXISTS ingest_errors (
  id INTEGER PRIMARY KEY AUTOINCREMENT, dataset TEXT, line_no INTEGER, message TEXT);
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY, dataset TEXT, status TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  updated_at TEXT, config_json TEXT, state_json TEXT);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT NOT NULL, investigation_id TEXT NOT NULL REFERENCES investigations(id), agent TEXT,
  title TEXT, status TEXT, confidence TEXT, body_json TEXT, PRIMARY KEY(investigation_id, id));
CREATE TABLE IF NOT EXISTS evidence (
  id TEXT NOT NULL, investigation_id TEXT NOT NULL REFERENCES investigations(id), kind TEXT,
  ref TEXT, summary TEXT, polarity TEXT, finding_id TEXT, PRIMARY KEY(investigation_id, id));
CREATE TABLE IF NOT EXISTS agent_outputs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, investigation_id TEXT, agent TEXT, iteration INTEGER,
  output_json TEXT, latency_s REAL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS reports (
  investigation_id TEXT PRIMARY KEY, report_json TEXT, report_md TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT DEFAULT CURRENT_TIMESTAMP, investigation_id TEXT,
  actor TEXT, action TEXT, detail TEXT);
CREATE TABLE IF NOT EXISTS benchmark_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT, config TEXT, case_id TEXT, truth TEXT, prediction TEXT,
  latency_s REAL, detail_json TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
"""


def connect(path: str | Path | None = None) -> sqlite3.Connection:
    s = get_settings()
    p = Path(path) if path else s.db_path
    if str(p) != ":memory:":
        p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(str(p), timeout=30, check_same_thread=False)  # graph nodes run in worker threads; access is serialised by AgentDeps
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA journal_mode=WAL")
    con.executescript(SCHEMA)
    return con


@contextmanager
def session(path: str | Path | None = None):
    con = connect(path)
    try:
        yield con
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        con.close()
