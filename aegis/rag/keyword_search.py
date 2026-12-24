"""Structured knowledge store (SQLite) with FTS5/BM25 keyword retrieval and exact identifier lookup.

This is the system of record for documents and chunks; the vector index only holds embeddings keyed by chunk_id.
"""
from __future__ import annotations

import json
import re
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from aegis.config import get_settings

from .models import ATTACK_ID_RE, CVE_RE, SIGMA_ID_RE, Chunk, Document, RetrievalResult

SCHEMA = """
CREATE TABLE IF NOT EXISTS documents (
  doc_id TEXT PRIMARY KEY, source TEXT NOT NULL, title TEXT, doc_type TEXT, source_url TEXT, version TEXT,
  published TEXT, modified TEXT, content_hash TEXT, ingested_at TEXT, metadata_json TEXT);
CREATE TABLE IF NOT EXISTS chunks (
  chunk_id TEXT PRIMARY KEY, doc_id TEXT NOT NULL REFERENCES documents(doc_id) ON DELETE CASCADE,
  ordinal INTEGER, section TEXT, text TEXT NOT NULL, source TEXT, title TEXT, doc_type TEXT, source_url TEXT,
  attack_ids TEXT, sigma_id TEXT, cve_ids TEXT, ingested_at TEXT);
CREATE INDEX IF NOT EXISTS ix_chunks_doc ON chunks(doc_id);
CREATE INDEX IF NOT EXISTS ix_chunks_src ON chunks(source, doc_type);
CREATE TABLE IF NOT EXISTS identifiers (
  kind TEXT NOT NULL, value TEXT NOT NULL, chunk_id TEXT NOT NULL REFERENCES chunks(chunk_id) ON DELETE CASCADE,
  PRIMARY KEY(kind, value, chunk_id));
CREATE INDEX IF NOT EXISTS ix_ident_value ON identifiers(value);
CREATE VIRTUAL TABLE IF NOT EXISTS chunks_fts USING fts5(title, text, chunk_id UNINDEXED, tokenize='unicode61');
"""

_TOK = re.compile(r"[A-Za-z0-9]+")


def fts_query(q: str) -> str:
    """Build a safe FTS5 OR-query from free text (every token double-quoted, so user text cannot inject syntax)."""
    toks = [t for t in _TOK.findall(q.lower()) if len(t) > 1 or t.isdigit()]
    return " OR ".join(f'"{t}"' for t in dict.fromkeys(toks))


def extract_identifiers(text: str) -> dict[str, list[str]]:
    return {"attack_id": sorted({m.upper() for m in ATTACK_ID_RE.findall(text)}),
            "cve": sorted({m.upper() for m in CVE_RE.findall(text)}),
            "sigma_id": sorted({m.lower() for m in SIGMA_ID_RE.findall(text)})}


class KnowledgeStore:
    def __init__(self, path: str | Path | None = None):
        p = Path(path) if path else get_settings().db_dir / "knowledge.db"
        if str(p) != ":memory:":
            p.parent.mkdir(parents=True, exist_ok=True)
        self.con = sqlite3.connect(str(p), timeout=30, check_same_thread=False)  # callers serialise access (AgentDeps lock)
        self.con.row_factory = sqlite3.Row
        self.con.execute("PRAGMA foreign_keys=ON")
        self.con.execute("PRAGMA journal_mode=WAL")
        self.con.execute("PRAGMA synchronous=NORMAL")  # rebuildable index; far fewer fsyncs on HDD
        self.con.executescript(SCHEMA)

    # ---------- writes ----------
    def upsert(self, doc: Document, chunks: list[Chunk], autocommit: bool = True) -> tuple[str, list[str]]:
        """Insert/replace a document and its chunks. Returns (status, removed_chunk_ids) where status is
        'new' | 'updated' | 'unchanged'. Unchanged content is skipped (incremental updates)."""
        row = self.con.execute("SELECT content_hash FROM documents WHERE doc_id=?", (doc.doc_id,)).fetchone()
        if row and row["content_hash"] == doc.content_hash:
            return "unchanged", []
        removed: list[str] = []
        if row:
            removed = [r[0] for r in self.con.execute("SELECT chunk_id FROM chunks WHERE doc_id=?", (doc.doc_id,))]
            self._delete_chunks(removed)
        now = datetime.now(timezone.utc).isoformat()
        self.con.execute(
            "INSERT OR REPLACE INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (doc.doc_id, doc.source, doc.title, doc.doc_type, doc.source_url, doc.version, doc.published, doc.modified,
             doc.content_hash, now, json.dumps(doc.extra, default=str)))
        for c in chunks:
            self.con.execute("INSERT INTO chunks VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                             (c.chunk_id, c.doc_id, c.ordinal, c.section, c.text, c.source, c.title, c.doc_type,
                              c.source_url, json.dumps(c.attack_ids), c.sigma_id, json.dumps(c.cve_ids), c.ingested_at or now))
            self.con.execute("INSERT INTO chunks_fts(title, text, chunk_id) VALUES (?,?,?)", (c.title, c.text, c.chunk_id))
            ids = extract_identifiers(c.title + " " + c.text)
            for t in c.attack_ids:
                ids["attack_id"].append(t.upper())
            ids["cve"] += [x.upper() for x in c.cve_ids]
            if c.sigma_id:
                ids["sigma_id"].append(c.sigma_id.lower())
            for kind, vals in ids.items():
                for v in set(vals):
                    self.con.execute("INSERT OR IGNORE INTO identifiers VALUES (?,?,?)", (kind, v, c.chunk_id))
            self.con.execute("INSERT OR IGNORE INTO identifiers VALUES ('doc_id', ?, ?)", (doc.doc_id.lower(), c.chunk_id))
        if autocommit:
            self.con.commit()
        return ("updated" if row else "new"), removed

    def commit(self) -> None:
        self.con.commit()

    def _delete_chunks(self, chunk_ids: list[str]) -> None:
        for cid in chunk_ids:
            self.con.execute("DELETE FROM chunks_fts WHERE chunk_id=?", (cid,))
            self.con.execute("DELETE FROM chunks WHERE chunk_id=?", (cid,))  # identifiers cascade

    # ---------- reads ----------
    def _result(self, r: sqlite3.Row, score: float, prov: dict) -> RetrievalResult:
        return RetrievalResult(chunk_id=r["chunk_id"], doc_id=r["doc_id"], text=r["text"], title=r["title"], source=r["source"],
                               doc_type=r["doc_type"], source_url=r["source_url"], score=score,
                               attack_ids=json.loads(r["attack_ids"] or "[]"), sigma_id=r["sigma_id"],
                               cve_ids=json.loads(r["cve_ids"] or "[]"), provenance=prov)

    def get_chunk(self, chunk_id: str) -> Optional[RetrievalResult]:
        r = self.con.execute("SELECT * FROM chunks WHERE chunk_id=?", (chunk_id,)).fetchone()
        return self._result(r, 0.0, {}) if r else None

    def document_chunks(self, doc_id: str) -> list[RetrievalResult]:
        """Structured lookup: all chunks of one document, in order (used to verify an identifier exists)."""
        rows = self.con.execute("SELECT * FROM chunks WHERE doc_id=? ORDER BY ordinal", (doc_id,)).fetchall()
        return [self._result(r, 1.0, {"exact": f"doc_id={doc_id}"}) for r in rows]

    def get_document(self, doc_id: str) -> Optional[dict]:
        r = self.con.execute("SELECT * FROM documents WHERE doc_id=?", (doc_id,)).fetchone()
        return dict(r) if r else None

    def all_chunks(self) -> list[Chunk]:
        return [Chunk(**{**dict(r), "attack_ids": json.loads(r["attack_ids"] or "[]"), "cve_ids": json.loads(r["cve_ids"] or "[]")})
                for r in self.con.execute("SELECT * FROM chunks ORDER BY chunk_id")]

    def counts(self) -> dict:
        q = lambda s: self.con.execute(s).fetchone()[0]
        return {"documents": q("SELECT COUNT(*) FROM documents"), "chunks": q("SELECT COUNT(*) FROM chunks"),
                "by_source": {r[0]: r[1] for r in self.con.execute("SELECT source, COUNT(*) FROM documents GROUP BY source")}}

    def _filter_sql(self, filters: Optional[dict]) -> tuple[str, list]:
        """Metadata filters: source, doc_type (str or list), attack_id, cve, sigma_id (exact via identifiers)."""
        where, args = [], []
        for col in ("source", "doc_type"):
            v = (filters or {}).get(col)
            if v:
                vs = [v] if isinstance(v, str) else list(v)
                where.append(f"c.{col} IN ({','.join('?' * len(vs))})")
                args += vs
        for kind in ("attack_id", "cve", "sigma_id"):
            v = (filters or {}).get(kind)
            if v:
                where.append("c.chunk_id IN (SELECT chunk_id FROM identifiers WHERE kind=? AND value=?)")
                args += [kind, v.upper() if kind != "sigma_id" else v.lower()]
        return (" AND " + " AND ".join(where)) if where else "", args

    def bm25_search(self, query: str, k: int = 20, filters: Optional[dict] = None) -> list[RetrievalResult]:
        fq = fts_query(query)
        if not fq:
            return []
        w, args = self._filter_sql(filters)
        rows = self.con.execute(
            f"SELECT c.*, bm25(chunks_fts, 4.0, 1.0) AS s FROM chunks_fts JOIN chunks c ON c.chunk_id=chunks_fts.chunk_id "
            f"WHERE chunks_fts MATCH ?{w} ORDER BY s LIMIT ?", (fq, *args, k)).fetchall()
        return [self._result(r, -r["s"], {"bm25_rank": i + 1, "bm25": -r["s"]}) for i, r in enumerate(rows)]  # bm25() is lower=better

    def exact_lookup(self, query: str, filters: Optional[dict] = None, limit: int = 20) -> list[RetrievalResult]:
        """Structured lookup of identifiers found in the query (ATT&CK IDs, CVEs, Sigma UUIDs, doc ids)."""
        ids = extract_identifiers(query)
        pairs = [(k, v) for k, vs in ids.items() for v in vs]
        pairs += [("doc_id", m.lower()) for m in re.findall(r"\b(?:attack|sigma|kev|nvd|nist):[\w.\-]+", query, re.I)]
        if not pairs:
            return []
        w, args = self._filter_sql(filters)
        seen, out = set(), []
        for kind, v in pairs:
            for r in self.con.execute(
                    f"SELECT c.* FROM identifiers i JOIN chunks c ON c.chunk_id=i.chunk_id WHERE i.kind=? AND i.value=?{w} "
                    f"ORDER BY (c.doc_id = ?) DESC, c.doc_type='technique' DESC, c.ordinal LIMIT ?",
                    (kind, v, *args, f"attack:{v}" if kind == "attack_id" else v, limit)):
                if r["chunk_id"] not in seen:
                    seen.add(r["chunk_id"])
                    out.append(self._result(r, 1.0, {"exact": f"{kind}={v}"}))
        return out[:limit]
