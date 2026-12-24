"""Ingest knowledge sources into the knowledge store + Qdrant index (all on E:).

Usage:
  python scripts/ingest_knowledge.py --attack datasets/raw/attack/enterprise-attack.json \
      --sigma datasets/raw/sigma_core --embedder hashing
Sources are optional; unchanged documents are skipped (incremental).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis.config import get_settings  # noqa: E402
from aegis.rag.embeddings import get_embedder  # noqa: E402
from aegis.rag.ingestion import ingest_documents  # noqa: E402
from aegis.rag.keyword_search import KnowledgeStore  # noqa: E402
from aegis.rag.parsers import parse_attack_stix, parse_cisa_kev, parse_nvd_json, parse_sigma_dir, parse_text_file  # noqa: E402
from aegis.rag.vector_store import VectorStore  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--attack"); ap.add_argument("--sigma"); ap.add_argument("--kev"); ap.add_argument("--nvd")
    ap.add_argument("--text", nargs="*", default=[], help="markdown/txt/pdf guidance files")
    ap.add_argument("--text-source", default="nist")
    ap.add_argument("--embedder", default="hashing", choices=["hashing", "ollama", "st"])
    ap.add_argument("--no-vectors", action="store_true")
    a = ap.parse_args()

    s = get_settings(); s.ensure_dirs()
    store = KnowledgeStore()
    emb = vs = None
    if not a.no_vectors:
        emb = get_embedder(a.embedder)
        if not emb.dim:
            emb.embed(["probe"])  # discover dimension
        vs = VectorStore(emb.name, emb.dim)
    report = {}
    jobs = []
    if a.attack: jobs.append(("attack", parse_attack_stix(a.attack)))
    if a.sigma: jobs.append(("sigma", parse_sigma_dir(a.sigma)))
    if a.kev: jobs.append(("kev", parse_cisa_kev(a.kev)))
    if a.nvd: jobs.append(("nvd", parse_nvd_json(a.nvd)))
    if a.text: jobs.append(("text", (parse_text_file(p, a.text_source) for p in a.text)))
    for name, docs in jobs:
        t = time.perf_counter()
        report[name] = ingest_documents(docs, store, vs, emb) | {"seconds": round(time.perf_counter() - t, 1)}
    report["store"] = store.counts()
    if vs:
        report["vectors"] = vs.count(); vs.close()
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
