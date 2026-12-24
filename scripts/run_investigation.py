"""Run one investigation against the real event DB and knowledge base. No LLM is used (deterministic agents).
Retrieval defaults to sparse BM25 + exact IDs (no vector index loaded -> low memory). `--retrieval hybrid` also loads the
hashing-embedder vector index (a LEXICAL baseline, not semantic retrieval)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis.agents.base import AgentDeps  # noqa: E402
from aegis.config import get_settings  # noqa: E402
from aegis.database import repository as repo  # noqa: E402
from aegis.database.database import connect  # noqa: E402
from aegis.graph.workflow import build_graph, resume_investigation, sqlite_checkpointer, start_investigation  # noqa: E402
from aegis.rag.hybrid_search import HybridRetriever  # noqa: E402
from aegis.rag.keyword_search import KnowledgeStore  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--dataset", required=True)
    ap.add_argument("--ingest", help="log file to ingest first under --dataset")
    ap.add_argument("--question", default="What happened and what should be done?")
    ap.add_argument("--id", default=None, help="investigation/thread id (default: inv-<dataset>)")
    ap.add_argument("--retrieval", choices=["sparse", "hybrid"], default="sparse")
    ap.add_argument("--auto-approve", action="store_true", help="auto-approve the human review step (demo only)")
    ap.add_argument("--resume", action="store_true", help="resume a paused investigation with --auto-approve")
    a = ap.parse_args()
    s = get_settings()
    con = connect()
    if a.ingest:
        print("ingest:", repo.ingest_file(con, a.ingest, a.dataset))
    ks, vs, desc = KnowledgeStore(), None, "sparse BM25 + exact identifiers only"
    emb = None
    if a.retrieval == "hybrid":
        from aegis.rag.embeddings import get_embedder
        from aegis.rag.vector_store import VectorStore
        emb = get_embedder("hashing")
        vs = VectorStore(emb.name, emb.dim)
        desc = "hybrid: BM25 + hashing-embedder (lexical baseline, NOT semantic) + exact identifiers"
    deps = AgentDeps(load_events=lambda ds: repo.query_events(con, ds), retriever=HybridRetriever(ks, vs, emb),
                     store=ks, retrieval_mode=a.retrieval, retrieval_description=desc)
    graph = build_graph(deps, sqlite_checkpointer(s.db_dir / "checkpoints.sqlite"), human_review=True)
    if a.resume and not a.id:
        ap.error("--resume needs --id")
    from datetime import datetime, timezone
    tid = a.id or f"inv-{a.dataset}-{datetime.now(timezone.utc):%Y%m%dT%H%M%SZ}"
    out = resume_investigation(graph, tid, {"approved": True, "reviewer": "cli-auto"}) if a.resume else \
        start_investigation(graph, tid, a.dataset, a.question, s.max_iterations)
    if out["status"] == "awaiting_human" and a.auto_approve:
        out = resume_investigation(graph, tid, {"approved": True, "reviewer": "cli-auto"})
    if out.get("report"):
        d = s.root / "reports"
        d.mkdir(exist_ok=True)
        (d / f"{tid}.json").write_text(json.dumps(out["report"], indent=1), encoding="utf-8")
        r = out["report"]
        print(r["verdict"], "-", r["summary"])
        for f in r["findings"]:
            print(f"  [{f['severity']:8}] {f['agent']:13} conf={f['confidence']:.2f} {f['claim'][:110]}")
    else:
        print("status:", out["status"], "(resume with --resume)")


if __name__ == "__main__":
    main()
