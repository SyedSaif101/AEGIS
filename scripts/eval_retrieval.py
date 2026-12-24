"""Measure retrieval quality for sparse / dense / hybrid (and optional reranking) on a qrels file.
Writes evaluation/results/retrieval_<embedder>.{json,csv}. Results are measurements from this run only."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from aegis.config import get_settings  # noqa: E402
from aegis.rag.embeddings import get_embedder  # noqa: E402
from aegis.rag.evaluation import evaluate_retrieval, load_qrels  # noqa: E402
from aegis.rag.hybrid_search import HybridRetriever  # noqa: E402
from aegis.rag.keyword_search import KnowledgeStore  # noqa: E402
from aegis.rag.vector_store import VectorStore  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--qrels", default="evaluation/qrels/attack_qrels_v1.json")
    ap.add_argument("--embedder", default="hashing")
    ap.add_argument("--rerank", action="store_true", help="also evaluate cross-encoder reranking (needs sentence-transformers)")
    ap.add_argument("--k", type=int, default=10)
    a = ap.parse_args()
    s = get_settings()
    qrels = load_qrels(a.qrels)
    emb = get_embedder(a.embedder)
    if not emb.dim:
        emb.embed(["probe"])
    store, vs = KnowledgeStore(), VectorStore(emb.name, emb.dim)
    reranker = None
    if a.rerank:
        from aegis.rag.reranking import CrossEncoderReranker
        reranker = CrossEncoderReranker()
    r = HybridRetriever(store, vs, emb, reranker)
    configs = {"sparse": ("sparse", False), "dense": ("dense", False), "hybrid_rrf": ("hybrid", False)}
    if reranker:
        configs["hybrid_rrf+rerank"] = ("hybrid", True)
    out = {"embedder": emb.name, "qrels": a.qrels, "n_queries": len(qrels), "configs": {}}
    for name, (mode, rr) in configs.items():
        out["configs"][name] = evaluate_retrieval(lambda q, f, m=mode, rr=rr: r.search(q, a.k, m, f, rerank=rr), qrels)
    d = s.evaluation_dir / "results"
    d.mkdir(parents=True, exist_ok=True)
    stem = f"retrieval_{emb.name}"
    (d / f"{stem}.json").write_text(json.dumps(out, indent=1), encoding="utf-8")
    metrics = [m for m in next(iter(out["configs"].values()))["aggregate"]]
    with (d / f"{stem}.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["config"] + metrics)
        for n, v in out["configs"].items():
            w.writerow([n] + [round(v["aggregate"][m], 4) for m in metrics])
    print(f"{'config':20}" + "".join(f"{m:>12}" for m in metrics))
    for n, v in out["configs"].items():
        print(f"{n:20}" + "".join(f"{v['aggregate'][m]:12.3f}" for m in metrics))
    vs.close()


if __name__ == "__main__":
    main()
