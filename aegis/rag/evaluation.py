"""Retrieval and citation metrics. Relevance is judged at DOCUMENT level (doc_id) from a manually reviewed qrels file."""
from __future__ import annotations

import json
import math
import time
from pathlib import Path
from typing import Callable, Optional

from .models import RetrievalResult


def _dedupe_docs(results: list[RetrievalResult]) -> list[str]:
    return list(dict.fromkeys(r.doc_id for r in results))


def recall_at_k(ranked: list[str], relevant: set[str], k: int) -> float:
    return len(set(ranked[:k]) & relevant) / len(relevant) if relevant else 0.0


def reciprocal_rank(ranked: list[str], relevant: set[str]) -> float:
    for i, d in enumerate(ranked, 1):
        if d in relevant:
            return 1.0 / i
    return 0.0


def ndcg_at_k(ranked: list[str], gains: dict[str, int], k: int) -> float:
    dcg = sum(gains.get(d, 0) / math.log2(i + 1) for i, d in enumerate(ranked[:k], 1))
    ideal = sorted(gains.values(), reverse=True)[:k]
    idcg = sum(g / math.log2(i + 1) for i, g in enumerate(ideal, 1))
    return dcg / idcg if idcg else 0.0


def load_qrels(path: str | Path) -> list[dict]:
    """qrels JSON: [{"id","query","relevant":{doc_id: grade(1-3)}, "filters":{...}?, "note":...}]"""
    return json.loads(Path(path).read_text(encoding="utf-8"))["queries"]


def evaluate_retrieval(search_fn: Callable[[str, Optional[dict]], list[RetrievalResult]], qrels: list[dict],
                       ks: tuple[int, ...] = (1, 3, 5, 10)) -> dict:
    per_q, lat = [], []
    for q in qrels:
        t = time.perf_counter()
        res = search_fn(q["query"], q.get("filters"))
        lat.append(time.perf_counter() - t)
        ranked = _dedupe_docs(res)
        gains = {d: int(g) for d, g in q["relevant"].items()}
        rel = set(gains)
        row = {"id": q["id"], "mrr": reciprocal_rank(ranked, rel), "first_hit_rank": next((i for i, d in enumerate(ranked, 1) if d in rel), None)}
        for k in ks:
            row[f"recall@{k}"] = recall_at_k(ranked, rel, k)
            row[f"ndcg@{k}"] = ndcg_at_k(ranked, gains, k)
        per_q.append(row)
    n = len(per_q) or 1
    agg = {m: sum(r[m] for r in per_q) / n for m in per_q[0] if m not in ("id", "first_hit_rank")} if per_q else {}
    agg["mean_latency_s"] = sum(lat) / n
    agg["n_queries"] = len(per_q)
    return {"aggregate": agg, "per_query": per_q}


def citation_accuracy(cited: list[str], valid: list[str]) -> float:
    """Share of cited references that are valid (retrieved + existing). 1.0 when nothing is cited."""
    return (len(valid) / len(cited)) if cited else 1.0
