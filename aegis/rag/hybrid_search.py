"""Hybrid retrieval: dense (Qdrant) + sparse (FTS5/BM25) + exact identifier lookup, fused with Reciprocal Rank Fusion."""
from __future__ import annotations

import time
from typing import Optional

from .embeddings import Embedder
from .keyword_search import KnowledgeStore
from .models import RetrievalResult
from .reranking import Reranker
from .vector_store import VectorStore

RRF_K = 60


def rrf_fuse(rankings: dict[str, list[str]], weights: Optional[dict[str, float]] = None, k: int = RRF_K) -> list[tuple[str, float, dict]]:
    """Reciprocal Rank Fusion: score(d) = sum_r w_r / (k + rank_r(d)), ranks 1-based.
    Returns [(id, fused_score, {retriever: rank})] sorted by score desc, ties broken by id for determinism."""
    score: dict[str, float] = {}
    ranks: dict[str, dict] = {}
    for name, ids in rankings.items():
        w = (weights or {}).get(name, 1.0)
        for r, i in enumerate(dict.fromkeys(ids), 1):
            score[i] = score.get(i, 0.0) + w / (k + r)
            ranks.setdefault(i, {})[name] = r
    return sorted(((i, s, ranks[i]) for i, s in score.items()), key=lambda t: (-t[1], t[0]))


class HybridRetriever:
    def __init__(self, store: KnowledgeStore, vstore: Optional[VectorStore] = None, embedder: Optional[Embedder] = None,
                 reranker: Optional[Reranker] = None, candidate_k: int = 40, exact_weight: float = 2.0):
        self.store, self.vstore, self.embedder, self.reranker = store, vstore, embedder, reranker
        self.candidate_k, self.exact_weight = candidate_k, exact_weight
        self.last_latency: dict[str, float] = {}

    def dense(self, query: str, k: int, filters: Optional[dict] = None) -> list[tuple[str, float]]:
        if not (self.vstore and self.embedder):
            raise RuntimeError("dense retrieval needs a vector store and embedder")
        return self.vstore.search(self.embedder.embed_query(query), k, filters)

    def search(self, query: str, k: int = 5, mode: str = "hybrid", filters: Optional[dict] = None,
               rerank: bool = False) -> list[RetrievalResult]:
        """mode: 'dense' | 'sparse' | 'hybrid'. Exact identifiers in the query always contribute in hybrid mode."""
        lat: dict[str, float] = {}
        n = max(self.candidate_k, k * 4)
        rankings: dict[str, list[str]] = {}
        scores: dict[str, dict] = {}
        t = time.perf_counter()
        if mode in ("dense", "hybrid"):
            d = self.dense(query, n, filters)
            rankings["dense"] = [c for c, _ in d]
            scores["dense"] = dict(d)
            lat["dense_s"] = time.perf_counter() - t
        t = time.perf_counter()
        if mode in ("sparse", "hybrid"):
            sp = self.store.bm25_search(query, n, filters)
            rankings["sparse"] = [r.chunk_id for r in sp]
            scores["sparse"] = {r.chunk_id: r.score for r in sp}
            lat["sparse_s"] = time.perf_counter() - t
        if mode == "hybrid":
            ex = self.store.exact_lookup(query, filters)
            if ex:
                rankings["exact"] = [r.chunk_id for r in ex]
        fused = rrf_fuse(rankings, {"exact": self.exact_weight})
        if mode != "hybrid":  # single-retriever modes keep the same RRF scale for comparability
            fused = fused
        top = fused[: (self.candidate_k if rerank and self.reranker else k)]
        results = []
        for cid, s, rk in top:
            r = self.store.get_chunk(cid)
            if r is None:  # vector index referenced a chunk no longer in the store (stale) -> drop
                continue
            r.score = s
            r.provenance = {"ranks": rk, "raw_scores": {n_: sc[cid] for n_, sc in scores.items() if cid in sc}}
            results.append(r)
        if rerank and self.reranker and results:
            t = time.perf_counter()
            results = self.reranker.rerank(query, results)[:k]
            lat["rerank_s"] = time.perf_counter() - t
        self.last_latency = lat
        return results[:k]
