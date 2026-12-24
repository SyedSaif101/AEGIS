"""Optional second-stage reranking. A cross-encoder is used when available; otherwise reranking is simply disabled."""
from __future__ import annotations

from typing import Protocol

from .models import RetrievalResult


class Reranker(Protocol):
    name: str

    def rerank(self, query: str, results: list[RetrievalResult]) -> list[RetrievalResult]: ...


class CrossEncoderReranker:
    """sentence-transformers CrossEncoder (needs torch; model cached under HF_HOME on E:)."""

    def __init__(self, model: str = "cross-encoder/ms-marco-MiniLM-L-6-v2"):
        from sentence_transformers import CrossEncoder

        self.name = model
        self.m = CrossEncoder(model)

    def rerank(self, query: str, results: list[RetrievalResult]) -> list[RetrievalResult]:
        scores = self.m.predict([(query, r.text) for r in results])
        for r, s in zip(results, scores):
            r.provenance["rerank_score"] = float(s)
            r.score = float(s)
        return sorted(results, key=lambda r: (-r.score, r.chunk_id))
