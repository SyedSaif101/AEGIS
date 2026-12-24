"""Embedding backends behind one interface. All model caches live on E: (HF_HOME / OLLAMA_MODELS)."""
from __future__ import annotations

import hashlib
import math
import re
from typing import Protocol

import numpy as np
import requests

from aegis.config import get_settings


class Embedder(Protocol):
    name: str
    dim: int

    def embed(self, texts: list[str]) -> list[list[float]]: ...  # documents
    def embed_query(self, text: str) -> list[float]: ...


_W = re.compile(r"[a-z0-9]+")


class HashingEmbedder:
    """Dependency-free deterministic feature-hashing embedder (word uni/bi-grams + char 4-grams, signed, L2-normalised).
    This is a LEXICAL baseline, not a semantic model; it exists for offline operation, tests, and as an
    evaluation baseline against real embedding models."""

    def __init__(self, dim: int = 768):
        self.dim = dim
        self.name = f"hashing{dim}"

    def _h(self, tok: str) -> tuple[int, float]:
        h = int.from_bytes(hashlib.blake2b(tok.encode(), digest_size=8).digest(), "little")
        return h % self.dim, 1.0 if (h >> 40) & 1 else -1.0

    def embed_query(self, text: str) -> list[float]:
        return self.embed([text])[0]

    def embed(self, texts: list[str]) -> list[list[float]]:
        out = []
        for t in texts:
            v = np.zeros(self.dim, dtype=np.float32)
            words = _W.findall(t.lower())
            feats = words + [f"{a}_{b}" for a, b in zip(words, words[1:])]
            for w in words:
                feats += [f"#{w[i:i + 4]}" for i in range(max(1, len(w) - 3)) if len(w) > 4]
            for f in feats:
                i, s = self._h(f)
                v[i] += s
            n = float(np.linalg.norm(v))
            out.append((v / n if n else v).tolist())
        return out


class OllamaEmbedder:
    def __init__(self, model: str | None = None, url: str | None = None, dim: int | None = None, timeout: float = 120):
        s = get_settings()
        self.model, self.url, self.timeout = model or s.embed_model, (url or s.ollama_url).rstrip("/"), timeout
        self.name = f"ollama-{self.model.replace(':', '-')}"
        self.dim = dim or 0
        # nomic-embed-text is trained with task prefixes; omitting them degrades retrieval quality.
        nomic = self.model.startswith("nomic-embed-text")
        self.doc_prefix, self.query_prefix = ("search_document: ", "search_query: ") if nomic else ("", "")

    def embed_query(self, text: str) -> list[float]:
        return self._embed([self.query_prefix + text])[0]

    def embed(self, texts: list[str]) -> list[list[float]]:  # documents
        return self._embed([self.doc_prefix + t for t in texts])

    def _embed(self, texts: list[str], batch: int = 16) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), batch):
            r = requests.post(f"{self.url}/api/embed", json={"model": self.model, "input": texts[i:i + batch]}, timeout=self.timeout)
            r.raise_for_status()
            out += r.json()["embeddings"]
        if out and not self.dim:
            self.dim = len(out[0])
        return out


class SentenceTransformerEmbedder:
    def __init__(self, model: str = "sentence-transformers/all-MiniLM-L6-v2"):
        from sentence_transformers import SentenceTransformer  # lazy: requires torch

        self.model_name = model
        self.m = SentenceTransformer(model)  # cached under HF_HOME (E:)
        self.dim = self.m.get_sentence_embedding_dimension()
        self.name = "st-" + model.split("/")[-1]

    def embed_query(self, text: str) -> list[float]:
        return self.embed([text])[0]

    def embed(self, texts: list[str]) -> list[list[float]]:
        return self.m.encode(texts, normalize_embeddings=True, batch_size=32).tolist()


def get_embedder(kind: str = "hashing") -> Embedder:
    if kind == "hashing":
        return HashingEmbedder()
    if kind == "ollama":
        return OllamaEmbedder()
    if kind in ("st", "sentence-transformers"):
        return SentenceTransformerEmbedder()
    raise ValueError(f"unknown embedder: {kind}")


def cosine(a: list[float], b: list[float]) -> float:
    na, nb = math.sqrt(sum(x * x for x in a)), math.sqrt(sum(x * x for x in b))
    return sum(x * y for x, y in zip(a, b)) / (na * nb) if na and nb else 0.0
