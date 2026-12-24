"""Persistent local Qdrant vector index (path on E:). Points are keyed deterministically by chunk_id."""
from __future__ import annotations

import re
import uuid
from pathlib import Path
from typing import Optional

from aegis.config import get_settings

from .models import Chunk

_NS = uuid.UUID("6f1c1f0e-5b7a-4a50-9a39-0a3a6c2b9d11")


def point_id(chunk_id: str) -> str:
    return str(uuid.uuid5(_NS, chunk_id))


class VectorStore:
    def __init__(self, embedder_name: str, dim: int, path: str | Path | None = None):
        from qdrant_client import QdrantClient, models

        self._m = models
        p = path if path is not None else get_settings().qdrant_dir
        if str(p) == ":memory:":
            self.client = QdrantClient(":memory:")
        else:
            Path(p).mkdir(parents=True, exist_ok=True)
            self.client = QdrantClient(path=str(p))
        self.collection = "aegis_" + re.sub(r"[^A-Za-z0-9_]", "_", embedder_name)  # one collection per embedder
        self.dim = dim
        if not self.client.collection_exists(self.collection):
            self.client.create_collection(self.collection, vectors_config=models.VectorParams(size=dim, distance=models.Distance.COSINE))

    def upsert(self, chunks: list[Chunk], vectors: list[list[float]]) -> None:
        assert len(chunks) == len(vectors)
        pts = [self._m.PointStruct(id=point_id(c.chunk_id), vector=v, payload={
            "chunk_id": c.chunk_id, "doc_id": c.doc_id, "source": c.source, "doc_type": c.doc_type,
            "attack_ids": c.attack_ids, "cve_ids": c.cve_ids, "sigma_id": c.sigma_id}) for c, v in zip(chunks, vectors)]
        for i in range(0, len(pts), 256):
            self.client.upsert(self.collection, points=pts[i:i + 256])

    def delete(self, chunk_ids: list[str]) -> None:
        if chunk_ids:
            self.client.delete(self.collection, points_selector=self._m.PointIdsList(points=[point_id(c) for c in chunk_ids]))

    def count(self) -> int:
        return self.client.count(self.collection, exact=True).count

    def _filter(self, filters: Optional[dict]):
        conds = []
        for key, field in (("source", "source"), ("doc_type", "doc_type"), ("attack_id", "attack_ids"),
                           ("cve", "cve_ids"), ("sigma_id", "sigma_id")):
            v = (filters or {}).get(key)
            if v:
                vals = [v] if isinstance(v, str) else list(v)
                if key == "attack_id" or key == "cve":
                    vals = [x.upper() for x in vals]
                conds.append(self._m.FieldCondition(key=field, match=self._m.MatchAny(any=vals)))
        return self._m.Filter(must=conds) if conds else None

    def search(self, vector: list[float], k: int = 20, filters: Optional[dict] = None) -> list[tuple[str, float]]:
        res = self.client.query_points(self.collection, query=vector, limit=k, query_filter=self._filter(filters),
                                       with_payload=["chunk_id"]).points
        return [(p.payload["chunk_id"], float(p.score)) for p in res]

    def close(self) -> None:
        self.client.close()
