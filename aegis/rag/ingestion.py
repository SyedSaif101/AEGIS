"""Knowledge ingestion pipeline: parse -> chunk -> store (SQLite) -> embed -> index (Qdrant). Incremental & idempotent."""
from __future__ import annotations

from typing import Iterable, Optional

from .chunking import chunk_document
from .embeddings import Embedder
from .keyword_search import KnowledgeStore
from .models import Document
from .vector_store import VectorStore


def ingest_documents(docs: Iterable[Document], store: KnowledgeStore, vstore: Optional[VectorStore] = None,
                     embedder: Optional[Embedder] = None, batch: int = 64) -> dict:
    stats = {"new": 0, "updated": 0, "unchanged": 0, "chunks_indexed": 0, "chunks_removed": 0}
    pending_chunks, pending_removed = [], []

    def flush():
        store.commit()
        if vstore and pending_removed:  # delete stale vectors FIRST, then upsert (ids may be reused by new chunks)
            vstore.delete(pending_removed)
        if vstore and embedder and pending_chunks:
            vstore.upsert(pending_chunks, embedder.embed([c.text for c in pending_chunks]))
            stats["chunks_indexed"] += len(pending_chunks)
        pending_chunks.clear()
        pending_removed.clear()

    for d in docs:
        chunks = chunk_document(d)
        status, removed = store.upsert(d, chunks, autocommit=False)
        stats[status] += 1
        stats["chunks_removed"] += len(removed)
        if status != "unchanged":
            pending_chunks.extend(chunks)
            pending_removed.extend(removed)
        if len(pending_chunks) >= batch:
            flush()
    flush()
    store.commit()
    return stats


def reindex_vectors(store: KnowledgeStore, vstore: VectorStore, embedder: Embedder, batch: int = 64) -> int:
    """Rebuild the vector index from the knowledge store (e.g. after switching embedding model)."""
    chunks = store.all_chunks()
    for i in range(0, len(chunks), batch):
        part = chunks[i:i + batch]
        vstore.upsert(part, embedder.embed([c.text for c in part]))
    return len(chunks)
