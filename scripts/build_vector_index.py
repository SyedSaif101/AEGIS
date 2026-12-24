"""Build/refresh the Qdrant index for one embedder from the knowledge store (E:)."""
import argparse, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from aegis.rag.embeddings import get_embedder
from aegis.rag.ingestion import reindex_vectors
from aegis.rag.keyword_search import KnowledgeStore
from aegis.rag.vector_store import VectorStore

ap = argparse.ArgumentParser(); ap.add_argument("--embedder", default="ollama"); a = ap.parse_args()
st, e = KnowledgeStore(), get_embedder(a.embedder)
if not e.dim: e.embed(["probe"])
vs = VectorStore(e.name, e.dim); t = time.time()
n = reindex_vectors(st, vs, e); print(e.name, n, vs.count(), f"{time.time()-t:.0f}s"); vs.close()
