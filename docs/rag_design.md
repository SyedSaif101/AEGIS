# RAG Design (Phase 2) — status as measured 2026-11-27

## Components (all under `aegis/rag/`)
| Module | Role |
|---|---|
| `parsers.py` | ATT&CK STIX (skips revoked/deprecated), Sigma YAML (`yaml.safe_load`), CISA KEV, NVD JSON, md/txt/(pdf needs optional `pypdf`) |
| `chunking.py` | section-aware chunks (technique overview/detection), title prefix, metadata copied to every chunk |
| `keyword_search.py` | `KnowledgeStore`: SQLite system of record + FTS5 BM25 + `identifiers` table for exact lookup (T-ids, CVE, Sigma UUID, doc ids) + metadata filters |
| `embeddings.py` | `HashingEmbedder` (lexical baseline), `OllamaEmbedder` (nomic prefixes), `SentenceTransformerEmbedder` (needs torch; not installed) |
| `vector_store.py` | local persistent Qdrant (`database/qdrant`, E:), one collection per embedder |
| `hybrid_search.py` | dense + BM25 + exact-ID lists fused with RRF (k=60, exact weight 2.0); optional reranker hook |
| `citations.py` | `CitationRegistry`: valid / not_retrieved / unknown (fabricated) classification |
| `evaluation.py` | Recall@K, MRR, nDCG@K, citation accuracy |

## Data ingested (E:)
ATT&CK enterprise STIX (721 technique/tactic docs after dropping revoked/deprecated; note this release uses new T1685/T1686 defense-impairment IDs) and Sigma core release (1,377 rules) -> 2,935 chunks.
Not yet ingested: NIST SP 800-61r3, NVD, CISA KEV (parsers exist and are unit-tested on small fixtures only).

## Measured retrieval (hashing embedder; `evaluation/results/`)
| Query set | Config | MRR | Recall@10 | nDCG@10 |
|---|---|---|---|---|
| ATT&CK (30 q) | sparse | 0.561 | 0.750 | – |
| ATT&CK (30 q) | dense | 0.546 | 0.694 | – |
| ATT&CK (30 q) | hybrid RRF | 0.655 | 0.811 | – |
| Sigma (9 q) | sparse | 0.944 | 0.775 | – |
| Sigma (9 q) | dense | 0.553 | 0.497 | – |
| Sigma (9 q) | hybrid RRF | 0.741 | 0.723 | – |
(Full per-metric CSVs: `evaluation/results/retrieval_hashing768_{attack,sigma}.csv`.)

## Caveats (important)
- The hashing "dense" retriever is lexical, not semantic. These numbers are NOT evidence about semantic dense retrieval.
- Qrels were authored by the AI assistant, not independently reviewed. Sigma qrels were pooled from BM25 top-8 => biased toward sparse; unjudged rules count as non-relevant.
- 30 + 9 queries is small; differences of a few points are not statistically meaningful. No significance tests run.
- Reranking is implemented (cross-encoder hook) but NOT evaluated: sentence-transformers/torch are not installed.
- nomic-embed-text is pulled to E: but its vector index is incomplete: the build was killed by memory pressure. No nomic results yet.

## Operational notes
- Qdrant local mode indexes ~2,935 vectors in ~6.3 min on the E: HDD (one-off).
- Ingestion uses batched commits + WAL; the earlier per-document commit made ingestion >10 min.
- Fusion ties break deterministically by chunk_id.
