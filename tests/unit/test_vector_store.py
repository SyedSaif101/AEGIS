import json

import pytest

pytest.importorskip("qdrant_client")

from aegis.rag.embeddings import HashingEmbedder  # noqa: E402
from aegis.rag.hybrid_search import HybridRetriever  # noqa: E402
from aegis.rag.ingestion import ingest_documents, reindex_vectors  # noqa: E402
from aegis.rag.keyword_search import KnowledgeStore  # noqa: E402
from aegis.rag.vector_store import VectorStore  # noqa: E402
from tests.unit.test_rag import SIGMA, STIX  # noqa: E402
from aegis.rag.parsers import parse_attack_stix, parse_sigma_rule  # noqa: E402


@pytest.fixture
def stack(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps(STIX))
    docs = list(parse_attack_stix(p)) + [parse_sigma_rule(SIGMA, "x.yml")]
    emb = HashingEmbedder(256)
    st = KnowledgeStore(":memory:")
    vs = VectorStore(emb.name, emb.dim, tmp_path / "qdrant")
    ingest_documents(docs, st, vs, emb)
    yield st, vs, emb, tmp_path
    vs.close()


def test_vectors_indexed_one_per_chunk(stack):
    st, vs, _, _ = stack
    assert vs.count() == st.counts()["chunks"]


def test_dense_and_hybrid_retrieval(stack):
    st, vs, emb, _ = stack
    r = HybridRetriever(st, vs, emb)
    d = r.search("scheduled task persistence windows task scheduler", 3, mode="dense")
    assert d[0].doc_id == "attack:T1053.005"
    h = r.search("T1110 brute force", 3, mode="hybrid")
    assert h[0].doc_id == "attack:T1110" and "exact" in h[0].provenance["ranks"]
    assert "dense" in h[0].provenance["ranks"] or "sparse" in h[0].provenance["ranks"]


def test_metadata_filter_in_dense(stack):
    st, vs, emb, _ = stack
    r = HybridRetriever(st, vs, emb).search("powershell", 5, mode="dense", filters={"source": "sigma"})
    assert r and all(x.source == "sigma" for x in r)
    r2 = HybridRetriever(st, vs, emb).search("powershell", 5, mode="dense", filters={"attack_id": "T1027"})
    assert r2 and all("T1027" in x.attack_ids for x in r2)


def test_persistence_across_reopen(stack):
    st, vs, emb, tmp = stack
    n = vs.count()
    vs.close()
    vs2 = VectorStore(emb.name, emb.dim, tmp / "qdrant")
    assert vs2.count() == n
    vs2.close()
    stack[1].__init__(emb.name, emb.dim, tmp / "qdrant")  # reopen for fixture teardown


def test_update_removes_stale_vectors_and_rerank_hook(stack):
    st, vs, emb, _ = stack
    d = st.get_document("attack:T1110")
    from aegis.rag.models import Document
    doc = Document(doc_id="attack:T1110", source="mitre_attack", title="T1110 Brute Force", doc_type="technique",
                   text="Completely new text about zebra crossings", attack_ids=["T1110"], extra={"tactics": ["credential-access"]})
    before = vs.count()
    ingest_documents([doc], st, vs, emb)
    assert vs.count() == before  # old chunk replaced, not duplicated

    class Rev:
        name = "rev"
        def rerank(self, q, rs):
            return list(reversed(rs))
    r = HybridRetriever(st, vs, emb, reranker=Rev())
    plain = [x.chunk_id for x in r.search("powershell", 3, "hybrid")]
    rr = [x.chunk_id for x in r.search("powershell", 3, "hybrid", rerank=True)]
    assert set(rr) != set() and rr != plain or len(plain) < 2


def test_reindex_from_store(stack):
    st, vs, emb, tmp = stack
    other = VectorStore("hashing_other", emb.dim, ":memory:")
    assert reindex_vectors(st, other, emb) == st.counts()["chunks"] == other.count()
