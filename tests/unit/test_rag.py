import json

import pytest

from aegis.rag.chunking import chunk_document
from aegis.rag.citations import CitationRegistry
from aegis.rag.embeddings import HashingEmbedder, cosine
from aegis.rag.evaluation import evaluate_retrieval, ndcg_at_k, recall_at_k, reciprocal_rank
from aegis.rag.hybrid_search import HybridRetriever, rrf_fuse
from aegis.rag.ingestion import ingest_documents
from aegis.rag.keyword_search import KnowledgeStore, fts_query
from aegis.rag.parsers import parse_attack_stix, parse_cisa_kev, parse_nvd_json, parse_sigma_rule

STIX = {"type": "bundle", "objects": [
    {"type": "attack-pattern", "id": "attack-pattern--1", "name": "PowerShell", "x_mitre_is_subtechnique": True,
     "description": "Adversaries may abuse PowerShell commands and scripts for execution. Encoded commands hide intent.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1059.001",
                              "url": "https://attack.mitre.org/techniques/T1059/001"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "execution"}],
     "x_mitre_platforms": ["Windows"], "x_mitre_detection": "Monitor for encoded PowerShell and script block logging 4104.",
     "x_mitre_version": "1.2", "modified": "2024-01-01T00:00:00Z"},
    {"type": "attack-pattern", "id": "attack-pattern--2", "name": "Scheduled Task", "x_mitre_is_subtechnique": True,
     "description": "Adversaries may abuse the Windows Task Scheduler to perform task scheduling for persistence.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1053.005", "url": "https://attack.mitre.org/techniques/T1053/005"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "persistence"}], "x_mitre_platforms": ["Windows"]},
    {"type": "attack-pattern", "id": "attack-pattern--3", "name": "Brute Force", "description": "Adversaries may use brute force password guessing to access accounts.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T1110"}],
     "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": "credential-access"}]},
    {"type": "attack-pattern", "id": "attack-pattern--4", "name": "Old", "revoked": True, "description": "x",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9999"}]},
    {"type": "attack-pattern", "id": "attack-pattern--5", "name": "Dep", "x_mitre_deprecated": True, "description": "x",
     "external_references": [{"source_name": "mitre-attack", "external_id": "T9998"}]},
    {"type": "x-mitre-tactic", "id": "x-mitre-tactic--1", "name": "Execution", "x_mitre_shortname": "execution",
     "description": "The adversary is trying to run malicious code.",
     "external_references": [{"source_name": "mitre-attack", "external_id": "TA0002", "url": "https://attack.mitre.org/tactics/TA0002"}]},
    {"type": "relationship", "id": "relationship--1"}]}

SIGMA = """title: Suspicious Encoded PowerShell Command Line
id: 5b4a3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d
status: test
description: Detects suspicious powershell process starts with base64 encoded command line arguments
references:
  - https://example.org/ref
author: test
date: 2024/01/01
tags:
  - attack.execution
  - attack.t1059.001
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\\powershell.exe'
    CommandLine|contains: ' -enc '
  condition: selection
falsepositives:
  - Administrative scripts
level: high
"""


@pytest.fixture
def docs(tmp_path):
    p = tmp_path / "a.json"
    p.write_text(json.dumps(STIX))
    d = list(parse_attack_stix(p))
    s = parse_sigma_rule(SIGMA, "rules/windows/process_creation/x.yml")
    return d + [s]


@pytest.fixture
def store(docs):
    st = KnowledgeStore(":memory:")
    ingest_documents(docs, st)
    return st


# ---------- parsers ----------
def test_attack_parser_skips_revoked_and_deprecated(docs):
    ids = {d.doc_id for d in docs}
    assert {"attack:T1059.001", "attack:T1053.005", "attack:T1110", "attack:TA0002"} <= ids
    assert "attack:T9999" not in ids and "attack:T9998" not in ids
    d = next(x for x in docs if x.doc_id == "attack:T1059.001")
    assert d.extra["tactics"] == ["execution"] and d.version == "1.2" and d.attack_ids == ["T1059.001"]
    assert d.source_url.startswith("https://attack.mitre.org")


def test_sigma_parser_preserves_metadata(docs):
    s = next(x for x in docs if x.source == "sigma")
    assert s.sigma_id == "5b4a3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d" and s.attack_ids == ["T1027", "T1059.001"]
    assert s.extra["logsource"]["category"] == "process_creation" and s.extra["level"] == "high"
    assert "CommandLine|contains" in s.text and s.extra["references"] == ["https://example.org/ref"]


def test_sigma_parser_rejects_non_rules_and_bad_yaml():
    assert parse_sigma_rule("title: x\n") is None
    assert parse_sigma_rule("::: not yaml [") is None
    assert parse_sigma_rule("title: t\ndetection: {condition: x}\n") is None  # no id


def test_sigma_uses_safe_load():
    assert parse_sigma_rule("title: t\nid: !!python/object/apply:os.system ['echo hi']\ndetection: {}\n") is None


def test_kev_and_nvd_parsers(tmp_path):
    k = tmp_path / "k.json"
    k.write_text(json.dumps({"vulnerabilities": [{"cveID": "CVE-2021-44228", "vulnerabilityName": "Log4Shell",
                                                   "shortDescription": "JNDI RCE", "vendorProject": "Apache", "product": "Log4j2",
                                                   "dateAdded": "2021-12-10", "requiredAction": "Patch"}]}))
    d = next(parse_cisa_kev(k))
    assert d.doc_id == "kev:CVE-2021-44228" and d.cve_ids == ["CVE-2021-44228"] and d.doc_type == "kev"
    n = tmp_path / "n.json"
    n.write_text(json.dumps({"vulnerabilities": [{"cve": {"id": "CVE-2021-44228", "descriptions": [{"lang": "en", "value": "Remote code execution"}],
                                                          "metrics": {"cvssMetricV31": [{"baseSeverity": "CRITICAL", "cvssData": {"baseScore": 10.0}}]}}}]}))
    nd = next(parse_nvd_json(n))
    assert nd.extra["cvss"] == {"score": 10.0, "severity": "CRITICAL"}


# ---------- chunking ----------
def test_chunks_keep_metadata_and_title(docs):
    d = next(x for x in docs if x.doc_id == "attack:T1059.001")
    cs = chunk_document(d)
    assert {c.section for c in cs} == {"overview", "detection"}
    assert all(c.attack_ids == ["T1059.001"] and c.source_url == d.source_url and c.text.startswith(d.title) for c in cs)
    assert [c.chunk_id for c in cs] == ["attack:T1059.001#0", "attack:T1059.001#1"]


def test_long_text_is_split_with_overlap():
    from aegis.rag.models import Document
    long = Document(doc_id="x:1", source="nist", title="T", doc_type="guidance",
                    text="\n\n".join(f"Paragraph {i}. " + "word " * 120 for i in range(10)))
    cs = chunk_document(long)
    assert len(cs) > 3 and all(len(c.text) < 2000 for c in cs)


# ---------- store / incremental ----------
def test_incremental_ingest(docs):
    st = KnowledgeStore(":memory:")
    assert ingest_documents(docs, st)["new"] == len(docs)
    assert ingest_documents(docs, st)["unchanged"] == len(docs)
    changed = docs[0].model_copy(update={"text": docs[0].text + " NEW TEXT about zebra"})
    r = ingest_documents([changed], st)
    assert r["updated"] == 1 and r["chunks_removed"] >= 1
    assert st.bm25_search("zebra")[0].doc_id == changed.doc_id
    assert st.counts()["documents"] == len(docs)


def test_bm25_and_filters(store):
    r = store.bm25_search("encoded powershell command", 5)
    assert r[0].doc_id in ("attack:T1059.001", "sigma:5b4a3c2d-1e0f-4a9b-8c7d-6e5f4a3b2c1d")
    only_sigma = store.bm25_search("powershell", 5, {"source": "sigma"})
    assert only_sigma and all(x.source == "sigma" for x in only_sigma)
    assert store.bm25_search("powershell", 5, {"attack_id": "T1027"})[0].source == "sigma"
    assert store.bm25_search("", 5) == []


def test_fts_query_is_injection_safe(store):
    q = fts_query('powershell" OR (NEAR( x ) * :')
    assert '"' in q and "NEAR" not in q.replace('"near"', "")
    store.bm25_search('"; DROP TABLE chunks; --', 5)  # must not raise
    assert store.counts()["chunks"] > 0


def test_exact_lookup_ids(store):
    assert store.exact_lookup("what is T1053.005?")[0].doc_id == "attack:T1053.005"
    assert store.exact_lookup("rule 5B4A3C2D-1E0F-4A9B-8C7D-6E5F4A3B2C1D")[0].doc_id.startswith("sigma:")
    assert store.exact_lookup("nothing here") == []
    assert [r.source for r in store.exact_lookup("T1059.001", {"source": "sigma"})] == ["sigma"]  # filter respected
    assert store.exact_lookup("T1059.001", {"source": "nist"}) == []


def test_provenance_fields_present(store):
    r = store.bm25_search("brute force", 1)[0]
    assert r.source_url is not None or r.source == "mitre_attack"
    assert r.chunk_id and r.doc_id and r.title and r.provenance["bm25_rank"] == 1


# ---------- RRF ----------
def test_rrf_math():
    out = rrf_fuse({"a": ["x", "y", "z"], "b": ["y", "x"]})
    sc = {i: s for i, s, _ in out}
    assert sc["x"] == pytest.approx(1 / 61 + 1 / 62) and sc["y"] == pytest.approx(1 / 62 + 1 / 61)
    assert sc["z"] == pytest.approx(1 / 63)
    assert [i for i, _, _ in out][-1] == "z"


def test_rrf_weights_and_dedupe():
    out = rrf_fuse({"a": ["x", "x"], "exact": ["y"]}, {"exact": 2.0})
    assert out[0][0] == "y" and out[0][1] == pytest.approx(2 / 61)


def test_rrf_deterministic_ties():
    assert [i for i, _, _ in rrf_fuse({"a": ["m"], "b": ["k"]})] == ["k", "m"]


# ---------- hybrid (sparse + exact only, no vector store) ----------
def test_sparse_mode_without_vectors(store):
    r = HybridRetriever(store).search("scheduled task persistence", 3, mode="sparse")
    assert r[0].doc_id == "attack:T1053.005"


def test_dense_without_vector_store_raises(store):
    with pytest.raises(RuntimeError):
        HybridRetriever(store).search("x", mode="dense")


# ---------- embeddings ----------
def test_hashing_embedder_deterministic_normalised():
    e = HashingEmbedder(256)
    a, b = e.embed(["encoded powershell"]), e.embed(["encoded powershell"])
    assert a == b and abs(sum(x * x for x in a[0]) - 1) < 1e-5
    sim_close = cosine(e.embed(["encoded powershell command"])[0], e.embed(["powershell encoded command line"])[0])
    sim_far = cosine(e.embed(["encoded powershell command"])[0], e.embed(["kerberos ticket forwarding"])[0])
    assert sim_close > sim_far


# ---------- citations ----------
def test_citation_validation(store):
    reg = CitationRegistry(store)
    res = store.bm25_search("powershell", 3)
    reg.register(res)
    good = res[0].chunk_id
    text = f"Seen [@{good}], real but never retrieved [@attack:T1110#0], fabricated [@attack:T0000#0]."
    c = reg.check_text(text)
    assert c.valid == [good] and c.not_retrieved == ["attack:T1110#0"] and c.unknown == ["attack:T0000#0"]
    stripped = reg.strip_invalid(text)
    assert f"[@{good}]" in stripped and "T0000" not in stripped and "T1110" not in stripped


def test_citation_doc_level_ref(store):
    reg = CitationRegistry(store)
    reg.register(store.bm25_search("brute force", 2))
    assert reg.check(["attack:T1110"]).valid == ["attack:T1110"]


# ---------- metrics ----------
def test_metric_math():
    ranked = ["a", "b", "c", "d"]
    assert recall_at_k(ranked, {"b", "d", "z"}, 2) == pytest.approx(1 / 3)
    assert reciprocal_rank(ranked, {"c"}) == pytest.approx(1 / 3) and reciprocal_rank(ranked, {"q"}) == 0
    assert ndcg_at_k(["a", "b"], {"a": 3, "b": 1}, 2) == pytest.approx(1.0)
    worse = ndcg_at_k(["b", "a"], {"a": 3, "b": 1}, 2)
    assert 0 < worse < 1
    assert ndcg_at_k(["x"], {"a": 1}, 1) == 0.0


def test_evaluate_retrieval_runner(store):
    qrels = [{"id": "q1", "query": "scheduled task persistence", "relevant": {"attack:T1053.005": 3}},
             {"id": "q2", "query": "password guessing brute force", "relevant": {"attack:T1110": 3}}]
    ret = HybridRetriever(store)
    out = evaluate_retrieval(lambda q, f: ret.search(q, 5, "sparse", f), qrels)
    assert out["aggregate"]["recall@1"] == 1.0 and out["aggregate"]["mrr"] == 1.0 and out["aggregate"]["n_queries"] == 2
