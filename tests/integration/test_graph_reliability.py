"""Regression tests from the Phase 3 architecture/reliability review (2026-11-27).
Each test pins a weakness that was found and fixed, or a property that was previously untested."""
import json
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from langgraph.checkpoint.memory import MemorySaver

from aegis.agents.base import AgentDeps
from aegis.agents.reviewer import alternative_explanations
from aegis.database import repository as repo
from aegis.database.database import connect
from aegis.graph import workflow
from aegis.graph.state import Finding, initial_state
from aegis.graph.workflow import (InvestigationStateError, build_graph, resume_investigation, sqlite_checkpointer,
                                  start_investigation)
from aegis.rag.chunking import chunk_document
from aegis.rag.hybrid_search import HybridRetriever
from aegis.rag.models import Document
from aegis.security.schemas import NormalizedEvent
from aegis.security.synthetic import write_synthetic

from test_graph import FakeReasoner, _inject, _kb


@pytest.fixture(scope="module")
def env(tmp_path_factory):
    d = tmp_path_factory.mktemp("syn")
    write_synthetic(d / "syn", d / "man")
    c = connect(":memory:")
    names = []
    for f in sorted((d / "syn").glob("*.jsonl")):
        repo.ingest_file(c, f, f.stem)
        names.append(f.stem)
    truth = json.loads((d / "man" / "synthetic_ground_truth.json").read_text())  # used ONLY for assertions
    return c, names, truth


def deps_for(con, loader=None, **kw):
    ks = _kb()
    for doc in (Document(doc_id="attack:T1027", source="mitre_attack", title="T1027 Obfuscated Files or Information",
                         doc_type="technique", text="Adversaries may obfuscate content. T1027", attack_ids=["T1027"]),
                Document(doc_id="attack:T1027.013", source="mitre_attack", title="T1027.013 Encrypted/Encoded File",
                         doc_type="technique", text="T1027 T1027 encoded powershell obfuscation T1027 sub-technique",
                         attack_ids=["T1027.013", "T1027"])):
        ks.upsert(doc, chunk_document(doc))
    return AgentDeps(load_events=loader or (lambda ds: repo.query_events(con, ds)), retriever=HybridRetriever(ks),
                     store=ks, retrieval_mode="sparse", **kw)


def graph(deps, cp=None, human=True, agents=None):
    return build_graph(deps, cp or MemorySaver(), human_review=human, agents=agents)


# ---------- parallelism + concurrency ----------
def test_specialists_really_run_concurrently(env):
    """A 3-party barrier only releases if all three specialists are running at the same time."""
    con, _, _ = env
    barrier = threading.Barrier(3, timeout=10)

    def waiting(state, scope):
        barrier.wait()
        return [], {}

    g = graph(deps_for(con), human=False, agents={a: waiting for a in ("forensics", "threat_intel", "detection")})
    out = start_investigation(g, "par", "benign_auth", "q")
    assert [r["status"] for r in out["agent_runs"]] == ["ok"] * 3


def test_concurrent_investigations_share_deps_safely(env):
    con, names, _ = env
    deps = deps_for(con)
    g = graph(deps, human=False)
    with ThreadPoolExecutor(4) as ex:
        outs = list(ex.map(lambda n: start_investigation(g, f"cc-{n}", n, "q"), names))
    for o in outs:
        assert o["status"] == "complete"
        assert all(r["status"] == "ok" for r in o["agent_runs"]), [r.get("error") for r in o["agent_runs"]]
    assert deps._cache == {}  # analysis caches released after each report


# ---------- citations are per-investigation and checkpoint-safe ----------
def test_citation_retrieved_in_other_investigation_is_not_valid(env):
    con, _, _ = env
    deps = deps_for(con)
    g = graph(deps, human=False)
    a = start_investigation(g, "A", "encoded_powershell_download", "q")
    cited = next(f["citations"][0] for f in a["report"]["findings"] if f["citations"])
    ev = repo.query_events(con, "benign_auth")[0].event_uid
    leak = Finding(finding_id="F-leak", agent="forensics", kind="x", claim="c", event_uids=[ev], citations=[cited])
    g2 = graph(deps, human=False, agents={"forensics": _inject([leak])})
    b = start_investigation(g2, "B", "benign_auth", "q")
    got = next(f for f in b["report"]["findings"] if f["finding_id"] == "F-leak")
    assert got["status"] == "disputed" and got["citations"] == []


def test_fresh_process_resume_keeps_valid_citations(env, tmp_path):
    con, _, _ = env
    dbp = tmp_path / "ck.sqlite"
    cp = sqlite_checkpointer(dbp)
    out = start_investigation(graph(deps_for(con), cp), "fp", "encoded_powershell_download", "q")
    assert out["status"] == "awaiting_human"
    good = next(f["citations"][0] for f in out["ledger"] if f["citations"])
    cp.conn.close()
    r = FakeReasoner(f"Valid [@{good}] and fabricated [@attack:T0000#0].")
    out2 = resume_investigation(graph(deps_for(con, reasoner=r), sqlite_checkpointer(dbp)), "fp", {"approved": True})
    s = out2["report"]["summary"]
    assert f"[@{good}]" in s and "T0000" not in s  # previously: registry was process-local -> all citations stripped


def test_evidence_changed_while_paused_is_flagged(env, tmp_path):
    con, _, _ = env
    dbp = tmp_path / "ck.sqlite"
    cp = sqlite_checkpointer(dbp)
    start_investigation(graph(deps_for(con), cp), "chg", "encoded_powershell_download", "q")
    cp.conn.close()
    shrunk = lambda ds: repo.query_events(con, ds)[:-1]  # dataset altered between pause and resume
    out = resume_investigation(graph(deps_for(con, loader=shrunk), sqlite_checkpointer(dbp)), "chg", {"approved": True})
    assert out["report"]["verdict"] == "inconclusive"
    assert any("EVIDENCE CHANGED" in l for l in out["report"]["limitations"])


# ---------- crash recovery ----------
def test_crash_mid_graph_resumes_in_fresh_process_without_rerunning_specialists(env, tmp_path, monkeypatch):
    con, _, _ = env
    dbp = tmp_path / "ck.sqlite"
    real = workflow.aggregate

    def crash(state, deps):
        raise SystemError("simulated process crash")

    monkeypatch.setattr(workflow, "aggregate", crash)
    cp = sqlite_checkpointer(dbp)
    with pytest.raises(SystemError):
        start_investigation(graph(deps_for(con), cp, human=False), "crash", "bruteforce_then_success", "q")
    cp.conn.close()
    monkeypatch.setattr(workflow, "aggregate", real)
    g2 = graph(deps_for(con), sqlite_checkpointer(dbp), human=False)
    assert g2.get_state({"configurable": {"thread_id": "crash"}}).next == ("aggregator",)
    out = resume_investigation(g2, "crash")
    assert out["status"] == "complete" and out["report"]["verdict"] == "malicious_activity_likely"
    assert len(out["agent_runs"]) == 3  # specialists' checkpointed work reused, not recomputed


# ---------- human-in-the-loop edge cases ----------
def test_malformed_decision_then_valid_decision(env):
    con, _, _ = env
    g = graph(deps_for(con))
    start_investigation(g, "hm", "encoded_powershell_download", "q")
    with pytest.raises(Exception):
        resume_investigation(g, "hm", {"approved": "maybe?"})
    out = resume_investigation(g, "hm", {"approved": True, "reviewer": "r2"})
    assert out["status"] == "complete" and out["report"]["human_review"]["reviewer"] == "r2"


def test_lifecycle_guards(env):
    con, _, _ = env
    g = graph(deps_for(con))
    start_investigation(g, "lg", "encoded_powershell_download", "q")
    with pytest.raises(InvestigationStateError):
        start_investigation(g, "lg", "benign_auth", "q")           # id reuse would merge findings via reducers
    with pytest.raises(InvestigationStateError):
        resume_investigation(g, "lg")                              # waiting for a human: needs a decision
    resume_investigation(g, "lg", {"approved": True})
    with pytest.raises(InvestigationStateError):
        resume_investigation(g, "lg", {"approved": True})          # already complete
    with pytest.raises(InvestigationStateError):
        resume_investigation(g, "does-not-exist", {"approved": True})
    g2 = graph(deps_for(con), human=False)
    start_investigation(g2, "nb", "benign_auth", "q")
    with pytest.raises(InvestigationStateError):
        resume_investigation(g2, "nb", {"approved": True})


@pytest.mark.parametrize("bad", [0, -1, 11, "2", None])
def test_max_iterations_validated(bad):
    with pytest.raises(ValueError):
        initial_state("x", "d", "q", bad)


def test_max_iterations_one_means_no_retry(env):
    con, _, _ = env
    def bad(state, scope): raise RuntimeError("x")
    g = graph(deps_for(con), human=False, agents={"detection": bad})
    out = start_investigation(g, "m1", "encoded_powershell_download", "q", max_iterations=1)
    assert out["iteration"] == 1 and [r["status"] for r in out["agent_runs"] if r["agent"] == "detection"] == ["error"]


# ---------- threat intel verification ----------
def test_technique_verified_by_exact_document_not_ranked_subtechnique(env):
    con, _, _ = env
    out = start_investigation(graph(deps_for(con), human=False), "ti", "encoded_powershell_download", "q")
    t1027 = [f for f in out["report"]["findings"] if f["kind"] == "technique_context" and f["attack_ids"] == ["T1027"]]
    assert t1027 and all(f["citations"][0].startswith("attack:T1027#") for f in t1027)
    assert all("T1027.013" not in f["claim"] for f in t1027)


# ---------- adversarial reviewer ----------
def test_reviewer_benign_explanations_on_synthetic_scenarios(env):
    """Benign scenarios must not be called malicious; malicious ones must not be cleared. (Synthetic, small, and the
    heuristics were written with these scenarios in view -> a regression check, NOT an accuracy measurement.)"""
    con, names, truth = env
    g = graph(deps_for(con), human=False)
    for n in names:
        v = start_investigation(g, f"rv-{n}", n, "q")["report"]["verdict"]
        if truth[n]["label"] == "benign":
            assert v != "malicious_activity_likely", n
        else:
            assert v in ("malicious_activity_likely", "suspicious"), n


def test_reviewer_records_management_agent_and_benign_decode(env):
    con, _, _ = env
    out = start_investigation(graph(deps_for(con), human=False), "ccm", "benign_encoded_ps_approved", "q")
    enc = [f for f in out["report"]["findings"] if f["kind"] == "encoded_powershell"]
    assert enc and enc[0]["severity"] in ("info", "low")
    alts = " ".join(enc[0]["alternative_explanations"])
    assert "ccmexec.exe" in alts and "Get-Service" in alts


def test_reviewer_internal_admin_traffic_downgraded(env):
    con, _, _ = env
    out = start_investigation(graph(deps_for(con), human=False), "adm", "benign_admin_powershell", "q")
    pn = next(f for f in out["report"]["findings"] if f["kind"] == "process_network")
    assert pn["severity"] in ("info", "low") and "5985" in " ".join(pn["alternative_explanations"])


def _ev(uid, **kw):
    return NormalizedEvent(event_uid=uid, dataset="t", record_ref=uid, **kw)


def test_contrary_indicators_block_downgrade():
    import base64
    enc = base64.b64encode("Get-Date".encode("utf-16-le")).decode()
    e = _ev("t:1", category="process_creation", process_name="powershell.exe", parent_process=r"C:\x\CcmExec.exe",
            command_line=f"powershell -w hidden -enc {enc}")
    f = Finding(finding_id="F1", agent="forensics", kind="encoded_powershell", claim="c", severity="high", event_uids=["t:1"])
    alts, contra = alternative_explanations(f, {"t:1": e})
    assert alts and "hidden window" in contra


def test_alternative_explanations_only_from_cited_events():
    e = _ev("t:2", category="network_connection", dest_ip="10.1.1.1", dest_port=5985)
    f = Finding(finding_id="F2", agent="forensics", kind="process_network", claim="c", severity="medium", event_uids=["t:9"])
    assert alternative_explanations(f, {"t:2": e}) == ([], [])


def test_decoded_text_is_sanitised_and_truncated():
    import base64
    payload = "Write-Output '" + "A" * 200 + "\x07'"
    enc = base64.b64encode(payload.encode("utf-16-le")).decode()
    e = _ev("t:3", category="process_creation", process_name="powershell.exe", command_line=f"powershell -enc {enc}")
    f = Finding(finding_id="F3", agent="forensics", kind="encoded_powershell", claim="c", severity="high", event_uids=["t:3"])
    alts, _ = alternative_explanations(f, {"t:3": e})
    assert all(len(a) < 200 and "\x07" not in a for a in alts)


def test_unsupported_high_severity_claim_is_challenged(env):
    con, _, _ = env
    ev = repo.query_events(con, "benign_auth")[0].event_uid
    f = Finding(finding_id="F-claim", agent="forensics", kind="x", claim="APT29 is on this host", severity="critical",
                event_uids=[ev])
    out = start_investigation(graph(deps_for(con), human=False, agents={"forensics": _inject([f])}), "uh", "benign_auth", "q")
    got = next(x for x in out["report"]["findings"] if x["finding_id"] == "F-claim")
    assert got["severity"] == "high" and any(i["type"] == "uncorroborated_high_severity" for i in out["review"]["issues"])


@pytest.mark.parametrize("val", ["yes", "true", 1, None])
def test_approval_must_be_strict_boolean(env, val):
    con, _, _ = env
    g = graph(deps_for(con))
    start_investigation(g, f"sb-{val}", "encoded_powershell_download", "q")
    with pytest.raises(Exception):
        resume_investigation(g, f"sb-{val}", {"approved": val})
    assert g.get_state({"configurable": {"thread_id": f"sb-{val}"}}).next == ("human_review",)  # still waiting
