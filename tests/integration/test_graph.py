"""Graph tests: no LLM, no Ollama, no Qdrant. Real KnowledgeStore (in-memory) + real analysis on synthetic events."""
import sqlite3

import pytest
from langgraph.checkpoint.memory import MemorySaver

from aegis.agents.base import AgentDeps
from aegis.agents.supervisor import parse_plan
from aegis.database import repository as repo
from aegis.database.database import connect
from aegis.graph.state import Finding
from aegis.graph.workflow import (build_graph, resume_investigation, route_after_review, route_after_supervisor,
                                  sqlite_checkpointer, start_investigation)
from aegis.rag.chunking import chunk_document
from aegis.rag.hybrid_search import HybridRetriever
from aegis.rag.keyword_search import KnowledgeStore
from aegis.rag.models import Document
from aegis.security.synthetic import write_synthetic


def _kb() -> KnowledgeStore:
    ks = KnowledgeStore(":memory:")
    docs = [
        Document(doc_id="attack:T1110", source="mitre_attack", title="T1110 Brute Force", doc_type="technique",
                 text="Adversaries may use brute force techniques to gain access to accounts. T1110", attack_ids=["T1110"]),
        Document(doc_id="attack:T1059.001", source="mitre_attack", title="T1059.001 PowerShell", doc_type="technique",
                 text="Adversaries may abuse PowerShell commands and scripts for execution. T1059.001", attack_ids=["T1059.001"]),
        Document(doc_id="attack:T1105", source="mitre_attack", title="T1105 Ingress Tool Transfer", doc_type="technique",
                 text="Adversaries may transfer tools from an external system. T1105", attack_ids=["T1105"]),
        Document(doc_id="sigma:aaaaaaaa-0000-0000-0000-000000000001", source="sigma", title="Suspicious Encoded PowerShell",
                 doc_type="sigma_rule", text="title: Suspicious Encoded PowerShell tags attack.t1059.001 T1059.001",
                 attack_ids=["T1059.001"], sigma_id="aaaaaaaa-0000-0000-0000-000000000001"),
    ]
    for d in docs:
        ks.upsert(d, chunk_document(d))
    return ks


@pytest.fixture(scope="module")
def con(tmp_path_factory):
    d = tmp_path_factory.mktemp("syn")
    write_synthetic(d / "syn", d / "man")
    c = connect(":memory:")
    for f in sorted((d / "syn").glob("*.jsonl")):
        repo.ingest_file(c, f, f.stem)
    return c


def make_deps(con, **kw) -> AgentDeps:
    ks = _kb()
    return AgentDeps(load_events=lambda ds: repo.query_events(con, ds), retriever=HybridRetriever(ks),
                     store=ks, retrieval_mode="sparse", **kw)


def run(con, dataset, human=False, agents=None, max_iter=2, deps=None, cp=None):
    deps = deps or make_deps(con)
    g = build_graph(deps, checkpointer=cp or MemorySaver(), human_review=human, agents=agents)
    return g, deps, start_investigation(g, f"inv-{dataset}", dataset, "what happened?", max_iter)


# ---------- end-to-end ----------
def test_malicious_scenario_end_to_end(con):
    _, _, out = run(con, "encoded_powershell_download")
    rep = out["report"]
    assert out["status"] == "complete" and rep["verdict"] == "malicious_activity_likely"
    assert all(r["status"] == "ok" for r in out["agent_runs"]), [r.get("error") for r in out["agent_runs"]]   # no silently failing specialist
    agents = {f["agent"] for f in rep["findings"]}
    assert agents == {"forensics", "threat_intel", "detection"}
    uids = {e.event_uid for e in repo.query_events(con, "encoded_powershell_download")}
    for f in rep["findings"]:
        assert f["event_uids"] and set(f["event_uids"]) <= uids       # every claim traces to real events
        assert 0 < f["confidence"] <= 0.95
    assert all(r["mode"] == "recommendation_only" for r in rep["recommendations"])
    assert rep["timeline_markdown"].startswith("| Time")
    assert any("lexical" in l or "NOT semantic" in l for l in rep["limitations"])


def test_benign_scenario_has_no_significant_findings(con):
    _, _, out = run(con, "benign_auth")
    assert out["report"]["verdict"] == "no_significant_findings"


def test_citations_in_report_are_retrieved_chunks(con):
    _, deps, out = run(con, "bruteforce_then_success")
    cites = [c for f in out["report"]["findings"] for c in f["citations"]]
    assert cites
    chk = deps.check_citations(cites, out["retrieved"])
    assert not chk.unknown and set(chk.valid) == set(cites)


def test_detection_gap_reported_and_unverified_technique_noted(con):
    _, _, out = run(con, "bruteforce_then_success")
    kinds = {f["kind"] for f in out["report"]["findings"]}
    assert "coverage_gap" in kinds          # no sigma rule for T1110 in the test KB
    # T1078 hint has no KB doc -> not asserted as technique_context
    assert not any("T1078" in f["attack_ids"] and f["kind"] == "technique_context" for f in out["report"]["findings"])


# ---------- routing ----------
def test_route_functions():
    assert route_after_supervisor({"plan": ["forensics", "bogus"]}) == ["forensics"]
    assert route_after_supervisor({"plan": []}) == ["aggregator"]
    assert route_after_review({"followups": ["detection"], "iteration": 1, "max_iterations": 2}) == "supervisor"
    assert route_after_review({"followups": ["detection"], "iteration": 2, "max_iterations": 2, "needs_human": True}) == "human_review"
    assert route_after_review({"followups": [], "needs_human": True}, human_review_enabled=False) == "reporter"
    assert route_after_review({"followups": [], "needs_human": False}) == "reporter"


def test_parse_plan_validates_untrusted_llm_output():
    assert parse_plan('noise {"agents": ["detection", "rm -rf", "forensics"]}') == ["forensics", "detection"]
    for bad in ("", "no json", '{"agents": "forensics"}', '{"agents": [1,2]}', '{"agents": ["evil"]}', "{bad"):
        assert parse_plan(bad) is None


class FakeReasoner:
    def __init__(self, reply): self.reply, self.calls = reply, 0
    def complete(self, system, prompt):
        self.calls += 1
        if isinstance(self.reply, Exception): raise self.reply
        return self.reply


def test_llm_plan_used_when_valid_and_ignored_when_broken(con):
    r = FakeReasoner('{"agents": ["forensics"]}')
    _, _, out = run(con, "encoded_powershell_download", deps=make_deps(con, reasoner=r))
    assert {x["agent"] for x in out["agent_runs"]} == {"forensics"}
    r2 = FakeReasoner(RuntimeError("model offline"))
    _, _, out2 = run(con, "encoded_powershell_download", deps=make_deps(con, reasoner=r2))
    assert {x["agent"] for x in out2["agent_runs"]} == {"forensics", "threat_intel", "detection"}  # deterministic fallback


def test_llm_narrative_citations_are_validated(con):
    r = FakeReasoner("Encoded PowerShell seen [@attack:T1059.001#0] and fake [@made:up#9].")
    _, _, out = run(con, "encoded_powershell_download", deps=make_deps(con, reasoner=r))
    assert "[unverified citation removed]" in out["report"]["summary"] and "made:up" not in out["report"]["summary"]


# ---------- agent failure + bounded loop ----------
def test_agent_failure_is_isolated_and_rerun_succeeds(con):
    calls = {"n": 0}
    from aegis.agents.detection import detection_agent

    def flaky(state, deps):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return detection_agent(state, deps)

    _, _, out = run(con, "encoded_powershell_download", agents={"detection": flaky})
    runs = [(r["agent"], r["iteration"], r["status"]) for r in out["agent_runs"] if r["agent"] == "detection"]
    assert runs == [("detection", 1, "error"), ("detection", 2, "ok")]
    assert out["iteration"] == 2 and out["report"]["verdict"] == "malicious_activity_likely"
    assert not any("failed" in l for l in out["report"]["limitations"])


def test_persistent_failure_hits_iteration_limit_and_is_reported(con):
    def always(state, deps): raise ValueError("permanent")

    _, _, out = run(con, "benign_auth", agents={"threat_intel": always}, max_iter=3)
    assert out["iteration"] == 3                               # bounded: never more passes than max_iterations
    assert [r["status"] for r in out["agent_runs"] if r["agent"] == "threat_intel"] == ["error"] * 3
    assert out["report"]["verdict"] == "inconclusive"
    assert any("threat_intel" in l for l in out["report"]["limitations"])


def test_all_specialists_fail_still_produces_report(con):
    def bad(state, deps): raise RuntimeError("x")
    _, _, out = run(con, "encoded_powershell_download", agents={"forensics": bad, "threat_intel": bad, "detection": bad}, max_iter=1)
    assert out["report"]["verdict"] == "inconclusive" and out["report"]["findings"] == []


# ---------- evidence validation ----------
def _inject(findings):
    def agent(state, deps): return [f.model_dump(mode="json") for f in findings], {}
    return agent


def test_fabricated_evidence_is_rejected_and_fabricated_citation_disputed(con):
    ev = repo.query_events(con, "encoded_powershell_download")[0].event_uid
    fake_event = Finding(finding_id="F-fake1", agent="forensics", kind="x", claim="ghost attack", severity="critical",
                         event_uids=["nope:999"])
    fake_cite = Finding(finding_id="F-fake2", agent="forensics", kind="x", claim="real event, invented source", severity="high",
                        event_uids=[ev], citations=["attack:T9999#0"])
    _, _, out = run(con, "encoded_powershell_download", agents={"forensics": _inject([fake_event, fake_cite])})
    rep = out["report"]
    assert "F-fake1" in {f["finding_id"] for f in rep["rejected_findings"]}
    assert "F-fake1" not in {f["finding_id"] for f in rep["findings"]}
    f2 = next(f for f in rep["findings"] if f["finding_id"] == "F-fake2")
    assert f2["status"] == "disputed" and f2["citations"] == []
    assert f2["severity"] == "medium"                          # reviewer downgraded: uncorroborated + disputed -> high->medium once
    assert f2["confidence"] < 0.5


def test_not_retrieved_citation_is_not_valid(con):
    # chunk exists in the KB but was never retrieved in this investigation -> must not count as a valid citation
    ev = repo.query_events(con, "benign_auth")[0].event_uid
    f = Finding(finding_id="F-nr", agent="forensics", kind="x", claim="c", event_uids=[ev], citations=["attack:T1105#0"])
    _, _, out = run(con, "benign_auth", agents={"forensics": _inject([f])})
    got = next(x for x in out["report"]["findings"] if x["finding_id"] == "F-nr")
    assert got["status"] == "disputed" and got["citations"] == []


def test_duplicate_findings_merge(con):
    ev = repo.query_events(con, "benign_auth")[0].event_uid
    f = Finding(finding_id="F-dup", agent="forensics", kind="x", claim="c", event_uids=[ev])
    _, _, out = run(con, "benign_auth", agents={"forensics": _inject([f, f])})
    assert sum(1 for x in out["ledger"] if x["finding_id"] == "F-dup") == 1


# ---------- human in the loop + checkpoint/resume ----------
def test_human_review_pauses_and_resumes(con):
    g, _, out = run(con, "encoded_powershell_download", human=True)
    assert out["status"] == "awaiting_human" and "report" not in out
    rejected = [out["ledger"][0]["finding_id"]]
    out2 = resume_investigation(g, "inv-encoded_powershell_download",
                                {"approved": True, "reviewer": "tester", "notes": "ok", "rejected_finding_ids": rejected})
    rep = out2["report"]
    assert out2["status"] == "complete" and rep["human_review"]["reviewer"] == "tester"
    assert rejected[0] in {f["finding_id"] for f in rep["rejected_findings"]}


def test_human_rejection_makes_verdict_inconclusive(con):
    g, _, _ = run(con, "encoded_powershell_download", human=True)
    out = resume_investigation(g, "inv-encoded_powershell_download", {"approved": False, "notes": "insufficient"})
    assert out["report"]["verdict"] == "inconclusive"


def test_malformed_human_decision_does_not_approve(con):
    g, _, _ = run(con, "encoded_powershell_download", human=True)
    with pytest.raises(Exception):
        resume_investigation(g, "inv-encoded_powershell_download", {"notes": "missing approved flag"})
    snap = g.get_state({"configurable": {"thread_id": "inv-encoded_powershell_download"}})
    assert not snap.values.get("report")


def test_unknown_rejected_id_is_refused(con):
    g, _, _ = run(con, "encoded_powershell_download", human=True)
    with pytest.raises(ValueError):
        resume_investigation(g, "inv-encoded_powershell_download", {"approved": True, "rejected_finding_ids": ["F-nonexistent"]})


def test_no_human_review_needed_for_benign(con):
    _, _, out = run(con, "benign_auth", human=True)
    assert out["status"] == "complete"


def test_human_review_requires_checkpointer(con):
    with pytest.raises(ValueError):
        build_graph(make_deps(con), checkpointer=None, human_review=True)


def test_sqlite_checkpoint_survives_new_graph_instance(con, tmp_path):
    dbp = tmp_path / "ckpt.sqlite"
    cp1 = sqlite_checkpointer(dbp)
    g1, _, out = run(con, "encoded_powershell_download", human=True, cp=cp1)
    assert out["status"] == "awaiting_human"
    cp1.conn.close()                                           # simulate process exit
    cp2 = sqlite_checkpointer(dbp)                             # fresh connection + fresh graph + fresh deps
    g2 = build_graph(make_deps(con), checkpointer=cp2, human_review=True)
    out2 = resume_investigation(g2, "inv-encoded_powershell_download", {"approved": True})
    assert out2["status"] == "complete" and out2["report"]["verdict"] == "malicious_activity_likely"


def test_investigations_are_isolated_by_thread(con):
    cp = MemorySaver()
    g, deps, _ = run(con, "encoded_powershell_download", human=True, cp=cp)
    out_b = start_investigation(g, "other-thread", "benign_auth", "q")
    assert out_b["status"] == "complete"
    cfg = {"configurable": {"thread_id": "inv-encoded_powershell_download"}}
    assert g.get_state(cfg).next == ("human_review",)


def test_parallel_specialists_all_ran_same_pass(con):
    _, _, out = run(con, "encoded_powershell_download")
    first = [r for r in out["agent_runs"] if r["iteration"] == 1]
    assert {r["agent"] for r in first} == {"forensics", "threat_intel", "detection"}
