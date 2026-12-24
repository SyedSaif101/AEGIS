"""Incident Reporting Agent: builds the final report from the validated ledger. Deterministic core; an optional LLM
narrative is appended only after citation validation and is labelled as model-generated. Remediation items are
recommendations only; nothing is executed."""
from __future__ import annotations

from aegis.graph.state import SEVERITY_ORDER, Finding, Report
from aegis.security.timeline import render_markdown

from .base import AgentDeps

_RECS = {
    "bruteforce": "Review the source IP for blocking at the perimeter; enforce account lockout / MFA on the targeted accounts.",
    "success_after_failures": "Treat the account as potentially compromised: reset credentials, review session activity after the successful logon.",
    "process_network": "Inspect the destination host/port from the originating process; consider egress filtering.",
    "encoded_powershell": "Isolate the host for triage; collect the decoded command and parent document for analysis (do not execute).",
    "suspicious_lineage": "Investigate the parent application and the originating file; consider blocking Office child-process creation (ASR).",
    "persistence_task": "Review and, if unauthorised, remove the scheduled task; check for related persistence mechanisms.",
    "account_change": "Verify the account change against change records; revert if unauthorised.",
    "coverage_gap": "Author or import a detection rule for the uncovered technique and test it on benign data.",
}


def build_report(state: dict, deps: AgentDeps) -> dict:
    ledger = [Finding.model_validate(f) for f in state.get("ledger", [])]
    hd = state.get("human_decision") or None
    rejected_ids = set((hd or {}).get("rejected_finding_ids", []))
    kept, rejected = [], []
    for f in ledger:
        if f.status == "rejected" or f.finding_id in rejected_ids:
            f.status = "rejected"
            rejected.append(f)
        else:
            kept.append(f)
    top = max((SEVERITY_ORDER[f.severity] for f in kept), default=0)
    a = deps.analysis(state["investigation_id"], state["dataset"])
    fp = state.get("evidence_fingerprint")
    evidence_changed = bool(fp) and fp != a.fingerprint
    latest = {}
    for r in state.get("agent_runs", []):
        latest[r["agent"]] = r
    unresolved = sorted(a for a, r in latest.items() if r["status"] == "error")
    if hd and not hd.get("approved", True):
        verdict = "inconclusive"
    elif evidence_changed:
        verdict = "inconclusive"
    elif top >= SEVERITY_ORDER["high"]:
        verdict = "malicious_activity_likely"
    elif top >= SEVERITY_ORDER["medium"]:
        verdict = "suspicious"
    elif unresolved:
        verdict = "inconclusive"
    else:
        verdict = "no_significant_findings"

    recs, seen = [], set()
    for f in kept:
        if f.kind in _RECS and f.kind not in seen:
            seen.add(f.kind)
            recs.append({"action": _RECS[f.kind], "finding_ids": [x.finding_id for x in kept if x.kind == f.kind],
                         "mode": "recommendation_only"})
    n_sig = sum(1 for f in kept if SEVERITY_ORDER[f.severity] >= 2)
    summary = (f"{len(kept)} validated/disputed finding(s), {n_sig} of medium or higher severity, over {len(a.events)} events "
               f"in dataset '{state['dataset']}'. Verdict: {verdict}.")
    limitations = [
        "Confidence scores are heuristic, not calibrated probabilities.",
        f"Knowledge retrieval mode: {getattr(deps, 'retrieval_description', deps.retrieval_mode)}.",
        "Sigma rules were mapped to techniques only; none were executed against the logs.",
    ]
    if unresolved:
        limitations.append(f"Specialist(s) failed and were not recovered within the iteration limit: {unresolved}")
    if evidence_changed:
        limitations.append("EVIDENCE CHANGED: the dataset differs from the one analysed (e.g. re-ingested while the "
                           "investigation was paused). Findings refer to the earlier evidence; re-run the investigation.")
    if any(f.alternative_explanations for f in kept):
        limitations.append("Some findings have plausible benign explanations (see alternative_explanations); "
                           "the reviewer heuristics were designed with the synthetic scenarios in view and are not independently validated.")
    if state.get("stop_reason"):
        limitations.append(f"Stopped early: {state['stop_reason']}")
    if deps.reasoner and kept:
        try:
            txt = deps.reasoner.complete("Summarise the findings for an incident report. Cite only as [@chunk_id].",
                                         "\n".join(f"- {f.claim} {[f'[@{c}]' for c in f.citations]}" for f in kept))
            txt = deps.strip_invalid(txt, state.get("retrieved", []))
            summary += "\n\nModel-generated narrative (citations validated): " + txt
        except Exception as ex:  # noqa: BLE001
            limitations.append(f"LLM narrative unavailable: {type(ex).__name__}")
    tl = a.timeline[:200]
    report = Report(investigation_id=state["investigation_id"], dataset=state["dataset"], question=state.get("question", ""),
                    summary=summary, verdict=verdict, findings=kept, rejected_findings=rejected,
                    timeline_markdown=render_markdown(tl) + ("\n(timeline truncated to 200 entries)" if len(a.timeline) > 200 else ""),
                    recommendations=recs, limitations=limitations, human_review=hd, iterations=state.get("iteration", 0),
                    agent_runs=state.get("agent_runs", []))
    deps.release(state["investigation_id"])  # drop the in-memory analysis cache for this investigation
    return {"report": report.model_dump(mode="json"), "status": "complete"}
