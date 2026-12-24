"""Detection Engineering Agent: maps observed techniques to existing Sigma rules from the knowledge base and flags
coverage gaps. It does NOT execute or evaluate rules against logs (no Sigma backend is wired in yet); results are
recommendations about which rules to deploy/review. Rule relevance ranking is unevaluated."""
from __future__ import annotations

from aegis.graph.state import Finding

from .base import RunScope


def detection_agent(state: dict, scope: RunScope) -> tuple[list[dict], dict]:
    a = scope.analysis()
    out: list[Finding] = []
    gaps: list[str] = []
    seen: set[tuple[str, str]] = set()
    for c in a.correlations:
        for tid in c.attack_hints:
            if (tid, c.kind) in seen:
                continue
            seen.add((tid, c.kind))
            # Query with the observed behaviour (not just the ID) so ranking favours behaviour-relevant rules.
            q = f"{c.kind.replace('_', ' ')} {c.summary}"
            rules = scope.retrieve(q, {"source": "sigma", "attack_id": tid}, k=3)
            if rules:
                titles = "; ".join(r.title for r in rules)
                claim = f"Existing Sigma rules tagged {tid} relevant to '{c.kind}': {titles}"
                out.append(Finding(finding_id=Finding.make_id("detection", "detection_coverage", claim, c.event_uids),
                                   agent="detection", kind="detection_coverage", claim=claim, severity="info",
                                   event_uids=list(c.event_uids), citations=[r.chunk_id for r in rules], attack_ids=[tid]))
            else:
                gaps.append(tid)
                claim = f"No Sigma rule in the knowledge base is tagged {tid}; detection coverage gap for '{c.kind}'"
                out.append(Finding(finding_id=Finding.make_id("detection", "coverage_gap", claim, c.event_uids),
                                   agent="detection", kind="coverage_gap", claim=claim, severity="low",
                                   event_uids=list(c.event_uids), attack_ids=[tid]))
    return [f.model_dump(mode="json") for f in out], {"coverage_gaps": sorted(set(gaps)), "rules_executed": False}
