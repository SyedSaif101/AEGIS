"""Threat Intelligence Agent: verifies candidate ATT&CK techniques from deterministic correlations against the
knowledge base and attaches cited technique context. A hint with no matching KB document is NOT asserted.

Verification uses an exact document lookup (attack:<ID>), not ranked retrieval: ranked BM25 with an attack_id filter
returned sub-techniques (e.g. T1027.013 for T1027) in the review, which would mis-attribute the technique."""
from __future__ import annotations

from aegis.graph.state import Finding

from .base import RunScope


def threat_intel_agent(state: dict, scope: RunScope) -> tuple[list[dict], dict]:
    a = scope.analysis()
    out: list[Finding] = []
    unresolved: list[str] = []
    for c in a.correlations:
        for tid in c.attack_hints:
            chunks = scope.lookup_document(f"attack:{tid}")
            if not chunks:
                unresolved.append(tid)
                continue
            top = chunks[0]
            claim = f"Observed behaviour '{c.kind}' is consistent with ATT&CK {top.title}"
            out.append(Finding(finding_id=Finding.make_id("threat_intel", "technique_context", claim, c.event_uids),
                               agent="threat_intel", kind="technique_context", claim=claim, severity="info",
                               event_uids=list(c.event_uids), citations=[top.chunk_id], attack_ids=[tid]))
    return [f.model_dump(mode="json") for f in out], {"unresolved_techniques": sorted(set(unresolved))}
