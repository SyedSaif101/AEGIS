"""Evidence Aggregator: merges parallel specialist output into one evidence ledger, validates every reference against
the actual data, and assigns a heuristic confidence. Findings without verifiable log evidence are rejected."""
from __future__ import annotations

from aegis.graph.state import Finding

from .base import AgentDeps


def _confidence(f: Finding, corroborated: bool) -> float:
    c = 0.30 + min(0.30, 0.05 * len(f.event_uids)) + (0.15 if f.citations else 0.0) + (0.20 if corroborated else 0.0)
    if f.status == "disputed":
        c *= 0.5
    return round(min(c, 0.95), 3)


def aggregate(state: dict, deps: AgentDeps) -> dict:
    a = deps.analysis(state["investigation_id"], state["dataset"])
    retrieved = state.get("retrieved", [])
    merged: dict[str, Finding] = {}
    for raw in state.get("findings", []):
        f = Finding.model_validate(raw)
        merged.setdefault(f.finding_id, f)  # identical id => identical content (id hashes agent/kind/claim/events)
    ledger: list[Finding] = []
    for f in merged.values():
        valid_uids = [u for u in f.event_uids if u in a.by_uid]
        bad_uids = [u for u in f.event_uids if u not in a.by_uid]
        if bad_uids:
            f.notes.append(f"unknown event_uids removed: {bad_uids}")
        f.event_uids = valid_uids
        if f.citations:
            ok = deps.check_citations(f.citations, retrieved).valid
            bad = [c for c in f.citations if c not in ok]
            if bad:
                f.notes.append(f"invalid citations removed: {bad}")
            f.citations = [c for c in f.citations if c in ok]
        else:
            bad = []
        if not valid_uids:
            f.status = "rejected"
            f.notes.append("no verifiable event evidence")
        elif bad:
            f.status = "disputed"
        else:
            f.status = "validated"
        ledger.append(f)
    for f in ledger:
        corro = any(o.agent != f.agent and o.status != "rejected" and set(o.event_uids) & set(f.event_uids) for o in ledger)
        f.confidence = 0.0 if f.status == "rejected" else _confidence(f, corro)
    ledger.sort(key=lambda f: (f.finding_id))
    return {"ledger": [f.model_dump(mode="json") for f in ledger]}
