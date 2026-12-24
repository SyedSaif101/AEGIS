"""Digital Forensics Agent: deterministic log analysis (correlation, process lineage). No LLM needed; every finding
cites concrete event_uids."""
from __future__ import annotations

from aegis.graph.state import Finding

from .base import RunScope

_SEV = {"bruteforce": "medium", "success_after_failures": "high", "process_network": "medium",
        "encoded_powershell": "high", "persistence_task": "medium", "account_change": "medium"}


def forensics_agent(state: dict, scope: RunScope) -> tuple[list[dict], dict]:
    a = scope.analysis()
    out: list[Finding] = []
    for c in a.correlations:
        where = ", ".join(f"{k}={v}" for k, v in sorted(c.entities.items()) if k in ("host", "process", "user"))
        claim = c.summary + (f" [{where}]" if where else "")
        out.append(Finding(finding_id=Finding.make_id("forensics", c.kind, claim, c.event_uids), agent="forensics",
                           kind=c.kind, claim=claim, severity=_SEV.get(c.kind, "low"), event_uids=list(c.event_uids),
                           attack_ids=list(c.attack_hints)))
    for l in a.lineage:
        claim = f"Suspicious process lineage {l['parent']} -> {l['node']}: {'; '.join(l['reasons'])}"
        out.append(Finding(finding_id=Finding.make_id("forensics", "suspicious_lineage", claim, l["event_uids"]),
                           agent="forensics", kind="suspicious_lineage", claim=claim, severity="high",
                           event_uids=list(l["event_uids"])))
    return [f.model_dump(mode="json") for f in out], {"events": len(a.events), "correlations": len(a.correlations),
                                                       "lineage_anomalies": len(a.lineage)}
