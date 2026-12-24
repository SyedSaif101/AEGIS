"""Adversarial Reviewer: tries to refute the ledger with deterministic checks (no LLM).

1. Evidence challenges: rejected (no evidence), disputed (bad citations), uncorroborated high severity.
2. Alternative (benign) explanations derived from the cited events themselves, e.g. a management-agent parent,
   a decoded command with no network/download indicators, internal admin-port traffic, low-volume internal logon
   failures. Each explanation lowers severity by one step UNLESS a contrary malicious indicator is present
   (download cradle, hidden window, Office parent, public destination).
3. Bounded re-runs of failed specialists.

Caveat: these heuristics are generic Windows-admin knowledge but were written with the synthetic scenarios in view;
they are not independently validated and can be wrong in both directions. Explanations are recorded, never hidden.
"""
from __future__ import annotations

import ipaddress
import re

from aegis.graph.state import SEVERITY_ORDER, Finding, Review, ReviewIssue
from aegis.security.process_analysis import base_name, command_features, decode_encoded_command

from .base import AgentDeps

_DOWN = {v: k for k, v in SEVERITY_ORDER.items()}
MGMT_PARENTS = {"ccmexec.exe", "ccmsetup.exe", "intunemanagementextension.exe", "agentexecutor.exe",
                "monitoringhost.exe", "healthservice.exe"}
ADMIN_PORTS = {22, 135, 445, 3389, 5985, 5986}
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe"}
_RISKY_DECODED = re.compile(r"(https?://|iex\b|invoke-expression|downloadstring|downloadfile|webclient|invoke-webrequest|"
                            r"\biwr\b|frombase64string|start-bitstransfer|net\.sockets|reflection\.assembly)", re.I)


def _private(ip: str | None) -> bool | None:
    try:
        return ipaddress.ip_address(ip).is_private if ip else None
    except ValueError:
        return None


def alternative_explanations(f: Finding, by_uid: dict) -> tuple[list[str], list[str]]:
    """Return (benign explanations, contrary malicious indicators) for a finding, from its cited events only."""
    alts, contra = [], []
    evs = [by_uid[u] for u in f.event_uids if u in by_uid]
    for e in evs:
        if e.category == "process_creation" and e.command_line:
            feats = command_features(e.command_line)
            parent = base_name(e.parent_process)
            if feats.encoded_command or f.kind in ("suspicious_lineage", "encoded_powershell"):
                if parent in MGMT_PARENTS:
                    alts.append(f"launched by software-management agent {parent} (consistent with sanctioned administration)")
                dec = decode_encoded_command(e.command_line)
                if dec is not None and not _RISKY_DECODED.search(dec):
                    shown = re.sub(r"[^\x20-\x7e]", "?", dec)[:80]  # decoded text is untrusted: printable, truncated, never run
                    alts.append(f"decoded command shows no download/network/execution-cradle indicators: '{shown}'")
            if feats.download_cradle:
                contra.append("download/execute cradle")
            if feats.hidden_window:
                contra.append("hidden window")
            if parent in OFFICE:
                contra.append(f"Office parent {parent}")
        elif e.category == "network_connection":
            priv = _private(e.dest_ip)
            if priv:
                msg = f"destination {e.dest_ip} is internal"
                if e.dest_port in ADMIN_PORTS:
                    msg += f" on standard remote-administration port {e.dest_port}"
                alts.append(msg)
            elif priv is False:
                contra.append(f"public destination {e.dest_ip}")
    if f.kind == "bruteforce":
        ips = {e.source_ip for e in evs}
        if ips and all(_private(i) for i in ips) and len(evs) < 10:
            alts.append("low-volume failures from an internal address (possible mistyped or stale cached password)")
    return list(dict.fromkeys(alts)), list(dict.fromkeys(contra))


def review(state: dict, deps: AgentDeps) -> dict:
    ledger = [Finding.model_validate(f) for f in state.get("ledger", [])]
    by_uid = deps.analysis(state["investigation_id"], state["dataset"]).by_uid
    issues: list[ReviewIssue] = []
    steps: dict[str, int] = {}
    verified_tids = {t for f in ledger if f.kind == "technique_context" and f.status != "rejected" for t in f.attack_ids}

    for f in ledger:
        if f.status == "rejected":
            issues.append(ReviewIssue(finding_id=f.finding_id, type="missing_evidence", action="drop",
                                      detail="finding has no verifiable event evidence"))
            continue
        n = 0
        if f.status == "disputed":
            issues.append(ReviewIssue(finding_id=f.finding_id, type="fabricated_citation", action="downgrade",
                                      detail="finding referenced citations that were not retrieved or do not exist"))
            n = 1
        corroborated = any(o.agent != f.agent and o.status != "rejected" and set(o.event_uids) & set(f.event_uids) for o in ledger)
        if f.severity in ("high", "critical") and not corroborated and not f.citations:
            issues.append(ReviewIssue(finding_id=f.finding_id, type="uncorroborated_high_severity", action="downgrade",
                                      detail="high severity claim supported by a single agent with no knowledge-base citation"))
            n = 1
        if f.agent == "forensics":
            unverified = [t for t in f.attack_ids if t not in verified_tids]
            if unverified:
                issues.append(ReviewIssue(finding_id=f.finding_id, type="unsupported_technique", action="note",
                                          detail=f"technique hint(s) {unverified} not verified against the knowledge base"))
        if SEVERITY_ORDER[f.severity] > 0:
            alts, contra = alternative_explanations(f, by_uid)
            if alts:
                f.alternative_explanations = alts
                if contra:
                    issues.append(ReviewIssue(finding_id=f.finding_id, type="alternative_explanation", action="note",
                                              detail=f"benign explanation(s) {alts} outweighed by indicators {contra}"))
                else:
                    issues.append(ReviewIssue(finding_id=f.finding_id, type="alternative_explanation", action="downgrade",
                                              detail=f"plausible benign explanation(s): {alts}"))
                    n += len(alts)
        if n:
            steps[f.finding_id] = n

    for f in ledger:
        n = steps.get(f.finding_id, 0)
        if n and SEVERITY_ORDER[f.severity] > 0:
            new = _DOWN[max(0, SEVERITY_ORDER[f.severity] - n)]
            f.notes.append(f"severity downgraded {f.severity}->{new} by reviewer")
            f.severity = new  # type: ignore[assignment]

    # Failed specialists: the latest run of each agent decides.
    latest: dict[str, dict] = {}
    for r in state.get("agent_runs", []):
        latest[r["agent"]] = r
    followups: list[str] = []
    for agent, r in latest.items():
        if r["status"] == "error":
            issues.append(ReviewIssue(type="agent_failure", action="rerun", rerun_agent=agent,
                                      detail=f"{agent} failed: {r.get('error')}"))
            followups.append(agent)

    it, mx = state.get("iteration", 1), state.get("max_iterations", 2)
    exhausted = bool(followups) and it >= mx
    has_high = any(SEVERITY_ORDER[f.severity] >= SEVERITY_ORDER["high"] and f.status != "rejected" for f in ledger)
    rv = Review(issues=issues, followups=followups, approved=not followups)
    return {"review": rv.model_dump(mode="json"), "followups": followups, "ledger": [f.model_dump(mode="json") for f in ledger],
            "needs_human": has_high or exhausted}
