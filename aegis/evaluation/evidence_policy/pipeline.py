"""End-to-end evidence-policy pipeline (condition D0): log file -> PROV-1.4 -> CTX-1.5 -> DL-2.0 -> AGG-2.4 -> COMP-1.5 -> TRIAGE-2.4.

This module only COMPOSES the six implemented policies in the frozen processing order (design §5, revision 4.8). It adds no decision
logic: every verdict, compromise level and triage priority is the policy module's own output, copied unchanged, and the full
per-policy results are kept in `PipelineResult` so the final answer can be traced back to records, indicators, paths and clauses.

Nothing here executes content, opens a network connection or calls a model. Malformed input lines are COUNTED and reported
(`load_errors`), never silently dropped. Labels come from DL-2.0 unless the caller supplies model proposals (conditions C1-C4).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Optional, Sequence

from pydantic import BaseModel, Field

from aegis.evaluation.evidence_policy import agg as _agg, comp as _comp, ctx as _ctx, dl as _dl, prov as _prov, triage as _triage
from aegis.evaluation.evidence_policy.agg import AggResult, GroupProposal, analyze_aggregation
from aegis.evaluation.evidence_policy.comp import CompResult, analyze_compromise
from aegis.evaluation.evidence_policy.ctx import AdmissibleSignature, ContextResult, analyze_context
from aegis.evaluation.evidence_policy.dl import DLResult, LabelGroup, analyze_labels
from aegis.evaluation.evidence_policy.prov import ProvenanceResult, analyze_provenance
from aegis.evaluation.evidence_policy.triage import TriageResult, analyze_triage
from aegis.security.log_parser import read_records
from aegis.security.normalization import normalize
from aegis.security.schemas import NormalizedEvent

POLICY_VERSIONS = {"PROV": _prov.POLICY_ID, "CTX": _ctx.POLICY_ID, "DL": _dl.POLICY_ID, "AGG": _agg.POLICY_ID,
                   "COMP": _comp.POLICY_ID, "TRIAGE": _triage.POLICY_ID}


class LoadError(BaseModel):
    line_no: int
    message: str


class PipelineResult(BaseModel):
    policy_versions: dict[str, str] = Field(default_factory=lambda: dict(POLICY_VERSIONS))
    n_events: int
    load_errors: list[LoadError] = Field(default_factory=list)
    label_source: str                                            # "DL-2.0" or "supplied proposals"
    prov: ProvenanceResult
    ctx: ContextResult
    dl: Optional[DLResult] = None
    proposals: list[GroupProposal] = Field(default_factory=list)
    agg: AggResult
    comp: CompResult
    triage: TriageResult

    @property
    def verdict(self) -> str:
        return self.agg.verdict

    @property
    def compromise(self) -> str:
        return self.comp.compromise

    @property
    def priority(self) -> str:
        return self.triage.level

    def summary(self) -> dict:
        """The final investigation output: the three decisions, the rules that produced them, and the evidence they rest on."""
        a = self.agg
        return {
            "verdict": a.verdict, "verdict_rule": a.verdict_rule,
            "compromise": self.comp.compromise, "compromise_rule": self.comp.compromise_rule,
            "triage_priority": self.triage.level, "triage_tier": self.triage.tier, "triage_rule": self.triage.rule,
            "label_source": self.label_source,
            "labels": {p.group_id: p.labels for p in self.proposals},
            "indicators": [{"id": i.indicator_id, "kind": i.kind, "tier": i.tier, "explained": i.explained,
                            "records": sorted(i.record_uids)} for i in a.indicators],
            "red_flags": [{"id": r.rf_id, "rf": r.rf, "covered": r.covered, "records": sorted(r.record_uids)} for r in a.red_flags],
            "m_paths": [{"id": p.path_id, "rule": p.rule, "constituents": p.constituents} for p in a.m.paths],
            "visibility_limitations": sorted({v.kind for v in a.visibility_limitations}),
            "load_errors": len(self.load_errors), "events": self.n_events,
            "policy_versions": self.policy_versions,
        }

    def summary_json(self) -> str:
        return json.dumps(self.summary(), indent=2, sort_keys=True, ensure_ascii=False)

    def fingerprint(self) -> str:
        """SHA-256 of the canonical summary: equal input -> equal fingerprint (reproducibility check)."""
        return hashlib.sha256(json.dumps(self.summary(), sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def load_events(path: str | Path, dataset: Optional[str] = None) -> tuple[list[NormalizedEvent], list[LoadError]]:
    """Parse and normalise a JSON / JSONL / CSV / EVTX file of raw log records, or a JSON / JSONL file of already-normalised
    `NormalizedEvent` records (recognised by `event_uid` + `record_ref`; this is how context records such as change records,
    threat-intelligence matches and telemetry inventories are supplied). Per-record failures are returned, not raised."""
    p = Path(path)
    ds = dataset or p.stem
    events: list[NormalizedEvent] = []
    errors: list[LoadError] = []
    for line_no, rec, err in read_records(p):
        if err or rec is None:
            errors.append(LoadError(line_no=line_no, message=err or "empty record"))
            continue
        try:
            if "event_uid" in rec and "record_ref" in rec:        # an already-normalised record (AEGIS NormalizedEvent): validated strictly
                events.append(NormalizedEvent.model_validate(rec))
            else:
                events.append(normalize(rec, ds, line_no, f"{p.name}#{line_no}"))
        except Exception as e:                                   # a bad record must not abort the investigation
            errors.append(LoadError(line_no=line_no, message=f"normalisation failed: {type(e).__name__}: {e}"))
    return events, errors


def run_pipeline(events: Sequence[NormalizedEvent], *, groups: Optional[Sequence[LabelGroup]] = None,
                 proposals: Optional[Sequence[GroupProposal]] = None,
                 signatures: Optional[dict[str, AdmissibleSignature]] = None,
                 signature: Optional[AdmissibleSignature] = None,
                 load_errors: Sequence[LoadError] = ()) -> PipelineResult:
    """Run the six policies in the frozen order. With `proposals` (model labels, C1-C4) DL-2.0 is not consulted; otherwise
    DL-2.0 labels `groups` (default: one group per PROV behaviour instance)."""
    events = list(events)
    res = analyze_provenance(events)
    c = analyze_context(res, signature)
    if proposals is None:
        d = analyze_labels(res, groups, signatures)
        props, source = d.proposals, _dl.POLICY_ID
    else:
        if groups is not None or signatures:
            raise ValueError("`proposals` replaces DL-2.0: do not also pass `groups` or `signatures`")
        d, props, source = None, list(proposals), "supplied proposals"
    a = analyze_aggregation(res, c, props)
    comp = analyze_compromise(res, c, a)
    tri = analyze_triage(a, comp)
    return PipelineResult(n_events=len(events), load_errors=list(load_errors), label_source=source, prov=res, ctx=c, dl=d,
                          proposals=list(props), agg=a, comp=comp, triage=tri)


def investigate_file(path: str | Path, dataset: Optional[str] = None) -> PipelineResult:
    events, errors = load_events(path, dataset)
    return run_pipeline(events, load_errors=errors)
