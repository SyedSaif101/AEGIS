"""TRIAGE-2.4 (§5.9): triage priority from the AGG-2.4 and COMP-1.5 results. Deterministic Python; no LLM, no network, no file I/O.

Specification: `docs/experiment_design_qwen_roles.md` §5.9 (frozen revision 4.7; the section is byte-identical to revisions 4.5 and
4.6). `FROZEN_SPEC_SHA256` is the manifest hash of that section.

    analyze_triage(agg: AggResult, comp: CompResult) -> TriageResult

TRIAGE reads two authoritative results and nothing else (never PROV or CTX). It never recomputes provenance, context, independence,
a verdict or a compromise level, never mutates its inputs and never changes the verdict (§5 preamble: "the verdict never reads
triage"). Missing evidence is never treated as benign; a limitation is never converted into a positive security finding.

First match, highest tier wins (T1 critical > T2 high > T3 medium > T4 low). Every clause that holds is recorded in
`matched_clauses` (overlapping and redundant ones included) without changing the first-match result.

Owner-approved interpretations (2026-12-21; not reopened here):
  AMB-1  attempted-only P1: V1 + COMP `attempted` + >= 1 M path + every M path made only of P1 / P1-spray constituents. Applies to
         the V1 -> T2 clause ONLY; the other T2 clauses (uncovered RF root, ...) still apply.
  AMB-2  the visibility-limitation route is evaluated at investigation scope (one AggResult); no per-indicator attribution.
  AMB-3  only the four categories named by §5.9 trigger it (telemetry gap; truncated / not fully decodable command; reference data
         not current; context defect). `unevaluable_support_rule`, `reference_data_unavailable`, `destination_unclassified`,
         `independence_unresolved` and every COMP limitation are informational.
  AMB-4  `reference_data_not_covering` is NOT stale reference data by itself (it also covers publisher / process / destination
         mismatch). It counts only when the limitation carries the explicit verified-freshness marker
         `STALE_REFERENCE_MARKER` (CTX's sub-label for a version_current mismatch). AGG-2.4 does not currently propagate that
         marker, so with AGG's own output this route is inert (see docs/policy_implementation_notes.md §12, FD-T1).
  AMB-5  P2 <-> download: `indicator.process_keys` contains EXACTLY the download's `process_key`; no inferred association; the P2 is
         unexplained and anchored; the download has `execution_observed`.
  AMB-6  the explicit `known_malicious_content` and RF7 clauses are kept as separate clauses; they never change a result that an
         equivalent higher-priority condition already fixes (tested).
  AMB-7  a pattern-anchor U (`subsumed_by`) is kept as diagnostic evidence and never lowers its parent pattern's priority (the
         result is the HIGHEST holding tier, so nothing can lower it); an unexplained anchor still counts as a U (fail-safe: it can
         only raise).
  AMB-8  an upstream inconsistency is recorded as an anomaly; it never changes the level, the verdict or the compromise.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field

from aegis.evaluation.evidence_policy.agg import AggResult, Indicator
from aegis.evaluation.evidence_policy.comp import CompResult

POLICY_ID = "TRIAGE-2.4"
FROZEN_SPEC_SHA256 = "b1adf24981134bf0f756b2ab34bd40f49e48f2d5e376423e09c01ae6a711c826"      # revision 4.7 §5.9

Level = Literal["critical", "high", "medium", "low"]
Tier = Literal["T1", "T2", "T3", "T4"]
LEVEL_OF = {"T1": "critical", "T2": "high", "T3": "medium", "T4": "low"}
TIER_RANK = {"T1": 4, "T2": 3, "T3": 2, "T4": 1}

# §5.9: the unexplained "U or medium TI match" indicators (S, patterns and SP have their own clauses).
U_OR_MEDIUM_TI_KINDS = frozenset({"U", "U-bruteforce", "TI-U", "TI-unverified"})
ATTEMPTED_P1_KINDS = frozenset({"P1", "P1-spray"})
# The four visibility limitations named by §5.9 -> the AGG limitation kinds that carry them (AMB-3). `reference_data_not_covering`
# is special: it needs the verified-freshness marker (AMB-4).
VISIBILITY_KINDS = {"telemetry_gap": "telemetry_gap", "not_fully_decodable_command": "not_fully_decodable_command",
                    "context_defect": "context_defect", "reference_data_not_current": "reference_data_not_covering"}
NOT_VISIBILITY_KINDS = frozenset({"unevaluable_support_rule", "reference_data_unavailable", "destination_unclassified",
                                  "independence_unresolved"})
STALE_REFERENCE_MARKER = "reference_data_not_current_for_observed_version"      # CTX VendorListAssessment.visibility_limitation

CLAUSES: tuple[tuple[str, str, Optional[str]], ...] = (                          # (clause id, tier, ambiguity id), frozen order
    ("T1.unexplained_S", "T1", None),
    ("T1.unexplained_P1S_or_P4", "T1", None),
    ("T1.compromise_probable_or_confirmed", "T1", None),
    ("T1.unexplained_P2_execution_observed", "T1", "AMB-5"),
    ("T1.known_malicious_content", "T1", "AMB-6"),
    ("T1.uncovered_rf_roots_ge_3", "T1", None),
    ("T2.V2", "T2", None),
    ("T2.V1_not_attempted_only_P1", "T2", "AMB-1"),
    ("T2.unexplained_SP", "T2", None),
    ("T2.uncovered_rf_root", "T2", None),
    ("T2.RF7", "T2", "AMB-6"),
    ("T2.unexplained_U_or_medium_TI_with_visibility_limitation", "T2", "AMB-2"),
    ("T3.attempted_only_P1", "T3", "AMB-1"),
    ("T3.unexplained_U_or_medium_TI", "T3", "AMB-7"),
    ("T4.otherwise", "T4", None),
)


# ============================================================================================ output models
class TriageClause(BaseModel):
    clause_id: str
    tier: Tier
    holds: bool
    evidence: list[str] = Field(default_factory=list)       # indicator ids / red-flag ids / roots / path ids / download keys
    ambiguity: Optional[str] = None                         # AMB-n, where an owner-approved interpretation applies


class TriageAnomaly(BaseModel):
    """AMB-8: an upstream inconsistency. Recorded only; it never changes the level, the verdict or the compromise."""
    code: str
    detail: str
    evidence: list[str] = Field(default_factory=list)


class P2Download(BaseModel):
    """AMB-5: one unexplained, anchored P2 and what COMP says about the download whose process_key it contains exactly."""
    indicator_id: str
    process_key: str
    execution_observed: bool


class TriageFacts(BaseModel):
    unexplained_S: list[str] = Field(default_factory=list)
    unexplained_P1S_P4: list[str] = Field(default_factory=list)
    unexplained_SP: list[str] = Field(default_factory=list)
    unexplained_U_or_medium_TI: list[str] = Field(default_factory=list)
    subsumed_anchors: dict[str, str] = Field(default_factory=dict)         # AMB-7 diagnostic: anchor indicator id -> parent id
    known_malicious_content: list[str] = Field(default_factory=list)
    uncovered_rf_roots: list[str] = Field(default_factory=list)            # D-16 counting unit (distinct roots, never flags)
    uncovered_rf_count: int = 0                                            # individual uncovered flags (diagnostic, never a threshold)
    rf7: list[str] = Field(default_factory=list)
    m_path_ids: list[str] = Field(default_factory=list)
    attempted_only_p1: bool = False
    p2_downloads: list[P2Download] = Field(default_factory=list)
    visibility_limitations_triggering: list[str] = Field(default_factory=list)       # the four §5.9 categories present (AMB-2)
    visibility_limitations_informational: list[str] = Field(default_factory=list)    # AGG kinds that do not trigger (AMB-3 / AMB-4)
    comp_limitations_informational: list[str] = Field(default_factory=list)          # COMP kinds: informational (AMB-3)
    stale_reference_data_verified: bool = False


class TriageResult(BaseModel):
    policy: str = POLICY_ID
    level: Level
    tier: Tier
    rule: str                                                # the first holding clause in frozen order
    matched_clauses: list[TriageClause] = Field(default_factory=list)   # EVERY clause, in frozen order, with `holds`
    facts: TriageFacts
    anomalies: list[TriageAnomaly] = Field(default_factory=list)
    verdict: str                                             # AGG's verdict, copied unchanged
    verdict_rule: str
    compromise: str                                          # COMP's compromise level, copied unchanged

    def clause(self, clause_id: str) -> TriageClause:
        return next(c for c in self.matched_clauses if c.clause_id == clause_id)

    def holding(self) -> list[str]:
        return [c.clause_id for c in self.matched_clauses if c.holds]


# ============================================================================================ helpers
def _unexplained(agg: AggResult) -> list[Indicator]:
    return [i for i in agg.indicators if not i.explained]


def _attempted_only_p1(agg: AggResult, comp: CompResult) -> bool:
    """AMB-1 (the legacy m.rule / m.constituents are never used)."""
    paths = agg.m.paths
    return (agg.verdict_rule == "V1" and comp.compromise == "attempted" and len(paths) >= 1
            and all(p.constituent_kinds and set(p.constituent_kinds) <= ATTEMPTED_P1_KINDS for p in paths))


def _p2_downloads(agg: AggResult, comp: CompResult) -> list[P2Download]:
    """AMB-5: exact `process_key` membership only; an unanchored or explained P2 never qualifies."""
    out: list[P2Download] = []
    for i in agg.indicators:
        if i.kind != "P2" or i.explained or not i.anchored:
            continue
        for d in comp.downloads:
            if d.process_key in i.process_keys:
                st = d.states.get("execution_observed")
                out.append(P2Download(indicator_id=i.indicator_id, process_key=d.process_key,
                                      execution_observed=bool(st is not None and st.established)))
    return sorted(out, key=lambda x: (x.indicator_id, x.process_key))


def _visibility(agg: AggResult) -> tuple[list[str], list[str], bool]:
    """AMB-2 / AMB-3 / AMB-4: (triggering categories present, informational AGG kinds present, stale reference data verified)."""
    trig: set[str] = set()
    info: set[str] = set()
    stale = False
    for lim in agg.visibility_limitations:
        k = lim.kind
        if k == "telemetry_gap":
            trig.add("telemetry_gap")
        elif k == "not_fully_decodable_command":
            trig.add("not_fully_decodable_command")
        elif k == "context_defect":
            trig.add("context_defect")
        elif k == "reference_data_not_covering":
            if STALE_REFERENCE_MARKER in (lim.detail or ""):
                trig.add("reference_data_not_current")
                stale = True
            else:
                info.add(k)                                     # generic NOT_COVERING: freshness not established
        else:
            info.add(k)                                         # the four AMB-3 kinds and anything unknown: informational
    return sorted(trig), sorted(info), stale


def _anomalies(agg: AggResult, comp: CompResult, facts: TriageFacts) -> list[TriageAnomaly]:
    out: list[TriageAnomaly] = []
    ids = [i.indicator_id for i in agg.indicators]
    if len(ids) != len(set(ids)):
        out.append(TriageAnomaly(code="duplicate_indicator_id", detail="AGG indicator ids are not unique",
                                 evidence=sorted({x for x in ids if ids.count(x) > 1})))
    if (comp.verdict, comp.verdict_rule) != (agg.verdict, agg.verdict_rule):
        out.append(TriageAnomaly(code="comp_verdict_differs_from_agg",
                                 detail=f"COMP carries {comp.verdict}/{comp.verdict_rule}, AGG {agg.verdict}/{agg.verdict_rule}"))
    v, c = agg.verdict_rule, comp.compromise
    expected = {"V3": {"none_observed"}, "V2": {"undetermined"}, "V4": {"undetermined"},
                "V1": {"undetermined", "attempted", "probable", "confirmed"}}.get(v)
    if expected is not None and c not in expected:
        out.append(TriageAnomaly(code="compromise_inconsistent_with_verdict", detail=f"verdict rule {v} with compromise {c}"))
    if v in ("V1", "V2") and not agg.m.paths:
        out.append(TriageAnomaly(code="m_verdict_without_m_path", detail=f"verdict rule {v} but no authoritative M path"))
    if v in ("V3", "V4") and agg.m.paths:
        out.append(TriageAnomaly(code="m_path_without_m_verdict", detail=f"verdict rule {v} but M paths exist",
                                 evidence=sorted(p.path_id for p in agg.m.paths)))
    if v == "V3":
        extra = sorted(set(facts.unexplained_S + facts.unexplained_P1S_P4 + facts.unexplained_SP + facts.unexplained_U_or_medium_TI
                           + facts.known_malicious_content + facts.uncovered_rf_roots))
        if extra:
            out.append(TriageAnomaly(code="benign_with_unexplained_evidence",
                                     detail="V3 requires no unexplained indicator and no uncovered red flag", evidence=extra))
    if v == "V2" and not agg.m.case3_linked:
        out.append(TriageAnomaly(code="conflicting_without_case3_link", detail="V2 requires M on case-3 activity linked to an AU"))
    by_id = {i.indicator_id: i for i in agg.indicators}
    for aid, pid in sorted(facts.subsumed_anchors.items()):
        parent = by_id.get(pid)
        if parent is None:
            out.append(TriageAnomaly(code="subsumed_anchor_parent_missing", detail=f"{aid} is subsumed by {pid}, which is absent",
                                     evidence=[aid, pid]))
        elif parent.explained and not by_id[aid].explained:
            out.append(TriageAnomaly(code="subsumed_anchor_unexplained_under_explained_parent",
                                     detail=f"{aid} unexplained while its parent {pid} is explained", evidence=[aid, pid]))
    for i in agg.indicators:
        if i.known_malicious_content and i.explained:
            out.append(TriageAnomaly(code="known_malicious_content_explained",
                                     detail="S2 on a tied hash of transferred content is never explained", evidence=[i.indicator_id]))
    for r in agg.red_flags:
        if r.rf == "RF7" and r.covered:
            out.append(TriageAnomaly(code="rf7_covered", detail="RF7 has no coverage condition (§5.5)", evidence=[r.rf_id]))
    return out


# ============================================================================================ entry point
def analyze_triage(agg: AggResult, comp: CompResult) -> TriageResult:
    """§5.9. Reads `agg` and `comp` only; returns a NEW result; mutates nothing."""
    if not isinstance(agg, AggResult) or not isinstance(comp, CompResult):
        raise TypeError("analyze_triage needs an AggResult and a CompResult")
    unexp = _unexplained(agg)
    facts = TriageFacts(
        unexplained_S=sorted(i.indicator_id for i in unexp if i.tier == "S"),
        unexplained_P1S_P4=sorted(i.indicator_id for i in unexp if i.kind in ("P1S", "P4")),
        unexplained_SP=sorted(i.indicator_id for i in unexp if i.tier == "SP"),
        unexplained_U_or_medium_TI=sorted(i.indicator_id for i in unexp if i.kind in U_OR_MEDIUM_TI_KINDS),
        subsumed_anchors=dict(sorted((i.indicator_id, i.subsumed_by) for i in agg.indicators if i.subsumed_by)),
        known_malicious_content=sorted(i.indicator_id for i in agg.indicators if i.known_malicious_content),
        uncovered_rf_roots=list(agg.uncovered_rf_roots()),
        uncovered_rf_count=len(agg.uncovered_rf()),
        rf7=sorted(r.rf_id for r in agg.red_flags if r.rf == "RF7"),
        m_path_ids=sorted(p.path_id for p in agg.m.paths),
        attempted_only_p1=_attempted_only_p1(agg, comp),
        p2_downloads=_p2_downloads(agg, comp),
        comp_limitations_informational=sorted({lim.kind for lim in comp.limitations}))
    (facts.visibility_limitations_triggering, facts.visibility_limitations_informational,
     facts.stale_reference_data_verified) = _visibility(agg)

    p2_exec = [f"{p.indicator_id}@{p.process_key}" for p in facts.p2_downloads if p.execution_observed]
    holds: dict[str, tuple[bool, list[str]]] = {
        "T1.unexplained_S": (bool(facts.unexplained_S), facts.unexplained_S),
        "T1.unexplained_P1S_or_P4": (bool(facts.unexplained_P1S_P4), facts.unexplained_P1S_P4),
        "T1.compromise_probable_or_confirmed": (comp.compromise in ("probable", "confirmed"), [comp.compromise]),
        "T1.unexplained_P2_execution_observed": (bool(p2_exec), p2_exec),
        "T1.known_malicious_content": (bool(facts.known_malicious_content), facts.known_malicious_content),
        "T1.uncovered_rf_roots_ge_3": (len(facts.uncovered_rf_roots) >= 3, facts.uncovered_rf_roots),
        "T2.V2": (agg.verdict_rule == "V2", [agg.verdict_rule]),
        "T2.V1_not_attempted_only_P1": (agg.verdict_rule == "V1" and not facts.attempted_only_p1, facts.m_path_ids),
        "T2.unexplained_SP": (bool(facts.unexplained_SP), facts.unexplained_SP),
        "T2.uncovered_rf_root": (len(facts.uncovered_rf_roots) >= 1, facts.uncovered_rf_roots),
        "T2.RF7": (bool(facts.rf7), facts.rf7),
        "T2.unexplained_U_or_medium_TI_with_visibility_limitation":
            (bool(facts.unexplained_U_or_medium_TI) and bool(facts.visibility_limitations_triggering),
             facts.unexplained_U_or_medium_TI + facts.visibility_limitations_triggering),
        "T3.attempted_only_P1": (facts.attempted_only_p1, facts.m_path_ids),
        "T3.unexplained_U_or_medium_TI": (bool(facts.unexplained_U_or_medium_TI), facts.unexplained_U_or_medium_TI),
    }
    holds["T4.otherwise"] = (not any(h for h, _e in holds.values()), [])
    clauses = [TriageClause(clause_id=cid, tier=tier, holds=holds[cid][0], evidence=list(holds[cid][1]), ambiguity=amb)
               for cid, tier, amb in CLAUSES]
    first = next(c for c in clauses if c.holds)                 # frozen order; T4 holds when nothing else does
    return TriageResult(level=LEVEL_OF[first.tier], tier=first.tier, rule=first.clause_id, matched_clauses=clauses, facts=facts,
                        anomalies=sorted(_anomalies(agg, comp, facts), key=lambda a: (a.code, a.detail, a.evidence)), verdict=agg.verdict, verdict_rule=agg.verdict_rule,
                        compromise=comp.compromise)
