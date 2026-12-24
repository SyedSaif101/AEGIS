"""Executable tests for TRIAGE-2.4 (frozen spec: docs/experiment_design_qwen_roles.md §5.9, active revision 4.8; §5.9 is
byte-identical to revisions 4.5 - 4.7).

Expected values come from the ACTIVE frozen document, parsed by the AGG test module (`TABLE`, `MATRIX`, `DOC`), and from drafts v8's
gold. AGG / COMP scenario builders are reused read-only (`A.ROWS`, `C.COMP_ROWS`, `A._draft`; the draft events and context records are
identical in v7 and v8 - only D4's gold triage differs - so the AGG builder's v7 events are used and the gold is read from v8);
nothing upstream is modified. Synthetic AggResult / CompResult objects (clause-level and adversarial tests) are built from the
upstream pydantic models.

FD-T1 (resolved by revision 4.8): under the owner-approved AMB-4 a generic `reference_data_not_covering` limitation is not "reference
data not current", and AGG-2.4's output carries no verified-freshness fact (CTX holds a version-mismatch sub-label internally, but it
rests on the unverified Sysmon field FileVersion, blocker B-1, and TRIAGE receives only AggResult and CompResult). Row 8c, matrix
(TI-U3, T:8c) / (TI-U3, D4) and draft D4 therefore resolve to T3 `medium`; revision 4.8 states exactly that. `test_row_8c_and_d4_*`
pins the behaviour and shows that a limitation carrying an explicit verified-staleness marker would still reach T2.
"""
from __future__ import annotations

import ast
import hashlib
import inspect
import json
import os
import random
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

import tests.unit.test_agg_policy as A
import tests.unit.test_comp_policy as C
from aegis.evaluation.evidence_policy import triage as T
from aegis.evaluation.evidence_policy.agg import (AggResult, Indicator, MAssessment, MPath, PairDecision, RedFlag,
                                                   VisibilityLimitation)
from aegis.evaluation.evidence_policy.comp import (CompLimitation, CompResult, DownloadActivity, StateFact, STATES,
                                                    analyze_compromise)
from aegis.evaluation.evidence_policy.triage import STALE_REFERENCE_MARKER, TriageResult, analyze_triage

ROOT = A.ROOT
UTC = timezone.utc
LEVELS = {"T1": "critical", "T2": "high", "T3": "medium", "T4": "low"}
DRAFTS_V7 = json.loads((ROOT / "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v7.json").read_text(encoding="utf-8"))
DRAFTS_V8 = json.loads((ROOT / "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v8.json").read_text(encoding="utf-8"))

_CACHE: dict = {}


def _row(row):
    if row not in _CACHE:
        res, c, a, r = C.run(C.COMP_ROWS[row]())
        _CACHE[row] = (a, r)
    return _CACHE[row]


def _draft(i):
    if ("d", i) not in _CACHE:
        s, res, c, a = A._draft(i)
        s = dict(s, gold=DRAFTS_V8["scenarios"][i]["gold"])               # the gold of the ACTIVE dataset (v8); events are equal
        _CACHE[("d", i)] = (s, a, analyze_compromise(res, c, a))
    return _CACHE[("d", i)]


# ============================================================================================ synthetic builders
def ind(iid, kind="U", tier=None, explained=False, **kw):
    tier = tier or {"S1": "S", "S2": "S", "P1": "M_pattern", "P1-spray": "M_pattern", "P1S": "M_pattern", "P4": "M_pattern",
                    "P2": "SP", "P3": "SP", "TI-unverified": "non_contributing"}.get(kind, "U")
    return Indicator(indicator_id=iid, kind=kind, tier=tier, evidence_provenance="external" if kind.startswith(("TI", "S2")) else "local",
                     root=f"PI:{iid}", roots=[f"PI:{iid}"], observables=[f"obs:{iid}"], record_uids=[f"r:{iid}"], explained=explained,
                     **kw)


def rf(rid, kind="RF1", root=None, covered=False):
    return RedFlag(rf_id=rid, rf=kind, root=root or f"PI:{rid}", observable=f"o:{rid}", record_uids=[f"r:{rid}"], covered=covered)


def path(pid, *kinds, rule=None):
    ids = [f"{pid}:{k}" for k in kinds]
    rule = rule or ("two_independent_contributing" if len(kinds) == 2 else "unexplained_M_pattern")
    dec = (PairDecision(a=ids[0], b=ids[1], status="independent", independent=True, rule="I-1", reason="synthetic")
           if len(kinds) == 2 else None)
    return MPath(path_id=pid, rule=rule, evaluation_pass="V1", constituents=ids, constituent_kinds=list(kinds),
                 constituent_roots={i: [f"PI:{i}"] for i in ids}, roots=[f"PI:{i}" for i in ids], independence=dec)


def lim(kind, detail=""):
    return VisibilityLimitation(kind=kind, record_uids=[f"l:{kind}"], detail=detail)


def agg(inds=(), rfs=(), paths=(), lims=(), rule="V4", **kw):
    verdict = {"V1": "malicious", "V2": "conflicting", "V3": "benign", "V4": "insufficient_evidence"}[rule]
    m = MAssessment(established=bool(paths), paths=list(paths), case3_linked=(rule == "V2"))
    return AggResult(indicators=list(inds), red_flags=list(rfs), m=m, visibility_limitations=list(lims), verdict=verdict,
                     verdict_rule=rule, **kw)


def dl(key, executed=False, host="h"):
    states = {s: StateFact(established=(s == "execution_observed" and executed)) for s in STATES}
    return DownloadActivity(process_key=key, root=f"PI:{key}", host=host, start=datetime(2026, 3, 16, tzinfo=UTC),
                            command_record_uids=["c"], states=states)


def comp_of(a, compromise=None, downloads=(), limitations=()):
    c = compromise or {"V3": "none_observed", "V2": "undetermined", "V4": "undetermined"}.get(a.verdict_rule, "undetermined")
    return CompResult(verdict=a.verdict, verdict_rule=a.verdict_rule, compromise=c, compromise_rule="synthetic",
                      downloads=list(downloads), limitations=list(limitations))


def tri(a, **kw):
    return analyze_triage(a, comp_of(a, **kw))


def holds(r, cid):
    return r.clause(cid).holds


# ============================================================================================ spec binding
def test_spec_binding_to_the_active_manifest_and_unchanged_section():
    m = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_8.json").read_text(encoding="utf-8"))
    m47 = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_7.json").read_text(encoding="utf-8"))
    m46 = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_6.json").read_text(encoding="utf-8"))
    m45 = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_5.json").read_text(encoding="utf-8"))
    spec = m["policy_specifications"]["TRIAGE-2.4"]
    assert m["revision"] == "4.8" and spec["sections"] == ["### 5.9"]
    assert T.FROZEN_SPEC_SHA256 == spec["spec_sha256"] and T.POLICY_ID == "TRIAGE-2.4"
    assert spec == m47["policy_specifications"]["TRIAGE-2.4"] == m46["policy_specifications"]["TRIAGE-2.4"] \
        == m45["policy_specifications"]["TRIAGE-2.4"]


@pytest.mark.parametrize("archive", ["docs/archive/experiment_design_qwen_roles_rev4_7.md",
                                     "docs/archive/experiment_design_qwen_roles_rev4_6.md"])
def test_the_frozen_section_text_is_byte_identical_in_the_earlier_revisions(archive):
    old = (ROOT / archive).read_text(encoding="utf-8")
    cut = lambda d: d[d.index("### 5.9 "):d.index("### 5.10 ")]          # noqa: E731
    assert cut(old) == cut(A.DOC)


def test_the_four_levels_and_their_frozen_order():
    assert [c[0] for c in T.CLAUSES if c[1] == "T1"] == [
        "T1.unexplained_S", "T1.unexplained_P1S_or_P4", "T1.compromise_probable_or_confirmed",
        "T1.unexplained_P2_execution_observed", "T1.known_malicious_content", "T1.uncovered_rf_roots_ge_3"]
    assert [c[1] for c in T.CLAUSES] == ["T1"] * 6 + ["T2"] * 6 + ["T3"] * 2 + ["T4"]
    assert T.LEVEL_OF == LEVELS


# ============================================================================================ frozen rows, matrix and drafts
@pytest.mark.parametrize("row", sorted(A.TABLE))
def test_every_decision_table_row_gives_its_frozen_triage(row):
    a, r = _row(row)
    t = analyze_triage(a, r)
    assert (t.verdict, t.compromise) == A.TABLE[row][:2]                          # echoed unchanged, equal to the frozen row
    assert t.level == A.TABLE[row][2], (row, t.rule, t.holding())
    assert LEVELS[t.tier] == t.level and t.rule == t.holding()[0]


@pytest.mark.parametrize("row", sorted(A.TABLE))
def test_no_decision_table_row_records_an_anomaly(row):
    a, r = _row(row)
    assert analyze_triage(a, r).anomalies == []


@pytest.mark.parametrize("rule,statement,case,verdict,compromise,triage", A.MATRIX)
def test_every_consistency_matrix_row_gives_its_frozen_triage(rule, statement, case, verdict, compromise, triage):
    if case.startswith("T:"):
        assert A.TABLE[case[2:]] == (verdict, compromise, triage)
        a, r = _row(case[2:])
    else:
        s, a, r = _draft(int(case[1:]) - 1)
        assert (s["gold"]["verdict"], s["gold"]["compromise_assessment"], s["gold"]["triage_priority"]) == (verdict, compromise, triage)
    t = analyze_triage(a, r)
    assert (t.verdict, t.compromise, t.level) == (verdict, compromise, triage), (rule, case, t.rule)


@pytest.mark.parametrize("i", range(5))
def test_drafts_reproduce_their_gold_triage(i):
    s, a, r = _draft(i)
    t = analyze_triage(a, r)
    assert t.level == s["gold"]["triage_priority"] and t.verdict == s["gold"]["verdict"] and t.compromise == s["gold"]["compromise_assessment"]
    assert t.anomalies == []


def test_every_frozen_row_matrix_row_and_draft_is_covered():
    assert len(A.TABLE) == 61 and len(A.MATRIX) == 72 and len(A.DRAFTS["scenarios"]) == 5


def test_drafts_v8_differ_from_v7_only_in_the_gold_and_narrative_of_d4():
    """Revision 4.8 / D-1: every scenario but D4 is identical, D4's events are identical, its gold triage changed high -> medium."""
    assert DRAFTS_V8["taxonomy"] == DRAFTS_V7["taxonomy"]
    for i, (o, n) in enumerate(zip(DRAFTS_V7["scenarios"], DRAFTS_V8["scenarios"])):
        if i != 3:
            assert o == n, f"D{i + 1}"
            continue
        assert o["draft_id"] == n["draft_id"] and o["events"] == n["events"]
        assert {k for k in set(o) | set(n) if o.get(k) != n.get(k)} == {"gold", "triage_path", "what_would_change", "changes_from_v7",
                                                                        "content_sha256"}
        assert (o["gold"]["triage_priority"], n["gold"]["triage_priority"]) == ("high", "medium")
        assert {k: v for k, v in o["gold"].items() if k != "triage_priority"} == {k: v for k, v in n["gold"].items() if k != "triage_priority"}
        assert "T3 medium" in n["triage_path"] and "T2 high" not in n["triage_path"]


def test_row_8c_and_d4_resolve_to_t3_under_amb4_and_the_marker_route_still_reaches_t2():
    """AMB-4 / FD-T1 (revision 4.8): with AGG's own output the reference-data route does not fire (T3 medium, equal to the frozen
    expectation); a limitation that carries an explicit verified-staleness marker would still reach T2 (synthetic proof)."""
    for a, r, frozen in ((*_row("8c"), A.TABLE["8c"][2]), (*_draft(3)[1:], DRAFTS_V8["scenarios"][3]["gold"]["triage_priority"])):
        t = analyze_triage(a, r)
        assert (t.level, t.rule) == ("medium", "T3.unexplained_U_or_medium_TI") and frozen == "medium"
        assert [l.kind for l in a.visibility_limitations] == ["reference_data_not_covering"]
        assert t.facts.visibility_limitations_triggering == [] and t.facts.visibility_limitations_informational == ["reference_data_not_covering"]
        assert not t.facts.stale_reference_data_verified and not t.holding().count("T2.unexplained_U_or_medium_TI_with_visibility_limitation")
        marked = a.model_copy(deep=True)
        marked.visibility_limitations[0].detail += f" [{STALE_REFERENCE_MARKER}]"
        t2 = analyze_triage(marked, r)
        assert (t2.level, t2.rule) == ("high", "T2.unexplained_U_or_medium_TI_with_visibility_limitation") and t2.facts.stale_reference_data_verified


def test_every_row_and_every_draft_now_matches_its_frozen_triage():
    """The four former FD-T1 mismatches are gone: no row of the 61 and no draft of the 5 differs from its frozen triage."""
    bad = [r for r in A.TABLE if analyze_triage(*_row(r)).level != A.TABLE[r][2]]
    badd = [i for i in range(5) if analyze_triage(*_draft(i)[1:]).level != _draft(i)[0]["gold"]["triage_priority"]]
    assert bad == [] and badd == []
    assert A.TABLE["8c"][2] == "medium" and DRAFTS_V8["scenarios"][3]["gold"]["triage_priority"] == "medium"


# ============================================================================================ T1 clauses
def test_t1_unexplained_s1_and_s2_but_not_an_explained_s1():
    for kind in ("S1", "S2"):
        t = tri(agg([ind("s", kind)]))
        assert (t.level, t.rule) == ("critical", "T1.unexplained_S") and t.facts.unexplained_S == ["s"]
    t = tri(agg([ind("s", "S1", explained=True)], rule="V3"))
    assert (t.level, holds(t, "T1.unexplained_S")) == ("low", False)                  # row 1b shape


@pytest.mark.parametrize("kind", ["P1S", "P4"])
def test_t1_unexplained_p1s_and_p4(kind):
    t = tri(agg([ind("p", kind)], paths=[path("pp", kind)], rule="V1"), compromise="attempted")
    assert (t.level, t.rule) == ("critical", "T1.unexplained_P1S_or_P4")
    t = tri(agg([ind("p", kind, explained=True)], rule="V3"))
    assert not holds(t, "T1.unexplained_P1S_or_P4") and t.level == "low"


@pytest.mark.parametrize("c,level", [("probable", "critical"), ("confirmed", "critical"), ("attempted", "high"),
                                     ("undetermined", "high"), ("none_observed", "high")])
def test_t1_compromise_probable_or_confirmed(c, level):
    t = tri(agg([ind("u"), ind("v")], paths=[path("pp", "U")], rule="V1"), compromise=c)
    assert t.level == level and holds(t, "T1.compromise_probable_or_confirmed") == (c in ("probable", "confirmed"))


def test_t1_p2_with_an_exactly_matched_download_and_observed_execution():
    a = agg([ind("p2", "P2", process_keys=["adm05:7120:1"])])
    t = tri(a, downloads=[dl("adm05:7120:1", executed=True)])
    assert (t.level, t.rule) == ("critical", "T1.unexplained_P2_execution_observed")
    assert t.facts.p2_downloads[0].execution_observed and t.facts.p2_downloads[0].process_key == "adm05:7120:1"


def test_t1_p2_boundaries_exact_key_only_explained_unanchored_no_execution_no_download():
    base = dict(process_keys=["adm05:7120:1"])
    cases = {
        "executed, exact": (ind("p2", "P2", **base), [dl("adm05:7120:1", True)], "critical"),
        "download without execution": (ind("p2", "P2", **base), [dl("adm05:7120:1", False)], "high"),
        "no download at all": (ind("p2", "P2", **base), [], "high"),
        "different process key": (ind("p2", "P2", **base), [dl("adm05:7120:2", True)], "high"),
        "prefix of the key": (ind("p2", "P2", **base), [dl("adm05:7120", True)], "high"),
        "superstring of the key": (ind("p2", "P2", process_keys=["adm05:7120"]), [dl("adm05:7120:1", True)], "high"),
        "unanchored P2": (ind("p2", "P2", anchored=False, **base), [dl("adm05:7120:1", True)], "high"),
        "explained P2": (ind("p2", "P2", explained=True, **base), [dl("adm05:7120:1", True)], "low"),
        "no process keys": (ind("p2", "P2"), [dl("adm05:7120:1", True)], "high"),
        "another download executed, ours not": (ind("p2", "P2", **base), [dl("adm05:7120:1", False), dl("adm05:9:9", True)], "high"),
    }
    for name, (p2, downloads, level) in cases.items():
        a = agg([p2], rule="V3" if p2.explained else "V4")
        t = tri(a, downloads=downloads)
        assert t.level == level, (name, t.rule)
        if level == "high":
            assert t.rule == "T2.unexplained_SP", name                                  # still an unexplained SP (AMB-5)


def test_t1_p2_state_missing_or_not_established_is_not_execution():
    d = dl("k")
    d.states.pop("execution_observed")
    assert tri(agg([ind("p2", "P2", process_keys=["k"])]), downloads=[d]).level == "high"


def test_t1_known_malicious_content_and_its_redundancy_with_unexplained_s():
    a = agg([ind("s2", "S2", known_malicious_content=True)])
    t = tri(a)
    assert holds(t, "T1.known_malicious_content") and holds(t, "T1.unexplained_S") and t.rule == "T1.unexplained_S"
    only = tri(agg([ind("u", "U", known_malicious_content=True, explained=True)], rule="V3"))      # the explicit clause alone
    assert only.rule == "T1.known_malicious_content" and only.level == "critical"
    assert [x.code for x in only.anomalies if x.code == "known_malicious_content_explained"]


@pytest.mark.parametrize("n,level", [(0, "low"), (1, "high"), (2, "high"), (3, "critical"), (4, "critical")])
def test_t1_three_distinct_uncovered_rf_roots(n, level):
    t = tri(agg(rfs=[rf(f"f{i}", root=f"R{i}") for i in range(n)]))
    assert t.level == level and len(t.facts.uncovered_rf_roots) == n and holds(t, "T1.uncovered_rf_roots_ge_3") == (n >= 3)


def test_rf_counting_is_by_root_not_by_flag_and_covered_flags_do_not_count():
    four_on_one = agg(rfs=[rf(f"f{i}", kind=k, root="PI:one") for i, k in enumerate(["RF1", "RF2", "RF4", "RF5"])])
    t = tri(four_on_one)
    assert (t.level, t.facts.uncovered_rf_count, t.facts.uncovered_rf_roots) == ("high", 4, ["PI:one"])
    two_roots_many = agg(rfs=[rf(f"a{i}", root="A") for i in range(3)] + [rf(f"b{i}", root="B") for i in range(3)])
    assert tri(two_roots_many).level == "high" and tri(two_roots_many).facts.uncovered_rf_count == 6
    covered = agg(rfs=[rf("a", root="A"), rf("b", root="B"), rf("c", root="C", covered=True)])
    assert tri(covered).level == "high"
    assert tri(agg(rfs=[rf("a", root="A", covered=True)], rule="V3")).level == "low"


def test_real_rows_count_red_flags_by_root():
    a, r = _row("9a")                                                               # D5-shaped: several RFs, one root
    t = analyze_triage(a, r)
    assert t.facts.uncovered_rf_count > len(t.facts.uncovered_rf_roots) and t.level == "high"
    assert t.facts.uncovered_rf_roots == a.uncovered_rf_roots()


# ============================================================================================ T2 clauses
def test_t2_v2_and_the_s1_exception_of_row_1c():
    t = tri(agg([ind("u"), ind("v")], paths=[path("pp", "U")], rule="V2"))
    assert (t.level, t.rule) == ("high", "T2.V2")
    assert analyze_triage(*_row("7b")).rule == "T2.V2" and analyze_triage(*_row("1c")).level == "critical"


def test_t2_v1_not_t1_and_not_attempted_only_p1():
    a = agg([ind("u"), ind("v")], paths=[path("pp", "U")], rule="V1")
    for c in ("undetermined", "attempted"):
        t = tri(a, compromise=c)
        assert (t.level, t.rule) == ("high", "T2.V1_not_attempted_only_P1") and not t.facts.attempted_only_p1


def test_t2_unexplained_sp_but_not_an_explained_one():
    for kind in ("P2", "P3"):
        assert tri(agg([ind("x", kind)])).rule == "T2.unexplained_SP"
        assert tri(agg([ind("x", kind, explained=True)], rule="V3")).level == "low"


def test_t2_at_least_one_uncovered_rf_root():
    t = tri(agg(rfs=[rf("f")]))
    assert (t.level, t.rule) == ("high", "T2.uncovered_rf_root")
    assert tri(agg(rfs=[rf("f", covered=True)], rule="V3")).level == "low"


def test_t2_rf7_and_its_redundancy_with_the_uncovered_rf_root_clause():
    t = tri(agg(rfs=[rf("seven", "RF7")]))
    assert holds(t, "T2.RF7") and holds(t, "T2.uncovered_rf_root") and t.rule == "T2.uncovered_rf_root" and t.level == "high"
    alone = tri(agg(rfs=[rf("seven", "RF7", covered=True)]))                        # the explicit clause alone (no coverage notion)
    assert alone.rule == "T2.RF7" and alone.level == "high" and not holds(alone, "T2.uncovered_rf_root")
    assert [x.code for x in alone.anomalies] == ["rf7_covered"]


def _no_clause(t, drop):
    return next(c.tier for c in t.matched_clauses if c.holds and c.clause_id not in drop)


def test_explicit_clauses_never_change_a_result_an_equivalent_clause_fixes():
    """AMB-6 over every real row and draft: dropping the known-malicious-content and RF7 clauses changes no level."""
    drop = {"T1.known_malicious_content", "T2.RF7"}
    cases = [analyze_triage(*_row(r)) for r in sorted(A.TABLE)] + [analyze_triage(*_draft(i)[1:]) for i in range(5)]
    assert all(_no_clause(t, drop) == t.tier for t in cases)
    assert any(t.clause("T1.known_malicious_content").holds for t in cases)       # no frozen row carries an RF7 (synthetic tests do)


def test_t2_unexplained_u_or_medium_ti_with_each_of_the_four_visibility_limitations():
    four = {"telemetry_gap": lim("telemetry_gap"), "not_fully_decodable_command": lim("not_fully_decodable_command"),
            "context_defect": lim("context_defect"),
            "reference_data_not_current": lim("reference_data_not_covering", f"x [{STALE_REFERENCE_MARKER}]")}
    for name, l in four.items():
        for kind in ("U", "U-bruteforce", "TI-U", "TI-unverified"):
            t = tri(agg([ind("x", kind)], lims=[l]))
            assert (t.level, t.rule) == ("high", "T2.unexplained_U_or_medium_TI_with_visibility_limitation"), (name, kind)
            assert t.facts.visibility_limitations_triggering == [name]


@pytest.mark.parametrize("kind", ["unevaluable_support_rule", "reference_data_unavailable", "destination_unclassified",
                                  "independence_unresolved"])
def test_the_four_other_agg_limitations_never_trigger_the_visibility_route(kind):
    t = tri(agg([ind("x", "U")], lims=[lim(kind)]))
    assert (t.level, t.rule) == ("medium", "T3.unexplained_U_or_medium_TI")
    assert t.facts.visibility_limitations_triggering == [] and t.facts.visibility_limitations_informational == [kind]


@pytest.mark.parametrize("detail", ["", "NOT_COVERING vendor list: reference-data visibility limitation (C-5)",
                                    "publisher mismatch", "process mismatch", "destination not listed", "reference_data_not_applicable",
                                    "reference_data_defective", "reference_data_not_current"])        # near-miss tokens are not the marker
def test_generic_not_covering_is_not_stale_reference_data(detail):
    t = tri(agg([ind("x", "TI-unverified")], lims=[lim("reference_data_not_covering", detail)]))
    assert t.level == "medium" and not t.facts.stale_reference_data_verified and t.facts.visibility_limitations_triggering == []
    assert t.facts.visibility_limitations_informational == ["reference_data_not_covering"]


def test_explicitly_verified_stale_reference_data_triggers_the_route_and_a_generic_limitation_beside_it_does_not_hide_it():
    a = agg([ind("x", "TI-U")], lims=[lim("reference_data_not_covering", "generic"),
                                      lim("reference_data_not_covering", STALE_REFERENCE_MARKER)])
    t = tri(a)
    assert t.level == "high" and t.facts.stale_reference_data_verified


def test_comp_limitations_are_informational_only():
    a = agg([ind("x", "U")])
    comp_lims = [CompLimitation(kind=k) for k in ("edr_dependent", "execution_not_observable", "content_path_unknown",
                                                  "command_not_fully_decodable", "s1_allow_list_unavailable")]
    t = tri(a, limitations=comp_lims)
    assert t.level == "medium" and t.facts.comp_limitations_informational == sorted(c.kind for c in comp_lims)


def test_the_visibility_limitation_scope_is_the_one_investigation():
    with_lim = agg([ind("x", "U")], lims=[lim("telemetry_gap")])
    without = agg([ind("x", "U")])
    first, second = analyze_triage(with_lim, comp_of(with_lim)), analyze_triage(without, comp_of(without))
    assert (first.level, second.level) == ("high", "medium")                         # no state is shared between calls
    again = analyze_triage(without, comp_of(without))
    assert again == second


def test_a_visibility_limitation_alone_or_beside_only_explained_indicators_raises_nothing():
    assert tri(agg(lims=[lim("telemetry_gap")])).level == "low"                      # row 11b shape
    assert tri(agg([ind("x", "U", explained=True)], lims=[lim("context_defect")], rule="V3")).level == "low"
    assert tri(agg([ind("x", "S1", explained=True)], lims=[lim("telemetry_gap")], rule="V3")).level == "low"


# ============================================================================================ T3 / T4 clauses
@pytest.mark.parametrize("kind", ["P1", "P1-spray"])
def test_t3_attempted_only_p1_and_p1_spray(kind):
    a = agg([ind("p", kind)], paths=[path("pp", kind)], rule="V1")
    t = tri(a, compromise="attempted")
    assert (t.level, t.rule) == ("medium", "T3.attempted_only_P1") and t.facts.attempted_only_p1
    assert not holds(t, "T2.V1_not_attempted_only_P1")


def test_t3_rows_2a_2b_use_the_exception():
    for row in ("2a", "2b"):
        t = analyze_triage(*_row(row))
        assert (t.level, t.rule, t.facts.attempted_only_p1) == ("medium", "T3.attempted_only_P1", True)


@pytest.mark.parametrize("kind", ["U", "U-bruteforce", "TI-U", "TI-unverified"])
def test_t3_other_unexplained_u_and_medium_ti_of_either_grade(kind):
    t = tri(agg([ind("x", kind)]))
    assert (t.level, t.rule) == ("medium", "T3.unexplained_U_or_medium_TI")
    assert tri(agg([ind("x", kind, explained=True)], rule="V3")).level == "low"


def test_t4_fallbacks():
    assert tri(agg()).rule == "T4.otherwise" and tri(agg()).level == "low"
    assert tri(agg(rule="V3")).level == "low" and tri(agg(rule="V3")).holding() == ["T4.otherwise"]
    t = tri(agg([ind("x", "U", explained=True), ind("y", "TI-U", explained=True)], rule="V3"))
    assert t.level == "low" and t.facts.unexplained_U_or_medium_TI == []
    only_t4 = tri(agg(lims=[lim("independence_unresolved"), lim("destination_unclassified")]))
    assert only_t4.level == "low"


# ============================================================================================ AMB-1: attempted-only P1
def _p1(rule="V1", comp="attempted", kinds=(("P1",),), **kw):
    a = agg([ind("p", "P1")] + kw.pop("inds", []), paths=[path(f"pp{i}", *k) for i, k in enumerate(kinds)], rule=rule, **kw)
    return tri(a, compromise=comp)


def test_amb1_every_condition_is_required():
    assert _p1().facts.attempted_only_p1
    assert not _p1(comp="probable").facts.attempted_only_p1 and _p1(comp="probable").level == "critical"
    assert not _p1(comp="undetermined").facts.attempted_only_p1 and _p1(comp="undetermined").level == "high"
    assert not _p1(rule="V2").facts.attempted_only_p1                                # V1 only
    a = agg([ind("p", "P1")], rule="V1")                                             # no M path
    assert not tri(a, compromise="attempted").facts.attempted_only_p1
    assert tri(a, compromise="attempted").level == "high"                            # V1 clause holds (no exception without paths)


def test_amb1_any_additional_m_path_disqualifies_the_exception():
    t = _p1(kinds=(("P1",), ("P1-spray",)))
    assert t.facts.attempted_only_p1 and t.level == "medium"                         # both paths are P1 / P1-spray: still the exception
    for other in (("P4",), ("U",), ("S1",), ("P2",)):
        t = _p1(kinds=(("P1",), other))
        assert not t.facts.attempted_only_p1 and t.level == "high", other
    pair = tri(agg([ind("p", "P1")], paths=[path("pp", "P1", "U")], rule="V1"), compromise="attempted")
    assert not pair.facts.attempted_only_p1 and pair.level == "high"                 # a path mixing P1 with another constituent kind
    pp = tri(agg([ind("p", "P1")], paths=[path("pp", "P1", "P1-spray")], rule="V1"), compromise="attempted")
    assert pp.facts.attempted_only_p1                                                # every constituent is P1 / P1-spray


def test_amb1_the_exception_applies_only_to_the_v1_clause_other_t2_clauses_still_apply():
    t = _p1(rfs=[rf("f")])
    assert t.facts.attempted_only_p1 and (t.level, t.rule) == ("high", "T2.uncovered_rf_root")
    t = _p1(inds=[ind("sp", "P2")])
    assert t.level == "high" and t.rule == "T2.unexplained_SP"
    t = _p1(inds=[ind("u", "U")], lims=[lim("telemetry_gap")])
    assert t.level == "high" and t.rule == "T2.unexplained_U_or_medium_TI_with_visibility_limitation"
    assert _p1(rfs=[rf(f"f{i}", root=f"R{i}") for i in range(3)]).level == "critical"


def test_amb1_the_legacy_m_fields_are_never_used():
    a = agg([ind("p", "P1")], paths=[path("pp", "P1")], rule="V1")
    a.m.rule, a.m.constituents = "unexplained_S", ["bogus"]                          # misleading legacy fields
    assert tri(a, compromise="attempted").facts.attempted_only_p1
    b = agg([ind("p", "P1")], paths=[path("pp", "P1"), path("p2", "P4")], rule="V1")
    b.m.rule, b.m.constituents = "unexplained_M_pattern", ["pp:P1"]                 # legacy looks like P1 only: paths are authoritative
    assert not tri(b, compromise="attempted").facts.attempted_only_p1


def test_v2_rejected_candidate_and_unresolved_pairs_are_never_read():
    from aegis.evaluation.evidence_policy.agg import V2RejectedCandidate
    a = agg([ind("u")], rule="V4")
    base = tri(a)
    a.m.v2_rejected_candidate = V2RejectedCandidate(rule="unexplained_S", constituents=["x"], excluded=["x: y"])
    assert tri(a) == base


# ============================================================================================ AMB-5 / AMB-7 / AMB-8
def test_amb7_a_subsumed_anchor_never_lowers_its_parent_pattern():
    parent = ind("p2", "P2", process_keys=["k"])
    anchor = ind("an", "U", subsumed_by="p2")
    t = tri(agg([parent, anchor]))
    assert t.level == "high" and t.facts.subsumed_anchors == {"an": "p2"} and holds(t, "T3.unexplained_U_or_medium_TI")
    t = tri(agg([parent, anchor]), downloads=[dl("k", True)])
    assert t.level == "critical"                                                      # still the parent's T1
    t = tri(agg([parent, anchor], lims=[lim("telemetry_gap")]))
    assert t.level == "high"
    only_anchor_with_parent_explained = tri(agg([ind("p2", "P2", explained=True), ind("an", "U", subsumed_by="p2")]))
    assert only_anchor_with_parent_explained.level == "medium"                       # fail-safe: it can only raise, and is flagged
    assert [x.code for x in only_anchor_with_parent_explained.anomalies] == ["subsumed_anchor_unexplained_under_explained_parent"]
    missing = tri(agg([ind("an", "U", subsumed_by="gone")]))
    assert missing.level == "medium" and [x.code for x in missing.anomalies] == ["subsumed_anchor_parent_missing"]


def test_amb7_the_real_subsumed_anchors_are_retained_as_diagnostics():
    a, r = _row("9a")
    t = analyze_triage(a, r)
    expect = {i.indicator_id: i.subsumed_by for i in a.indicators if i.subsumed_by}
    assert expect and t.facts.subsumed_anchors == dict(sorted(expect.items())) and t.level == "high"


def _unlinked_v2():
    a = agg([ind("x"), ind("y")], paths=[path("pp", "U")], rule="V2")
    a.m.case3_linked = False
    return a


def test_amb8_anomalies_are_recorded_and_never_change_the_result():
    cases = {
        "benign_with_unexplained_evidence": agg([ind("x", "U")], rule="V3"),
        "m_verdict_without_m_path": agg(rule="V1"),
        "m_path_without_m_verdict": agg([ind("x", "S1", explained=True)], paths=[path("pp", "S1")], rule="V4"),
        "conflicting_without_case3_link": _unlinked_v2(),
        "duplicate_indicator_id": agg([ind("x"), ind("x")]),
    }
    for code, a in cases.items():
        base = tri(a)
        assert code in [x.code for x in base.anomalies], code
        assert (base.verdict, base.verdict_rule) == (a.verdict, a.verdict_rule)
    # levels follow the frozen rules only: benign with an unexplained U is T3 (rule-driven), V1 without a path is T2
    assert cases["benign_with_unexplained_evidence"] and tri(cases["benign_with_unexplained_evidence"]).level == "medium"
    assert tri(cases["m_verdict_without_m_path"]).level == "high"


def test_amb8_comp_agg_inconsistency_is_an_anomaly_and_not_a_correction():
    a = agg([ind("x", "U")])
    c = comp_of(a).model_copy(update={"verdict_rule": "V3", "verdict": "benign"})
    t = analyze_triage(a, c)
    assert "comp_verdict_differs_from_agg" in [x.code for x in t.anomalies]
    assert (t.verdict, t.verdict_rule) == ("insufficient_evidence", "V4")             # AGG's verdict, never rewritten
    bad = comp_of(a, compromise="probable")                                           # V4 with probable: recorded; T1 by the frozen clause
    t = analyze_triage(a, bad)
    assert "compromise_inconsistent_with_verdict" in [x.code for x in t.anomalies] and t.level == "critical"


def test_missing_malformed_and_contradictory_inputs():
    a = agg([ind("x")])
    with pytest.raises(TypeError):
        analyze_triage(None, comp_of(a))
    with pytest.raises(TypeError):
        analyze_triage(a, None)
    with pytest.raises(TypeError):
        analyze_triage(a.model_dump(), comp_of(a))
    with pytest.raises(TypeError):
        analyze_triage(comp_of(a), a)                                                 # swapped
    empty = analyze_triage(AggResult(verdict="insufficient_evidence", verdict_rule="V4"), CompResult(
        verdict="insufficient_evidence", verdict_rule="V4", compromise="undetermined", compromise_rule="x"))
    assert empty.level == "low" and empty.anomalies == []                             # missing evidence is never a finding
    contradictory = agg([ind("x", "S1", explained=True), ind("y", "S1")], rule="V3")
    assert tri(contradictory).level == "critical"                                     # an unexplained S wins; V3 is recorded as anomaly
    assert "benign_with_unexplained_evidence" in [x.code for x in tri(contradictory).anomalies]


def test_multiple_simultaneous_clauses_are_all_recorded_and_the_highest_wins():
    a = agg([ind("s", "S1"), ind("p", "P2"), ind("u", "U")], rfs=[rf("f", "RF7")], paths=[path("pp", "S1")], rule="V1")
    t = tri(a, compromise="probable")
    assert t.holding() == ["T1.unexplained_S", "T1.compromise_probable_or_confirmed", "T2.V1_not_attempted_only_P1", "T2.unexplained_SP",
                           "T2.uncovered_rf_root", "T2.RF7", "T3.unexplained_U_or_medium_TI"]
    assert t.tier == "T1" and t.rule == "T1.unexplained_S" and not holds(t, "T4.otherwise")
    assert [c.clause_id for c in t.matched_clauses] == [c[0] for c in T.CLAUSES]
    assert holds(tri(agg()), "T4.otherwise")


# ============================================================================================ invariants
ALL_CASES = [("row", r) for r in sorted(A.TABLE)] + [("draft", i) for i in range(5)]


def _case(k):
    return _row(k[1]) if k[0] == "row" else _draft(k[1])[1:]


def test_inputs_are_never_modified_and_verdict_and_compromise_are_copied_unchanged():
    for k in ALL_CASES:
        a, r = _case(k)
        before = (a.model_dump_json(), r.model_dump_json())
        t = analyze_triage(a, r)
        assert (a.model_dump_json(), r.model_dump_json()) == before, k
        assert (t.verdict, t.verdict_rule, t.compromise) == (a.verdict, a.verdict_rule, r.compromise), k
        assert t.model_dump_json() == analyze_triage(a, r).model_dump_json()           # same inputs, same bytes


def test_the_result_is_a_new_object_that_shares_no_state_with_the_inputs():
    a, r = _case(("row", "9a"))
    t = analyze_triage(a, r)
    t.facts.unexplained_SP.append("tamper")
    t.matched_clauses[0].evidence.append("tamper")
    assert "tamper" not in a.model_dump_json() and analyze_triage(a, r).facts.unexplained_SP != t.facts.unexplained_SP


def test_permutation_invariance_over_the_input_record_orders():
    rng = random.Random(1234)
    for k in ALL_CASES:
        a, r = _case(k)
        want = analyze_triage(a, r).model_dump_json()
        for _ in range(3):
            a2 = a.model_copy(deep=True)
            r2 = r.model_copy(deep=True)
            for lst in (a2.indicators, a2.red_flags, a2.m.paths, a2.visibility_limitations, r2.downloads, r2.limitations, r2.paths):
                rng.shuffle(lst)
            assert analyze_triage(a2, r2).model_dump_json() == want, k


def test_the_implementation_reads_only_agg_and_comp_and_performs_no_io():
    src = inspect.getsource(T)
    tree = ast.parse(src)
    mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)} | {a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    assert mods == {"__future__", "typing", "pydantic", "aegis.evaluation.evidence_policy.agg", "aegis.evaluation.evidence_policy.comp"}
    names = {n.id for n in ast.walk(tree) if isinstance(n, ast.Name)} | {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert not names & {"open", "socket", "subprocess", "requests", "urllib", "os", "pathlib", "read_text", "write_text", "random", "datetime",
                        "ProvenanceResult", "ContextResult", "v2_rejected_candidate", "constituents", "rule_legacy"}
    sig = inspect.signature(T.analyze_triage)
    assert list(sig.parameters) == ["agg", "comp"] and sig.return_annotation in (TriageResult, "TriageResult")


def test_no_legacy_m_field_is_read_by_the_implementation():
    tree = ast.parse(inspect.getsource(T))
    on_m = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Attribute) and n.value.attr == "m"}
    assert on_m == {"paths", "case3_linked"}                                         # never m.rule / m.constituents / m.pairs / v2_rejected_candidate


def test_byte_identical_outputs_across_processes_and_hash_seeds_hashseed():
    script = (
        "import sys, hashlib, json; sys.path[:0]=['.']\n"
        "import tests.unit.test_triage_policy as X\n"
        "h = hashlib.sha256()\n"
        "for k in X.ALL_CASES:\n"
        "    a, r = X._case(k); h.update(X.analyze_triage(a, r).model_dump_json().encode())\n"
        "print(h.hexdigest())\n")
    digests = set()
    for seed in ("0", "1", "123", "4242"):
        env = dict(os.environ, PYTHONHASHSEED=seed)
        out = subprocess.run([sys.executable, "-c", script], cwd=str(ROOT), env=env, capture_output=True, text=True, timeout=600)
        assert out.returncode == 0, out.stderr[-800:]
        digests.add(out.stdout.strip().splitlines()[-1])
    assert len(digests) == 1
