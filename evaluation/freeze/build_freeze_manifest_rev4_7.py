"""Builds the FREEZE MANIFEST of research-design revision 4.7 (`freeze_manifest_rev4_7.json`).

Revision 4.7 (owner approval 2026-12-17; resolution of the COMP-1.5 frozen-table discrepancies FD-1 and FD-2) changes only:
  1. §5.8 (COMP-1.5): the P1S and S1 validated-dump cells of its path table and the normative paragraph *Session evidence*
     (owner decisions OD-1 and OD-2);
  2. §5.10 row 1d: Compromise `confirmed` -> `probable` (every other cell unchanged);
  3. §5.10 row 3b: Compromise `confirmed` -> `probable` (every other cell unchanged);
  4. §5.12 matrix row T:1d: Expected `malicious / confirmed / critical` -> `malicious / probable / critical` (Rule, Statement, Case
     unchanged);
  5. §5.12 matrix row T:3b: the same;
plus the history (design header note, §13.7) and the new manual review `docs/policy_table_review_rev4_7.md`.

What this builder guarantees before it writes anything:
  * HASHING METHOD - every hash is computed with the revision-4.5 generator's own functions (`build_freeze_manifest.py`, imported
    read-only: never modified, never executed as a script), so all three revisions use one method;
  * REVISION 4.6 PRESERVED AND INDEPENDENTLY VERIFIABLE - the revision-4.6 manifest, record, builder and manual review are
    byte-identical, and the archived design document `docs/archive/experiment_design_qwen_roles_rev4_6.md` reproduces the WHOLE
    revision-4.6 manifest: the revision-4.6 builder (imported read-only; never modified or executed as a script) recomputes its
    static part with its design-document path pointed at the archive, and every key must equal the stored revision-4.6
    manifest. Revision 4.5 is preserved through the same builder (its archive reproduces every revision-4.5 hash);
  * SCOPE - an explicit, machine-checkable diff audit of revision 4.6 -> 4.7 (`diff_audit()`, stored in the manifest as
    `diff_audit_vs_rev4_6` and recomputed by every check): which policy sections, decision-table cells, matrix cells and
    document regions changed. Anything outside the five approved changes and the history is refused;
  * PROTECTED TREES - the ORIGINAL protected-tree baseline of the revision-4.5 freeze (2026-11-30) is carried forward unchanged
    as `protected_trees`; the strict trees must still equal it. The implementation trees at the 4.7 freeze are recorded
    SEPARATELY as an informational snapshot, never as a baseline.

Builder v7 (`build_drafts_v7.py`) is frozen and its `--audit-doc` reads the revision-4.5 manual review, whose rows 1d and 3b
state the revision-4.6 result `confirmed`. Against the revision-4.7 document that literal command therefore reports exactly two
review-row differences (rows 1d and 3b) and nothing else; this builder requires exactly those two, runs the same audit in memory
against the revision-4.7 review (must pass), and runs it in memory against the archived revision-4.6 document with builder v7's
own review (must pass: the historical revision is still consistent). The builder file is never modified.

    python -I evaluation/freeze/build_freeze_manifest_rev4_7.py               # build; refuses to overwrite an existing manifest
    python -I evaluation/freeze/build_freeze_manifest_rev4_7.py --check       # recompute the static part and compare
    python -I evaluation/freeze/build_freeze_manifest_rev4_7.py --diff-audit  # print the revision 4.6 -> 4.7 diff audit (JSON)
"""
from __future__ import annotations

import argparse
import difflib
import hashlib
import importlib.util
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FREEZE = ROOT / "evaluation" / "freeze"
OUT = FREEZE / "freeze_manifest_rev4_7.json"
GENERATOR_REV4_5 = FREEZE / "build_freeze_manifest.py"
BUILDER_REV4_6 = FREEZE / "build_freeze_manifest_rev4_6.py"
REV4_5_MANIFEST = FREEZE / "freeze_manifest_rev4_5.json"
REV4_6_MANIFEST = FREEZE / "freeze_manifest_rev4_6.json"
REV4_6_RECORD = FREEZE / "freeze_record_rev4_6.json"
REV4_6_ARCHIVE = ROOT / "docs" / "archive" / "experiment_design_qwen_roles_rev4_6.md"
REV4_6_REVIEW = ROOT / "docs" / "policy_table_review_rev4_6.md"
REV4_5_REVIEW = ROOT / "docs" / "policy_table_review_rev4_5.md"
PUBLIC_BASELINE = FREEZE / "public_baseline_rev4_5.json"
REV4_6_SHA256 = {
    "manifest": "4c7bd62a16903beb8513bb4c23f966919dc9c5b4cc7c0be87e30b70ecb853ce9",
    "record": "1bd16bcce4d8df8a1bc30156b7a0856ccdd40af5012ea5c44bdace6f9a0acde8",
    "builder": "4e0ebae75983f4ece9aa06c5edf99d014a2221509d7a68d2ab1b79703acfb11d",
    "archived_design_document": "d135e90c5015b566f1706489cceb2d0935199aeeb87798a44954f771e70ac69a",
    "manual_review": "d0513e258a4b42006e2f858d9df97e87b642bddfad9da349386b687bd60a1e4e",
}
REV4_5_SHA256 = {
    "manifest": "87018c555302be46781a67422152dbaf3c72974f2ae8695d9036fb25f23c4871",
    "record": "3a20a7f2fccaeb1c9fa72536b41c523a4a90d1696e57dcbaae28272014f7f5a7",
    "generator": "cf92f94730cfb79072e35a2d8019f5812dafef009a21c9533a710adc868d0940",
}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # module level defines constants and functions only; main() is not called
    return mod


GEN = _load("aegis_freeze_generator_rev4_5_for_rev4_7", GENERATOR_REV4_5)
DOC = GEN.DOC
REVIEW = ROOT / "docs" / "policy_table_review_rev4_7.md"
DRAFTS = GEN.DRAFTS
BUILDER = GEN.BUILDER
POLICIES = GEN.POLICIES
PROTECTED = GEN.PROTECTED
STRICT_TREES = ("evaluation/results", "reports", "datasets/manifests")
IMPLEMENTATION_TREES = ("aegis", "tests", "scripts")
POLICY_SPEC_HASH_METHOD = ("sha256 of the exact UTF-8 text of the listed design-document sections (heading line up to the next "
                           "level-2/3 heading; for DL-2.0 the bold paragraph up to the next blank line), concatenated in order")

# ---- the approved revision-4.7 change set (anything else is refused)
CHANGED_POLICY = "COMP-1.5"
TABLE_CHANGES = {"1d": ("confirmed", "probable"), "3b": ("confirmed", "probable")}      # Compromise cell only
MATRIX_CHANGES = {"T:3b": ("malicious / confirmed / critical", "malicious / probable / critical"),
                  "T:1d": ("malicious / confirmed / critical", "malicious / probable / critical")}  # Expected cell only
TABLE_CELLS = ("#", "Combination", "Verdict", "Compromise", "Triage", "Path")
MATRIX_CELLS = ("Rule", "Statement", "Case", "Expected")
TITLE_REV4_7 = "# Experiment design: constrained roles for qwen3:4b — revision 4.7"
EXPECTED_LITERAL_AUDIT_PROBLEMS = (
    "PROBLEM: review report row 1d: ('malicious', 'confirmed', 'critical') != table ('malicious', 'probable', 'critical')",
    "PROBLEM: review report row 3b: ('malicious', 'confirmed', 'critical') != table ('malicious', 'probable', 'critical')",
)

# revision 4.6's 25 historical artefacts (revision 4.5's 20 prefixes + revision 4.5's 5 full hashes) + revision 4.6's 5 artefacts
_B46_FOR_CONSTANTS = _load("aegis_freeze_builder_rev4_6_constants", BUILDER_REV4_6)
HISTORICAL = {**_B46_FOR_CONSTANTS.HISTORICAL,
              "docs/archive/experiment_design_qwen_roles_rev4_6.md": REV4_6_SHA256["archived_design_document"],
              "docs/policy_table_review_rev4_6.md": REV4_6_SHA256["manual_review"],
              "evaluation/freeze/freeze_manifest_rev4_6.json": REV4_6_SHA256["manifest"],
              "evaluation/freeze/freeze_record_rev4_6.json": REV4_6_SHA256["record"],
              "evaluation/freeze/build_freeze_manifest_rev4_6.py": REV4_6_SHA256["builder"]}
del _B46_FOR_CONSTANTS


def sha_file(p: Path) -> str:
    return GEN.sha_file(p)


def rev4_6_builder():
    """A fresh, read-only instance of the revision-4.6 builder whose design document is the ARCHIVED revision-4.6 document
    (module attribute only: the builder file is never modified)."""
    b = _load("aegis_freeze_builder_rev4_6_historical", BUILDER_REV4_6)
    b.DOC = REV4_6_ARCHIVE
    return b


# ============================================================================================ diff audit (machine-checkable)
def _rows(section_text: str) -> dict[str, list[str]]:
    out = {}
    for ln in section_text.split("\n"):
        m = re.match(r"^\| (\d+[a-z]?) \| ", ln)
        if m:
            out[m.group(1)] = [c.strip() for c in ln.strip().strip("|").split(" | ")]
    return out


def _matrix(section_text: str) -> list[list[str]]:
    return [[c.strip() for c in ln.strip().strip("|").split(" | ")] for ln in section_text.split("\n")
            if re.match(r"^\| [A-Za-z0-9-]+ \| .+ \| (T:\w+|D\d) \| ", ln)]


def _non_table(section_text: str, rx: str) -> list[str]:
    return [ln for ln in section_text.split("\n") if not re.match(rx, ln)]


def _bounds(lines: list[str], start_prefix: str, end_prefix: str) -> tuple[int, int]:
    s = next(i for i, ln in enumerate(lines) if ln.startswith(start_prefix))
    e = next(i for i, ln in enumerate(lines) if i > s and ln.startswith(end_prefix))
    return s, e


def _region(old: list[str], new: list[str], tag: str, i1: int, i2: int, j1: int, j2: int) -> str:
    """Name the declared revision-4.7 region a difflib opcode lies in, or 'UNDECLARED'."""
    removed, added = old[i1:i2], new[j1:j2]
    if i1 == 0 and j1 == 0 and removed == [old[0]] and added and added[0].startswith(TITLE_REV4_7) \
            and added[1:2] == [""] and len(added) > 2 and added[2].startswith("**Revision 4.7 ")             and all(ln.strip() for ln in added[2:]):                                   # one note paragraph, nothing else
        return "header: title and revision-4.7 note"
    os8, oe8 = _bounds(old, "### 5.8 ", "### 5.9 ")
    ns8, ne8 = _bounds(new, "### 5.8 ", "### 5.9 ")
    if os8 < i1 and i2 <= oe8 and ns8 < j1 and j2 <= ne8:
        return "§5.8 COMP-1.5 policy text"
    if len(removed) == 1 and len(added) == 1:
        for rid in TABLE_CHANGES:
            if removed[0].startswith(f"| {rid} | ") and added[0].startswith(f"| {rid} | "):
                return f"§5.10 row {rid}"
        for case in MATRIX_CHANGES:
            if f" | {case} | " in removed[0] and f" | {case} | " in added[0]:
                return f"§5.12 matrix row {case}"
    o136 = next(i for i, ln in enumerate(old) if ln.startswith("### 13.6 "))
    o14 = next(i for i, ln in enumerate(old) if ln.startswith("## 14. "))
    body = [ln for ln in added if ln.strip()]
    if tag == "insert" and o136 < i1 <= o14 and body and body[0].startswith("### 13.7 Revision 4.7") \
            and all(ln.startswith("|") for ln in body[1:]):
        return "§13.7 history"
    return "UNDECLARED"


def diff_audit(old_text: str | None = None, new_text: str | None = None) -> dict:
    """The revision 4.6 -> 4.7 diff, cell by cell and region by region. Deterministic; stored in the manifest."""
    old_text = REV4_6_ARCHIVE.read_text(encoding="utf-8") if old_text is None else old_text
    new_text = DOC.read_text(encoding="utf-8") if new_text is None else new_text
    pol = {}
    for pid, markers in POLICIES.items():
        h = [GEN.sha_bytes("".join(GEN.section(t, m) for m in markers).encode("utf-8")) for t in (old_text, new_text)]
        pol[pid] = {"rev4_6": h[0], "rev4_7": h[1], "changed": h[0] != h[1]}
    other = {}
    for marker in ("### 5.3 ", "### 5.10 ", "### 5.12 "):
        h = [GEN.sha_bytes(GEN.section(t, marker).encode("utf-8")) for t in (old_text, new_text)]
        other[marker.strip()] = {"rev4_6": h[0], "rev4_7": h[1], "changed": h[0] != h[1]}
    t_old, t_new = GEN.section(old_text, "### 5.10 "), GEN.section(new_text, "### 5.10 ")
    r_old, r_new = _rows(t_old), _rows(t_new)
    changed_rows = {}
    for rid in sorted(set(r_old) | set(r_new)):
        a, b = r_old.get(rid), r_new.get(rid)
        if a != b:
            cells = [TABLE_CELLS[k] for k in range(max(len(a or []), len(b or [])))
                     if (a or [None] * 6)[k:k + 1] != (b or [None] * 6)[k:k + 1]] if a and b and len(a) == len(b) == 6 else ["ROW"]
            changed_rows[rid] = {"cells_changed": cells,
                                 "rev4_6": dict(zip(TABLE_CELLS, a)) if a else None, "rev4_7": dict(zip(TABLE_CELLS, b)) if b else None}
    same_rows = [rid for rid in r_new if rid in r_old and r_old[rid] == r_new[rid]]
    m_old, m_new = GEN.section(old_text, "### 5.12 "), GEN.section(new_text, "### 5.12 ")
    x_old, x_new = _matrix(m_old), _matrix(m_new)
    changed_matrix = []
    for k in range(max(len(x_old), len(x_new))):
        a = x_old[k] if k < len(x_old) else None
        b = x_new[k] if k < len(x_new) else None
        if a != b:
            cells = [MATRIX_CELLS[c] for c in range(4) if a[c] != b[c]] if a and b and len(a) == len(b) == 4 else ["ROW"]
            changed_matrix.append({"index": k, "case": (b or a)[2] if (b or a) and len(b or a) > 2 else None, "cells_changed": cells,
                                   "rev4_6": dict(zip(MATRIX_CELLS, a)) if a else None,
                                   "rev4_7": dict(zip(MATRIX_CELLS, b)) if b else None})
    verdict_triage_same = all(r_old[r][2] == r_new[r][2] and r_old[r][4] == r_new[r][4] for r in r_new if r in r_old
                              and len(r_old[r]) == len(r_new[r]) == 6)
    old_l, new_l = old_text.split("\n"), new_text.split("\n")
    regions = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=old_l, b=new_l, autojunk=False).get_opcodes():
        if tag != "equal":
            regions.append({"tag": tag, "rev4_6_lines": [i1 + 1, i2], "rev4_7_lines": [j1 + 1, j2],
                            "region": _region(old_l, new_l, tag, i1, i2, j1, j2)})
    return {
        "method": ("difflib.SequenceMatcher(autojunk=False) over the lines of the archived revision-4.6 document and the active "
                   "document; §5.10 / §5.12 compared cell by cell; policy sections hashed with the revision-4.5 generator"),
        "rev4_6_document": {"path": REV4_6_ARCHIVE.relative_to(ROOT).as_posix(), "sha256": GEN.sha_bytes(old_text.encode("utf-8"))},
        "rev4_7_document": {"path": "docs/experiment_design_qwen_roles.md", "sha256": GEN.sha_bytes(new_text.encode("utf-8"))},
        "policy_sections": pol,
        "other_sections": other,
        "decision_table": {"rows_rev4_6": len(r_old), "rows_rev4_7": len(r_new), "rows_unchanged": len(same_rows),
                           "preamble_unchanged": t_old.split("\n")[:4] == t_new.split("\n")[:4],
                           "non_row_lines_unchanged": _non_table(t_old, r"^\| \d+[a-z]? \| ") == _non_table(t_new, r"^\| \d+[a-z]? \| "),
                           "verdict_and_triage_of_every_row_unchanged": verdict_triage_same,
                           "changed_rows": changed_rows},
        "consistency_matrix": {"rows_rev4_6": len(x_old), "rows_rev4_7": len(x_new),
                               "non_row_lines_unchanged": (_non_table(m_old, r"^\| [A-Za-z0-9-]+ \| .+ \| (T:\w+|D\d) \| ")
                                                           == _non_table(m_new, r"^\| [A-Za-z0-9-]+ \| .+ \| (T:\w+|D\d) \| ")),
                               "changed_rows": changed_matrix},
        "document_regions": regions,
    }


def diff_audit_problems(audit: dict) -> list[str]:
    """The revision-4.7 change boundary, checked on the diff audit."""
    p = []
    changed_pol = sorted(k for k, v in audit["policy_sections"].items() if v["changed"])
    if changed_pol != [CHANGED_POLICY]:
        p.append(f"revision 4.7 changed the policy sections {changed_pol}; only {CHANGED_POLICY} (§5.8) may change")
    if audit["other_sections"]["### 5.3"]["changed"]:
        p.append("revision 4.7 changed the taxonomy section §5.3")
    dt = audit["decision_table"]
    if dt["rows_rev4_6"] != 61 or dt["rows_rev4_7"] != 61 or dt["rows_unchanged"] != 59:
        p.append(f"decision table: row counts {dt['rows_rev4_6']} -> {dt['rows_rev4_7']}, unchanged {dt['rows_unchanged']} (want 61, 61, 59)")
    if not dt["preamble_unchanged"] or not dt["non_row_lines_unchanged"]:
        p.append("decision table: the §5.10 preamble or another non-row line changed")
    if not dt["verdict_and_triage_of_every_row_unchanged"]:
        p.append("decision table: a Verdict or Triage cell changed")
    if sorted(dt["changed_rows"]) != sorted(TABLE_CHANGES):
        p.append(f"decision table: rows other than 1d and 3b changed (or 1d / 3b unchanged): {sorted(dt['changed_rows'])}")
    for rid, (was, now) in TABLE_CHANGES.items():
        c = dt["changed_rows"].get(rid)
        if c is None:
            continue
        if c["cells_changed"] != ["Compromise"] or (c["rev4_6"]["Compromise"], c["rev4_7"]["Compromise"]) != (was, now):
            p.append(f"decision table: row {rid} may change only its Compromise cell, {was} -> {now} (got {c['cells_changed']})")
    mx = audit["consistency_matrix"]
    if mx["rows_rev4_6"] != 72 or mx["rows_rev4_7"] != 72 or not mx["non_row_lines_unchanged"]:
        p.append("consistency matrix: the row count or a non-row line changed")
    got = {c["case"]: c for c in mx["changed_rows"]}
    if sorted(got) != sorted(MATRIX_CHANGES) or len(mx["changed_rows"]) != len(MATRIX_CHANGES):
        p.append(f"consistency matrix: rows other than T:1d and T:3b changed (or they are unchanged): {[c['case'] for c in mx['changed_rows']]}")
    for case, (was, now) in MATRIX_CHANGES.items():
        c = got.get(case)
        if c is None:
            continue
        if c["cells_changed"] != ["Expected"] or (c["rev4_6"]["Expected"], c["rev4_7"]["Expected"]) != (was, now):
            p.append(f"consistency matrix: {case} may change only its Expected cell, {was} -> {now} (got {c['cells_changed']})")
    for r in audit["document_regions"]:
        if r["region"] == "UNDECLARED":
            p.append(f"design document: undeclared change at revision-4.6 lines {r['rev4_6_lines'][0]}-{r['rev4_6_lines'][1]} "
                     f"(revision 4.7 lines {r['rev4_7_lines'][0]}-{r['rev4_7_lines'][1]})")
    names = {r["region"] for r in audit["document_regions"]}
    for need in ("header: title and revision-4.7 note", "§5.8 COMP-1.5 policy text", "§13.7 history"):
        if need not in names:
            p.append(f"design document: the declared region '{need}' is missing")
    return p


# ============================================================================================ static part, history, scope
def static_part() -> dict:
    text = DOC.read_text(encoding="utf-8")
    policy = {}
    for pid, markers in POLICIES.items():
        parts = [GEN.section(text, m) for m in markers]
        policy[pid] = {"sections": [m.strip() for m in markers], "spec_sha256": GEN.sha_bytes("".join(parts).encode("utf-8"))}
    drafts = json.loads(DRAFTS.read_text(encoding="utf-8"))
    taxonomy_json = json.dumps(drafts["taxonomy"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    hist = {}
    for rel, prefix in HISTORICAL.items():
        h = sha_file(ROOT / rel) if (ROOT / rel).is_file() else "missing"
        hist[rel] = {"sha256": h, "expected_prefix": prefix, "unchanged": h.startswith(prefix)}
    try:
        audit = diff_audit()
    except (StopIteration, AssertionError, ValueError, OSError) as e:          # an unparsable document is a changed artefact
        audit = {"error": f"{type(e).__name__}: {e}"}
    return {
        "design_document": {"path": "docs/experiment_design_qwen_roles.md", "revision": "4.7", "sha256": sha_file(DOC)},
        "policy_specifications": policy,
        "policy_spec_hash_method": POLICY_SPEC_HASH_METHOD,
        "taxonomy": {"doc_section": "### 5.3", "doc_section_sha256": GEN.sha_bytes(GEN.section(text, "### 5.3 ").encode("utf-8")),
                     "canonical_json_sha256": GEN.sha_bytes(taxonomy_json),
                     "labels": sum(len(v) for v in drafts["taxonomy"].values()),
                     "canonical_json_method": "json.dumps(drafts_v7['taxonomy'], sort_keys=True, ensure_ascii=False), UTF-8"},
        "decision_table": {"doc_section": "### 5.10", "sha256": GEN.sha_bytes(GEN.section(text, "### 5.10 ").encode("utf-8"))},
        "consistency_matrix": {"doc_section": "### 5.12", "sha256": GEN.sha_bytes(GEN.section(text, "### 5.12 ").encode("utf-8"))},
        "manual_policy_review": {"path": "docs/policy_table_review_rev4_7.md",
                                 "sha256": sha_file(REVIEW) if REVIEW.is_file() else "missing",
                                 "nature": ("hand derivation of every decision-table row; a reasoned review, not a test. Identical to "
                                            "the revision-4.6 review except its title, a revision-4.7 note and rows 1d and 3b")},
        "drafts": {"path": DRAFTS.relative_to(ROOT).as_posix(), "sha256": sha_file(DRAFTS),
                   "role": "development / policy-validation cases; NOT held-out data", "scenarios": len(drafts["scenarios"])},
        "draft_builder": {"path": BUILDER.relative_to(ROOT).as_posix(), "sha256": sha_file(BUILDER)},
        "historical_artefacts": hist,
        "diff_audit_vs_rev4_6": audit,
        "protected_trees": {rel: GEN.tree_hash(rel) for rel in PROTECTED},     # LIVE state; the manifest stores the baseline
    }


def rev4_6_history_problems() -> list[str]:
    """Revision 4.6 is preserved and independently verifiable: its manifest, record, builder, review and archived design document
    are byte-identical, and the revision-4.6 builder, run read-only on the archive, reproduces every key of the stored revision-4.6
    manifest. Revision 4.5 is preserved through the same builder."""
    problems = []
    for name, path in (("manifest", REV4_6_MANIFEST), ("record", REV4_6_RECORD), ("builder", BUILDER_REV4_6),
                       ("archived_design_document", REV4_6_ARCHIVE), ("manual_review", REV4_6_REVIEW)):
        if not path.is_file() or sha_file(path) != REV4_6_SHA256[name]:
            problems.append(f"revision 4.6 history: {name} missing or changed ({path.relative_to(ROOT).as_posix()})")
    if problems:
        return problems
    rec = json.loads(REV4_6_RECORD.read_text(encoding="utf-8"))
    if rec.get("status") != "FROZEN" or rec["frozen_manifest"]["sha256"] != REV4_6_SHA256["manifest"] \
            or rec["manifest_generator"]["sha256"] != REV4_6_SHA256["builder"]:
        problems.append("revision 4.6 history: the revision-4.6 record is not FROZEN or names a different manifest or builder")
    m46 = json.loads(REV4_6_MANIFEST.read_text(encoding="utf-8"))
    if m46["design_document"]["sha256"] != REV4_6_SHA256["archived_design_document"]:
        problems.append("revision 4.6 history: the archive is not the frozen revision-4.6 design document")
    b46 = rev4_6_builder()
    now46 = b46.static_part()
    for key in now46:
        if key != "protected_trees" and json.dumps(now46[key], sort_keys=True) != json.dumps(m46.get(key), sort_keys=True):
            problems.append(f"revision 4.6 history: the archived document and preserved artefacts no longer reproduce {key}")
    # revision-4.6 scope (and, inside it, revision-4.5 history) on the archive; strict trees are checked by the active revision
    for p in b46.revision_scope_problems(now46):
        if p.startswith("strict protected"):
            continue
        problems.append(p if p.startswith("revision 4.5 history:") else f"revision 4.6 history: {p}")
    return problems


def revision_scope_problems(now: dict | None = None) -> list[str]:
    """Revision 4.7 changes only what was approved (see the module docstring)."""
    problems = rev4_6_history_problems()
    if problems:
        return problems
    now = now or static_part()
    m46 = json.loads(REV4_6_MANIFEST.read_text(encoding="utf-8"))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    for key in ("policy_spec_hash_method", "taxonomy", "drafts", "draft_builder"):
        if json.dumps(now[key], sort_keys=True) != json.dumps(m46[key], sort_keys=True):
            problems.append(f"revision 4.7 changed {key}, which must equal revision 4.6")
    for pid, v in now["policy_specifications"].items():
        same = json.dumps(v, sort_keys=True) == json.dumps(m46["policy_specifications"][pid], sort_keys=True)
        if pid == CHANGED_POLICY:
            if same or v["sections"] != m46["policy_specifications"][pid]["sections"]:
                problems.append(f"revision 4.7 must change the text of {pid} (§5.8) and keep its section list")
        elif not same:
            problems.append(f"revision 4.7 changed the policy section {pid}, which must equal revision 4.6")
    audit = now["diff_audit_vs_rev4_6"]
    if "error" in audit:
        problems.append(f"diff audit could not be computed: {audit['error']}")
    else:
        problems += diff_audit_problems(audit)
    for rel in STRICT_TREES:
        if now["protected_trees"][rel] != m45["protected_trees"][rel]:
            problems.append(f"strict protected tree differs from the original baseline: {rel}")
    for rel, v in now["historical_artefacts"].items():
        if not v["unchanged"]:
            problems.append(f"historical artefact changed: {rel}")
    return problems


# ============================================================================================ snapshot, dynamic part, build
def _baseline_entries() -> dict[str, dict[str, str]]:
    """Per-file list of the ORIGINAL protected-tree baseline (public_baseline_rev4_5.json), accepted only if it reproduces the
    revision-4.5 manifest's tree hashes."""
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    b = json.loads(PUBLIC_BASELINE.read_text(encoding="utf-8"))
    out = {}
    for rel, frozen in m45["protected_trees"].items():
        entries = b["trees"][rel]["entries"]
        h = hashlib.sha256()
        for e in sorted(entries, key=lambda x: x["path"]):
            h.update(e["path"].encode("utf-8") + b"\0" + e["sha256"].encode("ascii") + b"\n")
        if h.hexdigest() != frozen["tree_sha256"] or len(entries) != frozen["files"]:
            raise SystemExit(f"public baseline does not reproduce the original tree hash of {rel}")
        out[rel] = {e["path"]: e["sha256"] for e in entries}
    return out


def implementation_snapshot() -> dict:
    """INFORMATIONAL: the implementation trees at the revision-4.7 freeze, relative to the original baseline (never a baseline)."""
    base = _baseline_entries()
    out = {}
    for rel in IMPLEMENTATION_TREES:
        files = sorted(p for p in (ROOT / rel).rglob("*") if p.is_file() and "__pycache__" not in p.parts)
        cur = {p.relative_to(ROOT).as_posix(): sha_file(p) for p in files}
        out[rel] = {"files": len(cur), "tree_sha256": GEN.tree_hash(rel)["tree_sha256"],
                    "baseline_files_byte_identical": all(cur.get(p) == h for p, h in base[rel].items()),
                    "added_or_changed_since_baseline": {p: h for p, h in sorted(cur.items()) if base[rel].get(p) != h}}
    return out


def _run(cmd: list[str]) -> tuple[int, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    return r.returncode, (r.stdout + r.stderr)


_PROBE = ("import importlib.util,sys; from pathlib import Path; s=importlib.util.spec_from_file_location('b7', sys.argv[1]); "
          "b=importlib.util.module_from_spec(s); s.loader.exec_module(b); b.DESIGN_DOC=Path(sys.argv[2]); "
          "b.REVIEW_DOC=Path(sys.argv[3]); b.audit_doc()")


def dynamic_part() -> dict:
    py = sys.executable
    keep = ("decision-table", "NOTE: review", "NOTE: row 8g", "AUDIT", "PROBLEM")
    rc_a, out_a = _run([py, "-I", str(BUILDER), "--audit-doc"])
    problems_a = [ln for ln in out_a.splitlines() if ln.startswith("PROBLEM")]
    rc_r, out_r = _run([py, "-I", "-c", _PROBE, str(BUILDER), str(DOC), str(REVIEW)])
    rc_h, out_h = _run([py, "-I", "-c", _PROBE, str(BUILDER), str(REV4_6_ARCHIVE), str(REV4_5_REVIEW)])
    rc_h6, out_h6 = _run([py, "-I", "-c", _PROBE, str(BUILDER), str(REV4_6_ARCHIVE), str(REV4_6_REVIEW)])
    rc_s, out_s = _run([py, "-I", str(BUILDER), "--selftest"])
    rc_c, out_c = _run([py, "-I", str(BUILDER), "--check"])
    return {
        "consistency_audit_literal": {
            "command": "build_drafts_v7.py --audit-doc (frozen builder v7; its review check reads docs/policy_table_review_rev4_5.md)",
            "exit_code": rc_a, "result_lines": [ln for ln in out_a.splitlines() if ln.startswith(keep)],
            "expected_differences_only": rc_a != 0 and tuple(sorted(problems_a)) == tuple(sorted(EXPECTED_LITERAL_AUDIT_PROBLEMS)),
            "meaning": ("builder v7 is frozen and audits the revision-4.5 review, whose rows 1d and 3b state the revision-4.6 result "
                        "'confirmed'; against revision 4.7 it reports exactly these two review-row differences and nothing else. "
                        "Consistency only, not policy correctness")},
        "consistency_audit_rev4_7_review": {
            "command": ("build_drafts_v7.audit_doc() in memory with DESIGN_DOC = docs/experiment_design_qwen_roles.md and "
                        "REVIEW_DOC = docs/policy_table_review_rev4_7.md (builder file unchanged)"),
            "exit_code": rc_r, "result_lines": [ln for ln in out_r.splitlines() if ln.startswith(keep)],
            "meaning": "revision 4.7: the revision-4.7 review's stated results agree with the decision table (consistency only)"},
        "consistency_audit_rev4_6_historical": {
            "command": ("build_drafts_v7.audit_doc() in memory with DESIGN_DOC = docs/archive/experiment_design_qwen_roles_rev4_6.md "
                        "and builder v7's own REVIEW_DOC = docs/policy_table_review_rev4_5.md; and again with the revision-4.6 review"),
            "exit_code": rc_h, "exit_code_with_rev4_6_review": rc_h6,
            "result_lines": [ln for ln in out_h.splitlines() if ln.startswith(keep)],
            "meaning": "the archived revision 4.6 is still consistent exactly as the literal command found it at the 4.6 freeze"},
        "builder_check": {"command": "build_drafts_v7.py --check", "exit_code": rc_c,
                          "result": out_c.strip().splitlines()[-1] if out_c.strip() else ""},
        "builder_selftest": {"command": "build_drafts_v7.py --selftest", "exit_code": rc_s,
                             "passed": sum(1 for ln in out_s.splitlines() if ln.startswith("PASS")),
                             "failed": sum(1 for ln in out_s.splitlines() if ln.startswith("FAIL")),
                             "meaning": "scenario construction, validators and source-record helper semantics; NOT policy correctness"},
        "test_suite": "not recorded in the manifest (some tests read this manifest); the results at application are in the freeze record",
    }


REGISTER = {
    "status": ("BUILT for the revision-4.7 freeze. Frozen status is established only by evaluation/freeze/freeze_record_rev4_7.json "
               "after evaluation/freeze/verify_frozen_spec.py passes."),
    "revision": "4.7",
    "approval": "owner approval 2026-12-17 (resolution of the COMP-1.5 frozen-table discrepancies FD-1 and FD-2)",
    "supersedes": {"revision": "4.6", "manifest": "evaluation/freeze/freeze_manifest_rev4_6.json",
                   "manifest_sha256": REV4_6_SHA256["manifest"], "record": "evaluation/freeze/freeze_record_rev4_6.json",
                   "record_sha256": REV4_6_SHA256["record"], "builder": "evaluation/freeze/build_freeze_manifest_rev4_6.py",
                   "builder_sha256": REV4_6_SHA256["builder"],
                   "archived_design_document": "docs/archive/experiment_design_qwen_roles_rev4_6.md",
                   "archived_design_document_sha256": REV4_6_SHA256["archived_design_document"],
                   "manual_review": "docs/policy_table_review_rev4_6.md", "manual_review_sha256": REV4_6_SHA256["manual_review"],
                   "kept": ("byte-identical (historical specification); independently verifiable with "
                            "`python -I evaluation/freeze/verify_frozen_spec.py --revision 4.6`")},
    "change_scope": [
        "design document §5.8 (COMP-1.5): the P1S and S1 validated-dump cells and the normative paragraph 'Session evidence' "
        "(owner decisions OD-1 and OD-2)",
        "design document §5.10 row 1d: Compromise confirmed -> probable (every other cell unchanged)",
        "design document §5.10 row 3b: Compromise confirmed -> probable (every other cell unchanged)",
        "design document §5.12 matrix row T:1d: Expected malicious / confirmed / critical -> malicious / probable / critical",
        "design document §5.12 matrix row T:3b: Expected malicious / confirmed / critical -> malicious / probable / critical",
        "design document header (title and revision-4.7 note) and §13.7 (history)",
        "new manual review docs/policy_table_review_rev4_7.md (revision 4.6 review + title, revision note and rows 1d and 3b)",
    ],
    "unchanged_from_rev4_6": ["five policy sections (PROV-1.4, CTX-1.5, AGG-2.4, TRIAGE-2.4, DL-2.0)", "taxonomy §5.3",
                              "the other 59 decision-table rows", "the other 70 consistency-matrix rows and the Rule, Statement and "
                              "Case cells of T:1d and T:3b", "every Verdict and Triage cell", "drafts v7 (D1-D5)", "builder v7",
                              "the input contract and the native-field register (no event type or field added)",
                              "policy version labels"],
    "policy_versions": ["PROV-1.4", "CTX-1.5", "AGG-2.4", "COMP-1.5", "TRIAGE-2.4", "DL-2.0"],
    "policy_version_note": ("COMP-1.5 keeps its version label (the owner's change list does not rename it, and builder v7, frozen, "
                            "checks the current labels); its §5.8 text and spec hash are revision 4.7's"),
    "hashing_method": {"generator": "evaluation/freeze/build_freeze_manifest.py (revision 4.5, unchanged; functions reused read-only)",
                       "generator_sha256": REV4_5_SHA256["generator"]},
    "protected_tree_treatment": (
        "protected_trees below is the ORIGINAL baseline of the revision-4.5 freeze (2026-11-30), carried forward byte-for-byte from "
        "freeze_manifest_rev4_5.json (as revision 4.6 did); it is never replaced by current hashes. Strict trees (evaluation/results, "
        "reports, datasets/manifests) must equal it. Implementation trees (aegis, tests, scripts) are compared with it and reported "
        "(authorised implementation adds and changes files there). implementation_trees_at_rev4_7_freeze is an INFORMATIONAL "
        "snapshot of the implementation trees when this manifest was built, relative to the same baseline; it is not a baseline."),
    "protected_trees_baseline_source": {"manifest": "evaluation/freeze/freeze_manifest_rev4_5.json",
                                        "manifest_sha256": REV4_5_SHA256["manifest"], "snapshot_date": "2026-11-30",
                                        "per_file_list": "evaluation/freeze/public_baseline_rev4_5.json (reproduces the tree hashes)"},
    "not_claimed": ["COMP-1.5 signed off by the owner (implemented; awaiting owner sign-off)", "TRIAGE-2.4 or DL-2.0 implemented",
                    "the experiment (E1, E2, E3) executed", "any empirical validation", "held-out scenarios exist",
                    "Sysmon, PowerShell 4104 or EDR field names verified",
                    "session liveness or the target-process logon session established by any registered field"],
    "assumptions": "AS-1 ... AS-7 in doc §14.2 (unchanged in revision 4.7)",
}


def build() -> dict:
    now = static_part()
    problems = revision_scope_problems(now)
    if problems:
        raise SystemExit("REFUSING to build the revision-4.7 manifest:\n  " + "\n  ".join(problems))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    static = {k: v for k, v in now.items() if k != "protected_trees"}
    return {"manifest": "AEGIS qwen-roles research design - freeze manifest, revision 4.7", "prepared": "2026-12-19", **REGISTER,
            **static, "protected_trees": m45["protected_trees"],
            "implementation_trees_at_rev4_7_freeze": implementation_snapshot(), **dynamic_part()}


def check() -> list[str]:
    stored = json.loads(OUT.read_text(encoding="utf-8"))
    now = static_part()
    problems = [f"changed since the manifest was built: {k}" for k in now
                if k != "protected_trees" and json.dumps(now[k], sort_keys=True) != json.dumps(stored.get(k), sort_keys=True)]
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    if stored.get("protected_trees") != m45["protected_trees"]:
        problems.append("the stored protected-tree baseline is not the original revision-4.5 baseline")
    return problems + revision_scope_problems(now)


def main() -> None:
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true")
    g.add_argument("--diff-audit", action="store_true")
    a = ap.parse_args()
    if a.diff_audit:
        audit = diff_audit()
        print(json.dumps(audit, indent=1, ensure_ascii=False))
        problems = diff_audit_problems(audit)
        for p in problems:
            print("PROBLEM:", p)
        if problems:
            raise SystemExit(f"DIFF AUDIT FAILED: {len(problems)} problem(s)")
        print("DIFF AUDIT OK: revision 4.6 -> 4.7 changes exactly §5.8 (COMP-1.5), the Compromise cell of rows 1d and 3b, the "
              "Expected cell of matrix rows T:1d and T:3b, the header and §13.7")
        return
    if a.check:
        problems = check()
        for p in problems:
            print("PROBLEM:", p)
        if problems:
            raise SystemExit(f"CHECK FAILED: {len(problems)} problem(s)")
        print("CHECK OK: revision-4.7 static hashes match; revision 4.6 reproduced from its archive and revision 4.5 preserved; "
              "the diff audit shows only the approved changes; strict trees equal the original baseline")
        return
    if OUT.exists():
        raise SystemExit(f"REFUSING: {OUT.name} exists (a frozen manifest is never rebuilt in place)")
    m = build()
    lit = m["consistency_audit_literal"]
    bad = [k for k in ("consistency_audit_rev4_7_review", "consistency_audit_rev4_6_historical", "builder_check")
           if m[k]["exit_code"] != 0]
    if m["consistency_audit_rev4_6_historical"]["exit_code_with_rev4_6_review"] != 0:
        bad.append("consistency_audit_rev4_6_historical (revision-4.6 review)")
    if not lit["expected_differences_only"]:
        bad.append("consistency_audit_literal (unexpected problems)")
    if bad or m["builder_selftest"]["exit_code"] != 0 or m["builder_selftest"]["failed"]:
        raise SystemExit(f"audit, check or self-test failed ({bad}): manifest not written")
    OUT.write_bytes((json.dumps(m, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
    print(OUT.relative_to(ROOT).as_posix(), "sha256:", sha_file(OUT))


if __name__ == "__main__":
    main()
