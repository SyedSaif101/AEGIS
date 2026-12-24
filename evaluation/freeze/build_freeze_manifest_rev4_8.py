"""Builds the FREEZE MANIFEST of research-design revision 4.8 (`freeze_manifest_rev4_8.json`).

Revision 4.8 (owner approval 2026-12-22; reconciliation of the TRIAGE-2.4 gold expectations of row 8c and draft D4, finding FD-T1)
changes only:
  1. §5.10 row 8c: Triage `high` -> `medium` (Combination, Verdict, Compromise and Path cells unchanged) and one explanatory note
     paragraph after the §5.10 table;
  2. §5.12 matrix rows (TI-U3, D4) and (TI-U3, T:8c): Expected `insufficient_evidence / undetermined / high` ->
     `insufficient_evidence / undetermined / medium` (Rule, Statement and Case cells unchanged);
  3. the draft-version references of the current dataset (drafts v7 -> v8; §5.12 preamble, §3.2, §3.4, §11, the §0 check list and the
     readiness checklist) and §10.1 (the v8 file, builder and hash; draft D4's gold triage `high` -> `medium`);
plus the history (design header note and §13.8) and the new manual review `docs/policy_table_review_rev4_8.md`.
§5.9 (TRIAGE-2.4), the other five policy sections, the taxonomy and the other rows are byte-identical to revision 4.7.

What this builder guarantees before it writes anything:
  * HASHING METHOD - every hash is computed with the revision-4.5 generator's own functions (`build_freeze_manifest.py`, imported
    read-only: never modified, never executed as a script), so all four revisions use one method;
  * REVISION 4.7 PRESERVED AND INDEPENDENTLY VERIFIABLE - the revision-4.7 manifest, record, builder and manual review are
    byte-identical, and the archived design document `docs/archive/experiment_design_qwen_roles_rev4_7.md` reproduces the WHOLE
    revision-4.7 manifest: the revision-4.7 builder (imported read-only; never modified or executed as a script) recomputes its
    static part with its design-document path pointed at the archive, and every key must equal the stored revision-4.7 manifest
    (which in turn reproduces revision 4.6 from its archive, and revision 4.5 through it). Drafts v7 and builder v7 are preserved
    historical artefacts;
  * SCOPE - an explicit, machine-checkable diff audit of revision 4.7 -> 4.8 (`diff_audit()`, stored in the manifest as
    `diff_audit_vs_rev4_7` and recomputed by every check): which policy sections, decision-table cells, matrix cells and document
    regions changed. Anything outside the approved changes and the history is refused;
  * PROTECTED TREES - the ORIGINAL protected-tree baseline of the revision-4.5 freeze (2026-11-30) is carried forward unchanged
    as `protected_trees`; the strict trees must still equal it. The implementation trees at the 4.8 freeze are recorded
    SEPARATELY as an informational snapshot, never as a baseline.

Builder v7 (`build_drafts_v7.py`) is preserved: its `--check` and `--selftest` still apply. Its `--audit-doc` compares the ACTIVE
design document with the v7 drafts and the revision-4.5 review; against revision 4.8 it reports exactly four differences (review
rows 1d and 3b: revision 4.7; review row 8c and matrix (TI-U3, D4) against v7's gold: revision 4.8), and this builder requires
exactly those four. The v8 builder's audit (against the revision-4.8 review) must pass; builder v7's audit run in memory against the
archived revision-4.7 document and its revision-4.7 review must pass (the historical revision is still consistent).

    python -I evaluation/freeze/build_freeze_manifest_rev4_8.py               # build; refuses to overwrite an existing manifest
    python -I evaluation/freeze/build_freeze_manifest_rev4_8.py --check       # recompute the static part and compare
    python -I evaluation/freeze/build_freeze_manifest_rev4_8.py --diff-audit  # print the revision 4.7 -> 4.8 diff audit (JSON)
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
DRAFTS_DIR = ROOT / "evaluation" / "scenarios" / "drafts_for_review"
OUT = FREEZE / "freeze_manifest_rev4_8.json"
GENERATOR_REV4_5 = FREEZE / "build_freeze_manifest.py"
BUILDER_REV4_7 = FREEZE / "build_freeze_manifest_rev4_7.py"
REV4_5_MANIFEST = FREEZE / "freeze_manifest_rev4_5.json"
REV4_6_MANIFEST = FREEZE / "freeze_manifest_rev4_6.json"
REV4_7_MANIFEST = FREEZE / "freeze_manifest_rev4_7.json"
REV4_7_RECORD = FREEZE / "freeze_record_rev4_7.json"
REV4_7_ARCHIVE = ROOT / "docs" / "archive" / "experiment_design_qwen_roles_rev4_7.md"
REV4_7_REVIEW = ROOT / "docs" / "policy_table_review_rev4_7.md"
REV4_6_ARCHIVE = ROOT / "docs" / "archive" / "experiment_design_qwen_roles_rev4_6.md"      # read by the revision-4.7 builder
REV4_6_REVIEW = ROOT / "docs" / "policy_table_review_rev4_6.md"
PUBLIC_BASELINE = FREEZE / "public_baseline_rev4_5.json"
REV4_7_SHA256 = {
    "manifest": "bdb1e8de230e265cbb48936299d13e1142a3995c422e2429b485537397d8e9b7",
    "record": "cb359780515dfe083fc189110027555e99e8117ca3a1e8a30a8ee1c33e64501f",
    "builder": "3191fb2b48750300a9e2967998de3d610b2c49b2aa152e9902072fadac8c9688",
    "archived_design_document": "5817dfb7a508db14b465d509e0164a503234503ac9f699306fe4d64b1a408f7f",
    "manual_review": "4012bfcd9f6b1800fe9194fbb29cbda678d8ef283ac00b2a903f93e842f1d674",
}
DRAFTS_V7_SHA256 = "01d52c4279e7a2dcce1d9520195e1f37843284e5aafe35935566f374ce95becf"
BUILDER_V7_SHA256 = "2bacf42b225bdc187fcd0b60a47e5c149b6e5f00bbcb316d2cde8263ffaa8030"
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


GEN = _load("aegis_freeze_generator_rev4_5_for_rev4_8", GENERATOR_REV4_5)
DOC = GEN.DOC
REVIEW = ROOT / "docs" / "policy_table_review_rev4_8.md"
DRAFTS = DRAFTS_DIR / "qwen_roles_drafts_v8.json"
BUILDER = DRAFTS_DIR / "build_drafts_v8.py"
BUILDER_V7 = DRAFTS_DIR / "build_drafts_v7.py"
DRAFTS_V7 = DRAFTS_DIR / "qwen_roles_drafts_v7.json"
POLICIES = GEN.POLICIES
PROTECTED = GEN.PROTECTED
STRICT_TREES = ("evaluation/results", "reports", "datasets/manifests")
IMPLEMENTATION_TREES = ("aegis", "tests", "scripts")
POLICY_SPEC_HASH_METHOD = ("sha256 of the exact UTF-8 text of the listed design-document sections (heading line up to the next "
                           "level-2/3 heading; for DL-2.0 the bold paragraph up to the next blank line), concatenated in order")

# ---- the approved revision-4.8 change set (anything else is refused)
TABLE_CELLS = ("#", "Combination", "Verdict", "Compromise", "Triage", "Path")
MATRIX_CELLS = ("Rule", "Statement", "Case", "Expected")
TABLE_CHANGES = {"8c": ("Triage", "high", "medium")}                                      # row -> (cell, was, now)
MATRIX_OLD = "insufficient_evidence / undetermined / high"
MATRIX_NEW = "insufficient_evidence / undetermined / medium"
MATRIX_CHANGES = {("TI-U3", "D4"): (MATRIX_OLD, MATRIX_NEW), ("TI-U3", "T:8c"): (MATRIX_OLD, MATRIX_NEW)}   # (rule, case) -> (was, now)
TITLE_REV4_8 = "# Experiment design: constrained roles for qwen3:4b — revision 4.8"
NOTE_PREFIX = "**Note on row 8c and draft D4 (revision 4.8).**"
RENAMES = (("build_drafts_v8", "build_drafts_v7"), ("Drafts v8", "Drafts v7"), ("drafts v8", "drafts v7"), ("draft v8", "draft v7"),
           ("v8 drafts", "v7 drafts"))
CHANGED_POLICIES: tuple[str, ...] = ()                                                    # no policy section changes (TRIAGE-2.4 = §5.9 included)
EXPECTED_V7_AUDIT_PROBLEMS = (                  # builder v7 (preserved) against the ACTIVE document: its review is the revision-4.5 one
    "PROBLEM: matrix TI-U3 D4: expected ('insufficient_evidence', 'undetermined', 'medium'), document/draft gives "
    "('insufficient_evidence', 'undetermined', 'high')",
    "PROBLEM: review report row 1d: ('malicious', 'confirmed', 'critical') != table ('malicious', 'probable', 'critical')",
    "PROBLEM: review report row 3b: ('malicious', 'confirmed', 'critical') != table ('malicious', 'probable', 'critical')",
    "PROBLEM: review report row 8c: ('insufficient_evidence', 'undetermined', 'high') != table "
    "('insufficient_evidence', 'undetermined', 'medium')",
)

_B47 = _load("aegis_freeze_builder_rev4_7_constants", BUILDER_REV4_7)
HISTORICAL = {**_B47.HISTORICAL,
              "docs/archive/experiment_design_qwen_roles_rev4_7.md": REV4_7_SHA256["archived_design_document"],
              "docs/policy_table_review_rev4_7.md": REV4_7_SHA256["manual_review"],
              "evaluation/freeze/freeze_manifest_rev4_7.json": REV4_7_SHA256["manifest"],
              "evaluation/freeze/freeze_record_rev4_7.json": REV4_7_SHA256["record"],
              "evaluation/freeze/build_freeze_manifest_rev4_7.py": REV4_7_SHA256["builder"],
              "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v7.json": DRAFTS_V7_SHA256,
              "evaluation/scenarios/drafts_for_review/build_drafts_v7.py": BUILDER_V7_SHA256}
del _B47


def sha_file(p: Path) -> str:
    return GEN.sha_file(p)


def rev4_7_builder():
    """A fresh, read-only instance of the revision-4.7 builder whose design document is the ARCHIVED revision-4.7 document
    (module attributes only: the builder file is never modified). Its revision-4.6 archive / review paths are those of this module,
    so that a copy substituted here reaches the nested revision-4.6 history check."""
    b = _load("aegis_freeze_builder_rev4_7_historical", BUILDER_REV4_7)
    b.DOC = REV4_7_ARCHIVE
    b.REV4_6_ARCHIVE = REV4_6_ARCHIVE
    b.REV4_6_REVIEW = REV4_6_REVIEW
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


def _without_note(lines: list[str]) -> list[str]:
    """The lines without the revision-4.8 note paragraph and the one blank line that follows it."""
    s = next((i for i, ln in enumerate(lines) if ln.startswith(NOTE_PREFIX)), None)
    if s is None:
        return lines
    e = next((i for i in range(s, len(lines)) if not lines[i].strip()), len(lines) - 1)
    return lines[:s] + lines[e + 1:]


def _bounds(lines: list[str], start_prefix: str, end_prefix: str) -> tuple[int, int]:
    s = next(i for i, ln in enumerate(lines) if ln.startswith(start_prefix))
    e = next(i for i, ln in enumerate(lines) if i > s and ln.startswith(end_prefix))
    return s, e


def _to_v7(line: str) -> str:
    for new, old in RENAMES:
        line = line.replace(new, old)
    return line


def _is_matrix_change(old_line: str, new_line: str) -> bool:
    return any(old_line.startswith(f"| {rule} | ") and f" | {case} | " in old_line
               and new_line.startswith(f"| {rule} | ") and f" | {case} | " in new_line for rule, case in MATRIX_CHANGES)


def _region(old: list[str], new: list[str], tag: str, i1: int, i2: int, j1: int, j2: int) -> str:
    """Name the declared revision-4.8 region a difflib opcode lies in, or 'UNDECLARED'."""
    removed, added = old[i1:i2], new[j1:j2]
    body = [ln for ln in added if ln.strip()]
    if i1 == 0 and j1 == 0 and removed == [old[0]] and added and added[0].startswith(TITLE_REV4_8) \
            and added[1:2] == [""] and len(added) > 2 and added[2].startswith("**Revision 4.8 ") and all(ln.strip() for ln in added[2:]):
        return "header: title and revision-4.8 note"
    if tag == "replace" and len(removed) == 1 and len(added) == 1 and removed[0].startswith("| 8c | ") and added[0].startswith("| 8c | "):
        return "§5.10 row 8c"
    o510, o511 = _bounds(old, "### 5.10 ", "### 5.11 ")
    if tag == "insert" and o510 < i1 <= o511 and body and body[0].startswith(NOTE_PREFIX) and added[-1] == "":
        return "§5.10 note on row 8c and draft D4"
    if tag == "replace" and len(removed) == len(added) and all(_is_matrix_change(r, a) for r, a in zip(removed, added)):
        return "§5.12 matrix rows (TI-U3, D4) and (TI-U3, T:8c)"
    o101, o102 = _bounds(old, "### 10.1 ", "### 10.2 ")
    n101, n102 = _bounds(new, "### 10.1 ", "### 10.2 ")
    if o101 <= i1 and i2 <= o102 and n101 <= j1 and j2 <= n102:
        return "§10.1 drafts v8"
    o137 = next(i for i, ln in enumerate(old) if ln.startswith("### 13.7 "))
    o14 = next(i for i, ln in enumerate(old) if ln.startswith("## 14. "))
    if tag == "insert" and o137 < i1 <= o14 and body and body[0].startswith("### 13.8 Revision 4.8") \
            and all(ln.startswith("|") for ln in body[1:]):
        return "§13.8 history"
    if tag == "replace" and len(removed) == len(added) and all(_to_v7(a) == r for r, a in zip(removed, added)):
        return "draft-version reference (v7 -> v8)"
    return "UNDECLARED"


def _section_10_1(text: str) -> dict:
    """§10.1's draft table: row -> cells; and the lines around it, as a dictionary the audit compares."""
    lines = text.split("\n")
    s, e = _bounds(lines, "### 10.1 ", "### 10.2 ")
    rows = {}
    for ln in lines[s:e]:
        m = re.match(r"^\| (D[1-5]) ", ln)
        if m:
            rows[m.group(1)] = [c.strip() for c in ln.strip().strip("|").split(" | ")]
    return rows


def diff_audit(old_text: str | None = None, new_text: str | None = None) -> dict:
    """The revision 4.7 -> 4.8 diff, cell by cell and region by region. Deterministic; stored in the manifest."""
    old_text = REV4_7_ARCHIVE.read_text(encoding="utf-8") if old_text is None else old_text
    new_text = DOC.read_text(encoding="utf-8") if new_text is None else new_text
    pol = {}
    for pid, markers in POLICIES.items():
        h = [GEN.sha_bytes("".join(GEN.section(t, m) for m in markers).encode("utf-8")) for t in (old_text, new_text)]
        pol[pid] = {"rev4_7": h[0], "rev4_8": h[1], "changed": h[0] != h[1]}
    other = {}
    for marker in ("### 5.3 ", "### 5.9 ", "### 5.10 ", "### 5.12 "):
        h = [GEN.sha_bytes(GEN.section(t, marker).encode("utf-8")) for t in (old_text, new_text)]
        other[marker.strip()] = {"rev4_7": h[0], "rev4_8": h[1], "changed": h[0] != h[1]}
    t_old, t_new = GEN.section(old_text, "### 5.10 "), GEN.section(new_text, "### 5.10 ")
    r_old, r_new = _rows(t_old), _rows(t_new)
    changed_rows = {}
    for rid in sorted(set(r_old) | set(r_new)):
        a, b = r_old.get(rid), r_new.get(rid)
        if a != b:
            cells = [TABLE_CELLS[k] for k in range(6) if a[k] != b[k]] if a and b and len(a) == len(b) == 6 else ["ROW"]
            changed_rows[rid] = {"cells_changed": cells, "rev4_7": dict(zip(TABLE_CELLS, a)) if a else None,
                                 "rev4_8": dict(zip(TABLE_CELLS, b)) if b else None}
    same_rows = [rid for rid in r_new if rid in r_old and r_old[rid] == r_new[rid]]
    rx_row = r"^\| \d+[a-z]? \| "
    old_non, new_non = _non_table(t_old, rx_row), _non_table(t_new, rx_row)
    verdict_compromise_same = all(r_old[r][2:4] == r_new[r][2:4] for r in r_new if r in r_old and len(r_old[r]) == len(r_new[r]) == 6)
    triage_other_same = all(r_old[r][4] == r_new[r][4] for r in r_new if r in r_old and r not in TABLE_CHANGES and len(r_old[r]) == len(r_new[r]) == 6)
    m_old, m_new = GEN.section(old_text, "### 5.12 "), GEN.section(new_text, "### 5.12 ")
    x_old, x_new = _matrix(m_old), _matrix(m_new)
    changed_matrix = []
    for k in range(max(len(x_old), len(x_new))):
        a = x_old[k] if k < len(x_old) else None
        b = x_new[k] if k < len(x_new) else None
        if a != b:
            cells = [MATRIX_CELLS[c] for c in range(4) if a[c] != b[c]] if a and b and len(a) == len(b) == 4 else ["ROW"]
            changed_matrix.append({"index": k, "rule": (b or a)[0] if (b or a) else None,
                                   "case": (b or a)[2] if (b or a) and len(b or a) > 2 else None, "cells_changed": cells,
                                   "rev4_7": dict(zip(MATRIX_CELLS, a)) if a else None,
                                   "rev4_8": dict(zip(MATRIX_CELLS, b)) if b else None})
    rx_mx = r"^\| [A-Za-z0-9-]+ \| .+ \| (T:\w+|D\d) \| "
    d_old, d_new = _section_10_1(old_text), _section_10_1(new_text)
    old_l, new_l = old_text.split("\n"), new_text.split("\n")
    regions = []
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=old_l, b=new_l, autojunk=False).get_opcodes():
        if tag != "equal":
            regions.append({"tag": tag, "rev4_7_lines": [i1 + 1, i2], "rev4_8_lines": [j1 + 1, j2],
                            "region": _region(old_l, new_l, tag, i1, i2, j1, j2)})
    return {
        "method": ("difflib.SequenceMatcher(autojunk=False) over the lines of the archived revision-4.7 document and the active "
                   "document; §5.10 / §5.12 / §10.1 compared cell by cell; policy sections hashed with the revision-4.5 generator"),
        "rev4_7_document": {"path": REV4_7_ARCHIVE.relative_to(ROOT).as_posix(), "sha256": GEN.sha_bytes(old_text.encode("utf-8"))},
        "rev4_8_document": {"path": "docs/experiment_design_qwen_roles.md", "sha256": GEN.sha_bytes(new_text.encode("utf-8"))},
        "policy_sections": pol,
        "other_sections": other,
        "decision_table": {"rows_rev4_7": len(r_old), "rows_rev4_8": len(r_new), "rows_unchanged": len(same_rows),
                           "preamble_unchanged": t_old.split("\n")[:4] == t_new.split("\n")[:4],
                           "non_row_lines_unchanged_except_the_note": old_non == _without_note(new_non),
                           "note_present_once": sum(1 for ln in new_non if ln.startswith(NOTE_PREFIX)) == 1,
                           "verdict_and_compromise_of_every_row_unchanged": verdict_compromise_same,
                           "triage_of_every_other_row_unchanged": triage_other_same,
                           "changed_rows": changed_rows},
        "consistency_matrix": {"rows_rev4_7": len(x_old), "rows_rev4_8": len(x_new),
                               "non_row_lines_unchanged_except_the_draft_version": (
                                   _non_table(m_old, rx_mx) == [_to_v7(ln) for ln in _non_table(m_new, rx_mx)]),
                               "changed_rows": changed_matrix},
        "section_10_1": {"rows_unchanged": sorted(k for k in d_new if k in d_old and d_old[k] == d_new[k]),
                         "rows_changed": {k: {"rev4_7": d_old.get(k), "rev4_8": d_new.get(k)} for k in sorted(set(d_old) | set(d_new))
                                          if d_old.get(k) != d_new.get(k)}},
        "document_regions": regions,
    }


def diff_audit_problems(audit: dict) -> list[str]:
    """The revision-4.8 change boundary, checked on the diff audit."""
    p = []
    changed_pol = sorted(k for k, v in audit["policy_sections"].items() if v["changed"])
    if changed_pol != sorted(CHANGED_POLICIES):
        p.append(f"revision 4.8 changed the policy sections {changed_pol}; no policy section (including TRIAGE-2.4, §5.9) may change")
    for marker in ("### 5.3", "### 5.9"):
        if audit["other_sections"][marker]["changed"]:
            p.append(f"revision 4.8 changed the section {marker} (taxonomy §5.3 and TRIAGE-2.4 §5.9 must be byte-identical)")
    dt = audit["decision_table"]
    if dt["rows_rev4_7"] != 61 or dt["rows_rev4_8"] != 61 or dt["rows_unchanged"] != 60:
        p.append(f"decision table: row counts {dt['rows_rev4_7']} -> {dt['rows_rev4_8']}, unchanged {dt['rows_unchanged']} (want 61, 61, 60)")
    if not dt["preamble_unchanged"] or not dt["non_row_lines_unchanged_except_the_note"] or not dt["note_present_once"]:
        p.append("decision table: the §5.10 preamble or another non-row line changed, or the revision-4.8 note is not present exactly once")
    if not dt["verdict_and_compromise_of_every_row_unchanged"]:
        p.append("decision table: a Verdict or Compromise cell changed")
    if not dt["triage_of_every_other_row_unchanged"]:
        p.append("decision table: the Triage cell of a row other than 8c changed")
    if sorted(dt["changed_rows"]) != sorted(TABLE_CHANGES):
        p.append(f"decision table: rows other than 8c changed (or 8c is unchanged): {sorted(dt['changed_rows'])}")
    for rid, (cell, was, now) in TABLE_CHANGES.items():
        c = dt["changed_rows"].get(rid)
        if c is not None and (c["cells_changed"] != [cell] or (c["rev4_7"][cell], c["rev4_8"][cell]) != (was, now)):
            p.append(f"decision table: row {rid} may change only its {cell} cell, {was} -> {now} (got {c['cells_changed']})")
    mx = audit["consistency_matrix"]
    if mx["rows_rev4_7"] != 72 or mx["rows_rev4_8"] != 72 or not mx["non_row_lines_unchanged_except_the_draft_version"]:
        p.append("consistency matrix: the row count or a non-row line changed")
    got = {(c["rule"], c["case"]): c for c in mx["changed_rows"]}
    if sorted(got) != sorted(MATRIX_CHANGES) or len(mx["changed_rows"]) != len(MATRIX_CHANGES):
        p.append("consistency matrix: rows other than (TI-U3, D4) and (TI-U3, T:8c) changed (or they are unchanged): "
                 f"{[(c['rule'], c['case']) for c in mx['changed_rows']]}")
    for key, (was, now) in MATRIX_CHANGES.items():
        c = got.get(key)
        if c is not None and (c["cells_changed"] != ["Expected"] or (c["rev4_7"]["Expected"], c["rev4_8"]["Expected"]) != (was, now)):
            p.append(f"consistency matrix: {key} may change only its Expected cell, {was} -> {now} (got {c['cells_changed']})")
    s = audit["section_10_1"]
    if sorted(s["rows_changed"]) != ["D4"] or s["rows_unchanged"] != ["D1", "D2", "D3", "D5"]:
        p.append(f"§10.1: only the D4 row may change; changed {sorted(s['rows_changed'])}, unchanged {s['rows_unchanged']}")
    else:
        was, now = s["rows_changed"]["D4"]["rev4_7"], s["rows_changed"]["D4"]["rev4_8"]
        if was is None or now is None or len(was) != len(now) or [i for i in range(len(was)) if was[i] != now[i]] != [1] \
                or (was[1], now[1]) != ("insufficient_evidence / undetermined / high", "insufficient_evidence / undetermined / medium"):
            p.append("§10.1: the D4 row may change only its gold cell, `... / high` -> `... / medium`")
    for r in audit["document_regions"]:
        if r["region"] == "UNDECLARED":
            p.append(f"design document: undeclared change at revision-4.7 lines {r['rev4_7_lines'][0]}-{r['rev4_7_lines'][1]} "
                     f"(revision 4.8 lines {r['rev4_8_lines'][0]}-{r['rev4_8_lines'][1]})")
    names = {r["region"] for r in audit["document_regions"]}
    for need in ("header: title and revision-4.8 note", "§5.10 row 8c", "§5.10 note on row 8c and draft D4",
                 "§5.12 matrix rows (TI-U3, D4) and (TI-U3, T:8c)", "§10.1 drafts v8", "§13.8 history"):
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
        "design_document": {"path": "docs/experiment_design_qwen_roles.md", "revision": "4.8", "sha256": sha_file(DOC)},
        "policy_specifications": policy,
        "policy_spec_hash_method": POLICY_SPEC_HASH_METHOD,
        "taxonomy": {"doc_section": "### 5.3", "doc_section_sha256": GEN.sha_bytes(GEN.section(text, "### 5.3 ").encode("utf-8")),
                     "canonical_json_sha256": GEN.sha_bytes(taxonomy_json),
                     "labels": sum(len(v) for v in drafts["taxonomy"].values()),
                     "canonical_json_method": "json.dumps(drafts_v8['taxonomy'], sort_keys=True, ensure_ascii=False), UTF-8"},
        "decision_table": {"doc_section": "### 5.10", "sha256": GEN.sha_bytes(GEN.section(text, "### 5.10 ").encode("utf-8"))},
        "consistency_matrix": {"doc_section": "### 5.12", "sha256": GEN.sha_bytes(GEN.section(text, "### 5.12 ").encode("utf-8"))},
        "manual_policy_review": {"path": "docs/policy_table_review_rev4_8.md",
                                 "sha256": sha_file(REVIEW) if REVIEW.is_file() else "missing",
                                 "nature": ("hand derivation of every decision-table row; a reasoned review, not a test. Identical to "
                                            "the revision-4.7 review except its title, a revision-4.8 note and row 8c")},
        "drafts": {"path": DRAFTS.relative_to(ROOT).as_posix(), "sha256": sha_file(DRAFTS),
                   "role": "development / policy-validation cases; NOT held-out data", "scenarios": len(drafts["scenarios"])},
        "draft_builder": {"path": BUILDER.relative_to(ROOT).as_posix(), "sha256": sha_file(BUILDER)},
        "historical_artefacts": hist,
        "diff_audit_vs_rev4_7": audit,
        "protected_trees": {rel: GEN.tree_hash(rel) for rel in PROTECTED},     # LIVE state; the manifest stores the baseline
    }


def rev4_7_history_problems() -> list[str]:
    """Revision 4.7 is preserved and independently verifiable: its manifest, record, builder, review and archived design document
    are byte-identical, and the revision-4.7 builder, run read-only on the archive, reproduces every key of the stored revision-4.7
    manifest (which itself reproduces revision 4.6 from its archive and preserves revision 4.5)."""
    problems = []
    for name, path in (("manifest", REV4_7_MANIFEST), ("record", REV4_7_RECORD), ("builder", BUILDER_REV4_7),
                       ("archived_design_document", REV4_7_ARCHIVE), ("manual_review", REV4_7_REVIEW)):
        if not path.is_file() or sha_file(path) != REV4_7_SHA256[name]:
            problems.append(f"revision 4.7 history: {name} missing or changed ({path.relative_to(ROOT).as_posix()})")
    for path, want, label in ((DRAFTS_V7, DRAFTS_V7_SHA256, "drafts v7"), (BUILDER_V7, BUILDER_V7_SHA256, "builder v7")):
        if not path.is_file() or sha_file(path) != want:
            problems.append(f"revision 4.7 history: {label} missing or changed ({path.relative_to(ROOT).as_posix()})")
    if problems:
        return problems
    rec = json.loads(REV4_7_RECORD.read_text(encoding="utf-8"))
    if rec.get("status") != "FROZEN" or rec["frozen_manifest"]["sha256"] != REV4_7_SHA256["manifest"] \
            or rec["manifest_generator"]["sha256"] != REV4_7_SHA256["builder"]:
        problems.append("revision 4.7 history: the revision-4.7 record is not FROZEN or names a different manifest or builder")
    m47 = json.loads(REV4_7_MANIFEST.read_text(encoding="utf-8"))
    if m47["design_document"]["sha256"] != REV4_7_SHA256["archived_design_document"]:
        problems.append("revision 4.7 history: the archive is not the frozen revision-4.7 design document")
    b47 = rev4_7_builder()
    now47 = b47.static_part()
    for key in now47:
        if key != "protected_trees" and json.dumps(now47[key], sort_keys=True) != json.dumps(m47.get(key), sort_keys=True):
            problems.append(f"revision 4.7 history: the archived document and preserved artefacts no longer reproduce {key}")
    # revision-4.7 scope (and, inside it, revisions 4.6 and 4.5) on the archive; strict trees are checked by the active revision
    for q in b47.revision_scope_problems(now47):
        if q.startswith("strict protected"):
            continue
        problems.append(q if q.startswith(("revision 4.6 history:", "revision 4.5 history:")) else f"revision 4.7 history: {q}")
    return problems


def revision_scope_problems(now: dict | None = None) -> list[str]:
    """Revision 4.8 changes only what was approved (see the module docstring)."""
    problems = rev4_7_history_problems()
    if problems:
        return problems
    now = now or static_part()
    m47 = json.loads(REV4_7_MANIFEST.read_text(encoding="utf-8"))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    if json.dumps(now["policy_spec_hash_method"]) != json.dumps(m47["policy_spec_hash_method"]):
        problems.append("revision 4.8 changed policy_spec_hash_method, which must equal revision 4.7")
    tax_new = {k: v for k, v in now["taxonomy"].items() if k != "canonical_json_method"}
    tax_old = {k: v for k, v in m47["taxonomy"].items() if k != "canonical_json_method"}
    if json.dumps(tax_new, sort_keys=True) != json.dumps(tax_old, sort_keys=True):
        problems.append("revision 4.8 changed the taxonomy (section or canonical JSON hash), which must equal revision 4.7 (and drafts v7)")
    for pid, v in now["policy_specifications"].items():
        if json.dumps(v, sort_keys=True) != json.dumps(m47["policy_specifications"][pid], sort_keys=True):
            problems.append(f"revision 4.8 changed the policy section {pid}, which must equal revision 4.7")
    audit = now["diff_audit_vs_rev4_7"]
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
    """INFORMATIONAL: the implementation trees at the revision-4.8 freeze, relative to the original baseline (never a baseline)."""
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


_PROBE = ("import importlib.util,sys; from pathlib import Path; s=importlib.util.spec_from_file_location('bx', sys.argv[1]); "
          "b=importlib.util.module_from_spec(s); s.loader.exec_module(b); b.DESIGN_DOC=Path(sys.argv[2]); "
          "b.REVIEW_DOC=Path(sys.argv[3]); b.audit_doc()")


def dynamic_part() -> dict:
    py = sys.executable
    keep = ("decision-table", "NOTE: review", "NOTE: row 8g", "AUDIT", "PROBLEM")
    rc_a, out_a = _run([py, "-I", str(BUILDER), "--audit-doc"])
    rc_s, out_s = _run([py, "-I", str(BUILDER), "--selftest"])
    rc_c, out_c = _run([py, "-I", str(BUILDER), "--check"])
    rc_l, out_l = _run([py, "-I", str(BUILDER_V7), "--audit-doc"])
    problems_l = [ln for ln in out_l.splitlines() if ln.startswith("PROBLEM")]
    rc_h, out_h = _run([py, "-I", "-c", _PROBE, str(BUILDER_V7), str(REV4_7_ARCHIVE), str(REV4_7_REVIEW)])
    rc_7c, out_7c = _run([py, "-I", str(BUILDER_V7), "--check"])
    rc_7s, out_7s = _run([py, "-I", str(BUILDER_V7), "--selftest"])
    return {
        "consistency_audit_v8": {
            "command": "build_drafts_v8.py --audit-doc (reads docs/policy_table_review_rev4_8.md and the v8 drafts)",
            "exit_code": rc_a, "result_lines": [ln for ln in out_a.splitlines() if ln.startswith(keep)],
            "meaning": "revision 4.8: the decision table, matrix, revision-4.8 review and v8 drafts agree (consistency only)"},
        "consistency_audit_v7_literal": {
            "command": "build_drafts_v7.py --audit-doc (preserved builder v7; it reads the ACTIVE document and the revision-4.5 review)",
            "exit_code": rc_l, "result_lines": [ln for ln in out_l.splitlines() if ln.startswith(keep)],
            "expected_differences_only": rc_l != 0 and tuple(sorted(problems_l)) == tuple(sorted(EXPECTED_V7_AUDIT_PROBLEMS)),
            "meaning": ("builder v7 is preserved and audits the revision-4.5 review and v7's own gold: against revision 4.8 it reports "
                        "exactly four differences - review rows 1d and 3b (revision 4.7), review row 8c and the matrix row (TI-U3, D4) "
                        "against v7's D4 gold (revision 4.8) - and nothing else. Consistency only, not policy correctness")},
        "consistency_audit_rev4_7_historical": {
            "command": ("build_drafts_v7.audit_doc() in memory with DESIGN_DOC = docs/archive/experiment_design_qwen_roles_rev4_7.md "
                        "and REVIEW_DOC = docs/policy_table_review_rev4_7.md (builder file unchanged)"),
            "exit_code": rc_h, "result_lines": [ln for ln in out_h.splitlines() if ln.startswith(keep)],
            "meaning": "the archived revision 4.7 is still consistent with drafts v7 and its own review"},
        "builder_v8_check": {"command": "build_drafts_v8.py --check", "exit_code": rc_c,
                             "result": out_c.strip().splitlines()[-1] if out_c.strip() else ""},
        "builder_v8_selftest": {"command": "build_drafts_v8.py --selftest", "exit_code": rc_s,
                                "passed": sum(1 for ln in out_s.splitlines() if ln.startswith("PASS")),
                                "failed": sum(1 for ln in out_s.splitlines() if ln.startswith("FAIL")),
                                "meaning": "scenario construction, validators and source-record helper semantics; NOT policy correctness"},
        "builder_v7_check": {"command": "build_drafts_v7.py --check", "exit_code": rc_7c,
                             "result": out_7c.strip().splitlines()[-1] if out_7c.strip() else ""},
        "builder_v7_selftest": {"command": "build_drafts_v7.py --selftest", "exit_code": rc_7s,
                                "passed": sum(1 for ln in out_7s.splitlines() if ln.startswith("PASS")),
                                "failed": sum(1 for ln in out_7s.splitlines() if ln.startswith("FAIL"))},
        "test_suite": "not recorded in the manifest (some tests read this manifest); the results at application are in the freeze record",
    }


REGISTER = {
    "status": ("BUILT for the revision-4.8 freeze. Frozen status is established only by evaluation/freeze/freeze_record_rev4_8.json "
               "after evaluation/freeze/verify_frozen_spec.py passes."),
    "revision": "4.8",
    "approval": ("owner approval 2026-12-22 (reconciliation of the TRIAGE-2.4 gold expectations of row 8c and draft D4, finding FD-T1; "
                 "decisions D-1 .. D-5 on the revision-4.8 reconciliation plan)"),
    "supersedes": {"revision": "4.7", "manifest": "evaluation/freeze/freeze_manifest_rev4_7.json",
                   "manifest_sha256": REV4_7_SHA256["manifest"], "record": "evaluation/freeze/freeze_record_rev4_7.json",
                   "record_sha256": REV4_7_SHA256["record"], "builder": "evaluation/freeze/build_freeze_manifest_rev4_7.py",
                   "builder_sha256": REV4_7_SHA256["builder"],
                   "archived_design_document": "docs/archive/experiment_design_qwen_roles_rev4_7.md",
                   "archived_design_document_sha256": REV4_7_SHA256["archived_design_document"],
                   "manual_review": "docs/policy_table_review_rev4_7.md", "manual_review_sha256": REV4_7_SHA256["manual_review"],
                   "drafts_v7_sha256": DRAFTS_V7_SHA256, "builder_v7_sha256": BUILDER_V7_SHA256,
                   "kept": ("byte-identical (historical specification); independently verifiable with "
                            "`python -I evaluation/freeze/verify_frozen_spec.py --revision 4.7`")},
    "change_scope": [
        "design document §5.10 row 8c: Triage high -> medium (Combination, Verdict, Compromise and Path unchanged) and the explanatory "
        "note after the §5.10 table",
        "design document §5.12 matrix rows (TI-U3, D4) and (TI-U3, T:8c): Expected insufficient_evidence / undetermined / high -> "
        "insufficient_evidence / undetermined / medium",
        "design document §10.1 (drafts v8: file, builder, hash; draft D4 gold triage high -> medium) and the draft-version references "
        "of the current dataset (v7 -> v8)",
        "design document header (title and revision-4.8 note) and §13.8 (history)",
        "new drafts v8 and builder v8 (draft D4's gold triage and narrative only; D1, D2, D3, D5, all events, identifiers and the taxonomy "
        "unchanged; drafts v7 and builder v7 preserved)",
        "new manual review docs/policy_table_review_rev4_8.md (revision 4.7 review + title, revision note and row 8c)",
    ],
    "unchanged_from_rev4_7": ["all six policy sections (PROV-1.4, CTX-1.5, AGG-2.4, COMP-1.5, TRIAGE-2.4 = §5.9, DL-2.0)",
                              "taxonomy §5.3 (section and canonical JSON, equal to drafts v7's)",
                              "the other 60 decision-table rows and every Verdict and Compromise cell",
                              "the other 70 consistency-matrix rows and the Rule, Statement and Case cells of the two changed rows",
                              "drafts D1, D2, D3 and D5 and every event and scenario identifier",
                              "the input contract and the native-field register (no event type or field added)",
                              "policy version labels", "the implementation of PROV-1.4, CTX-1.5, AGG-2.4, COMP-1.5 and TRIAGE-2.4"],
    "policy_versions": ["PROV-1.4", "CTX-1.5", "AGG-2.4", "COMP-1.5", "TRIAGE-2.4", "DL-2.0"],
    "policy_version_note": "no policy section changed; every version label and spec hash equals revision 4.7's",
    "hashing_method": {"generator": "evaluation/freeze/build_freeze_manifest.py (revision 4.5, unchanged; functions reused read-only)",
                       "generator_sha256": REV4_5_SHA256["generator"]},
    "protected_tree_treatment": (
        "protected_trees below is the ORIGINAL baseline of the revision-4.5 freeze (2026-11-30), carried forward byte-for-byte from "
        "freeze_manifest_rev4_5.json (as revisions 4.6 and 4.7 did); it is never replaced by current hashes. Strict trees "
        "(evaluation/results, reports, datasets/manifests) must equal it. Implementation trees (aegis, tests, scripts) are compared "
        "with it and reported (authorised implementation adds and changes files there). implementation_trees_at_rev4_8_freeze is an "
        "INFORMATIONAL snapshot of the implementation trees when this manifest was built, relative to the same baseline; it is not "
        "a baseline."),
    "protected_trees_baseline_source": {"manifest": "evaluation/freeze/freeze_manifest_rev4_5.json",
                                        "manifest_sha256": REV4_5_SHA256["manifest"], "snapshot_date": "2026-11-30",
                                        "per_file_list": "evaluation/freeze/public_baseline_rev4_5.json (reproduces the tree hashes)"},
    "not_claimed": ["TRIAGE-2.4 signed off by the owner (implemented; awaiting owner sign-off)", "DL-2.0 implemented",
                    "the experiment (E1, E2, E3) executed", "any empirical validation", "held-out scenarios exist",
                    "Sysmon (including FileVersion), PowerShell 4104 or EDR field names verified",
                    "reference-data currency established by any registered or verified field"],
    "assumptions": "AS-1 ... AS-7 in doc §14.2 (unchanged in revision 4.8)",
}


def build() -> dict:
    now = static_part()
    problems = revision_scope_problems(now)
    if problems:
        raise SystemExit("REFUSING to build the revision-4.8 manifest:\n  " + "\n  ".join(problems))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    static = {k: v for k, v in now.items() if k != "protected_trees"}
    return {"manifest": "AEGIS qwen-roles research design - freeze manifest, revision 4.8", "prepared": "2026-12-22", **REGISTER,
            **static, "protected_trees": m45["protected_trees"],
            "implementation_trees_at_rev4_8_freeze": implementation_snapshot(), **dynamic_part()}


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
        print("DIFF AUDIT OK: revision 4.7 -> 4.8 changes exactly the Triage cell of row 8c, the Expected cell of matrix rows (TI-U3, D4) "
              "and (TI-U3, T:8c), the §5.10 note, §10.1 and the draft-version references (v7 -> v8), the header and §13.8; no policy "
              "section (including §5.9) changed")
        return
    if a.check:
        problems = check()
        for p in problems:
            print("PROBLEM:", p)
        if problems:
            raise SystemExit(f"CHECK FAILED: {len(problems)} problem(s)")
        print("CHECK OK: revision-4.8 static hashes match; revision 4.7 reproduced from its archive (with revisions 4.6 and 4.5 "
              "preserved); the diff audit shows only the approved changes; strict trees equal the original baseline")
        return
    if OUT.exists():
        raise SystemExit(f"REFUSING: {OUT.name} exists (a frozen manifest is never rebuilt in place)")
    m = build()
    lit = m["consistency_audit_v7_literal"]
    bad = [k for k in ("consistency_audit_v8", "consistency_audit_rev4_7_historical", "builder_v8_check", "builder_v7_check")
           if m[k]["exit_code"] != 0]
    if not lit["expected_differences_only"]:
        bad.append("consistency_audit_v7_literal (unexpected problems)")
    for k in ("builder_v8_selftest", "builder_v7_selftest"):
        if m[k]["exit_code"] != 0 or m[k]["failed"]:
            bad.append(k)
    if bad:
        raise SystemExit(f"audit, check or self-test failed ({bad}): manifest not written")
    OUT.write_bytes((json.dumps(m, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
    print(OUT.relative_to(ROOT).as_posix(), "sha256:", sha_file(OUT))


if __name__ == "__main__":
    main()
