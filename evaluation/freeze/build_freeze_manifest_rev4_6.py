"""Builds the FREEZE MANIFEST of research-design revision 4.6 (`freeze_manifest_rev4_6.json`).

Revision 4.6 (owner approval 2026-12-15, resolution of OC-1) changes only the Combination cell of §5.10 row 15d, the scope cell of
assumption AS-1 (§14.2) and the history (design header, §13.6), and adds the manual review `docs/policy_table_review_rev4_6.md`.

What this builder guarantees before it writes anything:
  * HASHING METHOD - every hash is computed with the revision-4.5 generator's own functions (`build_freeze_manifest.py`, imported
    read-only: never modified, never executed as a script), so both revisions use one method;
  * REVISION 4.5 PRESERVED - the revision-4.5 manifest, record, generator and manual review are byte-identical, and the archived
    design document `docs/archive/experiment_design_qwen_roles_rev4_5.md` reproduces every revision-4.5 hash (document, six policy
    sections, taxonomy section, decision table, matrix);
  * SCOPE - the six policy sections, the taxonomy, the §5.12 matrix, drafts v7 and builder v7 equal revision 4.5's; §5.10 differs
    in row 15d's Combination cell only (its Verdict, Compromise, Triage and Path cells are unchanged); and the document differs
    from the archive only in the declared regions (title + revision note, row 15d, §13.6, AS-1);
  * PROTECTED TREES - the ORIGINAL protected-tree baseline of the revision-4.5 freeze (2026-11-30) is carried forward unchanged as
    `protected_trees` (it is never replaced by current hashes); the strict trees must still equal it. The state of the
    implementation trees at the 4.6 freeze is recorded SEPARATELY as an informational snapshot, never as a baseline.

    python -I evaluation/freeze/build_freeze_manifest_rev4_6.py            # build; refuses to overwrite an existing manifest
    python -I evaluation/freeze/build_freeze_manifest_rev4_6.py --check    # recompute the static part and compare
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
OUT = FREEZE / "freeze_manifest_rev4_6.json"
GENERATOR_REV4_5 = FREEZE / "build_freeze_manifest.py"
REV4_5_MANIFEST = FREEZE / "freeze_manifest_rev4_5.json"
REV4_5_RECORD = FREEZE / "freeze_record_rev4_5.json"
REV4_5_ARCHIVE = ROOT / "docs" / "archive" / "experiment_design_qwen_roles_rev4_5.md"
REV4_5_REVIEW = ROOT / "docs" / "policy_table_review_rev4_5.md"
PUBLIC_BASELINE = FREEZE / "public_baseline_rev4_5.json"
REV4_5_SHA256 = {
    "manifest": "87018c555302be46781a67422152dbaf3c72974f2ae8695d9036fb25f23c4871",
    "record": "3a20a7f2fccaeb1c9fa72536b41c523a4a90d1696e57dcbaae28272014f7f5a7",
    "generator": "cf92f94730cfb79072e35a2d8019f5812dafef009a21c9533a710adc868d0940",
}


def _load_rev4_5_generator():
    spec = importlib.util.spec_from_file_location("aegis_freeze_generator_rev4_5", GENERATOR_REV4_5)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # module level defines constants and functions only; main() is not called
    return mod


GEN = _load_rev4_5_generator()
DOC = GEN.DOC
REVIEW = ROOT / "docs" / "policy_table_review_rev4_6.md"
DRAFTS = GEN.DRAFTS
BUILDER = GEN.BUILDER
POLICIES = GEN.POLICIES
PROTECTED = GEN.PROTECTED
STRICT_TREES = ("evaluation/results", "reports", "datasets/manifests")
IMPLEMENTATION_TREES = ("aegis", "tests", "scripts")
# revision 4.5's 20 historical artefacts (sha256 prefixes) + the revision-4.5 artefacts this revision preserves (full sha256)
HISTORICAL = {**GEN.HISTORICAL,
              "docs/archive/experiment_design_qwen_roles_rev4_5.md":
                  "839c29da15d1c0f8dfb8bc35e95a3bee351a16e7a248f4926bc90768f07a4e32",
              "docs/policy_table_review_rev4_5.md": "a42318664e0fcd8689c4622270264428251212847659050fe804d156f9b4cf58",
              "evaluation/freeze/freeze_manifest_rev4_5.json": REV4_5_SHA256["manifest"],
              "evaluation/freeze/freeze_record_rev4_5.json": REV4_5_SHA256["record"],
              "evaluation/freeze/build_freeze_manifest.py": REV4_5_SHA256["generator"]}
# keys whose content must equal revision 4.5's (revision 4.6 changes no policy, taxonomy, matrix, draft or builder)
UNCHANGED_FROM_REV4_5 = ("policy_specifications", "policy_spec_hash_method", "taxonomy", "consistency_matrix", "drafts",
                         "draft_builder")
ROW_15D_FIXED_CELLS = ("malicious", "undetermined", "high", "U + U; unrelated download")


def sha_file(p: Path) -> str:
    return GEN.sha_file(p)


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
        h = sha_file(ROOT / rel)
        hist[rel] = {"sha256": h, "expected_prefix": prefix, "unchanged": h.startswith(prefix)}
    return {
        "design_document": {"path": "docs/experiment_design_qwen_roles.md", "revision": "4.6", "sha256": sha_file(DOC)},
        "policy_specifications": policy,
        "policy_spec_hash_method": ("sha256 of the exact UTF-8 text of the listed design-document sections (heading line up to the next "
                                    "level-2/3 heading; for DL-2.0 the bold paragraph up to the next blank line), concatenated in order"),
        "taxonomy": {"doc_section": "### 5.3", "doc_section_sha256": GEN.sha_bytes(GEN.section(text, "### 5.3 ").encode("utf-8")),
                     "canonical_json_sha256": GEN.sha_bytes(taxonomy_json),
                     "labels": sum(len(v) for v in drafts["taxonomy"].values()),
                     "canonical_json_method": "json.dumps(drafts_v7['taxonomy'], sort_keys=True, ensure_ascii=False), UTF-8"},
        "decision_table": {"doc_section": "### 5.10", "sha256": GEN.sha_bytes(GEN.section(text, "### 5.10 ").encode("utf-8"))},
        "consistency_matrix": {"doc_section": "### 5.12", "sha256": GEN.sha_bytes(GEN.section(text, "### 5.12 ").encode("utf-8"))},
        "manual_policy_review": {"path": "docs/policy_table_review_rev4_6.md", "sha256": sha_file(REVIEW),
                                 "nature": ("hand derivation of every decision-table row; a reasoned review, not a test. Identical to "
                                            "the revision-4.5 review except its title, a revision-4.6 note and row 15d")},
        "drafts": {"path": DRAFTS.relative_to(ROOT).as_posix(), "sha256": sha_file(DRAFTS),
                   "role": "development / policy-validation cases; NOT held-out data", "scenarios": len(drafts["scenarios"])},
        "draft_builder": {"path": BUILDER.relative_to(ROOT).as_posix(), "sha256": sha_file(BUILDER)},
        "historical_artefacts": hist,
        "protected_trees": {rel: GEN.tree_hash(rel) for rel in PROTECTED},     # LIVE state; the manifest stores the baseline
    }


def _table_rows(section_text: str) -> dict[str, str]:
    return {m.group(1): ln for ln in section_text.split("\n") for m in [re.match(r"^\| (\d+[a-z]?) \| ", ln)] if m}


def _allowed_region(old: list[str], new: list[str], tag: str, i1: int, i2: int, j1: int, j2: int) -> bool:
    """The declared revision-4.6 regions of the design document."""
    removed, added = old[i1:i2], new[j1:j2]
    if i1 == 0 and removed == [old[0]] and added and added[0].startswith("# Experiment design: constrained roles for qwen3:4b — revision 4.6"):
        return True                                                               # title + revision-4.6 note
    if len(removed) == 1 and len(added) == 1 and removed[0].startswith("| 15d | ") and added[0].startswith("| 15d | "):
        return True                                                               # row 15d
    if len(removed) == 1 and len(added) == 1 and removed[0].startswith("| AS-1 | ") and added[0].startswith("| AS-1 | "):
        return True                                                               # AS-1 scope
    if tag == "insert" and added and added[0].startswith("### 13.6 Revision 4.6") and i1 < len(old) and old[i1] == "## 14. Blockers, explicit assumptions and caveats":
        return True                                                               # §13.6, inserted just before §14
    return False


def rev4_5_history_problems() -> list[str]:
    """Revision 4.5 is preserved: its manifest, record, generator and review are byte-identical and the archived design document
    reproduces every hash of the revision-4.5 manifest."""
    problems = []
    for name, path in (("manifest", REV4_5_MANIFEST), ("record", REV4_5_RECORD), ("generator", GENERATOR_REV4_5)):
        if not path.is_file() or sha_file(path) != REV4_5_SHA256[name]:
            problems.append(f"revision 4.5 history: {name} missing or changed ({path.relative_to(ROOT).as_posix()})")
    if problems:
        return problems
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    if not REV4_5_ARCHIVE.is_file() or sha_file(REV4_5_ARCHIVE) != m45["design_document"]["sha256"]:
        return ["revision 4.5 history: the archived design document is missing or not the frozen revision-4.5 document"]
    text = REV4_5_ARCHIVE.read_text(encoding="utf-8")
    for pid, markers in POLICIES.items():
        if GEN.sha_bytes("".join(GEN.section(text, m) for m in markers).encode("utf-8")) != m45["policy_specifications"][pid]["spec_sha256"]:
            problems.append(f"revision 4.5 history: the archive does not reproduce {pid}")
    for marker, ref in (("### 5.3 ", m45["taxonomy"]["doc_section_sha256"]), ("### 5.10 ", m45["decision_table"]["sha256"]),
                        ("### 5.12 ", m45["consistency_matrix"]["sha256"])):
        if GEN.sha_bytes(GEN.section(text, marker).encode("utf-8")) != ref:
            problems.append(f"revision 4.5 history: the archive does not reproduce {marker.strip()}")
    if sha_file(REV4_5_REVIEW) != m45["manual_policy_review"]["sha256"]:
        problems.append("revision 4.5 history: the revision-4.5 manual review changed")
    return problems


def revision_scope_problems(now: dict | None = None) -> list[str]:
    """Revision 4.6 changes only what was approved (see the module docstring)."""
    problems = rev4_5_history_problems()
    if problems:
        return problems
    now = now or static_part()
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    for key in UNCHANGED_FROM_REV4_5:
        if json.dumps(now[key], sort_keys=True) != json.dumps(m45[key], sort_keys=True):
            problems.append(f"revision 4.6 changed {key}, which must equal revision 4.5")
    old_text = REV4_5_ARCHIVE.read_text(encoding="utf-8")
    new_text = DOC.read_text(encoding="utf-8")
    old_rows, new_rows = _table_rows(GEN.section(old_text, "### 5.10 ")), _table_rows(GEN.section(new_text, "### 5.10 "))
    if set(old_rows) != set(new_rows) or len(new_rows) != 61:
        problems.append("decision table: the set of rows changed")
    else:
        changed = sorted(r for r in new_rows if new_rows[r] != old_rows[r])
        if changed != ["15d"]:
            problems.append(f"decision table: rows other than 15d changed (or 15d unchanged): {changed}")
        cells = [c.strip() for c in new_rows["15d"].strip().strip("|").split(" | ")]
        old_cells = [c.strip() for c in old_rows["15d"].strip().strip("|").split(" | ")]
        if len(cells) != 6 or tuple(cells[2:]) != ROW_15D_FIXED_CELLS or tuple(old_cells[2:]) != ROW_15D_FIXED_CELLS:
            problems.append("decision table: row 15d's Verdict, Compromise, Triage or Path cell changed")
    if GEN.section(old_text, "### 5.10 ").split("\n")[:4] != GEN.section(new_text, "### 5.10 ").split("\n")[:4]:
        problems.append("decision table: the §5.10 preamble changed")
    old_l, new_l = old_text.split("\n"), new_text.split("\n")
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=old_l, b=new_l, autojunk=False).get_opcodes():
        if tag != "equal" and not _allowed_region(old_l, new_l, tag, i1, i2, j1, j2):
            problems.append(f"design document: undeclared change at revision-4.5 lines {i1 + 1}-{i2} (revision 4.6 lines {j1 + 1}-{j2})")
    for rel in STRICT_TREES:
        if now["protected_trees"][rel] != m45["protected_trees"][rel]:
            problems.append(f"strict protected tree differs from the original baseline: {rel}")
    for rel, v in now["historical_artefacts"].items():
        if not v["unchanged"]:
            problems.append(f"historical artefact changed: {rel}")
    return problems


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
    """INFORMATIONAL: the implementation trees at the revision-4.6 freeze, relative to the original baseline (never a baseline)."""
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


def dynamic_part() -> dict:
    py = sys.executable
    rc_a, out_a = _run([py, "-I", str(BUILDER), "--audit-doc"])
    rc_s, out_s = _run([py, "-I", str(BUILDER), "--selftest"])
    rc_c, out_c = _run([py, "-I", str(BUILDER), "--check"])
    # builder v7 is frozen and audits the revision-4.5 review; the same audit is run in memory against the revision-4.6 review
    probe = ("import importlib.util,sys; from pathlib import Path; s=importlib.util.spec_from_file_location('b7', sys.argv[1]); "
             "b=importlib.util.module_from_spec(s); s.loader.exec_module(b); b.REVIEW_DOC=Path(sys.argv[2]); b.audit_doc()")
    rc_r, out_r = _run([py, "-I", "-c", probe, str(BUILDER), str(REVIEW)])
    keep = ("decision-table", "NOTE", "AUDIT", "PROBLEM")
    return {
        "consistency_audit": {"command": "build_drafts_v7.py --audit-doc", "exit_code": rc_a,
                              "result_lines": [ln for ln in out_a.splitlines() if ln.startswith(keep)],
                              "meaning": ("document CONSISTENCY only (versions, invariants, table/matrix/review/draft agreement); not "
                                          "policy correctness. Builder v7 is frozen: its review check reads the revision-4.5 review")},
        "consistency_audit_rev4_6_review": {
            "command": "build_drafts_v7.audit_doc() in memory with REVIEW_DOC = docs/policy_table_review_rev4_6.md (builder file unchanged)",
            "exit_code": rc_r, "result_lines": [ln for ln in out_r.splitlines() if ln.startswith(keep)],
            "meaning": "the revision-4.6 review's stated results agree with the decision table (consistency only)"},
        "builder_check": {"command": "build_drafts_v7.py --check", "exit_code": rc_c,
                          "result": out_c.strip().splitlines()[-1] if out_c.strip() else ""},
        "builder_selftest": {"command": "build_drafts_v7.py --selftest", "exit_code": rc_s,
                             "passed": sum(1 for ln in out_s.splitlines() if ln.startswith("PASS")),
                             "failed": sum(1 for ln in out_s.splitlines() if ln.startswith("FAIL")),
                             "meaning": "scenario construction, validators and source-record helper semantics; NOT policy correctness"},
        "test_suite": "not recorded in the manifest (some tests read this manifest); the results at application are in the freeze record",
    }


REGISTER = {
    "status": ("BUILT for the revision-4.6 freeze. Frozen status is established only by evaluation/freeze/freeze_record_rev4_6.json "
               "after evaluation/freeze/verify_frozen_spec.py passes."),
    "revision": "4.6",
    "supersedes": {"revision": "4.5", "manifest": "evaluation/freeze/freeze_manifest_rev4_5.json",
                   "manifest_sha256": REV4_5_SHA256["manifest"], "record": "evaluation/freeze/freeze_record_rev4_5.json",
                   "record_sha256": REV4_5_SHA256["record"],
                   "archived_design_document": "docs/archive/experiment_design_qwen_roles_rev4_5.md",
                   "kept": "byte-identical (historical specification; verified by verify_frozen_spec.py)"},
    "change_scope": [
        "design document §5.10 row 15d: Combination cell only (OC-1, R-a); Verdict, Compromise, Triage and Path cells unchanged",
        "design document §14.2 AS-1: scope cell (rows relying on the ConfigMgr assumptions A1-A3)",
        "design document header (title and revision-4.6 note) and §13.6 (history)",
        "new manual review docs/policy_table_review_rev4_6.md (revision 4.5 review + title, revision note and row 15d)",
    ],
    "unchanged_from_rev4_5": ["six policy sections (PROV-1.4, CTX-1.5, AGG-2.4, COMP-1.5, TRIAGE-2.4, DL-2.0)", "taxonomy §5.3",
                              "consistency matrix §5.12 (72 rows)", "the other 60 decision-table rows", "drafts v7 (D1-D5)",
                              "builder v7", "policy versions"],
    "policy_versions": ["PROV-1.4", "CTX-1.5", "AGG-2.4", "COMP-1.5", "TRIAGE-2.4", "DL-2.0"],
    "hashing_method": {"generator": "evaluation/freeze/build_freeze_manifest.py (revision 4.5, unchanged; functions reused read-only)",
                       "generator_sha256": REV4_5_SHA256["generator"]},
    "protected_tree_treatment": (
        "protected_trees below is the ORIGINAL baseline of the revision-4.5 freeze (2026-11-30), carried forward byte-for-byte from "
        "freeze_manifest_rev4_5.json; it is never replaced by current hashes. Strict trees (evaluation/results, reports, "
        "datasets/manifests) must equal it. Implementation trees (aegis, tests, scripts) are compared with it and reported "
        "(authorised implementation adds and changes files there). implementation_trees_at_rev4_6_freeze is an INFORMATIONAL "
        "snapshot of the implementation trees when this manifest was built, relative to the same baseline; it is not a baseline."),
    "protected_trees_baseline_source": {"manifest": "evaluation/freeze/freeze_manifest_rev4_5.json",
                                        "manifest_sha256": REV4_5_SHA256["manifest"], "snapshot_date": "2026-11-30",
                                        "per_file_list": "evaluation/freeze/public_baseline_rev4_5.json (reproduces the tree hashes)"},
    "not_claimed": ["COMP-1.5, TRIAGE-2.4 or DL-2.0 implemented", "the experiment (E1, E2, E3) executed", "any empirical validation",
                    "held-out scenarios exist", "Sysmon, PowerShell 4104 or EDR field names verified",
                    "AGG-2.4 signed off by the owner"],
    "assumptions": "AS-1 ... AS-7 in doc §14.2 (AS-1 scope reconciled in revision 4.6; ConfigMgr A1-A3 are not the AGG obligations A-1..A-3)",
}


def build() -> dict:
    now = static_part()
    problems = revision_scope_problems(now)
    if problems:
        raise SystemExit("REFUSING to build the revision-4.6 manifest:\n  " + "\n  ".join(problems))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    static = {k: v for k, v in now.items() if k != "protected_trees"}
    return {"manifest": "AEGIS qwen-roles research design - freeze manifest, revision 4.6", "prepared": "2026-12-15", **REGISTER,
            **static, "protected_trees": m45["protected_trees"],
            "implementation_trees_at_rev4_6_freeze": implementation_snapshot(), **dynamic_part()}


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
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    if a.check:
        problems = check()
        for p in problems:
            print("PROBLEM:", p)
        if problems:
            raise SystemExit(f"CHECK FAILED: {len(problems)} problem(s)")
        print("CHECK OK: revision-4.6 static hashes match; revision 4.5 preserved; only the declared regions changed; strict trees "
              "equal the original baseline")
        return
    if OUT.exists():
        raise SystemExit(f"REFUSING: {OUT.name} exists (a frozen manifest is never rebuilt in place)")
    m = build()
    bad = [k for k in ("consistency_audit", "consistency_audit_rev4_6_review", "builder_check") if m[k]["exit_code"] != 0]
    if bad or m["builder_selftest"]["exit_code"] != 0 or m["builder_selftest"]["failed"]:
        raise SystemExit(f"audit, check or self-test failed ({bad}): manifest not written")
    OUT.write_bytes((json.dumps(m, indent=1, ensure_ascii=False) + "\n").encode("utf-8"))
    print(OUT.relative_to(ROOT).as_posix(), "sha256:", sha_file(OUT))


if __name__ == "__main__":
    main()
