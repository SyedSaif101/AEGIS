"""Builds the FREEZE MANIFEST for the research-design specification candidate (revision 4.5) - PREPARED, NOT APPLIED.

The manifest records what would be frozen and the evidence available at preparation time. It does NOT freeze anything by itself:
applying the freeze (declaring these hashes binding and starting policy implementation) requires the user's explicit approval.

    python -I evaluation/freeze/build_freeze_manifest.py            # build; runs audit, builder self-test and pytest; refuses overwrite
    python -I evaluation/freeze/build_freeze_manifest.py --check    # recompute every static hash and compare with the stored manifest
    python -I evaluation/freeze/build_freeze_manifest.py --force    # rebuild deliberately

What the manifest does NOT claim: that any policy is implemented, that the experiment was executed, or that anything was
empirically validated. The pytest result concerns the existing Phase 1-3 code only; the builder self-tests validate scenario
construction and source-record helper semantics only; the document audit checks consistency only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "evaluation" / "freeze" / "freeze_manifest_rev4_5.json"
DOC = ROOT / "docs" / "experiment_design_qwen_roles.md"
REVIEW = ROOT / "docs" / "policy_table_review_rev4_5.md"
DRAFTS = ROOT / "evaluation" / "scenarios" / "drafts_for_review" / "qwen_roles_drafts_v7.json"
BUILDER = ROOT / "evaluation" / "scenarios" / "drafts_for_review" / "build_drafts_v7.py"

POLICIES = {  # identifier -> sections of the design document that constitute its specification
    "PROV-1.4": ["### 5.1 "],
    "CTX-1.5": ["### 5.2 "],
    "AGG-2.4": ["### 5.4 ", "### 5.5 ", "### 5.6 ", "### 5.7 ", "### 5.11 "],
    "COMP-1.5": ["### 5.8 "],
    "TRIAGE-2.4": ["### 5.9 "],
    "DL-2.0": ["**DL-2.0 (unchanged):**"],
}
HISTORICAL = {  # path -> sha256 prefix recorded in earlier sessions (doc §14.4 and session reports)
    "docs/archive/experiment_design_qwen_roles_rev3.md": "753f09d8bc2a07a7",
    "docs/archive/experiment_design_qwen_roles_rev4.md": "8a038e7e5f4cfe19",
    "docs/archive/experiment_design_qwen_roles_rev4_1.md": "9c5754caa8ee87fa",
    "docs/archive/experiment_design_qwen_roles_rev4_2.md": "87d1062a7650fbb9",
    "docs/archive/experiment_design_qwen_roles_rev4_3.md": "ab584c08878c0b87",
    "docs/archive/experiment_design_qwen_roles_rev4_4.md": "c94fef26f2ebe5b2",
    "docs/policy_table_review_rev4_3.md": "49989a08eebb6008",
    "docs/policy_table_review_rev4_4.md": "7e21d2b2ef00c96c",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v0.json": "234d9b8174b72a8c",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v1.json": "f6d0e7d75b002935",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v2.json": "b412fc297923c6e8",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v3.json": "242676290d5398e7",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v4.json": "5214692208a0bf98",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v5.json": "2ee02ef0655ff0b2",
    "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v6.json": "3c27c11b69b96910",
    "evaluation/scenarios/drafts_for_review/build_drafts_v3.py": "957dfcf2cb1470c2",
    "evaluation/scenarios/drafts_for_review/build_drafts_v4.py": "2eb043932cf9c7ba",
    "evaluation/scenarios/drafts_for_review/build_drafts_v5.py": "c4035e7af560aec3",
    "evaluation/scenarios/drafts_for_review/build_drafts_v6.py": "b679d6356e9f9894",
    "evaluation/audits/e1_leakage_audit_v1.json": "09d7df79b4019027",
}
PROTECTED = ["aegis", "tests", "scripts", "reports", "evaluation/results", "datasets/manifests"]


def sha_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def sha_file(p: Path) -> str:
    return sha_bytes(p.read_bytes())


def section(text: str, marker: str) -> str:
    """Exact text of a section: from the line starting with `marker` up to (not including) the next heading of level 2 or 3.
    For a bold paragraph marker (DL-2.0), up to the next blank line."""
    lines = text.split("\n")
    start = next((i for i, ln in enumerate(lines) if ln.startswith(marker)), None)
    assert start is not None, f"section marker not found: {marker!r}"
    end = len(lines)
    for j in range(start + 1, len(lines)):
        if marker.startswith("**") and lines[j].strip() == "":
            end = j
            break
        if not marker.startswith("**") and re.match(r"^#{2,3} ", lines[j]):
            end = j
            break
    return "\n".join(lines[start:end]).rstrip("\n") + "\n"


def tree_hash(rel: str) -> dict:
    base = ROOT / rel
    files = sorted(p for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts)
    h = hashlib.sha256()
    latest = 0.0
    for p in files:
        h.update(p.relative_to(ROOT).as_posix().encode("utf-8") + b"\0" + sha_file(p).encode("ascii") + b"\n")
        latest = max(latest, p.stat().st_mtime)
    from datetime import datetime, timezone
    return {"files": len(files), "tree_sha256": h.hexdigest(),
            "latest_modification_utc": datetime.fromtimestamp(latest, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if files else None}


def static_part() -> dict:
    text = DOC.read_text(encoding="utf-8")
    policy = {}
    for pid, markers in POLICIES.items():
        parts = [section(text, m) for m in markers]
        policy[pid] = {"sections": [m.strip() for m in markers], "spec_sha256": sha_bytes("".join(parts).encode("utf-8"))}
    drafts = json.loads(DRAFTS.read_text(encoding="utf-8"))
    taxonomy_json = json.dumps(drafts["taxonomy"], sort_keys=True, ensure_ascii=False).encode("utf-8")
    hist = {}
    for rel, prefix in HISTORICAL.items():
        h = sha_file(ROOT / rel)
        hist[rel] = {"sha256": h, "expected_prefix": prefix, "unchanged": h.startswith(prefix)}
    return {
        "design_document": {"path": "docs/experiment_design_qwen_roles.md", "revision": "4.5 (final specification candidate)",
                            "sha256": sha_file(DOC)},
        "policy_specifications": policy,
        "policy_spec_hash_method": ("sha256 of the exact UTF-8 text of the listed design-document sections (heading line up to the next "
                                    "level-2/3 heading; for DL-2.0 the bold paragraph up to the next blank line), concatenated in order"),
        "taxonomy": {"doc_section": "### 5.3", "doc_section_sha256": sha_bytes(section(text, "### 5.3 ").encode("utf-8")),
                     "canonical_json_sha256": sha_bytes(taxonomy_json),
                     "labels": sum(len(v) for v in drafts["taxonomy"].values()),
                     "canonical_json_method": "json.dumps(drafts_v7['taxonomy'], sort_keys=True, ensure_ascii=False), UTF-8"},
        "decision_table": {"doc_section": "### 5.10", "sha256": sha_bytes(section(text, "### 5.10 ").encode("utf-8"))},
        "consistency_matrix": {"doc_section": "### 5.12", "sha256": sha_bytes(section(text, "### 5.12 ").encode("utf-8"))},
        "manual_policy_review": {"path": "docs/policy_table_review_rev4_5.md", "sha256": sha_file(REVIEW),
                                 "nature": "hand derivation of every decision-table row; a reasoned review, not a test"},
        "drafts": {"path": DRAFTS.relative_to(ROOT).as_posix(), "sha256": sha_file(DRAFTS),
                   "role": "development / policy-validation cases; NOT held-out data", "scenarios": len(drafts["scenarios"])},
        "draft_builder": {"path": BUILDER.relative_to(ROOT).as_posix(), "sha256": sha_file(BUILDER)},
        "historical_artefacts": hist,
        "protected_trees": {rel: tree_hash(rel) for rel in PROTECTED},
    }


def run(cmd: list[str]) -> tuple[int, str]:
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env)
    return r.returncode, (r.stdout + r.stderr)


def dynamic_part() -> dict:
    py = sys.executable
    rc_a, out_a = run([py, "-I", str(BUILDER), "--audit-doc"])
    rc_s, out_s = run([py, "-I", str(BUILDER), "--selftest"])
    rc_c, out_c = run([py, "-I", str(BUILDER), "--check"])
    rc_t, out_t = run([py, "-m", "pytest", "-q", "-p", "no:cacheprovider"])
    summary = [ln for ln in out_t.splitlines() if re.search(r"\d+ passed", ln)]
    return {
        "consistency_audit": {"command": "build_drafts_v7.py --audit-doc", "exit_code": rc_a,
                              "result_lines": [ln for ln in out_a.splitlines() if ln.startswith(("decision-table", "NOTE", "AUDIT", "PROBLEM"))],
                              "meaning": "document CONSISTENCY only (versions, invariants, table/matrix/review/draft agreement); not policy correctness"},
        "builder_check": {"command": "build_drafts_v7.py --check", "exit_code": rc_c, "result": out_c.strip().splitlines()[-1] if out_c.strip() else ""},
        "builder_selftest": {"command": "build_drafts_v7.py --selftest", "exit_code": rc_s,
                             "passed": sum(1 for ln in out_s.splitlines() if ln.startswith("PASS")),
                             "failed": sum(1 for ln in out_s.splitlines() if ln.startswith("FAIL")),
                             "meaning": ("validates scenario construction, validators and source-record helper semantics; NOT policy "
                                         "correctness (no policy engine exists)")},
        "existing_test_suite": {"command": "python -m pytest -q", "exit_code": rc_t, "summary": summary[-1].strip() if summary else out_t[-200:],
                                "meaning": ("the existing Phase 1-3 test suite (aegis/ code); it does NOT test any policy of this design, "
                                            "because none is implemented")},
    }


REGISTER = {
    "status": "PREPARED - NOT APPLIED. Applying the freeze requires the user's explicit approval.",
    "not_claimed": ["any policy implemented", "the experiment (E1, E2, E3) executed", "any empirical validation",
                    "held-out scenarios exist", "Sysmon, PowerShell 4104 or EDR field names verified"],
    "policy_versions": ["PROV-1.4", "CTX-1.5", "AGG-2.4", "COMP-1.5", "TRIAGE-2.4", "DL-2.0"],
    "issue_status": {
        "N-1": "resolved by F-3: a follow-on linked only by host/account never lifts S1 above attempted without proof of extraction",
        "N-2": "carried as blocker B-2 (no genuine EDR vendor field documentation; EDR-dependent cases excluded, F-4)",
        "N-3": "carried as blocker B-1 (Sysmon field names unverified, F-5)",
        "N-4": "disclosed development-case caveat (doc §14.3): draft 4's synthetic first-seen provenance fields",
        "N-5": "carried as blocker B-5 (policies not implemented; correctness untested)",
    },
    "blockers": {
        "B-1": "Sysmon field names unverified (no Sysmon installed, no schema, no downloads): Sysmon-dependent held-out scenarios cannot be authored as verified",
        "B-2": "no EDR vendor field documentation: EDR-dependent rows (1d, 1f, 9e, row-8g EDR variant) are specification only; S1 cannot reach probable in held-out cases",
        "B-3": "no admissible code-signature source: process provenance and vendor-list benign cases (row 8d) cannot be authored",
        "B-4": "PowerShell 4104 field names unverified: held-out ConfigMgr scenarios and 4104-based execution evidence wait",
        "B-5": "policies not implemented: no held-out result possible; correctness untested",
    },
    "restrictions": [
        "no unsupported native telemetry field may appear in any scenario (telemetry field register; non-native fields rejected)",
        "EDR-dependent evidence excluded from held-out authoring until genuine vendor field documentation exists",
        "ambiguous proxy-to-process attribution fails closed; transfer, file creation, hashing and execution are separate states",
        "a payload hash never establishes both transfer and its own linkage",
        "domain, IPv6 and URL TI indicators are out of scope (recorded as low); payload analysis is out of scope",
        "the 75-rule E1 test set and the ~1,002-call budget are estimates until the family split and a dry run exist",
        "drafts v7 are development cases, never confirmatory results",
    ],
    "assumptions": "AS-1 ... AS-7 in doc §14.2 (ConfigMgr A1-A3; synthetic schemas; RFC 5737 stand-ins; design-choice thresholds; "
                   "Security-event field names not re-checked; Sysmon semantics from the overview page; estimates)",
}


def build() -> dict:
    return {"manifest": "AEGIS qwen-roles research design - freeze manifest", "prepared": "2026-11-30", **REGISTER,
            **static_part(), **dynamic_part()}


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args()
    if a.check:
        stored = json.loads(OUT.read_text(encoding="utf-8"))
        now = static_part()
        diffs = [k for k in now if json.dumps(now[k], sort_keys=True) != json.dumps(stored.get(k), sort_keys=True)]
        if diffs:
            raise SystemExit(f"CHECK FAILED: changed since the manifest was prepared: {diffs}")
        bad = [k for k, v in now["historical_artefacts"].items() if not v["unchanged"]]
        if bad:
            raise SystemExit(f"CHECK FAILED: historical artefacts changed: {bad}")
        print("CHECK OK: design document, policy sections, taxonomy, table, matrix, review, drafts, builder, historical artefacts "
              "and protected trees match the manifest (status:", stored["status"].split(".")[0] + ")")
        return
    if OUT.exists() and not a.force:
        raise SystemExit(f"REFUSING: {OUT.name} exists; rerun with --force to rebuild deliberately")
    m = build()
    assert m["consistency_audit"]["exit_code"] == 0 and m["builder_selftest"]["failed"] == 0 and m["builder_check"]["exit_code"] == 0, \
        "audit, self-test or check failed: manifest not written"
    assert all(v["unchanged"] for v in m["historical_artefacts"].values()), "a historical artefact changed: manifest not written"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(m, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(OUT, "sha256:", sha_file(OUT)[:16])


if __name__ == "__main__":
    main()
