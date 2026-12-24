"""Verify the FROZEN research specification during the authorised implementation phase: revision 4.8 (ACTIVE) and the preserved
revisions 4.7, 4.6 and 4.5 (history).

Why this exists: `build_freeze_manifest.py --check` compares every static part of the revision-4.5 manifest, including the tree
hashes of `aegis/`, `tests/` and `scripts/`. Authorised policy implementation changes those trees, so that check fails and can no
longer separate implementation work from tampering with the frozen specification. Likewise `build_freeze_manifest_rev4_6.py
--check` and `build_freeze_manifest_rev4_7.py --check` read the ACTIVE design document and therefore fail by design once revision
4.8 is active; revisions 4.7 and 4.6 are verified here, from their archives, instead. This verifier keeps every manifest, record
and builder byte-identical and checks them, then:

  * ACTIVE (default; revision 4.8) - STRICT: fails on ANY change to the active design document, every policy-specification
              section (all six equal to revision 4.7's), the taxonomy, decision table, consistency matrix, manual review (revision
              4.8), drafts v8, builder v8 and the 37 historical artefacts; on a revision 4.7 -> 4.8 diff (machine-checked,
              `diff_audit_vs_rev4_7`) outside the approved changes and the history; on any problem of revision 4.7, 4.6 or 4.5
              history; and on any change to the protected trees that implementation must not touch (`evaluation/results`,
              `reports`, `datasets/manifests`), compared with the ORIGINAL baseline of 2026-11-30, which the revision-4.8 manifest
              carries forward unchanged. REPORTED: whether the implementation trees (`aegis`, `tests`, `scripts`) differ from the
              original snapshot, which files were written after it, and whether they changed since the revision-4.8 freeze;
  * HISTORICAL (`--revision 4.7`, `--revision 4.6`) - each verified independently and labelled as history, never as active: its
              manifest, record and builder byte-identical, and its builder (read-only) reproduces every key of its manifest from
              its archived design document; the older revisions preserved; its scope; the strict trees. It also confirms the
              chain of FROZEN records up to the active revision.

All hashing uses the revision-4.5 generator's functions through the revision builders (imported read-only; none is modified or
executed as a script), so the hashing method is identical to all four frozen manifests'.

    python -I evaluation/freeze/verify_frozen_spec.py                  # the ACTIVE revision 4.8 (+ 4.7, 4.6 and 4.5 history)
    python -I evaluation/freeze/verify_frozen_spec.py --revision 4.7   # the HISTORICAL revision 4.7, independently
    python -I evaluation/freeze/verify_frozen_spec.py --revision 4.6   # the HISTORICAL revision 4.6, independently
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FREEZE = ROOT / "evaluation" / "freeze"
ACTIVE_REVISION = "4.8"
# ACTIVE: revision 4.8
MANIFEST = FREEZE / "freeze_manifest_rev4_8.json"
RECORD = FREEZE / "freeze_record_rev4_8.json"
GENERATOR_REV4_8 = FREEZE / "build_freeze_manifest_rev4_8.py"
EXPECTED_MANIFEST_SHA256 = "89ede05ce4c4ffbb38300ca19a7f01c7c915024dbc02595878b6bebb24bed5ef"
EXPECTED_RECORD_SHA256 = "a2b71c74e38f0f8554d822a152c260cb250a375dcb6bd4dd9ddc0a38394d0064"
# HISTORY: revision 4.7 (kept byte-identical; verified from its archive)
REV4_7_MANIFEST = FREEZE / "freeze_manifest_rev4_7.json"
REV4_7_RECORD = FREEZE / "freeze_record_rev4_7.json"
GENERATOR_REV4_7 = FREEZE / "build_freeze_manifest_rev4_7.py"
REV4_7_ARCHIVE = ROOT / "docs" / "archive" / "experiment_design_qwen_roles_rev4_7.md"
REV4_7_MANIFEST_SHA256 = "bdb1e8de230e265cbb48936299d13e1142a3995c422e2429b485537397d8e9b7"
REV4_7_RECORD_SHA256 = "cb359780515dfe083fc189110027555e99e8117ca3a1e8a30a8ee1c33e64501f"
# HISTORY: revision 4.6 (kept byte-identical; verified from its archive)
REV4_6_MANIFEST = FREEZE / "freeze_manifest_rev4_6.json"
REV4_6_RECORD = FREEZE / "freeze_record_rev4_6.json"
GENERATOR_REV4_6 = FREEZE / "build_freeze_manifest_rev4_6.py"
REV4_6_ARCHIVE = ROOT / "docs" / "archive" / "experiment_design_qwen_roles_rev4_6.md"
REV4_6_MANIFEST_SHA256 = "4c7bd62a16903beb8513bb4c23f966919dc9c5b4cc7c0be87e30b70ecb853ce9"
REV4_6_RECORD_SHA256 = "1bd16bcce4d8df8a1bc30156b7a0856ccdd40af5012ea5c44bdace6f9a0acde8"
# HISTORY: revision 4.5 (kept byte-identical; its generator supplies the hashing method of all revisions)
REV4_5_MANIFEST = FREEZE / "freeze_manifest_rev4_5.json"
REV4_5_RECORD = FREEZE / "freeze_record_rev4_5.json"
GENERATOR = FREEZE / "build_freeze_manifest.py"
REV4_5_MANIFEST_SHA256 = "87018c555302be46781a67422152dbaf3c72974f2ae8695d9036fb25f23c4871"
REV4_5_RECORD_SHA256 = "3a20a7f2fccaeb1c9fa72536b41c523a4a90d1696e57dcbaae28272014f7f5a7"
STRICT_TREES = ("evaluation/results", "reports", "datasets/manifests")
IMPLEMENTATION_TREES = ("aegis", "tests", "scripts")


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # module level defines constants and functions only; main() is not called
    return mod


def _load_generator():
    """The ACTIVE (revision-4.8) manifest builder; it imports the revision-4.5 generator's hashing functions."""
    return _load("aegis_freeze_generator_rev4_8", GENERATOR_REV4_8)


def _load_historical_generator_47():
    """The revision-4.7 builder (read-only), its design document pointed at the revision-4.7 ARCHIVE."""
    mod = _load("aegis_freeze_generator_rev4_7", GENERATOR_REV4_7)
    mod.DOC = REV4_7_ARCHIVE
    return mod


def _load_historical_generator():
    """The revision-4.6 builder (read-only), its design document pointed at the revision-4.6 ARCHIVE."""
    mod = _load("aegis_freeze_generator_rev4_6", GENERATOR_REV4_6)
    mod.DOC = REV4_6_ARCHIVE
    return mod


def _record_problems(record_p: Path, manifest_sha: str, record_sha: str, generator_p: Path, label: str) -> list[str]:
    problems = []
    if not record_p.is_file():
        return [f"{label}: freeze record missing"]
    if _sha(record_p) != record_sha:
        problems.append(f"{label}: freeze record changed")
    record = json.loads(record_p.read_text(encoding="utf-8"))
    if record.get("status") != "FROZEN":
        problems.append(f"{label}: freeze record status is not FROZEN")
    if record["frozen_manifest"]["sha256"] != manifest_sha:
        problems.append(f"{label}: freeze record names a different manifest")
    if not generator_p.is_file() or _sha(generator_p) != record["manifest_generator"]["sha256"]:
        problems.append(f"{label}: manifest generator changed since the freeze (its hashing method can no longer be trusted)")
    if record.get("hashing_generator") and record["hashing_generator"]["sha256"] != _sha(GENERATOR):
        problems.append(f"{label}: the freeze record names a different hashing generator")
    return problems


def _history_artefact_problems() -> list[str]:
    """Revisions 4.5, 4.6 and 4.7: manifests, records and generators byte-identical, records FROZEN."""
    problems = []
    if _sha(REV4_5_MANIFEST) != REV4_5_MANIFEST_SHA256:
        problems.append("revision 4.5: freeze manifest changed")
    problems += _record_problems(REV4_5_RECORD, REV4_5_MANIFEST_SHA256, REV4_5_RECORD_SHA256, GENERATOR, "revision 4.5")
    if not REV4_6_MANIFEST.is_file() or _sha(REV4_6_MANIFEST) != REV4_6_MANIFEST_SHA256:
        problems.append("revision 4.6: freeze manifest changed")
    problems += _record_problems(REV4_6_RECORD, REV4_6_MANIFEST_SHA256, REV4_6_RECORD_SHA256, GENERATOR_REV4_6, "revision 4.6")
    if not REV4_7_MANIFEST.is_file() or _sha(REV4_7_MANIFEST) != REV4_7_MANIFEST_SHA256:
        problems.append("revision 4.7: freeze manifest changed")
    problems += _record_problems(REV4_7_RECORD, REV4_7_MANIFEST_SHA256, REV4_7_RECORD_SHA256, GENERATOR_REV4_7, "revision 4.7")
    return problems


def _strict_and_implementation(now: dict, stored: dict, snapshot_key: str, label: str) -> tuple[list[str], list[str]]:
    problems, notes = [], []
    for rel in STRICT_TREES:
        if now["protected_trees"][rel] != stored["protected_trees"][rel]:
            problems.append(f"protected tree that implementation must not touch changed: {rel}")
    snap = stored.get(snapshot_key, {})
    for rel in IMPLEMENTATION_TREES:
        frozen = stored["protected_trees"][rel]
        cur = now["protected_trees"][rel]
        since = (f"unchanged since the revision-{label} freeze" if snap.get(rel, {}).get("tree_sha256") == cur["tree_sha256"]
                 else f"CHANGED since the revision-{label} freeze snapshot")
        if cur["tree_sha256"] == frozen["tree_sha256"]:
            notes.append(f"{rel}: unchanged since the original freeze; {since}")
            continue
        # the frozen snapshot stores its latest mtime truncated to whole seconds, hence the +1 s
        cutoff = datetime.strptime(frozen["latest_modification_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp() + 1
        later = sorted(p.relative_to(ROOT).as_posix() for p in (ROOT / rel).rglob("*")
                       if p.is_file() and "__pycache__" not in p.parts and p.stat().st_mtime >= cutoff)
        # are all changes additions? recompute the tree hash without the later files with the generator's exact method
        h = hashlib.sha256()
        kept = sorted(p for p in (ROOT / rel).rglob("*") if p.is_file() and "__pycache__" not in p.parts
                      and p.relative_to(ROOT).as_posix() not in later)
        for p in kept:
            h.update(p.relative_to(ROOT).as_posix().encode("utf-8") + b"\0" + _sha(p).encode("ascii") + b"\n")
        preexisting_intact = h.hexdigest() == frozen["tree_sha256"]
        notes.append(f"{rel}: CHANGED since the original freeze (expected only for authorised implementation); files "
                     f"{frozen['files']} -> {cur['files']}; written after the frozen snapshot: {later}; pre-existing files "
                     f"byte-identical to the snapshot: "
                     f"{'YES (all changes are additions)' if preexisting_intact else 'NO (pre-existing files were modified or deleted)'}"
                     f"; {since}")
    return problems, notes


def verify() -> tuple[list[str], list[str]]:
    """The ACTIVE revision 4.8 (with revision 4.7, 4.6 and 4.5 history). Returns (problems, notes); any problem means the frozen
    specification cannot be confirmed intact."""
    problems: list[str] = _history_artefact_problems()
    notes: list[str] = []
    if not MANIFEST.is_file() or _sha(MANIFEST) != EXPECTED_MANIFEST_SHA256:
        problems.append("freeze manifest changed (revision 4.8)")
    problems += _record_problems(RECORD, EXPECTED_MANIFEST_SHA256, EXPECTED_RECORD_SHA256, GENERATOR_REV4_8, "revision 4.8")
    if problems:
        return problems, notes
    record = json.loads(RECORD.read_text(encoding="utf-8"))
    if record["supersedes"]["revision"] != "4.7" or record["supersedes"]["manifest_sha256"] != REV4_7_MANIFEST_SHA256:
        problems.append("revision 4.8: the freeze record does not supersede the frozen revision 4.7")

    stored = json.loads(MANIFEST.read_text(encoding="utf-8"))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    gen = _load_generator()
    now = gen.static_part()
    for key in now:
        if key == "protected_trees":
            continue
        if json.dumps(now[key], sort_keys=True) != json.dumps(stored.get(key), sort_keys=True):
            problems.append(f"frozen artefact changed: {key}")
    for rel, v in now["historical_artefacts"].items():
        if not v["unchanged"]:
            problems.append(f"historical artefact changed: {rel}")
    # revision 4.7 reproduced from its archive (with revisions 4.6 and 4.5 preserved) + revision 4.8 limited to the approved diff
    problems += [p for p in gen.revision_scope_problems(now) if not p.startswith(("historical artefact changed", "strict protected"))]
    if stored["protected_trees"] != m45["protected_trees"]:
        problems.append("the revision-4.8 manifest does not carry the original protected-tree baseline forward unchanged")
    p2, n2 = _strict_and_implementation(now, stored, "implementation_trees_at_rev4_8_freeze", "4.8")
    problems += p2
    if not problems:
        notes.append("active revision: 4.8 (freeze_record_rev4_8.json, FROZEN; supersedes revision 4.7)")
        notes.append("revision 4.7 history: manifest, record, builder, manual review, archived design document, drafts v7 and "
                     "builder v7 byte-identical; the revision-4.7 builder reproduces every key of its manifest from the archive")
        notes.append("revision 4.6 history: manifest, record, builder, manual review and archived design document byte-identical; "
                     "the revision-4.6 builder reproduces every key of its manifest from the archive")
        notes.append("revision 4.5 history: manifest, record, generator and manual review byte-identical; the archived design "
                     "document reproduces every revision-4.5 hash")
        notes.append("revision 4.7 -> 4.8 diff audit: only the Triage cell of row 8c, the Expected cell of matrix rows (TI-U3, D4) "
                     "and (TI-U3, T:8c), the §5.10 note, §10.1 and the draft-version references (v7 -> v8), the header and §13.8 "
                     "changed; no policy section (including §5.9) changed")
    return problems, notes + n2


def verify_historical_rev4_7() -> tuple[list[str], list[str]]:
    """The HISTORICAL revision 4.7, independently of the active revision's builder. Returns (problems, notes)."""
    problems: list[str] = _history_artefact_problems()
    notes: list[str] = []
    if not REV4_7_ARCHIVE.is_file():
        problems.append("revision 4.7: the archived design document is missing")
    if problems:
        return problems, notes
    stored = json.loads(REV4_7_MANIFEST.read_text(encoding="utf-8"))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    if _sha(REV4_7_ARCHIVE) != stored["design_document"]["sha256"]:
        problems.append("revision 4.7: the archived design document is not the frozen revision-4.7 document")
    gen = _load_historical_generator_47()
    now = gen.static_part()
    for key in now:
        if key != "protected_trees" and json.dumps(now[key], sort_keys=True) != json.dumps(stored.get(key), sort_keys=True):
            problems.append(f"revision 4.7: frozen artefact changed: {key}")
    for rel, v in now["historical_artefacts"].items():
        if not v["unchanged"]:
            problems.append(f"revision 4.7: historical artefact changed: {rel}")
    problems += [p if p.startswith(("revision 4.6 history:", "revision 4.5 history:")) else f"revision 4.7: {p}"
                 for p in gen.revision_scope_problems(now) if not p.startswith(("historical artefact changed", "strict protected"))]
    if stored["protected_trees"] != m45["protected_trees"]:
        problems.append("revision 4.7: the manifest does not carry the original protected-tree baseline forward unchanged")
    p2, n2 = _strict_and_implementation(now, stored, "implementation_trees_at_rev4_7_freeze", "4.7")
    problems += p2
    active = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.is_file() else {}
    superseded = (active.get("status") == "FROZEN" and active.get("supersedes", {}).get("revision") == "4.7"
                  and active.get("supersedes", {}).get("manifest_sha256") == REV4_7_MANIFEST_SHA256)
    notes.append(f"revision 4.7 is HISTORICAL (archived), not the active revision; active revision: {ACTIVE_REVISION}"
                 + ("" if superseded else " - WARNING: the active record does not name revision 4.7 as superseded"))
    if not superseded:
        problems.append("revision 4.7: no FROZEN active record supersedes it")
    if not problems:
        notes.append("revisions 4.6 and 4.5 history: reproduced from their archives by the preserved builders")
    return problems, notes + n2


def verify_historical_rev4_6() -> tuple[list[str], list[str]]:
    """The HISTORICAL revision 4.6, independently of the active revision's builder. Returns (problems, notes)."""
    problems: list[str] = _history_artefact_problems()
    notes: list[str] = []
    if not REV4_6_ARCHIVE.is_file():
        problems.append("revision 4.6: the archived design document is missing")
    if problems:
        return problems, notes
    stored = json.loads(REV4_6_MANIFEST.read_text(encoding="utf-8"))
    m45 = json.loads(REV4_5_MANIFEST.read_text(encoding="utf-8"))
    if _sha(REV4_6_ARCHIVE) != stored["design_document"]["sha256"]:
        problems.append("revision 4.6: the archived design document is not the frozen revision-4.6 document")
    gen = _load_historical_generator()
    now = gen.static_part()
    for key in now:
        if key != "protected_trees" and json.dumps(now[key], sort_keys=True) != json.dumps(stored.get(key), sort_keys=True):
            problems.append(f"revision 4.6: frozen artefact changed: {key}")
    for rel, v in now["historical_artefacts"].items():
        if not v["unchanged"]:
            problems.append(f"revision 4.6: historical artefact changed: {rel}")
    problems += [p if p.startswith("revision 4.5 history:") else f"revision 4.6: {p}" for p in gen.revision_scope_problems(now)
                 if not p.startswith(("historical artefact changed", "strict protected"))]
    if stored["protected_trees"] != m45["protected_trees"]:
        problems.append("revision 4.6: the manifest does not carry the original protected-tree baseline forward unchanged")
    p2, n2 = _strict_and_implementation(now, stored, "implementation_trees_at_rev4_6_freeze", "4.6")
    problems += p2
    # the chain of FROZEN records: revision 4.8 (active) supersedes 4.7, which supersedes 4.6
    active = json.loads(RECORD.read_text(encoding="utf-8")) if RECORD.is_file() else {}
    rec47 = json.loads(REV4_7_RECORD.read_text(encoding="utf-8")) if REV4_7_RECORD.is_file() else {}
    superseded = (active.get("status") == "FROZEN" and active.get("supersedes", {}).get("revision") == "4.7"
                  and active.get("supersedes", {}).get("manifest_sha256") == REV4_7_MANIFEST_SHA256
                  and rec47.get("status") == "FROZEN" and rec47.get("supersedes", {}).get("revision") == "4.6"
                  and rec47.get("supersedes", {}).get("manifest_sha256") == REV4_6_MANIFEST_SHA256)
    notes.append(f"revision 4.6 is HISTORICAL (archived), not the active revision; active revision: {ACTIVE_REVISION}"
                 + ("" if superseded else " - WARNING: the record chain does not name revision 4.6 as superseded"))
    if not superseded:
        problems.append("revision 4.6: no FROZEN record chain (4.8 -> 4.7 -> 4.6) supersedes it")
    if not problems:
        notes.append("revision 4.5 history: manifest, record, generator and manual review byte-identical; the archived design "
                     "document reproduces every revision-4.5 hash")
    return problems, notes + n2


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--revision", choices=("4.8", "4.7", "4.6"), default=ACTIVE_REVISION,
                    help="4.8 = the active revision (default); 4.7 and 4.6 = the archived historical revisions")
    a = ap.parse_args()
    problems, notes = {"4.8": verify, "4.7": verify_historical_rev4_7, "4.6": verify_historical_rev4_6}[a.revision]()
    for n in notes:
        print("NOTE:", n)
    for p in problems:
        print("PROBLEM:", p)
    if problems:
        raise SystemExit(f"FROZEN SPECIFICATION NOT VERIFIED (revision {a.revision}): {len(problems)} problem(s)")
    if a.revision == "4.8":
        print("FROZEN SPECIFICATION VERIFIED (ACTIVE revision 4.8; revisions 4.7, 4.6 and 4.5 preserved): manifests, records, "
              "generators, design document, all six policy sections (= revision 4.7), taxonomy, decision table, matrix, manual "
              "review, drafts v8, builder v8, 37 historical artefacts, the machine-checked revision 4.7 -> 4.8 diff and the "
              "strict protected trees (original baseline) are unchanged")
    elif a.revision == "4.7":
        print("HISTORICAL REVISION 4.7 VERIFIED (archived; NOT the active revision, which is 4.8): its manifest, record and builder "
              "are byte-identical; its archived design document, manual review, drafts v7, builder v7 and 30 historical artefacts "
              "reproduce every key of the revision-4.7 manifest; revisions 4.6 and 4.5 preserved; strict protected trees unchanged")
    else:
        print("HISTORICAL REVISION 4.6 VERIFIED (archived; NOT the active revision, which is 4.8): its manifest, record and builder "
              "are byte-identical; its archived design document, manual review, drafts v7, builder v7 and 25 historical artefacts "
              "reproduce every key of the revision-4.6 manifest; revision 4.5 preserved; strict protected trees unchanged")


if __name__ == "__main__":
    main()
