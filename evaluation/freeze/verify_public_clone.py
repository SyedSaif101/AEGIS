"""Verify the FROZEN research specification (revision 4.8 ACTIVE; revisions 4.7, 4.6 and 4.5 preserved as history) in a fresh clone
or any copy, without modification times.

`verify_frozen_spec.py` is the working-copy verifier: it needs every frozen file present and uses file modification times to tell
additions from changes, so it cannot run on a public clone (which deliberately omits three local-only files and has fresh
timestamps). This verifier keeps all four revisions' manifests, freeze records and generators byte-identical and checks them,
then:

  * ACTIVE REVISION - the revision whose FROZEN record is pinned here as active (4.8) is reported as active; revisions 4.7, 4.6
    and 4.5 are verified and reported as history only (`Result.active_revision`, `Result.historical_revisions`);
  * checks `public_baseline_rev4_5.json` against the ORIGINAL manifest (revision 4.5, whose protected-tree baseline the
    revision-4.6, 4.7 and 4.8 manifests carry forward unchanged): for every protected tree its per-file list must reproduce
    the frozen tree hash and file count, so the baseline cannot be edited to fit a changed tree;
  * STRICT - every non-tree frozen artefact of revision 4.8 (design document, policy sections, taxonomy, decision table, matrix,
    manual review, drafts v8, builder v8, 37 historical artefacts, the revision 4.7 -> 4.8 diff audit) through the revision-4.8
    builder's `static_part()`, exactly as the working-copy verifier does; revision 4.7 reproduced in full from its archived
    design document by the (read-only) revision-4.7 builder (which reproduces revision 4.6 from its archive), revision 4.5
    preserved, and revision 4.8 limited to its approved changes; and every file of the strict trees (`reports`,
    `evaluation/results`, `datasets/manifests`) against the baseline: a changed, missing (and not declared local-only) or
    unexpected file is a problem;
  * NOT VERIFIED - a declared local-only file that is absent is listed as NOT VERIFIED: only its declared hash is known, and that
    is never presented as verification. If the file is present it is verified like any other;
  * REPORTED - the implementation trees (`aegis`, `tests`, `scripts`): pre-existing files compared by content with the baseline,
    additions listed; reported, never a failure (authorised implementation changes these trees).

    python -I evaluation/freeze/verify_public_clone.py                     # exit 0 when every AVAILABLE artefact verifies
    python -I evaluation/freeze/verify_public_clone.py --require-complete  # also fail when anything is NOT VERIFIED
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
ACTIVE_REVISION = "4.8"
HISTORICAL_REVISIONS = ("4.7", "4.6", "4.5")
EXPECTED_MANIFEST_SHA256 = "89ede05ce4c4ffbb38300ca19a7f01c7c915024dbc02595878b6bebb24bed5ef"                                        # revision 4.8 (active)
EXPECTED_RECORD_SHA256 = "a2b71c74e38f0f8554d822a152c260cb250a375dcb6bd4dd9ddc0a38394d0064"
REV4_7_MANIFEST_SHA256 = "bdb1e8de230e265cbb48936299d13e1142a3995c422e2429b485537397d8e9b7"   # revision 4.7 (history)
REV4_7_RECORD_SHA256 = "cb359780515dfe083fc189110027555e99e8117ca3a1e8a30a8ee1c33e64501f"
REV4_6_MANIFEST_SHA256 = "4c7bd62a16903beb8513bb4c23f966919dc9c5b4cc7c0be87e30b70ecb853ce9"   # revision 4.6 (history)
REV4_6_RECORD_SHA256 = "1bd16bcce4d8df8a1bc30156b7a0856ccdd40af5012ea5c44bdace6f9a0acde8"
REV4_5_MANIFEST_SHA256 = "87018c555302be46781a67422152dbaf3c72974f2ae8695d9036fb25f23c4871"   # revision 4.5 (history)
REV4_5_RECORD_SHA256 = "3a20a7f2fccaeb1c9fa72536b41c523a4a90d1696e57dcbaae28272014f7f5a7"
STRICT_TREES = ("evaluation/results", "reports", "datasets/manifests")
IMPLEMENTATION_TREES = ("aegis", "tests", "scripts")
# The only frozen files that may be absent. Pinned here (like the expected hashes) so that editing the baseline cannot declare
# further files local-only: the `distribution` flag is not covered by the frozen tree hash.
DECLARED_LOCAL_ONLY = frozenset({
    "evaluation/results/llm_benchmark_v2_20261127T171958Z.json",
    "evaluation/results/qwen3_think_probe_20261127.json",
    "evaluation/results/qwen3_think_probe2_20261127.json",
})


@dataclass
class Result:
    problems: list[str] = field(default_factory=list)
    not_verified: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    verified_strict_files: int = 0
    active_revision: str = ACTIVE_REVISION
    historical_revisions: tuple = HISTORICAL_REVISIONS

    @property
    def status(self) -> str:
        if self.problems:
            return f"FROZEN SPECIFICATION NOT VERIFIED: {len(self.problems)} problem(s)"
        if self.not_verified:
            return (f"FROZEN SPECIFICATION VERIFIED EXCEPT {len(self.not_verified)} DECLARED LOCAL-ONLY FILE(S), NOT VERIFIED "
                    f"(absent; only their declared SHA-256 is known): {', '.join(self.not_verified)}")
        return "FROZEN SPECIFICATION VERIFIED (complete: every frozen artefact present and checked)"


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _tree_hash(entries) -> str:
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(e["path"].encode("utf-8") + b"\0" + e["sha256"].encode("ascii") + b"\n")
    return h.hexdigest()


def _load_generator(root: Path):
    """The revision-4.8 manifest builder of that copy (it imports the copy's revision-4.5 generator for the hashing method and,
    read-only, the copy's revision-4.7 builder to reproduce revision 4.7 (and, through it, 4.6) from its archive)."""
    spec = importlib.util.spec_from_file_location(f"aegis_freeze_generator_public_{abs(hash(str(root)))}",
                                                  root / "evaluation/freeze/build_freeze_manifest_rev4_8.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)          # module level defines constants and functions only; main() is not called
    return mod


def _files(root: Path, rel: str) -> set[str]:
    base = root / rel
    if not base.is_dir():
        return set()
    return {p.relative_to(root).as_posix() for p in base.rglob("*") if p.is_file() and "__pycache__" not in p.parts}


def verify(root: Path = ROOT) -> Result:
    r = Result()
    freeze = root / "evaluation" / "freeze"
    revisions = (("revision 4.5", freeze / "freeze_manifest_rev4_5.json", freeze / "freeze_record_rev4_5.json",
                  freeze / "build_freeze_manifest.py", REV4_5_MANIFEST_SHA256, REV4_5_RECORD_SHA256),
                 ("revision 4.6", freeze / "freeze_manifest_rev4_6.json", freeze / "freeze_record_rev4_6.json",
                  freeze / "build_freeze_manifest_rev4_6.py", REV4_6_MANIFEST_SHA256, REV4_6_RECORD_SHA256),
                 ("revision 4.7", freeze / "freeze_manifest_rev4_7.json", freeze / "freeze_record_rev4_7.json",
                  freeze / "build_freeze_manifest_rev4_7.py", REV4_7_MANIFEST_SHA256, REV4_7_RECORD_SHA256),
                 ("revision 4.8", freeze / "freeze_manifest_rev4_8.json", freeze / "freeze_record_rev4_8.json",
                  freeze / "build_freeze_manifest_rev4_8.py", EXPECTED_MANIFEST_SHA256, EXPECTED_RECORD_SHA256))
    baseline_p = freeze / "public_baseline_rev4_5.json"
    for p in [x for rev in revisions for x in rev[1:4]] + [baseline_p]:
        if not p.is_file():
            r.problems.append(f"missing: {p.relative_to(root).as_posix()}")
    if r.problems:
        return r
    for label, manifest_p, record_p, gen_p, m_sha, r_sha in revisions:
        if _sha(manifest_p) != m_sha:
            r.problems.append(f"freeze manifest changed ({label})")
        if _sha(record_p) != r_sha:
            r.problems.append(f"freeze record changed ({label})")
        record = json.loads(record_p.read_text(encoding="utf-8"))
        if record.get("status") != "FROZEN" or record["frozen_manifest"]["sha256"] != m_sha:
            r.problems.append(f"freeze record is not FROZEN or names a different manifest ({label})")
        if _sha(gen_p) != record["manifest_generator"]["sha256"]:
            r.problems.append(f"manifest generator changed since the freeze ({label}; its hashing method can no longer be trusted)")
    if r.problems:
        return r
    for label, _m, record_p, *_ in revisions[1:]:
        if json.loads(record_p.read_text(encoding="utf-8")).get("hashing_generator", {}).get("sha256") != _sha(revisions[0][3]):
            r.problems.append(f"{label}: the freeze record names a different hashing generator")
    rec47 = json.loads(revisions[2][2].read_text(encoding="utf-8"))
    if rec47.get("supersedes", {}).get("revision") != "4.6" or rec47["supersedes"].get("manifest_sha256") != REV4_6_MANIFEST_SHA256:
        r.problems.append("revision 4.7: the freeze record does not supersede the frozen revision 4.6")
    rec48 = json.loads(revisions[3][2].read_text(encoding="utf-8"))
    if rec48.get("supersedes", {}).get("revision") != "4.7" or rec48["supersedes"].get("manifest_sha256") != REV4_7_MANIFEST_SHA256:
        r.problems.append("revision 4.8: the active freeze record does not supersede the frozen revision 4.7")
    manifest45 = json.loads(revisions[0][1].read_text(encoding="utf-8"))
    for label, manifest_p, *_ in revisions[1:]:
        if json.loads(manifest_p.read_text(encoding="utf-8"))["protected_trees"] != manifest45["protected_trees"]:
            r.problems.append(f"the {label.replace(' ', '-')} manifest does not carry the original protected-tree baseline forward "
                              "unchanged")
    manifest = json.loads(revisions[3][1].read_text(encoding="utf-8"))
    if r.problems:
        return r

    # ---- the baseline must reproduce the ORIGINAL manifest's tree hashes
    baseline = json.loads(baseline_p.read_text(encoding="utf-8"))
    if baseline.get("derived_from", {}).get("manifest_sha256") != REV4_5_MANIFEST_SHA256:
        r.problems.append("public baseline names a different manifest")
    trees = baseline.get("trees", {})
    if set(trees) != set(manifest["protected_trees"]):
        r.problems.append("public baseline does not cover exactly the manifest's protected trees")
        return r
    for rel, frozen in manifest["protected_trees"].items():
        entries = trees[rel]["entries"]
        if (len(entries) != frozen["files"] or _tree_hash(entries) != frozen["tree_sha256"]
                or any(not e["path"].startswith(rel + "/") for e in entries)):
            r.problems.append(f"public baseline for {rel} does not reproduce the frozen tree hash (baseline altered)")
    declared = baseline.get("withheld_local_only", {})
    if set(declared) != DECLARED_LOCAL_ONLY:
        r.problems.append("public baseline declares a different set of local-only files than this verifier allows")
    by_path = {e["path"]: e for t in trees.values() for e in t["entries"]}
    for p, w in declared.items():
        e = by_path.get(p)
        if e is None or e["sha256"] != w["sha256"] or e["distribution"] != "withheld_local_only" or \
                not any(p.startswith(s + "/") for s in STRICT_TREES):
            r.problems.append(f"withheld declaration inconsistent with the baseline: {p}")
    if {p for p, e in by_path.items() if e["distribution"] == "withheld_local_only"} != set(declared):
        r.problems.append("baseline marks files local-only that are not declared (or the reverse)")
    if r.problems:
        return r

    # ---- STRICT: non-tree frozen artefacts, through the generator's own hashing
    gen = _load_generator(root)
    now = gen.static_part()
    for key in now:
        if key == "protected_trees":
            continue
        if json.dumps(now[key], sort_keys=True) != json.dumps(manifest.get(key), sort_keys=True):
            r.problems.append(f"frozen artefact changed: {key}")
    for rel, v in now["historical_artefacts"].items():
        if not v["unchanged"]:
            r.problems.append(f"historical artefact changed: {rel}")
    # revision 4.7 reproduced from its archive (with 4.6 and 4.5 preserved), revision 4.8 limited to the approved diff; the strict
    # trees are checked file by file below (a clone omits the local-only files, so their tree hash is not comparable here)
    r.problems += [p for p in gen.revision_scope_problems(now) if not p.startswith(("historical artefact changed", "strict protected"))]

    # ---- STRICT trees, file by file
    for rel in STRICT_TREES:
        expected = {e["path"]: e for e in trees[rel]["entries"]}
        present = _files(root, rel)
        for p, e in sorted(expected.items()):
            if p in present:
                if _sha(root / p) != e["sha256"]:
                    r.problems.append(f"frozen file changed: {p}")
                else:
                    r.verified_strict_files += 1
            elif p in declared:
                r.not_verified.append(p)
            else:
                r.problems.append(f"frozen file missing (not declared local-only): {p}")
        for p in sorted(present - set(expected)):
            r.problems.append(f"unexpected file in a strict frozen tree: {p}")

    # ---- REPORTED: implementation trees
    for rel in IMPLEMENTATION_TREES:
        expected = {e["path"]: e["sha256"] for e in trees[rel]["entries"]}
        present = _files(root, rel)
        changed = sorted(p for p in expected if p in present and _sha(root / p) != expected[p])
        missing = sorted(p for p in expected if p not in present)
        added = sorted(present - set(expected))
        intact = not changed and not missing
        r.notes.append(f"{rel}: {len(expected)} frozen-snapshot files, pre-existing files byte-identical: "
                       f"{'YES' if intact else 'NO'}; added since the freeze: {len(added)} {added}"
                       + (f"; CHANGED: {changed}" if changed else "") + (f"; MISSING: {missing}" if missing else ""))
    r.notes.insert(0, f"active revision: {ACTIVE_REVISION} (freeze_record_rev4_8.json); historical revisions verified as history "
                      f"only: {', '.join(HISTORICAL_REVISIONS)}")
    return r


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--require-complete", action="store_true", help="fail when any declared local-only file is NOT VERIFIED")
    a = ap.parse_args()
    r = verify()
    for n in r.notes:
        print("NOTE:", n)
    for p in r.not_verified:
        print("NOT VERIFIED (declared local-only, absent):", p)
    for p in r.problems:
        print("PROBLEM:", p)
    if not r.problems:
        print(f"strict frozen-tree files verified: {r.verified_strict_files}; non-tree frozen artefacts verified via the generator")
    print(r.status)
    if r.problems or (a.require_complete and r.not_verified):
        sys.exit(1)


if __name__ == "__main__":
    main()
