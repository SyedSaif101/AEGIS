"""Build the PUBLIC per-file baseline of the frozen revision-4.5 specification (`public_baseline_rev4_5.json`).

Why: the frozen manifest stores one hash per protected tree, so a clone that intentionally omits local-only files (or that lost
modification times, as every clone does) cannot be checked file by file. This builder derives the per-file list of every protected
tree AS FROZEN and proves it against the original manifest: hashing the list with the generator's exact tree method must reproduce
the manifest's `tree_sha256` and file count for every tree. The manifest, freeze record, generator and `verify_frozen_spec.py` are
read only and never modified.

Revision 4.6 (2026-12-15) carries this ORIGINAL protected-tree baseline forward unchanged, so the baseline stays derived from
the revision-4.5 manifest (the verifier's REV4_5_* constants) and is not rebuilt for revision 4.6.

It refuses to run unless the working copy passes `verify_frozen_spec.py` first (every frozen file present and intact).

    python -I evaluation/freeze/build_public_baseline.py            # write (refuses to overwrite a different existing baseline)
    python -I evaluation/freeze/build_public_baseline.py --check    # rebuild in memory and compare with the stored baseline
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FREEZE = ROOT / "evaluation" / "freeze"
OUT = FREEZE / "public_baseline_rev4_5.json"

# Frozen artefacts that are intentionally NOT distributed. Identified by path and SHA-256 only; their content is never printed.
WITHHELD = {
    "evaluation/results/llm_benchmark_v2_20261127T171958Z.json":
        "contains raw model reasoning (`thinking`), which repeated a synthetic canary planted in a prompt",
    "evaluation/results/qwen3_think_probe_20261127.json": "contains raw model reasoning (`thinking`) from diagnostic probes",
    "evaluation/results/qwen3_think_probe2_20261127.json": "contains raw model reasoning (`thinking`) from diagnostic probes",
}


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def tree_hash_of(entries: list[dict]) -> str:
    """The generator's tree method (build_freeze_manifest.tree_hash) applied to a (path, sha256) list."""
    h = hashlib.sha256()
    for e in sorted(entries, key=lambda x: x["path"]):
        h.update(e["path"].encode("utf-8") + b"\0" + e["sha256"].encode("ascii") + b"\n")
    return h.hexdigest()


def build() -> dict:
    vfs = _load("aegis_verify_frozen_spec", FREEZE / "verify_frozen_spec.py")
    problems, _ = vfs.verify()
    if problems:
        raise SystemExit(f"working copy does not pass verify_frozen_spec.py: {problems}")
    manifest = json.loads(vfs.REV4_5_MANIFEST.read_text(encoding="utf-8"))   # the original protected-tree baseline
    trees = {}
    for rel, frozen in manifest["protected_trees"].items():
        # files that existed at the frozen snapshot: written no later than its latest modification time (+1 s, whole seconds)
        cutoff = datetime.strptime(frozen["latest_modification_utc"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=timezone.utc).timestamp() + 1
        files = sorted(p for p in (ROOT / rel).rglob("*") if p.is_file() and "__pycache__" not in p.parts
                       and p.stat().st_mtime < cutoff)
        entries = [{"path": p.relative_to(ROOT).as_posix(), "sha256": _sha(p), "bytes": p.stat().st_size,
                    "distribution": "withheld_local_only" if p.relative_to(ROOT).as_posix() in WITHHELD else "public"}
                   for p in files]
        if len(entries) != frozen["files"] or tree_hash_of(entries) != frozen["tree_sha256"]:
            raise SystemExit(f"{rel}: the per-file list does not reproduce the frozen tree hash; refusing to write a baseline")
        trees[rel] = {"strict": rel in vfs.STRICT_TREES, "files": len(entries), "tree_sha256": frozen["tree_sha256"],
                      "entries": entries}
    listed = {e["path"] for t in trees.values() for e in t["entries"]}
    if set(WITHHELD) - listed:
        raise SystemExit(f"withheld files not in the frozen snapshot: {sorted(set(WITHHELD) - listed)}")
    return {
        "baseline": "public per-file baseline of the frozen research specification, revision 4.5",
        "derived_from": {"manifest": "evaluation/freeze/freeze_manifest_rev4_5.json", "manifest_sha256": vfs.REV4_5_MANIFEST_SHA256,
                         "freeze_record_sha256": vfs.REV4_5_RECORD_SHA256,
                         "generator_sha256": _sha(vfs.GENERATOR)},
        "method": ("for each protected tree: the files of the frozen snapshot with their SHA-256; hashing the sorted lines "
                   "'<path>\\0<sha256>\\n' reproduces the manifest's tree_sha256 (generator method build_freeze_manifest.tree_hash)"),
        "withheld_local_only": {p: {"sha256": next(e["sha256"] for t in trees.values() for e in t["entries"] if e["path"] == p),
                                    "reason": r} for p, r in sorted(WITHHELD.items())},
        "withheld_note": ("withheld files are bound to the frozen manifest only through the tree hash; a clone without them can "
                          "NOT verify their content, and the public verifier reports them as NOT VERIFIED"),
        "trees": trees,
    }


def _dump(d: dict) -> str:
    return json.dumps(d, indent=1, sort_keys=True, ensure_ascii=False) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    a = ap.parse_args()
    text = _dump(build())
    if a.check:
        ok = OUT.exists() and OUT.read_text(encoding="utf-8") == text
        print("BASELINE CHECK OK" if ok else "BASELINE CHECK FAILED: stored baseline differs from the rebuilt one")
        sys.exit(0 if ok else 1)
    if OUT.exists() and OUT.read_text(encoding="utf-8") != text:
        raise SystemExit("a different baseline already exists; refusing to overwrite (inspect it first)")
    OUT.write_bytes(text.encode("utf-8"))
    print(f"wrote {OUT.relative_to(ROOT).as_posix()} sha256 {_sha(OUT)}")


if __name__ == "__main__":
    main()
