"""Public-clone verification of the frozen specification (revision 4.8 active; revisions 4.7, 4.6 and 4.5 preserved as history).

`evaluation/freeze/verify_public_clone.py` must: verify every available frozen artefact strictly; report the three declared
local-only files as NOT VERIFIED when absent (never as verified); and fail on tampering, end-of-line conversion, missing or
unexpected files, an altered baseline or an extended local-only list. Mutations run on an isolated copy, never on the repository.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
import sys
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERIFIER = "evaluation/freeze/verify_public_clone.py"
LOCAL_ONLY = ("evaluation/results/llm_benchmark_v2_20261127T171958Z.json",
              "evaluation/results/qwen3_think_probe_20261127.json",
              "evaluation/results/qwen3_think_probe2_20261127.json")


def _load(root: Path):
    name = f"vpc_{abs(hash(str(root)))}"
    spec = importlib.util.spec_from_file_location(name, root / VERIFIER)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod                                     # dataclasses resolve their module through sys.modules
    spec.loader.exec_module(mod)
    return mod


def _needed_files() -> list[str]:
    """Everything the verifier reads: the freeze folder, the revision-4.8 builder's non-tree artefacts (incl. the revision-4.7,
    revision-4.6 and revision-4.5 archives and reviews, drafts v7 and builder v7) and the six protected trees."""
    gen = importlib.util.spec_from_file_location("gen_for_copy", ROOT / "evaluation/freeze/build_freeze_manifest_rev4_8.py")
    g = importlib.util.module_from_spec(gen)
    gen.loader.exec_module(g)
    files = {p.relative_to(ROOT).as_posix() for p in (ROOT / "evaluation/freeze").glob("*") if p.is_file()}
    files |= {p.relative_to(ROOT).as_posix() for p in (g.DOC, g.REVIEW, g.DRAFTS, g.BUILDER)}
    files |= set(g.HISTORICAL)
    for rel in g.PROTECTED:
        files |= {p.relative_to(ROOT).as_posix() for p in (ROOT / rel).rglob("*") if p.is_file() and "__pycache__" not in p.parts}
    return sorted(files - set(LOCAL_ONLY))


@pytest.fixture(scope="module")
def public_copy(tmp_path_factory) -> Path:
    """An isolated copy of what a public clone contains (byte-identical, local-only files omitted)."""
    dst = tmp_path_factory.mktemp("public_clone") / "AEGIS"
    for rel in _needed_files():
        (dst / rel).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / rel, dst / rel)
    return dst


@contextmanager
def changed(path: Path, new: bytes | None):
    """Temporarily replace (or, with None, remove) a file in the copy; restored afterwards."""
    old = path.read_bytes() if path.exists() else None
    try:
        if new is None:
            path.unlink()
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(new)
        yield
    finally:
        if old is None:
            path.unlink(missing_ok=True)
        else:
            path.write_bytes(old)


def test_repository_verifies_and_reports_completeness_honestly():
    r = _load(ROOT).verify(ROOT)
    assert r.problems == []
    assert r.active_revision == "4.8" and r.historical_revisions == ("4.7", "4.6", "4.5")
    if all((ROOT / p).is_file() for p in LOCAL_ONLY):          # the local working copy
        assert r.not_verified == [] and r.status.startswith("FROZEN SPECIFICATION VERIFIED (complete")
    else:                                                       # a public clone
        assert sorted(r.not_verified) == sorted(LOCAL_ONLY) and "NOT VERIFIED" in r.status


def test_public_copy_verifies_everything_available_and_names_the_unverified_files(public_copy):
    r = _load(public_copy).verify(public_copy)
    assert r.problems == []
    assert sorted(r.not_verified) == sorted(LOCAL_ONLY)
    assert "NOT VERIFIED" in r.status and "complete" not in r.status
    assert r.verified_strict_files == 29 - 3
    assert r.notes[0] == ("active revision: 4.8 (freeze_record_rev4_8.json); historical revisions verified as history only: "
                          "4.7, 4.6, 4.5")


@pytest.mark.parametrize("rel", ["reports/inv-benign_auth.json", "datasets/manifests/synthetic_source.json",
                                 "evaluation/results/retrieval_hashing768.json"])
def test_tampered_strict_file_fails(public_copy, rel):
    p = public_copy / rel
    with changed(p, p.read_bytes() + b" "):
        r = _load(public_copy).verify(public_copy)
    assert f"frozen file changed: {rel}" in r.problems and r.status.startswith("FROZEN SPECIFICATION NOT VERIFIED")


def test_end_of_line_conversion_fails_both_ways(public_copy):
    crlf = public_copy / "evaluation/results/retrieval_hashing768.csv"          # stored with CRLF
    assert b"\r\n" in crlf.read_bytes()
    with changed(crlf, crlf.read_bytes().replace(b"\r\n", b"\n")):              # what a Linux checkout with autocrlf does
        assert any("retrieval_hashing768.csv" in p for p in _load(public_copy).verify(public_copy).problems)
    lf = public_copy / "docs/experiment_design_qwen_roles.md"                    # stored with LF
    assert b"\r\n" not in lf.read_bytes()
    with changed(lf, lf.read_bytes().replace(b"\n", b"\r\n")):                  # what a Windows checkout with autocrlf does
        assert any("design_document" in p for p in _load(public_copy).verify(public_copy).problems)


def test_tampered_design_document_fails(public_copy):
    p = public_copy / "docs/experiment_design_qwen_roles.md"
    text = p.read_text(encoding="utf-8")
    with changed(p, text.replace("ambiguous attribution fails closed", "ambiguous attribution is accepted", 1).encode("utf-8")):
        problems = _load(public_copy).verify(public_copy).problems
    assert any("design_document" in x for x in problems) and any("policy_specifications" in x for x in problems)


def test_missing_public_file_fails_but_is_not_confused_with_a_local_only_file(public_copy):
    with changed(public_copy / "datasets/manifests/synthetic_source.json", None):
        r = _load(public_copy).verify(public_copy)
    assert "frozen file missing (not declared local-only): datasets/manifests/synthetic_source.json" in r.problems


def test_unexpected_file_in_a_strict_tree_fails(public_copy):
    with changed(public_copy / "evaluation/results/new_run.json", b"{}"):
        r = _load(public_copy).verify(public_copy)
    assert "unexpected file in a strict frozen tree: evaluation/results/new_run.json" in r.problems


def test_local_only_file_present_but_different_fails(public_copy):
    with changed(public_copy / LOCAL_ONLY[1], b"[]"):
        r = _load(public_copy).verify(public_copy)
    assert f"frozen file changed: {LOCAL_ONLY[1]}" in r.problems


def test_altered_baseline_cannot_hide_a_tampered_file(public_copy):
    bp = public_copy / "evaluation/freeze/public_baseline_rev4_5.json"
    rel = "reports/inv-benign_auth.json"
    fp = public_copy / rel
    tampered = fp.read_bytes() + b" "
    b = json.loads(bp.read_text(encoding="utf-8"))
    import hashlib
    for e in b["trees"]["reports"]["entries"]:
        if e["path"] == rel:
            e["sha256"] = hashlib.sha256(tampered).hexdigest()
    with changed(fp, tampered), changed(bp, json.dumps(b).encode("utf-8")):
        problems = _load(public_copy).verify(public_copy).problems
    assert "public baseline for reports does not reproduce the frozen tree hash (baseline altered)" in problems


def test_baseline_cannot_declare_further_local_only_files(public_copy):
    bp = public_copy / "evaluation/freeze/public_baseline_rev4_5.json"
    rel = "reports/inv-benign_auth.json"
    b = json.loads(bp.read_text(encoding="utf-8"))
    entry = next(e for e in b["trees"]["reports"]["entries"] if e["path"] == rel)
    entry["distribution"] = "withheld_local_only"
    b["withheld_local_only"][rel] = {"sha256": entry["sha256"], "reason": "hide it"}
    with changed(bp, json.dumps(b).encode("utf-8")), changed(public_copy / rel, None):
        r = _load(public_copy).verify(public_copy)
    assert r.problems and rel not in r.not_verified


def test_changed_generator_or_manifest_fails(public_copy):
    for rel, msg in (("evaluation/freeze/build_freeze_manifest.py", "manifest generator changed since the freeze (revision 4.5"),
                     ("evaluation/freeze/freeze_manifest_rev4_5.json", "freeze manifest changed (revision 4.5)"),
                     ("evaluation/freeze/build_freeze_manifest_rev4_6.py", "manifest generator changed since the freeze (revision 4.6"),
                     ("evaluation/freeze/freeze_manifest_rev4_6.json", "freeze manifest changed (revision 4.6)"),
                     ("evaluation/freeze/freeze_record_rev4_6.json", "freeze record changed (revision 4.6)"),
                     ("evaluation/freeze/build_freeze_manifest_rev4_7.py", "manifest generator changed since the freeze (revision 4.7"),
                     ("evaluation/freeze/freeze_manifest_rev4_7.json", "freeze manifest changed (revision 4.7)"),
                     ("evaluation/freeze/freeze_record_rev4_7.json", "freeze record changed (revision 4.7)"),
                     ("evaluation/freeze/build_freeze_manifest_rev4_8.py", "manifest generator changed since the freeze (revision 4.8"),
                     ("evaluation/freeze/freeze_manifest_rev4_8.json", "freeze manifest changed (revision 4.8)"),
                     ("evaluation/freeze/freeze_record_rev4_8.json", "freeze record changed (revision 4.8)")):
        p = public_copy / rel
        with changed(p, p.read_bytes() + b"\n"):
            assert any(msg in x for x in _load(public_copy).verify(public_copy).problems), rel


def test_changed_revision_4_5_archive_or_review_fails(public_copy):
    for rel in ("docs/archive/experiment_design_qwen_roles_rev4_5.md", "docs/policy_table_review_rev4_5.md"):
        p = public_copy / rel
        with changed(p, p.read_bytes() + b" "):
            problems = _load(public_copy).verify(public_copy).problems
        assert any(rel in x for x in problems) and any(x.startswith("revision 4.5 history:") for x in problems), rel


def test_changed_revision_4_6_archive_or_review_fails(public_copy):
    for rel in ("docs/archive/experiment_design_qwen_roles_rev4_6.md", "docs/policy_table_review_rev4_6.md"):
        p = public_copy / rel
        with changed(p, p.read_bytes() + b" "):
            problems = _load(public_copy).verify(public_copy).problems
        assert any(rel in x for x in problems) and any(x.startswith("revision 4.6 history:") for x in problems), rel


def test_changed_revision_4_7_archive_or_review_fails(public_copy):
    for rel in ("docs/archive/experiment_design_qwen_roles_rev4_7.md", "docs/policy_table_review_rev4_7.md"):
        p = public_copy / rel
        with changed(p, p.read_bytes() + b" "):
            problems = _load(public_copy).verify(public_copy).problems
        assert any(rel in x for x in problems) and any(x.startswith("revision 4.7 history:") for x in problems), rel


def test_changed_drafts_v7_or_builder_v7_fails(public_copy):
    for rel in ("evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v7.json",
                "evaluation/scenarios/drafts_for_review/build_drafts_v7.py"):
        p = public_copy / rel
        with changed(p, p.read_bytes() + b" "):
            problems = _load(public_copy).verify(public_copy).problems
        assert any(rel in x or "v7" in x for x in problems), rel


def test_changed_drafts_v8_or_review_rev4_8_fails(public_copy):
    for rel in ("evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v8.json",
                "evaluation/scenarios/drafts_for_review/build_drafts_v8.py", "docs/policy_table_review_rev4_8.md"):
        p = public_copy / rel
        with changed(p, p.read_bytes() + b" "):
            problems = _load(public_copy).verify(public_copy).problems
        assert any(x.startswith("frozen artefact changed:") for x in problems), rel


def test_change_outside_the_approved_revision_4_8_changes_fails(public_copy):
    p = public_copy / "docs/experiment_design_qwen_roles.md"
    text = p.read_bytes().decode("utf-8")
    with changed(p, text.replace("| 15c | 15b + a harmful indicator", "| 15c | 15b plus a harmful indicator", 1).encode("utf-8")):
        problems = _load(public_copy).verify(public_copy).problems
    assert any("rows other than 8c changed" in x for x in problems)


def test_a_change_to_section_5_9_fails(public_copy):
    p = public_copy / "docs/experiment_design_qwen_roles.md"
    text = p.read_bytes().decode("utf-8")
    with changed(p, text.replace("| **T4 low** | otherwise |", "| **T4 low** | otherwise (edited) |", 1).encode("utf-8")):
        problems = _load(public_copy).verify(public_copy).problems
    assert any("TRIAGE-2.4" in x for x in problems)


def test_reverting_a_reconciled_or_corrected_expectation_fails(public_copy):
    p = public_copy / "docs/experiment_design_qwen_roles.md"
    text = p.read_bytes().decode("utf-8")
    for old, new in (("| TI-U3 | (same) | T:8c | insufficient_evidence / undetermined / medium |",
                      "| TI-U3 | (same) | T:8c | insufficient_evidence / undetermined / high |"),             # revision 4.8
                     ("| T:1d | malicious / probable / critical |", "| T:1d | malicious / confirmed / critical |")):   # revision 4.7
        with changed(p, text.replace(old, new, 1).encode("utf-8")):
            problems = _load(public_copy).verify(public_copy).problems
        assert any("consistency matrix" in x for x in problems), old


def test_implementation_tree_changes_are_reported_not_failed(public_copy):
    p = public_copy / "aegis/config.py"
    with changed(p, p.read_bytes() + b"\n# changed\n"), changed(public_copy / "aegis/new_module.py", b"x = 1\n"):
        r = _load(public_copy).verify(public_copy)
    note = next(n for n in r.notes if n.startswith("aegis:"))
    assert r.problems == [] and "byte-identical: NO" in note and "CHANGED: ['aegis/config.py']" in note
    assert "aegis/new_module.py" in note
