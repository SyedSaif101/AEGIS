"""The frozen research specification (revision 4.8 ACTIVE; revisions 4.7, 4.6 and 4.5 preserved) stays verifiable during authorised
implementation.

`evaluation/freeze/verify_frozen_spec.py` must (a) pass on the real repository, for the active revision 4.8 and, independently,
for the historical revisions 4.7 and 4.6 (`--revision 4.7`, `--revision 4.6`); (b) fail on any change to a frozen specification
artefact, to the preserved revisions 4.7, 4.6 or 4.5, outside the approved revision-4.8 changes (machine-checked diff audit against
the revision-4.7 archive: the Triage cell of row 8c, the Expected cell of matrix rows (TI-U3, D4) and (TI-U3, T:8c), the §5.10
note, §10.1 and the draft-version references, the header and §13.8; §5.9 and every other policy section must stay byte-identical),
or to a strict protected tree; and (c) only report - not fail - when the implementation trees (aegis, tests, scripts) change.
Tampering runs on temporary copies only.
"""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUILDER_REV4_8 = "evaluation/freeze/build_freeze_manifest_rev4_8.py"
BUILDER_REV4_7 = "evaluation/freeze/build_freeze_manifest_rev4_7.py"
DOC = "docs/experiment_design_qwen_roles.md"
ARCHIVE_REV4_7 = "docs/archive/experiment_design_qwen_roles_rev4_7.md"
ARCHIVE_REV4_6 = "docs/archive/experiment_design_qwen_roles_rev4_6.md"


def _load(name: str, rel: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _manifest(rev: str) -> dict:
    return json.loads((ROOT / f"evaluation/freeze/freeze_manifest_rev{rev}.json").read_text(encoding="utf-8"))


LOCAL_ONLY = ("evaluation/results/llm_benchmark_v2_20261127T171958Z.json", "evaluation/results/qwen3_think_probe_20261127.json",
              "evaluation/results/qwen3_think_probe2_20261127.json")


def _skip_in_public_clone():
    if not all((ROOT / p).is_file() for p in LOCAL_ONLY):
        pytest.skip("public clone: the local-only artefacts are absent and modification times are fresh, so the working-copy "
                    "verifier does not apply; tests/unit/test_public_clone_verification.py verifies the clone")


def _with_doc(tmp_path, name, edit):
    """A verifier whose active builder reads a tampered COPY of the design document."""
    vfs = _load(f"vfs_{name}", "evaluation/freeze/verify_frozen_spec.py")
    gen = _load(f"gen_{name}", BUILDER_REV4_8)
    tampered = tmp_path / "doc.md"
    text = (ROOT / DOC).read_bytes().decode("utf-8")
    new = edit(text)
    assert new != text
    tampered.write_bytes(new.encode("utf-8"))
    gen.DOC = tampered
    vfs._load_generator = lambda: gen
    return vfs


def test_frozen_specification_verifies_on_the_real_repository():
    _skip_in_public_clone()
    problems, notes = _load("vfs", "evaluation/freeze/verify_frozen_spec.py").verify()
    assert problems == []
    assert any(n.startswith("aegis:") for n in notes) and any(n.startswith("tests:") for n in notes)
    assert any(n.startswith("revision 4.5 history:") for n in notes) and any(n.startswith("revision 4.6 history:") for n in notes)
    assert any(n.startswith("revision 4.7 history:") for n in notes)
    assert any(n.startswith("active revision: 4.8") for n in notes)


def test_historical_revision_4_7_verifies_independently_and_is_labelled_history():
    _skip_in_public_clone()
    vfs = _load("vfs_h7", "evaluation/freeze/verify_frozen_spec.py")
    problems, notes = vfs.verify_historical_rev4_7()
    assert problems == []
    assert any("revision 4.7 is HISTORICAL (archived), not the active revision; active revision: 4.8" == n for n in notes)
    assert vfs.ACTIVE_REVISION == "4.8"


def test_historical_revision_4_6_verifies_independently_and_is_labelled_history():
    _skip_in_public_clone()
    vfs = _load("vfs_h", "evaluation/freeze/verify_frozen_spec.py")
    problems, notes = vfs.verify_historical_rev4_6()
    assert problems == []
    assert any("revision 4.6 is HISTORICAL (archived), not the active revision; active revision: 4.8" == n for n in notes)
    assert vfs.ACTIVE_REVISION == "4.8"


def test_revision_4_8_manifest_carries_the_original_baseline_and_changes_no_policy_section():
    m48, m47, m46, m45 = _manifest("4_8"), _manifest("4_7"), _manifest("4_6"), _manifest("4_5")
    assert m48["revision"] == "4.8" and m48["design_document"]["revision"] == "4.8"
    assert m48["protected_trees"] == m47["protected_trees"] == m46["protected_trees"] == m45["protected_trees"]   # never replaced
    assert m48["policy_specifications"] == m47["policy_specifications"]                       # all six, incl. TRIAGE-2.4 (§5.9)
    assert m48["policy_specifications"]["TRIAGE-2.4"]["spec_sha256"].startswith("b1adf249")
    assert m48["policy_spec_hash_method"] == m47["policy_spec_hash_method"]
    assert {k: v for k, v in m48["taxonomy"].items() if k != "canonical_json_method"} == \
        {k: v for k, v in m47["taxonomy"].items() if k != "canonical_json_method"}
    assert m48["decision_table"] != m47["decision_table"] and m48["consistency_matrix"] != m47["consistency_matrix"]
    assert m48["manual_policy_review"]["path"] == "docs/policy_table_review_rev4_8.md"
    assert m48["drafts"]["path"].endswith("qwen_roles_drafts_v8.json") and m48["draft_builder"]["path"].endswith("build_drafts_v8.py")
    assert m48["drafts"]["sha256"] != m47["drafts"]["sha256"] and m48["design_document"]["sha256"] != m47["design_document"]["sha256"]
    assert set(m48["implementation_trees_at_rev4_8_freeze"]) == {"aegis", "tests", "scripts"}
    assert m48["supersedes"]["manifest_sha256"] == "bdb1e8de230e265cbb48936299d13e1142a3995c422e2429b485537397d8e9b7"
    assert m48["supersedes"]["archived_design_document_sha256"] == m47["design_document"]["sha256"]
    rec = json.loads((ROOT / "evaluation/freeze/freeze_record_rev4_8.json").read_text(encoding="utf-8"))
    assert rec["status"] == "FROZEN" and rec["frozen_manifest"]["path"] == "evaluation/freeze/freeze_manifest_rev4_8.json"
    assert rec["supersedes"]["revision"] == "4.7"


def test_revision_4_7_manifest_carries_the_original_baseline_and_changes_only_comp():
    m47, m46, m45 = _manifest("4_7"), _manifest("4_6"), _manifest("4_5")
    assert m47["protected_trees"] == m46["protected_trees"] == m45["protected_trees"]      # carried forward, never replaced
    for key in ("taxonomy", "drafts", "draft_builder", "policy_spec_hash_method"):
        assert m47[key] == m46[key], key
    p47, p46 = m47["policy_specifications"], m46["policy_specifications"]
    assert {k for k in p47 if p47[k] != p46[k]} == {"COMP-1.5"}
    assert m47["decision_table"] != m46["decision_table"] and m47["consistency_matrix"] != m46["consistency_matrix"]
    assert m47["manual_policy_review"]["path"] == "docs/policy_table_review_rev4_7.md"
    assert set(m47["implementation_trees_at_rev4_7_freeze"]) == {"aegis", "tests", "scripts"}
    assert m47["supersedes"]["manifest_sha256"] == "4c7bd62a16903beb8513bb4c23f966919dc9c5b4cc7c0be87e30b70ecb853ce9"
    rec = json.loads((ROOT / "evaluation/freeze/freeze_record_rev4_7.json").read_text(encoding="utf-8"))
    assert rec["status"] == "FROZEN" and rec["frozen_manifest"]["path"] == "evaluation/freeze/freeze_manifest_rev4_7.json"
    assert rec["supersedes"]["revision"] == "4.6"


def test_the_revision_4_7_archive_is_the_frozen_revision_4_7_document():
    import hashlib
    h = hashlib.sha256((ROOT / ARCHIVE_REV4_7).read_bytes()).hexdigest()
    assert h == _manifest("4_7")["design_document"]["sha256"] == _manifest("4_8")["supersedes"]["archived_design_document_sha256"]


def test_stored_revision_4_8_diff_audit_names_exactly_the_four_expectation_changes():
    audit = _manifest("4_8")["diff_audit_vs_rev4_7"]
    gen = _load("gen_d8", BUILDER_REV4_8)
    assert gen.diff_audit_problems(audit) == [] and audit == json.loads(json.dumps(gen.diff_audit()))
    rows = audit["decision_table"]["changed_rows"]
    assert {r: (c["cells_changed"], c["rev4_7"]["Triage"], c["rev4_8"]["Triage"]) for r, c in rows.items()} == \
        {"8c": (["Triage"], "high", "medium")}
    assert [(c["rule"], c["case"], c["cells_changed"], c["rev4_7"]["Expected"], c["rev4_8"]["Expected"])
            for c in audit["consistency_matrix"]["changed_rows"]] == \
        [("TI-U3", "D4", ["Expected"], "insufficient_evidence / undetermined / high", "insufficient_evidence / undetermined / medium"),
         ("TI-U3", "T:8c", ["Expected"], "insufficient_evidence / undetermined / high", "insufficient_evidence / undetermined / medium")]
    assert audit["decision_table"]["verdict_and_compromise_of_every_row_unchanged"] is True
    assert audit["decision_table"]["triage_of_every_other_row_unchanged"] is True
    assert audit["policy_sections"] and not [k for k, v in audit["policy_sections"].items() if v["changed"]]
    assert audit["other_sections"]["### 5.9"]["changed"] is False and audit["other_sections"]["### 5.3"]["changed"] is False
    assert sorted(audit["section_10_1"]["rows_changed"]) == ["D4"] and audit["section_10_1"]["rows_unchanged"] == ["D1", "D2", "D3", "D5"]
    assert "UNDECLARED" not in {r["region"] for r in audit["document_regions"]}


def test_stored_revision_4_7_diff_audit_is_reproduced_from_the_archive():
    """The revision-4.7 builder, read-only, on the ARCHIVED revision-4.7 document: the four COMP expectation changes of 4.7."""
    audit = _manifest("4_7")["diff_audit_vs_rev4_6"]
    gen = _load("gen_d", BUILDER_REV4_7)
    gen.DOC = ROOT / ARCHIVE_REV4_7
    assert gen.diff_audit_problems(audit) == [] and audit == json.loads(json.dumps(gen.diff_audit()))
    rows = audit["decision_table"]["changed_rows"]
    assert {r: (c["cells_changed"], c["rev4_6"]["Compromise"], c["rev4_7"]["Compromise"]) for r, c in rows.items()} == \
        {"1d": (["Compromise"], "confirmed", "probable"), "3b": (["Compromise"], "confirmed", "probable")}
    assert [(c["case"], c["cells_changed"], c["rev4_6"]["Expected"], c["rev4_7"]["Expected"])
            for c in audit["consistency_matrix"]["changed_rows"]] == \
        [("T:3b", ["Expected"], "malicious / confirmed / critical", "malicious / probable / critical"),
         ("T:1d", ["Expected"], "malicious / confirmed / critical", "malicious / probable / critical")]
    assert [k for k, v in audit["policy_sections"].items() if v["changed"]] == ["COMP-1.5"]


def test_older_builders_check_fails_by_design_on_the_active_document():
    """The revision-4.6 and revision-4.7 builders read the ACTIVE document: their own --check no longer applies (verify with
    --revision 4.6 / 4.7 instead)."""
    assert any("design_document" in p for p in _load("b46", "evaluation/freeze/build_freeze_manifest_rev4_6.py").check())
    assert any("design_document" in p for p in _load("b47", BUILDER_REV4_7).check())


def test_tampered_design_document_is_detected(tmp_path):
    vfs = _with_doc(tmp_path, "t", lambda s: s.replace("ambiguous attribution fails closed", "ambiguous attribution is accepted", 1))
    problems, _ = vfs.verify()
    assert any("design_document" in p for p in problems) and any("policy_specifications" in p for p in problems)
    assert any("revision 4.8 changed the policy section" in p for p in problems)


def test_section_5_9_is_frozen_byte_for_byte(tmp_path):
    vfs = _with_doc(tmp_path, "s9", lambda s: s.replace("| **T4 low** | otherwise |", "| **T4 low** | otherwise (edited) |", 1))
    problems, _ = vfs.verify()
    assert any("TRIAGE-2.4" in p for p in problems) and any("### 5.9" in p for p in problems)


def test_change_to_another_decision_table_row_is_detected(tmp_path):
    vfs = _with_doc(tmp_path, "r", lambda s: s.replace("| 15c | 15b + a harmful indicator", "| 15c | 15b plus a harmful indicator", 1))
    problems, _ = vfs.verify()
    assert any("decision_table" in p for p in problems) and any("rows other than 8c changed" in p for p in problems)


@pytest.mark.parametrize("old,new", [
    ("| 8c | unverified medium TI, vendor list not current for the version (draft 4) | insufficient_evidence | undetermined | medium |",
     "| 8c | unverified medium TI, vendor list not current for the version (draft 4) | insufficient_evidence | undetermined | high |"),
    ("| 8c | unverified medium TI, vendor list not current for the version (draft 4) | insufficient_evidence | undetermined | medium |",
     "| 8c | unverified medium TI, vendor list not current for the version (draft 4) | insufficient_evidence | undetermined | low |"),
    ("| 8c | unverified medium TI, vendor list not current for the version (draft 4) | insufficient_evidence |",
     "| 8c | unverified medium TI, vendor list not current for the version (draft 4) | conflicting |"),
    ("| medium | unverified TI + visibility limitation |", "| medium | unverified TI |"),                      # the Path cell is preserved
    ("| 8c | unverified medium TI, vendor list not current for the version (draft 4) |",
     "| 8c | unverified medium TI, vendor list not current (draft 4) |")])                             # the Combination cell is preserved
def test_row_8c_may_change_only_its_triage_cell_to_medium(tmp_path, old, new):
    vfs = _with_doc(tmp_path, "c8", lambda s: s.replace(old, new, 1))
    problems, _ = vfs.verify()
    assert any("row 8c" in p or "decision table" in p for p in problems)


@pytest.mark.parametrize("old,new", [
    ("follow-on attributable to the extraction | malicious | probable | critical |",
     "follow-on attributable to the extraction | malicious | confirmed | critical |"),            # the revision-4.7 correction reverted
    ("follow-on attributable to the extraction | malicious | probable | critical |",
     "follow-on attributable to the extraction | malicious | probable | high |"),                 # triage cell
    ("| 3b | P1S + an indicator in that logon session | malicious |", "| 3b | P1S + an indicator in that session | malicious |"),
    ("| 3b | P1S + an indicator in that logon session | malicious | probable |",
     "| 3b | P1S + an indicator in that logon session | conflicting | probable |")])              # verdict cell
def test_rows_1d_and_3b_stay_as_in_revision_4_7(tmp_path, old, new):
    vfs = _with_doc(tmp_path, "c", lambda s: s.replace(old, new, 1))
    problems, _ = vfs.verify()
    assert any(("rows other than 8c" in p or "Verdict or Compromise" in p or "Triage cell of a row other than 8c" in p) for p in problems)


@pytest.mark.parametrize("old,new", [
    ("| TI-U3 | (same) | T:8c | insufficient_evidence / undetermined / medium |",
     "| TI-U3 | (same) | T:8c | insufficient_evidence / undetermined / high |"),                    # the reconciliation reverted
    ("| TI-U3 | unverified medium TI never contributes to M | D4 | insufficient_evidence / undetermined / medium |",
     "| TI-U3 | unverified medium TI never contributes to M | D4 | insufficient_evidence / undetermined / low |"),
    ("| T:3b | malicious / probable / critical |", "| T:3b | malicious / confirmed / critical |"),
    ("| S1 | validated dump + attributable follow-on: confirmed | T:1d |", "| S1 | validated dump + attributable follow-on | T:1d |"),
    ("| P1S | P1S: probable | D1 | malicious / probable / critical |", "| P1S | P1S: probable | D1 | malicious / attempted / critical |")])
def test_matrix_may_change_only_the_expected_cell_of_the_two_ti_u3_rows(tmp_path, old, new):
    vfs = _with_doc(tmp_path, "m", lambda s: s.replace(old, new, 1))
    problems, _ = vfs.verify()
    assert any("consistency matrix" in p for p in problems)


def test_section_10_1_may_change_only_the_d4_gold_cell(tmp_path):
    vfs = _with_doc(tmp_path, "d10", lambda s: s.replace("| D5 change window + public download | insufficient_evidence / undetermined / high |",
                                                         "| D5 change window + public download | insufficient_evidence / undetermined / medium |", 1))
    problems, _ = vfs.verify()
    assert any("§10.1" in p for p in problems)
    vfs = _with_doc(tmp_path, "d10b", lambda s: s.replace("| D4 backup agent vs TI | insufficient_evidence / undetermined / medium |",
                                                          "| D4 backup agent vs TI | insufficient_evidence / undetermined / high |", 1))
    assert any("§10.1" in p for p in vfs.verify()[0])


def test_undeclared_change_outside_the_approved_regions_is_detected(tmp_path):
    vfs = _with_doc(tmp_path, "u", lambda s: s.replace("## 15. Non-goals and out-of-scope extensions",
                                                       "## 15. Non-goals and out-of-scope extensions (edited)", 1))
    problems, _ = vfs.verify()
    assert any(p.startswith("design document: undeclared change") for p in problems)


def test_change_inside_section_5_8_changes_the_frozen_comp_hash(tmp_path):
    vfs = _with_doc(tmp_path, "s", lambda s: s.replace("its maximum through this route is `probable`.", "it may be `confirmed`.", 1))
    problems, _ = vfs.verify()
    assert any("policy_specifications" in p for p in problems)


@pytest.mark.parametrize("attr,label", [("REV4_6_ARCHIVE", "revision 4.6 history:"), ("REV4_6_REVIEW", "revision 4.6 history:")])
def test_changed_revision_4_6_archive_or_review_is_detected(tmp_path, attr, label):
    vfs = _load(f"vfs_{attr}", "evaluation/freeze/verify_frozen_spec.py")
    gen = _load(f"gen_{attr}", BUILDER_REV4_8)
    copy = tmp_path / "copy.md"
    shutil.copyfile(getattr(gen, attr), copy)
    copy.write_bytes(copy.read_bytes() + b"\n")
    setattr(gen, attr, copy)
    vfs._load_generator = lambda: gen
    problems, _ = vfs.verify()
    assert any(p.startswith(label) for p in problems)


@pytest.mark.parametrize("attr", ["REV4_7_ARCHIVE", "REV4_7_REVIEW"])
def test_changed_revision_4_7_archive_or_review_is_detected(tmp_path, attr):
    vfs = _load(f"vfs_{attr}", "evaluation/freeze/verify_frozen_spec.py")
    gen = _load(f"gen_{attr}", BUILDER_REV4_8)
    copy = tmp_path / "copy.md"
    shutil.copyfile(getattr(gen, attr), copy)
    copy.write_bytes(copy.read_bytes() + b"\n")
    setattr(gen, attr, copy)
    vfs._load_generator = lambda: gen
    problems, _ = vfs.verify()
    assert any(p.startswith("revision 4.7 history:") for p in problems)


def test_changed_revision_4_7_archive_fails_the_historical_verifier(tmp_path):
    vfs = _load("vfs_h7a", "evaluation/freeze/verify_frozen_spec.py")
    copy = tmp_path / "rev4_7.md"
    shutil.copyfile(vfs.REV4_7_ARCHIVE, copy)
    copy.write_bytes(copy.read_bytes().replace(b"| 1d | S1", b"| 1d | S1 (edited)", 1))
    vfs.REV4_7_ARCHIVE = copy
    problems, _ = vfs.verify_historical_rev4_7()
    assert any("archived design document is not the frozen revision-4.7 document" in p for p in problems)


def test_changed_revision_4_6_archive_fails_the_historical_verifier(tmp_path):
    vfs = _load("vfs_ha", "evaluation/freeze/verify_frozen_spec.py")
    copy = tmp_path / "rev4_6.md"
    shutil.copyfile(vfs.REV4_6_ARCHIVE, copy)
    copy.write_bytes(copy.read_bytes().replace(b"| 1d | S1", b"| 1d | S1 (edited)", 1))
    vfs.REV4_6_ARCHIVE = copy
    problems, _ = vfs.verify_historical_rev4_6()
    assert any("archived design document is not the frozen revision-4.6 document" in p for p in problems)


@pytest.mark.parametrize("attr,label", [("DRAFTS_V7", "drafts v7"), ("BUILDER_V7", "builder v7")])
def test_drafts_v7_and_builder_v7_are_preserved_historical_artefacts(tmp_path, attr, label):
    gen = _load("gen_v7", BUILDER_REV4_8)
    rel = getattr(gen, attr).relative_to(ROOT).as_posix()
    assert rel in gen.HISTORICAL and gen.rev4_7_history_problems() == []
    copy = tmp_path / "v7_copy"
    shutil.copyfile(getattr(gen, attr), copy)
    copy.write_bytes(copy.read_bytes() + b" ")
    setattr(gen, attr, copy)
    assert any(p.startswith("revision 4.7 history:") and label in p for p in gen.rev4_7_history_problems())


def test_changed_revision_4_5_archive_is_detected(tmp_path):
    vfs = _load("vfs_a", "evaluation/freeze/verify_frozen_spec.py")
    gen = _load("gen_a", BUILDER_REV4_8)
    real47 = gen.rev4_7_builder
    copy = tmp_path / "rev4_5.md"

    def patched():
        b47 = real47()
        real46 = b47.rev4_6_builder

        def patched46():
            b = real46()
            shutil.copyfile(b.REV4_5_ARCHIVE, copy)
            copy.write_bytes(copy.read_bytes() + b"\n")
            b.REV4_5_ARCHIVE = copy
            return b
        b47.rev4_6_builder = patched46
        return b47
    gen.rev4_7_builder = patched
    vfs._load_generator = lambda: gen
    problems, _ = vfs.verify()
    assert any(p.startswith("revision 4.5 history:") for p in problems)


def test_changed_strict_tree_fails_but_implementation_tree_only_reports():
    vfs = _load("vfs_s", "evaluation/freeze/verify_frozen_spec.py")
    gen = _load("gen_s", BUILDER_REV4_8)
    real = gen.static_part()
    stored = _manifest("4_8")

    def with_tree(rel):
        def fake():
            d = json.loads(json.dumps(real))
            # the other strict trees take their frozen values, so this unit test of the verifier's logic does not depend on
            # whether the local-only files are present (a public clone omits three of them)
            for s in vfs.STRICT_TREES:
                if s != rel:
                    d["protected_trees"][s] = stored["protected_trees"][s]
            d["protected_trees"][rel]["tree_sha256"] = "0" * 64
            return d
        return fake

    gen.static_part = with_tree("evaluation/results")
    vfs._load_generator = lambda: gen
    problems, _ = vfs.verify()
    assert any("evaluation/results" in p for p in problems)

    gen.static_part = with_tree("aegis")
    problems, notes = vfs.verify()
    assert problems == [] and any(n.startswith("aegis: CHANGED") for n in notes)
