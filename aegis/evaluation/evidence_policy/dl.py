"""DL-2.0 - the deterministic labeller (experiment condition D0).

Implements the FROZEN specification `docs/experiment_design_qwen_roles.md` §6.1 ("DL-2.0 (unchanged)", design revision 4.8; the text
is hashed in `FROZEN_SPEC_SHA256`). DL-2.0 produces the label PROPOSALS that AGG-2.4 turns into evidence: one `GroupProposal` per
telemetry group, in exactly the form a model call (conditions C1-C4) produces, so D0 and C1-C4 share PROV, CTX, AGG, COMP and TRIAGE
byte for byte. A proposal is only a candidate; the §5.3 support rules in AGG decide whether it is evidence. DL-2.0 never decides a
verdict, compromise or triage level, never reads context records, and calls no model and no network.

Rules (first THREE MATCHING ROWS, in this priority order; signals come from the existing read-only legacy code
`aegis.security.event_correlator.correlate_authentication` and `process_analysis.command_features`):
  1  credential-dumping tooling in a command, or a Sysmon 10 access to lsass            -> credential_dumping
  2  correlate_authentication kind `bruteforce` over the group's authentication records  -> brute_force_authentication
  3  `download_cradle`                                                                    -> ingress_tool_transfer
  4  `encoded_command`                                                                    -> obfuscated_command
  5  `persistence_task` or a 4698 record                                                  -> scheduled_task_persistence
  6  4720 -> local_account_creation; 4728 / 4732 / 4756 -> account_privilege_change
  7  LOLBIN image                                                                         -> signed_binary_proxy_execution
  8  interpreter image with a non-empty command                                           -> command_interpreter_execution
  9  management-agent parent                                                              -> sanctioned_admin_activity
 10  a VALID admissible signature with a services or management-agent parent              -> trusted_signed_software
 11  otherwise                                                                            -> unknown_behaviour
DL-2.0 deliberately has no rule for WMI, lateral movement, run keys, services, log clearing or Office children (design revision 4
text): it is the existing deterministic capability, not a saturation labeller.

Interpretations where the frozen text is silent (each one is fail-safe: it can only produce fewer or non-committal labels):
  DI-1  Row 6 is one row with two outcomes; every outcome of a matched row is kept, and the total is capped at 3 labels (AGG rejects
        a call with more, §5.3), in priority order. The cap is recorded (`truncated`).
  DI-2  Row 10 needs an `AdmissibleSignature` (CTX's placeholder for a FUTURE admissible source, blocker B-3). No such source exists,
        so with the production inputs row 10 never matches; a signature is never read from a telemetry field. A caller may pass
        signatures keyed by group id only to exercise the rule.
  DI-3  Rows act on the group's records that PROV KEPT (valid, de-duplicated). An uid PROV dropped or never saw is listed in
        `missing_uids` and contributes nothing; a group with no kept record gets `unknown_behaviour` (row 11).
  DI-4  A command is the plain command line; row 1 additionally searches the plain + decoded text (`prov.command_text`) with AGG's own
        credential-dumping patterns, so DL and the support rule cannot disagree about what the tooling looks like.
  DI-5  The legacy brute-force correlator groups by (host, source address); the group's own records are its input, so a
        group that holds fewer than 5 failures inside 10 minutes from one source never matches row 2.
  DI-6  Group ids must be unique: a duplicate is a caller error (ValueError), never silently merged.
"""
from __future__ import annotations

from typing import Mapping, Optional, Sequence

from pydantic import BaseModel, Field

from aegis.evaluation.evidence_policy.agg import ALL_LABELS, LSASS, MAX_LABELS, RX_DUMP, GroupProposal
from aegis.evaluation.evidence_policy.ctx import AdmissibleSignature
from aegis.evaluation.evidence_policy.prov import (CREATION_KINDS, SEC, ProvenanceResult, command_text, credential_store_access,
                                                    ordering_key, record_kind)
from aegis.security.event_correlator import correlate_authentication
from aegis.security.process_analysis import LOLBINS, SHELLS, base_name, command_features
from aegis.security.schemas import NormalizedEvent

POLICY_ID = "DL-2.0"
FROZEN_SPEC_SHA256 = "c4dce25624c09afc279fee0395ba406ed0ad4dbd5051636464c5e5cd444e5336"   # manifest policy_specifications["DL-2.0"]
MAX_MATCHED_ROWS = 3
MGMT_PARENTS = frozenset({"ccmexec.exe", "ccmsetup.exe", "intunemanagementextension.exe", "agentexecutor.exe",
                          "monitoringhost.exe", "healthservice.exe"})
SERVICE_PARENTS = frozenset({"services.exe"})
ACCOUNT_CREATE_EVENTS = (4720,)
PRIVILEGE_EVENTS = (4728, 4732, 4756)
TASK_EVENT = 4698

ROW_LABELS: dict[int, tuple[str, ...]] = {
    1: ("credential_dumping",), 2: ("brute_force_authentication",), 3: ("ingress_tool_transfer",), 4: ("obfuscated_command",),
    5: ("scheduled_task_persistence",), 6: ("local_account_creation", "account_privilege_change"),
    7: ("signed_binary_proxy_execution",), 8: ("command_interpreter_execution",), 9: ("sanctioned_admin_activity",),
    10: ("trusted_signed_software",), 11: ("unknown_behaviour",)}


class LabelGroup(BaseModel):
    """One telemetry group: the records one labelling call sees (one PROV behaviour instance, or an authored group)."""
    group_id: str
    event_uids: list[str]


class RowMatch(BaseModel):
    row: int
    labels: list[str]
    record_uids: list[str]
    reason: str


class GroupDecision(BaseModel):
    group_id: str
    matches: list[RowMatch] = Field(default_factory=list)       # the rows that fired, in priority order (at most 3)
    labels: list[str] = Field(default_factory=list)             # the proposal's labels
    truncated: bool = False                                     # DI-1: labels beyond MAX_LABELS were dropped
    fallback: bool = False                                      # row 11: no row matched
    missing_uids: list[str] = Field(default_factory=list)       # DI-3
    kept_uids: list[str] = Field(default_factory=list)


class DLResult(BaseModel):
    policy: str = POLICY_ID
    proposals: list[GroupProposal] = Field(default_factory=list)
    decisions: list[GroupDecision] = Field(default_factory=list)

    def decision(self, group_id: str) -> GroupDecision:
        return next(d for d in self.decisions if d.group_id == group_id)


# ============================================================================================ groups from PROV
def groups_from_behaviour_instances(res: ProvenanceResult) -> list[LabelGroup]:
    """The production grouping (§6.1: 'one telemetry group (BI) per call'): one group per PROV behaviour instance, in BI order.
    Records without a BI belong to no group (AGG: such records support nothing)."""
    return [LabelGroup(group_id=b.bi_id, event_uids=list(b.record_uids)) for b in res.behaviour_instances]


# ============================================================================================ row evaluation
def _creations(recs: Sequence[NormalizedEvent]) -> list[NormalizedEvent]:
    return [r for r in recs if record_kind(r) in CREATION_KINDS]


def _row1(recs):
    hits = []
    for r in _creations(recs):
        text = command_text(r.command_line)
        if text and any(rx.search(text) for rx in RX_DUMP):
            hits.append(r.event_uid)
    for r in recs:
        acc = credential_store_access(r)
        if acc is not None and base_name(acc.target_image) == LSASS:
            hits.append(r.event_uid)
    return hits, "credential-dumping tooling in a command or a Sysmon 10 access to lsass"


def _row2(recs):
    auth = [r for r in recs if record_kind(r) == "auth"]
    hits = []
    for c in correlate_authentication(auth):
        if c.kind == "bruteforce":
            hits += c.event_uids
    return hits, "correlate_authentication: >= 5 failed logons from one source within 10 minutes"


def _feature_rows(recs, attr):
    return [r.event_uid for r in _creations(recs) if getattr(command_features(r.command_line), attr)]


def _row5(recs):
    hits = _feature_rows(recs, "persistence_task")
    hits += [r.event_uid for r in recs if r.provider == SEC and r.event_id == TASK_EVENT]
    return hits, "schtasks /create or a 4698 task-creation record"


def _row7(recs):
    return [r.event_uid for r in _creations(recs) if base_name(r.process_name) in LOLBINS], "LOLBIN image"


def _row8(recs):
    return ([r.event_uid for r in _creations(recs) if base_name(r.process_name) in SHELLS and (r.command_line or "").strip()],
            "interpreter image with a non-empty command")


def _row9(recs):
    return [r.event_uid for r in _creations(recs) if base_name(r.parent_process) in MGMT_PARENTS], "management-agent parent"


def evaluate_group(group: LabelGroup, res: ProvenanceResult, signature: Optional[AdmissibleSignature] = None) -> GroupDecision:
    kept = [u for u in dict.fromkeys(group.event_uids) if u in res.records]
    missing = [u for u in dict.fromkeys(group.event_uids) if u not in res.records]
    recs = sorted((res.records[u] for u in kept), key=ordering_key)
    d = GroupDecision(group_id=group.group_id, missing_uids=missing, kept_uids=[r.event_uid for r in recs])
    labels: list[str] = []
    matches: list[RowMatch] = []

    def take(row: int, uids: list[str], reason: str, only: Optional[tuple[str, ...]] = None):
        nonlocal labels
        lab = list(only or ROW_LABELS[row])
        matches.append(RowMatch(row=row, labels=lab, record_uids=sorted(set(uids)), reason=reason))
        labels += lab

    order = [(1, _row1), (2, _row2), (3, lambda r: (_feature_rows(r, "download_cradle"), "download_cradle")),
             (4, lambda r: (_feature_rows(r, "encoded_command"), "encoded_command")), (5, _row5), (6, None), (7, _row7), (8, _row8),
             (9, _row9)]
    for row, fn in order:
        if len(matches) >= MAX_MATCHED_ROWS:
            break
        if row == 6:
            create = [r.event_uid for r in recs if r.provider == SEC and r.event_id in ACCOUNT_CREATE_EVENTS]
            priv = [r.event_uid for r in recs if r.provider == SEC and r.event_id in PRIVILEGE_EVENTS]
            if create or priv:
                only = tuple(l for l, u in (("local_account_creation", create), ("account_privilege_change", priv)) if u)
                take(6, create + priv, "4720 and/or 4728 / 4732 / 4756", only)
            continue
        hits, why = fn(recs)
        if hits:
            take(row, hits, why)
    if len(matches) < MAX_MATCHED_ROWS and signature is not None and signature.status == "valid":
        parents = [r for r in _creations(recs) if base_name(r.parent_process) in (SERVICE_PARENTS | MGMT_PARENTS)]
        if parents:
            take(10, [r.event_uid for r in parents], "valid admissible signature with a services or management-agent parent")
    if not matches:
        d.fallback = True
        take(11, [], "no earlier row matched")
    deduped = list(dict.fromkeys(labels))
    d.truncated = len(deduped) > MAX_LABELS
    d.labels = deduped[:MAX_LABELS]
    d.matches = matches
    assert set(d.labels) <= ALL_LABELS
    return d


def analyze_labels(res: ProvenanceResult, groups: Optional[Sequence[LabelGroup]] = None,
                   signatures: Optional[Mapping[str, AdmissibleSignature]] = None) -> DLResult:
    """DL-2.0 over a PROV result. `groups` defaults to one group per behaviour instance. `signatures` maps group id to an admissible
    signature (DI-2; none exists in production, so row 10 never matches without it)."""
    groups = list(groups) if groups is not None else groups_from_behaviour_instances(res)
    ids = [g.group_id for g in groups]
    if len(set(ids)) != len(ids):
        raise ValueError("duplicate group ids: " + ", ".join(sorted({i for i in ids if ids.count(i) > 1})))
    unknown_sig = set(signatures or {}) - set(ids)
    if unknown_sig:
        raise ValueError("signatures for unknown group ids: " + ", ".join(sorted(unknown_sig)))
    out = DLResult()
    for g in groups:
        d = evaluate_group(g, res, (signatures or {}).get(g.group_id))
        out.decisions.append(d)
        out.proposals.append(GroupProposal(group_id=g.group_id, event_uids=list(g.event_uids), labels=list(d.labels)))
    return out
