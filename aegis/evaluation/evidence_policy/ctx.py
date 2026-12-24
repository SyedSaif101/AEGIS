"""CTX-1.5 - context records, applicability, explanation scope, threat intelligence and vendor endpoint lists.

Implements the FROZEN specification `docs/experiment_design_qwen_roles.md` §5.2 (revision 4.5; section SHA-256 in
`FROZEN_SPEC_SHA256`). Deterministic Python only; no LLM ever classifies, authorises or explains anything here. It consumes the
signed-off PROV-1.4 result (`ProvenanceResult`): record de-duplication and collisions (R-9), process identities, behaviour
instances, entailment (`appears_literally`), content-hash ties and proxy attribution are PROV's and are reused, never recomputed.

What CTX decides (facts for AGG-2.4; CTX never produces a verdict, compromise level or triage level):
  * the applicability RESULT of every change record to every process-start and authentication behaviour instance (§5.2.2):
    FULL / PARTIAL / CONTRADICTED / UNRELATED / NOT_APPROVED / DEFECTIVE, with per-dimension values and the effect;
  * coverage of the side-effect BIs of FULL-covered processes (flows, writes, hashes, registry, service/task, process access);
  * the explanation scope of each FULL-covered authorised action AU (§5.2.4): case 2 (covered side effects) and case-3
    candidates (BIs attributable to AU but neither entailed by the approved content nor listed);
  * every threat-intelligence match through the four steps of §5.2.3 (tier, grade, failing step), and per observable;
  * vendor endpoint lists (authentic / current / applicable / exact) and their mitigation of MEDIUM matches only;
  * telemetry gaps (a defective gap still counts) and telemetry inventories (positive statement for V3b);
  * ConfigMgr corroboration (by name only; never exact identity), process provenance (never established: blocker B-3).

Synthetic context schemas are AEGIS internal formats (assumption AS-2), read from `NormalizedEvent.metadata` of records whose
`category` is one of the eight §5.2.1 kinds. Field names of the drafts v7 are used where the drafts define them.

Interpretations where §5.2 is silent (each fails closed; listed in docs/policy_implementation_notes.md §8):
  CI-1 Result precedence: a missing/unparsable required field (incl. a malformed listing field) or a contested record ->
       DEFECTIVE; then status != approved -> NOT_APPROVED; host/time/mechanism mismatch -> UNRELATED; a declared-dimension or
       ConfigMgr-corroboration mismatch -> CONTRADICTED (it outranks an action defect, so RF7 is never suppressed); an action
       defect -> DEFECTIVE; an undeclared or not-observable required dimension -> PARTIAL; else FULL. Whatever the result, a
       defect found is reported in `context_defect`.
  CI-2 A context record is CONTESTED if it belongs to a PROV collision group (R-9), or another kept record of the same kind
       shares its business key (change_id; attachment_id within one change) with different content. Contested and defective
       ConfigMgr records never count for or against corroboration.
  CI-3 Host and principal comparisons are case-insensitive exact equality (Windows names are case-insensitive); mechanism and
       installer images use PROV `images_match` (full paths compare as full paths; a bare name, as in frozen draft 4, by base
       name); paths/keys/names in approved_paths are case-insensitive exact equality; destinations and sources are canonical IPv4
       equality. No wildcard, prefix, CIDR or pattern is ever used.
  CI-4 An UNANCHORED process start cannot be FULL: its process-identity dimension is not observable (PARTIAL).
  CI-5 Executed content is the FULLY decodable -EncodedCommand text of the process (assumption A1). A 4104 record is not read
       (blocker B-4), so content launched any other way is not observable.
  CI-6 Several approved actions: the best action result counts (match > defective > not_observable > mismatch).
  CI-7 Side effects of a FULL-covered process are covered (entailed by the text whose identity matched, or listed) or not
       covered; a not-covered side effect is a case-3 candidate and AU stays FULL (the §5.2.4 example keeps AU explained while
       its non-entailed write is case-3 activity). A flow whose destination is neither entailed nor in a DECLARED
       approved_destinations is also CONTRADICTED with RF6 on OBS:<destination> (§5.2.2: "RF6 if the mismatch is a
       destination"); undeclared lists give no RF6. File-hash BIs (Sysmon 15/29, EDR file) use the file-write row.
  CI-8 Descendants of AU are found through PROV identities: a creation record whose parent PID resolves, on the same host, to
       the latest preceding creation of that PID (unique identity, consistent parent image, no intervening termination).
       Logon-session attribution is not available (no session linkage is defined by PROV) and is reported as not evaluated.
  CI-9 Authentication time dimension: match only if every record of the BI lies in the window; any record outside -> mismatch.
  CI-10 Per-observable TI: if any TI record for that observable marks shared_infrastructure true, a high match is capped at
       medium and any medium match is unverified grade (sharing is not explicitly false for the observable). A sharing value
       that is not true/false/null makes the record defective (low).
  CI-11 Vendor list: authentic, current and applicable but the destination not listed -> CONTRADICTED with RF6 on the
       destination (RF6 = destination outside an applicable allow-list, §5.5); failing authentic/current/applicable ->
       NOT_COVERING. Unreachable while B-3 stands (applicability needs an admissible code-signature record).
  CI-12 Telemetry inventory schema: `present` (source tokens), `inventory_start`, `inventory_end`; V3b's positive statement needs
       the tokens `process_creation_command_line`, `network` and `file` for the host and the whole window, from one non-defective,
       uncontested record, and no gap record (defective ones included) overlapping that host and window. A gap whose window is
       missing, unparsable or reversed, or whose `missing` list is malformed, is defective and counts at every time.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import ipaddress
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from aegis.evaluation.evidence_policy.prov import (CREATION_KINDS, BehaviourInstance, ProvenanceResult, appears_literally,
                                                    code_signature, content_hash, content_hash_tie, images_match, record_kind)
from aegis.security.process_analysis import _ENC, base_name
from aegis.security.schemas import NormalizedEvent

POLICY_ID = "CTX-1.5"
FROZEN_SPEC_SHA256 = "83514a571ed31b84cd9ab29f1dc970c8a89ff09b6bf906ece4765f53be11e90d"

CONTEXT_KINDS = ("change_record", "approved_script_content", "threat_intel_match", "telemetry_gap", "telemetry_inventory",
                 "endpoint_reference", "configmgr_script_approval", "configmgr_script_status", "agent_activity_log")
REQUIRED_FIELDS = {
    "change_record": ("change_id", "status", "window_start", "window_end", "scope_hosts", "mechanism"),
    "approved_script_content": ("attachment_id", "attached_to_change", "script_text", "script_text_sha256_derived"),
    "threat_intel_match": ("feed", "indicator", "indicator_type", "match_type", "matched_on", "matched_event", "first_seen",
                           "first_seen_kind", "first_seen_ref", "last_seen", "confidence", "source_reliability",
                           "shared_infrastructure", "finding_basis"),
    "telemetry_gap": ("missing", "gap_start", "gap_end"),                       # host = record hostname (drafts v7 schema)
    "telemetry_inventory": ("present", "inventory_start", "inventory_end"),     # host = record hostname (CI-12)
    "endpoint_reference": ("publisher", "process", "list_version", "covers_versions", "endpoints", "source", "retrieved_at",
                           "document_sha256"),
    "configmgr_script_approval": ("script_name", "approval_state", "author", "approver"),
    "configmgr_script_status": ("client_operation_id", "exit_code"),
    "agent_activity_log": ("activity",),                                        # host, timestamp = record fields
}
HOST_REQUIRED = ("telemetry_gap", "telemetry_inventory", "agent_activity_log")
REQUIRED_PROCESS_DIMENSIONS = ("status", "host", "time", "mechanism", "principal", "independent_telemetry", "action",
                               "process_identity")
REQUIRED_AUTH_DIMENSIONS = ("status", "host", "time", "principal", "source")
V3B_TOKENS = ("process_creation_command_line", "network", "file")
LISTING_FIELDS = ("approved_destinations", "approved_paths", "approved_access_targets")
VETTED = frozenset({"vetted_commercial", "isac", "internal"})
EXTERNAL_BASES = frozenset({"external_sightings", "external_report"})
TI_TYPES = ("ipv4", "sha256")
HEX64 = re.compile(r"^[0-9A-Fa-f]{64}$")
F_FILE_VERSION = "FileVersion"            # Sysmon 1 field - UNVERIFIED name (blocker B-1); used only for vendor-list currency
VENDOR_LIST_MAX_AGE = timedelta(days=90)  # DC
TI_HIGH_MAX_AGE_DAYS = 30                 # DC
TI_MEDIUM_MAX_AGE_DAYS = 90               # DC

Result = Literal["FULL", "PARTIAL", "CONTRADICTED", "UNRELATED", "NOT_APPROVED", "DEFECTIVE"]
DimValue = Literal["match", "mismatch", "undeclared", "not_observable", "defective"]
EFFECT = {"FULL": "legitimate_authorisation", "PARTIAL": "none", "CONTRADICTED": "rf7_on_root", "UNRELATED": "none",
          "NOT_APPROVED": "no_benign_effect", "DEFECTIVE": "context_defect"}


# ============================================================================================ output models
class ContextDefect(BaseModel):
    record_uid: str
    kind: str
    reason: str


class CoverageResult(BaseModel):
    """Applicability of one change record to one process-start or authentication BI (§5.2.2)."""
    context_uid: str
    bi_id: str
    bi_kind: Literal["process_start", "authentication"]
    process_key: Optional[str] = None
    result: Result
    effect: str
    dimensions: dict[str, str]
    reasons: list[str] = Field(default_factory=list)
    linked_action: Optional[int] = None               # index into approved_actions of the action that decided `action`
    corroboration: dict[str, Any] = Field(default_factory=dict)
    context_defect: bool = False                      # a defect was found even when another result outranks DEFECTIVE (CI-1)


class DerivedCoverage(BaseModel):
    """Coverage of a side-effect BI of a process (§5.2.2 rows 2-4)."""
    bi_id: str
    bi_kind: str
    process_key: Optional[str]
    covered: bool
    basis: list[str] = Field(default_factory=list)    # "<context uid>:<how>"
    reason: str = ""
    # listing of the artifact on the linked approved actions of the FULL records: "listed" (by at least one), "not_listed" (a
    # declared list on some FULL record omits it and no record covers it), "undeclared" (no FULL record declares the list)
    listing: Optional[Literal["listed", "not_listed", "undeclared"]] = None
    rf6_observable: Optional[str] = None              # CI-7: a declared approved_destinations omits the destination -> RF6


class ExplanationScope(BaseModel):
    """§5.2.4 for one FULL-covered authorised action AU."""
    context_uid: str
    au_process_key: str
    au_bi_id: str
    exact_command: Optional[str]                      # RF1/RF2 are covered only when part of this exact approved command
    explained_bi_ids: list[str]                       # case 2
    case3_candidate_bi_ids: list[str]                 # attributable to AU, neither entailed nor listed
    descendant_process_keys: list[str]
    case3_attribution: dict[str, str] = Field(default_factory=dict)   # bi_id -> "same_pi" | "descendant:<process key>"
    rf7_on_root: bool = False                         # another record CONTRADICTS AU: RF7 blocks explanation of the root (§5.5)
    logon_session_attribution: Literal["not_evaluated"] = "not_evaluated"


class TIAssessment(BaseModel):
    record_uid: str
    indicator_type: Optional[str] = None
    observable: Optional[str] = None                  # "OBS:<ipv4>" or the sha256 (PROV observables)
    matched_record_uid: Optional[str] = None
    tier: Literal["high", "medium", "low"]
    grade: Optional[Literal["corroboration_grade", "unverified"]] = None
    s2: bool = False
    age_days: Optional[float] = None
    failed_step: Optional[int] = None                 # 1..4; None when the match passed every step it needed
    reason: str = ""
    shared_infrastructure_true: bool = False
    edr_dependent: bool = False


class TIObservable(BaseModel):
    observable: str
    record_uids: list[str]
    tier: Literal["high", "medium", "low"]
    grade: Optional[Literal["corroboration_grade", "unverified"]] = None
    capped: bool = False


class VendorListAssessment(BaseModel):
    record_uid: str
    network_record_uid: str
    result: Literal["MITIGATES", "NOT_COVERING", "CONTRADICTED"]
    dimensions: dict[str, str]
    rf6_observable: Optional[str] = None
    visibility_limitation: Optional[str] = None       # every NOT_COVERING is a reference-data visibility limitation (§5.2.3)
    unverified_inputs: list[str] = Field(default_factory=list)   # e.g. the Sysmon FileVersion field name (B-1)


class TelemetryGap(BaseModel):
    record_uid: str
    host: Optional[str]                               # None (defective) -> applies to every host
    start: Optional[datetime]
    end: Optional[datetime]
    missing: list[str] = Field(default_factory=list)
    defective: bool = False


class TelemetryInventory(BaseModel):
    record_uid: str
    host: Optional[str]
    start: Optional[datetime]
    end: Optional[datetime]
    present: list[str] = Field(default_factory=list)
    defective: bool = False
    v3b_complete: bool = False


class ProcessProvenance(BaseModel):
    """PPV (§5.2.2): never established in this experiment - no admissible code-signature record exists (blocker B-3)."""
    established: Literal[False] = False
    reason: str = "no admissible code-signature record (blocker B-3); signature fields on telemetry records are never read"


class AdmissibleSignature(BaseModel):
    """Placeholder interface for a FUTURE admissible code-signature source (blocker B-3). Nothing in AEGIS creates one: no
    signature source is verified, and no native signature field name is asserted. Used only to test the vendor-list logic."""
    publisher: str
    status: Literal["valid", "invalid"]
    source_doc_ref: str


class Flag(BaseModel):
    kind: str
    record_uids: list[str]
    detail: str = ""


class ContextResult(BaseModel):
    policy: str = POLICY_ID
    context_records: dict[str, str] = Field(default_factory=dict)       # kept context record uid -> kind
    defects: list[ContextDefect] = Field(default_factory=list)
    contested: list[str] = Field(default_factory=list)
    coverage: list[CoverageResult] = Field(default_factory=list)
    derived: list[DerivedCoverage] = Field(default_factory=list)
    explanation_scopes: list[ExplanationScope] = Field(default_factory=list)
    ti: list[TIAssessment] = Field(default_factory=list)
    ti_by_observable: dict[str, TIObservable] = Field(default_factory=dict)
    vendor_lists: list[VendorListAssessment] = Field(default_factory=list)
    gaps: list[TelemetryGap] = Field(default_factory=list)
    inventories: list[TelemetryInventory] = Field(default_factory=list)
    flags: list[Flag] = Field(default_factory=list)

    def coverage_of(self, bi_id: str) -> list[CoverageResult]:
        return [c for c in self.coverage if c.bi_id == bi_id]

    def full_covered(self, process_key: str) -> bool:
        return any(c.result == "FULL" and c.process_key == process_key and c.bi_kind == "process_start" for c in self.coverage)

    def rf7_roots(self) -> list[str]:
        return sorted({f"PI:{c.process_key}" for c in self.coverage if c.result == "CONTRADICTED" and c.process_key})

    def rf6_observables(self) -> list[str]:
        """RF6 roots from change records (CONTRADICTED destination) and from applicable vendor lists (CI-7, CI-11)."""
        return sorted({d.rf6_observable for d in self.derived if d.rf6_observable}
                      | {v.rf6_observable for v in self.vendor_lists if v.rf6_observable})

    def gap_overlaps(self, host: Optional[str], t: datetime, until: Optional[datetime] = None) -> list[str]:
        """Gap records overlapping (host, t) - or the interval [t, until] - ; a defective gap still counts (fail-safe asymmetry):
        an unknown host applies to every host and an unknown or reversed window to every time."""
        end = t if until is None else until
        out = []
        for g in self.gaps:
            host_ok = g.host is None or (host or "").casefold() == g.host
            time_ok = g.start is None or g.end is None or (g.start <= end and t <= g.end)
            if host_ok and time_ok:
                out.append(g.record_uid)
        return out

    def inventory_complete(self, host: Optional[str], start: datetime, end: datetime) -> list[str]:
        """Non-defective inventories that declare the V3b sources for the host over the whole window. Fails closed (empty) when
        any gap record - defective ones included - overlaps that host and window: the positive statement is then contested."""
        if self.gap_overlaps(host, start, end):
            return []
        return [i.record_uid for i in self.inventories if i.v3b_complete and i.host == (host or "").casefold()
                and i.start <= start and end <= i.end]


# ============================================================================================ helpers
def _md(e: NormalizedEvent, k: str):
    v = e.metadata.get(k)
    return None if v in (None, "") else v


def _parse_time(v) -> Optional[datetime]:
    """Timezone-aware ISO time, or a bare date (midnight UTC). Anything else (incl. a naive datetime) is unparsable."""
    if isinstance(v, datetime):
        return v if v.tzinfo else None
    if not isinstance(v, str):
        return None
    s = v.strip()
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s):
        try:
            return datetime.fromisoformat(s).replace(tzinfo=timezone.utc)
        except ValueError:
            return None
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo is not None else None


def _canon_ipv4(v) -> Optional[str]:
    try:
        return str(ipaddress.IPv4Address(str(v).strip()))
    except (ipaddress.AddressValueError, ValueError):
        return None


def _str_list(v) -> Optional[list[str]]:
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return v
    return None


def _sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def executed_content(cmd: Optional[str]) -> Optional[str]:
    """CI-5: the runtime-visible executed content - the FULLY decodable -EncodedCommand payload (assumption A1): whole base64
    quanta, strict alphabet, an even number of bytes and valid UTF-16-LE. A partial or invalid payload is not observable."""
    m = _ENC.search(cmd or "")
    if not m:
        return None
    tok = m.group(1)
    if len(tok) % 4:
        return None
    try:
        raw = base64.b64decode(tok, validate=True)
        if len(raw) % 2:
            return None
        return raw.decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return None


def process_provenance(process_key: str, res: ProvenanceResult) -> ProcessProvenance:
    """PPV needs a valid signature from an admissible code-signature record plus a services.exe or agent parent. PROV's
    signature fact always fails closed (B-3), so PPV is never established."""
    if any(code_signature(r).admissible for r in res.creation_records(process_key)):   # unreachable while B-3 stands
        raise RuntimeError("an admissible code-signature source appeared; CTX-1.5 PPV must be re-reviewed before use")
    return ProcessProvenance()


def _kind(e: NormalizedEvent) -> Optional[str]:
    return e.category if e.category in CONTEXT_KINDS else None


def _missing_required(e: NormalizedEvent, kind: str) -> list[str]:
    miss = [f for f in REQUIRED_FIELDS[kind] if f not in e.metadata or e.metadata[f] in (None, "")]
    if kind == "threat_intel_match" and "shared_infrastructure" in miss and "shared_infrastructure" in e.metadata:
        miss.remove("shared_infrastructure")                   # present but null means "sharing unknown" (a valid value)
    if kind in HOST_REQUIRED and not e.hostname:
        miss.append("host")
    return miss


# ============================================================================================ record validation and contest
def _change_defects(e: NormalizedEvent) -> list[str]:
    m = e.metadata
    out = [f"missing required field: {f}" for f in _missing_required(e, "change_record")]
    if out:
        return out
    ws, we = _parse_time(m["window_start"]), _parse_time(m["window_end"])
    if ws is None or we is None:
        out.append("unparsable window (timezone-aware time required)")
    elif we < ws:
        out.append("window_end before window_start")
    if _str_list(m["scope_hosts"]) is None:
        out.append("scope_hosts is not a list of host names")
    for opt in ("scope_principals", "mechanism_images", "approved_sources"):
        if opt in m and m[opt] is not None and _str_list(m[opt]) is None:
            out.append(f"{opt} is not a list of strings")
    acts = m.get("approved_actions")
    if acts is not None and not (isinstance(acts, list) and all(isinstance(a, dict) for a in acts)):
        out.append("approved_actions is not a list of objects")
    elif acts:
        for i, a in enumerate(acts):
            for f in LISTING_FIELDS:
                if a.get(f) is not None and _str_list(a[f]) is None:
                    out.append(f"approved_actions[{i}].{f} is not a list of strings")
    return out


def _business_key(e: NormalizedEvent, kind: str) -> Optional[tuple]:
    if kind == "change_record" and _md(e, "change_id"):
        return (kind, str(e.metadata["change_id"]))
    if kind == "approved_script_content" and _md(e, "attachment_id"):
        return (kind, str(e.metadata.get("attached_to_change")), str(e.metadata["attachment_id"]))
    return None


# ============================================================================================ change record x process start
def _process_facts(pk: str, res: ProvenanceResult) -> dict:
    recs = res.creation_records(pk)
    first = min(recs, key=lambda r: (r.timestamp, r.event_uid))
    return {"records": recs, "host": (first.hostname or "").casefold(), "start": first.timestamp,
            "images": sorted({r.process_name for r in recs if r.process_name}),
            "parents": sorted({r.parent_process for r in recs if r.parent_process}),
            "users": sorted({r.username for r in recs if r.username}),
            "providers": sorted({r.provider for r in recs if r.provider}),
            "commands": sorted({r.command_line for r in recs if r.command_line})}


def _contents_for(change: NormalizedEvent, ref: str, contents: list[NormalizedEvent]) -> list[NormalizedEvent]:
    return [c for c in contents if str(c.metadata.get("attachment_id")) == str(ref)
            and str(c.metadata.get("attached_to_change")) == str(change.metadata.get("change_id"))]


def _action_result(a: dict, facts: dict, change: NormalizedEvent, contents: list[NormalizedEvent],
                   contested: set[str]) -> tuple[DimValue, str, Optional[NormalizedEvent]]:
    """Exact action identity (§5.2.2): script content by AEGIS-derived hash through approved_content_ref (never a name); else
    command_exact; else installer image. Returns (value, reason, approved content record)."""
    if a.get("approved_content_ref"):
        found = _contents_for(change, a["approved_content_ref"], contents)
        if len(found) != 1:
            return "defective", ("approved content missing" if not found else "approved content ambiguous"), None
        c = found[0]
        if c.event_uid in contested:
            return "defective", "approved content record is contested", None
        text, declared = c.metadata.get("script_text"), str(c.metadata.get("script_text_sha256_derived") or "").lower()
        if not isinstance(text, str) or _sha256_text(text) != declared:
            return "defective", "approved content not reproducible from its AEGIS-derived hash", None
        if str(a.get("content_sha256_derived") or "").lower() != declared:
            return "defective", "approved action hash differs from the approved content hash", None
        executed = [x for x in (executed_content(cmd) for cmd in facts["commands"]) if x is not None]
        if not executed:
            return "not_observable", "executed content not observable (no fully decodable encoded command; 4104 not used: B-4)", c
        if len({_sha256_text(x) for x in executed}) != 1:
            return "mismatch", "creation records carry different executed content", c
        return (("match", "executed-content hash equals the approved export hash", c) if _sha256_text(executed[0]) == declared
                else ("mismatch", "executed-content hash differs from the approved export hash", c))
    if a.get("command_exact") is not None:
        if not facts["commands"]:
            return "not_observable", "command line not observable", None
        ok = all(cmd == a["command_exact"] for cmd in facts["commands"])
        return ("match", "command equals command_exact", None) if ok else ("mismatch", "command differs from command_exact", None)
    if a.get("installer_image"):
        # CI-3: a full path compares as a full path; a bare name (as in the frozen draft 4) compares by base name
        if not facts["images"]:
            return "not_observable", "image not observable", None
        ok = all(images_match(str(a["installer_image"]), i) for i in facts["images"])
        return ("match", "image equals installer_image", None) if ok else ("mismatch", "image differs from installer_image", None)
    if a.get("configmgr_script_name"):
        return "defective", "approved action reachable only by script name", None
    return "defective", "approved action has no exact identity (content reference, command_exact or installer image)", None


_ACTION_ORDER = ("match", "defective", "not_observable", "mismatch")


def _corroboration(name: str, facts: dict, change: NormalizedEvent, approvals: list[NormalizedEvent],
                   statuses: list[NormalizedEvent], defective_uids: set[str]) -> dict:
    """§5.2.2 / §5.2.5: ConfigMgr records are linkable only by script name (duplicates permitted) and never give exact identity.
    Script identifiers, GUIDs, hashes or versions on these records are never read. `defective_uids` holds defective AND contested
    records: neither can support (or hide the absence of) an approval by a non-author."""
    ap = [a for a in approvals if a.event_uid not in defective_uids and str(a.metadata.get("script_name")) == name]
    if not ap:
        value = "not_observable"
    elif any(str(a.metadata.get("approval_state")) == "Approved"
             and str(a.metadata.get("approver")).casefold() != str(a.metadata.get("author")).casefold() for a in ap):
        value = "name_consistent_not_exact"
    else:
        value = "mismatch"                                    # no record of that name Approved by a non-author
    ws, we = _parse_time(change.metadata["window_start"]), _parse_time(change.metadata["window_end"])
    st = [s for s in statuses if s.event_uid not in defective_uids and str(s.metadata.get("script_name")) == name
          and (s.hostname or str(s.metadata.get("device") or "")).casefold() == facts["host"]
          and s.timestamp is not None and ws <= s.timestamp <= we]
    return {"product_approval": value, "same_name_approval_records": len(ap),
            "approval_record_uids": sorted(a.event_uid for a in ap),
            "operation_status": "recorded_name_only_not_linkable" if st else "not_observable",
            "status_record_uids": sorted(s.event_uid for s in st)}


def _decide(d: dict, required: tuple[str, ...], identity_dims: tuple[str, ...], corroboration_mismatch: bool) -> Result:
    """CI-1 precedence (record-level defects are handled before this). A definite mismatch of a declared dimension or of the
    ConfigMgr corroboration outranks an action defect, so RF7 is never suppressed by a defect; the defect is still reported
    through `CoverageResult.context_defect`."""
    if d["status"] == "mismatch":
        return "NOT_APPROVED"
    if any(d.get(k) == "mismatch" for k in identity_dims):
        return "UNRELATED"
    vals = [d[k] for k in required]
    if "mismatch" in vals or corroboration_mismatch:
        return "CONTRADICTED"
    if "defective" in vals:
        return "DEFECTIVE"
    if "undeclared" in vals or "not_observable" in vals:
        return "PARTIAL"
    return "FULL"


def change_vs_process(change: NormalizedEvent, bi: BehaviourInstance, res: ProvenanceResult, contents: list[NormalizedEvent],
                      approvals: list[NormalizedEvent], statuses: list[NormalizedEvent], contested: set[str],
                      defects_by_uid: dict[str, list[str]]) -> CoverageResult:
    pk = bi.process_key
    base = dict(context_uid=change.event_uid, bi_id=bi.bi_id, bi_kind="process_start", process_key=pk)
    if change.event_uid in contested or defects_by_uid.get(change.event_uid):
        why = (["contested record"] if change.event_uid in contested else []) + defects_by_uid.get(change.event_uid, [])
        return CoverageResult(**base, result="DEFECTIVE", effect=EFFECT["DEFECTIVE"], dimensions={}, reasons=why,
                              context_defect=True)
    m = change.metadata
    f = _process_facts(pk, res)
    ws, we = _parse_time(m["window_start"]), _parse_time(m["window_end"])
    d: dict[str, str] = {"status": "match" if m["status"] == "approved" else "mismatch",
                         "host": "match" if f["host"] in {h.casefold() for h in m["scope_hosts"]} else "mismatch",
                         "time": "match" if ws <= f["start"] <= we else "mismatch"}
    imgs = m.get("mechanism_images")
    if imgs is None:
        d["mechanism"] = "undeclared"
    elif not f["images"] and not f["parents"]:
        d["mechanism"] = "not_observable"
    else:
        # CI-3: full paths compare as full paths; a bare name on either side compares by base name (PROV images_match)
        d["mechanism"] = ("match" if any(images_match(str(i), x) for i in imgs for x in f["images"] + f["parents"])
                          else "mismatch")
    prn = m.get("scope_principals")
    if prn is None:
        d["principal"] = "undeclared"
    elif not f["users"]:
        d["principal"] = "not_observable"
    else:
        d["principal"] = "match" if all(u.casefold() in {p.casefold() for p in prn} for u in f["users"]) else "mismatch"
    # R-7: agreeing telemetry from a different provider than the context record
    d["independent_telemetry"] = "match" if any(p != change.provider for p in f["providers"]) else "not_observable"
    d["process_identity"] = "match" if bi.anchored else "not_observable"            # CI-4
    reasons, linked, corr = [], None, {}
    acts = m.get("approved_actions")
    if acts is None:
        d["action"] = "undeclared"
    elif not acts:
        d["action"] = "undeclared"
        reasons.append("approved_actions is empty")
    else:
        results = [(i, *_action_result(a, f, change, contents, contested)) for i, a in enumerate(acts)]
        best = min(results, key=lambda r: (_ACTION_ORDER.index(r[1]), r[0]))
        linked, d["action"] = best[0], best[1]
        reasons.append(f"action[{best[0]}]: {best[2]}")
        name = acts[best[0]].get("configmgr_script_name")
        if name:
            corr = _corroboration(str(name), f, change, approvals, statuses, set(defects_by_uid) | contested)
    corr_mismatch = corr.get("product_approval") == "mismatch"
    result = _decide(d, REQUIRED_PROCESS_DIMENSIONS, ("host", "time", "mechanism"), corr_mismatch)
    if corr_mismatch:
        reasons.append("ConfigMgr corroboration mismatch: no record of that name Approved by a non-author")
    return CoverageResult(**base, result=result, effect=EFFECT[result], dimensions=d, reasons=reasons, linked_action=linked,
                          corroboration=corr, context_defect="defective" in d.values())


def change_vs_auth(change: NormalizedEvent, bi: BehaviourInstance, res: ProvenanceResult, contested: set[str],
                   defects_by_uid: dict[str, list[str]]) -> CoverageResult:
    """Authentication: host, window, account ∈ scope_principals, source ∈ approved_sources (§5.2.2)."""
    base = dict(context_uid=change.event_uid, bi_id=bi.bi_id, bi_kind="authentication")
    if change.event_uid in contested or defects_by_uid.get(change.event_uid):
        why = (["contested record"] if change.event_uid in contested else []) + defects_by_uid.get(change.event_uid, [])
        return CoverageResult(**base, result="DEFECTIVE", effect=EFFECT["DEFECTIVE"], dimensions={}, reasons=why,
                              context_defect=True)
    m = change.metadata
    recs = [res.records[u] for u in bi.record_uids]
    ws, we = _parse_time(m["window_start"]), _parse_time(m["window_end"])
    hosts = {(r.hostname or "").casefold() for r in recs}
    d: dict[str, str] = {"status": "match" if m["status"] == "approved" else "mismatch",
                         "host": "match" if hosts <= {h.casefold() for h in m["scope_hosts"]} and "" not in hosts else "mismatch",
                         "time": "match" if all(ws <= r.timestamp <= we for r in recs) else "mismatch"}      # CI-9
    prn = m.get("scope_principals")
    users = {r.username for r in recs}
    d["principal"] = ("undeclared" if prn is None else "not_observable" if None in users or not users
                      else "match" if all(u.casefold() in {p.casefold() for p in prn} for u in users) else "mismatch")
    srcs = m.get("approved_sources")
    ips = {_canon_ipv4(r.source_ip) for r in recs}
    d["source"] = ("undeclared" if srcs is None else "not_observable" if None in ips
                   else "match" if ips <= {_canon_ipv4(s) for s in srcs} else "mismatch")
    result = _decide(d, REQUIRED_AUTH_DIMENSIONS, ("host", "time"), False)
    return CoverageResult(**base, result=result, effect=EFFECT[result], dimensions=d)


# ============================================================================================ side effects and explanation
def _approved_texts(change: NormalizedEvent, action: dict, contents: list[NormalizedEvent]) -> list[tuple[str, str]]:
    """The text that entails side effects of the linked action: only the text whose identity was matched (§5.2.2 'entailed by
    the approved exact action') - the approved script content when the action is content-linked, otherwise command_exact. A
    command_exact written next to a content reference was never compared with the process and entails nothing."""
    if action.get("approved_content_ref"):
        found = _contents_for(change, action["approved_content_ref"], contents)
        if len(found) == 1 and isinstance(found[0].metadata.get("script_text"), str):
            return [("approved_content", found[0].metadata["script_text"])]
        return []
    if isinstance(action.get("command_exact"), str):
        return [("command_exact", action["command_exact"])]
    return []


def _side_effect(bi: BehaviourInstance) -> Optional[tuple[str, str, str]]:
    """(artifact, appears_literally kind, listing field) for a side-effect BI; None for kinds CTX does not cover this way."""
    if bi.kind == "network_flow":
        return str(bi.key[1]), "address", "approved_destinations"
    if bi.kind in ("file_write", "file_hash"):
        return str(bi.key[1]), "path", "approved_paths"
    if bi.kind == "registry_set":
        return str(bi.key[1]), "key", "approved_paths"
    if bi.kind == "service_task":
        return str(bi.key[2]), "name", "approved_paths"
    if bi.kind == "process_access":
        return str(bi.key[1]), "image", "approved_access_targets"
    return None


def _covered_by(bi: BehaviourInstance, change: NormalizedEvent, action: dict, contents: list[NormalizedEvent]) -> list[str]:
    art, akind, field = _side_effect(bi)
    basis = []
    listed = action.get(field) if isinstance(action.get(field), list) else []
    if bi.kind == "process_access":
        # explicitly listed only: literal entailment by the command is not enough for a credential-store access
        if any(isinstance(x, str) and images_match(x, art) for x in listed):
            basis.append(f"{change.event_uid}:listed_in_approved_access_targets")
        return basis
    if bi.kind == "network_flow":
        if _canon_ipv4(art) and any(_canon_ipv4(x) == _canon_ipv4(art) for x in listed if isinstance(x, str)):
            basis.append(f"{change.event_uid}:listed_in_approved_destinations")
    else:
        # a task name is matched as logged (\Folder\X) and without its leading backslash, exactly as PROV's IP-3 does
        forms = {art.casefold(), art.lstrip("\\").casefold()} - {""} if bi.kind == "service_task" else {art.casefold()}
        if any(isinstance(x, str) and x.casefold() in forms for x in listed):
            basis.append(f"{change.event_uid}:listed_in_{field}")
        for how, text in _approved_texts(change, action, contents):
            if any(appears_literally(f, text, akind) for f in forms):
                basis.append(f"{change.event_uid}:entailed_by_{how}")
        return basis
    for how, text in _approved_texts(change, action, contents):
        if appears_literally(art, text, akind):
            basis.append(f"{change.event_uid}:entailed_by_{how}")
    return basis


def _parent_key(c: NormalizedEvent, res: ProvenanceResult, creations: list[NormalizedEvent],
                terminations: list[NormalizedEvent]) -> Optional[str]:
    """CI-8: the process identity of a creation record's parent, through PROV identities; None when not uniquely resolvable."""
    if c.parent_process_id is None or not c.parent_process:
        return None
    host = (c.hostname or "").casefold()
    pre = [p for p in creations if (p.hostname or "").casefold() == host and p.process_id == c.parent_process_id
           and p.timestamp <= c.timestamp and p.event_uid != c.event_uid]
    if not pre:
        return None
    t = max(p.timestamp for p in pre)
    latest = [p for p in pre if p.timestamp == t]
    keys = {res.process_identity[p.event_uid].key for p in latest}
    if len(keys) != 1 or not all(res.process_identity[p.event_uid].anchored for p in latest):
        return None
    if not all(images_match(p.process_name, c.parent_process) for p in latest):
        return None
    if any((x.hostname or "").casefold() == host and x.process_id == c.parent_process_id and t <= x.timestamp < c.timestamp
           for x in terminations):
        return None
    return next(iter(keys))


def descendants(au_key: str, res: ProvenanceResult) -> list[str]:
    recs = list(res.records.values())
    creations = sorted((r for r in recs if record_kind(r) in CREATION_KINDS), key=lambda r: (r.timestamp, r.event_uid))
    terminations = [r for r in recs if record_kind(r) == "process_termination"]
    parent = {}
    for c in creations:
        own = res.process_identity[c.event_uid]
        if own.anchored:
            pk = _parent_key(c, res, creations, terminations)
            if pk is not None and pk != own.key:
                parent.setdefault(own.key, set()).add(pk)
    out, frontier = set(), {au_key}
    while frontier:
        nxt = {child for child, ps in parent.items() if ps & frontier and child not in out and child != au_key}
        out |= nxt
        frontier = nxt
    return sorted(out)


# ============================================================================================ threat intelligence
def _ti_observable(itype: str, indicator) -> Optional[str]:
    if itype == "ipv4":
        ip = _canon_ipv4(indicator)
        return f"OBS:{ip}" if ip else None
    if itype == "sha256" and isinstance(indicator, str) and HEX64.match(indicator):
        return indicator.lower()
    return None


def assess_ti(e: NormalizedEvent, res: ProvenanceResult) -> TIAssessment:
    """§5.2.3: four steps; the first failing step makes the match low (recorded only). A defective TI record is low."""
    m = e.metadata
    itype = m.get("indicator_type")
    obs = _ti_observable(itype, m.get("indicator")) if isinstance(itype, str) else None
    shared_true = m.get("shared_infrastructure") is True
    base = dict(record_uid=e.event_uid, indicator_type=itype if isinstance(itype, str) else None, observable=obs,
                shared_infrastructure_true=shared_true)
    miss = _missing_required(e, "threat_intel_match")
    if miss:
        return TIAssessment(**base, tier="low", failed_step=1, reason=f"defective TI record: missing {miss}")
    if not (m.get("shared_infrastructure") is None or isinstance(m.get("shared_infrastructure"), bool)):
        # unparsable sharing value (e.g. the string "true"): a defective TI record is tier low (§5.2.2 fail-safe asymmetry)
        return TIAssessment(**base, tier="low", failed_step=1,
                            reason="defective TI record: shared_infrastructure is not true, false or null")
    # ---- step 1: exact and relevant (supported types only)
    if itype not in TI_TYPES:
        return TIAssessment(**base, tier="low", failed_step=1, reason=f"indicator type {itype!r} out of scope (ipv4/sha256 only)")
    if m["match_type"] != "exact":
        return TIAssessment(**base, tier="low", failed_step=1, reason="not an exact match (CIDR, range or inference never match)")
    target = str(m["matched_event"])
    target = res.duplicates.get(target, target)                 # a re-imported copy names the same record (R-9)
    rec = res.records.get(target)
    if rec is None or obs is None:
        return TIAssessment(**base, tier="low", failed_step=1, reason="matched_event not a kept record, or indicator malformed")
    edr = False
    if itype == "ipv4":
        ok = (m["matched_on"] == "observed_connection" and record_kind(rec) in ("network_connection", "proxy_http")
              and _canon_ipv4(rec.dest_ip) is not None and f"OBS:{_canon_ipv4(rec.dest_ip)}" == obs)
        why = "ipv4 does not equal the destination of the named connection/proxy record"
    else:
        ch = content_hash(rec)
        tie = content_hash_tie(rec.event_uid, res) if ch is not None else None
        edr = bool(ch and ch.edr_dependent)
        ok = (m["matched_on"] == "observed_file_hash" and ch is not None and ch.sha256 == obs and tie is not None and tie.tied)
        why = "sha256 does not equal an admissible content-hash record tied to the transferred content"
    if not ok:
        return TIAssessment(**base, tier="low", failed_step=1, matched_record_uid=rec.event_uid, reason=why, edr_dependent=edr)
    # ---- step 2: evidence-independent, verified original first-seen provenance
    fs = _parse_time(m["first_seen"])
    if not (m["finding_basis"] in EXTERNAL_BASES and m["first_seen_kind"] == "original_observation"
            and isinstance(m["first_seen_ref"], str) and m["first_seen_ref"].strip() and fs is not None and fs < rec.timestamp):
        return TIAssessment(**base, tier="low", failed_step=2, matched_record_uid=rec.event_uid, edr_dependent=edr,
                            reason="finding basis or original first-seen provenance missing, unverifiable or circular")
    # ---- step 3: tier
    ls = _parse_time(m["last_seen"])
    if ls is None:
        return TIAssessment(**base, tier="low", failed_step=3, matched_record_uid=rec.event_uid, reason="unparsable last_seen",
                            edr_dependent=edr)
    age = max(0.0, (rec.timestamp - ls).total_seconds() / 86400)
    conf, rel, shared = m["confidence"], m["source_reliability"], m.get("shared_infrastructure")
    if age <= TI_HIGH_MAX_AGE_DAYS and conf == "high" and rel in VETTED and shared is False:
        return TIAssessment(**base, tier="high", s2=True, age_days=round(age, 4), matched_record_uid=rec.event_uid,
                            reason="high tier: S2 indicator", edr_dependent=edr)
    if age <= TI_MEDIUM_MAX_AGE_DAYS and conf in ("medium", "high") and shared is not True:
        # ---- step 4: medium grade
        grade = "corroboration_grade" if rel in VETTED and shared is False else "unverified"
        return TIAssessment(**base, tier="medium", grade=grade, age_days=round(age, 4), matched_record_uid=rec.event_uid,
                            reason=f"medium tier, {grade}", edr_dependent=edr)
    return TIAssessment(**base, tier="low", failed_step=3, age_days=round(age, 4), matched_record_uid=rec.event_uid,
                        reason="too old, low confidence or shared infrastructure", edr_dependent=edr)


_TIER_RANK = {"low": 0, "medium": 1, "high": 2}


def summarise_ti(assessments: list[TIAssessment]) -> dict[str, TIObservable]:
    """Several TI records for one observable: the highest tier counts, capped at medium if any marks shared infrastructure true."""
    by: dict[str, list[TIAssessment]] = defaultdict(list)
    for a in assessments:
        if a.observable:
            by[a.observable].append(a)
    out = {}
    for obs in sorted(by):
        grp = by[obs]
        best = max(grp, key=lambda a: (_TIER_RANK[a.tier], a.grade == "corroboration_grade", a.record_uid))
        tier, grade, capped = best.tier, best.grade, False
        if any(a.shared_infrastructure_true for a in grp):                         # CI-10
            if tier == "high":
                tier, grade, capped = "medium", "unverified", True
            elif tier == "medium":
                grade = "unverified"         # sharing is not explicitly false for this observable: never corroboration-grade
        out[obs] = TIObservable(observable=obs, record_uids=sorted(a.record_uid for a in grp), tier=tier, grade=grade, capped=capped)
    return out


# ============================================================================================ vendor endpoint lists
def _major_minor(v) -> Optional[str]:
    parts = str(v).strip().split(".")
    return ".".join(parts[:2]) if len(parts) >= 2 and all(p.isdigit() for p in parts[:2]) else None


def assess_vendor_list(ref: NormalizedEvent, net: NormalizedEvent, res: ProvenanceResult,
                       signature: Optional[AdmissibleSignature] = None) -> VendorListAssessment:
    """§5.2.3: authentic, current, applicable (publisher from an admissible code-signature record - none exists, B-3 - and
    process = the observed image), exact. A list only ever mitigates a MEDIUM match and is never an authorisation (U-1)."""
    m = ref.metadata
    if _missing_required(ref, "endpoint_reference"):
        return VendorListAssessment(record_uid=ref.event_uid, network_record_uid=net.event_uid, result="NOT_COVERING",
                                    dimensions={"record": "defective"}, visibility_limitation="reference_data_defective")
    d = {"authentic": "match" if (m["source"] == "vendor_official" and _parse_time(m["retrieved_at"]) is not None
                                  and isinstance(m["document_sha256"], str) and HEX64.match(m["document_sha256"])) else "mismatch"}
    pk = res.process_identity.get(net.event_uid)
    pk = pk.key if pk is not None and pk.anchored else res.proxy_attribution.get(net.event_uid)
    creations = res.creation_records(pk) if pk else []
    versions = {_major_minor(_md(r, F_FILE_VERSION)) for r in creations if _md(r, F_FILE_VERSION) is not None}
    published = _parse_time(m["list_version"])
    covers = {_major_minor(v) for v in (m["covers_versions"] if isinstance(m["covers_versions"], list) else [])}
    if not versions or None in versions or published is None:
        d["version_current"] = "not_observable"
    else:
        current = versions <= covers and timedelta(0) <= net.timestamp - published <= VENDOR_LIST_MAX_AGE
        d["version_current"] = "match" if current else "mismatch"
    if signature is None:
        d["publisher"] = "not_observable"                     # B-3: no admissible code-signature record
    else:
        d["publisher"] = "match" if signature.status == "valid" and signature.publisher == m["publisher"] else "mismatch"
    images = {base_name(r.process_name) for r in creations if r.process_name} | ({base_name(net.process_name)} if net.process_name else set())
    d["process"] = "not_observable" if not images else ("match" if images == {base_name(str(m["process"]))} else "mismatch")
    unverified = [f"{F_FILE_VERSION} (Sysmon 1 field name unverified, B-1)"] if versions else []
    if any(v != "match" for v in d.values()):
        # every NOT_COVERING is a reference-data visibility limitation; the sub-label is descriptive only (it may rest on the
        # unverified FileVersion field) and must not change any decision
        lim = "reference_data_not_current_for_observed_version" if d["version_current"] == "mismatch" else "reference_data_not_applicable"
        return VendorListAssessment(record_uid=ref.event_uid, network_record_uid=net.event_uid, result="NOT_COVERING",
                                    dimensions=d, visibility_limitation=lim, unverified_inputs=unverified)
    dest = _canon_ipv4(net.dest_ip)
    listed = dest is not None and dest in {_canon_ipv4(x) for x in m["endpoints"] if isinstance(x, str)}
    d["destination_exact"] = "match" if listed else "mismatch"
    if listed:
        return VendorListAssessment(record_uid=ref.event_uid, network_record_uid=net.event_uid, result="MITIGATES", dimensions=d,
                                    unverified_inputs=unverified)
    return VendorListAssessment(record_uid=ref.event_uid, network_record_uid=net.event_uid, result="CONTRADICTED", dimensions=d,
                                rf6_observable=f"OBS:{dest}" if dest else None, unverified_inputs=unverified)   # CI-11


def vendor_list_mitigates(ti: TIAssessment, vendor: VendorListAssessment) -> bool:
    """A vendor list mitigates a MEDIUM match (either grade) on the same network record; never S2, never low."""
    return ti.tier == "medium" and vendor.result == "MITIGATES" and ti.matched_record_uid == vendor.network_record_uid


# ============================================================================================ entry point
def analyze_context(res: ProvenanceResult, signature: Optional[AdmissibleSignature] = None) -> ContextResult:
    """Evaluate every kept context record of a PROV result. Deterministic and invariant under input permutation (it reads only the
    PROV result, which is permutation-invariant, and sorts every output)."""
    out = ContextResult()
    recs = sorted(res.records.values(), key=lambda r: r.event_uid)
    ctx = [r for r in recs if _kind(r)]
    out.context_records = {r.event_uid: _kind(r) for r in ctx}
    by_kind: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for r in ctx:
        by_kind[_kind(r)].append(r)

    # ---- defects and contested records (CI-2)
    defects: dict[str, list[str]] = {}
    for r in ctx:
        k = _kind(r)
        why = _change_defects(r) if k == "change_record" else [f"missing required field: {f}" for f in _missing_required(r, k)]
        if why:
            defects[r.event_uid] = why
    colliding = {u for g in res.collisions for u in g}
    contested = {r.event_uid for r in ctx if r.event_uid in colliding}
    keyed: dict[tuple, list[NormalizedEvent]] = defaultdict(list)
    for r in ctx:
        bk = _business_key(r, _kind(r))
        if bk:
            keyed[bk].append(r)
    for bk, grp in keyed.items():
        if len({res.raw_hash[r.event_uid] for r in grp}) > 1:
            contested |= {r.event_uid for r in grp}
            out.flags.append(Flag(kind="context_contested", record_uids=sorted(r.event_uid for r in grp),
                                  detail=f"same {bk[0]} key, different content"))
    out.contested = sorted(contested)
    for u in sorted(set(defects) | contested):
        reasons = (["contested record"] if u in contested else []) + defects.get(u, [])
        out.defects.extend(ContextDefect(record_uid=u, kind=out.context_records[u], reason=x) for x in reasons)

    changes, contents = by_kind["change_record"], by_kind["approved_script_content"]
    approvals, statuses = by_kind["configmgr_script_approval"], by_kind["configmgr_script_status"]
    starts = [b for b in res.behaviour_instances if b.kind == "process_start"]
    auths = [b for b in res.behaviour_instances if b.kind == "authentication"]

    # ---- change record applicability (§5.2.2)
    for c in changes:
        for b in starts:
            out.coverage.append(change_vs_process(c, b, res, contents, approvals, statuses, contested, defects))
        for b in auths:
            out.coverage.append(change_vs_auth(c, b, res, contested, defects))
    full = [cv for cv in out.coverage if cv.result == "FULL" and cv.bi_kind == "process_start"]
    for pk in sorted({cv.process_key for cv in out.coverage if cv.bi_kind == "process_start" and cv.process_key}):
        rs = {cv.result for cv in out.coverage if cv.process_key == pk and cv.bi_kind == "process_start"}
        if "FULL" in rs and "CONTRADICTED" in rs:
            out.flags.append(Flag(kind="conflicting_context", record_uids=sorted(
                cv.context_uid for cv in out.coverage if cv.process_key == pk and cv.result in ("FULL", "CONTRADICTED")),
                detail=f"{pk}: FULL and CONTRADICTED context; RF7 blocks explanation of the root"))

    # ---- side effects of processes (§5.2.2 rows 2-4) and explanation scopes (§5.2.4)
    change_by_uid = {c.event_uid: c for c in changes}
    for b in res.behaviour_instances:
        if _side_effect(b) is None:
            continue
        cov = [cv for cv in full if cv.process_key and cv.process_key == b.process_key]
        if not b.process_key or not cov:
            out.derived.append(DerivedCoverage(bi_id=b.bi_id, bi_kind=b.kind, process_key=b.process_key, covered=False,
                                               reason="the BI's process is not FULL-covered" if b.process_key else
                                               "the BI has no process identity (not entailed or unanchored)"))
            continue
        basis, declared = [], False
        field = _side_effect(b)[2]
        for cv in cov:
            ch = change_by_uid[cv.context_uid]
            act = ch.metadata["approved_actions"][cv.linked_action]
            declared = declared or isinstance(act.get(field), list)
            basis += _covered_by(b, ch, act, contents)
        listing = ("listed" if any(":listed_in_" in x for x in basis) else "not_listed" if declared else "undeclared")
        # CI-7: a destination neither entailed nor listed while a FULL record declares approved_destinations is a declared-
        # dimension mismatch on a destination -> CONTRADICTED for the flow, RF6 on OBS:<destination> (§5.2.2 results table).
        # The PI itself stays FULL (RF6's root is the observable). Paths / keys / names / access targets: case-3 only (§5.2.4).
        rf6 = (b.observable if b.kind == "network_flow" and not basis and declared and b.observable else None)
        out.derived.append(DerivedCoverage(bi_id=b.bi_id, bi_kind=b.kind, process_key=b.process_key, covered=bool(basis),
                                           basis=sorted(set(basis)), listing=listing, rf6_observable=rf6,
                                           reason="" if basis else (
                                               "access target not explicitly listed in approved_access_targets"
                                               if b.kind == "process_access" else
                                               "destination outside the declared approved_destinations: CONTRADICTED, RF6"
                                               if rf6 else "neither entailed by the approved action nor listed")))
    derived_by_bi = {d.bi_id: d for d in out.derived}
    for cv in full:
        ch = change_by_uid[cv.context_uid]
        action = ch.metadata["approved_actions"][cv.linked_action]
        desc = descendants(cv.process_key, res)
        explained, case3, attribution = [cv.bi_id], [], {}
        for b in res.behaviour_instances:
            if b.bi_id == cv.bi_id or not b.process_key:
                continue
            if b.process_key == cv.process_key:
                d = derived_by_bi.get(b.bi_id)
                ok = d is not None and any(x.startswith(f"{cv.context_uid}:") for x in d.basis)
                if ok:
                    explained.append(b.bi_id)
                else:
                    case3.append(b.bi_id)
                    attribution[b.bi_id] = "same_pi"
            elif b.process_key in desc:
                # a descendant's BIs are attributable to AU; AU's approval does not cover them. Only the descendant's own FULL
                # approval (its process start, or a side effect covered under it) keeps a BI out of case 3.
                own = out.full_covered(b.process_key) and (b.kind == "process_start" or (
                    derived_by_bi.get(b.bi_id) is not None and derived_by_bi[b.bi_id].covered))
                if not own:
                    case3.append(b.bi_id)
                    attribution[b.bi_id] = f"descendant:{b.process_key}"
        exact = None
        if cv.dimensions.get("action") == "match" and (action.get("approved_content_ref") or isinstance(action.get("command_exact"), str)):
            exact = next(iter(_process_facts(cv.process_key, res)["commands"]), None)   # the exact approved command that ran
        out.explanation_scopes.append(ExplanationScope(
            context_uid=cv.context_uid, au_process_key=cv.process_key, au_bi_id=cv.bi_id, exact_command=exact,
            explained_bi_ids=sorted(explained), case3_candidate_bi_ids=sorted(case3), descendant_process_keys=desc,
            case3_attribution=dict(sorted(attribution.items())),
            rf7_on_root=f"PI:{cv.process_key}" in out.rf7_roots()))

    # ---- threat intelligence (§5.2.3)
    out.ti = [assess_ti(r, res) for r in by_kind["threat_intel_match"]]
    out.ti_by_observable = summarise_ti(out.ti)

    # ---- vendor endpoint lists, against every connection record (§5.2.3)
    nets = sorted((r for r in recs if record_kind(r) == "network_connection" and r.dest_ip), key=lambda r: r.event_uid)
    for ref in by_kind["endpoint_reference"]:
        for n in nets:
            out.vendor_lists.append(assess_vendor_list(ref, n, res, signature))

    # ---- telemetry gaps (a defective gap still counts) and inventories
    for g in by_kind["telemetry_gap"]:
        s, e = _parse_time(g.metadata.get("gap_start")), _parse_time(g.metadata.get("gap_end"))
        miss = _str_list(g.metadata.get("missing"))
        bad_window = s is None or e is None or e < s          # unknown or reversed window: the gap applies at every time
        out.gaps.append(TelemetryGap(record_uid=g.event_uid, host=(g.hostname or "").casefold() or None,
                                     start=None if bad_window else s, end=None if bad_window else e, missing=miss or [],
                                     defective=g.event_uid in defects or g.event_uid in contested or bad_window or miss is None))
    for i in by_kind["telemetry_inventory"]:
        s, e = _parse_time(i.metadata.get("inventory_start")), _parse_time(i.metadata.get("inventory_end"))
        present = _str_list(i.metadata.get("present")) or []
        bad = i.event_uid in defects or i.event_uid in contested or s is None or e is None or e < s
        out.inventories.append(TelemetryInventory(record_uid=i.event_uid, host=(i.hostname or "").casefold() or None, start=s,
                                                  end=e, present=present, defective=bad,
                                                  v3b_complete=not bad and all(t in present for t in V3B_TOKENS)))

    out.coverage.sort(key=lambda c: (c.context_uid, c.bi_id))
    out.derived.sort(key=lambda d: d.bi_id)
    out.explanation_scopes.sort(key=lambda s: (s.context_uid, s.au_bi_id))
    out.ti.sort(key=lambda a: a.record_uid)
    out.vendor_lists.sort(key=lambda v: (v.record_uid, v.network_record_uid))
    out.gaps.sort(key=lambda g: g.record_uid)
    out.inventories.sort(key=lambda i: i.record_uid)
    out.flags.sort(key=lambda f: (f.kind, f.record_uids))
    return out
