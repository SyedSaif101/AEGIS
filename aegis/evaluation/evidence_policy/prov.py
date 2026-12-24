"""PROV-1.4 - record identities, process identity, behaviour provenance, source-record semantics and evidence attributes.

Implements the FROZEN specification `docs/experiment_design_qwen_roles.md` §5.1 (revision 4.5; section SHA-256 in
`FROZEN_SPEC_SHA256`). Deterministic Python only; no LLM. Every output is invariant under permutation of the input records.

Clause map (spec §5.1):
  (1) event-record identity, raw-record hash, duplicate / collision ........ event_record_identity, raw_record_hash, analyze_provenance
  (2) process identity, PID-reuse guard, UNANCHORED, 4688<->Sysmon 1 merge .. analyze_provenance (process_identity, merges)
  (3) behaviour instances, proxy attribution (F-6), entailment, roots,
      ordering, malformed records ........................................ analyze_provenance (behaviour_instances, ...)
  (4) source-record semantics and the non-circular content-hash tie ......... file_existence, file_size, content_hash,
      download_origin, transfer_confirmations, process_attribution, code_signature, credential_store_access,
      validated_lsass_dump, credential_extraction_evidence, content_hash_tie
  (5) evidence attributes (EP / OBS / BP) .................................. evidence_attributes

Field names: every Sysmon field name below is an UNVERIFIED assumption (frozen blocker B-1, decision F-5): it follows the `sysmon -s`
schema as recalled, not as checked. Security-event field names follow Microsoft documentation, not re-checked (AS-5). EDR fields
are EDR-dependent (blocker B-2, decision F-4): every result that relies on an EDR record carries `edr_dependent=True`.

Interpretations where §5.1 is silent (each fails closed; listed in docs/policy_implementation_notes.md):
  IP-1 the fallback candidate is fixed by (host, PID, time) alone: the latest preceding creation record of that PID, whatever its
       image. The image is only a consistency check on that one candidate - equal full path (case-insensitive), or equal base
       names if either side is a bare file name - so it never selects among creations; a mismatch -> UNANCHORED (flagged).
  IP-2 several equally-latest creation records with different identities for one PID -> ambiguous -> UNANCHORED.
  IP-3 a task/service BI (host, name) is entailed by a process only if exactly one process identity on the same host, among
       creation records at or before the task/service record, names it (whole name, IP-5) in its plain or decoded command, and
       that identity is anchored; an unanchored namer is a candidate too (cf. IP-7). Otherwise it keeps its own root.
  IP-4 "target image name" for process access is the base file name including its extension (e.g. lsass.exe), matched literally.
  IP-5 literal appearance is tested case-insensitively on the WHOLE artifact, never as part of a longer token
       (`appears_literally`): 10.0.0.1 does not appear in 10.0.0.15, Updater does not appear in UpdaterX.
  IP-6 an authentication BI groups all records of one (target host, source IP, account) key; time windows are applied by the AGG
       patterns, and the pattern root replaces the BI root there.
  IP-7 an unanchored connection record counts as a distinct candidate in proxy attribution (its process cannot be excluded).
  IP-8 creation records sharing a fallback identity (host, PID, start, image) but differing in parent PID or command line are
       contradictory: all of them become UNANCHORED and are flagged, and so is any record that would anchor to them.
  IP-9 rule R-9 (approved 2026-12-05). Native identity: the Windows ERI, otherwise (provider, source_record_id) when the source
       supplies it. (provider, record_ref) is the REFERENCE identity: listed by §5.1(1) but not native, because AEGIS assigns
       record_ref at ingestion. Duplicate: same native identity and RRH, or - without a native identity - same RRH whatever the
       record_ref -> counted once. Collision: same native identity OR same reference identity with different RRH -> every member
       kept (a suppressed duplicate member through its representative), flagged, never merged. Collisions are computed over all
       valid records before duplicate suppression.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Iterable, Literal, Optional

from pydantic import BaseModel, Field

from aegis.security.process_analysis import _ENC, base_name, command_features, decode_encoded_command
from aegis.security.schemas import NormalizedEvent

POLICY_ID = "PROV-1.4"
FROZEN_SPEC_SHA256 = "35900a039de2d7dd46b4b1e9fec2e08ad2b57c92f5f64604b2d29505b39c3ff6"

SEC = "Microsoft-Windows-Security-Auditing"
SYSMON = "Microsoft-Windows-Sysmon"
SCM = "Service Control Manager"
WINDOWS_PROVIDERS = frozenset({SEC, SYSMON, SCM})

# Unverified Sysmon field names (B-1) and Microsoft-documented Security field names (AS-5), in one place so that schema
# verification can correct them without touching the logic.
F_PROCESS_GUID = "ProcessGuid"
F_SOURCE_PROCESS_GUID = "SourceProcessGuid"     # Sysmon 10: the accessing process
F_TARGET_IMAGE = "TargetImage"                  # Sysmon 10
F_GRANTED_ACCESS = "GrantedAccess"              # Sysmon 10
F_TARGET_FILENAME = "TargetFilename"            # Sysmon 11, 15, 29
F_STREAM_HASH = "Hash"                          # Sysmon 15
F_PE_HASHES = "Hashes"                          # Sysmon 29
F_REGISTRY_KEY = "TargetObject"                 # Sysmon 13
F_REGISTRY_VALUE = "Details"                    # Sysmon 13
F_TASK_NAME = "TaskName"                        # Security 4698
F_SERVICE_NAME = "ServiceName"                  # Security 4697, System 7045
F_EVENT_RECORD_ID = "EventRecordID"
F_SOURCE_RECORD_ID = "source_record_id"         # non-Windows sources (AEGIS normalised schema)
EDR_REQUIRED = ("edr_product", "field_doc_ref", "hash_algorithm", "hash", "target_path", "event_time", "process_guid")

FLOW_MERGE_GAP = timedelta(seconds=60)          # DC
PROXY_MERGE_WINDOW = timedelta(seconds=5)       # DC
MERGE_4688_SYSMON1_MAX_DT = timedelta(seconds=2)  # DC
HEX64 = re.compile(r"^[0-9A-Fa-f]{64}$")
SCRIPT_EXT = (".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".js", ".hta", ".txt")
RRH_EXCLUDED = ("event_uid", "record_ref", "dataset")

RecordKind = Literal["process_creation_4688", "process_creation_sysmon", "process_creation_generic", "process_termination",
                     "network_connection", "proxy_http", "file_create", "file_stream_hash", "file_executable",
                     "registry_set", "process_access", "task_created", "service_installed", "auth", "edr_file", "unsupported"]
BIKind = Literal["process_start", "network_flow", "file_write", "file_hash", "registry_set", "process_access",
                 "service_task", "authentication"]


# ============================================================================================ (1) event-record identity
class RecordIdentity(BaseModel):
    kind: Literal["windows", "source", "none"]      # the NATIVE identity kind ("none": the record has no native identity)
    key: tuple = ()                                 # the native identity key (empty without one)
    reference: tuple = ()                           # (provider, record_ref): the reference identity, never native (R-9)

    @property
    def native(self) -> bool:
        return self.kind != "none"


def event_record_identity(e: NormalizedEvent) -> RecordIdentity:
    """R-9. Native identity: Windows (computer lower-cased, channel, provider, EventRecordID), only when all four are present -
    EventRecordID alone is never an identity; otherwise (provider, source_record_id) when the source record supplies it.
    Every record also has the reference identity (provider, record_ref). It is used for collision detection only and never as a
    native identity, because record_ref is assigned by AEGIS at ingestion (raw_events:<rowid>, <file>#<line>)."""
    ref = (e.provider or "", e.record_ref)
    rid = e.metadata.get(F_EVENT_RECORD_ID)
    if e.provider in WINDOWS_PROVIDERS and rid is not None and e.hostname and e.channel:
        return RecordIdentity(kind="windows", key=(e.hostname.lower(), e.channel, e.provider, str(rid)), reference=ref)
    src = e.metadata.get(F_SOURCE_RECORD_ID)
    if src not in (None, ""):
        return RecordIdentity(kind="source", key=(e.provider or "", str(src)), reference=ref)
    return RecordIdentity(kind="none", reference=ref)


def raw_record_hash(e: NormalizedEvent) -> str:
    """Canonical raw-record hash: SHA-256 of the canonical JSON (sorted keys, UTF-8) of every field except ingestion bookkeeping."""
    core = e.model_dump(mode="json", exclude=set(RRH_EXCLUDED))
    return hashlib.sha256(json.dumps(core, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")).hexdigest()


def ordering_key(e: NormalizedEvent) -> tuple:
    """(timestamp, provider, channel, EventRecordID, event_uid); records without a usable timestamp are malformed and excluded
    before ordering, but the key is total anyway."""
    rid = e.metadata.get(F_EVENT_RECORD_ID)
    try:
        rid_n = int(rid) if rid is not None else -1
    except (TypeError, ValueError):
        rid_n = -1
    return (_utc_iso(e.timestamp) if e.timestamp else "", e.provider or "", e.channel or "", rid_n, e.event_uid)


def _utc_iso(d: datetime) -> str:
    """Timestamps are compared and keyed in UTC, so one instant written with different offsets is one instant."""
    return d.astimezone(timezone.utc).isoformat()


def malformed_reason(e: NormalizedEvent) -> Optional[str]:
    if e.timestamp is None:
        return "no timestamp"
    if e.timestamp.tzinfo is None or e.timestamp.utcoffset() is None:
        return "timestamp without timezone"
    return None


def record_kind(e: NormalizedEvent) -> RecordKind:
    p, eid = e.provider, e.event_id
    if p == SEC:
        return {4688: "process_creation_4688", 4689: "process_termination", 4698: "task_created", 4697: "service_installed",
                4624: "auth", 4625: "auth"}.get(eid, "unsupported")
    if p == SYSMON:
        return {1: "process_creation_sysmon", 5: "process_termination", 3: "network_connection", 10: "process_access",
                11: "file_create", 13: "registry_set", 15: "file_stream_hash", 29: "file_executable"}.get(eid, "unsupported")
    if p == SCM and eid == 7045:
        return "service_installed"
    if e.category == "proxy_http":
        return "proxy_http"
    if e.category == "edr_file":
        return "edr_file"
    if p is None or p not in WINDOWS_PROVIDERS:
        # identity rules are not Sysmon-specific: generic process / network records from other normalised sources
        if e.category == "process_creation":
            return "process_creation_generic"
        if e.category == "network_connection":
            return "network_connection"
        if e.category in ("auth_success", "auth_failure"):
            return "auth"
    return "unsupported"


CREATION_KINDS = ("process_creation_4688", "process_creation_sysmon", "process_creation_generic")


# ============================================================================================ (2) process identity
class ProcessIdentity(BaseModel):
    key: str
    kind: Literal["guid", "start", "unanchored"]
    host: Optional[str] = None
    pid: Optional[int] = None
    start: Optional[str] = None
    image: Optional[str] = None

    @property
    def anchored(self) -> bool:
        return self.kind != "unanchored"


def _host(e: NormalizedEvent) -> str:
    return (e.hostname or "").lower()


def _guid_identity(host: str, guid: str) -> ProcessIdentity:
    return ProcessIdentity(key=f"guid|{host}|{guid.strip().lower()}", kind="guid", host=host)


def _start_identity(e: NormalizedEvent) -> Optional[ProcessIdentity]:
    if e.process_id is None or not e.process_name or e.timestamp is None:
        return None
    return ProcessIdentity(key=f"start|{_host(e)}|{e.process_id}|{_utc_iso(e.timestamp)}|{e.process_name.lower()}",
                           kind="start", host=_host(e), pid=e.process_id, start=_utc_iso(e.timestamp), image=e.process_name)


def _unanchored(e: NormalizedEvent) -> ProcessIdentity:
    return ProcessIdentity(key=f"unanchored|{e.event_uid}", kind="unanchored", host=_host(e), pid=e.process_id)


def images_match(a: Optional[str], b: Optional[str]) -> bool:
    """IP-1 consistency check of the one candidate creation (never used to choose a candidate): equal full path
    (case-insensitive); if either side is a bare file name, equal base names."""
    if not a or not b:
        return False
    if ("\\" in a or "/" in a) and ("\\" in b or "/" in b):
        return a.lower() == b.lower()
    return base_name(a) == base_name(b)


def same_process_start(a: NormalizedEvent, b: NormalizedEvent) -> bool:
    """4688 <-> Sysmon 1 merge conditions (both records already validated): one record of each kind; same computer; same PID
    (the normaliser converts 4688's hexadecimal NewProcessId); same image (case-insensitive); same parent PID; equal command lines
    when both are present (absent on either side -> the check is skipped, never treated as a match); |dt| <= 2 s."""
    if {record_kind(a), record_kind(b)} != {"process_creation_4688", "process_creation_sysmon"}:
        return False
    return (_host(a) == _host(b) and a.process_id is not None and a.process_id == b.process_id
            and bool(a.process_name) and bool(b.process_name) and a.process_name.lower() == b.process_name.lower()
            and a.parent_process_id is not None and a.parent_process_id == b.parent_process_id
            and (not a.command_line or not b.command_line or a.command_line == b.command_line)
            and abs(a.timestamp - b.timestamp) <= MERGE_4688_SYSMON1_MAX_DT)


# ============================================================================================ (3) behaviour instances
class BehaviourInstance(BaseModel):
    bi_id: str
    kind: BIKind
    process_key: Optional[str] = None           # canonical process identity, when the BI belongs to a process
    anchored: bool = True
    key: list = Field(default_factory=list)     # the BI's defining key (kind-specific)
    observable: str                             # §5.1(5): the defining artifact
    record_uids: list[str] = Field(default_factory=list)
    entailed: Optional[bool] = None             # None for process starts and authentication BIs
    entailing_record_uid: Optional[str] = None  # the process-creation record whose command entails this BI
    root: str
    edr_dependent: bool = False


class Flag(BaseModel):
    kind: str
    record_uids: list[str]
    detail: str = ""


class CollisionGroup(BaseModel):
    """Records sharing a native and/or reference identity but differing in raw-record hash (R-9). Every member is kept: a member
    that is a duplicate of another record (res.duplicates) is kept through that representative. Never merged."""
    identity_kinds: list[str]                   # subset of {"windows", "source", "reference"}
    record_uids: list[str]
    distinct_raw_hashes: int


class ProvenanceResult(BaseModel):
    policy: str = POLICY_ID
    records: dict[str, NormalizedEvent] = Field(default_factory=dict)        # kept (valid, de-duplicated) records by uid
    record_identity: dict[str, RecordIdentity] = Field(default_factory=dict)
    raw_hash: dict[str, str] = Field(default_factory=dict)
    duplicates: dict[str, str] = Field(default_factory=dict)                 # dropped duplicate uid -> kept uid
    collisions: list[list[str]] = Field(default_factory=list)                # same native or reference identity, different RRH
    collision_groups: list[CollisionGroup] = Field(default_factory=list)     # the same groups, with the identities involved
    malformed: dict[str, str] = Field(default_factory=dict)                  # excluded uid -> reason
    unsupported: list[str] = Field(default_factory=list)                     # kept but no PROV record kind (e.g. context)
    process_identity: dict[str, ProcessIdentity] = Field(default_factory=dict)  # record uid -> canonical process identity
    merges: list[tuple[str, str]] = Field(default_factory=list)              # (4688 uid, Sysmon 1 uid)
    flags: list[Flag] = Field(default_factory=list)                          # ambiguities and other fail-closed outcomes
    behaviour_instances: list[BehaviourInstance] = Field(default_factory=list)
    record_bi: dict[str, list[str]] = Field(default_factory=dict)            # record uid -> BI ids
    unattributed_proxy: dict[str, str] = Field(default_factory=dict)         # proxy uid -> reason
    proxy_attribution: dict[str, str] = Field(default_factory=dict)          # proxy uid -> process key

    def bi(self, bi_id: str) -> BehaviourInstance:
        return next(b for b in self.behaviour_instances if b.bi_id == bi_id)

    def bis_of(self, uid: str) -> list[BehaviourInstance]:
        return [self.bi(i) for i in self.record_bi.get(uid, [])]

    def creation_records(self, process_key: str) -> list[NormalizedEvent]:
        return sorted((r for u, r in self.records.items() if record_kind(r) in CREATION_KINDS
                       and self.process_identity.get(u) is not None and self.process_identity[u].key == process_key),
                      key=ordering_key)


def _bi_id(kind: str, key: list, extra: str = "") -> str:
    digest = hashlib.sha256(json.dumps([kind, key, extra], sort_keys=True, default=str).encode("utf-8")).hexdigest()[:16]
    return f"{kind}:{digest}"


def longest_decodable_prefix(cmd: Optional[str]) -> Optional[str]:
    """Decoded text of a -EncodedCommand payload: the full decode when valid, otherwise the longest validly decodable prefix
    (whole base64 quanta, even number of bytes, valid UTF-16-LE). Analysis only; nothing is executed."""
    if not cmd:
        return None
    full = decode_encoded_command(cmd)
    if full is not None:
        return full
    m = _ENC.search(cmd)
    if not m:
        return None
    tok = m.group(1)
    n = (len(tok) // 4) * 4
    while n >= 4:
        try:
            raw = base64.b64decode(tok[:n], validate=True)
            return raw[: len(raw) // 2 * 2].decode("utf-16-le")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            n -= 4
    return None


ArtifactKind = Literal["address", "path", "key", "image", "name"]
_QUOTES = "\"'"


def _word_char(ch: str) -> bool:
    return ch.isalnum() or ch == "_"


def appears_literally(artifact: Optional[str], text: Optional[str], kind: ArtifactKind) -> bool:
    """IP-5: the WHOLE artifact appears in the text (case-insensitive), not merely as part of a longer token. An occurrence counts
    only if it is not continued by a word character, or by '.'/'-' joined to a word character, on either side: 10.0.0.1 is not
    in 10.0.0.15, lsass.exe is not in notlsass.exe, Updater is not in UpdaterX or Updater-old. Per kind:
      path / key / image / name - a following '\\' or '/' continues the token (C:\\a\\b is not C:\\a\\b\\c; ...\\Run is not ...\\RunOnce\\x);
      address                   - a following '\\', '/' or ':' ends it (\\\\10.0.0.1\\share, http://10.0.0.1:8080/);
      name (task / service)     - a preceding '\\' also continues it (task \\X is not \\Folder\\X); and a quoted occurrence must be
                                  the whole quoted argument ("Update" is not in "Update Checker")."""
    if not artifact or not text:
        return False
    a, t = artifact.casefold(), text.casefold()
    left_extra = "\\" if kind == "name" else ""
    right_extra = "" if kind == "address" else "\\/"
    i = t.find(a)
    while i != -1:
        j = i + len(a)
        left = t[i - 1] if i > 0 else ""
        right = t[j] if j < len(t) else ""
        if kind == "name" and right == "\\" and t[j + 1:j + 2] in ("\"", "'"):     # escaped closing quote: \"
            right = t[j + 1]
        ok = not (left and (_word_char(left) or left in left_extra or (left in ".-" and i >= 2 and _word_char(t[i - 2]))))
        ok = ok and not (right and (_word_char(right) or right in right_extra
                                    or (right in ".-" and j + 1 < len(t) and _word_char(t[j + 1]))))
        if kind == "name" and (left in _QUOTES or right in _QUOTES) and left != right:
            ok = False
        if ok:
            return True
        i = t.find(a, i + 1)
    return False


def command_text(cmd: Optional[str]) -> str:
    """Plain command plus its decoded (or longest decodable prefix) text, case-folded (IP-5)."""
    if not cmd:
        return ""
    return (cmd + " " + (longest_decodable_prefix(cmd) or "")).casefold()


def _md(e: NormalizedEvent, field: str):
    v = e.metadata.get(field)
    return None if v in (None, "") else v


def parse_sysmon_sha256(value) -> Optional[str]:
    """Sysmon hash fields hold 'ALG=hex' entries; only an explicit SHA256 entry of 64 hex digits is accepted."""
    if not isinstance(value, str):
        return None
    for part in value.split(","):
        k, _, v = part.partition("=")
        if k.strip().upper() == "SHA256" and HEX64.match(v.strip()):
            return v.strip().lower()
    return None


def _parse_time(v) -> Optional[datetime]:
    try:
        d = datetime.fromisoformat(str(v).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None
    return d if d.tzinfo is not None else None


def analyze_provenance(events: Iterable[NormalizedEvent]) -> ProvenanceResult:
    res = ProvenanceResult()
    # ---- malformed records are excluded and counted
    valid: list[NormalizedEvent] = []
    for e in events:
        why = malformed_reason(e)
        if why:
            res.malformed[e.event_uid] = why
        else:
            valid.append(e)
    valid.sort(key=ordering_key)

    # ---- (1) identity (R-9): collisions over ALL valid records first, then duplicates (counted once); never merged
    rid_of = {e.event_uid: event_record_identity(e) for e in valid}
    rrh_of = {e.event_uid: raw_record_hash(e) for e in valid}
    id_groups: dict[tuple, list[str]] = defaultdict(list)
    for e in valid:
        rid = rid_of[e.event_uid]
        if rid.native:
            id_groups[(rid.kind, rid.key)].append(e.event_uid)
        id_groups[("reference", rid.reference)].append(e.event_uid)
    colliding: dict[tuple, set[str]] = {}       # sorted member uids -> identity kinds that collide on exactly these members
    for gk, uids in id_groups.items():
        if len({rrh_of[u] for u in uids}) > 1:
            colliding.setdefault(tuple(sorted(uids)), set()).add(gk[0])
    for uids, ks in sorted(colliding.items()):
        native_hit = bool(ks - {"reference"})
        res.collisions.append(list(uids))
        res.collision_groups.append(CollisionGroup(identity_kinds=sorted(ks), record_uids=list(uids),
                                                   distinct_raw_hashes=len({rrh_of[u] for u in uids})))
        res.flags.append(Flag(kind="record_identity_collision" if native_hit else "record_reference_collision",
                              record_uids=list(uids),
                              detail=f"same {'/'.join(sorted(ks))} identity, different raw-record hash: all kept, never merged"))
    seen_native: dict[tuple, str] = {}
    seen_raw_no_native: dict[str, str] = {}
    for e in valid:                             # valid is in ordering-key order, so the representative is deterministic
        rid, rrh = rid_of[e.event_uid], rrh_of[e.event_uid]
        if rid.native:
            k = (rid.kind, rid.key, rrh)
            if k in seen_native:
                res.duplicates[e.event_uid] = seen_native[k]
                continue
            seen_native[k] = e.event_uid
        else:
            if rrh in seen_raw_no_native:
                res.duplicates[e.event_uid] = seen_raw_no_native[rrh]
                continue
            seen_raw_no_native[rrh] = e.event_uid
        res.records[e.event_uid] = e
        res.record_identity[e.event_uid] = rid
        res.raw_hash[e.event_uid] = rrh
    recs = sorted(res.records.values(), key=ordering_key)
    kinds = {e.event_uid: record_kind(e) for e in recs}
    res.unsupported = sorted(u for u, k in kinds.items() if k == "unsupported")

    # ---- (2) process identity of creation records and the 4688 <-> Sysmon 1 merge
    creations = [e for e in recs if kinds[e.event_uid] in CREATION_KINDS]
    own: dict[str, ProcessIdentity] = {}
    for c in creations:
        guid = _md(c, F_PROCESS_GUID) if kinds[c.event_uid] == "process_creation_sysmon" else None
        own[c.event_uid] = _guid_identity(_host(c), str(guid)) if guid else (_start_identity(c) or _unanchored(c))
    # IP-8: creation records that share a fallback identity (host, PID, start, image) but contradict each other (different
    # parent PID or command line) cannot both be that process -> fail closed: unanchored and flagged.
    by_start: dict[str, list[NormalizedEvent]] = defaultdict(list)
    for c in creations:
        if own[c.event_uid].kind == "start":
            by_start[own[c.event_uid].key].append(c)
    for key in sorted(by_start):
        grp = by_start[key]
        if len({(c.parent_process_id, c.command_line or "") for c in grp}) > 1:
            for c in grp:
                own[c.event_uid] = _unanchored(c)
            res.flags.append(Flag(kind="creation_identity_conflict", record_uids=sorted(c.event_uid for c in grp),
                                  detail="contradictory creation records share (host, PID, start, image)"))
    sec = [c for c in creations if kinds[c.event_uid] == "process_creation_4688"]
    sysm = [c for c in creations if kinds[c.event_uid] == "process_creation_sysmon"]
    cand_s = {a.event_uid: [b.event_uid for b in sysm if same_process_start(a, b)] for a in sec}
    cand_a = {b.event_uid: [a.event_uid for a in sec if same_process_start(a, b)] for b in sysm}
    for a in sec:
        cs = cand_s[a.event_uid]
        if len(cs) == 1 and len(cand_a[cs[0]]) == 1:
            res.merges.append((a.event_uid, cs[0]))
            own[a.event_uid] = own[cs[0]]
        elif len(cs) > 1 or any(len(cand_a[b]) > 1 for b in cs):
            res.flags.append(Flag(kind="merge_ambiguous", record_uids=sorted([a.event_uid, *cs]),
                                  detail="4688 <-> Sysmon 1: more than one candidate on a side; no merge"))
    for b in sysm:
        if len(cand_a[b.event_uid]) > 1 and not any(m[1] == b.event_uid for m in res.merges):
            res.flags.append(Flag(kind="merge_ambiguous", record_uids=sorted([b.event_uid, *cand_a[b.event_uid]]),
                                  detail="4688 <-> Sysmon 1: more than one 4688 candidate; no merge"))
    res.merges.sort()
    res.flags.sort(key=lambda f: (f.kind, f.record_uids))
    for c in creations:
        res.process_identity[c.event_uid] = own[c.event_uid]
    known_guid_keys = {p.key for p in own.values() if p.kind == "guid"}
    terminations = [e for e in recs if kinds[e.event_uid] == "process_termination"]

    def anchor(e: NormalizedEvent) -> ProcessIdentity:
        """Non-creation record: ProcessGuid (Sysmon; Sysmon 10 uses the source process), EDR process identifier, else the
        latest preceding creation of that host+PID (chosen by host, PID and time only - IP-1), provided it is unique (IP-2), its
        image is consistent with the record's, it is anchored and it has no intervening termination; else UNANCHORED."""
        k = kinds[e.event_uid]
        if e.provider == SYSMON:
            g = _md(e, F_SOURCE_PROCESS_GUID if k == "process_access" else F_PROCESS_GUID)
            if g:
                return _guid_identity(_host(e), str(g))
        if k == "edr_file":
            g = _md(e, "process_guid")
            if g:
                gi = _guid_identity(_host(e), str(g))
                return gi if gi.key in known_guid_keys else ProcessIdentity(key=f"edr|{_host(e)}|{str(g).lower()}", kind="guid",
                                                                           host=_host(e))
            return _unanchored(e)
        if e.process_id is None or not e.process_name:
            return _unanchored(e)
        # IP-1: the candidate is fixed by (host, PID, time) alone - the latest preceding creation record of that PID, whatever its
        # image. The image is then only a consistency check: it never selects among creations, so a bare file name cannot
        # pick an earlier process of the same name; a later creation of that PID with another image means the PID was reused.
        preceding = [c for c in creations if _host(c) == _host(e) and c.process_id == e.process_id and c.timestamp <= e.timestamp]
        if not preceding:
            return _unanchored(e)
        latest_t = max(c.timestamp for c in preceding)
        at_latest = [c for c in preceding if c.timestamp == latest_t]
        latest = {own[c.event_uid].key: own[c.event_uid] for c in at_latest}
        if len(latest) != 1:                                    # IP-2
            res.flags.append(Flag(kind="anchor_ambiguous", record_uids=[e.event_uid], detail="several latest creation records"))
            return _unanchored(e)
        if not all(images_match(c.process_name, e.process_name) for c in at_latest):
            res.flags.append(Flag(kind="anchor_image_mismatch", record_uids=[e.event_uid],
                                  detail="the latest preceding creation of this PID has another image (PID reused or unrelated)"))
            return _unanchored(e)
        pid_ = next(iter(latest.values()))
        if not pid_.anchored:                                   # the only candidate is itself unanchored (IP-8)
            return _unanchored(e)
        ended = any(_host(t) == _host(e) and t.process_id == e.process_id and latest_t <= t.timestamp < e.timestamp
                    and t.event_uid != e.event_uid for t in terminations)
        if ended:                                               # PID-reuse guard
            res.flags.append(Flag(kind="anchor_after_termination", record_uids=[e.event_uid],
                                  detail="the matching process terminated before this record"))
            return _unanchored(e)
        return pid_

    for e in recs:
        if kinds[e.event_uid] in CREATION_KINDS or kinds[e.event_uid] in ("unsupported", "auth", "proxy_http", "task_created",
                                                                         "service_installed"):
            continue
        res.process_identity[e.event_uid] = anchor(e)

    # ---- (3) behaviour instances
    bis: dict[str, BehaviourInstance] = {}

    def add(bi: BehaviourInstance) -> None:
        if bi.bi_id in bis:
            bis[bi.bi_id].record_uids = sorted(set(bis[bi.bi_id].record_uids) | set(bi.record_uids))
        else:
            bis[bi.bi_id] = bi

    proc_command: dict[str, tuple[str, str]] = {}               # process key -> (creation uid, case-folded command text)
    for c in creations:
        pk = own[c.event_uid]
        if pk.anchored and c.command_line and pk.key not in proc_command:
            proc_command[pk.key] = (c.event_uid, command_text(c.command_line))

    def entail(pk: ProcessIdentity, artifact: Optional[str], kind: ArtifactKind) -> tuple[bool, Optional[str]]:
        if not pk.anchored or not artifact or pk.key not in proc_command:
            return False, None
        uid, text = proc_command[pk.key]
        hit = appears_literally(artifact, text, kind)
        return hit, uid if hit else None

    def root_for(pk: ProcessIdentity, entailed: bool, bi_id: str) -> str:
        return f"PI:{pk.key}" if entailed else f"BI:{bi_id}"

    # process starts
    for pk_key in sorted({own[c.event_uid].key for c in creations}):
        members = [c for c in creations if own[c.event_uid].key == pk_key]
        pk = own[members[0].event_uid]
        bid = _bi_id("process_start", [pk_key])
        add(BehaviourInstance(bi_id=bid, kind="process_start", process_key=pk_key, anchored=pk.anchored, key=[pk_key],
                              observable=pk_key, record_uids=sorted(c.event_uid for c in members),
                              root=f"PI:{pk_key}" if pk.anchored else f"BI:{bid}"))

    # network flows: (PI, dest IP, dest port); records <= 60 s apart merge (chained); unanchored records never merge
    nets = [e for e in recs if kinds[e.event_uid] == "network_connection" and e.dest_ip and e.dest_port is not None]
    groups: dict[tuple, list[NormalizedEvent]] = defaultdict(list)
    for n in nets:
        pk = res.process_identity[n.event_uid]
        gkey = (pk.key, n.dest_ip, n.dest_port) if pk.anchored else (pk.key, n.event_uid, None)
        groups[gkey].append(n)
    net_bi: dict[str, str] = {}
    for gkey in sorted(groups, key=lambda k: (str(k[0]), str(k[1]), str(k[2]))):
        seq = sorted(groups[gkey], key=ordering_key)
        segments: list[list[NormalizedEvent]] = []
        for n in seq:
            if segments and res.process_identity[n.event_uid].anchored and n.timestamp - segments[-1][-1].timestamp <= FLOW_MERGE_GAP:
                segments[-1].append(n)
            else:
                segments.append([n])
        for seg in segments:
            first = seg[0]
            pk = res.process_identity[first.event_uid]
            key = [pk.key, first.dest_ip, first.dest_port]
            bid = _bi_id("network_flow", key, first.event_uid)
            ent, ent_uid = entail(pk, first.dest_ip, "address")
            add(BehaviourInstance(bi_id=bid, kind="network_flow", process_key=pk.key, anchored=pk.anchored, key=key,
                                  observable=f"OBS:{first.dest_ip}", record_uids=[x.event_uid for x in seg], entailed=ent,
                                  entailing_record_uid=ent_uid, root=root_for(pk, ent, bid)))
            for x in seg:
                net_bi[x.event_uid] = bid

    # proxy records: attributed only when the matching connections belong to exactly one (anchored) process (F-6, IP-7)
    for px in (e for e in recs if kinds[e.event_uid] == "proxy_http"):
        cands = [n for n in nets if n.source_ip == px.source_ip and n.dest_ip == px.dest_ip and n.dest_port == px.dest_port
                 and abs(n.timestamp - px.timestamp) <= PROXY_MERGE_WINDOW]
        keys = sorted({res.process_identity[n.event_uid].key for n in cands})
        if not cands:
            res.unattributed_proxy[px.event_uid] = "no connection record on the same source IP, destination IP and port within 5 s"
        elif len(keys) > 1:
            res.unattributed_proxy[px.event_uid] = f"ambiguous: {len(keys)} candidate processes"
        elif not res.process_identity[cands[0].event_uid].anchored:
            res.unattributed_proxy[px.event_uid] = "the only candidate connection is unanchored"
        else:
            nearest = min(cands, key=lambda n: (abs(n.timestamp - px.timestamp), ordering_key(n)))
            res.proxy_attribution[px.event_uid] = keys[0]
            bis[net_bi[nearest.event_uid]].record_uids = sorted(set(bis[net_bi[nearest.event_uid]].record_uids) | {px.event_uid})
    for u, why in res.unattributed_proxy.items():
        res.flags.append(Flag(kind="proxy_unattributed", record_uids=[u], detail=why))

    # file writes (Sysmon 11; EDR file records are EDR-dependent), file hashes, registry sets, process access
    for e in recs:
        k = kinds[e.event_uid]
        pk = res.process_identity.get(e.event_uid)
        if k == "file_create" or (k == "edr_file" and file_existence(e) is not None):
            path = file_existence(e)
            if path is None:
                continue
            key = [pk.key, path.casefold()]
            bid = _bi_id("file_write", key, "" if pk.anchored else e.event_uid)
            ent, ent_uid = entail(pk, path, "path")
            add(BehaviourInstance(bi_id=bid, kind="file_write", process_key=pk.key, anchored=pk.anchored, key=key,
                                  observable=path.casefold(), record_uids=[e.event_uid], entailed=ent, entailing_record_uid=ent_uid,
                                  root=root_for(pk, ent, bid), edr_dependent=k == "edr_file"))
        if k in ("file_stream_hash", "file_executable", "edr_file"):
            ch = content_hash(e)
            if ch is None:
                continue
            key = [pk.key, ch.path, ch.sha256]
            bid = _bi_id("file_hash", key, "" if pk.anchored else e.event_uid)
            ent, ent_uid = entail(pk, ch.path, "path")
            add(BehaviourInstance(bi_id=bid, kind="file_hash", process_key=pk.key, anchored=pk.anchored, key=key,
                                  observable=ch.sha256, record_uids=[e.event_uid], entailed=ent, entailing_record_uid=ent_uid,
                                  root=root_for(pk, ent, bid), edr_dependent=ch.edr_dependent))
        elif k == "registry_set":
            rkey, rval = _md(e, F_REGISTRY_KEY), _md(e, F_REGISTRY_VALUE)
            if not rkey:
                continue
            key = [pk.key, str(rkey).casefold(), str(rval) if rval is not None else None]
            bid = _bi_id("registry_set", key, "" if pk.anchored else e.event_uid)
            ent, ent_uid = entail(pk, str(rkey), "key")
            add(BehaviourInstance(bi_id=bid, kind="registry_set", process_key=pk.key, anchored=pk.anchored, key=key,
                                  observable=str(rkey).casefold(), record_uids=[e.event_uid], entailed=ent,
                                  entailing_record_uid=ent_uid, root=root_for(pk, ent, bid)))
        elif k == "process_access":
            acc = credential_store_access(e)
            if acc is None:
                continue
            key = [pk.key, acc.target_image.casefold()]
            bid = _bi_id("process_access", key, "" if pk.anchored else e.event_uid)
            ent, ent_uid = entail(pk, base_name(acc.target_image), "image")   # IP-4
            add(BehaviourInstance(bi_id=bid, kind="process_access", process_key=pk.key, anchored=pk.anchored, key=key,
                                  observable=acc.target_image.casefold(), record_uids=[e.event_uid], entailed=ent,
                                  entailing_record_uid=ent_uid, root=root_for(pk, ent, bid)))

    # service / task creation (host, name); entailed only by exactly one naming process on the host (IP-3)
    for e in recs:
        k = kinds[e.event_uid]
        if k not in ("task_created", "service_installed"):
            continue
        name = _md(e, F_TASK_NAME if k == "task_created" else F_SERVICE_NAME)
        if not name:
            continue
        sort_ = "task" if k == "task_created" else "service"
        key = [sort_, _host(e), str(name).casefold()]
        bid = _bi_id("service_task", key)
        # the name as logged (a task path such as \Folder\X) and without its leading backslash (schtasks /tn Folder\X)
        forms = {f for f in (str(name).casefold(), str(name).lstrip("\\").casefold()) if f}
        # every naming creation record is a candidate, anchored or not (an unanchored namer cannot be excluded, cf. IP-7)
        namer_pis = {own[c.event_uid].key: own[c.event_uid] for c in creations
                     if _host(c) == _host(e) and c.timestamp <= e.timestamp and c.command_line
                     and any(appears_literally(f, command_text(c.command_line), "name") for f in forms)}
        namers = sorted(namer_pis)
        if len(namers) == 1 and namer_pis[namers[0]].anchored:
            pk_key = namers[0]
            ent_uid = proc_command.get(pk_key, (None, ""))[0]
            add(BehaviourInstance(bi_id=bid, kind="service_task", process_key=pk_key, key=key, observable=f"{sort_}:{key[1]}:{key[2]}",
                                  record_uids=[e.event_uid], entailed=True, entailing_record_uid=ent_uid, root=f"PI:{pk_key}"))
        else:
            if len(namers) > 1:
                res.flags.append(Flag(kind="service_task_entailment_ambiguous", record_uids=[e.event_uid],
                                      detail=f"{len(namers)} processes name it"))
            elif namers:
                res.flags.append(Flag(kind="service_task_namer_unanchored", record_uids=[e.event_uid],
                                      detail="the only naming process is unanchored"))
            add(BehaviourInstance(bi_id=bid, kind="service_task", key=key, observable=f"{sort_}:{key[1]}:{key[2]}",
                                  record_uids=[e.event_uid], entailed=False, root=f"BI:{bid}"))

    # authentication BIs: (target host, source IP, account) (IP-6)
    auth_groups: dict[tuple, list[NormalizedEvent]] = defaultdict(list)
    for e in recs:
        if kinds[e.event_uid] == "auth":
            if e.source_ip and e.username:
                auth_groups[(_host(e), e.source_ip, e.username.casefold())].append(e)
            else:
                auth_groups[("incomplete", e.event_uid, "")].append(e)
    for gk in sorted(auth_groups):
        key = list(gk)
        bid = _bi_id("authentication", key)
        add(BehaviourInstance(bi_id=bid, kind="authentication", key=key, observable="AUTH:" + "|".join(key),
                              record_uids=sorted(x.event_uid for x in auth_groups[gk]), root=f"BI:{bid}"))

    res.behaviour_instances = sorted(bis.values(), key=lambda b: (b.kind, b.bi_id))
    for b in res.behaviour_instances:
        for u in b.record_uids:
            res.record_bi.setdefault(u, []).append(b.bi_id)
    for u in res.record_bi:
        res.record_bi[u].sort()
    return res


# ============================================================================================ (4) source-record semantics
class ContentHash(BaseModel):
    path: str
    sha256: str
    process_guid: str
    time: str
    source: Literal["sysmon15", "sysmon29", "edr"]
    edr_dependent: bool = False


def _edr_complete(e: NormalizedEvent) -> bool:
    return e.category == "edr_file" and all(_md(e, k) is not None for k in EDR_REQUIRED) and _parse_time(e.metadata["event_time"]) is not None


def file_existence(e: NormalizedEvent) -> Optional[str]:
    """Sysmon 11 FileCreate (file created or overwritten) or a complete EDR file record (EDR-dependent). Returns the path."""
    if record_kind(e) == "file_create":
        p = _md(e, F_TARGET_FILENAME)
        return str(p) if p else None
    if record_kind(e) == "edr_file" and _edr_complete(e):
        return str(e.metadata["target_path"])
    return None


def file_size(e: NormalizedEvent) -> Optional[int]:
    """Only an EDR file record with a documented size field (EDR-dependent). Never Sysmon 11; never a proxy's bytes_received."""
    if record_kind(e) != "edr_file" or not _edr_complete(e):
        return None
    try:
        v = int(e.metadata.get("file_size"))
    except (TypeError, ValueError):
        return None
    return v if v >= 0 else None


def content_hash(e: NormalizedEvent) -> Optional[ContentHash]:
    """Admissible content-hash records: Sysmon 15 (hash of the unnamed stream, logged when a named stream is created) with an
    explicit SHA256 entry; Sysmon 29 (new PE files only - never for a script/text path) with an explicit SHA256 entry; a complete
    EDR file record with hash_algorithm SHA256 (EDR-dependent). Sysmon 11 never carries a hash."""
    k = record_kind(e)
    if k in ("file_stream_hash", "file_executable"):
        path = str(_md(e, F_TARGET_FILENAME) or "")
        h = parse_sysmon_sha256(_md(e, F_STREAM_HASH if k == "file_stream_hash" else F_PE_HASHES))
        guid = _md(e, F_PROCESS_GUID)
        if k == "file_executable" and path.casefold().endswith(SCRIPT_EXT):
            return None
        if not (path and h and guid):
            return None
        return ContentHash(path=path.casefold(), sha256=h, process_guid=str(guid).lower(), time=_utc_iso(e.timestamp),
                           source="sysmon15" if k == "file_stream_hash" else "sysmon29")
    if k == "edr_file" and _edr_complete(e):
        if str(e.metadata["hash_algorithm"]).upper() != "SHA256" or not HEX64.match(str(e.metadata["hash"])):
            return None
        return ContentHash(path=str(e.metadata["target_path"]).casefold(), sha256=str(e.metadata["hash"]).lower(),
                           process_guid=str(e.metadata["process_guid"]).lower(),
                           time=_utc_iso(_parse_time(e.metadata["event_time"])), source="edr", edr_dependent=True)
    return None


def download_origin(e: NormalizedEvent) -> Optional[str]:
    """A proxy/HTTP record's URL. A command-line URL is only the REQUESTED origin and is never returned here."""
    if record_kind(e) == "proxy_http":
        u = _md(e, "url")
        return str(u) if u else None
    return None


def transfer_confirmations(process_key: str, res: ProvenanceResult) -> list[str]:
    """Proxy/HTTP records with status 2xx and bytes_received > 0 that are UNAMBIGUOUSLY attributed to the process. Nothing else
    confirms a transfer: no hash, file-create or EDR record, no bare connection, no unattributed proxy record."""
    out = []
    for u, pk in sorted(res.proxy_attribution.items()):
        if pk != process_key:
            continue
        md = res.records[u].metadata
        try:
            ok = 200 <= int(md.get("status")) < 300 and int(md.get("bytes_received")) > 0
        except (TypeError, ValueError):
            ok = False
        if ok:
            out.append(u)
    return out


def process_attribution(uid: str, res: ProvenanceResult) -> Optional[str]:
    """The canonical process key of a record: ProcessGuid / EDR process identifier / fallback identity; a proxy record only when
    attributed to exactly one process. None for unanchored or unattributed records (process name or PID alone never attribute)."""
    if uid in res.proxy_attribution:
        return res.proxy_attribution[uid]
    pk = res.process_identity.get(uid)
    return pk.key if pk is not None and pk.anchored else None


class SignatureFact(BaseModel):
    admissible: Literal[False] = False
    reason: str = "no admissible code-signature source is verified in this experiment (blocker B-3)"


def code_signature(e: NormalizedEvent) -> SignatureFact:
    """Always fails closed: no admissible source exists (B-3); signature fields on a Sysmon 1 record are never read."""
    return SignatureFact()


class AccessRequest(BaseModel):
    """Sysmon 10: a process OPENED another process; GrantedAccess is the REQUESTED access, never proof that memory was read."""
    target_image: str
    granted_access: Optional[str] = None
    semantics: Literal["access_requested"] = "access_requested"
    memory_read_established: Literal[False] = False


def credential_store_access(e: NormalizedEvent) -> Optional[AccessRequest]:
    if record_kind(e) != "process_access":
        return None
    t = _md(e, F_TARGET_IMAGE)
    if not t:
        return None
    ga = _md(e, F_GRANTED_ACCESS)
    return AccessRequest(target_image=str(t), granted_access=str(ga) if ga is not None else None)


def validated_lsass_dump(e: NormalizedEvent, s1_process_key: str, s1_time: datetime) -> bool:
    """Structural validation of an LSASS dump (EDR-dependent, F-4/B-2): a complete EDR file record attributed to the S1 process,
    file_size > 0, file_type 'windows_minidump' from the content signature ('MDMP' header), SHA-256 hash, at or after the S1
    access or command. A '.dmp' name, a Sysmon 11 record or a size without a content-signature check never qualifies."""
    if record_kind(e) != "edr_file" or not _edr_complete(e):
        return False
    md = e.metadata
    t = _parse_time(md["event_time"])
    try:
        size_ok = int(md.get("file_size")) > 0
    except (TypeError, ValueError):
        return False
    guid_key = f"guid|{_host(e)}|{str(md['process_guid']).lower()}"
    return (guid_key == s1_process_key and size_ok and md.get("file_type") == "windows_minidump"
            and md.get("file_type_basis") == "content_signature_MDMP" and str(md["hash_algorithm"]).upper() == "SHA256"
            and bool(HEX64.match(str(md["hash"]))) and t is not None and t >= s1_time)


def credential_extraction_evidence(*_args, **_kwargs) -> None:
    """Independent evidence of successful credential extraction: no admissible source is defined (F-1); this route is closed.
    Sysmon 10 records (F-2) and follow-on activity linked only by host or account (F-3) never qualify."""
    return None


class TieResult(BaseModel):
    tied: bool
    reason: str
    process_key: Optional[str] = None
    transfer_record_uids: list[str] = Field(default_factory=list)
    edr_dependent: bool = False


def content_hash_tie(hash_uid: str, res: ProvenanceResult) -> TieResult:
    """Non-circular tie of a content hash to the transferred content. All must hold: the hash record is admissible; it is
    attributed to exactly one process-creation record on the same host; that process's plain/decoded command contains a download
    indicator AND names the hashed path; transfer is confirmed by a DIFFERENT record (an attributed proxy record); the hash record is
    not earlier than that confirmation. The hash record never confirms transfer."""
    e = res.records.get(hash_uid)
    if e is None:
        return TieResult(tied=False, reason="record not kept (malformed, duplicate or absent)")
    ch = content_hash(e)
    if ch is None:
        return TieResult(tied=False, reason="inadmissible content-hash record (event semantics, fields or algorithm)")
    procs = [r for u, r in res.records.items() if record_kind(r) in ("process_creation_sysmon",)
             and str(_md(r, F_PROCESS_GUID) or "").lower() == ch.process_guid and _host(r) == _host(e)]
    if len(procs) != 1:
        return TieResult(tied=False, reason="no unique supported process attribution", edr_dependent=ch.edr_dependent)
    proc = procs[0]
    pk = res.process_identity[proc.event_uid].key
    f = command_features(proc.command_line)
    if not f.download_cradle:
        return TieResult(tied=False, reason="attributed process has no download command", process_key=pk, edr_dependent=ch.edr_dependent)
    if not appears_literally(ch.path, command_text(proc.command_line), "path"):
        return TieResult(tied=False, reason="hashed path is not the path named by the downloading command", process_key=pk,
                         edr_dependent=ch.edr_dependent)
    transfers = [u for u in transfer_confirmations(pk, res) if u != hash_uid]
    if not transfers:
        return TieResult(tied=False, reason="no independent transfer confirmation", process_key=pk, edr_dependent=ch.edr_dependent)
    if _parse_time(ch.time) < max(res.records[u].timestamp for u in transfers):
        return TieResult(tied=False, reason="hash record precedes the transfer confirmation", process_key=pk,
                         transfer_record_uids=transfers, edr_dependent=ch.edr_dependent)
    return TieResult(tied=True, reason="tied", process_key=pk, transfer_record_uids=transfers, edr_dependent=ch.edr_dependent)


# ============================================================================================ (5) evidence attributes
class EvidenceAttributes(BaseModel):
    """§5.1(5). Local evidence: computed from named records of this scenario (and, where entailed, from a specific command).
    External evidence (TI) is constructed by CTX; it has no behaviour root of its own and attaches to its observable."""
    evidence_provenance: Literal["local", "external"]
    source_record_uids: list[str]
    derived_from_command_record_uid: Optional[str] = None
    observable: str
    behaviour_root: Optional[str]


def evidence_attributes(bi: BehaviourInstance) -> EvidenceAttributes:
    return EvidenceAttributes(evidence_provenance="local", source_record_uids=list(bi.record_uids),
                              derived_from_command_record_uid=bi.entailing_record_uid if bi.entailed else None,
                              observable=bi.observable, behaviour_root=bi.root)
