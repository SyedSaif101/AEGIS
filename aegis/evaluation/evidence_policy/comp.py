"""COMP-1.5 - activity states and the compromise level.

Implements the FROZEN specification `docs/experiment_design_qwen_roles.md` §5.8 (active revision 4.7, frozen with owner approval of
2026-12-17: the section adds the normative *Session evidence* rules OD-1 / OD-2 to the revision-4.5/4.6 text; section SHA-256 in
`FROZEN_SPEC_SHA256`), on top of the signed-off PROV-1.4 (`ProvenanceResult`), CTX-1.5
(`ContextResult`) and AGG-2.4 (`AggResult`) outputs. Those are authoritative inputs: COMP never recomputes provenance, context
applicability, explanation, independence, M or the verdict, never changes the verdict and never mutates its inputs. Deterministic
Python only; no LLM.

What COMP decides: the activity states of every download (§5.8 state table), download linkage, the compromise level of every M path
of `AggResult.m.paths` (G-8) and the highest level over all paths (precedence). Compromise by verdict: V3 -> none_observed; V2 and
V4 -> undetermined; V1 -> the §5.8 path table. COMP never decides triage.

Boundary obligations consumed (docs/policy_implementation_notes.md §9): G-1 "an indicator on PI-D's root" means PI-D's root is in
the item's AUTHORITATIVE roots (`roots`; a red flag's single root), never only the display `root`; G-2 `m.v2_rejected_candidate` is
never read; G-3 every AGG visibility-limitation kind is accepted (COMP reads none of them as evidence); G-4 `s1_allow_list =
"unavailable"` is reported as not verified, never as a verified allow-list check; G-5 only `m.paths` is read, so an `unresolved`
pair is neither corroboration nor a consequence; G-8 a level per path of `m.paths`, the highest wins; `m.constituents` is never
treated as complete and independence is never re-evaluated.

Interpretations where §5.8 is silent (docs/policy_implementation_notes.md §11). Tags: [FC] fails closed (the doubtful case can only
lower or withhold a level or a state); [OPEN] needs an owner decision (the implemented default is fail-closed or literal);
[LIM] a documented limitation.
  CP-1  [FC] Download D: a process start whose plain or decoded command (longest decodable prefix, §5.11) carries a download
        indicator - AGG's own detector (`agg.RX_DOWNLOAD`, the RF1 / P2 feature), never redefined. One D per process (PI-D); its
        root is PI-D's process-start root.
  CP-2  [FC][LIM] D's destinations are the IPv4 literals among the URL hosts of its command (`agg.RX_URL_HOST`, canonical IPv4).
        A host name is never resolved (no DNS): it is reported, and no network BI can match it.
  CP-3  [FC] download attempted: (i) a network BI of PI-D to one of D's destinations whose first record lies 0-60 s after PI-D's
        start (P2's window), or (ii) a proxy record attributed by PROV (F-6) to PI-D whose URL is an exact absolute URL named in
        the command (AGG's whole-token URL match, raw or decoded text).
  CP-4  [FC] transfer confirmed: PROV's `transfer_confirmations(PI-D)` (attributed, 2xx, bytes > 0) restricted to records whose
        URL the command names (CP-3 (ii) match). Nothing else confirms a transfer.
  CP-5  [FC] file created: a Sysmon 11 file-write BI of PI-D whose path PROV entails from PI-D's command. An EDR file record is not
        counted for this state (§5.8 names Sysmon 11). These paths are D's content paths.
  CP-6  content hash recorded: an admissible content-hash BI of PI-D (PROV). Whether it is tied to the transferred content is
        PROV's non-circular tie (`content_hash_tie`), reported separately; only a tied hash is "D's tied content hash".
  CP-7  [FC] execution instructed: an execute indicator (`agg.RX_EXECUTE`) referring to the downloaded content - an in-memory
        invocation of a downloaded string (iex / Invoke-Expression with DownloadString / DownloadData), or a content path (CP-5)
        named after an execute indicator. Instruction never counts as observation.
  CP-8  [FC][LIM] execution observed: a process start other than PI-D (R-5), on D's host, starting at or after D's Sysmon 11 record
        of the content path, whose image is that path or whose SCRIPT ARGUMENT is that path (an interpreter's -File / /c / /k
        argument, its first non-option argument, or the first call target of its -Command / fully decoded -EncodedCommand text),
        provided no other process wrote that path between D's write and the start. 4104 records are not read (B-4) and no EDR
        execution record has documented fields (B-2): such executions, and in-memory execution, are not observable here.
  CP-9  [FC] harmful execution confirmed: execution observed and a subsequent (records at or after the execution start),
        unexplained S, M-establishing pattern or corroborated U attributable to the executed content - an item on the executing
        process or a CI-8 descendant. "Corroborated U" = a U-tier constituent of an independent pair path in `m.paths`. When a
        path's level is evaluated, the path's own constituents are never its harmful follow-on.
  CP-10 Download linkage per path (§5.8, G-1): a constituent is (a) a local indicator whose roots contain PI-D's root, or an
        uncovered red flag rooted at PI-D's root; or (b) a TI unit (S2 / TI-U) with an observable OBS:<ip> where ip is a D
        destination matched on a network BI of PI-D, or with D's tied content hash matched on that hash record.
  CP-11 [FC] An S1 path is assessed by the S1 rows only (F-3), also when the S1 sits on PI-D's root.
  CP-12 [FC] Transitions: a download-linked path receives a level only with attempt evidence (download attempted or transfer
        confirmed); without it the path gives no level, whatever else is observed.
  CP-13 [FC][LIM] Logon sessions (P1S confirmed; owner decision OD-2, 2026-12-17). Authorised session fields (frozen builder
        native-field register, AS-5) - nothing else is read: Security 4624 `TargetLogonId` = the logon session the logon CREATED;
        Security 4688 `SubjectLogonId` = the CREATOR subject's logon session (Microsoft's 4688 semantics), NOT universally the
        new (target) process's own session. The target process's session needs the event version and the 4688 Target Subject
        fields (`TargetLogonId`): neither is registered (the Phase 1 parser does not even extract the System `Version`), so it is
        never established. Session identity is exact: a hex LUID (`0x...`; the null LUID 0x0 has its own status `no_session`
        and never yields an identity), the same host, 4624
        `TargetLogonId` (never its `SubjectLogonId`); a malformed id, conflicting 4688 ids of one process, or a logon id created
        by more than one 4624 on that host give no identity. Sysmon 1 `LogonId` is not read (B-1) and a session is never
        inferred from user, host, time, process tree or PID. "An indicator on a process of that logon session" needs that
        process's OWN (target) session: a creator-session match is reported (`CompResult.session_links`, linkage
        "creator_session") and never confirms. Hence P1S confirmed is not reachable from the authorised evidence (fail closed);
        revision 4.7 §5.8 *Session evidence* 2 states this rule and row 3b / T:3b expect probable (FD-2 resolved).
  CP-14 [FC][LIM] S1 confirmed (owner decision OD-1, 2026-12-17): a validated dump (basis c, EDR-dependent) plus a successful
        authentication R after the dump by an account X that HAD A LOGON SESSION ON THE DUMP HOST AT DUMP TIME, from another
        source, where R is a record of an unexplained authentication pattern or an unexplained contributing indicator sits on a
        process whose own (target) session is R's (CP-13). A 4624 at or before the dump establishes the session's CREATION only;
        neither the absence of a logoff record nor a logon-id match with process-creation evidence establishes that it was still
        open at dump time, and no termination or liveness evidence is registered (4634 / 4647 are not part of the input
        contract). Session liveness at dump time is therefore UNKNOWN - never established as open, and never represented as
        closed or ended (`session_live_at` returns "unknown"): S1 with a validated dump stays probable. Revision 4.7 §5.8
        *Session evidence* 1 states this rule and row 1d / T:1d expect probable (FD-1 resolved).
  CP-15 P3 + corroboration: probable; confirmed with a harmful follow-on (CP-9 rule) in the child tree (the P3 process and its
        CI-8 descendants).
  CP-16 [FC] Any other pair (U / SP / RF) without a download-linked or P3 route gives no level; an S2 that is not download-linked
        gives no level (R-6).
  CP-17 [FC] V1 with no path giving a level -> undetermined (§5.8 precedence: undetermined only when no path gives a level).
"""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field

from aegis.evaluation.evidence_policy.agg import (INTERPRETERS, P2_FLOW_WINDOW, PAIR_RULES, RX_DOWNLOAD, RX_EXECUTE, RX_URL_HOST,
                                                   AggResult, Indicator, MPath, RedFlag, _canon_ipv4, _is_success, _processes,
                                                   _url_in_text, item_roots)
from aegis.evaluation.evidence_policy.ctx import ContextResult, descendants, executed_content
from aegis.evaluation.evidence_policy.prov import (BehaviourInstance, ProvenanceResult, appears_literally, content_hash_tie,
                                                    credential_extraction_evidence, longest_decodable_prefix, ordering_key,
                                                    record_kind, transfer_confirmations)
from aegis.security.process_analysis import _ENC
from aegis.security.schemas import NormalizedEvent

POLICY_ID = "COMP-1.5"
FROZEN_SPEC_SHA256 = "1966b767a5c5ce555837d48445ca148257c368f8711f3089c7edb54f1db9bfdb"     # revision 4.7 §5.8

# CP-13: the ONLY session fields read (frozen builder native-field register; Microsoft-documented, AS-5). 4688 `TargetLogonId`,
# its Target Subject fields and the event `Version` are NOT registered and are never read; Sysmon `LogonId` is unverified (B-1).
F_TARGET_LOGON_ID = "TargetLogonId"             # Security 4624 only: the logon session the logon created
F_SUBJECT_LOGON_ID = "SubjectLogonId"           # Security 4688 only: the creator subject's logon session (not the target's)
REGISTERED_SESSION_FIELDS = {4624: (F_TARGET_LOGON_ID,), 4688: (F_SUBJECT_LOGON_ID,)}
RX_LOGON_ID = re.compile(r"0x[0-9a-f]{1,16}")
TARGET_SESSION_UNESTABLISHED = ("the target process's own logon session needs the 4688 event version and Target Subject fields "
                                "(TargetLogonId), which are not in the authorised field register (Version is not even extracted "
                                "by the Phase 1 parser): not established (OD-2)")

Compromise = Literal["none_observed", "undetermined", "attempted", "probable", "confirmed"]
# CP-14 / OD-1: what the authorised evidence says about whether a created session was still open at a time. "unknown" is NOT
# "ended": the registered contract has no termination or liveness evidence, so liveness is never established either way.
SessionLiveness = Literal["live", "ended", "unknown"]
# CP-13: the status of one logon-id value. "no_session" = the null LUID 0x0 (a well-formed value that names no session).
LogonIdStatus = Literal["established", "no_session", "missing", "malformed"]
Level = Literal["attempted", "probable", "confirmed"]
LEVEL_RANK = {"attempted": 1, "probable": 2, "confirmed": 3}
STATES = ("download_requested", "download_attempted", "transfer_confirmed", "file_created", "content_hash_recorded",
          "execution_instructed", "execution_observed", "harmful_execution_confirmed")
RX_INMEMORY_EXEC = re.compile(r"\biex\b|invoke-expression")
RX_INMEMORY_DL = re.compile(r"downloadstring|downloaddata")
RX_TOKEN = re.compile(r'"[^"]*"|\'[^\']*\'|\S+')
SCRIPT_SWITCHES = frozenset({"-file", "-f", "/c", "/k"})
COMMAND_SWITCHES = frozenset({"-command", "-c"})
CONTRIBUTING_TIERS = ("S", "M_pattern", "SP", "U")


# ============================================================================================ output models
class StateFact(BaseModel):
    established: bool
    record_uids: list[str] = Field(default_factory=list)
    reason: str = ""
    edr_dependent: bool = False


class ContentHashFact(BaseModel):
    record_uid: str
    sha256: str
    path: str
    tied: bool
    tie_reason: str
    edr_dependent: bool = False


class ExecutionObservation(BaseModel):
    process_key: str
    record_uids: list[str]
    content_path: str
    basis: Literal["image", "script_argument"]
    start: datetime


class DownloadActivity(BaseModel):
    """One download D (§5.8): a *download requested* activity of process PI-D, with its own activity states (F-7: none implies
    another; none establishes M or a compromise level by itself)."""
    process_key: str
    root: str
    host: str
    start: datetime
    command_record_uids: list[str]
    destinations: list[str] = Field(default_factory=list)           # canonical IPv4 URL hosts (CP-2)
    unresolved_hosts: list[str] = Field(default_factory=list)       # URL host names, never resolved (CP-2)
    content_paths: list[str] = Field(default_factory=list)          # Sysmon 11 paths named by the command (CP-5)
    content_hashes: list[ContentHashFact] = Field(default_factory=list)
    executions: list[ExecutionObservation] = Field(default_factory=list)
    harmful_indicators: list[str] = Field(default_factory=list)     # CP-9 (no path exclusion)
    states: dict[str, StateFact] = Field(default_factory=dict)       # keys = STATES, in order
    notes: list[str] = Field(default_factory=list)

    def state(self, name: str) -> bool:
        return self.states[name].established

    @property
    def attempt_evidence(self) -> bool:
        return self.state("download_attempted") or self.state("transfer_confirmed")

    @property
    def tied_hashes(self) -> list[ContentHashFact]:
        return [h for h in self.content_hashes if h.tied]


class RouteAssessment(BaseModel):
    route: Literal["S1_command_only", "S1_access_only", "S1_validated_dump", "S2_not_download_linked", "download_linked", "P1",
                   "P1-spray", "P1S", "P4", "P3_corroboration", "other_combination"]
    level: Optional[Level]
    reason: str
    download_process_key: Optional[str] = None
    evidence: list[str] = Field(default_factory=list)


class PathAssessment(BaseModel):
    path_id: str
    rule: str
    evaluation_pass: str
    constituents: list[str]
    constituent_kinds: list[str]
    linked_downloads: list[str] = Field(default_factory=list)       # PI-D keys this path is download-linked to (CP-10)
    routes: list[RouteAssessment] = Field(default_factory=list)
    level: Optional[Level] = None                                   # highest route level; None = this path gives no level
    edr_dependent: bool = False


class CompLimitation(BaseModel):
    kind: Literal["edr_dependent", "execution_not_observable", "content_path_unknown", "execution_not_attributable",
                  "destination_hostname_unresolved", "command_not_fully_decodable", "logon_session_unattributed",
                  "target_process_session_unestablished", "logon_id_unusable", "session_liveness_unestablished",
                  "s1_allow_list_unavailable"]
    record_uids: list[str] = Field(default_factory=list)
    detail: str = ""


class ProcessSession(BaseModel):
    """CP-13: what the authorised Security 4688 evidence says about a process's logon sessions. The creator subject's session and
    the target process's own session are distinct facts; neither says anything about session liveness."""
    process_key: str
    host: str
    record_uids: list[str] = Field(default_factory=list)              # the process's Security 4688 creation records
    creator_logon_id: Optional[str] = None                            # 4688 SubjectLogonId (the creator subject's session)
    creator_status: Literal["established", "no_4688_record", "no_session", "missing", "malformed", "conflicting"]
    target_logon_id: Optional[str] = None                             # the process's own session
    target_status: Literal["established", "not_established"] = "not_established"
    target_reason: str = TARGET_SESSION_UNESTABLISHED


class SessionLink(BaseModel):
    """An exact logon-id identity match (same host, 4624 TargetLogonId) between the session a 4624 CREATED and a process's
    session. linkage "creator_session": the 4688 creator subject's session only - NOT the process's own session; linkage
    "target_process_session": the process's own session. Neither establishes that the session was still open at any later time."""
    linkage: Literal["creator_session", "target_process_session"]
    host: str
    logon_id: str
    logon_record_uid: str                                             # the Security 4624 that created the session
    process_key: str
    process_record_uids: list[str]                                    # the process's Security 4688 records
    indicator_ids: list[str]
    confirms: bool                                                    # only a target_process_session link can confirm P1S


class CompResult(BaseModel):
    policy: str = POLICY_ID
    verdict: str                                                    # AGG's verdict, copied unchanged
    verdict_rule: str
    compromise: Compromise
    compromise_rule: str
    deciding_paths: list[str] = Field(default_factory=list)
    paths: list[PathAssessment] = Field(default_factory=list)
    downloads: list[DownloadActivity] = Field(default_factory=list)
    limitations: list[CompLimitation] = Field(default_factory=list)
    session_links: list[SessionLink] = Field(default_factory=list)   # CP-13 identity matches (diagnostic + P1S evidence)
    edr_dependent: bool = False

    def download(self, process_key: str) -> DownloadActivity:
        return next(d for d in self.downloads if d.process_key == process_key)

    def path(self, path_id: str) -> PathAssessment:
        return next(p for p in self.paths if p.path_id == path_id)


# ============================================================================================ helpers
def _host(e: NormalizedEvent) -> str:
    return (e.hostname or "").casefold()


def logon_id(v) -> tuple[Optional[str], LogonIdStatus]:
    """CP-13: (canonical logon id, status). Only a hexadecimal LUID string '0x...' (1-16 digits) is a logon id. The null LUID
    (0x0, 0x00...) is well-formed but identifies no session: status "no_session", never an identity or a link. Anything else is
    malformed (never repaired or guessed)."""
    if v is None or (isinstance(v, str) and not v.strip()):
        return None, "missing"
    s = v.strip().casefold() if isinstance(v, str) else ""
    if not RX_LOGON_ID.fullmatch(s):
        return None, "malformed"
    if int(s, 16) == 0:
        return None, "no_session"
    return hex(int(s, 16)), "established"


def _strip(tok: str) -> str:
    return tok[1:-1] if len(tok) >= 2 and tok[0] == tok[-1] and tok[0] in "\"'" else tok


def _sysmon11(res: ProvenanceResult, b: BehaviourInstance) -> list[str]:
    """The Sysmon 11 records of a file-write BI (an EDR file record of the same path merges into the same BI, CP-5)."""
    return sorted(u for u in b.record_uids if record_kind(res.records[u]) == "file_create")


def _call_target(text: str) -> Optional[str]:
    """The first call target of a command text: its first token, or the token after a leading '&' / '.' call operator."""
    toks = [m.group(0) for m in RX_TOKEN.finditer(text)]
    if not toks:
        return None
    return _strip(toks[1] if toks[0] in ("&", ".") and len(toks) > 1 else toks[0])


def script_arguments(cmd: Optional[str]) -> list[str]:
    """CP-8: the candidate SCRIPT ARGUMENTS of an interpreter command: the argument of -File / -f / /c / /k, the first argument
    after the image when it is not an option, and the first call target (after an optional '&' or '.') of a -Command / -c text or
    of the FULLY decoded -EncodedCommand text. Quotes are removed; nothing else is normalised (fail closed)."""
    if not cmd:
        return []
    rest = [m.group(0) for m in RX_TOKEN.finditer(cmd)][1:]
    out: list[Optional[str]] = []
    for i, tk in enumerate(rest[:-1]):
        if tk.casefold() in SCRIPT_SWITCHES:
            out.append(_strip(rest[i + 1]))
        elif tk.casefold() in COMMAND_SWITCHES:
            out.append(_call_target(_strip(rest[i + 1]) if rest[i + 1][:1] in "\"'" else " ".join(rest[i + 1:])))
    if rest and not rest[0].startswith(("-", "/")):
        out.append(_strip(rest[0]))
    full = executed_content(cmd) if _ENC.search(cmd) else None
    if full:
        out.append(_call_target(full))
    return [x for x in out if x]


class _View:
    """Read-only view of the upstream results (never mutated)."""

    def __init__(self, res: ProvenanceResult, ctx: ContextResult, agg: AggResult):
        self.res, self.ctx, self.agg = res, ctx, agg
        self.procs = _processes(res)
        self.bis: dict[str, BehaviourInstance] = {b.bi_id: b for b in res.behaviour_instances}
        self.ind: dict[str, Indicator] = {i.indicator_id: i for i in agg.indicators}
        self.rf: dict[str, RedFlag] = {r.rf_id: r for r in agg.red_flags}
        self._desc: dict[str, list[str]] = {}
        self.corroborated_u = sorted({cid for p in agg.m.paths if p.rule in PAIR_RULES and p.independence is not None
                                      and p.independence.status == "independent"
                                      for cid in p.constituents if cid in self.ind and self.ind[cid].tier == "U"})

    def desc(self, pk: str) -> list[str]:
        if pk not in self._desc:
            self._desc[pk] = descendants(pk, self.res)
        return self._desc[pk]

    def item(self, cid: str):
        return self.ind.get(cid) or self.rf[cid]

    def process_keys(self, i: Indicator) -> set[str]:
        """Processes an indicator is ABOUT: its own process keys and those of its BIs (external units have only BIs)."""
        return set(i.process_keys) | {self.bis[b].process_key for b in i.bi_ids if b in self.bis and self.bis[b].process_key}

    def first_time(self, i: Indicator) -> Optional[datetime]:
        ts = [self.res.records[u].timestamp for u in i.record_uids if u in self.res.records]
        return min(ts) if ts else None

    def image_paths(self, pk: str) -> set[str]:
        return {r.process_name.casefold() for r in self.res.creation_records(pk) if r.process_name}

    def process_session(self, pk: str) -> ProcessSession:
        """CP-13 / OD-2: the creator session from the process's Security 4688 SubjectLogonId(s) only; the target process's own
        session is never established from the authorised fields. Two different ids, or an id beside a null LUID, conflict."""
        recs = [r for r in self.res.creation_records(pk) if record_kind(r) == "process_creation_4688"]
        found = [logon_id(r.metadata.get(F_SUBJECT_LOGON_ID)) for r in recs]
        ids = {lid for lid, _st in found if lid}
        sts = {st for _l, st in found}
        status = ("no_4688_record" if not recs else
                  "conflicting" if len(ids) > 1 or (ids and "no_session" in sts) else
                  "malformed" if "malformed" in sts else "established" if ids else
                  "no_session" if "no_session" in sts else "missing")
        return ProcessSession(process_key=pk, host=self.procs[pk].host, record_uids=sorted(r.event_uid for r in recs),
                              creator_logon_id=next(iter(ids)) if status == "established" else None, creator_status=status)

    def logon_creations(self, host: str, lid: str) -> list[NormalizedEvent]:
        """The Security 4624 successes on `host` whose TargetLogonId is `lid` (exact; never the 4624 SubjectLogonId)."""
        return [r for r in self.res.records.values() if r.event_id == 4624 and _is_success(r) and _host(r) == host
                and logon_id(r.metadata.get(F_TARGET_LOGON_ID))[0] == lid]

    def logon_session(self, r: NormalizedEvent, lims: list[CompLimitation]) -> Optional[str]:
        """CP-13: the logon id a success's 4624 created, or None (missing / malformed / the null LUID (no_session) / created by
        more than one 4624 on that host - an ambiguous identity is no identity). Each failure is reported."""
        lid, st = logon_id(r.metadata.get(F_TARGET_LOGON_ID)) if r.event_id == 4624 else (None, "missing")
        if lid is None:
            what = ("the null LUID 0x0 (no_session) as its Security 4624 TargetLogonId: it names no logon session"
                    if st == "no_session" else f"a {st} Security 4624 TargetLogonId: its logon session is unknown")
            lims.append(CompLimitation(kind="logon_id_unusable", record_uids=[r.event_uid], detail=f"the success carries {what}"))
            return None
        dup = self.logon_creations(_host(r), lid)
        if len(dup) > 1:
            lims.append(CompLimitation(kind="logon_id_unusable", record_uids=sorted(x.event_uid for x in dup),
                                       detail=f"logon id {lid} is created by {len(dup)} Security 4624 records on {_host(r)}: the "
                                              "session identity is ambiguous and is not used"))
            return None
        return lid

    def live(self, i: Indicator) -> bool:
        """Unexplained and of a contributing tier (an unverified TI match is non-contributing)."""
        return not i.explained and i.tier in CONTRIBUTING_TIERS


# ============================================================================================ activity states
def _downloads(v: _View, lims: list[CompLimitation]) -> list[DownloadActivity]:
    res = v.res
    out: list[DownloadActivity] = []
    for pk, p in sorted(v.procs.items()):
        if not p.command or not RX_DOWNLOAD.search(p.text):
            continue
        start_bi = v.bis[p.start_bi]
        raw = p.command
        dec = longest_decodable_prefix(raw) or ""
        texts = [raw] + ([dec] if dec else [])
        hosts = sorted(set(RX_URL_HOST.findall((raw + " " + dec).casefold())))
        dests = sorted({_canon_ipv4(h) for h in hosts} - {None})
        unresolved = sorted(h for h in hosts if _canon_ipv4(h) is None)
        d = DownloadActivity(process_key=pk, root=start_bi.root, host=p.host, start=p.start, command_record_uids=p.command_uids,
                             destinations=dests, unresolved_hosts=unresolved)
        st: dict[str, StateFact] = {}
        st["download_requested"] = StateFact(established=True, record_uids=list(p.command_uids),
                                             reason="download indicator in the plain/decoded command (CP-1)")
        if _ENC.search(raw) and executed_content(raw) is None:
            d.notes.append("command not fully decodable: states use the longest decodable prefix (§5.11)")
            lims.append(CompLimitation(kind="command_not_fully_decodable", record_uids=list(p.command_uids),
                                       detail=f"download {pk}: URL and path features from the longest decodable prefix only"))
        if unresolved:
            lims.append(CompLimitation(kind="destination_hostname_unresolved", record_uids=list(p.command_uids),
                                       detail=f"download {pk}: URL host name(s) {unresolved} are never resolved (no DNS, CP-2)"))

        def named(url) -> bool:
            return any(_url_in_text(url, t_) for t_ in texts)

        # download attempted (CP-3)
        flows = [b for b in res.behaviour_instances if b.kind == "network_flow" and b.process_key == pk
                 and _canon_ipv4(b.key[1]) in dests
                 and 0 <= (min(res.records[u].timestamp for u in b.record_uids) - p.start).total_seconds()
                 <= P2_FLOW_WINDOW.total_seconds()]
        proxies = sorted(u for u, k in res.proxy_attribution.items() if k == pk and named(res.records[u].metadata.get("url")))
        att_uids = sorted({u for b in flows for u in b.record_uids if record_kind(res.records[u]) == "network_connection"} | set(proxies))
        st["download_attempted"] = StateFact(
            established=bool(att_uids), record_uids=att_uids,
            reason=("network BI of PI-D to a URL host within 60 s and/or an attributed proxy request for the named URL" if att_uids
                    else "no network BI of PI-D to a URL host within 60 s and no attributed proxy request for the named URL"))
        # transfer confirmed (CP-4)
        tc = sorted(u for u in transfer_confirmations(pk, res) if named(res.records[u].metadata.get("url")))
        st["transfer_confirmed"] = StateFact(
            established=bool(tc), record_uids=tc,
            reason=("attributed proxy/HTTP record for the named URL, 2xx, bytes > 0" if tc else
                    "no unambiguously attributed 2xx proxy/HTTP record with bytes > 0 for the named URL (file creation and "
                    "content hashes never confirm a transfer)"))
        # file created (CP-5)
        writes = {str(b.key[1]): s11 for b in res.behaviour_instances if b.kind == "file_write" and b.process_key == pk and b.entailed
                  and (s11 := _sysmon11(res, b))}
        d.content_paths = sorted(writes)
        st["file_created"] = StateFact(
            established=bool(writes), record_uids=sorted({u for us in writes.values() for u in us}),
            reason=("Sysmon 11 record of a path named by the command, attributed to PI-D" if writes else
                    "no Sysmon 11 record of a path named by the command attributed to PI-D"))
        # content hash recorded (CP-6)
        for b in res.behaviour_instances:
            if b.kind != "file_hash" or b.process_key != pk:
                continue
            for u in b.record_uids:
                tie = content_hash_tie(u, res)
                d.content_hashes.append(ContentHashFact(record_uid=u, sha256=str(b.key[2]), path=str(b.key[1]),
                                                        tied=tie.tied and tie.process_key == pk, tie_reason=tie.reason,
                                                        edr_dependent=b.edr_dependent))
        d.content_hashes.sort(key=lambda h: (h.record_uid, h.sha256))
        st["content_hash_recorded"] = StateFact(
            established=bool(d.content_hashes), record_uids=[h.record_uid for h in d.content_hashes],
            edr_dependent=any(h.edr_dependent for h in d.content_hashes),
            reason=("admissible content-hash record attributed to PI-D (tie reported separately)" if d.content_hashes
                    else "no admissible content-hash record attributed to PI-D"))
        # execution instructed (CP-7)
        text = p.text
        inmem = bool(RX_INMEMORY_EXEC.search(text) and RX_INMEMORY_DL.search(text))
        by_path = any(appears_literally(path, text[m.start():], "path") for m in RX_EXECUTE.finditer(text) for path in d.content_paths)
        has_exec = bool(RX_EXECUTE.search(text))
        st["execution_instructed"] = StateFact(
            established=inmem or by_path, record_uids=list(p.command_uids) if (inmem or by_path) else [],
            reason=("in-memory invocation of the downloaded string" if inmem else
                    "execute indicator naming the downloaded content path" if by_path else
                    "execute indicator present, but its reference to the downloaded content is not established" if has_exec
                    else "no execute indicator in the command"))
        d.states = st
        out.append(d)
    return out


def _executions(v: _View, d: DownloadActivity, lims: list[CompLimitation]) -> None:
    """CP-8: runtime evidence of D's content running (process starts only; B-4 / B-2 routes are not available)."""
    res = v.res
    if not d.content_paths:
        lims.append(CompLimitation(kind="content_path_unknown", record_uids=list(d.command_record_uids),
                                   detail=f"download {d.process_key}: no Sysmon 11 record of a path named by the command, so "
                                          "execution of the content cannot be observed by path"))
    for path in d.content_paths:
        own = sorted(res.records[u].timestamp for b in res.behaviour_instances if b.kind == "file_write"
                     and b.process_key == d.process_key and str(b.key[1]) == path for u in _sysmon11(res, b))
        for pk, p in sorted(v.procs.items()):
            if pk == d.process_key or p.host != d.host:
                continue                                           # R-5: the stager's own start never counts
            prior = [t_ for t_ in own if t_ <= p.start]
            if not prior:
                continue
            basis = None
            if path in v.image_paths(pk):
                basis = "image"
            elif p.image in INTERPRETERS and any(a.casefold() == path for r in v.res.creation_records(pk)
                                                 for a in script_arguments(r.command_line)):
                basis = "script_argument"
            if basis is None:
                continue
            last_own = max(prior)
            rivals = sorted(u for b in res.behaviour_instances if b.kind == "file_write" and b.process_key != d.process_key
                            and str(b.key[1]) == path for u in b.record_uids
                            if _host(res.records[u]) == d.host and last_own < res.records[u].timestamp <= p.start)
            if rivals:
                lims.append(CompLimitation(kind="execution_not_attributable", record_uids=rivals + list(p.records),
                                           detail=f"{pk} runs {path}, but another process wrote that path after "
                                                  f"{d.process_key}'s write: the content is not attributable to D"))
                continue
            d.executions.append(ExecutionObservation(process_key=pk, record_uids=list(p.records), content_path=path, basis=basis,
                                                     start=p.start))
    d.executions.sort(key=lambda x: (x.start, x.process_key, x.content_path))
    d.states["execution_observed"] = StateFact(
        established=bool(d.executions), record_uids=sorted({u for x in d.executions for u in x.record_uids}),
        reason=(f"process start(s) {sorted({x.process_key for x in d.executions})} run the downloaded content" if d.executions else
                "no process start (other than PI-D) whose image or script argument is a content path; 4104 (B-4) and EDR "
                "execution records (B-2) are not read"))
    if not d.executions and (d.state("execution_instructed") or d.content_paths):
        lims.append(CompLimitation(kind="execution_not_observable", record_uids=list(d.command_record_uids),
                                   detail=f"download {d.process_key}: execution observed is evaluated from process starts only; "
                                          "in-memory or 4104-only execution (B-4) and EDR execution records (B-2) are not observable"))


def _harmful(v: _View, d: DownloadActivity, exclude: frozenset[str] = frozenset()) -> list[str]:
    """CP-9: unexplained S / M-establishing pattern / corroborated U, at or after an execution start, on the executing process
    or a CI-8 descendant."""
    out = set()
    for x in d.executions:
        tree = {x.process_key} | set(v.desc(x.process_key))
        out |= set(_follow_ons(v, tree, x.start, exclude))
    return sorted(out)


def _follow_ons(v: _View, tree: set[str], since: datetime, exclude: frozenset[str]) -> list[str]:
    out = []
    for i in v.agg.indicators:
        if i.indicator_id in exclude or i.explained:
            continue
        if not (i.tier in ("S", "M_pattern") or i.indicator_id in v.corroborated_u):
            continue
        if not (v.process_keys(i) & tree):
            continue
        t0 = v.first_time(i)
        if t0 is None or t0 < since:
            continue
        out.append(i.indicator_id)
    return sorted(out)


# ============================================================================================ path levels
def _linked(v: _View, x, d: DownloadActivity) -> Optional[str]:
    """CP-10: why constituent x links M to download d (None if it does not)."""
    if isinstance(x, RedFlag):
        return f"uncovered {x.rf} on PI-D's root" if (not x.covered and x.root == d.root) else None
    if x.evidence_provenance == "local":
        return f"{x.kind} on PI-D's root" if d.root in item_roots(x) else None
    for u in x.record_uids:                                        # a TI unit: its matched records
        for b in v.res.record_bi.get(u, []):
            bi = v.bis[b]
            if bi.kind == "network_flow" and bi.process_key == d.process_key and _canon_ipv4(bi.key[1]) in d.destinations \
                    and f"OBS:{_canon_ipv4(bi.key[1])}" in x.observables:
                return f"{x.kind} on D's destination {bi.key[1]} matched on PI-D's flow"
        for h in d.tied_hashes:
            if h.record_uid == u and h.sha256 in x.observables:
                return f"{x.kind} on D's tied content hash"
    return None


def _download_route(v: _View, d: DownloadActivity, why: str, exclude: frozenset[str]) -> RouteAssessment:
    base = dict(route="download_linked", download_process_key=d.process_key)
    if not d.attempt_evidence:                                     # CP-12
        return RouteAssessment(level=None, reason=f"download-linked ({why}), but neither download attempted nor transfer "
                                                  "confirmed: no attempt evidence, no level (§5.8 transitions)", **base)
    harm = _harmful(v, d, exclude)
    ev = [f"{s}:{','.join(d.states[s].record_uids)}" for s in ("download_attempted", "transfer_confirmed") if d.state(s)]
    if d.executions and harm:
        return RouteAssessment(level="confirmed", reason=f"download-linked ({why}); harmful execution confirmed by {harm}",
                               evidence=ev + [f"execution:{x.process_key}" for x in d.executions] + harm, **base)
    if d.executions:
        return RouteAssessment(level="probable", reason=f"download-linked ({why}); execution of D's content observed",
                               evidence=ev + [f"execution:{x.process_key}" for x in d.executions], **base)
    return RouteAssessment(level="attempted", reason=f"download-linked ({why}); {'transfer confirmed' if d.state('transfer_confirmed') else 'download attempted'}"
                                                     "; execution not observed", evidence=ev, **base)


def _s1_route(v: _View, s1: Indicator, lims: list[CompLimitation]) -> RouteAssessment:
    bases = set(s1.s1_bases)
    if s1.s1_allow_list == "unavailable":                          # G-4
        lims.append(CompLimitation(kind="s1_allow_list_unavailable", record_uids=list(s1.record_uids),
                                   detail=f"{s1.indicator_id}: 'non-allow-listed' is NOT verified (no allow-list, D-4)"))
    assert credential_extraction_evidence() is None                # §5.1(4): the extraction route is closed (F-1)
    if "c" in bases:
        follow = _s1_followon(v, s1, lims)
        if follow:
            return RouteAssessment(route="S1_validated_dump", level="confirmed", evidence=follow,
                                   reason="validated LSASS dump (EDR-dependent) + a subsequent supported indicator attributable "
                                          "to the extraction (CP-14)")
        return RouteAssessment(route="S1_validated_dump", level="probable",
                               reason="structurally validated LSASS dump (EDR-dependent); no follow-on attributable to the "
                                      "extraction is established (no account's session on the dump host is established as open "
                                      "at dump time, OD-1; F-3: host/account links never lift S1)")
    if "b" in bases:
        return RouteAssessment(route="S1_access_only", level="attempted",
                               reason="Sysmon 10 access requested only - a requested access is not a read")
    return RouteAssessment(route="S1_command_only", level="attempted", reason="dump tooling in the command only")


def session_live_at(logon: NormalizedEvent, t: datetime) -> SessionLiveness:
    """OD-1 (revision 4.7 §5.8 *Session evidence* 1): what the authorised evidence establishes about whether the session that
    `logon` (a Security 4624) created was still open at `t`. A 4624 at or before `t` establishes the session's creation only; the
    absence of a logoff record proves nothing; a logon-id match with process-creation evidence is identity, not liveness; no
    termination or liveness evidence is part of the authorised input contract (4634 / 4647 are not registered). The answer is
    therefore always "unknown": never "live" (that would infer liveness) and never "ended" (that would claim a termination no
    record shows). Only "live" can satisfy CP-14 (fail closed)."""
    return "unknown"


def _s1_followon(v: _View, s1: Indicator, lims: list[CompLimitation]) -> list[str]:
    """CP-14 (OD-1): proof of extraction + an authentication by an account that had a session on the dump host AT DUMP TIME (an
    established-open session: `session_live_at` == "live"), from another source, after the dump, that is a supported indicator or has one
    on a process whose OWN (target) logon session is that authentication's (CP-13). Creation of a session before the dump is
    reported, never taken as liveness."""
    res = v.res
    dumps = sorted({u for b, labs in s1.bases.items() if "c" in labs.get("credential_dumping", "").split(",") and b in v.bis
                    for u in v.bis[b].record_uids if record_kind(res.records[u]) == "edr_file"})
    successes = sorted((r for r in res.records.values() if _is_success(r) and r.username), key=ordering_key)
    out = []
    for du in dumps:
        de = res.records[du]
        td, host = de.timestamp, _host(de)
        created = [r for r in successes if _host(r) == host and r.timestamp <= td]
        liveness = {r.event_uid: session_live_at(r, td) for r in created}
        live = [r for r in created if liveness[r.event_uid] == "live"]
        if not live:
            lims.append(CompLimitation(
                kind="session_liveness_unestablished", record_uids=sorted([du] + [r.event_uid for r in created]),
                detail=f"S1 confirmed needs an account with a logon session on {host} at dump time: {len(created)} Security 4624 "
                       "record(s) on that host at or before the dump establish session creation only; their liveness at dump "
                       f"time is {sorted(set(liveness.values())) or ['(no session)']} - not established by any authorised "
                       "evidence (no termination or liveness evidence in the input contract; a missing logoff proves nothing) - "
                       "OD-1, fail closed"))
        for s in live:
            acct = s.username.casefold()
            for r in successes:
                if r.timestamp <= td or r.username.casefold() != acct or not r.source_ip or r.source_ip == s.source_ip:
                    continue
                pats = [i.indicator_id for i in v.agg.indicators if v.live(i) and r.event_uid in i.record_uids
                        and i.kind in ("P1", "P1-spray", "P1S", "U-bruteforce")]
                lid = v.logon_session(r, lims)
                sess = [i.indicator_id for i in v.agg.indicators if lid and v.live(i) and i.indicator_id != s1.indicator_id
                        and any(v.procs[k].host == _host(r) and v.procs[k].start >= r.timestamp
                                and v.process_session(k).target_logon_id == lid for k in v.process_keys(i) if k in v.procs)]
                if pats or sess:
                    out += [f"dump:{du}", f"live_session_logon:{s.event_uid}", f"authentication:{r.event_uid}"] + pats + sess
    return sorted(set(out))


def _p1s_route(v: _View, p1s: Indicator, lims: list[CompLimitation], links: list[SessionLink]) -> RouteAssessment:
    """CP-13 (OD-2): confirmed only with an indicator on a process whose OWN (target) logon session is the session the success's
    4624 created. A creator-session match (4688 SubjectLogonId) is reported as a `creator_session` link and never confirms."""
    res = v.res
    hits, creator_only, unlinked = [], [], {}
    for u in p1s.record_uids:
        r = res.records.get(u)
        if r is None or not _is_success(r):
            continue
        host = _host(r)
        lid = v.logon_session(r, lims)
        for i in v.agg.indicators:
            if i.indicator_id == p1s.indicator_id or not v.live(i):
                continue
            keys = sorted(k for k in v.process_keys(i) if k in v.procs and v.procs[k].host == host and v.procs[k].start >= r.timestamp)
            if not keys:
                continue
            sess = {k: v.process_session(k) for k in keys}
            tgt = [k for k in keys if lid and sess[k].target_logon_id == lid]
            cre = [k for k in keys if lid and sess[k].creator_logon_id == lid]
            for linkage, ks in (("target_process_session", tgt), ("creator_session", cre)):
                links += [SessionLink(linkage=linkage, host=host, logon_id=lid, logon_record_uid=u, process_key=k,
                                      process_record_uids=sess[k].record_uids, indicator_ids=[i.indicator_id],
                                      confirms=linkage == "target_process_session") for k in ks]
            if tgt:
                hits.append(i.indicator_id)
            elif cre:
                creator_only.append(i.indicator_id)
            else:
                unlinked.setdefault(i.indicator_id, set()).update(
                    "success session unknown" if not lid else "another logon id" if sess[k].creator_status == "established"
                    else sess[k].creator_status for k in keys)
    creator_only = sorted(set(creator_only) - set(hits))
    if creator_only:
        lims.append(CompLimitation(kind="target_process_session_unestablished", record_uids=sorted(p1s.record_uids),
                                   detail=f"{p1s.indicator_id}: indicator(s) {creator_only} are on processes whose Security 4688 "
                                          "CREATOR subject is in the success's logon session (SubjectLogonId = 4624 TargetLogonId, "
                                          f"same host) - the creator's session, not the process's own; {TARGET_SESSION_UNESTABLISHED}"))
    unlinked = {i: sorted(st) for i, st in unlinked.items() if i not in hits and i not in creator_only}
    if unlinked:
        lims.append(CompLimitation(kind="logon_session_unattributed", record_uids=sorted(p1s.record_uids),
                                   detail=f"{p1s.indicator_id}: indicator(s) {unlinked} follow the success on that host, but no "
                                          "authorised logon-session evidence links their process to the logon session (4688 "
                                          "SubjectLogonId only; Sysmon LogonId not read, B-1)"))
    if hits:
        return RouteAssessment(route="P1S", level="confirmed", evidence=sorted(set(hits)),
                               reason="P1S + an indicator on a process whose own logon session is the one the success created")
    return RouteAssessment(route="P1S", level="probable",
                           reason="P1S (logon success after guessing); no indicator on a process whose own logon session is "
                                  "established as that session (a creator-session match does not confirm, OD-2)")


def _p3_route(v: _View, p3: Indicator, exclude: frozenset[str]) -> RouteAssessment:
    pk = p3.root[3:] if p3.root and p3.root.startswith("PI:") else None
    if pk is None or pk not in v.procs:
        return RouteAssessment(route="P3_corroboration", level="probable", reason="P3 + corroboration (child tree unknown)")
    tree = {pk} | set(v.desc(pk))
    harm = _follow_ons(v, tree, v.procs[pk].start, exclude | {p3.indicator_id})
    if harm:
        return RouteAssessment(route="P3_corroboration", level="confirmed", evidence=harm,
                               reason=f"P3 + corroboration; harmful follow-on in the child tree {harm}")
    return RouteAssessment(route="P3_corroboration", level="probable",
                           reason="P3 + corroboration: the child process is observed execution of the delivered document's code")


def _assess_path(v: _View, path: MPath, downloads: list[DownloadActivity], lims: list[CompLimitation],
                 session_links: list[SessionLink]) -> PathAssessment:
    items = [v.item(c) for c in path.constituents]
    exclude = frozenset(path.constituents)
    pa = PathAssessment(path_id=path.path_id, rule=path.rule, evaluation_pass=path.evaluation_pass,
                        constituents=list(path.constituents), constituent_kinds=list(path.constituent_kinds),
                        edr_dependent=any(isinstance(x, Indicator) and x.edr_dependent for x in items))
    links = []
    for d in downloads:
        whys = [w for x in items if (w := _linked(v, x, d))]
        if whys:
            links.append((d, "; ".join(sorted(set(whys)))))
    routes: list[RouteAssessment] = []
    if path.rule == "unexplained_S":
        x = items[0]
        if x.kind == "S1":                                          # CP-11
            routes.append(_s1_route(v, x, lims))
        elif links:
            routes += [_download_route(v, d, why, exclude) for d, why in links]
        else:
            routes.append(RouteAssessment(route="S2_not_download_linked", level=None,
                                          reason="S2 contact that is not download-linked: undetermined (R-6)"))
    elif path.rule == "unexplained_M_pattern":
        x = items[0]
        if x.kind in ("P1", "P1-spray"):
            routes.append(RouteAssessment(route=x.kind, level="attempted", reason=f"{x.kind} only"))
        elif x.kind == "P1S":
            routes.append(_p1s_route(v, x, lims, session_links))
        elif x.kind == "P4":
            routes.append(RouteAssessment(route="P4", level="confirmed", reason="P4: persistence by an unexplained process tree"))
    else:
        routes += [_download_route(v, d, why, exclude) for d, why in links]
        routes += [_p3_route(v, x, exclude) for x in items if isinstance(x, Indicator) and x.kind == "P3"]
        if not routes:
            routes.append(RouteAssessment(route="other_combination", level=None,
                                          reason="U / SP / RF combination without an attempt or outcome element: undetermined"))
    pa.linked_downloads = sorted(d.process_key for d, _ in links)
    pa.routes = routes
    levels = [r.level for r in routes if r.level]
    pa.level = max(levels, key=LEVEL_RANK.__getitem__) if levels else None
    return pa


# ============================================================================================ entry point
def analyze_compromise(res: ProvenanceResult, ctx: ContextResult, agg: AggResult) -> CompResult:
    v = _View(res, ctx, agg)
    lims: list[CompLimitation] = []
    links: list[SessionLink] = []
    downloads = _downloads(v, lims)
    for d in downloads:
        _executions(v, d, lims)
        d.harmful_indicators = _harmful(v, d)
        d.states["harmful_execution_confirmed"] = StateFact(
            established=bool(d.executions and d.harmful_indicators), record_uids=list(d.harmful_indicators),
            reason=("execution observed + a subsequent S / M-establishing pattern / corroborated U attributable to the executed "
                    "content" if d.executions and d.harmful_indicators else
                    "execution not observed" if not d.executions else
                    "no subsequent S / M-establishing pattern / corroborated U attributable to the executed content"))
        d.states = {k: d.states[k] for k in STATES}

    paths: list[PathAssessment] = []
    if agg.verdict_rule == "V3":
        comp, rule = "none_observed", "V3 -> none_observed"
    elif agg.verdict_rule in ("V2", "V4"):
        comp, rule = "undetermined", f"{agg.verdict_rule} -> undetermined"
    else:                                                          # V1: a level per M path, the highest wins (G-8)
        paths = [_assess_path(v, p, downloads, lims, links) for p in agg.m.paths]
        levels = [p.level for p in paths if p.level]
        if levels:
            comp = max(levels, key=LEVEL_RANK.__getitem__)
            rule = "V1 -> highest level over all M paths"
        else:
            comp, rule = "undetermined", "V1 -> no M path gives a level (CP-17)"
    deciding = sorted(p.path_id for p in paths if p.level and p.level == comp)
    edr = any(p.edr_dependent for p in paths if p.path_id in deciding)
    if edr:
        lims.append(CompLimitation(kind="edr_dependent", record_uids=[],
                                   detail=f"the compromise level rests on EDR-dependent evidence (B-2): {deciding}"))
    uniq: dict[tuple, CompLimitation] = {}
    for lm in lims:
        uniq.setdefault((lm.kind, tuple(sorted(lm.record_uids)), lm.detail), lm)
    return CompResult(verdict=agg.verdict, verdict_rule=agg.verdict_rule, compromise=comp, compromise_rule=rule,
                      deciding_paths=deciding, paths=paths, downloads=downloads,
                      limitations=sorted(uniq.values(), key=lambda x: (x.kind, x.record_uids, x.detail)),
                      session_links=sorted({(lk.linkage, lk.logon_record_uid, lk.process_key, tuple(lk.indicator_ids)): lk for lk in links}.values(),
                                           key=lambda x: (x.linkage, x.logon_record_uid, x.process_key, x.indicator_ids)),
                      edr_dependent=edr)
