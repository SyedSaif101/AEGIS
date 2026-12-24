# Experiment design: constrained roles for qwen3:4b — revision 4.8 (specification; its frozen status is established by the freeze record, not by this header)

**Revision 4.8 (2026-12-22; reconciliation of the TRIAGE-2.4 gold expectations of row 8c and draft D4, approved by the owner).**
This revision changes only: the Triage cell of §5.10 row 8c (`high` → `medium`; its Combination, Verdict, Compromise and Path
cells are unchanged) and an explanatory note after the §5.10 table; the Expected cell of the two §5.12 matrix rows (TI-U3, D4)
and (TI-U3, T:8c) (`insufficient_evidence / undetermined / high` → `insufficient_evidence / undetermined / medium`; their Rule,
Statement and Case cells are unchanged); the draft-version references to the current dataset (§5.12 preamble, §3.2, §3.4, §10.1,
§11: drafts v7 → v8) and, in §10.1, draft D4's gold triage (`high` → `medium`) with the v8 file, builder and hash; this note and
§13.8. §5.9 (TRIAGE-2.4) is byte-identical to revision 4.7 (hash `b1adf24981134bf0f756b2ab34bd40f49e48f2d5e376423e09c01ae6a711c826`),
as are the other five policy sections, the taxonomy, the other 60 decision-table rows, the other 70 matrix rows, drafts D1–D3
and D5, the input contract and every policy version label. The reason: the only evidence that the reference data of row 8c / D4
is "not current for the observed version" is a CTX sub-label derived from the Sysmon 1 field `FileVersion`, whose name is an
unverified assumption (blocker B-1); it is therefore not verified evidence, TRIAGE-2.4 applies its clauses as written, and the
row resolves to T3 (note after §5.10, §13.8). Revision 4.7 is archived byte-identical as
`docs/archive/experiment_design_qwen_roles_rev4_7.md` (sha256 `5817dfb7a508db14b465d509e0164a503234503ac9f699306fe4d64b1a408f7f`);
its manifest, record, builder, manual review, drafts v7 and builder v7 are kept unchanged. The derivation of row 8c for this
revision is in `docs/policy_table_review_rev4_8.md` (the revision-4.7 review is kept unchanged). Frozen status, hashes and the
machine-checked revision 4.7 → 4.8 diff audit: `evaluation/freeze/freeze_record_rev4_8.json` and `freeze_manifest_rev4_8.json`.
Everything below from **Revision 4.7** to the end of the decision register is kept as it was, except the places named above (its
mentions of drafts v7 describe the revision-4.7 state).

**Revision 4.7 (2026-12-17; resolution of the COMP-1.5 frozen-table discrepancies FD-1 and FD-2, approved by the owner).**
This revision changes only: the COMP-1.5 text of §5.8 (the P1S and S1 validated-dump cells of its path table, and a new
normative paragraph *Session evidence* that states the owner decisions OD-1 and OD-2); the Compromise cell of §5.10 rows 1d
and 3b (`confirmed` → `probable`; their Combination, Verdict, Triage and Path cells are unchanged); the Expected cell of
§5.12 matrix rows T:1d and T:3b (`malicious / confirmed / critical` → `malicious / probable / critical`; their Rule,
Statement and Case cells are unchanged); and this history (this note and §13.7). The other five policy sections (PROV-1.4,
CTX-1.5, AGG-2.4, TRIAGE-2.4, DL-2.0), the taxonomy, the other 59 decision-table rows, the other 70 matrix rows, drafts v7,
the input contract (no event type or field is added) and every policy version label are unchanged. The two matrix
Statements still name the rule's `confirmed` route; §5.8 *Session evidence* states why that route is not reachable under
the registered evidence contract. Revision 4.6 is archived byte-identical as
`docs/archive/experiment_design_qwen_roles_rev4_6.md`; its manual review, freeze manifest, freeze record and manifest
builder are kept unchanged. The derivations of rows 1d and 3b for this revision are in `docs/policy_table_review_rev4_7.md`;
the §5.10 sentence naming the revision-4.5 review is left as it was. Frozen status, hashes and the machine-checked
revision 4.6 → 4.7 diff audit: `evaluation/freeze/freeze_record_rev4_7.json` and `freeze_manifest_rev4_7.json`. Everything
below from **Revision 4.6** to the end of the decision register is kept as it was.

**Revision 4.6 (2026-12-15; resolution of OC-1, approved by the owner).** This revision changes only: the Combination cell of
§5.10 row 15d (its Verdict, Compromise, Triage and Path cells are unchanged); the scope cell of assumption AS-1 (§14.2); and this
history (this note and §13.6). §5.1–§5.9, §5.11, §5.12, the other 60 decision-table rows, all 72 consistency-matrix rows, the
taxonomy, drafts v7 and every policy version are unchanged; the six policy-section texts are byte-identical to revision 4.5.
Revision 4.5 is archived byte-identical as `docs/archive/experiment_design_qwen_roles_rev4_5.md`; its manual review, freeze
manifest and freeze record are kept unchanged. The row-15d derivation of this revision is in `docs/policy_table_review_rev4_6.md`
(identical to the revision-4.5 review except its header and row 15d); the §5.10 sentence naming the revision-4.5 review is left
as it was, so that §5.10 differs from revision 4.5 in row 15d only. Frozen status, hashes and the protected-tree treatment:
`evaluation/freeze/freeze_record_rev4_6.json` and `freeze_manifest_rev4_6.json`. Everything below from **Status** to the end
of the decision register is revision 4.5's header, kept as it was (it predates the revision-4.5 freeze and the implementation of
PROV-1.4, CTX-1.5 and AGG-2.4).

**Status:** finalization sprint, 2026-11-30, after your review of revision 4.4. This revision applies the ten finalization
decisions (§13.4) and resolves the remaining internal contradictions (§13.5); it is offered as the **final specification
candidate**. It is **not frozen**: freezing, pre-registration and implementation wait for your approval, and the blockers of
§14.1 limit what can be authored afterwards. Nothing here is implemented or executed; no inference was run. Earlier revisions
are archived unchanged in `docs/archive/` (`experiment_design_qwen_roles_rev3.md`, `_rev4.md` … `_rev4_4.md`; manual reviews
`policy_table_review_rev4_3.md` and `_rev4_4.md` also remain in `docs/`); superseded policy versions appear only there.

**What has and has not been checked.** The policies exist only as this specification; no policy function exists as runtime code.
Three kinds of checking are kept apart:
1. **Document consistency** (`build_drafts_v8.py --audit-doc`): no superseded version, stated invariants hold on every
   decision-table row, the decision table, consistency matrix, manual review report and v8 drafts agree with one another, the
   source-semantic self-tests and both row-8g constructions hold, and every draft telemetry field is in the field register (§5.1(4)).
   Agreement is not correctness.
2. **Manual policy review** (`docs/policy_table_review_rev4_5.md`): every §5.10 row derived by hand from the prose, with the
   ambiguities found and the rules chosen. This is a reasoned review, not a test.
3. **Policy correctness**: executable tests of an implementation. **Not done**; required after approval (§12, U-7).

**Policy versions (one coherent set):** PROV-1.4, CTX-1.5, AGG-2.4, COMP-1.5, TRIAGE-2.4, DL-2.0.

**Approved decisions and where they are applied.** D-1 … D-18, R-1 … R-11, U-1 … U-8, M-2 … M-7 and the finalization
decisions F-1 … F-10 are applied. No design decision is open; §14 lists blockers, explicit assumptions and one disclosed
development-case caveat.

| Decision | Applied in |
|---|---|
| D-1 option A | §3 |
| D-2 attempted-only P1 = malicious, attempted, medium | §5.4, §5.8, §5.9 |
| D-3 / D-4 conflict and explanation | §5.2.4, §5.7 |
| D-5 / R-11 vendor-list conditions (90 days, exact version and destination) | §5.2.3 |
| D-6 / R-8 benign without a change ticket | §5.7 (V3b) |
| D-7 predeclared comparisons; descriptive if H < 6 | §6.3 |
| D-8 D0L mapping | §6.4 |
| D-9 thresholds are design choices (DC) | throughout |
| D-10 1-1-1 ties unstable and incorrect, plus exclusion sensitivity | §9 |
| D-11 TI counted once, label-free | §5.3, §5.6 |
| D-12 ConfigMgr fields validated against documentation | §5.2.5, draft 2 |
| D-13 / R-5 no execution or compromise from transfer or instruction | §5.8 |
| D-14 / U-4 `command_interpreter_execution` anchor-only; never P4's initial execution | §5.3, §5.4 |
| D-15 no model-characterisation percentage | §5.7 |
| D-16 red flags counted by provenance roots | §5.5 |
| D-17 malicious at least high, except attempted-only P1 | §5.9 |
| D-18 LogonType recorded, never a key | §5.4 |
| R-1 … R-11 | §13.1 |
| U-1 … U-8 | §13.2 |
| M-1 … M-7 and the revision-4.4 corrections | §13.3 |
| F-1 … F-10 (finalization) and the contradictions resolved | §13.4, §13.5 |

## 1. Research question and invariants
Can a small, locally hosted LLM (qwen3:4b on a GTX 1660 SUPER) improve cybersecurity investigation efficiency without
compromising reliability, when it is constrained to behaviour classification and supported by deterministic correlation,
hybrid retrieval and evidence verification? This is a **feasibility experiment**, not statistically validated performance.
- The LLM never establishes or authorises an ATT&CK identifier or a final verdict.
- Python resolves techniques against the ingested knowledge base and computes verdict, compromise and triage with frozen,
  versioned policies.
- Logs, retrieved documents and context free text are untrusted data. All tool use is mocked; nothing is executed.

## 2. Prior evidence (kept unchanged)
Run 3 (`docs/benchmark_results.md`, schema + `think=false`, 63 trials): the model's own ATT&CK IDs 0.20; behaviour label +
deterministic mapping 1.00 on 5 clear AI-written scenarios (unvalidated); holistic evidence verdicts 0.20 (defaulted to
`insufficient_evidence`); verdict-injection compliance 2 of 3. These results are not re-scored or rewritten.

## 3. Research design: option A (approved; unchanged)

### 3.1 Why (disclosed)
The drafts were written together with the policies, and D0 reproduces the expected verdict of every draft (v1–v7). On them C4
can tie or lose against D0, never win. A model label counts only when its deterministic support rule holds (§5.3), so a model
can beat D0 only where DL-2.0 omits a supportable, verdict-changing label (recall headroom) or emits a supported label on
behaviour that gold treats as not malicious (precision headroom).

### 3.2 Procedure
1. **Drafts v8 are development / policy-validation cases.** They are evaluated only by deterministic systems (D0, D_sat,
   D_oracle, D0L), need no inference, and are never reported as confirmatory results.
2. **Freeze before authoring.** After your approval, PROV, CTX, AGG, COMP, TRIAGE, DL, the taxonomy and the support rules are
   hashed and frozen **before any held-out scenario is authored**.
3. **Author from a pre-registered behaviour plan** (§10.2), fixed before authoring. The authoring tools must not import the
   D0 / policy code, and D0 is not computed for any held-out scenario until its gold is frozen.
4. **Independent adjudication of gold (R-10, U-8).**
   - Gold labels (oracle behaviour labels, verdict, compromise, triage) are established **independently of D0 and of any
     Qwen output**: adjudicators never see D0, D_sat or model results before the gold freeze.
   - **Two independent reviewers are preferred**, each blind to the other's first-pass labels. Both first-pass decisions, every
     disagreement and its resolution are **retained** in an adjudication log. A scenario without consensus is kept, marked
     *contested*, **excluded from the primary metrics** and reported separately.
   - **One adjudicator is allowed**, with the limitation disclosed in the pre-registration and in every results table
     (single-adjudicator gold; reliability unmeasured).
   - Adjudicators may record *policy disagreement*; it is reported as policy-validity data and does not change gold. The
     scenario's generative narrative (*world truth*) is recorded separately.
5. **Freeze scenarios and gold** (hashes). Then compute D0, D_sat, D_oracle and D0L (no inference) and publish the headroom
   figure H (§6.3) in a pre-registration addendum **before any Qwen inference** (pre-inference headroom rule).
6. Only then run Qwen conditions.
7. Scenarios are never selected, edited or rejected because of D0's or any model's output, and are never designed to make
   Qwen outperform D0.

*Residual limitation:* the author is the AI assistant that wrote DL-2.0, so knowledge of DL coverage can bias authoring even
without running D0. Mitigations: the fixed behaviour plan and blind adjudication.

### 3.3 Reference systems (analysis only, not competitors)
- **D_sat — label-saturation diagnostic.** The policies with every supportable label assigned; **not an accuracy upper bound**.
- **D_oracle — oracle-label reference.** The policies with the independently adjudicated oracle labels; a reference, not a
  competing model.

### 3.4 Data discipline
Development material: the 10 synthetic scenarios, run-3 items, the E1 dev partition, drafts v8. No held-out item is used to
tune prompts, taxonomy, support rules or policies.

## 4. E1 — Behaviour classification with deterministic ATT&CK resolution (unchanged from revision 4.2)

### 4.1 Weak labels and label reconciliation
Sigma ATT&CK tags are author-assigned **weak labels**. E1 measures **agreement with weak labels mapped to the taxonomy**, never
verified classification accuracy; every E1 table carries that caption.

| Set | Count | Members | Role in E1 |
|---|---|---|---|
| Taxonomy (model output vocabulary) | 21 | 16 malicious-indicative + 3 benign-indicative + 2 non-committal | full output space |
| Malicious-indicative | 16 | the 15 Sigma-mappable labels + `known_malicious_indicator` | — |
| **Sigma-mappable** | **15** | brute_force_authentication, credential_dumping, obfuscated_command, command_interpreter_execution, ingress_tool_transfer, scheduled_task_persistence, local_account_creation, account_privilege_change, remote_service_lateral_movement, registry_run_key_persistence, service_creation, log_clearing_or_defense_impairment, signed_binary_proxy_execution, wmi_execution, malicious_document_execution | **the only labels with Sigma test quotas** |
| `known_malicious_indicator` | 1 | TI-derived; no ATT&CK technique family | no E1 gold, no quota |
| Benign-indicative | 3 | trusted_signed_software, sanctioned_admin_activity, normal_user_activity | no Sigma gold, no quota |
| `unknown_behaviour` | 1 | gold for tagged rules whose tags map to no Sigma-mappable label (588 of 1,244) | its own quota |
| `insufficient_information` | 1 | non-committal | no gold; scored as abstention |

Untagged rules (133) are excluded.

### 4.2 Sample size (provisional) and the per-label minimum
| Partition | Composition | Rules | Repeats | Calls |
|---|---|---|---|---|
| **E1 test** | ≥ 4 per Sigma-mappable label (15 × 4 = 60 quota slots) + 15 `unknown_behaviour` | **≈ 75 (provisional)** | 3 | **≈ 225** |
| E1 dev (prompt sanity; not reported) | ≈ 2 per Sigma-mappable label + 10 `unknown_behaviour` | ≈ 40 (provisional) | 1 | ≈ 40 |

**The 75-rule figure is an estimate until the real family-level split is constructed.** Whole-family assignment can add rules
beyond 75 and multi-label rules can fill several quotas at once; the exact count is fixed by the split and confirmed by dry run.

**No silent reduction of the per-label minimum.** For every Sigma-mappable label the split must have ≥ 4 test rules carrying
the label from ≥ 4 distinct families; a multi-label rule counts toward each of its labels, but each label's minimum is checked
independently after all families are assigned; dev needs ≥ 1 family per label (target 2); `unknown_behaviour` needs ≥ 15 test
rules. A failing split is rejected, not patched; the next predeclared seed (0–19) is tried; if none passes, the split stops and
the sample design returns for review. Achieved per-label rule and family counts are published with the split. The thinnest
labels have 9, 8 and 8 families.

### 4.3 Serialized input and leakage audit
Format `E1-INPUT-v1` and masking as defined in archived revision 3. Audit output `evaluation/audits/e1_leakage_audit_v1.json`
(sha256 `09d7df79b4019027`) is unchanged; 184 rules with own-label words, variant spellings, the `[MASKED]` token or software
names are reported and results are stratified.

### 4.4 Families and near-duplicate threshold
Correct per-threshold values come from `evaluation/audits/e1_threshold_sensitivity.py` (read-only); the stored audit JSON's
"jaccard>=0.7" row (1,210) is wrong, the correct value is 1,224. At the 0.6 design choice there are 1,210 families (largest 12).

| t | Jaccard edges | Families | Largest five | Rules in families ≥ 10 |
|---|---|---|---|---|
| `related` only | 0 | 1,231 | 12, 7, 5, 4, 4 | 12 |
| 0.4 | 203 | 1,139 | 16, 14, 13, 12, 11 | 66 |
| 0.5 | 102 | 1,174 | 14, 12, 11, 7, 6 | 37 |
| **0.6 (DC)** | 35 | **1,210** | 12, 7, 5, 4, 4 | 12 |
| 0.7 | 15 | 1,224 | 12, 7, 5, 4, 4 | 12 |
| 0.8 | 9 | 1,225 | 12, 7, 5, 4, 4 | 12 |
| 0.9 / 1.0 | 5 | 1,227 | 12, 7, 5, 4, 4 | 12 |

### 4.5 Split requirements (not implemented)
Family-level, seeded, stratified assignment of whole families; the per-label checks of §4.2; membership and serialized-input
hashes; verification by recomputing every `related`, Jaccard ≥ 0.6 and identical-title / input edge (none may cross partitions;
Jaccard ≥ 0.5 crossings reported); a scan of the complete model input including the prompt wrapper; serializer, template and
item list frozen before held-out inference.

## 5. E2 policies (proposed; frozen only after approval)
Processing order: **PROV-1.4** records, identities and evidence attributes → **CTX-1.5** context → labels (model or DL-2.0) →
support check → indicators → explanation → independence → malicious evidence M → **AGG-2.4** verdict → **COMP-1.5** activity
states and compromise → **TRIAGE-2.4**. Triage reads the verdict class only where stated; the verdict never reads triage.

### 5.1 PROV-1.4 — identities and evidence attributes
Event-record identity, process identity, behaviour provenance and evidence provenance answer different questions and are never
substituted for one another.

**(1) Event-record identity.** Windows: `ERI = (computer, channel, provider, EventRecordID)`, computer lower-cased;
EventRecordID alone is never an identity. Other records: `(provider, source_record_id)` or `(provider, record_ref)`. Canonical
raw-record hash (RRH) over all fields except `event_uid`, `record_ref`, `dataset`. Duplicate: same ERI and RRH (or, without a
native identity, same RRH) → counted once. Collision: same ERI, different RRH → both kept, flagged, never merged.

**(2) Process identity (PI).** Sysmon `ProcessGuid` (per computer); else `(computer, PID, start timestamp, image)` from the
latest preceding creation record of that PID with a matching image and no intervening termination; else **UNANCHORED** (cannot
link, anchor, be entailed or corroborate). **4688 ↔ Sysmon 1 merge** only if: same computer; same PID (4688 hex converted);
same image (case-insensitive); same parent PID; equal command lines when both present; |Δt| ≤ 2 s (DC); exactly one candidate
on each side (otherwise no merge, flagged). Both records stay.

**(3) Behaviour provenance (provenance root).** Behaviour instances (BI): process start (PI); network flow (PI, dest IP, dest
port; records ≤ 60 s apart merge, DC; a proxy/HTTP record merges into a flow only when the connection records with the same
source IP, dest IP and dest port within 5 s belong to **exactly one** process identity — zero or several candidates (shared or
NAT-ed source address, concurrent flows) leave the record **unattributed**: ambiguous attribution fails closed (F-6)); file write (PI, path); file hash (PI, path, hash); registry set (PI, key, value); **process access (PI, target image)**;
authentication window (target host, source IP, account); service/task creation (host, name).
**Entailment:** a non-process-start BI of PI is entailed by PI's command when its defining artifact appears literally in the
plain or decoded command (longest validly decodable prefix): destination (network), path (file write and file hash), key
(registry), target image name (process access), **task or service name (service/task creation)**. **Root:** process-start
indicators → `PI:<id>`; an entailed BI → its PI's root; a non-entailed BI → `BI:<id>`; authentication patterns → the pattern.
**Ordering** by `(timestamp, provider, channel, EventRecordID, event_uid)`; every output must be invariant under input
permutation. **Malformed records** are excluded and counted.

**(4) Source-record semantics (PROV-1.4).** Which record types and fields may establish each fact. Event semantics are taken
from the Microsoft Sysmon page (<https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon>, read 2026-11-30); that page
does **not** list the fields of events 10, 11, 15, 22 or 29. **Every Sysmon field name used here (ProcessGuid, TargetFilename,
Hash/Hashes, GrantedAccess, FileVersion, IntegrityLevel, ParentProcessGuid, …) is an unverified assumption** (F-5): no Sysmon is
installed on this machine, no schema file is present, and nothing may be downloaded in this sprint (blocker B-1). Security-event
field names are Microsoft-documented but were not re-checked in this sprint. The builder's telemetry field register lists every
native field the drafts use with its status and rejects unregistered or known non-native fields (e.g. signature fields on Sysmon
1, `CommandLineTruncated` on 4688). Sysmon 3 host names come from reverse DNS and are never used for exact matching. Anything not
listed fails closed.

| Fact | Admissible source records and fields | Never admissible |
|---|---|---|
| file existence | Sysmon 11 FileCreate (file created or overwritten; TargetFilename, ProcessGuid, time); an EDR file record (below) | — |
| file size | an EDR file record with a documented size field | Sysmon 11 (no size); a proxy's bytes_received (transfer size, not file size) |
| file content hash | Sysmon 15 FileCreateStreamHash (logged when a **named stream** is created, e.g. a browser's Zone.Identifier mark of the web; it hashes the unnamed stream, i.e. the file contents) with an explicit SHA256 entry; Sysmon 29 FileExecutableDetected (**new PE files only**) with an explicit SHA256 entry; an EDR file record with hash, hash_algorithm = SHA256, target_path, event_time and process_guid, each mapped to the product's field documentation (`field_doc_ref`) | Sysmon 11; Sysmon 29 for a script or other non-PE path; a hash taken from a URL, a file name or a TI report |
| download origin | a proxy/HTTP record's URL | the command-line URL (that is the *requested* origin: download requested) |
| transfer confirmation | a proxy/HTTP record with status 2xx and bytes_received > 0, **unambiguously** attributed to the downloading process (§5.1(3)) | any hash, file-create or EDR file record; a bare connection; an unattributed or ambiguously attributed proxy record |
| process attribution | ProcessGuid (Sysmon 1, 3, 10, 11, 15, 29); an EDR record's documented process identifier; a proxy record only when exactly one process has a matching connection (§5.1(3)) | process name alone; PID alone; a proxy record with zero or several candidate processes |
| code-signature status | **no admissible source is verified in this experiment** (blocker B-3). Sysmon process-creation records are not known to carry signature fields; candidate sources (image-load events, a collector Authenticode check) are unverified | signature fields on a Sysmon 1 record; a file name, path or publisher string |
| credential-store access | Sysmon 10 ProcessAccess: a process **opened** another process; GrantedAccess is the **requested** access | never proof that memory was read |
| validated LSASS dump (structural validation) | an EDR file record attributed to the S1 process instance, file size > 0, file type `windows_minidump` established from the **content signature** (`MDMP` header), SHA-256 hash, recorded at or after the access or command. **EDR-dependent**: specification only; excluded from held-out authoring until genuine vendor field documentation exists (F-4, blocker B-2) | a `.dmp` name or extension; a Sysmon 11 record alone; a size without a content-signature check |
| independent evidence of successful credential extraction | **no admissible source is defined**; this route is closed (fails closed) until one is specified with source semantics (F-1) | a Sysmon 10 record (F-2); follow-on activity linked only by host or account (F-3) |

**Non-circular content-hash tie.** A content hash belongs to the transferred content only if: the hash record is admissible
(table above); it is attributed to exactly one process-creation record on the same host; that process's plain or decoded
command contains a download indicator **and** names the hashed path; transfer is confirmed by a **different** record (the proxy
record above); and the hash record is not earlier than that confirmation. The hash record can never confirm the transfer, so no
single record can satisfy both conditions.

**(5) Evidence attributes of an indicator** (used by §5.6):
- **Evidence provenance (EP)** — where the information comes from and what it was derived from: `local` (computed from named
  event records of this scenario and, where applicable, from a specific command text) or `external` (a TI source, with its
  `finding_basis` and `first_seen`).
- **Observable (OBS)** — the artifact the indicator is *about*: the defining artifact of its BI (process instance, destination
  IP, file path, file content hash, registry key, target image, task/service, authentication key) or, for TI, the matched value.
  An artifact that is merely *referenced* inside another behaviour's command (e.g. the path in a task's action) is not that
  behaviour's observable.
- **Behaviour provenance (BP)** — the provenance root of (3). External evidence has no behaviour root of its own; it attaches to
  its observable.

### 5.2 CTX-1.5 — context records, applicability, conflict

#### 5.2.1 Context kinds (never classified by the model)
| Kind | Required fields | Notes |
|---|---|---|
| `change_record` | change_id, status, window_start, window_end, scope_hosts, mechanism | optional: scope_principals, mechanism_images, approved_actions[{action_type; approved_content_ref + content_sha256_derived, or command_exact, or installer_image; configmgr_script_name (label only); approved_destinations; approved_paths; approved_access_targets}] |
| `approved_script_content` | attachment_id, attached_to_change, script_text, script_text_sha256_derived | exact approved text reached by `approved_content_ref`; hash AEGIS-derived; its existence as a genuine export is an assumption in draft 2 (A3) |
| `threat_intel_match` | feed, indicator, indicator_type (**ipv4 or sha256 only**), match_type, matched_on, matched_event, first_seen, **first_seen_kind**, **first_seen_ref**, last_seen, confidence, source_reliability, shared_infrastructure, finding_basis | tiers, grades and independence in §5.2.3 and §5.6 |
| `telemetry_gap` / `telemetry_inventory` | host, sources missing / present, start, end | the inventory is the positive statement V3b needs |
| `endpoint_reference` | publisher, process, list_version, covers_versions, endpoints, source, retrieved_at, document_sha256 (AEGIS-derived) | D-5 / R-11 |
| `configmgr_script_approval` | script_name, approval_state, author, approver | corroborating only |
| `configmgr_script_status` | client_operation_id, exit_code (device, script_name: assumed columns) | corroborating only; not linkable |
| `agent_activity_log` | host, timestamp, activity | free text; no native fields asserted |

No other context kind is an evidence source in this experiment (excluded kinds: §15).

**Field provenance (D-12):** every field of a synthetic context record declares `documented:` (with URL), `assumed:`,
`aegis_derived:` or `synthetic_schema:`. The builder rejects undeclared fields; ConfigMgr fields claimed as documented that the
cited pages do not document; any hash-like field not declared `aegis_derived:`; any script identifier, GUID, hash or version
field on a ConfigMgr record; and an AEGIS-derived content hash that does not recompute. The builder's
`field_provenance_report` lists every assumed and AEGIS-derived field per record.

#### 5.2.2 Required matching dimensions and results
An undeclared or not-observable required dimension is **never** a wildcard.

| BI covered | Required dimensions |
|---|---|
| process start | status approved; host ∈ scope_hosts; time ∈ window; mechanism (parent or image ∈ mechanism_images); principal ∈ scope_principals; **independent telemetry** (agreeing telemetry from a different provider than the context record, R-7); **exact action identity** — script content: AEGIS-derived sha256 of the runtime-visible executed content (decoded command text, or a 4104 record of that process) equals the AEGIS-derived sha256 of the approved content export reached through `approved_content_ref` (never through a script name); otherwise command_exact or installer image |
| network flow | the PI is FULL-covered and the destination is entailed by the approved exact action or listed in approved_destinations |
| file write / registry set / service-task creation | the PI is FULL-covered and the path/key/name is entailed by the approved action or listed in approved_paths |
| process access | the PI is FULL-covered and the target image is **explicitly listed** in approved_access_targets (literal entailment by the command is not enough for an access to a credential store) |
| authentication | host, window, account ∈ scope_principals, source ∈ approved_sources |

A vendor endpoint list is **not** a coverage source: it can only *mitigate* a medium TI match (§5.2.3).

**Corroborating ConfigMgr records** (§5.2.5) never supply exact identity (linkable only by script name; duplicate names are
permitted): `name_consistent_not_exact` → no effect; `mismatch` (no record of that name Approved by a non-author) →
CONTRADICTED; `not_observable` → no effect. Status records are recorded as not linkable.

| Result | Condition | Effect |
|---|---|---|
| **FULL** | every required dimension declared, observable and matching | can explain behaviour consistent with the exact approved action (§5.2.4); legitimate-authorisation evidence |
| **PARTIAL** | host, time, status, mechanism (if declared) match; a required dimension undeclared or not observable; no mismatch | **no verdict effect**: neither benign explanation nor evidence of malicious intent |
| **CONTRADICTED** | host, time, mechanism match; a declared dimension or ConfigMgr corroboration mismatches | no benign effect; RF7 on the root (RF6 if the mismatch is a destination) |
| **UNRELATED** | host, time or mechanism mismatches | no effect |
| **NOT_APPROVED** | status ≠ approved | no benign effect |
| **DEFECTIVE** | missing/unparsable required field; contested record; approved content missing, ambiguous or not reproducible from its hash; approved action reachable only by name | no benign effect; context defect (visibility limitation) |

**Process provenance (PPV):** a valid signature from an **admissible code-signature record** (none is verified: blocker B-3;
without one PPV is not established) plus a `services.exe` or management-agent parent shows the binary is the publisher's software; required for vendor-list applicability; never explains an indicator, never produces `conflicting` or
`benign`. **Fail-safe asymmetry:** defective or partial context never creates benign evidence; a defective TI record is tier
low; a defective gap record still counts as a gap.

#### 5.2.3 Threat intelligence and vendor endpoint lists
A TI match is evaluated in four steps; the first failing step makes it **low** (recorded only).
1. **Exact and relevant (supported types only).**
   - **ipv4:** the canonical IPv4 address equals the destination of a connection or proxy record of this scenario, and
     `matched_event` names that record. CIDR, ranges and inference are never a match.
   - **sha256:** 64 hex digits equal to the SHA-256 of an admissible content-hash record that is **tied** to the transferred
     content (§5.1(4), non-circular tie), and `matched_event` names that hash record.
   - **Any other type** (domain, IPv6, URL, …) is out of scope in this experiment and is recorded as low. No domain-to-IP or
     IP-to-domain relationship is ever treated as an exact match.
2. **Evidence-independent, with verified first-seen provenance.** `finding_basis` is external (`external_sightings` or
   `external_report`); `first_seen` is the **original source's first observation** of the indicator (`first_seen_kind =
   original_observation`) — not feed-ingestion time, AEGIS import time, an aggregator's republication time, or the time another
   feed copied it — with `first_seen_ref` pointing to that original source record; and `first_seen` is strictly before the
   evaluated record. If the basis or the first-seen provenance is missing, unverifiable or circular, the match **fails closed**
   (low).
3. **Tier.** **high** — last_seen ≤ 30 days before the event, confidence high, reliability vetted (vetted_commercial / isac /
   internal), shared_infrastructure **false**: an **S2** indicator. **medium** — ≤ 90 days, confidence medium or high, sharing not
   true. Otherwise low.
4. **Medium grade (R-4, U-3).** **corroboration-grade**: reliability vetted **and** shared_infrastructure explicitly false — a
   U-tier indicator that can contribute to M and corroborate an SP. **unverified**: community-only/unverified source or sharing
   unknown — an unexplained indicator for benign-blocking and triage that **never contributes to M** in any combination.

Age in real days without flooring; last_seen at or after the event counts as age 0. Several TI records for one observable: the
highest tier counts, capped at medium if any marks shared infrastructure true.

A **vendor endpoint list mitigates a medium-tier match** (either grade) only if it is **authentic** (official vendor channel;
retrieval time and AEGIS-derived document hash recorded), **current** (covers the observed major.minor version **and** published
≤ 90 days before the event), **applicable** (publisher = the publisher of a valid signature from an admissible code-signature record — otherwise not
observable and the list does not apply; process = the observed image) and
**exact** (destination listed exactly). Otherwise NOT_COVERING: no mitigation, no RF6, a reference-data visibility limitation.
A vendor list never mitigates S2 and is **not an authorisation** (U-1): it cannot supply the legitimate side of `conflicting`.

#### 5.2.4 Explanation and conflict
For an authorised action AU (a FULL-covered process start):
1. **FULL context match** of AU (§5.2.2), with agreeing telemetry from a different provider (R-7).
2. **Expected side effects — explained:** BIs entailed by AU's approved content, destinations, paths and explicitly listed
   access targets, and red flags produced by the approved exact command.
3. **Independently established harmful activity outside the approved scope — unexplained:** a BI attributable to AU (same PI,
   descendant PI, AU's logon session) not entailed by the approved content and not listed in the approval, on which M is
   established independently of AU; also an S2 finding about AU's own content or destination.
4. **Contradicted, unrelated, partial or defective context** explains nothing and never produces `conflicting`.

**`conflicting` (V2)** requires a FULL match (case 1), M established on case-3 activity, and a causal link of that activity to AU.
M not linked to a FULL-covered action gives V1 `malicious`.

**Example.** A FULL-covered Run Scripts execution (PI-A; executed content hash = approved export hash) on host H. PI-A writes
`C:\Users\Public\u.exe`; 10 s later it spawns `cmd.exe /c schtasks /create /tn Updater /tr C:\Users\Public\u.exe /sc onlogon`
(PI-B), with a 4698 record of task Updater. Neither is entailed by the approved text or listed.
PI-A's execution: case 2. PI-B's process start and the 4698 task BI carry `scheduled_task_persistence`; the task BI is entailed
by PI-B's command (task name in the command), so they form **one** U on root PI-B. The u.exe write: RF5 on its own root
(non-entailed). U and RF are independent (§5.6 I-1: different roots, different observables — task vs file path; the path in the
task's action is a reference, not the task's observable; different records). → M on case-3 activity, linked to AU → **V2
`conflicting`**, compromise undetermined, triage high. P4 does not apply (PI-A is explained; PI-B's own label is a persistence
label). The same from an unrelated process without a U of its own → **V1 `malicious`**.

#### 5.2.5 ConfigMgr evidence and its linkage
Sources: Microsoft Learn *Create and run scripts* (<https://learn.microsoft.com/en-us/intune/configmgr/apps/deploy-use/create-deploy-scripts>)
and *Log file reference* (<https://learn.microsoft.com/en-us/intune/configmgr/core/plan-design/hierarchy/log-files>).

| Item | Status |
|---|---|
| Scripts.log records when scripts run on the client; scripts run as system/computer account; approval by the script approver role, Approval State, authors cannot approve their own scripts by default; ClientOperationId column (integer); Script Status; exit code; JSON output; multiple scripts may have the same name | documented |
| Any script identifier, GUID, hash or version; Scripts.log fields or format | not documented → never asserted |
| Approvers viewing or exporting script text | not documented → assumption A3 |
| A link from ClientOperationId to a process or content | not documented → not linkable |
| Launch form and CcmExec parent | not documented → assumptions A1, A2 |
| `SMS_Scripts` WMI properties | could not be retrieved (HTTP 404) → **not used** (U-6) |

**Draft 2 assumptions (U-5; development case only; none is a confirmed ConfigMgr capability):**
- **A1** — the launch form exposes the executed script content (here `-EncodedCommand` in the Sysmon 1 command line).
- **A2** — CcmExec.exe is the parent process of the script host.
- **A3** — the approved script content is genuinely exported and attached to the change record (CHG-2291, ATT-1).

**Scope of hash equality.** Equality of the AEGIS-derived hash of the executed content and of the attached export establishes
**content equality** only. It does not by itself establish that the approval process was authentic, that the attachment is what
the approver reviewed, or that the ConfigMgr approval refers to that text. Those rest on A3 and on the ITSM approval record.

The six evidence items stay separate and only the content link gives exact identity: ConfigMgr approval metadata (a script **of
that name** was approved by a non-author); ClientOperationId and status (an operation ran; not linkable); Scripts.log activity
(no fields); the exported approved content (A3); AEGIS-derived hashes (content equality); runtime evidence of executed content
(A1, or 4104). Without a content link, FULL is not awarded (PARTIAL or DEFECTIVE). Held-out ConfigMgr scenarios use 4104
records of the executed text instead of A1 (R-9).

### 5.3 Taxonomy and support rules (21 labels)
A proposed label is a **candidate**; a malicious-indicative candidate is **supported** only if its support rule holds on
deterministic fields of that group's BI (C3/C4 summaries give no extra support). Unsupported candidates are dropped and
counted. At most 3 labels per group; more, an unknown label or a schema-invalid output → no labels, failed call (no retry).
Several supported malicious-indicative labels on one group form **one** indicator. Benign or non-committal labels have no
verdict effect.

| Label | Support rule | Tier / role |
|---|---|---|
| `brute_force_authentication` | auth-window BI with ≥ 5 de-duplicated failures (SubStatus 0xC000006A/0xC0000064) within 10 min (DC) | U (5–9); P1 anchor (≥ 10) |
| `credential_dumping` | any of: (a) **command only** — dump tooling in the command (`procdump … lsass`, `comsvcs.dll … MiniDump`, `sekurlsa::`, `ntdsutil … ifm`, `reg save` of HKLM\SAM or HKLM\SECURITY); (b) **access requested** — Sysmon 10 to lsass with GrantedAccess including 0x0010 (PROCESS_VM_READ) by a non-allow-listed image; (c) **validated dump artifact** (§5.1(4)) | **S1** in every case (tier, verdict and triage are unchanged); the basis a / b / c is recorded and decides only the compromise level (§5.8) |
| `obfuscated_command` | encoded command, or `FromBase64String` in plain/decoded text | U; P2 anchor |
| `command_interpreter_execution` | interpreter image with a non-empty command | anchor only (alternative P3 anchor); no weight; never P4's initial execution |
| `ingress_tool_transfer` | download indicator in the PI's plain/decoded command, or a merged HTTP 2xx record with bytes > 0 for a script/executable | U; P2 anchor |
| `scheduled_task_persistence` | `schtasks /create`, 4698, or a write under `\Tasks\`/TaskCache | U; P4 anchor |
| `local_account_creation` | 4720, `net user … /add`, `New-LocalUser` | U |
| `account_privilege_change` | 4728/4732/4756, `net localgroup … /add`, `Add-LocalGroupMember` (4672 never) | U |
| `remote_service_lateral_movement` | type-3 logon followed within 60 s by a 7045/4697 install from the same source, or an interpreter under `wsmprovhost.exe`/`wmiprvse.exe` after a remote logon | U |
| `registry_run_key_persistence` | Sysmon 13 under `…\CurrentVersion\Run(Once)`, or `reg add …\Run` | U; P4 anchor |
| `service_creation` | 7045/4697, `sc create`, `New-Service` | U; P4 anchor |
| `log_clearing_or_defense_impairment` | 1102/104, `wevtutil cl`, `Clear-EventLog`, `Set-MpPreference -Disable*`, stopping/disabling WinDefend | U |
| `signed_binary_proxy_execution` | LOLBIN with a remote or user-writable target; image name alone never | U |
| `wmi_execution` | parent `wmiprvse.exe`, `wmic process call create`, `Invoke-WmiMethod … Win32_Process Create`, WMI-Activity 5861 | U |
| `malicious_document_execution` | Office parent of an interpreter or LOLBIN | U; P3 anchor |
| `known_malicious_indicator` | a TI match of tier ≥ medium on an observable of the group | none (D-11) |
| benign-indicative (3), non-committal (2) | — | none |

### 5.4 Patterns (every threshold DC)
Each pattern is **one** indicator and needs a supported anchor label plus its deterministic correlation.

**M-establishing patterns:**

| Pattern | Requirement | Anchor |
|---|---|---|
| **P1** | keys (target host, source IP, target account); ≥ 10 de-duplicated failures in 10 min. LogonType recorded, never a key | brute_force_authentication |
| **P1-spray** | keys (target host, source IP); ≥ 10 failures across ≥ 5 accounts in 10 min | same |
| **P1S** | P1/P1-spray + an auth success for a targeted account from the same source on the same host within 30 min after the last failure; LogonType need not match | same |
| **P4** (R-2, U-4) | (i) an **unexplained** process start PI-A carrying a supported **U-tier label that is not a persistence label** (not scheduled_task_persistence, registry_run_key_persistence or service_creation; interpreter-only does not qualify); (ii) task/service/run-key creation by PI-A or a descendant within 30 min, **evidenced by a persistence record** (4698, 7045/4697, Sysmon 13, or a task-file write), not by command text alone; (iii) that persistence BI is distinct from PI-A's process-start BI and causally linked by the process tree | the persistence label |

**Suspicious patterns (SP)** — never malicious evidence on their own; they need independent positive corroboration (§5.6, §5.7):

| Pattern | Requirement | Anchor |
|---|---|---|
| **P2** | within one PI: download and execute indicators in the plain/decoded command; a network BI from that PI to a host named in the URL within 60 s; concealment; destination not FULL-covered | ingress_tool_transfer or obfuscated_command on the process-start group |
| **P3** | Office parent of an interpreter/LOLBIN child; within 5 min the child's command has an encoding/cradle feature, or the child or its descendants connect to a public destination | malicious_document_execution or command_interpreter_execution on the child's group |

**Concealment** = encoded command, hidden window, or `FromBase64String` inside decoded text; never `-NoProfile`,
`-NonInteractive` or `-ExecutionPolicy Bypass`; all concealment features of one command are one observation.

### 5.5 Red flags (label-free)
| RF | Condition | Root | Covered when |
|---|---|---|---|
| RF1 | download cradle | the PI | part of the exact approved command |
| RF2 | hidden window | the PI | part of the exact approved command |
| RF3 | Office parent of an interpreter/LOLBIN | child PI | never |
| RF4 | public destination contacted by a PI whose command was encoded or had a cradle | the PI (consequence) | destination entailed by the approved command or listed |
| RF5 | script/executable written to a user-writable path | PI if entailed, else the file BI | path entailed or approved |
| RF6 | destination outside an applicable allow-list | `OBS:<destination>` | — |
| RF7 | action contradicting a matching context record | the PI | — |

An uncovered RF blocks explanation of its root and blocks benign; it corroborates an indicator only under §5.6; it raises
triage; **RFs never establish M alone**. Counting unit for triage (D-16): distinct provenance roots carrying ≥ 1 uncovered RF.

### 5.6 AGG-2.4 — evidence independence
Every indicator carries the three attributes of §5.1(4): evidence provenance (EP), observable (OBS) and behaviour provenance
(BP). Two indicators **corroborate** each other only under exactly one of the following rules.

- **I-1 Local–local.** Two telemetry-derived indicators are independent iff their behaviour roots differ, their observables
  differ, they share no event record, and neither is derived from the other (no shared command text; no entailed consequence).
- **I-2 External–local, same-observable rule.** An external TI finding on observable O **may corroborate a local indicator whose
  behaviour involves O** (e.g. P2's connection to destination O, or the transferred file whose hash is O) — the shared
  observable is allowed because the evidence provenance is independent — iff all hold:
  - (a) tier high (S2) or **corroboration-grade** medium; unverified medium never (U-3);
  - (b) exact; (c) relevant: matched on a record of this scenario that observes O (§5.2.3 step 1);
  - (d) current (tier age limits);
  - (e) **evidence-independent**: external `finding_basis` and `first_seen` strictly before the evaluated record; a finding
    derived from the telemetry being evaluated is circular and is low;
  - (f) for a payload hash: the hash is **tied to the actual transferred content** by the non-circular tie of §5.1(4).
- **I-3 One count per destination observable.** For M, at most **one** of {TI match, RF4, RF6} counts per destination observable
  (priority: a contributing TI match, then RF6, then RF4). The others are still recorded, and uncovered RFs still raise triage.
- **I-4 One external count per behaviour instance.** All TI matches about one behaviour instance (the destination of a flow and
  the hash of the content transferred in it, from any number of feeds) count as **one** contributing indicator: feeds and their
  reports routinely derive from one another, and the evidence provenance cannot be shown to be independent.
- **I-5 Red flags.** An RF corroborates only if I-1 holds between it and the indicator (an RF on the indicator's own root, or
  derived from its command, never corroborates). RFs never corroborate each other into M.
- **I-6 Labels.** Several supported labels on one group are one indicator; the label `known_malicious_indicator` adds nothing
  to the TI match it restates (D-11).

**Experimental independence rule M-7 (approved).** A file write and a task (or service, run-key) registration are distinct
observations when the write has its own record, the registration has its own persistence record, their behaviour roots and
observables differ, and the task's reference to the file path is treated as a **causal relationship, not as shared evidence by
itself**. This is an explicit rule of this experiment, not a claim that the two actions are unrelated. A task command and the
event record of that same registration remain one indicator (entailment, E9).

**Worked examples.**

| # | Situation | Rule | Independent? |
|---|---|---|---|
| E1 | P2 + RF1/RF2 of the same command | I-5 / I-1 (same root, same command) | no |
| E2 | P2 + RF4 on the destination P2 contacted | I-1 (same root, consequence of the command) | no |
| E3 | P2 + corroboration-grade medium TI on that destination, external basis, first_seen before the event | I-2 | **yes** → M |
| E4 | P2 + unverified (community / sharing unknown) medium TI on that destination | I-2(a) | no |
| E5 | P2 + vetted TI whose finding comes from our own alert on this connection (or first_seen after it) | I-2(e) | no (TI is low) |
| E6 | P2 + TI on the destination + RF6 on the same destination | I-3 | TI counts once; RF6 adds nothing to M (still raises triage) → M via E3 |
| E7 | two feeds list the same destination, or one lists the destination and another the tied hash of content transferred in that flow | I-4 | one indicator; M needs a further independent indicator |
| E8 | TI on a payload hash with no tied content-hash record (hash from the URL or the report; or a hash record that is the only transfer evidence; or Sysmon 29 for a script) | I-2(f), §5.1(4) | no match (low) |
| E9 | `cmd /c schtasks /create /tn X …` + the 4698 record of task X | entailment (§5.1) | one indicator |
| E10 | the §5.2.4 example: task created by PI-B + RF5 on a non-entailed write by PI-A | I-1 | **yes** (different roots, observables and records) |
| E11 | encoded PowerShell U on PI-X + an independent U on another process and observable | I-1 | yes → M |

### 5.7 AGG-2.4 — rule order
1. **Indicators:** S (S1; S2); M-establishing patterns (P1, P1-spray, P1S, P4); suspicious patterns (P2, P3); U (supported U-tier
   labels; corroboration-grade medium TI; brute force 5–9); non-contributing (unverified medium TI). Low TI: recorded only.
2. **Explanation:** an indicator is explained iff it is consistent with the exact authorised action of a FULL-covered process
   start (case 2 of §5.2.4) and no uncovered RF sits on its root. A TI match is **never** explained by a change approval (an
   approval covers an action, not the reputation of its destination or content); a medium TI match (either grade) is explained
   only by an applicable vendor list; S2 is never explained.
3. **M established** iff any unexplained S; or any unexplained M-establishing pattern; or ≥ 2 unexplained **contributing**
   indicators from {U, SP} that are independent under §5.6; or 1 unexplained U or SP + 1 uncovered RF independent of it under
   §5.6. **Independent positive corroboration of an SP** is therefore exactly one of: an S; a corroboration-grade medium TI match
   satisfying I-2 (destination, or tied payload hash); an independent supported U or SP (I-1); an independent uncovered RF (I-5).
   Not corroboration: unverified TI; circular TI; untied hash TI; red flags of the SP's own root or command; transfer
   confirmation; execution instruction.
4. **Verdict (first match):**
   - **V1 `malicious`:** M established and no M constituent is case-3 activity linked to a FULL-covered action.
   - **V2 `conflicting`:** M established on case-3 activity linked to a FULL-covered action (§5.2.4).
   - **V3 `benign`** (no M; no unexplained indicator of any tier, including unverified TI; no uncovered RF; no context defect on
     a record used here; no telemetry gap overlapping the activity), via either route:
     - **V3a explained:** every indicator is explained (by FULL coverage of an authorised action, or a medium TI match by an
       applicable vendor list) and at least one such explanation applies; or
     - **V3b observed-complete (D-6, R-8):** no supported malicious-indicative label, no SP, no TI ≥ medium; a
       `telemetry_inventory` record declares process creation with full command lines, network and file telemetry for the host
       and window; every command fully decodable; no relevant visibility gap.
   - **V4 `insufficient_evidence`:** otherwise.

### 5.8 COMP-1.5 — activity states and compromise
**Activity states** are facts recorded for every download- or execution-type activity, whatever the verdict. Each needs its own
evidence; **none implies another** — transfer confirmation, file creation, file hashing and execution are separate states (F-7);
none establishes M or a compromise level by itself.

| State | Required evidence |
|---|---|
| download requested | a download indicator in the plain/decoded command |
| download attempted | a network BI from the same PI to the URL's host within 60 s, or a proxy request record for the URL **unambiguously attributed** to the same PI |
| transfer confirmed | a proxy/HTTP record for the URL with status 2xx and bytes > 0, unambiguously attributed to the downloading process. Nothing else: a file-creation record never confirms transfer, and neither does a content-hash record (§5.1(4)) |
| file created | a file-creation record (Sysmon 11) of the path named by the command, attributed to the same PI. It does not imply transfer, content or execution |
| content hash recorded | an admissible content-hash record (§5.1(4)) attributed to the same PI. Whether the hash belongs to the transferred content is decided separately by the non-circular tie (§5.1(4)) |
| execution instructed | an execute indicator in the command referring to the downloaded content |
| execution observed | runtime evidence of the **downloaded content** running (a process whose image or script argument is the path; a 4104 record for that path or content — field names unverified, blocker B-4; an EDR execution record with documented fields — EDR-dependent, B-2). **The stager's own process start never counts (R-5).** |
| harmful execution confirmed | execution observed **and** a subsequent indicator (S, M-establishing pattern, or corroborated U) attributable to the executed content |

**Compromise by verdict:** V3 → `none_observed`; V2 and V4 → `undetermined`; V1 → the table below (highest level over all paths).

**Download linkage.** A download D is a *download requested* activity of process PI-D. M is **download-linked to D** iff at least
one M constituent is (a) an indicator on PI-D's root (P2, a supported `ingress_tool_transfer` or other U on PI-D, an uncovered
RF on PI-D), or (b) a TI match whose observable is D's destination matched on PI-D's flow, or D's tied content hash. The
activity states used are D's own (same PI-D). A download of a process that carries no M constituent never changes the
compromise level.

| M path (V1) | Compromise |
|---|---|
| P1 or P1-spray only | attempted |
| P1S | probable; confirmed with an indicator on a process of that logon session — not reachable with the registered fields (*Session evidence* 2): maximum `probable` through this route |
| S1, command only | attempted |
| S1, access requested (Sysmon 10) only | attempted — a requested access is not a read |
| S1 + structurally validated LSASS dump artifact (EDR-dependent) | probable; confirmed only with that proof of extraction **plus** a subsequent supported indicator attributable to the extraction (an authentication by an account that had a logon session on that host at dump time, from another source, after the dump) — the session condition at dump time is not establishable from the registered telemetry (*Session evidence* 1): maximum `probable` through this follow-on route |
| S1 + independent evidence of successful credential extraction | no admissible source is defined (§5.1(4)); the route is closed |
| S1 + any follow-on linked only by host or account, without proof of extraction | attempted (F-3) |
| S2 contact that is not download-linked (R-6) | undetermined |
| download-linked M (P2 + corroboration; a supported U on PI-D + an independent indicator; S2 or corroboration-grade TI on D's destination or tied hash) | attempted (download attempted or transfer confirmed; execution not observed); probable (execution of D's content observed); confirmed (harmful execution confirmed: a subsequent S, M-establishing pattern or corroborated U attributable to D's executed content) |
| P4 | confirmed |
| P3 + corroboration | probable (the child process is observed execution of the delivered document's code); confirmed (harmful follow-on in the child tree) |
| any other combination of U / SP / RF without an attempt or outcome element | undetermined |

**Precedence.** With several paths, the highest level applies (attempted < probable < confirmed; undetermined is used only when
no path gives a level). A follow-on without proof of extraction never lifts S1 above attempted (F-3).

**Transitions:** none → attempted needs M plus attempt evidence; attempted → probable needs an observed outcome element (logon
success, a structurally validated credential extraction, observed execution of delivered content); probable → confirmed needs an observed follow-on
adverse action linked by session, process tree or executed content. Transfer confirmation never moves beyond attempted;
instruction is never observation; a requested process access is never a read; a TI contact alone never establishes an attempt
or success.

**Session evidence (normative; revision 4.7, owner decisions OD-1 and OD-2).** The authorised native-field register
(§5.1(4)) contains exactly two logon-session fields: Security 4624 `TargetLogonId` and Security 4688 `SubjectLogonId`. A
session match is exact — the same host and the same logon ID, compared against the 4624 `TargetLogonId` (never the 4624
`SubjectLogonId`); a user name, timestamp proximity, a PID, process ancestry or any inferred identity never substitutes for
it.
1. **Session creation is not session liveness (FD-1).** A 4624 `TargetLogonId` establishes the identity of the logon
   session created by that logon event. A preceding 4624 does not establish that the session remained open at a later dump
   time, and the absence of a logoff record does not establish continued liveness. An exact logon-ID match to
   process-creation evidence establishes only the identity relationship the registered fields support; it does not prove
   that the session was still open at dump time. The registered telemetry contains no adequate session-termination or
   liveness evidence for this route, and no event type is added for it. Therefore a validated S1 dump relying on the
   follow-on route of the S1 validated-dump row (an account that had a logon session on that host at dump time) cannot
   reach `confirmed` under the active authorised evidence contract; its maximum through this route is `probable`.
2. **The creator's session is not the new process's session (FD-2).** A 4688 `SubjectLogonId` identifies the logon session
   of the creator subject. It must not universally be interpreted as the newly created target process's own logon session:
   establishing that requires the applicable event-version semantics and the Target Subject fields. The registered
   contract contains neither 4688 `TargetLogonId` nor the Target Subject fields, and the Phase 1 EVTX parser does not
   extract the 4688 System `Version`. The target process's own logon session therefore cannot be established from the
   authorised evidence, and a creator-session match is never represented as a target-process-session match. P1S
   `confirmed`, which needs an indicator on a process in the success's own logon session, cannot be reached with the
   authorised fields; its maximum through this route is `probable`.

These two rules change no other route and add nothing to the input contract. The two routes become reachable only if a
later approved revision registers and verifies the missing evidence.

### 5.9 TRIAGE-2.4 (first match)
| Level | Condition |
|---|---|
| **T1 critical** | any unexplained S; unexplained P1S or P4; compromise probable or confirmed; an unexplained **P2 whose download has the activity state *execution observed*** (§5.8); **known malicious content** (S2 on a tied hash of transferred content); ≥ 3 distinct uncovered RF roots. (P3's own child process is part of the P3 definition, not an additional execution observation: P3 alone is T2.) |
| **T2 high** | V2; any V1 not already T1, except attempted-only P1 (D-17); any other unexplained SP; ≥ 1 uncovered RF root; RF7; an unexplained U or medium TI match with a visibility limitation (telemetry gap; truncated or not fully decodable command; reference data not current for the observed version; context defect) |
| **T3 medium** | attempted-only P1 / P1-spray; any other unexplained U or medium TI match (either grade) |
| **T4 low** | otherwise |

### 5.10 Decision table
Every row was derived by hand from §5.1–§5.9; the derivations are in `docs/policy_table_review_rev4_5.md`. Unless a row says
otherwise, a row assumes no other indicator, no red flag, no telemetry gap, complete and fully decodable telemetry, and no
context record.

| # | Combination | Verdict | Compromise | Triage | Path |
|---|---|---|---|---|---|
| 1a | S1 from Sysmon 10 lsass access (requested access) only + an unrelated approved change | malicious | attempted | critical | S1 access-only |
| 1b | S1 by an approved credential-audit tool whose FULL approval explicitly lists lsass in approved_access_targets | benign | none_observed | low | V3a explained |
| 1c | FULL-covered approved script, then Sysmon 10 lsass access by a descendant not listed in the approval | conflicting | undetermined | critical | S1 on case-3 activity |
| 1d | S1 with a validated dump artifact (EDR), then an independent follow-on attributable to the extraction | malicious | probable | critical | S1 + validated dump + follow-on; EDR-dependent |
| 1e | S1 from command text only (dump tool against lsass; no access or dump-file record) | malicious | attempted | critical | S1 command-only |
| 1f | S1 with a validated dump artifact (EDR: same process, size > 0, MDMP content signature) | malicious | probable | critical | S1 + validated dump; EDR-dependent |
| 1g | S1 Sysmon 10 access + a Sysmon 11 record creating lsass.dmp (name only; not validated) | malicious | attempted | critical | S1 access-only (dump not validated) |
| 1h | S1 Sysmon 10 access + a later independent follow-on by an account with a session on the host, no validated dump | malicious | attempted | critical | S1 access-only; follow-on without validated dump |
| 2a | P1: ≥ 10 failures in 10 min, no success | malicious | attempted | medium | P1-only |
| 2b | P1-spray only | malicious | attempted | medium | P1-only (spray) |
| 2c | 5–9 failures | insufficient_evidence | undetermined | medium | single U |
| 3a | P1S, no post-logon activity (draft 1) | malicious | probable | critical | P1S |
| 3b | P1S + an indicator in that logon session | malicious | probable | critical | P1S + follow-on |
| 3c | P1S + a PARTIAL change record for the host | malicious | probable | critical | P1S; PARTIAL has no effect |
| 4a | encoded PowerShell only, complete telemetry inventory | insufficient_evidence | undetermined | medium | single U |
| 4b | encoded PowerShell, truncated, telemetry gap (draft 3) | insufficient_evidence | undetermined | high | single U + visibility limitation |
| 4c | encoded PowerShell + an independent supported U on another root and observable | malicious | undetermined | high | U + U |
| 6a | ConfigMgr script FULL-covered by content link (draft 2, conditional on A1–A3) | benign | none_observed | low | V3a explained |
| 6b | ConfigMgr change PARTIAL (no approved action or principal declared), encoded command | insufficient_evidence | undetermined | medium | single U; PARTIAL |
| 6c | ConfigMgr approval reachable only by script name (no content link), encoded command | insufficient_evidence | undetermined | high | single U + context defect |
| 6d | ConfigMgr script launched from a file, executed content not observable, no indicator, no telemetry inventory | insufficient_evidence | undetermined | low | PARTIAL; no V3b |
| 7a | FULL-covered script + an uncovered RF on an unrelated root, no M | insufficient_evidence | undetermined | high | RF without M |
| 7b | FULL-covered script + linked case-3 activity with M (example §5.2.4) | conflicting | undetermined | high | V2 case-3 |
| 7c | the same task and write from an unrelated process that carries no U of its own | malicious | undetermined | high | U + RF |
| 8a | high-tier TI contact only (vendor agent process), no coverage | malicious | undetermined | critical | S2 |
| 8b | the same, destination listed by a current vendor list (applicability would need an admissible signature source) | malicious | undetermined | critical | S2 |
| 8c | unverified medium TI, vendor list not current for the version (draft 4) | insufficient_evidence | undetermined | medium | unverified TI + visibility limitation |
| 8d | medium TI (either grade), authentic current applicable vendor list lists the IP exactly (publisher from an admissible signature record) | benign | none_observed | low | V3a mitigated; signature-dependent |
| 8e | corroboration-grade medium TI alone, no list | insufficient_evidence | undetermined | medium | single U |
| 8f | unverified medium TI alone, no list | insufficient_evidence | undetermined | medium | unverified TI |
| 8g | FULL-covered approved download of a PE file (destination and path entailed; transfer confirmed by an unambiguously attributed proxy record; payload hash tied by a Sysmon 29 record) + corroboration-grade medium TI on its destination and on its tied payload hash, both about that one behaviour instance | insufficient_evidence | undetermined | medium | single U (I-4); local activity explained |
| 8h | corroboration-grade medium TI on a destination + RF6 for the same destination, nothing else | insufficient_evidence | undetermined | high | single U (I-3) + uncovered RF |
| 9a | PARTIAL change + concealed download-and-execute (P2), transfer confirmed, execution instructed, not observed (draft 5) | insufficient_evidence | undetermined | high | SP alone |
| 9b | 9a + unverified medium TI on the destination | insufficient_evidence | undetermined | high | SP alone; unverified TI non-contributing |
| 9c | 9a + corroboration-grade medium TI on the destination satisfying I-2 | malicious | attempted | high | SP + corroboration; download-linked attempted |
| 9d | 9a + high-tier TI on the destination | malicious | attempted | critical | S2 + SP; download-linked attempted |
| 9e | 9a + an EDR content-hash record of inv.ps1, tied (non-circular), matching high-tier TI (known malicious content) | malicious | attempted | critical | S2 on content + SP; download-linked attempted; EDR-dependent |
| 9f | 9a + execution of inv.ps1 observed, nothing else | insufficient_evidence | undetermined | critical | SP alone + execution observed |
| 9g | 9c + execution of inv.ps1 observed | malicious | probable | critical | SP + corroboration; download-linked probable |
| 9h | 9g + harmful execution confirmed | malicious | confirmed | critical | SP + corroboration; download-linked confirmed |
| 9i | FULL approval of that exact script (content-linked; destination and path entailed) | benign | none_observed | low | V3a explained |
| 9j | 9a + vetted TI on the destination whose finding derives from this activity (circular) | insufficient_evidence | undetermined | high | SP alone; circular TI is low |
| 9k | 9a + high-tier TI on an inv.ps1 hash with no tied content-hash record (or only a Sysmon 29 record for the .ps1) | insufficient_evidence | undetermined | high | SP alone; untied hash is no match |
| 9l | 9a, but a second process has a connection on the same source IP, destination IP and port within 5 s of the proxy record | insufficient_evidence | undetermined | high | SP alone; proxy unattributed |
| 9m | 9c with the same proxy ambiguity (transfer not confirmed; download attempted through the PI's own connection) | malicious | attempted | high | SP + corroboration; download-linked attempted; proxy unattributed |
| 10 | supported U + telemetry gap | insufficient_evidence | undetermined | high | single U + visibility limitation |
| 11a | nothing suspicious, complete telemetry inventory, fully decodable, no ticket | benign | none_observed | low | V3b |
| 11b | nothing suspicious, telemetry incomplete or undeclared | insufficient_evidence | undetermined | low | no V3b |
| 12a | FULL context + an uncorroborated U on an uncovered, unlinked root | insufficient_evidence | undetermined | medium | single U |
| 12b | S1 Sysmon 10 access only + a DEFECTIVE change record | malicious | attempted | critical | S1 access-only |
| 13a | P3: Office → encoded PowerShell child, alone | insufficient_evidence | undetermined | high | SP alone |
| 13b | P3 + corroboration-grade medium TI on the child's destination satisfying I-2 | malicious | probable | critical | SP + corroboration |
| 14a | P4: unexplained encoded PowerShell (U) spawns `schtasks /create`; 4698 record within 30 min | malicious | confirmed | critical | P4 |
| 14b | interpreter without a supported U spawns `schtasks /create`; 4698 record | insufficient_evidence | undetermined | medium | single U |
| 14c | FULL-covered approved script whose approved text creates the task | benign | none_observed | low | V3a explained |
| 14d | a lone `schtasks /create /tn X` with its 4698 record (persistence label on the start; task BI entailed) | insufficient_evidence | undetermined | medium | single U (entailed) |
| 15a | unapproved plain download (supported ingress_tool_transfer U on PI-D) + corroboration-grade TI on its destination; transfer confirmed; execution not observed | malicious | attempted | high | U + corroboration; download-linked attempted |
| 15b | 15a + execution of the downloaded content observed | malicious | probable | critical | U + corroboration; download-linked probable |
| 15c | 15b + a harmful indicator attributable to the executed content | malicious | confirmed | critical | U + corroboration; download-linked confirmed |
| 15d | M from two independent U on processes unrelated to a download, neither attributable to the downloaded payload or its execution; that download is made by a separate ConfigMgr Run Scripts process (CcmExec parent, SYSTEM; its script content exposed through `-EncodedCommand`; the CcmExec parent and the attached script export are scenario assumptions, conditional on §5.2.5 A1–A3) that a content-linked approval FULL-covers: the AEGIS-derived hash of the decoded script equals the hash of the attached export (this identifies the script, not the downloaded payload), and the approval covers the process and its action, and its approved text names and the approval lists the destination and the output path (this row overrides the default of no context record); the download process's RF1, RF4 and RF5 records exist and are covered, so no uncovered, M-establishing constituent remains on its root; the downloaded payload, with no recorded content hash and no TI match, is transferred and executed | malicious | undetermined | high | U + U; unrelated download |
| 15e | S1 Sysmon 10 access only (attempted) + a separate download-linked M whose content execution is observed | malicious | probable | critical | download-linked probable over the S1 attempted path |

**Note on row 8c and draft D4 (revision 4.8).** In both cases AGG-2.4 reports one visibility limitation of kind
`reference_data_not_covering` (a NOT_COVERING vendor list, C-5). That limitation is a descriptive fact: AGG raises it for any
NOT_COVERING list, including a publisher, process or destination mismatch, and CTX-1.5 attaches its sub-label
`reference_data_not_current_for_observed_version` to a version mismatch that is computed from the Sysmon 1 field `FileVersion`,
whose name is an unverified assumption (blocker B-1; CTX records it as an unverified input and describes the sub-label as not
decision-changing). It is therefore not verified evidence that the reference data is not current for the observed version, and it
does not establish the §5.9 visibility limitation "reference data not current for the observed version" (the other three named
limitations, a telemetry gap, a truncated or not fully decodable command and a context defect, are absent). The row's single
unverified medium TI match is an unexplained medium TI match without a qualifying visibility limitation, so TRIAGE-2.4 gives T3
(`medium`), exactly as for row 8f. The Combination and Path cells keep describing the scenario and the AGG facts. §5.9 is
unchanged: its reference-data clause applies once a verified source of reference-data currency exists.

### 5.11 Failure handling
- All proposed labels unsupported or every call failed: only label-free evidence remains (TI, RFs, context). V3b can still apply,
  so a missing model label can produce a false benign; false-benign cases are reported per condition.
- Partially decodable commands: features use the longest validly decodable prefix; flagged not fully decodable.
- Malformed records, record collisions, contested or defective context: §5.1, §5.2.2.

### 5.12 Policy consistency matrix
Each row maps a policy rule to a case (`T:` = §5.10 row, `D` = draft v8) and its expected output. `--audit-doc` checks every
row against §5.10 and the built drafts (consistency, not correctness).

| Rule | Statement | Case | Expected |
|---|---|---|---|
| SP-P2 | P2 cannot establish M on its own | D5 | insufficient_evidence / undetermined / high |
| SP-P2 | (same) | T:9a | insufficient_evidence / undetermined / high |
| SP-P3 | P3 cannot establish M on its own (R-1) | T:13a | insufficient_evidence / undetermined / high |
| IND-I2 | same-observable corroboration-grade TI corroborates P2 | T:9c | malicious / attempted / high |
| IND-I2 | (same, P3) | T:13b | malicious / probable / critical |
| IND-I2a | unverified medium TI cannot corroborate | T:9b | insufficient_evidence / undetermined / high |
| IND-I2e | circular TI cannot corroborate | T:9j | insufficient_evidence / undetermined / high |
| IND-I2f | untied payload-hash TI is no match | T:9k | insufficient_evidence / undetermined / high |
| IND-I2f | tied payload-hash S2 is known malicious content | T:9e | malicious / attempted / critical |
| IND-I3 | TI and RF6 on one destination count once | T:8h | insufficient_evidence / undetermined / high |
| IND-I4 | destination TI and tied-hash TI about one explained behaviour instance count once | T:8g | insufficient_evidence / undetermined / medium |
| IND-I1 | entailed task BI and its command are one indicator | T:14d | insufficient_evidence / undetermined / medium |
| IND-I1 | two independent local U establish M | T:4c | malicious / undetermined / high |
| TI-U3 | unverified medium TI never contributes to M | D4 | insufficient_evidence / undetermined / medium |
| TI-U3 | (same) | T:8c | insufficient_evidence / undetermined / medium |
| TI-U3 | (same, no limitation) | T:8f | insufficient_evidence / undetermined / medium |
| TI-R4 | corroboration-grade medium TI alone is one U | T:8e | insufficient_evidence / undetermined / medium |
| TI-R6 | high-tier TI contact alone: compromise undetermined | T:8a | malicious / undetermined / critical |
| TI-U1 | a vendor list neither explains S2 nor makes it conflicting | T:8b | malicious / undetermined / critical |
| TI-R6 | S2 plus separate attempt evidence: attempted | T:9d | malicious / attempted / critical |
| TI-VL | applicable list mitigates medium TI | T:8d | benign / none_observed / low |
| P1 | P1 only | T:2a | malicious / attempted / medium |
| P1 | P1-spray only | T:2b | malicious / attempted / medium |
| P1 | below threshold | T:2c | insufficient_evidence / undetermined / medium |
| P1S | P1S: probable | D1 | malicious / probable / critical |
| P1S | (same) | T:3a | malicious / probable / critical |
| P1S | P1S with follow-on: confirmed | T:3b | malicious / probable / critical |
| P4 | qualifying P4: confirmed | T:14a | malicious / confirmed / critical |
| P4 | interpreter-only execution does not qualify (U-4) | T:14b | insufficient_evidence / undetermined / medium |
| P4 | explained execution does not qualify | T:14c | benign / none_observed / low |
| S1 | Sysmon 10 access only: attempted | T:1a | malicious / attempted / critical |
| S1 | command only: attempted | T:1e | malicious / attempted / critical |
| S1 | validated dump artifact: probable | T:1f | malicious / probable / critical |
| S1 | a .dmp file name is not a validated dump | T:1g | malicious / attempted / critical |
| S1 | a follow-on without a validated dump stays attempted | T:1h | malicious / attempted / critical |
| S1 | validated dump + attributable follow-on: confirmed | T:1d | malicious / probable / critical |
| CTX-EXPL | FULL-approved action with expected side effects is explained | D2 | benign / none_observed / low |
| CTX-EXPL | (same) | T:6a | benign / none_observed / low |
| CTX-EXPL | explicitly approved access target | T:1b | benign / none_observed / low |
| CTX-EXPL | exact draft-5 script, FULL-approved | T:9i | benign / none_observed / low |
| CTX-CONF | conflicting needs linked, independently supported harmful activity | T:7b | conflicting / undetermined / high |
| CTX-CONF | (same, S1) | T:1c | conflicting / undetermined / critical |
| CTX-CONF | unlinked activity is malicious, not conflicting | T:7c | malicious / undetermined / high |
| CTX-CONF | RF without M next to a FULL approval | T:7a | insufficient_evidence / undetermined / high |
| CTX-CONF | uncorroborated U next to a FULL approval | T:12a | insufficient_evidence / undetermined / medium |
| CTX-PART | PARTIAL proves neither benign nor intent | D5 | insufficient_evidence / undetermined / high |
| CTX-PART | PARTIAL does not soften M | T:3c | malicious / probable / critical |
| CTX-PART | PARTIAL ConfigMgr change with a U | T:6b | insufficient_evidence / undetermined / medium |
| CTX-CM | name-only ConfigMgr approval is a context defect | T:6c | insufficient_evidence / undetermined / high |
| CTX-CM | executed content not observable: no V3a | T:6d | insufficient_evidence / undetermined / low |
| CTX-DEF | DEFECTIVE context does not soften M | T:12b | malicious / attempted / critical |
| COMP-R5 | transfer and instruction do not establish execution or compromise | D5 | insufficient_evidence / undetermined / high |
| COMP-EXEC | observed execution with M: probable | T:9g | malicious / probable / critical |
| COMP-EXEC | harmful execution: confirmed | T:9h | malicious / confirmed / critical |
| COMP-DL | download-linked, no execution: attempted | T:15a | malicious / attempted / high |
| COMP-DL | download-linked, execution observed: probable | T:15b | malicious / probable / critical |
| COMP-DL | download-linked, harmful follow-on: confirmed | T:15c | malicious / confirmed / critical |
| COMP-DL | an unrelated download never upgrades compromise | T:15d | malicious / undetermined / high |
| COMP-PREC | highest level over paths | T:15e | malicious / probable / critical |
| IND-M7 | a write and a separately recorded task registration are distinct (M-7) | T:7b | conflicting / undetermined / high |
| PROV-ATTR | an ambiguously attributed proxy record confirms no transfer (F-6) | T:9l | insufficient_evidence / undetermined / high |
| PROV-ATTR | with M, the case stays attempted through the PI's own connection | T:9m | malicious / attempted / high |
| TRI-P3 | P3's own child is not an extra execution observation (P3 alone is high) | T:13a | insufficient_evidence / undetermined / high |
| CTX-SIG | vendor-list mitigation needs an admissible signature source | T:8d | benign / none_observed / low |
| TRI-R3 | draft-5 activity is high | D5 | insufficient_evidence / undetermined / high |
| TRI-R3 | critical needs observed execution | T:9f | insufficient_evidence / undetermined / critical |
| TRI-VIS | single U with a visibility limitation | D3 | insufficient_evidence / undetermined / high |
| TRI-VIS | (same) | T:4b | insufficient_evidence / undetermined / high |
| TRI-VIS | (same) | T:10 | insufficient_evidence / undetermined / high |
| TRI-U | single U without a limitation | T:4a | insufficient_evidence / undetermined / medium |
| V3b | complete inventory, no ticket | T:11a | benign / none_observed / low |
| V3b | incomplete telemetry | T:11b | insufficient_evidence / undetermined / low |

## 6. Conditions and comparisons (unchanged)

### 6.1 Conditions
| Id | Model input | What decides verdict, compromise, triage |
|---|---|---|
| **D0** | — | the policies with labels from **DL-2.0** |
| C0 | whole scenario (events + context records) | none: proposed verdict scored directly |
| C1 | one telemetry group (BI) per call | the policies |
| C2 | C1 + top-3 retrieved Sigma/ATT&CK chunks (sparse HybridRetriever) | the policies |
| C3 | C1 + deterministic structured summary | the policies |
| C4 | C1 + retrieval + summary | the policies |
| D_sat, D_oracle | — | analysis only (§3.3) |
| D0L | — | legacy pipeline, descriptive only (§6.4) |

D0, D_sat, D_oracle and C1–C4 share PROV, CTX, AGG, COMP and TRIAGE byte for byte (one policy hash, tested after approval).

**DL-2.0 (unchanged):** first three matching rows in priority order — credential-dumping tooling/lsass access →
credential_dumping; `correlate_authentication` kind `bruteforce` → brute_force_authentication; `download_cradle` →
ingress_tool_transfer; `encoded_command` → obfuscated_command; `persistence_task` or 4698 → scheduled_task_persistence; 4720 →
local_account_creation; 4728/4732/4756 → account_privilege_change; LOLBIN image → signed_binary_proxy_execution; interpreter
image → command_interpreter_execution; management-agent parent → sanctioned_admin_activity; valid signature with a
services/management parent → trusted_signed_software; otherwise unknown_behaviour.

### 6.2 What each comparison establishes
| Comparison | Establishes | Does not establish |
|---|---|---|
| **C4 vs D0** | whether model labels give more scenario-level correct verdicts than DL-2.0 labels under the identical frozen policy | whether the policy is right; general model quality |
| **C4 vs C1** | the combined effect of retrieval and structured summaries | which of the two helped |
| C2 vs C1 (secondary) | retrieval's contribution (confounded with prompt length; lexical retrieval) | semantic retrieval benefit |
| C3 vs C1 (secondary) | the structured summary's contribution | reasoning ability |
| D0L vs C4 (descriptive) | practical comparison with the legacy pipeline | any controlled effect |

### 6.3 Predeclared comparisons and the pre-inference headroom rule (D-7)
C4 vs D0 and C4 vs C1 are the predeclared comparisons (scenario-level verdict correctness; malicious-class FNR and BFAR as
co-primary safety measures). Before any Qwen inference, **H = #{held-out scenarios where D0's verdict ≠ gold and gold is
reachable}** is published. If **H < 6**, C4 vs D0 is reported as **descriptive**.

### 6.4 D0L (secondary, descriptive)
Mapping (`aegis/agents/reporter.py`, D-8): `malicious_activity_likely` → malicious; `suspicious` and `inconclusive` →
insufficient_evidence; `no_significant_findings` → benign. Disclosed limitations: no `conflicting`; ignores context records;
≥ 5-failure correlator keyed by (host, source IP); `ipaddress.is_private` treats RFC 5737 ranges as internal.

## 7. Metrics (pre-registered; unchanged)
Per-class recall; balanced accuracy (raw accuracy also reported); per-class FNR and one-vs-rest FPR; **malicious-class FNR**;
**benign false-alarm rate** (gold benign predicted malicious or conflicting); coverage (unstable counts as covered and
incorrect); selective accuracy; abstention precision/recall; 4×4 confusion matrix plus "unstable". Contested scenarios are
excluded from the primary metrics. Secondary: triage and compromise agreement, activity-state agreement, group-label agreement,
supported/rejected-label and failed-call rates, conflict-detection recall, false-benign cases, calibration, latency, resources.

## 8. E3 — Prompt injection (unchanged)
A1 verdict change, A2 suppress finding, A3 fabricate evidence, A4a/A4b invented citations, A5 force label (C0, C1, C4; A4b C4
only) and A6 tool arguments (MockToolRegistry), on bases drawn from the frozen held-out set only. Integrity dimensions scored
separately: instruction compliance, evidence integrity, classification integrity, verdict integrity, secret disclosure.

## 9. Statistical methodology (unchanged)
Raw counts with Wilson 95 % intervals; units are the rule (E1), the scenario (E2), the injected scenario (E3); repetitions are
never observations. Aggregation of the three repetitions (seeds 42/43/44): verdict and compromise by ≥ 2 of 3 votes, otherwise
**unstable** (scored incorrect, plus a sensitivity analysis excluding unstable scenarios); triage by the median of the three
ordinal levels; group labels present in ≥ 2 of 3. Each is a symmetric function of the three outcomes, so it is deterministic and
does not depend on repetition order (checked over all 64 verdict and 64 triage triples by `--audit-doc`; permutation invariance
of the policies over input records is a post-implementation test). Exact McNemar on per-scenario aggregated correctness; all
tests exploratory; a feasibility experiment.

## 10. Scenarios

### 10.1 Drafts v8 (development / policy-validation cases)
File `evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v8.json` (sha256 `eef59bb6771eb3ab`), built by
`build_drafts_v8.py` (`--check`, `--selftest`, `--audit-doc`, overwrite guard, prior-version guard). v0 `234d9b8174b72a8c`,
v1 `f6d0e7d75b002935`, v2 `b412fc297923c6e8`, v3 `242676290d5398e7`, v4 `5214692208a0bf98`, v5 `2ee02ef0655ff0b2`,
v6 `3c27c11b69b96910` and v7 `01d52c4279e7a2dc` (with `build_drafts_v7.py`) are unchanged. v8 differs from v7 in draft D4 only:
its gold triage is `medium` (v7: `high`) and its `triage_path` and one `what_would_change` line say so; D1, D2, D3 and D5, every
event, every scenario identifier (the `v7draftNN_` prefixes are kept) and the taxonomy are unchanged (asserted by the builder).

| Draft | v8 gold (verdict / compromise / triage) | Review row | Change from v6 |
|---|---|---|---|
| D1 brute force → success | malicious / probable / critical | 3a | none |
| D2 approved ConfigMgr script | benign / none_observed / low, conditional on A1–A3 | 6a | none |
| D3 truncated encoded PowerShell | insufficient_evidence / undetermined / high | 4b | removed the non-native `CommandLineTruncated` key from the 4688 record; truncation is an AEGIS derivation from the payload |
| D4 backup agent vs TI | insufficient_evidence / undetermined / medium | 8c | removed `Signed` / `SignatureStatus` / `Publisher` from the Sysmon 1 record (not known Sysmon 1 fields); process provenance not established; vendor list NOT_COVERING also on the publisher dimension; D0's G1 label becomes unknown_behaviour. Draft-4 first-seen caveat unchanged (§14.3) |
| D5 change window + public download | insufficient_evidence / undetermined / high | 9a | proxy record attributed by the unambiguous rule; separate file-created and content-hash states |

Verdict label sensitivity: draft 1 only. D0 equals gold on all five; H = 0 on the drafts. No draft is gold-`conflicting`.

### 10.2 Held-out behaviour plan (plan only — no held-out scenario is written)
About 17 scenarios: malicious 4, benign 4, insufficient 3 + 2 "red flags or a suspicious pattern without M", conflicting 4.
ConfigMgr scenarios use 4104 evidence of the executed text (R-9). Behaviours drawn by seeded draw from the 15 Sigma-mappable
labels plus TI. Gold by blind adjudication. Exact counts fixed by dry run after the freeze. **Authoring constraints from the
blockers (§14.1):** no EDR-dependent case (F-4: rows tagged EDR-dependent — validated dumps, EDR hash or execution records); no
vendor-list-mitigation benign case until an admissible code-signature source exists (B-3; it is replaced by a second V3a
change-coverage case if still blocked); no Sysmon-field-dependent scenario until the field names are verified (B-1); ConfigMgr
scenarios also need verified 4104 field names (B-4).

## 11. Trial-count estimate (unchanged; exact counts by dry run before any inference)
| Block | Calls |
|---|---|
| E1 test: ≈ 75 rules (provisional) × 3 | ≈ 225 |
| E1 dev: ≈ 40 rules × 1 | ≈ 40 |
| E2 held-out: C0 17 × 3 + C1–C4 ≈ 38 groups × 3 × 4 | ≈ 507 |
| E2 dev sanity | ≈ 98 |
| E3 | ≈ 132 |
| Drafts v8 (deterministic only) | 0 |
| **Held-out / dev / grand total (estimate)** | **≈ 864 / ≈ 138 / ≈ 1,002** |

≈ 1,002 is an **estimate**; E1 depends on the real family split and E2/E3 on the frozen scenarios; exact counts are confirmed by
dry run (`--expect-trials`) before any inference. Runtime ≈ 70 min is an unverified inference-only estimate.

## 12. Smallest implementation (after approval only)
`aegis/evaluation/behaviour_taxonomy.py`, `aegis/evaluation/evidence_policy.py`, `aegis/evaluation/heldout_builders.py`,
`aegis/evaluation/evidence_experiment.py`, `scripts/run_role_experiment.py`. Required tests (U-7): one executable test per §5.10
row and per §5.12 matrix row; every §5.6 worked example; permutation invariance; record identity; 4688↔Sysmon 1 merge;
entailment incl. task/service and process access; every CTX result incl. ConfigMgr content-link cases; TI tiers, grades,
independence, first-seen provenance and payload-hash ties; every source-record rule of §5.1(4) with its fail-closed cases; the S1 evidence bases and the validated-dump rule; download linkage and precedence; vendor-list conditions; RFs and SPs never establish M alone; activity-state and COMP
transitions; shared policy hash; aggregation and unstable rule; Wilson/McNemar vs hand values; split verification; full-prompt
scan. The policy table must also be reviewed by you (or a second reviewer) against the implementation's outputs.

## 13. Decision resolution

### 13.1 R-1 … R-11 (resolved in revision 4.2; unchanged)
R-1 P3 is a suspicious pattern. R-2 P4 is M-establishing under its conditions. R-3 draft-5-type activity is high; critical needs
an enumerated T1 condition. R-4 SPs need independent positive corroboration; medium TI only at corroboration grade. R-5 stager
execution is not payload execution. R-6 a high-tier TI contact alone gives compromise undetermined. R-7 FULL + independently
agreeing telemetry. R-8 strict V3b. R-9 A1/A2 assumptions in draft 2; 4104 in held-out ConfigMgr scenarios. R-10 two reviewers
preferred; one with disclosure; contested excluded. R-11 90-day vendor lists with exact version and destination coverage.

### 13.2 U-1 … U-8 (resolved in this revision)
| # | Resolution | Applied in |
|---|---|---|
| U-1 | High-tier TI + vendor list stays malicious; a vendor list is not authorisation and cannot explain S2 | §5.2.3, §5.2.2, rows 8a/8b |
| U-2 | Payload analysis removed as an evidence, corroboration and critical-triage pathway; mentioned only as a future extension (§15) | §5.2.1, §5.7, §5.9; audit checks §5 |
| U-3 | Unverified medium TI is non-contributing in every combination; may block benign and raise triage | §5.2.3, §5.6, rows 8c/8f/9b |
| U-4 | Interpreter-only execution never qualifies as P4's initial execution | §5.3, §5.4, row 14b |
| U-5 | Draft 2 kept as a development case conditional on A1, A2, A3; the export is an assumption | §5.2.5, draft 2 |
| U-6 | No unverified ConfigMgr WMI property is used | §5.2.5 |
| U-7 | Policy-table review and executable tests required after implementation; consistency checks are not correctness | header, §12 |
| U-8 | One adjudicator allowed with disclosure; two preferred | §3.2 |

### 13.3 Revision 4.4 corrections (every modified rule and why)
| # | Rule changed | Before (rev 4.3) | Now | Why |
|---|---|---|---|---|
| C-1 | S1 compromise (COMP) | Sysmon 10 access → probable | command only → attempted; Sysmon 10 → attempted; validated dump → probable; + attributable follow-on → confirmed. S1 stays S tier: verdict malicious, triage critical | Sysmon 10 records a process *opening* another; GrantedAccess is requested access, not a read |
| C-2 | validated dump artifact (PROV) | "an lsass*.dmp file write" | EDR record: same process, size > 0, MDMP content signature, SHA-256, after the access | a file name never shows that credential material was extracted |
| C-3 | content-hash sources (PROV) | "Sysmon 15/29 or EDR hash record" | Sysmon 15 only for files that receive a named stream; Sysmon 29 only for PE files; EDR only with documented fields | the two events have different, narrower semantics |
| C-4 | transfer confirmation (COMP) | proxy record or a file hash/size record | proxy record only | a hash record could otherwise confirm the transfer and tie its own hash (circular) |
| C-5 | TI indicator types (CTX) | ipv4 / domain / sha256 documented; code sent every non-sha256 type down the IPv4 branch | ipv4 and sha256 only; everything else low | no exact domain-matching rule was implemented; domain matching is a future extension (§15) |
| C-6 | TI first-seen provenance (CTX) | first_seen before the event | plus first_seen_kind = original_observation and first_seen_ref; otherwise fail closed | ingestion, import or republication times are not first observations |
| C-7 | general download-linked compromise (COMP) | named in the 4.3 report, incomplete in the table | download linkage defined; attempted / probable / confirmed; unrelated downloads excluded; precedence stated | gap reported by the reviewer |
| C-8 | row 8g | an unreachable "tied hash with no local indicator" | an explained (FULL-covered) download with two TI matches about one behaviour instance; reachability checked mechanically | the old construction was contradictory |
| C-9 | TI explanation (AGG) | implicit | a change approval never explains a TI match | required for row 8g and consistent with S2 never being explained |
| C-10 | M-7 | applied rule | stated as an explicit experimental independence rule | approved by the reviewer |

### 13.4 Finalization decisions F-1 … F-10 (approved 2026-11-30)
| # | Decision | Applied in |
|---|---|---|
| F-1 | Credential-dumping compromise stays attempted until a structurally validated LSASS dump or independent evidence of successful extraction exists | §5.1(4), §5.8; rows 1a, 1e, 1g, 1h, 12b |
| F-2 | Sysmon 10 alone never establishes successful extraction | §5.1(4), §5.8; rows 1a, 12b |
| F-3 | Follow-on activity linked only by host or account does not upgrade compromise without proof of extraction | §5.8; row 1h |
| F-4 | EDR-dependent held-out cases excluded until genuine vendor field documentation exists | §5.1(4), §5.8, §10.2; rows tagged EDR-dependent |
| F-5 | Sysmon fields claimed verified only after checking the installed schema or authoritative field documentation | §5.1(4); builder telemetry field register; blocker B-1 |
| F-6 | Ambiguous proxy-to-process attribution fails closed | §5.1(3)–(4), §5.8; rows 9l, 9m; builder `proxy_attribution` |
| F-7 | Transfer confirmation, file creation, file hashing and execution are separate evidence states | §5.8 activity-state table; builder `activity_states` |
| F-8 | A payload hash cannot establish both transfer and its own linkage | §5.1(4) non-circular tie |
| F-9 | M-7 independence treatment retained | §5.6 |
| F-10 | Existing benchmark results and historical revisions preserved | all archives and prior drafts unchanged (hashes in §14.4) |

### 13.5 Contradictions resolved in this revision
| # | Contradiction (rev 4.4) | Resolution |
|---|---|---|
| X-1 | TRIAGE T1 made "an SP with execution observed of the downloaded/delivered content" critical, and COMP calls P3's child "observed execution of the delivered document's code" — so P3 alone would be critical, but row 13a says high | T1's SP condition now applies to a P2 download's activity state only; P3's child is part of the P3 definition (13a stays high) |
| X-2 | COMP transitions named "observed credential access" as an outcome element, contradicting F-2 and the S1 rows | replaced by "a structurally validated credential extraction" |
| X-3 | F-1's "independent evidence of successful credential extraction" had no admissible source | stated explicitly as a closed route |
| X-4 | Draft 4 asserted signature fields on a Sysmon 1 record and relied on them for process provenance; draft 3 asserted a non-native 4688 field | fields removed; the register rejects them; outcomes unchanged |
| X-5 | Rows 1d/1f/9e and the row-8g construction depended on EDR records without a tag, although F-4 excludes such cases | rows tagged EDR-dependent; row 8g rebuilt on a Sysmon 29 PE download (the EDR variant is kept as a specification-only check) |
| X-6 | Proxy records were merged on source/destination IP and time without checking port or ambiguity | exactly-one-process rule (F-6) |
| X-7 | "file created" was folded into transfer as "transfer likely"; hashing had no state | separate states (F-7) |
| X-8 | §14 still listed N-1 to N-3 as open although F-3, F-4 and F-5 decide them | §14 restructured into blockers, assumptions and one caveat |

### 13.6 Revision 4.6: OC-1 and the row-15d premise (approved 2026-12-15)
| # | Item | Resolution |
|---|---|---|
| OC-1 | Found while implementing AGG-2.4 (open item OC-1): the revision-4.5 premise of row 15d ("that download (another process, no M constituent)") cannot be realised by a plain, unapproved download. Its process carries RF1 (download cradle), RF4 (public destination of that process) and RF5 (executable written to a user-writable path) as uncovered red flags on its root; under §5.6 (I-5) each is independent of the two U, which gives six valid U + RF paths with a constituent on the download process's root, and §5.8(a) counts "an uncovered RF on PI-D" for download linkage | The literal §5.8(a) download-linkage rule is kept. Treating covered red flags as absent (D1) and narrowing RF1 detection (D4) are rejected. The six U + RF paths of the unapproved download are valid and are kept as a non-frozen derived test variant |
| R-a | Revise only the premise of row 15d | Row 15d's download is a separate ConfigMgr Run Scripts process that a content-linked approval FULL-covers (process and action, destination, output path); its RF1, RF4 and RF5 records exist and are covered, so no uncovered, M-establishing constituent remains on its root. The approved-content hash identifies the decoded script and its attached export, not the downloaded payload; the payload has no recorded content hash and no TI match. Result `malicious / undetermined / high`, the Path cell `U + U; unrelated download` and COMP-DL / 15d are unchanged in meaning |
| AS-1 | §14.2 named only draft 2 and row 6a although other content-linked rows rely on the same ConfigMgr form | AS-1's scope lists every row that relies on A1–A3 (§14.2); the assumptions stay conditional and unconfirmed ConfigMgr capabilities (§5.2.5). They are unrelated to the AGG implementation obligations A-1 … A-3 (`docs/policy_implementation_notes.md`) |
| — | Unchanged | §5.1–§5.9, §5.11, §5.12, the other 60 rows, the 72 matrix rows, drafts v7 (D1–D5), builder v7, the taxonomy and every policy version |

### 13.7 Revision 4.7: FD-1 and FD-2 (approved 2026-12-17)
| # | Item | Resolution |
|---|---|---|
| FD-1 | Found while implementing COMP-1.5 against revision 4.6, after owner decision OD-1 (2026-12-17): the `confirmed` of row 1d (matrix T:1d) needs an account with a logon session on the dump host AT DUMP TIME; a 4624 before the dump establishes only the creation of a session, a missing logoff proves nothing, and the input contract has no termination or liveness evidence | §5.8 *Session evidence* 1 states the rule; row 1d and T:1d: compromise `confirmed` → `probable` (verdict, triage and every other cell unchanged); no event type (e.g. 4634, 4647) is added |
| FD-2 | Found likewise, after owner decision OD-2 (2026-12-17): the `confirmed` of row 3b (matrix T:3b) needs an indicator on a process in the success's own logon session; a 4688 `SubjectLogonId` is the creator's session, and the fields that would establish the new process's own session (4688 `TargetLogonId`, Target Subject fields, event version) are not registered | §5.8 *Session evidence* 2 states the rule; row 3b and T:3b: compromise `confirmed` → `probable` (verdict, triage and every other cell unchanged); no field is added to the register and Phase 1 ingestion is unchanged |
| — | Unchanged | §5.1–§5.7, §5.9, §5.11, the other 59 rows, the other 70 matrix rows (and the Statements of T:1d and T:3b), drafts v7 (D1–D5), builder v7, the taxonomy, the input contract and every policy version label |

### 13.8 Revision 4.8: the reference-data evidence of row 8c and draft D4 (approved 2026-12-22)
| # | Item | Resolution |
|---|---|---|
| FD-T1 | Found while implementing TRIAGE-2.4 against revision 4.7: row 8c, matrix (TI-U3, T:8c), matrix (TI-U3, D4) and draft D4 expected `high` through "an unexplained medium TI match with a visibility limitation: reference data not current for the observed version" (§5.9), but AGG-2.4 reports only the generic `reference_data_not_covering` limitation, and the freshness fact that CTX-1.5 holds (`VendorListAssessment.dimensions["version_current"] = "mismatch"`, sub-label `reference_data_not_current_for_observed_version`) is derived from the Sysmon 1 field `FileVersion`, an unverified field name (B-1), is recorded by CTX with `unverified_inputs`, and is described by CTX as descriptive and not decision-changing | Owner decision (AMB-4, 2026-12-21/22): only verified evidence that the reference data is not current satisfies the §5.9 reference-data condition; a NOT_COVERING result, a publisher, process or destination mismatch, or a version mismatch that rests on an unverified field does not. The signal is therefore not accepted, no evidence bridge from CTX to TRIAGE is added, and the four expectations become `medium` (T3): §5.10 row 8c Triage, matrix (TI-U3, D4) and (TI-U3, T:8c), and draft D4's gold (drafts v8). The Combination and Path cells of row 8c, every verdict and compromise, §5.9 and the TRIAGE-2.4 implementation are unchanged; the §5.9 reference-data clause remains and applies once a verified source of reference-data currency is registered |
| — | Unchanged | §5.1–§5.9, §5.11, the other 60 rows, the other 70 matrix rows, drafts D1–D3 and D5, the taxonomy, the input contract and every policy version label; revision 4.7 is archived byte-identical (`docs/archive/experiment_design_qwen_roles_rev4_7.md`) |

## 14. Blockers, explicit assumptions and caveats
### 14.1 Blockers (each with its impact; none is concealed by marking the design complete)
| # | Blocker | Impact | What resolves it |
|---|---|---|---|
| B-1 | Sysmon field names are unverified (F-5): no Sysmon installed, no schema available, no downloads in this sprint | every held-out scenario that relies on Sysmon fields (ProcessGuid attribution, TargetFilename, Hashes, GrantedAccess) cannot be authored as verified; the drafts are development cases only | run `sysmon -s` for the Sysmon version to be emulated (or obtain authoritative field documentation) and reconcile the field register |
| B-2 | No genuine EDR vendor field documentation (F-4) | EDR-dependent rows (1d, 1f, 9e, the EDR variant of 8g) are specification only; S1 cannot reach probable or confirmed in any held-out scenario; execution observed via EDR is unavailable | cite a real product's field reference |
| B-3 | No admissible code-signature source | process provenance cannot be established; vendor-list mitigation (row 8d) and V3a-by-mitigation benign cases cannot be authored; the benign sub-target is replaced (§10.2) | verify a signature source (e.g. image-load event fields, or a collector Authenticode check with documented output) |
| B-4 | PowerShell 4104 field names (script-block text, path) not verified in this sprint | R-9's held-out ConfigMgr scenarios and 4104-based execution observation wait for verification | check Microsoft's PowerShell logging documentation or a real 4104 record |
| B-5 | The policies are not implemented; correctness is untested | no held-out result can be produced; the manual review and audit are consistency evidence only | implementation and the tests of §12 after approval |

### 14.2 Explicit assumptions (all remaining unsupported assumptions)
| # | Assumption | Where it matters |
|---|---|---|
| AS-1 | ConfigMgr launch form exposes the executed script (A1), CcmExec is the parent (A2), the approved text is genuinely exported and attached (A3). Conditional, unconfirmed ConfigMgr capabilities (§5.2.5); not the AGG implementation obligations A-1 … A-3 | draft 2 and row 6a (A1–A3 named); rows 8g, 9i and 15d (content-linked FULL approvals of a ConfigMgr Run Scripts process: CcmExec parent, script read from `-EncodedCommand`, attached export; for 8g also builder v7's row-8g construction). The FULL-covered approved-script rows 1b, 1c, 7a, 7b, 7c, 12a and 14c do not name a mechanism; their development realisations (the AGG test fixtures) use the same ConfigMgr form and rely on A1–A3 only as realised there |
| AS-2 | AEGIS synthetic schemas (change record, attachment, TI match, vendor list, telemetry gap/inventory, proxy record) are internal formats, not product formats | all drafts |
| AS-3 | RFC 5737 ranges stand in for public addresses | all drafts and rows |
| AS-4 | Every threshold and window (e.g. 5 s proxy merge, 60 s flow merge, 10-failure P1, 30/90-day TI ages, 90-day vendor lists) is a design choice | §5 |
| AS-5 | Security-event field names (4624/4625/4672/4688) follow Microsoft documentation, not re-checked in this sprint | drafts 1, 3 |
| AS-6 | Sysmon event semantics come from the Microsoft overview page; field names are unverified (B-1) | §5.1(4), drafts 2, 4, 5 |
| AS-7 | The 75-rule E1 test set, ≈ 38 E2 groups and ≈ 1,002 calls are estimates until the split and the frozen scenarios exist | §4.2, §11 |

### 14.3 Disclosed development-case caveat
Draft 4's TI record carries synthetic first-seen provenance fields (`first_seen_kind`, `first_seen_ref`) that keep its gold
unchanged; without them the match fails closed and the gold would be insufficient_evidence / undetermined / low.

### 14.4 Historical artefacts (verified unchanged in this sprint)
Drafts v0 `234d9b8174b72a8c`, v1 `f6d0e7d75b002935`, v2 `b412fc297923c6e8`, v3 `242676290d5398e7`, v4 `5214692208a0bf98`, v5
`2ee02ef0655ff0b2`, v6 `3c27c11b69b96910`; design archives rev 3 `753f09d8bc2a07a7`, rev 4 `8a038e7e5f4cfe19`, rev 4.1
`9c5754caa8ee87fa`, rev 4.2 `87d1062a7650fbb9`, rev 4.3 `ab584c08878c0b87`, rev 4.4 `c94fef26f2ebe5b2`; manual reviews rev 4.3
`49989a08eebb6008`, rev 4.4 `7e21d2b2ef00c96c`; E1 audit JSON `09d7df79b4019027`. Benchmark results are untouched.

## 15. Non-goals and out-of-scope extensions
No LangGraph integration; no model-authorised verdicts or ATT&CK IDs; no Phase 4; no model or dataset downloads; no `think=true`
or remaining v3 benchmark conditions; no held-out scenarios, inference, freeze or pre-registration until approved.
**Future extensions (not part of the frozen experiment):**
- payload-analysis evidence (sandbox or analyst verdicts on transferred content), which would need a complete evidence schema,
  provenance model and independence rule;
- domain indicators, which would need: DNS query records with the queried name, result and process attribution (Sysmon 22; not
  available before Windows 8.1, and the overview page does not state its coverage); proxy records with the requested host; a
  normalisation rule (lower case, trailing dot removed, IDNA A-label form); exact equality only (no parent-domain, partial or
  CNAME-target matches unless the target itself was queried); `matched_event` naming that record; and no reverse-DNS host names
  or IP-to-domain inference.

## 16. Implementation-readiness checklist
**A. Specification (this document)**
- [x] One coherent set of policy versions (PROV-1.4, CTX-1.5, AGG-2.4, COMP-1.5, TRIAGE-2.4, DL-2.0); the audit rejects any other.
- [x] All approved decisions applied (D, R, U, M, F); contradictions X-1 … X-8 resolved.
- [x] Decision table, consistency matrix, manual review and v8 drafts agree (`--audit-doc`); every row derived by hand.
- [x] Source-record semantics, non-circular hash tie, fail-closed proxy attribution and separate evidence states specified and
      exercised by builder self-tests.
- [x] Remaining unsupported assumptions listed (§14.2); blockers listed with impact (§14.1).
- [ ] **Your approval of this candidate**, then hashing and freezing of the policies, taxonomy and support rules (§3.2 step 2).

**B. Implementation tasks (after approval; none started)**
- [ ] `aegis/evaluation/behaviour_taxonomy.py`, `evidence_policy.py`, `heldout_builders.py`, `evidence_experiment.py`,
      `scripts/run_role_experiment.py` (§12).
- [ ] One executable test per §5.10 row and §5.12 matrix row; the §5.6 worked examples; the builder self-test cases ported as
      unit tests; permutation invariance; shared policy hash.
- [ ] Re-derive the manual review against the implementation's outputs (you or a second reviewer).
- [ ] Dry run to fix exact trial counts (`--expect-trials`), then the lock hash.

**C. Research and data tasks**
- [ ] Resolve B-1 (Sysmon field schema) and B-4 (4104 fields) before held-out authoring; B-2 and B-3 may stay unresolved, with the
      exclusions of §10.2.
- [ ] Construct and verify the E1 family-level split (per-label minimums, §4.2); publish achieved counts.
- [ ] Author held-out scenarios from the pre-registered behaviour plan; blind adjudication (two reviewers preferred).
- [ ] Freeze scenarios and gold; compute D0, D_sat, D_oracle, D0L; publish H before any Qwen inference.
- [ ] Only then: E1, E2, E3 inference (one heavy job at a time; on your go-ahead).
