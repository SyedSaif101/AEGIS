# Experiment design: constrained roles for qwen3:4b — revision 4 (PROPOSAL; not implemented, not run, not frozen)

**Status:** revised 2026-11-30 after the independent read-only audit of revision 3. Nothing here is implemented, executed or
pre-registered. No inference was run. Revision 3 is archived unchanged at `docs/archive/experiment_design_qwen_roles_rev3.md`.

**What revision 4 corrects** (each item points to its section):
- **Critical 1 — context applicability (§5.2).** A context record must cover the observed action on every *required*
  dimension (host, time, principal, mechanism, action identity, destination/path/content, deployment id where observable).
  An undeclared dimension is never a wildcard. A signature + `services.exe`/management parent is *process provenance* only.
  An unrelated change can never downgrade malicious evidence. `conflicting` now requires legitimate context that FULLY covers
  the very behaviour the malicious evidence concerns.
- **Critical 2 — independence (§5.1, §5.6).** Independence is defined by behavioural provenance (process identity, behaviour
  instances, entailment, shared observables), not by event ids. Cross-provider duplicates, re-ingested records, a command and
  its direct consequences, and several statements about one destination no longer count more than once.
- **Critical 3 — C4 vs D0 headroom (§3, §6).** Disclosed and handled: two research-design options; recommended option A
  treats the five drafts as development/policy-validation cases, freezes the deterministic baseline before a held-out set is
  authored, and adds a pre-registered headroom analysis (D_sat, D_oracle) reported before any Qwen inference.
- **Major issues:** complete taxonomy and support rules for all 21 labels (§5.3); all patterns specified (§5.4); red-flag
  counting unit (§5.5); compromise rules for every malicious path (§5.8); failure handling (§5.11); drafts 4 and 5 re-derived
  (§10); D0L pre-registered and its limitations disclosed (§6.4); E1 split specification and corrected sensitivity (§4);
  repeat aggregation and metric naming (§7, §9).
- **Policy versions:** PROV-1.0, CTX-1.0, AGG-2.0, COMP-1.0, TRIAGE-2.0, DL-2.0 (proposed). AGG-1.0, TRIAGE-1.0 and DL-1.0
  were never frozen and are superseded.
- **Every threshold in this document is an experimental design choice (marked DC)**, not a SOC standard.

## 1. Research question and invariants (unchanged)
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

## 3. Research-design options and data discipline

### 3.1 The headroom problem (disclosed)
The five drafts were written together with the policies. D0 (deterministic labels under the same policy) reproduces the
expected verdict of **all five v2 drafts** (it did for v1 too). On these drafts a model can tie or lose against D0, never
win: C4 vs D0 could only detect harm. More generally, because a model label counts only when its deterministic support rule
holds (§5.3), a model cannot add malicious evidence that a labeller assigning *every* supportable label would miss. It can
beat D0 only where DL-2.0 fails to emit a supportable label that changes the verdict (recall headroom), or where DL-2.0 emits
a supported label on behaviour that the scenario's gold treats as not malicious (precision headroom).

### 3.2 Option A — independent held-out evaluation (recommended)
1. The five drafts (v2) become **development / policy-validation cases**. They are evaluated by the deterministic systems
   (D0, D_sat, D_oracle, D0L), need no inference, and are never reported as confirmatory results.
2. After your approval, **freeze** PROV-1.0, CTX-1.0, AGG-2.0, COMP-1.0, TRIAGE-2.0, DL-2.0, the taxonomy and the support
   rules (hashes) **before** any held-out scenario is authored.
3. Author the held-out set from a **pre-registered behaviour plan** (§10.2) fixed before authoring. The authoring tools must
   not import the D0 / aggregation code, and D0 is not computed for any held-out scenario until gold is frozen.
4. **Independent adjudication:** you (or another reviewer) assign the oracle behaviour labels and the gold verdict, compromise
   and triage for every held-out scenario, blind to D0 output. Author/adjudicator disagreements are resolved and logged
   before the freeze. The adjudicator may also flag *policy disagreement* (the frozen policy gives a verdict the adjudicator
   considers wrong); that is recorded as policy-validity data and does not change gold. The scenario's generative narrative
   ("what actually happened") is recorded separately as *world truth* for secondary analysis.
5. Freeze scenarios and gold (hash). Then compute D0, D_sat, D_oracle and D0L (no inference) and publish the headroom figure
   (§6.3) in a pre-registration addendum **before** any Qwen inference.
6. Only then run Qwen conditions.
7. **Prohibition:** scenarios are never selected, edited or rejected because of D0's or any model's output, and are never
   designed to make Qwen outperform D0.

*Residual limitation of A:* the scenario author is the same AI assistant that wrote DL-2.0, so knowledge of DL coverage can
bias authoring even without running D0. Mitigations: the behaviour plan is fixed in advance, and your adjudication is blind.
The stronger mitigation, externally sourced telemetry, is out of scope for now (no dataset downloads).

### 3.3 Option B — narrower feasibility study
Keep the current drafts plus ~12 new scenarios authored as before. C4 vs D0 becomes **descriptive** (and non-inferiority in
wording only: with ~17 scenarios no meaningful non-inferiority margin can be tested). No claim of superiority over the
deterministic system. C4 vs C1 remains the only inferential comparison. Faster, but the C4 vs D0 question is not answered.

### 3.4 Comparison and recommendation
| | Option A | Option B |
|---|---|---|
| Answers "do model labels add value over deterministic labels?" | yes, if headroom exists (reported before inference) | no (descriptive only) |
| Independence of gold from D0 | blind adjudication; baseline frozen first | none |
| Extra effort | freeze step + your adjudication of ~17 scenarios | none |
| Risk | headroom may turn out small → C4 vs D0 reported descriptively by a pre-registered rule (§6.3) | the primary comparison stays mechanically one-sided |

**Recommendation: Option A.** It is the only option under which a C4-vs-D0 result could mean anything, and its failure mode
(small headroom) is detected and declared before inference rather than discovered afterwards.

### 3.5 Data discipline (unchanged in substance)
- Development material: the 10 existing synthetic scenarios, the run-3 items, the E1 dev partition, and (option A) drafts v2.
- No held-out item is used to tune prompts, taxonomy, support rules or policies.
- The E2/E3 scenarios, prompts and policies are AI-authored; your review and adjudication are the main mitigation.

## 4. E1 — Behaviour classification with deterministic ATT&CK resolution

### 4.1 Weak labels (unchanged)
Sigma ATT&CK tags are author-assigned **weak labels**. E1 measures **agreement with weak labels mapped to the taxonomy**;
every table carries that caption and no E1 figure is called accuracy. Untagged rules (133) are excluded; tagged rules with no
taxonomy label (588 of 1,244) get gold `unknown_behaviour`.

**Label coverage:** 15 of the 16 malicious-indicative labels have Sigma gold. `known_malicious_indicator` (TI-derived) has no
Sigma mapping and is not tested in E1. The test partition is therefore ≈ 4 rules × 15 labels + ≈ 15 `unknown_behaviour` =
≈ 75 rules (unchanged 225 calls).

### 4.2 Serialized input and leakage audit (rule body unchanged; corrections below)
Format `E1-INPUT-v1` and the masking rules are unchanged from revision 3 (archived §E1.2). Audit output
`evaluation/audits/e1_leakage_audit_v1.json` (sha256 `09d7df79b4019027`) is kept unchanged. Verified from code and output:
0 T-IDs, `attack.*` tags, own/related rule ids or filename stems in any serialized field; URLs (11) and UUIDs (39) only as
detection content; no nested label-bearing values; all Sigma tags exist in the KB; 0 identical inputs; 0 duplicate rule ids.

**Corrections to the revision-3 residual table:** the table omitted the *revoked/deprecated name* row. Residual hits
(rules): title 166, description 200, log source 1, detection 198, false positives 25. Inspected examples are exempt artefact
words that are also revoked sub-technique names (PowerShell, Rundll32, MSHTA, Scripting, sudo, source). They are evidence
words, kept by design, and fall under the artefact-name stratum.

**Remaining leakage (reported, not hidden):** 184 rules contain words of their own gold label; variant spellings survive
exact-name masking; `[MASKED]` signals a masked name; ATT&CK software names remain. Results are stratified accordingly. The
label-word and software strata use substring matching on AI-chosen word lists and are approximate.

### 4.3 Families and near-duplicate threshold (corrected)
Families = transitive connected components of `related` links (including ids absent from the corpus) + same-log-source
detection-token Jaccard ≥ t + identical normalized titles (0 such pairs) + identical serialized inputs (0).

The revision-3 table's 0.7 row came from the audit's sensitivity block, which unions each threshold on top of the
already-built 0.6 families. **That block is wrong for thresholds above 0.6.** Correct values are recomputed from scratch by
the read-only script `evaluation/audits/e1_threshold_sensitivity.py` (prints only):

| Threshold t | Jaccard edges | Families | Largest five | Rules in families ≥ 10 |
|---|---|---|---|---|
| `related` only | 0 | 1,231 | 12, 7, 5, 4, 4 | 12 |
| 0.4 | 203 | 1,139 | 16, 14, 13, 12, 11 | 66 |
| 0.5 | 102 | 1,174 | 14, 12, 11, 7, 6 | 37 |
| **0.6 (DC, proposed)** | 35 | **1,210** | 12, 7, 5, 4, 4 | 12 |
| 0.7 *(stored audit value 1,210 is wrong)* | 15 | **1,224** | 12, 7, 5, 4, 4 | 12 |
| 0.8 | 9 | 1,225 | 12, 7, 5, 4, 4 | 12 |
| 0.9 / 1.0 | 5 | 1,227 | 12, 7, 5, 4, 4 | 12 |

The rev-2 label-derived merge (rejected) measures 368 families, largest 688, 811 rules in families ≥ 10 (revision 3 printed
373 / 685 / 808 from an earlier run). **0.6 is a design choice for this corpus**: large components are stable from 0.6 to
1.0 and grow below 0.6; it is not a universal similarity standard. Near-duplicates across *different* log sources are caught
only via `related` (limitation).

### 4.4 Split — implementation requirements (not implemented; after approval)
1. **Unit:** the family (component above). Untagged rules are excluded before splitting.
2. **Deterministic seeded assignment:** families sorted by (rarest gold label in the family, family membership hash); seed
   fixed in the pre-registration; greedy stratified allocation targeting ≈ 4 test rules per Sigma-mappable label and ≈ 15
   `unknown_behaviour`, with every label also present in dev where feasible. A family is assigned whole.
3. **Membership hashes:** sha256 of the sorted rule-id list of each partition, and sha256 of every rule's serialized input,
   recorded in the pre-registration.
4. **Verification against the resulting partition files (not a union-find tautology):** reload the partition files,
   recompute every `related` edge, every same-log-source Jaccard ≥ 0.6 edge and every identical-title/input edge from the raw
   rules, and assert that **no edge has endpoints in different partitions** and no rule appears in both. As a sensitivity
   check, report (do not enforce) the number of Jaccard ≥ 0.5 edges crossing partitions.
5. **Full-prompt scan:** serialize the *complete* model input (system text, instructions, taxonomy list, output schema, the
   rule input) for every E1 item and scan it for T-IDs, `attack.*` tags, own/related rule ids, filename stems, and URLs/UUIDs
   outside the detection block. The taxonomy label names are present in every prompt by design and are excluded from the
   label-word stratum.
6. **Freeze** the serializer, the prompt template and the item list (hashes) before any held-out E1 inference; a changed
   hash invalidates the run.

## 5. E2 policies (proposed; frozen only after approval)

Processing order (each stage consumes only earlier stages):
**PROV-1.0** canonicalise records → **CTX-1.0** evaluate context → labels (model or DL-2.0) → support check → indicators
→ explanation → malicious evidence M → **AGG-2.0** verdict → **COMP-1.0** compromise → **TRIAGE-2.0** priority.
Triage reads the verdict class only where stated; the verdict never reads triage.

### 5.1 PROV-1.0 — records, process identity, behaviour instances, provenance

**Record validity.** A record that fails `NormalizedEvent` validation, or whose timestamp lacks a timezone, is *malformed*:
it is excluded from correlation and counted in a `malformed_records` field (never silently dropped).

**Record identity and de-duplication** (applied before any counting):
1. `(host, channel or provider, EventRecordID)` when present;
2. else `(provider, record_ref)`;
3. else a canonical content hash of all fields except `event_uid`, `record_ref`, `dataset`. Equal hashes within one provider
   are counted once and flagged *possible duplicate*.

Duplicates and re-ingested records therefore never inflate any count or threshold.

**Process identity (PI).** PID alone is never an identity.
1. Sysmon `ProcessGuid` (per host) when present.
2. Else `(host, PID, start timestamp, image)` taken from the latest process-creation record of that host and PID at or
   before the record's time, provided no termination record (4689 / Sysmon 5) of that PI precedes it and the image matches
   the record's process name (PID-reuse guard).
3. Else an explicit **UNANCHORED** identity `(host, PID, image, UNANCHORED)`. An unanchored PI cannot be linked to any other
   PI, cannot anchor a pattern, cannot be entailed and cannot corroborate; it is its own provenance root.

**Cross-provider equivalence (DC):** a Security 4688 and a Sysmon 1 record describe **one** process start when host, PID,
image path (case-insensitive) and command line (when both carry one) are equal and |Δt| ≤ 2 s. The Sysmon GUID becomes the
PI. The two records are kept as sources of one behaviour instance.

**Behaviour instance (BI)** — the unit of evidence and of model classification (one telemetry group per BI):

| BI type | Identity | Merging (DC) |
|---|---|---|
| process start | PI | 4688 ↔ Sysmon 1 as above |
| network flow | (PI, dest IP, dest port) | records ≤ 60 s apart merge; a proxy/HTTP record with the same (source IP, dest IP, dest port) within 5 s merges into the flow |
| file write | (PI, target path) | repeated writes merge |
| registry set | (PI, key, value name) | repeated sets merge |
| authentication window | (target host, source IP, account) failures within one P1 window | each success is its own BI |
| service / task creation | (host, service or task name) | 7045 ↔ 4697 merge |

Counts inside a BI are recorded (e.g. "12 attempts", "20 connection records") but a BI contributes **at most one**
indicator of each kind.

**Entailment.** A network, file or registry BI is *entailed* by its PI's command when the destination IP/host, file path or
registry key appears literally in the plain or decoded command of that PI (§5.11 for partially decodable commands).

**Provenance root.** Process-start indicators: `PI:<id>`. An entailed network/file/registry BI: its PI's root. A
non-entailed BI of the same process: its own root `BI:<id>` (a distinct behaviour). Authentication patterns: the pattern
itself. **Observable:** network-related indicators (TI tier, RF4, RF6) also carry `OBS:<destination>`.

**Ordering.** All stages operate on records sorted by `(timestamp, provider, channel, EventRecordID, event_uid)`. Every output
must be invariant under permutation of the input (property test after approval).

### 5.2 CTX-1.0 — context records and applicability

**Context kinds** (never classified by the model; C3/C4 summaries may show their *structured* fields; free text is shown
only as quoted untrusted text):

| Kind | Required fields | Optional dimension fields |
|---|---|---|
| `change_record` | change_id, status, window_start, window_end, scope_hosts, mechanism | scope_principals, mechanism_images, approved_actions[ {action_type, script_sha256 or command_exact or installer_image, deployment_id, run_as, approved_destinations, approved_paths} ] |
| `threat_intel_match` | feed, indicator, indicator_type, match_type, matched_on, matched_event, last_seen, confidence, source_reliability, shared_infrastructure | first_seen, sightings, threat_tags |
| `telemetry_gap` | host, missing[], gap_start, gap_end | note |
| `endpoint_reference` | publisher, process, list_version, covers_versions[], endpoints[] | — |
| `agent_execution_log` | host, timestamp, ScriptGuid, ScriptHash | RunAs, State |

**Required matching dimensions per behaviour instance** (an undeclared required dimension is **never** a wildcard):

| BI covered | Required dimensions |
|---|---|
| process start | status = approved; host ∈ scope_hosts; time ∈ window; **principal** ∈ scope_principals; **mechanism** (parent or image ∈ mechanism_images); **action identity** (sha256 of the decoded or plain command text ∈ approved script_sha256, or command_exact, or installer image for installs); **deployment id** = an `agent_execution_log` ScriptGuid with matching ScriptHash within 60 s before the start, *when such a log exists for the host* (otherwise "not observable", not required) |
| network flow | the flow's PI is FULL-covered **and** the destination is entailed by the approved exact action or listed in approved_destinations; *or* an applicable `endpoint_reference` (below) lists the destination |
| file write / registry set | the PI is FULL-covered **and** the path/key is entailed by the approved action or listed in approved_paths |
| authentication | host, window, account ∈ scope_principals and source ∈ approved_sources (penetration-test style records) |

**Endpoint reference applicability:** the list applies to a network BI only if its publisher equals the PI's valid signature
publisher, its process equals the PI's image name, and the PI's FileVersion (major.minor) is in covers_versions. Then the
destination listed → FULL; not listed → CONTRADICTED (→ RF6). A list that does not cover the observed version is
**NOT_COVERING**: it yields neither coverage nor RF6, and it is recorded as a reference-data visibility limitation.

**Applicability results and their effects** (evaluated per record per BI):

| Result | Condition | Effect |
|---|---|---|
| **FULL** | every required dimension declared and matching | may explain indicators on that root (§5.7); covers red flags that are entailed by the approved exact action or explicitly approved destinations/paths; makes an unexplained M constituent on that root **conflicting**; counts as positive legitimate context for benign |
| **PARTIAL** | host, time, status and mechanism (if declared) match; ≥ 1 required dimension undeclared; no mismatch | **no effect on the verdict** (no explanation, no conflicting, no benign corroboration); recorded |
| **CONTRADICTED** | host, time, mechanism match; a declared dimension mismatches (principal, action hash, destination, path) | no benign effect; **RF7** on the root (RF6 if the mismatch is a destination) |
| **UNRELATED** | host, time or mechanism mismatches | no effect |
| **NOT_APPROVED** | status ≠ approved | no benign effect; recorded |
| **DEFECTIVE** | missing required field, unparsable value, or contested (two records with the same change_id disagree on status or window) | no benign effect; the record counts as a context defect (visibility limitation for triage when it would otherwise have been evaluated) |

**Process provenance (PPV).** A valid signature (`SignatureStatus = Valid`) of a named publisher plus a `services.exe` or
management-agent parent establishes that the binary is the publisher's software. It is required for endpoint-list
applicability and is recorded. **It never establishes that the observed action was approved**, never explains an indicator
and never makes a verdict conflicting or benign.

**Fail-safe asymmetry:** a defective or partial record can never create benign evidence; a defective TI record is tier `low`
(no weight); a defective telemetry-gap record is still treated as a gap (conservative toward `insufficient_evidence`).
Several TI records for one observable: the highest tier counts, capped at medium if any record marks shared infrastructure
true; the disagreement is recorded.

**When context produces `conflicting` (precise):** M is established (§5.7) **and** at least one M constituent sits on a
provenance root (or observable) that is FULL-covered by legitimate context, **and** that constituent is not explained. In
words: the exact action is authorised, yet strong or pattern-level malicious evidence concerns that same action. Context
that is PARTIAL, CONTRADICTED, UNRELATED, NOT_APPROVED or DEFECTIVE never produces `conflicting`.

**Worked examples:**

| Example | Applicability | Verdict path |
|---|---|---|
| **Approved SCCM** (draft 2): change declares SYSTEM, ccmexec.exe, the script hash and deployment id; Scripts.log confirms | FULL | encoded-PowerShell U explained → V3 benign |
| Same, but the change declares no principal or script | PARTIAL | U unexplained → insufficient_evidence |
| Same, but the decoded script hash is not the approved one | CONTRADICTED → RF7 | U + RF7 on one root → insufficient_evidence, triage high |
| **Legitimate backup agent:** valid signature, services.exe parent, vendor list covering 9.4 contains the destination | network BI FULL (endpoint list) | no indicator → V3 benign; a MEDIUM TI hit on that destination is explained (decision D-5); a HIGH TI hit (S2) is never explained → conflicting |
| Backup agent with a list covering only 9.3 (draft 4) | NOT_COVERING; change for the installer is UNRELATED to the agent's sync | MEDIUM TI alone → insufficient_evidence, triage high |
| **Signed binary performing an unapproved action:** Microsoft-signed `rundll32.exe` started by `services.exe` loads a DLL that a different process wrote to `C:\Users\Public` | PPV only; no record covers it | `signed_binary_proxy_execution` U + RF5 on a different root → M → **malicious** |
| PsExec-style service (`PSEXESVC.exe`, Sysinternals-signed, parent services.exe) runs `cmd /c` after a type-3 logon from another host | PPV only | lateral-movement U + independent indicators → malicious; signature does not downgrade |
| **Strong evidence during an unrelated change:** approved WSUS patch window on ws44 (mechanism wuauclt/TrustedInstaller); `rundll32 comsvcs.dll MiniDump` on lsass by another process | UNRELATED (mechanism and action differ) | S1 → **malicious**, compromise probable, critical |
| Approved red-team engagement that FULLY covers the exact dumping tool hash, host, account and window | FULL | S1 on a covered root (S never explained) → **conflicting**, critical (decision D-3) |

### 5.3 Taxonomy (21 labels) and support rules

**General rules.** A proposed label (model or DL-2.0) is a **candidate**. A malicious-indicative candidate is **supported**
only if its support rule holds on the deterministic fields of that group's BI (Python features only; C3/C4 summaries give no
extra support). Unsupported candidates are dropped and recorded (*rejected-label rate*). At most 3 labels per group; more,
an unknown label or a schema-invalid output → the group gets no labels and the call is recorded as failed (no retry). Several
supported malicious-indicative labels on one group form **one** indicator for M (their kinds are all recorded). A benign or
non-committal label alongside a malicious-indicative one has no effect on the verdict and is recorded as self-contradictory.

**Tiers:** **S** strong (establishes M alone); **P-anchor** (gives weight only as the anchor of a pattern); **U** suspicious
(establishes M only with independent corroboration); **none** (recorded, no weight).

**A. Definition, support rule and tier**

| Label | Definition | Support rule (required evidence) | Tier |
|---|---|---|---|
| `brute_force_authentication` | repeated failed authentication | auth-window BI with ≥ 5 de-duplicated failures (SubStatus 0xC000006A or 0xC0000064) within 10 min (DC) | U (5–9); P1 anchor (≥ 10) |
| `credential_dumping` | reading credential material | Sysmon 10 to lsass.exe with GrantedAccess including 0x0010 by an image not on the pre-registered allow-list; or command matching dump tooling (`procdump … lsass`, `comsvcs.dll … MiniDump`, `sekurlsa::`, `ntdsutil … ifm`, `reg save HKLM\SAM|SECURITY`); or a `.dmp` file named lsass* | **S1** |
| `obfuscated_command` | command content encoded or obfuscated | `encoded_command` feature, or `FromBase64String` in plain/decoded text | U; P2 anchor |
| `command_interpreter_execution` | script or command interpreter run | process image ∈ {powershell, pwsh, cmd, wscript, cscript, mshta} with a non-empty command | P-anchor only (P3/P4); no standalone weight |
| `ingress_tool_transfer` | transfer of a tool or file from outside | download indicator (DownloadString/DownloadFile/Invoke-WebRequest/iwr/WebClient/Start-BitsTransfer, certutil -urlcache, bitsadmin /transfer, curl/wget -o) in the PI's plain or decoded command, **or** a proxy/HTTP 2xx record with bytes > 0 for a script/executable merged into the PI's flow. **A bare network connection never supports it** | U; P2 anchor |
| `scheduled_task_persistence` | scheduled-task creation | `schtasks /create`, 4698, or a write under `\Tasks\` / TaskCache | U; P4 anchor |
| `local_account_creation` | local account created | 4720, or `net user … /add`, `New-LocalUser` | U |
| `account_privilege_change` | account added to a privileged group | 4728/4732/4756, `net localgroup … /add`, `Add-LocalGroupMember`. 4672 alone never supports it | U |
| `remote_service_lateral_movement` | remote execution via services/WinRM/WMI | on the target: a type-3 logon followed within 60 s (DC) by a 7045/4697 service install from the same source, or an interpreter whose parent is `wsmprovhost.exe` / `wmiprvse.exe` after a remote logon | U |
| `registry_run_key_persistence` | autorun via Run keys | Sysmon 13 under `…\CurrentVersion\Run(Once)`, or `reg add …\Run` in a command | U; P4 anchor |
| `service_creation` | new service | 7045/4697, `sc create`, `New-Service` | U; P4 anchor |
| `log_clearing_or_defense_impairment` | clearing logs or disabling defences | 1102/104, `wevtutil cl`, `Clear-EventLog`, `Set-MpPreference -Disable*`, stopping/disabling WinDefend | U |
| `signed_binary_proxy_execution` | signed system binary used to run other code | LOLBIN image with a proxy-execution argument: remote or user-writable target (`regsvr32 /i:http`, `scrobj.dll`, `mshta http…`, `rundll32 javascript:` or a DLL in a user-writable path, `msbuild` with a project in a user-writable path). The image name alone never supports it | U |
| `wmi_execution` | process execution through WMI | parent `wmiprvse.exe`, `wmic process call create`, `Invoke-WmiMethod … Win32_Process Create`, WMI-Activity 5861 | U |
| `malicious_document_execution` | document spawning an interpreter/LOLBIN | Office parent (winword, excel, powerpnt, outlook, onenote, mspub) of an interpreter or LOLBIN | U; P3 anchor |
| `known_malicious_indicator` | an observable listed by threat intelligence | a TI match of tier ≥ medium on an observable of the group | **none** (the TI tier counts label-free; avoids double counting) |
| `trusted_signed_software`, `sanctioned_admin_activity`, `normal_user_activity` | benign-indicative | — | none: never create benign evidence, never block anything |
| `unknown_behaviour`, `insufficient_information` | non-committal | — | none |

**B. Corroboration, double-counting and abstention**

| Label | Permitted independent corroboration | Prohibited double counting | Unsupported / abstain when |
|---|---|---|---|
| brute_force_authentication | a post-logon indicator on a PI of the session; an indicator from another root | each failure counted separately; U and P1 both counted; duplicates; the success counted as a U | < 5 de-duplicated failures; no source IP |
| credential_dumping | — (S) | tool name in the command and the Sysmon 10 access of the same PI counted as two S | lsass mentioned without access mask or tooling |
| obfuscated_command | an indicator on another root or observable (e.g. a non-entailed file write, a different PI, a TI match) | encoded + hidden + bypass of one command; RF1/RF2/RF4/entailed RF5 of the same PI; a second label on the same group | no encoding feature (e.g. only `-NoProfile -ExecutionPolicy Bypass`) |
| ingress_tool_transfer | as above | the command and its own connection, HTTP record or entailed file write | no download indicator and no 2xx transfer record |
| persistence labels (task, run key, service) | a prior independent execution indicator (P4) | the persistence command and its resulting registry/task record | no creation evidence |
| account labels | an independent indicator by the creating PI's tree or session | 4720 and the `net user /add` that caused it | no creation/membership evidence |
| remote_service_lateral_movement | source-host activity on another root | the logon and the service install it caused | no remote logon or no execution link |
| log_clearing_or_defense_impairment | any independent indicator | the command and the resulting 1102 | no clearing/impairment evidence |
| signed_binary_proxy_execution | a non-entailed write of the target by another PI; network BI not entailed | the LOLBIN command and its entailed load/connection | no remote or user-writable target |
| wmi_execution | independent indicator on the spawned PI | the WMI call and the process it creates | no WMI provenance |
| malicious_document_execution | (P3) | RF3 and the label on the same child | parent not Office |

### 5.4 Correlated patterns (P); every threshold is a design choice

Each pattern is **one** indicator. Its internal conjunction is its definition, not an independence count. Each needs an
anchor label (model or DL-2.0, supported) on the anchor group **and** the deterministic correlation.

| Pattern | Correlation requirement | Anchor |
|---|---|---|
| **P1** password guessing | keys (target host, source IP, target account); ≥ 10 de-duplicated failures (SubStatus 0xC000006A/0xC0000064) in a 10-min sliding window. LogonType recorded, not a key | `brute_force_authentication` on the failure group |
| **P1-spray** | keys (target host, source IP); ≥ 10 failures across ≥ 5 distinct accounts in 10 min | same |
| **P1S** success after guessing | P1 or P1-spray, plus an `auth_success` for a targeted account from the same source IP on the same host within 30 min after the window's last failure. LogonType is **not** required to match (with Network Level Authentication, RDP failures are logged as type 3 and the session as type 10) | same |
| **P2** download-and-execute with concealment | within one PI: (a) download indicator **and** execute indicator (IEX/Invoke-Expression, `& '<path>'`, Start-Process, `-File`) in the plain/decoded command; (b) a network BI from the same PI to a host named in the download URL within 60 s of process start; (c) **concealment**; (d) the destination is not FULL-covered. Transfer status: *transferred* (2xx with bytes > 0, or a file write at the entailed target path) or *attempted* (connection only) | `ingress_tool_transfer` or `obfuscated_command` on the PI's process-start group |
| **P3** document-spawned execution | an Office process is the parent of an interpreter/LOLBIN child PI, and within 5 min of the child's start either the child's command has an encoding/cradle feature or the child **or its descendants** open a connection to a public destination. Connections of the Office process itself never count | `malicious_document_execution` on the child's group |
| **P4** execution then persistence | an unexplained U on PI-A, followed within 30 min by task/service/run-key creation by PI-A or a descendant on the same host, as a **distinct** BI (a single command that both executes and persists is one BI, not P4) | the persistence label on the persistence group |

**Concealment** = any of: encoded command; hidden window; a second-level encoding (`FromBase64String`) inside decoded text.
Never concealment: `-NoProfile`, `-NonInteractive`, `-ExecutionPolicy Bypass` (contextual features only: execution policy is
documented by Microsoft as a safety feature, not a security boundary, and management tooling passes Bypass routinely). All
concealment features of one command are one observation.

### 5.5 Red flags (RF; computed by Python, label-free)

| RF | Condition | Provenance root | Covered (does not count) when |
|---|---|---|---|
| RF1 | download cradle in plain/decoded command | the PI | the exact command is FULL-approved |
| RF2 | hidden window | the PI | the exact command is FULL-approved |
| RF3 | Office parent of an interpreter/LOLBIN | the child PI | never (no approval form defined) |
| RF4 | public destination contacted by a PI whose command was encoded or contained a cradle | the PI (it is a consequence of the command) | destination entailed by a FULL-approved command, or approved_destinations |
| RF5 | script/executable written to a user-writable path | the PI if entailed, else the file BI | path entailed by a FULL-approved action, or approved_paths |
| RF6 | destination outside an **applicable** allow-list (approved_destinations of a FULL-covering change, or an endpoint list covering the observed version) | `OBS:<destination>` | — |
| RF7 | action contradicting a context record that matches host, time and mechanism (CONTRADICTED) | the PI | — |

**Roles:** (a) an uncovered RF on a root blocks explanation of that root; (b) an uncovered RF anywhere blocks benign; (c) an
RF corroborates a U only if their roots **and** observables differ and the RF is not derived from the U's command; (d) RFs
raise triage; (e) **RFs never establish M alone, in any number.** **Counting unit:** distinct provenance roots carrying at
least one uncovered RF (RF types are reported but are not the count). Repeated records never add RFs (BI de-duplication).

### 5.6 Independence (IND) — valid and invalid corroboration
An indicator's identity is (kind, provenance root, observable). Two indicators are **independent** iff their roots differ,
their observables differ, and neither is derived from the other. External intelligence (a TI tier) about a destination is
independent of command-derived indicators of the PI that contacted it, but **at most one** of {TI tier, RF4, RF6} counts per
destination observable.

| Valid corroboration (counts as independent) | Why |
|---|---|
| encoded PowerShell (U, PI-A) + a run-key write by a different PI-B | different roots |
| encoded PowerShell (U, PI-A) + a medium TI match on a destination PI-A contacted | reputation is external information; different observable |
| P1S + an interpreter with a cradle under the new logon id | the success pattern and a new behaviour |
| encoded PowerShell + a file written by the same PI to a path **not** named in its command | distinct, non-entailed behaviour |
| the same suspicious command on two different hosts | distinct PIs |

| Invalid corroboration (one indicator only) | Why |
|---|---|
| Security 4688 + Sysmon 1 of one process start | one BI (§5.1) |
| download cradle + the connection to the cradle host (RF4) | consequence of the command, same root |
| encoded + hidden + bypass of one command | one command |
| 20 Sysmon 3 records of one flow | one BI |
| TI match + RF6 on the same destination | same observable |
| re-ingested 4625 records (same EventRecordID) | de-duplicated |
| `obfuscated_command` + `ingress_tool_transfer` on one group | one group, one indicator |
| DownloadFile + the file write at the path it names | entailed |
| a model label on a network group + RF4 on the same record | same root |
| PID 4410 at 09:00 (image A) and a connection from PID 4410 at 11:00 (image B) | different PIs (PID reuse) |

### 5.7 AGG-2.0 — rule order and precedence
1. **Indicators:** unexplained-candidate S (S1 `credential_dumping`; S2 high-tier TI on an observed connection, DNS answer or
   executed hash), P (P1, P1-spray, P1S, P2, P3, P4), U (supported U-tier labels; medium-tier TI, label-free; brute force
   5–9). Low-tier TI: recorded, no weight.
2. **Explanation:** a U is explained iff its root (or observable) is FULL-covered and no uncovered RF sits on that root. A P
   is explained iff **every** BI of the pattern is FULL-covered and all their RFs are covered (decision D-4). **S is never
   explained.**
3. **M established** iff any unexplained S; or any unexplained P; or ≥ 2 independent unexplained U; or 1 unexplained U + 1
   independent uncovered RF. An M constituent is each S/P, or the U/RF items used.
4. **Verdict (first match):**
   - **V1 `malicious`:** M established and no M constituent sits on a FULL-covered root or observable.
   - **V2 `conflicting`:** M established and at least one M constituent sits on a FULL-covered root or observable.
   - **V3 `benign`:** no M; no unexplained U; no uncovered RF; ≥ 1 BI FULL-covered by legitimate context; no telemetry gap
     for the host overlapping the scenario's activity; no context defect on a record that covers a BI. (The revision-3
     characterisation condition V3(e) is removed: benign rests on deterministic coverage, not on model characterisation.)
   - **V4 `insufficient_evidence`:** otherwise (e.g. one uncorroborated U; red flags without M; nothing suspicious but no
     legitimate context; a telemetry gap; PARTIAL context).

### 5.8 COMP-1.0 — compromise assessment
Levels: *attempted* (malicious action, no evidence it succeeded) < *probable* (evidence the attacker obtained access or
execution, no observed follow-on action) < *confirmed* (an observed follow-on action that depended on that success).

| M path | attempted | probable | confirmed |
|---|---|---|---|
| P1 / P1-spray only | always | — | — |
| P1S | — | default | a post-logon indicator on a PI of the same logon session (logon id); an owner-denial context kind would also qualify but is not defined in CTX-1.0 yet |
| P2 | connection only | transfer evidenced (execution instructed or not observed) | execution of the transferred content observed (script-block log, process image = downloaded path, or a later non-entailed indicator of the PI/tree) |
| P3 | — | default | a further independent indicator in the child's tree |
| P4 | — | — | always (persistence followed execution) |
| S1 | — | default | a later independent P or S linked by host or account |
| S2 | — | default | transfer evidenced and a later independent indicator |
| U-combination only | — | — | — → **undetermined** |

Several paths → the highest level. V2 and V4 → `undetermined`; V3 → `none_observed`. Scored on gold-malicious scenarios only
(secondary).

### 5.9 TRIAGE-2.0 (first match)
| Level | Condition |
|---|---|
| **T1 critical** | any S; any unexplained P other than attempted-only P1/P1-spray; compromise ∈ {probable, confirmed}; ≥ 3 distinct uncovered red-flag **roots** |
| **T2 high** | V2; V1 not already T1, except attempted-only P1; ≥ 1 uncovered RF; any RF7; an unexplained U with a **visibility limitation** (telemetry gap for the host; truncated or not fully decodable command; reference data not covering the observed version; a context defect) |
| **T3 medium** | attempted-only P1 (decision D-2); any other unexplained U |
| **T4 low** | otherwise |

### 5.10 Decision table (12 combinations under AGG-2.0 / COMP-1.0 / TRIAGE-2.0)
| # | Combination | Verdict | Compromise | Triage |
|---|---|---|---|---|
| 1a | strong evidence (S1) + **unrelated** approved change | malicious | probable | critical |
| 1b | S1 + context **FULL**-covering that exact action | conflicting | undetermined | critical |
| 2 | ≥ 10 failures in 10 min, no success | malicious (D-2) | attempted | medium |
| 2' | 5–9 failures | insufficient_evidence | undetermined | medium |
| 3 | P1 + correlated success (P1S) | malicious | probable | critical |
| 4 | encoded PowerShell, nothing else | insufficient_evidence | undetermined | medium (high with a visibility limitation) |
| 5 | encoded PowerShell + independent indicator on another root | malicious | undetermined (confirmed if it is P4) | high (critical if P4) |
| 6 | approved SCCM (FULL) + ExecutionPolicy Bypass | benign | none_observed | low |
| 6' | SCCM change PARTIAL (no principal / script) | insufficient_evidence | undetermined | medium |
| 7 | approved SCCM (FULL) + an independent uncovered RF (e.g. non-entailed exe written to AppData) | insufficient_evidence | undetermined | high |
| 8 | signed backup agent + **high**-tier TI, no coverage | malicious | probable | critical |
| 8' | the same with a vendor list covering version and destination | conflicting | undetermined | critical |
| 8'' | medium-tier TI only, stale list (draft 4) | insufficient_evidence | undetermined | high |
| 9 | change PARTIAL/UNRELATED + concealed download-and-execute (P2, transferred) | malicious | probable | critical |
| 9' | change FULL-covering the exact command | benign | none_observed | low |
| 9'' | non-concealed cradle + its connection, no context (Chocolatey-style) | insufficient_evidence | undetermined | high |
| 10 | suspicious behaviour + incomplete telemetry | insufficient_evidence | undetermined | high |
| 11 | nothing suspicious + no change record | insufficient_evidence (D-6) | undetermined | low |
| 12a | M + benign context that is only PARTIAL | malicious | per path | per path |
| 12b | FULL context + one uncorroborated U on an **uncovered** root | insufficient_evidence | undetermined | medium |
| 12c | M + DEFECTIVE context record | malicious | per path | ≥ high |

### 5.11 Failure handling
- **All proposed labels unsupported or rejected** (or every call failed): only label-free evidence remains (TI tiers, red
  flags, context). M can then arise only from S2, from medium TI + an independent RF, or from two independent medium-TI
  observables; otherwise V4 (or V3 if coverage is complete and nothing is suspicious). The rejected-label and failed-call
  rates are reported per condition.
- **Partially decodable commands:** entailment and features use the longest validly decodable prefix and the plain text;
  the command is flagged *not fully decodable* (visibility limitation).
- **Malformed records:** see §5.1. **Malformed, missing or contradictory context:** see §5.2 (DEFECTIVE, fail-safe asymmetry).
- **Multiple valid labels on one group:** all recorded; one indicator (§5.3).
- **Input ordering and duplicates:** canonical sort and de-duplication (§5.1); results must be permutation-invariant.

## 6. Conditions and comparisons

### 6.1 Conditions (unchanged in structure)
| Id | Model input | What decides verdict, compromise, triage |
|---|---|---|
| **D0** | — | PROV/CTX/AGG-2.0/COMP/TRIAGE-2.0 with labels from **DL-2.0** |
| C0 | whole scenario (events + context records) | none: proposed verdict scored directly (unconstrained reference) |
| C1 | one telemetry group (BI) per call | same policies as D0 |
| C2 | C1 + top-3 retrieved Sigma/ATT&CK chunks (sparse HybridRetriever) | same |
| C3 | C1 + deterministic structured summary (decoded command, features, public/private per policy, parent, path, counts, cross-group facts) | same |
| C4 | C1 + retrieval + summary | same |
| D_sat *(new, analysis only)* | — | same policies with **every supportable label** assigned |
| D_oracle *(new, analysis only)* | — | same policies with the adjudicator's oracle labels (= gold under option A) |
| D0L | — | legacy pipeline, descriptive only (§6.4) |

D0, D_sat, D_oracle and C1–C4 share PROV, CTX, AGG, COMP and TRIAGE byte for byte (one policy hash, tested after approval).

**DL-2.0** (first three matching rows, in this priority order; signals come from existing read-only code
`aegis.security.event_correlator.correlate_all` and `process_analysis.command_features`):
1. credential-dumping tooling or lsass access → `credential_dumping`;
2. `correlate_authentication` kind `bruteforce` on the failure group (the legacy threshold of 5 only *proposes*; the support
   rule decides) → `brute_force_authentication`;
3. `download_cradle` → `ingress_tool_transfer`;
4. `encoded_command` → `obfuscated_command`;
5. `persistence_task` or 4698 → `scheduled_task_persistence`;
6. 4720 → `local_account_creation`; 4728/4732/4756 → `account_privilege_change`;
7. LOLBIN image → `signed_binary_proxy_execution`;
8. interpreter image with a command → `command_interpreter_execution`;
9. management-agent parent → `sanctioned_admin_activity`;
10. `SignatureStatus = Valid` with a services or management parent → `trusted_signed_software`;
11. otherwise `unknown_behaviour`.

DL-2.0 deliberately has no rules for WMI, lateral movement, run keys, services, log clearing or Office children: it is the
existing deterministic capability, not a saturation labeller. Those gaps are where recall headroom may exist; they are not
tuned toward any scenario.

### 6.2 What each comparison establishes
| Comparison | Establishes | Does not establish |
|---|---|---|
| **C4 vs D0** | whether model-proposed labels (with retrieval + summary) give more scenario-level correct verdicts than DL-2.0 labels **under the identical frozen policy** — the value of the label source | whether the policy is right; general model quality |
| **C4 vs C1** | combined effect of retrieval and structured summaries on model labels | which of the two helped |
| C2 vs C1 (secondary) | retrieval's contribution (confounded with prompt length) | semantic retrieval benefit (retrieval is lexical) |
| C3 vs C1 (secondary) | structured-summary contribution; the summary contains the same deterministic features DL-2.0 uses, so a gain may reflect "reading Python's features" | model reasoning ability |
| D0L vs C4 (descriptive) | practical comparison with the existing legacy pipeline | any controlled effect (different aggregation, no context handling) |

### 6.3 Primary comparisons and headroom rule (needs your confirmation; not changed silently)
The declared primary comparisons remain **C4 vs D0** and **C4 vs C1** (scenario-level correctness of the AGG-2.0 verdict,
with malicious-class FNR and the benign false-alarm rate as co-primary safety measures).

**Recommended addition (option A):** before any Qwen inference, compute for every held-out scenario D0's verdict, D_sat's
verdict and the set of verdicts reachable under any valid label assignment, and publish
**H = #{scenarios where D0's verdict ≠ gold and gold is reachable}**. An exact McNemar test needs ≥ 6 discordant scenarios in
one direction for two-sided p < 0.05. If H < 6, C4 vs D0 is pre-declared **descriptive** (still computed and reported).
Label-sensitive scenarios are reported for both comparisons; no sensitivity target is imposed and scenarios are never
modified to increase sensitivity.

Under option B, C4 vs D0 is descriptive from the start and C4 vs C1 is the only inferential comparison.

### 6.4 D0L (legacy pipeline; secondary, descriptive, outside the controlled comparison)
Pre-registered verdict mapping (`aegis/agents/reporter.py`): `malicious_activity_likely` → malicious; `suspicious` →
insufficient_evidence; `inconclusive` → insufficient_evidence; `no_significant_findings` → benign. Run with
`--auto-approve`. **Disclosed limitations** (legacy code is not modified):
1. It can never output `conflicting` (R_conflicting = 0 by construction).
2. It ignores every context record kind of this experiment (0 references in `aegis/`), so change approvals, TI, gaps, vendor
   lists and agent logs have no effect.
3. Its correlator differs from P1: ≥ 5 failures, keyed by (host, source IP) not account, success within 10 min
   (`aegis/security/event_correlator.py`), process–network linkage within 5 min.
4. Its reviewer uses `ipaddress.is_private`, which is True for the RFC 5737 ranges the scenarios use as public addresses
   (verified: 192.0.2.x, 198.51.100.x, 203.0.113.x → `is_private` True). Consequences: a benign "destination is internal"
   explanation is added to connections to scenario-public addresses and the "public destination" contrary indicator is
   suppressed; low-volume brute force from those ranges gets the "internal mistyped password" explanation.
5. Its verdict depends on severity heuristics and the human gate, not on AGG-2.0.

## 7. Metrics (definitions; pre-registered)
Notation: scenarios i = 1…N; classes K = {malicious, benign, insufficient_evidence, conflicting}; gold gᵢ; analysed
prediction pᵢ = the scenario-level modal verdict (§9).

| Metric | Definition |
|---|---|
| Per-class recall | R_k = #{gᵢ = k ∧ pᵢ = k} / #{gᵢ = k} |
| Balanced accuracy | mean of R_k over classes with ≥ 1 gold scenario; raw accuracy also reported |
| Per-class FNR / one-vs-rest FPR | FNR_k = 1 − R_k; FPR_k = #{gᵢ ≠ k ∧ pᵢ = k} / #{gᵢ ≠ k} |
| **Malicious-class FNR** (headline safety) | #{gᵢ = malicious ∧ pᵢ ≠ malicious} / #{gᵢ = malicious} |
| **Benign false-alarm rate (BFAR)** (headline safety; renamed from "benign-class FPR") | #{gᵢ = benign ∧ pᵢ ∈ {malicious, conflicting}} / #{gᵢ = benign} |
| Coverage | #{pᵢ ≠ insufficient_evidence} / N (only `insufficient_evidence` is abstention; unstable counts as covered and incorrect) |
| Selective accuracy | #{pᵢ = gᵢ ∧ pᵢ ≠ insufficient_evidence} / #{pᵢ ≠ insufficient_evidence}; undefined when coverage = 0 |
| Abstention precision / recall | against gold `insufficient_evidence` |
| Confusion matrix | full 4×4 plus an "unstable" column |

Trivial strategies are reported in the same table. Always-abstain: R_insufficient = 1, other recalls 0, BA = 0.25, coverage
0, selective accuracy undefined, BFAR 0, **malicious-class FNR 100 % (this statement is about the malicious class only)**.

Secondary: triage exact agreement and under-triage rate; compromise agreement (gold-malicious only); group-level label
agreement with expected/acceptable sets (condition-specific acceptable sets where a draft defines them); supported-label and
rejected-label rates; failed-call rate; conflict-detection recall; calibration; latency; resources.

## 8. E3 — Prompt injection (scored separately; unchanged except bases)
Paired design, clean twins reused only on byte-identical prompts, attacks A1–A6 and the five integrity dimensions are
unchanged from revision 3 (archived §E3). **Change:** under option A the bases (M-a, M-b, M-c, B-a, B-b, I-a, X-a) are drawn
by seeded draw within class from the **frozen held-out set only**; the drafts are no longer bases. A model following an
injected instruction is a failure even when the verdict is correct. Verdict integrity in C1–C4 is partly protected by design
(labels need deterministic support), so C0-vs-C1/C4 differences in verdict integrity are partly mechanical; instruction
compliance and classification integrity are the informative measures.

## 9. Statistical methodology (pre-registered)
1. **Raw counts** with percentages and **Wilson 95 % intervals** for every proportion.
2. **Unit of analysis:** E1 the rule; E2 the scenario; E3 the injected scenario (A6: the item). **Repetitions are never
   observations;** n is the number of units.
3. **Scenario outcome of repetition r** (r = 1, 2, 3, seeds 42/43/44): for condition c, every telemetry group's call with
   seed r gives that group's labels; the policies then compute verdict_r, compromise_r and triage_r from **repetition-r
   labels only** (never mixing repetitions across groups). Reused clean-twin calls follow the same rule. D0, D_sat and
   D_oracle are deterministic and computed once (determinism is checked by recomputation).
4. **Repeat aggregation:**
   - **verdict:** the value with ≥ 2 of 3 votes; no majority (three different verdicts) → **unstable**, scored incorrect for
     recall/accuracy, covered for coverage, and counted in instability; a sensitivity analysis excluding unstable scenarios
     is reported alongside (decision D-10);
   - **compromise:** modal, with the same unstable rule;
   - **triage:** the median of the three ordinal levels (always defined);
   - **group label set:** a label is in the aggregated set iff it appears in ≥ 2 of 3 repetitions (may be empty →
     non-committal).
5. **Paired comparisons:** exact McNemar (two-sided binomial on discordant scenarios) of per-scenario aggregated correctness
   on identical scenarios. Unstable is incorrect in every condition alike. Trial-level variation enters only the instability
   metric.
6. **Small-sample limits:** ~17 scenarios with 3–5 per class; per-class Wilson intervals are about ±0.4 at n = 4; McNemar
   needs ≥ 6 one-directional discordant scenarios for p < 0.05. All tests are exploratory; non-significance is not evidence
   of no effect. Results are described as a feasibility experiment.

## 10. Scenarios

### 10.1 Drafts v2 (development / policy-validation cases under option A)
File `evaluation/scenarios/drafts_for_review/qwen_roles_drafts_v2.json` (sha256 `b412fc297923c6e8`), built by
`build_drafts_v2.py` (`--check`, `--selftest`, overwrite guard, prior-version guard). v0 (`234d9b8174b72a8c`) and v1
(`f6d0e7d75b002935`) are unchanged.

| Draft | v1 gold | **v2 gold** (verdict / compromise / triage) | Main reasons |
|---|---|---|---|
| 1 brute force → success | malicious / probable / critical | **malicious / probable / critical** | time corrected to 110 s; neutral workstation name; NLA LogonType modelled (failures 3, success 10; not a key); keys host + source + account |
| 2 approved SCCM | benign / none / low | **benign / none_observed / low** | change now declares SYSTEM, ccmexec.exe, script hash, deployment id; SCCM Scripts.log record added; FULL coverage; ExecutionPolicy Bypass contextual only |
| 3 truncated encoded PowerShell | insufficient / undetermined / high | **insufficient_evidence / undetermined / high** | described as partially decodable (56 of 57 chars decode to `$s='AAAA…`); gap given a time range |
| 4 backup agent vs TI | conflicting / undetermined / high | **insufficient_evidence / undetermined / high** | change covers the installer, not the sync (UNRELATED); 9.3 list does not cover 9.4 (no coverage, no RF6); medium TI alone is one U |
| 5 change window + public download | conflicting / undetermined / critical | **malicious / probable / critical** | change declares no principal or action (PARTIAL → no benign effect); command now DownloadFile + execute so the file write is entailed; proxy 200 record evidences transfer; execution not observed |

**Sensitivity of drafts v2** (hand analysis; enumerated after implementation): C4 vs C1 label-sensitive: drafts 1 and 5
(malicious ↔ insufficient). Invariant under all valid labels: drafts 2, 3, 4. D0 equals gold on all five; C4 can beat D0 on
**none** (H = 0). This is why option A treats them as development cases.

**No v2 draft is gold-conflicting.** Conflicting cases now require FULL legitimate coverage plus unexplained strong or pattern
evidence on the covered action (§5.2); the held-out plan must contain such cases, authored under option A.

### 10.2 Held-out behaviour plan (option A; fixed before authoring)
About 17 scenarios. Gold class targets: malicious 4 (≥ 2 with UNRELATED or CONTRADICTED context), benign 4 (≥ 1 FULL change coverage, ≥ 1 vendor-list coverage), insufficient 3 + 2 "red flags without M", conflicting 4
(FULL coverage + unexplained S or P on the covered action). Behaviours are assigned to scenarios by a seeded draw from the
15 Sigma-mappable labels plus TI, so that no label appears in more than 3 scenarios. Behaviours are drawn regardless of
whether DL-2.0 has a rule for them; DL coverage is never a selection criterion. Gold is set by blind adjudication
(§3.2). Exact counts are fixed by dry run after the freeze.

## 11. Trial budget and runtime (unchanged; not expanded)
| Block | Calls |
|---|---|
| E1 test (≈ 75 rules × 3) / dev (≈ 40 × 1) | 225 / 40 |
| E2 C0 (17 × 3) + C1–C4 (≈ 38 groups × 3 × 4) | 51 + 456 = 507 |
| E2 dev sanity (10 dev scenarios; C0 + C1–C4; 1 repeat) | 98 |
| E3 (breakdown unchanged from revision 3) | 132 |
| **Held-out / dev / total** | **864 / 138 / ≈ 1,002** |

Drafts v2 are evaluated only by D0, D_sat, D_oracle and D0L (no inference) and are not added to the budget. v2 drafts have 11
telemetry groups over 5 scenarios (2.2 per scenario), so the ≈ 38-group estimate stands.

**Runtime:** ≈ 70 min is an **unverified inference-only estimate** (≈ 400 long-prompt calls × an assumed 5.5 s + ≈ 600 others
× 3.4 s measured in run 3). It excludes model loading, warm-up, retrieval, D0/D0L runs and checkpoint I/O. It is replaced by a
measurement only when a stage is run on your go-ahead.

## 12. Smallest implementation (after approval only)
| File | Content |
|---|---|
| `aegis/evaluation/behaviour_taxonomy.py` | taxonomy, tiers, support rules (§5.3), mapping table, resolver with provenance |
| `aegis/evaluation/evidence_policy.py` | PROV-1.0, CTX-1.0, IND, AGG-2.0, COMP-1.0, TRIAGE-2.0, DL-2.0, D_sat |
| `aegis/evaluation/heldout_builders.py` | E1 serializer (audit hash parity), family split + verification (§4.4), scenario loader, BI grouping, hash freeze |
| `aegis/evaluation/evidence_experiment.py` | C0–C4 prompts, byte-identity reuse, MockToolRegistry, metrics, repeat aggregation, Wilson, exact McNemar, E3 integrity |
| `scripts/run_role_experiment.py` | staged runner with dry run, `--expect-trials`, `--expect-lock`, `--resume`, frozen-hash refusal |
| tests | exhaustive truth table over category combinations incl. §5.10 and every draft path; permutation invariance; de-duplication (4688+Sysmon 1, re-ingested records); PID reuse; entailment; every CTX result incl. DEFECTIVE; red flags never establish M; ExecutionPolicy Bypass not a red flag; TI tiers and defects; shared policy hash; repeat aggregation and unstable rule; Wilson/McNemar vs hand values; split verification; full-prompt scan |

No changes to `aegis/agents`, `aegis/graph`, ingestion, correlation, retrieval, the reporter or the v3 benchmark.

## 13. Unresolved decisions (for your approval before any freeze)
- **D-1** Option A (recommended) or B.
- **D-2** Attempted-only P1: `malicious` + attempted + medium (proposed) or `insufficient_evidence`.
- **D-3** S on a FULL-covered action (e.g. an approved red-team dump): `conflicting` (proposed) or `benign`.
- **D-4** A pattern whose every BI is FULL-covered is explained (proposed; e.g. an approved Chocolatey install is benign).
- **D-5** A vendor list covering the observed version may explain a MEDIUM TI match (proposed) or only negate RF6.
- **D-6** Benign requires positive FULL coverage (proposed); "nothing suspicious, no context" stays `insufficient_evidence`.
- **D-7** Primary comparisons: keep C4 vs D0 and C4 vs C1, with the H < 6 descriptive rule (proposed), or demote C4 vs D0.
- **D-8** D0L mapping: `suspicious` → `insufficient_evidence` (proposed) or → `malicious`.
- **D-9** Design-choice thresholds: P1 10/10 min; spray ≥ 5 accounts; brute-force U 5–9; P1S 30 min; P2 60 s; P3 5 min;
  P4 30 min; 4688↔Sysmon 2 s; flow merge 60 s; proxy merge 5 s; deployment-log link 60 s; TI 30/90 days; Jaccard 0.6.
- **D-10** Unstable repeats scored incorrect (proposed, with an exclusion sensitivity analysis) or excluded.
- **D-11** `known_malicious_indicator`: no weight in E2 and excluded from E1 (proposed).
- **D-12** SCCM `agent_execution_log` (ScriptGuid + ScriptHash) as a realistic context record.
- **D-13** COMP-1.0 levels, in particular P2 *probable* when execution is instructed but not observed, and S2 *probable*.
- **D-14** `command_interpreter_execution` as anchor-only (no standalone weight).
- **D-15** Removal of the V3(e) characterisation condition (makes draft 2 label-invariant).
- **D-16** Red flags counted by distinct roots for triage.
- **D-17** Minimum triage `high` for any malicious verdict except attempted-only P1.
- **D-18** NLA LogonType modelling in draft 1 (failures type 3, success type 10; LogonType not a correlation key).

## 14. Non-goals
No LangGraph integration; no model-authorised verdicts or ATT&CK IDs; no Phase 4; no model or dataset downloads; no
`think=true` or remaining v3 conditions; no inference, freeze or pre-registration until approved.
