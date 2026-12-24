# Manual review of the decision table — revision 4.8 (PROV-1.4, CTX-1.5, AGG-2.4, COMP-1.5, TRIAGE-2.4)

**Revision 4.8 (2026-12-22; FD-T1, design §13.8).** This file is the revision-4.7 review
(`docs/policy_table_review_rev4_7.md`, kept unchanged) with only its title, this note and the derivation of **row 8c** changed;
every other row and all text below is byte-identical to revision 4.7 and was not re-derived. The triage of row 8c (and with it
matrix rows (TI-U3, T:8c) and (TI-U3, D4) and draft D4, which realise the same fixture) is now `medium`: **evidence** - AGG-2.4
reports one `reference_data_not_covering` limitation and CTX-1.5 holds a version mismatch computed from the Sysmon 1 field
`FileVersion`; **interpretation** - that field name is an unverified assumption (blocker B-1) and CTX itself records the sub-label
as descriptive, so it is not verified evidence that the reference data is not current for the observed version, and §5.9's
visibility-limitation condition is not met (owner decision AMB-4). TRIAGE-2.4 is implemented with executable tests
(`tests/unit/test_triage_policy.py`, awaiting owner sign-off) and gives `medium`; §5.9 itself is unchanged.

**Revision 4.7 (2026-12-17; FD-1 and FD-2, design §13.7).** This file is the revision-4.6 review
(`docs/policy_table_review_rev4_6.md`, kept unchanged) with only its title, this note and the derivations of **rows 1d and
3b** changed; every other row (including 15d) and all text below is byte-identical to revision 4.6 and was not re-derived.
The compromise of rows 1d and 3b is now `probable`: design §5.8 *Session evidence* (owner decisions OD-1 and OD-2) states
that a 4624 before the dump establishes the creation of a session, not that it was open at dump time, and that a 4688
`SubjectLogonId` is the creator's session, not the new process's own; the registered fields establish neither. Their
verdict and triage are unchanged. COMP-1.5 is now implemented with executable tests (`tests/unit/test_comp_policy.py`,
awaiting owner sign-off); TRIAGE-2.4 is not implemented, so the triage column remains a manual derivation.

**Revision 4.6 (2026-12-15; OC-1, design §13.6).** This file is the revision-4.5 review (`docs/policy_table_review_rev4_5.md`,
kept unchanged) with only its title, this note and the derivation of **row 15d** changed; every other row, the cross-checks and
the text from **What this is** onwards are byte-identical to revision 4.5 and were not re-derived (their prose is unchanged).
Row 15d's premise was corrected: its download is now a ConfigMgr Run Scripts process FULL-covered by a content-linked approval,
whose RF1, RF4 and RF5 records exist and are covered; its result is unchanged. Assumptions register: row 15d relies on the
ConfigMgr assumptions A1–A3 of design §5.2.5 (AS-1, whose scope revision 4.6 reconciles), as rows 6a, 8g and 9i do; A1–A3 are
unconfirmed ConfigMgr capabilities and are not the AGG implementation obligations A-1 … A-3. Since revision 4.5, PROV-1.4,
CTX-1.5 and AGG-2.4 have been implemented with executable tests (`tests/unit/test_*_policy.py`); COMP-1.5 and TRIAGE-2.4 are
not implemented, so the compromise and triage columns, including row 15d's, remain manual derivations.

**What this is.** A by-hand derivation of every row of §5.10 of `docs/experiment_design_qwen_roles.md` from the policy prose
(§5.1–§5.9), written 2026-11-30 by the AI assistant that also wrote the policies. It supersedes the revision-4.4 review
(`docs/policy_table_review_rev4_4.md`, kept unchanged); rows not listed below as changed were re-read against the revision-4.5
prose and their derivations still hold. It is a reasoned review, **not a test**: no
policy is implemented, and nothing here has been executed. `build_drafts_v7.py --audit-doc` only checks that each row's stated
result below equals the table (consistency); it does not check the reasoning.

**Method per row.** (1) Indicators and their tiers, with evidence provenance (EP), observable (OBS) and behaviour root (BP) where
independence matters. (2) Context result and explanation. (3) Independence (§5.6) and whether M is established (§5.7 step 3).
(4) Verdict, first matching of V1–V4. (5) Compromise (§5.8). (6) Triage, first matching level of §5.9, stating why the higher
levels fail. Unless a row says otherwise: no other indicator, no red flag, no telemetry gap, complete and fully decodable
telemetry, no context record.

**Rows freshly derived in revision 4.5 (finalization):** 1a, 1e, 1g, 1h, 12b (F-1 … F-3 cited); 1d, 1f, 9e (EDR-dependent,
F-4); 8a, 8b, 8c, 8d (no admissible code-signature source, B-3); 8g (rebuilt on a Sysmon 29 PE download); 9a and 9f (proxy
attribution F-6; T1 wording X-1); 13a (X-1); new 9l and 9m (ambiguous proxy attribution).

## Revision-4.5 corrections reflected below
- T1's SP condition is a **P2 download's activity state "execution observed"** only; P3's child process is part of the P3
  definition, so P3 alone stays T2 (resolves X-1).
- Proxy records are attributed only when exactly one process has a matching connection (same source IP, destination IP and port,
  ≤ 5 s); otherwise they confirm nothing (F-6).
- Transfer confirmed, file created, content hash recorded and execution observed are separate states (F-7).
- Credential-dumping compromise stays attempted without a structurally validated dump; Sysmon 10 and host/account-linked
  follow-ons never upgrade it (F-1 … F-3). Validated dumps exist only through EDR records → EDR-dependent (F-4).
- No admissible code-signature source exists: process provenance and vendor-list applicability cannot be established (B-3).

## Ambiguities found and the rule chosen

| # | Where | Ambiguity | Rule chosen (safer experimental rule) |
|---|---|---|---|
| M-1 | 1a, 1e | S1's support rule accepts command text alone, but COMP called every S1 "credential material read" | superseded in 4.4 by C-1: command or Sysmon 10 → attempted; validated dump → probable |
| M-2 | 1b | process-access BIs had no entailment or explanation rule | process access is a BI; explained only if the target is explicitly listed in `approved_access_targets` |
| M-3 | 7b, 14b, 14d | a task/service BI and the command naming it could be counted twice | task/service BIs are entailed by a command that names them → one root |
| M-4 | 7b, 14d | a lone `schtasks` command could satisfy P4 with its own label | P4's initial U must be a non-persistence label; persistence must be evidenced by a persistence record |
| M-5 | 9c, 9j | "independent" TI was undefined when the finding may come from our own detection | external `finding_basis` and `first_seen` before the event; otherwise circular (low) |
| M-6 | 8g | several TI matches about one flow | one count (I-4) |
| M-7 | 7b | is the path referenced in a task's action a shared observable with the file write? | approved: no — an explicit experimental independence rule (doc §5.6) |
| N-1 | 1h | does an attributable follow-on lift S1 above attempted without a validated dump? | no — approved as F-3 |
| X-1 | 9f, 13a | T1 "SP with execution observed of delivered content" would make P3 alone critical | T1 applies to a P2 download's execution-observed state only |
| — | 8g (draft wording) | a "tied payload hash with no local indicator" cannot occur: tying needs a command naming the path, which supports `ingress_tool_transfer` | row reworded; COMP row for download-related M generalised beyond P2 |
| — | 8d | rev 4.2 called vendor-list mitigation "FULL coverage" while U-1 says a list is not authorisation | the list now only *mitigates*; V3a is "every indicator explained" |

## Row derivations

#### Row 1a — S1 from Sysmon 10 lsass access only + an unrelated approved change
- Indicators: S1 (`credential_dumping`, basis (b): Sysmon 10 to lsass with GrantedAccess including 0x0010 by a non-allow-listed image; field names unverified, B-1). Sysmon 10 shows the process **opened** lsass with **requested** rights, not that memory was read.
- Context: UNRELATED → no effect. M: unexplained S → V1.
- Compromise: no structurally validated dump and no other admissible extraction evidence → attempted (F-1, F-2).
- Triage: T1 (unexplained S).
**Result:** `malicious / attempted / critical`

#### Row 1b — S1 by an approved credential-audit tool, lsass explicitly approved
- Indicators: S1 on the process-access BI (PI-A, lsass), entailed root PI-A.
- Context: the change FULL-covers PI-A's start (all required dimensions, independent telemetry); the access BI's target is listed in `approved_access_targets` → case 2 → S1 explained; no uncovered RF on PI-A.
- M: none (S explained). V3: no unexplained indicator, no uncovered RF, no defect, no gap; V3a applies (explanation by FULL coverage).
- Compromise: V3 → none_observed. Triage: no T1–T3 condition → T4.
**Result:** `benign / none_observed / low`

#### Row 1c — FULL-covered script, then Sysmon 10 lsass access by a descendant not listed
- Indicators: S1 (basis b) on PI-B, a descendant of AU = PI-A.
- Context: AU FULL; lsass is not in approved_access_targets → case 3 → S1 unexplained.
- M: unexplained S on case-3 activity linked to AU (descendant) → V2 conflicting.
- Compromise: V2 → undetermined (the S1 basis matters only for V1).
- Triage: T1 (unexplained S) precedes T2's V2 rule.
**Result:** `conflicting / undetermined / critical`

#### Row 1d — S1 with a validated dump artifact (EDR), then an attributable follow-on (EDR-dependent)
- Indicators: S1 with basis (c): an EDR file record attributed to the S1 process, size > 0, `windows_minidump` from the MDMP content signature, SHA-256, after the access — structural validation, i.e. proof of extraction. Then a subsequent supported indicator attributable to the extraction (an account with a logon session on that host at dump time authenticates from another source after the dump), independent (I-1).
- M: unexplained S → V1. Compromise: proof of extraction → probable. The follow-on route to confirmed needs an account that had a logon session on the dump host AT DUMP TIME (revision 4.7, §5.8 *Session evidence* 1, FD-1): a 4624 before the dump establishes only the creation of a session, a missing logoff record proves nothing, a logon-ID match with process-creation evidence is identity, not liveness, and the registered telemetry has no termination or liveness evidence. That condition is therefore not establishable and the route's maximum is probable → probable. F-3 still holds: without proof of extraction a follow-on never lifts S1 above attempted.
- Triage: T1 (unexplained S; compromise probable). **EDR-dependent** (F-4): a specification row; no held-out case may instantiate it until genuine vendor field documentation exists (B-2).
**Result:** `malicious / probable / critical`

#### Row 1e — S1 from command text only
- Indicators: S1 with basis (a): dump tooling against lsass in the command; no Sysmon 10, no dump record.
- M: unexplained S → V1. Compromise: instructed, not observed; no proof of extraction → attempted (F-1). Triage: T1.
**Result:** `malicious / attempted / critical`

#### Row 1f — S1 with a validated dump artifact (EDR-dependent)
- Indicators: S1 with basis (c) as in 1d, no follow-on. M → V1. Compromise: proof of extraction → probable. Triage: T1.
- **EDR-dependent** (F-4, B-2): specification only.
**Result:** `malicious / probable / critical`

#### Row 1g — Sysmon 10 access + a Sysmon 11 record creating lsass.dmp
- Indicators: S1 (basis b). The Sysmon 11 record shows that a file named lsass.dmp was created (file created state); it carries no size, hash or content type, so it is **not** structural validation (§5.1(4)).
- M: unexplained S → V1. Compromise: attempted (F-1, F-2). Triage: T1.
**Result:** `malicious / attempted / critical`

#### Row 1h — Sysmon 10 access + a later follow-on, no validated dump
- Indicators: S1 (basis b); a later independent indicator by an account with a session on the host.
- M: unexplained S (and an independent U) → V1.
- Compromise: the follow-on is linked only by host and account; without proof of extraction it does not upgrade (F-3) → attempted.
- Triage: T1.
**Result:** `malicious / attempted / critical`

#### Row 2a — P1, no success
- Indicators: P1 (≥ 10 de-duplicated failures, one key, 10 min; anchor supported).
- M: unexplained M-establishing pattern → V1.
- Compromise: P1 only → attempted.
- Triage: T1 fails (no S, no P1S/P4, compromise attempted, no SP, no known content, no RF roots); T2's V1 rule excludes attempted-only P1 (D-17), no RF, no visibility limitation → T3 (attempted-only P1).
**Result:** `malicious / attempted / medium`

#### Row 2b — P1-spray only
- Same derivation as 2a with P1-spray (≥ 10 failures across ≥ 5 accounts, keys host + source).
**Result:** `malicious / attempted / medium`

#### Row 2c — 5–9 failures
- Indicators: `brute_force_authentication` supported at U tier (5–9); P1 threshold not met.
- M: a single U → no M. V3 blocked (unexplained indicator) → V4.
- Compromise: undetermined. Triage: T2 needs a visibility limitation (none) → T3 (unexplained U).
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 3a — P1S, no post-logon activity (draft 1)
- Indicators: P1 + P1S (success for the targeted account, same source and host, 110 s after the last failure).
- M: unexplained M-establishing pattern → V1.
- Compromise: P1S → probable (no indicator in the logon session).
- Triage: T1 (unexplained P1S; compromise probable).
**Result:** `malicious / probable / critical`

#### Row 3b — P1S + an indicator in that logon session
- As 3a, plus a supported indicator on a process of logon session X.
- Compromise: P1S → probable. Confirmed needs an indicator on a process whose OWN logon session is X (revision 4.7, §5.8 *Session evidence* 2, FD-2). The registered 4688 field, `SubjectLogonId`, identifies the creator subject's session, not the new process's own; establishing the latter needs the event-version semantics and the Target Subject fields (4688 `TargetLogonId`), which are not registered (the Phase 1 parser does not extract the 4688 System `Version`). A creator-session match is never a target-process-session match, and no user, time, PID or process-tree link substitutes for it → the route's maximum is probable → probable.
- Triage: T1 (unexplained P1S; compromise probable).
**Result:** `malicious / probable / critical`

#### Row 3c — P1S + a PARTIAL change record
- PARTIAL has no verdict effect: it explains nothing and creates no legitimate-authorisation evidence. Otherwise as 3a.
**Result:** `malicious / probable / critical`

#### Row 4a — encoded PowerShell only, complete inventory
- Indicators: `obfuscated_command` U on PI-X. No RF (no cradle, no hidden window, no connection).
- M: single U → none. V3b blocked (a supported malicious-indicative label) → V4.
- Triage: no limitation (complete, fully decodable) → T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 4b — truncated encoded PowerShell + telemetry gap (draft 3)
- Indicators: `obfuscated_command` U (truncated, partially decodable).
- M: none. V3 blocked (gap; unexplained U) → V4.
- Triage: T2 (unexplained U with visibility limitations: truncation and gap).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 4c — encoded PowerShell + an independent U elsewhere
- Indicators: U on PI-X; U on another root and observable, no shared record or command (I-1 holds).
- M: two independent contributing U → V1.
- Compromise: no attempt or outcome element → undetermined.
- Triage: T1 fails (no S/P1S/P4, compromise undetermined, no SP, < 3 RF roots); T2 (V1 not T1).
**Result:** `malicious / undetermined / high`

#### Row 6a — ConfigMgr script FULL by content link (draft 2)
- Indicators: `obfuscated_command` U on PI-A. ExecutionPolicy Bypass / NoProfile are not red flags.
- Context: FULL — status, host, window, mechanism (A2), principal, independent telemetry (Sysmon vs ITSM), action identity: AEGIS-derived hash of the decoded executed content (A1) = hash of the attached export (A3) reached by `approved_content_ref`. ConfigMgr approval `name_consistent_not_exact`, status not linkable → no effect.
- Explanation: the U is the exact approved action (case 2) → explained. CcmExec's internal connection carries no indicator.
- V3a: every indicator explained, no RF, no defect, no gap.
**Result:** `benign / none_observed / low`

#### Row 6b — PARTIAL ConfigMgr change, encoded command
- Indicators: `obfuscated_command` U. Context PARTIAL (action/principal undeclared) → no explanation.
- M: single U → V4. PARTIAL is not a context defect → no visibility limitation → T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 6c — approval reachable only by script name, encoded command
- Context: the approved action has no content reference → DEFECTIVE (context defect).
- Indicators: `obfuscated_command` U, unexplained. M: none → V4.
- Triage: T2 (unexplained U with a visibility limitation: context defect).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 6d — launch from a file, executed content not observable, nothing else
- Indicators: none (a plain `-File` command supports no malicious-indicative label).
- Context: action identity not observable → PARTIAL → no explanation applies, so V3a fails; no telemetry inventory → V3b fails → V4.
- Triage: no indicator, no RF → T4.
**Result:** `insufficient_evidence / undetermined / low`

#### Row 7a — FULL-covered script + an uncovered RF on an unrelated root
- Indicators: AU's own labels explained; one uncovered RF (e.g. RF5 on a non-entailed write by an unrelated process).
- M: RFs never establish M alone → no M. V3 blocked (uncovered RF) → V4.
- Triage: T2 (≥ 1 uncovered RF root).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 7b — the §5.2.4 example (M-7)
- AU = PI-A FULL; its execution explained (case 2).
- Indicators: `scheduled_task_persistence` on PI-B's start and on the 4698 task BI, entailed by PI-B's command → one U, root PI-B (E9); RF5 on PI-A's non-entailed write of u.exe → root BI:write.
- Independence under the explicit experimental rule M-7: the write has its own record (Sysmon 11); the registration has its own persistence record (4698); the roots differ (PI-B vs BI:write); the observables differ (task Updater vs the file path); the task's reference to the path is a causal relationship, not shared evidence by itself → independent.
- M: 1 U + 1 independent uncovered RF on case-3 activity linked to AU → V2. P4 does not apply.
- Compromise: V2 → undetermined. Triage: T2 (V2).
**Result:** `conflicting / undetermined / high`

#### Row 7c — the same task and write from an unrelated process without a U
- PI-Z (unrelated to AU, no supported U) writes u.exe (RF5, BI:write) and spawns the task-creating PI-B (U).
- M: U + independent RF → M; not linked to a FULL-covered action → V1.
- P4: PI-Z carries no U → no P4.
- Compromise: no attempt or outcome element → undetermined. Triage: T2 (V1 not T1).
**Result:** `malicious / undetermined / high`

#### Row 8a — high-tier TI contact only (vendor agent process)
- TI: exact ipv4, matched on the connection record, evidence-independent with original first-seen provenance, ≤ 30 days, high confidence, vetted, unshared → S2. The process's signature is irrelevant here (and no admissible signature source exists, B-3).
- M: unexplained S → V1. Compromise: S2 not download-linked → undetermined (R-6). Triage: T1.
**Result:** `malicious / undetermined / critical`

#### Row 8b — the same, destination listed by a current vendor list
- A vendor list never mitigates S2 and is not an authorisation (U-1); in addition its applicability would need an admissible code-signature source (B-3). Either way no explanation and no legitimate side for V2. As 8a.
**Result:** `malicious / undetermined / critical`

#### Row 8c — unverified medium TI, vendor list not current (draft 4)
- TI: medium, unverified grade (community source, sharing unknown) → non-contributing. The list covers 9.3 only and its publisher dimension is not observable (no admissible signature record; the v7 draft no longer asserts signature fields on the Sysmon 1 record) → NOT_COVERING; no RF6.
- M: none. V3 blocked (unexplained indicator) → V4.
- Evidence (actual facts of the fixture): AGG reports one limitation of kind `reference_data_not_covering` (NOT_COVERING list, C-5); CTX computes `version_current = mismatch` (the observed FileVersion 9.4 is not in the list's `covers_versions` ['9.3']; the list is 15 days old) and attaches the sub-label `reference_data_not_current_for_observed_version` with the unverified input `FileVersion` (B-1). The publisher dimension is not observable (B-3).
- Interpretation (revision 4.8): FileVersion is an unverified Sysmon field name, so the sub-label is not verified evidence that the reference data is not current; a NOT_COVERING result alone (also raised by a publisher, process or destination mismatch) is not that evidence either. None of the four §5.9 visibility limitations (telemetry gap; truncated or not fully decodable command; reference data not current; context defect) is established; no T1 or T2 clause holds.
- Triage: T3 (an unexplained medium TI match, unverified grade; the same result as row 8f).
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8d — medium TI mitigated by an applicable list (signature-dependent)
- Requires process provenance from an admissible code-signature record (valid, publisher = the list's publisher) — none is verified (B-3). Given one: the list is authentic, current, applicable and lists the IP exactly → the medium match is explained; V3a (every indicator explained; no RF, defect or gap).
- Not authorable in held-out scenarios until B-3 is resolved (§10.2).
**Result:** `benign / none_observed / low`

#### Row 8e — corroboration-grade medium TI alone
- One contributing U (label-free TI). M: single U → none. V3 blocked → V4.
- Triage: no limitation → T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8f — unverified medium TI alone
- Non-contributing indicator; blocks V3 → V4. Triage: T3 (unexplained medium TI, either grade).
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8g — an explained PE download with two TI matches about one behaviour instance (I-4)
- Local activity: an approved script (content-linked, FULL) runs `DownloadFile('http://198.51.100.60/agent.exe', 'C:\ProgramData\Agent\agent.exe')`; destination and path are in the approved text and listed in the approval. Transfer is confirmed by a proxy record (200, bytes > 0) attributed unambiguously (exactly one process has a matching connection). A Sysmon 29 record (new PE file; SHA256 entry; same ProcessGuid; after the proxy record) ties the content hash non-circularly. The process-start labels are explained (case 2); RF1/RF4/RF5 are covered by the exact approved command and approved path.
- External: corroboration-grade medium TI on 198.51.100.60 and on the tied SHA-256, both external with original first-seen before the event, both about the same behaviour instance → one contributing indicator (I-4); a change approval never explains TI → unexplained.
- M: one unexplained contributing indicator only → no M; not V2; V3 blocked → V4. Triage: T3.
- Reachability: `row_8g_construction()` checks the Sysmon 29 variant (subject to B-1) and, as a specification-only check, an EDR variant (B-2).
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8h — corroboration-grade TI + RF6 on the same destination
- A signed agent with an applicable, current allow-list that does not list the destination → RF6 (OBS:dest); the TI match is on the same observable.
- I-3: one count for M — the TI match counts, RF6 adds nothing. M: single U → none → V4.
- Triage: T2 (≥ 1 uncovered RF root: RF6 still raises triage).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9a — draft 5
- Indicators: P2 (SP; anchor on G1; download + execute instructed; same-PI connection within 2 s; concealment; destination not FULL-covered). RF1, RF2, RF4 and RF5 all sit on root PI (RF5's path is entailed).
- Context: change PARTIAL → no explanation, no intent evidence. Independence: every RF shares the SP's root or command → no corroboration; no TI.
- M: SP alone → V4.
- States (separate, F-7): download requested; attempted (own connection); transfer confirmed (proxy record attributed because exactly one process — this PI — has a matching connection, F-6); file created (Sysmon 11 at the named path); content hash not recorded; execution instructed; execution not observed (R-5).
- Compromise: undetermined. Triage: T1 fails (no S, no P1S/P4, no probable/confirmed, the P2 download is not execution-observed, no known content, RF roots = 1) → T2 (unexplained SP).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9b — 9a + unverified medium TI on the destination
- The TI is non-contributing (I-2a) → no corroboration → as 9a. It also blocks benign (already blocked).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9c — 9a + corroboration-grade TI on the destination (I-2)
- TI: corroboration-grade, exact ipv4, matched on the connection record, current, external basis, original first-seen before the event → it may corroborate P2 although it concerns the same destination (I-2). I-3: the TI match counts, RF4 does not.
- M: SP + independent contributing U → V1 (context PARTIAL).
- Download linkage: P2 is on PI-D's root and the TI match is on D's destination → download-linked. D's states: download attempted, transfer confirmed (proxy), execution not observed → attempted.
- Triage: T1 fails (no S; attempted; no observed execution; no known content; RF roots = 1) → T2 (V1).
**Result:** `malicious / attempted / high`

#### Row 9d — 9a + high-tier TI on the destination
- S2 (independent, exact ipv4) → M → V1. S2 is on D's destination → download-linked → attempted (transfer confirmed, execution not observed). The rule "S2 contact alone → undetermined" does not apply because the contact is download-linked.
- Triage: T1 (unexplained S).
**Result:** `malicious / attempted / critical`

#### Row 9e — 9a + a tied EDR content-hash record of inv.ps1 matching high-tier TI (EDR-dependent)
- Hash source: an EDR file record with documented fields (Sysmon 29 is inadmissible for a .ps1; no named stream is shown, so no Sysmon 15). Tied non-circularly (same process, named path, after the separate proxy transfer record).
- TI high on that hash → S2 on content (known malicious content). M → V1; download-linked → attempted. Triage: T1.
- **EDR-dependent** (F-4, B-2): specification only.
**Result:** `malicious / attempted / critical`

#### Row 9f — 9a + execution of inv.ps1 observed, nothing else
- Execution observed is an activity state of the P2 download (e.g. a 4104 record for that path — field names unverified, B-4), not corroboration; the script-block content supports no indicator.
- M: SP alone → V4; compromise undetermined.
- Triage: T1 (an unexplained P2 whose download is execution-observed) — R-3's "additional evidence of execution".
**Result:** `insufficient_evidence / undetermined / critical`

#### Row 9g — 9c + execution of inv.ps1 observed
- M as 9c (download-linked). D's state "execution observed" (e.g. a 4104 record for that path) → probable.
- Triage: T1 (compromise probable; also an SP with execution observed).
**Result:** `malicious / probable / critical`

#### Row 9h — 9g + harmful execution confirmed
- An indicator attributable to D's executed content (e.g. S1 inside the script-block content) → harmful execution confirmed → download-linked confirmed. T1.
**Result:** `malicious / confirmed / critical`

#### Row 9i — FULL approval of that exact script
- The change FULL-covers PI (content-linked); destination and path are entailed by the approved text; RF1/RF2 are part of the exact approved command; RF4 and RF5 are covered (destination and path entailed). P2 requires a destination that is not FULL-covered → P2 not formed. Supported labels are explained (case 2).
- V3a: all explained; no uncovered RF; no defect or gap.
**Result:** `benign / none_observed / low`

#### Row 9j — 9a + circular vetted TI on the destination
- The finding derives from this activity (internal detection, or first_seen after the event) → not evidence-independent → tier low (recorded only).
- As 9a.
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9k — 9a + high-tier TI on an inv.ps1 hash with no tied content-hash record
- There is no admissible content-hash record tied to the transfer (none at all, or only a Sysmon 29 record, which is inadmissible for a .ps1) → the TI matches no observed value → low.
- As 9a.
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9l — 9a with an ambiguous proxy record
- A second process (different ProcessGuid) has a connection with the same source IP, destination IP and port within 5 s of the proxy record → two candidate processes → the proxy record is unattributed (F-6).
- States: download attempted (the PI's own connection); transfer **not** confirmed; the file-created state is unaffected.
- Indicators and M as 9a (P2 needs the PI's own connection, which exists) → V4. Triage: T2 (unexplained SP).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9m — 9c with the same proxy ambiguity
- M as 9c (P2 + corroboration-grade TI on the destination, matched on the PI's own connection record) → V1, download-linked.
- States: download attempted; transfer not confirmed (proxy unattributed) → still attempted (attempt evidence suffices).
- Triage: T2 (V1 not T1).
**Result:** `malicious / attempted / high`

#### Row 10 — supported U + telemetry gap
- Single U → V4 (the gap also blocks V3). Triage T2 (U with a visibility limitation).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 11a — nothing suspicious, complete inventory, no ticket
- No supported malicious-indicative label, no SP, no TI ≥ medium, no RF; the inventory declares process (full command lines), network and file telemetry; every command is fully decodable; no gap → V3b.
**Result:** `benign / none_observed / low`

#### Row 11b — nothing suspicious, telemetry incomplete or undeclared
- V3b fails (no complete inventory); V3a fails (no explanation applies) → V4. No indicator → T4.
**Result:** `insufficient_evidence / undetermined / low`

#### Row 12a — FULL context + an uncorroborated U on an unlinked root
- AU's behaviour explained; one unexplained U on an uncovered root not linked to AU; no RF.
- M: none → V4 (unexplained U blocks V3). Triage T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 12b — S1 Sysmon 10 access only + a DEFECTIVE change record
- A defective record explains nothing and creates no benign evidence. M (S) → V1; no proof of extraction → attempted (F-1, F-2); T1.
**Result:** `malicious / attempted / critical`

#### Row 13a — P3 alone
- Indicators: P3 (SP; anchor on the child's group; the child's `obfuscated_command` label is on the same group → same indicator). RF3 (and RF4 if it connects) on the child's root.
- M: SP alone → V4.
- Triage: T1 fails — P3 is not a P2 download with execution observed; the child process is part of the P3 definition, not an additional execution observation (X-1); no S, no probable/confirmed → T2 (unexplained SP).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 13b — P3 + corroboration-grade TI on the child's destination
- I-2: TI may corroborate P3 although it concerns the child's destination; I-3: TI counts, RF4 does not.
- M: SP + independent U → V1.
- Compromise: P3 + corroboration → probable (the child process is observed execution of the delivered document's code; this is different from R-5, where the downloaded file itself never ran).
- Triage: T1 (compromise probable).
**Result:** `malicious / probable / critical`

#### Row 14a — P4
- PI-A: unexplained encoded PowerShell with `obfuscated_command` (a non-persistence U). Within 30 min PI-A's child runs `schtasks /create`, and a 4698 record evidences the task (a distinct BI, causally linked) → P4.
- M: unexplained M-establishing pattern → V1. Compromise: P4 → confirmed. Triage: T1 (unexplained P4).
**Result:** `malicious / confirmed / critical`

#### Row 14b — interpreter without a supported U spawns schtasks
- PI-A carries only `command_interpreter_execution` (anchor-only) → P4(i) fails (U-4).
- The persistence labels on the interpreter's start, the schtasks child and the entailed 4698 BI derive from one command text → one U (I-1, M-3).
- M: single U → V4. Triage T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 14c — approved script creates the task
- PI-A FULL-covered; the task name is in the approved text → the task BI is entailed → explained; P4 needs an unexplained PI-A → no.
- V3a.
**Result:** `benign / none_observed / low`

#### Row 14d — a lone schtasks with its 4698 record
- The `scheduled_task_persistence` label on the start and the 4698 task BI are entailed by the same command → one U (M-3). P4 fails (the only label is a persistence label, M-4).
- M: none → V4. Triage T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 15a — unapproved plain download + corroboration-grade TI on its destination
- Indicators: `ingress_tool_transfer` U on PI-D (download indicator in the plain command; no concealment, so no P2); corroboration-grade TI on D's destination (I-2: same observable, independent evidence provenance).
- M: U + independent contributing U → V1. Download-linked (constituents on PI-D's root and on D's destination). D: transfer confirmed by proxy; execution not observed → attempted.
- Triage: T1 fails (no S, attempted, no SP, no known content, RF roots ≤ 1) → T2 (V1).
**Result:** `malicious / attempted / high`

#### Row 15b — 15a + execution of the downloaded content observed
- As 15a; D's execution observed (a process whose image is the downloaded path) → probable. Triage T1 (compromise probable).
**Result:** `malicious / probable / critical`

#### Row 15c — 15b + a harmful indicator attributable to the executed content
- A subsequent indicator in D's executed process tree (e.g. a supported `local_account_creation` corroborated on another root) → harmful execution confirmed → confirmed. T1.
**Result:** `malicious / confirmed / critical`

#### Row 15d — M unrelated to a download; the download is FULL-approved and no uncovered, M-establishing constituent remains on its root
- Premise (revision 4.6, OC-1; this row overrides the default of no context record): P-Z is a separate ConfigMgr Run Scripts process — parent CcmExec.exe, user SYSTEM, its script content exposed through `-EncodedCommand` — whose decoded script is `Invoke-WebRequest -Uri http://198.51.100.80/tool.exe -OutFile C:\Users\Public\tool.exe`. The CcmExec parent (A2), the readable launch form (A1) and the attached script export (A3) are the ConfigMgr assumptions of design §5.2.5 (AS-1), as for rows 6a, 8g and 9i; they are unconfirmed ConfigMgr capabilities, unrelated to the AGG implementation obligations A-1 … A-3.
- Context: one approved change record and one attached script export. The change FULL-covers P-Z's start: status, host, window, mechanism (CcmExec parent), principal (SYSTEM), independent telemetry (Sysmon vs ITSM) and action identity by content link, reached by `approved_content_ref`. The approved action is P-Z's process and its action; the approved text names, and the approval lists (`approved_destinations`, `approved_paths`), the destination 198.51.100.80 and the output path `C:\Users\Public\tool.exe`, so P-Z's flow and file write are entailed and listed (case 2).
- Two hashes, kept apart: (1) the **approved-content hash** — the AEGIS-derived SHA-256 of the decoded PowerShell script text — equals the action's `content_sha256_derived` and the attachment's `script_text_sha256_derived`; it identifies the approved script and its attached export and nothing else. (2) The **payload** `tool.exe` has no hash at all: no admissible content-hash record of it exists (no Sysmon 29), so "content hash recorded" is false, no payload hash is tied, and no TI match on the payload is available or assumed. The script hash is not, and is never used as, a hash of `tool.exe`.
- Red flags on P-Z's root (PI:P-Z), four separate facts:
  - **Records that exist:** RF1 (download cradle in P-Z's command; its process-creation record), RF4 (public destination of a cradle process; the flow and proxy records), RF5 (executable written to the user-writable `C:\Users\Public\tool.exe`; the file-creation record). They are recorded; this row does not say that P-Z has no red flags.
  - **`counts_for_m`:** true for all three. It reflects only the I-3 allocation of a destination's count (no TI and no RF6 competes for 198.51.100.80); it does not express coverage.
  - **Covered or uncovered:** all three are covered — RF1 as part of the exact approved command; RF4 because the destination is entailed by the approved text and listed; RF5 because the path is entailed and listed. Uncovered RF roots: none.
  - **Pair-eligible or not:** a red flag can join a U + RF path only if it is uncovered and counts for M (independence §5.6 is then decided). None of the three is pair-eligible, so no U + RF path exists and no uncovered, M-establishing constituent remains on P-Z's root. (They also add no uncovered RF root to triage.)
- Indicators: `obfuscated_command` U on P-X and `local_account_creation` U on P-Y — different roots, observables and records, neither derived from the other → I-1 → M. Both starts are UNRELATED to the change (mechanism mismatch) and neither is case-3 activity → V1. No indicator is on P-Z or on the executed payload, and no TI exists.
- Labels proposed on P-Z (not part of this row's scenario). Not every supported label on P-Z is explained: a label is explained as case 2 only when its underlying observable is entailed by the decoded approved script and the applicable CTX coverage holds. `ingress_tool_transfer` on P-Z's start (the download command is the exact approved script) or on P-Z's flow to the approved destination (entailed and listed) is explained and adds no path. The same label on a flow from P-Z to a destination the script does not name is neither entailed nor listed: it is case-3 activity of P-Z, stays unexplained and brings uncovered RF4/RF6 — a different scenario, outside this row. A proposal that yields no supported indicator adds nothing.
- The executed payload process (image = the downloaded path, parent P-Z): its own comparison with the change is UNRELATED (mechanism mismatch: neither it nor its parent is CcmExec; its executed content is not observable). Separately, as a descendant of P-Z it is a case-3 **candidate** of the approval (attributable to P-Z, neither entailed nor listed). It carries no indicator and no red flag, so no M is established on it: it is not harmful case-3 activity, gives no V2 and is no M constituent. The two facts do not conflict: one compares the change with that process start, the other places it in the approved process's attribution scope.
- D's activity states (P-Z's own): requested; attempted (own connection to the URL's host within 2 s); transfer confirmed (proxy record, 200, bytes > 0, attributed to P-Z, the only candidate); file created (file-creation record at the named path); content hash recorded: no (see the hashes above); execution not instructed (the script only downloads); execution observed (the child process above; not the stager, R-5); harmful execution not confirmed: neither U is attributable to the executed payload (P-X starts before the download; P-Y's parent is explorer.exe, and it is not in the payload's process tree).
- Download linkage (§5.8(a), unchanged): no M constituent is on P-Z's root (no indicator; RF1/RF4/RF5 covered, not pair-eligible), on D's destination (no TI) or on D's hash (no payload hash, no TI) → not download-linked → it cannot upgrade compromise. The only M path, U + U, has no attempt or outcome element → undetermined. Without the approval the same telemetry gives six valid U + RF paths on P-Z's root (the derived, non-frozen unapproved variant of OC-1), and §5.8(a) would make that download linked; revision 4.6 does not change that rule.
- Triage: T1 fails (no unexplained S, no P1S/P4, compromise undetermined, no SP, no known malicious content, no uncovered RF roots) → T2 (V1 not T1).
**Result:** `malicious / undetermined / high`

#### Row 15e — S1 Sysmon 10 only + a separate download-linked M with execution observed
- Paths: S1 access only → attempted; download-linked M (as 15b) → probable. Precedence: highest level → probable.
- Triage: T1 (unexplained S; compromise probable).
**Result:** `malicious / probable / critical`

## Cross-checks done by hand
- **TRIAGE precedence:** every T1 row has an unexplained S, unexplained P1S/P4, probable/confirmed compromise, an SP with observed execution, or known malicious content. No row reaches critical through RF roots alone. TRIAGE-2.4 changes only the wording of T1's SP condition (X-1).
- **D-17:** every malicious row is high or critical, except 2a/2b (attempted-only P1).
- **COMP:** every V1 row maps to exactly one §5.8 path (highest wins). V2 and V4 rows are undetermined; V3 rows are none_observed.
- **SP never alone:** 9a, 9b, 9f, 9j, 9k and 13a are all V4.
- **Unverified TI never contributes:** 8c, 8f and 9b.
- **Vendor list:** it mitigates only medium TI (8d); it never touches S2 (8b) or `conflicting`.
- **S1 basis:** command-only and Sysmon-10-only rows (1a, 1e, 1g, 1h, 12b) are attempted; probable or confirmed S1 rows (1d, 1f) have a validated dump.
- **Download linkage:** attempted (9c, 9d, 9e, 15a), probable (9g, 15b, 15e), confirmed (9h, 15c); unrelated download (15d) undetermined.
- **EDR-dependent rows** (1d, 1f, 9e) and the **signature-dependent row** (8d) are specification only (F-4, B-3).
- **Proxy attribution:** 9a/9c attributed (one candidate); 9l/9m unattributed (two candidates) — transfer not confirmed.
- **Drafts:** D1 = 3a, D2 = 6a, D3 = 4b, D4 = 8c, D5 = 9a.
