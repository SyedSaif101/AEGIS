# Manual review of the decision table — revision 4.4 (PROV-1.3, CTX-1.4, AGG-2.4, COMP-1.4, TRIAGE-2.3)

**What this is.** A by-hand derivation of every row of §5.10 of `docs/experiment_design_qwen_roles.md` from the policy prose
(§5.1–§5.9), written 2026-11-30 by the AI assistant that also wrote the policies. It supersedes the revision-4.3 review
(`docs/policy_table_review_rev4_3.md`, kept unchanged); rows not listed below as changed were re-read against the revision-4.4
prose and their derivations still hold. It is a reasoned review, **not a test**: no
policy is implemented, and nothing here has been executed. `build_drafts_v6.py --audit-doc` only checks that each row's stated
result below equals the table (consistency); it does not check the reasoning.

**Method per row.** (1) Indicators and their tiers, with evidence provenance (EP), observable (OBS) and behaviour root (BP) where
independence matters. (2) Context result and explanation. (3) Independence (§5.6) and whether M is established (§5.7 step 3).
(4) Verdict, first matching of V1–V4. (5) Compromise (§5.8). (6) Triage, first matching level of §5.9, stating why the higher
levels fail. Unless a row says otherwise: no other indicator, no red flag, no telemetry gap, complete and fully decodable
telemetry, no context record.

**Rows freshly derived in revision 4.4:** 1a, 1c, 1d, 1e, 12b (S1 evidence bases); new 1f, 1g, 1h; 8g (new reachable
construction); 9c, 9d, 9e, 9g, 9h, 9k (download linkage and content-hash semantics); 7b (M-7 stated as an explicit rule); new
15a–15e (general download-linked compromise and precedence).

## Revision-4.4 corrections reflected below
- S1 basis decides the compromise level: command only → attempted; Sysmon 10 (requested access) → attempted; validated dump
  artifact → probable; plus an attributable follow-on → confirmed. S1 stays an S indicator (malicious, critical) in every case.
- Transfer is confirmed only by a proxy record merged into the downloader's flow; a content hash is tied only by a separate,
  admissible content-hash record (no Sysmon 29 for scripts; EDR only with documented fields), never circularly.
- TI is ipv4 or sha256 only, with verified original first-seen provenance; anything else fails closed.
- Download linkage: M must have a constituent on the downloading process's root, or a TI match on its destination or tied hash;
  unrelated downloads never change compromise.
- A change approval never explains a TI match.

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
| N-1 | 1h | does an attributable follow-on lift S1 above attempted without a validated dump? | no (linking a later logon to this dump is an inference); open for confirmation (doc §14) |
| — | 8g (draft wording) | a "tied payload hash with no local indicator" cannot occur: tying needs a command naming the path, which supports `ingress_tool_transfer` | row reworded; COMP row for download-related M generalised beyond P2 |
| — | 8d | rev 4.2 called vendor-list mitigation "FULL coverage" while U-1 says a list is not authorisation | the list now only *mitigates*; V3a is "every indicator explained" |

## Row derivations

#### Row 1a — S1 from Sysmon 10 lsass access only + an unrelated approved change
- Indicators: S1 (`credential_dumping`, basis (b): Sysmon 10 to lsass with GrantedAccess including 0x0010 by a non-allow-listed image). A Sysmon 10 record shows that the process **opened** lsass with those **requested** rights, not that memory was read.
- Context: UNRELATED → no effect. Nothing explained.
- M: unexplained S → M → V1 (no FULL-covered action involved).
- Compromise: S1 access only → attempted (no validated dump; no follow-on).
- Triage: T1 (unexplained S). The tier, verdict and triage are unchanged from rev 4.3; only the compromise level changed (C-1).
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

#### Row 1d — S1 with a validated dump artifact, then an attributable follow-on
- Indicators: S1 with basis (c): an EDR file record attributed to the S1 process instance, size > 0, file type windows_minidump from the MDMP content signature, SHA-256, after the access. Then an independent indicator attributable to the extraction (an authentication by an account that had a logon session on that host at dump time, from another source, after the dump), on another root and observable (I-1).
- M: unexplained S → V1.
- Compromise: validated dump → probable; plus the attributable follow-on → confirmed.
- Triage: T1 (unexplained S; compromise confirmed).
**Result:** `malicious / confirmed / critical`

#### Row 1e — S1 from command text only
- Indicators: S1 with basis (a): dump tooling against lsass in the command; no Sysmon 10, no dump record.
- M: unexplained S → V1. Compromise: command only → attempted (instructed, not observed). Triage: T1. D-17 satisfied.
**Result:** `malicious / attempted / critical`

#### Row 1f — S1 with a validated dump artifact
- Indicators: S1 with basis (c) (as in 1d), no follow-on.
- M: unexplained S → V1. Compromise: validated dump → probable. Triage: T1 (unexplained S; compromise probable).
**Result:** `malicious / probable / critical`

#### Row 1g — Sysmon 10 access + a Sysmon 11 record creating lsass.dmp
- Indicators: S1 (basis b). The Sysmon 11 FileCreate record shows that a file named lsass.dmp was created; it carries no size, hash or content type, so it is **not** a validated dump artifact (§5.1(4)).
- M: unexplained S → V1. Compromise: attempted. Triage: T1.
**Result:** `malicious / attempted / critical`

#### Row 1h — Sysmon 10 access + a later follow-on, no validated dump
- Indicators: S1 (basis b); a later independent indicator by an account with a session on the host.
- M: unexplained S (and an independent U) → V1.
- Compromise: COMP requires a validated dump before a follow-on can confirm; attributing a later logon to this access without one is an inference (N-1) → stays attempted. The follow-on is not download-linked and has no outcome element of its own.
- Triage: T1 (unexplained S).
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
- Compromise: P1S + session follow-on → confirmed. Triage T1.
**Result:** `malicious / confirmed / critical`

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

#### Row 8a — high-tier TI contact only
- TI: exact, relevant (observed connection), evidence-independent, ≤ 30 days, high confidence, vetted, unshared → S2.
- M: unexplained S → V1 (no FULL-covered action).
- Compromise: S2 contact with nothing else → undetermined (R-6).
- Triage: T1 (unexplained S).
**Result:** `malicious / undetermined / critical`

#### Row 8b — the same, destination listed by a current vendor list
- A vendor list never mitigates S2 and is not an authorisation (U-1) → no explanation and no legitimate side for V2. As 8a.
**Result:** `malicious / undetermined / critical`

#### Row 8c — unverified medium TI, vendor list not current (draft 4)
- TI: medium, unverified grade (community source, sharing unknown) → non-contributing. List covers 9.3 only → NOT_COVERING (reference-data limitation), no RF6.
- M: none. V3 blocked (unexplained indicator) → V4.
- Triage: T2 (unexplained medium TI with a visibility limitation).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 8d — medium TI mitigated by an applicable list
- TI medium (either grade); the list is authentic, current, applicable and lists the IP exactly → the match is explained.
- V3a: every indicator explained; no RF, no defect, no gap.
**Result:** `benign / none_observed / low`

#### Row 8e — corroboration-grade medium TI alone
- One contributing U (label-free TI). M: single U → none. V3 blocked → V4.
- Triage: no limitation → T3.
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8f — unverified medium TI alone
- Non-contributing indicator; blocks V3 → V4. Triage: T3 (unexplained medium TI, either grade).
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8g — an explained download with two TI matches about one behaviour instance (I-4)
- Local activity: an approved script (content-linked, FULL) runs `DownloadFile('http://198.51.100.60/agent.msi', 'C:\ProgramData\Agent\agent.msi')`. The destination and path are in the approved text and listed in the approval. Transfer is confirmed by the proxy record (200, bytes > 0) merged into that process's flow. An EDR file record (documented fields, SHA-256, same process_guid, after the proxy record) ties the content hash non-circularly. `ingress_tool_transfer` / `obfuscated_command` on the process start are explained (case 2); RF1 and RF4 are covered by the exact approved command; no RF5 (.msi is not a script/executable path in RF5).
- External: corroboration-grade medium TI on 198.51.100.60 (matched on the connection record) and on the tied SHA-256 (matched on the EDR record), both with external basis and original first-seen before the event. Both concern the same behaviour instance (that process's flow and the content transferred in it) → **one** contributing indicator (I-4).
- Explanation: a change approval never explains a TI match (C-9); no vendor list applies → the TI indicator is unexplained.
- M: one unexplained contributing indicator and no other unexplained independent indicator or uncovered RF → no M. It is not case-3 M, so not V2. V3 blocked (unexplained indicator) → V4.
- Triage: no limitation → T3 (unexplained medium TI).
- Reachability: `row_8g_construction()` in `build_drafts_v6.py` builds these records and checks FULL coverage, the non-circular tie, both TI grades and the shared behaviour instance (run by `--selftest` and `--audit-doc`).
**Result:** `insufficient_evidence / undetermined / medium`

#### Row 8h — corroboration-grade TI + RF6 on the same destination
- A signed agent with an applicable, current allow-list that does not list the destination → RF6 (OBS:dest); the TI match is on the same observable.
- I-3: one count for M — the TI match counts, RF6 adds nothing. M: single U → none → V4.
- Triage: T2 (≥ 1 uncovered RF root: RF6 still raises triage).
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9a — draft 5
- Indicators: P2 (SP; anchor on G1; download + execute instructed; same-PI connection within 2 s; concealment; destination not FULL-covered). RF1, RF2, RF4 and RF5 all sit on root PI (RF5's path is entailed).
- Context: change PARTIAL (principal and action undeclared) → no explanation, no intent evidence.
- Independence: every RF shares the SP's root or command (I-5) → no corroboration; no TI.
- M: SP alone → none → V4.
- Activity states: download requested, attempted, transfer confirmed, execution instructed; execution not observed (the stager's start is not execution of inv.ps1, R-5).
- Compromise: V4 → undetermined.
- Triage: T1 fails (no S, no P1S/P4, compromise not probable/confirmed, execution not observed, no known content, RF roots = 1); T2 (unexplained SP).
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

#### Row 9e — 9a + a tied EDR content-hash record of inv.ps1 matching high-tier TI
- Hash source: an EDR file record with documented hash, SHA-256 algorithm, path, time and process_guid fields. (Sysmon 29 would be inadmissible for a .ps1; Sysmon 15 arises only when a named stream is created, which this download does not show.) It names the path from the decoded command, has the same process_guid, and is later than the separate proxy transfer record → tied without circularity.
- TI: high tier on that hash → S2 on content (known malicious content). M → V1; download-linked (D's tied hash) → attempted (no execution observed).
- Triage: T1 (unexplained S; known malicious content).
**Result:** `malicious / attempted / critical`

#### Row 9f — 9a + execution of inv.ps1 observed, nothing else
- Execution observed is an activity state, not corroboration; the script-block content supports no indicator.
- M: SP alone → V4; compromise undetermined.
- Triage: T1 (unexplained SP with execution observed of the downloaded content) — R-3's "additional evidence of execution".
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
- A defective record explains nothing and creates no benign evidence. M (S) → V1; S1 access only → attempted; T1.
**Result:** `malicious / attempted / critical`

#### Row 13a — P3 alone
- Indicators: P3 (SP; anchor on the child's group). The child's `obfuscated_command` label is on the same group → part of the same indicator. RF3 (and RF4 if it connects) sit on the child's root.
- M: SP alone → V4. Triage: T2 (unexplained SP).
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

#### Row 15d — M unrelated to a download; the download's own process has no M constituent
- M: two independent U on processes P-X and P-Y → V1, no attempt or outcome element → undetermined.
- A separate download D by P-Z (no supported label, no RF, no TI) is transferred and executed, but no M constituent is on P-Z's root, D's destination or D's hash → not download-linked → it cannot upgrade compromise.
- Triage: T2 (V1 not T1).
**Result:** `malicious / undetermined / high`

#### Row 15e — S1 Sysmon 10 only + a separate download-linked M with execution observed
- Paths: S1 access only → attempted; download-linked M (as 15b) → probable. Precedence: highest level → probable.
- Triage: T1 (unexplained S; compromise probable).
**Result:** `malicious / probable / critical`

## Cross-checks done by hand
- **TRIAGE precedence:** every T1 row has an unexplained S, unexplained P1S/P4, probable/confirmed compromise, an SP with observed execution, or known malicious content. No row reaches critical through RF roots alone. TRIAGE-2.3 is unchanged in 4.4.
- **D-17:** every malicious row is high or critical, except 2a/2b (attempted-only P1).
- **COMP:** every V1 row maps to exactly one §5.8 path (highest wins). V2 and V4 rows are undetermined; V3 rows are none_observed.
- **SP never alone:** 9a, 9b, 9f, 9j, 9k and 13a are all V4.
- **Unverified TI never contributes:** 8c, 8f and 9b.
- **Vendor list:** it mitigates only medium TI (8d); it never touches S2 (8b) or `conflicting`.
- **S1 basis:** command-only and Sysmon-10-only rows (1a, 1e, 1g, 1h, 12b) are attempted; probable or confirmed S1 rows (1d, 1f) have a validated dump.
- **Download linkage:** attempted (9c, 9d, 9e, 15a), probable (9g, 15b, 15e), confirmed (9h, 15c); unrelated download (15d) undetermined.
- **Drafts:** D1 = 3a, D2 = 6a, D3 = 4b, D4 = 8c, D5 = 9a.
