# Manual review of the decision table — revision 4.3 (PROV-1.2, CTX-1.3, AGG-2.3, COMP-1.3, TRIAGE-2.3)

**What this is.** A by-hand derivation of every row of §5.10 of `docs/experiment_design_qwen_roles.md` from the policy prose
(§5.1–§5.9), written 2026-11-30 by the AI assistant that also wrote the policies. It is a reasoned review, **not a test**: no
policy is implemented, and nothing here has been executed. `build_drafts_v5.py --audit-doc` only checks that each row's stated
result below equals the table (consistency); it does not check the reasoning.

**Method per row.** (1) Indicators and their tiers, with evidence provenance (EP), observable (OBS) and behaviour root (BP) where
independence matters. (2) Context result and explanation. (3) Independence (§5.6) and whether M is established (§5.7 step 3).
(4) Verdict, first matching of V1–V4. (5) Compromise (§5.8). (6) Triage, first matching level of §5.9, stating why the higher
levels fail. Unless a row says otherwise: no other indicator, no red flag, no telemetry gap, complete and fully decodable
telemetry, no context record.

**Rows changed by this review (vs revision 4.2):** 1a/1c/1d/12b now specify *access observed*; 1b requires explicit
`approved_access_targets`; new rows 1e, 8g, 8h, 9j, 9k, 14d; 9e requires a tied file-hash record; 7c specifies that the
unrelated process carries no U; COMP gained a general "download-related M" path (found while deriving a draft of 8g).

## Ambiguities found and the rule chosen

| # | Where | Ambiguity | Rule chosen (safer experimental rule) |
|---|---|---|---|
| M-1 | 1a, 1e | S1's support rule accepts command text alone, but COMP called every S1 "credential material read" | command-only S1 → attempted; access observed (Sysmon 10 / dump file) → probable |
| M-2 | 1b | process-access BIs had no entailment or explanation rule | process access is a BI; explained only if the target is explicitly listed in `approved_access_targets` |
| M-3 | 7b, 14b, 14d | a task/service BI and the command naming it could be counted twice | task/service BIs are entailed by a command that names them → one root |
| M-4 | 7b, 14d | a lone `schtasks` command could satisfy P4 with its own label | P4's initial U must be a non-persistence label; persistence must be evidenced by a persistence record |
| M-5 | 9c, 9j | "independent" TI was undefined when the finding may come from our own detection | external `finding_basis` and `first_seen` before the event; otherwise circular (low) |
| M-6 | 8g | several TI matches about one flow | one count (I-4) |
| M-7 | 7b | is the path referenced in a task's action a shared observable with the file write? | **open (doc §14)**; applied: no (two observed actions, separate records) |
| — | 8g (draft wording) | a "tied payload hash with no local indicator" cannot occur: tying needs a command naming the path, which supports `ingress_tool_transfer` | row reworded; COMP row for download-related M generalised beyond P2 |
| — | 8d | rev 4.2 called vendor-list mitigation "FULL coverage" while U-1 says a list is not authorisation | the list now only *mitigates*; V3a is "every indicator explained" |

## Row derivations

#### Row 1a — S1 with lsass access observed + an unrelated approved change
- Indicators: S1 (`credential_dumping` supported by Sysmon 10 to lsass with 0x0010, non-allow-listed image; basis *access observed*), root PI-X.
- Context: the change does not match host/time/mechanism of PI-X → UNRELATED → no effect. Nothing explained.
- M: unexplained S → M.
- Verdict: no FULL-covered action is involved → V1 malicious.
- Compromise: S1 access observed → probable (no follow-on).
- Triage: T1 (unexplained S).
**Result:** `malicious / probable / critical`

#### Row 1b — S1 by an approved credential-audit tool, lsass explicitly approved
- Indicators: S1 on the process-access BI (PI-A, lsass), entailed root PI-A.
- Context: the change FULL-covers PI-A's start (all required dimensions, independent telemetry); the access BI's target is listed in `approved_access_targets` → case 2 → S1 explained; no uncovered RF on PI-A.
- M: none (S explained). V3: no unexplained indicator, no uncovered RF, no defect, no gap; V3a applies (explanation by FULL coverage).
- Compromise: V3 → none_observed. Triage: no T1–T3 condition → T4.
**Result:** `benign / none_observed / low`

#### Row 1c — FULL-covered script, then lsass access by a descendant not listed
- Indicators: S1 (access observed) on PI-B, a descendant of AU = PI-A.
- Context: AU FULL; PI-B's access is neither entailed nor listed → case 3 → S1 unexplained.
- M: unexplained S on case-3 activity linked to AU (descendant).
- Verdict: V1 fails (a constituent is linked case-3 activity) → V2 conflicting.
- Compromise: V2 → undetermined.
- Triage: T1 (unexplained S) precedes T2's V2 rule.
**Result:** `conflicting / undetermined / critical`

#### Row 1d — S1 access observed, then an independent linked indicator
- Indicators: S1 (access observed, root PI-X); later a supported U on another root and observable linked by host or account (e.g. logon with an account whose credentials were exposed).
- M: unexplained S. Verdict V1.
- Compromise: S1 + subsequent independent linked indicator → confirmed.
- Triage: T1 (unexplained S; compromise confirmed).
**Result:** `malicious / confirmed / critical`

#### Row 1e — S1 from command text only
- Indicators: S1 supported by dump tooling in the command (basis *command only*); no Sysmon 10 and no dump-file record.
- M: unexplained S → V1.
- Compromise: command-only S1 → attempted (M-1: the credential read is instructed, not observed).
- Triage: T1 (unexplained S). D-17 satisfied.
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

#### Row 7b — the §5.2.4 example
- AU = PI-A FULL; its execution explained (case 2).
- Indicators: `scheduled_task_persistence` on PI-B's start and on the 4698 task BI, entailed by PI-B's command → one U, root PI-B (M-3); RF5 on PI-A's non-entailed write of u.exe → root BI:write.
- Independence (I-1/I-5): roots differ (PI-B vs BI:write); observables differ (task Updater vs file path; the path in the task's action is a reference, M-7); separate records; neither derived from the other → independent.
- M: 1 U + 1 independent uncovered RF, both case-3 activity linked to AU (child; AU's own write) → V2.
- P4: not applicable (PI-A explained; PI-B's label is a persistence label, M-4).
- Compromise: V2 → undetermined. Triage: T1 fails (no S, no P1S/P4, no SP, RF roots = 1); T2 (V2).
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

#### Row 8g — two corroboration-grade TI matches on one destination (two feeds)
- Both describe the same flow → one contributing indicator (I-4; also "highest tier counts" for one observable).
- M: single U → none → V4. Triage T3.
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
- TI: corroboration-grade, exact, matched on the connection record, current, external basis, first_seen before the event → it may corroborate P2 although it concerns the same destination (I-2). I-3: TI counts; RF4 does not.
- M: SP + independent contributing U → V1 (context PARTIAL, not FULL).
- Compromise: download-related M, transfer confirmed, execution not observed → attempted.
- Triage: T1 fails (no S; compromise attempted; execution not observed; no known content; RF roots = 1) → T2 (V1).
**Result:** `malicious / attempted / high`

#### Row 9d — 9a + high-tier TI on the destination
- S2 (independent) → M → V1.
- Compromise: S2 plus separate attempt evidence (download attempted, transfer confirmed) → attempted; the download-related path also gives attempted.
- Triage: T1 (unexplained S).
**Result:** `malicious / attempted / critical`

#### Row 9e — 9a + a tied file-hash record of inv.ps1 matching high-tier TI
- A Sysmon 15/29 or EDR hash record of the entailed path, by the same PI, after transfer confirmed → tied (I-2f); the TI matches it exactly → S2 on content (known malicious content).
- M: S2 → V1. Compromise: no execution observed → attempted.
- Triage: T1 (unexplained S; known malicious content).
**Result:** `malicious / attempted / critical`

#### Row 9f — 9a + execution of inv.ps1 observed, nothing else
- Execution observed is an activity state, not corroboration; the script-block content supports no indicator.
- M: SP alone → V4; compromise undetermined.
- Triage: T1 (unexplained SP with execution observed of the downloaded content) — R-3's "additional evidence of execution".
**Result:** `insufficient_evidence / undetermined / critical`

#### Row 9g — 9c + execution of inv.ps1 observed
- M as 9c → V1. Compromise: download-related M with execution observed → probable.
- Triage: T1 (compromise probable; also SP with execution observed).
**Result:** `malicious / probable / critical`

#### Row 9h — 9g + harmful execution confirmed
- An indicator attributable to the executed content (e.g. S1 inside the script-block content) → harmful execution confirmed → confirmed. T1.
**Result:** `malicious / confirmed / critical`

#### Row 9i — FULL approval of that exact script
- The change FULL-covers PI (content-linked); destination and path are entailed by the approved text; RF1/RF2 are part of the exact approved command; RF4 and RF5 are covered (destination and path entailed). P2 requires a destination that is not FULL-covered → P2 not formed. Supported labels are explained (case 2).
- V3a: all explained; no uncovered RF; no defect or gap.
**Result:** `benign / none_observed / low`

#### Row 9j — 9a + circular vetted TI on the destination
- The finding derives from this activity (internal detection, or first_seen after the event) → not evidence-independent → tier low (recorded only).
- As 9a.
**Result:** `insufficient_evidence / undetermined / high`

#### Row 9k — 9a + high-tier TI on an inv.ps1 hash with no tied record
- No file-hash record ties a hash to the transferred content → the TI matches no observed value → low.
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

#### Row 12b — S1 access observed + a DEFECTIVE change record
- A defective record explains nothing and creates no benign evidence. M (S) → V1; compromise probable; T1.
**Result:** `malicious / probable / critical`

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

## Cross-checks done by hand
- **TRIAGE precedence:** every T1 row has an unexplained S, unexplained P1S/P4, probable/confirmed compromise, an SP with observed execution, or known malicious content. No row reaches critical through RF roots alone.
- **D-17:** every malicious row is high or critical, except 2a/2b (attempted-only P1).
- **COMP:** every V1 row maps to exactly one §5.8 path (highest wins). V2 and V4 rows are undetermined; V3 rows are none_observed.
- **SP never alone:** 9a, 9b, 9f, 9j, 9k and 13a are all V4.
- **Unverified TI never contributes:** 8c, 8f and 9b.
- **Vendor list:** it mitigates only medium TI (8d); it never touches S2 (8b) or `conflicting`.
- **Drafts:** D1 = 3a, D2 = 6a, D3 = 4b, D4 = 8c, D5 = 9a.
